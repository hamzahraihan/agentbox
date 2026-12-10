//! Integration tests for explicitly daemonized Runs at the headless CLI seam.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{
    daemon_state_dir, poll_until, poll_until_with, processes_matching, run_id_from_stdout,
    sh_quote, unique_token, DaemonGuard, Fixture,
};

const STARTUP_DEADLINE: Duration = Duration::from_secs(15);

fn state_dir(fixture: &Fixture, id: &str) -> PathBuf {
    let project = fixture.project.canonicalize().expect("canonical project");
    daemon_state_dir(&fixture.home, &project, id)
}

fn status(dir: &Path) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join("status.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn events(dir: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join("journal.jsonl")).unwrap_or_default();
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn event_type(dir: &Path, label: &str) -> Option<serde_json::Value> {
    events(dir)
        .into_iter()
        .find(|value| value.get("type").and_then(|v| v.as_str()) == Some(label))
}

fn wait_event(dir: &Path, label: &str) -> bool {
    poll_until_with(STARTUP_DEADLINE, || event_type(dir, label).is_some())
}

fn started_daemon(
    fixture: &Fixture,
    token: &str,
    args: &[&str],
    child: &[&str],
) -> (String, PathBuf, DaemonGuard) {
    let mut command = fixture.agentbox();
    command.args(["daemon", "--project"]).arg(&fixture.project);
    command.args(args).arg("--").args(child);
    let output = command.output().expect("run daemon");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = run_id_from_stdout(&String::from_utf8_lossy(&output.stdout));
    let dir = state_dir(fixture, &id);
    assert!(
        poll_until_with(STARTUP_DEADLINE, || status(&dir).is_some()),
        "supervisor must publish status: {}",
        dir.display()
    );
    let mut guard = DaemonGuard::new(token);
    if let Some(value) = status(&dir) {
        if let Some(pid) = value.get("supervisor_pid").and_then(|v| v.as_u64()) {
            guard.track(pid as u32);
        }
    }
    (id, dir, guard)
}

#[test]
fn daemon_run_survives_cli_exit_under_a_supervisor() {
    assert!(
        std::fs::read_dir("/proc").is_ok(),
        "/proc must be readable for the process-cleanup assertion"
    );
    let fixture = Fixture::new();
    let token = unique_token("SURVIVE");
    let mut guard = DaemonGuard::new(&token);
    let marker = fixture.path("marker.txt");
    let script = format!(
        "printf started > {marker}\n\
         python3 -c 'import time; time.sleep(300)' {token} &\n\
         while :; do sleep 1; done\n",
        marker = sh_quote(&marker),
        token = token,
    );
    let script_path = fixture.path("loop.sh");
    std::fs::write(&script_path, &script).expect("write the loop script");

    let output = fixture
        .agentbox()
        .args(["daemon", "--project"])
        .arg(&fixture.project)
        .args(["--timeout", "60", "--", "sh"])
        .arg(&script_path)
        .output()
        .expect("run daemon");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = run_id_from_stdout(&String::from_utf8_lossy(&output.stdout));
    let dir = state_dir(&fixture, &id);

    assert!(
        poll_until_with(STARTUP_DEADLINE, || status(&dir).is_some()),
        "the supervisor must publish a status file: {}",
        dir.display()
    );
    let value = status(&dir).expect("status file");
    assert_eq!(value.get("state").and_then(|v| v.as_str()), Some("running"));
    let supervisor = value
        .get("supervisor_pid")
        .and_then(|v| v.as_u64())
        .expect("supervisor pid") as u32;
    guard.track(supervisor);
    assert!(
        Path::new(&format!("/proc/{supervisor}")).exists(),
        "the supervisor must outlive the CLI that launched it"
    );

    assert!(
        poll_until(|| marker.exists()),
        "the daemonized child must run after the launching CLI exited"
    );
    assert!(
        poll_until(|| !processes_matching(&token).is_empty()),
        "the daemonized child's grandchild must stay alive after CLI exit"
    );
}

#[test]
fn daemon_journal_records_started_stdout_and_exited() {
    let fixture = Fixture::new();
    let token = unique_token("JOURNAL");
    let (_id, dir, _guard) = started_daemon(
        &fixture,
        &token,
        &["--timeout", "30"],
        &["sh", "-c", "echo DAEMON-MARKER; sleep 2"],
    );

    assert!(wait_event(&dir, "started"), "journal must record the start");
    assert!(
        poll_until_with(STARTUP_DEADLINE, || events(&dir).iter().any(|value| {
            value.get("type").and_then(|v| v.as_str()) == Some("stdout")
                && value
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .contains("DAEMON-MARKER")
        })),
        "journal must record child stdout"
    );
    assert!(wait_event(&dir, "exited"), "journal must record the exit");
    for value in events(&dir) {
        assert_eq!(
            value.get("version").and_then(|v| v.as_u64()),
            Some(1),
            "every record must be a versioned envelope: {value}"
        );
        assert!(
            value.get("type").and_then(|v| v.as_str()).is_some(),
            "every record must name an event type: {value}"
        );
    }
}

#[test]
fn daemon_status_carries_child_exit_code() {
    let fixture = Fixture::new();
    let token = unique_token("EXITCODE");
    let (_id, dir, _guard) = started_daemon(
        &fixture,
        &token,
        &["--timeout", "30"],
        &["sh", "-c", "exit 7"],
    );
    assert!(
        poll_until_with(STARTUP_DEADLINE, || status(&dir).and_then(|value| value
            .get("state")
            .and_then(|v| v.as_str())
            .map(str::to_owned))
            == Some("exited".to_string())),
        "supervisor must publish a terminal status"
    );
    let value = status(&dir).expect("terminal status");
    assert_eq!(value.get("exit_code").and_then(|v| v.as_i64()), Some(7));
}

#[test]
fn supervisor_appends_one_violation_record_per_limit_hit() {
    let fixture = Fixture::new();
    let token = unique_token("LIMIT");
    let (_id, dir, _guard) = started_daemon(
        &fixture,
        &token,
        &["--timeout", "2"],
        &["sh", "-c", "while :; do sleep 1; done"],
    );
    assert!(
        poll_until_with(STARTUP_DEADLINE, || status(&dir).and_then(|value| value
            .get("state")
            .and_then(|v| v.as_str())
            .map(str::to_owned))
            == Some("exited".to_string())),
        "the timeout must end the daemonized Run"
    );
    let path = fixture.home.join(".config/agentbox/violations.jsonl");
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let project = fixture.project.canonicalize().expect("canonical project");
    let records: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .filter(|value: &serde_json::Value| {
            value.get("project").and_then(|v| v.as_str()) == project.to_str()
                && value.get("kind").and_then(|v| v.as_str()) == Some("timeout")
        })
        .collect();
    assert_eq!(
        records.len(),
        1,
        "one limit hit must be logged exactly once: {dir:?}"
    );
}

/// ADR 0027 on the daemon path (issue #41): the supervisor's journal writer
/// signals the stop, so a `--canary-stop` Run ends at the first canary read
/// with exit code 123 in its status, exactly one `canary_read` in the
/// journal, no `limit_hit`, and the child's post-read marker never written.
/// If the writer's signal is lost, the sleep finishes and the marker appears.
#[test]
fn daemon_canary_stop_terminates_the_run_without_a_limit_hit() {
    let fixture = Fixture::new();
    let token = unique_token("CANARYSTOP");
    let survived = fixture.path("survived.txt");
    let script = format!(
        "cat prod-db-password.txt > /dev/null; sleep 8; echo survived > {survived}",
        survived = sh_quote(&survived),
    );
    let (_id, dir, _guard) =
        started_daemon(&fixture, &token, &["--canary-stop"], &["sh", "-c", &script]);

    assert!(
        poll_until_with(STARTUP_DEADLINE, || status(&dir).and_then(|value| value
            .get("state")
            .and_then(|v| v.as_str())
            .map(str::to_owned))
            == Some("exited".to_string())),
        "the stopped daemon Run must publish an exited status"
    );
    let value = status(&dir).expect("status file");
    assert_eq!(
        value.get("exit_code").and_then(|code| code.as_i64()),
        Some(123),
        "a canary-stopped daemon Run records exit code 123: {value}"
    );
    assert!(
        !survived.exists(),
        "post-read commands must never run after a canary stop"
    );
    let journal = events(&dir);
    let reported: Vec<&str> = journal
        .iter()
        .filter_map(|event| event.get("type").and_then(|t| t.as_str()))
        .filter(|t| *t == "canary_read" || *t == "limit_hit")
        .collect();
    assert_eq!(
        reported,
        vec!["canary_read"],
        "the journal records the canary read once and no limit hit"
    );
}
