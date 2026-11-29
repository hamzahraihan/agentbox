//! Escape tests for the explicit stop of a daemonized Run.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{
    daemon_state_dir, descendant_pids, poll_until, poll_until_with, processes_matching,
    run_id_from_stdout, sh_quote, start_time, unique_token, DaemonGuard, Fixture,
};

const STARTUP_DEADLINE: Duration = Duration::from_secs(15);

fn status(dir: &Path) -> Option<serde_json::Value> {
    std::fs::read_to_string(dir.join("status.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn state_dir(fixture: &Fixture, id: &str) -> PathBuf {
    let project = fixture.project.canonicalize().expect("canonical project");
    daemon_state_dir(&fixture.home, &project, id)
}

fn start_daemon(
    fixture: &Fixture,
    token: &str,
    extra_args: &[&str],
) -> (String, PathBuf, DaemonGuard) {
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
    let mut command = fixture.agentbox();
    command.args(["daemon", "--project"]).arg(&fixture.project);
    command
        .args(extra_args)
        .args(["--timeout", "60", "--", "sh"]);
    command.arg(&script_path);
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
        "supervisor must publish status"
    );
    let mut guard = DaemonGuard::new(token);
    if let Some(value) = status(&dir) {
        if let Some(pid) = value.get("supervisor_pid").and_then(|v| v.as_u64()) {
            guard.track(pid as u32);
        }
    }
    (id, dir, guard)
}

fn stop(fixture: &Fixture, id: &str) -> std::process::Output {
    fixture
        .agentbox()
        .args(["stop", "--project"])
        .arg(&fixture.project)
        .args(["--run", id])
        .output()
        .expect("run stop")
}

fn assert_stopped(fixture: &Fixture, dir: &Path, token: &str, supervisor: u32, root: Option<u32>) {
    assert!(
        poll_until(|| !processes_matching(token).is_empty()),
        "the test daemon must actually be running before stop"
    );
    let output = stop(fixture, &dir.file_name().unwrap().to_string_lossy());
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        poll_until(|| !Path::new(&format!("/proc/{supervisor}")).exists()),
        "stop must terminate the supervisor"
    );
    assert!(
        poll_until(|| processes_matching(token).is_empty()),
        "stop must leave no process carrying the test token"
    );
    if let Some(root) = root {
        assert!(
            poll_until(|| descendant_pids(root).is_empty()),
            "stop must leave no descendants of the run root"
        );
    }
    assert!(
        poll_until(|| status(dir)
            .and_then(|value| value
                .get("state")
                .and_then(|v| v.as_str())
                .map(str::to_owned))
            .is_some_and(|state| matches!(state.as_str(), "stopped" | "forced-stop" | "exited"))),
        "stop must publish a terminal status"
    );
}

#[test]
fn stop_terminates_whole_process_tree_and_leaves_no_descendants() {
    let fixture = Fixture::new();
    let token = unique_token("TREE");
    let (_id, dir, _guard) = start_daemon(&fixture, &token, &[]);
    let value = status(&dir).expect("status");
    let supervisor = value
        .get("supervisor_pid")
        .and_then(|v| v.as_u64())
        .expect("supervisor pid") as u32;
    let root = value
        .get("root_pid")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    assert_stopped(&fixture, &dir, &token, supervisor, root);
}

#[test]
fn landlock_stop_kills_descendants() {
    let fixture = Fixture::new();
    let token = unique_token("LANDLOCK");
    let (_id, dir, _guard) = start_daemon(&fixture, &token, &["--backend", "landlock"]);
    let value = status(&dir).expect("status");
    let supervisor = value
        .get("supervisor_pid")
        .and_then(|v| v.as_u64())
        .expect("supervisor pid") as u32;
    let root = value
        .get("root_pid")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    assert_stopped(&fixture, &dir, &token, supervisor, root);
}

#[test]
fn stop_with_unknown_run_returns_2() {
    let fixture = Fixture::new();
    let output = stop(&fixture, "00000000000000000000-1");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn stop_latest_selects_the_newest_active_daemon() {
    let fixture = Fixture::new();
    let token = unique_token("LATEST");
    let (_id, dir, _guard) = start_daemon(&fixture, &token, &[]);
    let value = status(&dir).expect("status");
    let supervisor = value
        .get("supervisor_pid")
        .and_then(|v| v.as_u64())
        .expect("supervisor pid") as u32;
    assert!(
        poll_until(|| !processes_matching(&token).is_empty()),
        "the daemon must be running before stop"
    );
    let output = fixture
        .agentbox()
        .args(["stop", "--project"])
        .arg(&fixture.project)
        .args(["--run", "latest"])
        .output()
        .expect("run stop latest");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        poll_until(|| !Path::new(&format!("/proc/{supervisor}")).exists()),
        "stop latest must terminate the supervisor"
    );
}

#[test]
fn stop_escalates_when_the_supervisor_does_not_acknowledge() {
    let fixture = Fixture::new();
    let token = unique_token("FORCED");
    let mut child = std::process::Command::new("python3")
        .arg("-c")
        .arg("import time; time.sleep(300)")
        .arg(&token)
        .spawn()
        .expect("spawn an unresponsive stand-in supervisor");
    let pid = child.id();
    let start = start_time(pid).expect("stand-in start time");
    let id = "20000000000000000000-3";
    let project = fixture.project.canonicalize().expect("canonical project");
    let dir = daemon_state_dir(&fixture.home, &project, id);
    std::fs::create_dir_all(&dir).expect("create fake state dir");
    let value = serde_json::json!({
        "state": "running",
        "run_id": id,
        "project": project.to_string_lossy(),
        "started_at": 0,
        "supervisor_pid": pid,
        "supervisor_starttime": start,
        "root_pid": pid,
        "root_starttime": start,
        "command": [],
        "exit_code": null,
        "error": null,
        "finished_at": null,
    });
    std::fs::write(
        dir.join("status.json"),
        serde_json::to_string(&value).expect("serialize status"),
    )
    .expect("write status");

    let output = stop(&fixture, id);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        poll_until(|| processes_matching(&token).is_empty()),
        "escalation must kill the unresponsive process tree"
    );
    assert_eq!(
        status(&dir)
            .and_then(|value| value
                .get("state")
                .and_then(|v| v.as_str())
                .map(str::to_owned))
            .as_deref(),
        Some("forced-stop")
    );
    let _ = child.wait();
}

#[test]
fn stop_kills_a_live_root_after_its_supervisor_died() {
    let fixture = Fixture::new();
    let token = unique_token("STALESUP");
    let mut child = std::process::Command::new("python3")
        .arg("-c")
        .arg("import time; time.sleep(300)")
        .arg(&token)
        .spawn()
        .expect("spawn a stand-in run root");
    let root = child.id();
    let root_start = start_time(root).expect("stand-in root start time");
    let id = "20000000000000000000-5";
    let project = fixture.project.canonicalize().expect("canonical project");
    let dir = daemon_state_dir(&fixture.home, &project, id);
    std::fs::create_dir_all(&dir).expect("create fake state dir");
    let value = serde_json::json!({
        "state": "running",
        "run_id": id,
        "project": project.to_string_lossy(),
        "started_at": 0,
        "supervisor_pid": 2147483647u64,
        "supervisor_starttime": 1,
        "root_pid": root,
        "root_starttime": root_start,
        "command": [],
        "exit_code": null,
        "error": null,
        "finished_at": null,
    });
    std::fs::write(
        dir.join("status.json"),
        serde_json::to_string(&value).expect("serialize status"),
    )
    .expect("write status");

    let output = stop(&fixture, id);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        poll_until(|| processes_matching(&token).is_empty()),
        "a live run root must be killed even when the supervisor is already gone"
    );
    let _ = child.wait();
}

#[test]
fn stop_refuses_invalid_metadata_with_125() {
    let fixture = Fixture::new();
    let project = fixture.project.canonicalize().expect("canonical project");
    let dir = daemon_state_dir(&fixture.home, &project, "20000000000000000000-2");
    std::fs::create_dir_all(&dir).expect("create fake state dir");
    std::fs::write(dir.join("status.json"), "not-json").expect("write malformed status");
    let output = stop(&fixture, "20000000000000000000-2");
    assert_eq!(output.status.code(), Some(125));
}
