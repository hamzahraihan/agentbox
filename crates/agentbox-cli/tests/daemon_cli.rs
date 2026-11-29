//! CLI contract and no-orphan regression tests for daemon support.

mod common;

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use common::{
    daemon_state_dir, poll_until, processes_matching, sh_quote, unique_token, DaemonGuard, Fixture,
    SETUP_ERROR,
};

fn attach_exit(fixture: &Fixture, id: &str) -> i32 {
    let output = fixture.temp.path().join("attach.exit");
    let command = format!(
        "{} attach --project {} --run {}; echo CODE:$? > {}",
        sh_quote(&common::binary_with_helper()),
        sh_quote(&fixture.project),
        id,
        sh_quote(&output)
    );
    let _child = std::process::Command::new("script")
        .args(["-qec", &command])
        .arg(fixture.temp.path().join("attach.typescript"))
        .current_dir(&fixture.project)
        .env("HOME", &fixture.home)
        .env("TERM", "xterm-256color")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run attach under a pseudo-terminal");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(text) = std::fs::read_to_string(&output) {
            if let Some(code) = text.strip_prefix("CODE:") {
                return code.trim().parse().unwrap_or(-1);
            }
        }
        if Instant::now() >= deadline {
            return -1;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn daemon_refuses_broad_project_root_with_125_and_no_state_dir() {
    let fixture = Fixture::new();
    let output = fixture
        .agentbox()
        .args(["daemon", "--project", "/", "--", "true"])
        .output()
        .expect("run daemon");
    assert_eq!(output.status.code(), Some(SETUP_ERROR));
    assert!(
        !fixture.home.join(".local/share/agentbox/runs").exists(),
        "a refused project must not create daemon state"
    );
}

#[test]
fn daemon_refuses_missing_named_config_with_125() {
    let fixture = Fixture::new();
    let output = fixture
        .agentbox()
        .args(["daemon", "--project"])
        .arg(&fixture.project)
        .args([
            "--config",
            "/nonexistent/agentbox-config.toml",
            "--",
            "true",
        ])
        .output()
        .expect("run daemon");
    assert_eq!(output.status.code(), Some(SETUP_ERROR));
    assert!(
        !fixture.home.join(".local/share/agentbox/runs").exists(),
        "a refused policy must not create daemon state"
    );
}

#[test]
fn attach_corrupt_metadata_returns_125() {
    let fixture = Fixture::new();
    let project = fixture.project.canonicalize().expect("canonical project");
    let id = "20000000000000000000-2";
    let dir: PathBuf = daemon_state_dir(&fixture.home, &project, id);
    std::fs::create_dir_all(&dir).expect("create fake state dir");
    std::fs::write(dir.join("status.json"), "not-json").expect("write malformed status");
    assert_eq!(attach_exit(&fixture, id), 125);
}

#[test]
fn attach_rejects_an_unknown_event_version() {
    let fixture = Fixture::new();
    let id = "20000000000000000000-4";
    let project = fixture.project.canonicalize().expect("canonical project");
    let dir = daemon_state_dir(&fixture.home, &project, id);
    std::fs::create_dir_all(&dir).expect("create fake state dir");
    let value = serde_json::json!({
        "state": "exited",
        "run_id": id,
        "project": project.to_string_lossy(),
        "started_at": 0,
        "supervisor_pid": 1,
        "supervisor_starttime": 0,
        "root_pid": null,
        "root_starttime": null,
        "command": [],
        "exit_code": 0,
        "error": null,
        "finished_at": 0,
    });
    std::fs::write(
        dir.join("status.json"),
        serde_json::to_string(&value).expect("serialize status"),
    )
    .expect("write status");
    std::fs::write(
        dir.join("journal.jsonl"),
        "{\"version\":2,\"type\":\"started\",\"command\":[]}\n",
    )
    .expect("write unknown-version event");
    assert_eq!(attach_exit(&fixture, id), 1);
}

#[test]
fn ordinary_run_still_leaves_no_orphans_after_daemon_feature() {
    assert!(
        std::fs::read_dir("/proc").is_ok(),
        "/proc must be readable for the process-cleanup assertion"
    );
    let fixture = Fixture::new();
    let token = unique_token("ORDINARY");
    let guard = DaemonGuard::new(&token);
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
    let status = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--timeout", "2", "--", "sh"])
        .arg(&script_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run agentbox");
    assert_eq!(status.code(), Some(common::TIMEOUT_EXIT));
    assert!(
        poll_until(|| processes_matching(&token).is_empty()),
        "ordinary Runs must still kill the whole process tree"
    );
    drop(guard);
}
