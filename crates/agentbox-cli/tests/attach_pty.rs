//! Committed PTY test for attaching the TUI to a daemonized Run.

mod common;

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    daemon_state_dir, poll_until, poll_until_with, run_id_from_stdout, sh_quote, unique_token,
    DaemonGuard, Fixture,
};

const PTY_DEADLINE: Duration = Duration::from_secs(20);

fn status(dir: &Path) -> Option<serde_json::Value> {
    std::fs::read_to_string(dir.join("status.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn journal_text(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("journal.jsonl")).unwrap_or_default()
}

fn state_dir(fixture: &Fixture, id: &str) -> PathBuf {
    let project = fixture.project.canonicalize().expect("canonical project");
    daemon_state_dir(&fixture.home, &project, id)
}

fn start_daemon(fixture: &Fixture, token: &str, child: &[&str]) -> (String, PathBuf, DaemonGuard) {
    let mut command = fixture.agentbox();
    command
        .args(["daemon", "--project"])
        .arg(&fixture.project)
        .args(["--timeout", "60", "--"])
        .args(child);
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
        poll_until_with(PTY_DEADLINE, || status(&dir).is_some()),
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

struct AttachSession {
    child: std::process::Child,
    typescript: PathBuf,
    exit_code: PathBuf,
}

impl AttachSession {
    fn start(fixture: &Fixture, id: &str, label: &str) -> Self {
        let typescript = fixture.temp.path().join(format!("{label}.typescript"));
        let exit_code = fixture.temp.path().join(format!("{label}.exit"));
        let command = format!(
            "stty rows 40 cols 120; {} attach --project {} --run {}; echo ATTACH_EXIT:$? > {}",
            sh_quote(&common::binary_with_helper()),
            sh_quote(&fixture.project),
            id,
            sh_quote(&exit_code)
        );
        let child = Command::new("script")
            .args(["-qec", &command])
            .arg(&typescript)
            .current_dir(&fixture.project)
            .env("HOME", &fixture.home)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("spawn script with a pseudo-terminal");
        Self {
            child,
            typescript,
            exit_code,
        }
    }

    fn raw(&self) -> String {
        std::fs::read_to_string(&self.typescript).unwrap_or_default()
    }

    fn wait_text(&self, needle: &str) -> bool {
        fn visible(raw: &str) -> String {
            let bytes = raw.as_bytes();
            let mut out = String::new();
            let mut index = 0;
            while index < bytes.len() {
                if bytes[index] == 0x1b && index + 1 < bytes.len() {
                    index += 1;
                    if bytes[index] == b']' {
                        while index < bytes.len() && bytes[index] != 0x07 && bytes[index] != 0x1b {
                            index += 1;
                        }
                    } else {
                        while index < bytes.len() && !(b'@'..=b'~').contains(&bytes[index]) {
                            index += 1;
                        }
                    }
                    index += 1;
                    continue;
                }
                out.push(bytes[index] as char);
                index += 1;
            }
            out
        }

        let deadline = Instant::now() + PTY_DEADLINE;
        loop {
            let screen = visible(&self.raw());
            if screen.contains(needle) {
                return true;
            }
            if Instant::now() >= deadline {
                eprintln!(
                    "attach screen missing {needle:?}; tail: {}",
                    &screen[screen.len().saturating_sub(3000)..]
                );
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn press(&mut self, key: u8) {
        self.child
            .stdin
            .as_mut()
            .expect("script stdin is piped")
            .write_all(&[key])
            .expect("write key to pseudo-terminal");
    }

    fn wait_exit(&mut self) -> i32 {
        let deadline = Instant::now() + PTY_DEADLINE;
        loop {
            if let Ok(text) = std::fs::read_to_string(&self.exit_code) {
                if let Some(line) = text.lines().next() {
                    if let Some(code) = line.strip_prefix("ATTACH_EXIT:") {
                        return code.trim().parse().unwrap_or(-1);
                    }
                }
            }
            if Instant::now() >= deadline {
                return -1;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for AttachSession {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            // SAFETY: the child was spawned into its own process group, so its
            // pid is that group's id and killpg only sends a signal.
            unsafe {
                libc::killpg(self.child.id() as i32, libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}

#[test]
fn attach_replays_journal_and_tails_live_output() {
    let fixture = Fixture::new();
    let token = unique_token("REPLAY");
    let (id, dir, _guard) = start_daemon(
        &fixture,
        &token,
        &[
            "sh",
            "-c",
            "echo DAEMON-EARLY; sleep 2; echo DAEMON-LATE; sleep 30",
        ],
    );
    assert!(
        poll_until(|| journal_text(&dir).contains("DAEMON-EARLY")),
        "the early line must be in the journal before attach"
    );
    let mut session = AttachSession::start(&fixture, &id, "replay");
    assert!(
        session.wait_text("DAEMON-EARLY"),
        "attach must replay journal history"
    );
    assert!(
        session.wait_text("DAEMON-LATE"),
        "attach must tail events appended after it started"
    );
    session.press(b'q');
    assert_eq!(session.wait_exit(), 0, "attach must exit 0 when detached");
}

#[test]
fn attach_on_finished_run_replays_and_returns_zero() {
    let fixture = Fixture::new();
    let token = unique_token("FINISHED");
    let (id, dir, _guard) = start_daemon(&fixture, &token, &["sh", "-c", "echo FINISHED-LINE"]);
    assert!(
        poll_until_with(PTY_DEADLINE, || status(&dir).and_then(|value| value
            .get("state")
            .and_then(|v| v.as_str())
            .map(str::to_owned))
            == Some("exited".to_string())),
        "the daemon Run must finish before attach"
    );
    let mut session = AttachSession::start(&fixture, &id, "finished");
    assert!(
        session.wait_text("FINISHED-LINE"),
        "attach must replay a finished Run's journal"
    );
    assert_eq!(session.wait_exit(), 0);
}

#[test]
fn attach_exits_when_the_daemon_is_stopped() {
    let fixture = Fixture::new();
    let token = unique_token("STOPPED");
    let (id, _dir, _guard) = start_daemon(
        &fixture,
        &token,
        &["sh", "-c", "echo DAEMON-LIVE; sleep 60"],
    );
    let mut session = AttachSession::start(&fixture, &id, "stopped");
    assert!(
        session.wait_text("DAEMON-LIVE"),
        "attach must show the running daemon's output"
    );
    let output = fixture
        .agentbox()
        .args(["stop", "--project"])
        .arg(&fixture.project)
        .args(["--run", &id])
        .output()
        .expect("stop the daemon while attached");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        session.wait_exit(),
        0,
        "attach must exit when the daemon's status becomes terminal"
    );
}

#[test]
fn attach_denial_does_not_restart_the_daemon() {
    let fixture = Fixture::new();
    let token = unique_token("DENIED");
    std::fs::write(fixture.path(".env.secret"), "fake-secret").expect("write fake secret");
    let (id, dir, _guard) =
        start_daemon(&fixture, &token, &["sh", "-c", "cat .env.secret; sleep 30"]);
    assert!(
        poll_until_with(PTY_DEADLINE, || journal_text(&dir)
            .contains("\"type\":\"denied\"")),
        "the filtered view must report a denial"
    );
    let before = status(&dir).expect("status before attach");
    let mut session = AttachSession::start(&fixture, &id, "denied");
    assert!(
        poll_until_with(PTY_DEADLINE, || session
            .raw()
            .contains("attach cannot approve")),
        "attach must explain that it cannot approve a denial"
    );
    session.press(b'y');
    session.press(b'q');
    assert_eq!(session.wait_exit(), 0);

    let after = status(&dir).expect("status after attach");
    assert_eq!(
        before.get("supervisor_pid"),
        after.get("supervisor_pid"),
        "attach must not restart the daemon"
    );
    assert_eq!(
        journal_text(&dir)
            .lines()
            .filter(|line| line.contains("\"type\":\"started\""))
            .count(),
        1,
        "a replayed denial must not start a second Run"
    );
}

#[test]
fn attach_with_unknown_run_returns_2() {
    let fixture = Fixture::new();
    let mut session = AttachSession::start(&fixture, "00000000000000000000-1", "unknown");
    assert_eq!(session.wait_exit(), 2);
}
