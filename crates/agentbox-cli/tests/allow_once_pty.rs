//! Committed PTY test for the TUI allow-once approval flow.

mod common;

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use common::{binary_with_helper, sh_quote, Fixture};

const PTY_DEADLINE: Duration = Duration::from_secs(20);

fn wait_for_file(path: &Path, needle: &str) -> bool {
    wait_for_count(path, needle, 1)
}

fn wait_for_count(path: &Path, needle: &str, minimum: usize) -> bool {
    let deadline = Instant::now() + PTY_DEADLINE;
    loop {
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        if raw.matches(needle).count() >= minimum {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Render the visible text from a `script` typescript without external tools.
fn screen_text(data: &str) -> String {
    const ROWS: usize = 40;
    const COLS: usize = 120;
    let mut grid = vec![vec![' '; COLS]; ROWS];
    let chars: Vec<char> = data.chars().collect();
    let (mut row, mut col) = (0usize, 0usize);
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\x1b' {
            match chars[i] {
                '\r' => col = 0,
                '\n' => row = (row + 1).min(ROWS - 1),
                '\x08' => col = col.saturating_sub(1),
                ch => {
                    if row < ROWS && col < COLS {
                        grid[row][col] = ch;
                    }
                    col += 1;
                    if col >= COLS {
                        col = 0;
                        row = (row + 1).min(ROWS - 1);
                    }
                }
            }
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            break;
        }
        if chars[i] == '[' {
            i += 1;
            let params_start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || ";?=<>".contains(chars[i])) {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            let command = chars[i];
            let numbers: Vec<usize> = chars[params_start..i]
                .iter()
                .collect::<String>()
                .split(';')
                .filter_map(|value| value.parse().ok())
                .collect();
            i += 1;
            match command {
                'H' | 'f' => {
                    row = numbers.first().copied().unwrap_or(1).saturating_sub(1);
                    col = numbers.get(1).copied().unwrap_or(1).saturating_sub(1);
                    row = row.min(ROWS - 1);
                    col = col.min(COLS - 1);
                }
                'G' => {
                    col = numbers
                        .first()
                        .copied()
                        .unwrap_or(1)
                        .saturating_sub(1)
                        .min(COLS - 1)
                }
                'J' => grid = vec![vec![' '; COLS]; ROWS],
                'K' => {
                    if row < ROWS {
                        for cell in grid[row].iter_mut().skip(col) {
                            *cell = ' ';
                        }
                    }
                }
                'C' => {
                    col = col
                        .saturating_add(numbers.first().copied().unwrap_or(1))
                        .min(COLS - 1)
                }
                'D' => col = col.saturating_sub(numbers.first().copied().unwrap_or(1)),
                'A' => row = row.saturating_sub(numbers.first().copied().unwrap_or(1)),
                'B' => {
                    row = row
                        .saturating_add(numbers.first().copied().unwrap_or(1))
                        .min(ROWS - 1)
                }
                _ => {}
            }
        } else if chars[i] == ']' {
            while i < chars.len() && chars[i] != '\x07' && chars[i] != '\x1b' {
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    grid.into_iter()
        .map(|line| line.into_iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

struct Session {
    child: Child,
    typescript: PathBuf,
    errors: PathBuf,
}

impl Session {
    fn start(fixture: &Fixture, label: &str) -> Self {
        let typescript = fixture.temp.path().join(format!("{label}.typescript"));
        let errors = fixture.temp.path().join(format!("{label}.stderr"));
        let error_file = std::fs::File::create(&errors).expect("create script stderr file");
        let command = format!(
            "stty rows 40 cols 120; {} tui --project {} --timeout 10 -- sh -c \"test -f .env.secret && echo ALLOWED || echo DENIED\"",
            sh_quote(&binary_with_helper()),
            sh_quote(&fixture.project)
        );
        let child = std::process::Command::new("script")
            .args(["-qec", &command])
            .arg(&typescript)
            .current_dir(&fixture.project)
            .env("HOME", &fixture.home)
            .env("TERM", "xterm-256color")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(error_file))
            .process_group(0)
            .spawn()
            .expect("spawn script with a pseudo-terminal");
        Self {
            child,
            typescript,
            errors,
        }
    }

    fn raw(&self) -> String {
        std::fs::read_to_string(&self.typescript).unwrap_or_default()
    }

    /// Describe why a session may not have rendered: `script`'s own state is
    /// otherwise discarded, so a failed pseudo-terminal would look identical
    /// to a silent TUI.
    fn diagnostics(&mut self) -> String {
        let status = match self.child.try_wait() {
            Ok(Some(status)) => format!("exited {status}"),
            Ok(None) => "still running".to_string(),
            Err(error) => format!("poll failed: {error}"),
        };
        let errors = std::fs::read_to_string(&self.errors).unwrap_or_default();
        format!(
            "script {status}; typescript {} bytes; script stderr: {errors:?}",
            self.raw().len()
        )
    }

    fn screen(&self) -> String {
        screen_text(&self.raw())
    }

    fn wait_screen(&self, needle: &str) -> bool {
        let deadline = Instant::now() + PTY_DEADLINE;
        loop {
            if self.screen().contains(needle) {
                return true;
            }
            if Instant::now() >= deadline {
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

    fn wait_exit(&mut self) -> bool {
        let deadline = Instant::now() + PTY_DEADLINE;
        loop {
            if self.child.try_wait().expect("poll script").is_some() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn finish(mut self) {
        if self.child.try_wait().expect("poll script").is_none() {
            // SAFETY: the child was spawned into its own process group, so the
            // pid is that group's id and killpg only sends a signal.
            unsafe {
                libc::killpg(self.child.id() as i32, libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}

#[test]
fn tui_approval_requires_confirmation_and_restarts_once() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env.secret"), "FAKE-SECRET-DO-NOT-USE")
        .expect("create fake secret");

    let mut session = Session::start(&fixture, "approve");
    assert!(
        wait_for_file(&session.typescript, "Allow once?"),
        "the TUI never showed the approval modal ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    let modal = session.screen();
    assert!(
        modal.contains("allow_dotenv=true for one Run"),
        "modal must name the Policy change: {modal}"
    );
    assert!(
        modal.contains("side effects from the denied Run may repeat"),
        "modal must warn about repeated side effects: {modal}"
    );

    session.press(b'y');
    assert!(
        wait_for_file(
            &session.typescript,
            "policy opt-out: .env* files are visible"
        ),
        "approval did not apply the one-Run opt-out"
    );
    assert!(
        session.wait_screen("restarted: allow_dotenv=true for one Run"),
        "approval did not start the replacement Run"
    );
    assert!(
        wait_for_count(&session.typescript, "ALLOWED", 2),
        "the replacement Run did not read the previously hidden file: {}",
        session.screen()
    );
    session.finish();
}

#[test]
fn tui_decline_does_not_restart_the_run() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env.secret"), "FAKE-SECRET-DO-NOT-USE")
        .expect("create fake secret");

    let mut session = Session::start(&fixture, "decline");
    assert!(
        wait_for_file(&session.typescript, "Allow once?"),
        "the TUI never showed the approval modal ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    session.press(b'n');
    assert!(session.wait_exit(), "the TUI did not exit after declining");
    let text = session.raw();
    assert!(
        !text.contains("policy opt-out"),
        "decline changed Policy: {text}"
    );
    assert!(
        !session.screen().contains("restarted:"),
        "decline restarted the Run"
    );
    assert_eq!(
        text.matches("ALLOWED").count(),
        1,
        "the child ran more than once"
    );
    session.finish();
}
