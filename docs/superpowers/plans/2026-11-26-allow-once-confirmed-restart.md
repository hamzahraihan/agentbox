# Allow-once with confirmed restart Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a developer approve a filtered-view `.env*` denial from the TUI with explicit confirmation, then start a fresh Run with a one-Run `allow_dotenv` override.

**Architecture:** A new additive `Event::Denied` is emitted by the filtered FUSE view. The TUI kills the denied Run, shows a modal naming the Policy change and warning about repeated side effects, and only on `y` prepares and starts a replacement Run with `allow_dotenv=true`. `Policy` stays immutable and no config file is written.

**Tech Stack:** Rust 2021, tokio (add `time` feature to the CLI), serde, fuser, ratatui, crossterm, libc.

## Global Constraints

- No changes to `agentbox-core` beyond the additive `Event::Denied` variant; ADR 0010 version 1 stays additive.
- Denials come only from the filtered view's `.env*` paths; kernel EACCES remains invisible (ADR 0009).
- Approval applies to one fresh Run only; no config file writes; no `Policy` mutation.
- No restart without explicit `y`; the modal must name `allow_dotenv=true for one Run` and warn that side effects may repeat.
- Raw stdout and `--json` stay byte-exact.
- No new dependencies; `tokio` gains the `time` feature in `agentbox-cli` only.
- Tests use temporary fake `HOME`; hostile tests never touch real secrets or the network.
- Run `./scripts/check.sh` before each commit; one concern per commit.

---

### Task 1: Add the additive Denied event

**Files:**
- Modify: `crates/agentbox-core/src/events.rs:9-40`
- Test: `crates/agentbox-cli/tests/json.rs`

**Interfaces:**
- Consumes: nothing.
- Produces: `Event::Denied { path: String, kind: String, policy_change: String }`.

- [ ] **Step 1: Write the failing test**

Add to `crates/agentbox-cli/tests/json.rs`:

```rust
#[test]
fn denied_event_is_a_versioned_json_event() {
    let event = agentbox_core::EventEnvelope::new(agentbox_core::Event::Denied {
        path: ".env".to_string(),
        kind: "hidden .env* path".to_string(),
        policy_change: "allow_dotenv".to_string(),
    });
    let value: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&event).expect("serialize")).expect("parse");

    assert_eq!(value["version"].as_i64(), Some(1));
    assert_eq!(value["type"].as_str(), Some("denied"));
    assert_eq!(value["path"].as_str(), Some(".env"));
    assert_eq!(value["kind"].as_str(), Some("hidden .env* path"));
    assert_eq!(value["policy_change"].as_str(), Some("allow_dotenv"));
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p agentbox-cli --test json denied_event_is_a_versioned_json_event`
Expected: FAIL with `no variant or associated item named Denied`.

- [ ] **Step 3: Add the variant**

In `crates/agentbox-core/src/events.rs`, insert before the `Exited` variant:

```rust
    /// A filtered-view denial the developer may approve for one fresh Run.
    Denied {
        /// The attempted path, relative to the project.
        path: String,
        /// Machine-readable denial kind.
        kind: String,
        /// The Policy key an approval would loosen for one Run.
        policy_change: String,
    },
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test -p agentbox-cli --test json denied_event_is_a_versioned_json_event`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
./scripts/check.sh
git add crates/agentbox-core/src/events.rs crates/agentbox-cli/tests/json.rs
git commit -m "feat(core): add observable denial event" -m "Refs: #12"
```

### Task 2: Report filtered-view denials once per path

**Files:**
- Modify: `crates/agentbox-cli/src/fuse_view.rs:19-57`, `:67-96`, `:204-244`, `:287-299`, `:327-351`, `:353-377`, `:379-421`, `:534-559`
- Test: `crates/agentbox-cli/src/fuse_view.rs` (private unit tests)

**Interfaces:**
- Consumes: `Event::Denied` from Task 1.
- Produces: `fuse_view::mount_with_events(root: &Path, mountpoint: &Path, sender: tokio::sync::mpsc::UnboundedSender<Event>) -> io::Result<BackgroundSession>` and `FilterFs::with_events`.

- [ ] **Step 1: Write the failing test**

Append to `crates/agentbox-cli/src/fuse_view.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn denial_is_reported_once_per_path() {
        let root = tempfile::tempdir().expect("create a temporary root");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let fs = FilterFs::with_events(root.path().to_path_buf(), Some(tx));

        fs.report_denied(std::path::Path::new(".env"));
        fs.report_denied(std::path::Path::new(".env"));

        let event = rx.try_recv().expect("first denial is reported");
        assert_eq!(event.path, ".env");
        assert_eq!(event.kind, "hidden .env* path");
        assert_eq!(event.policy_change, "allow_dotenv");
        assert!(rx.try_recv().is_err(), "the same path must not repeat");
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p agentbox-cli --bin agentbox fuse_view::tests`
Expected: FAIL with `no function or associated item named with_events`.

- [ ] **Step 3: Add the event sender and dedup**

Change the imports at `fuse_view.rs:19-26` to add:

```rust
use std::collections::HashSet;

use tokio::sync::mpsc;

use agentbox_core::Event;
```

Add `reported: HashSet<PathBuf>` to `State` (line 67) and initialise it in `FilterFs::new`. Add `denied: Option<mpsc::UnboundedSender<Event>>` to `FilterFs` (line 75). Replace `FilterFs::new` with:

```rust
impl FilterFs {
    fn new(root: PathBuf) -> std::io::Result<Self> {
        Self::with_events(root, None)
    }

    fn with_events(
        root: PathBuf,
        denied: Option<mpsc::UnboundedSender<Event>>,
    ) -> std::io::Result<Self> {
        let root = std::fs::canonicalize(&root)?;
        let mut state = State {
            next_ino: 2,
            next_fh: 1,
            by_path: HashMap::new(),
            by_ino: HashMap::new(),
            handles: HashMap::new(),
            reported: HashSet::new(),
        };
        state.by_path.insert(PathBuf::new(), 1);
        state.by_ino.insert(1, PathBuf::new());
        Ok(Self {
            root,
            state: Mutex::new(state),
            denied,
        })
    }

    /// Report a hidden-path denial at most once per Run.
    pub(crate) fn report_denied(&self, path: &Path) {
        let mut state = self.state.lock().expect("FUSE state mutex poisoned");
        if !state.reported.insert(path.to_path_buf()) {
            return;
        }
        drop(state);
        if let Some(sender) = &self.denied {
            let _ = sender.send(Event::Denied {
                path: path.display().to_string(),
                kind: "hidden .env* path".to_string(),
                policy_change: "allow_dotenv".to_string(),
            });
        }
    }
```

Add `mount_with_events` next to `mount` at lines 43-49:

```rust
/// Mount the filtered view and report hidden-path denials to *sender*.
pub fn mount_with_events(
    root: &Path,
    mountpoint: &Path,
    sender: mpsc::UnboundedSender<Event>,
) -> Result<fuser::BackgroundSession, std::io::Error> {
    let mut config = Config::default();
    config
        .mount_options
        .push(MountOption::FSName("agentbox".into()));
    spawn_mount2(
        FilterFs::with_events(root.to_path_buf(), Some(sender))?,
        mountpoint,
        &config,
    )
}
```

In each hidden-path branch, call `self.report_denied(...)` immediately before `reply.error(...)`:
- `lookup` line 206: `self.report_denied(Path::new(name));`
- `lookup` line 221 and `getattr` line 236: `self.report_denied(&rel);`
- `mkdir` line 296, `unlink` line 328, `rmdir` line 354: `self.report_denied(Path::new(name));`
- the `hidden_path(&rel)` branches at `setattr` line 268, `mkdir` line 311, `unlink` line 343, `rmdir` line 369, `open` line 428, `create` line 559: `self.report_denied(&rel);`
- `rename` line 389: report `name` and `newname`; line 413: report `&from` and `&to`.

Do not emit on `readdir` (line 594): directory listings skip hidden entries without an access attempt.

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test -p agentbox-cli --bin agentbox fuse_view::tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
./scripts/check.sh
git add crates/agentbox-cli/src/fuse_view.rs
git commit -m "feat(cli): report filtered-view denials" -m "Refs: #12"
```

### Task 3: Plumb the event sender through shared setup

**Files:**
- Modify: `crates/agentbox-cli/src/setup.rs:9-13`, `:16`, `:76`, `:116-140`
- Modify: `crates/agentbox-cli/src/main.rs` (the `setup::prepare` call)
- Test: existing `crates/agentbox-cli/tests/{smoke,json,escape_dotenv}.rs`

**Interfaces:**
- Consumes: `mount_with_events` from Task 2.
- Produces: `setup::prepare(flags: RunFlags, command: Vec<String>, events: Option<UnboundedSender<Event>>) -> Result<PreparedRun, String>`; `RunFlags: Clone`.

- [ ] **Step 1: Capture the baseline**

Run: `./scripts/check.sh`
Expected: PASS.

- [ ] **Step 2: Change the prepare signature and mount call**

In `setup.rs`, add `use tokio::sync::mpsc;`, add `use agentbox_core::Event;`, and change `#[derive(Args, Debug)]` to `#[derive(Args, Debug, Clone)]`.

Change `pub fn prepare(flags: RunFlags, command: Vec<String>) -> Result<PreparedRun, String>` to:

```rust
pub fn prepare(
    flags: RunFlags,
    command: Vec<String>,
    events: Option<mpsc::UnboundedSender<Event>>,
) -> Result<PreparedRun, String> {
```

Replace `match fuse_view::mount(&policy.project, &mountpoint)` with:

```rust
        let mounted = match events {
            Some(sender) => fuse_view::mount_with_events(&policy.project, &mountpoint, sender),
            None => fuse_view::mount(&policy.project, &mountpoint),
        };
        match mounted {
```

In `crates/agentbox-cli/src/main.rs`, change `setup::prepare(flags, command)` to `setup::prepare(flags, command, None)`.

- [ ] **Step 3: Verify existing behavior**

Run: `./scripts/check.sh`
Expected: PASS, including `tests/json.rs`, `tests/escape_dotenv.rs` and the new `denied_event_is_a_versioned_json_event` test.

- [ ] **Step 4: Commit**

```bash
git add crates/agentbox-cli/src/setup.rs crates/agentbox-cli/src/main.rs
git commit -m "refactor(cli): pass the TUI event channel into setup" -m "Refs: #12"
```

### Task 4: Confirm, kill and restart in the TUI

**Files:**
- Modify: `crates/agentbox-cli/Cargo.toml:23`
- Modify: `crates/agentbox-cli/src/tui.rs:1-161`
- Test: `crates/agentbox-cli/src/tui.rs` (private unit tests), `crates/agentbox-cli/tests/allow_once.rs`

**Interfaces:**
- Consumes: `Event::Denied`, `setup::prepare(..., Some(sender))`, `RunFlags: Clone`.
- Produces: `Pending { path, kind, policy_change }`, `confirmation_text(&Pending) -> String`, `decision_for(key: KeyCode, has_pending: bool) -> Decision`, `kill_current_run() -> Result<(), String>`.

- [ ] **Step 1: Write failing unit tests**

Append to `crates/agentbox-cli/src/tui.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> Pending {
        Pending {
            path: ".env".to_string(),
            kind: "hidden .env* path".to_string(),
            policy_change: "allow_dotenv".to_string(),
        }
    }

    #[test]
    fn confirmation_names_the_change_and_the_risk() {
        let text = confirmation_text(&pending());
        assert!(text.contains("allow_dotenv=true for one Run"), "{text}");
        assert!(text.contains("side effects from the denied Run may repeat"), "{text}");
    }

    #[test]
    fn only_y_approves_a_pending_denial() {
        assert_eq!(decision_for(KeyCode::Char('y'), true), Decision::Approve);
        assert_eq!(decision_for(KeyCode::Esc, true), Decision::Decline);
        assert_eq!(decision_for(KeyCode::Char('n'), true), Decision::Decline);
        assert_eq!(decision_for(KeyCode::Char('y'), false), Decision::None);
        assert_eq!(decision_for(KeyCode::Char('q'), false), Decision::Quit);
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p agentbox-cli --bin agentbox tui::tests`
Expected: FAIL with unresolved `Pending`, `confirmation_text`, `decision_for`.

- [ ] **Step 3: Add tokio time and TUI confirmation state**

In `crates/agentbox-cli/Cargo.toml`, change the tokio line to:

```toml
tokio = { version = "1", features = ["rt-multi-thread", "macros", "sync", "time"] }
```

At the top of `crates/agentbox-cli/src/tui.rs`, add imports:

```rust
use std::time::Duration;
use agentbox_core::CoreError;
use agentbox_core::runner::RunOutcome;
use tokio::task::JoinHandle;
```

Add these definitions after `App`:

```rust
struct Pending {
    path: String,
    kind: String,
    policy_change: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Approve,
    Decline,
    Quit,
    None,
}

fn confirmation_text(pending: &Pending) -> String {
    format!(
        "Denied: {} ({})\nApprove policy change: allow_dotenv=true for one Run\nWarning: side effects from the denied Run may repeat.\nPress y to approve, any other key to decline.",
        pending.path, pending.kind
    )
}

fn decision_for(key: KeyCode, has_pending: bool) -> Decision {
    if has_pending {
        if key == KeyCode::Char('y') {
            Decision::Approve
        } else {
            Decision::Decline
        }
    } else if matches!(key, KeyCode::Char('q') | KeyCode::Esc) {
        Decision::Quit
    } else {
        Decision::None
    }
}

fn kill_current_run() -> Result<(), String> {
    let me = std::process::id();
    for pid in agentbox_core::limits::descendant_pids(me) {
        if pid == me {
            continue;
        }
        // SAFETY: pid came from /proc and is a descendant of this process;
        // kill only sends a signal and never dereferences memory.
        if unsafe { libc::kill(pid as i32, libc::SIGKILL) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("cannot kill denied Run process {pid}: {err}"));
            }
        }
    }
    Ok(())
}
```

Add `pending: Option<Pending>` to `App`. In `draw`, after the four panels, render a modal when `app.pending.is_some()`:

```rust
    if let Some(pending) = &app.pending {
        let area = frame.area();
        frame.render_widget(
            ratatui::widgets::Clear,
            ratatui::layout::Rect {
                x: area.x + 2,
                y: area.y + 2,
                width: area.width.saturating_sub(4),
                height: area.height.saturating_sub(4),
            },
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Allow once?")
            .border_style(ratatui::style::Style::default().fg(ratatui::style::Color::Yellow));
        frame.render_widget(
            Paragraph::new(confirmation_text(pending)).block(block).wrap(
                ratatui::widgets::Wrap { trim: true },
            ),
            ratatui::layout::Rect {
                x: area.x + 2,
                y: area.y + 2,
                width: area.width.saturating_sub(4),
                height: area.height.saturating_sub(4),
            },
        );
    }
```

- [ ] **Step 4: Replace the TUI loop**

In `pub async fn run`, before `setup::prepare`, clone the inputs:

```rust
    let restart_flags = flags.clone();
    let restart_command = command.clone();
```

Replace `let (tx, mut rx) = ...` through the end of the function with:

```rust
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    type RunTask = JoinHandle<Result<RunOutcome, CoreError>>;
    let mut outcome: Option<RunTask> = Some(tokio::spawn(async move {
        agentbox_core::run(&prepared.policy, &prepared.command, tx, &prepared.plan).await
    }));
    let mut final_code: Option<i32> = None;

    loop {
        if let Err(err) = terminal.draw(|frame| draw(frame, &app)) {
            eprintln!("agentbox: cannot draw TUI: {err}");
            return 125;
        }

        if poll(Duration::from_millis(0)).unwrap_or(false) {
            if let Ok(TermEvent::Key(key)) = read() {
                if key.kind == KeyEventKind::Press {
                    match decision_for(key.code, app.pending.is_some()) {
                        Decision::Quit => break,
                        Decision::None => {}
                        Decision::Decline => {
                            app.pending = None;
                            app.runs.push("allow once declined".to_string());
                        }
                        Decision::Approve => {
                            app.pending = None;
                            let mut approved = restart_flags.clone();
                            approved.allow_dotenv = true;
                            let (next_tx, mut next_rx) = mpsc::unbounded_channel::<Event>();
                            match setup::prepare(
                                approved,
                                restart_command.clone(),
                                Some(next_tx.clone()),
                            ) {
                                Ok(next) => {
                                    app.runs.push(
                                        "restarted: allow_dotenv=true for one Run".to_string(),
                                    );
                                    outcome = Some(tokio::spawn(async move {
                                        agentbox_core::run(
                                            &next.policy,
                                            &next.command,
                                            next_tx,
                                            &next.plan,
                                        )
                                        .await
                                    }));
                                    rx = next_rx;
                                }
                                Err(err) => {
                                    eprintln!("agentbox: cannot restart Run: {err}");
                                    return 125;
                                }
                            }
                        }
                    }
                }
            }
        }

        tokio::select! {
            maybe = rx.recv() => match maybe {
                Some(Event::Started { command }) => {
                    let name = command.first().cloned().unwrap_or_default();
                    app.runs.push(format!("started: {name}"));
                }
                Some(Event::Stdout { text }) | Some(Event::Stderr { text }) => {
                    app.output.push_str(&strip_escapes(&text));
                }
                Some(Event::LimitHit { kind }) => {
                    app.live.push(kind.clone());
                    app.violations.push(kind.clone());
                    if let Err(err) = violations::append(&kind, &project) {
                        eprintln!("agentbox: {err}");
                    }
                }
                Some(Event::Denied { path, kind, policy_change }) => {
                    if let Err(err) = kill_current_run() {
                        eprintln!("agentbox: {err}");
                        return 125;
                    }
                    if let Some(task) = outcome.take() {
                        match task.await {
                            Ok(Ok(result)) => final_code = Some(setup::exit_code(&result)),
                            Ok(Err(err)) => return crate::fail(&err.to_string()),
                            Err(err) => return crate::fail(&format!("run task failed: {err}")),
                        }
                    }
                    app.pending = Some(Pending { path, kind, policy_change });
                }
                Some(Event::Exited { code, timed_out }) => {
                    app.runs.push(format!("exited: {code:?} timed_out={timed_out}"));
                }
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    if let Some(task) = outcome.take() {
        match task.await {
            Ok(Ok(result)) => setup::exit_code(&result),
            Ok(Err(err)) => crate::fail(&err.to_string()),
            Err(err) => crate::fail(&format!("run task failed: {err}")),
        }
    } else {
        final_code.unwrap_or(0)
    }
```

- [ ] **Step 5: Add the in-place-loosening test**

Create `crates/agentbox-cli/tests/allow_once.rs`:

```rust
//! A running Run keeps its Policy even if the config file changes later.

mod common;

use std::io::Write;

use common::{poll_until, stderr, Fixture};

#[test]
fn changing_the_config_during_a_run_does_not_loosen_that_run() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env.secret"), "SHOULD-NOT-LEAK").expect("create fake secret");

    let marker = fixture.path("started");
    let result = fixture.path("result");
    let script = format!(
        "while [ ! -f {} ]; do sleep 0.05; done; cat .env.secret > {} 2>/dev/null || true; echo done > {}",
        marker.display(),
        result.display(),
        fixture.path("finished").display()
    );

    let mut command = fixture.agentbox();
    let child = command
        .arg("run")
        .arg("--project")
        .arg(&fixture.project)
        .args(["--timeout", "5"])
        .args(["--", "sh", "-c", &script])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start agentbox");

    assert!(poll_until(|| marker.exists()), "the child never started");
    let config = fixture.home.join(".config").join("agentbox").join("config.toml");
    std::fs::create_dir_all(config.parent().expect("config parent")).expect("create config dir");
    let mut file = std::fs::File::create(&config).expect("create config");
    file.write_all(b"allow_dotenv = true\n").expect("write config");

    assert!(poll_until(|| fixture.path("finished").exists()), "the child never finished");
    let output = child.wait_with_output().expect("wait for agentbox");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let contents = std::fs::read_to_string(&result).unwrap_or_default();
    assert!(!contents.contains("SHOULD-NOT-LEAK"), "a running Policy was loosened: {contents}");
}
```

- [ ] **Step 6: Run tests and commit**

Run: `cargo test -p agentbox-cli --bin agentbox tui::tests`
Expected: PASS.
Run: `cargo test -p agentbox-cli --test allow_once`
Expected: PASS.
Run: `./scripts/check.sh`
Expected: PASS.

```bash
git add crates/agentbox-cli/Cargo.toml crates/agentbox-cli/src/tui.rs crates/agentbox-cli/tests/allow_once.rs
git commit -m "feat(cli): confirm allow-once before restarting" -m "Refs: #12"
```

### Task 5: Document the approval boundary

**Files:**
- Modify: `README.md` (TUI section and violation log section)
- Modify: `docs/adr/0009-violation-log-scope.md`
- Modify: `docs/adr/0008-allow-once-restarts-explicitly.md`
- Modify: `ROADMAP.md`
- Modify: `GLOSSARY.md`

**Interfaces:**
- Consumes: the shipped TUI approval flow.
- Produces: documentation of what is observable and what is not.

- [ ] **Step 1: Update the docs**

In `README.md`, add after the TUI usage paragraph:

```markdown
When the TUI reports a hidden `.env*` denial, it stops the denied Run and asks
for confirmation. The prompt names the one-Run Policy change
(`allow_dotenv=true`) and warns that side effects from the denied Run may
repeat. Only `y` starts a fresh Run with that opt-out; the config file is never
changed and the next Run is strict again. Kernel-level EACCES denials from
bubblewrap or Landlock remain invisible.
```

In `docs/adr/0009-violation-log-scope.md`, append:

```markdown
Filtered-view denials for `.env*` paths are observable and can be approved for
one Run; bubblewrap and Landlock EACCES denials remain silent.
```

In `docs/adr/0008-allow-once-restarts-explicitly.md`, append:

```markdown
The v1 implementation reports only filtered-view `.env*` denials and applies
the approval as a one-Run CLI-style override; it never writes the config file.
```

In `ROADMAP.md`, change the allow-once table row so it reads:
`| Allow-once with confirmed restart (done) | TUI approval names the one-Run Policy change and warns about repeated side effects; Landlock cannot be loosened after start | S |`

In `GLOSSARY.md`, insert after "Budget guard":

```markdown
**Allow once**:
A confirmed, one-Run Policy opt-out after an observable denial.
_Avoid_: permanent exception, silent retry
```

- [ ] **Step 2: Verify and commit**

Run: `./scripts/check.sh`
Expected: PASS.
Run: `git diff -- README.md docs/adr/0008-allow-once-restarts-explicitly.md docs/adr/0009-violation-log-scope.md ROADMAP.md GLOSSARY.md`
Expected: documentation only.

```bash
git add README.md docs/adr/0008-allow-once-restarts-explicitly.md docs/adr/0009-violation-log-scope.md ROADMAP.md GLOSSARY.md
git commit -m "docs: describe confirmed allow-once restarts" -m "Refs: #12"
```
