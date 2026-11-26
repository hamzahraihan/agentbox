# TUI dashboard and Violation log Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `agentbox log --tail` and `agentbox tui` so a developer can inspect recorded limit hits and watch a Run live without changing the core event schema.

**Architecture:** `agentbox-cli` becomes a CLI-only observer. A shared setup helper lifts the existing policy/backend/FUSE wiring out of `run` so `run` and `tui` use one security path. Limit hits are appended as JSONL outside the project; the TUI renders the same in-process `Event` channel with escapes stripped only for display. `agentbox-core` is unchanged.

**Tech Stack:** Rust 2021, tokio, clap 4, serde_json, fuser, ratatui, crossterm.

## Global Constraints

- `agentbox-core` is untouched: no new `Event` variants or fields, no JSON schema change (ADR 0010).
- Violation source is emitted `LimitHit` events only; silent EACCES denials are not reported (ADR 0009).
- Log path is `~/.config/agentbox/violations.jsonl`; `--tail` shows the last 20 records.
- Records contain `ts`, `project`, `kind`; command arguments are never recorded.
- New dependencies are `ratatui` and `crossterm`, in `agentbox-cli` only. `serde_json` is already present.
- `tui` refuses a non-TTY stdout with exit 125; terminal state is restored on every exit path.
- Raw stdout and `--json` output stay byte-exact; escape stripping is TUI-only.
- No test-only flags or interfaces; tests drive the real binary.
- Run `./scripts/check.sh` before each commit; one concern per commit.

---

### Task 1: Violation records and the `log` subcommand

**Files:**
- Create: `crates/agentbox-cli/src/violations.rs`
- Modify: `crates/agentbox-cli/src/main.rs:1`, `crates/agentbox-cli/src/main.rs:25-70`, `crates/agentbox-cli/src/main.rs:97-142`, `crates/agentbox-cli/src/main.rs:257-260`
- Test: `crates/agentbox-cli/tests/log.rs`

**Interfaces:**
- Consumes: `serde_json` (already a dependency), `HOME` pinned to a throwaway fixture home.
- Produces: `violations::append(kind: &str, project: &Path) -> Result<(), String>`, `violations::read_tail(limit: Option<usize>) -> Result<Vec<serde_json::Value>, String>`, and `log(project: Option<PathBuf>, tail: bool) -> i32` in `main.rs`.

- [ ] **Step 1: Write the failing test**

Create `crates/agentbox-cli/tests/log.rs`:

```rust
//! The violation log records only observable limit hits.

mod common;

use common::{stderr, stdout, Fixture, LIMIT_EXIT};

#[test]
fn log_tail_shows_a_limit_hit_record() {
    let fixture = Fixture::new();
    let run = fixture.run(
        &["--cpu-limit", "1"],
        &["sh", "-c", "while :; do :; done"],
    );
    assert_eq!(run.status.code(), Some(LIMIT_EXIT), "{}", stderr(&run));

    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .arg("--tail")
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("CPU limit"), "{text}");
    assert!(
        text.contains(&fixture.project.to_string_lossy().into_owned()),
        "{text}"
    );
}

#[test]
fn a_clean_run_adds_no_violation_record() {
    let fixture = Fixture::new();
    let run = fixture.run(&[], &["true"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .arg("--tail")
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p agentbox-cli --test log`
Expected: FAIL — clap reports `unrecognized subcommand 'log'`.

- [ ] **Step 3: Create the violations module**

Create `crates/agentbox-cli/src/violations.rs`:

```rust
//! Observable violation records, stored outside the project.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

fn log_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "HOME is not set; cannot locate the violation log".to_string())?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("agentbox")
        .join("violations.jsonl"))
}

/// Append one limit-hit record. Command arguments are deliberately absent.
pub fn append(kind: &str, project: &Path) -> Result<(), String> {
    let path = log_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create violation log directory: {err}"))?;
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| format!("system clock is before the epoch: {err}"))?
        .as_secs();
    let line = serde_json::json!({
        "ts": ts,
        "project": project.display().to_string(),
        "kind": kind,
    })
    .to_string();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|err| format!("cannot open violation log: {err}"))?;
    writeln!(file, "{line}").map_err(|err| format!("cannot append violation: {err}"))
}

/// Read records, optionally keeping only the last `limit`.
pub fn read_tail(limit: Option<usize>) -> Result<Vec<serde_json::Value>, String> {
    let path = log_path()?;
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read violation log: {err}")),
    };
    let mut records = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        records.push(
            serde_json::from_str(line)
                .map_err(|err| format!("invalid violation log entry: {err}"))?,
        );
    }
    if let Some(limit) = limit {
        if records.len() > limit {
            records.drain(..records.len() - limit);
        }
    }
    Ok(records)
}
```

- [ ] **Step 4: Wire the subcommand into `main.rs`**

At line 1 add `mod violations;` after `mod fuse_view;`.

In `enum Command` (lines 25-70), add before `Doctor`:

```rust
    Log {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        tail: bool,
    },
```

In the `match cli.command` block (lines 97-142), add before `Command::Doctor => doctor()`:

```rust
        Command::Log { project, tail } => log(project, tail),
```

Append this function before `fn doctor()` at line 403:

```rust
fn log(project: Option<PathBuf>, tail: bool) -> i32 {
    let project = project.unwrap_or_else(|| PathBuf::from("."));
    let project = match project.canonicalize() {
        Ok(path) => path,
        Err(err) => return fail(&format!("cannot resolve project path: {err}")),
    };
    let records = match violations::read_tail(tail.then_some(20)) {
        Ok(records) => records,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    };
    for value in records {
        if value.get("project").and_then(|field| field.as_str())
            != project.to_str()
        {
            continue;
        }
        match serde_json::to_string(&value) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("agentbox: cannot format violation: {err}");
                return 1;
            }
        }
    }
    0
}
```

In the `Event::LimitHit` arm of the headless consumer (lines 257-260), add the append after the existing `eprintln!`:

```rust
                if let Err(err) = violations::append(&kind, &policy.project) {
                    eprintln!("agentbox: {err}");
                }
```

- [ ] **Step 5: Run the test to verify it passes**

Run: `cargo test -p agentbox-cli --test log`
Expected: both tests PASS.

- [ ] **Step 6: Commit**

```bash
./scripts/check.sh
git add crates/agentbox-cli/src/violations.rs crates/agentbox-cli/src/main.rs crates/agentbox-cli/tests/log.rs
git commit -m "feat(cli): record limit hits and add log --tail"
```

### Task 2: TUI-only escape stripping

**Files:**
- Create: `crates/agentbox-cli/src/display.rs`
- Modify: `crates/agentbox-cli/src/main.rs:1`
- Test: `crates/agentbox-cli/src/display.rs` (private unit tests)

**Interfaces:**
- Consumes: display text from `Event::Stdout` and `Event::Stderr`.
- Produces: `display::strip_escapes(text: &str) -> String`, used by Task 4.

- [ ] **Step 1: Write the failing test**

Create `crates/agentbox-cli/src/display.rs` with the tests first:

```rust
//! Render-only terminal escape stripping. Core text stays byte-exact.

#[cfg(test)]
mod tests {
    use super::strip_escapes;

    #[test]
    fn strips_csi_and_osc_and_keeps_plain_text() {
        assert_eq!(strip_escapes("\u{1b}[31mred\u{1b}[0m"), "red");
        assert_eq!(strip_escapes("\u{1b}]0;title\u{7}hello"), "hello");
        assert_eq!(strip_escapes("plain\n"), "plain\n");
    }

    #[test]
    fn strips_a_lone_escape_sequence() {
        assert_eq!(strip_escapes("a\u{1b}7b"), "ab");
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p agentbox-cli --bin agentbox display::tests`
Expected: FAIL — `strip_escapes` is not defined.

- [ ] **Step 3: Implement the helper**

Append to `crates/agentbox-cli/src/display.rs`:

```rust
/// Remove CSI, OSC and single-character escape sequences from *text*.
pub fn strip_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\u{1b}' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                while let Some(next) = chars.next() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(next) = chars.next() {
                    if next == '\u{7}' {
                        break;
                    }
                    if next == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out
}
```

Add `mod display;` to line 1 of `crates/agentbox-cli/src/main.rs`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `cargo test -p agentbox-cli --bin agentbox display::tests`
Expected: both tests PASS.

- [ ] **Step 5: Commit**

```bash
./scripts/check.sh
git add crates/agentbox-cli/src/display.rs crates/agentbox-cli/src/main.rs
git commit -m "feat(cli): add render-only escape stripping helper"
```

### Task 3: Share run setup between `run` and `tui`

**Files:**
- Create: `crates/agentbox-cli/src/setup.rs`
- Modify: `crates/agentbox-cli/src/main.rs:1-5`, `crates/agentbox-cli/src/main.rs:15-23`, `crates/agentbox-cli/src/main.rs:25-92`, `crates/agentbox-cli/src/main.rs:94-289`, `crates/agentbox-cli/src/main.rs:291-394`
- Test: existing `crates/agentbox-cli/tests/` suite is the regression gate

**Interfaces:**
- Consumes: current `run` setup code in `main.rs:146-224`, watchdog code in `main.rs:291-394`.
- Produces: `setup::RunFlags` (clap `Args`), `setup::prepare(flags: RunFlags, command: Vec<String>) -> Result<PreparedRun, String>`, `setup::exit_code(&RunOutcome) -> i32`, and `setup::watchdog(PathBuf) -> i32`. `PreparedRun` exposes `policy: Policy`, `plan: RunPlan`, `command: Vec<String>` and unmounts the FUSE view on `Drop`.

- [ ] **Step 1: Capture the current green baseline**

Run: `./scripts/check.sh`
Expected: PASS. This is the regression baseline for the refactor.

- [ ] **Step 2: Create `setup.rs`**

Create `crates/agentbox-cli/src/setup.rs` by moving the setup and watchdog code out of `main.rs`. Use this exact structure:

```rust
//! Shared policy, backend and filtered-view setup for Run commands.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use clap::Args;

use agentbox_core::backend::{plan, BackendKind, RunPlan};
use agentbox_core::config::{resolve, CliOverrides};
use agentbox_core::{Policy, RunOutcome};

use crate::fuse_view;

/// Flags shared by `run` and `tui`.
#[derive(Args, Debug)]
pub struct RunFlags {
    #[arg(long)]
    pub project: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[arg(long, value_name = "on|off")]
    pub net: Option<String>,
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,
    #[arg(long)]
    pub backend: Option<String>,
    #[arg(long)]
    pub best_effort: bool,
    #[arg(long, overrides_with = "best_effort")]
    pub no_best_effort: bool,
    #[arg(long)]
    pub allow_dotenv: bool,
    #[arg(long)]
    pub allow_mnt: bool,
    #[arg(long, value_name = "BYTES")]
    pub memory_limit: Option<u64>,
    #[arg(long, value_name = "SECONDS")]
    pub cpu_limit: Option<u64>,
    #[arg(long)]
    pub process_limit: Option<u64>,
    #[arg(long, value_name = "BYTES")]
    pub file_size_limit: Option<u64>,
    #[arg(long, value_name = "BYTES")]
    pub output_size_limit: Option<u64>,
    #[arg(long)]
    pub max_files_changed: Option<u64>,
    #[arg(long)]
    pub max_processes_spawned: Option<u64>,
    #[arg(long)]
    pub json: bool,
}

/// A Run ready to start. Dropping it unmounts the filtered view.
pub struct PreparedRun {
    pub policy: Policy,
    pub plan: RunPlan,
    pub command: Vec<String>,
    view: Option<(fuser::BackgroundSession, PathBuf)>,
}

impl Drop for PreparedRun {
    fn drop(&mut self) {
        if let Some((session, mountpoint)) = self.view.take() {
            if let Err(err) = session.umount_and_join() {
                eprintln!("agentbox: cannot unmount filtered project view: {err}");
            }
            if let Err(err) = std::fs::remove_dir(&mountpoint) {
                eprintln!("agentbox: cannot remove filtered project view: {err}");
            }
        }
    }
}

/// Apply the Policy layers and mount the filtered view if required.
pub fn prepare(flags: RunFlags, command: Vec<String>) -> Result<PreparedRun, String> {
    let project = flags.project.unwrap_or_else(|| PathBuf::from("."));
    let best_effort = if flags.no_best_effort {
        Some(false)
    } else if flags.best_effort {
        Some(true)
    } else {
        None
    };
    let overrides = CliOverrides {
        net: flags.net,
        timeout: flags.timeout,
        backend: flags.backend,
        best_effort,
        allow_dotenv: flags.allow_dotenv.then_some(true),
        allow_mnt: flags.allow_mnt.then_some(true),
        memory_limit: flags.memory_limit,
        cpu_limit: flags.cpu_limit,
        process_limit: flags.process_limit,
        file_size_limit: flags.file_size_limit,
        output_size_limit: flags.output_size_limit,
        max_files_changed: flags.max_files_changed,
        max_processes_spawned: flags.max_processes_spawned,
    };

    let (settings, notices) = resolve(&project, flags.config.as_deref(), &overrides)
        .map_err(|err| err.to_string())?;
    for notice in notices {
        eprintln!("agentbox: {notice}");
    }
    let mut policy = Policy::new(&project, &settings).map_err(|err| err.to_string())?;
    let plan = plan(settings.backend, settings.best_effort).map_err(|err| err.to_string())?;
    for reason in &plan.unenforced {
        eprintln!("agentbox: not enforced: {reason}");
    }
    if !plan.layers.contains(&BackendKind::Bubblewrap) {
        eprintln!("agentbox: not enforced: private /tmp, PID and network namespaces");
    }
    let _ = std::io::stderr().flush();

    let mut view = None;
    if !settings.allow_dotenv {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let mountpoint =
            std::env::temp_dir().join(format!("agentbox-view-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&mountpoint)
            .map_err(|err| format!("cannot create filtered project view: {err}"))?;
        match fuse_view::mount(&policy.project, &mountpoint) {
            Ok(session) => {
                policy.project_view = Some(mountpoint.clone());
                spawn_watchdog(&mountpoint)?;
                view = Some((session, mountpoint));
            }
            Err(err) => {
                let _ = std::fs::remove_dir(&mountpoint);
                return Err(format!("cannot mount filtered project view: {err}"));
            }
        }
    }
    Ok(PreparedRun {
        policy,
        plan,
        command,
        view,
    })
}

/// Map a Run outcome to the CLI exit code.
pub fn exit_code(outcome: &RunOutcome) -> i32 {
    if outcome.limit_hit {
        123
    } else if outcome.timed_out {
        124
    } else {
        outcome.code.unwrap_or(1)
    }
}

fn spawn_watchdog(mountpoint: &Path) -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("__watchdog")
        .arg("--mountpoint")
        .arg(mountpoint)
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: pre_exec runs in the forked child before exec. watchdog_pre_exec
    // uses only async-signal-safe libc calls and performs no allocation or locking.
    unsafe {
        command.pre_exec(watchdog_pre_exec);
    }
    command.spawn()?;
    Ok(())
}

fn watchdog_pre_exec() -> std::io::Result<()> {
    // SAFETY: prctl only sets this child's parent-death signal. SIGTERM is
    // a valid signal number and prctl is async-signal-safe.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: an all-zero bit pattern is a valid empty sigset_t.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid sigset_t and sigemptyset/sigaddset only
    // initialise it. Both are async-signal-safe.
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
    }
    // SAFETY: pthread_sigmask is async-signal-safe and only changes this
    // thread's mask; a null oldset is permitted.
    if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: getppid has no side effects. Reparenting to init means the
    // parent died before prctl took effect, so wake the watchdog now.
    if unsafe { libc::getppid() } == 1 {
        // SAFETY: raise targets this thread, where SIGTERM is blocked, so
        // it stays pending until sigwait dequeues it in watchdog mode.
        unsafe {
            libc::raise(libc::SIGTERM);
        }
    }
    Ok(())
}

/// Internal entry point: wait for the parent-death signal, then unmount.
pub fn watchdog(mountpoint: PathBuf) -> i32 {
    // SAFETY: an all-zero bit pattern is a valid empty sigset_t.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid sigset_t and these calls only initialise it.
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
    }
    // SAFETY: pthread_sigmask only changes this thread's signal mask. SIGTERM
    // must be blocked so that sigwait receives it instead of ending the process.
    unsafe {
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    // SAFETY: sigwait blocks until a signal in `set` is pending and stores it in
    // `signal`; both pointers are valid for the duration of the call.
    let mut signal = 0;
    unsafe {
        libc::sigwait(&set, &mut signal);
    }
    for _ in 0..10 {
        let _ = std::process::Command::new("fusermount3")
            .arg("-u")
            .arg(&mountpoint)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if std::fs::remove_dir(&mountpoint).is_ok() || !mountpoint.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    0
}
```

- [ ] **Step 3: Replace the CLI setup and watchdog code**

In `crates/agentbox-cli/src/main.rs`:

- Replace the import block (lines 3-13) with:

```rust
use std::io::Write;

use clap::{Parser, Subcommand};
use tokio::sync::mpsc;

use agentbox_core::backend::default_backend;
use agentbox_core::landlock::{enforced_abi, landlock_abi};
use agentbox_core::Event;

use crate::setup::RunFlags;
```

- Add `mod setup;` to line 1, remove `use std::os::unix::process::CommandExt;`, replace `use std::path::{Path, PathBuf};` with `use std::path::PathBuf;`, and remove the old `agentbox_core::backend::{default_backend, plan, BackendKind}`, `agentbox_core::config::{resolve, CliOverrides}`, `agentbox_core::{Event, EventEnvelope, Policy}` imports. Keep `serde_json` fully qualified in `run`.

- Replace `enum Command::Run { ... }` fields (lines 26-63) with:

```rust
    Run {
        #[command(flatten)]
        flags: RunFlags,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
```

- Delete the `RunArgs` struct (lines 72-92).

- Replace the `Command::Run { ... }` match arm (lines 98-139) with:

```rust
        Command::Run { flags, command } => run(flags, command).await,
```

- Replace `Command::Watchdog { mountpoint } => watchdog(mountpoint),` with `Command::Watchdog { mountpoint } => setup::watchdog(mountpoint),`.

- Replace `async fn run(args: RunArgs) -> i32 { ... }` (lines 146-289) with:

```rust
async fn run(flags: RunFlags, command: Vec<String>) -> i32 {
    let json = flags.json;
    let prepared = match setup::prepare(flags, command) {
        Ok(prepared) => prepared,
        Err(err) => return fail(&err),
    };
    let project = prepared.policy.project.clone();

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let consumer = tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            match event {
                Event::Started { .. } => {
                    eprintln!("agentbox: run started");
                    let _ = std::io::stderr().flush();
                }
                Event::Stdout { text } => {
                    print!("{text}");
                    let _ = std::io::stdout().flush();
                }
                Event::Stderr { text } => {
                    eprint!("{text}");
                    let _ = std::io::stderr().flush();
                }
                Event::LimitHit { kind } => {
                    eprintln!("agentbox: limit hit: {kind}");
                    if let Err(err) = violations::append(&kind, &project) {
                        eprintln!("agentbox: {err}");
                    }
                    let _ = std::io::stderr().flush();
                }
                Event::Exited { .. } => {}
            }
        }
    });

    let outcome = match agentbox_core::run(
        &prepared.policy,
        &prepared.command,
        tx.clone(),
        &prepared.plan,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("agentbox: {err}");
            let _ = std::io::stderr().flush();
            drop(tx);
            let _ = consumer.await;
            drop(prepared);
            return 125;
        }
    };
    drop(tx);
    let _ = consumer.await;
    drop(prepared);
    setup::exit_code(&outcome)
}
```

- The shared `RunFlags.json` field keeps `--json` working for `run`. Add this branch at the top of the consumer loop, before the `match event`:

```rust
            if json {
                match serde_json::to_string(&agentbox_core::EventEnvelope::new(event)) {
                    Ok(line) => {
                        println!("{line}");
                        let _ = std::io::stdout().flush();
                    }
                    Err(err) => {
                        eprintln!("agentbox: failed to serialize event: {err}");
                        let _ = std::io::stderr().flush();
                    }
                }
                continue;
            }
```

Capture `let json = flags.json;` before moving `flags` into `setup::prepare`.

- Delete `spawn_watchdog`, `watchdog_pre_exec`, `watchdog` and `unmount_view` from `main.rs` (lines 291-394); they now live in `setup.rs`.

- [ ] **Step 4: Run the full suite to verify the refactor**

Run: `./scripts/check.sh`
Expected: PASS, including `tests/json.rs`, `tests/limits.rs`, `tests/cleanup.rs`, `tests/escape_dotenv.rs` and the new `tests/log.rs`.

- [ ] **Step 5: Commit**

```bash
git add crates/agentbox-cli/src/main.rs crates/agentbox-cli/src/setup.rs
git commit -m "refactor(cli): share run setup between commands"
```

### Task 4: The `tui` subcommand

**Files:**
- Modify: `crates/agentbox-cli/Cargo.toml:16-23`
- Modify: `crates/agentbox-cli/src/main.rs:1`, `crates/agentbox-cli/src/main.rs:25-70`, `crates/agentbox-cli/src/main.rs:97-142`
- Create: `crates/agentbox-cli/src/tui.rs`
- Modify: `AGENTS.md:151-159`

**Interfaces:**
- Consumes: `setup::prepare`, `setup::exit_code`, `display::strip_escapes`, `violations::append` and `violations::read_tail`, and the same `mpsc::unbounded_channel::<Event>()` as `run`.
- Produces: `tui::run(flags: RunFlags, command: Vec<String>) -> i32`.

- [ ] **Step 1: Write the failing test**

Add to `crates/agentbox-cli/tests/log.rs`:

```rust
#[test]
fn tui_is_a_cli_subcommand() {
    let fixture = Fixture::new();
    let output = fixture
        .agentbox()
        .arg("tui")
        .arg("--help")
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("--project"), "{text}");
    assert!(text.contains("--cpu-limit"), "{text}");
}
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cargo test -p agentbox-cli --test log tui_is_a_cli_subcommand`
Expected: FAIL — clap reports `unrecognized subcommand 'tui'`.

- [ ] **Step 3: Add the dependencies**

In `crates/agentbox-cli/Cargo.toml`, under `[dependencies]`, add:

```toml
crossterm = "0.28"
ratatui = "0.29"
```

Commit message must name the reason: the TUI renders the event stream in a terminal.

- [ ] **Step 4: Create `tui.rs`**

Create `crates/agentbox-cli/src/tui.rs`:

```rust
//! Live TUI view of a Run, driven by the same Event channel as `run`.

use std::io::{self, IsTerminal, Write};

use crossterm::event::{poll, read, Event as TermEvent, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use ratatui::Terminal;
use tokio::sync::mpsc;

use agentbox_core::Event;

use crate::display::strip_escapes;
use crate::setup::{self, RunFlags};
use crate::violations;

#[derive(Default)]
struct App {
    runs: Vec<String>,
    violations: Vec<String>,
    live: Vec<String>,
    output: String,
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = io::stdout().flush();
    }
}

fn draw(frame: &mut ratatui::Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(frame.size());
    let upper = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[0]);
    let lower = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    let run_items = app.runs.iter().map(|line| ListItem::new(line.as_str()));
    frame.render_widget(
        List::new(run_items).block(Block::default().borders(Borders::ALL).title("Runs")),
        upper[0],
    );
    let violation_items = app
        .violations
        .iter()
        .map(|line| ListItem::new(line.as_str()));
    frame.render_widget(
        List::new(violation_items)
            .block(Block::default().borders(Borders::ALL).title("Violations")),
        upper[1],
    );
    let live_items = app.live.iter().map(|line| ListItem::new(line.as_str()));
    frame.render_widget(
        List::new(live_items)
            .block(Block::default().borders(Borders::ALL).title("Limit hits")),
        lower[0],
    );
    frame.render_widget(
        Paragraph::new(app.output.clone())
            .block(Block::default().borders(Borders::ALL).title("Output")),
        lower[1],
    );
}

/// Start a Run and render its Event stream. `q` or `Esc` quits the view early.
pub async fn run(flags: RunFlags, command: Vec<String>) -> i32 {
    if !io::stdout().is_terminal() {
        return crate::fail("tui requires a terminal on stdout");
    }

    let prepared = match setup::prepare(flags, command) {
        Ok(prepared) => prepared,
        Err(err) => return crate::fail(&err),
    };
    let project = prepared.policy.project.clone();

    if let Err(err) = enable_raw_mode() {
        return crate::fail(&format!("cannot enable raw mode: {err}"));
    }
    let _guard = TerminalGuard;
    if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
        return crate::fail(&format!("cannot enter alternate screen: {err}"));
    }
    let mut terminal = match Terminal::new(CrosstermBackend::new(io::stdout())) {
        Ok(terminal) => terminal,
        Err(err) => return crate::fail(&format!("cannot create terminal: {err}")),
    };

    let mut app = App::default();
    for record in violations::read_tail(Some(20)).unwrap_or_default() {
        let kind = record
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        app.violations.push(kind);
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let outcome = tokio::spawn(async move {
        agentbox_core::run(&prepared.policy, &prepared.command, tx, &prepared.plan).await
    });

    loop {
        if let Err(err) = terminal.draw(|frame| draw(frame, &app)) {
            eprintln!("agentbox: cannot draw TUI: {err}");
            return 125;
        }
        if poll(std::time::Duration::from_millis(100)).unwrap_or(false) {
            if let Ok(TermEvent::Key(key)) = read() {
                if key.kind == KeyEventKind::Press
                    && matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                {
                    break;
                }
            }
        }
        match rx.recv().await {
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
            Some(Event::Exited { code, timed_out }) => {
                app.runs.push(format!("exited: {code:?} timed_out={timed_out}"));
            }
            None => break,
        }
    }

    match outcome.await {
        Ok(Ok(result)) => setup::exit_code(&result),
        Ok(Err(err)) => crate::fail(&err.to_string()),
        Err(err) => crate::fail(&format!("run task failed: {err}")),
    }
}
```

- [ ] **Step 5: Wire the subcommand**

In `crates/agentbox-cli/src/main.rs`:

- Add `mod tui;` to line 1.
- Add before `Doctor` in `enum Command`:

```rust
    Tui {
        #[command(flatten)]
        flags: RunFlags,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
```

- Add before `Command::Doctor => doctor()`:

```rust
        Command::Tui { flags, command } => tui::run(flags, command).await,
```

- Make `fail` visible to the TUI module: change `fn fail(message: &str) -> i32 {` to `pub(crate) fn fail(message: &str) -> i32 {`.
- The shared `RunFlags` gives `tui` the same `--json` flag; the TUI ignores it, and `--json` output remains the headless CLI's byte-exact path.

In `AGENTS.md:151-159`, change the TUI contract line to:

```
agentbox tui --project <dir> [flags] -- <command...>
```

- [ ] **Step 6: Run the targeted test and full check**

Run: `cargo test -p agentbox-cli --test log tui_is_a_cli_subcommand`
Expected: PASS.
Run: `./scripts/check.sh`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
./scripts/check.sh
git add crates/agentbox-cli/Cargo.toml crates/agentbox-cli/src/main.rs crates/agentbox-cli/src/tui.rs AGENTS.md
git commit -m "feat(cli): add live TUI over the run event stream"
```

### Task 5: Document the violation log and its limits

**Files:**
- Modify: `README.md` (usage table, JSON events section, new violation log section)
- Modify: `ROADMAP.md:94-106`

**Interfaces:**
- Consumes: the `log` and `tui` behavior shipped in Tasks 1 and 4.
- Produces: documentation that states exactly what the log does and does not see.

- [ ] **Step 1: Add usage rows**

In the README `run` flags table add TUI and log entries after the `doctor` usage block:

```markdown
`agentbox tui --project <dir> [flags] -- <command...>` starts a Run and shows
live Runs, Violations and Limit hits. `q` or `Esc` quits the view.

`agentbox log --project <dir> [--tail]` prints recorded violations for that
project; `--tail` shows only the last 20.
```

- [ ] **Step 2: Document the visibility gap**

Add a README section after "JSON events":

```markdown
## Violation log

Limit hits are appended as JSONL to `~/.config/agentbox/violations.jsonl`,
outside the project so a Run cannot rewrite its own history. Each record has
`ts` (unix seconds), `project` and `kind`; command arguments are never stored.

The log covers observable limit hits only. Bubblewrap and Landlock deny some
accesses with silent EACCES and emit no event, so the log is not a complete
feed of denied accesses; tracing those would require machinery outside the v1
design ([ADR 0009](docs/adr/0009-violation-log-scope.md)).
```

- [ ] **Step 3: Mark the roadmap item done**

In `ROADMAP.md`, change the `Violation log + TUI approvals` table row to note that the dashboard and log are done and that allow-once approvals remain a separate item (issue #12).

- [ ] **Step 4: Verify and commit**

Run: `./scripts/check.sh`
Expected: PASS.
Run: `git diff -- README.md ROADMAP.md` and confirm only documentation changed.

```bash
git add README.md ROADMAP.md
git commit -m "docs: document the TUI and observable violation log"
```
