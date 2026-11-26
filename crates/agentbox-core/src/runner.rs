//! Spawning and supervising a command under a layered isolation plan.
//!
//! The runner owns the child process lifecycle: it spawns the outermost layer
//! of the [`RunPlan`], pumps stdout and stderr into [`Event`]s, enforces the
//! policy timeout, and reports the exit status. Every observation reaches the
//! caller through the event channel; nothing is printed here.
//!
//! When the plan includes [`BackendKind::Bubblewrap`], the child is `bwrap`
//! and the Landlock helper (if present) is appended to its argv so it runs
//! after bwrap's mounts complete. When the plan is Landlock only, the child
//! is the `agentbox-landlock` helper itself, spawned with a cleared
//! environment.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use crate::backend::{bubblewrap_argv, landlock_argv, BackendKind, RunPlan};
use crate::error::CoreError;
use crate::events::Event;
use crate::landlock;
use crate::policy::Policy;

/// How long to wait for output readers to drain after the child exits.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of a sandboxed run.
#[derive(Debug, Clone, Copy)]
pub struct RunOutcome {
    /// Exit code of the sandboxed process, if it terminated normally.
    pub code: Option<i32>,
    /// Whether the run was killed because the policy timeout elapsed.
    pub timed_out: bool,
}

/// Run *command* under *policy*, applying the layered plan in *plan*, and
/// reporting to *events*.
///
/// Returns [`CoreError::BackendUnavailable`] when no layer in the plan is
/// available or a required helper is missing, [`CoreError::SpawnFailed`] when
/// the outer process cannot be started, and [`CoreError::Io`] when waiting on
/// the child fails. Any layer recorded in `plan.unenforced` is logged as a
/// warning before the child starts.
pub async fn run(
    policy: &Policy,
    command: &[String],
    events: UnboundedSender<Event>,
    plan: &RunPlan,
) -> Result<RunOutcome, CoreError> {
    for detail in &plan.unenforced {
        tracing::warn!(detail = %detail, "running with reduced isolation");
    }

    let mut child = spawn_layered(policy, command, plan)?;

    emit(
        &events,
        Event::Started {
            command: command.to_vec(),
        },
    );

    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(tokio::spawn(pump(stdout, events.clone(), |text| {
            Event::Stdout { text }
        })));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(tokio::spawn(pump(stderr, events.clone(), |text| {
            Event::Stderr { text }
        })));
    }

    // `None` means the child outlived the policy timeout and was killed below.
    let waited: Result<Option<std::process::ExitStatus>, CoreError> = match policy.timeout {
        Some(limit) => match tokio::time::timeout(limit, child.wait()).await {
            Ok(status) => status.map(Some).map_err(CoreError::Io),
            Err(_elapsed) => Ok(None),
        },
        None => child.wait().await.map(Some).map_err(CoreError::Io),
    };

    if matches!(waited, Ok(None)) {
        kill_and_reap(&mut child).await;
    }

    // Drain before returning so no buffered output is dropped or leaked.
    drain(readers).await;

    match waited? {
        Some(status) => Ok(finish(status, &events)),
        None => Ok(report_timeout(&events)),
    }
}

/// Spawn the outermost layer of *plan* and wire its stdout/stderr to pipes.
///
/// Layers are applied outermost first: bubblewrap runs as the child and the
/// Landlock helper (if any) is nested inside its argv; a Landlock-only plan
/// spawns the helper directly with a cleared environment plus the allowlist.
fn spawn_layered(policy: &Policy, command: &[String], plan: &RunPlan) -> Result<Child, CoreError> {
    if plan.layers.is_empty() {
        return Err(CoreError::BackendUnavailable(
            "no isolation layer available".to_string(),
        ));
    }

    let has_bwrap = plan.layers.contains(&BackendKind::Bubblewrap);
    let has_landlock = plan.layers.contains(&BackendKind::Landlock);

    let mut cmd: Command;
    if has_bwrap {
        let helper = if has_landlock {
            Some(landlock::helper_path()?)
        } else {
            None
        };
        let args = bubblewrap_argv(policy, command, helper.as_deref())?;
        cmd = Command::new("bwrap");
        cmd.args(args);
    } else {
        let helper = landlock::helper_path()?;
        let args = landlock_argv(policy, command, !has_bwrap)?;
        cmd = Command::new(&helper);
        cmd.args(args);
        cmd.env_clear();
        for (key, value) in crate::backend::child_env(policy) {
            cmd.env(key, value);
        }
        cmd.current_dir(&policy.project);
    }

    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    cmd.spawn().map_err(CoreError::SpawnFailed)
}

/// Report a normal exit and build the matching outcome.
fn finish(status: std::process::ExitStatus, events: &UnboundedSender<Event>) -> RunOutcome {
    let code = status.code();
    emit(
        events,
        Event::Exited {
            code,
            timed_out: false,
        },
    );
    RunOutcome {
        code,
        timed_out: false,
    }
}

/// Kill a child that outlived the timeout, then reap it.
async fn kill_and_reap(child: &mut Child) {
    if let Err(err) = child.kill().await {
        tracing::debug!(error = %err, "failed to kill timed out process");
    }
    if let Err(err) = child.wait().await {
        tracing::debug!(error = %err, "failed to reap timed out process");
    }
}

/// Report a timeout hit and build the matching outcome.
fn report_timeout(events: &UnboundedSender<Event>) -> RunOutcome {
    emit(
        events,
        Event::LimitHit {
            kind: "timeout".to_string(),
        },
    );
    emit(
        events,
        Event::Exited {
            code: None,
            timed_out: true,
        },
    );

    RunOutcome {
        code: None,
        timed_out: true,
    }
}

/// Read a child pipe line by line and emit each line with a trailing newline.
async fn pump<R>(reader: R, events: UnboundedSender<Event>, wrap: fn(String) -> Event)
where
    R: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();

    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                let mut text = String::from_utf8_lossy(&buf).into_owned();
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                if events.send(wrap(text)).is_err() {
                    break;
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "failed reading sandbox output");
                break;
            }
        }
    }
}

/// Join reader tasks, aborting any that refuse to finish.
async fn drain(readers: Vec<JoinHandle<()>>) {
    for mut handle in readers {
        if tokio::time::timeout(DRAIN_TIMEOUT, &mut handle)
            .await
            .is_err()
        {
            tracing::debug!("reader task did not finish; aborting");
            handle.abort();
            if let Err(err) = handle.await {
                tracing::debug!(error = %err, "aborted reader task panicked");
            }
        }
    }
}

/// Send an event, ignoring a receiver that has already gone away.
fn emit(events: &UnboundedSender<Event>, event: Event) {
    if events.send(event).is_err() {
        tracing::debug!("event receiver closed; dropping event");
    }
}
