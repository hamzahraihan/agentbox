//! Spawning and supervising a command inside bubblewrap.
//!
//! The runner owns the child process lifecycle: it spawns bwrap, pumps stdout
//! and stderr into [`Event`]s, enforces the policy timeout, and reports the
//! exit status. Every observation reaches the caller through the event
//! channel; nothing is printed here.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinHandle;

use crate::backend::default_backend;
use crate::error::CoreError;
use crate::events::Event;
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

/// Run *command* inside bubblewrap under *policy*, reporting to *events*.
///
/// Returns [`CoreError::BackendUnavailable`] when bwrap is missing,
/// [`CoreError::SpawnFailed`] when bwrap cannot be started, and
/// [`CoreError::Io`] when waiting on the child fails.
pub async fn run(
    policy: &Policy,
    command: &[String],
    events: UnboundedSender<Event>,
) -> Result<RunOutcome, CoreError> {
    let backend = default_backend();
    if !backend.available() {
        return Err(CoreError::BackendUnavailable(format!(
            "{} not found",
            backend.name()
        )));
    }

    let argv = backend.argv(policy, command)?;
    let mut child = Command::new("bwrap")
        .args(&argv)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(CoreError::SpawnFailed)?;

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
