//! Spawning and supervising a command under a layered isolation plan.
//!
//! The runner owns the child process lifecycle: it spawns the outermost layer
//! of the [`RunPlan`], pumps stdout and stderr into [`Event`]s, enforces the
//! wall-clock timeout and output/budget limits, and reports the exit status.
//! Every observation reaches the caller through the event channel; nothing is
//! printed here.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc::UnboundedSender, Notify};
use tokio::task::JoinHandle;

use crate::backend::{bubblewrap_argv, landlock_argv, BackendKind, RunPlan};
use crate::cgroup::{self, Cgroup};
use crate::error::CoreError;
use crate::events::Event;
use crate::landlock;
use crate::limits::{self, FileSnapshot, Rlimits};
use crate::policy::{proxy_socket, NetworkMode, Policy, FORWARDER_PORT};
use crate::snapshot::{self, SnapshotRequest};

/// How long to wait for output readers to drain after the child exits.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// How often budget guards sample the project tree and the process tree.
const BUDGET_POLL: Duration = Duration::from_millis(200);

/// Result of a sandboxed run.
#[derive(Debug, Clone, Copy)]
pub struct RunOutcome {
    /// Exit code of the sandboxed process, if it terminated normally.
    pub code: Option<i32>,
    /// Whether the run was killed because the wall-clock timeout elapsed.
    pub timed_out: bool,
    /// Whether the run was killed because a resource limit or budget was hit.
    pub limit_hit: bool,
    /// Whether the run was terminated because a honeypot canary was read
    /// and the operator asked for stop semantics (ADR 0027).
    pub canary_stop: bool,
}

/// Shared state used by output accounting and budget guards.
struct MonitorState {
    output_bytes: AtomicU64,
    output_limit: Option<u64>,
    limit_kind: Mutex<Option<String>>,
    notify: Notify,
}

impl MonitorState {
    fn new(policy: &Policy) -> Self {
        Self {
            output_bytes: AtomicU64::new(0),
            output_limit: policy.output_size_limit,
            limit_kind: Mutex::new(None),
            notify: Notify::new(),
        }
    }

    fn note_output(&self, bytes: usize) {
        let Some(limit) = self.output_limit else {
            return;
        };
        let total = self
            .output_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed)
            .saturating_add(bytes as u64);
        if total > limit {
            self.trigger("output size limit");
        }
    }

    fn trigger(&self, kind: &str) {
        let mut guard = self
            .limit_kind
            .lock()
            .expect("limit-kind mutex poisoned by panic");
        if guard.is_none() {
            *guard = Some(kind.to_string());
            self.notify.notify_one();
        }
    }

    fn take(&self) -> Option<String> {
        self.limit_kind
            .lock()
            .expect("limit-kind mutex poisoned by panic")
            .take()
    }
}

/// External stop signal for a Run, owned by the frontend.
///
/// The frontend that consumes events calls [`RunControl::stop`] when it
/// wants the Run terminated (a canary read under stop semantics, ADR 0027);
/// the runner's killer task kills the child PID, exactly as it does for a
/// resource limit. Core never decides on its own: with no caller signalling,
/// a Run behaves exactly as before.
#[derive(Clone, Default)]
pub struct RunControl {
    stop_requested: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl RunControl {
    /// Create a fresh control handle with no stop requested.
    pub fn new() -> Self {
        Self::default()
    }

    /// Request that the Run be terminated. Idempotent; later calls are no-ops.
    pub fn stop(&self) {
        if !self.stop_requested.swap(true, Ordering::SeqCst) {
            // `notify_one` stores a permit when nobody is waiting yet, so a
            // stop that lands before the killer task starts still wakes it.
            self.notify.notify_one();
        }
    }

    fn is_stopped(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    async fn stopped(&self) {
        self.notify.notified().await;
    }
}

/// Run *command* under *policy*, applying the layered plan in *plan*, and
/// reporting to *events*. When *snapshot* is present, capture it before any
/// child is spawned; a snapshot failure aborts the Run.
pub async fn run(
    policy: &Policy,
    command: &[String],
    events: UnboundedSender<Event>,
    control: &RunControl,
    plan: &RunPlan,
    snapshot: Option<&SnapshotRequest>,
) -> Result<RunOutcome, CoreError> {
    for detail in &plan.unenforced {
        tracing::warn!(detail = %detail, "running with reduced isolation");
    }

    if let Some(request) = snapshot {
        snapshot::take(request)?;
    }

    // Proxy modes need the host-side proxy listening before the child starts.
    // The guard aborts the accept task and unlinks the socket on every exit path.
    let _proxy_guard = if matches!(policy.network, NetworkMode::Install | NetworkMode::Proxy) {
        Some(crate::registry_proxy::start(policy)?)
    } else {
        None
    };

    let (mut child, cgroup) = spawn_layered(policy, command, plan)?;
    let child_pid = child.id();

    emit(
        &events,
        Event::Started {
            command: command.to_vec(),
        },
    );

    let state = Arc::new(MonitorState::new(policy));
    let mut readers = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        readers.push(tokio::spawn(pump(
            stdout,
            events.clone(),
            |text| Event::Stdout { text },
            state.clone(),
        )));
    }
    if let Some(stderr) = child.stderr.take() {
        readers.push(tokio::spawn(pump(
            stderr,
            events.clone(),
            |text| Event::Stderr { text },
            state.clone(),
        )));
    }

    let killer = spawn_killer(child_pid, state.clone(), control.clone());
    let budget = spawn_budget(
        &state,
        policy,
        child_pid,
        cgroup.as_ref().map(|cgroup| cgroup.path().to_path_buf()),
    );

    let waited: Result<Option<std::process::ExitStatus>, CoreError> = match policy.timeout {
        Some(limit) => match tokio::time::timeout(limit, child.wait()).await {
            Ok(status) => status.map(Some).map_err(CoreError::Io),
            Err(_elapsed) => Ok(None),
        },
        None => child.wait().await.map(Some).map_err(CoreError::Io),
    };

    killer.abort();
    if let Some(task) = budget {
        task.abort();
    }

    if matches!(waited, Ok(None)) {
        kill_and_reap(&mut child).await;
    }

    drain(readers).await;

    let waited = waited?;
    // A frontend-requested stop (ADR 0027) is attributed first: the signal
    // was raised by an event the consumer already recorded, so reporting it
    // as a limit would double-report one fact under the wrong kind.
    if control.is_stopped() {
        return Ok(report_canary_stop(&events));
    }
    // A memory OOM can only be attributed after the child is reaped: the
    // kernel records the kill in `memory.events`, and the fresh cgroup starts
    // at zero. Check before the budget state so a kernel-capped Run is reported
    // as a memory limit even if the observer also saw the growth.
    let oom_killed = cgroup
        .as_ref()
        .is_some_and(|cgroup| cgroup.memory_oom_kills() > 0);
    if oom_killed {
        return Ok(report_limit(&events, "memory limit"));
    }
    if let Some(kind) = state.take() {
        return Ok(report_limit(&events, &kind));
    }
    match waited {
        Some(status) => Ok(finish(status, &events)),
        None => Ok(report_timeout(&events)),
    }
}

/// Spawn a task that kills the sandbox process tree when a limit is
/// triggered or the frontend requests a stop (ADR 0027).
///
/// Killing by PID avoids borrowing the `Child` while the main task waits on it.
/// The isolation layers' `--die-with-parent` handling reaps the whole tree.
fn spawn_killer(pid: Option<u32>, state: Arc<MonitorState>, control: RunControl) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            _ = state.notify.notified() => {}
            _ = control.stopped() => {}
        }
        if let Some(pid) = pid {
            // SAFETY: pid came from Child::id() and kill only sends a signal.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    })
}

/// Spawn a task that stops the run when a soft budget is exceeded.
fn spawn_budget(
    state: &Arc<MonitorState>,
    policy: &Policy,
    pid: Option<u32>,
    cgroup: Option<PathBuf>,
) -> Option<JoinHandle<()>> {
    if policy.max_files_changed.is_none()
        && policy.max_processes_spawned.is_none()
        && policy.memory_limit.is_none()
        && policy.cpu_limit.is_none()
    {
        return None;
    }
    let state = state.clone();
    let project = policy.project.clone();
    let files_budget = policy.max_files_changed;
    let processes_budget = policy.max_processes_spawned;
    let memory_limit = policy.memory_limit;
    let cpu_limit = policy.cpu_limit;
    Some(tokio::spawn(async move {
        let snapshot = FileSnapshot::capture(&project);
        let mut tick = tokio::time::interval(BUDGET_POLL);
        loop {
            tick.tick().await;
            if state.limit_kind.lock().map(|g| g.is_some()).unwrap_or(true) {
                break;
            }
            if let Some(pid) = pid {
                let descendants = limits::descendant_pids(pid);
                if let Some(max) = processes_budget {
                    if descendants.len() as u64 > max {
                        state.trigger("processes spawned budget");
                        break;
                    }
                }
                if let Some(max) = memory_limit {
                    let threshold = max * 9 / 10;
                    let used: u64 = descendants
                        .iter()
                        .filter_map(|&pid| limits::vmsize_kb(pid))
                        .sum::<u64>()
                        .saturating_mul(1024);
                    if used > threshold {
                        state.trigger("memory limit");
                        break;
                    }
                }
            }
            if let Some(max) = files_budget {
                if snapshot.changed_count(&project) as u64 > max {
                    state.trigger("files changed budget");
                    break;
                }
            }
            // The cgroup charges every sandbox process, so this is the CPU
            // time of the whole Run. RLIMIT_CPU still caps each process; this
            // budget stops a tree that stays under it in aggregate. `cpu.stat`
            // is absent when the host delegates no cpu controller.
            if let (Some(max), Some(path)) = (cpu_limit, cgroup.as_deref()) {
                let over = cgroup::cpu_usage_usec(path)
                    .is_some_and(|used| used > max.saturating_mul(1_000_000));
                if over {
                    state.trigger("CPU limit");
                    break;
                }
            }
        }
    }))
}

/// Resolve *program* to an absolute path by searching the parent's `PATH`.
///
/// bwrap is PID 1 in the sandbox's PID namespace and its own `/proc/<pid>/environ`
/// stays readable by the child, so it must start with a cleared environment.
/// Resolving the binary first keeps the lookup working without passing `PATH` through.
fn resolve_in_parent_path(program: &str) -> Result<PathBuf, CoreError> {
    let direct = PathBuf::from(program);
    if direct.components().count() > 1 {
        return Ok(direct);
    }
    let paths = std::env::var_os("PATH").ok_or_else(|| {
        CoreError::BackendUnavailable("PATH is unset; cannot locate bwrap".to_string())
    })?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(program);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
                return Ok(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            }
        }
    }
    Err(CoreError::BackendUnavailable(format!(
        "{program} not found in PATH"
    )))
}

/// Spawn the outermost layer of *plan* and wire its stdout/stderr to pipes.
///
/// Returns the child and, when this host delegates a cgroup v2 subtree, the
/// per-Run cgroup the child was placed in. The caller must keep the cgroup
/// alive until the child is reaped; dropping it kills leftovers and removes
/// the directory.
fn spawn_layered(
    policy: &Policy,
    command: &[String],
    plan: &RunPlan,
) -> Result<(Child, Option<Cgroup>), CoreError> {
    if plan.layers.is_empty() {
        return Err(CoreError::BackendUnavailable(
            "no isolation layer available".to_string(),
        ));
    }

    let rlimits = Rlimits::from_policy(policy);
    // Hard process and memory caps need a delegated cgroup v2 subtree. Without
    // one the observed budgets in `spawn_budget` remain the only guards, and
    // the CLI reports the caps as unenforced. A memory write can still fail on
    // a parent that delegates only pids; the RLIMIT_AS applied below and the
    // observed memory budget then remain, and the warning below names the gap.
    let cgroup = if policy.process_limit.is_some()
        || policy.memory_limit.is_some()
        || policy.cpu_limit.is_some()
    {
        match cgroup::create(
            policy.process_limit,
            policy.memory_limit,
            policy.cpu_limit.is_some(),
        ) {
            Ok(cgroup) => {
                if policy.memory_limit.is_some() && !cgroup.memory_limited() {
                    tracing::warn!(
                        "cgroup memory cap unavailable; RLIMIT_AS and the observed memory budget still apply"
                    );
                }
                if policy.cpu_limit.is_some() && cgroup.cpu_usage_usec().is_none() {
                    tracing::debug!(
                        "cgroup cpu accounting unavailable; RLIMIT_CPU still caps each process"
                    );
                }
                Some(cgroup)
            }
            Err(err) => {
                tracing::debug!(error = %err, "cgroup hard caps unavailable");
                None
            }
        }
    } else {
        None
    };
    let procs = cgroup.as_ref().map(Cgroup::procs_fd);
    let has_bwrap = plan.layers.contains(&BackendKind::Bubblewrap);
    let has_landlock = plan.layers.contains(&BackendKind::Landlock);

    let command = if matches!(policy.network, NetworkMode::Install | NetworkMode::Proxy) {
        let exe = std::env::current_exe().map_err(CoreError::Io)?;
        let exe = exe.into_os_string().into_string().map_err(|_| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "agentbox executable path is not valid UTF-8",
            ))
        })?;
        let socket = proxy_socket(policy)
            .into_os_string()
            .into_string()
            .map_err(|_| {
                CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "proxy socket path is not valid UTF-8",
                ))
            })?;
        let mut wrapped = vec![
            exe,
            "__forwarder".to_owned(),
            "--socket".to_owned(),
            socket,
            "--port".to_owned(),
            FORWARDER_PORT.to_string(),
            "--".to_owned(),
        ];
        wrapped.extend_from_slice(command);
        wrapped
    } else {
        command.to_vec()
    };

    let mut cmd: Command;
    if has_bwrap {
        let helper = if has_landlock {
            Some(landlock::helper_path()?)
        } else {
            None
        };
        let args = bubblewrap_argv(policy, &command, helper.as_deref())?;
        let bwrap = resolve_in_parent_path("bwrap")?;
        cmd = Command::new(bwrap);
        cmd.args(args);
        // bwrap is PID 1 in the sandbox's PID namespace; its own environ is
        // readable by the child, so it must not inherit the parent's secrets.
        // --clearenv only scrubs the exec'd command, not bwrap itself.
        cmd.env_clear();
        cmd.env("PATH", "/usr/bin:/bin");
    } else {
        let helper = landlock::helper_path()?;
        let args = landlock_argv(policy, &command, !has_bwrap)?;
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

    // SAFETY: pre_exec runs in the forked child before exec. limits::apply
    // uses only async-signal-safe setrlimit calls, and cgroup::join only
    // write(2); neither allocates, locks or reads the environment.
    unsafe {
        cmd.pre_exec(move || {
            limits::apply(rlimits)?;
            match procs {
                Some(fd) => cgroup::join(fd),
                None => Ok(()),
            }
        });
    }

    let child = cmd.spawn().map_err(CoreError::SpawnFailed)?;

    if !has_bwrap {
        if let Some(root) = child.id() {
            if let Some(starttime) = limits::start_time(root) {
                let root = root.to_string();
                let starttime = starttime.to_string();
                // The watchdog must know which pid is its parent: when the
                // parent dies before the parent-death signal is armed, the
                // kernel reparents it to the host's init, which is not always
                // PID 1 (WSL uses a Relay pid).
                let parent = std::process::id().to_string();
                let mut watcher = std::process::Command::new(landlock::helper_path()?);
                watcher.args([
                    "--kill-tree",
                    &root,
                    "--kill-starttime",
                    &starttime,
                    "--parent",
                    &parent,
                ]);
                watcher.stdin(std::process::Stdio::null());
                watcher.stdout(std::process::Stdio::null());
                watcher.stderr(std::process::Stdio::null());
                if let Err(err) = watcher.spawn() {
                    tracing::warn!(error = %err, "cannot start landlock parent-death watchdog");
                }
            }
        }
    }

    Ok((child, cgroup))
}

/// Report a normal exit, detecting rlimit signals raised by the kernel.
fn finish(status: std::process::ExitStatus, events: &UnboundedSender<Event>) -> RunOutcome {
    let code = status.code();
    // A signal-killed inner command is reported by the outer isolation helper
    // as a normal exit with code 128 + signal, so check both forms. This exits
    // with the same code a child could choose, but the JSON LimitHit event
    // disambiguates the two cases for scripts.
    let kind = match (status.signal(), code) {
        (Some(libc::SIGXCPU), _) | (_, Some(152)) => Some("CPU limit"),
        (Some(libc::SIGXFSZ), _) | (_, Some(153)) => Some("file size limit"),
        _ => None,
    };
    if let Some(kind) = kind {
        return report_limit(events, kind);
    }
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
        limit_hit: false,
        canary_stop: false,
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

/// Report a resource limit hit and build the matching outcome.
fn report_limit(events: &UnboundedSender<Event>, kind: &str) -> RunOutcome {
    emit(
        events,
        Event::LimitHit {
            kind: kind.to_string(),
        },
    );
    emit(
        events,
        Event::Exited {
            code: None,
            timed_out: false,
        },
    );
    RunOutcome {
        code: None,
        timed_out: false,
        limit_hit: true,
        canary_stop: false,
    }
}

/// Report a frontend-requested stop (ADR 0027) and build the matching
/// outcome. No `LimitHit` event: the triggering `canary_read` already fired
/// and is the record.
fn report_canary_stop(events: &UnboundedSender<Event>) -> RunOutcome {
    emit(
        events,
        Event::Exited {
            code: None,
            timed_out: false,
        },
    );
    RunOutcome {
        code: None,
        timed_out: false,
        limit_hit: false,
        canary_stop: true,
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
        limit_hit: false,
        canary_stop: false,
    }
}

/// Read a child pipe line by line, emit each line, and account its bytes.
async fn pump<R, F>(reader: R, events: UnboundedSender<Event>, wrap: F, state: Arc<MonitorState>)
where
    R: AsyncRead + Unpin,
    F: Fn(String) -> Event,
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
                state.note_output(text.len());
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
