//! Shared policy, backend and filtered-view setup for Run commands.

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use clap::Args;
use tokio::sync::mpsc;

use agentbox_core::backend::{plan, BackendKind, RunPlan};
use agentbox_core::config::{resolve, CliOverrides};
use agentbox_core::{Event, NetworkMode, Policy, RunOutcome, SnapshotRequest};

use crate::data_dir::{self, canonical_snapshots_root, project_snapshots_dir, run_id};
use crate::fuse_view;

/// Flags shared by `run` and `tui`.
#[derive(Args, Debug, Clone)]
pub struct RunFlags {
    #[arg(long)]
    pub project: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[arg(long, value_name = "on|off|install|proxy")]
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
    #[arg(long)]
    pub overlay: bool,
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
    #[arg(long, value_name = "NAME")]
    pub agent: Option<String>,
    #[arg(long, value_name = "NAME")]
    pub stack: Option<String>,
    #[arg(long)]
    pub json: bool,
}

/// A Run ready to start. Dropping it unmounts the filtered view.
pub struct PreparedRun {
    pub policy: Policy,
    pub plan: RunPlan,
    pub command: Vec<String>,
    /// Snapshot captured by the runner before the child starts.
    pub snapshot: SnapshotRequest,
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

/// Validate a Run request without owning any process or filesystem state.
///
/// A `daemon` caller uses this before detaching; `prepare` stays in the
/// supervisor so the supervisor owns the filtered view and its watchdog.
pub fn validate(flags: &RunFlags) -> Result<(PathBuf, Vec<String>), String> {
    let project = flags.project.clone().unwrap_or_else(|| PathBuf::from("."));
    let best_effort = if flags.no_best_effort {
        Some(false)
    } else if flags.best_effort {
        Some(true)
    } else {
        None
    };
    let overrides = CliOverrides {
        net: flags.net.clone(),
        timeout: flags.timeout,
        backend: flags.backend.clone(),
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
        agent: flags.agent.clone(),
        stack: flags.stack.clone(),
    };
    let (settings, notices) =
        resolve(&project, flags.config.as_deref(), &overrides).map_err(|err| err.to_string())?;
    let policy = Policy::new(&project, &settings).map_err(|err| err.to_string())?;
    let enforced = plan(settings.backend, settings.best_effort).map_err(|err| err.to_string())?;
    if matches!(settings.network, NetworkMode::Install | NetworkMode::Proxy)
        && !enforced.layers.contains(&BackendKind::Bubblewrap)
    {
        return Err(
            "--net install/proxy requires the bubblewrap network namespace; landlock alone cannot isolate the network"
                .to_string(),
        );
    }
    let global_root = canonical_snapshots_root()?;
    let retention_root = project_snapshots_dir(&policy.project)?;
    if global_root.starts_with(&policy.project) || retention_root.starts_with(&policy.project) {
        return Err(format!(
            "snapshot directory {} resolves inside the project {}; refusing to run",
            retention_root.display(),
            policy.project.display()
        ));
    }
    Ok((policy.project.clone(), notices))
}

/// Apply the Policy layers and mount the filtered view if required.
pub fn prepare(
    flags: RunFlags,
    command: Vec<String>,
    events: Option<mpsc::UnboundedSender<Event>>,
) -> Result<PreparedRun, String> {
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
        agent: flags.agent,
        stack: flags.stack,
    };

    let (settings, notices) =
        resolve(&project, flags.config.as_deref(), &overrides).map_err(|err| err.to_string())?;
    for notice in notices {
        eprintln!("agentbox: {notice}");
    }
    let mut policy = Policy::new(&project, &settings).map_err(|err| err.to_string())?;
    let plan = plan(settings.backend, settings.best_effort).map_err(|err| err.to_string())?;
    if matches!(settings.network, NetworkMode::Install | NetworkMode::Proxy)
        && !plan.layers.contains(&BackendKind::Bubblewrap)
    {
        return Err(
            "--net install/proxy requires the bubblewrap network namespace; landlock alone cannot isolate the network"
                .to_string(),
        );
    }
    for reason in &plan.unenforced {
        eprintln!("agentbox: not enforced: {reason}");
    }
    if !plan.layers.contains(&BackendKind::Bubblewrap) {
        eprintln!("agentbox: not enforced: private /tmp, PID and network namespaces");
    }
    let _ = std::io::stderr().flush();

    let backend_name = match plan.layers.as_slice() {
        [BackendKind::Bubblewrap, BackendKind::Landlock] => BackendKind::Strict.as_str(),
        [BackendKind::Bubblewrap] => BackendKind::Bubblewrap.as_str(),
        [BackendKind::Landlock] => BackendKind::Landlock.as_str(),
        other => return Err(format!("unexpected backend layer stack: {other:?}")),
    };

    let global_root = canonical_snapshots_root()?;
    let retention_root = project_snapshots_dir(&policy.project)?;
    if global_root.starts_with(&policy.project) || retention_root.starts_with(&policy.project) {
        return Err(format!(
            "snapshot directory {} resolves inside the project {}; refusing to run",
            retention_root.display(),
            policy.project.display()
        ));
    }
    let id = run_id();
    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    let snapshot = SnapshotRequest {
        project: policy.project.clone(),
        final_dir: data_dir::run_dir(&policy.project, &id)?,
        retention_root,
        retain: 10,
        run_id: id.clone(),
        started_at,
        head: git_head(&policy.project),
        backend: Some(backend_name.to_owned()),
    };

    if flags.overlay {
        let run_dir = data_dir::overlay_run_dir(&policy.project, &id)?;
        agentbox_core::overlay::create(
            &policy.project,
            &run_dir,
            &id,
            snapshot.head.clone(),
            Some(backend_name.to_owned()),
        )
        .map_err(|err| err.to_string())?;
        let work = run_dir.join("work");
        let mut rebased = Vec::with_capacity(policy.protected.len());
        for path in &policy.protected {
            let rel = path.strip_prefix(&policy.project).map_err(|_| {
                format!(
                    "protected path {} resolves outside the project {}; refusing overlay run",
                    path.display(),
                    policy.project.display()
                )
            })?;
            rebased.push(work.join(rel));
        }
        policy.protected = rebased;
        policy.project_view = Some(work);
        eprintln!("agentbox: overlay: running against a copy {id}; .env* files are excluded");
    }

    let mut view = None;
    if !settings.allow_dotenv && !flags.overlay {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let mountpoint =
            std::env::temp_dir().join(format!("agentbox-view-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&mountpoint)
            .map_err(|err| format!("cannot create filtered project view: {err}"))?;
        let mut watchdog = spawn_watchdog(&mountpoint).map_err(|err| {
            let _ = std::fs::remove_dir(&mountpoint);
            format!("cannot start filtered view watchdog: {err}")
        })?;
        let mounted = match events {
            Some(sender) => fuse_view::mount_with_events(&policy.project, &mountpoint, sender),
            None => fuse_view::mount(&policy.project, &mountpoint),
        };
        match mounted {
            Ok(session) => {
                policy.project_view = Some(mountpoint.clone());
                policy.view_is_fuse = true;
                view = Some((session, mountpoint));
            }
            Err(err) => {
                let _ = watchdog.kill();
                let _ = watchdog.wait();
                let _ = std::fs::remove_dir(&mountpoint);
                return Err(format!("cannot mount filtered project view: {err}"));
            }
        }
    }
    Ok(PreparedRun {
        policy,
        plan,
        command,
        snapshot,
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

fn git_head(project: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .current_dir(project)
        .args(["rev-parse", "HEAD"])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let head = String::from_utf8(output.stdout).ok()?;
    let head = head.trim();
    (!head.is_empty()).then(|| head.to_owned())
}

fn spawn_watchdog(mountpoint: &Path) -> std::io::Result<std::process::Child> {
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
    command.spawn()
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

fn mountpoint_is_mounted(mountpoint: &Path) -> bool {
    let Ok(contents) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return true;
    };
    contents.lines().any(|line| {
        line.split_whitespace()
            .any(|part| Path::new(part) == mountpoint)
    })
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
    for _ in 0..100 {
        let _ = std::process::Command::new("fusermount3")
            .arg("-u")
            .arg(&mountpoint)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !mountpoint_is_mounted(&mountpoint) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir(&mountpoint);
    0
}
