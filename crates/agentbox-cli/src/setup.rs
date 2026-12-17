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
#[derive(Args, Debug, Clone, Default)]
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
    /// Disable the seccomp denylist; dangerous syscalls stay callable.
    #[arg(long)]
    pub no_seccomp: bool,
    /// Disable honeypot canary read reporting in the filtered view.
    #[arg(long)]
    pub no_canaries: bool,
    /// Terminate the Run on the first honeypot canary read (ADR 0027).
    #[arg(long)]
    pub canary_stop: bool,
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
    /// Keep the sandbox HOME at this directory across runs instead of a
    /// fresh temporary home per run. The directory is created if missing
    /// and is never deleted by agentbox.
    #[arg(long, value_name = "DIR")]
    pub home_dir: Option<PathBuf>,
    /// Make this directory writable inside the sandbox at its real
    /// absolute path, in addition to the project. Repeatable. The
    /// directory is created if missing and is never deleted by agentbox.
    #[arg(long, value_name = "DIR")]
    pub writable_path: Vec<PathBuf>,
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
    /// Messages the headless frontend prints to stderr, collected instead so a
    /// full-screen frontend can render them without scribbling over its panes.
    pub notices: Vec<String>,
    view: Option<(fuser::BackgroundSession, PathBuf)>,
    watchdog: Option<std::process::Child>,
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
        // The watchdog blocks SIGTERM (its parent-death signal) and unmounts a
        // view the Run never got to clean up. Signal it here rather than
        // dropping the handle, so a Run that finishes normally reaps it instead
        // of leaving a zombie (issue #16). SIGTERM, not SIGKILL, lets it run
        // that fallback when the ordinary unmount above fails. The child handle
        // keeps the PID from being reused, which is the identity check
        // `signal_tree` expects.
        if let Some(mut child) = self.watchdog.take() {
            crate::process_tree::signal_tree(child.id(), libc::SIGTERM);
            let _ = child.wait();
        }
    }
}

/// A Run request resolved into the data needed to start it: the effective
/// policy, enforced backend plan, planned snapshot, notices about weakened
/// defaults, and the overlay/filter choices. Resolving creates no processes
/// and no filesystem state; [`prepare`] performs those effects.
#[derive(Debug)]
pub struct ResolvedRun {
    /// Effective policy, with protected paths rebased for an overlay when
    /// requested. Its sandbox home and protected placeholders are not created
    /// until [`prepare`] runs.
    pub policy: Policy,
    /// Backend layers that will actually be enforced.
    pub plan: RunPlan,
    /// Snapshot planned for the Run. `head` is filled in by [`prepare`].
    pub snapshot: SnapshotRequest,
    /// Notices describing every default that was weakened.
    pub notices: Vec<String>,
    /// Whether the filtered project view is needed to hide `.env*` files.
    pub hide_dotenv: bool,
    /// Overlay run directory when `--overlay` was requested, else `None`.
    /// Kept separate from `Policy::project_view`, which also carries the
    /// filtered FUSE view, so [`prepare`] never mistakes one for the other.
    pub overlay_run_dir: Option<PathBuf>,
}

/// A host probe for backend availability. Tests supply a fake.
pub type PlanProbe = fn(BackendKind, bool) -> Result<RunPlan, String>;

/// The production probe: ask the host which isolation layers are available.
pub fn host_plan_probe(kind: BackendKind, best_effort: bool) -> Result<RunPlan, String> {
    plan(kind, best_effort).map_err(|err| err.to_string())
}

/// Resolve one Run request into policy data. This creates no processes and no
/// filesystem state; [`prepare`] performs those effects.
pub fn resolve_run(flags: &RunFlags, probe: PlanProbe) -> Result<ResolvedRun, String> {
    let project = flags.project.clone().unwrap_or_else(|| PathBuf::from("."));
    let best_effort = if flags.no_best_effort {
        Some(false)
    } else if flags.best_effort {
        Some(true)
    } else {
        None
    };
    // The backend bind-mounts this path and exports it as HOME, so it must
    // be absolute even though the directory may not exist yet.
    let sandbox_home = match &flags.home_dir {
        Some(path) if !path.is_absolute() => Some(
            std::env::current_dir()
                .map_err(|err| {
                    format!("cannot resolve --home-dir against the current directory: {err}")
                })?
                .join(path),
        ),
        other => other.clone(),
    };
    let mut writable_paths = Vec::new();
    for path in &flags.writable_path {
        writable_paths.push(if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()
                .map_err(|err| {
                    format!("cannot resolve --writable-path against the current directory: {err}")
                })?
                .join(path)
        });
    }
    let overrides = CliOverrides {
        net: flags.net.clone(),
        timeout: flags.timeout,
        backend: flags.backend.clone(),
        best_effort,
        allow_dotenv: flags.allow_dotenv.then_some(true),
        allow_mnt: flags.allow_mnt.then_some(true),
        seccomp: flags.no_seccomp.then_some(false),
        canaries: flags.no_canaries.then_some(false),
        canary_stop: flags.canary_stop.then_some(true),
        memory_limit: flags.memory_limit,
        cpu_limit: flags.cpu_limit,
        process_limit: flags.process_limit,
        file_size_limit: flags.file_size_limit,
        output_size_limit: flags.output_size_limit,
        max_files_changed: flags.max_files_changed,
        max_processes_spawned: flags.max_processes_spawned,
        agent: flags.agent.clone(),
        stack: flags.stack.clone(),
        sandbox_home,
        writable_paths,
    };
    let (settings, notices) =
        resolve(&project, flags.config.as_deref(), &overrides).map_err(|err| err.to_string())?;
    let mut policy = Policy::new(&project, &settings).map_err(|err| err.to_string())?;
    let mut enforced = probe(settings.backend, settings.best_effort)?;
    // The runner places each Run in a cgroup with `pids.max` when the host
    // delegates a subtree. Otherwise only the observed budget applies, which a
    // fork bomb can outrun, so say so like any other missing layer.
    if settings.process_limit.is_some() && !agentbox_core::cgroup::supports(true, false, false) {
        enforced.unenforced.push(
            "hard process limit: no delegated cgroup v2 subtree; the runner observes the process count instead"
                .to_string(),
        );
    }
    if settings.memory_limit.is_some()
        && !agentbox_core::cgroup::supports(settings.process_limit.is_some(), true, false)
    {
        enforced.unenforced.push(
            "hard memory limit: no delegated cgroup v2 memory controller; RLIMIT_AS still caps each process and the runner observes the total"
                .to_string(),
        );
    }
    // The CPU limit is two guards: RLIMIT_CPU per process, and the Run-wide
    // total read from the cgroup's `cpu.stat`. Without a delegated cpu
    // controller only the per-process guard remains.
    if settings.cpu_limit.is_some() && !agentbox_core::cgroup::supports(false, false, true) {
        enforced.unenforced.push(
            "Run-wide CPU budget: no delegated cgroup v2 cpu controller; RLIMIT_CPU still caps each process"
                .to_string(),
        );
    }
    // The seccomp denylist is installed by the Landlock helper just before
    // `exec`. A plan without that layer has no seam after bubblewrap's own
    // setup, where the namespace and mount syscalls are still legal.
    if settings.seccomp && !enforced.layers.contains(&BackendKind::Landlock) {
        enforced.unenforced.push(
            "seccomp denylist: no Landlock helper layer to install it before exec".to_string(),
        );
    }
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
    let backend_name = match enforced.layers.as_slice() {
        [BackendKind::Bubblewrap, BackendKind::Landlock] => BackendKind::Strict.as_str(),
        [BackendKind::Bubblewrap] => BackendKind::Bubblewrap.as_str(),
        [BackendKind::Landlock] => BackendKind::Landlock.as_str(),
        other => return Err(format!("unexpected backend layer stack: {other:?}")),
    };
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
        // Captured by `prepare`, so a request that never starts spawns no git.
        head: None,
        backend: Some(backend_name.to_owned()),
    };

    let overlay_run_dir = if flags.overlay {
        let run_dir = data_dir::overlay_run_dir(&policy.project, &id)?;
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
        Some(run_dir)
    } else {
        None
    };

    Ok(ResolvedRun {
        policy,
        plan: enforced,
        snapshot,
        notices,
        hide_dotenv: !settings.allow_dotenv && !flags.overlay,
        overlay_run_dir,
    })
}

/// Render a Run request's notices once, from the launching CLI.
pub fn report_notices(notices: &[String]) {
    for notice in notices {
        eprintln!("agentbox: {notice}");
    }
}

/// A step of [`prepare`], reported so a frontend can show progress instead of
/// a blank terminal while a slow mount or overlay copy runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareStage {
    Home,
    Head,
    Overlay,
    View,
}

impl PrepareStage {
    /// Human-readable description shown while the step runs.
    pub fn label(self) -> &'static str {
        match self {
            PrepareStage::Home => "creating the sandbox home",
            PrepareStage::Head => "recording the project HEAD",
            PrepareStage::Overlay => "copying the project into an overlay",
            PrepareStage::View => "mounting the filtered project view",
        }
    }
}

fn report_stage(progress: &mut Option<&mut dyn FnMut(PrepareStage)>, stage: PrepareStage) {
    if let Some(report) = progress.as_mut() {
        report(stage);
    }
}

/// Start a resolved Run: copy the Overlay and mount the filtered view if required.
pub fn prepare(
    resolved: ResolvedRun,
    command: Vec<String>,
    events: Option<mpsc::UnboundedSender<Event>>,
    mut progress: Option<&mut dyn FnMut(PrepareStage)>,
) -> Result<PreparedRun, String> {
    let ResolvedRun {
        mut policy,
        plan,
        mut snapshot,
        hide_dotenv,
        overlay_run_dir,
        ..
    } = resolved;
    let mut notices: Vec<String> = Vec::new();
    report_stage(&mut progress, PrepareStage::Home);
    policy
        .activate_sandbox_home()
        .map_err(|err| err.to_string())?;
    policy
        .activate_protected_placeholders()
        .map_err(|err| err.to_string())?;
    report_stage(&mut progress, PrepareStage::Head);
    snapshot.head = git_head(&policy.project);
    for reason in &plan.unenforced {
        announce(&mut notices, &progress, format!("not enforced: {reason}"));
    }
    if !plan.layers.contains(&BackendKind::Bubblewrap) {
        announce(
            &mut notices,
            &progress,
            "not enforced: private /tmp and network namespaces".to_string(),
        );
    }
    if policy.canaries && !hide_dotenv {
        announce(
            &mut notices,
            &progress,
            "not enforced: honeypot canaries (no filtered project view)".to_string(),
        );
    }
    std::io::stderr().flush().ok();

    if let Some(run_dir) = overlay_run_dir {
        report_stage(&mut progress, PrepareStage::Overlay);
        let id = &snapshot.run_id;
        agentbox_core::overlay::create(
            &policy.project,
            &run_dir,
            id,
            snapshot.head.clone(),
            snapshot.backend.clone(),
        )
        .map_err(|err| err.to_string())?;
        announce(
            &mut notices,
            &progress,
            format!("overlay: running against a copy {id}; .env* files are excluded"),
        );
    }

    let mut view = None;
    let mut watchdog = None;
    if hide_dotenv {
        report_stage(&mut progress, PrepareStage::View);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let mountpoint = crate::data_dir::canonical_views_root()?
            .join(format!("agentbox-view-{}-{nanos}", std::process::id()));
        if let Some(parent) = mountpoint.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create the filtered view root: {err}"))?;
            sweep_stale_views(parent);
        }
        std::fs::create_dir(&mountpoint)
            .map_err(|err| format!("cannot create filtered project view: {err}"))?;
        let mut child = spawn_watchdog(&mountpoint).map_err(|err| {
            let _ = std::fs::remove_dir(&mountpoint);
            format!("cannot start filtered view watchdog: {err}")
        })?;
        let mounted = match events {
            Some(sender) => fuse_view::mount_with_events(
                &policy.project,
                &mountpoint,
                sender,
                fuse_view::CanaryConfig {
                    enabled: policy.canaries,
                    paths: policy.canary_paths.clone(),
                },
            ),
            None => fuse_view::mount(&policy.project, &mountpoint),
        };
        match mounted {
            Ok(session) => {
                policy.project_view = Some(mountpoint.clone());
                policy.view_is_fuse = true;
                view = Some((session, mountpoint));
                watchdog = Some(child);
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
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
        notices,
        view,
        watchdog,
    })
}
/// Map a Run outcome to the CLI exit code.
pub fn exit_code(outcome: &RunOutcome) -> i32 {
    if outcome.limit_hit || outcome.canary_stop {
        123
    } else if outcome.timed_out {
        124
    } else {
        outcome.code.unwrap_or(1)
    }
}

/// Print a message, or collect it for a caller that owns the screen.
fn announce(
    notices: &mut Vec<String>,
    progress: &Option<&mut dyn FnMut(PrepareStage)>,
    message: String,
) {
    if progress.is_some() {
        notices.push(message);
    } else {
        eprintln!("agentbox: {message}");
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
    let parent = std::process::id();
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
        command.pre_exec(move || watchdog_pre_exec(parent));
    }
    command.spawn()
}

fn watchdog_pre_exec(parent: u32) -> std::io::Result<()> {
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
    // SAFETY: getppid has no side effects. If the recorded parent is no longer
    // ours, it died before prctl armed the signal; the kernel reparents us to
    // the host's init, which is not always PID 1 (WSL uses a Relay pid), so
    // wake the watchdog now.
    if unsafe { libc::getppid() } != parent as libc::pid_t {
        // SAFETY: raise targets this thread, where SIGTERM is blocked, so
        // it stays pending until sigwait dequeues it in watchdog mode.
        unsafe {
            libc::raise(libc::SIGTERM);
        }
    }
    Ok(())
}

/// Remove view directories left behind by a Run that was killed before its
/// cleanup ran.
///
/// The name carries the owning agentbox PID. A directory is only removed when
/// that PID is gone: a live Run's directory is left alone, and on the
/// host-namespace fallback path `remove_dir` fails harmlessly while the stale
/// path is still a mountpoint there because only the dead Run's namespace held
/// the FUSE mount.
fn sweep_stale_views(views_root: &Path) {
    let Ok(entries) = std::fs::read_dir(views_root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|name| name.strip_prefix("agentbox-view-"))
            .and_then(|rest| rest.split('-').next())
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        if !Path::new(&format!("/proc/{pid}")).exists() {
            let _ = std::fs::remove_dir(entry.path());
        }
    }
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
        unmount_view(&mountpoint);
        if !mountpoint_is_mounted(&mountpoint) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = std::fs::remove_dir(&mountpoint);
    0
}

/// Unmount the filtered view, preferring a direct lazy unmount inside the Run's
/// private mount namespace and falling back to the setuid `fusermount3` helper
/// on the host-namespace path.
fn unmount_view(mountpoint: &Path) {
    use std::os::unix::ffi::OsStrExt;

    // Inside the private user namespace the watchdog holds CAP_SYS_ADMIN, so
    // `umount2` succeeds without the setuid helper; outside it the call is
    // denied and `fusermount3` is required.
    if let Ok(path) = std::ffi::CString::new(mountpoint.as_os_str().as_bytes()) {
        // SAFETY: `path` is a valid NUL-terminated string and MNT_DETACH is a
        // valid flag; umount2 only changes the calling process's mount table.
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) } == 0 {
            return;
        }
    }
    let _ = std::process::Command::new("fusermount3")
        .arg("-u")
        .arg(mountpoint)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    fn strict_probe(_kind: BackendKind, _best_effort: bool) -> Result<RunPlan, String> {
        Ok(RunPlan {
            layers: vec![BackendKind::Bubblewrap, BackendKind::Landlock],
            unenforced: Vec::new(),
            statuses: Vec::new(),
        })
    }

    fn landlock_probe(_kind: BackendKind, _best_effort: bool) -> Result<RunPlan, String> {
        Ok(RunPlan {
            layers: vec![BackendKind::Landlock],
            unenforced: vec!["bubblewrap: not enforced".to_string()],
            statuses: Vec::new(),
        })
    }

    fn bubblewrap_probe(_kind: BackendKind, _best_effort: bool) -> Result<RunPlan, String> {
        Ok(RunPlan {
            layers: vec![BackendKind::Bubblewrap],
            unenforced: vec!["landlock: not enforced".to_string()],
            statuses: Vec::new(),
        })
    }

    struct Fixture {
        base: PathBuf,
        config: PathBuf,
        project: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let unique = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let base = PathBuf::from("/var/tmp").join(format!(
                "agentbox-resolve-test-{}-{unique}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&base);
            let config = base.join("config.toml");
            let project = base.join("project");
            std::fs::create_dir_all(&project).unwrap();
            // Supplying --config keeps these tests independent of the process
            // HOME, which other test modules in this binary may also read.
            std::fs::write(
                &config,
                "[proxy]\nallow = [\"api.example.com\"]\ndeny = []\n\n\
                 [credentials.MY_API_KEY]\nhost = \"api.example.com\"\nheader = \"Authorization\"\n\
                 value = \"fixture-secret\"\nbase_url_env = \"MY_BASE_URL\"\n",
            )
            .unwrap();
            std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
            std::fs::write(project.join("notes.txt"), "ok").unwrap();
            Self {
                base,
                config,
                project,
            }
        }

        fn flags(&self) -> RunFlags {
            RunFlags {
                project: Some(self.project.clone()),
                config: Some(self.config.clone()),
                ..Default::default()
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn resolve_places_the_snapshot_outside_the_project() {
        let fixture = Fixture::new();
        let mut flags = fixture.flags();
        flags.memory_limit = Some(0);
        let resolved = resolve_run(&flags, strict_probe).unwrap();

        assert_eq!(
            resolved.policy.project,
            fixture.project.canonicalize().unwrap()
        );
        assert!(!resolved
            .snapshot
            .final_dir
            .starts_with(&resolved.policy.project));
        assert!(resolved.snapshot.retention_root.is_absolute());
        assert!(!resolved
            .snapshot
            .retention_root
            .starts_with(&resolved.policy.project));
        assert!(resolved.hide_dotenv);
        assert_eq!(
            resolved
                .notices
                .iter()
                .filter(|notice| *notice == "policy opt-out: memory limit is unlimited")
                .count(),
            1
        );
    }

    #[test]
    fn resolve_rebases_protected_paths_for_an_overlay() {
        let fixture = Fixture::new();
        let mut flags = fixture.flags();
        flags.overlay = true;
        let resolved = resolve_run(&flags, strict_probe).unwrap();

        let run_dir =
            data_dir::overlay_run_dir(&resolved.policy.project, &resolved.snapshot.run_id).unwrap();
        let work = run_dir.join("work");
        assert_eq!(resolved.overlay_run_dir.as_deref(), Some(run_dir.as_path()));
        assert_eq!(
            resolved.policy.project_view.as_deref(),
            Some(work.as_path())
        );
        assert!(resolved
            .policy
            .protected
            .iter()
            .any(|path| path == &work.join(".git/hooks")));
        assert!(!resolved.hide_dotenv);
    }

    #[test]
    fn resolve_rejects_a_proxy_request_when_the_probe_has_no_bubblewrap() {
        let fixture = Fixture::new();
        let mut flags = fixture.flags();
        flags.net = Some("proxy".to_string());
        let err = resolve_run(&flags, landlock_probe).unwrap_err();
        assert!(
            err.contains("requires the bubblewrap network namespace"),
            "{err}"
        );
    }

    #[test]
    fn resolve_uses_the_injected_probe_for_the_backend_plan() {
        let fixture = Fixture::new();
        let resolved = resolve_run(&fixture.flags(), landlock_probe).unwrap();
        let layers: Vec<&str> = resolved
            .plan
            .layers
            .iter()
            .map(|kind| kind.as_str())
            .collect();
        assert_eq!(layers, vec!["landlock"]);
        assert_eq!(resolved.snapshot.backend.as_deref(), Some("landlock"));
    }

    #[test]
    fn resolve_reports_the_seccomp_denylist_when_no_helper_layer_runs() {
        let fixture = Fixture::new();
        let resolved = resolve_run(&fixture.flags(), bubblewrap_probe).unwrap();

        assert!(resolved.policy.seccomp);
        assert!(
            resolved.plan.unenforced.iter().any(|notice| notice
                == "seccomp denylist: no Landlock helper layer to install it before exec"),
            "{:?}",
            resolved.plan.unenforced
        );
    }

    #[test]
    fn resolve_reports_the_run_wide_cpu_budget_when_no_cpu_controller_is_delegated() {
        if agentbox_core::cgroup::supports(false, false, true) {
            eprintln!("skip: this host delegates a cgroup v2 cpu controller");
            return;
        }
        let fixture = Fixture::new();
        let resolved = resolve_run(&fixture.flags(), strict_probe).unwrap();
        assert!(
            resolved.plan.unenforced.iter().any(|notice| notice
                == "Run-wide CPU budget: no delegated cgroup v2 cpu controller; RLIMIT_CPU still caps each process"),
            "{:?}",
            resolved.plan.unenforced
        );
    }

    #[test]
    fn resolve_does_not_report_a_cpu_budget_when_it_is_unlimited() {
        let fixture = Fixture::new();
        let mut flags = fixture.flags();
        flags.cpu_limit = Some(0);
        let resolved = resolve_run(&flags, strict_probe).unwrap();

        assert!(resolved
            .notices
            .iter()
            .any(|notice| notice == "policy opt-out: CPU limit is unlimited"));
        assert!(!resolved
            .plan
            .unenforced
            .iter()
            .any(|notice| notice.starts_with("Run-wide CPU budget:")));
    }

    #[test]
    fn resolve_announces_the_seccomp_opt_out() {
        let fixture = Fixture::new();
        let mut flags = fixture.flags();
        flags.no_seccomp = true;
        let resolved = resolve_run(&flags, strict_probe).unwrap();

        assert!(!resolved.policy.seccomp);
        assert!(resolved
            .notices
            .iter()
            .any(|notice| notice == "policy opt-out: seccomp denylist is disabled"));
        assert!(!resolved
            .plan
            .unenforced
            .iter()
            .any(|notice| notice.starts_with("seccomp denylist:")));
    }
}
