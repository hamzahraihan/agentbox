//! Hard process and memory caps through cgroup v2.
//!
//! The runner observes the process tree and stops a Run that exceeds
//! `max_processes_spawned`, but a fork bomb can outrun a poll. When the host
//! delegates a cgroup v2 subtree to this user, every Run gets its own
//! `agentbox-<pid>-<nanos>` cgroup with `pids.max` set to the policy's process
//! limit, so the kernel refuses the fork instead of the observer noticing it
//! later.
//!
//! The same cgroup carries `memory.max` when the parent delegates the memory
//! controller. Unlike RLIMIT_AS, which caps one process's virtual address
//! space, this caps the resident and cached memory of the whole sandbox tree.
//! `memory.oom.group` makes the kernel kill the Run as a unit, and
//! `memory.events` records the OOM so the runner can report a limit hit
//! instead of an opaque signal death.
//!
//! `cpu.stat` gives the CPU time charged to the whole Run. The runner polls it
//! against the CPU limit because `cpu.max` is a bandwidth throttle (quota per
//! period), not a total-CPU budget; RLIMIT_CPU stays the per-process hard
//! backstop.
//!
//! Placement happens in `pre_exec`, where the forked child writes `0` to
//! `cgroup.procs` before it execs the isolation helper. The write is
//! async-signal-safe and, because it happens before any descendant exists,
//! the whole sandbox tree inherits the caps with no startup race.
//!
//! Hosts without a delegated subtree (containers, CI runners without a
//! systemd user manager) keep the observed budget; the CLI records that in
//! `RunPlan::unenforced` and prints it like any other missing layer.

use std::fs;
use std::io;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Distinguishes concurrent probes from the same process, which would otherwise
/// share a directory name and make one probe look like a failure.
static PROBE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Where a cgroup v2 hierarchy is mounted.
const HIERARCHY: &str = "/sys/fs/cgroup";
/// How often to retry removing the cgroup while the kernel drains it.
const REMOVE_RETRY: Duration = Duration::from_millis(10);
/// Upper bound on removal retries.
const REMOVE_ATTEMPTS: usize = 20;

/// A per-Run cgroup carrying the hard process and memory caps.
pub struct Cgroup {
    path: PathBuf,
    procs: OwnedFd,
    memory_limited: bool,
}

impl Cgroup {
    /// A file descriptor for `cgroup.procs`, written by the child in `pre_exec`.
    pub fn procs_fd(&self) -> RawFd {
        self.procs.as_raw_fd()
    }

    /// The directory backing this cgroup.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this cgroup really got a `memory.max` cap.
    pub fn memory_limited(&self) -> bool {
        self.memory_limited
    }

    /// Total CPU time charged to this cgroup and its descendants, in
    /// microseconds.
    ///
    /// Reads `cpu.stat`, which exists when the parent delegates the `cpu`
    /// controller. Because every sandbox process inherits the cgroup, this is
    /// the Run-wide total that no per-process rlimit can see.
    pub fn cpu_usage_usec(&self) -> Option<u64> {
        cpu_usage_usec(&self.path)
    }

    /// How many OOM kills the kernel recorded for this cgroup.
    ///
    /// Reads `memory.events`, which cgroup v2 provides whenever the memory
    /// controller is mounted. A fresh per-Run cgroup starts at zero, so any
    /// count after the child is reaped belongs to this Run.
    pub fn memory_oom_kills(&self) -> u64 {
        let Ok(text) = fs::read_to_string(self.path.join("memory.events")) else {
            return 0;
        };
        text.lines()
            .find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                if name != "oom_kill" {
                    return None;
                }
                value.trim().parse().ok()
            })
            .unwrap_or(0)
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        // Kill anything the Run left behind. Killing an empty cgroup is a
        // no-op, and `cgroup.kill` is absent before Linux 5.14.
        let _ = fs::write(self.path.join("cgroup.kill"), "1");
        for _ in 0..REMOVE_ATTEMPTS {
            if fs::remove_dir(&self.path).is_ok() {
                return;
            }
            std::thread::sleep(REMOVE_RETRY);
        }
    }
}

/// Read `usage_usec` from a cgroup's `cpu.stat`.
///
/// A missing file means the `cpu` controller is not delegated here, so the
/// caller must keep the per-process RLIMIT_CPU and report the Run-wide budget
/// as unenforced.
pub fn cpu_usage_usec(path: &Path) -> Option<u64> {
    let text = fs::read_to_string(path.join("cpu.stat")).ok()?;
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        if name != "usage_usec" {
            return None;
        }
        value.trim().parse().ok()
    })
}

/// The delegated cgroup v2 parent for the process cap, if this host has one.
pub fn delegated_parent() -> Option<PathBuf> {
    delegated_parent_for(true, false, false)
}

/// Whether a delegated parent can enforce the requested controllers.
///
/// Callers use this before a Run to report a cap as unenforced. The runtime
/// never relies on it alone: [`create`] retries the writes and records what
/// actually landed.
pub fn supports(process: bool, memory: bool, cpu: bool) -> bool {
    delegated_parent_for(process, memory, cpu).is_some()
}

/// The nearest delegated cgroup v2 ancestor that can enforce the requested
/// controllers.
///
/// A usable parent delegates the controllers to its children and holds no
/// processes of its own, which is the cgroup v2 rule for enabling a child
/// controller. It must also be an ancestor of this process: the kernel refuses
/// a migration it cannot account for, so a sibling or unrelated delegated
/// subtree would only fail later in `pre_exec`.
pub fn delegated_parent_for(process: bool, memory: bool, cpu: bool) -> Option<PathBuf> {
    ancestors().into_iter().find(|path| {
        is_usable(path, process, memory, cpu) && can_create(path, process, memory, cpu)
    })
}

/// Whether this user may really create a child here.
///
/// Emptiness and the controllers in the parent files are not enough: a CI
/// runner's `system.slice` can satisfy both while still belonging to root, so
/// `mkdir` fails and the Run silently keeps only the observed budget. A trial
/// creation is the only honest test, and it also covers a delegation that only
/// grants read access.
fn can_create(parent: &Path, process: bool, memory: bool, cpu: bool) -> bool {
    let probe = parent.join(format!(
        "agentbox-probe-{}-{}",
        std::process::id(),
        PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    if fs::create_dir(&probe).is_err() {
        return false;
    }
    let process_ok = !process || fs::write(probe.join("pids.max"), "8").is_ok();
    let memory_ok = !memory || fs::write(probe.join("memory.max"), "1048576").is_ok();
    // A delegated `cpu` controller gives the child a `cpu.stat`; reading it is
    // all the Run-wide CPU budget needs.
    let cpu_ok = !cpu || probe.join("cpu.stat").exists();
    let procs_ok = fs::OpenOptions::new()
        .write(true)
        .open(probe.join("cgroup.procs"))
        .is_ok();
    let _ = fs::remove_dir(&probe);
    process_ok && memory_ok && cpu_ok && procs_ok
}

/// This process's own cgroup and its ancestors, nearest first, without the
/// hierarchy root, which always holds processes.
///
/// A Run's cgroup is a child of whichever ancestor [`create`] picked, so
/// callers that must find it (the hard-cap tests) search this list instead of
/// assuming one controller-specific parent.
pub fn ancestors() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(own) = own_cgroup() {
        let mut path = own.as_path();
        loop {
            paths.push(path.to_path_buf());
            let Some(parent) = path.parent() else { break };
            if parent == Path::new(HIERARCHY) {
                break;
            }
            path = parent;
        }
    }
    paths
}

/// This process's own cgroup from `/proc/self/cgroup`.
fn own_cgroup() -> Option<PathBuf> {
    let text = fs::read_to_string("/proc/self/cgroup").ok()?;
    let relative = text
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?
        .trim()
        .trim_start_matches('/');
    Some(Path::new(HIERARCHY).join(relative))
}

/// Whether *path* can host a child cgroup with the requested limits.
fn is_usable(path: &Path, process: bool, memory: bool, cpu: bool) -> bool {
    if fs::metadata(path)
        .map(|meta| !meta.is_dir())
        .unwrap_or(true)
    {
        return false;
    }
    let controllers = fs::read_to_string(path.join("cgroup.controllers")).unwrap_or_default();
    let subtree = fs::read_to_string(path.join("cgroup.subtree_control")).unwrap_or_default();
    let procs = fs::read_to_string(path.join("cgroup.procs")).unwrap_or_default();
    // A cgroup with processes in it cannot enable a controller for children.
    procs.trim().is_empty()
        && (!process || (has_controller(&controllers, "pids") && has_controller(&subtree, "pids")))
        && (!memory
            || (has_controller(&controllers, "memory") && has_controller(&subtree, "memory")))
        && (!cpu || (has_controller(&controllers, "cpu") && has_controller(&subtree, "cpu")))
}

/// Whether the space-separated controller list in *list* names *name*.
fn has_controller(list: &str, name: &str) -> bool {
    list.split_whitespace().any(|entry| entry == name)
}

/// Move the calling process into this cgroup.
///
/// Only `write(2)` is used, so this is safe to call from `pre_exec`. The
/// caller must be the process being moved: `0` names the calling process.
pub fn join(fd: RawFd) -> io::Result<()> {
    // SAFETY: fd is an open file descriptor for a cgroup.procs file.
    let written = unsafe { libc::write(fd, b"0".as_ptr().cast(), 1) };
    if written < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create a Run's cgroup with the requested hard caps.
///
/// *process* becomes `pids.max`; *memory* becomes `memory.max` plus
/// `memory.oom.group` and a zero swap allowance. Either may be `None` for a
/// cap the Run did not request. *cpu* asks for a parent that also delegates
/// the `cpu` controller, so `cpu.stat` is readable for the Run-wide budget.
///
/// A memory write that the parent does not delegate is not fatal: the Run
/// keeps the process cap and the per-process RLIMIT_AS, and
/// [`Cgroup::memory_limited`] reports that the aggregate cap is absent.
/// Fails when no usable subtree exists at all; callers then keep the observed
/// budgets and report the caps as unenforced.
pub fn create(process: Option<u64>, memory: Option<u64>, cpu: bool) -> io::Result<Cgroup> {
    let parent = delegated_parent_for(process.is_some(), memory.is_some(), cpu)
        .or_else(|| {
            // A parent without the cpu controller still enforces the other
            // caps; losing them to gain CPU accounting would be worse.
            cpu.then(|| delegated_parent_for(process.is_some(), memory.is_some(), false))
                .flatten()
        })
        .or_else(|| {
            cpu.then(|| delegated_parent_for(false, false, true))
                .flatten()
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no delegated cgroup v2 subtree with the required controllers",
            )
        })?;
    create_in(&parent, process, memory)
}

/// Create the child cgroup under an already chosen parent.
fn create_in(parent: &Path, process: Option<u64>, memory: Option<u64>) -> io::Result<Cgroup> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let path = parent.join(format!("agentbox-{}-{nanos}", std::process::id()));
    fs::create_dir(&path)?;
    match fill(&path, process, memory) {
        Ok(cgroup) => Ok(cgroup),
        Err(err) => {
            let _ = fs::remove_dir(&path);
            Err(err)
        }
    }
}

/// Write the caps and open `cgroup.procs` for the child.
fn fill(path: &Path, process: Option<u64>, memory: Option<u64>) -> io::Result<Cgroup> {
    if let Some(max) = process {
        fs::write(path.join("pids.max"), max.to_string())?;
    }
    let memory_limited = match memory {
        Some(max) => {
            if fs::write(path.join("memory.max"), max.to_string()).is_err() {
                false
            } else {
                // Kill the whole Run on OOM so it cannot leave siblings behind,
                // and do not let it dodge the cap through swap where swap is
                // accounted. Both files are optional on older or swap-less
                // kernels; the memory cap itself still applies.
                let _ = fs::write(path.join("memory.oom.group"), "1");
                let _ = fs::write(path.join("memory.swap.max"), "0");
                true
            }
        }
        None => false,
    };
    // A real cgroup already has `cgroup.procs`; `create(true)` lets the same
    // sequence run against a temporary directory in the unit tests.
    let procs = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.join("cgroup.procs"))?;
    Ok(Cgroup {
        path: path.to_path_buf(),
        procs: procs.into(),
        memory_limited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These tests need a delegated subtree. A container or CI runner without
    /// systemd keeps the observed budget, so skip instead of failing.
    fn parent() -> Option<PathBuf> {
        let parent = delegated_parent();
        if parent.is_none() {
            eprintln!("skip: no delegated cgroup v2 subtree on this host");
        }
        parent
    }

    /// A real delegated parent also writes kernel files; a temporary
    /// directory needs them pre-created so the same write sequence can run.
    fn fake_parent() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("create a temporary cgroup parent");
        for (name, value) in [
            ("pids.max", "max"),
            ("memory.max", "max"),
            ("memory.oom.group", "0"),
            ("memory.swap.max", "max"),
            ("memory.events", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n"),
            ("cgroup.kill", ""),
            ("cgroup.procs", ""),
        ] {
            fs::write(root.path().join(name), value).expect("seed a cgroup control file");
        }
        root
    }

    /// `Drop` removes an empty cgroup; a temporary directory is not a cgroup,
    /// so its control files have to go first.
    fn drain_directory(path: &Path) {
        for entry in fs::read_dir(path).expect("read the child cgroup") {
            fs::remove_file(entry.expect("a cgroup entry").path()).expect("remove a control file");
        }
    }

    #[test]
    fn cap_is_written_and_the_cgroup_is_removed() {
        if parent().is_none() {
            return;
        }
        let cgroup =
            create(Some(7), None, false).expect("a delegated parent must accept a child cgroup");
        let path = cgroup.path().to_path_buf();
        assert_eq!(
            fs::read_to_string(path.join("pids.max")).unwrap().trim(),
            "7"
        );
        assert!(path.is_dir());
        drop(cgroup);
        assert!(!path.exists(), "drop must remove the cgroup");
    }

    #[test]
    fn requested_cap_is_the_kernel_value() {
        if parent().is_none() {
            return;
        }
        let cgroup =
            create(Some(1234), None, false).expect("a delegated parent must accept a child cgroup");
        let path = cgroup.path().to_path_buf();
        assert_eq!(
            fs::read_to_string(path.join("pids.max")).unwrap().trim(),
            "1234"
        );
    }

    #[test]
    fn names_are_unique_per_run() {
        if parent().is_none() {
            return;
        }
        let first = create(Some(4), None, false).expect("first cgroup");
        let second = create(Some(4), None, false).expect("second cgroup");
        assert_ne!(first.path(), second.path());
    }

    #[test]
    fn memory_cap_is_written_with_oom_group_and_no_swap() {
        let parent = fake_parent();
        let cgroup =
            create_in(parent.path(), Some(7), Some(1_048_576)).expect("create a fake cgroup");
        let path = cgroup.path().to_path_buf();
        assert_eq!(
            fs::read_to_string(path.join("pids.max")).unwrap().trim(),
            "7"
        );
        assert_eq!(
            fs::read_to_string(path.join("memory.max")).unwrap().trim(),
            "1048576"
        );
        assert_eq!(
            fs::read_to_string(path.join("memory.oom.group"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(path.join("memory.swap.max"))
                .unwrap()
                .trim(),
            "0"
        );
        assert!(cgroup.memory_limited());

        drain_directory(&path);
        fs::remove_dir(&path).expect("remove the fake cgroup before the handle drops");
        drop(cgroup);
        assert!(!path.exists());
    }

    #[test]
    fn no_memory_cap_is_written() {
        let parent = fake_parent();
        let cgroup = create_in(parent.path(), Some(4), None).expect("create a fake cgroup");
        let path = cgroup.path().to_path_buf();
        assert!(
            !path.join("memory.max").exists(),
            "a Run without a memory limit must not write memory.max"
        );
        assert!(!cgroup.memory_limited());

        drain_directory(&path);
        fs::remove_dir(&path).expect("remove the fake cgroup before the handle drops");
        drop(cgroup);
    }

    #[test]
    fn an_unlimited_process_cap_is_not_written() {
        let parent = fake_parent();
        let cgroup = create_in(parent.path(), None, Some(2_097_152)).expect("create a fake cgroup");
        let path = cgroup.path().to_path_buf();
        assert!(
            !path.join("pids.max").exists(),
            "an unlimited process cap must not write pids.max"
        );
        assert!(cgroup.memory_limited());

        drain_directory(&path);
        fs::remove_dir(&path).expect("remove the fake cgroup before the handle drops");
        drop(cgroup);
    }

    #[test]
    fn oom_kills_are_read_from_memory_events() {
        let parent = fake_parent();
        let cgroup =
            create_in(parent.path(), Some(4), Some(1_048_576)).expect("create a fake cgroup");
        let path = cgroup.path().to_path_buf();
        assert_eq!(cgroup.memory_oom_kills(), 0);
        fs::write(
            path.join("memory.events"),
            "low 0\nhigh 0\nmax 0\noom 1\noom_kill 3\n",
        )
        .unwrap();
        assert_eq!(cgroup.memory_oom_kills(), 3);

        drain_directory(&path);
        drop(cgroup);
    }

    #[test]
    fn cpu_usage_is_read_from_cpu_stat() {
        let parent = fake_parent();
        let cgroup = create_in(parent.path(), Some(4), None).expect("create a fake cgroup");
        let path = cgroup.path().to_path_buf();
        assert_eq!(
            cgroup.cpu_usage_usec(),
            None,
            "a cgroup without a delegated cpu controller has no cpu.stat"
        );
        fs::write(
            path.join("cpu.stat"),
            "usage_usec 125000\nuser_usec 100000\nsystem_usec 25000\n",
        )
        .unwrap();
        assert_eq!(cgroup.cpu_usage_usec(), Some(125_000));

        drain_directory(&path);
        drop(cgroup);
    }

    #[test]
    fn missing_cpu_stat_reports_no_accounting() {
        let parent = fake_parent();
        let cgroup = create_in(parent.path(), Some(4), None).expect("create a fake cgroup");
        let path = cgroup.path().to_path_buf();
        assert_eq!(
            cgroup.cpu_usage_usec(),
            None,
            "without a delegated cpu controller there is no Run-wide accounting"
        );

        drain_directory(&path);
        drop(cgroup);
    }
}
