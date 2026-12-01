//! Hard process cap through the cgroup v2 `pids` controller.
//!
//! The runner observes the process tree and stops a Run that exceeds
//! `max_processes_spawned`, but a fork bomb can outrun a poll. When the host
//! delegates a cgroup v2 subtree to this user, every Run gets its own
//! `agentbox-<pid>-<nanos>` cgroup with `pids.max` set to the policy's process
//! limit, so the kernel refuses the fork instead of the observer noticing it
//! later.
//!
//! Placement happens in `pre_exec`, where the forked child writes `0` to
//! `cgroup.procs` before it execs the isolation helper. The write is
//! async-signal-safe and, because it happens before any descendant exists,
//! the whole sandbox tree inherits the cap with no startup race.
//!
//! Hosts without a delegated subtree (containers, CI runners without a
//! systemd user manager) keep the observed budget; the CLI records that in
//! `RunPlan::unenforced` and prints it like any other missing layer.

use std::fs;
use std::io;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where a cgroup v2 hierarchy is mounted.
const HIERARCHY: &str = "/sys/fs/cgroup";
/// How often to retry removing the cgroup while the kernel drains it.
const REMOVE_RETRY: Duration = Duration::from_millis(10);
/// Upper bound on removal retries.
const REMOVE_ATTEMPTS: usize = 20;

/// A per-Run cgroup whose `pids.max` is the hard process cap.
pub struct Cgroup {
    path: PathBuf,
    procs: OwnedFd,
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

/// The delegated cgroup v2 parent, if this host has one.
///
/// A usable parent delegates `pids` to its children and holds no processes of
/// its own, which is the cgroup v2 rule for enabling a child controller. It
/// must also be an ancestor of this process: the kernel refuses a migration
/// it cannot account for, so a sibling or unrelated delegated subtree would
/// only fail later in `pre_exec`.
pub fn delegated_parent() -> Option<PathBuf> {
    ancestors()
        .into_iter()
        .find(|path| is_usable(path) && can_create(path))
}

/// Whether this user may really create a child here.
///
/// Emptiness and `pids` in the controller files are not enough: a CI runner's
/// `system.slice` satisfies both while still belonging to root, so `mkdir`
/// fails and the Run silently keeps only the observed budget. A trial creation
/// is the only honest test, and it also covers a delegation that only grants
/// read access.
fn can_create(parent: &Path) -> bool {
    let probe = parent.join(format!("agentbox-probe-{}", std::process::id()));
    if fs::create_dir(&probe).is_err() {
        return false;
    }
    let writable = fs::write(probe.join("pids.max"), "8").is_ok()
        && fs::OpenOptions::new()
            .write(true)
            .open(probe.join("cgroup.procs"))
            .is_ok();
    let _ = fs::remove_dir(&probe);
    writable
}

/// This process's own cgroup and its ancestors, nearest first, without the
/// hierarchy root, which always holds processes.
fn ancestors() -> Vec<PathBuf> {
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

/// Whether *path* can host a child cgroup with a `pids` limit.
fn is_usable(path: &Path) -> bool {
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
        && has_controller(&controllers, "pids")
        && has_controller(&subtree, "pids")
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

/// Create a Run's cgroup with a hard process cap of *max*.
///
/// Fails when this host delegates no subtree; callers then keep the observed
/// budget and report the cap as unenforced.
pub fn create(max: u64) -> io::Result<Cgroup> {
    let parent = delegated_parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no delegated cgroup v2 subtree with the pids controller",
        )
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let path = parent.join(format!("agentbox-{}-{nanos}", std::process::id()));
    fs::create_dir(&path)?;
    match fill(&path, max) {
        Ok(cgroup) => Ok(cgroup),
        Err(err) => {
            let _ = fs::remove_dir(&path);
            Err(err)
        }
    }
}

/// Write the cap and open `cgroup.procs` for the child.
fn fill(path: &Path, max: u64) -> io::Result<Cgroup> {
    fs::write(path.join("pids.max"), max.to_string())?;
    let procs = fs::OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.procs"))?;
    Ok(Cgroup {
        path: path.to_path_buf(),
        procs: procs.into(),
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

    #[test]
    fn cap_is_written_and_the_cgroup_is_removed() {
        if parent().is_none() {
            return;
        }
        let cgroup = create(7).expect("a delegated parent must accept a child cgroup");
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
        let cgroup = create(1234).expect("a delegated parent must accept a child cgroup");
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
        let first = create(4).expect("first cgroup");
        let second = create(4).expect("second cgroup");
        assert_ne!(first.path(), second.path());
    }
}
