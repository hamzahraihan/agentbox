//! POSIX resource limits and the observers that back budget guards.
//!
//! Hard limits are applied with `setrlimit` in a forked child before `exec`,
//! so they cover the isolation helper and every descendant. Budget guards are
//! soft stops observed by the runner through `/proc` and the project tree.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::policy::Policy;

/// Hard POSIX limits derived from a [`Policy`].
///
/// RLIMIT_NPROC is deliberately absent: it is per real UID rather than per
/// sandbox, so it would cap unrelated runs on the same account. Processes are
/// bounded by the runner's budget monitor instead, with cgroups v2 as the
/// future hard cap.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rlimits {
    /// RLIMIT_AS in bytes.
    pub memory_bytes: Option<u64>,
    /// RLIMIT_CPU in seconds.
    pub cpu_seconds: Option<u64>,
    /// RLIMIT_FSIZE in bytes.
    pub file_size_bytes: Option<u64>,
}

impl Rlimits {
    /// Collect the hard limits configured in *policy*.
    pub fn from_policy(policy: &Policy) -> Self {
        Self {
            memory_bytes: policy.memory_limit,
            cpu_seconds: policy.cpu_limit,
            file_size_bytes: policy.file_size_limit,
        }
    }
}

/// Apply the hard limits in a forked child before `exec`.
///
/// Every operation here is async-signal-safe: `setrlimit` is on the POSIX
/// async-signal-safe list and no allocation or locking occurs. Both the soft
/// and hard ceilings are set to the same value so the sandboxed command cannot
/// raise them after `exec`.
pub fn apply(limits: Rlimits) -> io::Result<()> {
    set(libc::RLIMIT_AS, limits.memory_bytes, 0)?;
    set(libc::RLIMIT_CPU, limits.cpu_seconds, 1)?;
    set(libc::RLIMIT_FSIZE, limits.file_size_bytes, 0)?;
    Ok(())
}

fn set(
    resource: libc::__rlimit_resource_t,
    value: Option<u64>,
    hard_headroom: u64,
) -> io::Result<()> {
    let soft = value.unwrap_or(libc::RLIM_INFINITY);
    let hard = value
        .map(|v| v.saturating_add(hard_headroom))
        .unwrap_or(libc::RLIM_INFINITY);
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: `limit` is a valid rlimit value passed by pointer for the
    // duration of the call. setrlimit is async-signal-safe.
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Field 22 of `/proc/<pid>/stat`, used to detect PID reuse.
pub fn start_time(pid: u32) -> Option<u64> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = text.rfind(')')? + 2;
    text[after_comm..]
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
}

/// Collect the live descendants of *root_pid* by walking `/proc` children
/// links. The host sees every namespace member as a descendant of the outer
/// helper, so this observes the sandbox regardless of PID namespaces.
pub fn descendant_pids(root_pid: u32) -> Vec<u32> {
    fn walk(pid: u32, found: &mut Vec<u32>) {
        let path = format!("/proc/{pid}/task/{pid}/children");
        let Ok(children) = fs::read_to_string(path) else {
            return;
        };
        for token in children.split_whitespace() {
            if let Ok(child) = token.parse::<u32>() {
                found.push(child);
                walk(child, found);
            }
        }
    }

    let mut found = Vec::new();
    walk(root_pid, &mut found);
    found
}

/// Read virtual memory size in KiB from a process's `/proc/<pid>/status`.
pub fn vmsize_kb(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))?;
    value.split_whitespace().next()?.parse().ok()
}

/// A fingerprint of the project tree used to detect files changed by a run.
#[derive(Debug, Default)]
pub struct FileSnapshot {
    entries: HashMap<PathBuf, (SystemTime, u64)>,
}

impl FileSnapshot {
    /// Record the current metadata of every regular file under *project*,
    /// skipping `.git`, `target` directories, and any path whose component
    /// starts with `.env`.
    pub fn capture(project: &Path) -> Self {
        let mut entries = HashMap::new();
        let mut pending = vec![project.to_path_buf()];
        while let Some(dir) = pending.pop() {
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.flatten() {
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name == ".git" || name.starts_with(".env") {
                    continue;
                }
                match entry.file_type() {
                    // `target` directories are build output the snapshot
                    // never tracks, so the files-changed budget ignores
                    // writes under them too (issue #48).
                    Ok(kind) if kind.is_dir() => {
                        if name != "target" {
                            pending.push(path);
                        }
                    }
                    Ok(kind) if kind.is_file() => {
                        if let Ok(meta) = entry.metadata() {
                            if let Ok(modified) = meta.modified() {
                                entries.insert(path, (modified, meta.len()));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Self { entries }
    }

    /// Count paths that were created, modified, or removed since the snapshot.
    pub fn changed_count(&self, project: &Path) -> usize {
        let current = Self::capture(project);
        let mut changed = 0;
        for (path, fingerprint) in &current.entries {
            match self.entries.get(path) {
                Some(previous) if previous == fingerprint => {}
                _ => changed += 1,
            }
        }
        for path in self.entries.keys() {
            if !current.entries.contains_key(path) {
                changed += 1;
            }
        }
        changed
    }
}
