//! Host-side process inspection for daemon supervision.

use std::path::PathBuf;

/// Direct children recorded by the kernel for a process.
///
/// Tokio can spawn a child from a worker thread, so every thread's `children`
/// file must be read; the main thread's file alone misses those children.
pub fn direct_children(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let Ok(tasks) = std::fs::read_dir(PathBuf::from(format!("/proc/{pid}/task"))) else {
        return found;
    };
    for task in tasks.flatten() {
        let path = task.path().join("children");
        let Ok(contents) = std::fs::read_to_string(path) else {
            continue;
        };
        for value in contents.split_whitespace() {
            if let Ok(child) = value.parse::<u32>() {
                if !found.contains(&child) {
                    found.push(child);
                }
            }
        }
    }
    found
}

/// All descendants of a process, found through `/proc`.
pub fn descendant_pids(root: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        for child in direct_children(pid) {
            if child != root && !found.contains(&child) {
                found.push(child);
                stack.push(child);
            }
        }
    }
    found
}

/// Field 22 of `/proc/<pid>/stat`, used to detect PID reuse.
pub fn start_time(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = text.rfind(')')? + 2;
    let fields: Vec<&str> = text[after_comm..].split_whitespace().collect();
    fields.get(19)?.parse::<u64>().ok()
}

/// Whether a PID still refers to a live process with the recorded start time.
///
/// A zombie has already exited and keeps its PID only until its parent reaps
/// it, so it must not count as a surviving member of the tree.
pub fn process_alive(pid: u32, expected_starttime: u64) -> bool {
    let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(after_comm) = text.rfind(')').map(|index| index + 2) else {
        return false;
    };
    let fields: Vec<&str> = text[after_comm..].split_whitespace().collect();
    if fields.first() == Some(&"Z") {
        return false;
    }
    fields.get(19).and_then(|value| value.parse::<u64>().ok()) == Some(expected_starttime)
}

/// Signal the descendants of a process without signalling the process itself,
/// verifying each PID's recorded start time immediately before signalling.
pub fn signal_descendants(root: u32, signal: i32) {
    for child in descendant_pids(root) {
        if let Some(starttime) = start_time(child) {
            if process_alive(child, starttime) {
                kill(child, signal);
            }
        }
    }
}

/// Send a signal to the whole subtree. The caller verifies the root's identity
/// first; descendants are re-read and verified immediately before signalling.
pub fn signal_tree(root: u32, signal: i32) {
    signal_descendants(root, signal);
    kill(root, signal);
}

fn kill(pid: u32, signal: i32) {
    // SAFETY: pid came from /proc and kill only sends a signal; no memory is
    // dereferenced and no signal handler runs in this process.
    unsafe {
        libc::kill(pid as i32, signal);
    }
}
