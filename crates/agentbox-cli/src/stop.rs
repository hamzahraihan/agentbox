//! Explicit stop for daemonized Runs, with process-tree verification.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use agentbox_core::policy::validate_project_root;

use crate::process_tree;
use crate::run_state::{self, RunStatus};

const STOP_DEADLINE: Duration = Duration::from_secs(5);

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn finished(status: &RunStatus) -> bool {
    matches!(
        status.state.as_str(),
        "exited" | "failed" | "stopped" | "forced-stop"
    )
}

fn tree_gone(status: &RunStatus) -> bool {
    let Some(pid) = status.supervisor_pid else {
        return false;
    };
    let Some(starttime) = status.supervisor_starttime else {
        return false;
    };
    if process_tree::process_alive(pid, starttime) {
        return false;
    }
    if !process_tree::descendant_pids(pid).is_empty() {
        return false;
    }
    if let Some(root) = status.root_pid {
        if status
            .root_starttime
            .is_some_and(|start| process_tree::process_alive(root, start))
        {
            return false;
        }
        if !process_tree::descendant_pids(root).is_empty() {
            return false;
        }
    }
    true
}

/// Stop a daemon Run and wait until its process tree is gone.
pub fn run(project: Option<PathBuf>, id: Option<String>) -> i32 {
    let project = project.unwrap_or_else(|| PathBuf::from("."));
    let project = match project.canonicalize() {
        Ok(project) => project,
        Err(err) => {
            eprintln!("agentbox: cannot resolve project path: {err}");
            return 125;
        }
    };
    if let Err(err) = validate_project_root(&project) {
        return crate::fail(&err.to_string());
    }
    let (_selected, dir, _status) = match run_state::resolve_run(&project, id) {
        Ok(found) => found,
        Err(code) => return code,
    };
    if let Err(err) = run_state::request_stop(&dir) {
        eprintln!("agentbox: {err}");
        return 1;
    }

    let deadline = Instant::now() + STOP_DEADLINE;
    loop {
        let current = run_state::read_status(&dir);
        if let Ok(status) = &current {
            if finished(status) && tree_gone(status) {
                return 0;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // The supervisor did not acknowledge the request. Verify each recorded
    // identity before signalling so a reused PID cannot make us kill an
    // unrelated tree. The root can outlive a killed supervisor, so it must be
    // handled independently of the supervisor's own liveness.
    let mut status = match run_state::read_status(&dir) {
        Ok(status) => status,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    };
    if let (Some(root), Some(root_starttime)) = (status.root_pid, status.root_starttime) {
        if process_tree::process_alive(root, root_starttime) {
            process_tree::signal_tree(root, libc::SIGKILL);
        }
    }
    if let (Some(pid), Some(starttime)) = (status.supervisor_pid, status.supervisor_starttime) {
        if process_tree::process_alive(pid, starttime) {
            process_tree::signal_tree(pid, libc::SIGKILL);
        }
    }
    status.state = "forced-stop".to_string();
    status.finished_at = Some(now());
    if let Err(err) = run_state::write_status(&dir, &status) {
        eprintln!("agentbox: {err}");
        return 1;
    }
    if poll_until(|| tree_gone(&status)) {
        0
    } else {
        eprintln!("agentbox: daemon process tree survived stop");
        1
    }
}

fn poll_until<F: Fn() -> bool>(condition: F) -> bool {
    let deadline = Instant::now() + STOP_DEADLINE;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
