//! A hard memory cap needs a delegated cgroup v2 `memory` subtree.
//!
//! Hosts without one (a plain WSL shell outside the user manager, most CI
//! runners) keep RLIMIT_AS and the observed budget, so these tests print a
//! skip reason and return. To exercise them here, run the suite inside a user
//! scope:
//!
//! ```text
//! systemd-run --user --scope -- cargo test -p agentbox-cli --test hard_memory_cap
//! ```

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::{
    binary_with_helper, force_kill_tree, new_visible, poll_until_with, unique_token, Fixture,
    LIMIT_EXIT, TIMEOUT_EXIT,
};

/// How long the Run may take to create its cgroup, join it and be reaped.
const DEADLINE: Duration = Duration::from_secs(30);
/// The aggregate cap for both tests: 128 MiB.
const CAP: u64 = 128 * 1024 * 1024;

/// A Run whose cgroup was found, with the handles the assertions need.
struct Capped {
    child: Child,
    cgroup: PathBuf,
    errors: PathBuf,
    token: String,
    pid: u32,
}

impl Capped {
    /// Start a Run with `--memory-limit <cap>` and wait for its cgroup.
    fn start(fixture: &Fixture, cap: u64, timeout: u32, script: &str) -> Option<Self> {
        let Some(parent) = agentbox_core::cgroup::delegated_parent_for(false, true) else {
            println!("skip: no delegated cgroup v2 memory subtree on this host");
            return None;
        };
        let token = unique_token("memcap");
        let errors = fixture.path("run.stderr");
        let errors_file = fs::File::create(&errors).expect("create the stderr file");
        let mut child = Command::new(binary_with_helper())
            .env("HOME", &fixture.home)
            .current_dir(&fixture.project)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(errors_file))
            .args(["run", "--project"])
            .arg(&fixture.project)
            .args(["--memory-limit", &cap.to_string(), "--timeout"])
            .arg(timeout.to_string())
            .args(["--", "sh", "-c", script])
            .spawn()
            .expect("start the sandboxed Run");
        let pid = child.id();
        let found = poll_until_with(DEADLINE, || run_cgroup(&parent, pid).is_some())
            .then(|| run_cgroup(&parent, pid))
            .flatten();
        match found {
            Some(cgroup) => Some(Self {
                child,
                cgroup,
                errors,
                token,
                pid,
            }),
            None => {
                force_kill_tree(pid, &token);
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "no agentbox-{pid}-* cgroup appeared under {}; stderr:\n{}",
                    parent.display(),
                    fs::read_to_string(&errors).unwrap_or_default()
                );
            }
        }
    }

    /// The cap the kernel enforces.
    fn memory_max(&self) -> String {
        fs::read_to_string(self.cgroup.join("memory.max"))
            .expect("read memory.max")
            .trim()
            .to_owned()
    }

    /// The tasks currently inside the cgroup.
    fn procs(&self) -> String {
        fs::read_to_string(self.cgroup.join("cgroup.procs")).unwrap_or_default()
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.errors).unwrap_or_default()
    }

    fn wait(&mut self) -> std::process::ExitStatus {
        let status = self.child.wait().expect("wait for the Run");
        force_kill_tree(self.pid, &self.token);
        status
    }
}

/// A Run's cgroup path, matching the `agentbox-<pid>-<nanos>` naming.
fn run_cgroup(parent: &Path, pid: u32) -> Option<PathBuf> {
    let prefix = format!("agentbox-{pid}-");
    fs::read_dir(parent)
        .ok()?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
}

/// The kernel cap is the policy's memory limit, the sandboxed command joins
/// the cgroup, and the directory is removed after the Run is reaped.
#[test]
fn memory_max_is_the_policy_memory_limit() {
    let fixture = new_visible();
    let Some(mut run) = Capped::start(&fixture, CAP, 3, "sleep 30") else {
        return;
    };
    assert_eq!(
        run.memory_max(),
        CAP.to_string(),
        "the kernel cap is not the policy limit"
    );

    let joined = poll_until_with(DEADLINE, || {
        !run.procs().trim().is_empty() || !run.cgroup.exists()
    });
    assert!(joined, "the sandboxed command never joined the cgroup");

    let status = run.wait();
    assert_eq!(
        status.code(),
        Some(TIMEOUT_EXIT),
        "a timed-out Run must exit {TIMEOUT_EXIT}: {status:?}"
    );

    let parent = run
        .cgroup
        .parent()
        .expect("a cgroup has a parent")
        .to_path_buf();
    let removed = poll_until_with(DEADLINE, || !run.cgroup.exists());
    assert!(
        removed,
        "the cgroup was not removed after the Run exited under {}",
        parent.display()
    );
}

/// Two processes below the per-process RLIMIT_AS but above the aggregate cap
/// are stopped as a memory limit, not left running until the timeout.
#[test]
fn aggregate_allocation_above_the_cap_is_a_limit_hit() {
    let fixture = new_visible();
    // Each child stays under the 128 MiB RLIMIT_AS (70 MiB of pages plus the
    // interpreter), but together they exceed `memory.max`.
    let child = "python3 -c 'import time; b=bytearray(70*1024*1024); \
                [b.__setitem__(i, 1) for i in range(0, len(b), 4096)]; \
                time.sleep(30)'";
    let script = format!("{child} & {child} & wait");
    let Some(mut run) = Capped::start(&fixture, CAP, 30, &script) else {
        return;
    };

    let status = run.wait();
    let errors = run.stderr();
    assert_eq!(
        status.code(),
        Some(LIMIT_EXIT),
        "an over-cap Run must exit {LIMIT_EXIT}: {status:?}, stderr: {errors:?}"
    );
    assert!(
        errors.contains("limit hit: memory limit"),
        "the failure must name the memory limit; stderr: {errors:?}"
    );
}
