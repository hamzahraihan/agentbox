//! A Run-wide CPU budget needs a delegated cgroup v2 `cpu` subtree.
//!
//! Hosts without one (a plain WSL shell outside the user manager, most CI
//! runners) keep only the per-process RLIMIT_CPU, so these tests print a skip
//! reason and return. To exercise them here, run the suite inside a user
//! scope:
//!
//! ```text
//! systemd-run --user --scope -- cargo test -p agentbox-cli --test hard_cpu_cap
//! ```

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{
    binary_with_helper, find_run_cgroup, force_kill_tree, new_visible, poll_until_with,
    unique_token, Fixture, LIMIT_EXIT,
};

/// How long the Run may take to create its cgroup, join it and be reaped.
const DEADLINE: Duration = Duration::from_secs(30);
/// The CPU limit shared by the Run-wide budget and RLIMIT_CPU: 2 seconds.
const CAP: u64 = 2;

/// A Run whose cgroup was found, with the handles the assertions need.
struct Capped {
    child: Child,
    cgroup: PathBuf,
    errors: PathBuf,
    token: String,
    pid: u32,
    started: Instant,
}

impl Capped {
    /// Start a Run with `--cpu-limit <CAP>` and wait for its cgroup.
    fn start(fixture: &Fixture, script: &str) -> Option<Self> {
        let Some(_parent) = agentbox_core::cgroup::delegated_parent_for(false, false, true) else {
            println!("skip: no delegated cgroup v2 cpu subtree on this host");
            return None;
        };
        let token = unique_token("cpucap");
        let errors = fixture.path("run.stderr");
        let errors_file = fs::File::create(&errors).expect("create the stderr file");
        let started = Instant::now();
        let mut child = Command::new(binary_with_helper())
            .env("HOME", &fixture.home)
            .current_dir(&fixture.project)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(errors_file))
            .args(["run", "--project"])
            .arg(&fixture.project)
            .args(["--cpu-limit", &CAP.to_string(), "--timeout", "30"])
            .args(["--", "sh", "-c", script])
            .spawn()
            .expect("start the sandboxed Run");
        let pid = child.id();
        let found = poll_until_with(DEADLINE, || find_run_cgroup(pid).is_some())
            .then(|| find_run_cgroup(pid))
            .flatten();
        match found {
            Some(cgroup) => Some(Self {
                child,
                cgroup,
                errors,
                token,
                pid,
                started,
            }),
            None => {
                force_kill_tree(pid, &token);
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "no agentbox-{pid}-* cgroup appeared under any delegated ancestor; stderr:\n{}",
                    fs::read_to_string(&errors).unwrap_or_default()
                );
            }
        }
    }

    /// The kernel's CPU accounting for the whole Run.
    fn cpu_stat(&self) -> String {
        fs::read_to_string(self.cgroup.join("cpu.stat")).unwrap_or_default()
    }

    /// Reap the Run, then return its status, wall time and stderr.
    fn wait(&mut self) -> (std::process::ExitStatus, Duration, String) {
        let status = self.child.wait().expect("wait for the Run");
        let elapsed = self.started.elapsed();
        force_kill_tree(self.pid, &self.token);
        let errors = fs::read_to_string(&self.errors).unwrap_or_default();
        (status, elapsed, errors)
    }
}

/// Two busy loops each stay under the per-process RLIMIT_CPU, but together
/// they cross the Run-wide cap: only `cpu.stat` accounting can stop them this
/// early.
#[test]
fn parallel_loops_are_stopped_by_the_run_wide_cpu_budget() {
    let parallel = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    if parallel < 2 {
        println!("skip: the Run-wide proof needs two parallel busy processes");
        return;
    }
    let fixture = new_visible();
    let Some(mut run) = Capped::start(&fixture, "while :; do :; done & while :; do :; done & wait")
    else {
        return;
    };
    assert!(
        !run.cpu_stat().trim().is_empty(),
        "the cgroup must expose cpu.stat for the Run-wide budget"
    );

    let (status, elapsed, errors) = run.wait();
    assert_eq!(
        status.code(),
        Some(LIMIT_EXIT),
        "an over-budget Run must exit {LIMIT_EXIT}: {status:?}, stderr: {errors:?}"
    );
    assert!(
        errors.contains("limit hit: CPU limit"),
        "the failure must name the CPU limit; stderr: {errors:?}"
    );
    assert!(
        elapsed < Duration::from_secs(CAP),
        "the Run ended after {elapsed:?}; a single loop cannot reach its \
         {CAP}-second RLIMIT_CPU before {CAP} seconds of wall time, so this \
         must be the Run-wide budget"
    );
}
