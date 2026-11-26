//! Shared fixture for the agentbox CLI integration tests.
//!
//! Every test drives the real `agentbox` binary as a subprocess against a fresh
//! temporary directory, with `HOME` pointed at a throwaway fake home so no test
//! can reach the real one. Tests observe only what a user can: exit codes,
//! stdout/stderr, filesystem state and process state.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;

/// How often a bounded wait re-checks its condition.
pub const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Upper bound for every bounded wait, so a leak fails the suite instead of
/// hanging it.
pub const POLL_DEADLINE: Duration = Duration::from_secs(3);

/// A run that returned 125 could not establish the sandbox at all. An escape
/// test that accepted any non-zero code would then pass with the security
/// feature never having run, so escape tests reject 125 explicitly.
pub const SETUP_ERROR: i32 = 125;

/// Exit code the CLI uses for a timeout.
pub const TIMEOUT_EXIT: i32 = 124;

/// Exit code the CLI uses for a resource limit or budget hit.
pub const LIMIT_EXIT: i32 = 123;

pub fn binary_with_helper() -> PathBuf {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_agentbox"));
    built
        .ancestors()
        .skip(1)
        .find(|dir| dir.join("agentbox-landlock").is_file() && dir.join("agentbox").is_file())
        .map(|dir| dir.join("agentbox"))
        .unwrap_or(built)
}

/// A throwaway workspace: a project folder, a fake home, and a temp root that
/// also holds the outside directory a hostile test writes to.
pub struct Fixture {
    pub temp: TempDir,
    pub project: PathBuf,
    pub home: PathBuf,
}

impl Fixture {
    pub fn new() -> Self {
        let temp = tempfile::tempdir().expect("create a temporary directory");
        let project = temp.path().join("project");
        let home = temp.path().join("fake-home");
        std::fs::create_dir_all(&project).expect("create the project directory");
        std::fs::create_dir_all(&home).expect("create the fake HOME directory");
        Self {
            temp,
            project,
            home,
        }
    }

    /// A command that runs the agentbox binary against this fixture.
    ///
    /// `HOME` is pinned to the fake home so nothing can touch the real one. The
    /// working directory is the project folder, the way a user starts a run, so
    /// a relative path cannot land in the repository checkout.
    pub fn agentbox(&self) -> Command {
        let mut command = Command::new(binary_with_helper());
        command.env("HOME", &self.home);
        command.current_dir(&self.project);
        command
    }

    /// Run `agentbox run --project <project> [args...] -- <child...>`.
    pub fn run(&self, args: &[&str], child: &[&str]) -> Output {
        let mut command = self.agentbox();
        command.arg("run").arg("--project").arg(&self.project);
        command.args(args);
        command.arg("--");
        command.args(child);
        command.output().expect("the agentbox binary must run")
    }

    /// A path inside the project folder.
    pub fn path(&self, name: &str) -> PathBuf {
        self.project.join(name)
    }

    /// A directory outside the project but inside the same temp root, so a write
    /// there is a genuine escape rather than a write to a nonexistent path.
    pub fn outside(&self) -> PathBuf {
        let outside = self.temp.path().join("outside");
        std::fs::create_dir_all(&outside).expect("create the outside directory");
        outside
    }
}

/// Poll `condition` every [`POLL_INTERVAL`] until it holds or [`POLL_DEADLINE`]
/// passes. Returns whether the condition held in time.
///
/// A bounded wait, not a fixed sleep: the happy path returns as soon as the
/// condition holds, and a genuine leak fails the test instead of hanging it.
pub fn poll_until<F: Fn() -> bool>(condition: F) -> bool {
    let deadline = Instant::now() + POLL_DEADLINE;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Quote a path for a `sh -c` script.
pub fn sh_quote(path: &Path) -> String {
    format!("'{}'", path.display())
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Outside directory under `/var/tmp`, which the sandbox keeps visible but
/// read-only; the fixture under `/tmp` is hidden by a private tmpfs.
pub struct VisibleOutsideDir {
    path: PathBuf,
}

impl VisibleOutsideDir {
    pub fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the epoch")
            .as_nanos();
        let path = PathBuf::from("/var/tmp").join(format!(
            "agentbox-escape-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&path).expect("create the visible outside directory");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for VisibleOutsideDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
