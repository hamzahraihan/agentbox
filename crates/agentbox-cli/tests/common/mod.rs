//! Shared fixture for the agentbox CLI integration tests.
//!
//! Every test drives the real `agentbox` binary as a subprocess against a fresh
//! temporary directory, with `HOME` pointed at a throwaway fake home so no test
//! can reach the real one. Tests observe only what a user can: exit codes,
//! stdout/stderr, filesystem state and process state.

#![allow(dead_code)]

// allow: SIZE_OK — shared CLI test harness; task T3 mandates one file for all helpers.

pub mod pty;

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
        self.agentbox_with_home(&self.home)
    }

    /// A command that runs the agentbox binary with a caller-supplied HOME.
    ///
    /// The working directory stays the project folder. Tests that need the
    /// sandboxed child to see a directory use a HOME under `/var/tmp`, because
    /// bubblewrap mounts a private `/tmp` that would hide it.
    pub fn agentbox_with_home(&self, home: &Path) -> Command {
        let mut command = Command::new(binary_with_helper());
        command.env("HOME", home);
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

    /// Run `agentbox run --project <project> --backend <backend> [args...] -- <child...>`.
    pub fn run_backend(&self, backend: &str, args: &[&str], child: &[&str]) -> Output {
        let mut command = self.agentbox();
        command.arg("run").arg("--project").arg(&self.project);
        command.arg("--backend").arg(backend);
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

/// A fixture whose temp root lives under `/var/tmp`, which bubblewrap keeps
/// visible. `Fixture::new` uses the system temp dir, which bubblewrap hides
/// behind a private `/tmp`, so a denial test using it would pass because the
/// path is missing rather than because the child was denied.
pub fn new_visible() -> Fixture {
    let temp = tempfile::Builder::new()
        .tempdir_in("/var/tmp")
        .expect("create a temporary directory under /var/tmp");
    let project = temp.path().join("project");
    let home = temp.path().join("fake-home");
    std::fs::create_dir_all(&project).expect("create the project directory");
    std::fs::create_dir_all(&home).expect("create the fake HOME directory");
    Fixture {
        temp,
        project,
        home,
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

/// Poll with a caller-supplied deadline, for waits longer than [`POLL_DEADLINE`].
pub fn poll_until_with<F: Fn() -> bool>(deadline: Duration, condition: F) -> bool {
    let deadline = Instant::now() + deadline;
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

/// PIDs whose cmdline contains a unique test token.
pub fn processes_matching(token: &str) -> Vec<u32> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if String::from_utf8_lossy(&cmdline).contains(token) {
            if let Ok(pid) = name.parse::<u32>() {
                found.push(pid);
            }
        }
    }
    found
}

/// All descendants of a PID through `/proc`.
pub fn descendant_pids(root: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut stack = vec![root];
    while let Some(pid) = stack.pop() {
        let Ok(tasks) = std::fs::read_dir(PathBuf::from(format!("/proc/{pid}/task"))) else {
            continue;
        };
        let mut children = Vec::new();
        for task in tasks.flatten() {
            let Ok(contents) = std::fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for value in contents.split_whitespace() {
                if let Ok(child) = value.parse::<u32>() {
                    if child != root && !children.contains(&child) {
                        children.push(child);
                    }
                }
            }
        }
        for child in children {
            if !found.contains(&child) {
                found.push(child);
                stack.push(child);
            }
        }
    }
    found
}

/// Field 22 of `/proc/<pid>/stat`, used to prove a PID was not reused.
pub fn start_time(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = text.rfind(')')? + 2;
    text[after_comm..]
        .split_whitespace()
        .nth(19)?
        .parse::<u64>()
        .ok()
}

/// A token unique to one test run, safe to embed in a child's cmdline.
pub fn unique_token(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after the epoch")
        .as_nanos();
    format!("ABX{label}{nanos}")
}

/// Find a Run's cgroup under any delegated ancestor, matching
/// `agentbox-<pid>-<nanos>`.
///
/// The parent the runner picks depends on which controllers it needs, so a
/// hard-cap test cannot assume one controller-specific parent.
pub fn find_run_cgroup(pid: u32) -> Option<PathBuf> {
    let prefix = format!("agentbox-{pid}-");
    agentbox_core::cgroup::ancestors()
        .into_iter()
        .find_map(|parent| {
            std::fs::read_dir(&parent)
                .ok()?
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .find(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with(&prefix))
                })
        })
}

fn kill_pid(pid: u32) {
    // SAFETY: pid came from /proc and kill only sends a signal.
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

/// Force-kill a test daemon tree so a failed assertion never leaks processes.
pub fn force_kill_tree(pid: u32, token: &str) {
    for child in descendant_pids(pid) {
        kill_pid(child);
    }
    kill_pid(pid);
    for holder in processes_matching(token) {
        kill_pid(holder);
    }
}

/// RAII cleanup for a daemonized Run in an integration test.
pub struct DaemonGuard {
    pid: Option<u32>,
    token: String,
}

impl DaemonGuard {
    pub fn new(token: &str) -> Self {
        Self {
            pid: None,
            token: token.to_string(),
        }
    }

    pub fn track(&mut self, pid: u32) {
        self.pid = Some(pid);
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        match self.pid {
            Some(pid) => force_kill_tree(pid, &self.token),
            None => {
                for holder in processes_matching(&self.token) {
                    kill_pid(holder);
                }
            }
        }
    }
}

/// The same project key algorithm as `crates/agentbox-cli/src/data_dir.rs`.
pub fn project_key(project: &Path) -> String {
    let basename = project
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sanitized: String = basename
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let sanitized = if sanitized.is_empty() {
        "project".to_string()
    } else {
        sanitized
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in project.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    format!("{sanitized}-{hash:016x}")
}

/// Resolve the on-disk state directory of one daemon Run.
pub fn daemon_state_dir(home: &Path, canonical_project: &Path, id: &str) -> PathBuf {
    home.join(".local/share/agentbox/runs")
        .join(project_key(canonical_project))
        .join(id)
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

/// Run `agentbox apply --project <fixture project>` as a subprocess.
pub fn apply(fixture: &Fixture) -> Output {
    fixture
        .agentbox()
        .args(["apply", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run apply")
}

/// Parse the single run id printed by `agentbox daemon`.
pub fn run_id_from_stdout(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 1, "daemon stdout must be one run id: {text:?}");
    let id = lines[0];
    let (nanos, pid) = id.split_once('-').expect("run id has a pid suffix");
    assert_eq!(nanos.len(), 20, "run id starts with 20 digits: {id}");
    assert!(nanos.bytes().all(|byte| byte.is_ascii_digit()), "{id}");
    assert!(pid.bytes().all(|byte| byte.is_ascii_digit()), "{id}");
    id.to_string()
}

/// The backend recorded in the newest snapshot for this fixture's project.
///
/// Parses `agentbox log` JSON so a wrong field name or type fails the test.
pub fn logged_backend(fixture: &Fixture) -> String {
    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        1,
        "expected one snapshot log line, got {text:?}"
    );
    let value: serde_json::Value = serde_json::from_str(lines[0])
        .unwrap_or_else(|err| panic!("invalid snapshot log JSON {:?}: {err}", lines[0]));
    assert_eq!(
        value.get("kind").and_then(|kind| kind.as_str()),
        Some("snapshot"),
        "{value}"
    );
    value
        .get("backend")
        .and_then(|backend| backend.as_str())
        .unwrap_or_else(|| panic!("snapshot has no string backend: {value}"))
        .to_owned()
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

/// A HOME under `/var/tmp` that the sandboxed child can actually see.
///
/// Bubblewrap mounts a private `/tmp`, so a HOME there would make a snapshot
/// test pass because the directory is missing rather than because the child
/// was denied writing to it. Cleanup is `Drop`-based so a leaked directory
/// cannot make later runs nondeterministic.
pub struct VisibleHome {
    pub path: PathBuf,
}

impl VisibleHome {
    pub fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the epoch")
            .as_nanos();
        let path = PathBuf::from("/var/tmp").join(format!(
            "agentbox-home-{}-{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&path).expect("create the visible HOME directory");
        Self { path }
    }
}

impl Drop for VisibleHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Root of the snapshot store for a HOME.
pub fn snapshot_root(home: &Path) -> PathBuf {
    home.join(".local")
        .join("share")
        .join("agentbox")
        .join("snapshots")
}

/// Every snapshot run directory under `home`, newest run id first.
///
/// Dot-prefixed entries are copy-then-rename temporary directories, not
/// completed runs.
pub fn snapshot_run_dirs(home: &Path) -> Vec<PathBuf> {
    let mut runs = Vec::new();
    let Ok(projects) = std::fs::read_dir(snapshot_root(home)) else {
        return runs;
    };
    for project in projects.flatten() {
        let Ok(entries) = std::fs::read_dir(project.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with('.') || !entry.path().is_dir() {
                continue;
            }
            runs.push(entry.path());
        }
    }
    runs.sort_by(|a, b| {
        let a_name = a
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        let b_name = b
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        b_name.cmp(&a_name).then_with(|| b.cmp(a))
    });
    runs
}

/// The `base` and `work` directories of the newest overlay run under `home`.
///
/// Test helper for issue #7: walks the on-disk overlay layout
/// `$HOME/.local/share/agentbox/overlays/<project-key>/<run-id>/` and picks the
/// run with the lexicographically greatest run-id name (run ids sort in run
/// order), instead of importing CLI internals. Panics when no overlay run
/// exists, so a missing overlay fails the test rather than passing silently.
pub fn newest_overlay_dirs(home: &Path) -> (PathBuf, PathBuf) {
    let root = home
        .join(".local")
        .join("share")
        .join("agentbox")
        .join("overlays");
    let mut runs: Vec<PathBuf> = Vec::new();
    if let Ok(projects) = std::fs::read_dir(&root) {
        for project in projects.flatten() {
            let Ok(entries) = std::fs::read_dir(project.path()) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with('.') || !entry.path().is_dir() {
                    continue;
                }
                runs.push(entry.path());
            }
        }
    }
    runs.sort_by(|a, b| {
        let a_name = a
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        let b_name = b
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        b_name.cmp(&a_name).then_with(|| b.cmp(a))
    });
    let run = runs
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no overlay run directory under {}", root.display()));
    (run.join("base"), run.join("work"))
}

/// Read a file from a snapshot run directory by path relative to it.
pub fn read_snapshot_file(run_dir: &Path, rel: &str) -> String {
    let path = run_dir.join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// Run git with a fixed test identity so commits never depend on global config.
fn git(project: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(project)
        .args(["-c", "user.email=test@example.com", "-c", "user.name=test"])
        .args(args)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        stderr(&output)
    );
    String::from_utf8(output.stdout)
        .expect("git output is UTF-8")
        .trim()
        .to_owned()
}

/// Initialise a git repo with one commit and return its HEAD.
pub fn git_init(project: &Path) -> String {
    git(project, &["init", "-q"]);
    git(project, &["add", "."]);
    git(project, &["commit", "-qm", "init"]);
    git_head(project)
}

/// Return the current HEAD commit hash.
pub fn git_head(project: &Path) -> String {
    git(project, &["rev-parse", "HEAD"])
}

/// Stage every change and commit it with a fixed test identity.
pub fn git_commit(project: &Path, message: &str) {
    git(project, &["add", "."]);
    git(project, &["commit", "-qm", message]);
}

/// Recursive digest of relative paths, Unix modes and file contents.
///
/// Two trees share a digest only when every entry, mode and byte matches, so
/// it proves a restored subtree is byte-identical.
pub fn tree_digest(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt;

    fn feed(hash: &mut u64, bytes: &[u8]) {
        for byte in bytes {
            *hash ^= u64::from(*byte);
            *hash = (*hash).wrapping_mul(0x0010_0000_01b3);
        }
    }

    fn walk(root: &Path, dir: &Path, entries: &mut Vec<(String, u32, Vec<u8>)>) {
        let mut children: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
            .flatten()
            .collect();
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let child_path = child.path();
            let rel = child_path
                .strip_prefix(root)
                .expect("entry is under the digest root")
                .to_string_lossy()
                .into_owned();
            let meta = std::fs::symlink_metadata(&child_path)
                .unwrap_or_else(|error| panic!("stat {}: {error}", child_path.display()));
            let content = if meta.is_file() {
                std::fs::read(&child_path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", child_path.display()))
            } else if meta.file_type().is_symlink() {
                std::fs::read_link(&child_path)
                    .unwrap_or_else(|error| panic!("read link {}: {error}", child_path.display()))
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes()
            } else {
                Vec::new()
            };
            entries.push((rel, meta.mode(), content));
            if meta.is_dir() {
                walk(root, &child_path, entries);
            }
        }
    }

    let mut entries = Vec::new();
    walk(path, path, &mut entries);

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (rel, mode, content) in entries {
        feed(&mut hash, rel.as_bytes());
        feed(&mut hash, &mode.to_le_bytes());
        feed(&mut hash, &content);
        feed(&mut hash, &[0]);
    }
    format!("{hash:016x}")
}

/// Assert that a subtree still matches a digest taken earlier.
pub fn assert_tree_unchanged(path: &Path, digest: &str, label: &str) {
    let current = tree_digest(path);
    assert_eq!(
        current,
        digest,
        "{label}: tree at {} changed (expected {digest}, got {current})",
        path.display()
    );
}
