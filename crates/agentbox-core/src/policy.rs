//! Sandbox policy: what the sandbox may touch, and how long it may run.
//!
//! A [`Policy`] is data. It is built once from CLI flags (and later from a
//! config file) and read by the backend and the runner. It owns the temporary
//! home directory it creates and removes it on drop.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{ProxySettings, Settings};
use crate::error::CoreError;

const PROTECTED_PATHS: &[&str] = &[
    ".git/hooks",
    ".git/config",
    ".vscode",
    ".envrc",
    ".github/workflows",
];

/// True when a project-relative path is one of the protected paths or sits
/// below one of them.
pub fn is_protected_relative(path: &Path) -> bool {
    PROTECTED_PATHS
        .iter()
        .any(|prefix| path.starts_with(Path::new(prefix)))
}

/// Project-relative protected paths a filtered view must refuse to create,
/// even when they do not exist yet. `.git` entries are included only when the
/// project already has a `.git`, so `git init` in a fresh project stays
/// possible; a freshly created repository is the child's own and does not
/// shadow the user's hooks or config.
pub fn guarded_relatives(project: &Path) -> Vec<PathBuf> {
    let git_exists = project.join(".git").exists();
    PROTECTED_PATHS
        .iter()
        .map(PathBuf::from)
        .filter(|relative| git_exists || !relative.starts_with(".git"))
        .collect()
}

/// True when a guarded path must be created as a directory placeholder.
fn protected_relative_is_dir(relative: &Path) -> bool {
    relative == Path::new(".git/hooks")
        || relative == Path::new(".vscode")
        || relative == Path::new(".github/workflows")
}

/// Remove guard placeholders, deepest path first so a directory placeholder
/// empties before its ancestors are tried.
///
/// Only a plain directory (removed with `remove_dir`, so it vanishes just when
/// empty) or a zero-length regular file is removed. A path the host filled
/// during the Run, or replaced with a symlink, is left alone.
fn remove_placeholders(paths: &[PathBuf]) {
    let mut ordered = paths.to_vec();
    ordered.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for path in ordered {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let _ = std::fs::remove_dir(&path);
        } else if meta.is_file() && meta.len() == 0 {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Remove guard placeholders when a later [`Policy::new`] step fails.
///
/// Armed while `Policy::new` still runs steps that can return early, so every
/// `?` in between takes the placeholders with it. A successful call disarms
/// the guard so the returned [`Policy`] owns cleanup through its own drop.
struct PlaceholderCleanupOnError {
    paths: Vec<PathBuf>,
    armed: bool,
}

impl Drop for PlaceholderCleanupOnError {
    fn drop(&mut self) {
        if self.armed {
            remove_placeholders(&self.paths);
        }
    }
}

/// Create placeholder entries for guarded project paths that do not exist yet.
///
/// Without the filtered project view (`--allow-dotenv`, overlay), nothing else
/// stops the child from creating a hook, task or workflow file that would run
/// on the host later. Creating the absent paths here lets the same
/// mount/Landlock machinery protect them on every backend. Every path created
/// is recorded in *created* so [`Policy::drop`] can remove it again.
fn create_guard_placeholders(project: &Path, created: &mut Vec<PathBuf>) -> Result<(), CoreError> {
    'relative: for relative in guarded_relatives(project) {
        let abs = project.join(&relative);
        if std::fs::symlink_metadata(&abs).is_ok() {
            continue;
        }

        // Walk from the project root and refuse a symlinked ancestor: a
        // placeholder written through one could land outside the project.
        let mut to_create = Vec::new();
        let mut cur = project.to_path_buf();
        for component in relative.components() {
            cur.push(component);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        remove_placeholders(created);
                        return Err(CoreError::ProjectRootRefused(format!(
                            "protected path {} has a symlink ancestor; refusing",
                            relative.display()
                        )));
                    }
                    if !meta.is_dir() {
                        // Nothing can be created beneath a file (ENOTDIR), and a
                        // `.git` file (worktree or submodule) means the real
                        // hooks and config live in the common dir outside the
                        // project, so there is nothing here to guard.
                        continue 'relative;
                    }
                }
                Err(_) => to_create.push(cur.clone()),
            }
        }

        let result = if protected_relative_is_dir(&relative) {
            std::fs::create_dir_all(&abs)
        } else {
            (|| {
                if let Some(parent) = abs.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&abs)
                    .map(|_| ())
            })()
        };
        if let Err(err) = result {
            remove_placeholders(created);
            return Err(CoreError::ProjectRootRefused(format!(
                "cannot create protected path {}: {err}",
                relative.display()
            )));
        }

        created.extend(to_create);

        match abs.canonicalize() {
            Ok(canonical) if canonical.starts_with(project) => {}
            _ => {
                remove_placeholders(created);
                return Err(CoreError::ProjectRootRefused(format!(
                    "protected path {} does not resolve inside the project; refusing",
                    relative.display()
                )));
            }
        }
    }
    Ok(())
}

/// Reason when a project-relative path is an execute-later file outside the
/// protected set, or `None` for an ordinary file.
pub fn is_suspicious_relative(path: &Path) -> Option<&'static str> {
    if is_protected_relative(path) {
        return None;
    }
    let name = path.file_name()?.to_string_lossy();
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("sh" | "bash" | "zsh" | "fish") => return Some("shell script"),
        Some("ps1" | "bat" | "cmd") => return Some("script"),
        _ => {}
    }
    match name.as_ref() {
        ".bashrc" | ".bash_profile" | ".bash_login" | ".bash_logout" | ".zshrc" | ".zprofile"
        | ".zshenv" | ".profile" => Some("shell rc file"),
        ".gitconfig" => Some("git config"),
        _ => None,
    }
}

/// True when *host* is a plain DNS hostname, never an IP literal or a
/// bracketed address.
///
/// Hostname filtering is exact and case-insensitive at the comparison site;
/// this check only rejects authorities that could alias an IP or smuggle a
/// userinfo/port into the host field.
pub fn is_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('[') || host.ends_with(']') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

/// Registry hosts reachable in [`NetworkMode::Install`], fixed for the Run.
pub const REGISTRY_HOSTS: &[&str] = &[
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "index.crates.io",
    "static.crates.io",
    "crates.io",
];
/// Loopback port the host-side install forwarder listens on.
pub const FORWARDER_PORT: u16 = 3128;
/// Unix socket name, inside the sandbox home, used to reach the forwarder.
pub const PROXY_SOCKET_NAME: &str = "install-proxy.sock";
/// Port used for HTTPS CONNECT tunnels to registry hosts.
pub const CONNECT_PORT: u16 = 443;
/// Port used for plain HTTP requests to registry hosts.
pub const PLAIN_HTTP_PORT: u16 = 80;

/// Network isolation mode for the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    /// Block all network access inside the sandbox.
    Off,
    /// Allow network access inside the sandbox.
    On,
    /// Reach only the fixed registry hosts through the install proxy.
    ///
    /// This is a Run-wide mode: the network namespace stays isolated for the
    /// whole Run and every registry request goes through the host-side install
    /// proxy. It requires the bubblewrap network namespace and cannot be
    /// weakened by `--best-effort`.
    Install,
    /// Reach only configured hosts through the credential proxy.
    ///
    /// Like [`NetworkMode::Install`], this is a Run-wide mode that requires
    /// the bubblewrap network namespace. The host-side proxy filters hostnames
    /// and injects configured credentials into absolute-form HTTP requests;
    /// the child sees only placeholder environment variables.
    Proxy,
}

/// Execution policy: where to run, what network mode, and how long to wait.
#[derive(Debug)]
pub struct Policy {
    /// Canonicalized project directory, the primary writable root in the sandbox.
    pub project: PathBuf,
    /// Whether network access is permitted.
    pub network: NetworkMode,
    /// Hostname filter and credentials for [`NetworkMode::Proxy`].
    pub proxy: ProxySettings,
    /// Optional timeout for the sandboxed process.
    pub timeout: Option<Duration>,
    /// Path of the home mounted as `HOME` inside the sandbox. Computed by
    /// [`Policy::new`], created by [`Policy::activate_sandbox_home`] before
    /// the Run, and removed when the policy is dropped only when agentbox
    /// allocated it; a caller-supplied `--home-dir` is kept.
    pub sandbox_home: PathBuf,
    /// Whether `sandbox_home` was created and therefore needs cleanup on drop.
    sandbox_home_active: bool,
    /// Whether this temporary home was allocated by agentbox and must be
    /// removed on drop. False when the caller supplied `--home-dir`, whose
    /// contents are meant to survive the Run.
    sandbox_home_owned: bool,
    /// Placeholder paths [`Policy::new`] created for guarded project paths
    /// that did not exist yet while `allow_dotenv` is set (so no filtered view
    /// guards their creation). Removed on drop only while still empty or
    /// zero-length.
    placeholders: Vec<PathBuf>,
    /// Existing project paths that must stay read-only.
    pub protected: Vec<PathBuf>,
    /// Filtered project view mounted over the project path, when in use.
    pub project_view: Option<PathBuf>,
    /// Whether [`Policy::project_view`] is a FUSE mount (as opposed to a
    /// plain overlay work copy). When `true`, the backend sets
    /// `GIT_DISCOVERY_ACROSS_FILESYSTEM=1` so the child's git tools see the
    /// full repository through the FUSE view; when `false` the view is a
    /// plain directory and cross-filesystem discovery is not needed.
    pub view_is_fuse: bool,
    /// Whether `/mnt` must be hidden from the child under WSL.
    pub hide_mnt: bool,
    /// Whether the Landlock helper installs a seccomp denylist before `exec`.
    pub seccomp: bool,
    /// Whether honeypot canary reads are reported through the filtered view.
    pub canaries: bool,
    /// Normalized project-relative paths monitored as canaries.
    pub canary_paths: Vec<PathBuf>,
    /// Whether a canary read terminates the Run (ADR 0027).
    pub canary_stop: bool,
    /// Canonicalized system paths added read-only by presets or stacks.
    pub read_paths: Vec<PathBuf>,
    /// Caller-supplied extra writable roots (`--writable-path`), bound
    /// writable at their real absolute paths. Created if missing by
    /// [`Policy::new`] and never deleted: caller-owned state, like a
    /// supplied `--home-dir`.
    pub writable_paths: Vec<PathBuf>,
    /// Effective proxy allowlist from presets, stacks and config.
    pub hosts: Vec<String>,
    /// Maximum virtual memory in bytes (RLIMIT_AS).
    pub memory_limit: Option<u64>,
    /// Maximum CPU time in seconds (RLIMIT_CPU).
    pub cpu_limit: Option<u64>,
    /// Maximum number of processes (RLIMIT_NPROC).
    pub process_limit: Option<u64>,
    /// Maximum file size in bytes (RLIMIT_FSIZE).
    pub file_size_limit: Option<u64>,
    /// Maximum output size in bytes (enforced by runner).
    pub output_size_limit: Option<u64>,
    /// Soft budget for files changed during the run.
    pub max_files_changed: Option<u64>,
    /// Soft budget for concurrent sandbox processes.
    pub max_processes_spawned: Option<u64>,
}

/// Path of the install proxy socket for *policy*, inside its sandbox home.
pub fn proxy_socket(policy: &Policy) -> PathBuf {
    policy.sandbox_home.join(PROXY_SOCKET_NAME)
}

/// Canonicalize a project path, resolving symlinks.
///
/// Returns the canonical path, or [`CoreError::ProjectRootRefused`] when the
/// path cannot be resolved. Callers must also call [`validate_project_root`]
/// on the result before using it as a sandbox root.
pub fn canonicalize_project(path: &Path) -> Result<PathBuf, CoreError> {
    path.canonicalize().map_err(|err| {
        CoreError::ProjectRootRefused(format!("cannot canonicalize project path: {err}"))
    })
}

/// Refuse project roots that are too broad to sandbox safely.
///
/// Checks, in order: the filesystem root `/`, the user's home directory,
/// ancestors of the user's home directory, and `/home` and `/root`. Each
/// failure returns [`CoreError::ProjectRootRefused`] with a specific message.
/// The path is expected to be canonical (see [`canonicalize_project`]).
pub fn validate_project_root(project: &Path) -> Result<(), CoreError> {
    if project == Path::new("/") {
        return Err(CoreError::ProjectRootRefused(
            "refusing to sandbox the filesystem root (/) as project directory".to_string(),
        ));
    }

    if let Some(home) = user_home() {
        if project == home {
            return Err(CoreError::ProjectRootRefused(
                "refusing to sandbox the user home directory as project directory".to_string(),
            ));
        }
        if home.starts_with(project) {
            return Err(CoreError::ProjectRootRefused(
                "refusing to sandbox an ancestor of the user home directory".to_string(),
            ));
        }
    }

    for broad_root in [Path::new("/home"), Path::new("/root")] {
        if project == broad_root {
            return Err(CoreError::ProjectRootRefused(format!(
                "refusing to sandbox {} because it contains home directories",
                broad_root.display()
            )));
        }
    }

    Ok(())
}

/// Refuse writable roots that are too broad to bind writable.
///
/// A writable bind exposes the whole subtree, so the same roots refused as
/// project directories in [`validate_project_root`] are refused here: `/`,
/// `/home`, `/root`, the user's home directory, and ancestors of home. The
/// check runs on the canonical path, so spellings like `/.` or a symlink to
/// `/` cannot slip past a literal-string check.
fn refuse_writable_root(path: &Path) -> Result<(), CoreError> {
    if path == Path::new("/") || path == Path::new("/home") || path == Path::new("/root") {
        return Err(CoreError::ProjectRootRefused(format!(
            "refusing to bind {} writable: too broad a root",
            path.display()
        )));
    }
    if let Some(home) = user_home() {
        if path == home || home.starts_with(path) {
            return Err(CoreError::ProjectRootRefused(format!(
                "refusing to bind {} writable: it is the user home directory or an ancestor of it",
                path.display()
            )));
        }
    }
    Ok(())
}

impl Policy {
    /// Build a policy for *project*, canonicalizing the path and computing the
    /// sandbox home: the caller-supplied `--home-dir` when set (created if
    /// missing and refused when it resolves to a broad root), otherwise a
    /// fresh temporary home under the system temp directory. The temporary
    /// directory is not created yet: call [`Policy::activate_sandbox_home`]
    /// before handing the policy to a backend.
    ///
    /// Fails with [`CoreError::ProjectRootRefused`] when *project* cannot be
    /// canonicalized, resolves to `/`, to the user's home, to an ancestor of
    /// that home, or to a root that contains home directories, or when a
    /// caller-supplied `--home-dir` resolves to such a broad root.
    ///
    /// With `allow_dotenv` set no filtered project view runs, so this also
    /// creates placeholder entries for guarded project paths that do not exist
    /// yet, adds them to [`Policy::protected`], and removes them on drop while
    /// they are still empty.
    pub fn new(project: impl AsRef<Path>, settings: &Settings) -> Result<Policy, CoreError> {
        let project = canonicalize_project(project.as_ref())?;
        validate_project_root(&project)?;

        let mut placeholders = Vec::new();
        if settings.allow_dotenv {
            create_guard_placeholders(&project, &mut placeholders)?;
        }
        // Repairs the placeholders if a later step (hard-link scan, writable
        // path or `--home-dir` refusal) returns early; a successful policy
        // takes over cleanup in its own drop.
        let mut placeholder_cleanup = PlaceholderCleanupOnError {
            paths: placeholders.clone(),
            armed: true,
        };

        let mut protected = Vec::new();
        for relative in PROTECTED_PATHS {
            let path = project.join(relative);
            if path.exists() {
                protected.push(path.canonicalize().map_err(|err| {
                    CoreError::ProjectRootRefused(format!("cannot canonicalize {relative}: {err}"))
                })?);
            }
        }
        refuse_hard_links(&project)?;
        let hide_mnt = wsl_detected() && !settings.allow_mnt;

        let mut read_paths = Vec::new();
        for candidate in &settings.read_paths {
            let path = PathBuf::from(candidate);
            if !path.exists() {
                continue;
            }
            let canonical = path.canonicalize().map_err(|err| {
                CoreError::ProjectRootRefused(format!("cannot canonicalize {candidate}: {err}"))
            })?;
            if !read_paths.contains(&canonical) {
                read_paths.push(canonical);
            }
        }

        let mut writable_paths = Vec::new();
        for candidate in &settings.writable_paths {
            std::fs::create_dir_all(candidate).map_err(|err| {
                CoreError::ProjectRootRefused(format!(
                    "cannot create writable path {}: {err}",
                    candidate.display()
                ))
            })?;
            let canonical = candidate.canonicalize().map_err(|err| {
                CoreError::ProjectRootRefused(format!(
                    "cannot canonicalize writable path {}: {err}",
                    candidate.display()
                ))
            })?;
            refuse_writable_root(&canonical)?;
            if canonical == project {
                continue;
            }
            if !writable_paths.contains(&canonical) {
                writable_paths.push(canonical);
            }
        }

        let mut canary_paths = Vec::new();
        for candidate in &settings.canary_paths {
            let raw = PathBuf::from(candidate);
            let mut normalized = PathBuf::new();
            for component in raw.components() {
                match component {
                    std::path::Component::CurDir => {}
                    std::path::Component::Normal(part) => normalized.push(part),
                    _ => {
                        return Err(CoreError::ProjectRootRefused(format!(
                            "canary path must be relative to the project: {candidate}"
                        )));
                    }
                }
            }
            if normalized.as_os_str().is_empty() {
                return Err(CoreError::ProjectRootRefused(format!(
                    "canary path must name a file in the project: {candidate}"
                )));
            }
            if !canary_paths.contains(&normalized) {
                canary_paths.push(normalized);
            }
        }

        let (sandbox_home, sandbox_home_owned) = match &settings.sandbox_home {
            // `--home-dir` is bound writable, so it gets the same broad-root
            // refusal as a writable path. Create it first so the check runs on
            // the resolved path and a symlink to a broad root cannot slip past.
            Some(path) => {
                std::fs::create_dir_all(path).map_err(|err| {
                    CoreError::ProjectRootRefused(format!(
                        "cannot create home directory {}: {err}",
                        path.display()
                    ))
                })?;
                let canonical = path.canonicalize().map_err(|err| {
                    CoreError::ProjectRootRefused(format!(
                        "cannot canonicalize home directory {}: {err}",
                        path.display()
                    ))
                })?;
                refuse_writable_root(&canonical)?;
                (canonical, false)
            }
            None => (
                std::env::temp_dir().join(format!(
                    "agentbox-home-{}-{}",
                    std::process::id(),
                    nanos_since_epoch()
                )),
                true,
            ),
        };

        placeholder_cleanup.armed = false;
        Ok(Policy {
            project,
            network: settings.network,
            proxy: settings.proxy.clone(),
            timeout: settings.timeout,
            sandbox_home,
            sandbox_home_active: false,
            sandbox_home_owned,
            placeholders,
            protected,
            project_view: None,
            view_is_fuse: false,
            hide_mnt,
            seccomp: settings.seccomp,
            canaries: settings.canaries,
            canary_paths,
            canary_stop: settings.canary_stop,
            read_paths,
            writable_paths,
            hosts: settings.hosts.clone(),
            memory_limit: settings.memory_limit,
            cpu_limit: settings.cpu_limit,
            process_limit: settings.process_limit,
            file_size_limit: settings.file_size_limit,
            output_size_limit: settings.output_size_limit,
            max_files_changed: settings.max_files_changed,
            max_processes_spawned: settings.max_processes_spawned,
        })
    }

    /// Create the temporary sandbox home computed by [`Policy::new`].
    ///
    /// Must be called before the policy is handed to a backend, which mounts
    /// this directory as `HOME`. Repeated calls are harmless. An
    /// agentbox-allocated directory is removed when the policy is dropped; a
    /// caller-supplied `--home-dir` is kept. Fails with
    /// [`CoreError::SandboxHome`] when the directory cannot be created.
    pub fn activate_sandbox_home(&mut self) -> Result<(), CoreError> {
        if self.sandbox_home_active {
            return Ok(());
        }
        std::fs::create_dir_all(&self.sandbox_home).map_err(CoreError::SandboxHome)?;
        self.sandbox_home_active = true;
        Ok(())
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
        remove_placeholders(&self.placeholders);
        if !self.sandbox_home_active || !self.sandbox_home_owned {
            return;
        }
        if let Err(err) = std::fs::remove_dir_all(&self.sandbox_home) {
            tracing::debug!(
                error = %err,
                path = %self.sandbox_home.display(),
                "failed to remove sandbox home"
            );
        }
    }
}

/// The canonicalized `HOME` of the current user, when it is set and resolvable.
fn user_home() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    PathBuf::from(home).canonicalize().ok()
}

fn refuse_hard_links(project: &Path) -> Result<(), CoreError> {
    // (st_dev, st_ino) -> (project-internal link count, st_nlink, first path).
    // A hard link is only an escape vector when another name for the inode
    // lives outside the project; duplicates wholly inside it (cargo
    // hardlinks its own build artifacts within `target/`) cannot alias
    // outside files and stay allowed (#46).
    let mut links: HashMap<(u64, u64), (u64, u64, PathBuf)> = HashMap::new();
    let mut pending = vec![project.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|err| CoreError::ProjectRootRefused(format!("cannot list project: {err}")))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|err| {
                CoreError::ProjectRootRefused(format!("cannot stat {path:?}: {err}"))
            })?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() && meta.nlink() > 1 {
                let recorded = links
                    .entry((meta.dev(), meta.ino()))
                    .or_insert_with(|| (0, meta.nlink(), path.clone()));
                recorded.0 += 1;
            }
            if meta.is_dir() {
                pending.push(path);
            }
        }
    }
    for (internal, total, path) in links.into_values() {
        if total > internal {
            return Err(CoreError::ProjectRootRefused(format!(
                "refusing to run: {} is a hard link, which can alias files outside the project",
                path.display()
            )));
        }
    }
    Ok(())
}

fn wsl_detected() -> bool {
    std::fs::read_to_string("/proc/version")
        .map(|contents| wsl_detected_from(&contents))
        .unwrap_or(false)
}

/// True when a `/proc/version` body names Microsoft, i.e. the host is WSL.
///
/// The testable half of WSL detection: callers read `/proc/version` and feed
/// the text in, so the decision itself has no I/O and no `#[ignore]`d test.
pub fn wsl_detected_from(version_text: &str) -> bool {
    version_text.to_lowercase().contains("microsoft")
}

/// Nanoseconds since the Unix epoch, or `0` if the clock precedes it.
fn nanos_since_epoch() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{wsl_detected_from, NetworkMode, Policy};
    use crate::backend::BackendKind;
    use crate::config::{ProxySettings, Settings};

    fn settings_with_allow_dotenv() -> Settings {
        Settings {
            network: NetworkMode::Off,
            proxy: ProxySettings::default(),
            timeout: None,
            backend: BackendKind::Strict,
            best_effort: false,
            allow_dotenv: true,
            allow_mnt: false,
            seccomp: true,
            canaries: true,
            canary_paths: Vec::new(),
            canary_stop: false,
            read_paths: Vec::new(),
            hosts: Vec::new(),
            memory_limit: None,
            cpu_limit: None,
            process_limit: None,
            file_size_limit: None,
            output_size_limit: None,
            max_files_changed: None,
            max_processes_spawned: None,
            sandbox_home: None,
            writable_paths: Vec::new(),
        }
    }

    fn empty_project() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().expect("create a temporary project root");
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).expect("create the project directory");
        let project = project.canonicalize().expect("canonicalize the project");
        (temp, project)
    }

    #[test]
    fn allow_dotenv_guards_absent_paths_with_removed_placeholders() {
        let (_temp, project) = empty_project();
        let policy = Policy::new(&project, &settings_with_allow_dotenv())
            .expect("build a policy for a fresh project");

        for relative in [".vscode", ".github/workflows"] {
            let path = project.join(relative);
            assert!(
                path.is_dir(),
                "{relative} must exist as a directory placeholder"
            );
            assert!(
                policy.protected.contains(&path),
                "{relative} must be protected"
            );
        }
        let envrc = project.join(".envrc");
        assert!(envrc.is_file(), ".envrc must exist as a file placeholder");
        assert!(
            policy.protected.contains(&envrc),
            ".envrc must be protected"
        );

        drop(policy);

        assert!(!project.join(".vscode").exists(), ".vscode must be removed");
        assert!(
            !project.join(".github").exists(),
            "the .github ancestor created for the placeholder must be removed"
        );
        assert!(!envrc.exists(), ".envrc must be removed");
    }

    #[test]
    fn allow_dotenv_keeps_placeholder_contents_filled_during_the_run() {
        let (_temp, project) = empty_project();
        let policy = Policy::new(&project, &settings_with_allow_dotenv())
            .expect("build a policy for a fresh project");

        let tasks = project.join(".vscode/tasks.json");
        std::fs::write(&tasks, "{}\n").expect("fill a placeholder during the run");

        drop(policy);

        assert!(
            tasks.is_file(),
            "a placeholder the host filled must survive the drop"
        );
        assert!(
            project.join(".vscode").is_dir(),
            "a non-empty placeholder directory must survive the drop"
        );
        std::fs::remove_dir_all(project.join(".vscode")).expect("clean up the filled placeholder");
    }

    #[test]
    fn allow_dotenv_skips_guards_below_a_git_file() {
        let (_temp, project) = empty_project();
        std::fs::write(
            project.join(".git"),
            "gitdir: ../common/.git/worktrees/worktree\n",
        )
        .expect("create a .git file like a worktree or submodule checkout");

        let policy = Policy::new(&project, &settings_with_allow_dotenv())
            .expect("a .git file must not refuse the run");

        assert!(
            !project.join(".git/hooks").exists(),
            "no placeholder can exist beneath a .git file"
        );
        let vscode = project.join(".vscode");
        assert!(vscode.is_dir(), ".vscode must still be guarded");
        assert!(
            policy.protected.contains(&vscode),
            ".vscode must still be protected"
        );

        drop(policy);

        assert!(!vscode.exists(), ".vscode must be removed after the run");
        assert!(
            project.join(".git").is_file(),
            "the .git file must be left alone"
        );
    }

    #[test]
    fn allow_dotenv_removes_placeholders_when_policy_new_fails() {
        let (_temp, project) = empty_project();
        let mut settings = settings_with_allow_dotenv();
        settings.writable_paths = vec![std::path::PathBuf::from("/")];

        let result = Policy::new(&project, &settings);

        assert!(result.is_err(), "a broad writable root must be refused");
        assert!(
            !project.join(".vscode").exists(),
            ".vscode placeholder must be removed on error"
        );
        assert!(
            !project.join(".github").exists(),
            ".github placeholder must be removed on error"
        );
        assert!(
            !project.join(".envrc").exists(),
            ".envrc placeholder must be removed on error"
        );
    }

    #[test]
    fn wsl_detected_from_matches_microsoft_strings() {
        assert!(wsl_detected_from(
            "Linux version 5.15.153.1-microsoft-standard-WSL2 (root@build)"
        ));
        assert!(wsl_detected_from(
            "LINUX version 6.1-MICROSOFT-Win32-OpenMP"
        ));
        assert!(wsl_detected_from(
            "linux version 5.15.80.1-Microsoft-Standard-WSL2"
        ));
    }

    #[test]
    fn wsl_detected_from_rejects_non_microsoft_strings() {
        assert!(!wsl_detected_from(
            "Linux version 6.8.0-1-amd64 (debian-kernel@debian.org)"
        ));
        assert!(!wsl_detected_from(""));
        assert!(!wsl_detected_from("unknown"));
    }
}
