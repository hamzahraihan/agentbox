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

/// How a protected path's placeholder is materialized when the path is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtectedKind {
    File,
    Dir,
}

/// One project-relative path that must stay read-only inside the sandbox.
struct ProtectedPath {
    /// Path relative to the project root.
    relative: &'static str,
    /// Placeholder kind created when the path does not exist yet.
    kind: ProtectedKind,
    /// Whether the path is protected only when the project already has a
    /// `.git`, so `git init` in a fresh project stays possible in the filtered
    /// view.
    git_dependent: bool,
}

const PROTECTED_PATHS: &[ProtectedPath] = &[
    ProtectedPath {
        relative: ".git/hooks",
        kind: ProtectedKind::Dir,
        git_dependent: true,
    },
    ProtectedPath {
        relative: ".git/config",
        kind: ProtectedKind::File,
        git_dependent: true,
    },
    ProtectedPath {
        relative: ".vscode",
        kind: ProtectedKind::Dir,
        git_dependent: false,
    },
    ProtectedPath {
        relative: ".envrc",
        kind: ProtectedKind::File,
        git_dependent: false,
    },
    ProtectedPath {
        relative: ".github/workflows",
        kind: ProtectedKind::Dir,
        git_dependent: false,
    },
];

/// True when a project-relative path is one of the protected paths or sits
/// below one of them.
pub fn is_protected_relative(path: &Path) -> bool {
    PROTECTED_PATHS
        .iter()
        .any(|entry| path.starts_with(Path::new(entry.relative)))
}

/// Project-relative protected paths a filtered view must refuse to create,
/// even when they do not exist yet. `.git` entries are included only when the
/// project already has a `.git`, so `git init` in a fresh project stays
/// possible; a freshly created repository is the child's own and does not
/// shadow the user's hooks or config.
pub fn protected_relatives(project: &Path) -> Vec<PathBuf> {
    let git_exists = project.join(".git").exists();
    PROTECTED_PATHS
        .iter()
        .filter(|entry| git_exists || !entry.git_dependent)
        .map(|entry| PathBuf::from(entry.relative))
        .collect()
}

/// Remove placeholder entries, deepest path first so a directory placeholder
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

/// What [`create_protected_placeholders`] recorded: the paths it created on
/// disk, for [`remove_placeholders`], and their canonical protected forms.
#[derive(Default)]
struct Placeholders {
    created: Vec<PathBuf>,
    protected: Vec<PathBuf>,
}

/// Create placeholder entries for protected project paths that do not exist yet.
///
/// Without the filtered project view (`--allow-dotenv`, overlay), nothing else
/// stops the child from creating a hook, task or workflow file that would run
/// on the host later. Creating the absent paths here lets the same
/// mount/Landlock machinery protect them on every backend. Every path created
/// is recorded in [`Placeholders::created`] so the caller can remove it
/// again, and its canonical path is appended to [`Placeholders::protected`].
///
/// It walks all [`PROTECTED_PATHS`] rather than [`protected_relatives`]: that
/// set hides `.git/hooks` and `.git/config` while a project has no `.git`,
/// because the FUSE view refuses absent `.git` paths dynamically. This backend
/// has no such dynamic refusal, so an absent `.git` needs real placeholders
/// from the start. The tradeoff is deliberate: with `--allow-dotenv` in a
/// fresh project `git init` now fails, because `.git/hooks` is a read-only
/// placeholder directory and `.git/config` a placeholder file (verified by a
/// probe). Security over convenience; the filtered-view (FUSE) backend still
/// allows `git init`, since it refuses `.git` mutations dynamically.
///
/// A relative path beneath a `.git` regular file (worktree or submodule
/// checkout) is skipped: its real hooks and config live in the common dir
/// outside the project. A symlinked ancestor is followed only when it resolves
/// to a directory inside the project; otherwise that relative path is skipped
/// and no placeholder is written through the link.
///
/// On error the caller is responsible for passing the recorded created paths
/// to [`remove_placeholders`].
fn create_protected_placeholders(
    project: &Path,
    placeholders: &mut Placeholders,
) -> Result<(), CoreError> {
    'relative: for entry in PROTECTED_PATHS {
        let relative = Path::new(entry.relative);
        let abs = project.join(relative);
        if std::fs::symlink_metadata(&abs).is_ok() {
            continue;
        }

        // Walk from the project root. Only an ancestor that resolves inside
        // the project may receive a placeholder: a dangling symlink, a symlink
        // to a file, or one escaping the project is skipped. Nothing is
        // written through such a link on the host, and an outside target is
        // not writable inside the sandbox anyway.
        let mut to_create = Vec::new();
        let mut cur = project.to_path_buf();
        for component in relative.components() {
            cur.push(component);
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        match std::fs::canonicalize(&cur) {
                            Ok(canonical)
                                if canonical.starts_with(project) && canonical.is_dir() => {}
                            _ => continue 'relative,
                        }
                    } else if !meta.is_dir() {
                        // Nothing can be created beneath a file (ENOTDIR), and a
                        // `.git` file (worktree or submodule) means the real
                        // hooks and config live in the common dir outside the
                        // project, so there is nothing here to protect.
                        continue 'relative;
                    }
                }
                Err(_) => to_create.push(cur.clone()),
            }
        }

        // Record the paths before creating them so a partial failure still
        // cleans up ancestors that were made for this placeholder.
        placeholders.created.extend(to_create);

        let result = if entry.kind == ProtectedKind::Dir {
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
            return Err(CoreError::ProtectedPath(format!(
                "cannot create protected path {}: {err}",
                relative.display()
            )));
        }

        match abs.canonicalize() {
            Ok(canonical) if canonical.starts_with(project) => {
                placeholders.protected.push(canonical);
            }
            _ => {
                return Err(CoreError::ProtectedPath(format!(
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
    /// Whether [`Policy::activate_protected_placeholders`] should create
    /// placeholders for protected project paths that did not exist yet
    /// (`allow_dotenv` disables the filtered view that would refuse them).
    placeholders_wanted: bool,
    /// Whether [`Policy::activate_protected_placeholders`] has already run.
    protected_placeholders_active: bool,
    /// Placeholder paths [`Policy::activate_protected_placeholders`] created
    /// for protected project paths that did not exist yet while `allow_dotenv`
    /// is set (so no filtered view refuses their creation). Removed on drop
    /// only while still empty or zero-length.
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
    /// With `allow_dotenv` set no filtered project view runs, so the policy
    /// remembers to create placeholder entries for protected project paths
    /// that do not exist yet. Creation is deferred to
    /// [`Policy::activate_protected_placeholders`] so resolving a Run creates
    /// no filesystem state; that method adds the placeholders to
    /// [`Policy::protected`], and they are removed on drop while still empty.
    pub fn new(project: impl AsRef<Path>, settings: &Settings) -> Result<Policy, CoreError> {
        let project = canonicalize_project(project.as_ref())?;
        validate_project_root(&project)?;

        let mut protected = Vec::new();
        for entry in PROTECTED_PATHS {
            let relative = entry.relative;
            let path = project.join(relative);
            if !path.exists() {
                continue;
            }
            let canonical = path.canonicalize().map_err(|err| {
                CoreError::ProjectRootRefused(format!("cannot canonicalize {relative}: {err}"))
            })?;
            // A protected path may be a symlink whose target lives outside the
            // project (for example a `.vscode` shared with another checkout).
            // Do not protect that outside target: the Run does not own it, the
            // read-only root and the filtered view already deny writes there,
            // and refusing the Run would break a legitimate shared directory.
            if !canonical.starts_with(&project) {
                continue;
            }
            protected.push(canonical);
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

        Ok(Policy {
            project,
            network: settings.network,
            proxy: settings.proxy.clone(),
            timeout: settings.timeout,
            sandbox_home,
            sandbox_home_active: false,
            sandbox_home_owned,
            placeholders_wanted: settings.allow_dotenv,
            protected_placeholders_active: false,
            placeholders: Vec::new(),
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

    /// Create the placeholder entries that [`Policy::new`] deferred for
    /// protected project paths that do not exist yet, and add their canonical
    /// paths to [`Policy::protected`].
    ///
    /// Must be called before the policy is handed to a backend, which mounts
    /// [`Policy::protected`] read-only. Does nothing when `allow_dotenv` was
    /// not set, and repeated calls are harmless. Created placeholders are
    /// removed when the policy is dropped while they are still empty. Fails
    /// with [`CoreError::ProtectedPath`] when a placeholder cannot be created
    /// or does not resolve inside the project; any placeholder already created
    /// by the failed call is removed before returning the error.
    pub fn activate_protected_placeholders(&mut self) -> Result<(), CoreError> {
        if self.protected_placeholders_active {
            return Ok(());
        }
        if !self.placeholders_wanted {
            self.protected_placeholders_active = true;
            return Ok(());
        }
        let mut placeholders = Placeholders::default();
        if let Err(err) = create_protected_placeholders(&self.project, &mut placeholders) {
            remove_placeholders(&placeholders.created);
            return Err(err);
        }
        self.placeholders = placeholders.created;
        let overlay_root = if self.view_is_fuse {
            None
        } else {
            self.project_view.as_deref()
        };
        for path in placeholders.protected {
            let path = overlay_root
                .and_then(|root| {
                    path.strip_prefix(&self.project)
                        .ok()
                        .map(|rel| root.join(rel))
                })
                .unwrap_or(path);
            self.protected.push(path);
        }
        self.protected_placeholders_active = true;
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
    use crate::error::CoreError;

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

    fn activated_policy(project: &std::path::Path, settings: &Settings) -> Policy {
        let mut policy = Policy::new(project, settings).expect("build a policy");
        policy
            .activate_protected_placeholders()
            .expect("activate protected placeholders");
        policy
    }

    #[test]
    fn policy_new_creates_no_placeholders() {
        let (_temp, project) = empty_project();

        let policy = Policy::new(&project, &settings_with_allow_dotenv())
            .expect("build a policy for a fresh project");

        for relative in [
            ".git/hooks",
            ".git/config",
            ".vscode",
            ".envrc",
            ".github/workflows",
        ] {
            assert!(
                std::fs::symlink_metadata(project.join(relative)).is_err(),
                "{relative} must not exist before activation"
            );
        }
        assert!(
            !project.join(".git").exists(),
            "Policy::new must not create the .git placeholder tree"
        );
        assert!(
            !project.join(".github").exists(),
            "Policy::new must not create the .github placeholder ancestor"
        );
        assert!(
            policy.protected.is_empty(),
            "Policy::new must not add absent paths to protected: {:?}",
            policy.protected
        );
    }

    #[test]
    fn allow_dotenv_protects_absent_paths_with_removed_placeholders() {
        let (_temp, project) = empty_project();
        let policy = activated_policy(&project, &settings_with_allow_dotenv());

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
        let policy = activated_policy(&project, &settings_with_allow_dotenv());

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
    fn allow_dotenv_skips_protected_paths_below_a_git_file() {
        let (_temp, project) = empty_project();
        std::fs::write(
            project.join(".git"),
            "gitdir: ../common/.git/worktrees/worktree\n",
        )
        .expect("create a .git file like a worktree or submodule checkout");

        let policy = activated_policy(&project, &settings_with_allow_dotenv());

        assert!(
            !project.join(".git/hooks").exists(),
            "no placeholder can exist beneath a .git file"
        );
        let vscode = project.join(".vscode");
        assert!(vscode.is_dir(), ".vscode must still be protected");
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
    fn allow_dotenv_removes_placeholders_when_activation_fails() {
        // SAFETY: geteuid has no side effects and only reports this process's
        // effective user id.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skip: running as root bypasses directory permissions");
            return;
        }
        let (_temp, project) = empty_project();
        // A read-only .github lets the earlier placeholders (.git, .vscode,
        // .envrc) succeed and makes the final .github/workflows creation fail.
        let github = project.join(".github");
        std::fs::create_dir_all(&github).expect("create the .github directory");
        std::fs::set_permissions(&github, std::os::unix::fs::PermissionsExt::from_mode(0o555))
            .expect("make .github read-only");

        let mut policy = Policy::new(&project, &settings_with_allow_dotenv())
            .expect("build a policy for a fresh project");
        let result = policy.activate_protected_placeholders();

        assert!(
            matches!(result, Err(CoreError::ProtectedPath(_))),
            "an uncreatable protected path must fail with ProtectedPath: {result:?}"
        );
        assert!(
            !project.join(".vscode").exists(),
            ".vscode placeholder must be removed on error"
        );
        assert!(
            !project.join(".envrc").exists(),
            ".envrc placeholder must be removed on error"
        );
        assert!(
            !project.join(".git").exists(),
            ".git placeholders must be removed on error"
        );
        assert!(
            github.is_dir(),
            "the pre-existing .github directory must be left alone"
        );
        std::fs::set_permissions(&github, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("restore .github permissions for cleanup");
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

    fn project_with_outside(temp: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let project = temp.path().join("project");
        std::fs::create_dir_all(&project).expect("create the project directory");
        let project = project.canonicalize().expect("canonicalize the project");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).expect("create the outside directory");
        let outside = outside
            .canonicalize()
            .expect("canonicalize the outside directory");
        (project, outside)
    }

    #[test]
    fn allow_dotenv_skips_a_protected_symlink_to_an_outside_directory() {
        let temp = tempfile::tempdir().expect("create a temporary root");
        let (project, outside) = project_with_outside(&temp);
        std::os::unix::fs::symlink(&outside, project.join(".vscode"))
            .expect("symlink .vscode to the outside directory");

        let policy = activated_policy(&project, &settings_with_allow_dotenv());

        assert!(
            policy
                .protected
                .iter()
                .all(|path| !path.starts_with(&outside)),
            "no protected path may resolve into the outside target: {:?}",
            policy.protected
        );
        let mut entries = std::fs::read_dir(&outside).expect("list the outside directory");
        assert!(
            entries.next().is_none(),
            "no placeholder may be written through the outside symlink"
        );
    }

    #[test]
    fn allow_dotenv_places_the_workflow_protection_through_an_inside_symlink() {
        let temp = tempfile::tempdir().expect("create a temporary root");
        let (project, _outside) = project_with_outside(&temp);
        let inner = project.join("inner");
        std::fs::create_dir_all(&inner).expect("create the inside target directory");
        std::os::unix::fs::symlink(&inner, project.join(".github"))
            .expect("symlink .github to an inside directory");

        let policy = activated_policy(&project, &settings_with_allow_dotenv());

        let workflows = inner.join("workflows");
        assert!(
            workflows.is_dir(),
            "the placeholder must be created inside the project"
        );
        assert!(
            policy.protected.contains(&workflows),
            "the canonical placeholder must be protected: {:?}",
            policy.protected
        );

        drop(policy);

        assert!(
            !workflows.exists(),
            "the placeholder must be removed on drop"
        );
        assert!(
            project.join(".github").is_symlink(),
            "the symlink itself must survive the drop"
        );
        assert!(
            inner.is_dir(),
            "the inside target directory must survive the drop"
        );
    }

    #[test]
    fn allow_dotenv_skips_the_workflow_protection_symlinked_outside() {
        let temp = tempfile::tempdir().expect("create a temporary root");
        let (project, outside) = project_with_outside(&temp);
        std::os::unix::fs::symlink(&outside, project.join(".github"))
            .expect("symlink .github to the outside directory");

        let policy = activated_policy(&project, &settings_with_allow_dotenv());

        assert!(
            !outside.join("workflows").exists(),
            "no workflow placeholder may be written outside the project"
        );
        assert!(
            policy
                .protected
                .iter()
                .all(|path| !path.starts_with(&outside)),
            "no protected path may resolve into the outside target: {:?}",
            policy.protected
        );
        let vscode = project.join(".vscode");
        assert!(
            vscode.is_dir(),
            "other protected placeholders must still be placed"
        );
        assert!(
            policy.protected.contains(&vscode),
            ".vscode must still be protected"
        );
    }

    #[test]
    fn allow_dotenv_protects_an_absent_git_directory() {
        let (_temp, project) = empty_project();
        let policy = activated_policy(&project, &settings_with_allow_dotenv());

        let hooks = project.join(".git/hooks");
        let config = project.join(".git/config");
        assert!(
            hooks.is_dir(),
            ".git/hooks must exist as a directory placeholder"
        );
        assert!(
            config.is_file(),
            ".git/config must exist as a file placeholder"
        );
        assert!(
            policy.protected.contains(&hooks),
            ".git/hooks must be protected: {:?}",
            policy.protected
        );
        assert!(
            policy.protected.contains(&config),
            ".git/config must be protected: {:?}",
            policy.protected
        );

        drop(policy);

        assert!(
            !project.join(".git").exists(),
            "the .git placeholder tree must be removed entirely on drop"
        );
    }
}
