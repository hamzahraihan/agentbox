//! Sandbox policy: what the sandbox may touch, and how long it may run.
//!
//! A [`Policy`] is data. It is built once from CLI flags (and later from a
//! config file) and read by the backend and the runner. It owns the temporary
//! home directory it creates and removes it on drop.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::Settings;
use crate::error::CoreError;

const PROTECTED_PATHS: &[&str] = &[
    ".git/hooks",
    ".git/config",
    ".vscode",
    ".envrc",
    ".github/workflows",
];

/// Network isolation mode for the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    /// Block all network access inside the sandbox.
    Off,
    /// Allow network access inside the sandbox.
    On,
}

/// Execution policy: where to run, what network mode, and how long to wait.
#[derive(Debug)]
pub struct Policy {
    /// Canonicalized project directory, the only writable root in the sandbox.
    pub project: PathBuf,
    /// Whether network access is permitted.
    pub network: NetworkMode,
    /// Optional timeout for the sandboxed process.
    pub timeout: Option<Duration>,
    /// Temporary home directory mounted as `HOME` inside the sandbox.
    pub sandbox_home: PathBuf,
    /// Existing project paths that must stay read-only.
    pub protected: Vec<PathBuf>,
    /// Existing `.env*` files that must be hidden from the child.
    pub hidden: Vec<PathBuf>,
    /// Existing `.env*` directories that must be hidden from the child.
    pub hidden_dirs: Vec<PathBuf>,
    /// Unreadable empty file mounted over each hidden file.
    pub hidden_placeholder: PathBuf,
    /// Unreadable empty directory mounted over each hidden directory.
    pub hidden_dir_placeholder: PathBuf,
    /// Whether `/mnt` must be hidden from the child under WSL.
    pub hide_mnt: bool,
}

impl Policy {
    /// Build a policy for *project*, canonicalizing the path and creating a
    /// fresh temporary sandbox home under the system temp directory.
    ///
    /// Fails with [`CoreError::ProjectRootRefused`] when *project* cannot be
    /// canonicalized, resolves to `/`, to the user's home, to an ancestor of
    /// that home, or to a root that contains home directories. Fails with
    /// [`CoreError::SandboxHome`] when the temporary home cannot be created.
    pub fn new(project: impl AsRef<Path>, settings: &Settings) -> Result<Policy, CoreError> {
        let project = project.as_ref().canonicalize().map_err(|err| {
            CoreError::ProjectRootRefused(format!("cannot canonicalize project path: {err}"))
        })?;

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
            if home.starts_with(&project) {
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

        let mut protected = Vec::new();
        for relative in PROTECTED_PATHS {
            let path = project.join(relative);
            if path.exists() {
                protected.push(path.canonicalize().map_err(|err| {
                    CoreError::ProjectRootRefused(format!("cannot canonicalize {relative}: {err}"))
                })?);
            }
        }
        let hide_mnt = wsl_detected() && !settings.allow_mnt;

        let sandbox_home = std::env::temp_dir().join(format!(
            "agentbox-home-{}-{}",
            std::process::id(),
            nanos_since_epoch()
        ));
        std::fs::create_dir_all(&sandbox_home).map_err(CoreError::SandboxHome)?;

        let hidden_placeholder = sandbox_home.join(".agentbox-hidden");
        std::fs::write(&hidden_placeholder, b"").map_err(CoreError::SandboxHome)?;
        std::fs::set_permissions(&hidden_placeholder, std::fs::Permissions::from_mode(0o000))
            .map_err(CoreError::SandboxHome)?;
        let hidden_dir_placeholder = sandbox_home.join(".agentbox-hidden-dir");
        std::fs::create_dir_all(&hidden_dir_placeholder).map_err(CoreError::SandboxHome)?;
        std::fs::set_permissions(
            &hidden_dir_placeholder,
            std::fs::Permissions::from_mode(0o000),
        )
        .map_err(CoreError::SandboxHome)?;

        let (hidden, hidden_dirs) = if settings.allow_dotenv {
            (Vec::new(), Vec::new())
        } else {
            let mut hidden_files = Vec::new();
            let mut hidden_directories = Vec::new();
            collect_hidden(&project, &mut hidden_files, &mut hidden_directories)?;
            (hidden_files, hidden_directories)
        };

        Ok(Policy {
            project,
            network: settings.network,
            timeout: settings.timeout,
            sandbox_home,
            protected,
            hidden,
            hidden_dirs,
            hidden_placeholder,
            hidden_dir_placeholder,
            hide_mnt,
        })
    }
}

impl Drop for Policy {
    fn drop(&mut self) {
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

fn collect_hidden(
    dir: &Path,
    files: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> Result<(), CoreError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|err| CoreError::ProjectRootRefused(format!("cannot list project: {err}")))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let canonical = path.canonicalize().map_err(|err| {
            CoreError::ProjectRootRefused(format!("cannot canonicalize {name}: {err}"))
        })?;
        if name.starts_with(".env") {
            if kind.is_dir() {
                dirs.push(canonical);
            } else {
                files.push(canonical);
            }
            continue;
        }
        if kind.is_dir() && name != ".git" {
            collect_hidden(&path, files, dirs)?;
        }
    }
    Ok(())
}

fn wsl_detected() -> bool {
    std::fs::read_to_string("/proc/version")
        .map(|contents| contents.to_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

/// Nanoseconds since the Unix epoch, or `0` if the clock precedes it.
fn nanos_since_epoch() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0)
}
