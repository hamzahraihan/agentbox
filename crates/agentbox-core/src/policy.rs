//! Sandbox policy: what the sandbox may touch, and how long it may run.
//!
//! A [`Policy`] is data. It is built once from CLI flags (and later from a
//! config file) and read by the backend and the runner. It owns the temporary
//! home directory it creates and removes it on drop.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::CoreError;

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
}

impl Policy {
    /// Build a policy for *project*, canonicalizing the path and creating a
    /// fresh temporary sandbox home under the system temp directory.
    ///
    /// Fails with [`CoreError::ProjectRootRefused`] when *project* cannot be
    /// canonicalized, resolves to `/`, to the user's home, to an ancestor of
    /// that home, or to a root that contains home directories. Fails with
    /// [`CoreError::SandboxHome`] when the temporary home cannot be created.
    pub fn new(
        project: impl AsRef<Path>,
        network: NetworkMode,
        timeout: Option<Duration>,
    ) -> Result<Policy, CoreError> {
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

        let sandbox_home = std::env::temp_dir().join(format!(
            "agentbox-home-{}-{}",
            std::process::id(),
            nanos_since_epoch()
        ));
        std::fs::create_dir_all(&sandbox_home).map_err(CoreError::SandboxHome)?;

        Ok(Policy {
            project,
            network,
            timeout,
            sandbox_home,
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

/// Nanoseconds since the Unix epoch, or `0` if the clock precedes it.
fn nanos_since_epoch() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0)
}
