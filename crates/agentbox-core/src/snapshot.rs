//! Copy-and-metadata snapshots of a project, kept outside the project.
//!
//! A snapshot is a directory under a retention root containing a `tree/`
//! copy of the project and a `metadata.toml` describing the Run that made it.
//! The copy uses `symlink_metadata` throughout: symlinks are stored as links
//! and never followed, so a snapshot cannot reach outside the project.
//!
//! Nothing here prints to the terminal; failures are reported as
//! [`CoreError::Snapshot`] with the path that caused them.

use std::fmt::Display;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Description of the snapshot to capture before a sandboxed Run.
#[derive(Debug, Clone)]
pub struct SnapshotRequest {
    /// Canonical path of the real project, never the filtered FUSE view.
    pub project: PathBuf,
    /// Destination directory for the finished snapshot.
    pub final_dir: PathBuf,
    /// Root that holds all snapshots for this project.
    pub retention_root: PathBuf,
    /// Maximum number of finished snapshots to keep.
    pub retain: usize,
    /// Identifier used as the snapshot directory name.
    pub run_id: String,
    /// Unix seconds when the Run started.
    pub started_at: u64,
    /// Git HEAD of the project, when known.
    pub head: Option<String>,
    /// Isolation backend selected for the Run, when known.
    pub backend: Option<String>,
}

/// Persisted description of one snapshot, stored as `metadata.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    /// Canonical project path, as text.
    pub project: String,
    /// Directory holding the finished snapshot.
    pub final_dir: PathBuf,
    /// Root that holds all snapshots for this project.
    pub retention_root: PathBuf,
    /// Maximum number of finished snapshots to keep.
    pub retain: usize,
    /// Identifier used as the snapshot directory name.
    pub run_id: String,
    /// Unix seconds when the Run started.
    pub started_at: u64,
    /// Git HEAD of the project, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// Isolation backend selected for the Run, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

impl From<&SnapshotRequest> for SnapshotMeta {
    fn from(request: &SnapshotRequest) -> Self {
        Self {
            project: request.project.to_string_lossy().into_owned(),
            final_dir: request.final_dir.clone(),
            retention_root: request.retention_root.clone(),
            retain: request.retain,
            run_id: request.run_id.clone(),
            started_at: request.started_at,
            head: request.head.clone(),
            backend: request.backend.clone(),
        }
    }
}

/// Canonicalize *path*, resolving symlinks and `..` in every existing
/// component and appending components that do not exist yet.
///
/// A snapshot root may not exist when it is checked, so plain
/// [`Path::canonicalize`] is not enough: this resolves the longest existing
/// prefix and keeps the missing tail verbatim. The result can then be compared
/// with a canonical project root without lexical shortcuts.
///
/// # Errors
/// Returns [`CoreError::Snapshot`] when a component cannot be resolved.
pub fn canonicalize_with_missing(path: &Path) -> Result<PathBuf, CoreError> {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                match resolved.canonicalize() {
                    Ok(canonical) => resolved = canonical,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => return Err(snapshot_err(&resolved, err)),
                }
            }
        }
    }
    Ok(resolved)
}

/// Capture a snapshot as described by *request*.
///
/// The copy is assembled in a dot-prefixed temporary sibling of `final_dir`
/// and renamed into place only after every file and the metadata are written.
/// On any failure the temporary directory is removed and no child should be
/// started by the caller.
///
/// # Errors
/// Returns [`CoreError::Snapshot`] with a path-bearing message when the
/// retention root, the copy, the metadata or the final rename fails.
pub fn take(request: &SnapshotRequest) -> Result<(), CoreError> {
    let project = request
        .project
        .canonicalize()
        .map_err(|err| snapshot_err(&request.project, err))?;
    let retention = canonicalize_with_missing(&request.retention_root)?;
    if retention.starts_with(&project) {
        return Err(CoreError::Snapshot(format!(
            "snapshot directory {} resolves inside the project {}; refusing to capture",
            retention.display(),
            project.display()
        )));
    }

    let temp = request.retention_root.join(format!(
        ".snapshot-tmp-{}-{}",
        request.run_id,
        std::process::id()
    ));
    let result = build(request, &temp);
    if result.is_err() {
        match fs::remove_dir_all(&temp) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %temp.display(), error = %err, "failed to remove temporary snapshot");
            }
        }
    }
    result?;
    prune(&request.retention_root, request.retain);
    Ok(())
}

/// List finished snapshots under *retention_root*, newest directory first.
///
/// Directories whose name starts with a dot are temporary and are ignored.
/// A directory with missing or malformed metadata is skipped with a warning
/// rather than failing the whole listing.
///
/// # Errors
/// Returns [`CoreError::Snapshot`] when the retention root cannot be read.
pub fn list(retention_root: &Path) -> Result<Vec<SnapshotMeta>, CoreError> {
    let mut dirs = run_dirs(retention_root)?;
    dirs.reverse();
    let mut found = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let path = dir.join("metadata.toml");
        match fs::read_to_string(&path) {
            Ok(text) => match toml::from_str::<SnapshotMeta>(&text) {
                Ok(meta) => found.push(meta),
                Err(err) => {
                    tracing::warn!(path = %path.display(), error = %err, "skipping malformed snapshot metadata")
                }
            },
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping unreadable snapshot metadata")
            }
        }
    }
    Ok(found)
}

/// True when *retention_root* holds at least one finished, non-dot run directory.
///
/// # Errors
/// Returns [`CoreError::Snapshot`] when the retention root cannot be read.
pub fn has_run_dirs(retention_root: &Path) -> Result<bool, CoreError> {
    Ok(!run_dirs(retention_root)?.is_empty())
}

/// Assemble the snapshot in *temp* and rename it to its final directory.
fn build(request: &SnapshotRequest, temp: &Path) -> Result<(), CoreError> {
    fs::create_dir_all(&request.retention_root)
        .map_err(|err| snapshot_err(&request.retention_root, err))?;
    let project_meta = fs::symlink_metadata(&request.project)
        .map_err(|err| snapshot_err(&request.project, err))?;
    if !project_meta.is_dir() {
        return Err(CoreError::Snapshot(format!(
            "project root is not a directory: {}",
            request.project.display()
        )));
    }
    if temp.exists() {
        fs::remove_dir_all(temp).map_err(|err| snapshot_err(temp, err))?;
    }
    fs::create_dir(temp).map_err(|err| snapshot_err(temp, err))?;

    let tree = temp.join("tree");
    copy_tree(&request.project, &tree)?;

    let meta = SnapshotMeta::from(request);
    let text = toml::to_string(&meta).map_err(|err| snapshot_err(temp, err))?;
    let meta_path = temp.join("metadata.toml");
    fs::write(&meta_path, text).map_err(|err| snapshot_err(&meta_path, err))?;

    fs::rename(temp, &request.final_dir).map_err(|err| snapshot_err(&request.final_dir, err))
}

/// Recursively copy *src* into *dst* without following symlinks.
fn copy_tree(src: &Path, dst: &Path) -> Result<(), CoreError> {
    let metadata = fs::symlink_metadata(src).map_err(|err| snapshot_err(src, err))?;
    let kind = metadata.file_type();
    if kind.is_dir() {
        fs::create_dir(dst).map_err(|err| snapshot_err(dst, err))?;
        let entries = fs::read_dir(src).map_err(|err| snapshot_err(src, err))?;
        for entry in entries {
            let entry = entry.map_err(|err| snapshot_err(src, err))?;
            let name = entry.file_name();
            if name == ".git" || name.to_string_lossy().starts_with(".env") {
                continue;
            }
            // Directories named `target` are build output: never copied
            // into the snapshot (issue #48). A file or symlink named
            // `target` is still copied.
            if name == "target" && entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            copy_tree(&entry.path(), &dst.join(&name))?;
        }
    } else if kind.is_file() {
        fs::copy(src, dst).map_err(|err| snapshot_err(src, err))?;
        let mode = Permissions::from_mode(metadata.permissions().mode());
        fs::set_permissions(dst, mode).map_err(|err| snapshot_err(dst, err))?;
    } else if kind.is_symlink() {
        let target = fs::read_link(src).map_err(|err| snapshot_err(src, err))?;
        std::os::unix::fs::symlink(target, dst).map_err(|err| snapshot_err(dst, err))?;
    } else {
        tracing::warn!(path = %src.display(), "skipping unsupported file type in snapshot");
    }
    Ok(())
}

/// Finished, non-dot run directories under *retention_root*, oldest first.
fn run_dirs(retention_root: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let entries = fs::read_dir(retention_root).map_err(|err| snapshot_err(retention_root, err))?;
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| snapshot_err(retention_root, err))?;
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => dirs.push(entry.path()),
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(path = %entry.path().display(), error = %err, "skipping unreadable snapshot entry")
            }
        }
    }
    dirs.sort();
    Ok(dirs)
}

/// Remove all but the newest *retain* run directories; failures only warn.
fn prune(retention_root: &Path, retain: usize) {
    let dirs = match run_dirs(retention_root) {
        Ok(dirs) => dirs,
        Err(err) => {
            tracing::warn!(path = %retention_root.display(), error = %err, "cannot prune snapshots");
            return;
        }
    };
    let excess = dirs.len().saturating_sub(retain);
    for dir in dirs.into_iter().take(excess) {
        if let Err(err) = fs::remove_dir_all(&dir) {
            tracing::warn!(path = %dir.display(), error = %err, "cannot prune old snapshot");
        }
    }
}

/// Build a path-bearing snapshot error.
fn snapshot_err(path: &Path, err: impl Display) -> CoreError {
    CoreError::Snapshot(format!("{}: {}", path.display(), err))
}
