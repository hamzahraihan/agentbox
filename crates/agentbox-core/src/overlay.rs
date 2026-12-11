//! Overlay copies, change detection and reviewed apply.
//!
//! An overlay run works on a plain copy of the project so the live folder is
//! untouched until the user reviews the result. Each run directory holds a
//! pristine `base/`, a `work/` copy the child may edit, and `metadata.toml`.
//! Symlinks stay links, Unix modes and empty directories survive the copy, and
//! `.env*` entries are never captured. Nothing here prints to the terminal.

use std::collections::BTreeMap;
use std::fs::{self, Metadata, Permissions};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::policy::{is_protected_relative, is_suspicious_relative};
use crate::snapshot::canonicalize_with_missing;

/// How one project-relative path differs between two overlay trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayChangeKind {
    /// Present in the other tree but not in the base tree.
    Added,
    /// Present in both trees with different content, mode or link target.
    Modified,
    /// Present in the base tree but not in the other tree.
    Deleted,
}

/// One project-relative path that differs between two overlay trees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayChange {
    /// Project-relative path of the changed entry.
    pub path: PathBuf,
    /// Nature of the change.
    pub kind: OverlayChangeKind,
}

/// Persisted description of one overlay run, stored as `metadata.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayMeta {
    /// Canonical path of the live project the overlay was taken from.
    pub project: PathBuf,
    /// Identifier used as the overlay directory name.
    pub run_id: String,
    /// Unix seconds when the overlay was created.
    pub created_at: u64,
    /// Git HEAD of the project, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// Isolation backend selected for the run, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

/// Result of merging an overlay work copy into the live project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayOutcome {
    /// All work changes were copied into the live project.
    Applied(usize),
    /// Live paths diverged from the baseline and were not resolved by hand.
    Conflict(Vec<PathBuf>),
    /// A protected or suspicious work change was refused; nothing was written.
    Refused(PathBuf),
}

/// Create an overlay under *run_dir* from a full copy of *project*.
///
/// The pristine copy goes to `run_dir/base` and the child's copy to
/// `run_dir/work`; `metadata.toml` describes the run. Entries whose name starts
/// with `.env` are excluded at every depth, while `.git` is included so git
/// works inside the overlay. Symlinks, modes and empty directories are kept.
/// The directory is assembled in dot-temp siblings and renamed into place, so
/// a failed copy leaves no half-built overlay. Refuses when *run_dir* resolves
/// inside *project*.
pub fn create(
    project: &Path,
    run_dir: &Path,
    run_id: &str,
    head: Option<String>,
    backend: Option<String>,
) -> Result<(), CoreError> {
    let project = project.canonicalize().map_err(|err| {
        CoreError::Overlay(format!(
            "cannot canonicalize project {}: {err}",
            project.display()
        ))
    })?;
    let resolved = canonicalize_with_missing(run_dir)
        .map_err(|err| CoreError::Overlay(format!("cannot resolve overlay directory: {err}")))?;
    if resolved.starts_with(&project) {
        return Err(CoreError::Overlay(format!(
            "overlay directory {} resolves inside the project {}; refusing to create",
            resolved.display(),
            project.display()
        )));
    }

    fs::create_dir_all(run_dir).map_err(CoreError::Io)?;
    let base_tmp = run_dir.join(format!(".base-tmp-{}", std::process::id()));
    let work_tmp = run_dir.join(format!(".work-tmp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base_tmp);
    let _ = fs::remove_dir_all(&work_tmp);

    let result = (|| {
        copy_tree(&project, &base_tmp)?;
        copy_tree(&base_tmp, &work_tmp)?;

        let base = run_dir.join("base");
        let work = run_dir.join("work");
        if base.exists() {
            fs::remove_dir_all(&base).map_err(CoreError::Io)?;
        }
        if work.exists() {
            fs::remove_dir_all(&work).map_err(CoreError::Io)?;
        }
        fs::rename(&base_tmp, &base).map_err(CoreError::Io)?;
        fs::rename(&work_tmp, &work).map_err(CoreError::Io)?;

        let meta = OverlayMeta {
            project: project.clone(),
            run_id: run_id.to_string(),
            created_at: unix_seconds(),
            head,
            backend,
        };
        let text = toml::to_string(&meta).map_err(|err| {
            CoreError::Overlay(format!("cannot serialize overlay metadata: {err}"))
        })?;
        fs::write(run_dir.join("metadata.toml"), text).map_err(CoreError::Io)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&base_tmp);
        let _ = fs::remove_dir_all(&work_tmp);
    }
    result
}

/// Read and validate the metadata of the overlay under *run_dir*.
pub fn load(run_dir: &Path) -> Result<OverlayMeta, CoreError> {
    let path = run_dir.join("metadata.toml");
    let text = fs::read_to_string(&path)
        .map_err(|err| CoreError::Overlay(format!("cannot read {}: {err}", path.display())))?;
    let meta: OverlayMeta = toml::from_str(&text).map_err(|err| {
        CoreError::Overlay(format!(
            "invalid overlay metadata {}: {err}",
            path.display()
        ))
    })?;
    if !meta.project.is_absolute() {
        return Err(CoreError::Overlay(format!(
            "overlay project path is not absolute: {}",
            meta.project.display()
        )));
    }
    Ok(meta)
}

/// Which entries a fingerprint walk should record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Diff scope: skip `.git` internals entirely; `.git` paths that are
    /// protected (e.g. `.git/hooks/pre-commit`, `.git/config`) are still
    /// recorded so a live edit to a protected git file shows up as a change.
    Diff,
    /// Conflict scope: record `.git` files and directories, and emit a
    /// directory fingerprint so a newly created or removed directory counts
    /// as a project change.
    Conflict,
}

/// Compute the list of changes between two overlay trees.
///
/// Both trees are walked with [`Scope::Diff`], which skips `.git` internals
/// and `.env*` files (except the protected `.envrc`) at every depth. Protected
/// `.git` files are still detected: a live edit to `.git/hooks/pre-commit`
/// appears as a `Modified` change, so the caller can refuse it.
pub fn changes(base: &Path, other: &Path) -> Result<Vec<OverlayChange>, CoreError> {
    changes_with_scope(base, other, Scope::Diff)
}

/// Merge the work copy into the live project after checking for divergence.
///
/// A protected or suspicious work change is refused before anything is
/// written. A live change is resolved when its fingerprint matches the work
/// fingerprint for the same path; any unresolved live change is a conflict and
/// blocks the whole apply. Otherwise every work change is copied into the live
/// project, preserving modes and symlinks and removing deleted paths. `.git`
/// and `.env*` paths are never written.
pub fn apply(base: &Path, work: &Path, live: &Path) -> Result<OverlayOutcome, CoreError> {
    let work_changes = changes(base, work)?;
    for change in &work_changes {
        if is_protected_relative(&change.path) || is_suspicious_relative(&change.path).is_some() {
            return Ok(OverlayOutcome::Refused(change.path.clone()));
        }
    }

    let live_changes = changes_with_scope(base, live, Scope::Conflict)?;
    let work_map = fingerprints_with_scope(work, Scope::Conflict)?;
    let live_map = fingerprints_with_scope(live, Scope::Conflict)?;
    let mut conflicts = Vec::new();
    for change in &live_changes {
        if live_map.get(&change.path) != work_map.get(&change.path) {
            conflicts.push(change.path.clone());
        }
    }
    if !conflicts.is_empty() {
        return Ok(OverlayOutcome::Conflict(conflicts));
    }

    let mut applied = 0;
    for change in &work_changes {
        let rel = &change.path;
        if forbidden_write(rel) {
            continue;
        }
        match change.kind {
            OverlayChangeKind::Added | OverlayChangeKind::Modified => {
                write_entry(&work.join(rel), &live.join(rel))?;
            }
            OverlayChangeKind::Deleted => remove_path(&live.join(rel))?,
        }
        applied += 1;
    }
    Ok(OverlayOutcome::Applied(applied))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    kind: u8,
    hash: u64,
    executable: bool,
}

/// Fingerprint a tree with the given [`Scope`] and return the result.
fn fingerprints_with_scope(
    root: &Path,
    scope: Scope,
) -> Result<BTreeMap<PathBuf, Fingerprint>, CoreError> {
    let mut out = BTreeMap::new();
    collect_with_scope(root, Path::new(""), scope, &mut out)?;
    Ok(out)
}

fn collect_with_scope(
    root: &Path,
    rel: &Path,
    scope: Scope,
    out: &mut BTreeMap<PathBuf, Fingerprint>,
) -> Result<(), CoreError> {
    let entries = fs::read_dir(root.join(rel)).map_err(CoreError::Io)?;
    for entry in entries {
        let entry = entry.map_err(CoreError::Io)?;
        let name = entry.file_name();
        let text = name.to_string_lossy();
        let is_git = text == ".git";
        let is_env = text.starts_with(".env") && text != ".envrc";

        // Both scopes skip `.env*` at every depth; `.envrc` is protected and
        // must remain classifiable.
        if is_env {
            continue;
        }
        // The overlay never captures `.envrc`, so a pre-existing live file
        // must not look like a concurrent change. Diff scope still reports it.
        if text == ".envrc" && matches!(scope, Scope::Conflict) {
            continue;
        }
        // `target` directories are build output: never fingerprinted or
        // recursed into, in either scope (issue #48).
        if text == "target" {
            let meta = fs::symlink_metadata(entry.path()).map_err(CoreError::Io)?;
            if meta.is_dir() {
                continue;
            }
        }

        let child = rel.join(&name);

        match scope {
            Scope::Diff => {
                // Recurse into `.git` but only record files that are
                // protected (e.g. `.git/hooks/pre-commit`, `.git/config`);
                // skip all other `.git` internals so a bulk update of
                // `.git/objects` does not produce hundreds of changes.
                if is_git {
                    let meta = fs::symlink_metadata(entry.path()).map_err(CoreError::Io)?;
                    if meta.is_dir() {
                        collect_git_with_scope(root, &child, out)?;
                    }
                    continue;
                }
                let meta = fs::symlink_metadata(entry.path()).map_err(CoreError::Io)?;
                if meta.is_dir() {
                    collect_with_scope(root, &child, scope, out)?;
                } else if let Some(fp) = fingerprint(&entry.path(), &meta)? {
                    out.insert(child, fp);
                }
            }
            Scope::Conflict => {
                // Record every entry, including `.git` files/dirs and
                // top-level directories, so a new or removed directory
                // counts as a project change.
                let meta = fs::symlink_metadata(entry.path()).map_err(CoreError::Io)?;
                if meta.is_dir() {
                    out.insert(
                        child.clone(),
                        Fingerprint {
                            kind: 2,
                            hash: 0,
                            executable: false,
                        },
                    );
                    collect_with_scope(root, &child, scope, out)?;
                } else if let Some(fp) = fingerprint(&entry.path(), &meta)? {
                    out.insert(child, fp);
                }
            }
        }
    }
    Ok(())
}

/// Recurse into `.git` and record only protected files; skip everything else.
fn collect_git_with_scope(
    root: &Path,
    rel: &Path,
    out: &mut BTreeMap<PathBuf, Fingerprint>,
) -> Result<(), CoreError> {
    let entries = fs::read_dir(root.join(rel)).map_err(CoreError::Io)?;
    for entry in entries {
        let entry = entry.map_err(CoreError::Io)?;
        let name = entry.file_name();
        let child = rel.join(&name);
        let meta = fs::symlink_metadata(entry.path()).map_err(CoreError::Io)?;
        if meta.is_dir() {
            collect_git_with_scope(root, &child, out)?;
        } else if is_protected_relative(&child) {
            if let Some(fp) = fingerprint(&entry.path(), &meta)? {
                out.insert(child, fp);
            }
        }
    }
    Ok(())
}

/// Compute the list of changes between two trees using the given [`Scope`].
fn changes_with_scope(
    base: &Path,
    other: &Path,
    scope: Scope,
) -> Result<Vec<OverlayChange>, CoreError> {
    let base_map = fingerprints_with_scope(base, scope)?;
    let other_map = fingerprints_with_scope(other, scope)?;
    let mut out = Vec::new();
    for (path, before) in &base_map {
        match other_map.get(path) {
            None => out.push(OverlayChange {
                path: path.clone(),
                kind: OverlayChangeKind::Deleted,
            }),
            Some(after) if after != before => out.push(OverlayChange {
                path: path.clone(),
                kind: OverlayChangeKind::Modified,
            }),
            Some(_) => {}
        }
    }
    for path in other_map.keys() {
        if !base_map.contains_key(path) {
            out.push(OverlayChange {
                path: path.clone(),
                kind: OverlayChangeKind::Added,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

fn fingerprint(path: &Path, meta: &Metadata) -> Result<Option<Fingerprint>, CoreError> {
    let kind = meta.file_type();
    if kind.is_symlink() {
        let target = fs::read_link(path).map_err(CoreError::Io)?;
        return Ok(Some(Fingerprint {
            kind: 1,
            hash: fnv1a(target.as_os_str().as_encoded_bytes()),
            executable: false,
        }));
    }
    if kind.is_file() {
        let bytes = fs::read(path).map_err(CoreError::Io)?;
        return Ok(Some(Fingerprint {
            kind: 0,
            hash: fnv1a(&bytes),
            executable: meta.permissions().mode() & 0o111 != 0,
        }));
    }
    Ok(None)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), CoreError> {
    let meta = fs::symlink_metadata(src).map_err(CoreError::Io)?;
    if meta.is_dir() {
        fs::create_dir(dst).map_err(CoreError::Io)?;
        for entry in fs::read_dir(src).map_err(CoreError::Io)? {
            let entry = entry.map_err(CoreError::Io)?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".env") {
                continue;
            }
            // Directories named `target` are build output: never copied
            // into the overlay (issue #48). The child can still create
            // one inside the work copy.
            if name == "target" && entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            copy_tree(&entry.path(), &dst.join(&name))?;
        }
        fs::set_permissions(dst, Permissions::from_mode(meta.permissions().mode()))
            .map_err(CoreError::Io)?;
    } else if meta.is_file() {
        fs::copy(src, dst).map_err(CoreError::Io)?;
        fs::set_permissions(dst, Permissions::from_mode(meta.permissions().mode()))
            .map_err(CoreError::Io)?;
    } else if meta.file_type().is_symlink() {
        let target = fs::read_link(src).map_err(CoreError::Io)?;
        symlink(target, dst).map_err(CoreError::Io)?;
    } else {
        tracing::warn!(path = %src.display(), "skipping unsupported file type in overlay copy");
    }
    Ok(())
}

fn forbidden_write(rel: &Path) -> bool {
    rel.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        name == ".git" || name == "target" || name.starts_with(".env")
    })
}

fn write_entry(src: &Path, dst: &Path) -> Result<(), CoreError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(CoreError::Io)?;
    }
    remove_path(dst)?;
    let meta = fs::symlink_metadata(src).map_err(CoreError::Io)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src).map_err(CoreError::Io)?;
        symlink(target, dst).map_err(CoreError::Io)?;
    } else if meta.is_file() {
        fs::copy(src, dst).map_err(CoreError::Io)?;
        fs::set_permissions(dst, Permissions::from_mode(meta.permissions().mode()))
            .map_err(CoreError::Io)?;
    } else {
        return Err(CoreError::Overlay(format!(
            "unsupported overlay entry: {}",
            src.display()
        )));
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<(), CoreError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(CoreError::Io(err)),
    };
    if meta.is_dir() {
        fs::remove_dir_all(path).map_err(CoreError::Io)
    } else {
        fs::remove_file(path).map_err(CoreError::Io)
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}
