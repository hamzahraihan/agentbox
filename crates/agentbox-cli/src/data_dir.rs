//! Snapshot and overlay data-directory helpers.
//!
//! Snapshots and overlays live under `$HOME`, outside the project, so a
//! sandboxed run cannot rewrite its own history. The config-side violation log
//! stays under `$HOME/.config/agentbox/`; this data-side root is deliberately
//! separate.

use std::path::{Path, PathBuf};

use agentbox_core::snapshot::canonicalize_with_missing;

/// Resolve the canonical snapshot root at `$HOME/.local/share/agentbox/snapshots`.
///
/// `HOME` is canonicalized component by component, so a symlink or `..` in it
/// cannot make the root resolve inside the project. Missing trailing
/// directories are appended to the nearest existing canonical ancestor.
///
/// # Errors
/// Returns a clear error when `HOME` is unset, empty, relative, or cannot be
/// resolved. A relative `HOME` is refused because it would resolve against the
/// process working directory, which is the project during a Run.
pub fn canonical_snapshots_root() -> Result<PathBuf, String> {
    canonical_data_root("snapshots", "snapshot")
}

/// Resolve the canonical overlay root at `$HOME/.local/share/agentbox/overlays`.
///
/// Uses the same component-by-component `HOME` canonicalization as
/// [`canonical_snapshots_root`], so a symlink or `..` in `HOME` cannot make the
/// overlay root resolve inside the project.
///
/// # Errors
/// Returns a clear error when `HOME` is unset, empty, relative, or cannot be
/// resolved.
pub fn canonical_overlays_root() -> Result<PathBuf, String> {
    canonical_data_root("overlays", "overlay")
}

/// Resolve the canonical filtered-view root at `$HOME/.local/share/agentbox/views`.
///
/// A FUSE view must not live under `/tmp`. Bubblewrap mounts a private tmpfs
/// over `/tmp`, which covers any mountpoint below it and makes the mount layer
/// remount a path that no longer resolves to the FUSE mount. Two concurrent
/// Runs then poison each other's setup with `EINVAL`.
///
/// # Errors
/// Returns a clear error when `HOME` is unset, empty, relative, or cannot be
/// resolved.
pub fn canonical_views_root() -> Result<PathBuf, String> {
    canonical_data_root("views", "filtered view")
}

/// Resolve the canonical daemon-run root at `$HOME/.local/share/agentbox/runs`.
///
/// A daemon Run is host-side state, so it uses the same component-by-component
/// `HOME` canonicalization as snapshots and overlays.
///
/// # Errors
/// Returns a clear error when `HOME` is unset, empty, relative, or cannot be
/// resolved.
pub fn canonical_runs_root() -> Result<PathBuf, String> {
    canonical_data_root("runs", "run")
}

fn canonical_data_root(leaf: &str, label: &str) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("HOME is not set; cannot locate the {label} directory"))?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err(format!(
            "HOME must be an absolute path to locate {label}s: {}",
            home.display()
        ));
    }
    let raw = home
        .join(".local")
        .join("share")
        .join("agentbox")
        .join(leaf);
    canonicalize_with_missing(&raw).map_err(|err| err.to_string())
}

/// Derive a directory-safe key for a canonical project path.
///
/// The key is the sanitized canonical basename, a `-`, and 16 lowercase hex
/// digits of a local FNV-1a 64-bit hash of the canonical path bytes. Only ASCII
/// alphanumeric characters, `-` and `_` survive; every other character becomes
/// `-`. Moving a project changes the key and orphans its old snapshots.
pub fn project_key(canonical_project: &Path) -> String {
    let basename = canonical_project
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

    // FNV-1a 64: offset basis 14695981039346656037, prime 1099511628211.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in canonical_project.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }

    format!("{sanitized}-{hash:016x}")
}

/// Generate a lexicographically sortable run id.
///
/// The id is 20 zero-padded decimal digits of Unix nanoseconds, a `-`, and the
/// process id, so sorting ids as strings orders runs chronologically.
pub fn run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!("{nanos:020}-{}", std::process::id())
}

/// Resolve the snapshot directory for a canonical project path.
pub fn project_snapshots_dir(canonical_project: &Path) -> Result<PathBuf, String> {
    Ok(canonical_snapshots_root()?.join(project_key(canonical_project)))
}

/// Resolve the directory for one run inside a project's snapshot directory.
pub fn run_dir(canonical_project: &Path, id: &str) -> Result<PathBuf, String> {
    Ok(project_snapshots_dir(canonical_project)?.join(id))
}

/// Resolve the overlay directory for a canonical project path.
pub fn project_overlays_dir(canonical_project: &Path) -> Result<PathBuf, String> {
    Ok(canonical_overlays_root()?.join(project_key(canonical_project)))
}

/// Resolve the directory for one overlay run inside a project's overlay directory.
pub fn overlay_run_dir(canonical_project: &Path, id: &str) -> Result<PathBuf, String> {
    Ok(project_overlays_dir(canonical_project)?.join(id))
}

/// Resolve the state directory for one daemon Run.
pub fn daemon_run_dir(canonical_project: &Path, id: &str) -> Result<PathBuf, String> {
    Ok(canonical_runs_root()?
        .join(project_key(canonical_project))
        .join(id))
}
