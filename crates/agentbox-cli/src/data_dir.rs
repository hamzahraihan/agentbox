//! Snapshot data-directory helpers.
//!
//! Snapshots live under `$HOME`, outside the project, so a sandboxed run
//! cannot rewrite its own history. The config-side violation log stays under
//! `$HOME/.config/agentbox/`; this data-side root is deliberately separate.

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
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "HOME is not set; cannot locate the snapshot directory".to_string())?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        return Err(format!(
            "HOME must be an absolute path to locate snapshots: {}",
            home.display()
        ));
    }
    let raw = home
        .join(".local")
        .join("share")
        .join("agentbox")
        .join("snapshots");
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
