//! Restore a project from a previously captured snapshot.
//!
//! Every path is checked with `symlink_metadata` and every parent is
//! canonicalized and verified to stay inside the project before a write or a
//! delete. `.git` and `.env*` entries are never restored or removed.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use agentbox_core::snapshot::{self, SnapshotMeta};
use agentbox_core::{canonicalize_project, validate_project_root};

use crate::data_dir;

/// An `undo` failure, carrying the CLI exit code and a path-bearing message.
#[derive(Debug)]
enum UndoError {
    /// No snapshot matched the request.
    NoSnapshot(String),
    /// The project root or snapshot metadata was refused.
    Refused(String),
    /// An I/O or restore failure.
    Io(String),
}

impl UndoError {
    /// Exit code for this failure class.
    fn code(&self) -> i32 {
        match self {
            Self::NoSnapshot(_) => 2,
            Self::Refused(_) => 125,
            Self::Io(_) => 1,
        }
    }

    /// Human-readable, path-bearing description.
    fn message(&self) -> &str {
        match self {
            Self::NoSnapshot(text) | Self::Refused(text) | Self::Io(text) => text,
        }
    }
}

/// Build an I/O error that names the path that failed.
fn io_err(path: &Path, err: impl Display) -> UndoError {
    UndoError::Io(format!("{}: {err}", path.display()))
}

fn git_head(project: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .current_dir(project)
        .args(["rev-parse", "HEAD"])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let head = String::from_utf8(output.stdout).ok()?;
    let head = head.trim();
    (!head.is_empty()).then(|| head.to_owned())
}

fn commit_warning(project: &Path, recorded: Option<&str>) -> Option<String> {
    let recorded = recorded?;
    let Some(current) = git_head(project) else {
        return Some(
            "commit check unavailable: cannot read the current git HEAD; \
             cannot confirm whether commits occurred during the Run; \
             git history was not rewritten"
                .to_owned(),
        );
    };
    (current != recorded)
        .then(|| "commits occurred during the Run; git history was not rewritten".to_owned())
}

/// Kind and Unix mode of one snapshot entry.
enum Kind {
    /// Directory with the given permission bits.
    Dir(u32),
    /// Regular file with the given permission bits.
    File(u32),
    /// Symbolic link, stored as a link and never followed.
    Symlink,
}

/// One snapshot-tree entry, relative to the tree root.
struct Entry {
    rel: PathBuf,
    kind: Kind,
}

/// True for `.git`, `.env*`, and `target` names, which are never restored
/// or deleted. `target` directories are build output and untracked
/// (issue #48), so undo must spare them on both sides of the restore.
fn protected(name: &OsStr) -> bool {
    name == ".git" || name == "target" || name.to_string_lossy().starts_with(".env")
}

/// Collect snapshot entries without following any symlink.
fn collect_entries(root: &Path, dir: &Path, out: &mut Vec<Entry>) -> Result<(), UndoError> {
    for entry in fs::read_dir(dir).map_err(|err| io_err(dir, err))? {
        let entry = entry.map_err(|err| io_err(dir, err))?;
        let name = entry.file_name();
        if protected(&name) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| io_err(&path, err))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|err| io_err(&path, err))?
            .to_path_buf();
        let kind = if meta.file_type().is_dir() {
            Kind::Dir(meta.permissions().mode())
        } else if meta.file_type().is_symlink() {
            Kind::Symlink
        } else if meta.is_file() {
            Kind::File(meta.permissions().mode())
        } else {
            continue;
        };
        let recurse = meta.file_type().is_dir();
        out.push(Entry { rel, kind });
        if recurse {
            collect_entries(root, &path, out)?;
        }
    }
    Ok(())
}

/// Verify that *target*'s parent resolves inside *project*.
fn safe_parent(project: &Path, target: &Path) -> Result<(), UndoError> {
    let parent = target.parent().ok_or_else(|| {
        UndoError::Refused(format!("no parent directory for {}", target.display()))
    })?;
    let canonical = parent.canonicalize().map_err(|err| io_err(parent, err))?;
    if !canonical.starts_with(project) {
        return Err(UndoError::Refused(format!(
            "refusing to touch {}: parent resolves outside the project",
            target.display()
        )));
    }
    Ok(())
}

/// True when *dir* holds a protected entry at any depth.
fn contains_protected(dir: &Path) -> Result<bool, UndoError> {
    for entry in fs::read_dir(dir).map_err(|err| io_err(dir, err))? {
        let entry = entry.map_err(|err| io_err(dir, err))?;
        if protected(&entry.file_name()) {
            return Ok(true);
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| io_err(&path, err))?;
        if meta.file_type().is_dir() && contains_protected(&path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Remove an existing target without following a symlink.
fn clear_target(target: &Path) -> Result<(), UndoError> {
    let meta = match fs::symlink_metadata(target) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_err(target, err)),
    };
    if meta.file_type().is_dir() {
        if contains_protected(target)? {
            return Err(UndoError::Refused(format!(
                "refusing to replace {}: it contains protected entries",
                target.display()
            )));
        }
        fs::remove_dir_all(target).map_err(|err| io_err(target, err))?;
    } else {
        fs::remove_file(target).map_err(|err| io_err(target, err))?;
    }
    Ok(())
}

/// Restore every snapshot entry into *project*, parents before children.
fn restore(project: &Path, tree: &Path, entries: &[Entry]) -> Result<(), UndoError> {
    let mut counter = 0usize;
    let mut dirs = Vec::new();
    for entry in entries {
        let target = project.join(&entry.rel);
        safe_parent(project, &target)?;
        let src = tree.join(&entry.rel);
        match &entry.kind {
            Kind::Dir(mode) => {
                let is_dir = match fs::symlink_metadata(&target) {
                    Ok(meta) => meta.file_type().is_dir(),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                    Err(err) => return Err(io_err(&target, err)),
                };
                if !is_dir {
                    clear_target(&target)?;
                    fs::create_dir(&target).map_err(|err| io_err(&target, err))?;
                }
                dirs.push((target, *mode));
            }
            Kind::File(mode) => {
                clear_target(&target)?;
                counter += 1;
                let temp = target.with_file_name(format!(
                    ".agentbox-restore-{}-{counter}",
                    std::process::id()
                ));
                fs::copy(&src, &temp).map_err(|err| io_err(&src, err))?;
                fs::set_permissions(&temp, Permissions::from_mode(*mode))
                    .map_err(|err| io_err(&temp, err))?;
                fs::rename(&temp, &target).map_err(|err| io_err(&target, err))?;
            }
            Kind::Symlink => {
                let link = fs::read_link(&src).map_err(|err| io_err(&src, err))?;
                clear_target(&target)?;
                std::os::unix::fs::symlink(&link, &target).map_err(|err| io_err(&target, err))?;
            }
        }
    }
    for (dir, mode) in dirs.into_iter().rev() {
        fs::set_permissions(&dir, Permissions::from_mode(mode)).map_err(|err| io_err(&dir, err))?;
    }
    Ok(())
}

/// Collect project entry paths relative to *root*, never following symlinks.
fn collect_project(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), UndoError> {
    for entry in fs::read_dir(dir).map_err(|err| io_err(dir, err))? {
        let entry = entry.map_err(|err| io_err(dir, err))?;
        if protected(&entry.file_name()) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| io_err(&path, err))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|err| io_err(&path, err))?
            .to_path_buf();
        out.push(rel);
        if meta.file_type().is_dir() {
            collect_project(root, &path, out)?;
        }
    }
    Ok(())
}

/// Every snapshot path and its ancestors, which must survive the delete pass.
fn keep_paths(entries: &[Entry]) -> HashSet<PathBuf> {
    let mut keep = HashSet::new();
    for entry in entries {
        let mut path = entry.rel.clone();
        while !path.as_os_str().is_empty() {
            keep.insert(path.clone());
            path.pop();
        }
    }
    keep
}

/// Delete project entries absent from the snapshot, deepest first.
fn prune(project: &Path, keep: &HashSet<PathBuf>) -> Result<(), UndoError> {
    let mut paths = Vec::new();
    collect_project(project, project, &mut paths)?;
    paths.sort();
    paths.reverse();
    for rel in paths {
        if keep.contains(&rel) {
            continue;
        }
        let target = project.join(&rel);
        safe_parent(project, &target)?;
        let meta = fs::symlink_metadata(&target).map_err(|err| io_err(&target, err))?;
        if meta.file_type().is_dir() {
            let mut children = fs::read_dir(&target).map_err(|err| io_err(&target, err))?;
            if children.next().is_none() {
                fs::remove_dir(&target).map_err(|err| io_err(&target, err))?;
            }
        } else {
            fs::remove_file(&target).map_err(|err| io_err(&target, err))?;
        }
    }
    Ok(())
}

/// Pick the requested snapshot, or the newest one for this project.
fn select<'a>(
    snapshots: &'a [SnapshotMeta],
    requested: Option<&str>,
    project: &Path,
) -> Result<&'a SnapshotMeta, UndoError> {
    let expected = project.to_string_lossy();
    let chosen = match requested {
        Some(id) if id != "latest" => snapshots
            .iter()
            .find(|meta| meta.run_id == id)
            .ok_or_else(|| UndoError::NoSnapshot(format!("no snapshot with id {id}")))?,
        _ => snapshots
            .iter()
            .find(|meta| meta.project == expected.as_ref())
            .ok_or_else(|| {
                UndoError::NoSnapshot(format!("no snapshot found for {}", project.display()))
            })?,
    };
    if chosen.project != expected.as_ref() {
        return Err(UndoError::Refused(format!(
            "snapshot {} belongs to project {}, not {}",
            chosen.run_id,
            chosen.project,
            project.display()
        )));
    }
    Ok(chosen)
}

/// Resolve, validate and restore, returning the success summary and an
/// optional commit warning.
fn execute(
    project: Option<PathBuf>,
    snapshot: Option<String>,
) -> Result<(String, Option<String>), UndoError> {
    let given = project.unwrap_or_else(|| PathBuf::from("."));
    let project = canonicalize_project(&given)
        .map_err(|err| UndoError::Refused(format!("{}: {err}", given.display())))?;
    validate_project_root(&project)
        .map_err(|err| UndoError::Refused(format!("{}: {err}", project.display())))?;

    let global_root = data_dir::canonical_snapshots_root().map_err(UndoError::Refused)?;
    let retention_root = data_dir::project_snapshots_dir(&project).map_err(UndoError::Refused)?;
    if global_root.starts_with(&project) || retention_root.starts_with(&project) {
        return Err(UndoError::Refused(format!(
            "snapshot directory {} resolves inside the project {}",
            retention_root.display(),
            project.display()
        )));
    }
    let snapshots = match snapshot::list(&retention_root) {
        Ok(list) => list,
        Err(_) if !retention_root.exists() => {
            return Err(UndoError::NoSnapshot(format!(
                "no snapshot found for {}",
                project.display()
            )));
        }
        Err(err) => return Err(UndoError::Io(err.to_string())),
    };
    if snapshots.is_empty()
        && snapshot::has_run_dirs(&retention_root).map_err(|err| UndoError::Io(err.to_string()))?
    {
        return Err(UndoError::Refused(format!(
            "snapshot metadata under {} is invalid",
            retention_root.display()
        )));
    }

    let chosen = select(&snapshots, snapshot.as_deref(), &project)?;

    let final_dir = chosen.final_dir.canonicalize().map_err(|err| {
        UndoError::Refused(format!(
            "{}: cannot canonicalize snapshot directory: {err}",
            chosen.final_dir.display()
        ))
    })?;
    let parent = final_dir.parent().ok_or_else(|| {
        UndoError::Refused(format!(
            "snapshot directory {} has no parent directory",
            final_dir.display()
        ))
    })?;
    if parent != retention_root.as_path() {
        return Err(UndoError::Refused(format!(
            "snapshot directory {} is not directly under retention root {}",
            final_dir.display(),
            retention_root.display()
        )));
    }
    if chosen.retention_root != retention_root {
        return Err(UndoError::Refused(format!(
            "snapshot {} records retention root {}, expected {}",
            chosen.run_id,
            chosen.retention_root.display(),
            retention_root.display()
        )));
    }
    let tree = final_dir.join("tree");
    let mut entries = Vec::new();
    collect_entries(&tree, &tree, &mut entries)?;
    entries.sort_by(|left, right| left.rel.cmp(&right.rel));

    restore(&project, &tree, &entries)?;
    prune(&project, &keep_paths(&entries))?;

    let warning = commit_warning(&project, chosen.head.as_deref());
    Ok((
        format!(
            "restored snapshot {} into {}",
            chosen.run_id,
            project.display()
        ),
        warning,
    ))
}

/// Restore the newest matching snapshot into *project* and report the result.
///
/// Returns 0 on success, 2 when no snapshot matches, 125 for a refused project
/// root or invalid metadata, and 1 for any I/O or restore failure.
pub fn run(project: Option<PathBuf>, snapshot: Option<String>) -> i32 {
    match execute(project, snapshot) {
        Ok((summary, warning)) => {
            eprintln!("agentbox: {summary}");
            if let Some(warning) = warning {
                eprintln!("agentbox: {warning}");
            }
            let _ = io::stderr().flush();
            0
        }
        Err(err) => {
            eprintln!("agentbox: {}", err.message());
            let _ = io::stderr().flush();
            err.code()
        }
    }
}
