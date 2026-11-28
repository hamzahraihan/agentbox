//! `diff`: report the changes an overlay run made to its work copy.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use agentbox_core::overlay as core_overlay;
use agentbox_core::overlay::{OverlayChange, OverlayChangeKind};
use agentbox_core::{
    canonicalize_project, is_protected_relative, is_suspicious_relative, validate_project_root,
};

use crate::data_dir;

/// A validated overlay run with the live project and the two trees to compare.
pub(crate) struct Resolved {
    pub(crate) project: PathBuf,
    pub(crate) id: String,
    pub(crate) base: PathBuf,
    pub(crate) work: PathBuf,
}

/// Print an error on stderr and return its exit code.
pub(crate) fn report(code: i32, message: &str) -> i32 {
    eprintln!("agentbox: {message}");
    let _ = io::stderr().flush();
    code
}

fn select_run_dir(root: &Path, requested: Option<&str>) -> Result<PathBuf, (i32, String)> {
    if let Some(id) = requested.filter(|id| *id != "latest") {
        if id.is_empty() || id.starts_with('.') || id.contains('/') || id.contains('\\') {
            return Err((2, format!("no overlay with id {id}")));
        }
        let dir = root.join(id);
        if !dir.is_dir() {
            return Err((2, format!("no overlay with id {id}")));
        }
        let canonical = dir
            .canonicalize()
            .map_err(|err| (125, format!("{}: {err}", dir.display())))?;
        let root_canonical = root
            .canonicalize()
            .map_err(|err| (125, format!("{}: {err}", root.display())))?;
        if canonical.parent() != Some(root_canonical.as_path()) {
            return Err((
                125,
                format!(
                    "overlay {} resolves outside {}",
                    dir.display(),
                    root.display()
                ),
            ));
        }
        return Ok(dir);
    }

    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err((2, format!("no overlay found for {}", root.display())));
        }
        Err(err) => {
            return Err((
                1,
                format!("cannot read overlay directory {}: {err}", root.display()),
            ));
        }
    };
    let mut runs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            (
                1,
                format!("cannot read overlay directory {}: {err}", root.display()),
            )
        })?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') || !entry.path().is_dir() {
            continue;
        }
        runs.push(entry.path());
    }
    runs.sort();
    runs.pop()
        .ok_or_else(|| (2, format!("no overlay found for {}", root.display())))
}

pub(crate) fn resolve(
    project: Option<PathBuf>,
    overlay: Option<String>,
) -> Result<Resolved, (i32, String)> {
    let given = project.unwrap_or_else(|| PathBuf::from("."));
    let project =
        canonicalize_project(&given).map_err(|err| (125, format!("{}: {err}", given.display())))?;
    validate_project_root(&project)
        .map_err(|err| (125, format!("{}: {err}", project.display())))?;

    let root = data_dir::project_overlays_dir(&project).map_err(|err| (125, err))?;
    let run_dir = select_run_dir(&root, overlay.as_deref())?;
    let meta = core_overlay::load(&run_dir).map_err(|err| (125, err.to_string()))?;
    if meta.project != project {
        return Err((
            125,
            format!(
                "overlay {} belongs to project {}, not {}",
                meta.run_id,
                meta.project.display(),
                project.display()
            ),
        ));
    }
    let id = run_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| meta.run_id.clone());
    Ok(Resolved {
        project,
        id,
        base: run_dir.join("base"),
        work: run_dir.join("work"),
    })
}

fn change_line(change: &OverlayChange) -> String {
    let letter = match change.kind {
        OverlayChangeKind::Added => 'A',
        OverlayChangeKind::Modified => 'M',
        OverlayChangeKind::Deleted => 'D',
    };
    let mut line = format!("{} {}", letter, change.path.display());
    if is_protected_relative(&change.path) {
        line.push_str(" [protected]");
    } else if let Some(reason) = is_suspicious_relative(&change.path) {
        line.push_str(&format!(" [suspicious: {reason}]"));
    }
    line
}

pub(crate) fn print_changes(base: &Path, work: &Path) -> Result<(), (i32, String)> {
    let changes = core_overlay::changes(base, work).map_err(|err| (1, err.to_string()))?;
    for change in &changes {
        println!("{}", change_line(change));
    }
    let _ = io::stdout().flush();
    Ok(())
}

/// Print the sorted changes of the selected overlay, or why none was found.
pub fn run(project: Option<PathBuf>, overlay: Option<String>) -> i32 {
    let resolved = match resolve(project, overlay) {
        Ok(resolved) => resolved,
        Err((code, message)) => return report(code, &message),
    };
    match print_changes(&resolved.base, &resolved.work) {
        Ok(()) => 0,
        Err((code, message)) => report(code, &message),
    }
}
