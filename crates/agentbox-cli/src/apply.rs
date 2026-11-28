//! `apply`: merge overlay work changes into the live project after review.

use std::io::{self, Write};
use std::path::PathBuf;

use agentbox_core::overlay as core_overlay;
use agentbox_core::overlay::OverlayOutcome;

use crate::diff::{self, report};

/// Merge the selected overlay into the live project, refusing unsafe changes.
pub fn run(project: Option<PathBuf>, overlay: Option<String>) -> i32 {
    let resolved = match diff::resolve(project, overlay) {
        Ok(resolved) => resolved,
        Err((code, message)) => return report(code, &message),
    };
    let outcome = match core_overlay::apply(&resolved.base, &resolved.work, &resolved.project) {
        Ok(outcome) => outcome,
        Err(err) => return report(1, &err.to_string()),
    };
    match outcome {
        OverlayOutcome::Applied(n) => {
            eprintln!("agentbox: applied {n} file(s) from overlay {}", resolved.id);
            let _ = io::stderr().flush();
            0
        }
        OverlayOutcome::Conflict(paths) => {
            for path in &paths {
                eprintln!("agentbox: conflict: {}", path.display());
            }
            let _ = io::stderr().flush();
            eprintln!("agentbox: overlay changes (base to work):");
            if let Err((_, message)) = diff::print_changes(&resolved.base, &resolved.work) {
                eprintln!("agentbox: cannot print the overlay diff: {message}");
            }
            eprintln!("agentbox: project changes (base to live):");
            if let Err((_, message)) = diff::print_changes(&resolved.base, &resolved.project) {
                eprintln!("agentbox: cannot print the project diff: {message}");
            }
            2
        }
        OverlayOutcome::Refused(path) => report(
            125,
            &format!(
                "refusing to apply protected or suspicious change: {}",
                path.display()
            ),
        ),
    }
}
