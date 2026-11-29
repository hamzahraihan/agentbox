//! Read-only Learning mode: prints evidence-backed Policy suggestions.

use std::io::Write;
use std::path::{Path, PathBuf};

use agentbox_core::config::{resolve, CliOverrides};
use agentbox_core::policy::validate_project_root;
use agentbox_core::suggestions::{self, Signal};
use agentbox_core::{Event, EventEnvelope};

use crate::{data_dir, violations};

fn journal_signals(project: &Path) -> Result<Vec<Signal>, String> {
    let root = data_dir::canonical_runs_root()?.join(data_dir::project_key(project));
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read daemon run directory: {err}")),
    };
    let mut signals = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path().join("journal.jsonl");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(format!(
                    "cannot read daemon journal {}: {err}",
                    path.display()
                ))
            }
        };
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let envelope: EventEnvelope = match serde_json::from_str(line) {
                Ok(envelope) => envelope,
                Err(_) => continue,
            };
            if envelope.version != 1 {
                return Err(format!(
                    "unsupported daemon event version {} in {}",
                    envelope.version,
                    path.display()
                ));
            }
            match envelope.event {
                Event::Denied {
                    path,
                    kind,
                    policy_change,
                } => signals.push(Signal::Denied {
                    path,
                    kind,
                    policy_change,
                }),
                Event::LimitHit { kind } => signals.push(Signal::LimitHit { kind }),
                _ => {}
            }
        }
    }
    Ok(signals)
}

fn violation_signals(project: &Path) -> Result<Vec<Signal>, String> {
    let records = violations::read_tail(None)?;
    let mut signals = Vec::new();
    for value in records {
        if value.get("project").and_then(|field| field.as_str()) != project.to_str() {
            continue;
        }
        if let Some(kind) = value.get("kind").and_then(|field| field.as_str()) {
            signals.push(Signal::LimitHit {
                kind: kind.to_string(),
            });
        }
    }
    Ok(signals)
}

/// Print reviewable suggestions; never write a config file or apply a Policy.
pub fn run(project: Option<PathBuf>) -> i32 {
    let project = project.unwrap_or_else(|| PathBuf::from("."));
    let project = match project.canonicalize() {
        Ok(project) => project,
        Err(err) => return crate::fail(&format!("cannot resolve project path: {err}")),
    };
    if let Err(err) = validate_project_root(&project) {
        return crate::fail(&err.to_string());
    }
    let (settings, _notices) = match resolve(&project, None, &CliOverrides::default()) {
        Ok(resolved) => resolved,
        Err(err) => return crate::fail(&err.to_string()),
    };
    let mut signals = match violation_signals(&project) {
        Ok(signals) => signals,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    };
    match journal_signals(&project) {
        Ok(mut journal) => signals.append(&mut journal),
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    }

    let limitations = serde_json::json!({
        "kind": "limitations",
        "text": "Suggestions use only observable events and bundled Preset/Stack data; silent EACCES denials from bubblewrap or Landlock are not inferred. Suggestions are reviewable and are not applied without explicit approval.",
    });
    match serde_json::to_string(&limitations) {
        Ok(line) => println!("{line}"),
        Err(err) => {
            eprintln!("agentbox: cannot format Learning mode limits: {err}");
            return 1;
        }
    }

    for suggestion in suggestions::suggest(&signals, &settings) {
        match serde_json::to_string(&suggestion) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("agentbox: cannot format suggestion: {err}");
                return 1;
            }
        }
    }
    let _ = std::io::stdout().flush();
    0
}
