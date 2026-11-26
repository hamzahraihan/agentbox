//! Observable violation records, stored outside the project.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

fn log_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "HOME is not set; cannot locate the violation log".to_string())?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("agentbox")
        .join("violations.jsonl"))
}

/// Append one limit-hit record. Command arguments are deliberately absent.
pub fn append(kind: &str, project: &Path) -> Result<(), String> {
    let path = log_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create violation log directory: {err}"))?;
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| format!("system clock is before the epoch: {err}"))?
        .as_secs();
    let line = serde_json::json!({
        "ts": ts,
        "project": project.display().to_string(),
        "kind": kind,
    })
    .to_string();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|err| format!("cannot open violation log: {err}"))?;
    writeln!(file, "{line}").map_err(|err| format!("cannot append violation: {err}"))
}

/// Read records, optionally keeping only the last `limit`.
pub fn read_tail(limit: Option<usize>) -> Result<Vec<serde_json::Value>, String> {
    let path = log_path()?;
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot read violation log: {err}")),
    };
    let mut records = Vec::new();
    for line in contents.lines() {
        if line.trim().is_empty() {
            continue;
        }
        records.push(
            serde_json::from_str(line)
                .map_err(|err| format!("invalid violation log entry: {err}"))?,
        );
    }
    if let Some(limit) = limit {
        if records.len() > limit {
            records.drain(..records.len() - limit);
        }
    }
    Ok(records)
}
