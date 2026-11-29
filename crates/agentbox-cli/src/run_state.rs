//! Persistent state for explicitly daemonized Runs, outside the project folder.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::data_dir::{canonical_runs_root, project_key};

/// Host-visible state of one daemon Run.
#[derive(Debug, Clone)]
pub struct RunStatus {
    pub state: String,
    pub run_id: String,
    pub project: String,
    pub started_at: u64,
    pub supervisor_pid: Option<u32>,
    pub supervisor_starttime: Option<u64>,
    pub root_pid: Option<u32>,
    pub root_starttime: Option<u64>,
    pub command: Vec<String>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub finished_at: Option<u64>,
}

fn required_string(value: &Value, key: &str) -> Result<String, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("status field {key} must be a string"))
}

fn opt_u64(value: &Value, key: &str) -> Result<Option<u64>, String> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(field) => field
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("status field {key} must be an unsigned integer")),
    }
}

fn opt_u32(value: &Value, key: &str) -> Result<Option<u32>, String> {
    match opt_u64(value, key)? {
        Some(number) => u32::try_from(number)
            .map(Some)
            .map_err(|_| format!("status field {key} is out of range")),
        None => Ok(None),
    }
}

fn opt_i32(value: &Value, key: &str) -> Result<Option<i32>, String> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(field) => field
            .as_i64()
            .and_then(|number| i32::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| format!("status field {key} must be a signed integer")),
    }
}

fn opt_string(value: &Value, key: &str) -> Result<Option<String>, String> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(field) => field
            .as_str()
            .map(str::to_owned)
            .map(Some)
            .ok_or_else(|| format!("status field {key} must be a string")),
    }
}

fn string_list(value: &Value, key: &str) -> Result<Vec<String>, String> {
    let array = value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("status field {key} must be an array"))?;
    array
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("status field {key} must contain strings"))
        })
        .collect()
}

impl RunStatus {
    /// Convert to the JSON object stored on disk.
    pub fn to_value(&self) -> Value {
        serde_json::json!({
            "state": self.state,
            "run_id": self.run_id,
            "project": self.project,
            "started_at": self.started_at,
            "supervisor_pid": self.supervisor_pid,
            "supervisor_starttime": self.supervisor_starttime,
            "root_pid": self.root_pid,
            "root_starttime": self.root_starttime,
            "command": self.command,
            "exit_code": self.exit_code,
            "error": self.error,
            "finished_at": self.finished_at,
        })
    }

    /// Parse a status object, rejecting missing or wrongly typed fields.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        Ok(Self {
            state: required_string(value, "state")?,
            run_id: required_string(value, "run_id")?,
            project: required_string(value, "project")?,
            started_at: opt_u64(value, "started_at")?
                .ok_or_else(|| "status field started_at must be an unsigned integer".to_string())?,
            supervisor_pid: opt_u32(value, "supervisor_pid")?,
            supervisor_starttime: opt_u64(value, "supervisor_starttime")?,
            root_pid: opt_u32(value, "root_pid")?,
            root_starttime: opt_u64(value, "root_starttime")?,
            command: string_list(value, "command")?,
            exit_code: opt_i32(value, "exit_code")?,
            error: opt_string(value, "error")?,
            finished_at: opt_u64(value, "finished_at")?,
        })
    }
}

/// Path of the atomic status file for a daemon Run.
pub fn status_path(dir: &Path) -> PathBuf {
    dir.join("status.json")
}

/// Write status through a temporary file and rename, so readers never see a
/// half-written object.
pub fn write_status(dir: &Path, status: &RunStatus) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|err| {
        format!(
            "cannot create daemon state directory {}: {err}",
            dir.display()
        )
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let temporary = dir.join(format!(".status-{}-{nanos}.tmp", std::process::id()));
    let mut file = std::fs::File::create(&temporary)
        .map_err(|err| format!("cannot create temporary status file: {err}"))?;
    use std::io::Write;
    let mut line = serde_json::to_string(&status.to_value())
        .map_err(|err| format!("cannot serialize daemon status: {err}"))?;
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|err| format!("cannot write daemon status: {err}"))?;
    file.sync_all()
        .map_err(|err| format!("cannot flush daemon status: {err}"))?;
    drop(file);
    std::fs::rename(&temporary, status_path(dir))
        .map_err(|err| format!("cannot publish daemon status: {err}"))?;
    Ok(())
}

/// Read and validate the status of a daemon Run.
pub fn read_status(dir: &Path) -> Result<RunStatus, String> {
    let text = std::fs::read_to_string(status_path(dir))
        .map_err(|err| format!("cannot read daemon status: {err}"))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|err| format!("invalid daemon status JSON: {err}"))?;
    RunStatus::from_value(&value)
}

/// Path of the stop-request marker.
pub fn stop_marker_path(dir: &Path) -> PathBuf {
    dir.join("stop")
}

/// Create the stop marker. An existing marker is an idempotent request.
pub fn request_stop(dir: &Path) -> Result<(), String> {
    use std::io::Write;
    let path = stop_marker_path(dir);
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(b"stop\n")
                .map_err(|err| format!("cannot write stop marker: {err}"))?;
            file.sync_all()
                .map_err(|err| format!("cannot flush stop marker: {err}"))?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(format!("cannot create stop marker: {err}")),
    }
}

/// Whether a stop has been requested for a daemon Run.
pub fn stop_requested(dir: &Path) -> bool {
    stop_marker_path(dir).exists()
}

fn valid_run_id(id: &str) -> bool {
    let (nanos, pid) = id.split_once('-').unwrap_or(("", ""));
    !id.is_empty()
        && !id.starts_with('.')
        && !id.contains('/')
        && !id.contains('\\')
        && nanos.len() == 20
        && nanos.bytes().all(|byte| byte.is_ascii_digit())
        && !pid.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
}

/// Resolve an explicit run id or the newest active Run for a canonical project.
///
/// Returns the documented command exit code on failure: 2 when no Run matches,
/// 125 for a refused project or invalid metadata.
pub fn resolve_run(
    project: &Path,
    id: Option<String>,
) -> Result<(String, PathBuf, RunStatus), i32> {
    let requested = id.filter(|value| value != "latest");
    let (selected, dir) = match requested {
        Some(id) => {
            if !valid_run_id(&id) {
                return Err(125);
            }
            let dir = canonical_runs_root()
                .map(|root| root.join(project_key(project)).join(&id))
                .map_err(|err| {
                    eprintln!("agentbox: {err}");
                    125
                })?;
            if !dir.join("status.json").exists() {
                return Err(2);
            }
            (id, dir)
        }
        None => match latest_run(project, true) {
            Ok(Some(found)) => found,
            Ok(None) => return Err(2),
            Err(err) => {
                eprintln!("agentbox: {err}");
                return Err(125);
            }
        },
    };
    let status = read_status(&dir).map_err(|err| {
        eprintln!("agentbox: {err}");
        125
    })?;
    if status.project != project.to_string_lossy() || status.run_id != selected {
        eprintln!("agentbox: daemon status does not match the requested project or run");
        return Err(125);
    }
    if status.supervisor_pid.is_none() || status.supervisor_starttime.is_none() {
        eprintln!("agentbox: daemon status has no supervisor identity");
        return Err(125);
    }
    Ok((selected, dir, status))
}

/// Resolve a run id or select the newest active Run for a canonical project.
pub fn latest_run(project: &Path, active_only: bool) -> Result<Option<(String, PathBuf)>, String> {
    let root = canonical_runs_root()?.join(project_key(project));
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot read daemon run directory: {err}")),
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        let Ok(status) = read_status(&entry.path()) else {
            continue;
        };
        if status.project != project.to_string_lossy() {
            continue;
        }
        if active_only
            && matches!(
                status.state.as_str(),
                "exited" | "failed" | "stopped" | "forced-stop"
            )
        {
            continue;
        }
        candidates.push((name, entry.path()));
    }
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(candidates.pop())
}
