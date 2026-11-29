//! Append-only, replayable JSONL event journal for daemon Runs.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use agentbox_core::EventEnvelope;

/// Path of the event journal for one daemon Run.
pub fn journal_path(dir: &Path) -> PathBuf {
    dir.join("journal.jsonl")
}

/// Open the journal for appending. Only the supervisor writes to it.
pub fn open_for_append(dir: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path(dir))
        .map_err(|err| format!("cannot open daemon event journal: {err}"))
}

/// Append one complete JSON line. A single write keeps each record atomic.
pub fn append_line(file: &mut File, event: &EventEnvelope) -> Result<(), String> {
    let mut line = serde_json::to_string(event)
        .map_err(|err| format!("cannot serialize daemon event: {err}"))?;
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|err| format!("cannot append daemon event: {err}"))?;
    file.flush()
        .map_err(|err| format!("cannot flush daemon event: {err}"))
}

/// Reads newly appended events from a byte offset, tolerating a partial tail.
pub struct JournalReader {
    path: PathBuf,
    offset: u64,
    pending: String,
}

impl JournalReader {
    /// Start reading at the beginning of *path*.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            pending: String::new(),
        }
    }

    /// Return complete events appended since the last call.
    pub fn next_events(&mut self) -> Result<Vec<EventEnvelope>, String> {
        let mut file = match File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(format!("cannot read daemon event journal: {err}")),
        };
        let length = file
            .metadata()
            .map_err(|err| format!("cannot stat daemon event journal: {err}"))?
            .len();
        if length < self.offset {
            self.offset = 0;
            self.pending.clear();
        }
        file.seek(SeekFrom::Start(self.offset))
            .map_err(|err| format!("cannot seek daemon event journal: {err}"))?;
        let mut chunk = Vec::new();
        file.read_to_end(&mut chunk)
            .map_err(|err| format!("cannot read daemon event journal: {err}"))?;
        self.offset += chunk.len() as u64;
        self.pending.push_str(&String::from_utf8_lossy(&chunk));

        let mut events = Vec::new();
        while let Some(end) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=end).collect();
            let line = line.trim_end_matches('\n');
            if line.is_empty() {
                continue;
            }
            let event: EventEnvelope = serde_json::from_str(line)
                .map_err(|err| format!("invalid daemon event record: {err}"))?;
            events.push(event);
        }
        Ok(events)
    }
}
