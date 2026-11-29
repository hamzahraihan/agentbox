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
    pending: Vec<u8>,
}

impl JournalReader {
    /// Start reading at the beginning of *path*.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            pending: Vec::new(),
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
        self.pending.extend_from_slice(&chunk);

        let mut events = Vec::new();
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line[..line.len() - 1]);
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let event: EventEnvelope = match serde_json::from_str(line) {
                Ok(event) => event,
                Err(err) => {
                    eprintln!("agentbox: skipping malformed daemon event record: {err}");
                    continue;
                }
            };
            if event.version != 1 {
                return Err(format!(
                    "unsupported daemon event version {}; only version 1 is supported",
                    event.version
                ));
            }
            events.push(event);
        }
        Ok(events)
    }
}
