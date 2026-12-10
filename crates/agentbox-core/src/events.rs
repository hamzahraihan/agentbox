//! Events emitted by a sandboxed run.
//!
//! Core never prints. It reports everything through [`Event`] values sent over
//! a `tokio::sync::mpsc` channel, and [`EventEnvelope`] wraps them with the
//! schema version the CLI's `--json` mode treats as a public API.

use serde::{Deserialize, Serialize};

/// An event emitted during a sandboxed run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// The sandboxed command was launched.
    Started {
        /// The original command vector passed by the caller.
        command: Vec<String>,
    },
    /// A line of stdout from the sandboxed process.
    Stdout {
        /// The line, including its trailing newline.
        text: String,
    },
    /// A line of stderr from the sandboxed process.
    Stderr {
        /// The line, including its trailing newline.
        text: String,
    },
    /// A resource limit was hit (for example, a timeout).
    LimitHit {
        /// Human-readable description of the limit.
        kind: String,
    },
    /// A filtered-view denial the developer may approve for one fresh Run.
    Denied {
        /// The attempted path, relative to the project.
        path: String,
        /// Machine-readable denial kind.
        kind: String,
        /// The Policy key an approval would loosen for one Run.
        policy_change: String,
    },
    /// A honeypot canary was read through the filtered project view.
    CanaryRead {
        /// The canary path, relative to the project.
        path: String,
    },
    /// The sandboxed process exited.
    Exited {
        /// Exit code, if the process terminated normally.
        code: Option<i32>,
        /// Whether the process was killed because a limit was reached.
        timed_out: bool,
    },
}

/// JSON envelope wrapping an [`Event`] with a schema version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventEnvelope {
    /// Schema version. Currently always `1`.
    pub version: u8,
    /// The wrapped event, flattened into the envelope object.
    #[serde(flatten)]
    pub event: Event,
}

impl EventEnvelope {
    /// Wrap *event* in an envelope stamped with schema version `1`.
    pub fn new(event: Event) -> Self {
        Self { version: 1, event }
    }
}
