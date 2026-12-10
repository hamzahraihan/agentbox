//! Core building blocks for agentbox.
//!
//! This crate owns the policy that describes a sandbox, the bubblewrap
//! backend that turns a policy into an argv, the Landlock probing that backs
//! the helper-based layer, the event stream that reports what the sandboxed
//! process does, and the runner that ties them together.
//!
//! Frontends (the headless CLI and the TUI) depend on this crate, never the
//! other way around. Everything interesting is reported through [`Event`] on a
//! `tokio::sync::mpsc` channel; nothing here prints to the terminal.

pub mod backend;
pub mod cgroup;
pub mod config;
pub mod error;
pub mod events;
pub mod landlock;
pub mod limits;
pub mod overlay;
pub mod policy;
pub mod presets;
pub mod registry_proxy;
pub mod runner;
pub mod seccomp;
pub mod snapshot;
pub mod suggestions;

pub use backend::{
    Backend, BackendKind, BackendStatus, BubblewrapBackend, LandlockBackend, RunPlan,
};
pub use config::{resolve, CliOverrides, Credential, ProxySettings, Settings};
pub use error::CoreError;
pub use events::{Event, EventEnvelope};
pub use overlay::{OverlayChange, OverlayChangeKind, OverlayMeta, OverlayOutcome};
pub use policy::{
    canonicalize_project, is_hostname, is_protected_relative, is_suspicious_relative,
    validate_project_root, wsl_detected_from, NetworkMode, Policy,
};
pub use presets::{preset, stack, Profile, PRESET_NAMES, STACK_NAMES};
pub use runner::{run, RunControl, RunOutcome};
pub use snapshot::{SnapshotMeta, SnapshotRequest};
pub use suggestions::{Signal, Suggestion, SuggestionSource};
