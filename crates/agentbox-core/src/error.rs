//! Errors reported by the core crate.
//!
//! Every variant carries enough context for a frontend to print an actionable
//! message without inspecting the source error itself.

/// Everything the core can fail with.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The requested project folder is not a valid sandbox root.
    #[error("project root refused: {0}")]
    ProjectRootRefused(String),
    /// A protected project path placeholder could not be created or resolved.
    #[error("protected path error: {0}")]
    ProtectedPath(String),
    /// The isolation backend cannot be used on this host.
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),
    /// The policy config file is missing, invalid or inside the project.
    #[error("policy config error: {0}")]
    Config(String),
    /// A project snapshot could not be captured or read.
    #[error("snapshot error: {0}")]
    Snapshot(String),
    /// An overlay could not be created, read, compared or applied.
    #[error("overlay error: {0}")]
    Overlay(String),
    /// The temporary home directory for the sandbox could not be created.
    #[error("failed to create sandbox home: {0}")]
    SandboxHome(#[source] std::io::Error),
    /// Bubblewrap itself could not be started.
    #[error("failed to spawn bubblewrap: {0}")]
    SpawnFailed(#[source] std::io::Error),
    /// Any other I/O failure while running the sandboxed process.
    #[error("io error: {0}")]
    Io(#[source] std::io::Error),
}
