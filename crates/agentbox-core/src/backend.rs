//! Bubblewrap backend: availability probing and argv construction.
//!
//! The argv built here is the whole isolation contract in v1: a fresh session
//! and PID/IPC/UTS namespaces, no network unless the policy allows it, a
//! cleared environment, a read-only root with only the project writable, and
//! `--die-with-parent` so the kernel tears the namespace down with bwrap.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command as StdCommand;

use crate::error::CoreError;
use crate::policy::{NetworkMode, Policy};

/// Run `bwrap --version` and return its output when the binary exists.
fn version_output() -> Option<std::process::Output> {
    StdCommand::new("bwrap").arg("--version").output().ok()
}

/// Return `true` when `bwrap --version` exits successfully.
pub fn bwrap_available() -> bool {
    version_output().is_some_and(|output| output.status.success())
}

/// Return the trimmed stdout of `bwrap --version`, or `None` if unavailable.
pub fn bwrap_version() -> Option<String> {
    let output = version_output()?;
    if !output.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Build the full bubblewrap argv for *policy* running *command*.
///
/// The returned vector is passed to `bwrap` directly: the first element is
/// `--new-session` and the last arguments are the sandboxed command.
pub fn bubblewrap_argv(policy: &Policy, command: &[String]) -> Result<Vec<OsString>, CoreError> {
    let mut args: Vec<OsString> = Vec::new();

    for flag in [
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ] {
        args.push(flag.into());
    }

    if policy.network == NetworkMode::Off {
        args.push("--unshare-net".into());
    }

    for flag in [
        "--clearenv",
        "--ro-bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ] {
        args.push(flag.into());
    }

    push_bind(&mut args, &policy.sandbox_home);
    push_bind(&mut args, &policy.project);

    args.push("--chdir".into());
    args.push(policy.project.as_os_str().to_owned());

    push_setenv(&mut args, "PATH", &env_or("PATH", "/usr/bin:/bin"));
    push_setenv(&mut args, "HOME", policy.sandbox_home.as_os_str());
    push_setenv(&mut args, "LANG", &env_or("LANG", "C.UTF-8"));
    push_setenv(&mut args, "TERM", &env_or("TERM", "dumb"));

    args.push("--die-with-parent".into());
    args.push("--".into());

    for arg in command {
        args.push(arg.into());
    }

    Ok(args)
}

/// Append `--bind <path> <path>` for a writable path inside the sandbox.
fn push_bind(args: &mut Vec<OsString>, path: &Path) {
    args.push("--bind".into());
    args.push(path.as_os_str().to_owned());
    args.push(path.as_os_str().to_owned());
}

/// Append `--setenv <key> <value>`.
fn push_setenv(args: &mut Vec<OsString>, key: &str, value: &OsStr) {
    args.push("--setenv".into());
    args.push(key.into());
    args.push(value.to_owned());
}

/// Read an environment variable, falling back when it is unset or empty.
fn env_or(name: &str, fallback: &str) -> OsString {
    match std::env::var_os(name) {
        Some(value) if !value.is_empty() => value,
        _ => OsString::from(fallback),
    }
}
