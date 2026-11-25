//! Linux Landlock probing.
//!
//! agentbox enforces filesystem rules with a small `agentbox-landlock` helper
//! binary that runs *inside* the namespace the outer layer created, applies a
//! Landlock ruleset to itself via `prctl(PR_SET_NO_NEW_PRIVS)` and
//! `landlock_restrict_self`, and then `exec`s the user command. This module
//! probes the kernel ABI; doctor and the spawn planner call it.

use std::path::PathBuf;

use crate::error::CoreError;

/// The Landlock ABI version this crate targets.
const LANDLOCK_ABI_1: u32 = 1;

/// glibc does not expose the Landlock syscalls; `libc` does.
#[cfg(target_os = "linux")]
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;

/// Probe the highest Landlock ABI the kernel exposes.
///
/// Calls `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`.
/// The kernel answers with its highest supported ABI (>= 1), or a negated
/// errno when Landlock is unavailable. No ruleset is created, so no fd is
/// returned and there is nothing to close.
///
/// This probe is signal-safe and idempotent; doctor calls it directly.
pub fn landlock_abi() -> u32 {
    #[cfg(target_os = "linux")]
    {
        let abi = unsafe {
            // SAFETY: a NULL attr pointer with the version-query flag is a
            // pure query: the kernel does not dereference user memory and
            // returns the highest ABI or a negated errno.
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0_usize,
                LANDLOCK_ABI_1 as libc::c_uint,
            )
        };
        if abi < 0 {
            0
        } else {
            abi as u32
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// The ABI whose access rights the helper enforces.
pub fn enforced_abi() -> u32 {
    LANDLOCK_ABI_1
}

/// Whether Landlock is usable on this kernel.
pub fn landlock_available() -> bool {
    landlock_abi() >= 1
}

/// Locate the `agentbox-landlock` helper next to the running binary.
///
/// The helper is expected to live in the same directory as the agentbox
/// binary (release or debug build directory). Returns
/// [`CoreError::BackendUnavailable`] when the helper is missing or the
/// executable path cannot be determined.
pub fn helper_path() -> Result<PathBuf, CoreError> {
    let exe = std::env::current_exe().map_err(|err| {
        CoreError::BackendUnavailable(format!("cannot locate agentbox-landlock helper: {err}"))
    })?;
    let parent = exe.parent().ok_or_else(|| {
        CoreError::BackendUnavailable(
            "cannot locate agentbox-landlock helper: no executable parent".to_string(),
        )
    })?;
    let candidate = parent.join("agentbox-landlock");
    if candidate.is_file() {
        return Ok(candidate);
    }

    Err(CoreError::BackendUnavailable(
        "agentbox-landlock helper binary not found".to_string(),
    ))
}
