//! Per-Run private user and mount namespace.
//!
//! [`private_namespace`] moves the calling process into a new user namespace
//! with an identity uid/gid mapping and a new mount namespace in which `/` is
//! made private. Everything the process does afterwards -- mounting the
//! filtered FUSE view, spawning the sandboxed child, and any child processes --
//! happens inside that namespace, so mounts created for this Run never appear
//! in the host mount table and unmounts performed by other concurrent Runs
//! cannot disturb this Run's view of the tree.
//!
//! This is a robustness layer, not a security boundary: a Run that cannot enter
//! the namespace still works, it just shares the host mount table (see
//! [ADR 0020](../../../docs/adr/0020-per-run-mount-namespace.md)).

use std::fs::OpenOptions;
use std::io::{self, Write};

/// Move the calling process into a private user and mount namespace.
///
/// The user namespace maps the caller's own uid and gid onto themselves and
/// grants a full capability set inside it, so the process holds `CAP_SYS_ADMIN`
/// and can create the FUSE mount directly instead of shelling out to the
/// setuid `fusermount3`, while `getuid()`/`getgid()` stay unchanged. The mount
/// namespace then makes `/` private, so nothing mounted afterwards propagates
/// to the host and no other Run's mounts are visible here.
///
/// The mount namespace lives as long as the process has a thread in it, so the
/// caller does not need to hold anything to keep it alive.
///
/// # Errors
///
/// Returns the underlying I/O error if `unshare` is denied (for example when
/// the host restricts unprivileged user namespaces), if the uid or gid maps
/// cannot be written, or if remaking `/` private fails. `unshare` with
/// `CLONE_NEWUSER` also requires a single-threaded process; callers must run
/// this before spawning any thread.
pub fn private_namespace() -> io::Result<()> {
    // Read the ids before unsharing: a fresh user namespace has no mapping yet,
    // so `getuid()`/`getgid()` would report the overflow id (65534) and the
    // kernel would reject the map write.
    // SAFETY: getuid/getgid have no side effects.
    let uid = unsafe { libc::getuid() };
    // SAFETY: as above.
    let gid = unsafe { libc::getgid() };

    // SAFETY: unshare is async-signal-safe and CLONE_NEWUSER | CLONE_NEWNS only
    // requests new namespaces; on success the calling thread moves into them
    // and holds a full capability set in the new user namespace.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }

    // A non-initial user namespace must map at least one id before any
    // capability in it can be used. Mapping the caller's id onto itself keeps
    // the observed uid/gid and lets the process keep its files.
    write_map("/proc/self/uid_map", uid)?;
    // Writing gid_map unprivileged requires that group re-mapping is disabled
    // first; otherwise the kernel rejects the write with EPERM.
    write_str("/proc/self/setgroups", "deny\n")?;
    write_map("/proc/self/gid_map", gid)?;

    // SAFETY: mount(2) with NULL source/filesystem, a valid target and
    // MS_REC | MS_PRIVATE only changes mount propagation of the existing root;
    // on success the mount table is isolated from the host.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

/// Report whether this host lets a Run create the private namespace.
///
/// The probe runs in a forked child because entering the namespace is
/// irreversible for the calling process; the child exits immediately, so the
/// caller is left untouched.
///
/// # Errors
///
/// Returns a human-readable reason when the namespace cannot be created, such
/// as a host that restricts unprivileged user namespaces.
pub fn available() -> Result<(), String> {
    // SAFETY: doctor calls this before spawning any thread, and the child only
    // runs `private_namespace` (unshare and file writes) before `_exit`, all of
    // which are safe in a freshly forked single-threaded process.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    if pid == 0 {
        let code = match private_namespace() {
            Ok(()) => 0,
            Err(_) => 1,
        };
        // SAFETY: `_exit` terminates only the forked probe child.
        unsafe { libc::_exit(code) };
    }

    let mut status = 0;
    // SAFETY: `waitpid` acts on the child just forked above.
    if unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        Ok(())
    } else {
        Err("unprivileged user namespaces are restricted on this host".to_string())
    }
}

/// Map `id` onto itself (a single id) in the namespace's uid or gid map.
fn write_map(path: &str, id: u32) -> io::Result<()> {
    write_str(path, &format!("{id} {id} 1\n"))
}

fn write_str(path: &str, value: &str) -> io::Result<()> {
    // procfs map files reject O_CREAT/O_TRUNC, so open write-only and write the
    // whole value in one call.
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(value.as_bytes())
        .map_err(|err| io::Error::new(err.kind(), format!("cannot write {path}: {err}")))
}
