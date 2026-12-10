//! Landlock helper: restrict our own filesystem rights, then `exec` a command.
//!
//! agentbox spawns this binary as the innermost isolation layer of a Run. It
//! applies a Landlock ruleset to itself and only then replaces itself with the
//! sandboxed command, so everything the command does inherits the ruleset.
//!
//! Failures are fatal and loud: an unenforced ruleset is a sandbox that does
//! not exist, so the helper exits 125 instead of running the command
//! unprotected.

#[path = "../process_tree.rs"]
mod process_tree;

use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Parser;
use landlock::{
    path_beneath_rules, Access, AccessFs, RestrictionStatus, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, ABI,
};

/// Exit code agentbox reserves for a sandbox setup or policy failure.
const SETUP_ERROR: i32 = 125;

#[derive(Parser, Debug)]
#[command(name = "agentbox-landlock", version, about)]
struct Cli {
    /// Create a private user and mount namespace before applying mounts.
    #[arg(long)]
    mount_ns: bool,
    /// Mount operation INDEX KIND SRC DEST, applied in INDEX order. Repeatable.
    #[arg(long, num_args = 4, value_names = ["INDEX", "KIND", "SRC", "DEST"])]
    mount_op: Vec<OsString>,
    /// Directory to enter after the mount operations, before applying the
    /// ruleset. Naming the project path only resolves through the bound
    /// filtered view once the binds are in place; the inherited cwd inode
    /// stays pinned to the underlying directory (issue #34).
    #[arg(long, hide = true, value_name = "PATH")]
    chdir: Option<PathBuf>,
    /// Path the sandboxed command may read but not write.
    #[arg(long, value_name = "PATH")]
    ro: Vec<PathBuf>,
    /// Path the sandboxed command may read and write.
    #[arg(long, value_name = "PATH")]
    rw: Vec<PathBuf>,
    /// Internal mode: kill a process tree when this process's parent dies.
    #[arg(long, hide = true)]
    kill_tree: Option<u32>,
    /// Start time of the tree root, used to avoid signalling a reused PID.
    #[arg(long, hide = true)]
    kill_starttime: Option<u64>,
    /// PID that must remain our parent in watchdog mode.
    #[arg(long, hide = true)]
    parent: Option<u32>,
    /// Install the seccomp denylist after the Landlock ruleset, before exec.
    #[arg(long, hide = true)]
    seccomp: bool,
    #[arg(last = true)]
    command: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountKind {
    Bind,
    RoBind,
    RoBindExec,
    Tmpfs,
}

#[derive(Debug, Clone)]
struct MountOp {
    index: usize,
    kind: MountKind,
    src: OsString,
    dest: PathBuf,
}

fn main() {
    let cli = Cli::parse();
    std::process::exit(run(&cli));
}

/// Apply the optional mount namespace, then the ruleset, then the command.
///
/// The returned value only happens on a failure path; a successful `exec`
/// never returns.
fn run(cli: &Cli) -> i32 {
    if let (Some(root), Some(starttime)) = (cli.kill_tree, cli.kill_starttime) {
        let Some(parent) = cli.parent else {
            return fail("--kill-tree requires --parent");
        };
        return watchdog(root, starttime, parent);
    }
    if cli.mount_ns {
        let ops = match parse_mount_ops(cli) {
            Ok(ops) => ops,
            Err(err) => return fail(&format!("invalid mount operations: {err}")),
        };
        if let Err(err) = setup_mount_namespace(&ops) {
            return fail(&format!("mount namespace setup failed: {err}"));
        }
        if let Some(dir) = &cli.chdir {
            if let Err(err) = std::env::set_current_dir(dir) {
                return fail(&format!(
                    "cannot enter {} after mount setup: {err}",
                    dir.display()
                ));
            }
        }
    } else if !cli.mount_op.is_empty() {
        return fail("--mount-op given without --mount-ns; refusing to ignore mount operations");
    } else if cli.chdir.is_some() {
        return fail("--chdir given without --mount-ns; refusing to ignore it");
    }

    if let Err(err) = drop_capabilities() {
        return fail(&format!("cannot drop capabilities: {err}"));
    }
    let status = match restrict(cli) {
        Ok(status) => status,
        Err(err) => return fail(&format!("landlock setup failed: {err}")),
    };

    if status.ruleset != RulesetStatus::FullyEnforced {
        return fail(&format!(
            "landlock ruleset is not fully enforced ({:?}); refusing to run",
            status.ruleset
        ));
    }

    if cli.seccomp {
        if let Err(err) = agentbox_core::seccomp::install() {
            return fail(&format!("cannot install the seccomp denylist: {err}"));
        }
    }

    exec(cli)
}

fn watchdog(root: u32, starttime: u64, parent: u32) -> i32 {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        // SAFETY: the set is initialised before use; sigemptyset and sigaddset
        // only prepare it, and pthread_sigmask only changes this thread's mask.
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        // SAFETY: prctl only sets this process's parent-death signal with a
        // valid signal number and no pointers.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
        // The signal only covers a parent that dies after prctl. If the parent
        // died before this process armed it, the kernel reparents us to the
        // host's init process instead, which is not always PID 1 (WSL uses a
        // Relay pid). Comparing against the pid the caller recorded catches
        // that case regardless of what the host uses for init.
        //
        // SAFETY: getppid has no side effects, and raise targets this thread
        // where SIGTERM is blocked, so the signal stays pending until sigwait
        // dequeues it.
        if libc::getppid() != parent as libc::pid_t {
            libc::raise(libc::SIGTERM);
        }
    }

    let mut signal = 0;
    unsafe {
        // SAFETY: sigwait blocks until one of the prepared signals is pending
        // and writes only the signal number through the valid pointer.
        libc::sigwait(&set, &mut signal);
    }

    if process_tree::process_alive(root, starttime) {
        process_tree::signal_tree(root, libc::SIGKILL);
    }
    0
}

/// Validate, deduplicate and sort the raw `--mount-op` values.
fn parse_mount_ops(cli: &Cli) -> Result<Vec<MountOp>, String> {
    if !cli.mount_op.len().is_multiple_of(4) {
        return Err("each --mount-op needs exactly INDEX KIND SRC DEST".to_string());
    }

    let mut ops = Vec::with_capacity(cli.mount_op.len() / 4);
    for chunk in cli.mount_op.as_chunks::<4>().0 {
        let index_text = chunk[0]
            .to_str()
            .ok_or_else(|| format!("invalid mount index {:?}: not valid UTF-8", chunk[0]))?;
        let index = index_text
            .parse::<usize>()
            .map_err(|err| format!("invalid mount index {index_text:?}: {err}"))?;
        let kind = match chunk[1].to_str() {
            Some("bind") => MountKind::Bind,
            Some("ro-bind") => MountKind::RoBind,
            Some("ro-bind-exec") => MountKind::RoBindExec,
            Some("tmpfs") => MountKind::Tmpfs,
            other => {
                return Err(format!(
                    "unknown mount kind {other:?}; expected bind, ro-bind, ro-bind-exec or tmpfs"
                ))
            }
        };
        ops.push(MountOp {
            index,
            kind,
            src: chunk[2].clone(),
            dest: PathBuf::from(&chunk[3]),
        });
    }

    let mut seen = HashSet::new();
    for op in &ops {
        if !seen.insert(op.index) {
            return Err(format!("duplicate mount operation index {}", op.index));
        }
    }
    ops.sort_by_key(|op| op.index);
    Ok(ops)
}

/// Enter a private user and mount namespace, make mounts private and apply ops.
fn setup_mount_namespace(ops: &[MountOp]) -> Result<(), String> {
    let uid = unsafe {
        // SAFETY: getuid takes no arguments and only reads kernel state.
        libc::getuid()
    };
    let gid = unsafe {
        // SAFETY: getgid takes no arguments and only reads kernel state.
        libc::getgid()
    };

    let result = unsafe {
        // SAFETY: unshare only changes this process's namespaces; it takes no
        // pointers and has no memory-safety preconditions.
        libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS)
    };
    if result != 0 {
        return Err(format!(
            "unshare(CLONE_NEWUSER | CLONE_NEWNS) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    write_proc("/proc/self/uid_map", &format!("0 {uid} 1\n"))?;
    write_proc("/proc/self/setgroups", "deny\n")?;
    write_proc("/proc/self/gid_map", &format!("0 {gid} 1\n"))?;

    let root = c_string(Path::new("/").as_os_str())?;
    mount(None, &root, None, libc::MS_PRIVATE | libc::MS_REC, None)?;

    for op in ops {
        apply_mount(op)?;
    }
    Ok(())
}

/// Drop every capability so the exec'd child cannot undo the mount layer.
fn drop_capabilities() -> Result<(), String> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [Data {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    let result = unsafe {
        // SAFETY: the header and two data structs are live for the duration of
        // the syscall, and capset only reads them.
        libc::syscall(libc::SYS_capset, &header, data.as_ptr())
    };
    if result == 0 {
        Ok(())
    } else {
        Err(format!(
            "capset failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Write a value into a procfs control file using the process's own fd.
fn write_proc(path: &str, value: &str) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| format!("cannot open {path} for writing: {err}"))?;
    file.write_all(value.as_bytes())
        .map_err(|err| format!("cannot write to {path}: {err}"))
}

/// Convert an OS path to a C string, rejecting interior NUL bytes.
fn c_string(value: &OsStr) -> Result<CString, String> {
    CString::new(value.as_bytes())
        .map_err(|err| format!("path {value:?} contains an interior NUL byte: {err}"))
}

/// Thin wrapper around libc::mount that reports the failing operation.
fn mount(
    source: Option<&CStr>,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> Result<(), String> {
    let result = unsafe {
        // SAFETY: every pointer is either null or points at a live CString
        // kept alive by the caller for the duration of this call; mount only
        // borrows them until it returns.
        libc::mount(
            source.map_or(std::ptr::null(), |value| value.as_ptr()),
            target.as_ptr(),
            fstype.map_or(std::ptr::null(), |value| value.as_ptr()),
            flags,
            data.map_or(std::ptr::null(), |value| {
                value.as_ptr() as *const libc::c_void
            }),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(format!(
            "mount on {target:?} failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Apply one bind, read-only bind or tmpfs mount.
fn apply_mount(op: &MountOp) -> Result<(), String> {
    let dest = c_string(op.dest.as_os_str())?;
    let result = match op.kind {
        MountKind::Bind => {
            let src = c_string(&op.src)?;
            mount(Some(&src), &dest, None, libc::MS_BIND, None)
        }
        // Protected paths must never run anything, so they stay noexec. Read
        // paths hold the agent's own tools (`/usr/bin`), so they keep execute:
        // a preset that adds `/usr/bin` would otherwise make every command
        // unexecutable with EACCES, including the shell itself.
        MountKind::RoBind | MountKind::RoBindExec => {
            let src = c_string(&op.src)?;
            mount(Some(&src), &dest, None, libc::MS_BIND, None)?;
            mount(None, &dest, None, remount_flags(op.kind), None)
        }
        MountKind::Tmpfs => {
            let fstype = c_string(OsStr::new("tmpfs"))?;
            let data = c_string(OsStr::new("size=64m"))?;
            mount(
                Some(&fstype),
                &dest,
                Some(&fstype),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                Some(&data),
            )
        }
    };
    result.map_err(|err| format!("mount operation {} ({:?}): {err}", op.index, op.kind))
}

/// Flags for the read-only remount that follows a bind mount.
///
/// `RoBindExec` is for read paths: the agent runs tools from `/usr/bin`, so
/// `MS_NOEXEC` there turns every command into EACCES.
fn remount_flags(kind: MountKind) -> libc::c_ulong {
    let mut flags =
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
    if kind == MountKind::RoBind {
        flags |= libc::MS_NOEXEC;
    }
    flags
}

/// Restrict this process to read-only `--ro` paths and read-write `--rw` paths.
fn restrict(cli: &Cli) -> Result<RestrictionStatus, landlock::RulesetError> {
    let access_all = AccessFs::from_all(ABI::V1);
    let access_read = AccessFs::from_read(ABI::V1);

    Ruleset::default()
        .handle_access(access_all)?
        .create()?
        .add_rules(path_beneath_rules(&cli.ro, access_read))?
        .add_rules(path_beneath_rules(&cli.rw, access_all))?
        .restrict_self()
}

/// Replace this process with the sandboxed command.
fn exec(cli: &Cli) -> i32 {
    let Some((program, args)) = cli.command.split_first() else {
        return fail("no command given to exec");
    };

    let mut command = Command::new(program);
    command.args(args);
    let err = command.exec();
    fail(&format!("failed to exec {program}: {err}"))
}

/// Report a fatal setup error on stderr and yield the setup exit code.
fn fail(message: &str) -> i32 {
    eprintln!("agentbox-landlock: {message}");
    let _ = std::io::stderr().flush();
    SETUP_ERROR
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_paths_are_remounted_without_execute() {
        assert_ne!(remount_flags(MountKind::RoBind) & libc::MS_NOEXEC, 0);
    }

    #[test]
    fn read_paths_keep_execute_while_staying_read_only() {
        let flags = remount_flags(MountKind::RoBindExec);
        assert_eq!(flags & libc::MS_NOEXEC, 0);
        assert_ne!(flags & libc::MS_RDONLY, 0);
    }
}
