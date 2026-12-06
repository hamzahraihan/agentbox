//! Filtered FUSE passthrough view of a project directory.
//!
//! The filesystem mirrors its `root` directory but hides every path component
//! whose name starts with `.env`. Hidden entries are invisible to `lookup`,
//! `getattr` and `readdir`, and attempts to create, rename or remove them are
//! rejected. Everything else remains fully readable and writable.
//!
//! Every path arriving from the kernel is resolved before use, so a visible
//! symlink cannot be used to reach a hidden target or a path outside the root.

#![allow(dead_code)]

use agentbox_core::Event;
use fuser::{
    spawn_mount2, BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem,
    FopenFlags, Generation, INodeNo, LockOwner, MountOption, OpenAccMode, OpenFlags, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyWrite, Request, TimeOrNow, WriteFlags,
};
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions, Permissions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

const TTL: Duration = Duration::ZERO;

/// How long a filtered-view mount may block before the Run fails closed.
///
/// A healthy FUSE mount completes in milliseconds. A mount that has not
/// returned by this bound is treated as stalled so preparation reports an
/// error and the CLI exits 125 instead of hanging forever (issue #16).
pub(crate) const MOUNT_TIMEOUT: Duration = Duration::from_secs(30);

/// Host-process override for [`MOUNT_TIMEOUT`], used by integration tests that
/// must observe the timeout without waiting 30 seconds.
const TEST_TIMEOUT_ENV: &str = "AGENTBOX_TEST_MOUNT_TIMEOUT_MS";

/// Host-process hook that delays the mount before it starts, used by
/// integration tests to simulate a stalled mount deterministically.
const TEST_STALL_ENV: &str = "AGENTBOX_TEST_STALL_MOUNT_MS";

/// Run `mount` on a helper thread and fail if it has not returned in time.
///
/// `spawn_mount2` blocks inside the mount syscall (or `fusermount3`) until the
/// mount is established or fails; without this bound a stall there would keep
/// the Run in preparation forever. On timeout the helper thread is left to
/// finish on its own, but the caller reports an error and exits, which tears
/// the process down.
fn bounded_mount<T, F>(timeout: Duration, mount: F) -> std::io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> std::io::Result<T> + Send + 'static,
{
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(mount());
    });
    match receiver.recv_timeout(timeout) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "the filtered project view did not mount within {}s",
                timeout.as_secs_f64()
            ),
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(std::io::Error::other(
            "the filtered project view mount thread exited without a result",
        )),
    }
}

/// The mount bound, honouring the integration-test override.
fn mount_timeout() -> Duration {
    std::env::var(TEST_TIMEOUT_ENV)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(MOUNT_TIMEOUT)
}

/// Delay the mount when the integration-test stall hook is set.
fn apply_test_stall() {
    if let Ok(value) = std::env::var(TEST_STALL_ENV) {
        if let Ok(millis) = value.parse::<u64>() {
            std::thread::sleep(Duration::from_millis(millis));
        }
    }
}

/// Build the mount configuration shared by both entry points.
fn mount_config() -> Config {
    let mut config = Config::default();
    config
        .mount_options
        .push(MountOption::FSName("agentbox".into()));
    config
}

/// Mount a filtered passthrough view of `root` at `mountpoint`.
///
/// The returned [`fuser::BackgroundSession`] is owned by the caller. Dropping
/// or unmounting it is the caller's responsibility; this module never
/// unmounts the filesystem itself. The filesystem name is set to `agentbox`
/// and `AutoUnmount` is deliberately not configured because it would require
/// the `allow_other` mount option.
///
/// # Errors
///
/// Returns the underlying I/O error if the FUSE mount cannot be established
/// (for example, a missing `/dev/fuse`, an invalid mountpoint, or a kernel
/// that does not support the negotiated ABI).
pub fn mount(root: &Path, mountpoint: &Path) -> Result<fuser::BackgroundSession, std::io::Error> {
    let filesystem = FilterFs::new(root.to_path_buf())?;
    let mountpoint = mountpoint.to_path_buf();
    let config = mount_config();
    bounded_mount(mount_timeout(), move || {
        apply_test_stall();
        spawn_mount2(filesystem, &mountpoint, &config)
    })
}

/// Mount the filtered view and report hidden-path denials to *sender*.
pub fn mount_with_events(
    root: &Path,
    mountpoint: &Path,
    sender: mpsc::UnboundedSender<Event>,
) -> Result<fuser::BackgroundSession, std::io::Error> {
    let filesystem = FilterFs::with_events(root.to_path_buf(), Some(sender))?;
    let mountpoint = mountpoint.to_path_buf();
    let config = mount_config();
    bounded_mount(mount_timeout(), move || {
        apply_test_stall();
        spawn_mount2(filesystem, &mountpoint, &config)
    })
}

fn hidden(name: &OsStr) -> bool {
    name.as_bytes().starts_with(b".env")
}

fn hidden_path(path: &Path) -> bool {
    path.components().any(|c| hidden(c.as_os_str()))
}

fn errno(err: &std::io::Error) -> Errno {
    Errno::from_i32(err.raw_os_error().unwrap_or(libc::EIO))
}

fn stime(sec: i64, nsec: i64) -> SystemTime {
    UNIX_EPOCH + Duration::new(sec as u64, nsec as u32)
}

struct State {
    next_ino: u64,
    next_fh: u64,
    by_path: HashMap<PathBuf, u64>,
    by_ino: HashMap<u64, PathBuf>,
    handles: HashMap<u64, (PathBuf, File)>,
    reported: HashSet<PathBuf>,
}

struct FilterFs {
    root: PathBuf,
    state: Mutex<State>,
    denied: Option<mpsc::UnboundedSender<Event>>,
}

impl FilterFs {
    fn new(root: PathBuf) -> std::io::Result<Self> {
        Self::with_events(root, None)
    }

    fn with_events(
        root: PathBuf,
        denied: Option<mpsc::UnboundedSender<Event>>,
    ) -> std::io::Result<Self> {
        let root = std::fs::canonicalize(&root)?;
        let mut state = State {
            next_ino: 2,
            next_fh: 1,
            by_path: HashMap::new(),
            by_ino: HashMap::new(),
            handles: HashMap::new(),
            reported: HashSet::new(),
        };
        state.by_path.insert(PathBuf::new(), 1);
        state.by_ino.insert(1, PathBuf::new());
        Ok(Self {
            root,
            state: Mutex::new(state),
            denied,
        })
    }

    /// Report a hidden-path denial at most once per Run.
    pub(crate) fn report_denied(&self, path: &Path) {
        let mut state = self.state.lock().expect("FUSE state mutex poisoned");
        if !state.reported.insert(path.to_path_buf()) {
            return;
        }
        drop(state);
        if let Some(sender) = &self.denied {
            let _ = sender.send(Event::Denied {
                path: path.display().to_string(),
                kind: "hidden .env* path".to_string(),
                policy_change: "allow_dotenv".to_string(),
            });
        }
    }

    /// Canonicalize `root.join(rel)` and return it only if it stays under the
    /// canonical root. Canonicalization follows every symlinked component,
    /// including the leaf, so a visible alias cannot reach a hidden target.
    /// Anything resolving outside the root is rejected with `EACCES`.
    fn resolve(&self, rel: &Path) -> std::io::Result<PathBuf> {
        let full = self.root.join(rel);
        let resolved = match std::fs::canonicalize(&full) {
            Ok(path) => path,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.resolve_missing(&full)?
            }
            Err(err) => return Err(err),
        };
        if resolved.starts_with(&self.root) {
            Ok(resolved)
        } else {
            Err(std::io::Error::from_raw_os_error(libc::EACCES))
        }
    }

    /// Canonicalize the nearest existing ancestor of a path that does not
    /// exist yet and append the missing tail. Creation requests are therefore
    /// checked against the real location they would write to.
    fn resolve_missing(&self, full: &Path) -> std::io::Result<PathBuf> {
        let mut current = full;
        let mut tail: Vec<OsString> = Vec::new();
        loop {
            match std::fs::canonicalize(current) {
                Ok(base) => {
                    let mut result = base;
                    for part in tail.into_iter().rev() {
                        result.push(part);
                    }
                    return Ok(result);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let name = current
                        .file_name()
                        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
                    tail.push(name.to_os_string());
                    current = current
                        .parent()
                        .ok_or_else(|| std::io::Error::from_raw_os_error(libc::ENOENT))?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Resolve `rel` and express the result relative to the canonical root.
    /// This is the form stored in the inode maps and used by every operation,
    /// so `getattr` and `readdir` agree on what a given inode points at.
    fn resolved_rel(&self, rel: &Path) -> std::io::Result<PathBuf> {
        let resolved = self.resolve(rel)?;
        Ok(resolved
            .strip_prefix(&self.root)
            .unwrap_or(&resolved)
            .to_path_buf())
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn full(&self, rel: &Path) -> PathBuf {
        self.root.join(rel)
    }

    fn ino_for(&self, rel: &Path) -> u64 {
        let mut state = self.lock_state();
        if let Some(ino) = state.by_path.get(rel) {
            return *ino;
        }
        let ino = state.next_ino;
        state.next_ino += 1;
        state.by_path.insert(rel.to_path_buf(), ino);
        state.by_ino.insert(ino, rel.to_path_buf());
        ino
    }

    fn path_for(&self, ino: u64) -> Option<PathBuf> {
        self.lock_state().by_ino.get(&ino).cloned()
    }

    fn attr(&self, rel: &Path, ino: u64) -> std::io::Result<FileAttr> {
        let meta = std::fs::metadata(self.full(rel))?;
        Ok(FileAttr {
            ino: INodeNo(ino),
            size: meta.len(),
            blocks: meta.blocks(),
            atime: stime(meta.atime(), meta.atime_nsec()),
            mtime: stime(meta.mtime(), meta.mtime_nsec()),
            ctime: stime(meta.ctime(), meta.ctime_nsec()),
            crtime: SystemTime::UNIX_EPOCH,
            kind: FileType::from_std(meta.file_type()).unwrap_or(FileType::RegularFile),
            perm: meta.permissions().mode() as u16,
            nlink: meta.nlink() as u32,
            uid: meta.uid(),
            gid: meta.gid(),
            rdev: meta.rdev() as u32,
            blksize: 4096,
            flags: 0,
        })
    }
}

impl Filesystem for FilterFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        if hidden(name) {
            self.report_denied(Path::new(name));
            reply.error(Errno::ENOENT);
            return;
        }
        let Some(parent_path) = self.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let rel = match self.resolved_rel(&parent_path.join(name)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::ENOENT);
            return;
        }
        match self.attr(&rel, self.ino_for(&rel)) {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let Some(rel) = self.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::ENOENT);
            return;
        }
        match self.attr(&rel, ino.0) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let Some(rel) = self.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::EPERM);
            return;
        }
        let full = self.full(&rel);
        if let Some(size) = size {
            if let Ok(file) = OpenOptions::new().write(true).open(&full) {
                let _ = file.set_len(size);
            }
        }
        if let Some(mode) = mode {
            let _ = std::fs::set_permissions(&full, Permissions::from_mode(mode));
        }
        match self.attr(&rel, ino.0) {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        if hidden(name) {
            self.report_denied(Path::new(name));
            reply.error(Errno::EPERM);
            return;
        }
        let Some(parent_path) = self.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let rel = match self.resolved_rel(&parent_path.join(name)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::EPERM);
            return;
        }
        let full = self.full(&rel);
        if let Err(err) = std::fs::create_dir(&full) {
            reply.error(errno(&err));
            return;
        }
        let _ = std::fs::set_permissions(&full, Permissions::from_mode(mode & !umask));
        match self.attr(&rel, self.ino_for(&rel)) {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if hidden(name) {
            self.report_denied(Path::new(name));
            reply.error(Errno::EPERM);
            return;
        }
        let Some(parent_path) = self.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let rel = match self.resolved_rel(&parent_path.join(name)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::EPERM);
            return;
        }
        match std::fs::remove_file(self.full(&rel)) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        if hidden(name) {
            self.report_denied(Path::new(name));
            reply.error(Errno::EPERM);
            return;
        }
        let Some(parent_path) = self.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let rel = match self.resolved_rel(&parent_path.join(name)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::EPERM);
            return;
        }
        match std::fs::remove_dir(self.full(&rel)) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        if hidden(name) || hidden(newname) {
            self.report_denied(Path::new(name));
            self.report_denied(Path::new(newname));
            reply.error(Errno::EPERM);
            return;
        }
        let (Some(from_parent), Some(to_parent)) =
            (self.path_for(parent.0), self.path_for(newparent.0))
        else {
            reply.error(Errno::ENOENT);
            return;
        };
        let from = match self.resolved_rel(&from_parent.join(name)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        let to = match self.resolved_rel(&to_parent.join(newname)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        if hidden_path(&from) || hidden_path(&to) {
            self.report_denied(&from);
            self.report_denied(&to);
            reply.error(Errno::EPERM);
            return;
        }
        match std::fs::rename(self.full(&from), self.full(&to)) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let Some(rel) = self.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::EPERM);
            return;
        }
        let write = flags.acc_mode() != OpenAccMode::O_RDONLY;
        let read = flags.acc_mode() != OpenAccMode::O_WRONLY;
        let mut opts = OpenOptions::new();
        opts.read(read)
            .write(write)
            .append(flags.0 & libc::O_APPEND != 0)
            .truncate(flags.0 & libc::O_TRUNC != 0)
            .create(flags.0 & libc::O_CREAT != 0)
            .custom_flags(flags.0 & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC));
        match opts.open(self.full(&rel)) {
            Ok(file) => {
                let mut state = self.lock_state();
                let fh = state.next_fh;
                state.next_fh += 1;
                state.handles.insert(fh, (rel, file));
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let handle = self
            .lock_state()
            .handles
            .get(&fh.0)
            .map(|(_, file)| file.try_clone());
        match handle {
            Some(Ok(file)) => {
                let mut buf = vec![0u8; size as usize];
                match file.read_at(&mut buf, offset) {
                    Ok(n) => reply.data(&buf[..n]),
                    Err(err) => reply.error(errno(&err)),
                }
            }
            Some(Err(err)) => reply.error(errno(&err)),
            None => reply.error(Errno::EBADF),
        }
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let handle = self
            .lock_state()
            .handles
            .get(&fh.0)
            .map(|(_, file)| file.try_clone());
        match handle {
            Some(Ok(file)) => match file.write_at(data, offset) {
                Ok(n) => reply.written(n as u32),
                Err(err) => reply.error(errno(&err)),
            },
            Some(Err(err)) => reply.error(errno(&err)),
            None => reply.error(Errno::EBADF),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        self.lock_state().handles.remove(&fh.0);
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        if hidden(name) {
            reply.error(Errno::EPERM);
            return;
        }
        let Some(parent_path) = self.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let rel = match self.resolved_rel(&parent_path.join(name)) {
            Ok(rel) => rel,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        if hidden_path(&rel) {
            self.report_denied(&rel);
            reply.error(Errno::EPERM);
            return;
        }
        let mut opts = OpenOptions::new();
        opts.read(true)
            .write(true)
            .create(true)
            .truncate(flags & libc::O_TRUNC != 0)
            .mode(mode & !umask);
        match opts.open(self.full(&rel)) {
            Ok(file) => {
                let ino = self.ino_for(&rel);
                let fh = {
                    let mut state = self.lock_state();
                    let fh = state.next_fh;
                    state.next_fh += 1;
                    state.handles.insert(fh, (rel.clone(), file));
                    fh
                };
                match self.attr(&rel, ino) {
                    Ok(attr) => reply.created(
                        &TTL,
                        &attr,
                        Generation(0),
                        FileHandle(fh),
                        FopenFlags::empty(),
                    ),
                    Err(err) => reply.error(errno(&err)),
                }
            }
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(rel) = self.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let dir = match std::fs::read_dir(self.full(&rel)) {
            Ok(dir) => dir,
            Err(err) => {
                reply.error(errno(&err));
                return;
            }
        };
        let mut entries: Vec<(u64, OsString, FileType)> = Vec::new();
        let parent_ino = rel.parent().map(|pp| self.ino_for(pp)).unwrap_or(ino.0);
        entries.push((ino.0, OsString::from("."), FileType::Directory));
        entries.push((parent_ino, OsString::from(".."), FileType::Directory));
        for item in dir.flatten() {
            let name = item.file_name();
            if hidden(&name) {
                continue;
            }
            let child = rel.join(&name);
            let resolved = match self.resolved_rel(&child) {
                Ok(resolved) => resolved,
                Err(_) => continue,
            };
            if hidden_path(&resolved) {
                continue;
            }
            let kind = match std::fs::metadata(self.full(&resolved)) {
                Ok(meta) if meta.is_dir() => FileType::Directory,
                Ok(meta) if meta.is_file() => FileType::RegularFile,
                _ => FileType::RegularFile,
            };
            entries.push((self.ino_for(&resolved), name, kind));
        }
        for (i, (child_ino, name, kind)) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(child_ino), i as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn denial_is_reported_once_per_path() {
        let root = tempfile::tempdir().expect("create a temporary root");
        let (tx, mut rx) = mpsc::unbounded_channel();
        let fs = FilterFs::with_events(root.path().to_path_buf(), Some(tx))
            .expect("create a filtered view");

        fs.report_denied(std::path::Path::new(".env"));
        fs.report_denied(std::path::Path::new(".env"));

        let event = rx.try_recv().expect("first denial is reported");
        let Event::Denied {
            path,
            kind,
            policy_change,
        } = event
        else {
            panic!("expected a denial event");
        };
        assert_eq!(path, ".env");
        assert_eq!(kind, "hidden .env* path");
        assert_eq!(policy_change, "allow_dotenv");
        assert!(rx.try_recv().is_err(), "the same path must not repeat");
    }

    #[test]
    fn a_stalled_mount_is_bounded() {
        let started = std::time::Instant::now();
        let error = bounded_mount(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok::<(), std::io::Error>(())
        })
        .expect_err("a mount that never returns must time out");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the bound must fire long before the mount returns"
        );
    }

    #[test]
    fn a_mount_that_returns_is_passed_through() {
        let value = bounded_mount(Duration::from_secs(5), || Ok::<u32, std::io::Error>(7))
            .expect("a mount that returns must succeed");
        assert_eq!(value, 7);
    }
}
