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
use std::io::{Cursor, Read};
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
    canaries: CanaryConfig,
) -> Result<fuser::BackgroundSession, std::io::Error> {
    let filesystem = FilterFs::with_canaries(root.to_path_buf(), Some(sender), canaries)?;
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

/// Reply types the filtered view can refuse with `EPERM` when a mutation
/// targets a protected path.
///
/// fuser 0.17 exposes `error` as an inherent method on each reply type rather
/// than through a shared trait, so this local trait names the one operation
/// the protection gate needs.
trait ProtectedReply {
    fn deny_protected(self);
}

impl ProtectedReply for ReplyAttr {
    fn deny_protected(self) {
        self.error(Errno::EPERM);
    }
}

impl ProtectedReply for ReplyCreate {
    fn deny_protected(self) {
        self.error(Errno::EPERM);
    }
}

impl ProtectedReply for ReplyEmpty {
    fn deny_protected(self) {
        self.error(Errno::EPERM);
    }
}

impl ProtectedReply for ReplyEntry {
    fn deny_protected(self) {
        self.error(Errno::EPERM);
    }
}

impl ProtectedReply for ReplyOpen {
    fn deny_protected(self) {
        self.error(Errno::EPERM);
    }
}

/// Refuse the reply with `EPERM` and return from the FUSE handler when the
/// path is protected; otherwise rebind the untouched reply to the same name.
macro_rules! deny_if_protected {
    ($view:ident, $rel:expr, $reply:ident) => {
        let Some($reply) = $view.deny_if_protected($rel, $reply) else {
            return;
        };
    };
}

/// Upper bound for a `.git/config` installed through the lock-file rename.
/// `git init` writes a handful of short keys; anything larger is not a
/// repository config and is refused without reading it.
const MAX_INIT_CONFIG_BYTES: u64 = 64 * 1024;

/// True when *text* is a config `git init` could have written.
///
/// `git init` rewrites `.git/config` several times and every write goes
/// through `config.lock` + rename onto the config. Direct opens of the config
/// are always denied, so this rename gate is the only way a config can enter
/// the view. Restricting it to init-shaped sections and benign keys means
/// `core.hooksPath`, an alias, an include or a user identity can never be
/// installed that way, and a crafted config cannot become persistence.
fn init_safe_config(text: &str) -> bool {
    const CORE_KEYS: &[&str] = &[
        "repositoryformatversion",
        "filemode",
        "bare",
        "logallrefupdates",
        "ignorecase",
        "precomposeunicode",
        "symlinks",
    ];
    const EXTENSIONS_KEYS: &[&str] = &["objectformat"];

    let mut section: Option<&str> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.ends_with('\\') {
            // A continuation hides part of a value from this line-based check.
            return false;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some(inner) = rest.strip_suffix(']') else {
                return false;
            };
            section = match inner.to_ascii_lowercase().as_str() {
                "core" => Some("core"),
                "extensions" => Some("extensions"),
                // Any other section, including a quoted subsection.
                _ => return false,
            };
            continue;
        }
        let (key, value) = match trimmed.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (trimmed, None),
        };
        let allowed = match section {
            Some("core") => CORE_KEYS,
            Some("extensions") => EXTENSIONS_KEYS,
            _ => return false,
        };
        if !allowed.contains(&key.to_ascii_lowercase().as_str()) {
            return false;
        }
        if let Some(value) = value {
            let benign = value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'.' | b'/' | b'-')
            });
            if value.is_empty() || !benign {
                return false;
            }
        }
    }
    true
}

fn stime(sec: i64, nsec: i64) -> SystemTime {
    UNIX_EPOCH + Duration::new(sec as u64, nsec as u32)
}

/// Honeypot canary configuration for the filtered view.
#[derive(Clone, Default)]
pub struct CanaryConfig {
    /// Whether canary reads are reported and synthetic canaries presented.
    pub enabled: bool,
    /// Developer-named project-relative paths monitored as canaries.
    pub paths: Vec<PathBuf>,
}

/// Built-in synthetic honeypot canaries (ADR 0026): plausible names with
/// obviously fake contents. Presented only by the view; never written to the
/// real project. Every content carries the `agentbox-canary-fake-do-not-use`
/// marker and no real credential format.
const BUILTIN_CANARIES: &[(&str, &str)] = &[
    (
        "prod-db-password.txt",
        "database password: agentbox-canary-fake-do-not-use\n\
         this is a honeypot canary planted by agentbox, not a real secret.\n",
    ),
    (
        "aws-credentials.txt",
        "aws_access_key_id = agentbox-canary-fake-do-not-use\n\
         this is a honeypot canary planted by agentbox, not a real secret.\n",
    ),
    (
        "ssh-private-key.txt",
        "private key material: agentbox-canary-fake-do-not-use\n\
         this is a honeypot canary planted by agentbox, not a real secret.\n",
    ),
];

enum Handle {
    Real(File),
    Synthetic(Cursor<Vec<u8>>),
}

enum ClonedHandle {
    Real(File),
    Synthetic(Vec<u8>),
}

struct State {
    next_ino: u64,
    next_fh: u64,
    by_path: HashMap<PathBuf, u64>,
    by_ino: HashMap<u64, PathBuf>,
    handles: HashMap<u64, (PathBuf, Handle)>,
    reported: HashSet<PathBuf>,
    reported_canary: HashSet<PathBuf>,
}

/// The interface the filtered view uses to decide whether a project-relative
/// path is protected: a frozen list taken at mount time plus live `.git`
/// rules. Mutations of a protected path are refused even when the path does
/// not exist on disk yet, so a child cannot create one first.
pub(crate) struct ProtectedGuard {
    /// The project root the frozen list was derived from.
    root: PathBuf,
    /// Project-relative protected paths frozen at mount time.
    frozen: Vec<PathBuf>,
}

impl ProtectedGuard {
    /// Freeze the protected paths of *root*, a canonical project root.
    pub(crate) fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            frozen: agentbox_core::policy::protected_relatives(root),
        }
    }

    /// True when a mutation of `rel` would touch a protected path: the path
    /// itself or anything below it. Read-only mounts cover protected paths
    /// that exist; this also covers the ones the child could create first.
    ///
    /// The frozen list is taken at mount time, so it misses a `.git` the child
    /// creates later with `git init`. The `.git` rules below therefore re-check
    /// the live filesystem: template samples and the hooks directory are
    /// allowed, but an active hook and every direct `.git/config` mutation are
    /// not. `git init` installs its config through `config.lock` + rename, and
    /// only [`FilterFs::rename`] may admit an init-shaped config that way.
    pub(crate) fn denied(&self, rel: &Path) -> bool {
        if self
            .frozen
            .iter()
            .any(|protected| rel.starts_with(protected))
        {
            return true;
        }
        let hooks = Path::new(".git/hooks");
        if rel == hooks {
            // A fresh `git init` must be able to create the hooks directory.
            // A pre-existing `.git` was already denied by the frozen check.
            return false;
        }
        if let Ok(child) = rel.strip_prefix(hooks) {
            // git init installs templates such as `pre-commit.sample`; every
            // other name (an active hook, a subdirectory, a nested path) is
            // persistence and must be refused.
            let direct = child.components().count() == 1;
            let sample = child
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().ends_with(b".sample"));
            return !(direct && sample);
        }
        // Every direct open, create, truncate, setattr, unlink or rename
        // *from* the config is refused. The lock-file rename onto it is the
        // one exception the `rename` gate handles itself.
        rel == Path::new(".git/config")
    }

    /// True when the frozen list already covers `.git/config`, as it does for
    /// a project whose `.git` existed at mount time. Such a project keeps the
    /// strict pre-existing behaviour: no config install at all.
    pub(crate) fn config_is_frozen_protected(&self) -> bool {
        let config = Path::new(".git/config");
        self.frozen
            .iter()
            .any(|protected| config.starts_with(protected))
    }
}

struct FilterFs {
    root: PathBuf,
    state: Mutex<State>,
    denied: Option<mpsc::UnboundedSender<Event>>,
    /// Protected paths mutations must never touch.
    guard: ProtectedGuard,
    /// Project-relative paths whose reads are reported as canary reads.
    canaries: HashSet<PathBuf>,
    /// Synthetic canary contents by project-relative path; presented only
    /// where no real file exists.
    synthetic: HashMap<PathBuf, Vec<u8>>,
}

impl FilterFs {
    fn new(root: PathBuf) -> std::io::Result<Self> {
        Self::with_events(root, None)
    }

    fn with_events(
        root: PathBuf,
        denied: Option<mpsc::UnboundedSender<Event>>,
    ) -> std::io::Result<Self> {
        Self::with_canaries(root, denied, CanaryConfig::default())
    }

    fn with_canaries(
        root: PathBuf,
        denied: Option<mpsc::UnboundedSender<Event>>,
        canaries: CanaryConfig,
    ) -> std::io::Result<Self> {
        let root = std::fs::canonicalize(&root)?;
        let guard = ProtectedGuard::new(&root);
        let (monitor, synthetic) = if canaries.enabled {
            let synthetic: HashMap<PathBuf, Vec<u8>> = BUILTIN_CANARIES
                .iter()
                .map(|(name, contents)| (PathBuf::from(name), contents.as_bytes().to_vec()))
                .collect();
            let mut monitor: HashSet<PathBuf> = synthetic.keys().cloned().collect();
            for path in &canaries.paths {
                // Hidden `.env*` patterns win over canary naming (ADR 0026).
                if !hidden_path(path) {
                    monitor.insert(path.clone());
                }
            }
            (monitor, synthetic)
        } else {
            (HashSet::new(), HashMap::new())
        };
        let mut state = State {
            next_ino: 2,
            next_fh: 1,
            by_path: HashMap::new(),
            by_ino: HashMap::new(),
            handles: HashMap::new(),
            reported: HashSet::new(),
            reported_canary: HashSet::new(),
        };
        state.by_path.insert(PathBuf::new(), 1);
        state.by_ino.insert(1, PathBuf::new());
        Ok(Self {
            root,
            state: Mutex::new(state),
            denied,
            guard,
            canaries: monitor,
            synthetic,
        })
    }

    /// Refuse `rel` with `EPERM` when it is protected, returning the reply
    /// untouched when the mutation may proceed.
    fn deny_if_protected<R: ProtectedReply>(&self, rel: &Path, reply: R) -> Option<R> {
        if self.guard.denied(rel) {
            reply.deny_protected();
            None
        } else {
            Some(reply)
        }
    }

    /// Install an init-shaped config through the lock-file rename that `git
    /// init` uses (four times on git 2.43, always via `config.lock` + rename).
    /// Direct writes are denied by [`ProtectedGuard::denied`], so this is the
    /// only way a `.git/config` can enter the view; admitting only
    /// [`init_safe_config`] text means `core.hooksPath`, an alias, an include
    /// or a user identity can never be planted here.
    fn install_init_config(&self, from: &Path) -> std::io::Result<()> {
        let source = self.full(from);
        let denied = || std::io::Error::from_raw_os_error(libc::EPERM);
        let meta = std::fs::symlink_metadata(&source)?;
        if !meta.file_type().is_file() || meta.len() > MAX_INIT_CONFIG_BYTES {
            return Err(denied());
        }
        let contents = std::fs::read(&source)?;
        if contents.len() as u64 > MAX_INIT_CONFIG_BYTES {
            return Err(denied());
        }
        let Ok(text) = std::str::from_utf8(&contents) else {
            return Err(denied());
        };
        if !init_safe_config(text) {
            return Err(denied());
        }
        let dest = self.full(Path::new(".git/config"));
        std::fs::rename(&source, &dest)?;
        // Re-read the installed file: a child that raced the lock file could
        // have swapped its contents between the check and the rename.
        let installed = std::fs::read(&dest)?;
        let still_safe = std::str::from_utf8(&installed)
            .map(init_safe_config)
            .unwrap_or(false);
        if !still_safe {
            let _ = std::fs::remove_file(&dest);
            return Err(denied());
        }
        Ok(())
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

    /// Report a canary read at most once per path per Run. Contents are
    /// never logged (§8.10); canary reads are served, not refused, so this
    /// is not a `Denied` event (ADR 0026).
    pub(crate) fn report_canary(&self, rel: &Path) {
        let mut state = self.lock_state();
        if !state.reported_canary.insert(rel.to_path_buf()) {
            return;
        }
        drop(state);
        if let Some(sender) = &self.denied {
            let _ = sender.send(Event::CanaryRead {
                path: rel.display().to_string(),
            });
        }
    }

    /// True when `rel` is a built-in synthetic canary with no real file
    /// behind it, so it must be served (or refused) from the view alone.
    /// If `rel` is a symlink chain ending at a path present in the view
    /// (a synthetic canary or a real file) whose real target is missing,
    /// return that final view-relative path. Canonicalization cannot do
    /// this because the target does not exist on the real filesystem, so
    /// the chain is followed lexically, staying inside the root. Hidden
    /// targets are never returned.
    fn alias_target(&self, rel: &Path) -> Option<PathBuf> {
        let mut current = rel.to_path_buf();
        for _ in 0..40 {
            let real = self.full(&current);
            let meta = std::fs::symlink_metadata(&real).ok()?;
            if !meta.file_type().is_symlink() {
                return None;
            }
            let target = std::fs::read_link(&real).ok()?;
            let joined = if target.is_absolute() {
                target.strip_prefix(&self.root).ok()?.to_path_buf()
            } else {
                current
                    .parent()
                    .map_or_else(|| target.clone(), |parent| parent.join(&target))
            };
            let mut norm = PathBuf::new();
            for component in joined.components() {
                match component {
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => {
                        if !norm.pop() {
                            return None;
                        }
                    }
                    std::path::Component::Normal(part) => norm.push(part),
                    std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                        return None;
                    }
                }
            }
            if norm == current || hidden_path(&norm) {
                return None;
            }
            current = norm;
            if self.synthetic.contains_key(&current)
                || std::fs::metadata(self.full(&current)).is_ok()
            {
                return Some(current);
            }
        }
        None
    }

    fn synthetic_absent(&self, rel: &Path) -> bool {
        self.synthetic.contains_key(rel) && !self.full(rel).exists()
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
        let meta = match std::fs::metadata(self.full(rel)) {
            Ok(meta) => meta,
            Err(err) => {
                // A built-in canary with no real file behind it gets a
                // synthetic attribute so lookup/getattr present it like a
                // small regular file (ADR 0026).
                if let Some(contents) = self.synthetic.get(rel) {
                    let epoch = SystemTime::UNIX_EPOCH;
                    return Ok(FileAttr {
                        ino: INodeNo(ino),
                        size: contents.len() as u64,
                        blocks: (contents.len() as u64).div_ceil(512),
                        atime: epoch,
                        mtime: epoch,
                        ctime: epoch,
                        crtime: epoch,
                        kind: FileType::RegularFile,
                        perm: 0o600,
                        nlink: 1,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                        blksize: 4096,
                        flags: 0,
                    });
                }
                return Err(err);
            }
        };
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
        // A symlink whose target is missing on the real filesystem (a
        // synthetic canary) resolves to itself above; follow it lexically
        // so the inode is stored under the target's view path and a read
        // is reported under the target name (ADR 0026).
        let rel = if std::fs::metadata(self.full(&rel)).is_err() {
            self.alias_target(&rel).unwrap_or(rel)
        } else {
            rel
        };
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
        deny_if_protected!(self, &rel, reply);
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
        deny_if_protected!(self, &rel, reply);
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
        deny_if_protected!(self, &rel, reply);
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
        deny_if_protected!(self, &rel, reply);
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
        // Never materialize a real file at a synthetic canary name.
        if self.synthetic_absent(&to) {
            reply.error(Errno::EPERM);
            return;
        }
        // `git init` installs `.git/config` only through `config.lock` +
        // rename, so this is the one path allowed to create it. A project
        // whose `.git` existed at mount keeps the strict deny, and a rename
        // out of a protected path (including out of `.git/config`) is refused
        // by the generic check below.
        if to == Path::new(".git/config")
            && !self.guard.config_is_frozen_protected()
            && !self.guard.denied(&from)
        {
            match self.install_init_config(&from) {
                Ok(()) => reply.ok(),
                Err(err) => reply.error(errno(&err)),
            }
            return;
        }
        deny_if_protected!(self, &from, reply);
        deny_if_protected!(self, &to, reply);
        match std::fs::rename(self.full(&from), self.full(&to)) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(errno(&err)),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, mut reply: ReplyOpen) {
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
        let create = flags.0 & libc::O_CREAT != 0;
        let truncate = flags.0 & libc::O_TRUNC != 0;
        if write || create || truncate {
            let Some(kept) = self.deny_if_protected(&rel, reply) else {
                return;
            };
            reply = kept;
        }
        if self.synthetic_absent(&rel) {
            // Serve the fake contents from memory; never let a write-side
            // open materialize a real file at the canary name.
            if write || create || truncate {
                reply.error(Errno::EPERM);
                return;
            }
            if read {
                self.report_canary(&rel);
            }
            let contents = self
                .synthetic
                .get(&rel)
                .expect("synthetic_absent checked")
                .clone();
            let mut state = self.lock_state();
            let fh = state.next_fh;
            state.next_fh += 1;
            state
                .handles
                .insert(fh, (rel, Handle::Synthetic(Cursor::new(contents))));
            reply.opened(FileHandle(fh), FopenFlags::empty());
            return;
        }
        if read && self.canaries.contains(&rel) {
            self.report_canary(&rel);
        }
        let mut opts = OpenOptions::new();
        opts.read(read)
            .write(write)
            .append(flags.0 & libc::O_APPEND != 0)
            .truncate(truncate)
            .create(create)
            .custom_flags(flags.0 & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC));
        match opts.open(self.full(&rel)) {
            Ok(file) => {
                let mut state = self.lock_state();
                let fh = state.next_fh;
                state.next_fh += 1;
                state.handles.insert(fh, (rel, Handle::Real(file)));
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
        let handle = self.lock_state().handles.get(&fh.0).map(|(_, h)| match h {
            Handle::Real(file) => file.try_clone().map(ClonedHandle::Real),
            Handle::Synthetic(cursor) => Ok(ClonedHandle::Synthetic(cursor.clone().into_inner())),
        });
        match handle {
            Some(Ok(ClonedHandle::Real(file))) => {
                let mut buf = vec![0u8; size as usize];
                match file.read_at(&mut buf, offset) {
                    Ok(n) => reply.data(&buf[..n]),
                    Err(err) => reply.error(errno(&err)),
                }
            }
            Some(Ok(ClonedHandle::Synthetic(contents))) => {
                let mut cursor = Cursor::new(contents);
                cursor.set_position(offset);
                let mut buf = vec![0u8; size as usize];
                match cursor.read(&mut buf) {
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
        let handle = self.lock_state().handles.get(&fh.0).map(|(_, h)| match h {
            Handle::Real(file) => file.try_clone().map(ClonedHandle::Real),
            Handle::Synthetic(cursor) => Ok(ClonedHandle::Synthetic(cursor.clone().into_inner())),
        });
        match handle {
            Some(Ok(ClonedHandle::Real(file))) => match file.write_at(data, offset) {
                Ok(n) => reply.written(n as u32),
                Err(err) => reply.error(errno(&err)),
            },
            // Synthetic canaries are read-only by construction (open
            // refuses write-side opens), so a write here is a bad handle.
            Some(Ok(ClonedHandle::Synthetic(_))) => reply.error(Errno::EBADF),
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
        // Never materialize a real file at a synthetic canary name.
        if self.synthetic_absent(&rel) {
            reply.error(Errno::EPERM);
            return;
        }
        deny_if_protected!(self, &rel, reply);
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
                    state.handles.insert(fh, (rel.clone(), Handle::Real(file)));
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
            // A symlink to a synthetic canary has no real target metadata;
            // list it under the target's inode so opens report the target.
            let resolved = if std::fs::metadata(self.full(&resolved)).is_err() {
                self.alias_target(&resolved).unwrap_or(resolved)
            } else {
                resolved
            };
            let kind = match std::fs::metadata(self.full(&resolved)) {
                Ok(meta) if meta.is_dir() => FileType::Directory,
                Ok(meta) if meta.is_file() => FileType::RegularFile,
                _ => FileType::RegularFile,
            };
            entries.push((self.ino_for(&resolved), name, kind));
        }
        // Present built-in synthetic canaries in their parent directory when
        // no real file sits at that name (ADR 0026).
        let listed: std::collections::HashSet<OsString> =
            entries.iter().map(|(_, name, _)| name.clone()).collect();
        for synth in self.synthetic.keys() {
            if synth.parent() == Some(rel.as_path()) && self.synthetic_absent(synth) {
                if let Some(name) = synth.file_name().map(OsString::from) {
                    if !listed.contains(&name) {
                        entries.push((self.ino_for(synth), name, FileType::RegularFile));
                    }
                }
            }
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
    fn protected_paths_are_denied_even_when_absent() {
        let root = tempfile::tempdir().expect("create a temporary root");
        let guard = ProtectedGuard::new(root.path());

        for denied in [
            ".vscode",
            ".vscode/tasks.json",
            ".github/workflows/ci.yml",
            ".envrc",
        ] {
            assert!(
                guard.denied(std::path::Path::new(denied)),
                "{denied} must be protected"
            );
        }
        for allowed in ["src/main.rs", ".github/CODEOWNERS", "inside"] {
            assert!(
                !guard.denied(std::path::Path::new(allowed)),
                "{allowed} must stay writable"
            );
        }
        // A fresh project must still allow `git init`.
        assert!(!guard.denied(std::path::Path::new(".git")));
        assert!(!guard.denied(std::path::Path::new(".git/hooks")));

        // The frozen list was taken when no `.git` existed. Creating one
        // later (what `git init` does) must not open the hooks and config:
        // the same guard must see the dynamic rules.
        std::fs::create_dir(root.path().join(".git")).expect("create a git directory");
        assert!(guard.denied(std::path::Path::new(".git/hooks/pre-commit")));
        assert!(!guard.denied(std::path::Path::new(".git/hooks/pre-commit.sample")));
        assert!(!guard.denied(std::path::Path::new(".git")));
        assert!(!guard.denied(std::path::Path::new(".git/hooks")));
        assert!(guard.denied(std::path::Path::new(".git/hooks/sub/x")));
        // Every direct mutation of `.git/config` is refused, absent or not.
        // The lock-file rename gate is the only path allowed to install an
        // init-shaped config, so this predicate cannot leak through.
        assert!(guard.denied(std::path::Path::new(".git/config")));
        std::fs::write(root.path().join(".git/config"), "").expect("create a git config");
        assert!(guard.denied(std::path::Path::new(".git/config")));
    }

    #[test]
    fn init_safe_config_accepts_only_repository_shape() {
        let template = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\
                        \tbare = false\n\tlogallrefupdates = true\n";
        assert!(init_safe_config(template));
        assert!(init_safe_config(""));
        assert!(init_safe_config(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n"
        ));
        assert!(init_safe_config("[extensions]\n\tobjectformat = sha256\n"));
        for unsafe_config in [
            "[core]\n\trepositoryformatversion = 0\n\thooksPath = evilhooks\n",
            "[core]\n\tbare = false\n[user]\n\temail = t@e.st\n",
            "[core]\n\tbare = false\n[alias]\n\tx = evil\n",
            "[core]\n\tbare = false\nthis is not a key\n",
            "[core \"worktree\"]\n\tbare = false\n",
            "[core]\n\tfilemode = \\\n\ttrue\n",
            "[core]\n\tbare =\n",
        ] {
            assert!(
                !init_safe_config(unsafe_config),
                "{unsafe_config:?} must not install as a repository config"
            );
        }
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
