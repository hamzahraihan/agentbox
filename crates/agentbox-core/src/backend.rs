//! Isolation backends: availability probing, layered spawn planning, and argv
//! construction.
//!
//! A [`Backend`] turns a policy into the command line that enforces it. Adding
//! a backend only touches this module: callers depend on the trait and the
//! [`plan`] selection point, not on a concrete mechanism.
//!
//! The spawn plan is a layer stack. `Strict` runs every layer that is
//! available on the host, from the outermost (bubblewrap) to the innermost
//! (landlock). When a layer is missing and `best_effort` is set, the plan
//! records the missing layer in `unenforced` and runs the rest. Without
//! `best_effort`, any missing layer is an error.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::str::FromStr;

use crate::error::CoreError;
use crate::landlock;
use crate::policy::{NetworkMode, Policy, FORWARDER_PORT};

/// An isolation mechanism that can run a command under a [`Policy`].
pub trait Backend: Send + Sync {
    /// Human-readable name used in diagnostics.
    fn name(&self) -> &'static str;

    /// Whether this backend can be used on the current host.
    fn available(&self) -> bool;

    /// Installed version of the underlying tool, when it can be determined.
    fn version(&self) -> Option<String>;

    /// Build the arguments that apply *policy* to *command*.
    fn argv(&self, policy: &Policy, command: &[String]) -> Result<Vec<OsString>, CoreError>;
}

/// The bubblewrap backend.
pub struct BubblewrapBackend;

impl Backend for BubblewrapBackend {
    fn name(&self) -> &'static str {
        "bubblewrap"
    }

    fn available(&self) -> bool {
        Self::version_output().is_some_and(|output| output.status.success())
    }

    fn version(&self) -> Option<String> {
        let output = Self::version_output()?;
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

    fn argv(&self, policy: &Policy, command: &[String]) -> Result<Vec<OsString>, CoreError> {
        bubblewrap_argv(policy, command, None)
    }
}

/// The Landlock backend.
///
/// Availability is true when the kernel exposes Landlock *and* the
/// `agentbox-landlock` helper binary is present. The helper runs inside the
/// outer namespace and applies the Landlock ruleset to itself before `exec`.
pub struct LandlockBackend;

impl Backend for LandlockBackend {
    fn name(&self) -> &'static str {
        "landlock"
    }

    fn available(&self) -> bool {
        landlock::landlock_available() && landlock::helper_path().is_ok()
    }

    fn version(&self) -> Option<String> {
        if self.available() {
            Some(format!("ABI {}", landlock::landlock_abi()))
        } else {
            None
        }
    }

    fn argv(&self, policy: &Policy, command: &[String]) -> Result<Vec<OsString>, CoreError> {
        landlock_argv(policy, command, true)
    }
}

/// Which isolation layers a run should use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    /// All layers that are available. The planner records the ones that are
    /// missing in `unenforced` when `best_effort` is set.
    Strict,
    /// Bubblewrap only, with Landlock recorded as unenforced.
    Bubblewrap,
    /// Landlock only, with bubblewrap recorded as unenforced.
    Landlock,
}

impl FromStr for BackendKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "strict" => Ok(Self::Strict),
            "bubblewrap" => Ok(Self::Bubblewrap),
            "landlock" => Ok(Self::Landlock),
            other => Err(format!(
                "unknown backend {other:?}; expected 'strict', 'bubblewrap', or 'landlock'"
            )),
        }
    }
}

impl BackendKind {
    /// Canonical name used in CLI flags, snapshot metadata and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Bubblewrap => "bubblewrap",
            Self::Landlock => "landlock",
        }
    }
}

/// One layer's status as the planner sees it.
#[derive(Debug, Clone)]
pub struct BackendStatus {
    /// The layer's name, stable for `doctor` output.
    pub name: &'static str,
    /// Whether this layer can be used on the current host.
    pub available: bool,
    /// Human-readable detail shown when the layer is missing.
    pub detail: String,
}

/// The layered spawn plan produced by [`plan`].
#[derive(Debug, Clone)]
pub struct RunPlan {
    /// The ordered layer stack to apply, outermost first.
    pub layers: Vec<BackendKind>,
    /// One entry per layer that is not applied, naming what is not enforced.
    pub unenforced: Vec<String>,
    /// One entry per known layer, for `doctor` reporting.
    pub statuses: Vec<BackendStatus>,
}

/// Plan which isolation layers to apply for *kind*, honouring *best_effort*.
///
/// `Strict` layers both available layers; when one is missing, `best_effort`
/// downgrades to the available layer and records the missing one in
/// `unenforced`. Explicit `Bubblewrap` and `Landlock` kinds behave the same
/// way for their own layer: when the requested layer is missing and
/// `best_effort` is set, the other available layer is used instead, with the
/// missing one recorded in `unenforced`.
///
/// The layers returned are ordered outermost first. An empty `layers`
/// vector is an error even when `best_effort` is set: no layer means no
/// isolation.
pub fn plan(kind: BackendKind, best_effort: bool) -> Result<RunPlan, CoreError> {
    let bwrap_status = probe_bubblewrap();
    let ll_status = probe_landlock();
    let bwrap_ok = bwrap_status.available;
    let ll_ok = ll_status.available;

    let mut layers: Vec<BackendKind> = Vec::new();
    let mut unenforced: Vec<String> = Vec::new();

    match kind {
        BackendKind::Strict => {
            // Layers are ordered outermost first: bubblewrap on the outside,
            // landlock on the inside.
            if bwrap_ok {
                layers.push(BackendKind::Bubblewrap);
            }
            if ll_ok {
                layers.push(BackendKind::Landlock);
            }
            if !bwrap_ok {
                unenforced
                    .push("bubblewrap: mount, PID and network namespaces not enforced".to_string());
            }
            if !ll_ok {
                unenforced.push("landlock: filesystem access rules not enforced".to_string());
            }
            if layers.is_empty() {
                // Security invariant: no layer means no isolation, so even
                // best-effort mode must fail closed.
                return Err(backend_unavailable(&[&bwrap_status, &ll_status]));
            }
            if !best_effort && !unenforced.is_empty() {
                let missing = if !bwrap_ok && !ll_ok {
                    vec![&bwrap_status, &ll_status]
                } else if !bwrap_ok {
                    vec![&bwrap_status]
                } else {
                    vec![&ll_status]
                };
                return Err(backend_unavailable(&missing));
            }
        }
        BackendKind::Bubblewrap => {
            if !bwrap_ok {
                return Err(backend_unavailable(&[&bwrap_status]));
            }
            layers.push(BackendKind::Bubblewrap);
            unenforced.push("landlock: filesystem access rules not enforced".to_string());
        }
        BackendKind::Landlock => {
            if !ll_ok {
                return Err(backend_unavailable(&[&ll_status]));
            }
            layers.push(BackendKind::Landlock);
            unenforced
                .push("bubblewrap: mount, PID and network namespaces not enforced".to_string());
        }
    }

    if layers.is_empty() {
        return Err(backend_unavailable(&[&bwrap_status, &ll_status]));
    }

    Ok(RunPlan {
        layers,
        unenforced,
        statuses: vec![bwrap_status, ll_status],
    })
}

/// Probe bubblewrap: is it installed?
fn probe_bubblewrap() -> BackendStatus {
    let backend = BubblewrapBackend;
    let available = backend.available();
    let detail = if available {
        backend.version().unwrap_or_else(|| "installed".to_string())
    } else {
        "bwrap binary not found".to_string()
    };
    BackendStatus {
        name: "bubblewrap",
        available,
        detail,
    }
}

/// Probe Landlock: is the ABI usable and is the helper present?
fn probe_landlock() -> BackendStatus {
    let backend = LandlockBackend;
    let available = backend.available();
    let detail = if available {
        backend.version().unwrap_or_else(|| "installed".to_string())
    } else if !landlock::landlock_available() {
        "kernel does not expose Landlock".to_string()
    } else {
        "agentbox-landlock helper not found".to_string()
    };
    BackendStatus {
        name: "landlock",
        available,
        detail,
    }
}

/// Build a `BackendUnavailable` error naming each missing backend, why it is
/// unavailable, and the protection that would not be enforced.
fn backend_unavailable(statuses: &[&BackendStatus]) -> CoreError {
    let missing: Vec<String> = statuses
        .iter()
        .filter(|status| !status.available)
        .map(|status| {
            let protection = match status.name {
                "bubblewrap" => "mount, PID and network namespaces",
                "landlock" => "filesystem access rules",
                _ => "isolation restrictions",
            };
            format!(
                "{} ({}, {} not enforced)",
                status.name, status.detail, protection
            )
        })
        .collect();
    let names = if missing.is_empty() {
        "the requested backend".to_string()
    } else {
        missing.join("; ")
    };
    CoreError::BackendUnavailable(names)
}

/// The backend selected for a Run.
pub fn default_backend() -> &'static dyn Backend {
    &BubblewrapBackend
}

/// Environment variables for proxy modes, shared by the direct child env and
/// bwrap's `--setenv` flags. Real credential values are never included: the
/// child gets placeholders and a loopback base URL only.
fn proxy_env(policy: &Policy) -> Vec<(String, OsString)> {
    let mut vars = Vec::new();
    if !matches!(policy.network, NetworkMode::Install | NetworkMode::Proxy) {
        return vars;
    }
    let proxy = OsString::from(format!("http://127.0.0.1:{FORWARDER_PORT}"));
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        vars.push((key.to_owned(), proxy.clone()));
    }
    if policy.network == NetworkMode::Proxy {
        vars.push(("AGENTBOX_PROXY_BASE_URL".to_owned(), proxy.clone()));
        for credential in &policy.proxy.credentials {
            vars.push((
                credential.env.clone(),
                OsString::from("agentbox-placeholder"),
            ));
            if let Some(name) = &credential.base_url_env {
                vars.push((name.clone(), proxy.clone()));
            }
        }
    }
    vars
}

/// The environment variables a sandboxed child receives.
///
/// The child starts with a cleared environment; this map is the complete
/// allowlist. Inherited API keys and credentials are never passed through.
pub fn child_env(policy: &Policy) -> std::collections::BTreeMap<OsString, OsString> {
    let mut env = std::collections::BTreeMap::new();
    env.insert("PATH".into(), env_or("PATH", "/usr/bin:/bin"));
    env.insert(
        "HOME".into(),
        policy.sandbox_home.as_os_str().to_os_string(),
    );
    env.insert("LANG".into(), env_or("LANG", "C.UTF-8"));
    env.insert("TERM".into(), env_or("TERM", "dumb"));
    for (key, value) in proxy_env(policy) {
        env.insert(OsString::from(key), value);
    }
    if policy.view_is_fuse {
        env.insert("GIT_DISCOVERY_ACROSS_FILESYSTEM".into(), "1".into());
    }
    env
}

/// Build the bubblewrap argv that applies *policy* to *command*.
///
/// When *landlock_helper* is `Some`, the helper binary is appended after
/// `--` together with exactly the [`landlock_argv`] arguments, so the
/// helper runs inside bwrap after its mounts complete and `exec`s the
/// command. When `None`, the command is appended directly.
pub fn bubblewrap_argv(
    policy: &Policy,
    command: &[String],
    landlock_helper: Option<&Path>,
) -> Result<Vec<OsString>, CoreError> {
    let mut args: Vec<OsString> = Vec::new();

    for flag in [
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ] {
        args.push(flag.into());
    }

    if policy.network != NetworkMode::On {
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
    push_bind_at(
        &mut args,
        policy.project_view.as_ref().unwrap_or(&policy.project),
        &policy.project,
    );
    for path in &policy.writable_paths {
        push_bind(&mut args, path);
    }
    // These mounts must follow the writable project bind so they override it.
    for op in protected_mounts(policy) {
        match op {
            ProtectedOp::Anchor(path) => {
                args.push("--bind".into());
                args.push(path.as_os_str().to_owned());
                args.push(path.as_os_str().to_owned());
            }
            ProtectedOp::ReadOnly(src, dest) => {
                args.push("--ro-bind".into());
                args.push(src.as_os_str().to_owned());
                args.push(dest.as_os_str().to_owned());
            }
        }
    }
    for path in &policy.read_paths {
        args.push("--ro-bind".into());
        args.push(path.as_os_str().to_owned());
        args.push(path.as_os_str().to_owned());
    }
    // Host credential directories stay outside the project and sandbox home;
    // cover them with empty tmpfs so the read-only root mount cannot expose
    // them to the child (issue #15, scenario S3).
    for path in hidden_home_dirs() {
        args.push("--tmpfs".into());
        args.push(path.as_os_str().to_owned());
    }
    if policy.hide_mnt {
        args.push("--tmpfs".into());
        args.push("/mnt".into());
    }

    args.push("--chdir".into());
    args.push(policy.project.as_os_str().to_owned());

    push_setenv(&mut args, "PATH", &env_or("PATH", "/usr/bin:/bin"));
    push_setenv(&mut args, "HOME", policy.sandbox_home.as_os_str());
    push_setenv(&mut args, "LANG", &env_or("LANG", "C.UTF-8"));
    push_setenv(&mut args, "TERM", &env_or("TERM", "dumb"));
    if policy.view_is_fuse {
        push_setenv(
            &mut args,
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            OsStr::new("1"),
        );
    }
    for (key, value) in proxy_env(policy) {
        push_setenv(&mut args, &key, &value);
    }

    args.push("--die-with-parent".into());
    args.push("--".into());

    if let Some(helper) = landlock_helper {
        args.push(helper.as_os_str().to_owned());
        let inner = landlock_argv(policy, command, false)?;
        args.extend(inner);
    } else {
        for arg in command {
            args.push(arg.into());
        }
    }

    Ok(args)
}

/// Build the helper argv that applies *policy* to *command* via Landlock.
///
/// The helper itself is the outer command; these are its arguments. It
/// applies the ruleset to itself and then `exec`s the user command. When no
/// bubblewrap layer surrounds it, *mount_layer* asks the helper to create a
/// private user/mount namespace and apply the same mount protections itself.
pub fn landlock_argv(
    policy: &Policy,
    command: &[String],
    mount_layer: bool,
) -> Result<Vec<OsString>, CoreError> {
    let mut args: Vec<OsString> = Vec::new();

    if mount_layer {
        push_mount_ops(&mut args, policy);
    }

    args.extend(vec![
        "--ro".into(),
        "/".into(),
        "--rw".into(),
        policy.project.as_os_str().to_owned(),
        "--rw".into(),
        policy.sandbox_home.as_os_str().to_owned(),
    ]);
    for path in &policy.writable_paths {
        args.extend(vec!["--rw".into(), path.as_os_str().to_owned()]);
    }
    if !mount_layer {
        args.extend(vec!["--rw".into(), "/tmp".into()]);
    }
    args.extend(vec!["--rw".into(), "/dev/null".into()]);
    if policy.seccomp {
        args.push("--seccomp".into());
    }
    for path in &policy.protected {
        args.push("--ro".into());
        args.push(path.as_os_str().to_owned());
    }
    for path in &policy.read_paths {
        args.push("--ro".into());
        args.push(path.as_os_str().to_owned());
    }
    args.push("--".into());
    for arg in command {
        args.push(arg.into());
    }
    Ok(args)
}

/// Append the ordered mount operations the helper applies when bubblewrap is
/// absent. The indices are the helper's application order.
fn push_mount_ops(args: &mut Vec<OsString>, policy: &Policy) {
    args.push("--mount-ns".into());
    // The helper inherits a cwd pinned to the real project directory, which
    // the binds below do not repoint; entering the project by name after the
    // mounts resolves through the filtered view (issue #34), mirroring
    // bubblewrap's `--chdir` after its mounts.
    args.push("--chdir".into());
    args.push(policy.project.as_os_str().to_owned());

    let mut index = 0usize;
    let mut push = |kind: &str, src: &Path, dest: &Path| {
        args.push("--mount-op".into());
        args.push(index.to_string().into());
        args.push(kind.into());
        args.push(src.as_os_str().to_owned());
        args.push(dest.as_os_str().to_owned());
        index += 1;
    };

    // Landlock's `--ro /` denies writes outside the allowlist; remounting the
    // root itself read-only is rejected by some kernels (including WSL2).
    push("bind", &policy.sandbox_home, &policy.sandbox_home);
    push(
        "bind",
        policy.project_view.as_ref().unwrap_or(&policy.project),
        &policy.project,
    );
    for path in &policy.writable_paths {
        push("bind", path, path);
    }
    for op in protected_mounts(policy) {
        match op {
            ProtectedOp::Anchor(path) => push("bind", &path, &path),
            ProtectedOp::ReadOnly(src, dest) => push("ro-bind", &src, &dest),
        }
    }
    for path in &policy.read_paths {
        push("ro-bind-exec", path, path);
    }
    // Host credential directories are covered by an empty tmpfs before the
    // Landlock rules are applied, because Landlock cannot deny a path that a
    // `--ro /` rule already allows (issue #15, scenario S3).
    for path in hidden_home_dirs() {
        push("tmpfs", Path::new(""), &path);
    }
    if policy.hide_mnt {
        push("tmpfs", Path::new(""), Path::new("/mnt"));
    }
}

/// One mount that protects a persistence path inside the project.
enum ProtectedOp {
    /// Bind a directory onto itself so it becomes a mountpoint and cannot be
    /// renamed away, while its contents stay writable.
    Anchor(PathBuf),
    /// Bind an existing protected path read-only at its destination.
    ReadOnly(PathBuf, PathBuf),
}

/// Mounts that protect persistence paths inside the project.
///
/// Normal runs bind each path onto itself. Overlay runs rebase protected paths
/// into the work copy, so the source is the work path but the destination must
/// be the matching path under the project root, where the work tree is mounted.
///
/// Every ancestor between the project root and a protected path is anchored
/// first: a mountpoint cannot be renamed (`EBUSY`), so the protected leaf
/// cannot be moved out from under its read-only mount by renaming a parent
/// such as `.git` or `.github`.
fn protected_mounts(policy: &Policy) -> Vec<ProtectedOp> {
    let overlay_root = if policy.view_is_fuse {
        None
    } else {
        policy.project_view.as_deref()
    };
    let mut ops = Vec::new();
    let mut anchored: Vec<PathBuf> = Vec::new();
    for path in policy
        .protected
        .iter()
        .filter(|path| policy.project_view.is_none() || !hidden_component(path))
    {
        let dest = overlay_root
            .and_then(|root| path.strip_prefix(root).ok())
            .map(|rel| policy.project.join(rel))
            .unwrap_or_else(|| path.clone());
        // Defense in depth: `Policy::new` already drops a protected path whose
        // canonical target lives outside the project, but a hand-built policy
        // could still carry one. Never mount over a path the Run does not own.
        if !dest.starts_with(&policy.project) {
            continue;
        }
        let mut ancestor = dest.parent();
        while let Some(dir) = ancestor {
            if dir == policy.project {
                break;
            }
            // Anchor only ancestors inside the project. A destination that
            // escaped it would otherwise walk up to `/` and bind the root.
            if !dir.starts_with(&policy.project) {
                break;
            }
            if !anchored.iter().any(|seen| seen == dir) {
                ops.push(ProtectedOp::Anchor(dir.to_path_buf()));
                anchored.push(dir.to_path_buf());
            }
            ancestor = dir.parent();
        }
        ops.push(ProtectedOp::ReadOnly(path.clone(), dest));
    }
    ops
}

fn hidden_component(path: &Path) -> bool {
    path.components()
        .any(|part| part.as_os_str().as_bytes().starts_with(b".env"))
}

/// Append `--bind <path> <path>` for a writable path inside the sandbox.
fn push_bind(args: &mut Vec<OsString>, path: &Path) {
    push_bind_at(args, path, path);
}

fn push_bind_at(args: &mut Vec<OsString>, src: &Path, dest: &Path) {
    args.push("--bind".into());
    args.push(src.as_os_str().to_owned());
    args.push(dest.as_os_str().to_owned());
}

/// Append `--setenv <key> <value>`.
fn push_setenv(args: &mut Vec<OsString>, key: &str, value: &OsStr) {
    args.push("--setenv".into());
    args.push(key.into());
    args.push(value.to_owned());
}

/// Home-relative directories that must not be readable inside the sandbox,
/// because they commonly hold host credentials (issue #15, scenario S3).
///
/// Necessary: names the security boundary this constant encodes. The host
/// `HOME` is otherwise visible through a bubblewrap read-only root mount or
/// a Landlock `--ro /` rule; without this list those credential directories
/// remain reachable. The fix covers each existing directory with an empty
/// tmpfs inside the sandbox namespace, because the mount layer is the only
/// boundary that can deny a path Landlock has already allowed.
const HOST_SECRET_HOME_SUBPATHS: &[&str] = &[".ssh", ".aws", ".gnupg", ".config/gh"];

/// The existing host `HOME` secret directories to hide from a child.
fn hidden_home_dirs() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME") else {
        return Vec::new();
    };
    if home.is_empty() {
        return Vec::new();
    }
    let home = PathBuf::from(home);
    let canonical_home = std::fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
    let mut paths = Vec::new();
    for subpath in HOST_SECRET_HOME_SUBPATHS {
        for candidate in [home.join(subpath), canonical_home.join(subpath)] {
            if !candidate.exists() || paths.contains(&candidate) {
                continue;
            }
            paths.push(candidate.clone());
            if let Ok(target) = std::fs::canonicalize(&candidate) {
                if target != candidate && !paths.contains(&target) {
                    paths.push(target);
                }
            }
        }
    }
    paths
}

/// Read an environment variable, falling back when it is unset or empty.
fn env_or(name: &str, fallback: &str) -> OsString {
    match std::env::var_os(name) {
        Some(value) if !value.is_empty() => value,
        _ => OsString::from(fallback),
    }
}

/// Run `bwrap --version` and return its output when the binary exists.
impl BubblewrapBackend {
    fn version_output() -> Option<std::process::Output> {
        StdCommand::new("bwrap").arg("--version").output().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{protected_mounts, BackendKind, ProtectedOp};
    use crate::config::{ProxySettings, Settings};
    use crate::policy::{NetworkMode, Policy};
    use std::path::Path;

    fn test_settings() -> Settings {
        Settings {
            network: NetworkMode::Off,
            proxy: ProxySettings::default(),
            timeout: None,
            backend: BackendKind::Strict,
            best_effort: false,
            allow_dotenv: false,
            allow_mnt: false,
            seccomp: true,
            canaries: true,
            canary_paths: Vec::new(),
            canary_stop: false,
            read_paths: Vec::new(),
            hosts: Vec::new(),
            memory_limit: None,
            cpu_limit: None,
            process_limit: None,
            file_size_limit: None,
            output_size_limit: None,
            max_files_changed: None,
            max_processes_spawned: None,
            sandbox_home: None,
            writable_paths: Vec::new(),
        }
    }

    #[test]
    fn protected_mounts_never_target_paths_outside_the_project() {
        let temp = tempfile::tempdir().expect("create a temporary root");
        let project = temp.path().join("project");
        std::fs::create_dir_all(project.join(".vscode")).expect("create the protected directory");
        let project = project.canonicalize().expect("canonicalize the project");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).expect("create the outside directory");
        let outside = outside
            .canonicalize()
            .expect("canonicalize the outside directory");

        let mut policy = Policy::new(&project, &test_settings()).expect("build a policy");
        // A hand-built policy may still carry an outside path; defense in
        // depth must ignore it rather than anchor over a path it does not own.
        policy.protected.push(outside.clone());
        policy.protected.push(project.join("nested/guard"));

        let ops = protected_mounts(&policy);

        for op in &ops {
            let dest = match op {
                ProtectedOp::Anchor(path) => path,
                ProtectedOp::ReadOnly(_, dest) => dest,
            };
            assert!(
                dest.starts_with(&project),
                "protected mount destination {} must stay inside the project",
                dest.display()
            );
            assert_ne!(
                dest.as_path(),
                Path::new("/"),
                "no protected mount may target /"
            );
        }
        assert!(
            !ops.iter().any(|op| match op {
                ProtectedOp::Anchor(path) => path.starts_with(&outside),
                ProtectedOp::ReadOnly(src, dest) =>
                    src.starts_with(&outside) || dest.starts_with(&outside),
            }),
            "no op may reference the outside path"
        );
        let vscode = project.join(".vscode");
        assert!(
            ops.iter().any(|op| matches!(
                op,
                ProtectedOp::ReadOnly(src, dest) if src == &vscode && dest == &vscode
            )),
            "an existing protected path inside the project must stay read-only"
        );
        assert!(
            ops.iter().any(|op| matches!(
                op,
                ProtectedOp::Anchor(dir) if dir == &project.join("nested")
            )),
            "the ancestor of a nested protected path must be anchored"
        );
        assert!(
            !ops.iter()
                .any(|op| matches!(op, ProtectedOp::Anchor(dir) if dir == &project)),
            "the project root itself must not be anchored"
        );
    }
}
