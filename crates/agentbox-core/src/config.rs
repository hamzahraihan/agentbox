//! Policy loading: built-in defaults, then the preset/stack profiles, then the
//! config file, then CLI flags.
//!
//! The config file lives outside the Project folder at
//! `~/.config/agentbox/config.toml` (`--config` overrides the path). A named
//! file that cannot be read is an error: the loader never silently falls back
//! to defaults, because that could hand a run weaker rules than the user asked
//! for.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::backend::BackendKind;
use crate::error::CoreError;
use crate::policy::NetworkMode;
use crate::presets::{self, PRESET_NAMES, STACK_NAMES};

/// Built-in wall-clock timeout: ten minutes.
pub const DEFAULT_WALL_SECONDS: u64 = 600;
/// Built-in virtual-memory cap: 2 GiB.
pub const DEFAULT_MEMORY_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Built-in CPU-time cap in seconds, tracked separately from wall time.
pub const DEFAULT_CPU_SECONDS: u64 = 60;
/// Built-in hard cap on concurrent processes.
pub const DEFAULT_PROCESSES: u64 = 64;
/// Built-in per-file size cap: 100 MiB.
pub const DEFAULT_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// Built-in total output cap: 10 MiB.
pub const DEFAULT_OUTPUT_BYTES: u64 = 10 * 1024 * 1024;
/// Built-in soft budget for files changed during a Run.
pub const DEFAULT_FILES_CHANGED: u64 = 100;

/// One credential the host-side proxy injects into absolute HTTP requests.
///
/// The real `value` never reaches the child: it stays in the host config and
/// the proxy process. `Debug` redacts it so an accidental log cannot leak it.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// Child environment variable that receives the placeholder value.
    pub env: String,
    /// Exact upstream hostname this credential belongs to.
    pub host: String,
    /// HTTP header name set on absolute-form requests to that host.
    pub header: String,
    /// Real secret value, held only by the host-side proxy.
    pub value: String,
    /// Optional child environment variable that receives the proxy base URL.
    pub base_url_env: Option<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("env", &self.env)
            .field("host", &self.host)
            .field("header", &self.header)
            .field("value", &"<redacted>")
            .field("base_url_env", &self.base_url_env)
            .finish()
    }
}

/// Hostname filter and credentials for [`NetworkMode::Proxy`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxySettings {
    /// Exact hostnames allowed through the proxy.
    pub allow: Vec<String>,
    /// Exact hostnames denied even when they appear in `allow`.
    pub deny: Vec<String>,
    /// Credentials injected by the host-side proxy.
    pub credentials: Vec<Credential>,
}

/// Effective values after all policy layers have been applied.
///
/// A `None` limit means the user explicitly asked for "unlimited"; defaults
/// are resolved to `Some` values in [`resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Whether network access is permitted in the sandbox.
    pub network: NetworkMode,
    /// Hostname filter and credentials for proxy mode.
    pub proxy: ProxySettings,
    /// Wall-clock timeout for the run.
    pub timeout: Option<Duration>,
    /// Which isolation layers to apply.
    pub backend: BackendKind,
    /// Whether unavailable layers may be dropped.
    pub best_effort: bool,
    /// Whether `.env*` files stay visible.
    pub allow_dotenv: bool,
    /// Whether `/mnt` stays visible under WSL.
    pub allow_mnt: bool,
    /// Whether the Landlock helper installs a seccomp denylist before `exec`.
    pub seccomp: bool,
    /// Whether honeypot canary reads are reported through the filtered view.
    pub canaries: bool,
    /// Project-relative real paths monitored as developer-named canaries.
    pub canary_paths: Vec<String>,
    /// Whether a canary read terminates the Run (ADR 0027).
    pub canary_stop: bool,
    /// Read-only system paths added by the selected agent preset or stack
    /// template.
    pub read_paths: Vec<String>,
    /// Effective exact hostnames for proxy mode: config `proxy.allow` when
    /// present, otherwise the preset/stack host union.
    pub hosts: Vec<String>,
    /// Maximum virtual memory in bytes (RLIMIT_AS).
    pub memory_limit: Option<u64>,
    /// Maximum CPU time in seconds (RLIMIT_CPU).
    pub cpu_limit: Option<u64>,
    /// Maximum number of concurrent processes (RLIMIT_NPROC).
    pub process_limit: Option<u64>,
    /// Maximum file size in bytes (RLIMIT_FSIZE).
    pub file_size_limit: Option<u64>,
    /// Maximum total output in bytes, enforced by the runner.
    pub output_size_limit: Option<u64>,
    /// Soft budget for files changed during the run.
    pub max_files_changed: Option<u64>,
    /// Soft budget for concurrent sandbox processes.
    pub max_processes_spawned: Option<u64>,
    /// Sandbox HOME supplied with `--home-dir`, when given. CLI-only: the
    /// config file cannot set it, so a project-local policy file cannot
    /// redirect the child's HOME. `None` means a fresh temporary home.
    pub sandbox_home: Option<PathBuf>,
    /// Extra writable roots supplied with `--writable-path`. CLI-only:
    /// the config file cannot set them, so a project-local policy file
    /// cannot widen the writable set. Caller-owned: bound writable at
    /// their real absolute paths and never deleted.
    pub writable_paths: Vec<PathBuf>,
}

/// Values read from the TOML file. Unset keys keep the built-in default.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigFile {
    proxy: Option<ProxyConfigFile>,
    credentials: Option<BTreeMap<String, CredentialConfigFile>>,
    net: Option<String>,
    timeout: Option<u64>,
    backend: Option<String>,
    best_effort: Option<bool>,
    allow_dotenv: Option<bool>,
    allow_mnt: Option<bool>,
    seccomp: Option<bool>,
    canaries: Option<bool>,
    canary_paths: Option<Vec<String>>,
    canary_stop: Option<bool>,
    memory_limit: Option<u64>,
    cpu_limit: Option<u64>,
    process_limit: Option<u64>,
    file_size_limit: Option<u64>,
    output_size_limit: Option<u64>,
    max_files_changed: Option<u64>,
    max_processes_spawned: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ProxyConfigFile {
    allow: Option<Vec<String>>,
    deny: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CredentialConfigFile {
    host: String,
    header: String,
    value: String,
    base_url_env: Option<String>,
}

/// Values supplied on the command line. `None` means the flag was not given.
#[derive(Debug, Default)]
pub struct CliOverrides {
    /// Value of `--net`, when present.
    pub net: Option<String>,
    /// Value of `--timeout`, when present.
    pub timeout: Option<u64>,
    /// Value of `--backend`, when present.
    pub backend: Option<String>,
    /// Whether `--best-effort` or its negation was given.
    pub best_effort: Option<bool>,
    /// Whether `--allow-dotenv` was given.
    pub allow_dotenv: Option<bool>,
    /// Whether `--allow-mnt` was given.
    pub allow_mnt: Option<bool>,
    /// Whether `--no-seccomp` was given.
    pub seccomp: Option<bool>,
    /// Whether `--no-canaries` was given.
    pub canaries: Option<bool>,
    /// Whether `--canary-stop` was given.
    pub canary_stop: Option<bool>,
    /// Value of `--memory-limit`, when present.
    pub memory_limit: Option<u64>,
    /// Value of `--cpu-limit`, when present.
    pub cpu_limit: Option<u64>,
    /// Value of `--process-limit`, when present.
    pub process_limit: Option<u64>,
    /// Value of `--file-size-limit`, when present.
    pub file_size_limit: Option<u64>,
    /// Value of `--output-size-limit`, when present.
    pub output_size_limit: Option<u64>,
    /// Value of `--max-files-changed`, when present.
    pub max_files_changed: Option<u64>,
    /// Value of `--max-processes-spawned`, when present.
    pub max_processes_spawned: Option<u64>,
    /// Value of `--agent`, when present.
    pub agent: Option<String>,
    /// Value of `--stack`, when present.
    pub stack: Option<String>,
    /// Value of `--home-dir`, when present.
    pub sandbox_home: Option<PathBuf>,
    /// Values of `--writable-path`, when present.
    pub writable_paths: Vec<PathBuf>,
}

/// Resolve [`Settings`] and return notices describing every default that was
/// weakened. Later layers win: built-in defaults, then the agent preset and
/// stack template, then the config file, then CLI flags.
pub fn resolve(
    project: &Path,
    explicit: Option<&Path>,
    overrides: &CliOverrides,
) -> Result<(Settings, Vec<String>), CoreError> {
    let project = project
        .canonicalize()
        .map_err(|err| CoreError::Config(format!("cannot canonicalize project path: {err}")))?;
    let (file, path) = load(explicit)?;

    if let Some(path) = path {
        let canonical = path.canonicalize().map_err(|err| {
            CoreError::Config(format!("cannot resolve config {}: {err}", path.display()))
        })?;
        if canonical.starts_with(&project) {
            return Err(CoreError::Config(
                "policy config must live outside the project folder".to_string(),
            ));
        }
    }

    let network = match overrides
        .net
        .as_deref()
        .or(file.net.as_deref())
        .unwrap_or("off")
    {
        "off" => NetworkMode::Off,
        "on" => NetworkMode::On,
        "install" => NetworkMode::Install,
        "proxy" => NetworkMode::Proxy,
        other => return Err(invalid("net", other, "off, on or install, or proxy")),
    };
    let agent = match overrides.agent.as_deref() {
        Some(name) => Some(presets::preset(name).ok_or_else(|| {
            CoreError::Config(format!(
                "unknown agent preset {name:?}; valid agent presets: {}",
                PRESET_NAMES.join(", ")
            ))
        })?),
        None => None,
    };
    let stack_profile = match overrides.stack.as_deref() {
        Some(name) => Some(presets::stack(name).ok_or_else(|| {
            CoreError::Config(format!(
                "unknown stack template {name:?}; valid stack templates: {}",
                STACK_NAMES.join(", ")
            ))
        })?),
        None => None,
    };

    let mut read_paths: Vec<String> = Vec::new();
    let mut profile_hosts: Vec<String> = Vec::new();
    for profile in [stack_profile, agent].into_iter().flatten() {
        for path in profile.read_paths {
            push_unique(&mut read_paths, path);
        }
        for host in profile.hosts {
            push_unique(&mut profile_hosts, host);
        }
    }
    let proxy = parse_proxy(&file, network, &profile_hosts)?;

    let backend_text = overrides
        .backend
        .as_deref()
        .or(file.backend.as_deref())
        .unwrap_or("strict");
    let backend = backend_text.parse::<BackendKind>().map_err(|err| {
        CoreError::Config(format!(
            "invalid backend {backend_text:?}: {err}; expected strict, bubblewrap or landlock"
        ))
    })?;

    let timeout =
        limit(overrides.timeout.or(file.timeout), DEFAULT_WALL_SECONDS).map(Duration::from_secs);
    let memory_limit = limit(
        overrides.memory_limit.or(file.memory_limit),
        DEFAULT_MEMORY_BYTES,
    );
    let cpu_limit = limit(overrides.cpu_limit.or(file.cpu_limit), DEFAULT_CPU_SECONDS);
    let process_limit = limit(
        overrides.process_limit.or(file.process_limit),
        DEFAULT_PROCESSES,
    );
    let file_size_limit = limit(
        overrides.file_size_limit.or(file.file_size_limit),
        DEFAULT_FILE_BYTES,
    );
    let output_size_limit = limit(
        overrides.output_size_limit.or(file.output_size_limit),
        DEFAULT_OUTPUT_BYTES,
    );
    let max_files_changed = limit(
        overrides.max_files_changed.or(file.max_files_changed),
        DEFAULT_FILES_CHANGED,
    );
    // The soft budget follows the hard process cap unless the developer sets
    // it directly, so asking for unlimited processes stays unlimited. An
    // explicit `0` on either key means unlimited.
    let max_processes_spawned = match overrides
        .max_processes_spawned
        .or(file.max_processes_spawned)
    {
        Some(0) => None,
        other => other.or(process_limit),
    };

    let best_effort = overrides.best_effort.or(file.best_effort).unwrap_or(false);
    let allow_dotenv = overrides
        .allow_dotenv
        .or(file.allow_dotenv)
        .unwrap_or(false);
    let allow_mnt = overrides.allow_mnt.or(file.allow_mnt).unwrap_or(false);
    let seccomp = overrides.seccomp.or(file.seccomp).unwrap_or(true);
    let canaries = overrides.canaries.or(file.canaries).unwrap_or(true);
    let canary_paths = file.canary_paths.clone().unwrap_or_default();
    let canary_stop = overrides.canary_stop.or(file.canary_stop).unwrap_or(false);
    // CLI-only by design: no config-file key feeds this, so a policy file
    // placed near a project cannot redirect the child's HOME.
    let sandbox_home = overrides.sandbox_home.clone();
    let writable_paths = overrides.writable_paths.clone();

    let hosts = proxy.allow.clone();
    let mut notices = Vec::new();
    if network == NetworkMode::Install {
        notices.push(
            "network is restricted to package registries through the install proxy for this whole Run"
                .to_string(),
        );
    }
    if network == NetworkMode::Proxy {
        notices.push(if proxy.credentials.is_empty() {
            "network is restricted to configured hosts through the host-side proxy for this whole Run; no credentials are injected".to_string()
        } else {
            "network is restricted to configured hosts through the credential proxy for this whole Run; credentials are injected by the host-side proxy".to_string()
        });
    }
    if let Some(profile) = agent {
        notices.push(format!("agent preset: {}", profile.name));
    }
    if let Some(profile) = stack_profile {
        notices.push(format!("stack template: {}", profile.name));
    }
    if allow_dotenv {
        notices.push("policy opt-out: .env* files are visible".to_string());
    }
    if allow_mnt {
        notices.push("policy opt-out: /mnt is visible".to_string());
    }
    if !seccomp {
        notices.push("policy opt-out: seccomp denylist is disabled".to_string());
    }
    if !canaries {
        notices.push("policy opt-out: honeypot canaries are disabled".to_string());
        if canary_stop {
            notices.push(
                "policy opt-out: canary stop has no effect while honeypot canaries are disabled"
                    .to_string(),
            );
        }
    }
    if !writable_paths.is_empty() {
        let listed = writable_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        notices.push(format!(
            "policy opt-out: writable paths outside the project: {listed}"
        ));
    }
    for (name, value) in [
        ("wall timeout", timeout.map(|d| d.as_secs())),
        ("memory limit", memory_limit),
        ("CPU limit", cpu_limit),
        ("process limit", process_limit),
        ("file size limit", file_size_limit),
        ("output size limit", output_size_limit),
        ("files-changed budget", max_files_changed),
        ("processes-spawned budget", max_processes_spawned),
    ] {
        if value.is_none() {
            notices.push(format!("policy opt-out: {name} is unlimited"));
        }
    }

    Ok((
        Settings {
            network,
            proxy,
            read_paths,
            hosts,
            timeout,
            backend,
            best_effort,
            allow_dotenv,
            allow_mnt,
            seccomp,
            canaries,
            canary_paths,
            canary_stop,
            memory_limit,
            cpu_limit,
            process_limit,
            file_size_limit,
            output_size_limit,
            max_files_changed,
            max_processes_spawned,
            sandbox_home,
            writable_paths,
        },
        notices,
    ))
}

/// Resolve a numeric limit: an explicit `0` means unlimited (`None`), and an
/// unset value uses the built-in default.
fn limit(value: Option<u64>, default: u64) -> Option<u64> {
    match value.unwrap_or(default) {
        0 => None,
        n => Some(n),
    }
}

/// Append *value* to *list* unless it is already there.
fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|existing| existing == value) {
        list.push(value.to_owned());
    }
}

/// Environment names agentbox sets itself; a credential must not overwrite one.
const RESERVED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "AGENTBOX_PROXY_BASE_URL",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];

/// Parse and validate the proxy tables. A malformed table is an error even
/// when proxy mode is not selected, so a broken config cannot be ignored.
/// `proxy.allow` completely replaces *preset_hosts*; when it is absent the
/// preset/stack hosts supply the allow list.
fn parse_proxy(
    file: &ConfigFile,
    network: NetworkMode,
    preset_hosts: &[String],
) -> Result<ProxySettings, CoreError> {
    let table = file.proxy.as_ref();
    let raw_credentials = file.credentials.as_ref();
    if network != NetworkMode::Proxy
        && table.is_none()
        && raw_credentials.is_none()
        && preset_hosts.is_empty()
    {
        return Ok(ProxySettings::default());
    }

    let config_allow = table.and_then(|entry| entry.allow.as_deref());
    let allow = match config_allow {
        Some(raw) => normalize_hosts(raw, "proxy.allow")?,
        None => normalize_hosts(preset_hosts, "preset or stack host")?,
    };
    let deny = normalize_hosts(
        table.and_then(|entry| entry.deny.as_deref()).unwrap_or(&[]),
        "proxy.deny",
    )?;

    let mut credentials = Vec::new();
    if let Some(raw) = raw_credentials {
        for (env, entry) in raw {
            if !is_env_name(env) || RESERVED_ENV.contains(&env.as_str()) {
                return Err(CoreError::Config(format!(
                    "invalid credential environment name {env:?}; expected an unused name made of letters, digits and underscores"
                )));
            }
            let host = normalize_host(&entry.host, "credential host")?;
            // A user-curated allowlist is authoritative: a credential must
            // target one of its hosts. An allowlist supplied by preset/stack
            // templates is built-in data, so only deny and hostname checks
            // apply to its credential hosts.
            if config_allow.is_some() && !allow.contains(&host) {
                return Err(CoreError::Config(format!(
                    "credential {env} host {host:?} is not in proxy.allow"
                )));
            }
            if deny.contains(&host) {
                return Err(CoreError::Config(format!(
                    "credential {env} host {host:?} is in proxy.deny"
                )));
            }
            if !is_http_token(&entry.header) {
                return Err(CoreError::Config(format!(
                    "invalid credential {env} header {:?}; expected an HTTP token",
                    entry.header
                )));
            }
            if entry.value.is_empty() {
                return Err(CoreError::Config(format!(
                    "credential {env} value must not be empty"
                )));
            }
            let base_url_env = match &entry.base_url_env {
                Some(name) => {
                    if !is_env_name(name) || RESERVED_ENV.contains(&name.as_str()) {
                        return Err(CoreError::Config(format!(
                            "invalid credential {env} base_url_env {name:?}; expected an unused environment variable name"
                        )));
                    }
                    Some(name.clone())
                }
                None => None,
            };
            credentials.push(Credential {
                env: env.clone(),
                host,
                header: entry.header.clone(),
                value: entry.value.clone(),
                base_url_env,
            });
        }
    }

    if network == NetworkMode::Proxy && allow.is_empty() {
        return Err(CoreError::Config(
            "--net proxy requires a non-empty proxy.allow list".to_string(),
        ));
    }

    Ok(ProxySettings {
        allow,
        deny,
        credentials,
    })
}

fn normalize_hosts(raw: &[String], key: &str) -> Result<Vec<String>, CoreError> {
    raw.iter().map(|host| normalize_host(host, key)).collect()
}

fn normalize_host(host: &str, key: &str) -> Result<String, CoreError> {
    let host = host.to_ascii_lowercase();
    if !crate::policy::is_hostname(&host) {
        return Err(CoreError::Config(format!(
            "invalid {key} host {host:?}; expected a hostname, not an IP literal"
        )));
    }
    Ok(host)
}

fn is_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// Load the named config, or the default one when it exists and no path was
/// named. A missing default is the built-in default; a named missing file is
/// an error.
fn load(explicit: Option<&Path>) -> Result<(ConfigFile, Option<PathBuf>), CoreError> {
    let path = match explicit {
        Some(path) => PathBuf::from(path),
        None => match std::env::var_os("HOME") {
            Some(home) if !home.is_empty() => PathBuf::from(home)
                .join(".config")
                .join("agentbox")
                .join("config.toml"),
            _ => return Ok((ConfigFile::default(), None)),
        },
    };

    let contents = match std::fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(err) if explicit.is_none() && err.kind() == std::io::ErrorKind::NotFound => {
            return Ok((ConfigFile::default(), None));
        }
        Err(err) => {
            return Err(CoreError::Config(format!(
                "cannot read config {}: {err}",
                path.display()
            )));
        }
    };
    let file = toml::from_str(&contents)
        .map_err(|err| CoreError::Config(format!("invalid config {}: {err}", path.display())))?;
    Ok((file, Some(path)))
}

fn invalid(key: &str, value: &str, expected: &str) -> CoreError {
    CoreError::Config(format!("invalid {key} {value:?}; expected {expected}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock must be after the epoch")
                .as_nanos();
            let seq = NEXT_ROOT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "agentbox-config-{}-{nanos}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create a temporary config root");
            Self(path)
        }

        fn project(&self) -> PathBuf {
            let project = self.0.join("project");
            std::fs::create_dir_all(&project).expect("create a temporary project");
            project
        }

        fn config(&self) -> PathBuf {
            let config = self.0.join("config.toml");
            std::fs::write(&config, "").expect("create an empty policy file");
            config
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn proxy_mode_is_a_hostname_filter_without_credentials() {
        let file: ConfigFile =
            toml::from_str("[proxy]\nallow = [\"api.example.com\"]\n").expect("parse proxy config");

        let settings = parse_proxy(&file, NetworkMode::Proxy, &[])
            .expect("proxy mode must accept an allow list with no credentials");
        assert_eq!(settings.allow, vec!["api.example.com".to_string()]);
        assert!(settings.credentials.is_empty());
    }

    #[test]
    fn proxy_mode_still_requires_an_allow_list() {
        let file: ConfigFile =
            toml::from_str("[proxy]\ndeny = [\"bad.example.com\"]\n").expect("parse proxy config");

        let err = parse_proxy(&file, NetworkMode::Proxy, &[])
            .expect_err("an empty allow list must be refused");
        assert!(
            format!("{err}").contains("non-empty proxy.allow"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn explicit_zero_is_unlimited_for_every_limit() {
        let root = TempRoot::new();
        let project = root.project();
        let config = root.config();
        let overrides = CliOverrides {
            timeout: Some(0),
            memory_limit: Some(0),
            cpu_limit: Some(0),
            process_limit: Some(0),
            file_size_limit: Some(0),
            output_size_limit: Some(0),
            max_files_changed: Some(0),
            max_processes_spawned: Some(0),
            ..CliOverrides::default()
        };
        let (settings, _) = resolve(&project, Some(&config), &overrides)
            .expect("an explicit policy file must load");

        assert!(settings.timeout.is_none());
        assert!(settings.memory_limit.is_none());
        assert!(settings.cpu_limit.is_none());
        assert!(settings.process_limit.is_none());
        assert!(settings.file_size_limit.is_none());
        assert!(settings.output_size_limit.is_none());
        assert!(settings.max_files_changed.is_none());
        assert!(settings.max_processes_spawned.is_none());
    }

    #[test]
    fn unlimited_process_limit_leaves_the_derived_spawn_budget_unlimited() {
        let root = TempRoot::new();
        let project = root.project();
        let config = root.config();
        let overrides = CliOverrides {
            process_limit: Some(0),
            ..CliOverrides::default()
        };
        let (settings, _) = resolve(&project, Some(&config), &overrides)
            .expect("an explicit policy file must load");

        assert!(settings.process_limit.is_none());
        assert!(settings.max_processes_spawned.is_none());
    }

    #[test]
    fn net_install_resolves_to_install_mode() {
        let root = TempRoot::new();
        let project = root.project();
        let config = root.config();
        let overrides = CliOverrides {
            net: Some("install".to_string()),
            ..CliOverrides::default()
        };
        let (settings, _) = resolve(&project, Some(&config), &overrides)
            .expect("an explicit policy file must load");

        assert_eq!(settings.network, NetworkMode::Install);
    }

    #[test]
    fn invalid_net_value_lists_all_modes() {
        let root = TempRoot::new();
        let project = root.project();
        let config = root.config();
        let overrides = CliOverrides {
            net: Some("sometimes".to_string()),
            ..CliOverrides::default()
        };
        let err = resolve(&project, Some(&config), &overrides)
            .expect_err("an unknown net mode must be refused");

        assert!(
            err.to_string().contains("off, on or install"),
            "the error must list every accepted mode: {err}"
        );
    }
}
