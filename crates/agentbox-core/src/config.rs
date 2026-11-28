//! Policy loading: built-in defaults, then the config file, then CLI flags.
//!
//! The config file lives outside the Project folder at
//! `~/.config/agentbox/config.toml` (`--config` overrides the path). A named
//! file that cannot be read is an error: the loader never silently falls back
//! to defaults, because that could hand a run weaker rules than the user asked
//! for.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::backend::BackendKind;
use crate::error::CoreError;
use crate::policy::NetworkMode;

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

/// Effective values after all policy layers have been applied.
///
/// A `None` limit means the user explicitly asked for "unlimited"; defaults
/// are resolved to `Some` values in [`resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Whether network access is permitted in the sandbox.
    pub network: NetworkMode,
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
}

/// Values read from the TOML file. Unset keys keep the built-in default.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfigFile {
    net: Option<String>,
    timeout: Option<u64>,
    backend: Option<String>,
    best_effort: Option<bool>,
    allow_dotenv: Option<bool>,
    allow_mnt: Option<bool>,
    memory_limit: Option<u64>,
    cpu_limit: Option<u64>,
    process_limit: Option<u64>,
    file_size_limit: Option<u64>,
    output_size_limit: Option<u64>,
    max_files_changed: Option<u64>,
    max_processes_spawned: Option<u64>,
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
}

/// Resolve [`Settings`] and return notices describing every default that was
/// weakened. Later layers win: built-in defaults, config file, CLI flags.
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
        other => return Err(invalid("net", other, "off, on or install")),
    };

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

    let mut notices = Vec::new();
    if network == NetworkMode::Install {
        notices.push(
            "network is restricted to package registries through the install proxy for this whole Run"
                .to_string(),
        );
    }
    if allow_dotenv {
        notices.push("policy opt-out: .env* files are visible".to_string());
    }
    if allow_mnt {
        notices.push("policy opt-out: /mnt is visible".to_string());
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
            timeout,
            backend,
            best_effort,
            allow_dotenv,
            allow_mnt,
            memory_limit,
            cpu_limit,
            process_limit,
            file_size_limit,
            output_size_limit,
            max_files_changed,
            max_processes_spawned,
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
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock must be after the epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!("agentbox-config-{nanos}"));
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
