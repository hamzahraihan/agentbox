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

/// Effective values after all policy layers have been applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Whether network access is permitted in the sandbox.
    pub network: NetworkMode,
    /// Timeout after which the run is killed.
    pub timeout: Option<Duration>,
    /// Which isolation layers to apply.
    pub backend: BackendKind,
    /// Whether unavailable layers may be dropped.
    pub best_effort: bool,
    /// Whether `.env*` files stay visible.
    pub allow_dotenv: bool,
    /// Whether `/mnt` stays visible under WSL.
    pub allow_mnt: bool,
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
}

/// Resolve the effective [`Settings`] for *project* and return any notices
/// describing defaults that were weakened.
///
/// Later layers win: built-in defaults, then the config file, then CLI flags.
/// An explicitly named config path must exist and must not be inside the
/// project, so a sandboxed command cannot edit its own policy.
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
        other => return Err(invalid("net", other, "on or off")),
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

    let timeout = overrides.timeout.or(file.timeout).map(Duration::from_secs);
    let best_effort = overrides.best_effort.or(file.best_effort).unwrap_or(false);
    let allow_dotenv = overrides
        .allow_dotenv
        .or(file.allow_dotenv)
        .unwrap_or(false);
    let allow_mnt = overrides.allow_mnt.or(file.allow_mnt).unwrap_or(false);

    let mut notices = Vec::new();
    if allow_dotenv {
        notices.push("policy opt-out: .env* files are visible".to_string());
    }
    if allow_mnt {
        notices.push("policy opt-out: /mnt is visible".to_string());
    }

    Ok((
        Settings {
            network,
            timeout,
            backend,
            best_effort,
            allow_dotenv,
            allow_mnt,
        },
        notices,
    ))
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
