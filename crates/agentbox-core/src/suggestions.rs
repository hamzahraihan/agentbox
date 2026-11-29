//! Reviewable Policy suggestions derived only from observable signals and bundled profiles.
//!
//! Learning mode never infers silent EACCES denials: a silent denial produces no
//! signal, so it cannot produce a suggestion here.

use serde::Serialize;

use crate::config::{
    Settings, DEFAULT_CPU_SECONDS, DEFAULT_FILES_CHANGED, DEFAULT_FILE_BYTES, DEFAULT_MEMORY_BYTES,
    DEFAULT_OUTPUT_BYTES, DEFAULT_PROCESSES, DEFAULT_WALL_SECONDS,
};
use crate::presets::{self, Profile, PRESET_NAMES, STACK_NAMES};

/// One observed input to suggestion generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// A limit hit recorded by the runner.
    LimitHit {
        /// Human-readable limit name recorded by the runner.
        kind: String,
    },
    /// A filtered-view denial the developer may approve for one Run.
    Denied {
        /// Attempted path, relative to the project.
        path: String,
        /// Machine-readable denial kind.
        kind: String,
        /// Policy key an approval would loosen for one Run.
        policy_change: String,
    },
}

/// Where a suggestion came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestionSource {
    /// A filtered-view denial observed during a Run.
    Denied,
    /// A limit hit observed during a Run.
    LimitHit,
    /// A built-in agent preset.
    Preset,
    /// A built-in stack template.
    Stack,
}

/// A proposed Policy change, presented for review and never applied here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Suggestion {
    /// Evidence that produced this suggestion.
    pub source: SuggestionSource,
    /// Policy key the developer would change.
    pub policy_change: String,
    /// Proposed value for that key.
    pub proposed_value: String,
    /// Human-readable reason for the proposal.
    pub rationale: String,
}

fn limit_suggestion(
    kind: &str,
    current: Option<u64>,
    default: u64,
    policy_change: &str,
) -> Option<Suggestion> {
    let (proposed, reason) = match current {
        Some(value) if value < default => (
            default,
            format!("consider the built-in default of {default}"),
        ),
        Some(value) => (
            value.saturating_mul(2).max(default),
            "the limit was hit at its current value; consider doubling it".to_string(),
        ),
        None => return None,
    };
    Some(Suggestion {
        source: SuggestionSource::LimitHit,
        policy_change: policy_change.to_string(),
        proposed_value: proposed.to_string(),
        rationale: format!("An observable {kind} limit hit was recorded; {reason}."),
    })
}

fn signal_suggestions(signal: &Signal, settings: &Settings) -> Option<Suggestion> {
    match signal {
        Signal::Denied {
            path,
            kind,
            policy_change,
        } => {
            if policy_change != "allow_dotenv" || settings.allow_dotenv {
                return None;
            }
            Some(Suggestion {
                source: SuggestionSource::Denied,
                policy_change: policy_change.clone(),
                proposed_value: "true".to_string(),
                rationale: format!(
                    "An observable {kind} denial for {path} was recorded. Approval is a one-Run opt-out and requires explicit consent."
                ),
            })
        }
        Signal::LimitHit { kind } => match kind.as_str() {
            "timeout" => {
                let current = settings.timeout.map(|value| value.as_secs());
                limit_suggestion(kind, current, DEFAULT_WALL_SECONDS, "timeout")
            }
            "CPU limit" => {
                limit_suggestion(kind, settings.cpu_limit, DEFAULT_CPU_SECONDS, "cpu_limit")
            }
            "memory limit" => limit_suggestion(
                kind,
                settings.memory_limit,
                DEFAULT_MEMORY_BYTES,
                "memory_limit",
            ),
            "file size limit" => limit_suggestion(
                kind,
                settings.file_size_limit,
                DEFAULT_FILE_BYTES,
                "file_size_limit",
            ),
            "output size limit" => limit_suggestion(
                kind,
                settings.output_size_limit,
                DEFAULT_OUTPUT_BYTES,
                "output_size_limit",
            ),
            "files changed budget" => limit_suggestion(
                kind,
                settings.max_files_changed,
                DEFAULT_FILES_CHANGED,
                "max_files_changed",
            ),
            "processes spawned budget" => limit_suggestion(
                kind,
                settings.process_limit,
                DEFAULT_PROCESSES,
                "process_limit",
            ),
            _ => None,
        },
    }
}

fn profile_missing(profile: &Profile, settings: &Settings) -> bool {
    profile
        .hosts
        .iter()
        .any(|host| !settings.hosts.iter().any(|value| value == host))
        || profile
            .read_paths
            .iter()
            .any(|path| !settings.read_paths.iter().any(|value| value == path))
}

fn profile_suggestion(
    source: SuggestionSource,
    policy_change: &str,
    profile: &Profile,
) -> Suggestion {
    Suggestion {
        source,
        policy_change: policy_change.to_string(),
        proposed_value: profile.name.to_string(),
        rationale: format!(
            "Adds read paths {} and hosts {} only; no writes or credentials.",
            profile.read_paths.join(", "),
            profile.hosts.join(", ")
        ),
    }
}

/// Build the reviewable suggestion list from observable signals and templates.
pub fn suggest(signals: &[Signal], settings: &Settings) -> Vec<Suggestion> {
    let mut observed: Vec<Signal> = Vec::new();
    for signal in signals {
        if !observed.contains(signal) {
            observed.push(signal.clone());
        }
    }

    let mut suggestions: Vec<Suggestion> = observed
        .iter()
        .filter_map(|signal| signal_suggestions(signal, settings))
        .collect();

    for name in PRESET_NAMES {
        if let Some(profile) = presets::preset(name) {
            if profile_missing(profile, settings) {
                suggestions.push(profile_suggestion(
                    SuggestionSource::Preset,
                    "agent",
                    profile,
                ));
            }
        }
    }
    for name in STACK_NAMES {
        if let Some(profile) = presets::stack(name) {
            if profile_missing(profile, settings) {
                suggestions.push(profile_suggestion(
                    SuggestionSource::Stack,
                    "stack",
                    profile,
                ));
            }
        }
    }

    let mut unique: Vec<Suggestion> = Vec::new();
    for suggestion in suggestions {
        let key = (
            suggestion.source,
            suggestion.policy_change.clone(),
            suggestion.proposed_value.clone(),
        );
        let seen = unique.iter().any(|existing| {
            (
                existing.source,
                existing.policy_change.clone(),
                existing.proposed_value.clone(),
            ) == key
        });
        if !seen {
            unique.push(suggestion);
        }
    }
    unique
}
