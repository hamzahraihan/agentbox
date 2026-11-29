//! Built-in agent presets and stack templates.
//!
//! A [`Profile`] only adds read-only paths and proxy hostnames. It never adds
//! write grants or credentials, so a preset or stack cannot weaken the other
//! sandbox rules. Presets and stacks sit below the config file and CLI flags
//! in policy precedence ([ADR 0011](../../../docs/adr/0011-policy-layer-precedence.md)).

/// A named bundle of read paths and proxy hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// Canonical name used by `--agent` or `--stack`.
    pub name: &'static str,
    /// Ordinary system paths made readable inside the sandbox.
    pub read_paths: &'static [&'static str],
    /// Exact hostnames added to the effective proxy allowlist.
    pub hosts: &'static [&'static str],
}

const COMMON_READ_PATHS: &[&str] = &["/usr/bin", "/usr/lib", "/etc/ssl/certs"];

const PRESETS: &[Profile] = &[
    Profile {
        name: "claude-code",
        read_paths: COMMON_READ_PATHS,
        hosts: &["api.anthropic.com"],
    },
    Profile {
        name: "codex-cli",
        read_paths: COMMON_READ_PATHS,
        hosts: &["api.openai.com"],
    },
    Profile {
        name: "gemini-cli",
        read_paths: COMMON_READ_PATHS,
        hosts: &["generativelanguage.googleapis.com"],
    },
    Profile {
        name: "opencode",
        read_paths: COMMON_READ_PATHS,
        hosts: &["opencode.ai"],
    },
    Profile {
        name: "aider",
        read_paths: COMMON_READ_PATHS,
        hosts: &["api.openai.com", "api.anthropic.com"],
    },
];

const STACKS: &[Profile] = &[
    Profile {
        name: "python",
        read_paths: COMMON_READ_PATHS,
        hosts: &["pypi.org", "files.pythonhosted.org"],
    },
    Profile {
        name: "node",
        read_paths: COMMON_READ_PATHS,
        hosts: &["registry.npmjs.org"],
    },
    Profile {
        name: "rust",
        read_paths: COMMON_READ_PATHS,
        hosts: &["index.crates.io", "static.crates.io", "crates.io"],
    },
    Profile {
        name: "go",
        read_paths: COMMON_READ_PATHS,
        hosts: &["proxy.golang.org"],
    },
];

/// Names accepted by `--agent`.
pub const PRESET_NAMES: &[&str] = &[
    "claude-code",
    "codex-cli",
    "gemini-cli",
    "opencode",
    "aider",
];
/// Names accepted by `--stack`.
pub const STACK_NAMES: &[&str] = &["python", "node", "rust", "go"];

/// Look up a built-in agent preset by name.
pub fn preset(name: &str) -> Option<&'static Profile> {
    PRESETS.iter().find(|profile| profile.name == name)
}

/// Look up a built-in stack template by name.
pub fn stack(name: &str) -> Option<&'static Profile> {
    STACKS.iter().find(|profile| profile.name == name)
}
