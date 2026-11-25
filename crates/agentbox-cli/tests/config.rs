//! Config file location, explicit-config errors, and Policy precedence.
//!
//! All assertions observe the CLI from outside: exit codes, stdout and stderr.

mod common;

use std::path::{Path, PathBuf};

use common::{stderr, stdout, Fixture, SETUP_ERROR, TIMEOUT_EXIT};

fn write_config(dir: &Path, body: &str) -> PathBuf {
    let config_dir = dir.join(".config").join("agentbox");
    std::fs::create_dir_all(&config_dir).expect("create the config directory");
    let path = config_dir.join("config.toml");
    std::fs::write(&path, body).expect("write the config file");
    path
}

#[test]
fn policy_file_in_home_overrides_defaults() {
    let fixture = Fixture::new();
    write_config(&fixture.home, "timeout = 1\n");

    // No --timeout on the command line: the config's one-second limit is the
    // only reason this run is killed.
    let output = fixture.run(&[], &["sh", "-c", "sleep 5"]);

    assert_eq!(
        output.status.code(),
        Some(TIMEOUT_EXIT),
        "the config timeout must apply: {} {}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn explicit_config_path_is_honoured() {
    let fixture = Fixture::new();
    let dir = fixture.temp.path().join("configs");
    std::fs::create_dir_all(&dir).expect("create the config directory");
    let path = dir.join("custom.toml");
    std::fs::write(&path, "timeout = 1\n").expect("write the explicit config");

    // A different config in the fake HOME would not time this run out.
    write_config(&fixture.home, "timeout = 30\n");
    let explicit = path.to_str().expect("UTF-8 config path");

    let output = fixture.run(&["--config", explicit], &["sh", "-c", "sleep 5"]);

    assert_eq!(
        output.status.code(),
        Some(TIMEOUT_EXIT),
        "the named config must override the one in HOME: {} {}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn explicitly_named_missing_config_is_a_setup_error() {
    let fixture = Fixture::new();
    let missing = fixture.temp.path().join("absent").join("config.toml");
    let missing = missing.to_str().expect("UTF-8 config path");

    let output = fixture.run(&["--config", missing], &["sh", "-c", "echo hi"]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a named but missing config must not fall back to defaults: {} {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("config"),
        "the error must name the missing config: {}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("hi"),
        "the command must not run after a config error: {}",
        stdout(&output)
    );
}

#[test]
fn config_inside_the_project_is_refused() {
    let fixture = Fixture::new();
    let inside = write_config(&fixture.project, "timeout = 1\n");
    let inside = inside.to_str().expect("UTF-8 config path");

    let output = fixture.run(&["--config", inside], &["sh", "-c", "echo hi"]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must not be able to edit its own policy: {} {}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn cli_flags_override_config_values() {
    let fixture = Fixture::new();
    // The config selects bubblewrap, which cannot run with an empty PATH. The
    // CLI selects the Landlock helper next to the binary: the CLI must win.
    write_config(&fixture.home, "backend = \"bubblewrap\"\n");
    let empty = tempfile::tempdir().expect("create an empty PATH directory");

    let output = fixture
        .agentbox()
        .env("PATH", empty.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", "landlock", "--", "/bin/sh", "-c", "echo hi"])
        .output()
        .expect("run agentbox");

    assert_eq!(
        output.status.code(),
        Some(0),
        "the CLI backend must override the config backend: {} {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("hi"),
        "the run under the CLI-selected backend must execute: {}",
        stdout(&output)
    );
}
