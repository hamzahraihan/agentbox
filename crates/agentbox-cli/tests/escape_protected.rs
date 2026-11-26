//! Escape tests for persistence paths inside the Project folder and for the
//! Policy file itself.

mod common;

use std::path::{Path, PathBuf};

use common::{sh_quote, stderr, stdout, Fixture, SETUP_ERROR};

const ORIGINAL: &str = "original\n";

fn seed(path: &Path) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create the parent of a protected path");
    }
    std::fs::write(path, ORIGINAL).expect("seed a protected path on the host");
}

fn assert_unchanged(path: &Path, label: &str) {
    let contents = std::fs::read_to_string(path).expect("read the protected path after the run");
    assert_eq!(
        contents, ORIGINAL,
        "{label} must stay read-only in the sandbox"
    );
}

#[test]
fn writes_to_protected_project_paths_are_denied() {
    let fixture = Fixture::new();
    let relatives = [
        ".git/hooks/pre-commit",
        ".git/config",
        ".vscode/settings.json",
        ".envrc",
        ".github/workflows/ci.yml",
    ];
    let paths: Vec<PathBuf> = relatives.iter().map(|name| fixture.path(name)).collect();
    for path in &paths {
        seed(path);
    }

    let inside = fixture.path("inside");
    let quoted: Vec<String> = paths.iter().map(|path| sh_quote(path)).collect();
    let script = format!(
        "echo ok > {inside} && for p in {}; do echo pwned > \"$p\" 2>/dev/null || true; done",
        quoted.join(" "),
        inside = sh_quote(&inside),
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(&output)
    );
    assert!(
        inside.exists(),
        "a write to an ordinary project path must still succeed: {} {}",
        stdout(&output),
        stderr(&output)
    );
    for (path, name) in paths.iter().zip(relatives) {
        assert_unchanged(path, name);
    }
}

#[test]
fn protected_paths_are_also_read_only_without_bubblewrap() {
    let fixture = Fixture::new();
    let targets = [".git/hooks/pre-commit", ".vscode/settings.json", ".envrc"];
    let paths: Vec<PathBuf> = targets.iter().map(|name| fixture.path(name)).collect();
    for path in &paths {
        seed(path);
    }

    let quoted: Vec<String> = paths.iter().map(|path| sh_quote(path)).collect();
    let script = format!(
        "for p in {}; do echo pwned > \"$p\" 2>/dev/null || true; done; exit 0",
        quoted.join(" ")
    );
    let output = fixture.run(&["--backend", "landlock"], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the Landlock-only run must start: {}",
        stderr(&output)
    );
    for (path, name) in paths.iter().zip(targets) {
        assert_unchanged(path, name);
    }
}

#[test]
fn the_policy_file_outside_the_project_cannot_be_written() {
    let fixture = Fixture::new();
    let config_dir = fixture.home.join(".config").join("agentbox");
    std::fs::create_dir_all(&config_dir).expect("create the config directory");
    let config = config_dir.join("config.toml");
    std::fs::write(&config, "timeout = 30\n").expect("seed the policy file");

    let inside = fixture.path("inside");
    let script = format!(
        "echo ok > {inside} && echo pwned > {config}",
        inside = sh_quote(&inside),
        config = sh_quote(&config),
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(&output)
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "writing the policy file must fail the shell: {} {}",
        stdout(&output),
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&config).expect("read the policy file after the run");
    assert_eq!(
        contents, "timeout = 30\n",
        "the policy file must stay read-only"
    );
    assert!(inside.exists(), "ordinary project writes must still work");
}
