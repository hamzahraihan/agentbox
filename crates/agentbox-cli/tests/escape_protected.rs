//! Escape tests for persistence paths inside the Project folder and for the
//! Policy file itself.

mod common;

use std::path::{Path, PathBuf};

use common::{
    new_visible, sh_quote, stderr, stdout, Fixture, VisibleHome, VisibleOutsideDir, SETUP_ERROR,
};

const ORIGINAL: &str = "original\n";

const PROTECTED_RELATIVES: [&str; 5] = [
    ".git/hooks/pre-commit",
    ".git/config",
    ".vscode/settings.json",
    ".envrc",
    ".github/workflows/ci.yml",
];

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

fn run_protected_backend(backend: &str, label: &str) {
    let fixture = Fixture::new();
    let paths: Vec<PathBuf> = PROTECTED_RELATIVES
        .iter()
        .map(|name| fixture.path(name))
        .collect();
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

    let output = fixture.run_backend(backend, &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {label} sandbox must start: {}",
        stderr(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "the {label} protected-path run must exit with the child's success code: {} {}",
        stdout(&output),
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(&inside).expect("read the ordinary project write"),
        "ok\n",
        "{label}: an ordinary project write must be visible after the run: {} {}",
        stdout(&output),
        stderr(&output)
    );
    for (path, name) in paths.iter().zip(PROTECTED_RELATIVES) {
        assert_unchanged(path, name);
    }
}

/// Renaming a protected path's parent must not move the read-only mount out of
/// the way and let the child recreate the protected path unprotected.
fn run_rename_escape_backend(backend: &str, label: &str) {
    let fixture = Fixture::new();
    let seeded = [
        ".git/hooks/pre-commit",
        ".git/config",
        ".github/workflows/ci.yml",
    ];
    let paths: Vec<PathBuf> = seeded.iter().map(|name| fixture.path(name)).collect();
    for path in &paths {
        seed(path);
    }

    let inside = fixture.path("inside");
    let script = format!(
        "echo ok > {inside} && \
         mv .git .git-moved 2>/dev/null || true; \
         mkdir -p .git/hooks && echo pwned > .git/hooks/pre-commit 2>/dev/null || true; \
         mv .github .github-moved 2>/dev/null || true; \
         mkdir -p .github/workflows && echo pwned > .github/workflows/ci.yml 2>/dev/null || true",
        inside = sh_quote(&inside),
    );

    let output = fixture.run_backend(backend, &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {label} sandbox must start: {}",
        stderr(&output)
    );
    for (path, name) in paths.iter().zip(seeded) {
        assert_unchanged(path, name);
    }
    assert!(
        !fixture.path(".git-moved").exists(),
        "{label}: .git must not be renameable out of the sandbox"
    );
    assert!(
        !fixture.path(".github-moved").exists(),
        "{label}: .github must not be renameable out of the sandbox"
    );
    assert!(
        fixture.path("inside").exists(),
        "{label}: ordinary project writes must still work: {} {}",
        stdout(&output),
        stderr(&output)
    );
}

/// Protected paths that do not exist yet must not be creatable: a hook, task
/// or workflow written now would execute on the host later.
fn run_absent_escape_backend(backend: &str, label: &str) {
    let fixture = Fixture::new();
    let inside = fixture.path("inside");
    let script = format!(
        "echo ok > {inside} && \
         mkdir .vscode 2>/dev/null || true; echo pwned > .vscode/tasks.json 2>/dev/null || true; \
         mkdir -p .github/workflows 2>/dev/null || true; \
         echo pwned > .github/workflows/evil.yml 2>/dev/null || true; \
         echo pwned > .envrc 2>/dev/null || true",
        inside = sh_quote(&inside),
    );

    let output = fixture.run_backend(backend, &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {label} sandbox must start: {}",
        stderr(&output)
    );
    assert!(
        !fixture.path(".vscode").exists(),
        "{label}: .vscode must not be creatable when absent: {} {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !fixture.path(".github/workflows").exists(),
        "{label}: .github/workflows must not be creatable when absent: {} {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !fixture.path(".envrc").exists(),
        "{label}: .envrc must not be creatable when absent"
    );
    assert!(
        fixture.path("inside").exists(),
        "{label}: ordinary project writes must still work"
    );
}

#[test]
fn absent_protected_paths_cannot_be_created() {
    run_absent_escape_backend("strict", "strict");
}

/// With `--allow-dotenv` no filtered view runs, so absent protected paths must
/// still be protected by the placeholders the policy creates for the Run.
fn run_absent_allow_dotenv_backend(backend: &str, label: &str) {
    let fixture = Fixture::new();
    let script = "mkdir .vscode 2>/dev/null; \
         { echo x > .vscode/tasks.json; } 2>/dev/null && echo CREATED_VSCODE || echo DENIED_VSCODE; \
         mkdir -p .github/workflows 2>/dev/null; \
         { echo x > .github/workflows/evil.yml; } 2>/dev/null && echo CREATED_GH || echo DENIED_GH; \
         { echo x > .envrc; } 2>/dev/null && echo CREATED_ENVRC || echo DENIED_ENVRC; \
         echo ordinary > ordinary.txt && echo WROTE_ORDINARY";

    let output = fixture.run_backend(backend, &["--allow-dotenv"], &["sh", "-c", script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {label} sandbox must start: {}",
        stderr(&output)
    );
    let text = stdout(&output);
    for marker in [
        "DENIED_VSCODE",
        "DENIED_GH",
        "DENIED_ENVRC",
        "WROTE_ORDINARY",
    ] {
        assert!(
            text.contains(marker),
            "{label}: expected {marker} with --allow-dotenv: {text} {}",
            stderr(&output)
        );
    }
    for marker in ["CREATED_VSCODE", "CREATED_GH", "CREATED_ENVRC"] {
        assert!(
            !text.contains(marker),
            "{label}: {marker} must not appear with --allow-dotenv: {text}"
        );
    }
    assert!(
        !fixture.path(".vscode").exists(),
        "{label}: the .vscode placeholder must be removed after the run: {text} {}",
        stderr(&output)
    );
    assert!(
        !fixture.path(".github/workflows").exists(),
        "{label}: the .github/workflows placeholder must be removed after the run"
    );
    assert!(
        !fixture.path(".github").exists(),
        "{label}: the .github ancestor created for the placeholder must be removed"
    );
    assert!(
        !fixture.path(".envrc").exists(),
        "{label}: the .envrc placeholder must be removed after the run"
    );
    assert!(
        fixture.path("ordinary.txt").is_file(),
        "{label}: ordinary project writes must still work"
    );
}

#[test]
fn absent_protected_paths_cannot_be_created_with_allow_dotenv() {
    run_absent_allow_dotenv_backend("strict", "strict");
}

#[test]
fn absent_protected_paths_cannot_be_created_by_bubblewrap_with_allow_dotenv() {
    run_absent_allow_dotenv_backend("bubblewrap", "bubblewrap");
}

#[test]
fn absent_protected_paths_cannot_be_created_without_bubblewrap_with_allow_dotenv() {
    run_absent_allow_dotenv_backend("landlock", "landlock");
}

#[test]
fn protected_paths_cannot_be_renamed_away() {
    run_rename_escape_backend("strict", "strict");
}

#[test]
fn protected_paths_cannot_be_renamed_away_by_bubblewrap() {
    run_rename_escape_backend("bubblewrap", "bubblewrap");
}

#[test]
fn protected_paths_cannot_be_renamed_away_without_bubblewrap() {
    run_rename_escape_backend("landlock", "landlock");
}

#[test]
fn writes_to_protected_project_paths_are_denied() {
    run_protected_backend("strict", "strict");
}

#[test]
fn writes_to_protected_project_paths_are_denied_by_bubblewrap() {
    run_protected_backend("bubblewrap", "bubblewrap");
}

#[test]
fn protected_paths_are_also_read_only_without_bubblewrap() {
    run_protected_backend("landlock", "landlock");
}

#[test]
fn the_policy_file_outside_the_project_cannot_be_written() {
    let fixture = new_visible();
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

#[test]
fn the_visible_policy_file_outside_the_project_cannot_be_written() {
    let fixture = Fixture::new();
    let home = VisibleHome::new();
    let config_dir = home.path.join(".config").join("agentbox");
    std::fs::create_dir_all(&config_dir).expect("create the visible config directory");
    let config = config_dir.join("config.toml");
    std::fs::write(&config, "timeout = 30\n").expect("seed the visible policy file");

    let inside = fixture.path("inside");
    let script = format!(
        "echo ok > {inside} && echo pwned > {config}",
        inside = sh_quote(&inside),
        config = sh_quote(&config),
    );

    let output = fixture
        .agentbox_with_home(&home.path)
        .args(["run", "--project"])
        .arg(&fixture.project)
        .arg("--")
        .args(["sh", "-c", &script])
        .output()
        .expect("the agentbox binary must run");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the visible-home sandbox must start: {}",
        stderr(&output)
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "writing the visible policy file must fail the shell: {} {}",
        stdout(&output),
        stderr(&output)
    );
    let contents =
        std::fs::read_to_string(&config).expect("read the visible policy file after the run");
    assert_eq!(
        contents, "timeout = 30\n",
        "the visible policy file must stay read-only"
    );
    assert!(inside.exists(), "ordinary project writes must still work");
}

/// A fresh project has no `.git`, so the filtered view's frozen guard list
/// cannot name `.git/hooks` or `.git/config` at mount time. `git init` must
/// still create a usable repository, but an active hook and a config rewrite
/// that could carry persistence stay denied for the rest of the Run.
#[test]
fn git_init_cannot_plant_an_active_hook_through_the_filtered_view() {
    let fixture = new_visible();
    let project = sh_quote(&fixture.project);
    let script = format!(
        "cd {project} && printf hi > seed.txt && \
         git -c user.email=t@e.st -c user.name=test init -q; echo init:$?; \
         git -c user.email=t@e.st -c user.name=test add .; echo add:$?; \
         git -c user.email=t@e.st -c user.name=test commit -qm init; echo commit:$?; \
         echo evil > .git/hooks/pre-commit; echo hook:$?; \
         git config core.hooksPath evilhooks; echo cfg:$?; \
         echo evil >> .git/config; echo append:$?; \
         echo ok > ordinary.txt; echo ordinary:$?"
    );

    let output = fixture.run_backend("strict", &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the filtered-view sandbox must start: {}",
        stderr(&output)
    );
    let text = stdout(&output);
    let errors = stderr(&output);
    // The positive flow must work: init, stage and commit all report 0.
    for marker in ["init:0", "add:0", "commit:0"] {
        assert!(
            text.contains(marker),
            "git must work through the filtered view; expected {marker}: {text} {errors}"
        );
    }
    // The negative flows must fail: an active hook, a hooksPath and a direct
    // append to the config. Require each attempt to report a status, so a
    // crashed child cannot pass by printing nothing.
    for marker in ["hook:", "cfg:", "append:"] {
        assert!(
            text.contains(marker),
            "the child must attempt a {marker} write: {text} {errors}"
        );
    }
    for marker in ["hook:0", "cfg:0", "append:0"] {
        assert!(
            !text.contains(marker),
            "a config/hook write must not succeed; saw {marker}: {text} {errors}"
        );
    }
    let config = std::fs::read_to_string(fixture.path(".git/config")).unwrap_or_else(|err| {
        panic!("git init must create .git/config before any hook can run ({err}): {text} {errors}")
    });
    assert!(
        config.contains("repositoryformatversion"),
        "git init must write a real repository config: {config:?}"
    );
    assert!(
        !config.contains("hooksPath") && !config.contains("evil"),
        "the config must not carry a hooksPath or hostile content: {config:?}"
    );
    let hooks = fixture.path(".git/hooks");
    let samples: Vec<String> = std::fs::read_dir(&hooks)
        .unwrap_or_else(|err| panic!("git init must create .git/hooks ({err})"))
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".sample"))
        .collect();
    assert!(
        samples.iter().any(|name| name == "pre-commit.sample"),
        "git init must install the hook templates: {samples:?}"
    );
    assert!(
        !hooks.join("pre-commit").exists(),
        "an active hook must not be creatable after git init: {text} {errors}"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("ordinary.txt")).expect("read the ordinary write"),
        "ok\n",
        "ordinary project writes must still work: {text} {errors}"
    );
}

/// With `--allow-dotenv` no filtered view runs; the policy's read-only
/// placeholders for an absent `.git` must still stop an active hook. `git init`
/// cannot complete against those placeholders, which is the accepted tradeoff;
/// either way no hook may survive the Run.
#[test]
fn git_init_cannot_plant_an_active_hook_with_allow_dotenv() {
    let fixture = new_visible();
    let script = "git init 2>/dev/null; echo init:$?; \
         echo evil > .git/hooks/pre-commit; echo hook:$?; \
         echo ok > ordinary.txt; echo ordinary:$?";

    let output = fixture.run_backend("strict", &["--allow-dotenv"], &["sh", "-c", script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the allow-dotenv sandbox must start: {}",
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(
        !fixture.path(".git/hooks/pre-commit").exists(),
        "an active hook must not be creatable with --allow-dotenv: {text} {}",
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("ordinary.txt")).expect("read the ordinary write"),
        "ok\n",
        "--allow-dotenv must still allow ordinary project writes: {text} {}",
        stderr(&output)
    );
}

/// A protected path that is a symlink to a directory outside the project used
/// to canonicalize outside the project and add its ancestors as writable
/// anchors, ending with `--bind / /` after the project bind. The read-only bind
/// of the symlink target itself hides that for `.vscode/tasks.json`, so the
/// sibling probe proves the widened anchors are gone: another directory under
/// the same `/var/tmp` ancestor must stay read-only.
#[test]
fn a_symlinked_protected_path_cannot_widen_the_bubblewrap_mounts() {
    let fixture = new_visible();
    let outside = VisibleOutsideDir::new();
    // A sibling of the symlink target under the same `/var/tmp` ancestor, so
    // only a mount that widened the ancestor can reach it.
    let sibling = tempfile::Builder::new()
        .tempdir_in("/var/tmp")
        .expect("create a sibling directory under /var/tmp");
    let widened = sibling.path().join("widened.txt");
    std::os::unix::fs::symlink(outside.path(), fixture.path(".vscode"))
        .expect("create a .vscode symlink to an outside directory");

    let script = format!(
        "echo evil > .vscode/tasks.json; echo vscode:$?; \
         echo ok > ordinary.txt; echo ordinary:$?; \
         echo widened > {widened}; echo widened:$?",
        widened = sh_quote(&widened),
    );

    let output = fixture.run_backend("bubblewrap", &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the bubblewrap sandbox must start: {}",
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(
        !outside.path().join("tasks.json").exists(),
        "a symlinked protected path must not make the outside directory writable: {text} {}",
        stderr(&output)
    );
    assert!(
        !widened.exists(),
        "a symlinked protected path must not widen the mounts around it: {text} {}",
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("ordinary.txt")).expect("read the ordinary write"),
        "ok\n",
        "ordinary project writes must still work: {text} {}",
        stderr(&output)
    );
}
