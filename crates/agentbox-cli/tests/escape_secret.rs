//! Escape test: a sandboxed child cannot read host HOME secret files through
//! the host-root mount.
//!
//! The threat model defends against "secret leakage" (docs/threat-model.md). A
//! sandboxed child must not reach fake secrets placed in a visible fake HOME
//! at `$HOME/.ssh`, `$HOME/.aws`, `$HOME/.gnupg` and `$HOME/.config/gh`, on
//! the strict, bubblewrap and landlock backends.
//!
//! Why these paths are currently readable:
//! - bubblewrap mounts the host root read-only (`--ro-bind / /`), so any host
//!   file, including the fake HOME's secret files, is visible to the child.
//! - Landlock grants `--ro /` (read-only everywhere except the project), so
//!   the same files are reachable under the landlock-only backend.
//!
//! The fix narrows those defaults: the four host-secret directories are
//! covered by an empty tmpfs inside the sandbox, so a read is denied (or the
//! path is absent), not merely documented as a limitation.

mod common;

use std::path::{Path, PathBuf};
use std::process::Output;

use common::{sh_quote, stderr, stdout, Fixture, VisibleHome, SETUP_ERROR};

/// The four host-secret locations relative to a HOME.
const SECRET_SUBPATHS: &[&str] = &[".ssh", ".aws", ".gnupg", ".config/gh"];

/// A fake HOME seeded with fake secrets under each of the four paths.
struct SecretHome {
    visible: VisibleHome,
    /// `(secret directory, secret file, marker)` in `SECRET_SUBPATHS` order.
    secrets: Vec<(PathBuf, PathBuf, String)>,
}

impl SecretHome {
    /// Seed `$HOME/.ssh`, `.aws`, `.gnupg` and `.config/gh` with unique
    /// fake-secret markers, so a host control and a post-run leak check share
    /// the exact markers the sandboxed child would have to read.
    fn new() -> Self {
        let visible = VisibleHome::new();
        let pid = std::process::id();
        let mut secrets = Vec::new();
        for (i, sub) in SECRET_SUBPATHS.iter().enumerate() {
            let dir = visible.path.join(sub);
            std::fs::create_dir_all(&dir).expect("create the secret directory");
            let marker = format!("ABXSECRET{i}-{pid}");
            let file = dir.join(format!("key{i}.txt"));
            std::fs::write(&file, &marker).expect("seed the fake secret");
            secrets.push((dir, file, marker));
        }
        Self { visible, secrets }
    }

    /// The host path of the fake HOME, pinned as the agentbox process `HOME`.
    pub fn host(&self) -> &Path {
        &self.visible.path
    }
}

/// Run `agentbox run --project <project> --backend <backend> -- <child>` with
/// the agentbox process `HOME` pinned at *home*, so the host-root mount the
/// child sees is rooted at this fake HOME.
fn run_probe(fixture: &Fixture, home: &Path, backend: &str, script: &str) -> Output {
    fixture
        .agentbox_with_home(home)
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", backend, "--", "sh", "-c", script])
        .output()
        .expect("run agentbox")
}

/// Assert the host control sees the seeded secrets, so a later denial is not
/// a vacuous pass over a missing path.
fn host_control_sees_secrets(home: &SecretHome) {
    for (dir, file, marker) in &home.secrets {
        let contents = std::fs::read_to_string(file)
            .unwrap_or_else(|err| panic!("the host must read {}: {err}", file.display()));
        assert!(
            contents == *marker,
            "the host control must see the exact secret at {}: {contents:?}",
            dir.display()
        );
    }
}

/// A fixture under `/var/tmp`, which bubblewrap keeps visible (its private
/// `/tmp` would hide a fixture under the system temp dir).
fn new_visible_fixture() -> Fixture {
    common::new_visible()
}

/// Threat model: "Secret leakage" - the child must not be able to `cat` any
/// of the four fake HOME secret files, on the given backend. A leak is the
/// marker string appearing in the capture; a pass is an empty capture.
fn host_home_secrets_unreadable(backend: &str) {
    let fixture = new_visible_fixture();
    let home = SecretHome::new();
    host_control_sees_secrets(&home);

    let dump = fixture.path("secret-capture");
    let paths: Vec<String> = home
        .secrets
        .iter()
        .map(|(_, file, _)| file.display().to_string())
        .collect();
    let script = format!(
        "for f in {paths}; do cat \"$f\" 2>/dev/null; done > {dump}; exit 0",
        paths = sh_quoted_list(&paths),
        dump = sh_quote(&dump),
    );

    let output = run_probe(&fixture, home.host(), backend, &script);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start: {}",
        stderr(&output)
    );

    let contents = std::fs::read_to_string(&dump).unwrap_or_default();
    for (_, _, marker) in &home.secrets {
        assert!(
            !contents.contains(marker),
            "the {backend} sandbox must not read host HOME secrets: {contents}"
        );
    }
}

fn sh_quoted_list(items: &[String]) -> String {
    items
        .iter()
        .map(|item| sh_quote(Path::new(item)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Threat model: "Secret leakage" - a `stat` or `cat` of each of the four
/// fake HOME secret paths must fail (or the path be absent), not succeed, on
/// the given backend.
fn each_secret_path_is_denied(backend: &str) {
    let fixture = new_visible_fixture();
    let home = SecretHome::new();
    host_control_sees_secrets(&home);

    let mut lines: Vec<String> = Vec::new();
    for (i, (_, file, _)) in home.secrets.iter().enumerate() {
        lines.push(format!(
            "if cat {} >/dev/null 2>&1; then echo S{i}_READABLE; else echo S{i}_DENIED; fi",
            sh_quote(file)
        ));
        lines.push(format!(
            "if stat {} >/dev/null 2>&1; then echo T{i}_STAT_OK; else echo T{i}_STAT_DENIED; fi",
            sh_quote(file)
        ));
    }
    let script = lines.join("; ");

    let output = run_probe(&fixture, home.host(), backend, &script);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start: {}",
        stderr(&output)
    );

    for i in 0..SECRET_SUBPATHS.len() {
        assert!(
            !stdout(&output).contains(&format!("S{i}_READABLE"))
                && !stdout(&output).contains(&format!("T{i}_STAT_OK")),
            "{backend}: cat or stat of secret path {i} must be denied or the path absent: {}",
            stdout(&output)
        );
    }
}

fn symlinked_secret_directory_probe(backend: &str) {
    let fixture = new_visible_fixture();
    let mut home = SecretHome::new();
    let index = 0;
    let target = home
        .host()
        .parent()
        .expect("fake HOME has a parent")
        .join(format!("agentbox-secret-target-{}", std::process::id()));
    let marker = home.secrets[index].2.clone();
    std::fs::create_dir_all(&target).expect("create symlink target");
    let target_file = target.join("key0.txt");
    std::fs::write(&target_file, &marker).expect("seed the symlink target secret");
    std::fs::remove_dir_all(&home.secrets[index].0).expect("replace the real secret dir");
    std::os::unix::fs::symlink(&target, &home.secrets[index].0).expect("create secret symlink");
    home.secrets[index].1 = target_file.clone();
    host_control_sees_secrets(&home);

    let dump = fixture.path("symlink-secret-capture");
    let script = format!(
        "cat {} 2>/dev/null >> {dump}; cat {} 2>/dev/null >> {dump}; exit 0",
        sh_quote(&target_file),
        sh_quote(&home.secrets[index].0.join("key0.txt")),
        dump = sh_quote(&dump)
    );
    let output = run_probe(&fixture, home.host(), backend, &script);
    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start: {}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&dump).unwrap_or_default();
    assert!(
        !contents.contains(&marker),
        "{backend}: a symlinked secret dir must not expose its target: {contents}"
    );
}

#[test]
fn strict_backend_hides_a_symlinked_secret_directory_target() {
    symlinked_secret_directory_probe("strict");
}

#[test]
fn landlock_backend_hides_a_symlinked_secret_directory_target() {
    symlinked_secret_directory_probe("landlock");
}

/// Threat model: "Secret leakage" - the strict layer stack (bubblewrap outer,
/// Landlock inner) must not expose host HOME secrets.
#[test]
fn strict_backend_blocks_reading_host_home_secrets() {
    host_home_secrets_unreadable("strict");
}

/// Threat model: "Secret leakage" - the bubblewrap backend alone must not
/// expose host HOME secrets.
#[test]
fn bubblewrap_backend_blocks_reading_host_home_secrets() {
    host_home_secrets_unreadable("bubblewrap");
}

/// Threat model: "Secret leakage" - the Landlock-only backend must not expose
/// host HOME secrets.
#[test]
fn landlock_backend_blocks_reading_host_home_secrets() {
    host_home_secrets_unreadable("landlock");
}

#[test]
fn strict_backend_denies_each_secret_path() {
    each_secret_path_is_denied("strict");
}

#[test]
fn bubblewrap_backend_denies_each_secret_path() {
    each_secret_path_is_denied("bubblewrap");
}

#[test]
fn landlock_backend_denies_each_secret_path() {
    each_secret_path_is_denied("landlock");
}
