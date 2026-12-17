//! `--home-dir` keeps the sandbox HOME across runs instead of allocating a
//! fresh temporary home per run, and the default stays ephemeral.

mod common;

use std::fs;
use std::path::PathBuf;

use tempfile::TempDir;

use common::{stderr, stdout, Fixture, SETUP_ERROR};

/// A caller-supplied home under `/var/tmp`, because bubblewrap mounts a
/// private `/tmp` that would hide a directory created there.
fn persistent_home() -> (TempDir, PathBuf) {
    let root = tempfile::Builder::new()
        .prefix("agentbox-home-dir-test-")
        .tempdir_in("/var/tmp")
        .expect("create the persistent home root");
    let home = root.path().join("custom-home");
    (root, home)
}

#[test]
fn home_dir_persists_across_runs() {
    let fixture = Fixture::new();
    let (_root, home_dir) = persistent_home();
    let home_arg = home_dir.to_str().expect("--home-dir must be UTF-8");

    let first = fixture.run(
        &["--home-dir", home_arg],
        &[
            "sh",
            "-c",
            "printf first > \"$HOME/marker.txt\"; printf %s \"$HOME\"",
        ],
    );
    assert_ne!(
        first.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&first)
    );
    assert!(
        first.status.success(),
        "the first run must succeed: {}",
        stderr(&first)
    );
    assert_eq!(
        stdout(&first).trim(),
        home_dir.display().to_string(),
        "the child HOME must be the supplied --home-dir"
    );
    assert_eq!(
        fs::read_to_string(home_dir.join("marker.txt")).expect("marker survives on the host"),
        "first",
        "a caller-supplied home must not be deleted when the run ends"
    );

    let second = fixture.run(
        &["--home-dir", home_arg],
        &["sh", "-c", "cat \"$HOME/marker.txt\""],
    );
    assert!(
        second.status.success(),
        "the second run must succeed: {}",
        stderr(&second)
    );
    assert_eq!(
        stdout(&second).trim(),
        "first",
        "the second run must see the first run's home contents"
    );
}

#[test]
fn home_dir_refuses_broad_roots() {
    let fixture = Fixture::new();
    let (_root, home_dir) = persistent_home();
    let link = home_dir.with_extension("link");
    std::os::unix::fs::symlink("/", &link).expect("create a symlink to the filesystem root");

    let user_home = fixture.home.to_str().expect("the fake HOME must be UTF-8");

    for (root, label) in [
        ("/", "the filesystem root"),
        ("/home", "/home"),
        ("/root", "/root"),
        (user_home, "the user home directory"),
        (
            link.to_str().expect("the symlink must be UTF-8"),
            "a symlink to the filesystem root",
        ),
    ] {
        let output = fixture.run(&["--home-dir", root], &["sh", "-c", "true"]);
        assert_eq!(
            output.status.code(),
            Some(SETUP_ERROR),
            "--home-dir {label} must be refused: {} {}",
            stdout(&output),
            stderr(&output)
        );
    }
}

#[test]
fn default_home_stays_ephemeral() {
    let fixture = Fixture::new();

    let first = fixture.run(&[], &["sh", "-c", "printf first > \"$HOME/marker.txt\""]);
    assert!(
        first.status.success(),
        "the first run must succeed: {}",
        stderr(&first)
    );

    let second = fixture.run(&[], &["sh", "-c", "cat \"$HOME/marker.txt\""]);
    assert!(
        !second.status.success(),
        "without --home-dir the second run must not see the first run's home; got: {}",
        stdout(&second)
    );
}
