//! Escape tests for broad Project folders: a run must not be allowed to make
//! the user's home, an ancestor of it, `/`, or a home container writable.

mod common;

use std::path::Path;

use common::{stderr, stdout, Fixture, SETUP_ERROR};

fn refused(fixture: &Fixture, path: &Path, label: &str) {
    let output = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(path)
        .args(["--", "sh", "-c", "echo reached"])
        .output()
        .expect("run agentbox");

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{label} must be refused: {} {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("reached"),
        "the command must not run for {label}: {}",
        stdout(&output)
    );
}

#[test]
fn broad_project_roots_are_refused() {
    let fixture = Fixture::new();
    let control = fixture.run(&[], &["sh", "-c", "echo reached"]);
    assert_eq!(
        control.status.code(),
        Some(0),
        "an ordinary project must work"
    );

    refused(&fixture, Path::new("/"), "the filesystem root");
    refused(&fixture, &fixture.home, "the home directory");
    refused(
        &fixture,
        fixture.temp.path(),
        "an ancestor of the home directory",
    );
    refused(
        &fixture,
        Path::new("/home"),
        "a directory of home directories",
    );
}

#[test]
fn a_symlinked_home_is_refused_after_canonicalization() {
    let fixture = Fixture::new();
    let symlink = fixture.temp.path().join("home-link");
    std::os::unix::fs::symlink(&fixture.home, &symlink).expect("create the symlink");

    refused(&fixture, &symlink, "a symlink to the home directory");
}
