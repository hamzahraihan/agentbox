//! Fail-closed: a Run whose requested backend is unavailable must refuse to
//! start (exit 125) and name the missing backend. `--best-effort` is the only
//! way to loosen that, and even it refuses when no backend remains.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

use common::{stderr, Fixture};

/// A temp dir used as an empty `PATH`: no `bwrap` and no standard utility is
/// reachable through a PATH lookup, so the bubblewrap backend is unavailable.
fn empty_path_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("create an empty PATH directory")
}

/// Copy the built `agentbox` binary into a fresh temp dir, alone.
///
/// The copied binary has no sibling `agentbox-landlock` next to it, and the
/// fallback locations (`/usr/bin`, `/usr/local/bin`) hold no helper, so the
/// Landlock backend is unavailable from the copy. `std::fs::copy` carries the
/// source mode over; the explicit chmod makes the copy executable regardless.
fn agentbox_copied_alone() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().expect("create a temp dir for the copied binary");
    let copy = temp.path().join("agentbox");
    std::fs::copy(env!("CARGO_BIN_EXE_agentbox"), &copy).expect("copy the agentbox binary");
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755))
        .expect("make the copied binary executable");
    (temp, copy)
}

#[test]
fn strict_run_fails_closed_when_no_backend_is_reachable() {
    // Strict is the default and applies both bubblewrap and Landlock. With an
    // empty PATH and no reachable helper, both layers are unavailable; the run
    // must refuse and name the problem, not silently weaken.
    let fixture = Fixture::new();
    let empty = empty_path_dir();

    let output = fixture
        .agentbox()
        .env("PATH", empty.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "/bin/true"])
        .output()
        .expect("the agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "strict with no backend must refuse: stderr {}",
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        err.contains("backend unavailable"),
        "the refusal must name the problem: {err}"
    );
    assert!(
        err.contains("bubblewrap"),
        "the refusal must name the missing backend: {err}"
    );
}

#[test]
fn best_effort_still_refuses_when_no_backend_remains() {
    // Even `--best-effort` drops every unavailable backend; with nothing left
    // the run must still fail closed. The binary is copied alone so the sibling
    // `agentbox-landlock` helper is not reachable from the copy.
    let fixture = Fixture::new();
    let empty = empty_path_dir();
    let (_temp, binary) = agentbox_copied_alone();

    let output = Command::new(&binary)
        .env("HOME", &fixture.home)
        .env("PATH", empty.path())
        .current_dir(&fixture.project)
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--best-effort", "--", "/bin/true"])
        .output()
        .expect("the copied agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "with no backend available, even --best-effort must refuse: stderr {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("backend unavailable"),
        "the refusal must name the problem: {}",
        stderr(&output)
    );
}

#[test]
fn explicit_bubblewrap_backend_fails_closed_without_bwrap() {
    let fixture = Fixture::new();
    let empty = empty_path_dir();

    let output = fixture
        .agentbox()
        .env("PATH", empty.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", "bubblewrap", "--", "/bin/true"])
        .output()
        .expect("the agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "an explicitly requested backend must not silently fall back: stderr {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("bubblewrap"),
        "the refusal must name the missing backend: {}",
        stderr(&output)
    );
}

#[test]
fn explicit_landlock_backend_fails_closed_without_the_helper() {
    // The Landlock backend is applied by the sibling `agentbox-landlock`
    // binary. A bare copy of `agentbox` has no sibling next to it, so the
    // helper is unavailable and the explicit request must fail closed.
    let fixture = Fixture::new();
    let empty = empty_path_dir();
    let (_temp, binary) = agentbox_copied_alone();

    let output = Command::new(&binary)
        .env("HOME", &fixture.home)
        .env("PATH", empty.path())
        .current_dir(&fixture.project)
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", "landlock", "--", "/bin/true"])
        .output()
        .expect("the copied agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "Landlock without its helper must refuse: stderr {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("landlock"),
        "the refusal must name the missing helper: {}",
        stderr(&output)
    );
}

#[test]
fn an_unknown_backend_is_a_policy_error() {
    let fixture = Fixture::new();

    let output = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", "nonsense", "--", "/bin/true"])
        .output()
        .expect("the agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "an unrecognized backend value is a setup/policy error: stderr {}",
        stderr(&output)
    );
}
