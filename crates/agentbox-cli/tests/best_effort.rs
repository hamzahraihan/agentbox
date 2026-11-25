//! Best-effort: `--best-effort` drops an unavailable backend instead of
//! refusing, but it must say what is not enforced on stderr and still run the
//! command under the backend that remains.

mod common;

use common::{stderr, stdout, Fixture};

/// A temp dir used as an empty `PATH`, so `bwrap` cannot be found there.
fn empty_path_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("create an empty PATH directory")
}

#[test]
fn best_effort_drops_an_unavailable_backend_and_still_runs() {
    // Default strict with an empty PATH: bubblewrap is unreachable. With
    // `--best-effort` the unavailable backend is dropped, the Landlock layer
    // (its helper lives next to the built binary) carries the run, and the
    // child's output and exit code pass through.
    let fixture = Fixture::new();
    let empty = empty_path_dir();

    let output = fixture
        .agentbox()
        .env("PATH", empty.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--best-effort", "--", "/bin/sh", "-c", "echo hi"])
        .output()
        .expect("the agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(0),
        "the dropped backend must not block the run; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("hi"),
        "the child's stdout must reach stdout: {}",
        stdout(&output)
    );
    let err = stderr(&output);
    assert!(
        err.contains("not enforced"),
        "the unenforced backend must be announced on stderr: {err}"
    );
    assert!(
        err.contains("bubblewrap"),
        "the announcement must name the dropped backend: {err}"
    );
}

#[test]
fn best_effort_does_not_substitute_an_explicit_backend() {
    // An explicitly selected backend is not interchangeable with the other
    // one: when it is unavailable, best-effort still refuses rather than
    // silently swapping namespace isolation for filesystem rules.
    let fixture = Fixture::new();
    let empty = empty_path_dir();

    let output = fixture
        .agentbox()
        .env("PATH", empty.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args([
            "--backend",
            "bubblewrap",
            "--best-effort",
            "--",
            "/bin/sh",
            "-c",
            "echo hi",
        ])
        .output()
        .expect("the agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "an unavailable explicit backend must fail closed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        err.contains("bubblewrap"),
        "the refusal must name the missing backend: {err}"
    );
    assert!(
        err.contains("namespaces not enforced"),
        "the refusal must name the lost protection: {err}"
    );
}
