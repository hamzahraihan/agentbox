//! Snapshot metadata names the isolation layers actually applied to the Run.

mod common;

use common::{logged_backend, stderr, stdout, Fixture};

/// A temp dir used as an empty `PATH`, so `bwrap` cannot be found there.
fn empty_path_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("create an empty PATH directory")
}

#[test]
fn best_effort_downgrade_logs_effective_landlock_backend() {
    let fixture = Fixture::new();
    let empty = empty_path_dir();

    let output = fixture
        .agentbox()
        .env("PATH", empty.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--best-effort", "--", "/bin/true"])
        .output()
        .expect("the agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(0),
        "the dropped backend must not block the run; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let err = stderr(&output);
    assert!(
        err.contains("not enforced"),
        "the unenforced backend must be announced: {err}"
    );
    assert!(
        err.contains("bubblewrap"),
        "the announcement must name bubblewrap: {err}"
    );
    assert_eq!(logged_backend(&fixture), "landlock");
}

#[test]
fn bubblewrap_run_logs_effective_bubblewrap_backend() {
    let fixture = Fixture::new();
    let run = fixture.run(&["--backend", "bubblewrap"], &["/bin/true"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    assert_eq!(logged_backend(&fixture), "bubblewrap");
}

#[test]
fn landlock_run_logs_effective_landlock_backend() {
    let fixture = Fixture::new();
    let run = fixture.run(&["--backend", "landlock"], &["/bin/true"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));
    assert_eq!(logged_backend(&fixture), "landlock");
}
