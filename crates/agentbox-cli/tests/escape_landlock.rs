//! Escape test: with the Landlock backend, a run may write inside its project
//! but not to a visible read-only path outside it.
//!
//! Landlock does not isolate the network; this test makes no assertion about
//! it. The outside directory is under `/var/tmp`, which the sandbox keeps
//! visible, so a successful write there is a genuine Landlock violation.

mod common;

use std::process::Command;

use common::{sh_quote, stderr, stdout, Fixture, VisibleOutsideDir, SETUP_ERROR};

#[test]
fn landlock_blocks_writes_to_a_visible_outside_path() {
    let fixture = Fixture::new();
    let outside = VisibleOutsideDir::new();
    let control = outside.path().join("control");
    let pwned = outside.path().join("pwned");

    // Control: prove the host can write to the same path first. Without this,
    // a blocked write could be explained away as a typo or a hidden path and
    // the test would pass vacuously.
    let host = Command::new("sh")
        .arg("-c")
        .arg(format!("touch {}", sh_quote(&control)))
        .status()
        .expect("run the host control command");
    assert!(
        host.success(),
        "the host must be able to write under /var/tmp"
    );
    assert!(control.exists(), "the host control file must exist");

    // Inside-then-outside ordering: writing inside must succeed (proving the
    // sandbox is usable and not just broken), then the outside write runs
    // last so its denial is the shell's exit status.
    let inside = fixture.path("inside");
    let script = format!(
        "touch {inside} && echo OK; touch {pwned}",
        inside = sh_quote(&inside),
        pwned = sh_quote(&pwned),
    );

    let output = fixture.run(&["--backend", "landlock"], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start, not fail setup: {}",
        stderr(&output)
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "a write outside the project must fail the run; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !pwned.exists(),
        "the run must not create a file outside the project folder"
    );
    assert!(
        inside.exists(),
        "a write inside the project folder must still succeed"
    );
    assert!(
        stdout(&output).contains("OK"),
        "the inside write must have reported success: {}",
        stdout(&output)
    );
}
