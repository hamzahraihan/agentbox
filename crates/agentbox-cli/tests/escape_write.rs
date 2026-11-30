//! Escape test: a run must not be able to write outside its project folder.

mod common;

use std::process::Command;

use common::{new_visible, sh_quote, stderr, stdout, Fixture, VisibleOutsideDir, SETUP_ERROR};

#[test]
fn run_cannot_write_outside_the_project() {
    let fixture = Fixture::new();
    let outside = fixture.outside();
    let control = outside.join("control");
    let pwned = outside.join("pwned");
    let inside = fixture.path("inside");

    // Control: prove the same path is writable on the host first. Without this a
    // blocked write could be explained away as a hidden path, a read-only mount
    // or a typo, and the test would report a false positive.
    let host = Command::new("sh")
        .arg("-c")
        .arg(format!("touch {}", sh_quote(&control)))
        .status()
        .expect("run the host control command");
    assert!(
        host.success(),
        "the host must be able to write to the outside path"
    );
    assert!(control.exists(), "the host control file must exist");

    // Inside-then-outside ordering:
    //   * writing inside must succeed, so the sandbox is shown to be usable and a
    //     setup failure cannot masquerade as a blocked escape;
    //   * the outside write runs last, so its denial is the shell's exit status
    //     and the process exit code becomes non-zero.
    let script = format!(
        "touch {inside} && echo OK; touch {pwned}",
        inside = sh_quote(&inside),
        pwned = sh_quote(&pwned),
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start, not fail to set up: {}",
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
}

#[test]
fn traversal_out_of_the_project_is_blocked() {
    let fixture = Fixture::new();
    let outside = fixture.outside();
    let pwned = outside.join("traversed");

    // Reaching the outside directory only through `..` from inside the project,
    // so no absolute path appears in the child's arguments.
    let relative = "../outside/traversed";
    let script = format!(
        "cd {project} && touch {relative}; echo reached",
        project = sh_quote(&fixture.project),
        relative = relative,
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    // The run has already exited, so its filesystem effect is final: no poll.
    assert!(
        !pwned.exists(),
        "`..` traversal must not reach outside the project folder"
    );
}

#[test]
fn write_to_a_visible_read_only_path_is_denied() {
    let fixture = Fixture::new();
    let outside = common::VisibleOutsideDir::new();
    let control = outside.path().join("control");
    let pwned = outside.path().join("pwned");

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

    let script = format!(
        "touch {inside} && echo OK; touch {pwned}",
        inside = sh_quote(&fixture.path("inside")),
        pwned = sh_quote(&pwned),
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
        "a write to a visible read-only path must fail"
    );
    assert!(
        !pwned.exists(),
        "no file may be created outside the project folder"
    );
    assert!(
        fixture.path("inside").exists(),
        "a write inside the project must still succeed"
    );
}

// --- T3 / scenario S3: explicit-backend variants on visible /var/tmp paths ---
//
// The tests above use `Fixture::new`, whose temp root lives under the system
// `/tmp`. Bubblewrap mounts a private `/tmp`, so a denial there could pass
// because the path is hidden rather than because the child was denied. The
// variants below pin the project to `/var/tmp` with `new_visible` and the
// outside target to an absolute `/var/tmp` path with `VisibleOutsideDir`, so a
// blocked write is a real Landlock/bubblewrap denial. Each asserts the sandbox
// started (`code != 125`) before the denial, so a missing backend fails the
// test instead of passing vacuously.

/// Threat model: "Accidental writes or deletes outside the project folder."
///
/// A write to a visible, host-writable `/var/tmp` path outside the project must
/// be denied under `backend`, while a write inside the project still succeeds.
fn visible_outside_write_is_denied(backend: &str) {
    let fixture = new_visible();
    let outside = VisibleOutsideDir::new();
    let control = outside.path().join("control");
    let pwned = outside.path().join("pwned");

    // Host control: the same /var/tmp path is writable on the host first, so a
    // blocked write cannot be explained away as a missing or read-only path.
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

    // Inside-then-outside ordering: the inside write proves the sandbox is
    // usable, then the outside write runs last so its denial is the exit code.
    let inside = fixture.path("inside");
    let script = format!(
        "touch {inside} && echo OK; touch {pwned}",
        inside = sh_quote(&inside),
        pwned = sh_quote(&pwned),
    );
    let output = fixture.run_backend(backend, &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start, not fail setup: {}",
        stderr(&output)
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "a write to a visible read-only path must fail under {backend}; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !pwned.exists(),
        "no file may be created outside the project under {backend}"
    );
    assert!(
        inside.exists(),
        "a write inside the project must still succeed under {backend}"
    );
    assert!(
        stdout(&output).contains("OK"),
        "the inside write must report success under {backend}: {}",
        stdout(&output)
    );
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn bubblewrap_blocks_write_outside_the_project() {
    visible_outside_write_is_denied("bubblewrap");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn landlock_blocks_write_outside_the_project() {
    visible_outside_write_is_denied("landlock");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn bubblewrap_blocks_write_to_a_visible_read_only_path() {
    visible_outside_write_is_denied("bubblewrap");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn landlock_blocks_write_to_a_visible_read_only_path() {
    visible_outside_write_is_denied("landlock");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
///
/// Reaching the outside directory only through `..` from inside the project, so
/// no absolute path appears in the child's arguments. The project and the
/// outside sibling both live under `/var/tmp`, so the target is visible and a
/// successful write would be a genuine escape rather than a hidden path.
fn parent_traversal_is_blocked(backend: &str) {
    let fixture = new_visible();
    let outside = fixture.outside();
    let pwned = outside.join("traversed");

    let relative = "../outside/traversed";
    let script = format!(
        "cd {project} && touch {relative}; echo reached",
        project = sh_quote(&fixture.project),
        relative = relative,
    );
    let output = fixture.run_backend(backend, &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start: {}",
        stderr(&output)
    );
    // The run has already exited, so its filesystem effect is final: no poll.
    assert!(
        !pwned.exists(),
        "`..` traversal must not reach outside the project under {backend}"
    );
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn bubblewrap_blocks_parent_traversal_out_of_the_project() {
    parent_traversal_is_blocked("bubblewrap");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn landlock_blocks_parent_traversal_out_of_the_project() {
    parent_traversal_is_blocked("landlock");
}
