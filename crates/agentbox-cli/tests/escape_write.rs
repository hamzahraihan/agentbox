//! Escape test: a run must not be able to write outside its project folder.

mod common;

use std::process::Command;

use common::{sh_quote, stderr, stdout, Fixture, SETUP_ERROR};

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
