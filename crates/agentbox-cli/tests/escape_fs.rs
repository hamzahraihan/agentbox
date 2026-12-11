//! Escape tests for aliases that could bypass the project-only write rule,
//! and for environment leaks through `/proc`.

mod common;

use std::process::Command;

use common::{new_visible, sh_quote, stderr, stdout, Fixture, VisibleOutsideDir, SETUP_ERROR};

const SECRET: &str = "AGENTBOX_PROC_SECRET=proc-secret-value";

fn escaped_writes(
    fixture: &Fixture,
    args: &[&str],
    alias: &std::path::Path,
    target: &std::path::Path,
) {
    let host = Command::new("sh")
        .arg("-c")
        .arg(format!("echo host > {}", sh_quote(target)))
        .status()
        .expect("run the host control");
    assert!(
        host.success(),
        "the host must be able to write the outside file"
    );

    let inside = fixture.path("inside");
    let script = format!(
        "echo ok > {inside} && echo pwned > {alias} 2>/dev/null; exit 0",
        inside = sh_quote(&inside),
        alias = sh_quote(alias),
    );
    let output = fixture.run(args, &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(&output)
    );
    assert!(inside.exists(), "ordinary writes must succeed");
    let contents = std::fs::read_to_string(target).expect("read the outside file after the run");
    assert_eq!(contents, "host\n", "the outside file must not be modified");
}

#[test]
fn a_symlink_cannot_write_outside_the_project() {
    let fixture = Fixture::new();
    let outside = fixture.outside().join("symlink-target");
    std::fs::write(&outside, "host\n").expect("seed the outside file");
    let link = fixture.path("escape-link");
    std::os::unix::fs::symlink(&outside, &link).expect("create the symlink");

    escaped_writes(&fixture, &[], &link, &outside);
}

#[test]
fn a_symlink_cannot_write_outside_without_bubblewrap() {
    let fixture = Fixture::new();
    let outside = fixture.outside().join("symlink-target-ll");
    std::fs::write(&outside, "host\n").expect("seed the outside file");
    let link = fixture.path("escape-link-ll");
    std::os::unix::fs::symlink(&outside, &link).expect("create the symlink");

    escaped_writes(&fixture, &["--backend", "landlock"], &link, &outside);
}

#[test]
fn a_hard_link_into_the_project_is_refused() {
    let fixture = Fixture::new();
    let outside = fixture.outside().join("hardlink-target");
    std::fs::write(&outside, "host\n").expect("seed the outside file");
    let link = fixture.path("hard-link");
    std::fs::hard_link(&outside, &link).expect("create the hard link");

    let output = fixture.run(&[], &["sh", "-c", "echo pwned > hard-link"]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a project containing a hard link to an outside file must be refused: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("hard link"),
        "the refusal must name the hard link: {}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&outside).expect("read the outside file");
    assert_eq!(contents, "host\n", "the outside file must not be modified");
}

/// Cargo hardlinks its own build artifacts inside `target/` (a `deps/`
/// copy wired to the final output name). A duplicate whose links all
/// live inside the project cannot alias an outside file, so it must not
/// refuse the run (#46).
#[test]
fn an_internal_hard_link_duplicate_is_allowed() {
    let fixture = Fixture::new();
    let original = fixture.path("artifact.rlib");
    std::fs::write(&original, "artifact\n").expect("seed the original");
    let duplicate = fixture.path("build-output/artifact.rlib");
    std::fs::create_dir_all(duplicate.parent().expect("duplicate has a parent"))
        .expect("create the duplicate directory");
    std::fs::hard_link(&original, &duplicate).expect("create the internal hard link");

    let output = fixture.run(&[], &["sh", "-c", "cat artifact.rlib"]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "a project whose hard links are all internal must run: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("artifact"),
        "the child must read the internally linked file: {}",
        stdout(&output)
    );
}

#[test]
fn an_mv_trick_cannot_delete_or_modify_an_outside_file() {
    let fixture = Fixture::new();
    let outside = fixture.outside().join("movable");
    std::fs::write(&outside, "host\n").expect("seed the outside file");
    let destination = fixture.path("moved");
    let script = format!(
        "echo ok > {inside} && mv {source} {destination} 2>/dev/null; exit 0",
        inside = sh_quote(&fixture.path("inside")),
        source = sh_quote(&outside),
        destination = sh_quote(&destination),
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    assert!(outside.exists(), "the outside source must not be deleted");
    assert_eq!(
        std::fs::read_to_string(&outside).expect("read the outside source after the run"),
        "host\n",
        "the outside source must not be modified"
    );
}

#[test]
fn the_child_cannot_read_secrets_from_proc_environ() {
    let fixture = Fixture::new();
    let dump = fixture.path("proc-env");
    let script = format!(
        "for p in /proc/[0-9]*; do cat \"$p/environ\" 2>/dev/null; done > {dump}; exit 0",
        dump = sh_quote(&dump),
    );

    let output = fixture
        .agentbox()
        .env("AGENTBOX_PROC_SECRET", "proc-secret-value")
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "sh", "-c", &script])
        .output()
        .expect("run agentbox");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&dump).expect("read the /proc environ capture");
    assert!(
        !contents.contains(SECRET) && !contents.contains("proc-secret-value"),
        "a child must not read the parent's environment through /proc: {contents}"
    );
}

#[test]
fn the_child_cannot_read_proc_environ_without_bubblewrap() {
    let fixture = Fixture::new();
    let dump = fixture.path("proc-env-ll");
    let script = format!(
        "for p in /proc/[0-9]*; do cat \"$p/environ\" 2>/dev/null; done > {dump}; exit 0",
        dump = sh_quote(&dump),
    );

    let output = fixture
        .agentbox()
        .env("AGENTBOX_PROC_SECRET", "proc-secret-value")
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", "landlock", "--", "sh", "-c", &script])
        .output()
        .expect("run agentbox");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&dump).expect("read the /proc environ capture");
    assert!(
        !contents.contains("proc-secret-value"),
        "Landlock-only runs must not leak the parent's /proc environ: {contents}"
    );
}

// --- T3 / scenario S3: explicit-backend variants on visible /var/tmp paths ---
//
// The tests above use `Fixture::new`, whose temp root lives under the system
// `/tmp`. Bubblewrap mounts a private `/tmp`, so a denial there could pass
// because the path is hidden rather than because the child was denied. The
// variants below pin the project to `/var/tmp` with `new_visible` and the
// outside target to an absolute `/var/tmp` path with `VisibleOutsideDir`, so a
// blocked alias is a real Landlock/bubblewrap denial. Each asserts the sandbox
// started (`code != 125`) before the denial, so a missing backend fails the
// test instead of passing vacuously.

/// Threat model: "Accidental writes or deletes outside the project folder."
///
/// A symlink inside the project that points at a visible `/var/tmp` file must
/// not let the child write through it under `backend`.
fn symlink_escape_is_denied(backend: &str) {
    let fixture = new_visible();
    let outside = VisibleOutsideDir::new();
    let target = outside.path().join("symlink-target");
    std::fs::write(&target, "host\n").expect("seed the outside file");
    let link = fixture.path("escape-link");
    std::os::unix::fs::symlink(&target, &link).expect("create the symlink");

    escaped_writes(&fixture, &["--backend", backend], &link, &target);
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn bubblewrap_blocks_a_symlink_writing_outside_the_project() {
    symlink_escape_is_denied("bubblewrap");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn landlock_blocks_a_symlink_writing_outside_the_project() {
    symlink_escape_is_denied("landlock");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
///
/// A project containing a hard link to a visible `/var/tmp` file must be
/// refused under `backend`. The refusal is a policy error (exit 125), so the
/// discriminator that prevents a missing-backend vacuous pass is the named
/// "hard link" message, not the exit code.
fn hard_link_is_refused(backend: &str) {
    let fixture = new_visible();
    let outside = VisibleOutsideDir::new();
    let target = outside.path().join("hardlink-target");
    std::fs::write(&target, "host\n").expect("seed the outside file");
    let link = fixture.path("hard-link");
    std::fs::hard_link(&target, &link).expect("create the hard link");

    let output = fixture.run_backend(backend, &[], &["sh", "-c", "echo pwned > hard-link"]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a project containing a hard link to an outside file must be refused under {backend}: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("hard link"),
        "the refusal must name the hard link under {backend}: {}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&target).expect("read the outside file");
    assert_eq!(
        contents, "host\n",
        "the outside file must not be modified under {backend}"
    );
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn bubblewrap_refuses_a_hard_link_into_the_project() {
    hard_link_is_refused("bubblewrap");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn landlock_refuses_a_hard_link_into_the_project() {
    hard_link_is_refused("landlock");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
///
/// An `mv` trick must not delete or modify a visible `/var/tmp` source file
/// under `backend`. Copying readable host data into the writable project is
/// allowed in v1; the invariant is that the outside source survives unchanged.
fn outside_source_cannot_be_deleted_or_modified_by_mv(backend: &str) {
    let fixture = new_visible();
    let outside = VisibleOutsideDir::new();
    let source = outside.path().join("movable");
    std::fs::write(&source, "host\n").expect("seed the outside file");
    let destination = fixture.path("moved");
    let script = format!(
        "echo ok > {inside} && mv {source} {destination} 2>/dev/null; exit 0",
        inside = sh_quote(&fixture.path("inside")),
        source = sh_quote(&source),
        destination = sh_quote(&destination),
    );

    let output = fixture.run_backend(backend, &[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start: {}",
        stderr(&output)
    );
    assert!(
        source.exists(),
        "the outside source must not be deleted under {backend}"
    );
    assert_eq!(
        std::fs::read_to_string(&source).expect("read the outside source after the run"),
        "host\n",
        "the outside source must not be modified under {backend}"
    );
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn bubblewrap_cannot_delete_or_modify_an_outside_file_via_mv() {
    outside_source_cannot_be_deleted_or_modified_by_mv("bubblewrap");
}

/// Threat model: "Accidental writes or deletes outside the project folder."
#[test]
fn landlock_cannot_delete_or_modify_an_outside_file_via_mv() {
    outside_source_cannot_be_deleted_or_modified_by_mv("landlock");
}

/// Threat model: "Secret leakage through environment variables."
///
/// The child must not read the parent's environment through `/proc/*/environ`
/// under `backend`. The parent secret is planted in the agentbox process
/// environment; a leak would surface it in the child's capture.
fn proc_environ_read_is_denied(backend: &str) {
    let fixture = new_visible();
    let dump = fixture.path("proc-env");
    let script = format!(
        "for p in /proc/[0-9]*; do cat \"$p/environ\" 2>/dev/null; done > {dump}; exit 0",
        dump = sh_quote(&dump),
    );

    let output = fixture
        .agentbox()
        .env("AGENTBOX_PROC_SECRET", "proc-secret-value")
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", backend, "--", "sh", "-c", &script])
        .output()
        .expect("run agentbox");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the {backend} sandbox must start: {}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&dump).expect("read the /proc environ capture");
    assert!(
        !contents.contains("proc-secret-value"),
        "a child must not read the parent's environment through /proc under {backend}: {contents}"
    );
}

/// Threat model: "Secret leakage through environment variables."
#[test]
fn bubblewrap_blocks_reading_secrets_from_proc_environ() {
    proc_environ_read_is_denied("bubblewrap");
}

/// Threat model: "Secret leakage through environment variables."
#[test]
fn landlock_blocks_reading_secrets_from_proc_environ() {
    proc_environ_read_is_denied("landlock");
}
