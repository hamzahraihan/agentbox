//! Escape tests for aliases that could bypass the project-only write rule,
//! and for environment leaks through `/proc`.

mod common;

use std::process::Command;

use common::{sh_quote, stderr, Fixture, SETUP_ERROR};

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

#[test]
fn an_outside_file_cannot_be_moved_into_the_project() {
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
    assert!(outside.exists(), "the outside file must stay outside");
    assert!(
        !destination.exists(),
        "the file must not be moved into the project"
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
