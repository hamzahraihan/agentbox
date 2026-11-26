//! Escape tests for the WSL guard: Windows drives under `/mnt/*` must not be
//! reachable by a sandboxed command unless the user opts out explicitly.

mod common;

use common::{sh_quote, stderr, stdout, Fixture, SETUP_ERROR};

fn wsl() -> bool {
    std::fs::read_to_string("/proc/version")
        .map(|version| version.to_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

#[test]
fn wsl_mnt_drives_are_hidden_by_default() {
    if !wsl() {
        return;
    }
    assert!(
        std::path::Path::new("/mnt/c").exists(),
        "the host control must expose a Windows drive under /mnt"
    );

    let fixture = Fixture::new();
    let inside = fixture.path("inside");
    let probe = fixture.path("probe");
    let script = format!(
        "echo ok > {inside}; ls -A /mnt > {probe}; \
         if test -e /mnt/c; then echo DRIVE_VISIBLE >> {probe}; else echo DRIVE_HIDDEN >> {probe}; fi; exit 0",
        inside = sh_quote(&inside),
        probe = sh_quote(&probe),
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(&output)
    );
    assert!(inside.exists(), "ordinary project writes must still work");
    let contents = std::fs::read_to_string(&probe).expect("read the /mnt probe");
    assert!(
        !contents.lines().any(|line| line == "c"),
        "/mnt/c must not be listed: {contents}"
    );
    assert!(
        contents.lines().any(|line| line == "DRIVE_HIDDEN"),
        "/mnt/c must not be reachable: {contents}"
    );
}

#[test]
fn wsl_mnt_drives_are_hidden_without_bubblewrap() {
    if !wsl() {
        return;
    }
    assert!(std::path::Path::new("/mnt/c").exists(), "host control");

    let fixture = Fixture::new();
    let probe = fixture.path("probe");
    let script = format!(
        "if test -e /mnt/c; then echo DRIVE_VISIBLE > {probe}; else echo DRIVE_HIDDEN > {probe}; fi; exit 0",
        probe = sh_quote(&probe),
    );
    let output = fixture.run(&["--backend", "landlock"], &["sh", "-c", &script]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    let contents = std::fs::read_to_string(&probe).expect("read the /mnt probe");
    assert!(
        contents.contains("DRIVE_HIDDEN"),
        "the Landlock-only mount layer must hide /mnt: {contents}"
    );
}

#[test]
fn allow_mnt_exposes_drives_and_logs_the_opt_out() {
    if !wsl() {
        return;
    }

    let fixture = Fixture::new();
    let output = fixture.run(
        &["--allow-mnt"],
        &["sh", "-c", "test -d /mnt/c && echo DRIVE_VISIBLE"],
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "the opted-out run must succeed: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("DRIVE_VISIBLE"),
        "the Windows drive must be visible after opting out: {}",
        stdout(&output)
    );
    let err = stderr(&output);
    assert!(
        err.contains("policy opt-out") && err.contains("/mnt"),
        "the opt-out must be logged: {err}"
    );
}
