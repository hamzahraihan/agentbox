//! Layering: each backend composes on top of bubblewrap rather than replacing
//! it, and Landlock applies its filesystem ruleset on its own.
//!
//! Two observable seams distinguish the layers from inside the sandbox:
//!
//! * the mount namespace identity (`readlink /proc/self/ns/mnt`) differs from
//!   the host only when bubblewrap created a namespace;
//! * `NoNewPrivs` in `/proc/self/status` is set by whichever layer requires it.
//!
//! Both layers set `NoNewPrivs`; it distinguishes no backend from a backend,
//! not bubblewrap from Landlock. The mount namespace is what tells them apart.

mod common;

use common::{stderr, stdout, Fixture, SETUP_ERROR};

/// The command whose output carries both seams.
const PROBE: &str = "grep NoNewPrivs /proc/self/status; readlink /proc/self/ns/mnt";

/// The host's own mount namespace identity, e.g. `mnt:[4026532213]`.
fn host_mount_namespace() -> String {
    std::fs::read_link("/proc/self/ns/mnt")
        .expect("the host must expose its mount namespace")
        .to_string_lossy()
        .into_owned()
}

/// `NoNewPrivs` value from `/proc/self/status` output.
fn no_new_privs(out: &str) -> Option<String> {
    out.lines()
        .find_map(|line| line.trim().strip_prefix("NoNewPrivs:"))
        .map(|value| value.trim().to_string())
}

/// The `mnt:[...]` identity line from `readlink /proc/self/ns/mnt` output.
fn mount_namespace(out: &str) -> Option<String> {
    out.lines()
        .map(str::trim)
        .find(|line| line.starts_with("mnt:["))
        .map(str::to_string)
}

/// Run the probe under *args* and require it to start and finish cleanly.
fn probe(fixture: &Fixture, args: &[&str]) -> String {
    let output = fixture.run(args, &["sh", "-c", PROBE]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start; stderr: {}",
        stderr(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "the probe must run to completion; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    stdout(&output)
}

#[test]
fn strict_run_applies_bubblewrap_and_sets_no_new_privs() {
    let fixture = Fixture::new();
    let out = probe(&fixture, &[]);

    let mnt = mount_namespace(&out).expect("the probe must print a mount namespace");
    assert_ne!(
        mnt,
        host_mount_namespace(),
        "strict must run in bubblewrap's mount namespace, not the host's"
    );
    assert_eq!(
        no_new_privs(&out).as_deref(),
        Some("1"),
        "strict must run with NoNewPrivs set; stdout: {out}"
    );
}

#[test]
fn bubblewrap_backend_creates_a_private_mount_namespace() {
    let fixture = Fixture::new();
    let out = probe(&fixture, &["--backend", "bubblewrap"]);

    let mnt = mount_namespace(&out).expect("the probe must print a mount namespace");
    assert_ne!(
        mnt,
        host_mount_namespace(),
        "the bubblewrap backend must create its own mount namespace"
    );
}

#[test]
fn landlock_backend_sets_no_new_privs() {
    // Landlock requires `NoNewPrivs` before it can restrict itself. This test
    // asserts only that observable seam; Landlock does not touch the network,
    // and its filesystem behaviour is proved in `escape_landlock.rs`.
    let fixture = Fixture::new();
    let out = probe(&fixture, &["--backend", "landlock"]);

    assert_eq!(
        no_new_privs(&out).as_deref(),
        Some("1"),
        "Landlock requires NoNewPrivs to be set; stdout: {out}"
    );
}
