//! Issue #16: a stalled filtered-view mount must fail closed.
//!
//! `fuser`'s `spawn_mount2` can block inside `mount(2)` / `fusermount3` with no
//! readiness signal of its own. A rare stall used to leave a `tui` session
//! waiting forever during preparation. The mount is now bounded: when it does
//! not return within `MOUNT_TIMEOUT`, preparation fails and the CLI exits 125,
//! the same as any other setup error.
//!
//! The host-only env hooks simulate the stall deterministically; they are read
//! in `fuse_view` and never reach the sandboxed child.

mod common;

use std::time::{Duration, Instant};

#[test]
fn a_stalled_mount_fails_with_exit_125_instead_of_hanging() {
    let fixture = common::Fixture::new();
    let started = Instant::now();
    let output = fixture
        .agentbox()
        .env("AGENTBOX_TEST_STALL_MOUNT_MS", "5000")
        .env("AGENTBOX_TEST_MOUNT_TIMEOUT_MS", "100")
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "/bin/true"])
        .output()
        .expect("the agentbox binary must run");
    let elapsed = started.elapsed();

    assert_eq!(
        output.status.code(),
        Some(125),
        "a stalled mount must exit 125; stderr: {}",
        common::stderr(&output)
    );
    let stderr = common::stderr(&output);
    assert!(
        stderr.contains("did not mount within"),
        "the failure must name the bounded mount; stderr: {stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "the bound must fire before the simulated 5 s stall; took {elapsed:?}"
    );
}
