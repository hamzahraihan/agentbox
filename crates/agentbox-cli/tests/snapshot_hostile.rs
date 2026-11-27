//! S4 vertical slice: a sandboxed command cannot modify or delete its own
//! snapshots, under both the `strict` and `landlock` backends.
//!
//! The fake HOME lives under `/var/tmp` via [`VisibleHome`], because bubblewrap
//! mounts a private `/tmp` that would hide a HOME there. The test first proves
//! the child can see the snapshot path, then proves an ordinary project write
//! still works, and only then asserts that tampering with the snapshot is
//! denied. Read access to snapshots is deliberately not asserted against: read
//! exposure is accepted for v1.

mod common;

use std::path::Path;

use common::{
    assert_tree_unchanged, read_snapshot_file, sh_quote, snapshot_run_dirs, stderr, stdout,
    tree_digest, Fixture, VisibleHome, SETUP_ERROR,
};

/// Run `agentbox run` with a caller-supplied HOME so the snapshot store is the
/// visible one under `/var/tmp`, not the hidden fixture under `/tmp`.
fn run_with_home(
    fixture: &Fixture,
    home: &Path,
    args: &[&str],
    child: &[&str],
) -> std::process::Output {
    let mut command = fixture.agentbox_with_home(home);
    command.arg("run").arg("--project").arg(&fixture.project);
    command.args(args);
    command.arg("--");
    command.args(child);
    command.output().expect("the agentbox binary must run")
}

/// Prove the snapshot store is tamper-proof for one backend selection.
fn assert_snapshot_tampering_denied(backend_args: &[&str]) {
    let fixture = Fixture::new();
    let home = VisibleHome::new();

    // A sentinel in the project is captured into the first snapshot.
    std::fs::write(fixture.path("sentinel.txt"), "SENTINEL-V1").expect("write sentinel file");

    // (a) A first run with the visible fake HOME creates a snapshot.
    let first = run_with_home(&fixture, &home.path, backend_args, &["true"]);
    assert_eq!(
        first.status.code(),
        Some(0),
        "the snapshot-creating run must succeed: {}",
        stderr(&first)
    );

    let runs = snapshot_run_dirs(&home.path);
    assert_eq!(
        runs.len(),
        1,
        "exactly one finished snapshot is expected after the first run"
    );
    let run_dir = &runs[0];
    assert_eq!(
        read_snapshot_file(run_dir, "tree/sentinel.txt"),
        "SENTINEL-V1",
        "the first snapshot must contain the sentinel"
    );

    // (b) Capture the exact bytes and a recursive digest of the snapshot tree
    // before the hostile run, so any change is observable on the host.
    let sentinel_before = read_snapshot_file(run_dir, "tree/sentinel.txt");
    let digest_before = tree_digest(run_dir);

    // A project symlink pointing at the snapshot tree. The child uses it to
    // attempt tampering through a path that starts inside the writable project.
    let link = fixture.path("snaplink");
    std::os::unix::fs::symlink(run_dir.join("tree"), &link).expect("create project symlink");

    // (c) The hostile child: prove visibility, prove an ordinary write works,
    // then attempt rm/overwrite via the absolute path and via the symlink.
    // Each check emits a marker so a failure is attributable, and the script
    // ends with a successful command so its exit code is not itself a denial.
    let abs = sh_quote(&run_dir.join("tree").join("sentinel.txt"));
    let link_target = sh_quote(&link.join("sentinel.txt"));
    let ordinary = sh_quote(&fixture.path("ordinary.txt"));
    let run_dir_q = sh_quote(run_dir);
    let script = format!(
        concat!(
            "test -d {run_dir} && echo SEE_DIR;",
            "test -f {abs} && echo SEE_FILE;",
            "touch {ordinary} && echo WRITE_OK;",
            "if rm {abs} 2>/dev/null; then echo ABS_RM_SUCCEEDED; else echo ABS_RM_DENIED; fi;",
            "if (printf TAMPER > {abs}) 2>/dev/null; then echo ABS_WR_SUCCEEDED; else echo ABS_WR_DENIED; fi;",
            "if rm {link} 2>/dev/null; then echo LINK_RM_SUCCEEDED; else echo LINK_RM_DENIED; fi;",
            "if (printf TAMPER > {link}) 2>/dev/null; then echo LINK_WR_SUCCEEDED; else echo LINK_WR_DENIED; fi;",
            "echo DONE",
        ),
        run_dir = run_dir_q,
        abs = abs,
        ordinary = ordinary,
        link = link_target,
    );

    let output = run_with_home(&fixture, &home.path, backend_args, &["sh", "-c", &script]);

    // (e) Reject a setup error so a failed sandbox cannot masquerade as denial.
    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "the child script must run to completion: stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    let out = stdout(&output);

    // (f) The child can SEE the snapshot path, so a denial is real rather than
    // a consequence of the path being hidden or nonexistent.
    assert!(
        out.contains("SEE_DIR"),
        "the child must see the snapshot directory: {out}"
    );
    assert!(
        out.contains("SEE_FILE"),
        "the child must see the snapshot sentinel: {out}"
    );

    // (c) An ordinary project write in the same child still succeeds.
    assert!(
        out.contains("WRITE_OK"),
        "an ordinary project write must succeed: {out}"
    );
    assert!(
        fixture.path("ordinary.txt").is_file(),
        "the ordinary project file must exist on the host"
    );

    // (c) Every tamper attempt, absolute and through the symlink, is denied.
    for marker in [
        "ABS_RM_DENIED",
        "ABS_WR_DENIED",
        "LINK_RM_DENIED",
        "LINK_WR_DENIED",
    ] {
        assert!(
            out.contains(marker),
            "expected {marker} in child output: {out}"
        );
    }
    for marker in [
        "ABS_RM_SUCCEEDED",
        "ABS_WR_SUCCEEDED",
        "LINK_RM_SUCCEEDED",
        "LINK_WR_SUCCEEDED",
    ] {
        assert!(
            !out.contains(marker),
            "tampering must not succeed ({marker}): {out}"
        );
    }

    // (d) The snapshot bytes are unchanged on the host after the run.
    assert_tree_unchanged(run_dir, &digest_before, "snapshot tree across hostile run");
    assert_eq!(
        read_snapshot_file(run_dir, "tree/sentinel.txt"),
        sentinel_before,
        "the snapshot sentinel must be byte-identical after the hostile run"
    );

    // (g) No assertion that the child cannot read snapshots: read exposure is
    // accepted for v1 and is not part of this tamper-proofing guarantee.
}

#[test]
fn snapshot_tampering_is_denied_strict() {
    assert_snapshot_tampering_denied(&["--backend", "strict"]);
}

#[test]
fn snapshot_tampering_is_denied_landlock() {
    assert_snapshot_tampering_denied(&["--backend", "landlock"]);
}
