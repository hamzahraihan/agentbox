//! S2 capture fidelity: snapshots include untracked and ignored files, exclude
//! `.git` and `.env*` at every depth, and restore symlinks, empty directories
//! and Unix modes without touching `.git`.
//!
//! Every assertion goes through the headless CLI subprocess seam: a `run`
//! snapshots the real project before the child mutates it, then `undo`
//! restores. Observations are exit codes, stdout/stderr and filesystem state.

mod common;

use std::os::unix::fs::PermissionsExt;

use common::{
    assert_tree_unchanged, git_init, read_snapshot_file, sh_quote, snapshot_run_dirs, stderr,
    stdout, tree_digest, Fixture,
};

/// Seed a project with every entry kind the S2 slice cares about.
fn seed_project(fixture: &Fixture) {
    // A real git repo makes "ignored" meaningful and creates a `.git` subtree.
    std::fs::write(fixture.path(".gitignore"), "ignored.txt\n").expect("write .gitignore");
    git_init(&fixture.project);

    // Untracked and ignored files, created after the initial commit.
    std::fs::write(fixture.path("untracked.txt"), "untracked").expect("write untracked file");
    std::fs::write(fixture.path("ignored.txt"), "ignored").expect("write ignored file");

    // A symlink and its in-project target.
    std::fs::write(fixture.path("note.txt"), "target").expect("write symlink target");
    std::os::unix::fs::symlink("note.txt", fixture.path("link")).expect("create symlink");

    // A nested `.git` that must be excluded at every depth.
    std::fs::create_dir_all(fixture.path("sub/.git")).expect("create nested .git");
    std::fs::write(fixture.path("sub/.git/keep"), "keep").expect("write nested .git file");

    // `.env*` files that must never be captured or deleted by undo.
    for name in [".env", ".envrc", ".env.local"] {
        std::fs::write(fixture.path(name), format!("secret-{name}")).expect("write dotenv file");
    }

    // An empty directory and an executable file with mode 0755.
    std::fs::create_dir(fixture.path("empty")).expect("create empty directory");
    let exec = fixture.path("exec.sh");
    std::fs::write(&exec, "#!/bin/sh\n").expect("write executable file");
    std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755))
        .expect("set executable mode");
}

#[test]
fn snapshot_captures_and_undo_restores_all_entry_kinds() {
    let fixture = Fixture::new();
    seed_project(&fixture);

    // Digests of both `.git` subtrees before the run; neither the child nor
    // undo is allowed to change them.
    let git_pre_run = tree_digest(&fixture.path(".git"));
    let nested_git_pre_run = tree_digest(&fixture.path("sub/.git"));

    // The child deletes the ordinary special entries and changes the
    // executable's mode. The symlink is removed from the harness below: the
    // filtered view resolves symlinks on unlink, so a child `rm` would delete
    // the target rather than the link itself.
    let script = format!(
        "rm -f {} {} && rmdir {} && chmod 644 {}",
        sh_quote(&fixture.path("untracked.txt")),
        sh_quote(&fixture.path("ignored.txt")),
        sh_quote(&fixture.path("empty")),
        sh_quote(&fixture.path("exec.sh")),
    );
    let output = fixture.run(&[], &["sh", "-c", &script]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the mutating run must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        std::fs::symlink_metadata(fixture.path("untracked.txt")).is_err(),
        "the child must delete the untracked file"
    );
    assert!(
        std::fs::symlink_metadata(fixture.path("ignored.txt")).is_err(),
        "the child must delete the ignored file"
    );
    assert!(
        std::fs::symlink_metadata(fixture.path("empty")).is_err(),
        "the child must delete the empty directory"
    );

    // Inspect the snapshot tree captured before the run.
    let runs = snapshot_run_dirs(&fixture.home);
    assert_eq!(runs.len(), 1, "exactly one finished snapshot is expected");
    let tree = runs[0].join("tree");

    // (a) untracked and ignored files appear in the snapshot tree.
    assert_eq!(
        read_snapshot_file(&runs[0], "tree/untracked.txt"),
        "untracked"
    );
    assert_eq!(read_snapshot_file(&runs[0], "tree/ignored.txt"), "ignored");

    // (b) `.git` is absent at every depth.
    assert!(
        !tree.join(".git").exists(),
        "top-level .git must be absent from the snapshot"
    );
    assert!(
        !tree.join("sub/.git").exists(),
        "nested .git must be absent from the snapshot"
    );

    // (c) `.env*` files are absent from the snapshot.
    for name in [".env", ".envrc", ".env.local"] {
        assert!(
            !tree.join(name).exists(),
            "{name} must be absent from the snapshot"
        );
    }

    // (d) the symlink is stored as a link, not followed.
    let stored_link =
        std::fs::read_link(tree.join("link")).expect("snapshot link must be a symlink");
    assert_eq!(stored_link.to_string_lossy(), "note.txt");

    // (e) the empty directory is stored.
    assert!(
        tree.join("empty").is_dir(),
        "empty directory must be in the snapshot"
    );

    // (f) the executable mode is stored.
    let stored_mode = std::fs::symlink_metadata(tree.join("exec.sh"))
        .expect("stat snapshot exec.sh")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(stored_mode, 0o755, "snapshot must store mode 0755");

    std::fs::remove_file(fixture.path("link")).expect("remove symlink before undo");

    // Digests immediately before undo, so a change by undo is isolated.
    let git_before_undo = tree_digest(&fixture.path(".git"));
    let nested_git_before_undo = tree_digest(&fixture.path("sub/.git"));

    let output = fixture
        .agentbox()
        .args(["undo", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run undo");
    assert_eq!(
        output.status.code(),
        Some(0),
        "undo must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    // (a) untracked and ignored files survive undo.
    assert_eq!(
        std::fs::read_to_string(fixture.path("untracked.txt")).expect("read restored untracked"),
        "untracked"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("ignored.txt")).expect("read restored ignored"),
        "ignored"
    );

    // (b) both `.git` subtrees are byte-identical before and after undo, and
    // unchanged from before the run.
    assert_tree_unchanged(&fixture.path(".git"), &git_before_undo, ".git across undo");
    assert_tree_unchanged(
        &fixture.path("sub/.git"),
        &nested_git_before_undo,
        "nested .git across undo",
    );
    assert_tree_unchanged(
        &fixture.path(".git"),
        &git_pre_run,
        ".git across run and undo",
    );
    assert_tree_unchanged(
        &fixture.path("sub/.git"),
        &nested_git_pre_run,
        "nested .git across run and undo",
    );

    // (c) `.env*` files are not deleted by undo.
    for name in [".env", ".envrc", ".env.local"] {
        let path = fixture.path(name);
        assert!(path.exists(), "{name} must survive undo");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read dotenv file"),
            format!("secret-{name}")
        );
    }

    // (d) the symlink is restored as a link with the same target.
    let restored_link =
        std::fs::read_link(fixture.path("link")).expect("restored link must be a symlink");
    assert_eq!(restored_link.to_string_lossy(), "note.txt");

    // (e) the empty directory survives undo.
    assert!(
        fixture.path("empty").is_dir(),
        "empty directory must survive undo"
    );

    // (f) mode 0755 is restored after the child changed it to 0644.
    let restored_mode = std::fs::symlink_metadata(fixture.path("exec.sh"))
        .expect("stat restored exec.sh")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(restored_mode, 0o755, "undo must restore mode 0755");
}

/// Build-output directories named `target` are outside snapshot tracking:
/// never copied into the snapshot at any depth, and undo neither restores
/// nor deletes anything under them (issue #48).
#[test]
fn target_directories_are_excluded_from_snapshots_and_undo_spares_them() {
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.path("target/sub")).expect("create target tree");
    std::fs::write(fixture.path("target/marker.txt"), "build-output").expect("write marker");
    std::fs::write(fixture.path("target/sub/nested.txt"), "nested").expect("write nested");
    std::fs::create_dir_all(fixture.path("sub/target")).expect("create nested target");
    std::fs::write(fixture.path("sub/target/deep.txt"), "deep").expect("write deep file");
    std::fs::write(fixture.path("keep.txt"), "original").expect("write keep file");

    let script = format!(
        "printf changed > {} && printf new > {} && rm -f {}",
        sh_quote(&fixture.path("keep.txt")),
        sh_quote(&fixture.path("target/new.txt")),
        sh_quote(&fixture.path("sub/target/deep.txt")),
    );
    let output = fixture.run(&[], &["sh", "-c", &script]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the run must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("keep.txt")).expect("read keep.txt"),
        "changed"
    );
    assert!(
        fixture.path("target/new.txt").exists(),
        "the child must be able to write under target/"
    );

    let runs = snapshot_run_dirs(&fixture.home);
    assert_eq!(runs.len(), 1, "exactly one finished snapshot is expected");
    let tree = runs[0].join("tree");
    assert!(
        !tree.join("target").exists(),
        "target/ must be absent from the snapshot"
    );
    assert!(
        !tree.join("sub/target").exists(),
        "nested target/ must be absent from the snapshot"
    );
    assert_eq!(read_snapshot_file(&runs[0], "tree/keep.txt"), "original");

    let output = fixture
        .agentbox()
        .args(["undo", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run undo");
    assert_eq!(
        output.status.code(),
        Some(0),
        "undo must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    assert_eq!(
        std::fs::read_to_string(fixture.path("keep.txt")).expect("read restored keep.txt"),
        "original",
        "undo restores tracked files"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("target/marker.txt"))
            .expect("read target marker after undo"),
        "build-output",
        "undo spares pre-existing target/ content"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("target/new.txt"))
            .expect("read target new.txt after undo"),
        "new",
        "undo must not prune files created under target/"
    );
    assert!(
        !fixture.path("sub/target/deep.txt").exists(),
        "undo does not restore deletions under target/"
    );
}
