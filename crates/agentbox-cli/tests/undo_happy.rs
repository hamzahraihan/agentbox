//! S1 happy path: a Run snapshots the project before the child mutates it,
//! and `undo` restores the pre-Run file through the CLI seam only.

mod common;

use common::{read_snapshot_file, snapshot_root, snapshot_run_dirs, stderr, stdout, Fixture};

#[test]
fn run_snapshots_before_the_child_and_undo_restores_the_file() {
    let fixture = Fixture::new();
    let file = fixture.path("note.txt");
    std::fs::write(&file, "before").expect("write the initial file");

    let target = file.display().to_string();
    let script = format!("printf after > '{target}'");
    let output = fixture.run(&[], &["sh", "-c", &script]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the mutating run must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("read the mutated file"),
        "after",
        "the child must have changed the project file"
    );

    let root = snapshot_root(&fixture.home);
    assert!(
        root.exists(),
        "a snapshot store must exist under the fake HOME"
    );
    assert!(
        !root.starts_with(&fixture.project),
        "the snapshot store must be outside the project"
    );
    assert!(
        !fixture.path(".local").exists(),
        "no snapshot store may be created inside the project"
    );

    let runs = snapshot_run_dirs(&fixture.home);
    assert_eq!(
        runs.len(),
        1,
        "exactly one finished snapshot is expected; found {}",
        runs.len()
    );
    assert_eq!(
        read_snapshot_file(&runs[0], "tree/note.txt"),
        "before",
        "the snapshot must hold the pre-Run content"
    );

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
        std::fs::read_to_string(&file).expect("read the restored file"),
        "before",
        "undo must restore the pre-Run content"
    );
    assert!(
        !stderr(&output).to_lowercase().contains("commit"),
        "no commit warning is expected when no git commit occurred: {}",
        stderr(&output)
    );
}
