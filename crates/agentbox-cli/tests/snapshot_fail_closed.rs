//! Fail-closed snapshot guards, driven through the headless CLI seam.
//!
//! Each test observes only what a user can: exit codes, stderr and filesystem
//! state. No test reaches into the CLI's private modules.

mod common;

use std::path::{Path, PathBuf};
use std::process::Output;

use common::{
    git_init, sh_quote, snapshot_root, snapshot_run_dirs, stderr, stdout, Fixture, SETUP_ERROR,
};

/// Run `agentbox run` with a caller-supplied HOME.
fn run_with_home(fixture: &Fixture, home: &Path, child: &[&str]) -> Output {
    let mut command = fixture.agentbox_with_home(home);
    command.arg("run").arg("--project").arg(&fixture.project);
    command.arg("--");
    command.args(child);
    command.output().expect("the agentbox binary must run")
}

/// Run `agentbox undo` for the fixture project.
fn undo(fixture: &Fixture) -> Output {
    fixture
        .agentbox()
        .args(["undo", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run undo")
}

/// Capture one snapshot with a successful run and return its run directory.
fn create_snapshot(fixture: &Fixture) -> PathBuf {
    let output = fixture.run(&[], &["true"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the snapshot-creating run must succeed: {}",
        stderr(&output)
    );
    let runs = snapshot_run_dirs(&fixture.home);
    assert_eq!(runs.len(), 1, "exactly one snapshot is expected");
    runs[0].clone()
}

#[test]
fn a_symlinked_snapshot_root_resolving_inside_the_project_is_refused() {
    let fixture = Fixture::new();

    // HOME itself is a symlink to a directory outside the project, so the
    // project-root guard passes. The snapshot root under it is a symlink into
    // the project: lexically outside, but resolving inside after canonicalization.
    let real_home = fixture.temp.path().join("real-home");
    let store_parent = real_home.join(".local/share/agentbox");
    std::fs::create_dir_all(&store_parent).expect("create the snapshot store parent");
    let inside = fixture.project.join(".snapshots-inside");
    std::fs::create_dir_all(&inside).expect("create the in-project snapshot target");
    std::os::unix::fs::symlink(&inside, store_parent.join("snapshots"))
        .expect("point the snapshot root into the project");
    let home_link = fixture.temp.path().join("home-link");
    std::os::unix::fs::symlink(&real_home, &home_link).expect("create the HOME symlink");

    let marker = fixture.path("child-ran");
    let script = format!("touch {}", sh_quote(&marker));
    let output = run_with_home(&fixture, &home_link, &["sh", "-c", &script]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a snapshot root resolving inside the project must be refused; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let text = stderr(&output).to_lowercase();
    assert!(
        text.contains("snapshot directory") && text.contains("inside the project"),
        "the refusal must name the snapshot path and the project: {}",
        stderr(&output)
    );
    assert!(
        !marker.exists(),
        "no child may start when the snapshot root resolves inside the project"
    );
}

#[test]
fn a_dotdot_home_resolving_inside_the_project_is_refused() {
    let fixture = Fixture::new();
    let sibling = fixture.temp.path().join("sibling");
    std::fs::create_dir_all(&sibling).expect("create the sibling directory");
    let home = sibling.join("..").join("project");

    let marker = fixture.path("child-ran");
    let script = format!("touch {}", sh_quote(&marker));
    let output = run_with_home(&fixture, &home, &["sh", "-c", &script]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a HOME containing .. that resolves inside the project must be refused: {}",
        stderr(&output)
    );
    assert!(
        !marker.exists(),
        "no child may start when the snapshot root resolves inside the project"
    );
}

#[test]
fn undo_refuses_malformed_snapshot_metadata() {
    let fixture = Fixture::new();
    let file = fixture.path("note.txt");
    std::fs::write(&file, "before").expect("write the initial file");
    let run_dir = create_snapshot(&fixture);
    std::fs::write(&file, "after").expect("mutate the file after the snapshot");

    std::fs::write(run_dir.join("metadata.toml"), "not = [ valid toml")
        .expect("write malformed metadata");

    let output = undo(&fixture);
    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "invalid metadata must be refused with 125: {}",
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("read the file"),
        "after",
        "undo must not change project files when metadata is invalid"
    );
}

#[test]
fn undo_refuses_a_snapshot_pointing_outside_the_retention_root() {
    let fixture = Fixture::new();
    let file = fixture.path("note.txt");
    std::fs::write(&file, "before").expect("write the initial file");
    let run_dir = create_snapshot(&fixture);
    std::fs::write(&file, "after").expect("mutate the file after the snapshot");

    let meta_path = run_dir.join("metadata.toml");
    let original = std::fs::read_to_string(&meta_path).expect("read the metadata");
    let outside = fixture.outside();
    let rewritten = original
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("final_dir") {
                format!("final_dir = \"{}\"", outside.display())
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&meta_path, format!("{rewritten}\n")).expect("rewrite the metadata");

    let output = undo(&fixture);
    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a final_dir outside the retention root must be refused with 125: {}",
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("read the file"),
        "after",
        "undo must not change project files when metadata is invalid"
    );
}

#[test]
fn undo_warns_when_the_commit_check_is_unavailable() {
    let fixture = Fixture::new();
    let file = fixture.path("note.txt");
    std::fs::write(&file, "before").expect("write the initial file");
    git_init(&fixture.project);

    let run_dir = create_snapshot(&fixture);
    let meta = std::fs::read_to_string(run_dir.join("metadata.toml")).expect("read the metadata");
    assert!(
        meta.contains("head = "),
        "the snapshot must record a git HEAD: {meta}"
    );

    // Make the current HEAD unreadable in this throwaway repo only. The ceiling
    // stops git from finding an unrelated repository above the fixture.
    std::fs::remove_file(fixture.path(".git/HEAD")).expect("remove the local HEAD file");
    let mut command = fixture.agentbox();
    command.env("GIT_CEILING_DIRECTORIES", fixture.temp.path());
    command.args(["undo", "--project"]).arg(&fixture.project);
    let output = command.output().expect("run undo");

    assert_eq!(
        output.status.code(),
        Some(0),
        "undo must still restore files: {}",
        stderr(&output)
    );
    let text = stderr(&output).to_lowercase();
    assert!(
        text.contains("commit check") && text.contains("unavailable"),
        "undo must say the commit check was unavailable: {}",
        stderr(&output)
    );
}

#[test]
fn a_snapshot_capture_failure_exits_125_and_starts_no_child() {
    let fixture = Fixture::new();
    let snapshots = snapshot_root(&fixture.home);
    let parent = snapshots.parent().expect("the snapshot root has a parent");
    std::fs::create_dir_all(parent).expect("create the snapshot parent directories");
    std::fs::write(&snapshots, "not a directory").expect("make the snapshot root a regular file");

    let marker = fixture.path("child-ran");
    let script = format!("touch {}", sh_quote(&marker));
    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a failed snapshot capture must exit 125: stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    let text = stderr(&output).to_lowercase();
    assert!(
        text.contains("snapshot"),
        "stderr must mention the snapshot failure: {}",
        stderr(&output)
    );
    assert!(
        !marker.exists(),
        "no child may start when snapshot capture fails"
    );
}

#[test]
fn a_relative_home_is_refused_before_the_child_starts() {
    let fixture = Fixture::new();
    let marker = fixture.path("child-ran");
    let script = format!("touch {}", sh_quote(&marker));
    let output = run_with_home(&fixture, Path::new("relative-home"), &["sh", "-c", &script]);

    assert_eq!(
        output.status.code(),
        Some(SETUP_ERROR),
        "a relative HOME must exit 125: stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("absolute"),
        "stderr must name the relative HOME problem: {}",
        stderr(&output)
    );
    assert!(!marker.exists(), "no child may start when HOME is relative");
}
