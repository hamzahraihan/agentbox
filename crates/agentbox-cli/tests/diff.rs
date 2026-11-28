//! Issue #7: `diff` reports overlay changes with classification markers, and
//! `apply` refuses to merge a protected-path change. Protected paths are
//! read-only inside the sandbox, so the test writes `.envrc` into the overlay
//! work copy from the host side.

mod common;

use std::process::Output;

use common::{apply, git_init, newest_overlay_dirs, stderr, stdout, Fixture, SETUP_ERROR};

fn diff(fixture: &Fixture) -> Output {
    fixture
        .agentbox()
        .args(["diff", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run diff")
}

#[test]
fn diff_lists_changes_and_marks_protected_paths_which_apply_refuses() {
    let fixture = Fixture::new();
    let note = fixture.path("note.txt");
    std::fs::write(&note, "before").expect("write the initial file");

    let note_path = note.display().to_string();
    let script = format!("printf after > '{note_path}'");
    let run = fixture.run(&["--overlay"], &["sh", "-c", &script]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    // Host-side mutation is the right seam: the sandbox would deny a write to
    // a protected path, but diff/apply must still classify such a change.
    let (_, work) = newest_overlay_dirs(&fixture.home);
    std::fs::write(work.join(".envrc"), "export SECRET=1")
        .expect("write a protected file into the overlay work copy");

    let out = diff(&fixture);
    assert_eq!(
        out.status.code(),
        Some(0),
        "diff must succeed; stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let mut sorted = lines.clone();
    sorted.sort_unstable();
    assert_eq!(lines, sorted, "diff lines must be sorted: {text:?}");
    assert!(
        lines.iter().any(|line| line.trim_end() == "M note.txt"),
        "diff must list the changed note.txt as `M note.txt`: {text:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains(".envrc") && line.contains("[protected]")),
        "diff must mark .envrc as protected: {text:?}"
    );

    let refused = apply(&fixture);
    assert_eq!(
        refused.status.code(),
        Some(SETUP_ERROR),
        "apply must refuse a protected change with 125; stdout: {} stderr: {}",
        stdout(&refused),
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains(".envrc"),
        "the refusal must name the protected path: {}",
        stderr(&refused)
    );
}

#[test]
fn diff_flags_protected_git_hooks_and_apply_refuses() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path("note.txt"), "before").expect("write the initial file");
    git_init(&fixture.project);

    let run = fixture.run(&["--overlay"], &["sh", "-c", "exit 0"]);
    assert_eq!(
        run.status.code(),
        Some(0),
        "the overlay run must succeed; stdout: {} stderr: {}",
        stdout(&run),
        stderr(&run)
    );

    // Host-side mutation is the right seam: the sandbox keeps `.git/hooks`
    // read-only, but diff/apply must still classify a hook change.
    let (_, work) = newest_overlay_dirs(&fixture.home);
    std::fs::write(work.join(".git/hooks/pre-commit"), "#!/bin/sh\nexit 0\n")
        .expect("write a git hook into the overlay work copy");

    let out = diff(&fixture);
    assert_eq!(
        out.status.code(),
        Some(0),
        "diff must succeed; stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(
        text.lines()
            .any(|line| line.contains(".git/hooks/pre-commit") && line.contains("[protected]")),
        "diff must list .git/hooks/pre-commit as protected: {text:?}"
    );

    let refused = apply(&fixture);
    assert_eq!(
        refused.status.code(),
        Some(SETUP_ERROR),
        "apply must refuse a protected hook change with 125; stdout: {} stderr: {}",
        stdout(&refused),
        stderr(&refused)
    );
    assert!(
        stderr(&refused).contains(".git/hooks/pre-commit"),
        "the refusal must name the protected hook: {}",
        stderr(&refused)
    );
}
