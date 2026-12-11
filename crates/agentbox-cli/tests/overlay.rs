//! Issue #7: `run --overlay` runs the child against a plain copy of the
//! project. The live project stays untouched while the overlay work copy
//! receives the child's edits, and the pristine base copy is retained.

mod common;

use common::{git_init, newest_overlay_dirs, stderr, stdout, Fixture};

#[test]
fn overlay_run_leaves_live_project_unchanged_and_records_child_edits_in_work_copy() {
    let fixture = Fixture::new();
    let note = fixture.path("note.txt");
    std::fs::write(&note, "before").expect("write the initial file");

    let note_path = note.display().to_string();
    let extra_path = fixture.path("extra.txt").display().to_string();
    let script = format!("printf after > '{note_path}' && printf extra > '{extra_path}'");

    let output = fixture.run(&["--overlay"], &["sh", "-c", &script]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the overlay run must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("overlay:"),
        "stderr must report the overlay; stderr: {}",
        stderr(&output)
    );

    // The child edited the copy, not the live project.
    assert_eq!(
        std::fs::read_to_string(&note).expect("read the live note"),
        "before",
        "the live note.txt must stay at its pre-run content"
    );
    assert!(
        !fixture.path("extra.txt").exists(),
        "the child must not create extra.txt in the live project"
    );

    // The overlay holds a pristine base and a work copy with the child's edits.
    let (base, work) = newest_overlay_dirs(&fixture.home);
    assert_eq!(
        std::fs::read_to_string(base.join("note.txt")).expect("read base note"),
        "before",
        "the overlay base must be a pristine copy of the project"
    );
    assert_eq!(
        std::fs::read_to_string(work.join("note.txt")).expect("read work note"),
        "after",
        "the overlay work copy must hold the child's edit"
    );
    assert_eq!(
        std::fs::read_to_string(work.join("extra.txt")).expect("read work extra"),
        "extra",
        "the overlay work copy must hold the child's new file"
    );
}

#[test]
fn overlay_run_keeps_protected_paths_read_only() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path("seed.txt"), "seed").expect("seed the project");
    git_init(&fixture.project);
    let hook = fixture.path(".git/hooks/pre-commit");
    let original = "#!/bin/sh\nexit 0\n";
    std::fs::write(&hook, original).expect("seed the protected hook");

    let script = "if printf tampered > .git/hooks/pre-commit 2>/dev/null; then echo WRITTEN; else echo DENIED; fi";
    let run = fixture.run(&["--overlay"], &["sh", "-c", script]);
    assert_eq!(
        run.status.code(),
        Some(0),
        "the overlay run must succeed; stdout: {} stderr: {}",
        stdout(&run),
        stderr(&run)
    );
    assert!(
        stdout(&run).contains("DENIED"),
        "the child must be denied a write to the protected hook: {}",
        stdout(&run)
    );
    let (_, work) = newest_overlay_dirs(&fixture.home);
    assert_eq!(
        std::fs::read_to_string(work.join(".git/hooks/pre-commit")).expect("read the work hook"),
        original,
        "the protected hook in the work copy must be unchanged"
    );
}

/// Issue #7 code review: an overlay copy must never capture `.env*` files, and
/// neither `diff` nor `apply` may surface their names or values. This guards
/// behaviour that already exists: it is a missing negative test, not new code.
#[test]
fn overlay_run_never_captures_dotenv() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env"), "FAKE_SECRET=do-not-capture").expect("seed .env");
    std::fs::write(
        fixture.path(".env.local"),
        "FAKE_SECRET=also-do-not-capture",
    )
    .expect("seed .env.local");

    let run = fixture.run(&["--overlay"], &["sh", "-c", "exit 0"]);
    assert_eq!(
        run.status.code(),
        Some(0),
        "the overlay run must succeed; stdout: {} stderr: {}",
        stdout(&run),
        stderr(&run)
    );

    let (base, work) = newest_overlay_dirs(&fixture.home);
    for tree in [&base, &work] {
        for name in [".env", ".env.local"] {
            assert!(
                !tree.join(name).exists(),
                "{name} must not be captured in the overlay tree {}",
                tree.display()
            );
        }
    }

    let diff = fixture
        .agentbox()
        .args(["diff", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run diff");
    assert_eq!(
        diff.status.code(),
        Some(0),
        "diff must succeed; stdout: {} stderr: {}",
        stdout(&diff),
        stderr(&diff)
    );

    let apply = fixture
        .agentbox()
        .args(["apply", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run apply");
    assert_eq!(
        apply.status.code(),
        Some(0),
        "apply must succeed; stdout: {} stderr: {}",
        stdout(&apply),
        stderr(&apply)
    );

    for (command, output) in [("diff", &diff), ("apply", &apply)] {
        let text = format!("{}{}", stdout(output), stderr(output));
        for needle in [
            ".env",
            ".env.local",
            "do-not-capture",
            "also-do-not-capture",
        ] {
            assert!(
                !text.contains(needle),
                "{command} output must not mention {needle}: {text}"
            );
        }
    }
}

/// Directories named `target` are build output: the overlay copies skip
/// them, diff never lists them, and apply never copies child-created
/// `target/` content back onto the live project (issue #48).
#[test]
fn overlay_excludes_target_from_copies_diff_and_apply() {
    let fixture = Fixture::new();
    let note = fixture.path("note.txt");
    std::fs::write(&note, "before").expect("write the initial file");
    std::fs::create_dir_all(fixture.path("target")).expect("create target dir");
    std::fs::write(fixture.path("target/marker.txt"), "build-output").expect("write marker");

    let note_path = note.display().to_string();
    let script =
        format!("printf after > '{note_path}' && mkdir -p target && printf new > target/new.txt");
    let output = fixture.run(&["--overlay"], &["sh", "-c", &script]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the overlay run must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    assert_eq!(
        std::fs::read_to_string(&note).expect("read live note"),
        "before",
        "the live note.txt must stay untouched until apply"
    );
    assert!(
        !fixture.path("target/new.txt").exists(),
        "child writes under target/ must stay in the work copy"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("target/marker.txt"))
            .expect("read live target marker"),
        "build-output"
    );

    let (base, work) = newest_overlay_dirs(&fixture.home);
    assert!(
        !base.join("target").exists(),
        "the overlay base must not copy target/"
    );
    assert!(
        !work.join("target/marker.txt").exists(),
        "the overlay work copy must not carry pre-existing target/ content"
    );
    assert_eq!(
        std::fs::read_to_string(work.join("target/new.txt"))
            .expect("read work-copy target new.txt"),
        "new",
        "the child still creates target/ inside the work copy"
    );

    let diff = fixture
        .agentbox()
        .args(["diff", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run diff");
    assert_eq!(
        diff.status.code(),
        Some(0),
        "diff must succeed; stdout: {} stderr: {}",
        stdout(&diff),
        stderr(&diff)
    );
    let text = stdout(&diff);
    assert!(
        text.lines().any(|line| line.trim_end() == "M note.txt"),
        "diff must list the changed note.txt: {text:?}"
    );
    assert!(
        !text.contains("target"),
        "diff must not mention target/: {text:?}"
    );

    let apply = fixture
        .agentbox()
        .args(["apply", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("run apply");
    assert_eq!(
        apply.status.code(),
        Some(0),
        "apply must succeed; stdout: {} stderr: {}",
        stdout(&apply),
        stderr(&apply)
    );
    assert_eq!(
        std::fs::read_to_string(&note).expect("read applied note"),
        "after",
        "apply merges tracked changes onto the live project"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("target/marker.txt"))
            .expect("read target marker after apply"),
        "build-output",
        "apply spares pre-existing target/ content"
    );
    assert!(
        !fixture.path("target/new.txt").exists(),
        "apply must not copy work-copy target/ output onto the live project"
    );
}
