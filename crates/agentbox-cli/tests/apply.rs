//! Issue #7: `apply` merges overlay work changes into the live project only
//! when the live file has not diverged. A conflict is reported and nothing is
//! written until the user resolves it by hand; no extra flag is then needed.

mod common;

use common::{apply, newest_overlay_dirs, stderr, stdout, Fixture};

#[test]
fn apply_conflicts_then_succeeds_after_manual_resolution() {
    let fixture = Fixture::new();
    let note = fixture.path("note.txt");
    std::fs::write(&note, "before").expect("write the initial file");

    let note_path = note.display().to_string();
    let extra_path = fixture.path("extra.txt").display().to_string();
    let script = format!("printf after > '{note_path}' && printf extra > '{extra_path}'");
    let run = fixture.run(&["--overlay"], &["sh", "-c", &script]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    // The user edits the live file while the overlay is pending.
    std::fs::write(&note, "live").expect("mutate the live note");

    let conflict = apply(&fixture);
    assert_eq!(
        conflict.status.code(),
        Some(2),
        "a live/work divergence must exit 2; stdout: {} stderr: {}",
        stdout(&conflict),
        stderr(&conflict)
    );
    let err = stderr(&conflict);
    assert!(
        err.contains("conflict"),
        "stderr must report a conflict: {err}"
    );
    assert!(
        err.contains("note.txt"),
        "stderr must name the conflicting path: {err}"
    );
    let combined = format!("{}{}", stdout(&conflict), err);
    assert!(
        combined.contains("overlay changes"),
        "the conflict report must label the overlay diff so both sides are visible: {combined}"
    );
    assert!(
        combined.contains("project changes"),
        "the conflict report must label the live-project diff so both sides are visible: {combined}"
    );
    assert_eq!(
        std::fs::read_to_string(&note).expect("read the live note"),
        "live",
        "apply must not overwrite a conflicting live file"
    );
    assert!(
        !fixture.path("extra.txt").exists(),
        "apply must write nothing at all on conflict"
    );

    // Manual resolution: make the live file match the work version, then
    // re-run plain apply. The overlay-only file is merged in as well.
    let (_, work) = newest_overlay_dirs(&fixture.home);
    let work_note = std::fs::read_to_string(work.join("note.txt")).expect("read work note");
    assert_eq!(
        work_note, "after",
        "the work copy must hold the child's edit"
    );
    std::fs::write(&note, &work_note).expect("resolve the conflict by hand");

    let merged = apply(&fixture);
    assert_eq!(
        merged.status.code(),
        Some(0),
        "apply after manual resolution must succeed; stdout: {} stderr: {}",
        stdout(&merged),
        stderr(&merged)
    );
    assert_eq!(
        std::fs::read_to_string(&note).expect("read the merged note"),
        "after",
        "the resolved note must remain at the work version"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("extra.txt")).expect("read the merged extra file"),
        "extra",
        "apply must merge the overlay-only file into the live project"
    );
}

#[test]
fn apply_without_an_overlay_exits_two() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path("note.txt"), "before").expect("write the initial file");

    let output = apply(&fixture);
    assert_eq!(
        output.status.code(),
        Some(2),
        "apply with no overlay must exit 2; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stderr(&output).to_lowercase().contains("no overlay"),
        "stderr must say there is no overlay: {}",
        stderr(&output)
    );
}

#[test]
fn apply_succeeds_with_a_preexisting_dotenvrc() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".envrc"), "export TEST_VAR=1").expect("seed .envrc");
    std::fs::write(fixture.path("note.txt"), "before").expect("seed note");
    let run = fixture.run(&["--overlay"], &["sh", "-c", "printf after > note.txt"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    let output = apply(&fixture);
    assert_eq!(
        output.status.code(),
        Some(0),
        "a pre-existing .envrc is not a concurrent change; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("note.txt")).expect("read the merged note"),
        "after",
        "apply must merge the overlay change"
    );
}
