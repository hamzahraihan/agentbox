//! S5: undo warns when commits happened during the Run, without touching .git.

mod common;

use std::path::Path;

use common::{
    assert_tree_unchanged, git_head, git_init, sh_quote, stderr, stdout, tree_digest, Fixture,
    SETUP_ERROR,
};

#[test]
fn undo_warns_about_commits_and_leaves_git_untouched() {
    let fixture = Fixture::new();
    let file = fixture.path("note.txt");
    std::fs::write(&file, "before").expect("write the initial file");

    let head_before = git_init(&fixture.project);

    let project = sh_quote(&fixture.project);
    let script = format!(
        "cd {project} && printf after > note.txt && \
         git -c user.email=test@example.com -c user.name=test add note.txt && \
         git -c user.email=test@example.com -c user.name=test commit -qm in-sandbox"
    );
    let output = fixture.run(&[], &["sh", "-c", &script]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the committing run must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );

    let head_after = git_head(&fixture.project);
    assert_ne!(
        head_after, head_before,
        "the child must have committed during the Run"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("read the mutated file"),
        "after",
        "the child must have changed the tracked file"
    );

    let git_dir = fixture.path(".git");
    let git_digest = tree_digest(&git_dir);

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

    assert_tree_unchanged(&git_dir, &git_digest, "undo must not touch .git");
    assert_eq!(
        git_head(&fixture.project),
        head_after,
        "undo must not move HEAD"
    );
    assert_eq!(
        std::fs::read_to_string(&file).expect("read the restored file"),
        "before",
        "undo must restore the pre-Run file content"
    );

    let warning = stderr(&output).to_lowercase();
    assert!(
        warning.contains("commit"),
        "undo must warn that commits occurred: {}",
        stderr(&output)
    );
    assert!(
        warning.contains("history") && warning.contains("rewrit"),
        "undo must say history was not rewritten: {}",
        stderr(&output)
    );
}

#[test]
fn undo_refuses_a_broad_project_root() {
    let fixture = Fixture::new();
    for root in [Path::new("/"), fixture.home.as_path()] {
        let output = fixture
            .agentbox()
            .args(["undo", "--project"])
            .arg(root)
            .output()
            .expect("run undo");
        assert_eq!(
            output.status.code(),
            Some(SETUP_ERROR),
            "undo must refuse {}: stdout: {} stderr: {}",
            root.display(),
            stdout(&output),
            stderr(&output)
        );
    }
}
