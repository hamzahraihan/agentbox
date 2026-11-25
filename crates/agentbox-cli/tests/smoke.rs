mod common;

use std::process::Command;

use common::{stderr, Fixture};

#[test]
fn run_streams_child_stdout_and_passes_through_exit_code() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentbox"))
        .args([
            "run",
            "--project",
            ".",
            "--",
            "sh",
            "-c",
            "echo hello; exit 3",
        ])
        .output()
        .expect("agentbox binary must run");

    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stdout).contains("hello"));
}

#[test]
fn broad_project_roots_are_refused() {
    let fixture = Fixture::new();
    let mut projects: Vec<&std::path::Path> = vec![
        std::path::Path::new("/"),
        fixture.home.as_path(),
        fixture.temp.path(),
    ];
    if std::path::Path::new("/home").is_dir() {
        projects.push(std::path::Path::new("/home"));
    }
    for project in projects {
        let output = fixture
            .agentbox()
            .args(["run", "--project"])
            .arg(project)
            .args(["--", "true"])
            .output()
            .expect("agentbox binary must run");

        assert_eq!(
            output.status.code(),
            Some(125),
            "stderr: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("project root refused"),
            "the refusal must name the problem: {}",
            stderr(&output)
        );
    }
}

#[test]
fn run_fails_closed_when_bubblewrap_is_unavailable() {
    let fixture = Fixture::new();
    let empty_path = tempfile::tempdir().expect("create an empty PATH directory");
    let output = fixture
        .agentbox()
        .env("PATH", empty_path.path())
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "true"])
        .output()
        .expect("agentbox binary must run");

    assert_eq!(
        output.status.code(),
        Some(125),
        "stderr: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("backend unavailable"),
        "the failure must name the missing backend: {}",
        stderr(&output)
    );
}
