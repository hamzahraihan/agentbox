//! The violation log records only observable limit hits.

mod common;

use common::{logged_backend, stderr, stdout, Fixture, LIMIT_EXIT};

#[test]
fn log_tail_shows_a_limit_hit_record() {
    let fixture = Fixture::new();
    let run = fixture.run(&["--cpu-limit", "1"], &["sh", "-c", "while :; do :; done"]);
    assert_eq!(run.status.code(), Some(LIMIT_EXIT), "{}", stderr(&run));

    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .arg("--violations")
        .arg("--tail")
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("CPU limit"), "{text}");
    assert!(
        text.contains(&fixture.project.to_string_lossy().into_owned()),
        "{text}"
    );
}

#[test]
fn a_clean_run_adds_no_violation_record() {
    let fixture = Fixture::new();
    let run = fixture.run(&[], &["true"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .arg("--violations")
        .arg("--tail")
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
}

#[test]
fn a_project_with_no_snapshots_logs_nothing() {
    let fixture = Fixture::new();
    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
}

#[test]
fn log_reports_the_backend_selected_for_the_snapshot() {
    let fixture = Fixture::new();
    let run = fixture.run(&[], &["true"]);
    assert_eq!(run.status.code(), Some(0), "{}", stderr(&run));

    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(logged_backend(&fixture), "strict");
}

#[test]
fn tui_is_a_cli_subcommand() {
    let fixture = Fixture::new();
    let output = fixture
        .agentbox()
        .arg("tui")
        .arg("--help")
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("--project"), "{text}");
    assert!(text.contains("--cpu-limit"), "{text}");
}
