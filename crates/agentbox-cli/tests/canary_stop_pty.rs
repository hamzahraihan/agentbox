//! Committed PTY tests for canary stop semantics in the live TUI
//! (ADR 0027, issue #41).
//!
//! The headless stop path is covered in `tests/canary.rs`; these tests pin
//! the TUI live loop's stop signal. With `--canary-stop` the first canary
//! read ends the Run: the TUI exits 123 and the child's post-read commands
//! never run. Without the flag the same read is alert-only and the Run
//! continues — the contrast pair proves the difference is the stop wiring,
//! not the harness. Assertions poll the rendered screen and the real
//! project directory, following `tests/allow_once_pty.rs`.

mod common;

use common::pty::Session;
use common::{sh_quote, Fixture};

const READ_LINE: &str = "canary read: prod-db-password.txt";

#[test]
fn tui_canary_stop_terminates_the_run() {
    let fixture = Fixture::new();
    let survived = fixture.path("survived.txt");
    // The sleep separates the read from the marker: if the stop signal is
    // lost, the child wakes, writes the marker, and exits 0 instead.
    let child = format!(
        "sh -c \"cat prod-db-password.txt > /dev/null; sleep 8; echo survived > {}\"",
        sh_quote(&survived)
    );

    let mut session = Session::start_with(&fixture, "canary-stop", "--canary-stop", &child);
    assert!(
        session.wait_screen(READ_LINE),
        "the TUI never showed the canary read ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    assert!(
        session.wait_exit(),
        "the TUI did not exit after the stopped Run"
    );
    assert_eq!(
        session.exit_code(),
        Some(123),
        "a canary-stopped TUI Run exits 123; screen:\n{}",
        session.screen()
    );
    assert!(
        !survived.exists(),
        "post-read commands must never run after a canary stop"
    );
    session.finish();
}

#[test]
fn tui_canary_read_without_stop_is_alert_only() {
    let fixture = Fixture::new();
    let survived = fixture.path("survived.txt");
    let child = format!(
        "sh -c \"cat prod-db-password.txt > /dev/null; echo survived > {}\"",
        sh_quote(&survived)
    );

    let mut session = Session::start(&fixture, "canary-alert", &child);
    assert!(
        session.wait_screen(READ_LINE),
        "the TUI never showed the canary read ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    assert!(
        session.wait_exit(),
        "the TUI did not exit after the alert-only Run"
    );
    assert_eq!(
        session.exit_code(),
        Some(0),
        "an alert-only TUI Run exits with the child's code; screen:\n{}",
        session.screen()
    );
    assert!(
        survived.exists(),
        "alert-only: the Run must continue past the canary read"
    );
    session.finish();
}
