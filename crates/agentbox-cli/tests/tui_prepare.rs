//! Committed PTY tests for TUI feedback while the sandbox is prepared.
//!
//! Preparation can block for a long time on a slow mount or overlay copy. These
//! tests assert the TUI paints a preparation screen before the child starts, so
//! a stuck prepare is visible instead of a blank terminal. The wording of each
//! stage is covered deterministically by the `preparing_screen_names_every_stage`
//! unit test; here only the order of the bytes matters, because the diff-based
//! renderer splits labels across cursor jumps.

mod common;

use common::pty::{wait_for_file, Session, PTY_DEADLINE};
use common::Fixture;

const ECHO_OK: &str = "sh -c \"echo PREPARE-OK\"";

/// Assert the preparation screen reached the terminal before the child's first
/// output. `"Preparing"` starts the block title at row 1, so it is written as
/// one run even though the space after it is skipped by the renderer.
///
/// Both markers are polled: the child's output arrives in a later frame than
/// the preparation screen, and the typescript is appended to, so offsets
/// captured early stay valid.
fn assert_screen_precedes_the_run(session: &mut Session, label: &str) {
    assert!(
        wait_for_file(&session.typescript, "Preparing"),
        "the TUI never showed the preparation screen ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    let screen_at = session
        .raw()
        .find("Preparing")
        .expect("the preparation screen was just read");
    let deadline = std::time::Instant::now() + PTY_DEADLINE;
    let run_at = loop {
        let raw = session.raw();
        // Skip `script`'s own header, which quotes the child's command line and
        // so contains the sentinel before anything has been drawn.
        let start = raw.find("\x1b[?1049h").unwrap_or(0);
        if let Some(at) = raw[start..].find("PREPARE-OK") {
            break start + at;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{label}: the run never started ({}); screen:\n{}",
            session.diagnostics(),
            session.screen()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(
        screen_at < run_at,
        "{label}: the child started before the preparation screen was drawn"
    );
}

#[test]
fn tui_shows_preparation_before_the_run_starts() {
    let fixture = Fixture::new();

    let mut session = Session::start(&fixture, "prepare", ECHO_OK);
    assert_screen_precedes_the_run(&mut session, "default policy");
    assert!(
        session.wait_exit(),
        "the TUI did not exit after the run finished ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    session.finish();
}

#[test]
fn tui_shows_preparation_before_an_overlay_run() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path("notes.txt"), "overlay me\n").expect("create a project file");

    let mut session = Session::start_with(&fixture, "overlay", "--overlay", ECHO_OK);
    assert_screen_precedes_the_run(&mut session, "overlay");
    assert!(
        session.wait_exit(),
        "the TUI did not exit after the overlay run ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    session.finish();
}
