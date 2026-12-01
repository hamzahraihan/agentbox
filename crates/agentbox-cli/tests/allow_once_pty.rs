//! Committed PTY test for the TUI allow-once approval flow.
//!
//! Assertions poll the *rendered* screen, not the raw typescript: `script`
//! appends to the typescript while the TUI is still writing a frame, so a raw
//! substring can be observed before the rest of that frame lands. The
//! typescript also starts with `script`'s own `[COMMAND=...]` header, which
//! contains the child's command line, so the child's output must be read from
//! the TUI's Output pane rather than from the raw bytes.

mod common;

use common::pty::Session;
use common::Fixture;

const SECRET_CHECK: &str = "sh -c \"test -f .env.secret && echo ALLOWED || echo DENIED\"";

#[test]
fn tui_approval_requires_confirmation_and_restarts_once() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env.secret"), "FAKE-SECRET-DO-NOT-USE")
        .expect("create fake secret");

    let mut session = Session::start(&fixture, "approve", SECRET_CHECK);
    assert!(
        session.wait_screen("Allow once?"),
        "the TUI never showed the approval modal ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    assert!(
        session.wait_screen("allow_dotenv=true for one Run"),
        "modal must name the Policy change ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    assert!(
        session.wait_screen("side effects from the denied Run may repeat"),
        "modal must warn about repeated side effects ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );

    session.press(b'y');
    assert!(
        session.wait_screen("policy opt-out: .env* files are visible"),
        "approval did not apply the one-Run opt-out: {}",
        session.screen()
    );
    assert!(
        session.wait_screen("restarted: allow_dotenv=true for one Run"),
        "approval did not start the replacement Run: {}",
        session.screen()
    );
    assert!(
        session.wait_output("ALLOWED"),
        "the replacement Run did not read the previously hidden file: {}",
        session.screen()
    );
    session.finish();
}

#[test]
fn tui_decline_does_not_restart_the_run() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env.secret"), "FAKE-SECRET-DO-NOT-USE")
        .expect("create fake secret");

    let mut session = Session::start(&fixture, "decline", SECRET_CHECK);
    assert!(
        session.wait_screen("Allow once?"),
        "the TUI never showed the approval modal ({}); screen:\n{}",
        session.diagnostics(),
        session.screen()
    );
    session.press(b'n');
    assert!(session.wait_exit(), "the TUI did not exit after declining");
    assert!(
        session.wait_screen("allow once declined"),
        "the TUI never recorded the decline: {}",
        session.screen()
    );
    assert!(
        !session.screen().contains("restarted:"),
        "decline restarted the Run: {}",
        session.screen()
    );
    session.finish();
}
