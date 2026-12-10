//! Live TUI view of a Run, driven by the same Event channel as `run`.

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{poll, read, Event as TermEvent, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use ratatui::Terminal;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use agentbox_core::policy::validate_project_root;
use agentbox_core::runner::RunOutcome;
use agentbox_core::RunControl;
use agentbox_core::{CoreError, Event, EventEnvelope};

use crate::display::strip_escapes;
use crate::journal::{self, JournalReader};
use crate::run_state;
use crate::setup::{self, RunFlags};
use crate::violations;

#[derive(Default)]
struct App {
    runs: Vec<String>,
    violations: Vec<String>,
    live: Vec<String>,
    output: String,
    pending: Option<Pending>,
}

struct Pending {
    path: String,
    kind: String,
    policy_change: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Approve,
    Decline,
    Quit,
    None,
}

fn confirmation_text(pending: &Pending) -> String {
    format!(
        "Denied: {} ({})\nApprove policy change: {}=true for one Run\nWarning: side effects from the denied Run may repeat.\nPress y to approve, any other key to decline.",
        pending.path, pending.kind, pending.policy_change
    )
}

fn decision_for(key: KeyCode, has_pending: bool) -> Decision {
    if has_pending {
        if key == KeyCode::Char('y') {
            Decision::Approve
        } else {
            Decision::Decline
        }
    } else if matches!(key, KeyCode::Char('q') | KeyCode::Esc) {
        Decision::Quit
    } else {
        Decision::None
    }
}

fn kill_current_run() -> Result<(), String> {
    crate::process_tree::signal_descendants(std::process::id(), libc::SIGKILL);
    Ok(())
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = io::stdout().flush();
    }
}

/// A startup step reported by the preparation worker.
enum Prep {
    Stage(&'static str),
    Notices(Vec<String>),
    Ready(Box<setup::PreparedRun>),
    Failed(String),
}

/// Upper bound on sandbox preparation. A hung FUSE mount would otherwise sit
/// behind a blank alternate screen forever; the filtered-view watchdog unmounts
/// when this process exits, so giving up leaves no mount behind.
const PREPARE_TIMEOUT: Duration = Duration::from_secs(300);

/// Restore the terminal before reporting a startup failure, so the message is
/// readable instead of vanishing with the alternate screen.
fn abort(guard: TerminalGuard, message: &str) -> i32 {
    drop(guard);
    crate::fail(message)
}

/// The body of the preparation screen: what is starting now, and how long the
/// TUI will wait before giving up.
fn preparing_text(stage: &str, notices: &[String], elapsed: Duration) -> String {
    let mut text = String::new();
    for notice in notices {
        text.push_str(notice);
        text.push('\n');
    }
    if !notices.is_empty() {
        text.push('\n');
    }
    text.push_str(stage);
    text.push_str(&format!(
        "\nelapsed: {}s (gives up after {}s)",
        elapsed.as_secs(),
        PREPARE_TIMEOUT.as_secs()
    ));
    text
}

fn draw_preparing(frame: &mut ratatui::Frame, stage: &str, notices: &[String], elapsed: Duration) {
    frame.render_widget(
        Paragraph::new(preparing_text(stage, notices, elapsed))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Preparing sandbox"),
            )
            .wrap(ratatui::widgets::Wrap { trim: true }),
        frame.area(),
    );
}

fn draw(frame: &mut ratatui::Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(frame.area());
    let upper = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[0]);
    let lower = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    let run_items = app.runs.iter().map(|line| ListItem::new(line.as_str()));
    frame.render_widget(
        List::new(run_items).block(Block::default().borders(Borders::ALL).title("Runs")),
        upper[0],
    );
    let violation_items = app
        .violations
        .iter()
        .map(|line| ListItem::new(line.as_str()));
    frame.render_widget(
        List::new(violation_items)
            .block(Block::default().borders(Borders::ALL).title("Violations")),
        upper[1],
    );
    let live_items = app.live.iter().map(|line| ListItem::new(line.as_str()));
    frame.render_widget(
        List::new(live_items).block(Block::default().borders(Borders::ALL).title("Limit hits")),
        lower[0],
    );
    frame.render_widget(
        Paragraph::new(app.output.clone())
            .block(Block::default().borders(Borders::ALL).title("Output")),
        lower[1],
    );

    if let Some(pending) = &app.pending {
        let area = frame.area();
        frame.render_widget(
            ratatui::widgets::Clear,
            ratatui::layout::Rect {
                x: area.x + 2,
                y: area.y + 2,
                width: area.width.saturating_sub(4),
                height: area.height.saturating_sub(4),
            },
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Allow once?")
            .border_style(ratatui::style::Style::default().fg(ratatui::style::Color::Yellow));
        frame.render_widget(
            Paragraph::new(confirmation_text(pending))
                .block(block)
                .wrap(ratatui::widgets::Wrap { trim: true }),
            ratatui::layout::Rect {
                x: area.x + 2,
                y: area.y + 2,
                width: area.width.saturating_sub(4),
                height: area.height.saturating_sub(4),
            },
        );
    }
}

/// Start a Run and render its Event stream. `q` or `Esc` quits the view early.
pub async fn run(flags: RunFlags, command: Vec<String>) -> i32 {
    if !io::stdout().is_terminal() {
        return crate::fail("tui requires a terminal on stdout");
    }

    let restart_flags = flags.clone();
    let restart_command = command.clone();
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();

    if let Err(err) = enable_raw_mode() {
        return crate::fail(&format!("cannot enable raw mode: {err}"));
    }
    let guard = TerminalGuard;
    if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
        return abort(guard, &format!("cannot enter alternate screen: {err}"));
    }
    let mut terminal = match Terminal::new(CrosstermBackend::new(io::stdout())) {
        Ok(terminal) => terminal,
        Err(err) => return abort(guard, &format!("cannot create terminal: {err}")),
    };

    // Resolving and preparing happen on a worker thread so this one can keep
    // drawing: a slow mount or overlay copy must never leave a blank screen.
    let (prep_tx, mut prep_rx) = mpsc::unbounded_channel::<Prep>();
    {
        let prep_flags = flags.clone();
        let prep_command = command.clone();
        let mount_tx = tx.clone();
        let reporter = prep_tx.clone();
        tokio::task::spawn_blocking(move || {
            let outcome = (|| -> Result<setup::PreparedRun, String> {
                let resolved = setup::resolve_run(&prep_flags, setup::host_plan_probe)?;
                let _ = reporter.send(Prep::Notices(resolved.notices.clone()));
                let mut report = |stage: setup::PrepareStage| {
                    let _ = reporter.send(Prep::Stage(stage.label()));
                };
                setup::prepare(resolved, prep_command, Some(mount_tx), Some(&mut report))
            })();
            let _ = match outcome {
                Ok(prepared) => prep_tx.send(Prep::Ready(Box::new(prepared))),
                Err(err) => prep_tx.send(Prep::Failed(err)),
            };
        });
    }

    let start = std::time::Instant::now();
    let mut stage = "resolving the policy";
    let mut notices: Vec<String> = Vec::new();
    let mut prepared = loop {
        if let Err(err) =
            terminal.draw(|frame| draw_preparing(frame, stage, &notices, start.elapsed()))
        {
            return abort(guard, &format!("cannot draw TUI: {err}"));
        }
        if start.elapsed() >= PREPARE_TIMEOUT {
            return abort(
                guard,
                &format!(
                    "sandbox preparation timed out after {}s while {stage}",
                    PREPARE_TIMEOUT.as_secs()
                ),
            );
        }
        tokio::select! {
            message = prep_rx.recv() => match message {
                Some(Prep::Stage(label)) => stage = label,
                Some(Prep::Notices(more)) => notices = more,
                Some(Prep::Ready(prepared)) => break *prepared,
                Some(Prep::Failed(err)) => return abort(guard, &err),
                None => return abort(guard, "sandbox preparation ended without a Run"),
            },
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    };
    let project = prepared.policy.project.clone();

    let mut app = App::default();
    app.runs.extend(notices);
    app.runs.extend(std::mem::take(&mut prepared.notices));
    for record in violations::read_tail(Some(20)).unwrap_or_default() {
        let kind = record
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        app.violations.push(kind);
    }

    type RunTask = JoinHandle<Result<RunOutcome, CoreError>>;
    let control = RunControl::new();
    let mut run_control = control.clone();
    let mut canary_stop = prepared.policy.canary_stop;
    let mut outcome: Option<RunTask> = Some(tokio::spawn(async move {
        agentbox_core::run(
            &prepared.policy,
            &prepared.command,
            tx,
            &control,
            &prepared.plan,
            Some(&prepared.snapshot),
        )
        .await
    }));
    let mut final_code: Option<i32> = None;

    loop {
        if let Err(err) = terminal.draw(|frame| draw(frame, &app)) {
            eprintln!("agentbox: cannot draw TUI: {err}");
            return 125;
        }

        if poll(Duration::from_millis(0)).unwrap_or(false) {
            if let Ok(TermEvent::Key(key)) = read() {
                if key.kind == KeyEventKind::Press {
                    match decision_for(key.code, app.pending.is_some()) {
                        Decision::Quit => break,
                        Decision::None => {}
                        Decision::Decline => {
                            app.pending = None;
                            app.runs.push("allow once declined".to_string());
                            // Redraw before the channel closes, otherwise the
                            // modal frame is the last thing the user sees.
                            continue;
                        }
                        Decision::Approve => {
                            app.pending = None;
                            let mut approved = restart_flags.clone();
                            approved.allow_dotenv = true;
                            let (next_tx, next_rx) = mpsc::unbounded_channel::<Event>();
                            let resolved =
                                match setup::resolve_run(&approved, setup::host_plan_probe) {
                                    Ok(resolved) => resolved,
                                    Err(err) => {
                                        eprintln!("agentbox: cannot restart Run: {err}");
                                        continue;
                                    }
                                };
                            app.runs.extend(resolved.notices.iter().cloned());
                            // The TUI owns the screen, so prepare must collect
                            // its notices for the Runs pane instead of
                            // printing them over the alternate screen.
                            let mut quiet = |_stage: setup::PrepareStage| {};
                            match setup::prepare(
                                resolved,
                                restart_command.clone(),
                                Some(next_tx.clone()),
                                Some(&mut quiet),
                            ) {
                                Ok(mut next) => {
                                    app.runs.extend(std::mem::take(&mut next.notices));
                                    app.runs.push(
                                        "restarted: allow_dotenv=true for one Run".to_string(),
                                    );
                                    let control = RunControl::new();
                                    run_control = control.clone();
                                    canary_stop = next.policy.canary_stop;
                                    outcome = Some(tokio::spawn(async move {
                                        agentbox_core::run(
                                            &next.policy,
                                            &next.command,
                                            next_tx,
                                            &control,
                                            &next.plan,
                                            Some(&next.snapshot),
                                        )
                                        .await
                                    }));
                                    rx = next_rx;
                                }
                                Err(err) => {
                                    eprintln!("agentbox: cannot restart Run: {err}");
                                    return 125;
                                }
                            }
                            // Show the restart line and the new panes at once.
                            continue;
                        }
                    }
                }
            }
        }

        tokio::select! {
            maybe = rx.recv() => match maybe {
                Some(Event::Started { command }) => {
                    let name = command.first().cloned().unwrap_or_default();
                    app.runs.push(format!("started: {name}"));
                }
                Some(Event::Stdout { text }) | Some(Event::Stderr { text }) => {
                    app.output.push_str(&strip_escapes(&text));
                }
                Some(Event::LimitHit { kind }) => {
                    app.live.push(kind.clone());
                    app.violations.push(kind.clone());
                    if let Err(err) = violations::append(&kind, &project) {
                        eprintln!("agentbox: {err}");
                    }
                }
                Some(Event::CanaryRead { path }) => {
                    let kind = format!("canary read: {path}");
                    app.live.push(kind.clone());
                    app.violations.push(kind.clone());
                    if let Err(err) = violations::append(&kind, &project) {
                        eprintln!("agentbox: {err}");
                    }
                    if canary_stop {
                        run_control.stop();
                    }
                }
                Some(Event::Denied { path, kind, policy_change }) => {
                    if let Err(err) = kill_current_run() {
                        eprintln!("agentbox: {err}");
                        return 125;
                    }
                    if let Some(task) = outcome.take() {
                        match task.await {
                            Ok(Ok(result)) => final_code = Some(setup::exit_code(&result)),
                            Ok(Err(err)) => return crate::fail(&err.to_string()),
                            Err(err) => return crate::fail(&format!("run task failed: {err}")),
                        }
                    }
                    app.pending = Some(Pending { path, kind, policy_change });
                }
                Some(Event::Exited { code, timed_out }) => {
                    app.runs.push(format!("exited: {code:?} timed_out={timed_out}"));
                }
                None => {
                    if app.pending.is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    if let Some(task) = outcome.take() {
        match task.await {
            Ok(Ok(result)) => setup::exit_code(&result),
            Ok(Err(err)) => crate::fail(&err.to_string()),
            Err(err) => crate::fail(&format!("run task failed: {err}")),
        }
    } else {
        final_code.unwrap_or(0)
    }
}

/// Attach the TUI to a daemonized Run by replaying and tailing its journal.
///
/// An attached viewer is read-only: it never prepares a policy, runs a child,
/// kills a process tree or writes the violation log. Replaying a denial cannot
/// approve a one-Run opt-out, because only the supervisor owns that Run.
pub async fn attach(project: Option<PathBuf>, run: Option<String>) -> i32 {
    if !io::stdout().is_terminal() {
        return crate::fail("attach requires a terminal on stdout");
    }
    let project = project.unwrap_or_else(|| PathBuf::from("."));
    let project = match project.canonicalize() {
        Ok(project) => project,
        Err(err) => return crate::fail(&format!("cannot resolve project path: {err}")),
    };
    if let Err(err) = validate_project_root(&project) {
        return crate::fail(&err.to_string());
    }
    let (_id, dir, _initial_status) = match run_state::resolve_run(&project, run) {
        Ok(found) => found,
        Err(code) => return code,
    };
    let mut reader = JournalReader::new(journal::journal_path(&dir));

    if let Err(err) = enable_raw_mode() {
        eprintln!("agentbox: cannot enable raw mode: {err}");
        return 1;
    }
    let _guard = TerminalGuard;
    if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
        eprintln!("agentbox: cannot enter alternate screen: {err}");
        return 1;
    }
    let mut terminal = match Terminal::new(CrosstermBackend::new(io::stdout())) {
        Ok(terminal) => terminal,
        Err(err) => {
            eprintln!("agentbox: cannot create terminal: {err}");
            return 1;
        }
    };

    let mut app = App::default();
    for record in violations::read_tail(Some(20)).unwrap_or_default() {
        if record.get("project").and_then(|value| value.as_str()) != project.to_str() {
            continue;
        }
        let kind = record
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        app.violations.push(kind);
    }

    let mut finished = false;
    loop {
        if poll(Duration::from_millis(0)).unwrap_or(false) {
            if let Ok(TermEvent::Key(key)) = read() {
                if key.kind == KeyEventKind::Press {
                    match decision_for(key.code, app.pending.is_some()) {
                        Decision::Approve | Decision::Decline => {
                            app.pending = None;
                            app.runs
                                .push("allow once declined (attach cannot approve)".to_string());
                        }
                        Decision::Quit => break,
                        Decision::None => {}
                    }
                }
            }
        }

        let incoming = match reader.next_events() {
            Ok(events) => events,
            Err(err) => {
                eprintln!("agentbox: cannot read daemon event journal: {err}");
                return 1;
            }
        };
        for envelope in incoming {
            let EventEnvelope { event, .. } = envelope;
            match event {
                Event::Started { command } => {
                    let name = command.first().cloned().unwrap_or_default();
                    app.runs.push(format!("started: {name}"));
                }
                Event::Stdout { text } | Event::Stderr { text } => {
                    app.output.push_str(&strip_escapes(&text));
                }
                Event::LimitHit { kind } => {
                    app.live.push(kind.clone());
                    app.violations.push(kind);
                }
                Event::CanaryRead { path } => {
                    let kind = format!("canary read: {path}");
                    app.live.push(kind.clone());
                    app.violations.push(kind);
                }
                Event::Denied {
                    path,
                    kind,
                    policy_change,
                } => {
                    eprintln!(
                        "agentbox: attach cannot approve a one-Run opt-out; stop and restart with --allow-dotenv"
                    );
                    let _ = io::stderr().flush();
                    app.runs.push(
                        "attach cannot approve a one-Run opt-out; stop and restart with --allow-dotenv"
                            .to_string(),
                    );
                    app.pending = Some(Pending {
                        path,
                        kind,
                        policy_change,
                    });
                }
                Event::Exited { code, timed_out } => {
                    app.runs
                        .push(format!("exited: {code:?} timed_out={timed_out}"));
                    finished = true;
                }
            }
        }
        if let Err(err) = terminal.draw(|frame| draw(frame, &app)) {
            eprintln!("agentbox: cannot draw TUI: {err}");
            return 1;
        }
        if finished {
            break;
        }
        // Stop is published in the status file without a journal event, so the
        // viewer must re-read it rather than rely on the status captured at start.
        let stopped = run_state::read_status(&dir)
            .map(|status| {
                matches!(
                    status.state.as_str(),
                    "exited" | "failed" | "stopped" | "forced-stop"
                )
            })
            .unwrap_or(false);
        if stopped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending() -> Pending {
        Pending {
            path: ".env".to_string(),
            kind: "hidden .env* path".to_string(),
            policy_change: "allow_dotenv".to_string(),
        }
    }

    #[test]
    fn confirmation_names_the_change_and_the_risk() {
        let text = confirmation_text(&pending());
        assert!(text.contains("allow_dotenv=true for one Run"), "{text}");
        assert!(
            text.contains("side effects from the denied Run may repeat"),
            "{text}"
        );
    }

    #[test]
    fn preparing_screen_names_every_stage_and_the_timeout() {
        let notices = vec!["policy opt-out: .env* files are visible".to_string()];
        for stage in [
            setup::PrepareStage::Home,
            setup::PrepareStage::Head,
            setup::PrepareStage::Overlay,
            setup::PrepareStage::View,
        ] {
            let text = preparing_text(stage.label(), &notices, Duration::from_secs(7));
            assert!(text.contains(stage.label()), "{text}");
            assert!(
                text.contains("policy opt-out: .env* files are visible"),
                "{text}"
            );
            assert!(text.contains("elapsed: 7s"), "{text}");
            assert!(text.contains("gives up after 300s"), "{text}");
        }
    }

    #[test]
    fn only_y_approves_a_pending_denial() {
        assert_eq!(decision_for(KeyCode::Char('y'), true), Decision::Approve);
        assert_eq!(decision_for(KeyCode::Esc, true), Decision::Decline);
        assert_eq!(decision_for(KeyCode::Char('n'), true), Decision::Decline);
        assert_eq!(decision_for(KeyCode::Char('y'), false), Decision::None);
        assert_eq!(decision_for(KeyCode::Char('q'), false), Decision::Quit);
    }
}
