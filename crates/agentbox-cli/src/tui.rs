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
    let resolved = match setup::resolve_run(&flags, setup::host_plan_probe) {
        Ok(resolved) => resolved,
        Err(err) => return crate::fail(&err),
    };
    setup::report_notices(&resolved.notices);
    let prepared = match setup::prepare(resolved, command, Some(tx.clone())) {
        Ok(prepared) => prepared,
        Err(err) => return crate::fail(&err),
    };
    let project = prepared.policy.project.clone();

    if let Err(err) = enable_raw_mode() {
        return crate::fail(&format!("cannot enable raw mode: {err}"));
    }
    let _guard = TerminalGuard;
    if let Err(err) = execute!(io::stdout(), EnterAlternateScreen) {
        return crate::fail(&format!("cannot enter alternate screen: {err}"));
    }
    let mut terminal = match Terminal::new(CrosstermBackend::new(io::stdout())) {
        Ok(terminal) => terminal,
        Err(err) => return crate::fail(&format!("cannot create terminal: {err}")),
    };

    let mut app = App::default();
    for record in violations::read_tail(Some(20)).unwrap_or_default() {
        let kind = record
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        app.violations.push(kind);
    }

    type RunTask = JoinHandle<Result<RunOutcome, CoreError>>;
    let mut outcome: Option<RunTask> = Some(tokio::spawn(async move {
        agentbox_core::run(
            &prepared.policy,
            &prepared.command,
            tx,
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
                            setup::report_notices(&resolved.notices);
                            match setup::prepare(
                                resolved,
                                restart_command.clone(),
                                Some(next_tx.clone()),
                            ) {
                                Ok(next) => {
                                    app.runs.push(
                                        "restarted: allow_dotenv=true for one Run".to_string(),
                                    );
                                    outcome = Some(tokio::spawn(async move {
                                        agentbox_core::run(
                                            &next.policy,
                                            &next.command,
                                            next_tx,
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
    fn only_y_approves_a_pending_denial() {
        assert_eq!(decision_for(KeyCode::Char('y'), true), Decision::Approve);
        assert_eq!(decision_for(KeyCode::Esc, true), Decision::Decline);
        assert_eq!(decision_for(KeyCode::Char('n'), true), Decision::Decline);
        assert_eq!(decision_for(KeyCode::Char('y'), false), Decision::None);
        assert_eq!(decision_for(KeyCode::Char('q'), false), Decision::Quit);
    }
}
