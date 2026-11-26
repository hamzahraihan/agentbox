//! Live TUI view of a Run, driven by the same Event channel as `run`.

use std::io::{self, IsTerminal, Write};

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

use agentbox_core::Event;

use crate::display::strip_escapes;
use crate::setup::{self, RunFlags};
use crate::violations;

#[derive(Default)]
struct App {
    runs: Vec<String>,
    violations: Vec<String>,
    live: Vec<String>,
    output: String,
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
}

/// Start a Run and render its Event stream. `q` or `Esc` quits the view early.
pub async fn run(flags: RunFlags, command: Vec<String>) -> i32 {
    if !io::stdout().is_terminal() {
        return crate::fail("tui requires a terminal on stdout");
    }

    let prepared = match setup::prepare(flags, command, None) {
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

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let outcome = tokio::spawn(async move {
        agentbox_core::run(&prepared.policy, &prepared.command, tx, &prepared.plan).await
    });

    loop {
        if let Err(err) = terminal.draw(|frame| draw(frame, &app)) {
            eprintln!("agentbox: cannot draw TUI: {err}");
            return 125;
        }
        if poll(std::time::Duration::from_millis(100)).unwrap_or(false) {
            if let Ok(TermEvent::Key(key)) = read() {
                if key.kind == KeyEventKind::Press
                    && matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                {
                    break;
                }
            }
        }
        match rx.recv().await {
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
            Some(Event::Exited { code, timed_out }) => {
                app.runs
                    .push(format!("exited: {code:?} timed_out={timed_out}"));
            }
            Some(Event::Denied { .. }) => {}
            None => break,
        }
    }

    match outcome.await {
        Ok(Ok(result)) => setup::exit_code(&result),
        Ok(Err(err)) => crate::fail(&err.to_string()),
        Err(err) => crate::fail(&format!("run task failed: {err}")),
    }
}
