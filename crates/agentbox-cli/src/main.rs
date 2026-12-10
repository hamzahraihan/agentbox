mod apply;
mod daemon;
mod data_dir;
mod diff;
mod display;
mod forwarder;
mod fuse_view;
mod journal;
mod learn;
mod namespace;
mod process_tree;
mod run_state;
mod setup;
mod stop;
mod supervisor;
mod tui;
mod undo;
mod violations;

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use tokio::sync::mpsc;

use agentbox_core::backend::default_backend;
use agentbox_core::landlock::{enforced_abi, landlock_abi};
use agentbox_core::Event;

use crate::setup::RunFlags;

#[derive(Parser, Debug)]
#[command(name = "agentbox", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

// Parsed once at startup; the size of the Run variant has no runtime cost.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand, Debug)]
enum Command {
    Run {
        #[command(flatten)]
        flags: RunFlags,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Tui {
        #[command(flatten)]
        flags: RunFlags,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Log {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        tail: bool,
        #[arg(long)]
        violations: bool,
    },
    Undo {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        snapshot: Option<String>,
    },
    Apply {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<String>,
    },
    Diff {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        overlay: Option<String>,
    },
    Doctor,
    Learn {
        #[arg(long)]
        project: Option<PathBuf>,
    },
    Stop {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        run: Option<String>,
    },
    Attach {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        run: Option<String>,
    },
    Daemon {
        #[command(flatten)]
        flags: RunFlags,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    #[command(name = "__supervise", hide = true)]
    Supervise {
        #[arg(long)]
        run_id: String,
        #[command(flatten)]
        flags: RunFlags,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    #[command(name = "__watchdog", hide = true)]
    Watchdog {
        #[arg(long)]
        mountpoint: PathBuf,
    },
    #[command(name = "__forwarder", hide = true)]
    Forwarder {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        port: u16,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

impl Command {
    /// Whether this command mounts a filtered project view, and so must run in
    /// a private user and mount namespace (see [`namespace`]).
    fn mounts_filtered_view(&self) -> bool {
        matches!(
            self,
            Command::Run { .. } | Command::Tui { .. } | Command::Supervise { .. }
        )
    }
}

fn main() {
    let cli = Cli::parse();

    // `unshare(CLONE_NEWUSER)` fails with EINVAL in a multithreaded process, so
    // the private namespace must be created before any thread exists. The Tokio
    // runtime spawns workers, so it is built inside `dispatch`, after this.
    if cli.command.mounts_filtered_view() {
        if let Err(err) = namespace::private_namespace() {
            // The namespace is a robustness layer, not a security boundary:
            // without it the filtered view is shared through the host mount
            // namespace and concurrent Runs can still disturb each other's
            // view (issue #19). Keep working rather than failing the Run.
            eprintln!(
                "agentbox: warning: cannot create a private mount namespace ({err}); \
                 concurrent Runs on this host may disturb each other's filtered view"
            );
        }
    }

    std::process::exit(dispatch(cli.command));
}

/// Run a parsed command, building a Tokio runtime only for the asynchronous
/// frontends.
fn dispatch(command: Command) -> i32 {
    match command {
        Command::Run { flags, command } => block_on(run(flags, command)),
        Command::Tui { flags, command } => block_on(tui::run(flags, command)),
        Command::Attach { project, run } => block_on(tui::attach(project, run)),
        Command::Supervise {
            run_id,
            flags,
            command,
        } => block_on(supervisor::run(run_id, flags, command)),
        Command::Log {
            project,
            tail,
            violations,
        } => log(project, tail, violations),
        Command::Undo { project, snapshot } => undo::run(project, snapshot),
        Command::Apply { project, overlay } => apply::run(project, overlay),
        Command::Diff { project, overlay } => diff::run(project, overlay),
        Command::Doctor => doctor(),
        Command::Learn { project } => learn::run(project),
        Command::Stop { project, run } => stop::run(project, run),
        Command::Daemon { flags, command } => daemon::run(flags, command),
        Command::Watchdog { mountpoint } => setup::watchdog(mountpoint),
        Command::Forwarder {
            socket,
            port,
            command,
        } => forwarder::run(&socket, port, &command),
    }
}

fn block_on<F: std::future::Future<Output = i32>>(future: F) -> i32 {
    match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(future),
        Err(err) => {
            eprintln!("agentbox: cannot start the async runtime: {err}");
            125
        }
    }
}

async fn run(flags: RunFlags, command: Vec<String>) -> i32 {
    let json = flags.json;
    let resolved = match setup::resolve_run(&flags, setup::host_plan_probe) {
        Ok(resolved) => resolved,
        Err(err) => return fail(&err),
    };
    setup::report_notices(&resolved.notices);
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let prepared = match setup::prepare(resolved, command, Some(tx.clone()), None) {
        Ok(prepared) => prepared,
        Err(err) => return fail(&err),
    };
    let project = prepared.policy.project.clone();
    let control = agentbox_core::RunControl::new();
    let canary_stop = prepared.policy.canary_stop;
    let consumer_control = control.clone();

    let consumer = tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            if let Event::CanaryRead { path } = &event {
                if let Err(err) = violations::append(&format!("canary read: {path}"), &project) {
                    eprintln!("agentbox: {err}");
                }
                if canary_stop {
                    consumer_control.stop();
                }
            }
            if json {
                match serde_json::to_string(&agentbox_core::EventEnvelope::new(event)) {
                    Ok(line) => {
                        println!("{line}");
                        let _ = std::io::stdout().flush();
                    }
                    Err(err) => {
                        eprintln!("agentbox: failed to serialize event: {err}");
                        let _ = std::io::stderr().flush();
                    }
                }
                continue;
            }

            match event {
                Event::Started { .. } => {
                    eprintln!("agentbox: run started");
                    let _ = std::io::stderr().flush();
                }
                Event::Stdout { text } => {
                    print!("{text}");
                    let _ = std::io::stdout().flush();
                }
                Event::Stderr { text } => {
                    eprint!("{text}");
                    let _ = std::io::stderr().flush();
                }
                Event::LimitHit { kind } => {
                    eprintln!("agentbox: limit hit: {kind}");
                    if let Err(err) = violations::append(&kind, &project) {
                        eprintln!("agentbox: {err}");
                    }
                    let _ = std::io::stderr().flush();
                }
                Event::CanaryRead { path } => {
                    eprintln!("agentbox: honeypot canary read: {path}");
                    let _ = std::io::stderr().flush();
                }
                Event::Denied { .. } => {}
                Event::Exited { .. } => {}
            }
        }
    });

    let outcome = match agentbox_core::run(
        &prepared.policy,
        &prepared.command,
        tx.clone(),
        &control,
        &prepared.plan,
        Some(&prepared.snapshot),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("agentbox: {err}");
            let _ = std::io::stderr().flush();
            drop(tx);
            drop(prepared);
            let _ = consumer.await;
            return 125;
        }
    };
    drop(tx);
    // Drop the prepared run (and its mounted filtered view) before awaiting
    // the consumer: the view's daemon thread holds an event sender clone, so
    // the channel only closes once the view is gone.
    drop(prepared);
    let _ = consumer.await;
    setup::exit_code(&outcome)
}

/// Report a fatal setup error on stderr and return the setup exit code.
pub(crate) fn fail(message: &str) -> i32 {
    eprintln!("agentbox: {message}");
    let _ = std::io::stderr().flush();
    125
}

fn log(project: Option<PathBuf>, tail: bool, violations: bool) -> i32 {
    let project = project.unwrap_or_else(|| PathBuf::from("."));
    let project = match project.canonicalize() {
        Ok(path) => path,
        Err(err) => return fail(&format!("cannot resolve project path: {err}")),
    };
    if violations {
        log_violations(&project, tail)
    } else {
        log_snapshots(&project, tail)
    }
}

fn log_violations(project: &Path, tail: bool) -> i32 {
    let records = match violations::read_tail(tail.then_some(20)) {
        Ok(records) => records,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    };
    for value in records {
        if value.get("project").and_then(|field| field.as_str()) != project.to_str() {
            continue;
        }
        match serde_json::to_string(&value) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("agentbox: cannot format violation: {err}");
                return 1;
            }
        }
    }
    0
}

/// Print one JSON object per snapshot of *project*, newest first.
fn log_snapshots(project: &Path, tail: bool) -> i32 {
    let root = match data_dir::project_snapshots_dir(project) {
        Ok(root) => root,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    };
    match std::fs::metadata(&root) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(err) => {
            eprintln!(
                "agentbox: cannot read snapshot directory {}: {err}",
                root.display()
            );
            return 1;
        }
    }
    let mut snapshots = match agentbox_core::snapshot::list(&root) {
        Ok(snapshots) => snapshots,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 1;
        }
    };
    snapshots.retain(|meta| meta.project == project.to_string_lossy());
    // `list` is newest first, so the most recent 20 are the first 20.
    if tail && snapshots.len() > 20 {
        snapshots.truncate(20);
    }
    for meta in snapshots {
        let value = serde_json::json!({
            "kind": "snapshot",
            "run_id": meta.run_id,
            "project": meta.project,
            "started_at": meta.started_at,
            "head": meta.head,
            "backend": meta.backend,
        });
        match serde_json::to_string(&value) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("agentbox: cannot format snapshot: {err}");
                return 1;
            }
        }
    }
    0
}

fn doctor() -> i32 {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|contents| contents.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("kernel: {kernel}");

    let backend = default_backend();
    let available = backend.available();
    if available {
        let version = backend.version().unwrap_or_else(|| "unknown".to_string());
        println!("{}: ok ({version})", backend.name());
    } else {
        println!("bubblewrap: missing");
    }

    let abi = landlock_abi();
    if abi > 0 {
        println!(
            "landlock: ABI {} enforced (kernel ABI {abi})",
            enforced_abi()
        );
    } else {
        println!("landlock: ABI 0 (unavailable)");
    }

    let wsl = std::fs::read_to_string("/proc/version")
        .map(|contents| contents.to_lowercase().contains("microsoft"))
        .unwrap_or(false);
    println!("wsl: {}", if wsl { "detected" } else { "not detected" });

    match namespace::available() {
        Ok(()) => println!("private mount namespace: available (each Run mounts its filtered view in its own namespace)"),
        Err(reason) => println!(
            "private mount namespace: unavailable ({reason}); Runs fall back to the host mount namespace"
        ),
    }

    let _ = std::io::stdout().flush();

    if available {
        0
    } else {
        125
    }
}
