mod fuse_view;

use std::io::Write;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tokio::sync::mpsc;

use agentbox_core::backend::{default_backend, plan, BackendKind};
use agentbox_core::config::{resolve, CliOverrides};
use agentbox_core::landlock::{enforced_abi, landlock_abi};
use agentbox_core::{Event, EventEnvelope, Policy};

#[derive(Parser, Debug)]
#[command(name = "agentbox", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Run {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        #[arg(long, value_name = "on|off")]
        net: Option<String>,
        #[arg(long, value_name = "SECONDS")]
        timeout: Option<u64>,
        #[arg(long)]
        backend: Option<String>,
        #[arg(long)]
        best_effort: bool,
        #[arg(long, overrides_with = "best_effort")]
        no_best_effort: bool,
        #[arg(long)]
        allow_dotenv: bool,
        #[arg(long)]
        allow_mnt: bool,
        #[arg(long)]
        json: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Doctor,
}

/// Everything `run` needs from the command line.
struct RunArgs {
    project: Option<PathBuf>,
    config: Option<PathBuf>,
    net: Option<String>,
    timeout: Option<u64>,
    backend: Option<String>,
    best_effort: bool,
    no_best_effort: bool,
    allow_dotenv: bool,
    allow_mnt: bool,
    json: bool,
    command: Vec<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run {
            project,
            config,
            net,
            timeout,
            backend,
            best_effort,
            no_best_effort,
            allow_dotenv,
            allow_mnt,
            json,
            command,
        } => {
            run(RunArgs {
                project,
                config,
                net,
                timeout,
                backend,
                best_effort,
                no_best_effort,
                allow_dotenv,
                allow_mnt,
                json,
                command,
            })
            .await
        }
        Command::Doctor => doctor(),
    };
    std::process::exit(code);
}

async fn run(args: RunArgs) -> i32 {
    let project = args.project.unwrap_or_else(|| PathBuf::from("."));
    let best_effort = if args.no_best_effort {
        Some(false)
    } else if args.best_effort {
        Some(true)
    } else {
        None
    };
    let overrides = CliOverrides {
        net: args.net,
        timeout: args.timeout,
        backend: args.backend,
        best_effort,
        allow_dotenv: args.allow_dotenv.then_some(true),
        allow_mnt: args.allow_mnt.then_some(true),
    };

    let (settings, notices) = match resolve(&project, args.config.as_deref(), &overrides) {
        Ok(resolved) => resolved,
        Err(err) => return fail(&err.to_string()),
    };
    for notice in &notices {
        eprintln!("agentbox: {notice}");
    }

    let mut policy = match Policy::new(&project, &settings) {
        Ok(policy) => policy,
        Err(err) => return fail(&err.to_string()),
    };

    let plan = match plan(settings.backend, settings.best_effort) {
        Ok(plan) => plan,
        Err(err) => return fail(&err.to_string()),
    };

    for reason in &plan.unenforced {
        eprintln!("agentbox: not enforced: {reason}");
    }
    if !plan.layers.contains(&BackendKind::Bubblewrap) {
        eprintln!("agentbox: not enforced: private /tmp, PID and network namespaces");
    }
    let _ = std::io::stderr().flush();

    let mut fuse_session = None;
    let mut view_mountpoint = None;
    if !settings.allow_dotenv {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let mountpoint =
            std::env::temp_dir().join(format!("agentbox-view-{}-{nanos}", std::process::id()));
        if let Err(err) = std::fs::create_dir_all(&mountpoint) {
            return fail(&format!("cannot create filtered project view: {err}"));
        }
        match fuse_view::mount(&policy.project, &mountpoint) {
            Ok(session) => {
                policy.project_view = Some(mountpoint.clone());
                fuse_session = Some(session);
                view_mountpoint = Some(mountpoint);
            }
            Err(err) => {
                let _ = std::fs::remove_dir(&mountpoint);
                return fail(&format!("cannot mount filtered project view: {err}"));
            }
        }
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let json = args.json;
    let consumer = tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            if json {
                match serde_json::to_string(&EventEnvelope::new(event)) {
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
                    let _ = std::io::stderr().flush();
                }
                Event::Exited { .. } => {}
            }
        }
    });

    let outcome = match agentbox_core::run(&policy, &args.command, tx.clone(), &plan).await {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("agentbox: {err}");
            let _ = std::io::stderr().flush();
            drop(tx);
            let _ = consumer.await;
            unmount_view(fuse_session, view_mountpoint);
            return 125;
        }
    };
    drop(tx);
    let _ = consumer.await;

    unmount_view(fuse_session, view_mountpoint);

    if outcome.timed_out {
        124
    } else {
        outcome.code.unwrap_or(1)
    }
}

fn unmount_view(session: Option<fuser::BackgroundSession>, mountpoint: Option<PathBuf>) {
    if let Some(session) = session {
        if let Err(err) = session.umount_and_join() {
            eprintln!("agentbox: cannot unmount filtered project view: {err}");
        }
    }
    if let Some(path) = mountpoint {
        if let Err(err) = std::fs::remove_dir(&path) {
            eprintln!("agentbox: cannot remove filtered project view: {err}");
        }
    }
}

/// Report a fatal setup error on stderr and return the setup exit code.
fn fail(message: &str) -> i32 {
    eprintln!("agentbox: {message}");
    let _ = std::io::stderr().flush();
    125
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

    let _ = std::io::stdout().flush();

    if available {
        0
    } else {
        125
    }
}
