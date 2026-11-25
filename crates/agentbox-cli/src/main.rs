use std::io::Write;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::mpsc;

use agentbox_core::backend::{default_backend, plan, BackendKind};
use agentbox_core::landlock::{enforced_abi, landlock_abi};
use agentbox_core::{Event, EventEnvelope, NetworkMode, Policy};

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
        #[arg(long, default_value = "off")]
        net: String,
        #[arg(long, value_name = "SECONDS")]
        timeout: Option<u64>,
        #[arg(long, default_value = "strict")]
        backend: String,
        #[arg(long)]
        best_effort: bool,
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
    net: String,
    timeout: Option<u64>,
    backend: String,
    best_effort: bool,
    json: bool,
    command: Vec<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run {
            project,
            net,
            timeout,
            backend,
            best_effort,
            json,
            command,
        } => {
            run(RunArgs {
                project,
                net,
                timeout,
                backend,
                best_effort,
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
    let network = match args.net.as_str() {
        "on" => NetworkMode::On,
        "off" => NetworkMode::Off,
        _ => return fail("invalid --net value (expected on or off)"),
    };

    let backend = match BackendKind::from_str(&args.backend) {
        Ok(backend) => backend,
        Err(_) => return fail("invalid --backend value (expected strict, bubblewrap or landlock)"),
    };

    let policy = match Policy::new(
        args.project.unwrap_or_else(|| PathBuf::from(".")),
        network,
        args.timeout.map(Duration::from_secs),
    ) {
        Ok(policy) => policy,
        Err(err) => return fail(&err.to_string()),
    };

    let plan = match plan(backend, args.best_effort) {
        Ok(plan) => plan,
        Err(err) => return fail(&err.to_string()),
    };

    for reason in &plan.unenforced {
        eprintln!("agentbox: not enforced: {reason}");
    }
    let _ = std::io::stderr().flush();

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
            return 125;
        }
    };
    drop(tx);
    let _ = consumer.await;

    if outcome.timed_out {
        124
    } else {
        outcome.code.unwrap_or(1)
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
