use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::mpsc;

use agentbox_core::backend::default_backend;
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
        #[arg(long)]
        json: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Doctor,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run {
            project,
            net,
            timeout,
            json,
            command,
        } => run(project, net, timeout, json, command).await,
        Command::Doctor => doctor(),
    };
    std::process::exit(code);
}

async fn run(
    project: Option<PathBuf>,
    net: String,
    timeout: Option<u64>,
    json: bool,
    command: Vec<String>,
) -> i32 {
    let network = match net.as_str() {
        "on" => NetworkMode::On,
        "off" => NetworkMode::Off,
        _ => {
            eprintln!("agentbox: invalid --net value (expected on or off)");
            let _ = std::io::stderr().flush();
            return 125;
        }
    };

    let policy = match Policy::new(
        project.unwrap_or_else(|| PathBuf::from(".")),
        network,
        timeout.map(Duration::from_secs),
    ) {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("agentbox: {err}");
            let _ = std::io::stderr().flush();
            return 125;
        }
    };

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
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

    let outcome = match agentbox_core::run(&policy, &command, tx.clone()).await {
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
