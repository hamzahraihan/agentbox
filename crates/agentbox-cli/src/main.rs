mod display;
mod fuse_view;
mod violations;

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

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

// Parsed once at startup; the size of the Run variant has no runtime cost.
#[allow(clippy::large_enum_variant)]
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
        #[arg(long, value_name = "BYTES")]
        memory_limit: Option<u64>,
        #[arg(long, value_name = "SECONDS")]
        cpu_limit: Option<u64>,
        #[arg(long)]
        process_limit: Option<u64>,
        #[arg(long, value_name = "BYTES")]
        file_size_limit: Option<u64>,
        #[arg(long, value_name = "BYTES")]
        output_size_limit: Option<u64>,
        #[arg(long)]
        max_files_changed: Option<u64>,
        #[arg(long)]
        max_processes_spawned: Option<u64>,
        #[arg(long)]
        json: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    Log {
        #[arg(long)]
        project: Option<PathBuf>,
        #[arg(long)]
        tail: bool,
    },
    Doctor,
    #[command(name = "__watchdog", hide = true)]
    Watchdog {
        #[arg(long)]
        mountpoint: PathBuf,
    },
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
    memory_limit: Option<u64>,
    cpu_limit: Option<u64>,
    process_limit: Option<u64>,
    file_size_limit: Option<u64>,
    output_size_limit: Option<u64>,
    max_files_changed: Option<u64>,
    max_processes_spawned: Option<u64>,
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
            memory_limit,
            cpu_limit,
            process_limit,
            file_size_limit,
            output_size_limit,
            max_files_changed,
            max_processes_spawned,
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
                memory_limit,
                cpu_limit,
                process_limit,
                file_size_limit,
                output_size_limit,
                max_files_changed,
                max_processes_spawned,
                json,
                command,
            })
            .await
        }
        Command::Log { project, tail } => log(project, tail),
        Command::Doctor => doctor(),
        Command::Watchdog { mountpoint } => watchdog(mountpoint),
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
        memory_limit: args.memory_limit,
        cpu_limit: args.cpu_limit,
        process_limit: args.process_limit,
        file_size_limit: args.file_size_limit,
        output_size_limit: args.output_size_limit,
        max_files_changed: args.max_files_changed,
        max_processes_spawned: args.max_processes_spawned,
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
                view_mountpoint = Some(mountpoint.clone());
                if let Err(err) = spawn_watchdog(&mountpoint) {
                    unmount_view(fuse_session, view_mountpoint);
                    return fail(&format!("cannot start filtered view watchdog: {err}"));
                }
            }
            Err(err) => {
                let _ = std::fs::remove_dir(&mountpoint);
                return fail(&format!("cannot mount filtered project view: {err}"));
            }
        }
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let json = args.json;
    let project_for_log = policy.project.clone();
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
                    if let Err(err) = violations::append(&kind, &project_for_log) {
                        eprintln!("agentbox: {err}");
                    }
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

    if outcome.limit_hit {
        123
    } else if outcome.timed_out {
        124
    } else {
        outcome.code.unwrap_or(1)
    }
}

/// Spawn a detached watchdog that unmounts the filtered view if agentbox dies
/// before the normal unmount path runs, for example when killed with `SIGKILL`.
fn spawn_watchdog(mountpoint: &Path) -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("__watchdog")
        .arg("--mountpoint")
        .arg(mountpoint)
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: pre_exec runs in the forked child before exec. watchdog_pre_exec
    // uses only async-signal-safe libc calls and performs no allocation or locking.
    unsafe {
        command.pre_exec(watchdog_pre_exec);
    }
    command.spawn()?;
    Ok(())
}

/// Set up parent-death notification in the watchdog child before it execs.
fn watchdog_pre_exec() -> std::io::Result<()> {
    // SAFETY: prctl only sets this child's parent-death signal. SIGTERM is
    // a valid signal number and prctl is async-signal-safe.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: an all-zero bit pattern is a valid empty sigset_t.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid sigset_t and sigemptyset/sigaddset only
    // initialise it. Both are async-signal-safe.
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
    }
    // SAFETY: pthread_sigmask is async-signal-safe and only changes this
    // thread's mask; a null oldset is permitted.
    if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: getppid has no side effects. Reparenting to init means the
    // parent died before prctl took effect, so wake the watchdog now.
    if unsafe { libc::getppid() } == 1 {
        // SAFETY: raise targets this thread, where SIGTERM is blocked, so
        // it stays pending until sigwait dequeues it in watchdog mode.
        unsafe {
            libc::raise(libc::SIGTERM);
        }
    }
    Ok(())
}

/// Internal entry point: wait for the parent-death signal, then unmount the
/// filtered view and remove its mountpoint directory. Failures are tolerated
/// because a normal agentbox exit has already done both.
fn watchdog(mountpoint: PathBuf) -> i32 {
    // SAFETY: an all-zero bit pattern is a valid empty sigset_t.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `set` is a valid sigset_t and these calls only initialise it.
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
    }
    // SAFETY: pthread_sigmask only changes this thread's signal mask. SIGTERM
    // must be blocked so that sigwait receives it instead of ending the process.
    unsafe {
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    // SAFETY: sigwait blocks until a signal in `set` is pending and stores it in
    // `signal`; both pointers are valid for the duration of the call.
    let mut signal = 0;
    unsafe {
        libc::sigwait(&set, &mut signal);
    }
    for _ in 0..10 {
        let _ = std::process::Command::new("fusermount3")
            .arg("-u")
            .arg(&mountpoint)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if std::fs::remove_dir(&mountpoint).is_ok() || !mountpoint.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    0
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

fn log(project: Option<PathBuf>, tail: bool) -> i32 {
    let project = project.unwrap_or_else(|| PathBuf::from("."));
    let project = match project.canonicalize() {
        Ok(path) => path,
        Err(err) => return fail(&format!("cannot resolve project path: {err}")),
    };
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
