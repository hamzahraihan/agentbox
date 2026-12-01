//! Start daemon Runs: resolve policy data, publish state, then detach a supervisor.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::data_dir::{daemon_run_dir, run_id};
use crate::process_tree;
use crate::run_state::{self, RunStatus};
use crate::setup::{self, RunFlags};

const STARTUP_DEADLINE: Duration = Duration::from_secs(10);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn daemon_args() -> Vec<OsString> {
    std::env::args_os().skip(2).collect()
}

fn start_supervisor(id: &str, project: &Path, log: &Path) -> Result<(u32, u64), String> {
    let exe =
        std::env::current_exe().map_err(|err| format!("cannot find agentbox binary: {err}"))?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|err| format!("cannot open supervisor log: {err}"))?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("__supervise")
        .arg("--run-id")
        .arg(id)
        .args(daemon_args())
        .current_dir(project)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log.try_clone().map_err(
            |err| format!("cannot clone supervisor log handle: {err}"),
        )?))
        .stderr(std::process::Stdio::from(log));
    // SAFETY: pre_exec runs in the forked child before exec. setsid is
    // async-signal-safe and detaches the supervisor from the launcher's
    // session; sigemptyset/sigprocmask only change this child's signal mask.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            if libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .map_err(|err| format!("cannot start daemon supervisor: {err}"))?;
    let pid = child.id();
    let starttime = process_tree::start_time(pid)
        .ok_or_else(|| "cannot record daemon supervisor identity".to_string())?;
    Ok((pid, starttime))
}

/// Launch a daemonized Run and print its run id on stdout.
pub fn run(flags: RunFlags, command: Vec<String>) -> i32 {
    let resolved = match setup::resolve_run(&flags, setup::host_plan_probe) {
        Ok(resolved) => resolved,
        Err(err) => return crate::fail(&err),
    };
    setup::report_notices(&resolved.notices);
    let project = resolved.policy.project.clone();
    let _ = std::io::stderr().flush();
    let id = run_id();
    let dir = match daemon_run_dir(&project, &id) {
        Ok(dir) => dir,
        Err(err) => return crate::fail(&err),
    };
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    if let Err(err) = builder.create(&dir) {
        return crate::fail(&format!("cannot create daemon state directory: {err}"));
    }
    let initial = RunStatus {
        state: "spawning".to_string(),
        run_id: id.clone(),
        project: project.to_string_lossy().into_owned(),
        started_at: now(),
        supervisor_pid: None,
        supervisor_starttime: None,
        root_pid: None,
        root_starttime: None,
        command: command.clone(),
        exit_code: None,
        error: None,
        finished_at: None,
    };
    if let Err(err) = run_state::write_status(&dir, &initial) {
        return crate::fail(&err);
    }
    let (pid, starttime) = match start_supervisor(&id, &project, &dir.join("supervisor.log")) {
        Ok(identity) => identity,
        Err(err) => return crate::fail(&err),
    };

    let deadline = Instant::now() + STARTUP_DEADLINE;
    loop {
        match run_state::read_status(&dir) {
            Ok(status) => match status.state.as_str() {
                "running" | "exited" | "stopped" => break,
                "failed" => {
                    let message = status
                        .error
                        .unwrap_or_else(|| "supervisor failed".to_string());
                    return crate::fail(&message);
                }
                _ => {}
            },
            Err(err) => {
                return crate::fail(&format!("cannot read daemon status: {err}"));
            }
        }
        if Instant::now() >= deadline {
            if process_tree::process_alive(pid, starttime) {
                process_tree::signal_tree(pid, libc::SIGKILL);
            }
            return crate::fail("daemon supervisor did not become ready in time");
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    println!("{id}");
    let _ = std::io::stdout().flush();
    0
}
