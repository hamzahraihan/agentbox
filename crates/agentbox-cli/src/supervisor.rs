//! The long-lived supervisor that owns a daemonized Run.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;

use agentbox_core::{Event, EventEnvelope, RunControl};

use crate::data_dir::daemon_run_dir;
use crate::run_state::RunStatus;
use crate::setup::RunFlags;
use crate::{journal, process_tree, run_state, setup, violations};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn is_watchdog(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
        .map(|text| text.contains("__watchdog"))
        .unwrap_or(false)
}

fn run_root(supervisor: u32) -> Option<u32> {
    process_tree::direct_children(supervisor)
        .into_iter()
        .find(|pid| !is_watchdog(*pid))
}

fn publish(dir: &Path, mut status: RunStatus, error: Option<String>) -> Result<RunStatus, String> {
    status.error = error;
    if status.error.is_some() && status.state != "failed" {
        status.state = "failed".to_string();
    }
    status.finished_at = if matches!(
        status.state.as_str(),
        "exited" | "failed" | "stopped" | "forced-stop"
    ) {
        Some(now())
    } else {
        None
    };
    run_state::write_status(dir, &status)?;
    Ok(status)
}

/// Run the supervised child and persist its status and events.
pub async fn run(run_id: String, flags: RunFlags, command: Vec<String>) -> i32 {
    let resolved = match setup::resolve_run(&flags, setup::host_plan_probe) {
        Ok(resolved) => resolved,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 125;
        }
    };
    let project = resolved.policy.project.clone();
    let canary_stop = resolved.policy.canary_stop;
    let dir = match daemon_run_dir(&project, &run_id) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("agentbox: {err}");
            return 125;
        }
    };
    let supervisor = std::process::id();
    let starttime = process_tree::start_time(supervisor).unwrap_or(0);
    let mut status = RunStatus {
        state: "starting".to_string(),
        run_id: run_id.clone(),
        project: project.to_string_lossy().into_owned(),
        started_at: now(),
        supervisor_pid: Some(supervisor),
        supervisor_starttime: Some(starttime),
        root_pid: None,
        root_starttime: None,
        command: command.clone(),
        exit_code: None,
        error: None,
        finished_at: None,
    };
    if let Err(err) = run_state::write_status(&dir, &status) {
        eprintln!("agentbox: {err}");
        return 125;
    }
    if run_state::stop_requested(&dir) {
        status.state = "stopped".to_string();
        let _ = publish(&dir, status, None);
        return 0;
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let control = RunControl::new();
    let writer_control = control.clone();
    let writer_dir = dir.clone();
    let writer_project = project.clone();
    let mut writer = tokio::spawn(async move {
        let mut file = journal::open_for_append(&writer_dir)?;
        while let Some(event) = rx.recv().await {
            if let Event::LimitHit { kind } = &event {
                if let Err(err) = violations::append(kind, &writer_project) {
                    eprintln!("agentbox: {err}");
                }
            }
            if let Event::CanaryRead { path } = &event {
                if let Err(err) =
                    violations::append(&format!("canary read: {path}"), &writer_project)
                {
                    eprintln!("agentbox: {err}");
                }
                if canary_stop {
                    writer_control.stop();
                }
            }
            journal::append_line(&mut file, &EventEnvelope::new(event))?;
        }
        Ok::<(), String>(())
    });

    let prepared = match setup::prepare(resolved, command, Some(tx.clone()), None) {
        Ok(prepared) => prepared,
        Err(err) => {
            let _ = publish(&dir, status, Some(err.clone()));
            eprintln!("agentbox: {err}");
            return 125;
        }
    };
    status.state = "running".to_string();
    if let Err(err) = run_state::write_status(&dir, &status) {
        eprintln!("agentbox: {err}");
    }

    let run_tx = tx.clone();
    drop(tx);
    let run_control = control.clone();
    let mut run_task = tokio::spawn(async move {
        agentbox_core::run(
            &prepared.policy,
            &prepared.command,
            run_tx,
            &run_control,
            &prepared.plan,
            Some(&prepared.snapshot),
        )
        .await
    });

    let result = loop {
        if run_state::stop_requested(&dir) {
            run_task.abort();
            let root = status.root_pid.or_else(|| run_root(supervisor));
            let root_start = status
                .root_starttime
                .or_else(|| root.and_then(process_tree::start_time));
            if let (Some(root), Some(start)) = (root, root_start) {
                if process_tree::process_alive(root, start) {
                    process_tree::signal_tree(root, libc::SIGKILL);
                }
            }
            for pid in process_tree::descendant_pids(supervisor) {
                if let Some(start) = process_tree::start_time(pid) {
                    if process_tree::process_alive(pid, start) {
                        process_tree::signal_tree(pid, libc::SIGKILL);
                    }
                }
            }
            let _ = run_task.await;
            let _ = (&mut writer).await;
            status.state = "stopped".to_string();
            let _ = publish(&dir, status, None);
            return 0;
        }
        if status.root_pid.is_none() {
            if let Some(root) = run_root(supervisor) {
                status.root_pid = Some(root);
                status.root_starttime = process_tree::start_time(root);
                if let Err(err) = run_state::write_status(&dir, &status) {
                    eprintln!("agentbox: {err}");
                }
            }
        }
        tokio::select! {
            result = &mut run_task => break result,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    };

    let outcome = match result {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err)) => {
            let _ = publish(&dir, status, Some(err.to_string()));
            eprintln!("agentbox: {err}");
            return 125;
        }
        Err(err) => {
            let _ = publish(&dir, status, Some(format!("run task failed: {err}")));
            eprintln!("agentbox: run task failed: {err}");
            return 125;
        }
    };
    let code = setup::exit_code(&outcome);
    let writer_error = match (&mut writer).await {
        Ok(Ok(())) => None,
        Ok(Err(err)) => Some(err),
        Err(err) => Some(format!("event writer task failed: {err}")),
    };
    status.state = "exited".to_string();
    status.exit_code = Some(code);
    status.root_pid = None;
    status.root_starttime = None;
    if let Err(err) = publish(&dir, status, writer_error) {
        eprintln!("agentbox: {err}");
        return 1;
    }
    0
}
