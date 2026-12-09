//! The Landlock parent-death watchdog must not outlive its parent.
//!
//! Arming `PR_SET_PDEATHSIG` does not cover a parent that died first: the
//! kernel reparents the child to the host's init process, and on WSL that is a
//! `Relay` pid, not PID 1. A watchdog that keys that race off `getppid() == 1`
//! blocks in `sigwait` forever and never kills the sandboxed tree, so a killed
//! agentbox leaks the whole Run.
//!
//! The watchdog now receives the pid it was started under and exits when its
//! actual parent differs, which covers reparenting to any init process.

mod common;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{binary_with_helper, poll_until};

fn helper_path() -> PathBuf {
    binary_with_helper().with_file_name("agentbox-landlock")
}

fn assert_proc_is_readable() {
    assert!(
        std::fs::read_dir("/proc").is_ok(),
        "/proc must be readable for the process-cleanup assertion"
    );
}

/// PIDs whose cmdline contains `token`.
fn processes_matching(token: &str) -> Vec<u32> {
    let mut found = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return found,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if String::from_utf8_lossy(&cmdline).contains(token) {
            if let Ok(pid) = name.parse::<u32>() {
                found.push(pid);
            }
        }
    }
    found
}

/// A start time that no real process has, so the watchdog's tree lookup is
/// always a no-op, and a distinctive token for the process search.
fn unique_starttime() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after the epoch")
        .as_nanos();
    // Nine digits is enough to stay unique within a run and keeps the string
    // short enough to avoid colliding with unrelated numeric cmdline arguments.
    format!(
        "{}",
        4_000_000_000_000_000_000u64.saturating_add(nanos as u64)
    )
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn a_watchdog_whose_parent_is_gone_exits_instead_of_blocking() {
    assert_proc_is_readable();
    let helper = helper_path();
    assert!(
        helper.is_file(),
        "the landlock helper must exist at {helper:?}"
    );

    let starttime = unique_starttime();
    // A live process that is not the watchdog's parent: the watchdog is started
    // by this test, so its real parent is this process, not `other`.
    let mut other = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start an unrelated process");
    let other_pid = other.id().to_string();

    let mut watchdog = Command::new(&helper)
        .args([
            "--kill-tree",
            "4000000000",
            "--kill-starttime",
            &starttime,
            "--parent",
            &other_pid,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the landlock watchdog");

    let status = wait_for_exit(&mut watchdog, Duration::from_secs(5));
    let _ = other.kill();
    let _ = other.wait();
    if status.is_none() {
        let _ = watchdog.kill();
        let _ = watchdog.wait();
    }
    let status = status.expect(
        "a watchdog whose recorded parent is not its parent must exit; it blocks forever otherwise",
    );
    assert_eq!(
        status.code(),
        Some(0),
        "the watchdog must take its normal exit path, got {status:?}"
    );
}

#[test]
fn a_watchdog_dies_with_the_parent_it_was_started_under() {
    assert_proc_is_readable();
    let helper = helper_path();
    assert!(
        helper.is_file(),
        "the landlock helper must exist at {helper:?}"
    );

    let starttime = unique_starttime();
    let script = std::env::temp_dir().join(format!("agentbox-watchdog-{starttime}.sh"));
    std::fs::write(
        &script,
        "\"$1\" --kill-tree 4000000000 --kill-starttime \"$2\" --parent $$ &\n\
             sleep 30\n",
    )
    .expect("write the watchdog wrapper script");

    let mut shell = Command::new("/bin/sh")
        .arg(&script)
        .arg(&helper)
        .arg(&starttime)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the wrapper shell");
    let shell_pid = shell.id();

    // The shell matches the start time through its own argv and the script path;
    // wait past that for a process that still carries the start time and is
    // not the shell, so the assertion that follows is not racy.
    let found = poll_until(|| {
        processes_matching(&starttime)
            .iter()
            .any(|pid| *pid != shell_pid)
    });
    if !found {
        let _ = shell.kill();
        let _ = shell.wait();
        let _ = std::fs::remove_file(&script);
        panic!("the watchdog must start before the parent is killed");
    }

    // The watchdog is a child of the wrapper shell, not the shell itself.
    let watchers: Vec<u32> = processes_matching(&starttime)
        .into_iter()
        .filter(|pid| *pid != shell_pid)
        .collect();
    assert!(
        !watchers.is_empty(),
        "the watchdog must be a child of the wrapper shell, not the shell itself"
    );

    let _ = shell.kill();
    let _ = shell.wait();

    let gone = poll_until(|| processes_matching(&starttime).is_empty());
    let _ = std::fs::remove_file(&script);
    if !gone {
        // A leaked watchdog means the very failure this test exists to catch;
        // leave it running so the host sees it, but do not pretend it is clean.
        panic!(
            "the watchdog must die when its parent dies; still alive: {:?}",
            processes_matching(&starttime)
        );
    }
}
