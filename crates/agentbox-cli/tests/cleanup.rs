//! Escape test: when the timeout hits, the whole process tree dies.
//!
//! The grandchild is started in the background and never signalled directly, so
//! its disappearance can only come from agentbox killing the whole tree. Its
//! unique token appears in no other process's cmdline, which makes the search
//! specific.

mod common;

use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::{new_visible, poll_until, sh_quote, Fixture, TIMEOUT_EXIT};

/// `/proc` is how the host sees every process; if it is unreadable the test
/// cannot judge cleanup and must fail loudly rather than pass vacuously.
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

fn unique_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after the epoch")
        .as_nanos();
    format!("ABXUNIQUECLEANUP{nanos}")
}

#[test]
fn timeout_kills_the_whole_process_tree_including_grandchildren() {
    assert_proc_is_readable();
    let fixture = Fixture::new();
    let token = unique_token();
    let marker = fixture.path("marker.txt");

    // The token lives inside the script file, not in agentbox's own argv, so the
    // only process that can carry it in its cmdline is the grandchild.
    let script = format!(
        "printf started > {marker}\n\
         python3 -c 'import time; time.sleep(300)' {token} &\n\
         while :; do sleep 1; done\n",
        marker = sh_quote(&marker),
        token = token,
    );
    let script_path = fixture.path("loop.sh");
    std::fs::write(&script_path, &script).expect("write the loop script");

    let mut child = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--timeout", "2", "--", "sh"])
        .arg(&script_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentbox");

    // Prove the grandchild actually started, so the later "gone" assertion is not
    // trivially true because it never existed.
    assert!(
        poll_until(|| !processes_matching(&token).is_empty()),
        "the long-lived grandchild must start before the timeout fires"
    );

    let status = child.wait().expect("wait for agentbox to exit");
    assert_eq!(
        status.code(),
        Some(TIMEOUT_EXIT),
        "a timeout must exit with {TIMEOUT_EXIT}"
    );
    assert!(
        marker.exists(),
        "the marker written before the timeout must survive"
    );

    assert!(
        poll_until(|| processes_matching(&token).is_empty()),
        "no process carrying the token may survive the timeout; still alive: {:?}",
        processes_matching(&token)
    );
}

fn wait_for_mount(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if view_mount_for(pid).is_some() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The mountpoint name contains the agentbox PID, so a test can identify its
/// own view without being confused by stale or concurrent views. The filtered
/// view is mounted inside the Run's own mount namespace (see ADR 0020), so it
/// is read from that process's mount table, not the test's host table.
fn view_mount_for(pid: u32) -> Option<String> {
    let needle = format!("/agentbox-view-{pid}-");
    let contents = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).ok()?;
    contents.lines().find_map(|line| {
        line.split_whitespace()
            .find(|part| part.contains(&needle))
            .map(str::to_string)
    })
}

/// Whether the test's own (host) mount table exposes the view for `pid`.
///
/// Issue #19 was caused by one Run's view being visible in the shared host mount
/// table while another Run's bubblewrap recursively remounted `/`, so this must
/// stay false while the private namespace is in use.
fn view_in_host_mounts(pid: u32) -> bool {
    let needle = format!("/agentbox-view-{pid}-");
    match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(contents) => contents.lines().any(|line| line.contains(&needle)),
        Err(_) => false,
    }
}

/// Whether the Run for `pid` is in a different mount namespace than the test
/// process. When unprivileged user namespaces are unavailable, the Run falls
/// back to the host namespace and the privacy assertion cannot hold.
fn has_private_namespace(pid: u32) -> bool {
    match (
        std::fs::read_link(format!("/proc/{pid}/ns/mnt")),
        std::fs::read_link("/proc/self/ns/mnt"),
    ) {
        (Ok(run), Ok(host)) => run != host,
        _ => false,
    }
}

/// The view directory left under `home` by the Run whose process id is `pid`.
fn view_dir_for(home: &std::path::Path, pid: u32) -> Option<std::path::PathBuf> {
    let prefix = format!("agentbox-view-{pid}-");
    let views = home.join(".local/share/agentbox/views");
    std::fs::read_dir(views)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
}

#[test]
fn filtered_view_is_private_to_the_run() {
    let fixture = Fixture::new();

    let mut child = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "/bin/sleep", "30"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentbox");
    let pid = child.id();

    assert!(
        wait_for_mount(pid, Duration::from_secs(10)),
        "the filtered view for pid {pid} must be mounted inside its namespace while the run is alive"
    );
    if has_private_namespace(pid) {
        assert!(
            !view_in_host_mounts(pid),
            "the filtered view for pid {pid} must not appear in the host mount table"
        );
    } else {
        eprintln!(
            "note: unprivileged user namespaces unavailable; the Run used the host mount namespace"
        );
    }

    child.kill().expect("kill agentbox with SIGKILL");
    let _ = child.wait();
}

#[test]
fn killing_agentbox_leaves_no_view_behind() {
    let fixture = Fixture::new();

    let mut child = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "/bin/sleep", "30"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentbox");
    let pid = child.id();

    assert!(
        wait_for_mount(pid, Duration::from_secs(10)),
        "the filtered view for pid {pid} must be mounted while the run is alive"
    );
    let view_dir = view_dir_for(&fixture.home, pid).expect("the view directory must exist");
    child.kill().expect("kill agentbox with SIGKILL");
    let _ = child.wait();

    // A killed Run must never expose its view through the host mount table.
    assert!(
        !view_in_host_mounts(pid),
        "a SIGKILLed agentbox must not expose its view in the host mount table"
    );
    // The next Run sweeps the empty directory the killed Run left behind.
    let output = fixture.run(&[], &["/bin/true"]);
    assert!(
        output.status.success(),
        "the sweep Run must succeed: {}",
        common::stderr(&output)
    );
    assert!(
        poll_until(|| !view_dir.exists()),
        "the next Run must sweep the stale view directory {}",
        view_dir.display()
    );
}

#[test]
fn killing_the_run_kills_the_whole_process_tree() {
    assert_proc_is_readable();
    let fixture = Fixture::new();
    let token = unique_token();
    let script_path = fixture.path("loop.sh");
    std::fs::write(
        &script_path,
        format!("python3 -c 'import time; time.sleep(300)' {token} &\nwhile :; do sleep 1; done\n"),
    )
    .expect("write the loop script");

    let mut child = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "sh"])
        .arg(&script_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentbox");

    assert!(
        poll_until(|| !processes_matching(&token).is_empty()),
        "the long-lived grandchild must start before the run is killed"
    );

    child.kill().expect("kill agentbox");
    let status = child.wait().expect("wait for the killed agentbox");
    assert!(!status.success(), "the killed run must not report success");

    assert!(
        poll_until(|| processes_matching(&token).is_empty()),
        "no process carrying the token may survive the killed run; still alive: {:?}",
        processes_matching(&token)
    );
}

fn spawn_backend_run(
    fixture: &Fixture,
    backend: &str,
    extra: &[&str],
    script_path: &std::path::Path,
) -> std::process::Child {
    fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", backend])
        .args(extra)
        .args(["--", "sh"])
        .arg(script_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentbox")
}

fn token_loop_script(marker: &std::path::Path, token: &str) -> String {
    format!(
        "printf started > {marker}\n\
         python3 -c 'import time; time.sleep(300)' {token} &\n\
         while :; do sleep 1; done\n",
        marker = sh_quote(marker),
        token = token,
    )
}

#[test]
fn timeout_kills_the_whole_process_tree_on_each_explicit_backend() {
    assert_proc_is_readable();
    for backend in ["bubblewrap", "landlock"] {
        let fixture = new_visible();
        let token = unique_token();
        let marker = fixture.path("marker.txt");
        let script_path = fixture.path("loop.sh");
        std::fs::write(&script_path, token_loop_script(&marker, &token))
            .expect("write the loop script");

        let mut child = spawn_backend_run(&fixture, backend, &["--timeout", "2"], &script_path);
        assert!(
            poll_until(|| !processes_matching(&token).is_empty()),
            "{backend}: the long-lived grandchild must start before the timeout"
        );
        let status = child.wait().expect("wait for agentbox to exit");
        assert_eq!(
            status.code(),
            Some(TIMEOUT_EXIT),
            "{backend}: timeout must exit {TIMEOUT_EXIT}"
        );
        assert!(marker.exists(), "{backend}: the marker must survive");
        assert!(
            poll_until(|| processes_matching(&token).is_empty()),
            "{backend}: no process carrying the token may survive the timeout"
        );
    }
}

#[test]
fn killing_the_run_kills_the_whole_process_tree_on_each_explicit_backend() {
    assert_proc_is_readable();
    for backend in ["bubblewrap", "landlock"] {
        let fixture = new_visible();
        let token = unique_token();
        let script_path = fixture.path("loop.sh");
        std::fs::write(
            &script_path,
            format!(
                "python3 -c 'import time; time.sleep(300)' {token} &\nwhile :; do sleep 1; done\n"
            ),
        )
        .expect("write the loop script");

        let mut child = spawn_backend_run(&fixture, backend, &[], &script_path);
        assert!(
            poll_until(|| !processes_matching(&token).is_empty()),
            "{backend}: the long-lived grandchild must start before the kill"
        );
        child.kill().expect("kill agentbox");
        let status = child.wait().expect("wait for the killed agentbox");
        assert!(
            !status.success(),
            "{backend}: a killed run must not succeed"
        );
        assert!(
            poll_until(|| processes_matching(&token).is_empty()),
            "{backend}: no process carrying the token may survive the killed run"
        );
    }
}
