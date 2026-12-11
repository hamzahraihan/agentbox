//! Hostile tests for resource limits and budget guards. Every run uses a fake
//! HOME and a throwaway project; no test touches real secrets or the network.

mod common;

use common::{new_visible, stderr, stdout, Fixture, LIMIT_EXIT, SETUP_ERROR, TIMEOUT_EXIT};

/// Every limit scenario runs on each backend explicitly. A limit that only
/// works under the default strict combination cannot hide a broken layer.
const BACKENDS: [&str; 3] = ["strict", "bubblewrap", "landlock"];

fn assert_started(output: &std::process::Output, backend: &str) {
    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start on {backend}: {}",
        stderr(output)
    );
}

fn assert_limit(output: &std::process::Output, label: &str, backend: &str) {
    assert_started(output, backend);
    assert_eq!(
        output.status.code(),
        Some(LIMIT_EXIT),
        "{label} on {backend} must exit with the limit code: {}",
        stderr(output)
    );
}

fn assert_timeout(output: &std::process::Output, backend: &str) {
    assert_started(output, backend);
    assert_eq!(
        output.status.code(),
        Some(TIMEOUT_EXIT),
        "a wall timeout on {backend} must exit 124: {}",
        stderr(output)
    );
}

#[test]
fn default_limits_do_not_block_normal_work() {
    let fixture = Fixture::new();
    let output = fixture.run(&[], &["sh", "-c", "echo ok > ok.txt && cat ok.txt"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "defaults must leave ordinary work alone: {}",
        stderr(&output)
    );
    assert!(stdout(&output).contains("ok"));
}

#[test]
fn a_cpu_limit_stops_an_infinite_loop() {
    for backend in BACKENDS {
        let fixture = new_visible();
        let output = fixture.run_backend(
            backend,
            &["--cpu-limit", "1"],
            &["sh", "-c", "while :; do :; done"],
        );
        assert_limit(&output, "an infinite CPU loop", backend);
    }
}

#[test]
fn a_file_size_limit_stops_a_huge_write() {
    for backend in BACKENDS {
        let fixture = new_visible();
        // Write through the project path, not the inherited cwd: the
        // landlock-only helper bind-mounts the filtered view over the project
        // after the runner set cwd, so a cwd-relative write would miss the
        // Landlock rule and fail with EACCES before the cap can be hit.
        let target = format!("of={}", fixture.path("big.bin").display());
        let output = fixture.run_backend(
            backend,
            &["--file-size-limit", "1048576"],
            &["dd", "if=/dev/zero", &target, "bs=1M", "count=200"],
        );
        assert_limit(&output, "a huge file write", backend);
        let meta = std::fs::metadata(fixture.path("big.bin")).unwrap_or_else(|err| {
            panic!("big.bin must exist and be readable to verify the cap on {backend}: {err}")
        });
        let size = meta.len();
        assert!(
            size > 0,
            "the child must write data before the cap on {backend}"
        );
        assert!(
            size <= 2 * 1024 * 1024,
            "the file must stay near the 1 MiB cap on {backend}: {size}"
        );
    }
}

#[test]
fn an_output_limit_stops_a_flood() {
    for backend in BACKENDS {
        let fixture = new_visible();
        let output = fixture.run_backend(
            backend,
            &["--output-size-limit", "4096"],
            &["sh", "-c", "while :; do echo spam-spam-spam; done"],
        );
        assert_limit(&output, "an output flood", backend);
    }
}

#[test]
fn a_process_limit_stops_a_fork_bomb() {
    for backend in BACKENDS {
        let fixture = new_visible();
        let output = fixture.run_backend(
            backend,
            &["--process-limit", "12", "--max-processes-spawned", "8"],
            &[
                "sh",
                "-c",
                "for i in $(seq 1 100); do sleep 30 & done; wait",
            ],
        );
        assert_limit(&output, "a fork bomb", backend);
    }
}

#[test]
fn a_files_changed_budget_stops_a_write_storm() {
    for backend in BACKENDS {
        let fixture = new_visible();
        // Same cwd reason as the file-size case: write through the project
        // path so the landlock-only run exercises the budget, not EACCES.
        let project = fixture.project.display().to_string();
        let script = format!("for i in $(seq 1 40); do echo x > {project}/f$i; done; sleep 5");
        let output = fixture.run_backend(
            backend,
            &["--max-files-changed", "5"],
            &["sh", "-c", &script],
        );
        assert_limit(&output, "a write storm", backend);
    }
}

#[test]
fn files_changed_budget_ignores_writes_under_target() {
    for backend in BACKENDS {
        let fixture = new_visible();
        let project = fixture.project.display().to_string();
        let script = format!(
            "mkdir -p {project}/target; for i in $(seq 1 40); do echo x > {project}/target/f$i; done; sleep 5"
        );
        let output = fixture.run_backend(
            backend,
            &["--max-files-changed", "5"],
            &["sh", "-c", &script],
        );
        assert_eq!(
            output.status.code(),
            Some(0),
            "writes under target/ must not trip the files-changed budget ({backend}): {}",
            stderr(&output)
        );
        assert!(
            fixture.path("target/f40").exists(),
            "the child must complete its writes"
        );
    }
}

#[test]
fn a_memory_limit_stops_a_memory_bomb() {
    let script = "python3 -c 'import time; b=[]; [ (b.append(bytearray(4*1024*1024)), time.sleep(0.1)) for _ in range(200) ]'";
    for backend in BACKENDS {
        let fixture = new_visible();
        let output = fixture.run_backend(
            backend,
            &["--memory-limit", "104857600"],
            &["sh", "-c", script],
        );
        assert_limit(&output, "a memory bomb", backend);
    }
}

#[test]
fn an_explicit_zero_makes_a_limit_unlimited() {
    let fixture = Fixture::new();
    let output = fixture.run(&["--memory-limit", "0"], &["sh", "-c", "echo ok"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "an explicit unlimited must allow the run: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("memory limit is unlimited"),
        "weakening a default must be reported: {}",
        stderr(&output)
    );
}

#[test]
fn an_unlimited_process_limit_keeps_the_spawn_budget_unlimited() {
    let fixture = Fixture::new();
    let output = fixture.run(
        &["--process-limit", "0"],
        &["sh", "-c", "for i in $(seq 1 40); do sleep 2 & done; wait"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "explicitly unlimited processes must not tighten the spawned budget: {}",
        stderr(&output)
    );
}

#[test]
fn a_timeout_still_exits_124() {
    for backend in BACKENDS {
        let fixture = new_visible();
        let output = fixture.run_backend(backend, &["--timeout", "1"], &["sleep", "30"]);
        assert_timeout(&output, backend);
    }
}
