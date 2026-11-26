//! Hostile tests for resource limits and budget guards. Every run uses a fake
//! HOME and a throwaway project; no test touches real secrets or the network.

mod common;

use common::{stderr, stdout, Fixture, LIMIT_EXIT, SETUP_ERROR, TIMEOUT_EXIT};

fn assert_limit(output: &std::process::Output, label: &str) {
    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(output)
    );
    assert_eq!(
        output.status.code(),
        Some(LIMIT_EXIT),
        "{label} must exit with the limit code: {}",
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
    let fixture = Fixture::new();
    let output = fixture.run(&["--cpu-limit", "1"], &["sh", "-c", "while :; do :; done"]);
    assert_limit(&output, "an infinite CPU loop");
}

#[test]
fn a_file_size_limit_stops_a_huge_write() {
    let fixture = Fixture::new();
    let output = fixture.run(
        &["--file-size-limit", "1048576"],
        &["dd", "if=/dev/zero", "of=big.bin", "bs=1M", "count=200"],
    );
    assert_limit(&output, "a huge file write");
    let size = std::fs::metadata(fixture.path("big.bin"))
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        size <= 2 * 1024 * 1024,
        "the file must stay near the cap: {size}"
    );
}

#[test]
fn an_output_limit_stops_a_flood() {
    let fixture = Fixture::new();
    let output = fixture.run(
        &["--output-size-limit", "4096"],
        &["sh", "-c", "while :; do echo spam-spam-spam; done"],
    );
    assert_limit(&output, "an output flood");
}

#[test]
fn a_process_limit_stops_a_fork_bomb() {
    let fixture = Fixture::new();
    let output = fixture.run(
        &["--process-limit", "12", "--max-processes-spawned", "8"],
        &[
            "sh",
            "-c",
            "for i in $(seq 1 100); do sleep 30 & done; wait",
        ],
    );
    assert_limit(&output, "a fork bomb");
}

#[test]
fn a_files_changed_budget_stops_a_write_storm() {
    let fixture = Fixture::new();
    let output = fixture.run(
        &["--max-files-changed", "5"],
        &[
            "sh",
            "-c",
            "for i in $(seq 1 40); do echo x > f$i; done; sleep 5",
        ],
    );
    assert_limit(&output, "a write storm");
}

#[test]
fn a_memory_limit_stops_a_memory_bomb() {
    let fixture = Fixture::new();
    let script = "python3 -c 'import time; b=[]; [ (b.append(bytearray(4*1024*1024)), time.sleep(0.1)) for _ in range(200) ]'";
    let output = fixture.run(&["--memory-limit", "104857600"], &["sh", "-c", script]);
    assert_limit(&output, "a memory bomb");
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
    let fixture = Fixture::new();
    let output = fixture.run(&["--timeout", "1"], &["sleep", "30"]);
    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "{}",
        stderr(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(TIMEOUT_EXIT),
        "a wall timeout must exit 124: {}",
        stderr(&output)
    );
}
