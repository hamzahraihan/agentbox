//! Committed benchmark harness for the agentbox CLI.
//!
//! Every measurement drives the real `agentbox` binary as a subprocess against
//! a throwaway project and fake `HOME` under `/var/tmp`. The timed region covers
//! the whole public path: policy resolution, filtered-view mount, snapshot
//! capture, backend setup, child exec and teardown. Nothing is timed in-process
//! and no stub stands in for the CLI.
//!
//! Run with `cargo bench -p agentbox-cli --bench run_bench`. The harness is
//! opt-in: plain `cargo test` does not execute it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Measured repetitions after one discarded warm-up run.
const REPETITIONS: usize = 7;

/// Number of files in the snapshot benchmark tree.
const TREE_FILES: usize = 64;

/// Number of stdout lines the JSON benchmark child emits. Large enough that the
/// per-event serialization and pipe cost, not process startup, dominates the
/// rate; small enough to stay well under the default output-size limit.
const JSON_LINES: usize = 20_000;

/// One timed invocation: wall time and the number of work units observed.
struct Measurement {
    elapsed: Duration,
    units: u64,
}

/// A throwaway project plus fake HOME, removed on drop.
struct BenchFixture {
    root: PathBuf,
    project: PathBuf,
    home: PathBuf,
}

impl BenchFixture {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the epoch")
            .as_nanos();
        let root = Path::new("/var/tmp").join(format!(
            "agentbox-bench-{label}-{}-{nanos}",
            std::process::id()
        ));
        let project = root.join("project");
        let home = root.join("fake-home");
        std::fs::create_dir_all(&project).expect("create benchmark project");
        std::fs::create_dir_all(&home).expect("create benchmark HOME");
        Self {
            root,
            project,
            home,
        }
    }

    /// Populate the project with a small, deterministic tree for snapshot capture.
    fn seed_tree(&self) {
        for index in 0..TREE_FILES {
            let dir = self.project.join(format!("dir-{:02}", index % 8));
            std::fs::create_dir_all(&dir).expect("create benchmark tree directory");
            let path = dir.join(format!("file-{index:03}.txt"));
            std::fs::write(&path, format!("benchmark payload {index}\n"))
                .expect("write benchmark tree file");
        }
    }
}

impl Drop for BenchFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Locate the built binary next to its `agentbox-landlock` helper, the same way
/// the integration fixtures do.
fn binary() -> PathBuf {
    let built = PathBuf::from(env!("CARGO_BIN_EXE_agentbox"));
    built
        .ancestors()
        .skip(1)
        .find(|dir| dir.join("agentbox-landlock").is_file() && dir.join("agentbox").is_file())
        .map(|dir| dir.join("agentbox"))
        .unwrap_or(built)
}

/// Run one agentbox invocation and return its wall time and raw output.
fn timed_run(
    fixture: &BenchFixture,
    args: &[&str],
    child: &[&str],
) -> Result<(Duration, Output), String> {
    let mut command = Command::new(binary());
    command.env("HOME", &fixture.home);
    command.current_dir(&fixture.project);
    command.arg("run").arg("--project").arg(&fixture.project);
    command.args(args);
    command.arg("--").args(child);
    let start = Instant::now();
    let output = command
        .output()
        .map_err(|err| format!("spawn agentbox: {err}"))?;
    Ok((start.elapsed(), output))
}

/// Reject a run that did not complete successfully: a benchmark of a failed
/// sandbox would measure the error path instead of the work under test.
fn require_success(output: &Output) -> Result<(), String> {
    match output.status.code() {
        Some(0) => Ok(()),
        code => Err(format!(
            "agentbox exited {code:?}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )),
    }
}

/// Warm up once, then measure `REPETITIONS` invocations and print min, median,
/// max and an aggregate rate.
fn bench<F>(label: &str, unit: &str, mut run: F)
where
    F: FnMut() -> Result<Measurement, String>,
{
    run().unwrap_or_else(|err| panic!("{label}: warm-up failed: {err}"));
    let mut samples = Vec::with_capacity(REPETITIONS);
    for _ in 0..REPETITIONS {
        samples.push(run().unwrap_or_else(|err| panic!("{label}: run failed: {err}")));
    }

    let mut durations: Vec<Duration> = samples.iter().map(|sample| sample.elapsed).collect();
    durations.sort();
    let min = durations[0];
    let median = durations[durations.len() / 2];
    let max = durations[durations.len() - 1];
    let units: u64 = samples.iter().map(|sample| sample.units).sum();
    let total: Duration = samples.iter().map(|sample| sample.elapsed).sum();
    let rate = units as f64 / total.as_secs_f64();
    println!(
        "{label}: min {min:?} median {median:?} max {max:?} (n={}) | {rate:.0} {unit}/s",
        durations.len()
    );
}

fn main() {
    let strict_fixture = BenchFixture::new("strict");
    bench("strict run, empty project", "runs", || {
        let (elapsed, output) =
            timed_run(&strict_fixture, &["--backend", "strict"], &["/bin/true"])?;
        require_success(&output)?;
        Ok(Measurement { elapsed, units: 1 })
    });

    let landlock_fixture = BenchFixture::new("landlock");
    bench("landlock run, empty project", "runs", || {
        let (elapsed, output) = timed_run(
            &landlock_fixture,
            &["--backend", "landlock"],
            &["/bin/true"],
        )?;
        require_success(&output)?;
        Ok(Measurement { elapsed, units: 1 })
    });

    let tree_fixture = BenchFixture::new("tree");
    tree_fixture.seed_tree();
    bench("strict run, 64-file tree", "runs", || {
        let (elapsed, output) = timed_run(&tree_fixture, &["--backend", "strict"], &["/bin/true"])?;
        require_success(&output)?;
        Ok(Measurement { elapsed, units: 1 })
    });

    let json_fixture = BenchFixture::new("json");
    let lines = JSON_LINES.to_string();
    bench(
        &format!("json events, {JSON_LINES} lines"),
        "events",
        || {
            let (elapsed, output) =
                timed_run(&json_fixture, &["--json"], &["/usr/bin/seq", "1", &lines])?;
            require_success(&output)?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut count = 0u64;
            for line in stdout.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let value: serde_json::Value = serde_json::from_str(line)
                    .map_err(|err| format!("invalid JSON event {line:?}: {err}"))?;
                if value.get("version").and_then(|version| version.as_u64()) != Some(1) {
                    return Err(format!("unexpected event version in {line:?}"));
                }
                count += 1;
            }
            Ok(Measurement {
                elapsed,
                units: count,
            })
        },
    );
}
