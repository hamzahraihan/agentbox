//! S3 vertical slice: eleven Runs keep ten snapshots per project, `log`
//! lists those snapshots by default, and `--violations` keeps the old feed.

mod common;

use std::path::Path;

use common::{snapshot_run_dirs, stderr, stdout, Fixture, LIMIT_EXIT};

/// The directory name of a snapshot is its run id.
fn run_id(run_dir: &Path) -> String {
    run_dir
        .file_name()
        .expect("a snapshot run directory has a name")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn eleven_runs_keep_ten_snapshots_and_log_lists_them_newest_first() {
    let fixture = Fixture::new();

    // One run at a time, so the retained set after each run is observable.
    let mut created = Vec::new();
    for index in 0..11 {
        let output = fixture.run(&[], &["true"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));

        let runs = snapshot_run_dirs(&fixture.home);
        assert_eq!(
            runs.len(),
            index.min(9) + 1,
            "run {} should leave at most ten snapshots; found {}",
            index + 1,
            runs.len()
        );
        created.push(run_id(&runs[0]));
    }

    let runs = snapshot_run_dirs(&fixture.home);
    let ids: Vec<String> = runs.iter().map(|path| run_id(path)).collect();
    assert_eq!(ids.len(), 10, "exactly ten snapshots must remain: {ids:?}");
    assert!(
        !ids.contains(&created[0]),
        "the oldest run id {} must be pruned: {ids:?}",
        created[0]
    );
    assert_eq!(
        ids,
        created[1..].iter().rev().cloned().collect::<Vec<_>>(),
        "the newest ten run ids must remain, newest first"
    );

    let output = fixture
        .agentbox()
        .args(["log", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        10,
        "log must print one line per snapshot: {text}"
    );

    let mut logged = Vec::new();
    for line in &lines {
        let value: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|err| panic!("invalid JSON line {line}: {err}"));
        assert_eq!(
            value.get("kind").and_then(|kind| kind.as_str()),
            Some("snapshot"),
            "default log lines must be snapshots: {line}"
        );
        for field in ["run_id", "project", "started_at", "head", "backend"] {
            assert!(
                value.get(field).is_some(),
                "snapshot line is missing {field}: {line}"
            );
        }
        assert_eq!(
            value.get("project").and_then(|field| field.as_str()),
            fixture.project.to_str(),
            "snapshot must name the canonical project: {line}"
        );
        assert!(
            value
                .get("started_at")
                .and_then(|field| field.as_u64())
                .is_some(),
            "started_at must be a unix timestamp: {line}"
        );
        logged.push(
            value
                .get("run_id")
                .and_then(|field| field.as_str())
                .unwrap_or_else(|| panic!("run_id must be a string: {line}"))
                .to_owned(),
        );
    }
    assert_eq!(logged, ids, "log must list snapshots newest first");
    assert!(
        logged.windows(2).all(|pair| pair[0] > pair[1]),
        "run ids in the log must be strictly descending: {logged:?}"
    );

    // `--violations --tail` keeps the pre-S3 behavior: a limit hit is still
    // reported there, and snapshots are not mixed into that feed.
    let hit = fixture.run(&["--cpu-limit", "1"], &["sh", "-c", "while :; do :; done"]);
    assert_eq!(hit.status.code(), Some(LIMIT_EXIT), "{}", stderr(&hit));
    let output = fixture
        .agentbox()
        .arg("log")
        .arg("--project")
        .arg(&fixture.project)
        .args(["--violations", "--tail"])
        .output()
        .expect("the agentbox binary must run");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("CPU limit"), "{text}");
    assert!(
        text.contains(&fixture.project.to_string_lossy().into_owned()),
        "{text}"
    );
    assert!(!text.contains("\"kind\":\"snapshot\""), "{text}");
}
