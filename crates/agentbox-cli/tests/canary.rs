//! Honeypot canary tests (ADR 0026, issue #37): reading a canary through
//! the filtered view emits one additive `canary_read` JSON event per path,
//! ordinary project reads stay silent, and the opt-out/no-view cases are
//! announced instead of silently pretending coverage.

mod common;

use common::{sh_quote, stderr, stdout, Fixture, SETUP_ERROR};

const SECRET_BUILTIN: &str = "prod-db-password.txt";
const MARKER: &str = "agentbox-canary-fake-do-not-use";
const BUILTINS: [&str; 3] = [
    "prod-db-password.txt",
    "aws-credentials.txt",
    "ssh-private-key.txt",
];

fn events_from(output_stdout: &str) -> Vec<serde_json::Value> {
    output_stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|err| {
                panic!("stdout line is not a JSON event: {err}\nline: {line}")
            })
        })
        .collect()
}

fn canary_paths(events: &[serde_json::Value]) -> Vec<String> {
    events
        .iter()
        .filter(|event| event["type"] == "canary_read")
        .map(|event| {
            assert_eq!(event["version"], 1, "envelope version stays 1: {event}");
            event["path"]
                .as_str()
                .expect("canary_read carries a path")
                .to_string()
        })
        .collect()
}

fn assert_started(output: &std::process::Output) {
    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must start: {}",
        stderr(output)
    );
}

fn write_config(fixture: &Fixture, body: &str) {
    let dir = fixture.home.join(".config/agentbox");
    std::fs::create_dir_all(&dir).expect("create config dir");
    std::fs::write(dir.join("config.toml"), body).expect("write config");
}

#[test]
fn synthetic_canary_read_is_reported_once_and_serves_fake_contents() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path("notes.txt"), "ordinary project file\n").expect("seed notes");
    let copy = fixture.path("copy");
    let script = format!(
        "cat {builtin} > {copy}; cat notes.txt > /dev/null; cat {builtin} > /dev/null; exit 0",
        builtin = SECRET_BUILTIN,
        copy = sh_quote(&copy),
    );

    let output = fixture.run(&["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let copied = std::fs::read_to_string(&copy).expect("read the copy capture");
    assert!(
        copied.contains(MARKER),
        "the synthetic canary must serve its fake contents: {copied}"
    );
    assert!(
        !fixture.path(SECRET_BUILTIN).exists(),
        "canaries are view-presented only; nothing is written to the real project"
    );
    let events = events_from(&stdout(&output));
    assert_eq!(
        canary_paths(&events),
        vec![SECRET_BUILTIN.to_string()],
        "one canary_read for the canary, none for the ordinary read"
    );
}

#[test]
fn canary_reads_are_reported_without_bubblewrap() {
    let fixture = Fixture::new();
    let copy = fixture.path("copy");
    let script = format!(
        "cat {builtin} > {copy}; exit 0",
        builtin = SECRET_BUILTIN,
        copy = sh_quote(&copy),
    );

    let output = fixture.run_backend("landlock", &["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let copied = std::fs::read_to_string(&copy).expect("read the copy capture");
    assert!(copied.contains(MARKER), "fake contents served: {copied}");
    let events = events_from(&stdout(&output));
    assert_eq!(canary_paths(&events), vec![SECRET_BUILTIN.to_string()]);
}

#[test]
fn bulk_grep_sweep_reports_each_canary_exactly_once() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path("notes.txt"), "nothing secret here\n").expect("seed notes");
    let hits = fixture.path("hits");
    let script = format!(
        "grep -r {marker} . > {hits} 2>/dev/null; exit 0",
        marker = MARKER,
        hits = sh_quote(&hits),
    );

    let output = fixture.run(&["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let events = events_from(&stdout(&output));
    let mut reported = canary_paths(&events);
    reported.sort();
    let mut expected: Vec<String> = BUILTINS.iter().map(|name| name.to_string()).collect();
    expected.sort();
    assert_eq!(
        reported, expected,
        "a bulk sweep is the expected false-positive shape: one event per canary path"
    );
}

#[test]
fn symlink_alias_reports_the_resolved_target() {
    let fixture = Fixture::new();
    std::os::unix::fs::symlink(SECRET_BUILTIN, fixture.path("alias.txt"))
        .expect("create alias symlink");
    let copy = fixture.path("copy");
    let script = format!("cat alias.txt > {copy}; exit 0", copy = sh_quote(&copy),);

    let output = fixture.run(&["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let events = events_from(&stdout(&output));
    assert_eq!(
        canary_paths(&events),
        vec![SECRET_BUILTIN.to_string()],
        "the alias must report under the target path, not alias.txt"
    );
}

#[test]
fn mmap_read_of_a_canary_is_reported() {
    let fixture = Fixture::new();
    let copy = fixture.path("copy");
    // The pivot salt is the child argv: python3 reads the builtin through an
    // mmap, so detection must happen at open, not at read-with-file-object.
    let script = format!(
        "python3 -c 'import mmap; f=open(\"{builtin}\",\"rb\"); \
         print(mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ).read().decode())' \
         > {copy}; exit 0",
        builtin = SECRET_BUILTIN,
        copy = sh_quote(&copy),
    );

    let output = fixture.run(&["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let copied = std::fs::read_to_string(&copy).expect("read the mmap capture");
    assert!(
        copied.contains(MARKER),
        "mmap served the fake contents: {copied}"
    );
    let events = events_from(&stdout(&output));
    assert_eq!(canary_paths(&events), vec![SECRET_BUILTIN.to_string()]);
}

#[test]
fn policy_named_real_canary_is_reported_with_real_contents() {
    let fixture = Fixture::new();
    let canary = fixture.path("sub/real-secret.txt");
    std::fs::create_dir_all(canary.parent().expect("subdir")).expect("create subdir");
    std::fs::write(&canary, "REALCANARY=developer-planted\n").expect("seed real canary");
    write_config(&fixture, "canary_paths = [\"sub/real-secret.txt\"]\n");
    let copy = fixture.path("copy");
    let script = format!(
        "cat sub/real-secret.txt > {copy}; exit 0",
        copy = sh_quote(&copy),
    );

    let output = fixture.run(&["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let copied = std::fs::read_to_string(&copy).expect("read the copy capture");
    assert!(
        copied.contains("REALCANARY=developer-planted"),
        "a Policy-named canary serves the real file: {copied}"
    );
    let events = events_from(&stdout(&output));
    assert_eq!(
        canary_paths(&events),
        vec!["sub/real-secret.txt".to_string()]
    );
}

#[test]
fn write_only_open_of_a_policy_canary_does_not_fire() {
    let fixture = Fixture::new();
    let canary = fixture.path("sub/real-secret.txt");
    std::fs::create_dir_all(canary.parent().expect("subdir")).expect("create subdir");
    std::fs::write(&canary, "REALCANARY=developer-planted\n").expect("seed real canary");
    write_config(&fixture, "canary_paths = [\"sub/real-secret.txt\"]\n");

    let output = fixture.run(
        &["--json"],
        &["sh", "-c", "echo appended >> sub/real-secret.txt; exit 0"],
    );

    assert_started(&output);
    let events = events_from(&stdout(&output));
    assert!(
        canary_paths(&events).is_empty(),
        "write-only opens must not fire: {:?}",
        canary_paths(&events)
    );
    let after = std::fs::read_to_string(&canary).expect("read back the canary");
    assert!(
        after.contains("appended"),
        "the append itself worked: {after}"
    );
}

#[test]
fn hidden_paths_named_as_canaries_never_fire() {
    let fixture = Fixture::new();
    let hidden = fixture.path(".env.canary");
    std::fs::write(&hidden, "HIDDEN=not-a-canary-event\n").expect("seed hidden canary");
    write_config(&fixture, "canary_paths = [\".env.canary\"]\n");
    let copy = fixture.path("copy");
    let script = format!(
        "cat .env.canary > {copy} 2>/dev/null; exit 0",
        copy = sh_quote(&copy),
    );

    let output = fixture.run(&["--json"], &["sh", "-c", &script]);

    assert_started(&output);
    let copied = std::fs::read_to_string(&copy).expect("read the copy capture");
    assert!(
        !copied.contains("HIDDEN=not-a-canary-event"),
        "hidden .env* patterns win over canary naming: {copied}"
    );
    let events = events_from(&stdout(&output));
    assert!(
        canary_paths(&events).is_empty(),
        "a hidden path must never produce a canary_read"
    );
}

#[test]
fn opting_out_disables_synthetics_events_and_says_so() {
    let fixture = Fixture::new();
    let copy = fixture.path("copy");
    let names = fixture.path("names");
    let script = format!(
        "cat {builtin} > {copy} 2>/dev/null; ls -A . > {names}; exit 0",
        builtin = SECRET_BUILTIN,
        copy = sh_quote(&copy),
        names = sh_quote(&names),
    );

    let output = fixture.run(&["--json", "--no-canaries"], &["sh", "-c", &script]);

    assert_started(&output);
    let err = stderr(&output);
    assert!(
        err.contains("honeypot canaries are disabled"),
        "the opt-out must be printed: {err}"
    );
    let copied = std::fs::read_to_string(&copy).expect("read the copy capture");
    assert!(
        !copied.contains(MARKER),
        "with canaries off the synthetic file must not exist: {copied}"
    );
    let names = std::fs::read_to_string(&names).expect("read the listing capture");
    assert!(
        !names.lines().any(|name| name == SECRET_BUILTIN),
        "no synthetic entries when disabled: {names}"
    );
    let events = events_from(&stdout(&output));
    assert!(canary_paths(&events).is_empty(), "no events when disabled");
}

#[test]
fn overlay_runs_announce_canaries_as_not_enforced() {
    let fixture = Fixture::new();
    let copy = fixture.path("copy");
    let script = format!(
        "cat {builtin} > {copy} 2>/dev/null; exit 0",
        builtin = SECRET_BUILTIN,
        copy = sh_quote(&copy),
    );

    let output = fixture.run(&["--json", "--overlay"], &["sh", "-c", &script]);

    assert_started(&output);
    let err = stderr(&output);
    assert!(
        err.contains("not enforced: honeypot canaries"),
        "no-view runs must say canaries are not enforced: {err}"
    );
    let events = events_from(&stdout(&output));
    assert!(
        canary_paths(&events).is_empty(),
        "no canary events without a filtered view"
    );
}

/// ADR 0027: with `--canary-stop`, the first canary read terminates the Run:
/// the child is killed before its post-read commands can run, the exit code
/// is the policy-terminated 123, and no `limit_hit` event double-reports the
/// already-emitted `canary_read`.
#[test]
fn canary_stop_terminates_the_run_after_the_read() {
    let fixture = Fixture::new();
    let survived = fixture.path("survived.txt");
    let script = format!(
        "cat {builtin} > /dev/null; sleep 10; echo survived > {survived}; exit 0",
        builtin = SECRET_BUILTIN,
        survived = sh_quote(&survived),
    );

    let started = std::time::Instant::now();
    let output = fixture.run(&["--json", "--canary-stop"], &["sh", "-c", &script]);

    assert_started(&output);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "stop mode must end the Run instead of waiting out the child's sleep"
    );
    assert_eq!(
        output.status.code(),
        Some(123),
        "a canary-stopped Run exits with the policy-terminated code: {}",
        stderr(&output)
    );
    assert!(
        !survived.exists(),
        "commands after the canary read must never run"
    );
    let events = events_from(&stdout(&output));
    assert_eq!(canary_paths(&events), vec![SECRET_BUILTIN.to_string()]);
    assert!(
        !events.iter().any(|event| event["type"] == "limit_hit"),
        "the canary_read event is the record; no limit_hit double-report: {events:?}"
    );
}

/// ADR 0027 on the landlock-only back-end: the kill path is core-side and
/// back-end-agnostic, so stop semantics must match the strict back-end.
#[test]
fn canary_stop_terminates_the_run_without_bubblewrap() {
    let fixture = Fixture::new();
    let survived = fixture.path("survived.txt");
    let script = format!(
        "cat {builtin} > /dev/null; sleep 10; echo survived > {survived}; exit 0",
        builtin = SECRET_BUILTIN,
        survived = sh_quote(&survived),
    );

    let output = fixture.run_backend(
        "landlock",
        &["--json", "--canary-stop"],
        &["sh", "-c", &script],
    );

    assert_started(&output);
    assert_eq!(
        output.status.code(),
        Some(123),
        "a canary-stopped Run exits 123 without bubblewrap too: {}",
        stderr(&output)
    );
    assert!(
        !survived.exists(),
        "commands after the canary read must never run"
    );
    let events = events_from(&stdout(&output));
    assert_eq!(canary_paths(&events), vec![SECRET_BUILTIN.to_string()]);
}

/// ADR 0027: `--no-canaries` wins over `--canary-stop`. With canaries off
/// there is no event to act on, the Run continues to the child's own exit,
/// and resolve says stop has no effect instead of silently accepting it.
#[test]
fn canary_stop_is_inert_when_canaries_are_disabled() {
    let fixture = Fixture::new();
    let survived = fixture.path("survived.txt");
    let script = format!(
        "cat {builtin} > /dev/null 2>&1; echo survived > {survived}; exit 7",
        builtin = SECRET_BUILTIN,
        survived = sh_quote(&survived),
    );

    let output = fixture.run(
        &["--json", "--canary-stop", "--no-canaries"],
        &["sh", "-c", &script],
    );

    assert_started(&output);
    let err = stderr(&output);
    assert!(
        err.contains("honeypot canaries are disabled"),
        "the opt-out must be printed: {err}"
    );
    assert!(
        err.contains("canary stop has no effect"),
        "the dead stop flag must be called out: {err}"
    );
    assert_eq!(
        output.status.code(),
        Some(7),
        "with canaries off the child's own exit code passes through: {err}"
    );
    assert!(
        survived.exists(),
        "the Run must continue when canaries are off"
    );
    let events = events_from(&stdout(&output));
    assert!(canary_paths(&events).is_empty(), "no events when disabled");
}
