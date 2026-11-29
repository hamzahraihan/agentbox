//! Learning mode produces reviewable, evidence-backed Policy suggestions.

mod common;

use std::path::PathBuf;

use common::{daemon_state_dir, stderr, stdout, Fixture};

fn learn(fixture: &Fixture) -> (std::process::Output, Vec<serde_json::Value>) {
    let output = fixture
        .agentbox()
        .args(["learn", "--project"])
        .arg(&fixture.project)
        .output()
        .expect("the agentbox binary must run");
    let records = stdout(&output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("invalid learn record {line:?}: {err}"))
        })
        .collect();
    (output, records)
}

fn seed_journal(fixture: &Fixture, run_id: &str, lines: &[serde_json::Value]) -> PathBuf {
    let project = fixture.project.canonicalize().expect("canonical project");
    let dir = daemon_state_dir(&fixture.home, &project, run_id);
    std::fs::create_dir_all(&dir).expect("create daemon state dir");
    let text: String = lines
        .iter()
        .map(|value| serde_json::to_string(value).expect("serialize event"))
        .map(|line| format!("{line}\n"))
        .collect();
    let path = dir.join("journal.jsonl");
    std::fs::write(&path, text).expect("write journal");
    path
}

fn seed_violations(fixture: &Fixture, kinds: &[&str]) {
    let path = fixture.home.join(".config/agentbox/violations.jsonl");
    std::fs::create_dir_all(path.parent().expect("violation log parent"))
        .expect("create config dir");
    let project = fixture.project.canonicalize().expect("canonical project");
    let text: String = kinds
        .iter()
        .map(|kind| {
            serde_json::json!({
                "ts": 1,
                "project": project.to_string_lossy(),
                "kind": kind,
            })
            .to_string()
        })
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(path, text).expect("write violation log");
}

#[test]
fn learn_suggests_allow_dotenv_from_an_observable_denial() {
    let fixture = Fixture::new();
    seed_journal(
        &fixture,
        "20000000000000000000-1",
        &[serde_json::json!({
            "version": 1,
            "type": "denied",
            "path": ".env.secret",
            "kind": "hidden .env* path",
            "policy_change": "allow_dotenv",
        })],
    );

    let (output, records) = learn(&fixture);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        records.iter().any(|value| {
            value.get("source").and_then(|v| v.as_str()) == Some("denied")
                && value.get("policy_change").and_then(|v| v.as_str()) == Some("allow_dotenv")
        }),
        "learn must suggest the observed one-Run opt-out: {records:?}"
    );
}

#[test]
fn learn_suggests_bundled_stack_hosts() {
    let fixture = Fixture::new();
    let (output, records) = learn(&fixture);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        records.iter().any(|value| {
            value.get("source").and_then(|v| v.as_str()) == Some("stack")
                && value.get("policy_change").and_then(|v| v.as_str()) == Some("stack")
                && value.get("proposed_value").and_then(|v| v.as_str()) == Some("rust")
                && value
                    .get("rationale")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .contains("index.crates.io")
        }),
        "learn must suggest a bundled stack template: {records:?}"
    );
}

#[test]
fn learn_suggests_bundled_preset_agents() {
    let fixture = Fixture::new();
    let (output, records) = learn(&fixture);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        records.iter().any(|value| {
            value.get("source").and_then(|v| v.as_str()) == Some("preset")
                && value.get("policy_change").and_then(|v| v.as_str()) == Some("agent")
                && value.get("proposed_value").and_then(|v| v.as_str()) == Some("claude-code")
                && value
                    .get("rationale")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .contains("api.anthropic.com")
        }),
        "learn must suggest a bundled agent preset: {records:?}"
    );
}

#[test]
fn learn_states_that_silent_denials_are_not_inferred() {
    let fixture = Fixture::new();
    seed_violations(&fixture, &["silent EACCES"]);
    let (output, records) = learn(&fixture);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        records.iter().any(|value| {
            value.get("kind").and_then(|v| v.as_str()) == Some("limitations")
                && value
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .contains("silent EACCES")
        }),
        "learn must state the silent-denial limit: {records:?}"
    );
    assert!(
        !records.iter().any(|value| {
            value.get("source").is_some()
                && serde_json::to_string(value)
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains("eacces")
        }),
        "no suggestion may claim to infer silent EACCES: {records:?}"
    );
}

#[test]
fn learn_does_not_modify_policy_or_start_a_run() {
    let fixture = Fixture::new();
    let config = fixture.home.join(".config/agentbox/config.toml");
    std::fs::create_dir_all(config.parent().expect("config parent")).expect("create config dir");
    let original = b"[proxy]\nallow = [\"api.example.com\"]\n";
    std::fs::write(&config, original).expect("write config");
    seed_journal(
        &fixture,
        "20000000000000000000-2",
        &[serde_json::json!({
            "version": 1,
            "type": "denied",
            "path": ".env.secret",
            "kind": "hidden .env* path",
            "policy_change": "allow_dotenv",
        })],
    );

    let (output, records) = learn(&fixture);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        std::fs::read(&config).expect("read config after learn"),
        original,
        "learn must never rewrite the Policy file"
    );
    assert!(
        !fixture
            .home
            .join(".local/share/agentbox/snapshots")
            .exists(),
        "learn must not start a Run or capture a Snapshot"
    );
    assert!(
        !fixture.home.join(".local/share/agentbox/overlays").exists(),
        "learn must not create an Overlay"
    );
    assert!(
        records.iter().any(|value| {
            value.get("kind").and_then(|v| v.as_str()) == Some("limitations")
                && value
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .contains("explicit approval")
        }),
        "learn must state that suggestions are not applied automatically: {records:?}"
    );
}

#[test]
fn learn_maps_a_recorded_limit_hit_to_its_limit() {
    let fixture = Fixture::new();
    seed_violations(&fixture, &["timeout"]);
    let (output, records) = learn(&fixture);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        records.iter().any(|value| {
            value.get("source").and_then(|v| v.as_str()) == Some("limit_hit")
                && value.get("policy_change").and_then(|v| v.as_str()) == Some("timeout")
        }),
        "learn must map an observable limit hit: {records:?}"
    );
}
