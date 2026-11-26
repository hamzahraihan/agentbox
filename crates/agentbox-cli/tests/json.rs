//! Escape test: the `--json` event stream is a versioned public API.
//!
//! The envelope is `{"version":1,"type":"...", ...fields}` with the payload
//! fields flattened at the top level. Every stdout line is one event.

mod common;

use common::{stdout, Fixture, TIMEOUT_EXIT};

/// Parse every non-empty stdout line as one JSON event envelope.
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

#[test]
fn json_events_are_versioned_and_report_the_child_exit_code() {
    let fixture = Fixture::new();

    let output = fixture.run(&["--json"], &["sh", "-c", "echo hi; exit 7"]);
    let raw = stdout(&output);
    let events = events_from(&raw);

    assert_eq!(
        output.status.code(),
        Some(7),
        "the child's own exit code must pass through; stderr: {}",
        common::stderr(&output)
    );
    assert!(!events.is_empty(), "at least one event is expected");

    for event in &events {
        assert_eq!(
            event["version"].as_i64(),
            Some(1),
            "every event must carry version 1: {event}"
        );
    }

    assert!(
        events.iter().any(|event| {
            event["type"].as_str() == Some("stdout")
                && event["text"]
                    .as_str()
                    .is_some_and(|text| text.contains("hi"))
        }),
        "a stdout event must carry the child's output: {raw}"
    );

    let last = events.last().expect("events is non-empty");
    assert_eq!(
        last["type"].as_str(),
        Some("exited"),
        "the final event must be exited"
    );
    assert_eq!(
        last["code"].as_i64(),
        Some(7),
        "the exited event must carry the child's exit code at the top level"
    );
    assert_eq!(
        last["timed_out"].as_bool(),
        Some(false),
        "a normally finished run must not report timed_out"
    );
}

#[test]
fn json_timeout_reports_a_limit_hit_and_a_timed_out_exit() {
    let fixture = Fixture::new();

    let output = fixture.run(&["--json", "--timeout", "1"], &["sleep", "5"]);
    let raw = stdout(&output);
    let events = events_from(&raw);

    assert_eq!(
        output.status.code(),
        Some(TIMEOUT_EXIT),
        "a timeout must exit with {TIMEOUT_EXIT}"
    );

    assert!(
        events
            .iter()
            .any(|event| event["type"].as_str() == Some("limit_hit")),
        "a limit_hit event must be emitted on timeout: {raw}"
    );

    let last = events.last().expect("events is non-empty");
    assert_eq!(
        last["type"].as_str(),
        Some("exited"),
        "the final event must be exited"
    );
    assert_eq!(
        last["timed_out"].as_bool(),
        Some(true),
        "the exited event must report timed_out"
    );
}

#[test]
fn denied_event_is_a_versioned_json_event() {
    let event = agentbox_core::EventEnvelope::new(agentbox_core::Event::Denied {
        path: ".env".to_string(),
        kind: "hidden .env* path".to_string(),
        policy_change: "allow_dotenv".to_string(),
    });
    let value: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&event).expect("serialize")).expect("parse");

    assert_eq!(value["version"].as_i64(), Some(1));
    assert_eq!(value["type"].as_str(), Some("denied"));
    assert_eq!(value["path"].as_str(), Some(".env"));
    assert_eq!(value["kind"].as_str(), Some("hidden .env* path"));
    assert_eq!(value["policy_change"].as_str(), Some("allow_dotenv"));
}
