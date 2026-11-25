//! Escape test: a run's environment must be scrubbed and its HOME sandbox-local.

mod common;

use common::{stderr, stdout, Fixture, SETUP_ERROR};

#[test]
fn child_environment_is_scrubbed_and_uses_a_sandbox_home() {
    let fixture = Fixture::new();

    let output = fixture
        .agentbox()
        .env("AGENTBOX_TEST_SECRET", "s3cr3t")
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "sh", "-c", "env | sort"])
        .output()
        .expect("run agentbox");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        output.status.success(),
        "the run must succeed: {}",
        stderr(&output)
    );

    let env_dump = stdout(&output);
    assert!(
        !env_dump.contains("s3cr3t"),
        "the parent's secret value must not leak into the child"
    );
    assert!(
        !env_dump.contains("AGENTBOX_TEST_SECRET"),
        "the parent's secret key must not leak into the child"
    );

    // The child starts from an empty environment plus an allowlist.
    for key in ["HOME=", "PATH=", "LANG=", "TERM="] {
        assert!(
            env_dump.lines().any(|line| line.starts_with(key)),
            "the child environment must contain {key}; got:\n{env_dump}"
        );
    }

    let child_home = env_dump
        .lines()
        .find(|line| line.starts_with("HOME="))
        .expect("the child environment must contain HOME")
        .trim_start_matches("HOME=")
        .to_string();

    assert_ne!(
        child_home,
        fixture.home.display().to_string(),
        "the child HOME must be sandbox-local, not the inherited fake HOME"
    );
    assert!(!child_home.is_empty(), "the child HOME must not be empty");
}

#[test]
fn landlock_only_run_also_scrubs_the_environment() {
    let fixture = Fixture::new();
    let output = fixture
        .agentbox()
        .env("AGENTBOX_TEST_SECRET", "s3cr3t")
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--backend", "landlock", "--", "sh", "-c", "env | sort"])
        .output()
        .expect("run agentbox");

    assert!(
        output.status.success(),
        "the Landlock-only run must succeed: {}",
        stderr(&output)
    );
    let env_dump = stdout(&output);
    assert!(
        !env_dump.contains("AGENTBOX_TEST_SECRET") && !env_dump.contains("s3cr3t"),
        "the Landlock backend must not leak the parent secret: {env_dump}"
    );
    let child_home = env_dump
        .lines()
        .find(|line| line.starts_with("HOME="))
        .expect("the child environment must contain HOME")
        .trim_start_matches("HOME=");
    assert_ne!(
        child_home,
        fixture.home.display().to_string(),
        "the child HOME must be sandbox-local"
    );
}
