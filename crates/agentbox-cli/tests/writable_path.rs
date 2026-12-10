//! `--writable-path` binds a caller-supplied directory writable at its real
//! absolute path inside the sandbox, in addition to the project, and the
//! default stays read-only outside the project and the sandbox home.

mod common;

use std::fs;
use std::path::PathBuf;

use tempfile::TempDir;

use common::{stderr, stdout, Fixture, SETUP_ERROR};

/// A state root under `/var/tmp`, because bubblewrap mounts a private `/tmp`
/// that would hide a directory created there.
fn state_root() -> (TempDir, PathBuf) {
    let root = tempfile::Builder::new()
        .prefix("agentbox-writable-path-test-")
        .tempdir_in("/var/tmp")
        .expect("create the state root");
    let state = root.path().join("state");
    (root, state)
}

#[test]
fn writable_path_persists_across_runs() {
    let fixture = Fixture::new();
    let (_root, state) = state_root();
    let state_arg = state.to_str().expect("--writable-path must be UTF-8");

    let append = &[
        "sh",
        "-c",
        "printf 'run\\n' >> \"$1/log.txt\"; grep -c . \"$1/log.txt\"",
        "sh",
        state_arg,
    ];

    let first = fixture.run(&["--writable-path", state_arg], append);
    assert_ne!(
        first.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&first)
    );
    assert!(
        first.status.success(),
        "the first run must succeed: {}",
        stderr(&first)
    );
    assert!(
        stderr(&first).contains("policy opt-out: writable paths outside the project"),
        "widening writes outside the project must be announced: {}",
        stderr(&first)
    );
    assert_eq!(stdout(&first).trim(), "1", "one line after the first run");
    assert_eq!(
        fs::read_to_string(state.join("log.txt")).expect("state survives on the host"),
        "run\n",
        "a caller-supplied writable path is created if missing and kept"
    );

    let second = fixture.run(&["--writable-path", state_arg], append);
    assert!(
        second.status.success(),
        "the second run must succeed: {}",
        stderr(&second)
    );
    assert_eq!(
        stdout(&second).trim(),
        "2",
        "the second run must append to the first run's state"
    );
}

#[test]
fn writable_path_defaults_read_only() {
    let fixture = Fixture::new();
    let (_root, state) = state_root();
    let state_arg = state.to_str().expect("state path must be UTF-8");
    fs::create_dir_all(&state).expect("create the state dir");

    let run = fixture.run(
        &[],
        &[
            "sh",
            "-c",
            "printf 'run\\n' >> \"$1/log.txt\"",
            "sh",
            state_arg,
        ],
    );
    assert_ne!(
        run.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&run)
    );
    assert!(
        !run.status.success(),
        "without --writable-path the write outside the project must be denied"
    );
    assert!(
        !state.join("log.txt").exists(),
        "no file may appear without the flag"
    );
}

#[test]
fn writable_path_refuses_filesystem_root() {
    let fixture = Fixture::new();

    let run = fixture.run(&["--writable-path", "/"], &["sh", "-c", "true"]);
    assert_eq!(
        run.status.code(),
        Some(SETUP_ERROR),
        "binding the filesystem root writable must be refused at setup: {}",
        stderr(&run)
    );
}

#[test]
fn writable_path_refuses_root_spellings_and_symlinks() {
    let fixture = Fixture::new();
    let (root, _state) = state_root();
    let link = root.path().join("root-link");
    std::os::unix::fs::symlink("/", &link).expect("create the root symlink");
    let link_arg = link.to_str().expect("the symlink path must be UTF-8");

    for candidate in ["/.", link_arg] {
        let run = fixture.run(&["--writable-path", candidate], &["sh", "-c", "true"]);
        assert_eq!(
            run.status.code(),
            Some(SETUP_ERROR),
            "root spelling {candidate} must be refused at setup: {}",
            stderr(&run)
        );
    }
}

#[test]
fn writable_path_refuses_home_directory() {
    let fixture = Fixture::new();
    let home_arg = fixture.home.to_str().expect("HOME must be UTF-8");

    let run = fixture.run(&["--writable-path", home_arg], &["sh", "-c", "true"]);
    assert_eq!(
        run.status.code(),
        Some(SETUP_ERROR),
        "binding the user home directory writable must be refused at setup: {}",
        stderr(&run)
    );
}

#[test]
fn writable_path_persists_landlock_only() {
    let fixture = Fixture::new();
    let (_root, state) = state_root();
    let state_arg = state.to_str().expect("--writable-path must be UTF-8");

    let run = fixture.run_backend(
        "landlock",
        &["--writable-path", state_arg],
        &[
            "sh",
            "-c",
            "printf 'run\\n' >> \"$1/log.txt\"; grep -c . \"$1/log.txt\"",
            "sh",
            state_arg,
        ],
    );
    assert_ne!(
        run.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&run)
    );
    assert!(
        run.status.success(),
        "the landlock-only run must succeed: {}",
        stderr(&run)
    );
    assert_eq!(
        fs::read_to_string(state.join("log.txt")).expect("state survives on the host"),
        "run\n",
        "a caller-supplied writable path is kept under the landlock backend too"
    );
}

#[test]
fn writable_path_cannot_be_set_in_config() {
    let fixture = Fixture::new();
    let (_root, state) = state_root();
    let state_arg = state.to_str().expect("state path must be UTF-8");
    let config_dir = fixture.home.join(".config").join("agentbox");
    fs::create_dir_all(&config_dir).expect("create the config dir");
    fs::write(
        config_dir.join("config.toml"),
        format!("writable_paths = [\"{state_arg}\"]\n"),
    )
    .expect("write the config");

    let run = fixture.run(
        &[],
        &[
            "sh",
            "-c",
            "printf 'run\\n' > \"$1/log.txt\"",
            "sh",
            state_arg,
        ],
    );
    assert_eq!(
        run.status.code(),
        Some(SETUP_ERROR),
        "writable_paths is CLI-only; the config key must be refused: {}",
        stderr(&run)
    );
    assert!(
        !state.join("log.txt").exists(),
        "no file may appear from a config-supplied writable path"
    );
}
