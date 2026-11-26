//! A running Run keeps its Policy even if the config file changes later.

mod common;

use std::io::Write;

use common::{poll_until, stderr, Fixture};

#[test]
fn changing_the_config_during_a_run_does_not_loosen_that_run() {
    let fixture = Fixture::new();
    std::fs::write(fixture.path(".env.secret"), "SHOULD-NOT-LEAK").expect("create fake secret");

    let marker = fixture.path("started");
    let result = fixture.path("result");
    let script = format!(
        "echo started > {}; while [ -f {} ]; do sleep 0.05; done; cat .env.secret > {} 2>/dev/null || true; echo done > {}",
        marker.display(),
        marker.display(),
        result.display(),
        fixture.path("finished").display()
    );

    let mut command = fixture.agentbox();
    let child = command
        .arg("run")
        .arg("--project")
        .arg(&fixture.project)
        .args(["--timeout", "5"])
        .args(["--", "sh", "-c", &script])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("start agentbox");

    assert!(poll_until(|| marker.exists()), "the child never started");
    let config = fixture
        .home
        .join(".config")
        .join("agentbox")
        .join("config.toml");
    std::fs::create_dir_all(config.parent().expect("config parent")).expect("create config dir");
    let mut file = std::fs::File::create(&config).expect("create config");
    file.write_all(b"allow_dotenv = true\n")
        .expect("write config");
    std::fs::remove_file(&marker).expect("release the child");

    assert!(
        poll_until(|| fixture.path("finished").exists()),
        "the child never finished"
    );
    let output = child.wait_with_output().expect("wait for agentbox");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let contents = std::fs::read_to_string(&result).unwrap_or_default();
    assert!(
        !contents.contains("SHOULD-NOT-LEAK"),
        "a running Policy was loosened: {contents}"
    );
}
