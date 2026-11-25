//! Positive tests: ordinary tools must keep working inside the project folder.
//!
//! These tests fail if the sandbox is so restrictive that normal agent work
//! becomes impossible, which would make the isolation useless in practice.

mod common;

use std::path::PathBuf;

use common::{sh_quote, stderr, stdout, Fixture};

/// Directory holding the real `cargo` and `rustc` binaries of the installed
/// toolchain, bypassing the rustup shims in `~/.cargo/bin`.
fn toolchain_bin() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let toolchains = home.join(".rustup").join("toolchains");
    for entry in std::fs::read_dir(toolchains).ok()?.flatten() {
        let bin = entry.path().join("bin");
        if bin.join("cargo").is_file() && bin.join("rustc").is_file() {
            return Some(bin);
        }
    }
    None
}

#[test]
fn git_init_add_and_commit_work_inside_the_project() {
    let fixture = Fixture::new();
    let project = sh_quote(&fixture.project);
    let script = format!(
        "cd {project} && printf hi > seed.txt && \
         git -c user.email=t@e.st -c user.name=test init -q && \
         git -c user.email=t@e.st -c user.name=test add . && \
         git -c user.email=t@e.st -c user.name=test commit -qm init"
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "the git chain must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        fixture.path(".git").exists(),
        "git init must create .git inside the project"
    );
    assert!(
        fixture.path("seed.txt").exists(),
        "the file staged by git must exist"
    );
}

#[test]
fn python_can_write_a_file_inside_the_project() {
    let fixture = Fixture::new();
    let target = fixture.path("made.txt");
    let script = format!(
        "python3 -c \"open('{}','w').write('ok')\"",
        target.display()
    );

    let output = fixture.run(&[], &["sh", "-c", &script]);

    assert_eq!(
        output.status.code(),
        Some(0),
        "the python write must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("read made.txt"),
        "ok"
    );
}

#[test]
fn cargo_can_create_and_build_a_crate_offline_inside_the_project() {
    let fixture = Fixture::new();
    let project = sh_quote(&fixture.project);
    // `cargo build --offline` is used instead of an online build: a fresh crate
    // has no dependencies, so no registry access is needed and the test never
    // requires internet. `--vcs none` keeps the check independent of git state.
    let script =
        format!("cd {project} && cargo new app -q --vcs none && cd app && cargo build --offline");

    // The sandbox scrubs HOME, so the rustup shims in ~/.cargo/bin cannot find a
    // default toolchain. Point PATH at the real toolchain binaries instead; the
    // backend forwards PATH through its allowlist.
    let bin = toolchain_bin().expect("an installed toolchain with cargo and rustc");
    let mut command = fixture.agentbox();
    command
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--", "sh", "-c", &script]);
    let output = command.output().expect("run cargo inside the sandbox");

    assert_eq!(
        output.status.code(),
        Some(0),
        "the offline cargo build must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        fixture.path("app/target").exists(),
        "cargo build must produce a target directory inside the project"
    );
}
