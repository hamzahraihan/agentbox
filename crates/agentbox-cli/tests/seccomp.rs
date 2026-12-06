//! The seccomp denylist is installed before `exec` and can be disabled.
//!
//! `PTRACE_TRACEME` is the probe: a process may normally ask to be traced, so
//! the call returns 0. With the denylist installed it returns -1 with `EPERM`
//! (errno 1). Running the same command with `--no-seccomp` proves the filter,
//! not the namespace, is what denied the call.

mod common;

use std::process::Output;

const PROBE: &str = "import ctypes, os\n\
libc = ctypes.CDLL(None, use_errno=True)\n\
result = libc.ptrace(0, 0, 0, 0)\n\
print(f'ptrace={result} errno={ctypes.get_errno()}')\n\
print(f'pid_ok={os.getpid() > 0}')\n";

fn run(fixture: &common::Fixture, args: &[&str]) -> Output {
    fixture.run(
        &[&["--timeout", "30"], args].concat(),
        &["python3", "-c", PROBE],
    )
}

#[test]
fn the_denylist_blocks_ptrace_inside_the_sandbox() {
    let fixture = common::Fixture::new();
    let output = run(&fixture, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = common::stderr(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {stderr}\nstdout: {stdout}"
    );
    assert!(
        stdout.contains("ptrace=-1 errno=1"),
        "ptrace must be denied with EPERM; stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("pid_ok=True"),
        "the filter must not break ordinary syscalls; stdout: {stdout}"
    );
}

#[test]
fn disabling_the_denylist_allows_ptrace_again() {
    let fixture = common::Fixture::new();
    let output = run(&fixture, &["--no-seccomp"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = common::stderr(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {stderr}\nstdout: {stdout}"
    );
    assert!(
        stdout.contains("ptrace=0 errno=0"),
        "without the filter ptrace must be allowed; stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("seccomp denylist is disabled"),
        "the opt-out must be announced; stderr: {stderr}"
    );
}
