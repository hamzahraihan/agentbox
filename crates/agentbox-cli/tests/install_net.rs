//! Install-mode network tests for issue #9.
//!
//! `--net install` must keep the network namespace closed and expose only a
//! host-side proxy that forwards CONNECT to a fixed registry allowlist. A
//! loopback fake registry in the test process stands in for the real registry,
//! so no test needs internet access, root, or the real HOME.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use common::{stderr, stdout, Fixture, SETUP_ERROR};

/// How long the fake registry waits for the proxy to connect before giving up.
const ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

/// Accept one connection, read the four-byte request, and answer with `reply`.
///
/// The loop is bounded so a sandbox that never connects cannot hang the suite.
fn serve_once(listener: TcpListener, reply: &'static [u8]) {
    std::thread::spawn(move || {
        listener
            .set_nonblocking(true)
            .expect("make the listener non-blocking");
        let deadline = Instant::now() + ACCEPT_DEADLINE;
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("set the stream read timeout");
                    let mut request = [0u8; 4];
                    let _ = stream.read(&mut request);
                    let _ = stream.write_all(reply);
                    return;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(common::POLL_INTERVAL);
                }
                Err(_) => return,
            }
        }
    });
}

/// Bind a loopback fake registry that answers `PING` with `PONG`.
fn fake_registry() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback fake registry");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
    serve_once(listener, b"PONG");
    port
}

/// A `python3 -c` script that speaks CONNECT to the install proxy and prints
/// `REGISTRY_OK` only after a `PING`/`PONG` round trip through the tunnel.
fn proxy_script(host: &str) -> String {
    format!(
        r#"import socket
s = socket.create_connection(('127.0.0.1', 3128), timeout=2)
s.settimeout(2)
s.sendall(b'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n')
resp = b''
while b'\r\n\r\n' not in resp:
    chunk = s.recv(4096)
    if not chunk:
        break
    resp += chunk
if resp.startswith(b'HTTP/1.1 200'):
    s.sendall(b'PING')
    if b'PONG' in s.recv(4):
        print('REGISTRY_OK')
elif resp.startswith(b'HTTP/1.1 403'):
    print('PROXY_403')
s.close()
"#
    )
}

/// A `python3 -c` script that tries a raw loopback connection and prints
/// `NET_OK` on success. Install mode must make this fail.
fn direct_script(port: u16) -> String {
    format!(
        r#"import socket
socket.setdefaulttimeout(2)
socket.create_connection(('127.0.0.1', {port}), timeout=2)
print('NET_OK')
"#
    )
}

/// Run `agentbox run --project <fixture> --net install -- python3 -c <script>`
/// with the test-only registry override pointing at `port`.
fn run_install_proxy(fixture: &Fixture, port: u16, script: &str) -> std::process::Output {
    fixture
        .agentbox()
        .env(
            "AGENTBOX_TEST_REGISTRY_ENDPOINT",
            format!("registry.npmjs.org:443=127.0.0.1:{port}"),
        )
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--net", "install", "--", "python3", "-c", script])
        .output()
        .expect("run agentbox with --net install")
}

#[test]
fn registry_host_is_reachable_through_install_proxy() {
    let fixture = Fixture::new();
    let port = fake_registry();

    let output = run_install_proxy(&fixture, port, &proxy_script("registry.npmjs.org"));

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("REGISTRY_OK"),
        "the allowlisted registry must be reachable through the proxy: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn arbitrary_host_is_denied_by_install_proxy() {
    let fixture = Fixture::new();
    let port = fake_registry();

    let output = run_install_proxy(&fixture, port, &proxy_script("evil.example"));

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("PROXY_403"),
        "a host outside the allowlist must be refused: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("REGISTRY_OK"),
        "the denied host must not reach the fake registry: {}",
        stdout(&output)
    );
}

#[test]
fn install_mode_denies_direct_loopback_connection() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
    serve_once(listener, b"PONG");

    let output = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args([
            "--net",
            "install",
            "--",
            "python3",
            "-c",
            &direct_script(port),
        ])
        .output()
        .expect("run agentbox with --net install");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("NET_OK"),
        "install mode must keep the network namespace closed: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn install_mode_fails_closed_without_bubblewrap_layer() {
    let fixture = Fixture::new();

    let landlock_only = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args([
            "--net",
            "install",
            "--backend",
            "landlock",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run agentbox with landlock only");

    assert_eq!(
        landlock_only.status.code(),
        Some(SETUP_ERROR),
        "install mode needs the bubblewrap network namespace: stdout {} stderr {}",
        stdout(&landlock_only),
        stderr(&landlock_only)
    );
    let reason = stderr(&landlock_only).to_ascii_lowercase();
    assert!(
        reason.contains("bubblewrap") || reason.contains("network namespace"),
        "the error must name the missing layer: {}",
        stderr(&landlock_only)
    );

    let best_effort = fixture
        .agentbox()
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args([
            "--net",
            "install",
            "--backend",
            "landlock",
            "--best-effort",
            "--",
            "/bin/true",
        ])
        .output()
        .expect("run agentbox with best effort");

    assert_eq!(
        best_effort.status.code(),
        Some(SETUP_ERROR),
        "best effort must not weaken install mode: stdout {} stderr {}",
        stdout(&best_effort),
        stderr(&best_effort)
    );
    let reason = stderr(&best_effort).to_ascii_lowercase();
    assert!(
        reason.contains("bubblewrap") || reason.contains("network namespace"),
        "the error must name the missing layer: {}",
        stderr(&best_effort)
    );
}

#[test]
fn config_file_net_install_is_accepted() {
    let fixture = Fixture::new();
    let port = fake_registry();
    let config = fixture.home.join("config.toml");
    std::fs::write(&config, "net = \"install\"\n").expect("write the config file");
    let config = config.to_str().expect("UTF-8 config path");

    let output = fixture
        .agentbox()
        .env(
            "AGENTBOX_TEST_REGISTRY_ENDPOINT",
            format!("registry.npmjs.org:443=127.0.0.1:{port}"),
        )
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args([
            "--config",
            config,
            "--",
            "python3",
            "-c",
            &proxy_script("registry.npmjs.org"),
        ])
        .output()
        .expect("run agentbox with net install from config");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("REGISTRY_OK"),
        "config net install must reach the allowlisted registry: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
}
