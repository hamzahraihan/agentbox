//! Credential-proxy tests for issue #10.
//!
//! `--net proxy` must keep the network namespace closed, expose only a
//! host-side proxy that filters hostnames and injects credentials into
//! absolute-form HTTP, and never leak the real secret to the child or the
//! project. A loopback fake upstream in the test process stands in for the
//! real host, so no test needs internet access, root, or the real HOME.
//!
//! Every test drives the real `agentbox` binary as a subprocess and observes
//! only CLI-visible state: exit codes, stdout/stderr and filesystem state.
//! All waits are bounded; no test relies on a fixed sleep or timing luck.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use common::{stderr, stdout, Fixture, SETUP_ERROR};

/// How long a fake upstream waits for the proxy to connect before giving up.
const ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

/// Standard config: one allowed host with a credential, one denied host.
const BASE_CONFIG: &str = r#"
[proxy]
allow = ["api.example.com"]
deny = ["bad.example.com"]

[credentials.MY_API_KEY]
host = "api.example.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

/// The denied host is also listed in `allow`, so a 403 proves deny wins.
const DENY_WINS_CONFIG: &str = r#"
[proxy]
allow = ["api.example.com", "bad.example.com"]
deny = ["bad.example.com"]

[credentials.MY_API_KEY]
host = "api.example.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

const NO_ALLOW_CONFIG: &str = r#"
[proxy]
deny = []

[credentials.MY_API_KEY]
host = "api.example.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

const NO_CREDENTIAL_CONFIG: &str = r#"
[proxy]
allow = ["api.example.com"]
"#;

const HOST_OUTSIDE_ALLOW_CONFIG: &str = r#"
[proxy]
allow = ["api.example.com"]

[credentials.MY_API_KEY]
host = "other.example.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

const DENIED_CREDENTIAL_HOST_CONFIG: &str = r#"
[proxy]
allow = ["api.example.com", "bad.example.com"]
deny = ["bad.example.com"]

[credentials.MY_API_KEY]
host = "bad.example.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

/// Write a config in the fake HOME, never inside the project, so the real
/// secret cannot appear in project files by construction.
fn write_config(fixture: &Fixture, body: &str) -> String {
    let config = fixture.home.join("config.toml");
    std::fs::write(&config, body).expect("write the config file");
    config.to_str().expect("UTF-8 config path").to_owned()
}

/// Run `agentbox run --project <fixture> --net proxy --config <file> -- <child>`.
///
/// `endpoint` is the test-only host override `host:port=127.0.0.1:<port>`; it
/// is read on the host and cannot widen the allowlist.
fn run_proxy(
    fixture: &Fixture,
    config: &str,
    endpoint: Option<&str>,
    child: &[&str],
) -> std::process::Output {
    let config_path = write_config(fixture, config);
    let mut command = fixture.agentbox();
    if let Some(endpoint) = endpoint {
        command.env("AGENTBOX_TEST_REGISTRY_ENDPOINT", endpoint);
    }
    command
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--net", "proxy", "--config"])
        .arg(&config_path)
        .arg("--")
        .args(child)
        .output()
        .expect("run agentbox with --net proxy")
}

/// Accept one connection within a bounded deadline, read its request headers,
/// report them through `rx`, write `reply`, then optionally read a tunnel
/// payload and write `followup`. The loop cannot hang a failing suite.
fn fake_server(reply: &'static [u8], followup: Option<&'static [u8]>) -> (u16, Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback fake upstream");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
    let (tx, rx) = mpsc::channel();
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
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                            Err(_) => break,
                        }
                    }
                    let _ = tx.send(request);
                    let _ = stream.write_all(reply);
                    if let Some(followup) = followup {
                        let mut tunnel = [0u8; 4];
                        let _ = stream.read(&mut tunnel);
                        let _ = stream.write_all(followup);
                    }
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
    (port, rx)
}

/// Accept one tunnel connection, capture its payload, and answer `PONG`.
fn tunnel_fake() -> (u16, Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback tunnel upstream");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
    let (tx, rx) = mpsc::channel();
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
                    let mut payload = [0u8; 4];
                    let _ = stream.read(&mut payload);
                    let _ = tx.send(payload.to_vec());
                    let _ = stream.write_all(b"PONG");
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
    (port, rx)
}

/// Accept one connection within a bounded deadline and answer with `reply`.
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

/// Print the child's proxy-related environment variables.
fn env_script() -> &'static str {
    "import os\nfor k in ['MY_API_KEY','AGENTBOX_PROXY_BASE_URL','MY_BASE_URL','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY']:\n    print(k + '=' + os.environ.get(k, '<unset>'))\n"
}

/// Send an absolute-form HTTP request through the loopback forwarder and print
/// the status line. The placeholder header must be replaced by the proxy.
fn absolute_script(host: &str) -> String {
    format!(
        r#"import socket
s = socket.create_connection(('127.0.0.1', 3128), timeout=2)
s.settimeout(2)
s.sendall(b'GET http://{host}/path HTTP/1.1\r\nHost: {host}\r\nAuthorization: agentbox-placeholder\r\n\r\n')
resp = b''
while b'\r\n\r\n' not in resp:
    chunk = s.recv(4096)
    if not chunk:
        break
    resp += chunk
print(resp.split(b'\r\n')[0].decode())
s.close()
"#
    )
}

/// Send a CONNECT request through the loopback forwarder and print the result.
fn connect_script(host: &str) -> String {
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
        print('CONNECT_OK')
elif resp.startswith(b'HTTP/1.1 403'):
    print('CONNECT_403')
s.close()
"#
    )
}

/// Try a raw loopback connection and print `NET_OK` on success. When
/// `clear_proxy` is set, drop every proxy env var first so a bypass cannot
/// hide behind the forwarder.
fn direct_script(port: u16, clear_proxy: bool) -> String {
    let clear = if clear_proxy {
        "for k in ['HTTP_PROXY','http_proxy','HTTPS_PROXY','https_proxy','ALL_PROXY','all_proxy']:\n    os.environ.pop(k, None)\n"
    } else {
        ""
    };
    format!(
        r#"import socket, os
{clear}socket.setdefaulttimeout(2)
try:
    socket.create_connection(('127.0.0.1', {port}), timeout=2)
    print('NET_OK')
except OSError:
    pass
"#
    )
}

/// A child command that creates a marker file if it is ever executed.
fn marker_script(fixture: &Fixture) -> String {
    let marker = fixture.path("command-ran");
    format!(
        "open({:?}, 'w').write('ran')",
        marker.to_str().expect("UTF-8 marker path")
    )
}

/// Whether any file under the project contains `needle`.
fn project_files_contain(fixture: &Fixture, needle: &str) -> bool {
    fn walk(dir: &Path, needle: &str) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if walk(&path, needle) {
                    return true;
                }
            } else if let Ok(bytes) = std::fs::read(&path) {
                if String::from_utf8_lossy(&bytes).contains(needle) {
                    return true;
                }
            }
        }
        false
    }
    walk(&fixture.project, needle)
}

#[test]
fn child_gets_placeholder_and_base_url_without_real_secret() {
    let fixture = Fixture::new();

    let output = run_proxy(
        &fixture,
        BASE_CONFIG,
        None,
        &["python3", "-c", env_script()],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    let out = stdout(&output);
    assert!(
        out.contains("MY_API_KEY=agentbox-placeholder"),
        "the child must see the placeholder, not the real key: {out}"
    );
    assert!(
        out.contains("AGENTBOX_PROXY_BASE_URL=http://127.0.0.1:3128"),
        "the child must see the proxy base URL: {out}"
    );
    assert!(
        out.contains("MY_BASE_URL=http://127.0.0.1:3128"),
        "the configured base_url_env must point at the proxy: {out}"
    );
    assert!(
        out.contains("HTTP_PROXY=http://127.0.0.1:3128")
            && out.contains("HTTPS_PROXY=http://127.0.0.1:3128"),
        "proxy env vars must be set for the child: {out}"
    );
    assert!(
        !out.contains("real-secret-123") && !stderr(&output).contains("real-secret-123"),
        "the real secret must never reach the child or agentbox output: stdout {out} stderr {}",
        stderr(&output)
    );
    assert!(
        !project_files_contain(&fixture, "real-secret-123"),
        "the real secret must never be written into the project"
    );
}

#[test]
fn proxy_injects_real_credential_header_upstream() {
    let fixture = Fixture::new();
    let (port, rx) = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", None);
    let endpoint = format!("api.example.com:80=127.0.0.1:{port}");

    let output = run_proxy(
        &fixture,
        BASE_CONFIG,
        Some(&endpoint),
        &["python3", "-c", &absolute_script("api.example.com")],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("HTTP/1.1 200 OK"),
        "the allowed request must reach the fake upstream: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );

    let request = rx
        .recv_timeout(ACCEPT_DEADLINE)
        .expect("the proxy must forward the allowed request upstream");
    let request = String::from_utf8_lossy(&request);
    assert!(
        request.contains("Authorization: real-secret-123"),
        "the proxy must inject the real credential: {request}"
    );
    assert!(
        !request.contains("agentbox-placeholder"),
        "the placeholder must be replaced, not forwarded: {request}"
    );
}

#[test]
fn denied_and_denylisted_hosts_get_403() {
    let fixture = Fixture::new();
    // A live fake upstream behind both overrides: if the filter were broken,
    // the child would see 200 instead of 403 and this test would fail.
    let (port, _rx) = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nREACHED", None);
    let endpoint = format!("bad.example.com:80=127.0.0.1:{port},evil.example:80=127.0.0.1:{port}");
    let script = r#"import socket
for host in ['bad.example.com', 'evil.example']:
    s = socket.create_connection(('127.0.0.1', 3128), timeout=2)
    s.settimeout(2)
    s.sendall(('GET http://' + host + '/path HTTP/1.1\r\nHost: ' + host + '\r\n\r\n').encode())
    resp = b''
    while b'\r\n\r\n' not in resp:
        chunk = s.recv(4096)
        if not chunk:
            break
        resp += chunk
    print(host + ' ' + resp.split(b'\r\n')[0].decode())
    s.close()
"#;

    let output = run_proxy(
        &fixture,
        DENY_WINS_CONFIG,
        Some(&endpoint),
        &["python3", "-c", script],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    let out = stdout(&output);
    assert!(
        out.contains("bad.example.com HTTP/1.1 403"),
        "a denylisted host must be refused even when allowlisted: {out}"
    );
    assert!(
        out.contains("evil.example HTTP/1.1 403"),
        "a host outside the allowlist must be refused: {out}"
    );
    assert!(
        !out.contains("REACHED"),
        "no denied host may reach the fake upstream: {out}"
    );
}

#[test]
fn direct_loopback_is_blocked_even_after_clearing_proxy_env() {
    for clear_proxy in [false, true] {
        // A fresh fixture per Run: the forwarder rebinds the fixed loopback
        // port and the previous Run's socket must be torn down first.
        let fixture = Fixture::new();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
        let port = listener
            .local_addr()
            .expect("read the listener address")
            .port();
        serve_once(listener, b"PONG");

        let output = run_proxy(
            &fixture,
            BASE_CONFIG,
            None,
            &["python3", "-c", &direct_script(port, clear_proxy)],
        );

        assert_ne!(
            output.status.code(),
            Some(SETUP_ERROR),
            "the sandbox must actually start: {}",
            stderr(&output)
        );
        assert!(
            !stdout(&output).contains("NET_OK"),
            "proxy mode must keep the network namespace closed (clear_proxy={clear_proxy}): stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
    }
}

#[test]
fn invalid_proxy_config_fails_closed_without_running_the_command() {
    let cases: &[(&str, &str)] = &[
        ("missing allow", NO_ALLOW_CONFIG),
        ("credential host outside allow", HOST_OUTSIDE_ALLOW_CONFIG),
        ("denied credential host", DENIED_CREDENTIAL_HOST_CONFIG),
    ];

    for (name, config) in cases {
        let fixture = Fixture::new();
        let marker = fixture.path("command-ran");
        let script = marker_script(&fixture);

        let output = run_proxy(&fixture, config, None, &["python3", "-c", &script]);

        assert_eq!(
            output.status.code(),
            Some(SETUP_ERROR),
            "{name} must fail closed: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
        assert!(
            !marker.exists(),
            "{name} must refuse to run the child command"
        );
    }
}

#[test]
fn credential_free_proxy_config_is_a_hostname_filter() {
    let fixture = Fixture::new();

    let output = run_proxy(
        &fixture,
        NO_CREDENTIAL_CONFIG,
        None,
        &["python3", "-c", env_script()],
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "an allow list with no credential must start the sandbox: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
    let out = stdout(&output);
    assert!(
        out.contains("MY_API_KEY=<unset>") && out.contains("MY_BASE_URL=<unset>"),
        "no credential may be invented for a filter-only proxy: {out}"
    );
    assert!(
        out.contains("AGENTBOX_PROXY_BASE_URL=http://127.0.0.1:3128"),
        "the child must still see the proxy base URL: {out}"
    );
    assert!(
        out.contains("HTTP_PROXY=http://127.0.0.1:3128")
            && out.contains("HTTPS_PROXY=http://127.0.0.1:3128"),
        "proxy env vars must be set for the child: {out}"
    );
    assert!(
        stderr(&output).contains("no credentials are injected"),
        "the notice must not claim injection when no credential is configured: {}",
        stderr(&output)
    );
    assert!(
        !out.contains("real-secret-123") && !stderr(&output).contains("real-secret-123"),
        "the real secret must never reach the child: stdout {out} stderr {}",
        stderr(&output)
    );
}

#[test]
fn connect_filters_hosts_without_injecting_credentials() {
    let fixture = Fixture::new();

    let (allowed_port, allowed_rx) = tunnel_fake();
    let endpoint = format!("api.example.com:443=127.0.0.1:{allowed_port}");
    let output = run_proxy(
        &fixture,
        BASE_CONFIG,
        Some(&endpoint),
        &["python3", "-c", &connect_script("api.example.com")],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("CONNECT_OK"),
        "an allowed CONNECT target must be reachable: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
    let tunnel = allowed_rx
        .recv_timeout(ACCEPT_DEADLINE)
        .expect("the proxy must relay the CONNECT tunnel payload");
    let payload = String::from_utf8_lossy(&tunnel);
    assert!(
        tunnel.starts_with(b"PING"),
        "the fake upstream must receive the child's tunnel payload: {payload}"
    );
    assert!(
        !payload.contains("Authorization")
            && !payload.contains("real-secret-123")
            && !payload.contains("agentbox-placeholder"),
        "CONNECT tunnels must never receive injected credentials: {payload}"
    );

    // A fresh fixture: the in-sandbox forwarder rebinds the fixed loopback
    // port and the previous Run's host proxy socket must be torn down first.
    let denied = Fixture::new();
    let (denied_port, _denied_rx) = tunnel_fake();
    let endpoint = format!("bad.example.com:443=127.0.0.1:{denied_port}");
    let output = run_proxy(
        &denied,
        BASE_CONFIG,
        Some(&endpoint),
        &["python3", "-c", &connect_script("bad.example.com")],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("CONNECT_403"),
        "a denied CONNECT target must be refused: stdout {} stderr {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("CONNECT_OK"),
        "the denied CONNECT target must not reach the fake upstream: {}",
        stdout(&output)
    );
}
