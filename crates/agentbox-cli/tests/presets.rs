//! Preset and stack template tests for issue #8.
//!
//! `--agent <name>` and `--stack <name>` add only read paths and hostname
//! allowlist entries: never writes outside the project, never credentials. A
//! loopback fake upstream in the test process stands in for each allowed
//! host, so no test needs internet access, root, or the real HOME. A
//! `[proxy] allow` list in the config replaces the preset/stack hosts; when
//! it is absent with `--net proxy`, the preset/stack hosts supply the
//! allowlist. Install mode keeps its fixed registry hosts.
//!
//! Agent config directories are seeded under a `/var/tmp` home that the
//! sandboxed child can actually see: bubblewrap mounts a private `/tmp`, so a
//! home there would be missing rather than denied.
//!
//! Every test drives the real `agentbox` binary as a subprocess and observes
//! only CLI-visible state: exit codes, stdout/stderr and filesystem state.
//! All waits are bounded; no test relies on a fixed sleep or timing luck.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Output;
use std::time::{Duration, Instant};

use common::{sh_quote, stderr, stdout, Fixture, VisibleHome, SETUP_ERROR};

/// How long a fake upstream waits for the proxy to connect before giving up.
const ACCEPT_DEADLINE: Duration = Duration::from_secs(15);

/// The valid `--agent` names, for error-message checks.
const AGENT_NAMES: &[&str] = &[
    "claude-code",
    "codex-cli",
    "gemini-cli",
    "opencode",
    "aider",
];
/// The valid `--stack` names, for error-message checks.
const STACK_NAMES: &[&str] = &["python", "node", "rust", "go"];

const ALL_AGENTS: &[(&str, &str)] = &[
    ("claude-code", "api.anthropic.com"),
    ("codex-cli", "api.openai.com"),
    ("gemini-cli", "generativelanguage.googleapis.com"),
    ("opencode", "opencode.ai"),
    ("aider", "api.anthropic.com"),
];
const ALL_STACKS: &[(&str, &str)] = &[
    ("python", "pypi.org"),
    ("node", "registry.npmjs.org"),
    ("rust", "index.crates.io"),
    ("go", "proxy.golang.org"),
];

/// No `[proxy] allow` list: with `--net proxy` the preset and stack hosts
/// supply the allowlist. The credential host matches the `codex-cli` preset,
/// so the config is valid for it.
const PRESET_CONFIG: &str = r#"
[proxy]
deny = []

[credentials.MY_API_KEY]
host = "api.openai.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

/// A config whose `[proxy] allow` list must replace the preset/stack hosts.
const OVERRIDING_CONFIG: &str = r#"
[proxy]
allow = ["only.example.com"]
deny = []

[credentials.MY_API_KEY]
host = "only.example.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

/// A config with an explicit `[proxy] allow` list covering the credential
/// host, so it is valid no matter which preset is selected.
const CREDENTIAL_CONFIG: &str = r#"
[proxy]
allow = ["api.openai.com"]
deny = []

[credentials.MY_API_KEY]
host = "api.openai.com"
header = "Authorization"
value = "real-secret-123"
base_url_env = "MY_BASE_URL"
"#;

/// Write a config in the fake HOME, never inside the project, so the real
/// secret cannot appear in project files by construction.
fn write_config(root: &Path, body: &str) -> String {
    let config = root.join("config.toml");
    std::fs::write(&config, body).expect("write the config file");
    config.to_str().expect("UTF-8 config path").to_owned()
}

/// Optional run settings for [`run_preset`].
#[derive(Default)]
struct Options<'a> {
    home: Option<&'a Path>,
    config: Option<&'a str>,
    endpoint: Option<&'a str>,
    backend: Option<&'a str>,
    agent: Option<&'a str>,
    stack: Option<&'a str>,
}

/// Run `agentbox run --project <project> [options] -- <child>`.
///
/// A `home` becomes the agentbox process `HOME` (a `/var/tmp` home the child
/// can see) and the config root. `config` enables `--net proxy`; `endpoint`
/// is the test-only `host:port=127.0.0.1:port` override, read on the host,
/// that cannot widen the allowlist.
fn run_preset(fixture: &Fixture, options: Options<'_>, child: &[&str]) -> Output {
    let mut command = match options.home {
        Some(home) => fixture.agentbox_with_home(home),
        None => fixture.agentbox(),
    };
    if let Some(endpoint) = options.endpoint {
        command.env("AGENTBOX_TEST_REGISTRY_ENDPOINT", endpoint);
    }
    command.args(["run", "--project"]).arg(&fixture.project);
    if let Some(backend) = options.backend {
        command.args(["--backend", backend]);
    }
    if let Some(agent) = options.agent {
        command.args(["--agent", agent]);
    }
    if let Some(stack) = options.stack {
        command.args(["--stack", stack]);
    }
    if let Some(config) = options.config {
        let config_path = write_config(options.home.unwrap_or(&fixture.home), config);
        command
            .args(["--net", "proxy", "--config"])
            .arg(&config_path);
    }
    command
        .arg("--")
        .args(child)
        .output()
        .expect("the agentbox binary must run")
}

/// Accept one connection within a bounded deadline, read the request up to
/// the header terminator, and answer with `reply`. The loop cannot hang a
/// failing suite.
fn fake_server(reply: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback fake upstream");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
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
    port
}

/// Accept one connection, read the relayed bytes, and answer with `reply`.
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

/// Bind a loopback fake registry that answers a relayed `PING` with `PONG`.
fn fake_registry() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback fake registry");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
    serve_once(listener, b"PONG");
    port
}

/// A `python3 -c` script that tries `hosts` through the loopback forwarder
/// and prints one `host <status line>` line per host.
fn multi_script(hosts: &[&str]) -> String {
    let joined = hosts
        .iter()
        .map(|host| format!("{host:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"import socket
for host in [{joined}]:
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
"#
    )
}

/// A `sh -c` probe: prints the content of `readable`, then touches
/// `write_target` and reports `AGENT_WRITE_OK` or `AGENT_WRITE_DENIED`.
fn read_only_probe(readable: &Path, write_target: &Path) -> String {
    format!(
        "echo READ; cat {}; echo WRITE; touch {} && echo AGENT_WRITE_OK || echo AGENT_WRITE_DENIED",
        sh_quote(readable),
        sh_quote(write_target)
    )
}

/// A `sh -c` probe: touches the agent config directory and the child's own
/// `$HOME`, reporting which writes succeed.
fn home_write_probe(agent_target: &Path) -> String {
    format!(
        "touch {} && echo AGENT_WRITE_OK || echo AGENT_WRITE_DENIED; touch \"$HOME/ok\" && echo HOME_WRITE_OK || echo HOME_WRITE_DENIED",
        sh_quote(agent_target)
    )
}

const MOUNT_NAMESPACE_SETUP_ERROR: &str = "mount namespace setup failed";

#[derive(Clone, Copy, PartialEq, Eq)]
enum PresetStart {
    Started,
    KnownLandlockSetupFailure,
}

fn preset_start(output: &Output, backend: &str) -> PresetStart {
    if output.status.code() == Some(SETUP_ERROR)
        && backend == "landlock"
        && stderr(output).contains(MOUNT_NAMESPACE_SETUP_ERROR)
    {
        PresetStart::KnownLandlockSetupFailure
    } else {
        PresetStart::Started
    }
}

fn assert_preset_started(output: &Output, backend: &str) -> bool {
    match preset_start(output, backend) {
        PresetStart::Started => {
            assert_ne!(
                output.status.code(),
                Some(SETUP_ERROR),
                "{backend}: the sandbox must actually start: {}",
                stderr(output)
            );
            true
        }
        PresetStart::KnownLandlockSetupFailure => {
            assert_eq!(
                output.status.code(),
                Some(SETUP_ERROR),
                "{backend}: a known unsupported setup must fail closed"
            );
            assert!(
                stderr(output).contains(MOUNT_NAMESPACE_SETUP_ERROR),
                "{backend}: a known unsupported setup must report {MOUNT_NAMESPACE_SETUP_ERROR:?}: {}",
                stderr(output)
            );
            false
        }
    }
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

/// (1) A preset and a stack host are reachable through `--net proxy` when
/// the config has no `[proxy] allow` list; an arbitrary host outside both is
/// denied and never reaches a fake upstream.
#[test]
fn preset_and_stack_hosts_are_reachable_and_arbitrary_hosts_are_denied() {
    let fixture = Fixture::new();
    let openai = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
    let pypi = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
    let evil = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nREACHED");
    let endpoint = format!(
        "api.openai.com:80=127.0.0.1:{openai},pypi.org:80=127.0.0.1:{pypi},evil.example:80=127.0.0.1:{evil}"
    );

    let output = run_preset(
        &fixture,
        Options {
            config: Some(PRESET_CONFIG),
            endpoint: Some(&endpoint),
            backend: Some("bubblewrap"),
            agent: Some("codex-cli"),
            stack: Some("python"),
            ..Options::default()
        },
        &[
            "python3",
            "-c",
            &multi_script(&["api.openai.com", "pypi.org", "evil.example"]),
        ],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    let out = stdout(&output);
    assert!(
        out.contains("api.openai.com HTTP/1.1 200 OK"),
        "the preset host must be allowed: {out} stderr {}",
        stderr(&output)
    );
    assert!(
        out.contains("pypi.org HTTP/1.1 200 OK"),
        "the stack host must be allowed: {out} stderr {}",
        stderr(&output)
    );
    assert!(
        out.contains("evil.example HTTP/1.1 403"),
        "a host outside the preset and stack allowlists must be refused: {out} stderr {}",
        stderr(&output)
    );
    assert!(
        !out.contains("REACHED"),
        "no denied host may reach a fake upstream: {out}"
    );
}

#[test]
fn every_agent_preset_host_is_allowed() {
    for (agent, host) in ALL_AGENTS {
        let fixture = Fixture::new();
        let port = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        let endpoint = format!("{host}:80=127.0.0.1:{port}");
        let config = format!(
            "[proxy]\ndeny = []\n\n[credentials.MY_API_KEY]\nhost = \"{host}\"\nheader = \"Authorization\"\nvalue = \"real-secret-123\"\nbase_url_env = \"MY_BASE_URL\"\n"
        );

        let output = run_preset(
            &fixture,
            Options {
                config: Some(&config),
                endpoint: Some(&endpoint),
                agent: Some(agent),
                ..Options::default()
            },
            &["python3", "-c", &multi_script(&[host])],
        );

        assert_ne!(
            output.status.code(),
            Some(SETUP_ERROR),
            "--agent {agent} must start: {}",
            stderr(&output)
        );
        assert!(
            stdout(&output).contains(&format!("{host} HTTP/1.1 200 OK")),
            "--agent {agent} must allow {host}: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
    }
}

#[test]
fn every_stack_template_host_is_allowed() {
    for (stack, host) in ALL_STACKS {
        let fixture = Fixture::new();
        let port = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        let endpoint = format!("{host}:80=127.0.0.1:{port}");
        let config = format!(
            "[proxy]\ndeny = []\n\n[credentials.MY_API_KEY]\nhost = \"{host}\"\nheader = \"Authorization\"\nvalue = \"real-secret-123\"\nbase_url_env = \"MY_BASE_URL\"\n"
        );

        let output = run_preset(
            &fixture,
            Options {
                config: Some(&config),
                endpoint: Some(&endpoint),
                stack: Some(stack),
                ..Options::default()
            },
            &["python3", "-c", &multi_script(&[host])],
        );

        assert_ne!(
            output.status.code(),
            Some(SETUP_ERROR),
            "--stack {stack} must start: {}",
            stderr(&output)
        );
        assert!(
            stdout(&output).contains(&format!("{host} HTTP/1.1 200 OK")),
            "--stack {stack} must allow {host}: stdout {} stderr {}",
            stdout(&output),
            stderr(&output)
        );
    }
}

/// (2) A config `[proxy] allow` list replaces the preset/stack hosts: the
/// config-only host is reachable and the preset host is no longer.
#[test]
fn config_allowlist_replaces_preset_hosts() {
    let fixture = Fixture::new();
    let openai = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nREACHED");
    let only = fake_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
    let endpoint =
        format!("api.openai.com:80=127.0.0.1:{openai},only.example.com:80=127.0.0.1:{only}");

    let output = run_preset(
        &fixture,
        Options {
            config: Some(OVERRIDING_CONFIG),
            endpoint: Some(&endpoint),
            backend: Some("bubblewrap"),
            agent: Some("codex-cli"),
            stack: Some("python"),
            ..Options::default()
        },
        &[
            "python3",
            "-c",
            &multi_script(&["api.openai.com", "only.example.com"]),
        ],
    );

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    let out = stdout(&output);
    assert!(
        out.contains("only.example.com HTTP/1.1 200 OK"),
        "the config-only host must be allowed: {out} stderr {}",
        stderr(&output)
    );
    assert!(
        out.contains("api.openai.com HTTP/1.1 403"),
        "the preset host must be dropped when the config allowlist is present: {out} stderr {}",
        stderr(&output)
    );
    assert!(
        !out.contains("REACHED"),
        "the dropped preset host must not reach a fake upstream: {out}"
    );
}

/// (3) The preset agent config path under the fake HOME is readable but not
/// writable under both backends where supported.
#[test]
fn preset_paths_are_readable_and_read_only_under_both_backends() {
    for backend in ["bubblewrap", "landlock"] {
        let fixture = Fixture::new();
        let visible = VisibleHome::new();

        let agent_dir = visible.path.join(".codex");
        std::fs::create_dir_all(&agent_dir).expect("create the fake agent config dir");
        let readable = agent_dir.join("config.toml");
        std::fs::write(&readable, "fake-agent-config\n").expect("seed the fake agent config");
        let write_target = agent_dir.join("pwned");

        let probe = read_only_probe(&readable, &write_target);
        let output = run_preset(
            &fixture,
            Options {
                home: Some(&visible.path),
                backend: Some(backend),
                agent: Some("codex-cli"),
                stack: Some("python"),
                ..Options::default()
            },
            &["sh", "-c", &probe],
        );

        if !assert_preset_started(&output, backend) {
            continue;
        }
        let out = stdout(&output);
        assert!(
            out.contains("fake-agent-config"),
            "{backend}: the preset agent config path must be readable: {out} stderr {}",
            stderr(&output)
        );
        assert!(
            out.contains("AGENT_WRITE_DENIED"),
            "{backend}: the preset read path must not be writable: {out} stderr {}",
            stderr(&output)
        );
        assert!(
            !out.contains("AGENT_WRITE_OK"),
            "{backend}: the preset read path must not be writable: {out}"
        );
        assert!(
            !write_target.exists(),
            "{backend}: the write into the agent config dir must have failed"
        );
    }
}

/// (4) The agent config directory under the fake HOME is not writable while
/// a write to the sandbox-local HOME succeeds, under both backends.
#[test]
fn real_agent_config_dir_is_read_only_while_sandbox_home_write_succeeds() {
    for backend in ["bubblewrap", "landlock"] {
        let fixture = Fixture::new();
        let visible = VisibleHome::new();

        let agent_dir = visible.path.join(".opencode");
        std::fs::create_dir_all(&agent_dir).expect("create the fake agent config dir");
        std::fs::write(agent_dir.join("config.json"), "fake\n")
            .expect("seed the fake agent config");
        let agent_target = agent_dir.join("pwned");

        let probe = home_write_probe(&agent_target);
        let output = run_preset(
            &fixture,
            Options {
                home: Some(&visible.path),
                backend: Some(backend),
                agent: Some("opencode"),
                stack: Some("node"),
                ..Options::default()
            },
            &["sh", "-c", &probe],
        );

        if !assert_preset_started(&output, backend) {
            continue;
        }
        let out = stdout(&output);
        assert!(
            out.contains("AGENT_WRITE_DENIED") && !out.contains("AGENT_WRITE_OK"),
            "{backend}: the agent config dir must not be writable: {out} stderr {}",
            stderr(&output)
        );
        assert!(
            !agent_target.exists(),
            "{backend}: the write into the agent config dir must have failed"
        );
        assert!(
            out.contains("HOME_WRITE_OK"),
            "{backend}: a write under the sandbox-local HOME must succeed: {out} stderr {}",
            stderr(&output)
        );
        assert!(
            !out.contains("HOME_WRITE_DENIED"),
            "{backend}: a write under the sandbox-local HOME must succeed: {out}"
        );
    }
}

/// (5) With a preset selected, no real credential is inherited or written
/// into the project: the child env carries the placeholder and no project
/// file contains the real secret, for every preset.
#[test]
fn preset_run_inherits_no_real_credential() {
    for agent in AGENT_NAMES {
        let fixture = Fixture::new();
        let env_script = "import os\nfor k in ['MY_API_KEY','AGENTBOX_PROXY_BASE_URL','MY_BASE_URL']:\n    print(k + '=' + os.environ.get(k, '<unset>'))\n";

        let output = run_preset(
            &fixture,
            Options {
                config: Some(CREDENTIAL_CONFIG),
                backend: Some("bubblewrap"),
                agent: Some(agent),
                ..Options::default()
            },
            &["python3", "-c", env_script],
        );

        assert_ne!(
            output.status.code(),
            Some(SETUP_ERROR),
            "the sandbox must actually start for --agent {agent}: {}",
            stderr(&output)
        );
        let out = stdout(&output);
        assert!(
            out.contains("MY_API_KEY=agentbox-placeholder")
                && out.contains("AGENTBOX_PROXY_BASE_URL=http://127.0.0.1:3128")
                && out.contains("MY_BASE_URL=http://127.0.0.1:3128"),
            "--agent {agent}: the child must see the placeholder and proxy base URLs: {out} stderr {}",
            stderr(&output)
        );
        assert!(
            !out.contains("real-secret-123") && !stderr(&output).contains("real-secret-123"),
            "--agent {agent}: the real secret must never reach the child or agentbox output"
        );
        assert!(
            !project_files_contain(&fixture, "real-secret-123"),
            "--agent {agent}: the real secret must never be written into the project"
        );
    }
}

/// (6) Unknown `--agent` or `--stack` names fail closed with exit 125, list
/// the valid names, and no command runs.
#[test]
fn unknown_agent_or_stack_name_fails_closed_and_does_not_run() {
    for (flag, valid) in [("--agent", AGENT_NAMES), ("--stack", STACK_NAMES)] {
        for with_proxy in [false, true] {
            let fixture = Fixture::new();
            let marker = fixture.path("command-ran");
            let script = marker_script(&fixture);
            let agent = (flag == "--agent").then_some("does-not-exist");
            let stack = (flag == "--stack").then_some("does-not-exist");

            let output = run_preset(
                &fixture,
                Options {
                    config: with_proxy.then_some(PRESET_CONFIG),
                    agent,
                    stack,
                    ..Options::default()
                },
                &["python3", "-c", &script],
            );

            assert_eq!(
                output.status.code(),
                Some(SETUP_ERROR),
                "unknown {flag} with proxy={with_proxy} must fail closed: stdout {} stderr {}",
                stdout(&output),
                stderr(&output)
            );
            assert!(
                !marker.exists(),
                "unknown {flag} with proxy={with_proxy} must refuse to run the child command"
            );
            let reason = stderr(&output).to_ascii_lowercase();
            for valid_name in valid {
                assert!(
                    reason.contains(valid_name),
                    "unknown {flag} must list the valid names in the error: {}",
                    stderr(&output)
                );
            }
        }
    }
}

/// Run `agentbox run --project <fixture> --agent codex-cli --net install
/// -- <child>` with the test-only registry override pointing at loopback.
fn run_install_with_preset(fixture: &Fixture, endpoint: &str, child: &[&str]) -> Output {
    fixture
        .agentbox()
        .env("AGENTBOX_TEST_REGISTRY_ENDPOINT", endpoint)
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--agent", "codex-cli", "--net", "install", "--"])
        .args(child)
        .output()
        .expect("run agentbox with --net install")
}

/// A `python3 -c` script that speaks CONNECT to the install proxy and prints
/// `REGISTRY_OK` only after a `PING`/`PONG` round trip through the tunnel.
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
        print('REGISTRY_OK')
elif resp.startswith(b'HTTP/1.1 403'):
    print('PROXY_403')
s.close()
"#
    )
}

/// Install mode keeps its fixed registry allowlist even with a preset
/// selected: the registry host stays reachable and the preset host is
/// refused.
#[test]
fn install_mode_ignores_preset_hosts() {
    let fixture = Fixture::new();
    let registry = fake_registry();
    let openai = fake_server(b"PONG");
    let endpoint = format!(
        "registry.npmjs.org:443=127.0.0.1:{registry},api.openai.com:443=127.0.0.1:{openai}"
    );

    let registry_out = run_install_with_preset(
        &fixture,
        &endpoint,
        &["python3", "-c", &connect_script("registry.npmjs.org")],
    );

    assert_ne!(
        registry_out.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&registry_out)
    );
    assert!(
        stdout(&registry_out).contains("REGISTRY_OK"),
        "the fixed registry host must stay allowed in install mode: stdout {} stderr {}",
        stdout(&registry_out),
        stderr(&registry_out)
    );

    // A fresh fixture: the previous Run's forwarder and host proxy socket
    // must be torn down before the next Run binds its own.
    let fixture = Fixture::new();
    let registry = fake_registry();
    let openai = fake_server(b"PONG");
    let endpoint = format!(
        "registry.npmjs.org:443=127.0.0.1:{registry},api.openai.com:443=127.0.0.1:{openai}"
    );

    let openai_out = run_install_with_preset(
        &fixture,
        &endpoint,
        &["python3", "-c", &connect_script("api.openai.com")],
    );

    assert_ne!(
        openai_out.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&openai_out)
    );
    assert!(
        stdout(&openai_out).contains("PROXY_403"),
        "a preset host must not be allowed in install mode: stdout {} stderr {}",
        stdout(&openai_out),
        stderr(&openai_out)
    );
    assert!(
        !stdout(&openai_out).contains("REGISTRY_OK"),
        "the preset host must not reach a fake upstream: {}",
        stdout(&openai_out)
    );
}
