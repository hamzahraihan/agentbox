//! Escape test: network is off by default and reachable only with `--net on`.
//!
//! A listener on loopback proves both directions without any internet access:
//! with the network namespace off the child cannot even reach the host's own
//! loopback, and with it on the same connection succeeds.

mod common;

use std::io::Read;
use std::net::TcpListener;

use common::{stderr, stdout, Fixture, SETUP_ERROR};

#[test]
fn network_is_blocked_by_default() {
    let fixture = Fixture::new();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();
    // Hold the listener for the whole test without blocking the run on accept.
    listener
        .set_nonblocking(true)
        .expect("make the listener non-blocking");

    let output = fixture.run(&["--net", "off"], &["sh", "-c", &python_connect(port)]);

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "with network off the connection must fail the run; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("NET_OK"),
        "with network off the child must not report a successful connection"
    );
}

#[test]
fn network_is_allowed_when_explicitly_requested() {
    let fixture = Fixture::new();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback listener");
    let port = listener
        .local_addr()
        .expect("read the listener address")
        .port();

    // Accept one connection in the background so the child's connect() completes
    // rather than failing on a full backlog. The thread ends with the test.
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1];
            let _ = stream.read(&mut buf);
        }
    });

    let mut command = fixture.agentbox();
    command
        .args(["run", "--project"])
        .arg(&fixture.project)
        .args(["--net", "on", "--", "sh", "-c", &python_connect(port)]);

    let output = command.output().expect("run agentbox with net on");

    assert_ne!(
        output.status.code(),
        Some(SETUP_ERROR),
        "the sandbox must actually start: {}",
        stderr(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "with network on the connection must succeed; stdout: {} stderr: {}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stdout(&output).contains("NET_OK"),
        "with network on the child must report a successful connection"
    );
}

/// A `sh -c` script that connects to loopback and prints `NET_OK` on success.
fn python_connect(port: u16) -> String {
    format!(
        "python3 -c \"import socket;socket.setdefaulttimeout(2);\
         socket.create_connection(('127.0.0.1',{port}),timeout=2);print('NET_OK')\""
    )
}
