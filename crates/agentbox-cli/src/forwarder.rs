//! Hidden `__forwarder` subcommand: bridges sandbox loopback TCP to the
//! host-side registry proxy's pathname Unix socket.
//!
//! The host binds the Unix socket before bubblewrap starts. This process runs
//! inside the sandbox and may be exec'd by the landlock helper, so it makes no
//! assumptions about how it was launched. It binds the loopback TCP port before
//! spawning the user command, so the proxy is live from the child's first
//! instruction, then relays each connection to a fresh Unix-socket connection.
//! Nothing is written to stdout: the parent may be emitting `--json` there.

use std::io::{self, ErrorKind};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// Attempts and delay when connecting to the host proxy socket. The host binds
/// it before bwrap starts, but the bind-mounted path can appear slightly later
/// inside the sandbox.
const CONNECT_ATTEMPTS: u32 = 20;
const CONNECT_DELAY: Duration = Duration::from_millis(10);
/// Pause after a persistent accept error so a broken listener cannot spin.
const ACCEPT_ERROR_DELAY: Duration = Duration::from_millis(10);

/// Run `command` with a loopback TCP proxy in front of `socket`.
///
/// Returns the child's exit code (`128 + signal` when killed by a signal), or
/// 125 if the proxy port or the child could not be set up.
pub fn run(socket: &Path, port: u16, command: &[String]) -> i32 {
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("agentbox: cannot bind forwarder port {port}: {err}");
            return 125;
        }
    };

    let (program, args) = match command.split_first() {
        Some(parts) => parts,
        None => {
            eprintln!("agentbox: forwarder needs a command to run");
            return 125;
        }
    };
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            eprintln!("agentbox: cannot start {program}: {err}");
            return 125;
        }
    };

    let socket_path = socket.to_path_buf();
    thread::spawn(move || serve(listener, socket_path));

    match child.wait() {
        Ok(status) => match status.code() {
            Some(code) => code,
            None => 128 + status.signal().unwrap_or(1),
        },
        Err(err) => {
            eprintln!("agentbox: cannot wait for {program}: {err}");
            125
        }
    }
}

/// Accept loop. Runs on a detached thread; the process exits when the child
/// does, which tears this thread down with it.
fn serve(listener: TcpListener, socket: PathBuf) {
    for stream in listener.incoming() {
        match stream {
            Ok(tcp) => {
                let socket = socket.clone();
                thread::spawn(move || relay(tcp, &socket));
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => thread::sleep(ACCEPT_ERROR_DELAY),
        }
    }
}

/// Connect to the host proxy and copy bytes in both directions until either
/// side closes. A failed connect simply closes the client connection.
fn relay(mut tcp: TcpStream, socket: &Path) {
    let mut unix = match connect_with_retry(socket) {
        Some(stream) => stream,
        None => return,
    };

    let mut tcp_read = match tcp.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };
    let mut unix_read = match unix.try_clone() {
        Ok(stream) => stream,
        Err(_) => return,
    };

    let upstream = thread::spawn(move || {
        let _ = io::copy(&mut tcp_read, &mut unix);
        let _ = unix.shutdown(Shutdown::Write);
    });

    let _ = io::copy(&mut unix_read, &mut tcp);
    let _ = tcp.shutdown(Shutdown::Write);
    let _ = upstream.join();
}

/// Try the Unix socket a few times so a slow host bind cannot drop the first
/// request from the child.
fn connect_with_retry(socket: &Path) -> Option<UnixStream> {
    for attempt in 0..CONNECT_ATTEMPTS {
        match UnixStream::connect(socket) {
            Ok(stream) => return Some(stream),
            Err(_) if attempt + 1 < CONNECT_ATTEMPTS => thread::sleep(CONNECT_DELAY),
            Err(_) => return None,
        }
    }
    None
}
