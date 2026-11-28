//! Host-side enforcing proxy for install mode.
//!
//! The sandbox reaches this proxy through a pathname Unix socket in its
//! sandbox home. The proxy accepts only CONNECT to [`CONNECT_PORT`] and
//! absolute-form HTTP to [`PLAIN_HTTP_PORT`] for hosts in [`REGISTRY_HOSTS`],
//! then opens the upstream connection from the host network namespace. It
//! never inspects TLS, injects credentials, or reports an [`Event`].

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::task::JoinHandle;

use crate::error::CoreError;
use crate::policy::{proxy_socket, Policy, CONNECT_PORT, PLAIN_HTTP_PORT, REGISTRY_HOSTS};

/// Maximum number of request-header bytes read before deciding.
const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Response written for every request that is not explicitly allowed.
const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\n";
/// Response written after an allowed CONNECT target is parsed.
const CONNECT_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
/// Host-process env var used by integration tests to redirect an allowed
/// registry to a loopback fake registry. This exists only so tests need no
/// internet access; it is read on the host, never inside the sandbox.
const TEST_ENDPOINT_ENV: &str = "AGENTBOX_TEST_REGISTRY_ENDPOINT";

type Overrides = HashMap<(String, u16), SocketAddr>;

/// An allowed request target, with the port already checked against the
/// fixed registry ports.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Connect { host: String, port: u16 },
    Absolute { host: String, port: u16 },
}

/// Pure parse result: the allowed target and the offset just past the header
/// terminator, so any bytes already read after the headers can be relayed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedRequest {
    target: Target,
    header_end: usize,
}

/// Outcome of inspecting the bytes read so far. `Incomplete` means the header
/// terminator has not arrived yet; `Denied` means the headers are complete but
/// the request is not allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    Incomplete,
    Denied,
    Allowed(ParsedRequest),
}

/// Find the end of the headers, including the terminating `\r\n\r\n`.
fn header_end(request: &[u8]) -> Option<usize> {
    request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// Split `host:port`, rejecting anything that is not a plain authority.
fn split_authority(authority: &str) -> Option<(&str, u16)> {
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('@')
        || authority.contains(' ')
    {
        return None;
    }
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() || port.is_empty() {
        return None;
    }
    Some((host, port.parse::<u16>().ok()?))
}

/// Accept only hostnames on the fixed allowlist, never IP literals.
fn check_host(host: &str) -> Option<()> {
    if host.is_empty() || host.starts_with('[') || host.ends_with(']') {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let host = host.to_ascii_lowercase();
    if !REGISTRY_HOSTS.contains(&host.as_str()) {
        return None;
    }
    Some(())
}

/// Parse one request from the bytes read so far. Pure: no sockets, no I/O.
fn parse_request(request: &[u8]) -> Option<ParsedRequest> {
    let end = header_end(request)?;
    let head = std::str::from_utf8(&request[..end - 4]).ok()?;
    let request_line = head.lines().next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?;
    let raw_target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || version != "HTTP/1.1" {
        return None;
    }

    let target = match method {
        "CONNECT" => {
            let (host, port) = split_authority(raw_target)?;
            if port != CONNECT_PORT {
                return None;
            }
            check_host(host)?;
            Target::Connect {
                host: host.to_ascii_lowercase(),
                port,
            }
        }
        "GET" => {
            let rest = raw_target.strip_prefix("http://")?;
            let authority_end = rest.find('/').unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            let (host, port) = match split_authority(authority) {
                Some(parsed) => parsed,
                None => (authority, PLAIN_HTTP_PORT),
            };
            if port != PLAIN_HTTP_PORT {
                return None;
            }
            check_host(host)?;
            Target::Absolute {
                host: host.to_ascii_lowercase(),
                port,
            }
        }
        _ => return None,
    };

    Some(ParsedRequest {
        target,
        header_end: end,
    })
}

/// Decide what to do with the bytes read so far. Pure: no sockets, no I/O.
/// Only a complete header terminator can produce `Denied` or `Allowed`; a
/// denied request must not be mistaken for one that needs more bytes.
fn decide(request: &[u8]) -> Decision {
    if header_end(request).is_none() {
        return Decision::Incomplete;
    }
    match parse_request(request) {
        Some(parsed) => Decision::Allowed(parsed),
        None => Decision::Denied,
    }
}

/// Parse `host:port=127.0.0.1:port` mappings. Malformed or non-loopback
/// entries are ignored so a test override can never widen the allowlist.
fn parse_endpoint_overrides(raw: &str) -> Overrides {
    let mut overrides = Overrides::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((left, right)) = entry.split_once('=') else {
            continue;
        };
        let Some((host, port)) = split_authority(left.trim()) else {
            continue;
        };
        let Ok(addr) = right.trim().parse::<SocketAddr>() else {
            continue;
        };
        if !addr.ip().is_loopback() {
            continue;
        }
        overrides.insert((host.to_ascii_lowercase(), port), addr);
    }
    overrides
}

/// Serve one connection: enforce the allowlist, open the upstream socket,
/// then relay bytes in both directions.
async fn handle_connection(mut client: UnixStream, overrides: Arc<Overrides>) {
    let mut buffer = vec![0u8; MAX_HEADER_BYTES];
    let mut filled = 0usize;
    let parsed = loop {
        if filled == buffer.len() {
            break None;
        }
        match client.read(&mut buffer[filled..]).await {
            Ok(0) => break None,
            Ok(read) => {
                filled += read;
                match decide(&buffer[..filled]) {
                    Decision::Allowed(parsed) => break Some(parsed),
                    Decision::Denied => {
                        let _ = client.write_all(FORBIDDEN).await;
                        return;
                    }
                    Decision::Incomplete => {}
                }
            }
            Err(_) => break None,
        }
    };

    let Some(parsed) = parsed else {
        let _ = client.write_all(FORBIDDEN).await;
        return;
    };

    let ParsedRequest { target, header_end } = parsed;
    let (host, port) = match &target {
        Target::Connect { host, port } | Target::Absolute { host, port } => (host.as_str(), *port),
    };

    // The override is consulted only after `parse_request` has enforced the
    // allowlist, so it cannot turn a denied host into an allowed one.
    let key = (host.to_owned(), port);
    let upstream = if let Some(addr) = overrides.get(&key) {
        TcpStream::connect(*addr).await
    } else {
        TcpStream::connect((host, port)).await
    };
    let mut upstream = match upstream {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client.write_all(FORBIDDEN).await;
            return;
        }
    };

    match target {
        Target::Connect { .. } => {
            if client.write_all(CONNECT_ESTABLISHED).await.is_err() {
                return;
            }
            let pending = &buffer[header_end..filled];
            if !pending.is_empty() && upstream.write_all(pending).await.is_err() {
                return;
            }
        }
        Target::Absolute { .. } => {
            if upstream.write_all(&buffer[..filled]).await.is_err() {
                return;
            }
        }
    }

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let _ = tokio::try_join!(
        tokio::io::copy(&mut client_read, &mut upstream_write),
        tokio::io::copy(&mut upstream_read, &mut client_write),
    );
}

/// Accept connections until the listener is dropped or fails.
async fn accept_loop(listener: UnixListener, overrides: Arc<Overrides>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let overrides = Arc::clone(&overrides);
        tokio::spawn(handle_connection(stream, overrides));
    }
}

/// Owns the running proxy. Dropping it stops the accept task and unlinks the
/// socket so a later Run can bind the same path.
#[derive(Debug)]
pub struct ProxyGuard {
    socket_path: PathBuf,
    task: JoinHandle<()>,
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Bind the install proxy socket for `policy` and start accepting in the
/// background. The socket path exists when this returns.
pub fn start(policy: &Policy) -> Result<ProxyGuard, CoreError> {
    let socket_path = proxy_socket(policy);
    match std::fs::remove_file(&socket_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(CoreError::Io(err)),
    }

    let listener = std::os::unix::net::UnixListener::bind(&socket_path).map_err(CoreError::Io)?;
    listener.set_nonblocking(true).map_err(CoreError::Io)?;
    let listener = UnixListener::from_std(listener).map_err(CoreError::Io)?;

    let raw_overrides = std::env::var(TEST_ENDPOINT_ENV).unwrap_or_default();
    let overrides = Arc::new(parse_endpoint_overrides(&raw_overrides));
    let task = tokio::spawn(accept_loop(listener, overrides));

    Ok(ProxyGuard { socket_path, task })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_target() {
        let request =
            b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry.npmjs.org:443\r\n\r\n";
        let parsed = parse_request(request).expect("CONNECT should parse");
        assert_eq!(
            parsed.target,
            Target::Connect {
                host: "registry.npmjs.org".to_owned(),
                port: CONNECT_PORT,
            }
        );
        assert_eq!(parsed.header_end, request.len());
    }

    #[test]
    fn parses_absolute_http_target() {
        let request = b"GET http://pypi.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n";
        let parsed = parse_request(request).expect("absolute GET should parse");
        assert_eq!(
            parsed.target,
            Target::Absolute {
                host: "pypi.org".to_owned(),
                port: PLAIN_HTTP_PORT,
            }
        );
        assert_eq!(parsed.header_end, request.len());
    }

    #[test]
    fn parses_absolute_http_target_with_explicit_port() {
        let request = b"GET http://index.crates.io:80/config.json HTTP/1.1\r\n\r\n";
        let parsed = parse_request(request).expect("explicit port 80 should parse");
        assert_eq!(
            parsed.target,
            Target::Absolute {
                host: "index.crates.io".to_owned(),
                port: PLAIN_HTTP_PORT,
            }
        );
    }

    #[test]
    fn rejects_ip_literal_targets() {
        let requests: [&[u8]; 4] = [
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n",
            b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
            b"GET http://127.0.0.1/ HTTP/1.1\r\n\r\n",
            b"GET http://2130706433/ HTTP/1.1\r\n\r\n",
        ];
        for request in requests {
            assert!(parse_request(request).is_none());
        }
    }

    #[test]
    fn rejects_non_allowlisted_hosts() {
        assert!(parse_request(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"GET http://evil.example/ HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"CONNECT registry.npmjs.org.evil:443 HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn rejects_wrong_ports() {
        assert!(parse_request(b"CONNECT registry.npmjs.org:80 HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"CONNECT registry.npmjs.org:8443 HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request(b"GET http://registry.npmjs.org:443/ HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn complete_denied_request_is_denied_not_incomplete() {
        let request = b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n";
        assert_eq!(decide(request), Decision::Denied);
    }

    #[test]
    fn partial_request_is_incomplete() {
        assert_eq!(
            decide(b"CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: registry"),
            Decision::Incomplete
        );
    }

    #[test]
    fn parses_test_endpoint_override() {
        let overrides = parse_endpoint_overrides(
            "registry.npmjs.org:443=127.0.0.1:41234,pypi.org:443=127.0.0.1:41235",
        );
        assert_eq!(overrides.len(), 2);
        assert_eq!(
            overrides.get(&("registry.npmjs.org".to_owned(), CONNECT_PORT)),
            Some(&"127.0.0.1:41234".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            overrides.get(&("pypi.org".to_owned(), CONNECT_PORT)),
            Some(&"127.0.0.1:41235".parse::<SocketAddr>().unwrap())
        );
    }

    #[test]
    fn ignores_non_loopback_overrides() {
        let overrides = parse_endpoint_overrides("registry.npmjs.org:443=8.8.8.8:443");
        assert!(overrides.is_empty());
    }
}
