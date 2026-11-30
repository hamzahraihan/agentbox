# Install mode uses a fixed registry proxy

Install mode (`--net install`) enforces a fixed package-registry allowlist through a minimal proxy pulled forward from the P1 credential-proxy work. The allowlist is fixed for the whole Run. There is no mid-Run switch and no informational preset that only warns, so a Run either enforces the allowlist or refuses to start.

The proxy is the Run's sole route out. `bwrap --unshare-net` isolates the Run to loopback, and an in-sandbox forwarder on `127.0.0.1:3128` relays to a pathname Unix socket in the sandbox `HOME`. A host-side proxy binds and exports that socket. It checks the host target in CONNECT requests on port 443 and in absolute-form HTTP requests on port 80, allows only `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `index.crates.io`, `static.crates.io` and `crates.io`, then connects upstream from the host network namespace. No credentials are injected and there is no TLS interception. A Landlock-only Run is refused even under `--best-effort`, because Landlock cannot isolate the network.

ADR 0013 remains correct for `--net on` and for general allow/denylists. This decision supersedes it only for Install-mode registry filtering. General hostname filtering and credential injection remain with the Credential proxy in issue #10.

`crates/agentbox-cli/tests/install_net.rs` exercises the allowlist and the loopback-only route. See the [threat model](../../AGENTS.md#3-threat-model) for what is and is not defended.
