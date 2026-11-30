# Network opt-in is all-or-nothing until the proxy exists

In MVP, `--net=on` gives the run full host network access. Hostname allow/denylists arrive with the P1 credential proxy, which becomes the only route out of the isolated network namespace. We chose not to promise filtering before that mechanism exists, because an unenforced allowlist is worse than an honest all-or-nothing switch.

The proxy modes are now shipped and enforced by `crates/agentbox-cli/tests/install_net.rs` and `crates/agentbox-cli/tests/credential_proxy.rs`. See the [threat model](../../AGENTS.md#3-threat-model) for what the isolated namespace does and does not defend.
