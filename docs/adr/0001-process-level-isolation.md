# Process-level isolation instead of containers or microVMs

agentbox targets solo developers who want fast startup and direct access to the project folder. We chose process-level isolation (bubblewrap and Landlock on Linux and WSL2) and excluded a custom VMM, a per-session kernel, and a private Docker daemon from v1. The trade-off is a weaker isolation boundary than a microVM in exchange for no daemon to manage and no virtual machine to boot.

Measured end-to-end medians on the release host are in the [README benchmark table](../../README.md#benchmarks); startup is not claimed to be zero. See the [threat model](../../AGENTS.md#3-threat-model) for the boundary and `crates/agentbox-cli/tests/positive.rs` for normal work on each backend.
