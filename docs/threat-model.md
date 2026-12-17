# Threat model

agentbox runs a command, typically an AI coding agent, inside a restricted
environment so it can only modify the project folder it was started in.
This page is that boundary: what agentbox defends against, what it does
not, and the tests that exercise each guarantee. `AGENTS.md` §8 holds the
security invariants an implementation must never break.


**Defends against**

- Accidental writes or deletes outside the project folder (explicit
  exception: caller-supplied `--writable-path` roots, CLI-only,
  canonicalized, broad roots refused, announced as a policy opt-out; a
  caller-supplied `--home-dir` is likewise refused as a broad root and is
  caller-owned — created if missing, never deleted by agentbox;
  `crates/agentbox-cli/tests/writable_path.rs`).
- Prompt injection: hostile text telling the agent to read secrets or send
  them out.
- Secret leakage through environment variables, including `/proc/*/environ`
  reads of the host process that starts a bubblewrap-only Run
  (`crates/agentbox-cli/tests/escape_fs.rs`).
- Dangerous syscalls that escape the filesystem view or tamper with the host:
  `ptrace`, cross-process memory reads, kernel-module and kexec loading, `bpf`,
  mounts, reboot and keyring calls. A denylist installed by the Landlock helper
  returns `EPERM`; `--no-seccomp` is an explicit, logged opt-out
  (`crates/agentbox-cli/tests/seccomp.rs`).
- Reading host credential directories (`.ssh`, `.aws`, `.gnupg` and
  `.config/gh`) through the read-only root mount
  (`crates/agentbox-cli/tests/escape_secret.rs`).
- Reading a honeypot canary: fake credential files presented only by the
  filtered view, plus Policy-named real paths (`canary_paths`), report a
  `canary_read` event once per path with no contents logged
  (`crates/agentbox-cli/tests/canary.rs`). Reads are served and the Run
  continues (alert-only,
  [ADR 0026](docs/adr/0026-honeypot-canary-alerts.md)) unless
  `--canary-stop` is set, in which case the first canary read terminates
  the Run with exit 123 and no second `limit_hit` event
  ([ADR 0027](docs/adr/0027-canary-stop-semantics.md)); runs without the
  filtered view (overlay, `--allow-dotenv`) print a not-enforced notice, and
  `--no-canaries` is an explicit, logged opt-out. Stop mode is covered on
  every frontend (`tests/canary.rs`, `tests/canary_stop_pty.rs`, and the
  daemon journal test in `tests/daemon.rs`).
- Runaway processes: fork bombs, infinite loops, memory or disk exhaustion
  (`crates/agentbox-cli/tests/limits.rs`; a hard `pids.max`, `memory.max` and
  Run-wide CPU budget from `cpu.stat` where the host delegates a cgroup v2
  subtree, `crates/agentbox-cli/tests/hard_process_cap.rs`,
  `crates/agentbox-cli/tests/hard_memory_cap.rs` and
  `crates/agentbox-cli/tests/hard_cpu_cap.rs`).
- Persistence through files that execute later, outside the sandbox
  (git hooks, editor task files, CI workflows, shell rc files).

**Does not defend against**

- Kernel or hypervisor vulnerabilities.
- Side channels.
- Anything an agent does legitimately inside the project folder. Host paths
  made readable by the read-only root can be copied into the project; an `mv`
  trick therefore cannot be required to leave the project's copy absent. The
  hostile test asserts the outside source is not deleted or modified
  (`crates/agentbox-cli/tests/escape_fs.rs`).
- Reading snapshot contents by a sandboxed child in v1; snapshots are
  tamper-proof but readable, and `.env*` files are never captured.
  Directories named `target` are not captured either (build output);
  undo spares them.
- Data exfiltration when the user explicitly enables network access.
- Orphaned processes from an explicitly daemonized Run. `agentbox daemon` is the
  only exception to no-orphans: a detached supervisor owns the Run until
  `agentbox stop`. Ordinary Runs still kill their whole process tree. See
  `crates/agentbox-cli/tests/daemon.rs`,
  `crates/agentbox-cli/tests/stop.rs`, and
  `crates/agentbox-cli/tests/daemon_cli.rs`.

In `--net proxy` mode the network namespace stays isolated and a host-side proxy
reached through a loopback forwarder is the only route out, so ignoring
`HTTPS_PROXY` cannot bypass the filter. The real credential stays in the host
config and proxy; the child gets only a placeholder and a base URL. The proxy
injects credentials only into absolute-form HTTP requests through it, and
filters CONNECT tunnels by hostname without intercepting TLS, so HTTPS requests
get no injected credential. Filtering is exact hostname matching with no IP
literals and deny wins. A host the user allows can still receive data from the
agent. The guarantees are exercised in
`crates/agentbox-cli/tests/credential_proxy.rs`.

A daemonized Run stores its status and event journal under
`$HOME/.local/share/agentbox/runs/`, outside the Project folder, so the sandboxed
child cannot rewrite its own history
(`crates/agentbox-cli/tests/daemon.rs`). `attach` only replays that journal and
is read-only: it cannot approve a one-Run policy opt-out for a Run it does not
own (`crates/agentbox-cli/tests/attach_pty.rs`). The Landlock-only backend uses
a detached watchdog with a parent-death signal so a SIGKILLed agentbox still
kills the whole process tree; `stop` also verifies that no descendant survives
before it exits 0
(`crates/agentbox-cli/tests/cleanup.rs`, `crates/agentbox-cli/tests/stop.rs`).

Learning mode reads only observable limit hits, filtered-view denials and
bundled Preset/Stack data; it never infers silent EACCES denials and never
applies a suggestion. `agentbox learn` is read-only and states those limits in
its output (`crates/agentbox-cli/tests/learn.rs`,
[ADR 0019](docs/adr/0019-learning-mode-observability.md)).

Any documentation that says "secure" or "isolated" must link to this section.

