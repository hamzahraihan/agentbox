# Agentbox

agentbox runs a command in a restricted environment so it can only change the project folder it was started in. This glossary defines the terms used in that design. See the [threat model](AGENTS.md#3-threat-model) for the boundary and the hostile tests in `crates/agentbox-cli/tests/` for its evidence.

## Language

**Run**:
A single sandboxed execution of a command under one policy.
_Avoid_: sandbox session, invocation

**Run request**:
A caller's description of a Run, resolved into the Policy, backend plan, Snapshot placement and notices that the launching CLI uses to start it. Resolving creates no processes and no filesystem state; starting the Run does.
_Avoid_: validation, validated request

**Project folder**:
The directory a run is permitted to modify; the folder agentbox was started in.
_Avoid_: workspace, working directory

**Policy**:
The data describing allowed reads, writes, and network destinations, plus the limits on a run.
_Avoid_: ruleset, rule file

**Backend**:
An isolation mechanism that enforces a policy.
_Avoid_: isolation method, sandbox implementation

**Violation**:
An access attempt the policy denies.
_Avoid_: denial, breach

**Limit hit**:
A resource threshold reached during a run.
_Avoid_: quota exceeded, cap hit

**CPU budget**:
The Run-wide CPU time read from the cgroup `cpu.stat` and checked against
`--cpu-limit`, with `RLIMIT_CPU` kept as a per-process hard backstop. It is not
`cpu.max`: that throttles bandwidth per period instead of bounding total CPU.
_Avoid_: cpu.max quota, CPU throttle

**Syscall denylist**:
The seccomp filter the Landlock helper installs immediately before `exec`.
It allows every syscall except a fixed set that only host-level tools need
(`ptrace`, module loading, `bpf`, mounts, reboot and the keyring), which fail
with `EPERM`. `--no-seccomp` disables it and is reported as a Policy opt-out.
_Avoid_: seccomp profile, syscall allowlist

**Snapshot**:
The saved project-folder state that undo restores.
_Avoid_: checkpoint, backup

**Overlay**:
A working copy of the project folder used before reviewed changes are merged back.
_Avoid_: staging copy, shadow copy

**Apply**:
The command that merges a reviewed overlay's work copy into the live project folder.
_Avoid_: merge, commit overlay

**Diff**:
The command that lists the files an overlay changed, marking protected and suspicious paths.
_Avoid_: changelog, status

**Credential proxy**:
An out-of-sandbox service that is the sole route out of an isolated network namespace in `--net proxy` mode.
It filters by exact hostname (no IP literals, deny wins) and injects configured credentials only into absolute-form HTTP requests through it.
CONNECT tunnels are filtered by hostname but not intercepted, so HTTPS requests get no injected credential.
The child holds only a placeholder key and a base URL; the real key stays in the host config and proxy.
Install mode uses a fixed, minimal registry proxy that carries no credentials.
See the [threat model](AGENTS.md#3-threat-model) for what is and is not defended.
_Avoid_: secret broker, token injector

**Preset**:
A built-in policy for a specific coding agent, selected with `--agent`.
The built-in names are `claude-code`, `codex-cli`, `gemini-cli`, `opencode` and `aider`.
It adds only read paths and hostname allowlist entries, never writes outside the project or credentials.
Agent configuration writes go to the sandbox-local HOME.
System reads were already allowed in a strict Run; a preset just names the paths and hosts that agent needs.
_Avoid_: agent profile, agent configuration

**Stack template**:
A built-in policy for a project toolchain, selected with `--stack`.
The built-in names are `python`, `node`, `rust` and `go`.
It adds only read paths and hostname allowlist entries, never writes outside the project or credentials.
It applies above the built-in defaults and below the agent preset, config file and CLI flags.
_Avoid_: language profile

**Budget guard**:
A configurable soft stop on files changed or processes spawned during a run.
_Avoid_: soft limit, threshold

**Allow once**:
A confirmed, one-Run Policy opt-out after an observable denial.
_Avoid_: permanent exception, silent retry

**Install mode**:
A Run-wide network mode that allows only fixed package-registry hosts through an enforcing sole-route proxy; arbitrary hosts are denied.
_Avoid_: install session

**Daemon run**:
A Run explicitly started with `daemon`, owned by a detached supervisor so it survives CLI exit. It is the only exception to the no-orphans invariant and ends only when it finishes or `stop` is used.
_Avoid_: background job, detached shell

**Supervisor**:
The host-side process that owns a daemon Run's filtered view, watchdog, event journal and process tree after the launching CLI exits.
_Avoid_: daemon thread, helper process

**Journal**:
The append-only JSONL file of versioned events for one daemon Run. `attach` replays it and then tails it.
_Avoid_: log file, history dump

**Attach**:
The read-only TUI view of a daemon Run. It cannot approve a policy opt-out for a Run it does not own.
_Avoid_: connect, join session

**Stop**:
The command that requests termination of a daemon Run and verifies that no descendant survives before exiting 0.
_Avoid_: kill, shutdown

**Learning mode**:
A read-only analysis that suggests Policy changes from observable events and bundled Preset/Stack data. It never infers silent EACCES denials and never applies a change.
_Avoid_: auto-fix, inferred denial

See the [threat model](AGENTS.md#3-threat-model) for the daemon no-orphans
exception. Survival is covered by `crates/agentbox-cli/tests/daemon.rs`, tree
termination by `crates/agentbox-cli/tests/stop.rs`, read-only attach by
`crates/agentbox-cli/tests/attach_pty.rs`, and unchanged ordinary-run cleanup by
`crates/agentbox-cli/tests/daemon_cli.rs`. Learning mode's observable-only
limit is covered by `crates/agentbox-cli/tests/learn.rs` and ADR 0019.
