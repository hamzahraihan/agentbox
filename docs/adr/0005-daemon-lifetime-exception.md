# Daemon runs are an explicit no-orphans exception

Daemon mode keeps a process tree alive after the CLI exits so `attach` can
reconnect later. This is the only exception to the no-orphans invariant: the
run must be explicitly daemonized, and termination requires an explicit stop
command. We accepted the exception because tmux-like attachment cannot coexist
with unconditional cleanup on exit. See the
[threat model](../../AGENTS.md#3-threat-model) and the tests named under
**Consequences** below.

## Decision

`agentbox daemon` validates the request, creates a run id under
`$HOME/.local/share/agentbox/runs/<project-key>/<run-id>/`, writes an atomic
status file, then re-execs itself in a new session as a detached supervisor.
The launching CLI prints the run id and exits. The supervisor owns everything
whose lifetime is tied to a run: `PreparedRun` and its FUSE view, the watchdog
whose parent-death signal is bound to the supervisor, the policy sandbox home,
the proxy guard and the event receiver.

Events are appended to a single-writer JSONL journal. `attach` replays and tails
that journal through the existing TUI rendering. It does not prepare a policy,
run a child, kill processes or append violations; replaying a denial cannot
approve a one-Run opt-out for a run the attaching process does not own.

`stop` writes a marker that the supervisor polls between run steps. The
supervisor aborts the run, kills the recorded root and its descendants, lets
the RAII guards unmount the view and remove the sandbox home, then publishes a
terminal status. `stop` waits for that status and for `/proc` to show no
surviving descendants. If the supervisor does not acknowledge in time, `stop`
verifies the recorded PID's start time before escalating, so a reused PID
cannot make it signal an unrelated tree.

## Consequences

- Ordinary runs keep the parent-owned RAII chain and still leave no orphans;
  this is asserted in `crates/agentbox-cli/tests/daemon_cli.rs` and the existing
  `cleanup.rs` hostile tests.
- A daemon run's child output lives in the journal, not on the launching CLI's
  stdout. Only the run id is printed there.
- Landlock-only runs use a detached watchdog with a parent-death signal so a
  SIGKILLed agentbox kills the process tree; `stop` also verifies that no
  descendant survives by walking `/proc`
  (`crates/agentbox-cli/tests/cleanup.rs`,
  `crates/agentbox-cli/tests/stop.rs`).
- A SIGKILLed supervisor can leave a stale `running` status. Consumers validate
  the PID's start time, and v1 does not reap old run directories.
- The journal is append-only and unbounded in v1; rotation is a later ticket.
- Multiple attaches are permitted. The journal is single-writer and
  multi-reader; there is no exclusive-attach lock. Attached viewers are covered
  by `crates/agentbox-cli/tests/attach_pty.rs`.
