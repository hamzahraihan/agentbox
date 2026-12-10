# Integrating agentbox with a host tool

This page is the interface a host tool (a worktree manager, an eval harness, an
MCP client, an orchestrator) can rely on. It is deliberately small: agentbox is
a sandbox primitive, not a platform.

## The one rule: the dependency points one way

A host may depend on agentbox. agentbox never depends on, imports, bundles or
requires a host. Installing agentbox alone must give a complete sandboxed CLI;
installing a worktree manager or an eval harness must not be necessary to use
agentbox.

A host locates the binary (an explicit path or `PATH`), probes it, and uses it
when it is usable. When it is not, the host either runs unconfined while
recording that fact, or refuses. It must never imply confinement it did not
get. agentbox's own failures are fail-closed: a Run that cannot apply a layer
exits `125` instead of silently weakening the sandbox.

## The stable surface

### Invocation

```text
agentbox run --project <dir> [flags] -- <command...>
```

The host passes the working directory as `--project` and the child argv after
`--` unchanged. agentbox never goes through a shell and never rewrites the
child argv.

### The `--json` event stream

With `--json`, stdout carries exactly one JSON object per line and nothing
else; agentbox's own messages go to stderr. Every object is an envelope with
`version: 1` and the payload fields flattened beside `type`
([ADR 0010](adr/0010-json-events-additive-v1.md)):

| `type` | Fields | Meaning |
|---|---|---|
| `started` | `command` | The child argv was launched |
| `stdout` | `text` | One line of the child's stdout |
| `stderr` | `text` | One line of the child's stderr |
| `limit_hit` | `kind` | A limit or budget was hit (`timeout`, `CPU limit`, `memory limit`, `file size limit`, ...) |
| `denied` | `path`, `kind`, `policy_change` | The filtered view denied a path; `policy_change` names the Policy key a one-Run approval would loosen |
| `canary_read` | `path` | A honeypot canary was read through the filtered view; alert-only by default (the Run continues, no contents logged; with `--canary-stop` the Run is terminated and exits 123; [ADR 0026](adr/0026-honeypot-canary-alerts.md), [ADR 0027](adr/0027-canary-stop-semantics.md)) |
| `exited` | `code`, `timed_out` | The Run ended; `code` is null when a signal or the harness ended it |

Version 1 is additive-only. A host must reject an envelope whose `version` it
does not know instead of guessing at its fields.

### Exit codes

| Code | Meaning |
|---|---|
| the child's own code | Passed through unchanged |
| `123` | A resource limit or budget was hit |
| `124` | The wall-clock timeout was hit |
| `125` | Sandbox setup or policy error; the child did not run |

A host that cares why a Run ended should read the `limit_hit`/`exited` events,
not only the code, because a child can itself exit `123`.

### Persisted evidence

- `agentbox log --violations` prints the Run's persisted violation log.
  This log is not a feed of blocked writes: it records observed limit hits
  and honeypot canary reads
  (`ts`, `project`, `kind`) at `~/.config/agentbox/violations.jsonl`, and
  kernel `EACCES`/`EROFS` denials from bubblewrap or Landlock are silent. A
  headless `run` also does not enable the filtered view that emits `denied`, so
  an empty violation stream does not mean nothing was blocked.
- `agentbox learn --json` prints read-only suggestions as JSON; it never
  applies them.
- `agentbox daemon` prints one run id; `agentbox attach` is read-only and
  replays the journal; `agentbox stop` is the only way to end a daemonized Run.

## Optionality and feature detection

A host should probe what it needs and degrade per capability:

```text
agentbox --version           # reports the binary and its build
agentbox run --help          # the flags this build actually accepts
```

Treat the `--json` schema version as the contract, not agentbox's package
version. If `--json` is missing, do not parse stdout as events. If `--net` is
missing, do not assume network isolation was configured the way the host asked.

## Platform

- Sandboxing is Linux 5.13+ and WSL2 only today. A native Windows backend is
  still a stretch goal; on any other platform a host must record that no
  sandbox was applied.
- Keep the project (and any worktree) on the Linux filesystem, not under
  `/mnt/*` on WSL: it is slow, and Landlock and bubblewrap behave differently
  there.
- bubblewrap mounts a private `/tmp`, so build directories and worktrees under
  `/tmp` are invisible to the sandbox and can break setup with exit `125`. Use
  `/var/tmp` instead.
- The project is canonicalized and refused when it is `/`, a home directory,
  or an ancestor of one.

## Network and credentials

- The network is off by default. A host that needs a hosted model must ask for
  `--net on` or `--net proxy` explicitly; the opt-out is printed on stderr and
  applies to that Run only.
- The child's environment is scrubbed to an allowlist (`PATH`, a sandbox-local
  `HOME`, `LANG`, `TERM`). API keys are never inherited. A host cannot pass a
secret by exporting it in the parent environment. A host that needs an agent login or cache to persist across Runs passes `--home-dir <dir>` (accepted by `run`, `tui`, and `daemon`); the directory is created if missing and never deleted by agentbox, and no Policy file can set it. A host that needs durable agent state outside the project passes `--writable-path DIR` explicitly (repeatable, CLI-only, announced as a policy opt-out); the directory is caller-owned and its contents are not snapshotted.
- Use the [credential proxy](../README.md#credential-proxy) (the child sees a
  placeholder and a base URL) or a file the host deliberately places in the
  project. Do not weaken the environment rules to make an agent work.
- `proxy.allow` is required in proxy mode; `[credentials.NAME]` entries are not.
  A host whose agent already holds its own key can use `--net proxy` as a plain
  hostname filter, which is still tighter than `--net on`.

## What agentbox does not provide

- Host-specific flags or profile formats. A host with its own frozen contract
  adapts on its side, or contributes a generic, documented feature.
- A session. One Run is one command; a host starts a fresh Run per task.
- Git, worktree or task semantics. A worktree is just a directory.

## Known hosts

Neither project is required to use agentbox, and agentbox has no code that
knows about either.

- **Gauntlet** (eval and observability harness) drives `run --json --net ...
  --memory-limit ... --timeout ... -- /bin/sh -c ...` and parses the version 1
  events above.
- **Antakarsa** (worktree manager) has an agentbox runner behind a frozen
  interface contract (its `docs/agentbox-contract.md`, version 2). Version 1
  described `run --profile <json> --violations-json`, which agentbox never
  published; version 2 uses the documented surface above (`run --project ...
  --json --net off|proxy ...`) and has been exercised against a real agentbox
  binary, including a real-agent run recorded in Antakarsa's evidence page of
  2026-12-08. Antakarsa reports `agentbox --version` verbatim, so keep the
  crate version in step with release tags.
