# TUI dashboard and violation log design

Date: 2026-11-26
Ticket: hamzahraihan/agentbox#11
Status: design approved by the developer; awaiting spec review

## Context

`agentbox-core` exposes an `Event` enum (`events.rs`) over a `tokio::sync::mpsc`
channel. The headless CLI consumes it in `main.rs` and either prints text or
serializes `EventEnvelope` to `--json`. There is no `Violation` type, no log
file, and no terminal-escape handling anywhere in `crates/`. ADR 0009 scopes
the violation log to observable events because bubblewrap and Landlock emit
silent EACCES denials; ADR 0010 makes the JSON event schema additive-only v1.
`agentbox-cli` is a binary-only crate, and AGENTS.md §11 documents
`agentbox tui --project <dir>`.

## Decisions

| Decision | Choice |
|---|---|
| Violation source | Emitted `LimitHit` events only; no new core events |
| Storage | `~/.config/agentbox/violations.jsonl`, beside the policy config, outside the project |
| Record | Separate JSONL record with unix-seconds timestamp, project, and limit kind |
| Event schema | Unchanged; `--json` and raw stdout stay byte-exact |
| TUI placement | `tui` subcommand in `agentbox-cli` |
| TUI feed | The TUI starts its own Run and consumes the same in-process channel as `run` |
| Escape stripping | Private render helper in the TUI only |
| Dependencies | `ratatui` and `crossterm` in `agentbox-cli` only |

## Scope

In: `tui` and `log` subcommands, shared run setup, violation record writer and
reader, TUI-only escape stripping, tests, and documentation.

Out: changes to `agentbox-core`, the `Event` variants or fields, `--json`
output, backend instrumentation, daemon/attach, and logging of command args.

## Architecture

- **Shared setup** (`crates/agentbox-cli/src/setup.rs`): lift the inline
  config resolve → Policy → backend plan → filtered-view mount and watchdog
  wiring out of `main.rs` into one helper. Both `run` and `tui` call it, so
  there is no second security path. Notices and setup errors keep their
  current stderr and exit-125 behavior.
- **Violations** (`crates/agentbox-cli/src/violations.rs`): `append(kind,
  project)` creates the config directory if needed and appends one JSON line;
  `read_tail(20)` reads the last records. Command arguments are never written,
  because they may contain secrets (AGENTS.md §8.10). A missing file is an
  empty log.
- **TUI** (`crates/agentbox-cli/src/tui.rs`): ratatui with `CrosstermBackend`.
  Panels show Runs (start, exit, code), Violations (records read from the JSONL
  file), Live limit hits (events from the current Run), and a stdout/stderr
  tail. It parses the same policy flags as
  `run` plus `-- <command...>`, starts the Run through `agentbox_core::run`,
  and renders from the same channel. On exit it restores the terminal and
  returns the same mapped code as `run`: child code, 123, 124, or 125.
- **Escape stripping**: a private helper in `tui.rs` removes CSI and OSC
  sequences from display text. Core text and the headless CLI output are not
  changed.

Record shape:

```json
{"ts":1764160000,"project":"/home/dev/project","kind":"CPU limit"}
```

## Data flow

1. `tui` or `run` parses flags and calls the shared setup helper.
2. A channel is created; `core::run` receives the Policy, command, sender, and
   RunPlan.
3. The CLI consumer forwards `Stdout`/`Stderr` to output or TUI state,
   `Started`/`Exited` to the Runs panel, and `LimitHit` to both the live panel
   and `violations::append`.
4. `RunOutcome` maps to the final exit code; the TUI restores the terminal
   first.
5. `log --project <dir> [--tail]` reads the JSONL file and prints the records;
   `--tail` limits output to the last 20.

## Failure handling

- `tui` refuses with exit 125 when stdout is not a terminal, instead of
  writing control sequences into a pipe.
- A terminal guard restores raw mode on every exit path, including error.
- An unreadable violation file is an error with exit 1; a missing file is an
  empty log.
- A failure to append a violation is reported on stderr and never changes the
  Run's exit code.

## Verification

- Private unit test: escape stripping removes CSI/OSC sequences and leaves
  plain text intact.
- Binary-driven integration tests: a Run with a tight CPU limit appends a
  `"CPU limit"` record; `log --tail` shows it and honors the 20-record bound; a
  clean Run adds no record.
- Existing `json.rs` and `smoke.rs` tests remain the guard for byte-exact raw
  stdout and `--json`.
- TUI smoke, when a pseudo-terminal is available, launches the real binary and
  asserts it exits with the Run's code. No test-only flags or interfaces.

## Documentation

- README: `tui` and `log` usage, record shape, and an explicit statement that
  only observable limit hits are logged and silent EACCES denials from
  bubblewrap or Landlock are not reported (ADR 0009).
- AGENTS.md §11: show the TUI command argument.
- ROADMAP.md: mark the TUI and violation-log item done.

## Non-goals

No core event changes, no IPC or event file for attaching to a running
session, no new backend instrumentation, and no full denial feed.
