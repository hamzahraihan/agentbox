# Allow-once with confirmed restart design

Date: 2026-11-26
Ticket: hamzahraihan/agentbox#12
Status: design approved by the developer; awaiting spec review

## Context

ADR 0008 records the decision: a Landlock Policy cannot be loosened after a Run starts, so a TUI "allow once" approval updates the Policy and starts a fresh Run, and only after explicit confirmation that partial side effects from the denied Run may repeat. The current Event stream has no denial variant; the violation log records limit hits only. The filtered FUSE view hides `.env*` paths inside the project and reports nothing today. ADR 0009 states that Landlock and bubblewrap EACCES denials are silent and out of scope for v1.

## Decisions

| Decision | Choice |
|---|---|
| Denial source | Filtered FUSE view for `.env*` attempts only; no kernel tracing |
| Approval scope | One fresh Run via a CLI-style `allow_dotenv` override; config file untouched |
| Denied Run | Killed immediately through `/proc` descendants before the modal |
| Confirmation | TUI modal naming `allow_dotenv=true for one Run`, warning that side effects may repeat; `y` approves, other keys and Esc decline |
| Core API | One additive `Event::Denied` variant; no `Policy` mutation or new cancellation handle |
| Observability | WSL `/mnt` denials remain invisible in v1 and are documented as such |

## Scope

In: the Denied event, FUSE-view reporting with deduplication, TUI kill/modal/restart flow, binary-driven tests, and documentation.

Out: full denial feeds, kernel tracing, persistent approvals, session-wide opt-outs, mutation of a running Policy, and `.env*` approval for headless runs.

## Architecture

- **Core event** (`crates/agentbox-core/src/events.rs`): add `Event::Denied { path: String, kind: String, policy_change: String }`. `kind` is `hidden .env* path`; `policy_change` is `allow_dotenv`. Only the attempted path is reported, never file contents. The JSON schema remains additive version 1 (ADR 0010).
- **Filtered view** (`crates/agentbox-cli/src/fuse_view.rs`): add `mount_with_events(root, mountpoint, sender)` alongside `mount`. `FilterFs` stores the sender and emits at most one Denied per hidden path per Run on lookup, getattr and write attempts. Existing `hidden(name)` and `hidden_path(path)` helpers decide eligibility. Dedup lives in `State`.
- **Shared setup** (`crates/agentbox-cli/src/setup.rs`): `prepare` accepts an optional event sender and passes it to the filtered view. Headless `run` passes `None`; the TUI passes a clone of its channel. No config file is written.
- **TUI** (`crates/agentbox-cli/src/tui.rs`): on Denied, kill the current Run's descendants via `/proc`, await the run task, then show the modal. `y` creates fresh `RunFlags` with `allow_dotenv=true`, calls `prepare` again and starts a new `core::run`; all other keys decline. The fresh Run's exit code becomes the TUI's final code.
- **Kill helper** (CLI-only): use `agentbox_core::limits::descendant_pids(process::id())` and `libc::kill(SIGKILL)`, excluding the TUI process itself. Failure to kill blocks approval and is reported on stderr.

## Data flow

1. The TUI creates its Event channel and calls `setup::prepare` with a sender.
2. The FUSE view observes a hidden path attempt and emits `Denied` once.
3. The TUI receives `Denied`, kills the current Run tree, and sets modal state.
4. The modal shows the exact Policy change and the repeated-side-effects warning.
5. `y` starts a new Run with the one-run override; decline ends the flow with the denied Run's code.
6. After the fresh Run exits, the TUI restores the terminal and exits with its code. No approval state is written or retained.

## Failure handling

- A FUSE mount failure remains a setup error (125); a closed event sender never weakens policy.
- If the denied Run cannot be killed, no modal is shown and no restart is attempted.
- Declining closes the modal and leaves the Run ended.

## Verification

- Unit tests: Denied JSON shape, FUSE dedup per hidden path.
- PTY integration tests through the real binary: `.env*` attempt shows the denial and exact modal text; `y` starts one fresh Run with the override visible on stderr; decline starts no second Run.
- Negative test: editing the config file while a Run is active does not loosen that Run's Policy.
- Existing raw-stdout and `--json` byte-exactness tests remain green.

## Documentation

- README: the approval flow, its one-Run scope, and the fact that kernel EACCES denials are not reported.
- ADR 0009: add that filtered-view denials are observable while bubblewrap/Landlock EACCES remains silent.
- ROADMAP: mark the allow-once item done.
- GLOSSARY: define "Allow once" as a one-Run, confirmed Policy opt-out.

## Non-goals

No full denial feed, no kernel tracing, no persistent approvals, no in-place Policy loosening, and no headless approval path.
