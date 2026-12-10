# A canary read may stop the Run on request, via a core stop signal

Status: **accepted** 2026-12-10 (maintainer-approved follow-up under issue #39).
Implements the stop semantics ADR 0026 deferred; alert-only remains the default.

[ADR 0026](0026-honeypot-canary-alerts.md) shipped canary reads as events only
and named stop semantics (`canary_action = "stop"`) a follow-up. This ADR
settles how a canary read terminates a Run when the operator asks for that,
without disturbing the alert-only default or the event schema.

## Decision 1: stop is opt-in Policy (`canary_stop`), CLI `--canary-stop`

Recommend a boolean, not ADR 0026's tentative `canary_action` enum string:
today there are exactly two actions (alert, stop), and a bool mirrors the
existing `canaries` / `--no-canaries` plumbing one-to-one (config file →
`CliOverrides` → `Policy`). If a third action ever appears, it can supersede
this key. Default off. `--no-canaries` wins over `--canary-stop`: with
canaries disabled no event exists to act on, so resolve prints a notice that
stop has no effect in that combination instead of silently accepting a dead
flag. Runs without the filtered view (overlay, `--allow-dotenv`) already
print `not enforced: honeypot canaries (no filtered project view)`; that
notice now also covers stop.

## Decision 2: core owns the kill; frontends only signal

The filtered view lives in the CLI crate and reports `Event::CanaryRead`
over the channel, but the child process is owned by `agentbox_core::run`,
awaited inline by each frontend. No frontend can kill the child through the
event channel, and aborting a spawned run task would not kill the child
(tokio `Child` drop does not signal; the reader/killer tasks would detach).

So core gains a small control handle, `RunControl`, passed into
`agentbox_core::run` alongside the event sender:

- `RunControl::stop()` records the request and wakes the killer.
- The existing limit-killer task watches both the limit `Notify` and the
  stop signal, and SIGKILLs the child PID on either — the same
  die-with-parent tree reap that resource limits already rely on, on every
  back-end, with no new kill path.

Frontends call `stop()` when they consume a `canary_read` and stop mode is
on: the headless consumer (before the `--json` branch, so JSON and plain
mode behave identically), the daemon supervisor's journal writer, and the
TUI live loop. The TUI's attach replay is read-only and never signals,
exactly as it cannot approve a `Denied`.

## Decision 3: a stopped Run is its own outcome, exit 123, no `limit_hit`

`RunOutcome` gains `canary_stop: bool`. When the stop signal fired, the
runner reports it distinctly instead of reusing the limit path:

- No `Event::LimitHit` is emitted. The `canary_read` event already fired
  (once per path, no contents logged) and is the record; a second event
  would double-report one fact and pollute limit accounting (`learn`
  signals, violation-log kinds).
- `Exited { code: None, timed_out: false }` still terminates the stream.
- Headless exit code is 123 — the existing policy-terminated class
  (resource limit / budget hit) — rather than the child's code or a new
  number scripts would have to learn. README's exit-code mapping is updated
  to say so. Daemon status records exit code 123 with state `exited`, like
  a limit hit.

Attribution order after the child is reaped: stop first, then OOM, then
limit state, then normal finish. A canary read that fires the stop is the
earliest causal event; if the child also tripped a limit in the same
instant, the honoured signal is the one the operator configured explicitly.

## Decision 4: alert-only stays default; existing behaviour is untouched

With `canary_stop` off (the default), nothing changes: reads are served,
the Run continues, #37's tests stand. Stop mode only adds the signal on the
same event. A bulk `grep -r` sweep in stop mode ends the Run at the first
canary opened — that is the point of opting in.

## Required hostile tests

- `--canary-stop`, strict back-end: child reads a canary, then would sleep
  and write a marker; the Run ends promptly with exit 123, exactly one
  `canary_read`, no `limit_hit` event, and the marker is never written.
- Landlock-only back-end: same stop behaviour (the kill path is shared).
- `--canary-stop --no-canaries`: Run continues to the child's own exit, no
  events, opt-out notice printed.
- Alert-only default: the existing `tests/canary.rs` suite passes unchanged.
