# Coding standards

Read this file when writing or reviewing Rust changes in agentbox. AGENTS.md
keeps the navigation pointers; this file holds the detailed rules a reviewer
enforces.

## Testing

- Every security feature ships with an escape test that fails without it.
  Write the failing test first.
- The hostile suite must cover: `../` traversal, symlink escapes, hard links
  and `mv` tricks, reading `~/.ssh` and other secrets, writing outside the
  project, fork bomb, infinite loop, memory bomb, huge file writes,
  `/proc/*/environ` reads, network access with net off, orphaned background
  processes, writes to protected paths, writes to `/mnt/*` under WSL, and a
  denied syscall (`ptrace`) that succeeds again with `--no-seccomp`.
- Positive tests prove normal work still functions: `git`, `python`,
  `cargo build` inside the project.
- Run tests against every backend that supports the feature.
- Tests use a temporary fake `HOME`. They never touch the real home directory
  or the network.
- Interactive behavior that users drive through a terminal needs an automated
  PTY test. A disposable script outside the repository is evidence, not a
  regression guard.
- Process-tree assertions through `/proc` must read every
  `/proc/<pid>/task/<tid>/children` file, not just the leader thread's. Tokio
  can spawn a child from a worker thread, so the leader's file misses it.
- Tests drive a public or deliberately `pub(crate)` interface. A test that
  must reach a private helper is a signal to widen the interface, not to test
  internals.

## Style

- Stable Rust. `thiserror` in core, `anyhow` in binaries.
- No `unwrap()` or `expect()` outside tests, except for proven invariants with
  a message explaining why.
- Use `tracing` for logging. Never `println!` in core.
- Keep dependencies minimal and justify each new one in the commit message.
  This is a security tool, so supply chain matters.
- Document public items. Keep modules small.

## Review

- Check against AGENTS.md security invariants before approving behavior changes.
- Confirm that any new default is strict and that weakening one is explicit,
  logged, and covered by a test.
- Verify that tests observe behavior through public interfaces, not internals.
- A reader of a versioned stream must reject unknown versions; a long-lived
  viewer must re-read mutable status instead of caching it at startup.
- Ask before adding a dependency, changing an exit code, or changing the policy
  schema.
- When adding an event-sender clone held by a long-lived thread (the FUSE
  view daemon is the standing example), trace who drops the last clone:
  nothing may await channel-close before dropping the holder, or teardown
  deadlocks waiting for a sender that can never go away.
- When a merge resolves doc conflicts by union (both sides kept), re-read the
  joined paragraphs before pushing: a dropped hanging indent or spliced
  sentence looks fine in `git diff` but breaks on the page, and no guardrail
  checks markdown structure (README bullet shipped broken in PR #45's merge,
  retro #5).
