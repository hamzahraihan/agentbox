# AGENTS.md

Instructions for AI coding agents and human contributors working on **agentbox**.
Read this fully before changing code. See `ROADMAP.md` for planned features.

## 1. Project summary

agentbox is a small Rust CLI that runs a command, typically an AI coding agent,
inside a restricted environment so it can only modify the project folder it was
started in.

It is built for solo developers who want straightforward isolation without VMs
or containers, especially when using free or lower-trust models that may
hallucinate, loop forever, or follow prompt injection hidden in files and web
pages.

Two frontends share one core:

- **Headless CLI** for scripts, CI, and being driven by other tools or agents.
- **TUI** (ratatui) for watching a sandboxed run live.

## 2. Non-goals

- Not a replacement for microVMs or containers. No private Docker daemon, no
  per-session kernel.
- No defence against kernel exploits or a determined attacker.
- No protection for data inside the project folder itself (use git).
- No Windows-native backend in v1. Linux and WSL2 only.

## 3. Threat model

**Defends against**

- Accidental writes or deletes outside the project folder.
- Prompt injection: hostile text telling the agent to read secrets or send
  them out.
- Secret leakage through environment variables.
- Runaway processes: fork bombs, infinite loops, memory or disk exhaustion.
- Persistence through files that execute later, outside the sandbox
  (git hooks, editor task files, CI workflows, shell rc files).

**Does not defend against**

- Kernel or hypervisor vulnerabilities.
- Side channels.
- Anything an agent does legitimately inside the project folder.
- Data exfiltration when the user explicitly enables network access.

Any documentation that says "secure" or "isolated" must link to this section.

## 4. Environment

- Target: Linux 5.13+ (Landlock), including WSL2 with Ubuntu 24.04.
- Develop on the Linux filesystem (for example `~/projects/agentbox`). Never
  under `/mnt/*`: it is slow, and Landlock and bubblewrap behave differently
  there, which makes tests misleading.
- Requirements: stable Rust toolchain, `bubblewrap`, `build-essential`, `/dev/fuse`
  and `fusermount3` for the filtered project view.
- On slow disks prefer `cargo check` while iterating and keep `target/` small.
- Hostile tests run only against throwaway directories with fake secrets.

## 5. Repository layout

```
crates/
  agentbox-core/   policy, backends, runner, event stream (no UI code)
  agentbox-cli/    headless commands (clap); integration tests in tests/
```

The hostile suite and `positive.rs` live in `crates/agentbox-cli/tests/`.
The TUI crate is planned, not present yet.

## 6. Commands

Run `./scripts/check.sh` before every commit. The `.githooks/pre-commit`
hook runs the same script when enabled with
`git config core.hooksPath .githooks`.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p agentbox-cli -- doctor
```

The first three must pass before any commit is considered done.

## 7. Architecture rules

1. `agentbox-core` has no UI dependencies: no `clap`, no `ratatui`, no
   `println!`. Frontends depend on core, never the reverse.
2. Core reports everything through an `Event` enum on a `tokio::sync::mpsc`
   channel (Started, Stdout, Stderr, Violation, LimitHit, Exited).
3. Isolation methods implement the `Backend` trait. Adding a backend must not
   require changes in callers.
4. Policy is data. Precedence: built-in defaults, then config file, then CLI
   flags.
5. **Fail closed.** If a restriction cannot be applied (old Landlock ABI,
   missing `bwrap`), refuse to run and say what is missing. Running with
   weaker protection requires an explicit `--best-effort` flag and a printed
   list of what is not enforced.

## 8. Security invariants (never break these)

1. **Default policy:** read-write access only to the project folder, minimal
   read-only system paths, network off, scrubbed environment.
2. **Environment:** the child starts empty plus an allowlist (`PATH`, `HOME`
   pointing at a sandbox dir, `LANG`, `TERM`). API keys are never inherited.
3. **Paths:** canonicalize (resolve symlinks) before adding any path to a
   policy. Refuse a project root of `/` or the user's home directory itself.
4. **Policy file protection:** the sandboxed process must not be able to
   change its own policy. Mount the project-level config read-only or keep it
   outside the project (for example `~/.config/agentbox/`).
5. **Protected paths inside the project:** read-only even though the project
   is writable: `.git/hooks`, `.git/config`, `.vscode/`, `.envrc`,
   `.github/workflows/`, and the agentbox config. `.env*` files are hidden by
   default. Opting out must be explicit and logged.
6. **WSL guard:** when running under WSL, hide `/mnt/*` (Windows drives) by
   default.
7. **Cleanup:** the whole process tree dies when agentbox exits or the timeout
   hits. No orphans.
8. **Limits always set:** timeout, memory, process count, file size, and
   output size all have defaults. "Unlimited" must be asked for explicitly.
9. **Unsafe code:** every `unsafe` block needs a `// SAFETY:` comment.
   Code in `pre_exec` may only use async-signal-safe operations.
10. **Logs:** never write secret values. Redact environment values.

## 9. Testing rules

- Every security feature ships with an escape test that fails without it.
  Write the failing test first.
- The hostile suite must cover: `../` traversal, symlink escapes, hard links
  and `mv` tricks, reading `~/.ssh` and other secrets, writing outside the
  project, fork bomb, infinite loop, memory bomb, huge file writes,
  `/proc/*/environ` reads, network access with net off, orphaned background
  processes, writes to protected paths, and writes to `/mnt/*` under WSL.
- Positive tests prove normal work still functions: `git`, `python`,
  `cargo build` inside the project.
- Run tests against every backend that supports the feature.
- Tests use a temporary fake `HOME`. They never touch the real home directory
  or the network.

## 10. Code style

- Stable Rust. `thiserror` in core, `anyhow` in binaries.
- No `unwrap()` or `expect()` outside tests, except for proven invariants with
  a message explaining why.
- Use `tracing` for logging. Never `println!` in core.
- Keep dependencies minimal and justify each new one in the commit message.
  This is a security tool, so supply chain matters.
- Document public items. Keep modules small.

## 11. CLI contract

```
agentbox run --project <dir> [flags] -- <command...>
agentbox doctor            # check kernel, Landlock ABI, bwrap, WSL exposure
agentbox tui --project <dir> [flags] -- <command...>
agentbox log --project <dir> [--tail]
agentbox undo --project <dir>
```

- The child's stdout goes to stdout. agentbox's own messages go to stderr.
- `--json` emits one JSON event per line with a `version` field. Treat the
  schema as a public API.
- Exit codes: the child's own code is passed through, `124` timeout, `123`
  resource limit or budget hit, `125` sandbox setup or policy error. See the
  README for the current mapping.

## 12. Rules for AI agents working in this repo

- Run hostile experiments only inside agentbox itself or a throwaway directory.
- Never read or modify files outside this repository. Never touch the real
  `~/.ssh`, `~/.aws`, or shell rc files.
- Never weaken a default, delete a test, or mark a failing escape test
  `#[ignore]` to get a green build. A failing escape test means the sandbox
  leaks. Fix the sandbox.
- Do not claim something is secure or isolated in docs or commit messages
  without a test that demonstrates it.
- Ask before adding dependencies, changing exit codes, or changing the policy
  schema.
- One concern per commit. Small, reviewable changes.

## 13. Definition of done

- [ ] `./scripts/check.sh` passes (see §6).
- [ ] New behavior has tests, including at least one negative (escape) test
      for anything security-related.
- [ ] Defaults are still strict.
- [ ] README, threat model, and `ROADMAP.md` updated if behavior changed.
- [ ] No new `unsafe` without a `SAFETY` comment, no new unexplained
      dependency.

## 14. Related files

- `ROADMAP.md`: planned features and priorities.
- `README.md`: usage, results table, benchmarks, and the full threat model.

## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues at `hamzahraihan/agentbox` (uses the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Five canonical triage roles map to same-named GitHub labels. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout: one root `GLOSSARY.md` and `docs/adr/`. See `docs/agents/domain.md`.
