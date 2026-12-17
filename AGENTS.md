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

## 4. Environment

- Target: Linux 5.13+ (Landlock), including WSL2 with Ubuntu 24.04.
- Develop on the Linux filesystem (for example `~/projects/agentbox`). Never
  under `/mnt/*`: it is slow, and Landlock and bubblewrap behave differently
  there, which makes tests misleading.
- Requirements: stable Rust toolchain, `bubblewrap`, `build-essential`, `/dev/fuse`
  and `fusermount3` for the filtered project view.
- On slow disks prefer `cargo check` while iterating and keep `target/` small.
- Hostile tests run only against throwaway directories with fake secrets.
- For task worktrees and Cargo target dirs, use `/var/tmp/...`, not `/tmp/...`:
  bubblewrap mounts a private `/tmp`, which hides the `agentbox-landlock`
  helper and makes runs fail with setup error 125.
- When another session may be active in this checkout, work in a `/var/tmp`
  worktree off `origin/main` instead of sharing it: a second session switching
  HEAD mid-task sends your commits to its branch (retro #3, #41 recovery).

## 5. Repository layout

```
crates/
  agentbox-core/   policy, backends, runner, event stream (no UI code)
  agentbox-cli/    headless commands (clap); integration tests in tests/
```

The hostile suite and `positive.rs` live in `crates/agentbox-cli/tests/`.
The TUI is a subcommand in `agentbox-cli`, not a separate crate.

## 6. Commands

Run `./scripts/check.sh` before every commit. The `.githooks/pre-commit`
hook runs `./scripts/check-fast.sh` when enabled with
`git config core.hooksPath .githooks`: formatting, process-signal, ignored-test,
executable-bit and commit-identity guards, clippy and unit tests only, so a
flaky FUSE integration test cannot block a commit. `.github/workflows/check.yml`
runs the full suite on push and pull requests.

Commit identity comes from global config only. A local `[user]` block outranks
it, so a stray `git config user.name t` silently authors every later commit
under a placeholder GitHub cannot attribute; `scripts/check-identity.sh` fails
the check when one exists.

Run commits from WSL: `wsl.exe -d Ubuntu-24.04 -- bash -lc 'cd "$HOME/projects/agentbox" && git commit ...'`.
Invoking the hook through PowerShell on the UNC path uses the Windows linker
and fails to compile build scripts.

```bash
./scripts/check-fast.sh
./scripts/check.sh
cargo run -p agentbox-cli -- doctor
```

Before dogfooding the installed binary, confirm it is current:
`agentbox --version` must match `grep '^version' crates/agentbox-cli/Cargo.toml`.
A stale `~/.cargo/bin` build produces misleading slowness reports (retro #6:
a 0.1.0 binary made a 0.5.0 repo look slow).

Reinstall with a shared target dir so rebuilds are incremental:
`CARGO_TARGET_DIR=/var/tmp/agentbox-install-target cargo install --path crates/agentbox-cli --force`.
A fresh worktree otherwise rebuilds the release profile for 7-8 minutes every
install (retro #6).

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
   read-only system paths, network off, scrubbed environment. Explicit
   exception: caller-supplied `--writable-path` roots (CLI-only, so no
   project policy file can widen writes), canonicalized with broad roots
   refused — `/`, `/home`, `/root`, the home directory and its ancestors
   (§8.3 applies to them too); announced as a policy opt-out and
   caller-owned (created if missing, never deleted, not snapshotted).
2. **Environment:** the child starts empty plus an allowlist (`PATH`, `HOME`
   pointing at a sandbox dir, `LANG`, `TERM`). API keys are never inherited.
   `--home-dir <dir>` (CLI-only — no Policy file can set it, so a project
   Policy cannot redirect `HOME`) may point `HOME` at a caller-owned directory
   created if missing and never deleted by agentbox; the default stays a fresh
   sandbox dir per Run. It is refused as a broad root by the same check as
   `--writable-path` (`/`, `/home`, `/root`, the home directory and its
   ancestors).
3. **Paths:** canonicalize (resolve symlinks) before adding any path to a
   policy. Refuse a project root of `/` or the user's home directory itself.
4. **Policy file protection:** the sandboxed process must not be able to
   change its own policy. Mount the project-level config read-only or keep it
   outside the project (for example `~/.config/agentbox/`).
5. **Protected paths inside the project:** read-only even though the project
   is writable: `.git/hooks`, `.git/config`, `.vscode/`, `.envrc`,
   `.github/workflows/`. `.env*` files are hidden by default. Opting out
   must be explicit and logged. The agentbox policy config is not a project
   path: it lives outside the project (§8.4) and a config path inside the
   project is refused, so there is no project config file to guard. Under
   `--allow-dotenv`, absent protected paths are materialized as empty
   placeholder files/dirs in the live project and removed on drop while
   still empty; if agentbox itself is SIGKILLed, empty placeholders may
   remain (harmless: they are empty, guarded on the next run, and safe to
   remove by hand).
6. **WSL guard:** when running under WSL, hide `/mnt/*` (Windows drives) by
   default.
7. **Cleanup:** the whole process tree dies when agentbox exits or the timeout
   hits. No orphans.
8. **Limits always set:** timeout, memory, process count, file size, and
   output size all have defaults. "Unlimited" must be asked for explicitly.
9. **Unsafe code:** every `unsafe` block needs a `// SAFETY:` comment.
   Code in `pre_exec` may only use async-signal-safe operations.
10. **Logs:** never write secret values. Redact environment values.
11. **Syscall filter:** the Landlock helper installs the seccomp denylist
    before `exec` by default. Disabling it must be asked for explicitly and
    reported on stderr, like every other policy opt-out.

## 9. Testing rules

Write escape tests first and drive tests through public interfaces. See
`CODING_STANDARDS.md#testing` for the hostile-suite coverage list and fixture
rules. Interactive terminal behavior needs a committed PTY test; a disposable
script outside the repository is evidence, not a regression guard.
Clean up stray test processes by explicit PID (`pgrep -f … | grep -v $$`);
`pkill -f <pattern>` also matches the invoking shell's own command line.
Kill a PID list through xargs (`printf '%s\n' "$pids" | xargs -r kill -9`):
zsh does not word-split unquoted `$pids`, so `kill $pids` silently signals
nothing. Chain independent checks with `;` and an `echo` per result: a bare
`&&` chain that fails prints nothing and hides which step broke (retro #5).

## 10. Code style

Keep dependencies minimal and document public items. See
`CODING_STANDARDS.md#style` for the Rust style rules enforced during review.

## 11. CLI contract

```
agentbox run --project <dir> [flags] -- <command...>
agentbox doctor            # check kernel, Landlock ABI, bwrap, WSL exposure
agentbox tui --project <dir> [flags] -- <command...>
agentbox log --project <dir> [--tail] [--violations]
agentbox undo --project <dir> [--snapshot <run-id>|latest]
agentbox daemon --project <dir> [flags] -- <command...>
agentbox attach --project <dir> [--run <run-id>|latest]
agentbox stop --project <dir> [--run <run-id>|latest]
agentbox learn --project <dir>
```

- The child's stdout goes to stdout. agentbox's own messages go to stderr.
- `--home-dir <dir>` is accepted by `run`, `tui`, and `daemon` (shared
  `RunFlags`). It is CLI-only and has no config-file key, so Policy cannot set
  it (§8.2); a path that resolves to `/`, `/home`, `/root`, the home directory
  or an ancestor of home is refused as a broad root with a policy error
  (exit 125).
- `--json` emits one JSON event per line with a `version` field. Treat the
  schema as a public API.
- Exit codes: the child's own code is passed through, `124` timeout, `123`
  resource limit or budget hit or canary stop (`--canary-stop`), `125`
  sandbox setup or policy error. See the README for the current mapping.
- `--writable-path DIR` (repeatable) binds a caller-supplied directory
  writable at its real path. CLI-only; refused when it resolves to `/`,
  `/home`, `/root`, the home directory, or an ancestor of home; announced
  as a policy opt-out.
- `undo` exit codes: `0` success, `2` no snapshot matched, `125` refused project
  root or invalid snapshot metadata, `1` I/O or restore failure.
- `daemon` prints one run id on stdout after the supervisor is ready; the
  child's output goes to the journal, not stdout. `attach` and `stop` use
  `0` success, `2` no matching Run, `125` refused project or invalid metadata,
  and `1` I/O failure.
- `learn` prints one JSON object per line and uses `0` after printing, `1` for
  I/O or formatting failures, and `125` for a refused project or unreadable
  Policy file.

## 12. Rules for AI agents working in this repo

- Run hostile experiments only inside agentbox itself or a throwaway directory.
- Never read or modify files outside this repository. Never touch the real
  `~/.ssh`, `~/.aws`, or shell rc files.
- Never weaken a default, delete a test, or mark a failing escape test
  `#[ignore]` to get a green build. A failing escape test means the sandbox
  leaks. Fix the sandbox.
- Do not claim something is secure or isolated in docs or commit messages
  without a test that demonstrates it.
- Reviewer rules for dependencies, exit codes and the policy schema: see
  `CODING_STANDARDS.md#review`.
- One concern per commit. Small, reviewable changes.
- Before committing, print the branch and status in the same shell call
  (`git branch --show-current && git status --short`): a shared checkout's
  HEAD can move under you (retro #3).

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
- `README.md`: usage, measured benchmark table, verification coverage, and the link to this threat model.
- `CODING_STANDARDS.md`: testing and style rules for reviewers.
- `docs/integrations.md`: host-tool contract (Gauntlet, MCP bridge, Antakarsa); read before integrating or answering about external hosts.

## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues at `hamzahraihan/agentbox` (uses the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Five canonical triage roles map to same-named GitHub labels. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout: one root `GLOSSARY.md` and `docs/adr/`. See `docs/agents/domain.md`.

### Session state

Durable build progress, handoffs and where session logs live. See `docs/agents/session-state.md`.
