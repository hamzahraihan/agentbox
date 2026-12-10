# ROADMAP.md

Planned features for **agentbox**, grouped by priority. Some ideas are borrowed
from Docker Sandboxes and adapted to lightweight, process-level isolation.
Others are agentbox's own additions.

Effort: **S** (a day or two), **M** (about a week), **L** (more than a week).

## Positioning

agentbox gives lightweight users straight-up isolation for AI coding agents,
with measured startup cost (see the [README benchmark table](README.md#benchmarks))
and direct access to the project folder. It
targets the realistic risks of using free or lower-trust models: accidental
damage, prompt injection, leaked secrets, and runaway processes.

It is deliberately **not** a microVM. See "Non-goals" at the bottom.

## P0: MVP (weeks 1 to 3)

| Feature | Why | Effort |
|---|---|---|
| Core runner: spawn, timeout, kill whole process tree, exit-code mapping | Foundation for everything | S |
| Environment scrubbing with an allowlist | Stops API keys leaking | S |
| bubblewrap backend | Fast first isolation | S |
| Landlock backend (native, no external tool) | Technical centerpiece | M |
| Resource limits: memory, CPU, processes, file size, output size | Contains runaway agents | M |
| Policy defaults + config file | Strict by default, tunable | S |
| Policy file protection | Agent must not be able to loosen its own rules | S |
| Protected paths inside the project (`.git/hooks`, `.vscode/`, `.envrc`, `.github/workflows/`; hide `.env*`) | Blocks persistence through files that run later, outside the sandbox | S |
| WSL guard: hide `/mnt/*` by default | Windows drives are otherwise reachable from WSL | S |
| `agentbox doctor` | Reports kernel, Landlock ABI, bwrap, and WSL exposure | S |
| Hostile test suite + positive tests (done in #15) | Escape tests and `git`/`python`/`cargo` positives on every supporting backend | M |
| Headless `--json` event output | Usable from scripts and agents | S |

Done from P0: the first headless Run (issue #2) works with the bubblewrap
backend, scrubbed environment, network-off default, process-tree cleanup,
versioned JSON events and `doctor`. Layered bubblewrap plus Landlock with
fail-closed backend selection and `doctor`'s ABI report (issue #3) is done.
The TOML Policy file with defaults/config/CLI precedence, protected paths,
hidden `.env*` files and the WSL `/mnt` guard (issue #4) is done, with hostile
tests for each. Hard resource limits and budget guards (issue #5) are done:
default wall, memory, CPU, file-size and output caps, per-run overrides, an
explicit unlimited request, a distinct 123 exit code, and hostile tests for
fork bombs, infinite loops, memory bombs and huge files. The full hostile suite
and `git`/`python`/`cargo` positives are done in #15; P0 is complete.

## P1: Borrowed from Docker Sandboxes (weeks 3 to 5)

Docker Sandboxes uses microVMs, network allow/deny lists, runtime credential
injection, disposable environments, and one experience across many agents.
These are the parts that translate to a lightweight design.

### 1. Network control (M)

- Stage 1 (done): network off by default (network namespace), `--net=on` as an
  explicit opt-in.
- Install-mode slice (done in #9): fixed registry allowlist enforced by the
  sole-route proxy. Run a small local filtering proxy outside the sandbox and
  expose it inside through a Unix socket. With the network namespace on, that
  socket is the agent's only route out, so ignoring `HTTPS_PROXY` gains nothing.
  Filter by hostname from the CONNECT request. No TLS interception needed.
- Credential-proxy slice (done in #10): general allow/denylists and credential
  injection through the same sole-route proxy.

### 2. Credential injection (done in #10)

- The real API key lives only in the host config and proxy, outside the sandbox.
- The agent gets a placeholder key and a base URL pointing at the proxy. The
  proxy adds the real credential for configured upstream hosts.
- Result: the child never holds the real key, so a compromised or prompt-injected
  agent cannot read it from its environment or filesystem.
- Limit: only works for agents and models with a configurable base URL. Agents
  without one get no injected key.
- Limit: credentials are injected only into absolute-form HTTP requests through
  the proxy. TLS is not intercepted, so for HTTPS endpoints the proxy filters
  CONNECT by hostname but cannot inject credentials.

### 3. Disposable, resettable sessions (done)

- Before a run, agentbox copies the full project tree into the data directory
  and keeps the last ten copies per project. The copy includes untracked and
  ignored files and excludes `.git` and `.env*`.
- `agentbox undo --project <dir> [--snapshot <run-id>|latest]` restores files
  from a snapshot. It warns when commits happened during the run and never
  rewrites git history or touches `.git` and `.env*`.
- Overlay mode is done: the agent works on a copy, you review the diff with
  `agentbox diff`, then `agentbox apply` merges it back.

### 4. Agent presets (done in #8)

- `agentbox run --agent <name> -- ...` and `agentbox tui --agent <name> -- ...`
  with built-in presets for `claude-code`, `codex-cli`, `gemini-cli`, `opencode`
  and `aider`.
- Each preset names only the read paths and hostname allowlist entries that the
  agent needs. It never grants writes outside the project, carries credentials,
  or inherits real credentials. Agent configuration writes go to the
  sandbox-local HOME.

### 5. Stack templates (done in #8)

- Built-in templates for `python`, `node`, `rust` and `go` projects, naming the
  read paths and hosts those toolchains need without hand-tuning.
- Templates add no writes outside the project and no credentials. They sit below
  the config file in policy precedence.

## P2: agentbox's own additions (weeks 5 to 7)

| Feature | What it does | Effort |
|---|---|---|
| Diff review (`agentbox diff`) (done) | Summarizes files changed during a run and flags edits to protected or suspicious files | S |
| Budget guards (done in #5) | Auto-stop on wall time, output volume, number of files changed, or processes spawned. Useful for looping free models | S |
| Install mode (done in #9) | Network allowed only to package registries (npm, PyPI, crates.io) for dependency installs, enforced by a minimal registry proxy | M |
| MCP bridge (done in #18) | Contrib stdio server, `contrib/agentbox-mcp`, so a host agent can delegate a task to a full-profile OpenCode inside a Run while it stays planning-only | M |
| Learning mode (done in #14) | Read-only suggestions from observable events and bundled Preset/Stack data; no silent-denial inference | M |
| Violation log + TUI dashboard (done) | Live feed of observable limit hits and a TUI dashboard | M |
| Allow-once with confirmed restart (done) | TUI approval names the one-Run Policy change and warns about repeated side effects; Landlock cannot be loosened after start | S |
| Honeypot canaries (done in #37) | Fake credential files presented only by the filtered view, plus Policy-named real `canary_paths`; any read raises an alert-only `canary_read` event (once per path, no contents logged); optional `--canary-stop` terminates the Run on the first read, exit 123 (ADR 0027, #39) | M |
| Output sanitization (done) | Strip terminal escape sequences from child output before display | S |
| Daemon mode + `attach` (done in #13) | `daemon` starts a supervised Run that survives CLI exit; `attach` replays and tails its journal; `stop` kills the whole tree | L |

## P3: Stretch goals

- seccomp denylist (done): the Landlock helper installs a classic-BPF filter
  before `exec`; dangerous syscalls fail with `EPERM`, and `--no-seccomp` opts
  out explicitly.
- cgroups v2 hard CPU budget (done): `--cpu-limit` is checked against the
  per-Run cgroup's `cpu.stat`, so the whole Run stops at the total even when each
  process stays under RLIMIT_CPU. `cpu.max` is not used because it throttles
  bandwidth per period instead of bounding total CPU time; memory is done via
  `memory.max` and the process cap via `pids.max`.
- Windows-native backend (Job Objects + AppContainer) behind the same
  `Backend` trait.
- Optional "paranoid mode" with a microVM backend (deferred: QEMU-KVM and
  Firecracker both measure ~42x a strict run on the nested-virt dev host;
  ADR 0024).

## Non-goals (deliberately not copied from Docker Sandboxes)

- A custom VMM or a per-session kernel.
- A private Docker daemon for the agent.
- Cloud-hosted sandboxes.
- Workspace sync. agentbox works directly on the project folder.

## Suggested milestones

| Milestone | Contents |
|---|---|
| M1 | P0 core, bwrap backend, headless run |
| M2 | Landlock backend, limits, protected paths, WSL guard, `doctor` |
| M3 | Hostile test suite, benchmarks, first release (done in #15) |
| M4 | Network modes done; credential proxy (#10) done |
| M5 | Apply (done), presets and templates (done in #8) |
| M6 | Diff review, budget guards, TUI, daemon/attach/stop (#13), learning mode (#14), MCP bridge (#18) |
