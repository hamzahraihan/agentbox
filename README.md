# agentbox

agentbox runs one command — usually an AI coding agent — inside a restricted
environment where it can only change the project folder it was started in. There
is no VM, no container and no private Docker daemon: the child is an ordinary
Linux process with namespaces, [bubblewrap][bwrap] and Landlock applied to it.
In short: a **Run** is one sandboxed execution of one command; bubblewrap
creates the isolated namespaces, and Landlock (a Linux kernel feature)
restricts which files the command may touch. Terms are defined in
[GLOSSARY.md](GLOSSARY.md).

It is built for solo developers working with free or lower-trust models, where an
agent may hallucinate a path, delete something it should not touch, loop forever,
or follow instructions hidden in a file or a web page.

**This is process-level isolation, not a microVM.** Read the
[threat model](AGENTS.md#3-threat-model) before relying on it. Every guarantee
stated in this file is exercised by a hostile test in
`crates/agentbox-cli/tests/`.

## Table of contents

- [Quick start](#quick-start)
- [Installation](#installation)
- [How it works](#how-it-works)
- [Usage](#usage)
- [Policy file and precedence](#policy-file-and-precedence)
- [Isolation applied to a Run](#isolation-applied-to-a-run)
- [Credential proxy](#credential-proxy)
- [Snapshots and undo](#snapshots-and-undo)
- [Overlay and apply](#overlay-and-apply)
- [Daemon Runs, attach and stop](#daemon-runs-attach-and-stop)
- [Presets and stack templates](#presets-and-stack-templates)
- [Delegating from a host agent](#delegating-from-a-host-agent)
- [JSON events](#json-events)
- [Violation log](#violation-log)
- [Learning mode](#learning-mode)
- [Verification](#verification)
- [Benchmarks](#benchmarks)
- [For the internals](#for-the-internals)
- [Release notes](#release-notes)

## Quick start

```sh
# 1. install from source (prerequisites are in Installation, below)
git clone https://github.com/hamzahraihan/agentbox
cd agentbox && cargo install --path crates/agentbox-cli

# 2. check that this machine can sandbox anything
agentbox doctor

# 3. sandbox one command inside a project
cd ~/projects/my-app
agentbox run -- git status
```

If `doctor` prints `bubblewrap: ok` and a Landlock ABI of 1 or more, you are
ready. Keep the project on the Linux filesystem: under WSL2 `~/projects/...`
works, `/mnt/c/...` does not (see below).

`--project` defaults to the current directory, so step 3 works from inside the
project with nothing to add; pass `--project <dir>` only when your shell is
elsewhere. The child's output goes to your stdout and agentbox's own messages
to stderr, so a Run pipes like any normal command. Try breaking out:
`agentbox run -- touch ../escape.txt` fails — writes succeed only inside the
project.

## Installation

agentbox is distributed as source only; there are no prebuilt binaries. It needs
a recent kernel, `bubblewrap`, a FUSE mount helper and a Rust toolchain.

### Prerequisites

| Requirement | Why it is needed | Check it with |
|---|---|---|
| Linux 5.13 or newer | Landlock filesystem rules | `uname -r` |
| [`bubblewrap`][bwrap] | mount, PID, IPC, UTS and network namespaces | `bwrap --version` |
| `/dev/fuse` | the filtered view that hides `.env*` files | `ls -l /dev/fuse` |
| Unprivileged user namespaces | mounting the filtered view in a private per-Run mount namespace (ADR 0020) | `unshare --user --map-root-user true` |
| `fusermount3` | fallback mount helper when unprivileged user namespaces are unavailable | `fusermount3 --version` |
| Rust, stable toolchain | building from source | `cargo --version` |

WSL2 on Ubuntu 24.04 is the development target. Windows-native runs are out of
scope, so install everything inside the Linux distribution.

```sh
# Debian, Ubuntu, WSL2
sudo apt-get update && sudo apt-get install -y bubblewrap fuse3

# Fedora
sudo dnf install -y bubblewrap fuse3

# Arch
sudo pacman -S --needed bubblewrap fuse3
```

Under WSL2, keep the project somewhere like `~/projects/my-app`. A project under
`/mnt/c/...` is slow, and `/mnt/*` is hidden from the sandbox by default, so the
child would not be able to see the folder it was started in.

### Build and install

```sh
git clone https://github.com/hamzahraihan/agentbox
cd agentbox
cargo install --path crates/agentbox-cli     # installs into ~/.cargo/bin
# or
cargo build --release -p agentbox-cli        # leaves them in target/release
```

Either way you get **two** binaries:

```
agentbox            the command you run
agentbox-landlock   helper that applies the Landlock ruleset
```

`agentbox` looks for `agentbox-landlock` in its own directory. Both install
methods keep them side by side. If you copy only `agentbox` somewhere else the
Landlock layer becomes unavailable: a `strict` Run refuses to start with exit 125
naming the missing protection, and `--best-effort` drops to bubblewrap only.

### Check the host

```sh
$ agentbox doctor
kernel: 6.18.58.1-microsoft-standard-WSL2
bubblewrap: ok (bubblewrap 0.9.0)
landlock: ABI 1 enforced (kernel ABI 7)
wsl: detected
```

| Line | Meaning |
|---|---|
| `kernel:` | The running kernel. Landlock needs 5.13 or newer. |
| `bubblewrap:` | `ok (version)` when `bwrap --version` succeeds, `missing` when `bwrap` is not on `PATH`. It does not prove that namespaces can be created. |
| `landlock:` | `ABI n enforced (kernel ABI m)`: the kernel offers ABI `m` and agentbox enforces `n`. `ABI 0 (unavailable)` means the kernel has no Landlock. This line does not check the helper binary. |
| `wsl:` | `detected` switches on the `/mnt` guard. |

`doctor` exits 0 when bubblewrap is usable and 125 otherwise, so it works as a
gate in CI or in a container entrypoint.

### Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `bubblewrap (bwrap binary not found, ...)` and exit 125 | `bwrap` is not installed | install `bubblewrap` |
| A Run refuses to start, mentioning the filtered project view | no `/dev/fuse` (and no `fusermount3` fallback) | install `fuse3`, check `ls -l /dev/fuse` |
| A Run warns it cannot create a private mount namespace | unprivileged user namespaces are restricted | run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (and `kernel.unprivileged_userns_clone=1` on Debian); the Run still works, in the shared host namespace |
| Namespace creation fails immediately | unprivileged user namespaces are restricted | Debian: `sudo sysctl -w kernel.unprivileged_userns_clone=1`; Ubuntu 24.04: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` |
| `agentbox: not enforced: hard process limit: ...` | no delegated cgroup v2 subtree here | run inside a systemd user session; otherwise the process count is observed instead of capped |
| `agentbox: not enforced: hard memory limit: ...` | no delegated cgroup v2 `memory` subtree here | run inside a systemd user session; otherwise RLIMIT_AS and the observed budget still apply |
| `bwrap: ... remount ...: Invalid argument` on Ubuntu 26.04 | bubblewrap 0.11 cannot re-flag the FUSE bind ([issue #17](https://github.com/hamzahraihan/agentbox/issues/17)) | run on 24.04 until it is fixed |
| `landlock (agentbox-landlock helper binary not found, ...)` and exit 125 | `agentbox-landlock` is not next to `agentbox` | reinstall both binaries together |

## How it works

A Run has three phases: work out what the sandbox should look like, build it, and
then watch the process inside it until it exits.

### The mental model

A **Run** is one execution of one command inside the sandbox. The child sees a
normal Linux filesystem, but almost all of it is read-only or absent. Exactly
one directory is writable: the project folder, mounted at the same path it has
on the host.

```mermaid
flowchart LR
    subgraph host["Your machine"]
        direction TB
        H1["/ — system files, toolchains, libraries"]
        H2["&lt;project&gt; — your work"]
        H3["~/.ssh · ~/.aws<br/>~/.gnupg · ~/.config/gh"]
        H4["/mnt/c — Windows drives (WSL)"]
        H5["the network"]
    end

    subgraph sandbox["Inside the sandbox"]
        direction TB
        S1["/ — read-only copy"]
        S2["&lt;project&gt; — the only writable directory<br/>.env* invisible: open, stat, listing fail<br/>.git/hooks · .git/config · .vscode/<br/>.envrc · .github/workflows/ — read-only"]
        S3["empty — host secrets masked"]
        S4["empty — hidden by default"]
        S5["no route out"]
    end

    H1 -->|"read-only bind"| S1
    H2 -->|"read-write bind"| S2
    H3 -.->|"masked"| S3
    H4 -.->|"--allow-mnt shows them"| S4
    H5 -.->|"--net off"| S5
```

Everything the child writes outside `<project>` — `/tmp`, `$HOME`, the masked
secret directories — is a private tmpfs or an empty mount, and disappears when
the Run ends. The exceptions are `--home-dir` (see [Flags](#run-and-tui-flags)):
a caller-owned directory that stays as the sandbox `HOME` across Runs; and
`--writable-path <dir>`, which additionally binds one caller-owned directory
writable at its real path.

### The process stack

```mermaid
flowchart TD
    note["before the spawn<br/>setrlimit(memory, CPU, file size)<br/>join the cgroup for pids.max, memory.max and CPU accounting"] -.-> A
    A["agentbox (host)<br/>resolves the Policy, takes the snapshot"] --> B["bubblewrap<br/>PID 1 in new PID, IPC, UTS and network namespaces<br/>--ro-bind / / · --bind &lt;project&gt; · --tmpfs /tmp<br/>--die-with-parent"]
    B --> C["agentbox-landlock<br/>drops all capabilities,<br/>applies the Landlock ruleset to itself,<br/>installs the seccomp denylist"]
    C --> D["your command<br/>scrubbed environment · inherited rlimits"]
```

Each layer covers a gap the others cannot, which is why the default backend is
`strict` and refuses to start when a layer is missing:

| Layer | Enforces | Cannot enforce |
|---|---|---|
| bubblewrap | namespaces, the mount map, network isolation, `--die-with-parent` | per-path rights inside a mount, which mounts can only express as a whole directory |
| Landlock | per-path read and write rules and the seccomp denylist, with no capabilities | network, namespaces |
| runner | rlimits, the output cap, budgets, the per-Run process and memory cgroup, the timeout, snapshots | anything the kernel does not expose |

### The life of a Run

```mermaid
flowchart LR
    resolve["resolve<br/>flags · config · preset · stack → Policy<br/>refuses anything that cannot be enforced"] --> home
    subgraph prepare["prepare · abandoned after 300 s"]
        direction TB
        home["sandbox home"] --> head["project HEAD"] --> overlay["overlay copy<br/>--overlay only"] --> view["filtered view<br/>hides .env*"]
    end
    view --> snap["snapshot<br/>full-tree copy"]
    snap --> spawn["spawn<br/>bwrap → landlock → command"]
    spawn --> watch["watch<br/>events · 200 ms budget poll · timeout"]
    watch --> exit["exit<br/>child's code · 123 · 124 · 125"]
```

Preparation is bounded: if a stage does not finish within 300 seconds the Run is
abandoned with exit 125 and the stage that hung. The filtered-view mount has its
own 30-second bound, so a stalled `fusermount3` fails the Run instead of hanging
it. In the TUI each stage is drawn as it happens.

### Where agentbox keeps its data

Everything lives outside the project, so a sandboxed child cannot rewrite its own
history or its own rules.

```
$HOME/.local/share/agentbox/
├── snapshots/<project-key>/<run-id>/
│     tree/                    the project as it was, minus .git and .env*
│     metadata.toml             project path, run id, start time, HEAD, backend
├── overlays/<project-key>/<run-id>/
│     base/                    pristine baseline
│     work/                    what the child changes
│     metadata.toml
├── views/agentbox-view-<pid>-<nanos>/   live FUSE mount, removed with the Run
└── runs/<project-key>/<run-id>/
      status.json              state, supervisor and root pids, final exit code
      journal.jsonl            versioned events, one per line
      supervisor.log

$HOME/.config/agentbox/
├── config.toml                the Policy file
└── violations.jsonl           append-only limit-hit log
```

`<project-key>` is the sanitized project basename plus 16 hex digits of a hash of
the canonical path. `<run-id>` is a zero-padded nanosecond timestamp plus the
process id, so directories sort in run order. Snapshots are pruned to the last ten
per project.

### Overlay, diff and apply

```mermaid
flowchart LR
    project["&lt;project&gt;"] -->|capture| base["base/<br/>pristine baseline"]
    base -->|copy| work["work/<br/>the child writes only here"]
    work --> diff["agentbox diff<br/>M · A · D per file<br/>[protected] · [suspicious: reason]"]
    work --> apply["agentbox apply"]
    apply -->|"clean merge"| project
    apply -.->|"a conflict, or a protected or suspicious change"| refuse["exit 2 for a conflict<br/>exit 125 for a protected change<br/>writes nothing"]
```

## Usage

```sh
agentbox run [--project <dir>] [--overlay] [--agent <name>] [--stack <name>] -- <command...>
agentbox diff --project <dir> [--overlay <run-id>|latest]
agentbox apply --project <dir> [--overlay <run-id>|latest]
agentbox doctor
agentbox log --project <dir> [--tail] [--violations]
agentbox undo --project <dir> [--snapshot <run-id>|latest]
agentbox daemon [--project <dir>] [flags] -- <command...>
agentbox attach --project <dir> [--run <run-id>|latest]
agentbox stop --project <dir> [--run <run-id>|latest]
agentbox learn --project <dir>
agentbox tui [--project <dir>] [flags] -- <command...>
```

You rarely need to change anything: the defaults are the strict ones, and a Run
starts in the current directory when `--project` is omitted.

### Everyday recipes

```sh
# run a test suite with no network and no writes outside the project
agentbox run --project ~/app -- npm test

# run an agent with the preset for its read paths and hostnames
agentbox run --project ~/app --agent claude-code -- claude

# try a destructive command against a throwaway copy
agentbox run --project ~/app --overlay -- rm -rf src

# start a long run in the background, then watch it later
agentbox daemon --project ~/app -- ./build.sh
agentbox attach --project ~/app

# see what the sandbox refused or capped
agentbox log --project ~/app --violations

# keep an agent's login across runs (the directory is created once, never deleted)
agentbox run --home-dir ~/.cache/my-agent-home -- my-agent

# also let the agent write one scratch directory outside the project
agentbox run --writable-path /var/tmp/my-agent-scratch -- my-agent

# stop the run the moment it reads a honeypot canary (default: alert only)
agentbox run --canary-stop -- my-agent

# undo the newest run's changes to the project
agentbox undo --project ~/app
```

### Using it well

One Run is one command. agentbox is not a shell and holds no session: the child
is a process tree that exits with your command, so start a fresh Run per task
and pass a script when a task has several steps.

- **Defaults are the safe ones.** The `strict` backend, network off, the seccomp
  denylist and every limit are already on. Weakening one (`--net on`,
  `--allow-dotenv`, `--allow-mnt`, `--no-seccomp`, a limit of `0`) is explicit,
  printed on stderr as a Policy opt-out, and applies to that Run only.
- **The project folder is the only durable place.** The sandbox `HOME` is a
  fresh temporary directory that is deleted with the Run, and `/tmp` is a
  private tmpfs. An agent login, cache or config written inside either does not
  survive; keep such state in the project, or supply it per Run with
  `--home-dir`/`--writable-path` (both caller-owned and kept; contents under
  `--writable-path` are not snapshotted or restored by `undo`). With
  `--home-dir <dir>` the sandbox `HOME` instead lives in that caller-owned
  directory — created if missing and never deleted by agentbox — so logins and
  caches persist across Runs; it is CLI-only and cannot be set from Policy.
- **Presets add reads and hosts, never credentials or writes.** `--agent` and
  `--stack` only name paths and hostnames. Credentials come from the
  [credential proxy](#credential-proxy) or the [MCP bridge](#delegating-from-a-host-agent),
  and the real key stays in your config where the proxy can use it.
- **Use `--overlay` for a command you do not trust.** The live project is
  untouched until `agentbox apply`, and `diff` shows what would change before
  the merge. Reach for `undo` only when the Run already touched the project.
- **Read the evidence before loosening anything.** `agentbox log --violations`
  lists what the sandbox refused or capped, and `agentbox learn` turns those
  events into reviewable suggestions. Neither changes the config for you.

| Common mistake | What happens instead |
|---|---|
| Project under `/mnt/c` | slow, and Landlock and bubblewrap behave differently there; keep it under `~/projects/...` |
| Expecting an agent login or cache to persist | the sandbox `HOME` is deleted with the Run; pass `--home-dir <dir>` to keep it across Runs |
| Building into `/tmp` or putting worktrees there | bubblewrap's private `/tmp` hides `agentbox-landlock`, so the Run fails closed with exit 125; use `/var/tmp` |
| Reaching for `--net on` to "make it work" | the whole Run loses its network guarantee; name the hosts in `--net proxy` or use `--net install` |
| Copying only the `agentbox` binary | a `strict` Run refuses with exit 125; install both binaries together |
| Running agentbox inside another restricted sandbox | nested namespaces often fail; check `doctor` inside it first |
| Expecting `--writable-path` contents to be snapshotted or undone | they are caller-owned: never snapshotted, never restored by `undo` |
| Expecting a canary read to stop the Run by default | reads alert only (`canary_read` event); pass `--canary-stop` to terminate on the first read |

Failures that come from the host rather than the command are in
[Troubleshooting](#troubleshooting).

### `run` and `tui` flags

| Flag | Default | Meaning |
|---|---|---|
| `--project <dir>` | `.` | Project folder; canonicalized, and `/`, a home directory, or an ancestor of one is refused |
| `--overlay` | off | Run against a plain copy of the project folder; the live project folder is unchanged |
| `--home-dir <dir>` | fresh temporary home per Run | Keep the sandbox `HOME` at this directory across Runs; created if missing and never deleted by agentbox; `/`, `/home`, `/root`, the home directory and its ancestors are refused. Settable on the command line only, not from Policy (also accepted by `daemon` and `tui`) |
| `--writable-path <dir>` | none | Also bind this directory writable at its real absolute path (repeatable); created if missing, never deleted, and not snapshotted. `/`, `/home`, `/root`, the home directory and its ancestors are refused. CLI-only: the config file cannot set it; the opt-out is logged |
| `--agent <name>` | none | Apply a built-in agent preset; see [Presets and stack templates](#presets-and-stack-templates) |
| `--stack <name>` | none | Apply a built-in stack template; see [Presets and stack templates](#presets-and-stack-templates) |
| `--net <off\|on\|install\|proxy>` | `off` | Network namespace is isolated by default; `on` gives full host access; `install` allows only fixed package-registry hosts through an enforcing proxy; `proxy` applies a configurable hostname allow/denylist and injects credentials through the sole-route proxy |
| `--timeout <seconds>` | 600 | Kill the run and its whole process tree at the wall-clock deadline |
| `--backend <strict\|bubblewrap\|landlock>` | `strict` | Apply both isolation layers, or select one explicitly |
| `--best-effort` / `--no-best-effort` | off | Use the available layers and print what is not enforced; still refuses when none is available |
| `--config <path>` | `~/.config/agentbox/config.toml` | Policy file to load; a named missing file is a setup error |
| `--allow-dotenv` | off | Show `.env*` files in the project; the opt-out is logged. Without the filtered view, absent protected paths become read-only placeholders, so `git init` cannot complete in a project that has no `.git` yet |
| `--allow-mnt` | off | Show `/mnt/*` under WSL; the opt-out is logged |
| `--no-seccomp` | off | Disable the seccomp denylist; dangerous syscalls such as `ptrace` stay callable, and the opt-out is logged |
| `--no-canaries` | off (canaries on) | Disable honeypot canary reporting in the filtered view; the opt-out is logged |
| `--canary-stop` | off | Terminate the Run (exit 123) on the first canary read instead of only reporting it; no effect while canaries are disabled |
| `--memory-limit <bytes>` | 2 GiB | Hard memory cap for the whole Run (see below) |
| `--cpu-limit <seconds>` | 60 | CPU-seconds budget for the whole Run (see below) |
| `--process-limit <count>` | 64 | Concurrent sandbox processes (see below) |
| `--file-size-limit <bytes>` | 100 MiB | Per-file cap (RLIMIT_FSIZE) |
| `--output-size-limit <bytes>` | 10 MiB | Total stdout and stderr cap |
| `--max-files-changed <count>` | 100 | Soft budget for files changed during the run |
| `--max-processes-spawned <count>` | 64 | Soft budget for concurrent sandbox processes |
| `--json` | off | Emit one versioned event per stdout line instead of raw child output |

Any limit or budget can be set to `0` to request "unlimited"; every such
weakening is reported on stderr. **Process limit.** Enforced as a hard
`pids.max` on a per-Run cgroup v2 when this process sits under a delegated
subtree, which a systemd user session or a delegated container provides: the
kernel refuses the fork instead of the runner noticing it later. Hosts without
one (a plain WSL shell outside the user manager, most CI runners) fall back to
the observed count and print `agentbox: not enforced: hard process limit: ...`.
RLIMIT_NPROC is deliberately not used, because it is per user account and would
cap unrelated runs.

**Memory limit.** Enforced twice. RLIMIT_AS caps each process's virtual
memory, and the same value becomes the per-Run cgroup `memory.max` when the host
delegates a memory subtree, so the aggregate use of every process in the Run is
bounded. The cgroup also sets `memory.oom.group=1` so the kernel kills the whole
Run together, and `memory.swap.max=0` where available so swap cannot dodge the
cap. An OOM kill is read from `memory.events` and reported as
`agentbox: limit hit: memory limit` (exit 123). Without a delegated memory
subtree the Run keeps RLIMIT_AS and the observed budget, and prints
`agentbox: not enforced: hard memory limit: ...`.

RLIMIT_AS counts virtual address space, not resident memory. Runtimes that
reserve a large address space up front — the Bun/JSC engines many coding agents
ship, and the JVM — are killed at startup even when they would use a few hundred
megabytes of RAM. Raise `--memory-limit` for those agents (a terabyte of
address space is a normal reservation) or run them where the host delegates a
cgroup `memory` subtree, in which case `memory.max` bounds real usage.

**CPU limit.** Two guards. RLIMIT_CPU caps each process, and the same value
is checked against the Run-wide `cpu.stat` of the per-Run cgroup when the host
delegates the cpu controller, so a tree of processes that each stay under the
per-process cap still stops at the total. `cpu.max` is not used: it is a
bandwidth throttle (quota per period), not a total-CPU budget. A hit is reported
as `agentbox: limit hit: CPU limit` (exit 123); without a delegated cpu
controller the Run keeps RLIMIT_CPU and prints
`agentbox: not enforced: Run-wide CPU budget: ...`.

**Seccomp denylist.** On by default. The Landlock helper installs a classic
BPF filter immediately before `exec`, after Landlock reports that it is fully
enforced. The filter returns `EPERM` for a fixed set of dangerous syscalls:
`ptrace` and cross-process memory reads, kernel-module and kexec loading,
`bpf`, `perf_event_open`, mounts, reboot and swap, hostname and clock changes,
and keyring calls. Everything else is allowed, so arbitrary toolchains keep
working; a call from a foreign ABI is killed because its syscall numbers would
not match the filter. The helper is the single seam for both backends, so a
bubblewrap-only plan prints
`agentbox: not enforced: seccomp denylist: no Landlock helper layer to install it before exec`.
`--no-seccomp` (or `seccomp = false`) disables the filter and is reported as a
Policy opt-out.

Child stdout goes to stdout; child stderr and agentbox's own messages go to
stderr, so a Run can be piped like any other command.

### Exit codes

| Command | Codes | Meaning |
|---|---|---|
| `run`, `tui`, the child of `daemon` | 0-122 | the child's own exit code, passed through unchanged |
| | 123 | a resource limit or budget was hit, or the Run was stopped for a canary read (`--canary-stop`) |
| | 124 | the wall-clock timeout elapsed |
| | 125 | setup or Policy error: missing `bwrap`, refused project root, unmountable view, required layer unavailable |
| `doctor` | 0, 125 | bubblewrap usable, bubblewrap missing |
| `diff` | 0, 2, 125, 1 | printed, no overlay, refused project or bad metadata, I/O failure |
| `apply` | 0, 2, 125, 1 | merged, conflict or no overlay, refused project or protected change, I/O failure |
| `undo` | 0, 2, 125, 1 | restored, no snapshot, refused project or bad metadata, I/O failure |
| `daemon` | 0, 125 | supervisor ready and run id printed, setup error |
| `attach`, `stop` | 0, 2, 125, 1 | done, no matching Run, refused project or bad metadata, I/O failure |
| `learn` | 0, 1, 125 | suggestions printed, I/O or formatting failure, refused project or unreadable Policy file |

A required layer that cannot be applied is a setup error (exit 125) naming the
missing protection. Explicitly selecting one layer prints what the other does
not enforce.

`doctor` prints the kernel, bubblewrap, Landlock and WSL status; see
[Check the host](#check-the-host) for what each line means.

### The TUI

`agentbox tui [--project <dir>] [flags] -- <command...>` starts a Run (in the
current directory unless `--project` names another) and shows
live Runs, Violations and Limit hits. It accepts the same flags as `run`,
including `--agent` and `--stack`. `q` or `Esc` quits the view.

While the sandbox is being prepared, the TUI draws a `Preparing sandbox` screen
naming the current stage and the time left, so a slow mount or copy is visible
instead of a blank terminal.

When the TUI reports a hidden `.env*` denial, it stops the denied Run and asks
for confirmation. The prompt names the one-Run Policy change
(`allow_dotenv=true`) and warns that side effects from the denied Run may repeat.
Only `y` starts a fresh Run with that opt-out: the config file is never changed
and the next Run is strict again. Kernel-level EACCES denials from bubblewrap or
Landlock remain invisible.

### Reading a Run's history

`agentbox log --project <dir> [--tail]` prints one JSON object per line for
that project's snapshots, newest first. Each object has `kind` (`"snapshot"`),
`run_id`, `project`, `started_at`, `head` and `backend`; `head` and `backend`
are null when the Run did not record them. `--tail` shows only the newest 20.
Add `--violations` to print the violation list instead; `--tail` then shows the
last 20 violations.

## Policy file and precedence

The Policy file is TOML at `~/.config/agentbox/config.toml`. Every key is
optional; a missing default file means built-in defaults.

```toml
net = "off"
timeout = 600
backend = "strict"
best_effort = false
allow_dotenv = false
allow_mnt = false
seccomp = true
canaries = true
# canary_paths = ["real-secret.txt"]   # real project files also monitored as canaries
memory_limit = 2147483648
cpu_limit = 60
process_limit = 64
file_size_limit = 104857600
output_size_limit = 10485760
max_files_changed = 100
max_processes_spawned = 64
```

`net` accepts `off`, `on`, `install` or `proxy`; `install` and `proxy` are fixed
for the Run and are refused unless bubblewrap can isolate the network.

Layers apply from weakest to strongest: built-in defaults, then the stack
template, then the agent preset, then the config file, then CLI flags. A config
path named with `--config` must exist and must be outside the project folder, so
the sandboxed command cannot edit its own rules
([ADR 0011](docs/adr/0011-policy-layer-precedence.md)).

## Isolation applied to a Run

[How it works](#how-it-works) shows the shape; this is the exact list. On a
first read you can skim this section — the
[mental model](#the-mental-model) above is the 30-second version; come back
when a `not enforced:` notice surprises you. This is
process-level isolation, not a microVM: read the
[threat model](AGENTS.md#3-threat-model) for what is and is not defended.

**Process.** A new session plus PID, IPC and UTS namespaces, and
`--die-with-parent`. The whole tree is killed on timeout or when the Run is
killed. A Landlock-only Run uses a parent-death watchdog instead, so a `SIGKILL`
on agentbox still takes the tree down
(`crates/agentbox-cli/tests/cleanup.rs`, `crates/agentbox-cli/tests/watchdog_parent.rs`).
The watchdog is handed the pid it was started under, because the
`getppid() == 1` check would miss a parent that died before the parent-death
signal was armed: the kernel reparents the child to the host's init, which is
not PID 1 on WSL (a `Relay` pid).

**Network.** Isolated by default. `--net on` opts out for the whole Run and gives
the child full host access. `--net install` keeps the Run on loopback behind an
enforcing proxy: an in-sandbox forwarder on `127.0.0.1:3128` relays to a pathname
Unix socket in the sandbox `HOME`, which a host-side proxy exports. Only fixed
npm, PyPI and crates.io hosts are allowed, no credentials are injected, and a
Landlock-only Run is refused with exit 125. `--net proxy` uses the same
loopback-only route with the configurable allow/denylist and credentials from the
config file; it requires bubblewrap and fails closed without it. See
[Credential proxy](#credential-proxy).

**Filesystem.** Read-only root; the canonicalized project folder is writable
and outlives the Run (as do a `--home-dir` directory and any `--writable-path`
directory when given). A
sandbox-local `HOME` is writable but is a fresh temporary directory created for
the Run and deleted afterwards — unless `--home-dir` names a caller-owned
directory, which is created if missing and never deleted — and `/tmp` is a
private tmpfs. `.git/hooks`,
`.git/config`, `.vscode/`, `.envrc` and `.github/workflows/` stay read-only
inside the project. `.env*` entries are invisible through a FUSE passthrough
view: open, stat and directory listing all fail for them, while ordinary reads
and writes reach the real project folder. A Run refuses to start if the view
cannot be mounted. Under WSL, `/mnt/*` is hidden. A project containing a hard link to a file outside
it is refused, because a write through the link would escape. Hard links whose
names all lie inside the project are fine.

**Environment.** Empty, then `PATH`, a sandbox-local `HOME` (`--home-dir`
overrides it), `LANG` and `TERM`.
Inherited API keys are not passed through.

**Layers.** A strict Run applies bubblewrap outside and Landlock inside: the
`agentbox-landlock` helper restricts filesystem rights to read-only system paths
plus writes in the project, the sandbox `HOME`, `/tmp` and `/dev/null`, drops
all capabilities, installs the seccomp denylist, then `exec`s the command. A
Landlock-only Run applies the same mount protections through the helper's
private user, mount and PID namespaces and drops all capabilities so the command
cannot unmount them; it gets neither a writable `/tmp` nor a network namespace.
`doctor` and the Run notices report what is missing.

**Limits.** Applied to the child before `exec`: 2 GiB of virtual memory, 60 CPU
seconds (per process, and as a Run-wide cgroup budget when the host delegates
the cpu controller), 100 MiB per file. The runner cuts total output at 10 MiB
and stops the Run when the files-changed or process budget is exceeded. Each
hit emits a `limit_hit` event and exits 123.

**The filtered view.** It needs `/dev/fuse` and uses `fuser`'s pure-Rust ABI,
not libfuse. A `run` or `tui` process enters a private user and mount
namespace first, maps the caller's uid and gid onto themselves, and mounts
the view directly with `CAP_SYS_ADMIN` in that namespace (see
[ADR 0020](docs/adr/0020-per-run-mount-namespace.md)); `fusermount3` is only
the fallback when unprivileged user namespaces are unavailable. The private
mount namespace means concurrent Runs on a host whose `/` is a shared mount
cannot see or disturb each other's views. agentbox unmounts the view when the
Run ends, and a detached watchdog does the same if agentbox is killed with
`SIGKILL`; the next Run then sweeps the empty directory a killed Run left
behind. `agentbox doctor` reports whether the namespace can be created. Opting
out with `--allow-dotenv` or `--allow-mnt` (or the matching config keys) is
always reported on stderr.

## Credential proxy

`agentbox run --project <dir> --net proxy -- <command...>` adds general hostname
filtering and credential injection to the sole-route proxy described above. It
requires bubblewrap and fails closed without it. The network namespace stays
isolated: the child reaches only a loopback forwarder that relays to a
host-side proxy, which is the only route out. Ignoring `HTTPS_PROXY` cannot
bypass the filter. This is process-level isolation, not a microVM; see the
[threat model](AGENTS.md#3-threat-model) for what is and is not defended.

Config lives outside the project at `~/.config/agentbox/config.toml`, or at the
path named by `--config`, so the child cannot edit its own rules.

```toml
[proxy]
allow = ["api.example.com"]
deny = ["bad.example.com"]

[credentials.MY_API_KEY]
host = "api.example.com"
header = "Authorization"
value = "real-secret"
base_url_env = "MY_BASE_URL"
```

The real key stays in the host config and proxy. The child environment gets
`MY_API_KEY=agentbox-placeholder`, `AGENTBOX_PROXY_BASE_URL`, and `MY_BASE_URL`
when `base_url_env` is set. The proxy injects the real credential only into
absolute-form HTTP requests through it. CONNECT tunnels are filtered by
hostname but are not intercepted or modified.

`proxy.allow` is the only required table in proxy mode. `[credentials.NAME]`
entries are optional: an agent that already holds its own key (for example one
that authenticates over TLS to a provider) can run under `--net proxy` with no
credentials at all, and the mode then acts purely as the hostname filter. That
is the way to constrain egress for an agent whose credentials come from a file
the host deliberately placed in the project.

Limits:

- Filtering is exact hostname matching. IP literals are not supported, and
  `deny` wins over `allow`.
- TLS is not intercepted. For HTTPS endpoints the proxy filters CONNECT by
  hostname but cannot inject credentials. Only agents with a configurable base
  URL can use credential injection; agents without one get no injected key.
- A host you allow can still receive data from the agent. The proxy does not
  defend against exfiltration to an allowed destination.
- Install mode (`--net install`) keeps its fixed registry allowlist and injects
  no credentials. General allow/denylists and credentials belong to proxy mode
  only ([ADR 0018](docs/adr/0018-credential-proxy.md)).

## Snapshots and undo

Every `run` captures a snapshot of the project before the child starts. The
snapshot is a full-tree copy: untracked and ignored files are included, while
`.git`, `.env*`, and directories named `target` are excluded at every depth.
Symlinks are stored as links and never followed; empty directories and Unix
modes are preserved.

Snapshots live at
`$HOME/.local/share/agentbox/snapshots/<project-key>/<run-id>/`, outside the
project. `<project-key>` is the sanitized canonical project basename, a `-`, and
16 hex digits of a hash of the canonical path. `<run-id>` is a zero-padded Unix
nanosecond timestamp, a `-`, and the process id, so directory names sort in run
order. Each run directory holds `tree/` (the copied project) and
`metadata.toml` (the canonical project path, run id, start time, git HEAD and
backend). The last ten snapshots per project are kept; older run directories
are removed after each successful capture
([ADR 0015](docs/adr/0015-snapshot-storage-and-undo-surface.md)).

If the snapshot cannot be captured, the run fails closed with exit 125 and no
child is started. A run also refuses to start if the snapshot directory would
resolve inside the project.

`agentbox undo --project <dir> [--snapshot <run-id>|latest]` restores files
from a snapshot. Without `--snapshot`, it picks the newest snapshot for the
project; `--snapshot latest` does the same, and `--snapshot <run-id>` selects
that run id. Undo restores files only. It records the pre-run git HEAD and
warns on stderr when commits happened during the run, but never rewrites git
history. It never restores or removes `.git`, `.env*`, or `target` entries.
`target/` is build output: the child may still use it freely during the run,
but snapshots, undo, and overlay diff/apply never track it, so undo and apply
leave it exactly as found, and the files-changed budget ignores writes under
it.

A sandboxed child cannot modify or delete its own snapshots under either the
`strict` or the `landlock` backend, including through a symlink from the
project. Read access is not denied in v1, so a child can read snapshot
contents. `.env*` files are never captured, so they are not exposed through
this path. This is process-level isolation, not secrecy; see the
[threat model](AGENTS.md#3-threat-model) for what is and is not defended.

## Overlay and apply

`agentbox run --project <dir> --overlay -- <command...>` runs the command
against a plain copy of the project folder. The child changes only the copy;
the live project folder is untouched. Overlay copies live at
`$HOME/.local/share/agentbox/overlays/<project-key>/<run-id>/`, outside the
project. Each run directory holds `base/` (the pristine baseline), `work/`
(the child's copy), and `metadata.toml`. Snapshots and undo are unchanged by
overlay mode.

The overlay copy excludes `.env*` entries and directories named `target`, so
the FUSE filtered view is not used for overlay runs; diff and apply never
track `target/` either. The WSL `/mnt` guard still applies. This is
process-level isolation, not a microVM; see the
[threat model](AGENTS.md#3-threat-model) for what is and is not defended.

`agentbox diff --project <dir> [--overlay <run-id>|latest]` prints one line per
changed file, sorted: `M <rel>` for modified files, `A <rel>` for added files,
and `D <rel>` for deleted files. A protected path gets ` [protected]`. Another
execute-later file gets ` [suspicious: <reason>]`.

`agentbox apply --project <dir> [--overlay <run-id>|latest]` merges the work
copy into the live project folder. Without `--overlay`, it picks the newest
overlay for the project; `--overlay latest` does the same, and
`--overlay <run-id>` selects that run id. If the live project folder changed
since the overlay was taken, `apply` prints `conflict: <rel>` for each
conflicting path, prints the diff, writes nothing, and exits 2. To resolve a
conflict, edit the live file so its content and executable mode match the work
version, then run plain `apply` again. It then succeeds and merges the remaining
overlay-only files. `apply` never merges protected or suspicious changes from the
work copy: it refuses with exit 125 and names the path.

## Daemon Runs, attach and stop

`agentbox daemon --project <dir> [flags] -- <command...>` starts a Run under a
detached supervisor. It accepts every `run` flag. Once the supervisor is ready,
`daemon` prints one run id on stdout and exits; the child's output goes to the
journal, not stdout. This is the only exception to the no-orphans rule: an
ordinary `run` still kills its whole process tree when agentbox exits or the
timeout hits. See the [threat model](AGENTS.md#3-threat-model) for the exact
boundary; the surviving Run is exercised in `tests/daemon.rs` and ordinary-run
cleanup in `tests/daemon_cli.rs`.

State lives outside the project at
`$HOME/.local/share/agentbox/runs/<project-key>/<run-id>/`. Each run directory
holds `status.json` (state, supervisor and root pids, command, final exit code),
`journal.jsonl` (versioned event envelopes) and `supervisor.log`. Status is
written atomically through a temporary file and rename. The journal has a single
writer, the supervisor; a reader ignores a trailing incomplete line. Each limit
hit is appended once to the violation log.

`agentbox attach --project <dir> [--run <run-id>|latest]` opens the TUI on that
journal: it replays past events, then tails new ones until the Run exits or you
press `q`/`Esc`. Without `--run`, it selects the newest active Run. Attach is
read-only: it never starts a child, changes policy, kills processes or writes the
violation log. A replayed denial explains that approval is impossible from
attach; stop the daemon and start a fresh Run with `--allow-dotenv` if you want
that one-Run opt-out.

`agentbox stop --project <dir> [--run <run-id>|latest]` writes a stop marker.
The supervisor acknowledges it, kills the child's process tree and publishes a
terminal status. If the supervisor fails to acknowledge within five seconds,
`stop` verifies the recorded PID's start time, kills the tree and writes a
`forced-stop` status. It exits 0 only after no descendant survives; Landlock-only
Runs use a parent-death watchdog to kill the tree when agentbox dies, and `stop`
also verifies descendants through `/proc` (`tests/cleanup.rs`, `tests/stop.rs`).

## Presets and stack templates

`--agent <name>` selects a built-in agent preset: `claude-code`, `codex-cli`,
`gemini-cli`, `opencode` or `aider`. `--stack <name>` selects a built-in stack
template: `python`, `node`, `rust` or `go`. Both flags work on `run` and `tui`.

A preset or template adds only read paths and hostname allowlist entries. Those
system reads were already allowed under a strict Run; a preset or template names
the paths and hosts an agent or toolchain needs. It never grants writes outside
the project folder, never carries credentials, and never inherits real
credentials. Agent configuration writes go to the sandbox-local `HOME`
([ADR 0006](docs/adr/0006-presets-read-and-host-only.md)).

Layers apply in this order: built-in defaults, then the stack template, then the
agent preset, then the config file, then CLI flags. In `--net proxy`, a
`[proxy] allow` list in the config file replaces the hosts named by a preset or
stack; those hosts are used when the list is absent. Install mode keeps its
fixed registry allowlist.

```toml
[proxy]
allow = ["api.example.com"] # replaces preset and stack hosts in --net proxy
```

This is process-level isolation, not a microVM; see the
[threat model](AGENTS.md#3-threat-model) for what is and is not defended.

## Delegating from a host agent

`contrib/agentbox-mcp/` is a stdio MCP bridge that lets a host OpenCode keep the
planning conversation while a `sandboxed` specialist runs a task inside a Run.
The bridge copies the WSL OpenCode + omo-slim profile into the sandbox-local
`HOME`, imports the WSL auth for the Run, and starts
`agentbox run --agent opencode --net proxy --json` in the project folder. It
exposes `sandbox_task` and `sandbox_undo`; a task that arrives while another Run
is active returns `busy` instead of overlapping it.

The bridge is a contrib Python tool: it is not part of the Rust workspace and
adds no Cargo dependency. Prerequisites, install steps, the host-config contract
and the tool schema are in
[`contrib/agentbox-mcp/README.md`](contrib/agentbox-mcp/README.md); its tests run
in the `mcp-bridge` CI job.

Full-profile mode has a deliberate trade-off: importing the WSL auth puts the
real provider key inside the Run. `--net proxy` still restricts destinations to
the allowlist, but it does not keep that key host-only; use scoped keys. See the
[threat model](AGENTS.md#3-threat-model).

The interface a host tool can rely on -- the JSON event schema, exit codes,
platform rules and credential handling -- is documented in
[docs/integrations.md](docs/integrations.md).

## JSON events

Every line on stdout is one object with a `version` field. Version 1 is
additive only ([ADR 0010](docs/adr/0010-json-events-additive-v1.md)); consumers
must reject unknown versions.

```json
{"version":1,"type":"started","command":["echo","hi"]}
{"version":1,"type":"stdout","text":"hi\n"}
{"version":1,"type":"exited","code":0,"timed_out":false}
```

Other event types: `stderr` (`text`); `denied` (`path`, `kind`,
`policy_change` — a hidden `.env*` access was refused); `canary_read` (`path`
— a honeypot canary file was read; contents are never logged); and `limit_hit`
(`kind`, for example
`"timeout"`, `"CPU limit"`, `"file size limit"`, `"memory limit"`,
`"output size limit"`, `"files changed budget"` or `"processes spawned budget"`).
On timeout the final `exited` event has `code: null` and `timed_out: true`; on
other limit hits it has `code: null` and `timed_out: false`.

## Violation log

Limit hits are appended as JSONL to `~/.config/agentbox/violations.jsonl`,
outside the project so a Run cannot rewrite its own history. Each record has
`ts` (unix seconds), `project` and `kind`; command arguments are never stored.

The log covers observable limit hits only. Bubblewrap and Landlock deny some
accesses with silent EACCES and emit no event, so the log is not a complete
feed of denied accesses; tracing those would require machinery outside the v1
design ([ADR 0009](docs/adr/0009-violation-log-scope.md)). Use
`agentbox log --project <dir> --violations` to read this feed; without
`--violations`, `log` lists snapshots.

## Learning mode

`agentbox learn --project <dir>` prints reviewable Policy suggestions as JSONL
on stdout. The first record is a `kind: "limitations"` object stating that
suggestions use only observable events and bundled Preset/Stack data, that
silent EACCES denials are not inferred, and that nothing is applied without
explicit approval. Each following record has `source` (`denied`, `limit_hit`,
`preset` or `stack`), `policy_change`, `proposed_value` and `rationale`.

Evidence comes from the observable limit hits in
`~/.config/agentbox/violations.jsonl` and from `Denied` and `LimitHit` events in
the per-Run journals under
`$HOME/.local/share/agentbox/runs/<project-key>/<run-id>/`. An observed
`allow_dotenv` denial suggests the one-Run opt-out; an observed limit hit
suggests the built-in default, or double the current value when it already equals
that default. Bundled presets and stacks contribute candidate read paths and
hostnames only, never writes or credentials
([ADR 0006](docs/adr/0006-presets-read-and-host-only.md)).

Learning mode is read-only: it never rewrites the Policy file, starts a Run or
captures a Snapshot. Bubblewrap and Landlock EACCES denials and proxy rejections
emit no event, so Learning mode cannot suggest a change for them and does not
claim to infer silent denials
([ADR 0009](docs/adr/0009-violation-log-scope.md),
[ADR 0019](docs/adr/0019-learning-mode-observability.md)). See the
[threat model](AGENTS.md#3-threat-model) for the exact boundary;
`crates/agentbox-cli/tests/learn.rs` covers both the suggestions and the limits.

## Verification

```sh
./scripts/check-fast.sh   # fmt, signal guard, clippy, unit tests
./scripts/check.sh        # full suite including hostile and PTY tests
cargo bench -p agentbox-cli
```

The tests drive the built binary against throwaway directories with a fake
`HOME` and a loopback listener; they need no network access or real secrets.

- Denial guarantees: `tests/escape_write.rs`, `tests/escape_env.rs`,
  `tests/escape_net.rs`, `tests/escape_protected.rs`, `tests/escape_dotenv.rs`,
  `tests/escape_mnt.rs`, `tests/escape_landlock.rs`, `tests/escape_fs.rs`,
  `tests/escape_secret.rs`, `tests/project_root.rs`, `tests/config.rs`,
  `tests/cleanup.rs`, `tests/fail_closed.rs`, `tests/install_net.rs` and
  `tests/credential_proxy.rs`. Write, symlink, hard-link, protected-path,
  `/proc`, secret-read and orphan-process tests run on strict, bubblewrap-only
  and Landlock-only backends where the backend supports the feature. The
  Install-mode test serves its fake registry from a loopback listener; the
  credential-proxy test covers hostname filtering and injection through the
  same loopback route.
- Honeypot canaries and stop mode: `tests/canary.rs` (strict and
  Landlock-only, symlink alias to a synthetic canary, mmap reads, dedup,
  opt-out, hidden `.env*` wins), `tests/canary_stop_pty.rs` (TUI stop
  terminates, alert contrast) and the `--canary-stop` journal test in
  `tests/daemon.rs`. `--home-dir` persistence: `tests/home_dir.rs`.
  `--writable-path` persistence, broad-root refusal, Landlock-only use, the
  logged opt-out and refusal to set it from Policy: `tests/writable_path.rs`.
- Backend selection and host checks: `tests/layering.rs`, `tests/best_effort.rs`,
  `tests/doctor.rs`, `tests/smoke.rs` and `tests/install_net.rs`.
- Limits and budgets: `tests/limits.rs`, `tests/hard_process_cap.rs` for the
  cgroup `pids.max` cap, `tests/hard_memory_cap.rs` for the cgroup
  `memory.max` cap and `tests/hard_cpu_cap.rs` for the Run-wide CPU budget
  (all three skip, with a printed reason, on hosts that delegate no cgroup v2
  subtree).
- Syscall filtering: `tests/seccomp.rs` proves `ptrace` fails with `EPERM`
  inside the default Run and succeeds again with `--no-seccomp`.
- Versioned events and the log surface: `tests/json.rs` and `tests/log.rs`.
- TUI and one-Run opt-in: `tests/allow_once.rs`, `tests/tui_prepare.rs` and
  `tests/allow_once_pty.rs` (the committed PTY test).
- Daemon Runs, attach and stop: `tests/daemon.rs`, `tests/stop.rs`,
  `tests/attach_pty.rs` (the committed PTY test) and `tests/daemon_cli.rs`. They
  cover survival of CLI exit, journal replay, whole-tree stop on both backends,
  read-only attach, and unchanged cleanup for ordinary Runs.
- Learning mode: `tests/learn.rs` covers evidence-backed suggestions from an
  observable denial, an observable limit hit and bundled templates, plus
  negative tests that silent denials are not inferred and that nothing is
  applied automatically.
- Normal work still functions: `tests/positive.rs` proves `git`, `python` and
  `cargo` work inside the project on strict, bubblewrap-only and Landlock-only
  backends.
- Policy layers: `tests/presets.rs`, `tests/overlay.rs`, `tests/apply.rs`,
  `tests/diff.rs` and `tests/backend_metadata.rs` cover preset/stack hosts and
  paths, reviewed overlay changes and the recorded backend.
- Snapshots and undo: `tests/undo_happy.rs`, `tests/snapshot_contents.rs`,
  `tests/snapshot_retention.rs`, `tests/undo_git.rs`, `tests/snapshot_hostile.rs`
  and `tests/snapshot_fail_closed.rs` cover capture, retention, restore, the
  commit warning, tamper denial and fail-closed guards.

## Benchmarks

A committed harness measures a few end-to-end operations through the real
`agentbox` binary. It uses no new dependency: `cargo bench` builds the binary
and the harness times subprocess runs with `std::time::Instant`.

```sh
cargo bench -p agentbox-cli
```

The harness is opt-in. `cargo test` does not run it (the bench target sets
`test = false`), so it cannot make CI flaky. Each case does one warm-up run,
then seven measured runs against a throwaway project under `/var/tmp` with a
fake `HOME`, and prints the min, median, max and an aggregate rate. A run that
does not exit 0 fails the benchmark, so a broken sandbox is never reported as a
fast number.

The cases and what dominates each:

- **strict run, empty project** - a full `run` with both isolation layers
  (bubblewrap and Landlock) and the filtered project view, for a trivial child.
  Dominated by process spawn, namespace and FUSE setup, snapshot capture and
  teardown.
- **landlock run, empty project** - the same run with bubblewrap removed, so
  the two medians show the cost of the extra layer.
- **strict run, 64-file tree** - the strict run against a project seeded with
  64 small files, so the snapshot copy and filtered view of the tree are
  included. Compare its median with the empty-project case to see the cost of
  copying the tree; the harness prints both medians but does not compute a
  delta, since run-to-run spread on a busy machine can exceed it.
- **json events, 20000 lines** - a child that prints 20000 numbered lines, run
  with `--json`, so every line becomes a versioned event. The rate is events
  per second over the whole run, dominated by the child writing lines, agentbox
  serializing each event and the pipe back to the harness. Every emitted line is
  parsed and checked for `version: 1`, so the count reflects real events.

Measured on 2026-12-10 with WSL2 Ubuntu 24.04, Linux 6.18.58.1, cargo 1.100.0,
rustc 1.100.0 and bubblewrap 0.9.0. Each case ran one discarded warm-up and
seven measured runs; the harness exited 0.

| Case | Min | Median | Max | Aggregate |
|---|---|---|---|---|
| strict run, empty project | 64.7 ms | 83.7 ms | 157.5 ms | 10 runs/s |
| landlock run, empty project | 44.1 ms | 52.0 ms | 62.2 ms | 19 runs/s |
| strict run, 64-file tree | 68.2 ms | 87.8 ms | 144.4 ms | 11 runs/s |
| json events, 20000 lines | 259.8 ms | 290.1 ms | 393.6 ms | 64,559 events/s |

The medians show a full strict run starting in under a tenth of a second on
this host, about 32 ms more than the Landlock-only path, which is the
observable cost of the bubblewrap layer. The strict empty-project max is an
outlier; use the median. These numbers are wall-clock and machine-dependent;
treat them as a repeatable baseline for spotting regressions, not as pass/fail
thresholds. The raw measurement record is kept outside the repository at
`/var/tmp/agentbox-bench-2026-12-10.txt`.

## For the internals

`crates/agentbox-core/` holds everything that is not a UI:

| File | Holds |
|---|---|
| `policy.rs` | the Policy, protected paths, hard-link refusal, the WSL guard |
| `backend.rs` | layer planning, and the bubblewrap and Landlock argv builders |
| `runner.rs` | spawning, the event pump, the budget poll, teardown |
| `seccomp.rs` | the classic-BPF denylist the Landlock helper installs before `exec` |
| `cgroup.rs` | the per-Run `pids.max`, `memory.max` and CPU-accounting cgroup |
| `limits.rs` | the rlimits applied in `pre_exec` |
| `snapshot.rs` | full-tree capture, retention and restore |
| `overlay.rs`, `presets.rs`, `config.rs`, `events.rs`, `registry_proxy.rs` | overlays, presets and stacks, Policy parsing, the event enum, the install-mode proxy |

`crates/agentbox-cli/` holds the frontends and host-side machinery: `main.rs`
(clap and dispatch), `setup.rs` (resolve and prepare), `tui.rs`, `fuse_view.rs`,
`overlay`/`apply`/`diff`, `daemon`/`supervisor`/`journal`, and `data_dir.rs`.

The decisions behind the code are recorded in `docs/adr/`:

- Isolation: [0001](docs/adr/0001-process-level-isolation.md),
  [0002](docs/adr/0002-layered-backends-fail-closed.md),
  [0007](docs/adr/0007-rlimits-for-v1-limits.md),
  [0022](docs/adr/0022-seccomp-denylist.md),
  [0023](docs/adr/0023-cgroup-cpu-budget.md)
- Policy: [0003](docs/adr/0003-policy-outside-project.md),
  [0011](docs/adr/0011-policy-layer-precedence.md)
- Snapshots and overlays: [0004](docs/adr/0004-automatic-full-tree-snapshots.md),
  [0012](docs/adr/0012-snapshots-outside-project.md),
  [0015](docs/adr/0015-snapshot-storage-and-undo-surface.md),
  [0016](docs/adr/0016-overlay-apply-and-diff.md),
  [0014](docs/adr/0014-undo-restores-files-not-git-history.md)
- Network and credentials: [0013](docs/adr/0013-network-opt-in-all-or-nothing.md),
  [0017](docs/adr/0017-install-mode-registry-proxy.md),
  [0018](docs/adr/0018-credential-proxy.md)
- Events, logging and learning: [0009](docs/adr/0009-violation-log-scope.md),
  [0010](docs/adr/0010-json-events-additive-v1.md),
  [0019](docs/adr/0019-learning-mode-observability.md)
- Daemon, allow-once and presets: [0005](docs/adr/0005-daemon-lifetime-exception.md),
  [0008](docs/adr/0008-allow-once-restarts-explicitly.md),
  [0006](docs/adr/0006-presets-read-and-host-only.md)

Other entry points:

- `AGENTS.md` — the threat model, the security invariants and the rules for
  changing the code. Start at §3.
- `GLOSSARY.md` — one paragraph per term: Run, Policy, Backend, Snapshot, and so
  on.
- `CODING_STANDARDS.md` — the testing and style rules enforced in review.
- `ROADMAP.md` — what is done and what is next.

There is no public library API. `agentbox-core` is internal; the CLI, the JSON
event schema and the on-disk layouts shown in
[How it works](#where-agentbox-keeps-its-data) are the supported surface.

## Release notes

What shipped in each version is on the
[releases page](https://github.com/hamzahraihan/agentbox/releases). Earlier
versions added the Policy file, protected paths, the WSL `/mnt` guard, snapshots
and undo, the credential proxy, agent presets and stack templates, daemon Runs
with `attach` and `stop`, Learning mode and the hostile test suite; v0.2.0 added
the TUI preparation screen and the hard cgroup process cap; v0.3.0 adds the
per-Run mount namespace for the filtered view, the hard cgroup memory cap, the
Run-wide CPU budget, the seccomp denylist, the sandboxed OpenCode MCP bridge,
a credential-free `--net proxy` hostname filter, and the watchdog parent-PID
fix; v0.4.0 adds `--home-dir` for a persistent caller-owned
sandbox `HOME`, honeypot canary reporting from the filtered view with
`--canary-stop`, and the Landlock filtered-view working-directory fix; v0.5.0 adds `--writable-path` for caller-owned directories bound writable at their real absolute paths across Runs, refusing broad roots after canonicalization.

Open work is tracked in [issues](https://github.com/hamzahraihan/agentbox/issues).

[bwrap]: https://github.com/containers/bubblewrap
