# agentbox

Runs a command in a restricted environment so it can only change the project
folder it was started in. This release implements the headless Run with layered
[bubblewrap][bwrap] and Landlock isolation, a Policy file, protected paths and
the WSL `/mnt` guard (issues #2 to #4).

**This is process-level isolation, not a microVM.** Read the
[threat model](AGENTS.md#3-threat-model) before relying on it. The guarantees
below are demonstrated by the hostile tests in `crates/agentbox-cli/tests/`.

## Requirements

Linux with bubblewrap installed (`bwrap --version`), `/dev/fuse` and
`fusermount3`, a kernel that permits user namespaces, and stable Rust to build
from source. WSL2 with Ubuntu 24.04 is the development target. Windows-native
runs are out of scope.

```sh
cargo build --release -p agentbox-cli
```

## Usage

```sh
agentbox run --project <dir> -- <command...>
agentbox doctor
```

`run` flags:

| Flag | Default | Meaning |
|---|---|---|
| `--project <dir>` | `.` | Project folder; canonicalized, and `/`, a home directory, or an ancestor of one is refused |
| `--net <on\|off>` | `off` | Network namespace is isolated unless `on` is explicit |
| `--timeout <seconds>` | 600 | Kill the run and its whole process tree at the wall-clock deadline |
| `--backend <strict\|bubblewrap\|landlock>` | `strict` | Apply both isolation layers, or select one explicitly |
| `--best-effort` / `--no-best-effort` | off | Use the available layers and print what is not enforced; still refuses when none is available |
| `--config <path>` | `~/.config/agentbox/config.toml` | Policy file to load; a named missing file is a setup error |
| `--allow-dotenv` | off | Show `.env*` files in the project; the opt-out is logged |
| `--allow-mnt` | off | Show `/mnt/*` under WSL; the opt-out is logged |
| `--memory-limit <bytes>` | 2 GiB | Virtual-memory cap (RLIMIT_AS) |
| `--cpu-limit <seconds>` | 60 | CPU seconds, separate from wall time (RLIMIT_CPU) |
| `--process-limit <count>` | 64 | Concurrent sandbox processes, observed by the runner |
| `--file-size-limit <bytes>` | 100 MiB | Per-file cap (RLIMIT_FSIZE) |
| `--output-size-limit <bytes>` | 10 MiB | Total stdout and stderr cap |
| `--max-files-changed <count>` | 100 | Soft budget for files changed during the run |
| `--max-processes-spawned <count>` | 64 | Soft budget for concurrent sandbox processes |
| `--json` | off | Emit one versioned event per stdout line instead of raw child output |

Any limit or budget can be set to `0` to request "unlimited"; every such
weakening is reported on stderr. Process limits are observed by the runner
rather than enforced with RLIMIT_NPROC, which is per user account and would cap
unrelated runs; a hard per-run process cap needs cgroups v2 and is deferred.

Child stdout goes to stdout; child stderr and agentbox's own messages go to
stderr. The child's exit code is passed through; `123` means a limit or budget
was hit, `124` means timeout, `125` means a setup or policy error such as a
missing `bwrap`.

A required layer that cannot be applied is a setup error (exit 125) naming the
missing protection. Explicitly selecting one layer prints what the other does
not enforce.

`doctor` reports the kernel version, bubblewrap availability and version, the
Landlock ABI, and whether WSL was detected.

`agentbox tui --project <dir> [flags] -- <command...>` starts a Run and shows
live Runs, Violations and Limit hits. `q` or `Esc` quits the view.

When the TUI reports a hidden `.env*` denial, it stops the denied Run and asks
for confirmation. The prompt names the one-Run Policy change
(`allow_dotenv=true`) and warns that side effects from the denied Run may
repeat. Only `y` starts a fresh Run with that opt-out; the config file is never
changed and the next Run is strict again. Kernel-level EACCES denials from
bubblewrap or Landlock remain invisible.

`agentbox log --project <dir> [--tail]` prints recorded violations for that
project; `--tail` shows only the last 20.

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
memory_limit = 2147483648
cpu_limit = 60
process_limit = 64
file_size_limit = 104857600
output_size_limit = 10485760
max_files_changed = 100
max_processes_spawned = 64
```

Layers apply from weakest to strongest: built-in defaults, then the config
file, then CLI flags. A config path named with `--config` must exist and must be
outside the project folder, so the sandboxed command cannot edit its own rules.
Stack templates and Presets will sit below the config file when they land
([ADR 0011](docs/adr/0011-policy-layer-precedence.md)).

## Isolation applied to a Run

- A new session plus PID, IPC and UTS namespaces; `--die-with-parent` so the
  kernel tears the namespace down if agentbox dies.
- Network namespace isolation by default; `--net on` opts out for the whole Run.
- Empty child environment plus `PATH`, a sandbox-local `HOME`, `LANG` and
  `TERM`. Inherited API keys are not passed through.
- Read-only root filesystem with only the canonicalized project folder and the
  sandbox-local `HOME` writable, plus a private `/tmp`.
- Whole process tree killed on timeout or when the run is killed.
- A strict Run also applies Landlock inside the bubblewrap namespace: the
  `agentbox-landlock` helper restricts filesystem rights to read-only system
  paths plus writes in the project, the sandbox `HOME`, `/tmp` and `/dev/null`,
  then `exec`s the command. Landlock alone cannot isolate the network or kill
   a process tree.
- `.git/hooks`, `.git/config`, `.vscode/`, `.envrc` and `.github/workflows/` are
  read-only even though the rest of the project is writable. `.env*` entries are
  hidden by a FUSE passthrough view of the project: open, stat and directory
  listing all fail for them, while ordinary reads and writes reach the real
  project folder. A Run refuses to start if the view cannot be mounted.
- Under WSL, `/mnt/*` is hidden by default so Windows drives are unreachable.
- A project containing a hard link is refused: a hard link inside the project
  can alias a file outside it, so a write through the link would escape.
- Hard limits are applied to the child before `exec`: 2 GiB of virtual memory,
  60 CPU seconds, and 100 MiB per file. The runner cuts off total output at
  10 MiB and stops the run when the files-changed or process budgets are
  exceeded. Each hit emits a `limit_hit` event and exits 123.

A Landlock-only Run applies the same mount protections through the helper's
private user/mount namespace, then drops all capabilities so the command cannot
unmount them. It does not get a writable `/tmp`, or network/PID namespaces;
`doctor` and the run notices report what is missing. The filtered view needs
`/dev/fuse` and `fusermount3`; it uses `fuser`'s pure-Rust ABI, not libfuse.
agentbox unmounts it when the Run ends; a detached watchdog also unmounts it if
agentbox is killed with `SIGKILL`. Opting out with `--allow-dotenv` or
`--allow-mnt` (or the matching config keys) is always reported on stderr.

Not included yet: snapshots and undo, Presets and Stack templates. See
[ROADMAP.md](ROADMAP.md) for the order in which those land.

## JSON events

Every line on stdout is one object with a `version` field. Version 1 is
additive only ([ADR 0010](docs/adr/0010-json-events-additive-v1.md)); consumers
must reject unknown versions.

```json
{"version":1,"type":"started","command":["echo","hi"]}
{"version":1,"type":"stdout","text":"hi\n"}
{"version":1,"type":"exited","code":0,"timed_out":false}
```

Other event types: `stderr` (`text`) and `limit_hit` (`kind`, for example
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
design ([ADR 0009](docs/adr/0009-violation-log-scope.md)).

## Verification

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The tests drive the built binary against throwaway directories with a fake
`HOME` and a loopback listener; they need no network access or real secrets.
`tests/escape_write.rs`, `tests/escape_env.rs`, `tests/escape_net.rs`,
`tests/escape_protected.rs`, `tests/escape_dotenv.rs`, `tests/escape_mnt.rs`,
`tests/project_root.rs`, `tests/config.rs`, `tests/cleanup.rs`, `tests/escape_fs.rs`
and `tests/limits.rs` cover the denial guarantees; `tests/positive.rs` proves
`git`, `python` and `cargo` still
work inside the project.

[bwrap]: https://github.com/containers/bubblewrap
