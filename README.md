# agentbox

Runs a command in a restricted environment so it can only change the project
folder it was started in. This release implements the first headless Run with
[bubblewrap][bwrap] isolation (issue #2).

**This is process-level isolation, not a microVM.** Read the
[threat model](AGENTS.md#3-threat-model) before relying on it. The guarantees
below are demonstrated by the hostile tests in `crates/agentbox-cli/tests/`.

## Requirements

Linux with bubblewrap installed (`bwrap --version`), a kernel that permits user
namespaces, and stable Rust to build from source. WSL2 with Ubuntu 24.04 is the
development target. Windows-native runs are out of scope.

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
| `--timeout <seconds>` | none | Kill the run and its whole process tree when the deadline passes |
| `--backend <strict\|bubblewrap\|landlock>` | `strict` | Apply both isolation layers, or select one explicitly |
| `--best-effort` | off | Use the available layers and print what is not enforced; still refuses when none is available |
| `--json` | off | Emit one versioned event per stdout line instead of raw child output |

Child stdout goes to stdout; child stderr and agentbox's own messages go to
stderr. The child's exit code is passed through; `124` means timeout, `125`
means a setup or policy error such as a missing `bwrap`.

A required layer that cannot be applied is a setup error (exit 125) naming the
missing protection. Explicitly selecting one layer prints what the other does
not enforce.

`doctor` reports the kernel version, bubblewrap availability and version, the
Landlock ABI, and whether WSL was detected.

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

Not included yet: resource limits, protected paths inside the project, the WSL
`/mnt` guard, policy files, snapshots and undo. See [ROADMAP.md](ROADMAP.md)
for the order in which those land.

## JSON events

Every line on stdout is one object with a `version` field. Version 1 is
additive only ([ADR 0010](docs/adr/0010-json-events-additive-v1.md)); consumers
must reject unknown versions.

```json
{"version":1,"type":"started","command":["echo","hi"]}
{"version":1,"type":"stdout","text":"hi\n"}
{"version":1,"type":"exited","code":0,"timed_out":false}
```

Other event types: `stderr` (`text`) and `limit_hit` (`kind`, `"timeout"` on a
deadline). On timeout the final `exited` event has `code: null` and
`timed_out: true`.

## Verification

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The tests drive the built binary against throwaway directories with a fake
`HOME` and a loopback listener; they need no network access or real secrets.
`tests/escape_write.rs`, `tests/escape_env.rs`, `tests/escape_net.rs` and
`tests/cleanup.rs` cover the denial guarantees; `tests/positive.rs` proves
`git`, `python` and `cargo` still work inside the project.

[bwrap]: https://github.com/containers/bubblewrap
