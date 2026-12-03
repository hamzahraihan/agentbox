# agentbox-mcp

A small stdio MCP bridge that lets a host OpenCode delegate work to a
full-profile OpenCode running **inside an agentbox Run**. The host stays
planning-only; only the `sandboxed` specialist can change a Project folder, and
it does so by calling this bridge.

This is a contrib tool: it is not part of the Rust workspace, adds no Cargo
dependency, and version 1 does not change `agentbox-core`.

## Architecture

```
Windows OpenCode (planning-only) + oh-my-opencode-slim
  └─ sandboxed specialist, mcps: ["agentbox"]
       └─ MCP stdio over wsl.exe -> agentbox-mcp (this script, in WSL)
            └─ agentbox run --project <wsl-dir> --agent opencode --net proxy --json
                 └─ full OpenCode + omo-slim profile copied into the Run HOME
```

The host config and agent definition are a **contract**, not a suggestion: the
primary must deny `shell` and `edit`, must not be granted the `agentbox` MCP
server, and may only delegate to `sandboxed`. See `host-config-sample.jsonc` and
`sandboxed.md`. The bridge never edits the host config.

## Prerequisites

- WSL2 with a Linux filesystem project (not `/mnt/*`).
- `agentbox` and `bubblewrap` on `PATH`; `agentbox doctor` must pass.
- A Linux-native OpenCode installed inside WSL. The Windows npm shim under
  `/mnt/c/...` is rejected; install with `curl -fsSL https://opencode.ai/v2/install | bash`.
- WSL OpenCode auth (`opencode auth export` must produce credentials).
- A WSL OpenCode profile at `~/.config/opencode` containing at least one of
  `opencode.json`, `opencode.jsonc`, `oh-my-opencode-slim.json` or
  `oh-my-opencode-slim.jsonc`, plus the `agents`/`skills` directories for a full
  profile. A missing profile is a `setup_error`, never a silent bare run.
- An agentbox proxy config at `~/.config/agentbox/config.toml` with a non-empty
  `[proxy].allow` list and at least one `[credentials.NAME]` entry. `--net proxy`
  requires both even when full-profile auth is imported. The built-in `opencode`
  Preset selected by `--agent opencode` must remain available; if a local config
  overrides Presets, define `opencode` there as a read/host-only Preset.

The bridge fails closed and names the missing prerequisite when any of these is
absent. It never falls back to `--net on` or to running OpenCode on the host.

## Install

Copy the script to a stable Linux path and point the host config at it:

```bash
install -m 0755 contrib/agentbox-mcp/agentbox-mcp ~/.local/bin/agentbox-mcp
python3 --version   # 3.11+ for tomllib
```

Then register `~/.local/bin/agentbox-mcp` in `mcp.servers.agentbox.command`
using the sample config. Restart OpenCode so the MCP server and agent are loaded.

## Tools

- `sandbox_task(project, task, model, timeout_seconds?, agent?, resource_profile?)`
  — `project`, `task` and `model` are required. `model` is per task; there is no
  default. `timeout_seconds` defaults to 3600 (60..86400); keep the host MCP
  `execution` timeout above the largest value you pass, or the host kills the
  client while the Run continues (the sample uses 90,000,000 ms). `resource_profile`
  is `light`, `coding` (default) or `heavy` and maps to explicit agentbox limit
  flags. The result is one JSON object with `status`, `exit_code`, `project`,
  `run_id`, `model`, `changed_files`, `summary`, `log_tail`, `limits` and
  `warnings`.
- `sandbox_undo(project, snapshot?)` — restores the latest Snapshot, or the
  named one. It takes the same project lock and refuses while a task runs.
  Undo restores files, not git history (ADR 0014).

Status values: `success`, `failed`, `limit`, `timeout`, `setup_error`,
`rejected`, `busy`, `no_snapshot`. Tool-level validation, rejected paths and
`busy` return `isError: true`; a completed Run returns `isError: false` even
when the child agent failed, because the bridge successfully reported it.

## Resource profiles

| Profile | Memory (RLIMIT_AS/process) | CPU-s | Processes | File | Output | Files changed | Spawned |
|---|---|---|---|---|---|---|---|
| `light` | 24 GiB | 300 | 128 | 256 MiB | 25 MiB | 200 | 256 |
| `coding` | 48 GiB | 1800 | 256 | 512 MiB | 50 MiB | 500 | 512 |
| `heavy` | 64 GiB | 3600 | 512 | 1 GiB | 100 MiB | 1000 | 1024 |

agentbox also sums the virtual size of every descendant and stops at 90% of
that budget. OpenCode reserves multi-GiB V8 address space per process, so the
spec's 4/8/16 GiB starting points were unusable. Measured on WSL2 with
OpenCode 2.4.3: 16 GiB and 32 GiB hit the limit on a real file edit; 48 GiB
completed it. `light` remains for trivial tasks; `heavy` keeps headroom for
language servers. The numbers are measured starting points, not
resident-memory estimates.

These are per-process or budget values, not a total memory cap; agentbox does
not apply a cgroup memory limit in v1. Measure against a real Run and adjust
the documented profile if needed. Tasks are serialized by a global file lock
and a per-project file lock; a second task returns `busy` immediately.

## Profile and auth behaviour

The bridge copies a bounded surface into the Run's ephemeral HOME: OpenCode
config files, `agents/`, `skills/`, the omo-slim prompt folder, optional
`commands/`/`plugins/`, and the OpenCode plugin cache. It does not copy the
whole home directory, the live `~/.local/share/opencode` database or session
history, or LSP caches. Config writes made during a Run do not
persist; only Project folder writes survive. Symlinks that escape the profile
are skipped.

Auth comes from `opencode auth export`, is written mode 0600 into the per-run
profile, imported inside the sandbox, and deleted afterwards. Nothing in the
result or logs contains the export. The Run's stdin is `/dev/null`: the MCP
stdio pipe never reaches the child, and the task is read from a 0600 file. Run
id is discovered from `agentbox log --project <p> --tail` Snapshot metadata;
when the newest Snapshot does not match this Run's time window the bridge
reports `null` rather than a wrong id.

**Security trade-off:** full-profile auth import puts the real provider key
inside the Run. `--net proxy` restricts destinations but does not keep that key
host-only; an allowed host can still receive data. Use scoped keys. The bridge
never passes `--best-effort`, never grants writes outside the Project folder,
and never puts credentials into the child environment. See the project
[threat model](../../AGENTS.md#3-threat-model): this is process-level isolation,
not a microVM.

## Testing

```bash
cd contrib/agentbox-mcp
python3 -m unittest discover -s tests -v
```

The default suite uses fake `agentbox` and `opencode` executables and needs no
bubblewrap or network. Set `AGENTBOX_MCP_E2E=1` for the opt-in real Run test,
which needs a Linux-native OpenCode, auth and proxy config.

Test overrides (for the suite only): `AGENTBOX_MCP_STATE_DIR`,
`AGENTBOX_MCP_AGENTBOX`, `AGENTBOX_MCP_OPENCODE`, `AGENTBOX_MCP_CONFIG`,
`AGENTBOX_MCP_ALLOW_MNT`, `AGENTBOX_MCP_E2E`. None of these are forwarded to the
child environment; the bridge only passes agentbox's scrubbed environment.

## Troubleshooting

- `wsl.exe` distro name: check `wsl.exe -l -v` and change the name in the host
  config command if it is not `Ubuntu-24.04`.
- `opencode resolves under /mnt/*`: install the Linux-native build; the Windows
  shim cannot run in the sandbox namespace.
- `opencode auth export` fails: log in with the Linux-native OpenCode in WSL.
- Proxy config errors: add a `[proxy] allow` entry for the model provider and
  one `[credentials.NAME]` entry; exact hostname matching and deny-wins are
  enforced by agentbox, not by this bridge.
- Unknown MCP tools on the host: restart OpenCode after changing the config;
  the tool names are `agentbox_sandbox_task` and `agentbox_sandbox_undo`.
