# Session state and handoffs

Build progress is tracked in GitHub issues (`docs/agents/issue-tracker.md`), not in the chat log. When a session ends mid-build, write a handoff: a portable Markdown file in an approved temp directory holding the resume point (branch, HEAD, remote state, working-tree quirks), what shipped, constraints and gotchas, and the next step. The user passes that file path to the next session; earlier context is not expected to survive.

## Where logs live

OpenCode session state is stored in SQLite at `~/.local/share/opencode/opencode.db` on this host (discovered 2026-11-30). The commonly documented `sessions/` directories under `%LOCALAPPDATA%` and `~/.local/share/opencode/` are absent here. Read it with Python's `sqlite3` module (there is no `sqlite3` binary; Python sees the WAL): `session_v2` holds `id`, `title`, `agent`; `session_message` holds `id`, `session_id`, `type` (`user`/`assistant`), `seq`, `data`; `session_part` joins on `message_id` = `session_message.id` and holds `ordinal`, `type`, `data` (tool parts: `name`, `state.input`, `state.content`; skip `reasoning`). If a query fails, run `PRAGMA table_info(<table>)` instead of guessing columns. To recover prior reasoning, follow the handoff first; if none exists, either query the pinned session id or scope the review to repo evidence — `git log`, ADRs, `README.md`, tests.

## Temp paths

Use a pre-approved temp directory such as `G:\Temp\tmp\` for handoffs and generated artifacts. Cargo target dirs and test fixtures use `/var/tmp/...`, never `/tmp/...`: bubblewrap mounts a private `/tmp`, which hides the `agentbox-landlock` helper.
