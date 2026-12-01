# Session state and handoffs

Build progress is tracked in GitHub issues (`docs/agents/issue-tracker.md`), not in the chat log. When a session ends mid-build, write a handoff: a portable Markdown file in an approved temp directory holding the resume point (branch, HEAD, remote state, working-tree quirks), what shipped, constraints and gotchas, and the next step. The user passes that file path to the next session; earlier context is not expected to survive.

## Where logs live

OpenCode session state is stored in SQLite at `~/.local/share/opencode/opencode.db` on this host (discovered 2026-11-30). The commonly documented `sessions/` directories under `%LOCALAPPDATA%` and `~/.local/share/opencode/` are absent here and no session-log reader is exposed to the agent. To recover prior reasoning, follow the handoff first; if none exists, scope the review to repo evidence — `git log`, ADRs, `README.md`, tests — instead of guessing a log path.

## Temp paths

Use a pre-approved temp directory such as `G:\Temp\tmp\` for handoffs and generated artifacts. Cargo target dirs and test fixtures use `/var/tmp/...`, never `/tmp/...`: bubblewrap mounts a private `/tmp`, which hides the `agentbox-landlock` helper.
