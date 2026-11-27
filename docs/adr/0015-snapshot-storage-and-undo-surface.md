# Snapshot storage and undo surface

Snapshots live at `$HOME/.local/share/agentbox/snapshots/<project-key>/<run-id>/`, with `tree/` and `metadata.toml` beside each other in the run directory. The data-dir root is separate from `$HOME/.config/agentbox/`, which holds the policy and the violation log. Both stay outside the project so a run cannot rewrite its own history. The project key is the sanitized canonical basename plus 16 hex digits of a hash of the canonical path; the run id is a zero-padded Unix nanosecond timestamp plus the pid, so directory names sort in run order.

Metadata is TOML because `agentbox-core` has `toml` but no `serde_json`. It records the canonical project path, run id, start time, git HEAD and backend. `log` reads it to list snapshots newest first; `undo` checks the stored project path before restoring.

Capture happens before the child starts and fails closed: a snapshot error aborts the run with exit 125 and no child is spawned. A run also refuses to start if the snapshot directory resolves inside the project. Each project keeps the last ten snapshots; older run directories are removed after a successful capture.

`agentbox undo --project <dir> [--snapshot <run-id>|latest]` restores files only. It warns when commits happened during the run and never rewrites git history or touches `.git` and `.env*`. Exit codes are 0 for success, 2 when no snapshot matches, 125 for a refused project root or invalid metadata, and 1 for I/O or restore failure.

A sandboxed child cannot modify or delete snapshots under `strict` or `landlock`, but v1 does not deny reads. `.env*` files are excluded from every snapshot, so they are not exposed through this path. Denying reads would need a new backend or mount decision and a superseding ADR. See the [threat model](../../AGENTS.md#3-threat-model) for what is and is not defended.
