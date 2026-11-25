# Undo restores files, not git history

Snapshots exclude `.git`, and an agent may legitimately commit during a run. `undo` records the pre-run HEAD, restores project files, and warns when commits happened instead of rewriting history. We chose this because silently resetting a branch would destroy work the user may want to keep, while a file-only rollback matches what the snapshot can actually restore.
