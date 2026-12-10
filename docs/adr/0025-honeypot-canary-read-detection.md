# Honeypot canary reads are detectable in filtered-view runs; landlock-only coverage waits on the cwd fix

`ROADMAP.md` P2 lists honeypot canaries — a fake `.env` or SSH key inside the
sandbox whose read raises an alert — deferred in #1 "until reliable read
detection exists". Issue #33 spiked whether the filtered project view can be
that detection point. It can, on the runs that actually traverse the view:
the FUSE daemon observes every content open with its project-relative path
and read/write mode. The same spike found that landlock-only runs pin the
child's cwd to the real project inode before the view is bound over the
path, so cwd-relative reads bypass the view — and with them `.env*` hiding
(issue #34). This ADR records the evidence and recommends proceeding to a
design for canary alerts on filtered-view runs, with landlock-only coverage
gated on #34. No production code came from the spike (a throwaway branch
carried an env-gated open log, since discarded); the raw record is at
`/var/tmp/agentbox-spike-honeypot/`.

## Evidence (2026-12-10, fake secrets only)

A hostile-style run (commands below are the sandboxed child) against a
throwaway project containing a canary (`prod-db-password.txt`), a normal
file, a subdir canary, a symlink alias to the canary, and a hidden `.env`:

- **Every content read was observed at `FilterFs::open`** with the resolved
  project-relative path and `read=true`: `cat`, `cp` source, recursive
  `grep -r`, `head` on the subdir canary, and a Python `mmap` read (the
  preceding open is what the daemon sees). A symlink alias read logged the
  **target** path, so aliasing cannot launder a canary read.
- **Read/write mode is available at open** from the FUSE flags: a write-only
  append logged `read=false write=true`; `cat` logged `read=true`. Alerting
  needs only "path in canary set and read mode".
- **The observation surface is exactly the project**: 13 opens total for the
  whole run — host snapshot copies and system binaries never traverse the
  daemon, so host-side tooling reading the project cannot false-positive.
- **Bubblewrap and the default strict stack traverse the view**; logging
  worked identically. Landlock-only runs serve **absolute** project paths
  through the view (`.env` hidden, canary opens logged) but the child
  starts with cwd pinned to the underlying directory inode (stat: cwd inode
  ≠ FUSE root inode), so `cat .env` and other cwd-relative reads bypass the
  daemon completely. That is issue #34: it voids `.env*` hiding in
  landlock-only mode today, independent of canaries.

## Recommendation

Detection is reliable enough to design against, with one coverage hole
owned elsewhere:

1. **Proceed to a design** for canary alerts on filtered-view runs: plant
   or configure a canary path set (generated names, fake content), check
   membership in `open()` when the access mode includes read, dedupe per
   Run like the existing hidden-path denial reporting
   (`FilterFs::report_denied`), and surface through the existing
   `Denied`-style event/violation-log/TUI plumbing — exact event shape is
   the design issue's call.
2. **Gate landlock-only coverage on #34.** Until the helper chdirs after
   applying mount ops (mirroring bubblewrap's `--chdir`), canary alerts —
   and `.env*` hiding itself — must be documented as not covering
   cwd-relative reads in that mode, and the run's not-enforced notices
   should say so (§7.5).
3. Keep the cost honest: the check is a path-set membership test in an
   already-taken `open()` path, not per-read logging; the spike's
   env-gated file append was throwaway instrumentation, not the design.

## Consequences

No behaviour changes yet: no canary planting, no new event kind, defaults
unchanged. The spike's durable outputs are this ADR, the evidence record
under `/var/tmp/agentbox-spike-honeypot/`, and issue #34 for the
landlock-only cwd bypass. A follow-up design issue should decide canary
naming/planting (host-planted per Run vs developer-named in Policy),
whether a canary read is a violation-log record or a hard limit-style
stop, and the exact event schema under the versioned JSON contract
(ADR 0010).
