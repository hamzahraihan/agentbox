# Each Run mounts its filtered view in a private mount namespace

Every Run with the filtered project view enabled mounts a FUSE filesystem that
hides `.env*` entries. That mount used to live in the host mount namespace, so
concurrent Runs could see and disturb each other's mounts. This ADR records why
each Run now enters its own user and mount namespace first. See the
[threat model](../../AGENTS.md#3-threat-model) and
`crates/agentbox-cli/tests/cleanup.rs`.

## Context

The filtered view is mounted under
`$HOME/.local/share/agentbox/views/agentbox-view-<pid>-<nanos>` and then bound
into the sandbox with `bwrap --bind <view> <project>`. Bubblewrap always binds
`/` recursively before that, then remounts every submount it finds with the
Run's flags. On a host whose `/` is a shared mount (GitHub's `ubuntu-24.04`
runner), that walk also visits the views of *other* concurrent Runs. When one of
those Runs ended and unmounted its view mid-walk, the remount landed on a mount
that was no longer there and bubblewrap aborted with
`EINVAL: Unable to apply mount flags`. The losing Run changed between reruns,
which made `full-check` flaky (issue #19, and the same failure on Ubuntu 26.04
with bubblewrap 0.11 is issue #17).

Bubblewrap 0.9 offers no non-recursive bind, and `--not-a-security-boundary`
would silently ignore bind failures. Neither is acceptable.

## Decision

Before the async runtime or any thread starts, a `run`, `tui` or daemon
supervisor process calls `namespace::private_namespace()`:

1. `unshare(CLONE_NEWUSER | CLONE_NEWNS)`. `CLONE_NEWUSER` fails with `EINVAL`
   once the process has more than one thread, so this must happen at the top of
   `main`, before Tokio builds its worker threads.
2. Map the caller's uid and gid onto themselves (`/proc/self/uid_map`,
   `setgroups=deny`, `/proc/self/gid_map`). The process keeps
   `CAP_SYS_ADMIN` inside the new user namespace and `getuid()`/`getgid()` stay
   unchanged, so sandboxed children still see the real uid.
3. `mount("/", MS_REC | MS_PRIVATE)`, so nothing mounted later propagates to the
   host and the Run cannot see mounts that other Runs make.

The FUSE mount then happens inside that namespace. Because the process holds
`CAP_SYS_ADMIN` there, `fuser` takes its direct `mount(2)` path and never shells
out to the setuid `fusermount3`. The whole Run (view, watchdog, bubblewrap and
the sandboxed child) lives in the private namespace and cannot collude with
another Run's mount table.

The namespace is a robustness layer, not a security boundary. If
`unshare` is denied, for example because the distribution restricts
unprivileged user namespaces, agentbox prints a warning and falls back to the
host mount namespace, which is the pre-ADR behavior. `agentbox doctor` reports
whether the namespace can be created.

## Consequences

- Concurrent Runs no longer see each other's filtered views, which removes the
  cross-Run remount race. `crates/agentbox-cli/tests/cleanup.rs` asserts that a
  live Run's view appears in its own `/proc/<pid>/mountinfo` but not in the
  host mount table.
- A Run killed with `SIGKILL` leaves its view directory behind, because the
  detached watchdog cannot unmount inside the namespace after `exec` drops its
  capabilities. The next Run sweeps directories whose pid no longer exists
  before mounting its own; the cleanup test asserts that the next Run removes
  the stale directory.
- `agentbox doctor` gains a namespace check. The warning names the fallback so a
  host that restricts unprivileged user namespaces is visible rather than
  silent.
- Daemon supervisors are namespaced like ordinary Runs; `agentbox daemon`
  itself is not, because it only validates and re-execs `__supervise`.
- The filtered view still needs `/dev/fuse`; `fusermount3` is only needed on the
  fallback path.
