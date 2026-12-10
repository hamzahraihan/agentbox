# Honeypot canaries are view-presented fakes whose reads raise a dedicated event

Status: **accepted** 2026-12-10 (maintainer-approved recommendations under issue
#36). Nothing here is implemented yet.

Issue #33 ([ADR 0025](0025-honeypot-canary-read-detection.md)) proved the
filtered view observes every project-file open with its read/write mode, on
bubblewrap and (since [#34](https://github.com/hamzahraihan/agentbox/issues/34)
was fixed by [#35](https://github.com/hamzahraihan/agentbox/pull/35)) on
landlock-only runs too. `ROADMAP.md` P2 still lists honeypot canaries as
deferred "until reliable read detection exists"; detection exists, so this
ADR settles how canaries are planted, named, reported, and acted on — the
six decisions ADR 0025 left to a follow-up design issue.

## Decision 1: agentbox presents synthetic canaries in the view; Policy may name real ones

Recommend two tiers, one mechanism:

- **Built-in synthetic canaries.** The filtered view presents a small set of
  plausible secret files that do not exist on the host (`readdir` lists them,
  `open` serves fake contents). Because they are view-only, nothing is ever
  written into the real project: no snapshot pollution, no fake credentials
  left behind by a crashed run to be committed accidentally, and nothing for
  `apply` to merge back. A hostile prompt that tells the agent to find and
  exfiltrate secrets finds these first.
- **Developer-named canaries.** Policy may list additional project-relative
  paths (`canary_paths`) that are real files; reads of them raise the same
  event. This covers teams whose secrets-naming is idiosyncratic.

The monitor set is built-in names ∪ Policy names. Content is the real file
where one exists (a developer canary, or a real file squatting on a built-in
name — monitored, served normally), synthetic otherwise. Canary contents are
harmless fakes in a plausible shape; never a real credential format a scanner
would chase outside agentbox.

## Decision 2: a canary read is a new additive `Event` variant, not a `Denied`

Recommend `Event::CanaryRead { path }` (project-relative), emitted at most
once per path per Run like the existing denied reporting. Reusing
`Event::Denied` was rejected: `Denied` means "access refused, approvable via
`policy_change`" (today: hidden `.env*`, `allow_dotenv`), but a canary read
is *served*, not refused, and there is nothing to approve.

This is additive within JSON version 1 ([ADR 0010](0010-json-events-additive-v1.md)):
no field is removed or renamed. Hosts parsing the stream (see
`docs/integrations.md`) should ignore unknown event types; Gauntlet-side
tolerance is part of rollout, noted in the integrations contract.

## Decision 3: alert by default; stopping is an explicit Policy choice

A canary read emits an event and a TUI notice; the Run continues. An
explicit Policy setting (`canary_action = "stop"`, say) may instead end the
Run via a limit-style hit (exit 123). Alert-first is the default because the
common false positive is a bulk sweep (`grep -r`, `find … -exec cat`) that
reads every file including canaries — a stop would kill ordinary runs. The
built-in names are unmistakable fakes, so a targeted read is still a strong
prompt-injection signal in the journal even without stopping.

## Decision 4: false positives are bounded by dedup and by construction

- Synthetic canaries have no legitimate reader: no build, test, or tool
  needs to open them, and they exist in no real project. The only expected
  triggers are bulk sweeps and hostile instructions — both worth recording.
- Developer-named canaries are the developer's declaration that reading the
  file is suspicious; false positives there are a Policy authoring error,
  surfaced by the same once-per-path dedup.
- Write-only opens do not fire (the `open()` mode check from the spike);
  reads via symlink aliases fire under the resolved target path, as they
  already do for hidden-path reporting.

## Decision 5: on by default in filtered-view runs, with explicit opt-out

Strict-by-default (§8.1) argues for built-in canaries enabled whenever the
filtered view is mounted, with Policy/CLI opt-outs that are explicit and
printed (§8.5 pattern). Where no view is mounted — overlay runs,
`--allow-dotenv` runs — canaries cannot be presented or monitored, and the
run's not-enforced notices (§7.5) must say so rather than silently skipping
a security feature the user believes is on.

Settled default-on (see below).

## Decision 6: hidden `.env*` patterns win over canary naming

Canary names must not match the hidden `.env*` pattern — a canary has to be
visible to be read. If a Policy-named canary *does* match a hidden pattern,
hiding wins: the open is denied and reported as a hidden-path denial, never
served, so no canary event fires. Documented in the Policy reference; no
error, because the denial is already the louder signal.

## Implementation sketch (not binding)

`FilterFs` gains a canary path set and a reported set beside the existing
denied set. In `open()`, a read-mode open whose resolved relative path is in
the set calls the new reporter once. `readdir`/`lookup`/`getattr` synthesize
entries for absent built-in names through the existing `by_path`/`by_ino`
inode machinery; synthetic opens serve the fake contents from memory. No
per-read logging (§ADR 0025 cost point): one set-membership test in an
already-taken path. No new dependency, no host-only state beyond the Run.

## Consequences

No behaviour changes until implemented: Policy gains keys, the `--json`
stream gains an additive variant, the TUI gains a notice kind, and
`docs/integrations.md` gains the host-facing sentence. Threat-model wording
(§3 "Defends against") may only claim canary detection with the hostile
tests below passing, and `ROADMAP.md`'s honeypot row moves from deferred to
done.

Required hostile tests (fail before, pass after): canary read via `cat`,
`cp` to a copy, `grep -r`, subdir path, symlink alias, and mmap — on
bubblewrap and landlock-only; ordinary project reads emit no canary event;
a bulk sweep emits exactly one event per canary path; opt-out emits the
printed notice and no events.

## Settled questions

The maintainer approved the recommendations on 2026-12-10:

1. Default-on for built-in canaries (**adopted** over opt-in).
2. Alert-only in v1; `stop` semantics are a follow-up (**adopted**).
3. Persist canary reads to the violation log (**adopted**; see
   implementation notes in the follow-up design issues).
4. Built-in name set and synthetic contents to be finalized during
   implementation, under the constraints in Decision 1.
