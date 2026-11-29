# Learning mode uses observable signals only

Learning mode suggests Policy changes from the signals agentbox can observe:
recorded limit hits, filtered-view denials and bundled Preset/Stack data. It
must not claim to infer silent EACCES denials from bubblewrap, Landlock or the
proxy, because those produce no Event at all. See the
[threat model](../../AGENTS.md#3-threat-model) and
`crates/agentbox-cli/tests/learn.rs`.

## Decision

`agentbox learn --project <dir>` is read-only. It resolves the effective
Settings, reads the violation log and daemon journals, and passes those
observable signals plus bundled profiles to a pure suggester in
`agentbox-core`. It writes one JSONL record of limitations followed by one JSON
object per suggestion; each suggestion names its source, the Policy key, a
proposed value and a rationale.

An observed `allow_dotenv` denial suggests the one-Run opt-out. An observed
limit hit suggests the built-in default, or twice the current value when that
value already equals the default; an unlimited setting produces no suggestion.
Bundled presets and stacks contribute candidate read paths and hostnames only,
never writes or credentials ([ADR 0006](0006-presets-read-and-host-only.md)).

No suggestion is applied. Learning mode never rewrites the config file, starts a
Run or captures a Snapshot; the developer reviews the JSONL output and chooses
any change explicitly. This keeps the one-Run approval boundary of
[ADR 0008](0008-allow-once-restarts-explicitly.md) intact.

## Consequences

- A silent denial produces no signal, therefore no suggestion. The output states
  this limit in every invocation, and `tests/learn.rs` asserts it.
- Template suggestions can appear even when the project has no history; they are
  marked with source `preset` or `stack` and carry only read paths and hosts.
- Repeated signals are deduplicated before suggestions are generated.
- The command emits `0` after printing, `1` for I/O or formatting errors, and
  `125` for a refused project root or unreadable Policy file.
- Learning mode adds no dependency and does not change the Policy schema.
