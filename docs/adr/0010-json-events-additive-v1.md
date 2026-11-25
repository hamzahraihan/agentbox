# JSON events are additive-only in version 1

The `--json` event stream's `version` field is a public API. Version 1 adds fields but never removes or renames them, and clients reject unknown versions. We chose this because scripts and agents consume the stream and a silent shape change would break them.
