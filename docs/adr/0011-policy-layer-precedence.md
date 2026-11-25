# Policy layers apply from defaults up to CLI flags

Effective policy is composed in this order: built-in defaults, then stack template, then agent preset, then config file, then CLI flags, with later layers winning. This keeps AGENTS.md's defaults/config/CLI order while giving templates and presets a defined place below user overrides. The trade-off is that a preset cannot pin a stricter setting than the user's config.
