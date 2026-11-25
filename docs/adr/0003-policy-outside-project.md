# Keep the policy file outside the project

The policy file is TOML at `~/.config/agentbox/config.toml`, with `--config` as an override, and there is no project-level config file. A named path that is missing, unreadable or inside the project is refused rather than falling back to defaults. This removes the need for a tamper-proof read-only mount of a file the sandboxed agent could otherwise edit. The cost is that policy is not shared by cloning the project.
