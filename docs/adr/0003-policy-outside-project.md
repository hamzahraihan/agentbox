# Keep the policy file outside the project

The policy file lives at `~/.config/agentbox/`, with `--config` as an override, and there is no project-level config file. This removes the need for a tamper-proof read-only mount of a file the sandboxed agent could otherwise edit. The cost is that policy is not shared by cloning the project.
