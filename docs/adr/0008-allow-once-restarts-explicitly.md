# Allow-once restarts the run after explicit confirmation

A Landlock policy cannot be loosened after a run starts. A TUI "allow once" approval therefore updates the policy and starts a fresh run, and only after the user explicitly confirms that partial side effects from the denied run may repeat. We rejected silent restarts because duplicating an agent's actions without consent is dangerous.

The v1 implementation reports only filtered-view `.env*` denials and applies
the approval as a one-Run CLI-style override; it never writes the config file.
