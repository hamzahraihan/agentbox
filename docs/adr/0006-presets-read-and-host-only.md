# Presets widen reads and hosts, never writes

Agent presets add read-only paths and host allowlist entries to a run's policy. They never grant writes outside the project and never inherit real credentials; agent config writes go to the sandbox-local HOME. We rejected wider presets because they would break the default read-write boundary that the threat model depends on.
