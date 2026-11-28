# Agentbox

agentbox runs a command in a restricted environment so it can only change the project folder it was started in. This glossary defines the terms used in that design.

## Language

**Run**:
A single sandboxed execution of a command under one policy.
_Avoid_: sandbox session, invocation

**Project folder**:
The directory a run is permitted to modify; the folder agentbox was started in.
_Avoid_: workspace, working directory

**Policy**:
The data describing allowed reads, writes, and network destinations, plus the limits on a run.
_Avoid_: ruleset, rule file

**Backend**:
An isolation mechanism that enforces a policy.
_Avoid_: isolation method, sandbox implementation

**Violation**:
An access attempt the policy denies.
_Avoid_: denial, breach

**Limit hit**:
A resource threshold reached during a run.
_Avoid_: quota exceeded, cap hit

**Snapshot**:
The saved project-folder state that undo restores.
_Avoid_: checkpoint, backup

**Overlay**:
A working copy of the project folder used before reviewed changes are merged back.
_Avoid_: staging copy, shadow copy

**Apply**:
The command that merges a reviewed overlay's work copy into the live project folder.
_Avoid_: merge, commit overlay

**Diff**:
The command that lists the files an overlay changed, marking protected and suspicious paths.
_Avoid_: changelog, status

**Credential proxy**:
An out-of-sandbox service that supplies real credentials to a run's outbound requests.
Full hostname allow/denylists and credential injection remain in issue #10; Install mode uses a fixed, minimal registry proxy that carries no credentials.
_Avoid_: secret broker, token injector

**Preset**:
A bundled policy for a specific coding agent, adding read paths and hosts.
_Avoid_: agent profile, agent configuration

**Stack template**:
A bundled policy for a project toolchain.
_Avoid_: language profile

**Budget guard**:
A configurable soft stop on files changed or processes spawned during a run.
_Avoid_: soft limit, threshold

**Allow once**:
A confirmed, one-Run Policy opt-out after an observable denial.
_Avoid_: permanent exception, silent retry

**Install mode**:
A Run-wide network mode that allows only fixed package-registry hosts through an enforcing sole-route proxy; arbitrary hosts are denied.
_Avoid_: install session
