# A hard memory cap uses the per-Run cgroup `memory.max`

`--memory-limit` used to be only a per-process `RLIMIT_AS`, so a Run with several
processes could use a multiple of the limit. This ADR records why the same value
now also becomes `memory.max` on the Run's cgroup v2 when the host delegates a
memory subtree. See the [threat model](../../AGENTS.md#3-threat-model) and
`crates/agentbox-cli/tests/hard_memory_cap.rs`.

## Context

`RLIMIT_AS` caps virtual memory for one process. A sandboxed agent that forks
workers, or starts a compiler with parallel jobs, keeps each child under the cap
while the Run as a whole exceeds it. The runner's observed budget polls the
summed `VmSize` of the process tree every 200 ms and stops the Run above 90% of
the limit, so the overshoot is bounded but visible, and a fast allocator can
cross the limit between polls.

The process cap already used a per-Run cgroup `pids.max` when the host delegates
a `pids` subtree (`crates/agentbox-core/src/cgroup.rs`). cgroup v2 has a
`memory` controller with the same delegation rules, so the same mechanism can
bound the aggregate.

`cpu.max` is not a total-CPU budget; it is a quota per period (a bandwidth
throttle). `--cpu-limit` is a count of CPU seconds, so it stays on `RLIMIT_CPU`.

## Decision

When `memory_limit` is set, the runner asks `cgroup::create` for a cgroup with
`pids.max` (if a process limit is also set) and `memory.max` equal to the memory
limit. A parent is usable only when the requested controllers appear in both
`cgroup.controllers` and `cgroup.subtree_control`, its `cgroup.procs` is empty,
and a probe child accepts the writes. The cgroup is created even when only the
memory limit is set.

The memory cgroup also gets:

- `memory.oom.group=1`, so the kernel kills every process in the Run together
  instead of leaving siblings alive after one is OOM-killed;
- `memory.swap.max=0` where the file exists, so the Run cannot evade the cap by
  swapping.

`memory.max` failing is not fatal: the cgroup still carries the process cap,
`memory_limited()` stays false, and the runner logs that only `RLIMIT_AS` and
the observed budget remain. The CLI reports the same gap as
`agentbox: not enforced: hard memory limit: ...` when no memory subtree is
delegated.

An OOM kill arrives as `SIGKILL`, not `SIGXCPU`, so the exit status alone cannot
name the cause. After the child is reaped and before the cgroup is removed, the
runner reads the `oom_kill` counter from `memory.events`; a non-zero count is
reported as `agentbox: limit hit: memory limit` with exit 123. The check runs
before the observed-budget state so the kernel attribution wins when both saw
the growth.

## Consequences

- A Run's aggregate memory is bounded by the kernel. Two processes that each fit
  under `RLIMIT_AS` are still stopped when their sum exceeds `memory.max`;
  `hard_memory_cap.rs` exercises both the kernel value and the aggregate OOM.
- The cap is per Run, not per user, so unrelated sessions are unaffected.
- OOM group kills can lose output buffered by a sibling, which is the intended
  trade-off: the whole tree dies with the over-limit process.
- Hosts without a delegated memory subtree (a plain WSL shell outside the user
  manager, most CI runners) keep `RLIMIT_AS` plus the observed budget and print
  the notice. The integration test skips there with a printed reason; the unit
  tests use a temporary fake cgroup tree.
- `agentbox doctor` is unchanged: delegation is already reported through the
  process-cap notice, and the memory notice uses the same probe.
- The CPU limit remains `RLIMIT_CPU`; a future hard CPU budget would need a
  different controller or a periodic quota, not `cpu.max` alone.
