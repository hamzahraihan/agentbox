# A Run-wide CPU budget uses the cgroup `cpu.stat`, not `cpu.max`

`--cpu-limit` used to be only a per-process `RLIMIT_CPU`, so a Run with several
processes could use a multiple of the limit. This ADR records why the same value
is now also checked against the Run's cgroup v2 CPU accounting when the host
delegates a cpu subtree. See the [threat model](../../AGENTS.md#3-threat-model)
and `crates/agentbox-cli/tests/hard_cpu_cap.rs`.

## Context

`RLIMIT_CPU` counts the CPU time of one process. A sandboxed agent that starts
workers, or a build with parallel jobs, keeps every child under the cap while
the Run as a whole uses several times the limit. The runner already polls the
process tree every 200 ms for the memory and process budgets, but CPU time
cannot be summed reliably from `/proc` between polls, and a short-lived child
may be gone before it is read.

cgroup v2 exposes cumulative CPU time for a cgroup and every descendant in
`cpu.stat` (`usage_usec`). The per-Run cgroup already exists for `pids.max` and
`memory.max` when the host delegates those controllers.

`cpu.max` is not a total-CPU budget: it is a quota per period, a bandwidth
throttle that slows a Run down instead of stopping it. Throttling would also
change the timing of every Run under the default limit, so it stays untouched.

## Decision

When `cpu_limit` is set, `cgroup::create` also asks for a parent that delegates
the `cpu` controller, and the runner's budget poll reads `usage_usec` from the
Run's `cpu.stat`. A value above `cpu_limit` seconds triggers the existing
`CPU limit` limit hit: the runner kills the sandbox tree and exits 123. The
poll interval bounds the overshoot; a Run can exceed the budget by at most the
CPU it burns in one interval.

Parent selection prefers a cgroup that satisfies every requested controller. If
none does, it falls back to a parent without `cpu` so the process and memory
caps are not lost, and finally to a cpu-only parent when that is all the host
delegates. `RLIMIT_CPU` stays applied per process as the hard backstop, so a
single runaway process is still killed by the kernel even if the poll is late.

Without a delegated cpu subtree the budget is unenforced and the CLI prints
`agentbox: not enforced: Run-wide CPU budget: no delegated cgroup v2 cpu
controller; RLIMIT_CPU still caps each process`. If the controller disappears
between the probe and the Run, a missing `cpu.stat` simply disables the
Run-wide check and logs at debug level.

## Consequences

- A Run's aggregate CPU time is bounded, not just each process. Two loops that
  each stay under `RLIMIT_CPU` are stopped when their sum crosses the limit;
  `hard_cpu_cap.rs` proves the Run ends before either loop could reach its
  per-process cap.
- The budget is per Run, not per user, so unrelated sessions are unaffected.
- The limit is observed, not enforced by the kernel: the overshoot is one poll
  interval times the number of CPUs, which is bounded and visible, unlike a
  fork bomb outrunning the process count.
- Nothing is throttled. A Run under the budget keeps full parallelism, because
  `cpu.max` is deliberately never written.
- Hosts without a delegated cpu subtree (a plain WSL shell outside the user
  manager, most CI runners) keep `RLIMIT_CPU` and print the notice. The
  integration test skips there with a printed reason; the unit tests use a
  temporary fake cgroup tree.
- `agentbox doctor` is unchanged: the Run notice reports the gap, like the
  process and memory caps.
