# A default-allow seccomp denylist is installed before `exec`

The filesystem view, the namespaces and the rlimits do not stop every syscall
that reaches the host: `ptrace`, `bpf` and kernel-module loading act on kernel
state rather than on paths, and a sandboxed command can call them as long as it
has no capability check in the way. This ADR records why a classic-BPF denylist
now runs in the Landlock helper, why it denies rather than allows, and how it is
turned off. See the [threat model](../../AGENTS.md#3-threat-model) and
`crates/agentbox-cli/tests/seccomp.rs`.

## Context

The bubblewrap layer gives the command its own PID, IPC, UTS and network
namespaces and a mount map with a read-only root. Landlock then restricts
filesystem rights. Neither filters syscalls. Several dangerous operations are
not path-based at all:

- `ptrace` and `process_vm_readv`/`process_vm_writev` reach into another
  process's memory inside the sandbox's PID namespace and can be used to lift a
  secret from a sibling process;
- `init_module`, `finit_module`, `delete_module`, `kexec_load` and
  `kexec_file_load` change the running kernel;
- `bpf` and `perf_event_open` expose kernel internals and have a history of
  privilege-escalation bugs;
- `mount`, `umount2`, `pivot_root` and `chroot` rearrange the view that the
  other layers built;
- `reboot`, `swapon`/`swapoff`, `acct`, `sethostname`/`setdomainname`,
  `settimeofday`/`clock_settime`/`clock_adjtime`/`adjtimex` and the keyring calls
  (`keyctl`, `add_key`, `request_key`) tamper with host-level state;
- `open_by_handle_at` and `name_to_handle_at` bypass path-based checks;
- `iopl` and `ioperm` (x86_64) grant direct port access.

Most of these fail today because the command drops all capabilities or is not
root. That is a property of the current setup, not a guarantee: a future
capability, a setuid helper on the read-only root or a kernel bug changes the
answer without any test noticing.

`bwrap` can take a `--seccomp` file descriptor, but that only covers the
bubblewrap backend, and the filter would have to be installed before the mounts
are made, when `mount` is still needed by the setup itself.

## Decision

A denylist, not an allowlist. Sandboxed agents run arbitrary toolchains:
compilers, language runtimes, package managers and test harnesses legitimately
use a large and changing set of syscalls. An allowlist would need to be complete
for all of them and would break on the next runtime release. The denied calls
above are exactly those with no legitimate use inside the sandbox, so a
default-allow filter keeps tools working while removing the sharp edges.

The filter is a classic BPF program built in Rust (`crates/agentbox-core/src/
seccomp.rs`) and installed with `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`
after `prctl(PR_SET_NO_NEW_PRIVS, 1)`, so it needs no libseccomp headers or
build dependency. It is:

1. load `seccomp_data.arch`; if it is not the native audit arch, return
   `SECCOMP_RET_KILL_PROCESS`. A program from a foreign ABI has different
   syscall numbers, so no comparison below would mean what it says;
2. load `seccomp_data.nr`; on x86_64, if the x32 bit (`0x4000_0000`) is set,
   return `SECCOMP_RET_ERRNO | EPERM` — the list uses native numbers;
3. one `JEQ` per denied number, returning `SECCOMP_RET_ERRNO | EPERM` on a
   match;
4. a final `SECCOMP_RET_ALLOW`.

`EPERM`, not a kill, so a tool that probes an optional syscall and falls back
keeps working, and the failure looks like an ordinary permission error. The
foreign-arch kill is the exception: continuing after an ABI the filter does not
understand would quietly run unfiltered.

The install seam is the `agentbox-landlock` helper, immediately after the
Landlock ruleset reports `RulesetStatus::FullyEnforced` and the helper has
dropped its capabilities, and immediately before `exec`. That is the one place both backends pass through with the namespace and
mount setup already done, so `mount` and the namespace calls are not needed any
more while the filter is on. `landlock_argv` passes a hidden `--seccomp` flag
when the Policy allows it. `bwrap --seccomp` is deliberately unused: it would
duplicate the program for one backend and run it too early.

The filter is on by default. `--no-seccomp`, or `seccomp = false` in the Policy
file, turns it off and is reported as `policy opt-out: seccomp denylist is
disabled`, like every other weakening. A plan with no Landlock layer has no seam
after its setup, so it prints
`agentbox: not enforced: seccomp denylist: no Landlock helper layer to install it before exec`
and continues, which is the existing best-effort reporting, not a silent skip.

`userfaultfd` and `io_uring_setup` are not denied. Real runtimes use them, the
containment layers already cover their risk inside the sandbox, and denying them
would break working toolchains for no demonstrated gain.

## Consequences

- A denied syscall returns `EPERM` and can be asserted directly:
  `tests/seccomp.rs` calls `ptrace(PTRACE_TRACEME)` from Python, expects `-1`
  with errno 1 under the default Policy and `0` with `--no-seccomp`, so the test
  proves the filter and the opt-out rather than the namespace.
- The unit tests in `seccomp.rs` interpret the program with a small BPF
  evaluator instead of the kernel: a denied number, an allowed number, a foreign
  arch, the x32 bit, and a length check against the kernel's 4096-instruction
  limit.
- The filter is per process tree and inherited across `exec`, which is what the
  helper's `exec` needs. A command that `exec`s another program keeps the
  filter.
- Some workloads will need `--no-seccomp`: a debugger inside the sandbox, a
  profiler using `perf_event_open`, or a test suite that deliberately exercises
  one of the denied calls. The opt-out is explicit and logged.
- Nothing changes for CPU or memory accounting: this is a syscall filter, and
  the CPU limit stays on `RLIMIT_CPU`.
- The cost is a few dozen BPF instructions per syscall, run in the kernel's hot
  path. The list is kept short for that reason, not only for clarity.
