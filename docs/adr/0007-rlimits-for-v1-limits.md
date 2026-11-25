# Use rlimits for v1 resource limits

P0 enforces memory, CPU, and process limits with POSIX rlimits (RLIMIT_AS, RLIMIT_CPU, RLIMIT_NPROC), alongside a wall-clock timeout and output and file-size caps. Hard cgroups v2 caps stay in P3 because they need host privileges that conflict with the lightweight, unprivileged design. The trade-off is softer limits than cgroups provide.
