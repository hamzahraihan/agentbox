# A microVM paranoid mode is deferred; KVM boot on this host measures ~42x a strict run

Issue #32 asked whether an optional microVM backend ("paranoid mode" in
`ROADMAP.md` P3) is worth scoping, testing first whether the environment
supports KVM at all. A throwaway spike on the primary dev host (WSL2, kernel
`6.18.58.1-microsoft-standard-WSL2`) booted a minimal guest and measured it —
under emulation (2026-12-09) and, after the maintainer granted the dev user
`/dev/kvm` access, under KVM (2026-12-10). This ADR records the evidence and
recommends **deferring** adoption: the deciding number (KVM boot time) is now
measured and unfavourable on this host, and no current requirement in the
threat model ([§3](../../AGENTS.md#3-threat-model)) demands a guest-kernel
boundary. The raw spike record (serial logs, timings, staged artifacts) is
kept outside the repository at `/var/tmp/agentbox-spike/`, like the benchmark
record.

## Context

`AGENTS.md` §2 lists "no per-session kernel" and "not a replacement for
microVMs" as v1 non-goals. A microVM mode contradicts that wording, so
adopting it means amending the non-goals and §3 deliberately, not just adding
a backend behind the trait (§7.3). The spike was therefore scoped to answer:
does KVM exist here, what does a minimal guest cost, can the guest share the
project folder read-write, and what would image provenance and policy parity
take?

## Spike evidence (2026-12-09)

Staging needed no host install: QEMU 8.2.2 was extracted from `.deb` packages
into `/var/tmp` (`LD_LIBRARY_PATH` + `QEMU_MODULE_DIR` + `-L` firmware paths),
the guest was Alpine's `linux-virt` 6.6.142 kernel with a 3.20.9 minirootfs
initramfs, `-m 512 -smp 1 -machine q35`, serial console, no network device.
The guest init wrote a proof file and powered off; QEMU exited 0.

- **KVM is exposed via WSL2 nested virtualization.** `vmx`/`ept` flags,
  `kvm_intel` loaded, nested virt `Y`. Access initially failed with
  `Could not access KVM kernel module: Permission denied` because uid 1000
  was not in the `kvm` group (`/dev/kvm` is `root:kvm` mode `0660`); the
  maintainer applied `sudo usermod -aG kvm $USER` + a WSL restart on
  2026-12-10, after which QEMU `-accel kvm` boots the guest (exit 0 on all
  runs). No VMM install was needed: the staged QEMU 8.2.2 from the TCG phase
  drives KVM directly.
- **TCG boot-to-completion median is 5,194 ms** (warm-up + seven measured
  runs: 4948, 5071, 5125, 5194, 5257, 6858, 8274 ms; guest kernel clock at
  power-down ≈ 4.1–4.5 s). The committed strict-run baseline on this host
  class is a **116.4 ms** median (`README.md` Benchmarks), so the emulated
  floor is ~45× a strict run — before networking, project copying, or a
  real agent.
- **KVM boot-to-completion median is 4,913 ms — only ~5% faster than TCG.**
  Same method and guest (warm-up + seven measured runs: sorted ms 3740,
  3887, 4880, 4913, 5048, 5609, 6135; the 9,945 ms warm-up is excluded by
  the same convention as the bench harness). Guest kernel clock at
  power-down is 2.8–4.5 s across measured runs, so the guest's own boot
  path (supplied kernel config probing devices, e.g. SATA link polling,
  before `/init` runs at ≈3.6 s) dominates both accelerators: CPU
  emulation is not the bottleneck here. Three exploratory runs with
  `-machine microvm` instead of `q35` (3,866–6,345 ms, guest power-down
  2.9–4.1 s) confirm the full QEMU device model is not the cause either.
  Two caveats bound the conclusion: this host is *nested* virtualization
  (WSL2's kernel under Hyper-V, hosting KVM as L2), where VM-exit costs
  are atypical of bare metal; and a minimal VMM (Firecracker-class) was
  not installed or measured. Against the 116.4 ms strict-run baseline,
  KVM here is still ~42× — before networking, project copying, or a real
  agent.
- **Guest memory is coarse.** With `-m 512`, the guest kernel reports
  `MemTotal: 481388 kB`. QEMU allocates the full configured RAM, unlike
  Landlock runs which share the host kernel's memory. A smaller guest was
  not attempted; the floor for a useful agent guest (toolchains inside) is
  likely well above 512 MiB.
- **Project sharing via virtio-9p works.** The Alpine virt kernel builds
  `9P_FS`/`NET_9P` as modules; staging the matching modules from the same
  `linux-virt` apk into the initramfs, `modprobe 9pnet_virtio` + `modprobe 9p`
  mounted a host directory read-write: the guest read a host-written file and
  its written file appeared on the host. This maps naturally onto the
  existing snapshot/overlay model (host copies in, guest works, host diffs
  out), but protected paths and hidden `.env*` would need guest-side mount
  enforcement, which the spike did not attempt.
- **Policy parity is not automatic.** Inside a guest, the seccomp denylist
  and cgroup caps defend the guest kernel, not the host. The host-side
  credential proxy stays host-side, but a guest with user-mode networking
  could reach the host's network directly and bypass a proxy-only policy
  unless guest networking is deliberately constrained. The spike ran with
  `-nic none`.

## Recommendation

Defer. Three reasons, in order:

1. **The deciding number exists and is unfavourable on this host.** KVM
   boot-to-completion measures 4,913 ms median versus the 116.4 ms
   strict-run median (~42×), barely ahead of emulation, because the guest
   kernel's boot path dominates under nested virtualization. A paranoid
   mode would need either bare-metal KVM timings or a minimal-VMM
   measurement showing a materially different result before its latency
   could compete.
2. **No stated requirement needs a guest kernel.** §3 defends against
   accidental writes, prompt injection, secret leakage, dangerous syscalls
   and runaway processes, and explicitly does not defend against kernel
   vulnerabilities. A microVM buys protection against a compromised guest
   kernel reaching the host — a stronger promise that needs its own threat
   statement, not a stretch-goal bullet.
3. **Image provenance is a new ongoing obligation.** The spike kernel and
   rootfs were ad-hoc downloads. A shipped mode needs pinned, verifiable
   images, a rebuild/rotation story, and offline behaviour, all fail-closed
   (§7.5) — a supply-chain commitment the project does not currently carry.

## Consequences and revisit triggers

Nothing changes: `ROADMAP.md` keeps paranoid mode as a P3 stretch item, the
§2 non-goals stand, and `doctor` does not learn KVM checks. Revisit when any
of these holds: bare-metal (non-nested) KVM timing, or a Firecracker-class
minimal-VMM measurement, shows boot latency materially closer to the strict
run than this host's nested result; a known host (Gauntlet, Antakarsa)
requires a kernel boundary rather than Landlock + seccomp; or the Landlock
ABI ceiling on supported kernels makes process-level isolation insufficient.
Any future
adoption must also amend §2 and §3, keep the credential proxy host-side, and
skip-with-reason its tests on CI runners without `/dev/kvm`, as the hard
cgroup cap tests already do.
