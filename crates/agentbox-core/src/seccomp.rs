//! A seccomp denylist for the sandboxed command.
//!
//! The filter is installed by the Landlock helper after the mount and Landlock
//! layers are in place, immediately before `exec`. It allows every syscall by
//! default and returns `EPERM` for a small set that only a host-level attacker
//! or a root-level tool needs: kernel module loading, reboot, swap, kernel
//! tracing, BPF, the keyring, ptrace, and cross-process memory access.
//!
//! A denylist is deliberate. Sandboxed agents run arbitrary toolchains, so an
//! allowlist would break ordinary compilers, runtimes and package managers.
//! The dangerous syscalls here are all either unnecessary for those tools or
//! already blocked by the missing capabilities; the filter makes the block
//! explicit and keeps it true if a capability is ever added back.
//!
//! The filter must be installed after the setup work that needs the namespace
//! and mount syscalls. `bubblewrap` and the Landlock helper both run before the
//! command, so the helper is the single seam that works for both backends.

use std::io;

/// `SECCOMP_RET_*` action: kill the whole process group.
const RET_KILL_PROCESS: u32 = 0x8000_0000;
/// `SECCOMP_RET_*` action: return an errno instead of running the syscall.
const RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_*` action: run the syscall.
const RET_ALLOW: u32 = 0x7fff_0000;
/// The errno value reported for a denied syscall: `EPERM`.
const DENY_ERRNO: u32 = libc::EPERM as u32;

/// `AUDIT_ARCH_X86_64`, the native ABI tag in `seccomp_data.arch`.
#[cfg(target_arch = "x86_64")]
const NATIVE_ARCH: u32 = 0xc000_003e;
/// `AUDIT_ARCH_AARCH64`, the native ABI tag in `seccomp_data.arch`.
#[cfg(target_arch = "aarch64")]
const NATIVE_ARCH: u32 = 0xc000_00b7;

/// The x32 ABI shares the x86-64 audit arch but sets this bit in the syscall
/// number. The denylist below uses native numbers, so reject x32 outright.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Syscalls a sandboxed command may not call.
///
/// Keep this list to operations that are dangerous *and* not needed by normal
/// build tools. `mount`, `ptrace` and `keyctl` are here because the sandbox has
/// no legitimate use for them; `userfaultfd` and `io_uring_setup` are absent
/// because real runtimes use them and the containment layers already cover
/// their risks.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const DENIED: &[libc::c_long] = &[
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_adjtimex,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
];

/// Install the denylist filter on the calling process.
///
/// Irreversible: every process the calling process later execs inherits the
/// filter. Call this only after the mount and Landlock setup is complete and
/// immediately before `exec`.
pub fn install() -> io::Result<()> {
    let program = program()?;
    let fprog = libc::sock_fprog {
        len: u16::try_from(program.len())
            .map_err(|_| io::Error::other("seccomp program is too long"))?,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };

    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes an integer and no pointers. Seccomp
    // filters require it so a setuid binary cannot escape the filter.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fprog` points at `program`, which outlives this call. The kernel
    // copies the program during `PR_SET_SECCOMP`, so the pointer is not kept.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const libc::sock_fprog,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Build the classic BPF program installed by [`install`].
fn program() -> io::Result<Vec<libc::sock_filter>> {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no seccomp denylist for this architecture",
        ));
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut filter = Vec::with_capacity(DENIED.len() * 2 + 8);
        // A: seccomp_data.arch
        filter.push(stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 4));
        // Reject a foreign ABI rather than interpreting its syscall numbers.
        filter.push(jump(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            NATIVE_ARCH,
            1,
            0,
        ));
        filter.push(ret(RET_KILL_PROCESS));

        // A: seccomp_data.nr
        filter.push(stmt(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0));

        #[cfg(target_arch = "x86_64")]
        {
            // Set for every x32 syscall; the denylist uses native numbers only.
            filter.push(jump(
                libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
                X32_SYSCALL_BIT,
                0,
                1,
            ));
            filter.push(ret(RET_ERRNO | DENY_ERRNO));
        }

        for nr in DENIED {
            filter.push(jump(
                libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
                *nr as u32,
                0,
                1,
            ));
            filter.push(ret(RET_ERRNO | DENY_ERRNO));
        }
        filter.push(ret(RET_ALLOW));
        Ok(filter)
    }
}

/// A statement-class BPF instruction.
fn stmt(code: u32, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

/// A jump-class BPF instruction.
fn jump(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

/// A return-class BPF instruction.
fn ret(k: u32) -> libc::sock_filter {
    stmt(libc::BPF_RET | libc::BPF_K, k)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Interpret the small subset of classic BPF emitted by [`program`].
    ///
    /// The kernel does the real filtering; this only checks the program's
    /// structure and verdicts without installing an irreversible filter in the
    /// test process.
    fn verdict(program: &[libc::sock_filter], nr: u32, arch: u32) -> u32 {
        let mut accumulator: u32 = 0;
        let mut pc = 0usize;
        loop {
            let instruction = program[pc];
            match instruction.code {
                code if code == (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16 => {
                    accumulator = match instruction.k {
                        0 => nr,
                        4 => arch,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                code if code == (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16 => {
                    let equal = accumulator == instruction.k;
                    pc += 1 + usize::from(if equal {
                        instruction.jt
                    } else {
                        instruction.jf
                    });
                }
                code if code == (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16 => {
                    let set = accumulator & instruction.k != 0;
                    pc += 1 + usize::from(if set { instruction.jt } else { instruction.jf });
                }
                code if code == (libc::BPF_RET | libc::BPF_K) as u16 => return instruction.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
    }

    fn filter() -> Vec<libc::sock_filter> {
        program().expect("this architecture has a seccomp denylist")
    }

    #[test]
    fn ptrace_is_denied_with_eperm() {
        let action = verdict(&filter(), libc::SYS_ptrace as u32, NATIVE_ARCH);
        assert_eq!(action, RET_ERRNO | DENY_ERRNO);
    }

    #[test]
    fn an_ordinary_syscall_is_allowed() {
        let action = verdict(&filter(), libc::SYS_getpid as u32, NATIVE_ARCH);
        assert_eq!(action, RET_ALLOW);
    }

    #[test]
    fn a_foreign_abi_is_killed() {
        let action = verdict(&filter(), libc::SYS_getpid as u32, 0xdead_beef);
        assert_eq!(action, RET_KILL_PROCESS);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_x32_abi_is_denied() {
        let nr = libc::SYS_getpid as u32 | X32_SYSCALL_BIT;
        let action = verdict(&filter(), nr, NATIVE_ARCH);
        assert_eq!(action, RET_ERRNO | DENY_ERRNO);
    }

    #[test]
    fn the_program_ends_with_allow_and_fits_the_kernel_limit() {
        let program = filter();
        assert!(program.len() <= 4096);
        assert_eq!(program.last().unwrap().k, RET_ALLOW);
    }
}
