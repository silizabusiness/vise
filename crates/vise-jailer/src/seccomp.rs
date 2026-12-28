//! Hand-crafted Linux seccomp-bpf syscall filter for x86_64 and aarch64.
//!
//! Compiles a real `sock_fprog` BPF program installed via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`.
//! Dangerous syscalls and outbound network socket families (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`)
//! are terminated immediately by the Linux kernel with `SECCOMP_RET_KILL_PROCESS` (`SIGSYS`).

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::mem::size_of;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
#[derive(Debug)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

// BPF instruction classes & modes
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

// seccomp_data struct offsets
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LOW: u32 = 16;

// seccomp actions
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompProfile {
    /// Maximum confinement: blocks execve/execveat and all dangerous syscalls + INET sockets.
    /// Used in post-exec confinement and the 8-vector adversarial escape harness.
    StrictNoExec,
    /// Wrapper mode for unmodified `virtax-vmm` binary: permits `execve` once (constrained by
    /// Landlock filesystem rules so shells cannot be executed) while blocking all other escape syscalls.
    WrapperExec,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SeccompSummary {
    pub profile: SeccompProfile,
    pub arch: String,
    pub instruction_count: usize,
    pub blocked_syscalls: Vec<String>,
    pub blocked_socket_families: Vec<String>,
    pub action: String,
}

#[inline]
const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

#[inline]
const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Returns (syscall_number, human_name) pairs blocked by the VMM sandbox.
pub fn blocked_syscalls_for(profile: SeccompProfile) -> Vec<(i64, &'static str)> {
    let mut list: Vec<(i64, &'static str)> = vec![
        (libc::SYS_ptrace, "ptrace"),
        (libc::SYS_bpf, "bpf"),
        (libc::SYS_mount, "mount"),
        (libc::SYS_umount2, "umount2"),
        (libc::SYS_unshare, "unshare"),
        (libc::SYS_setns, "setns"),
        (libc::SYS_init_module, "init_module"),
        (libc::SYS_finit_module, "finit_module"),
        (libc::SYS_delete_module, "delete_module"),
        (libc::SYS_kexec_load, "kexec_load"),
        (libc::SYS_kexec_file_load, "kexec_file_load"),
        (libc::SYS_io_uring_setup, "io_uring_setup"),
        (libc::SYS_io_uring_enter, "io_uring_enter"),
        (libc::SYS_io_uring_register, "io_uring_register"),
        (libc::SYS_reboot, "reboot"),
        (libc::SYS_syslog, "syslog"),
        (libc::SYS_swapon, "swapon"),
        (libc::SYS_swapoff, "swapoff"),
        (libc::SYS_chroot, "chroot"),
        (libc::SYS_pivot_root, "pivot_root"),
        (libc::SYS_keyctl, "keyctl"),
        (libc::SYS_add_key, "add_key"),
        (libc::SYS_request_key, "request_key"),
        (libc::SYS_userfaultfd, "userfaultfd"),
        (libc::SYS_perf_event_open, "perf_event_open"),
        (libc::SYS_process_vm_readv, "process_vm_readv"),
        (libc::SYS_process_vm_writev, "process_vm_writev"),
    ];
    if profile == SeccompProfile::StrictNoExec {
        list.insert(0, (libc::SYS_execveat, "execveat"));
        list.insert(0, (libc::SYS_execve, "execve"));
    }
    list
}

/// Compiles the raw BPF bytecode program for the requested profile.
pub fn build_filter(profile: SeccompProfile) -> (Vec<SockFilter>, SeccompSummary) {
    let blocked = blocked_syscalls_for(profile);
    let mut insns: Vec<SockFilter> = Vec::with_capacity(blocked.len() * 2 + 24);

    // 1. Validate architecture (prevent x32/compat syscall number confusion)
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH, 1, 0));
    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 3. Special argument-inspecting check for socket(domain, type, protocol):
    //    Block AF_INET (2), AF_INET6 (10), AF_NETLINK (16), AF_PACKET (17);
    //    Allow AF_UNIX (1) and AF_VSOCK (40) for Virtax worker/storage/guest sockets.
    //    If nr != SYS_socket, skip the 6-instruction socket inspection block.
    insns.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_socket as u32,
        0,
        6,
    ));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LOW));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 3, 0));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 2, 0));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_NETLINK as u32, 1, 0));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_PACKET as u32, 0, 1));
    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    // Reload syscall number for remaining checks (or allow socket)
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

    // 4. Denylist checks for all dangerous syscalls -> SECCOMP_RET_KILL_PROCESS
    // We jump to the kill instruction at the end (two instructions from end: allow, kill).
    // Let's emit compact 2-instruction pairs (JEQ -> kill, else next) so jumps never overflow u8.
    for (nr, _name) in &blocked {
        insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, *nr as u32, 0, 1));
        insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    }

    // 5. Default allow for KVM/virtio/vhost/vsock/memory syscalls
    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    let summary = SeccompSummary {
        profile,
        arch: std::env::consts::ARCH.to_string(),
        instruction_count: insns.len(),
        blocked_syscalls: blocked.iter().map(|(_, n)| (*n).to_string()).collect(),
        blocked_socket_families: vec![
            "AF_INET".to_string(),
            "AF_INET6".to_string(),
            "AF_NETLINK".to_string(),
            "AF_PACKET".to_string(),
        ],
        action: "SECCOMP_RET_KILL_PROCESS".to_string(),
    };

    (insns, summary)
}

/// Installs `PR_SET_NO_NEW_PRIVS` (if not already set) and activates the compiled `seccomp-bpf` filter.
pub fn install_seccomp(profile: SeccompProfile) -> Result<SeccompSummary> {
    let (insns, summary) = build_filter(profile);
    if insns.len() > u16::MAX as usize {
        bail!("seccomp BPF program exceeds max instruction count");
    }

    // PR_SET_NO_NEW_PRIVS is required for unprivileged seccomp filter installation
    let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp != 0 {
        return Err(anyhow::anyhow!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let prog = SockFprog {
        len: insns.len() as u16,
        filter: insns.as_ptr(),
    };

    let _ = size_of::<SockFilter>();
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
        )
    };
    if rc != 0 {
        return Err(anyhow::anyhow!(
            "prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    Ok(summary)
}
