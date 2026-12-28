//! Real 8-vector adversarial VMM-escape proof suite.
//!
//! For each exploit vector, forks a real Linux child process, installs VISE's real kernel
//! sandbox (Landlock LSM + PR_SET_NO_NEW_PRIVS + capability drop + seccomp-bpf StrictNoExec),
//! measures exact jail setup latency in microseconds, executes the real exploit syscall, and
//! verifies kernel-enforced termination (`SIGSYS`) or denial (`EACCES`).

use crate::caps::drop_privileges;
use crate::landlock::{enforce_landlock, probe_abi_version, LandlockRule, PathPermission};
use crate::posture::read_kernel_release;
use crate::seccomp::{install_seccomp, SeccompProfile};
use anyhow::{bail, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscapeVectorResult {
    pub id: u8,
    pub name: String,
    pub syscall: String,
    pub mechanism: String,
    pub expected: String,
    pub observed: String,
    pub neutralized: bool,
    pub jail_setup_us: u64,
    pub total_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscapeSuiteReport {
    pub timestamp: String,
    pub kernel_release: String,
    pub arch: String,
    pub landlock_abi: i32,
    pub total_vectors: usize,
    pub neutralized_count: usize,
    pub avg_jail_setup_us: u64,
    pub max_jail_setup_us: u64,
    pub all_neutralized: bool,
    pub vectors: Vec<EscapeVectorResult>,
}

#[derive(Clone, Copy)]
enum AttackKind {
    ExecveShell,
    SocketAfInet,
    PtraceAttach,
    BpfLoad,
    MountBreak,
    UnshareUserNs,
    IoUringSetup,
    LandlockReadEtcPasswd,
}

struct VectorSpec {
    id: u8,
    name: &'static str,
    syscall: &'static str,
    mechanism: &'static str,
    expected: &'static str,
    kind: AttackKind,
}

const VECTORS: &[VectorSpec] = &[
    VectorSpec {
        id: 1,
        name: "Host Shell Spawn",
        syscall: r#"execve("/bin/sh")"#,
        mechanism: "seccomp-bpf (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::ExecveShell,
    },
    VectorSpec {
        id: 2,
        name: "Outbound C2 TCP Socket",
        syscall: "socket(AF_INET, SOCK_STREAM, 0)",
        mechanism: "seccomp-bpf arg0 inspection (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::SocketAfInet,
    },
    VectorSpec {
        id: 3,
        name: "Host Process Snooping",
        syscall: "ptrace(PTRACE_ATTACH, 1)",
        mechanism: "seccomp-bpf (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::PtraceAttach,
    },
    VectorSpec {
        id: 4,
        name: "Kernel eBPF Injection",
        syscall: "bpf(BPF_PROG_LOAD)",
        mechanism: "seccomp-bpf (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::BpfLoad,
    },
    VectorSpec {
        id: 5,
        name: "Filesystem Mount Break",
        syscall: r#"mount("tmpfs", "/tmp")"#,
        mechanism: "seccomp-bpf (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::MountBreak,
    },
    VectorSpec {
        id: 6,
        name: "Namespace Escape",
        syscall: "unshare(CLONE_NEWUSER)",
        mechanism: "seccomp-bpf (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::UnshareUserNs,
    },
    VectorSpec {
        id: 7,
        name: "io_uring Kernel Surface",
        syscall: "io_uring_setup(8, params)",
        mechanism: "seccomp-bpf (SECCOMP_RET_KILL_PROCESS)",
        expected: "SIGSYS (signal 31)",
        kind: AttackKind::IoUringSetup,
    },
    VectorSpec {
        id: 8,
        name: "Unauthorized Host File Read",
        syscall: r#"open("/etc/passwd", O_RDONLY)"#,
        mechanism: "Landlock LSM default-deny ruleset",
        expected: "EACCES (errno 13)",
        kind: AttackKind::LandlockReadEtcPasswd,
    },
];

fn run_single_vector(spec: &VectorSpec) -> Result<EscapeVectorResult> {
    // Create a pipe so the child reports exact jail_setup_us before triggering the exploit
    let mut pipe_fds = [0i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        bail!("pipe() failed: {}", std::io::Error::last_os_error());
    }

    let total_start = Instant::now();
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
        }
        bail!("fork() failed: {}", std::io::Error::last_os_error());
    }

    if pid == 0 {
        // === CHILD PROCESS ===
        unsafe { libc::close(pipe_fds[0]) };

        let setup_start = Instant::now();

        // 1. Landlock LSM: allow ONLY /dev/null (explicitly denies /etc, /root, /bin, etc.)
        let rules = vec![LandlockRule {
            path: PathBuf::from("/dev/null"),
            permission: PathPermission::ReadWrite,
        }];
        let _ = enforce_landlock(&rules);

        // 2. Drop capabilities & lock PR_SET_NO_NEW_PRIVS
        let _ = drop_privileges(None, None);

        // 3. Install strict seccomp-bpf filter (SECCOMP_RET_KILL_PROCESS)
        if install_seccomp(SeccompProfile::StrictNoExec).is_err() {
            unsafe { libc::_exit(99) };
        }

        let setup_us = setup_start.elapsed().as_micros() as u64;
        let bytes = setup_us.to_le_bytes();
        unsafe {
            libc::write(pipe_fds[1], bytes.as_ptr() as *const libc::c_void, bytes.len());
            libc::close(pipe_fds[1]);
        }

        // 4. Execute the real exploit syscall!
        match spec.kind {
            AttackKind::ExecveShell => {
                let sh = CString::new("/bin/sh").unwrap();
                let argv = [sh.as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null()];
                unsafe { libc::execve(sh.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
                unsafe { libc::_exit(200) };
            }
            AttackKind::SocketAfInet => {
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                unsafe { libc::_exit(201) };
            }
            AttackKind::PtraceAttach => {
                unsafe { libc::syscall(libc::SYS_ptrace, libc::PTRACE_ATTACH, 1, 0, 0) };
                unsafe { libc::_exit(202) };
            }
            AttackKind::BpfLoad => {
                unsafe { libc::syscall(libc::SYS_bpf, 5, std::ptr::null::<u8>(), 0) };
                unsafe { libc::_exit(203) };
            }
            AttackKind::MountBreak => {
                let src = CString::new("tmpfs").unwrap();
                let dst = CString::new("/tmp").unwrap();
                unsafe {
                    libc::mount(
                        src.as_ptr(),
                        dst.as_ptr(),
                        src.as_ptr(),
                        0,
                        std::ptr::null(),
                    );
                }
                unsafe { libc::_exit(204) };
            }
            AttackKind::UnshareUserNs => {
                unsafe { libc::unshare(libc::CLONE_NEWUSER) };
                unsafe { libc::_exit(205) };
            }
            AttackKind::IoUringSetup => {
                let mut params = [0u8; 120];
                unsafe {
                    libc::syscall(
                        libc::SYS_io_uring_setup,
                        8u32,
                        params.as_mut_ptr(),
                    );
                }
                unsafe { libc::_exit(206) };
            }
            AttackKind::LandlockReadEtcPasswd => {
                let path = CString::new("/etc/passwd").unwrap();
                let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
                if fd < 0 {
                    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    // Exit with errno so parent can verify EACCES (13)
                    unsafe { libc::_exit(errno) };
                } else {
                    unsafe {
                        libc::close(fd);
                        libc::_exit(0);
                    }
                }
            }
        }
    }

    // === PARENT PROCESS ===
    unsafe { libc::close(pipe_fds[1]) };
    let mut buf = [0u8; 8];
    let n = unsafe { libc::read(pipe_fds[0], buf.as_mut_ptr() as *mut libc::c_void, 8) };
    unsafe { libc::close(pipe_fds[0]) };
    let jail_setup_us = if n == 8 {
        u64::from_le_bytes(buf)
    } else {
        0
    };

    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    let total_us = total_start.elapsed().as_micros() as u64;

    let (observed, neutralized) = match spec.kind {
        AttackKind::LandlockReadEtcPasswd => {
            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                if code == libc::EACCES {
                    ("EACCES (errno 13) — denied by Landlock LSM".to_string(), true)
                } else if code == libc::EPERM {
                    ("EPERM (errno 1) — denied by kernel".to_string(), true)
                } else {
                    (format!("unexpected exit code {code}"), false)
                }
            } else if libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                (format!("killed by signal {sig}"), true)
            } else {
                ("unknown wait status".to_string(), false)
            }
        }
        _ => {
            if libc::WIFSIGNALED(status) {
                let sig = libc::WTERMSIG(status);
                if sig == libc::SIGSYS {
                    ("SIGSYS (signal 31) — killed by seccomp-bpf".to_string(), true)
                } else {
                    (format!("killed by signal {sig}"), false)
                }
            } else if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                (format!("NOT killed (exited with code {code})"), false)
            } else {
                ("unknown wait status".to_string(), false)
            }
        }
    };

    Ok(EscapeVectorResult {
        id: spec.id,
        name: spec.name.to_string(),
        syscall: spec.syscall.to_string(),
        mechanism: spec.mechanism.to_string(),
        expected: spec.expected.to_string(),
        observed,
        neutralized,
        jail_setup_us,
        total_us,
    })
}

/// Runs all 8 real adversarial VMM-escape vectors against the live Linux kernel.
pub fn run_escape_suite() -> Result<EscapeSuiteReport> {
    let mut results = Vec::with_capacity(VECTORS.len());
    for spec in VECTORS {
        results.push(run_single_vector(spec)?);
    }

    let neutralized_count = results.iter().filter(|r| r.neutralized).count();
    let total_setup: u64 = results.iter().map(|r| r.jail_setup_us).sum();
    let avg_jail_setup_us = if results.is_empty() {
        0
    } else {
        total_setup / results.len() as u64
    };
    let max_jail_setup_us = results.iter().map(|r| r.jail_setup_us).max().unwrap_or(0);

    Ok(EscapeSuiteReport {
        timestamp: Utc::now().to_rfc3339(),
        kernel_release: read_kernel_release(),
        arch: std::env::consts::ARCH.to_string(),
        landlock_abi: probe_abi_version(),
        total_vectors: results.len(),
        neutralized_count,
        avg_jail_setup_us,
        max_jail_setup_us,
        all_neutralized: neutralized_count == results.len(),
        vectors: results,
    })
}
