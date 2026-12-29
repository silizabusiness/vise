//! VISE Jailer: Zero-Patch Kernel Sandbox for Stock `virtax-vmm`.

pub mod caps;
pub mod cgroup;
pub mod escape_suite;
pub mod landlock;
pub mod namespaces;
pub mod posture;
pub mod seccomp;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seccomp_bpf_compiles_cleanly() {
        let (insns, summary) = seccomp::build_filter(seccomp::SeccompProfile::StrictNoExec);
        assert!(insns.len() > 40, "expected full BPF program, got {}", insns.len());
        assert!(summary.blocked_syscalls.contains(&"execve".to_string()));
        assert!(summary.blocked_syscalls.contains(&"io_uring_setup".to_string()));
        assert!(summary.blocked_socket_families.contains(&"AF_INET".to_string()));
    }

    #[test]
    fn test_landlock_abi_probe() {
        let abi = landlock::probe_abi_version();
        assert!(abi >= 1, "expected active Landlock LSM on Linux 6.12+, got ABI {abi}");
    }

    #[test]
    fn test_real_8_vector_kernel_escape_suite() {
        let report = escape_suite::run_escape_suite().expect("escape suite execution failed");
        assert_eq!(report.total_vectors, 8);
        assert_eq!(
            report.neutralized_count, 8,
            "expected 8/8 neutralized, got {}/8: {:?}",
            report.neutralized_count, report.vectors
        );
        assert!(report.all_neutralized);
        assert!(
            report.max_jail_setup_us < 10_000,
            "expected sub-10ms jail setup, got {}us",
            report.max_jail_setup_us
        );
    }

    #[test]
    fn test_wrapper_exec_profile_allows_execve_but_blocks_escape_syscalls() {
        let (insns, summary) = seccomp::build_filter(seccomp::SeccompProfile::WrapperExec);
        assert!(insns.len() > 35, "expected full wrapper BPF program, got {}", insns.len());
        assert!(!summary.blocked_syscalls.contains(&"execve".to_string()));
        assert!(summary.blocked_syscalls.contains(&"ptrace".to_string()));
        assert!(summary.blocked_syscalls.contains(&"bpf".to_string()));
        assert!(summary.blocked_syscalls.contains(&"io_uring_setup".to_string()));
        assert!(summary.blocked_socket_families.contains(&"AF_INET".to_string()));
        assert!(summary.blocked_socket_families.contains(&"AF_INET6".to_string()));
    }

    #[test]
    fn test_live_kernel_posture_reads_proc_status() {
        let p = posture::read_posture_for_pid(std::process::id()).expect("read /proc/self/status");
        assert_eq!(p.pid, std::process::id());
        assert!(!p.kernel_release.is_empty());
        assert!(p.landlock_abi >= 1);
    }

    #[test]
    fn test_seccomp_bpf_within_kernel_maxinsns_and_arch_tagged() {
        let (insns, summary) = seccomp::build_filter(seccomp::SeccompProfile::StrictNoExec);
        assert!(insns.len() <= 4096, "BPF program exceeds BPF_MAXINSNS");
        assert_eq!(insns.len(), summary.instruction_count);
        assert!(summary.arch == "x86_64" || summary.arch == "aarch64");
    }
}
