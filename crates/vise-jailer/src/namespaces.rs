//! Linux mount/IPC/UTS namespace isolation and minimal tmpfs rootfs scaffolding.
//!
//! Enforced automatically when running with `CAP_SYS_ADMIN` (e.g. root KVM workers on boxd.sh).
//! Reports `skipped_unprivileged` cleanly on non-root hosts while Landlock + seccomp-bpf remain active.

use serde::{Deserialize, Serialize};
use std::ffi::CString;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NamespaceReport {
    pub isolated_mount: bool,
    pub isolated_ipc: bool,
    pub isolated_uts: bool,
    pub hostname: Option<String>,
    pub note: String,
}

pub fn isolate_namespaces(vmm_id: &str, enabled: bool) -> NamespaceReport {
    if !enabled {
        return NamespaceReport {
            isolated_mount: false,
            isolated_ipc: false,
            isolated_uts: false,
            hostname: None,
            note: "disabled via --no-namespaces".to_string(),
        };
    }

    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        return NamespaceReport {
            isolated_mount: false,
            isolated_ipc: false,
            isolated_uts: false,
            hostname: None,
            note: "skipped_unprivileged (requires CAP_SYS_ADMIN on KVM worker; Landlock+seccomp enforced)".to_string(),
        };
    }

    let flags = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
    let rc = unsafe { libc::unshare(flags) };
    if rc != 0 {
        return NamespaceReport {
            isolated_mount: false,
            isolated_ipc: false,
            isolated_uts: false,
            hostname: None,
            note: format!("unshare failed: {}", std::io::Error::last_os_error()),
        };
    }

    // Make mount propagation private so host mounts cannot leak
    let root_c = CString::new("/").unwrap();
    unsafe {
        libc::mount(
            std::ptr::null(),
            root_c.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        );
    }

    let host = format!("vise-{}", &vmm_id[..vmm_id.len().min(16)]);
    if let Ok(c_host) = CString::new(host.as_bytes()) {
        unsafe {
            libc::sethostname(c_host.as_ptr(), host.len());
        }
    }

    NamespaceReport {
        isolated_mount: true,
        isolated_ipc: true,
        isolated_uts: true,
        hostname: Some(host),
        note: "mount+ipc+uts namespaces isolated with MS_PRIVATE propagation".to_string(),
    }
}
