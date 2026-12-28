//! Linux capability stripping, PR_SET_NO_NEW_PRIVS, and unprivileged UID/GID drop.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrivilegeDropReport {
    pub no_new_privs: bool,
    pub caps_cleared: bool,
    pub bounding_caps_dropped: u32,
    pub uid_before: u32,
    pub uid_after: u32,
    pub gid_before: u32,
    pub gid_after: u32,
}

/// Drops UID/GID (when running as root), clears ambient/bounding/effective/permitted/inheritable
/// capabilities, and locks `PR_SET_NO_NEW_PRIVS = 1`.
pub fn drop_privileges(target_uid: Option<u32>, target_gid: Option<u32>) -> Result<PrivilegeDropReport> {
    let uid_before = unsafe { libc::geteuid() };
    let gid_before = unsafe { libc::getegid() };

    // Drop bounding set capabilities (best-effort when unprivileged)
    let mut bounding_caps_dropped = 0u32;
    for cap in 0..=40 {
        let rc = unsafe { libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc == 0 {
            bounding_caps_dropped += 1;
        }
    }

    // Clear ambient capabilities
    unsafe {
        libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    }

    // Drop GID/UID if running as root and requested
    if uid_before == 0 {
        if let Some(gid) = target_gid {
            if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
                bail!("setresgid({}) failed: {}", gid, std::io::Error::last_os_error());
            }
        }
        if let Some(uid) = target_uid {
            if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
                bail!("setresuid({}) failed: {}", uid, std::io::Error::last_os_error());
            }
        }
    }

    // Zero effective, permitted, and inheritable capability sets via SYS_capset
    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapUserData::default(); 2];
    let cap_rc = unsafe { libc::syscall(libc::SYS_capset, &mut hdr as *mut CapUserHeader, data.as_ptr()) };
    let caps_cleared = cap_rc == 0;

    // Permanently lock PR_SET_NO_NEW_PRIVS
    let nnp_rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp_rc != 0 {
        bail!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let uid_after = unsafe { libc::geteuid() };
    let gid_after = unsafe { libc::getegid() };

    Ok(PrivilegeDropReport {
        no_new_privs: true,
        caps_cleared,
        bounding_caps_dropped,
        uid_before,
        uid_after,
        gid_before,
        gid_after,
    })
}
