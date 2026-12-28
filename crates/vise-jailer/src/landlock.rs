//! Real Linux Landlock LSM filesystem confinement using direct kernel syscalls.
//!
//! Probes the running kernel's Landlock ABI version (works on Linux 6.12+ and 6.17+ ABI v5/v6)
//! and enforces a default-deny filesystem ruleset restricting the VMM exclusively to its
//! permitted device nodes, sockets, assets, and runtime libraries.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

// Linux x86_64 & aarch64 Landlock syscall numbers (identical across modern arches via asm-generic)
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Landlock FS access rights (ABI v1..v5)
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13; // ABI v2
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14; // ABI v3
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPermission {
    ReadOnly,
    ReadWrite,
    ReadExec,
    DeviceIoctl,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LandlockRule {
    pub path: PathBuf,
    pub permission: PathPermission,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LandlockReport {
    pub abi_version: i32,
    pub enforced: bool,
    pub allowed_paths: Vec<String>,
    pub skipped_missing_paths: Vec<String>,
}

/// Probes the active kernel Landlock ABI version (returns 0 if unsupported/disabled).
pub fn probe_abi_version() -> i32 {
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc < 0 {
        0
    } else {
        rc as i32
    }
}

fn handled_fs_for_abi(abi: i32) -> u64 {
    let mut mask = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    mask
}

fn access_for_permission(perm: PathPermission, abi: i32, is_dir: bool) -> u64 {
    let mut mask = match perm {
        PathPermission::ReadOnly => LANDLOCK_ACCESS_FS_READ_FILE | if is_dir { LANDLOCK_ACCESS_FS_READ_DIR } else { 0 },
        PathPermission::ReadExec => {
            LANDLOCK_ACCESS_FS_READ_FILE
                | LANDLOCK_ACCESS_FS_EXECUTE
                | if is_dir { LANDLOCK_ACCESS_FS_READ_DIR } else { 0 }
        }
        PathPermission::ReadWrite => {
            let mut m = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
            if abi >= 3 {
                m |= LANDLOCK_ACCESS_FS_TRUNCATE;
            }
            if is_dir {
                m |= LANDLOCK_ACCESS_FS_READ_DIR
                    | LANDLOCK_ACCESS_FS_REMOVE_FILE
                    | LANDLOCK_ACCESS_FS_MAKE_REG
                    | LANDLOCK_ACCESS_FS_MAKE_SOCK
                    | LANDLOCK_ACCESS_FS_MAKE_DIR;
            }
            m
        }
        PathPermission::DeviceIoctl => {
            let mut m = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
            if abi >= 5 {
                m |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
            }
            m
        }
    };
    mask &= handled_fs_for_abi(abi);
    mask
}

/// Applies a default-deny Landlock filesystem ruleset to the current process.
pub fn enforce_landlock(rules: &[LandlockRule]) -> Result<LandlockReport> {
    let abi = probe_abi_version();
    if abi <= 0 {
        return Ok(LandlockReport {
            abi_version: 0,
            enforced: false,
            allowed_paths: Vec::new(),
            skipped_missing_paths: rules.iter().map(|r| r.path.display().to_string()).collect(),
        });
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs_for_abi(abi),
    };

    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        bail!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let ruleset_fd = ruleset_fd as i32;

    let mut allowed_paths = Vec::new();
    let mut skipped_missing_paths = Vec::new();

    for rule in rules {
        if !rule.path.exists() {
            skipped_missing_paths.push(rule.path.display().to_string());
            continue;
        }
        let is_dir = rule.path.is_dir();
        let cpath = CString::new(rule.path.as_os_str().as_bytes())?;
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            skipped_missing_paths.push(rule.path.display().to_string());
            continue;
        }

        let path_attr = LandlockPathBeneathAttr {
            allowed_access: access_for_permission(rule.permission, abi, is_dir),
            parent_fd: fd,
        };

        let add_rc = unsafe {
            libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &path_attr as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        unsafe { libc::close(fd) };

        if add_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(ruleset_fd) };
            bail!(
                "landlock_add_rule({}) failed: {}",
                rule.path.display(),
                err
            );
        }
        allowed_paths.push(format!("{} ({:?})", rule.path.display(), rule.permission));
    }

    // PR_SET_NO_NEW_PRIVS is mandatory before landlock_restrict_self
    let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if nnp != 0 {
        unsafe { libc::close(ruleset_fd) };
        bail!(
            "prctl(PR_SET_NO_NEW_PRIVS) before Landlock failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let restrict_rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    let restrict_err = std::io::Error::last_os_error();
    unsafe { libc::close(ruleset_fd) };

    if restrict_rc != 0 {
        bail!("landlock_restrict_self failed: {}", restrict_err);
    }

    Ok(LandlockReport {
        abi_version: abi,
        enforced: true,
        allowed_paths,
        skipped_missing_paths,
    })
}

/// Builds the default Virtax VMM Landlock rule list for stock `virtax-vmm`.
pub fn default_virtax_rules(
    orders: &Path,
    storage: &Path,
    assets: Option<&Path>,
    vmm_bin: Option<&Path>,
    extra_paths: &[PathBuf],
) -> Vec<LandlockRule> {
    let mut rules = vec![
        // Required KVM & Virtax kernel device nodes
        LandlockRule { path: PathBuf::from("/dev/kvm"), permission: PathPermission::DeviceIoctl },
        LandlockRule { path: PathBuf::from("/dev/virtax-control"), permission: PathPermission::DeviceIoctl },
        LandlockRule { path: PathBuf::from("/dev/net/tun"), permission: PathPermission::DeviceIoctl },
        LandlockRule { path: PathBuf::from("/dev/vhost-net"), permission: PathPermission::DeviceIoctl },
        LandlockRule { path: PathBuf::from("/dev/null"), permission: PathPermission::ReadWrite },
        LandlockRule { path: PathBuf::from("/dev/urandom"), permission: PathPermission::ReadOnly },
        // Process introspection & dynamic linker libraries needed to exec virtax-vmm
        LandlockRule { path: PathBuf::from("/proc/self"), permission: PathPermission::ReadOnly },
        LandlockRule { path: PathBuf::from("/lib"), permission: PathPermission::ReadExec },
        LandlockRule { path: PathBuf::from("/lib64"), permission: PathPermission::ReadExec },
        LandlockRule { path: PathBuf::from("/usr/lib"), permission: PathPermission::ReadExec },
    ];

    if let Some(parent) = orders.parent() {
        if !parent.as_os_str().is_empty() {
            rules.push(LandlockRule {
                path: parent.to_path_buf(),
                permission: PathPermission::ReadWrite,
            });
        }
    }
    if let Some(parent) = storage.parent() {
        if !parent.as_os_str().is_empty() {
            rules.push(LandlockRule {
                path: parent.to_path_buf(),
                permission: PathPermission::ReadWrite,
            });
        }
    }
    if let Some(a) = assets {
        rules.push(LandlockRule {
            path: a.to_path_buf(),
            permission: PathPermission::ReadOnly,
        });
    }
    if let Some(bin) = vmm_bin {
        rules.push(LandlockRule {
            path: bin.to_path_buf(),
            permission: PathPermission::ReadExec,
        });
    }
    for p in extra_paths {
        rules.push(LandlockRule {
            path: p.clone(),
            permission: PathPermission::ReadWrite,
        });
    }

    rules
}
