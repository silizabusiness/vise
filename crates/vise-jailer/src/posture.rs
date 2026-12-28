//! Live `/proc/<pid>/status` kernel security posture verifier.

use crate::landlock::probe_abi_version;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KernelPosture {
    pub pid: u32,
    pub kernel_release: String,
    pub seccomp_mode: u32,
    pub no_new_privs: u32,
    pub cap_eff: String,
    pub cap_prm: String,
    pub cap_bnd: String,
    pub cap_amb: String,
    pub uid: String,
    pub gid: String,
    pub landlock_abi: i32,
}

pub fn read_kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn read_posture_for_pid(pid: u32) -> Result<KernelPosture> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let mut seccomp_mode = 0u32;
    let mut no_new_privs = 0u32;
    let mut cap_eff = String::new();
    let mut cap_prm = String::new();
    let mut cap_bnd = String::new();
    let mut cap_amb = String::new();
    let mut uid = String::new();
    let mut gid = String::new();

    for line in status.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k {
                "Seccomp" => seccomp_mode = val.parse().unwrap_or(0),
                "NoNewPrivs" => no_new_privs = val.parse().unwrap_or(0),
                "CapEff" => cap_eff = val.to_string(),
                "CapPrm" => cap_prm = val.to_string(),
                "CapBnd" => cap_bnd = val.to_string(),
                "CapAmb" => cap_amb = val.to_string(),
                "Uid" => uid = val.to_string(),
                "Gid" => gid = val.to_string(),
                _ => {}
            }
        }
    }

    Ok(KernelPosture {
        pid,
        kernel_release: read_kernel_release(),
        seccomp_mode,
        no_new_privs,
        cap_eff,
        cap_prm,
        cap_bnd,
        cap_amb,
        uid,
        gid,
        landlock_abi: probe_abi_version(),
    })
}

pub fn read_self_posture() -> Result<KernelPosture> {
    read_posture_for_pid(std::process::id())
}
