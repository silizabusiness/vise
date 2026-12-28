//! cgroupv2 leaf controller (pids.max, memory.max, PSI telemetry).

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CgroupReport {
    pub path: Option<String>,
    pub enforced: bool,
    pub pids_max: u64,
    pub memory_max_mb: u64,
    pub cpu_psi_some_avg10: Option<f64>,
    pub memory_psi_some_avg10: Option<f64>,
    pub note: String,
}

fn parse_psi_some_avg10(path: &Path) -> Option<f64> {
    let raw = fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        if line.starts_with("some ") {
            for token in line.split_whitespace() {
                if let Some(val) = token.strip_prefix("avg10=") {
                    return val.parse::<f64>().ok();
                }
            }
        }
    }
    None
}

/// Attempts to create and join a per-VMM cgroupv2 leaf under `/sys/fs/cgroup/vise/<vmm_id>`.
/// Falls back cleanly to read-only PSI telemetry when running unprivileged without delegation.
pub fn attach_cgroup_leaf(vmm_id: &str, pids_max: u64, memory_max_mb: u64) -> CgroupReport {
    let base = PathBuf::from("/sys/fs/cgroup/vise");
    let leaf = base.join(vmm_id);

    let cpu_psi = parse_psi_some_avg10(Path::new("/proc/pressure/cpu"));
    let mem_psi = parse_psi_some_avg10(Path::new("/proc/pressure/memory"));

    let attempt = (|| -> std::io::Result<()> {
        fs::create_dir_all(&leaf)?;
        fs::write(leaf.join("pids.max"), format!("{pids_max}\n"))?;
        fs::write(
            leaf.join("memory.max"),
            format!("{}\n", memory_max_mb * 1024 * 1024),
        )?;
        let pid = std::process::id();
        fs::write(leaf.join("cgroup.procs"), format!("{pid}\n"))?;
        Ok(())
    })();

    match attempt {
        Ok(()) => CgroupReport {
            path: Some(leaf.display().to_string()),
            enforced: true,
            pids_max,
            memory_max_mb,
            cpu_psi_some_avg10: cpu_psi,
            memory_psi_some_avg10: mem_psi,
            note: "cgroupv2 leaf enforced".to_string(),
        },
        Err(e) => CgroupReport {
            path: None,
            enforced: false,
            pids_max,
            memory_max_mb,
            cpu_psi_some_avg10: cpu_psi,
            memory_psi_some_avg10: mem_psi,
            note: format!("unprivileged fallback (requires root or cgroupv2 delegation): {e}"),
        },
    }
}
