//! Drop-in `--vmm /usr/local/bin/vise-jailer` wrapper for unmodified stock `virtax-worker`.
//!
//! Invoked by `virtax-worker` with:
//!   `vise-jailer --orders <socket> --storage <blocks_socket> [--assets <dir>]`

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Serialize;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Instant;
use vise_jailer::caps::{drop_privileges, PrivilegeDropReport};
use vise_jailer::cgroup::{attach_cgroup_leaf, CgroupReport};
use vise_jailer::landlock::{default_virtax_rules, enforce_landlock, LandlockReport};
use vise_jailer::namespaces::{isolate_namespaces, NamespaceReport};
use vise_jailer::posture::{read_self_posture, KernelPosture};
use vise_jailer::seccomp::{install_seccomp, SeccompProfile, SeccompSummary};

#[derive(Parser, Debug)]
#[command(
    name = "vise-jailer",
    about = "Zero-patch kernel sandbox wrapper for stock virtax-vmm (drop-in for virtax-worker --vmm)"
)]
struct Cli {
    /// Virtax worker orders socket (passed automatically by virtax-worker)
    #[arg(long)]
    orders: PathBuf,

    /// Virtax storage blocks socket (passed automatically by virtax-worker)
    #[arg(long)]
    storage: PathBuf,

    /// Optional Virtax assets cache directory (passed automatically by virtax-worker)
    #[arg(long)]
    assets: Option<PathBuf>,

    /// Path to the unmodified stock virtax-vmm binary
    #[arg(long, env = "VISE_VMM_BIN", default_value = "/usr/local/bin/virtax-vmm")]
    vmm_bin: PathBuf,

    /// Probe mode: apply the real kernel jail, emit JSON posture telemetry, and exit 0 without exec'ing virtax-vmm
    #[arg(long, default_value_t = false)]
    probe: bool,

    /// Optional path to write structured JSON jail posture telemetry
    #[arg(long, env = "VISE_TELEMETRY_OUT")]
    telemetry_out: Option<PathBuf>,

    /// Target unprivileged UID when invoked as root
    #[arg(long, env = "VISE_UID", default_value_t = 65534)]
    uid: u32,

    /// Target unprivileged GID when invoked as root
    #[arg(long, env = "VISE_GID", default_value_t = 65534)]
    gid: u32,

    /// cgroupv2 pids.max limit per VMM
    #[arg(long, env = "VISE_PIDS_MAX", default_value_t = 128)]
    pids_max: u64,

    /// cgroupv2 memory.max limit in MiB per VMM
    #[arg(long, env = "VISE_MEMORY_MAX_MB", default_value_t = 4096)]
    memory_max_mb: u64,

    /// Disable mount/IPC/UTS namespace unshare
    #[arg(long, default_value_t = false)]
    no_namespaces: bool,

    /// Additional Landlock read-write path(s)
    #[arg(long = "allow-path")]
    allow_paths: Vec<PathBuf>,
}

#[derive(Serialize)]
struct JailTelemetry {
    vmm_id: String,
    jail_setup_us: u64,
    cgroup: CgroupReport,
    namespaces: NamespaceReport,
    landlock: LandlockReport,
    privileges: PrivilegeDropReport,
    seccomp: SeccompSummary,
    posture: KernelPosture,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let start = Instant::now();

    let vmm_id = cli
        .orders
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("vmm")
        .to_string();

    // 1. cgroupv2 leaf isolation
    let cgroup = attach_cgroup_leaf(&vmm_id, cli.pids_max, cli.memory_max_mb);

    // 2. Mount/IPC/UTS namespace isolation (when privileged)
    let namespaces = isolate_namespaces(&vmm_id, !cli.no_namespaces);

    // 3. Landlock LSM filesystem confinement
    let vmm_opt = if cli.probe { None } else { Some(cli.vmm_bin.as_path()) };
    let rules = default_virtax_rules(
        &cli.orders,
        &cli.storage,
        cli.assets.as_deref(),
        vmm_opt,
        &cli.allow_paths,
    );
    let landlock = enforce_landlock(&rules).context("Landlock enforcement failed")?;

    // 4. Capability drop + UID/GID drop + PR_SET_NO_NEW_PRIVS
    let privileges = drop_privileges(Some(cli.uid), Some(cli.gid))
        .context("privilege drop failed")?;

    // 5. seccomp-bpf filter installation
    let profile = if cli.probe {
        SeccompProfile::StrictNoExec
    } else {
        SeccompProfile::WrapperExec
    };
    let seccomp = install_seccomp(profile).context("seccomp-bpf installation failed")?;

    let jail_setup_us = start.elapsed().as_micros() as u64;
    let posture = read_self_posture().context("failed reading /proc/self/status")?;

    let telemetry = JailTelemetry {
        vmm_id,
        jail_setup_us,
        cgroup,
        namespaces,
        landlock,
        privileges,
        seccomp,
        posture,
    };

    let json = serde_json::to_string_pretty(&telemetry)?;
    if let Some(out) = &cli.telemetry_out {
        let _ = std::fs::write(out, &json);
    }

    if cli.probe {
        println!("{json}");
        return Ok(());
    }

    // 6. Transparently exec unmodified stock virtax-vmm with exact Virtax CLI flags
    let c_bin = CString::new(cli.vmm_bin.as_os_str().as_bytes())?;
    let mut args: Vec<CString> = vec![
        c_bin.clone(),
        CString::new("--orders")?,
        CString::new(cli.orders.as_os_str().as_bytes())?,
        CString::new("--storage")?,
        CString::new(cli.storage.as_os_str().as_bytes())?,
    ];
    if let Some(assets) = &cli.assets {
        args.push(CString::new("--assets")?);
        args.push(CString::new(assets.as_os_str().as_bytes())?);
    }
    let mut ptrs: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    unsafe {
        libc::execv(c_bin.as_ptr(), ptrs.as_ptr());
    }
    bail!(
        "execv({}) failed: {}",
        cli.vmm_bin.display(),
        std::io::Error::last_os_error()
    );
}
