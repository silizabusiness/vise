//! Benchmark runner proving 1 -> N CoW fork + cross-worker move() SPIFFE SVID zeroize & rotation.

use anyhow::Result;
use clap::Parser;
use serde::Serialize;
use std::sync::Arc;
use vise_id::ca::ClusterCa;
use vise_id::guest_hook::{RotationEvent, VirtaxHookMoment, ViseGuestId};
use vise_id::host_service::{PlacedMachine, ViseHostId};

#[derive(Parser)]
#[command(name = "vise-id-bench")]
struct Cli {
    #[arg(long, default_value_t = 10)]
    forks: usize,
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Serialize)]
struct BenchReport {
    cluster: String,
    forks_tested: usize,
    all_zeroized: bool,
    all_unique_fingerprints: bool,
    avg_rotation_us: u64,
    p99_rotation_us: u64,
    max_rotation_us: u64,
    move_rotation_us: u64,
    events: Vec<RotationEvent>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let ca = Arc::new(ClusterCa::generate("virtax-boxd-eu").unwrap());
    let host = ViseHostId::new(ca, 900);

    host.register_peer(PlacedMachine {
        address: "10.200.0.10".to_string(),
        machine_id: "vm-golden-01".to_string(),
        worker_node: "worker-kvm-01".to_string(),
        parent_lineage: "genesis".to_string(),
    });

    let parent = ViseGuestId::bootstrap("10.200.0.10", &host)?;
    let mut events = Vec::new();
    let mut fps = std::collections::HashSet::new();
    fps.insert(parent.current_svid().sha256_fingerprint.clone());

    let mut last_child = None;
    for i in 1..=cli.forks {
        let addr = format!("10.200.0.{}", 10 + i);
        let id = format!("vm-fork-{i:02}");
        host.register_peer(PlacedMachine {
            address: addr.clone(),
            machine_id: id,
            worker_node: "worker-kvm-01".to_string(),
            parent_lineage: "vm-golden-01".to_string(),
        });
        let mut child = parent.cow_clone_for_child(addr);
        let evt = child
            .on_hook(VirtaxHookMoment::HookAfterStartFromPoint, &host)?
            .expect("rotation event");
        fps.insert(evt.new_fingerprint.clone());
        events.push(evt);
        last_child = Some(child);
    }

    // Simulate live machine.move() of the last fork from worker-kvm-01 -> worker-kvm-02
    let mut moved = last_child.expect("at least one fork");
    let moved_addr = format!("10.200.0.{}", 10 + cli.forks);
    host.move_peer(&moved_addr, "worker-kvm-02")?;
    let move_evt = moved
        .on_hook(VirtaxHookMoment::HookAfterWake, &host)?
        .expect("move rotation event");
    let move_rotation_us = move_evt.rotation_latency_us;
    fps.insert(move_evt.new_fingerprint.clone());
    events.push(move_evt);

    let mut lats: Vec<u64> = events.iter().map(|e| e.rotation_latency_us).collect();
    lats.sort_unstable();
    let avg = lats.iter().sum::<u64>() / lats.len() as u64;
    let p99 = lats[((lats.len() - 1) * 99) / 100];
    let max = *lats.last().unwrap_or(&0);
    let all_zeroized = events.iter().all(|e| e.zeroized_verified_all_zero);
    let all_unique = fps.len() == 1 + events.len();

    let report = BenchReport {
        cluster: "virtax-boxd-eu".to_string(),
        forks_tested: cli.forks,
        all_zeroized,
        all_unique_fingerprints: all_unique,
        avg_rotation_us: avg,
        p99_rotation_us: p99,
        max_rotation_us: max,
        move_rotation_us,
        events,
    };

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "VISE-ID Fork-Safe SPIFFE Benchmark | 1 -> {} CoW forks + live move()",
            report.forks_tested
        );
        println!("  Zeroized parent RAM verified : {}", report.all_zeroized);
        println!("  Unique X.509 fingerprints    : {}", report.all_unique_fingerprints);
        println!(
            "  Rotation latency             : avg {} us | p99 {} us | max {} us | move() {} us",
            report.avg_rotation_us, report.p99_rotation_us, report.max_rotation_us, report.move_rotation_us
        );
    }
    Ok(())
}
