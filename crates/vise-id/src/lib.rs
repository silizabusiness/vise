//! VISE-ID: Fork-Safe Cryptographic Workload & Node Identity for Stock Virtax.

pub mod ca;
pub mod guest_hook;
pub mod host_service;

#[cfg(test)]
mod tests {
    use crate::ca::ClusterCa;
    use crate::guest_hook::{VirtaxHookMoment, ViseGuestId};
    use crate::host_service::{PlacedMachine, ViseHostId};
    use std::sync::Arc;

    #[test]
    fn test_cow_fork_zeroizes_parent_key_and_rotates_svid_under_15ms() {
        let ca = Arc::new(ClusterCa::generate("virtax-prod-eu").unwrap());
        let host = ViseHostId::new(ca, 900);

        host.register_peer(PlacedMachine {
            address: "10.99.0.10".to_string(),
            machine_id: "vm-root-01".to_string(),
            worker_node: "worker-kvm-01".to_string(),
            parent_lineage: "genesis".to_string(),
        });

        let parent = ViseGuestId::bootstrap("10.99.0.10", &host).unwrap();
        let parent_fp = parent.current_svid().sha256_fingerprint.clone();

        // Register 10 CoW children on worker-kvm-01 & worker-kvm-02
        for i in 1..=10 {
            let child_addr = format!("10.99.0.{}", 10 + i);
            let child_id = format!("vm-fork-{i:02}");
            let worker = if i <= 5 { "worker-kvm-01" } else { "worker-kvm-02" };
            host.register_peer(PlacedMachine {
                address: child_addr.clone(),
                machine_id: child_id.clone(),
                worker_node: worker.to_string(),
                parent_lineage: "vm-root-01".to_string(),
            });

            let mut child = parent.cow_clone_for_child(child_addr);
            // Initially inherited parent's exact SVID via CoW RAM
            assert_eq!(child.current_svid().sha256_fingerprint, parent_fp);

            let evt = child
                .on_hook(VirtaxHookMoment::HookAfterStartFromPoint, &host)
                .unwrap()
                .expect("expected rotation event");

            assert!(evt.zeroized_verified_all_zero);
            assert!(evt.parent_key_bytes_zeroized > 0);
            assert_ne!(evt.new_fingerprint, parent_fp);
            assert!(evt.new_spiffe_id.contains(&child_id));
            assert!(evt.new_spiffe_id.contains("/lineage/vm-root-01"));
            assert!(
                evt.rotation_latency_us < 15_000,
                "rotation took {}us (>= 15ms)",
                evt.rotation_latency_us
            );
        }

        // Unregistered peer must be denied by Hosted.WhoIs
        assert!(host.attest_and_mint("10.99.9.99").is_err());
    }

    #[test]
    fn test_live_move_wake_hook_rotates_worker_bound_svid() {
        let ca = Arc::new(ClusterCa::generate("virtax-prod-eu").unwrap());
        let host = ViseHostId::new(ca, 900);

        host.register_peer(PlacedMachine {
            address: "10.99.1.10".to_string(),
            machine_id: "vm-live-01".to_string(),
            worker_node: "worker-kvm-01".to_string(),
            parent_lineage: "genesis".to_string(),
        });

        let mut vm = ViseGuestId::bootstrap("10.99.1.10", &host).unwrap();
        let before_fp = vm.current_svid().sha256_fingerprint.clone();
        assert!(vm.current_svid().spiffe_id.contains("/node/worker-kvm-01/"));

        // Live-move machine to worker-kvm-02
        host.register_peer(PlacedMachine {
            address: "10.99.1.10".to_string(),
            machine_id: "vm-live-01".to_string(),
            worker_node: "worker-kvm-02".to_string(),
            parent_lineage: "genesis".to_string(),
        });

        let evt = vm
            .on_hook(VirtaxHookMoment::HookAfterWake, &host)
            .unwrap()
            .expect("expected live-move rotation");
        assert!(evt.zeroized_verified_all_zero);
        assert_ne!(evt.new_fingerprint, before_fp);
        assert!(evt.new_spiffe_id.contains("/node/worker-kvm-02/"));
    }

    #[test]
    fn test_before_capture_hook_prepares_without_minting_duplicate_svid() {
        let ca = Arc::new(ClusterCa::generate("virtax-prod-eu").unwrap());
        let host = ViseHostId::new(ca, 900);
        host.register_peer(PlacedMachine {
            address: "10.99.2.10".to_string(),
            machine_id: "vm-snap-01".to_string(),
            worker_node: "worker-kvm-01".to_string(),
            parent_lineage: "genesis".to_string(),
        });
        let mut vm = ViseGuestId::bootstrap("10.99.2.10", &host).unwrap();
        let orig_fp = vm.current_svid().sha256_fingerprint.clone();
        let maybe_evt = vm.on_hook(VirtaxHookMoment::HookBeforeCapture, &host).unwrap();
        assert!(maybe_evt.is_none());
        assert_eq!(vm.current_svid().sha256_fingerprint, orig_fp);
    }

    #[test]
    fn test_issued_svid_contains_valid_x509_pem_and_ca_chain() {
        let ca = Arc::new(ClusterCa::generate("virtax-prod-eu").unwrap());
        let host = ViseHostId::new(ca, 900);
        host.register_peer(PlacedMachine {
            address: "10.99.3.10".to_string(),
            machine_id: "vm-pem-01".to_string(),
            worker_node: "worker-kvm-01".to_string(),
            parent_lineage: "genesis".to_string(),
        });
        let vm = ViseGuestId::bootstrap("10.99.3.10", &host).unwrap();
        let svid = vm.current_svid();
        assert!(svid.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(svid.cert_pem.contains("-----END CERTIFICATE-----"));
        assert!(svid.ca_cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert_eq!(svid.sha256_fingerprint.len(), 64);
    }
}
