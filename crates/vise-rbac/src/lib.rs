//! VISE-RBAC: Multi-Tenant Capability RBAC Proxy & SHA-256 Hash-Chained Audit Ledger.

pub mod audit;
pub mod policy;
pub mod server;

#[cfg(test)]
mod tests {
    use crate::audit::{verify_jsonl_file, AuditLedger};
    use crate::policy::{PolicyEngine, RpcRequestContext, TenantRole};
    use std::collections::BTreeMap;

    #[test]
    fn test_rbac_allow_deny_quota_and_cross_tenant_block() {
        let engine = PolicyEngine::generate();
        let tok = engine
            .mint_token(
                "tenant-acme",
                TenantRole::TenantOperator,
                vec!["virtax.machine.Machine/Fork".to_string()],
                "acme",
                8,
                8192,
                3,
                600,
            )
            .unwrap();

        let mut ok_labels = BTreeMap::new();
        ok_labels.insert("tenant".to_string(), "acme-prod".to_string());

        // 1. Valid request -> ALLOW
        let d1 = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-acme-01".to_string(),
                labels: ok_labels.clone(),
                requested_vcpu: 4,
                requested_ram_mib: 4096,
                requested_fork_depth: 2,
            },
        );
        assert!(d1.allowed, "expected ALLOW, got: {}", d1.reason);

        // 2. Cross-tenant label violation -> DENY
        let mut bad_labels = BTreeMap::new();
        bad_labels.insert("tenant".to_string(), "beta-prod".to_string());
        let d2 = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-beta-01".to_string(),
                labels: bad_labels,
                requested_vcpu: 2,
                requested_ram_mib: 1024,
                requested_fork_depth: 1,
            },
        );
        assert!(!d2.allowed);
        assert!(d2.reason.contains("DENY_CROSS_TENANT_LABEL"));

        // 3. Quota exceeded (vCPU) -> DENY
        let d3 = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-acme-big".to_string(),
                labels: ok_labels.clone(),
                requested_vcpu: 16,
                requested_ram_mib: 4096,
                requested_fork_depth: 1,
            },
        );
        assert!(!d3.allowed);
        assert!(d3.reason.contains("DENY_QUOTA_VCPU"));

        // 4. Unauthorized method -> DENY
        let d4 = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Delete".to_string(),
                resource_id: "vm-acme-01".to_string(),
                labels: ok_labels,
                requested_vcpu: 2,
                requested_ram_mib: 1024,
                requested_fork_depth: 1,
            },
        );
        assert!(!d4.allowed);
        assert!(d4.reason.contains("DENY_METHOD_FORBIDDEN"));
    }

    #[test]
    fn test_sha256_hash_chain_detects_single_byte_tampering() {
        let tmp = std::env::temp_dir().join(format!("vise-audit-test-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&tmp);

        let ledger = AuditLedger::new(Some(tmp.clone()));
        ledger
            .append("RBAC_DECISION", "tenant-acme", "Machine/Create", "vm-1", "ALLOW", "ok", 12)
            .unwrap();
        ledger
            .append("RBAC_DECISION", "tenant-acme", "Machine/Fork", "vm-2", "ALLOW", "ok", 14)
            .unwrap();
        ledger
            .append("RBAC_DECISION", "tenant-beta", "Machine/Delete", "vm-1", "DENY", "cross-tenant", 9)
            .unwrap();

        let ok_rep = verify_jsonl_file(&tmp).unwrap();
        assert!(ok_rep.valid);
        assert_eq!(ok_rep.total_entries, 3);

        // Tamper 1 character in entry #2 ("ALLOW" -> "ALLOX")
        let raw = std::fs::read_to_string(&tmp).unwrap();
        let tampered = raw.replacen("\"Machine/Fork\",\"resource\":\"vm-2\",\"decision\":\"ALLOW\"", "\"Machine/Fork\",\"resource\":\"vm-2\",\"decision\":\"ALLOX\"", 1);
        std::fs::write(&tmp, tampered).unwrap();

        let bad_rep = verify_jsonl_file(&tmp).unwrap();
        assert!(!bad_rep.valid, "tampered ledger must fail verification");
        assert_eq!(bad_rep.first_broken_seq, Some(2));
        assert!(bad_rep.detail.contains("TAMPER DETECTED"));

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_tampered_ed25519_token_signature_is_rejected() {
        let engine = PolicyEngine::generate();
        let mut tok = engine
            .mint_token(
                "tenant-acme",
                TenantRole::TenantOperator,
                vec!["virtax.machine.Machine/Fork".to_string()],
                "acme",
                8,
                8192,
                3,
                600,
            )
            .unwrap();
        // Flip a character in the signature
        let bad_sig = if tok.signature_hex.starts_with('a') {
            format!("b{}", &tok.signature_hex[1..])
        } else {
            format!("a{}", &tok.signature_hex[1..])
        };
        tok.signature_hex = bad_sig;

        let mut labels = BTreeMap::new();
        labels.insert("tenant".to_string(), "acme-prod".to_string());
        let dec = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-1".to_string(),
                labels,
                requested_vcpu: 2,
                requested_ram_mib: 1024,
                requested_fork_depth: 1,
            },
        );
        assert!(!dec.allowed, "tampered signature must be denied");
    }

    #[test]
    fn test_quota_ram_and_fork_depth_exceeded_are_denied() {
        let engine = PolicyEngine::generate();
        let tok = engine
            .mint_token(
                "tenant-acme",
                TenantRole::TenantOperator,
                vec!["virtax.machine.Machine/Fork".to_string()],
                "acme",
                8,
                4096,
                2,
                600,
            )
            .unwrap();
        let mut labels = BTreeMap::new();
        labels.insert("tenant".to_string(), "acme-prod".to_string());

        let d_ram = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-ram".to_string(),
                labels: labels.clone(),
                requested_vcpu: 4,
                requested_ram_mib: 8192,
                requested_fork_depth: 1,
            },
        );
        assert!(!d_ram.allowed);
        assert!(d_ram.reason.contains("DENY_QUOTA_RAM"));

        let d_depth = engine.evaluate(
            &tok,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-depth".to_string(),
                labels,
                requested_vcpu: 4,
                requested_ram_mib: 2048,
                requested_fork_depth: 5,
            },
        );
        assert!(!d_depth.allowed);
        assert!(d_depth.reason.contains("DENY_QUOTA_FORK_DEPTH"));
    }

    #[test]
    fn test_cross_engine_forged_token_is_rejected() {
        let real_engine = PolicyEngine::generate();
        let rogue_engine = PolicyEngine::generate();
        let forged = rogue_engine
            .mint_token(
                "tenant-acme",
                TenantRole::ClusterAdmin,
                vec!["virtax.machine.Machine/Fork".to_string()],
                "acme",
                64,
                65536,
                10,
                600,
            )
            .unwrap();
        let mut labels = BTreeMap::new();
        labels.insert("tenant".to_string(), "acme-prod".to_string());
        let dec = real_engine.evaluate(
            &forged,
            &RpcRequestContext {
                method: "virtax.machine.Machine/Fork".to_string(),
                resource_id: "vm-forged".to_string(),
                labels,
                requested_vcpu: 2,
                requested_ram_mib: 1024,
                requested_fork_depth: 1,
            },
        );
        assert!(!dec.allowed, "token signed by rogue key must be rejected");
    }
}
