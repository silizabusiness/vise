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
}
