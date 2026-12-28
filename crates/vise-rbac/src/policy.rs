//! Ed25519-signed capability tokens and multi-tenant RBAC + quota enforcement engine.

use anyhow::{bail, Result};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantRole {
    ClusterAdmin,
    TenantOperator,
    TenantReadOnly,
    CiRunner,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityClaims {
    pub token_id: String,
    pub tenant_id: String,
    pub role: TenantRole,
    pub allowed_methods: Vec<String>,
    pub required_label_prefix: String,
    pub max_vcpu: u32,
    pub max_ram_mib: u64,
    pub max_fork_depth: u32,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCapabilityToken {
    pub claims: CapabilityClaims,
    pub signature_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RpcRequestContext {
    pub method: String,
    pub resource_id: String,
    pub labels: BTreeMap<String, String>,
    pub requested_vcpu: u32,
    pub requested_ram_mib: u64,
    pub requested_fork_depth: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RbacDecision {
    pub allowed: bool,
    pub tenant_id: String,
    pub role: TenantRole,
    pub method: String,
    pub resource_id: String,
    pub reason: String,
    pub eval_latency_us: u64,
}

pub struct PolicyEngine {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl PolicyEngine {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key.to_bytes())
    }

    pub fn mint_token(
        &self,
        tenant_id: &str,
        role: TenantRole,
        allowed_methods: Vec<String>,
        required_label_prefix: &str,
        max_vcpu: u32,
        max_ram_mib: u64,
        max_fork_depth: u32,
        ttl_secs: i64,
    ) -> Result<SignedCapabilityToken> {
        let now = Utc::now();
        let claims = CapabilityClaims {
            token_id: format!("cap-{}-{}", tenant_id, now.timestamp_millis() % 100_000),
            tenant_id: tenant_id.to_string(),
            role,
            allowed_methods,
            required_label_prefix: required_label_prefix.to_string(),
            max_vcpu,
            max_ram_mib,
            max_fork_depth,
            issued_at: now,
            expires_at: now + Duration::seconds(ttl_secs),
        };
        let payload = serde_json::to_vec(&claims)?;
        let sig = self.signing_key.sign(&payload);
        Ok(SignedCapabilityToken {
            claims,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    pub fn verify_token(&self, token: &SignedCapabilityToken) -> Result<()> {
        let payload = serde_json::to_vec(&token.claims)?;
        let sig_bytes = hex::decode(&token.signature_hex)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 signature length"))?;
        let sig = Signature::from_bytes(&sig_arr);
        self.verifying_key
            .verify(&payload, &sig)
            .map_err(|_| anyhow::anyhow!("Ed25519 capability signature verification failed"))?;

        if Utc::now() > token.claims.expires_at {
            bail!("capability token expired at {}", token.claims.expires_at);
        }
        Ok(())
    }

    pub fn evaluate(&self, token: &SignedCapabilityToken, req: &RpcRequestContext) -> RbacDecision {
        let start = Instant::now();
        let claims = &token.claims;

        let deny = |reason: String| RbacDecision {
            allowed: false,
            tenant_id: claims.tenant_id.clone(),
            role: claims.role,
            method: req.method.clone(),
            resource_id: req.resource_id.clone(),
            reason,
            eval_latency_us: start.elapsed().as_micros() as u64,
        };

        // 1. Cryptographic Ed25519 signature + TTL verification
        if let Err(e) = self.verify_token(token) {
            return deny(format!("DENY_INVALID_TOKEN: {e}"));
        }

        // 2. Method allowlist check (supports exact match or wildcard "*")
        let method_ok = claims
            .allowed_methods
            .iter()
            .any(|m| m == "*" || m == &req.method);
        if !method_ok {
            return deny(format!(
                "DENY_METHOD_FORBIDDEN: role {:?} cannot invoke {}",
                claims.role, req.method
            ));
        }

        // 3. Tenant label isolation check (prevents cross-tenant access)
        if claims.role != TenantRole::ClusterAdmin && !claims.required_label_prefix.is_empty() {
            let tenant_label = req.labels.get("tenant").map(String::as_str).unwrap_or("");
            if !tenant_label.starts_with(&claims.required_label_prefix) {
                return deny(format!(
                    "DENY_CROSS_TENANT_LABEL: resource label tenant='{}' violates required prefix '{}'",
                    tenant_label, claims.required_label_prefix
                ));
            }
        }

        // 4. Hard resource quota enforcement (vCPU, RAM, CoW fork depth)
        if req.requested_vcpu > claims.max_vcpu {
            return deny(format!(
                "DENY_QUOTA_VCPU: requested {} vCPU exceeds tenant cap {}",
                req.requested_vcpu, claims.max_vcpu
            ));
        }
        if req.requested_ram_mib > claims.max_ram_mib {
            return deny(format!(
                "DENY_QUOTA_RAM: requested {} MiB exceeds tenant cap {} MiB",
                req.requested_ram_mib, claims.max_ram_mib
            ));
        }
        if req.requested_fork_depth > claims.max_fork_depth {
            return deny(format!(
                "DENY_QUOTA_FORK_DEPTH: requested fork depth {} exceeds cap {}",
                req.requested_fork_depth, claims.max_fork_depth
            ));
        }

        RbacDecision {
            allowed: true,
            tenant_id: claims.tenant_id.clone(),
            role: claims.role,
            method: req.method.clone(),
            resource_id: req.resource_id.clone(),
            reason: "ALLOW_VERIFIED: Ed25519 signature, method, tenant label, and quotas satisfied"
                .to_string(),
            eval_latency_us: start.elapsed().as_micros() as u64,
        }
    }
}
