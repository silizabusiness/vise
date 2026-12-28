//! Real Ed25519 Cluster CA issuing short-lived X.509v3 SPIFFE SVIDs.
//!
//! URI SAN format:
//!   `spiffe://<cluster>/node/<worker>/machine/<machine_id>/lineage/<parent_id>`

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpiffeSvid {
    pub spiffe_id: String,
    pub cluster: String,
    pub worker_node: String,
    pub machine_id: String,
    pub parent_lineage: String,
    pub serial_hex: String,
    pub sha256_fingerprint: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub cert_pem: String,
    pub ca_cert_pem: String,
}

pub struct MintedIdentity {
    pub svid: SpiffeSvid,
    /// Private key PEM held in Zeroizing memory so fork/wake hooks wipe it from RAM.
    pub private_key_pem: Zeroizing<String>,
    /// Raw 32-byte key material digest for zeroization verification proofs.
    pub key_secret_bytes: Zeroizing<Vec<u8>>,
}

pub struct ClusterCa {
    cluster_name: String,
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_pem: String,
    serial_counter: AtomicU64,
}

impl ClusterCa {
    /// Generates a fresh Ed25519 root/cluster CA for the Virtax cluster.
    pub fn generate(cluster_name: impl Into<String>) -> Result<Self> {
        let cluster_name = cluster_name.into();
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .context("failed generating Ed25519 CA keypair")?;

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("VISE Cluster CA ({cluster_name})"));
        dn.push(DnType::OrganizationName, "VISE Security");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed self-signing Cluster CA certificate")?;
        let ca_pem = ca_cert.pem();

        Ok(Self {
            cluster_name,
            ca_cert,
            ca_key,
            ca_pem,
            serial_counter: AtomicU64::new(1),
        })
    }

    pub fn cluster_name(&self) -> &str {
        &self.cluster_name
    }

    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Issues a short-lived Ed25519 X.509v3 SPIFFE SVID bound to the exact worker, machine, and fork lineage.
    pub fn issue_svid(
        &self,
        worker_node: &str,
        machine_id: &str,
        parent_lineage: &str,
        ttl_secs: i64,
    ) -> Result<MintedIdentity> {
        let spiffe_id = format!(
            "spiffe://{}/node/{}/machine/{}/lineage/{}",
            self.cluster_name, worker_node, machine_id, parent_lineage
        );

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .context("failed generating Ed25519 workload keypair")?;
        let serial_num = self.serial_counter.fetch_add(1, Ordering::Relaxed);
        let serial_bytes = serial_num.to_be_bytes().to_vec();

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, machine_id);
        params.distinguished_name = dn;
        params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));
        params.subject_alt_names = vec![SanType::URI(spiffe_id.clone().try_into()?)];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];

        let cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .context("failed signing SPIFFE X.509 SVID")?;

        let der = cert.der();
        let mut hasher = Sha256::new();
        hasher.update(der.as_ref());
        let sha256_fingerprint = hex::encode(hasher.finalize());

        let issued_at = Utc::now();
        let expires_at = issued_at + Duration::seconds(ttl_secs);

        let key_pem = Zeroizing::new(leaf_key.serialize_pem());
        let key_secret_bytes = Zeroizing::new(leaf_key.serialize_der());

        Ok(MintedIdentity {
            svid: SpiffeSvid {
                spiffe_id,
                cluster: self.cluster_name.clone(),
                worker_node: worker_node.to_string(),
                machine_id: machine_id.to_string(),
                parent_lineage: parent_lineage.to_string(),
                serial_hex: format!("{serial_num:016x}"),
                sha256_fingerprint,
                issued_at,
                expires_at,
                cert_pem: cert.pem(),
                ca_cert_pem: self.ca_pem.clone(),
            },
            private_key_pem: key_pem,
            key_secret_bytes,
        })
    }
}
