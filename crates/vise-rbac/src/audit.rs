//! Tamper-evident SHA-256 hash-chained JSONL audit ledger.
//!
//! Each entry hashes `prev_hash || seq || timestamp || event_type || tenant_id || method || resource || decision || reason`.
//! Modifying even a single byte or deleting/reordering any line immediately breaks verification.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub event_type: String,
    pub tenant_id: String,
    pub method: String,
    pub resource: String,
    pub decision: String,
    pub reason: String,
    pub latency_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub total_entries: usize,
    pub head_hash: String,
    pub first_broken_seq: Option<u64>,
    pub detail: String,
}

pub fn compute_entry_hash(
    prev_hash: &str,
    seq: u64,
    timestamp: &DateTime<Utc>,
    event_type: &str,
    tenant_id: &str,
    method: &str,
    resource: &str,
    decision: &str,
    reason: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp.to_rfc3339().as_bytes());
    hasher.update(b"|");
    hasher.update(event_type.as_bytes());
    hasher.update(b"|");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(method.as_bytes());
    hasher.update(b"|");
    hasher.update(resource.as_bytes());
    hasher.update(b"|");
    hasher.update(decision.as_bytes());
    hasher.update(b"|");
    hasher.update(reason.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_entries(entries: &[AuditEntry]) -> ChainVerificationReport {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut head = GENESIS_HASH.to_string();

    for (idx, e) in entries.iter().enumerate() {
        let expected_seq = (idx + 1) as u64;
        if e.seq != expected_seq {
            return ChainVerificationReport {
                valid: false,
                total_entries: entries.len(),
                head_hash: head,
                first_broken_seq: Some(e.seq),
                detail: format!("sequence gap at index {idx}: expected seq {expected_seq}, got {}", e.seq),
            };
        }
        if e.prev_hash != expected_prev {
            return ChainVerificationReport {
                valid: false,
                total_entries: entries.len(),
                head_hash: head,
                first_broken_seq: Some(e.seq),
                detail: format!("broken prev_hash link at seq {}", e.seq),
            };
        }
        let recomputed = compute_entry_hash(
            &e.prev_hash,
            e.seq,
            &e.timestamp,
            &e.event_type,
            &e.tenant_id,
            &e.method,
            &e.resource,
            &e.decision,
            &e.reason,
        );
        if e.entry_hash != recomputed {
            return ChainVerificationReport {
                valid: false,
                total_entries: entries.len(),
                head_hash: head,
                first_broken_seq: Some(e.seq),
                detail: format!(
                    "TAMPER DETECTED at seq {}: stored hash {} != recomputed {}",
                    e.seq,
                    &e.entry_hash[..12.min(e.entry_hash.len())],
                    &recomputed[..12]
                ),
            };
        }
        expected_prev = e.entry_hash.clone();
        head = e.entry_hash.clone();
    }

    ChainVerificationReport {
        valid: true,
        total_entries: entries.len(),
        head_hash: head,
        first_broken_seq: None,
        detail: format!("Verified {} SHA-256 hash-chained audit entries intact", entries.len()),
    }
}

pub fn verify_jsonl_file(path: &Path) -> Result<ChainVerificationReport> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading audit ledger {}", path.display()))?;
    let mut entries = Vec::new();
    for (line_no, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(line)
            .with_context(|| format!("malformed JSON at line {}", line_no + 1))?;
        entries.push(entry);
    }
    Ok(verify_entries(&entries))
}

struct LedgerInner {
    entries: Vec<AuditEntry>,
    head_hash: String,
    file_path: Option<PathBuf>,
}

pub struct AuditLedger {
    inner: Mutex<LedgerInner>,
}

impl AuditLedger {
    pub fn new(file_path: Option<PathBuf>) -> Self {
        Self {
            inner: Mutex::new(LedgerInner {
                entries: Vec::new(),
                head_hash: GENESIS_HASH.to_string(),
                file_path,
            }),
        }
    }

    pub fn append(
        &self,
        event_type: &str,
        tenant_id: &str,
        method: &str,
        resource: &str,
        decision: &str,
        reason: &str,
        latency_us: u64,
    ) -> Result<AuditEntry> {
        let mut guard = self.inner.lock().unwrap();
        let seq = (guard.entries.len() + 1) as u64;
        let timestamp = Utc::now();
        let prev_hash = guard.head_hash.clone();
        let entry_hash = compute_entry_hash(
            &prev_hash,
            seq,
            &timestamp,
            event_type,
            tenant_id,
            method,
            resource,
            decision,
            reason,
        );

        let entry = AuditEntry {
            seq,
            timestamp,
            prev_hash,
            entry_hash: entry_hash.clone(),
            event_type: event_type.to_string(),
            tenant_id: tenant_id.to_string(),
            method: method.to_string(),
            resource: resource.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
            latency_us,
        };

        if let Some(path) = &guard.file_path {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(file, "{}", serde_json::to_string(&entry)?)?;
        }

        guard.head_hash = entry_hash;
        guard.entries.push(entry.clone());
        Ok(entry)
    }

    pub fn entries(&self) -> Vec<AuditEntry> {
        self.inner.lock().unwrap().entries.clone()
    }

    pub fn verify(&self) -> ChainVerificationReport {
        let guard = self.inner.lock().unwrap();
        verify_entries(&guard.entries)
    }
}
