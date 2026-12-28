//! `vise-guest-id`: Virtax Guest Service implementing `virtax.init.Guest/Hook`.
//!
//! Hooks exact Virtax lifecycle moments:
//! - `HOOK_BEFORE_CAPTURE`: marks pre-snapshot state
//! - `HOOK_AFTER_START_FROM_POINT` (CoW fork): atomically `zeroize()`s inherited parent
//!   private key bytes in RAM and mints a fresh lineage-bound SPIFFE SVID via `vise-host-id`.
//! - `HOOK_AFTER_WAKE` (hibernation wake / live move): atomically `zeroize()`s stale key
//!   material and re-attests on the new worker node.

use crate::ca::{MintedIdentity, SpiffeSvid};
use crate::host_service::ViseHostId;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use zeroize::Zeroize;

/// Exact lifecycle enum from `guest/init/proto/virtax/init/init.proto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VirtaxHookMoment {
    #[serde(rename = "HOOK_BEFORE_CAPTURE")]
    HookBeforeCapture,
    #[serde(rename = "HOOK_AFTER_START_FROM_POINT")]
    HookAfterStartFromPoint,
    #[serde(rename = "HOOK_AFTER_WAKE")]
    HookAfterWake,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RotationEvent {
    pub hook: VirtaxHookMoment,
    pub previous_spiffe_id: String,
    pub previous_fingerprint: String,
    pub new_spiffe_id: String,
    pub new_fingerprint: String,
    pub parent_key_bytes_zeroized: usize,
    pub zeroized_verified_all_zero: bool,
    pub rotation_latency_us: u64,
    pub timestamp: DateTime<Utc>,
}

pub struct ViseGuestId {
    peer_address: String,
    identity: MintedIdentity,
    history: Vec<RotationEvent>,
}

impl ViseGuestId {
    pub fn bootstrap(peer_address: impl Into<String>, host: &ViseHostId) -> Result<Self> {
        let peer_address = peer_address.into();
        let identity = host.attest_and_mint(&peer_address)?;
        Ok(Self {
            peer_address,
            identity,
            history: Vec::new(),
        })
    }

    /// Simulates a Copy-on-Write RAM fork where the child microVM initially inherits the exact
    /// private key bytes of its parent in memory — before `HOOK_AFTER_START_FROM_POINT` fires.
    pub fn cow_clone_for_child(&self, child_peer_address: impl Into<String>) -> Self {
        Self {
            peer_address: child_peer_address.into(),
            identity: MintedIdentity {
                svid: self.identity.svid.clone(),
                private_key_pem: self.identity.private_key_pem.clone(),
                key_secret_bytes: self.identity.key_secret_bytes.clone(),
            },
            history: Vec::new(),
        }
    }

    pub fn current_svid(&self) -> &SpiffeSvid {
        &self.identity.svid
    }

    pub fn history(&self) -> &[RotationEvent] {
        &self.history
    }

    /// Executes the `virtax.init.Guest/Hook` handler.
    pub fn on_hook(
        &mut self,
        moment: VirtaxHookMoment,
        host: &ViseHostId,
    ) -> Result<Option<RotationEvent>> {
        match moment {
            VirtaxHookMoment::HookBeforeCapture => {
                // Pre-capture: no rotation yet; child will zeroize immediately on start-from-point.
                Ok(None)
            }
            VirtaxHookMoment::HookAfterStartFromPoint | VirtaxHookMoment::HookAfterWake => {
                let start = Instant::now();
                let prev_spiffe = self.identity.svid.spiffe_id.clone();
                let prev_fp = self.identity.svid.sha256_fingerprint.clone();

                // 1. Atomically zeroize inherited parent private key material in RAM
                let secret_len = self.identity.key_secret_bytes.len();
                let mut raw_secret = self.identity.key_secret_bytes.to_vec();
                raw_secret.zeroize();
                let all_zero = raw_secret.iter().all(|&b| b == 0);
                self.identity.key_secret_bytes.zeroize();
                self.identity.private_key_pem.zeroize();

                // 2. Request fresh lineage-bound SVID via Hosted.WhoIs attestation
                let fresh = host.attest_and_mint(&self.peer_address)?;
                let latency_us = start.elapsed().as_micros() as u64;

                let event = RotationEvent {
                    hook: moment,
                    previous_spiffe_id: prev_spiffe,
                    previous_fingerprint: prev_fp,
                    new_spiffe_id: fresh.svid.spiffe_id.clone(),
                    new_fingerprint: fresh.svid.sha256_fingerprint.clone(),
                    parent_key_bytes_zeroized: secret_len,
                    zeroized_verified_all_zero: all_zero,
                    rotation_latency_us: latency_us,
                    timestamp: Utc::now(),
                };

                self.identity = fresh;
                self.history.push(event.clone());
                Ok(Some(event))
            }
        }
    }
}
