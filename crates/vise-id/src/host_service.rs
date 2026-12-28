//! `vise-host-id`: Virtax Host Service identity attestor implementing the
//! `virtax.cluster.Hosted/WhoIs(address) -> Placed` trust model.

use crate::ca::{ClusterCa, MintedIdentity};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Mirrors Virtax's `Placed` machine record returned by `Hosted.WhoIs(address)`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlacedMachine {
    pub address: String,
    pub machine_id: String,
    pub worker_node: String,
    pub parent_lineage: String,
}

pub struct ViseHostId {
    ca: Arc<ClusterCa>,
    /// Peer address -> PlacedMachine table populated by Virtax worker's `Hosted.WhoIs`.
    whois_table: RwLock<HashMap<String, PlacedMachine>>,
    default_ttl_secs: i64,
}

impl ViseHostId {
    pub fn new(ca: Arc<ClusterCa>, default_ttl_secs: i64) -> Self {
        Self {
            ca,
            whois_table: RwLock::new(HashMap::new()),
            default_ttl_secs,
        }
    }

    /// Registers a worker-verified peer address (equivalent to `Hosted.WhoIs` lookup result).
    pub fn register_peer(&self, placed: PlacedMachine) {
        if let Ok(mut tbl) = self.whois_table.write() {
            tbl.insert(placed.address.clone(), placed);
        }
    }

    /// Updates a machine's worker node after live `machine.move()`.
    pub fn move_peer(&self, address: &str, new_worker: &str) -> Result<PlacedMachine> {
        let mut tbl = self.whois_table.write().unwrap();
        let entry = tbl
            .get_mut(address)
            .ok_or_else(|| anyhow::anyhow!("NoSuchCaller for address {address}"))?;
        entry.worker_node = new_worker.to_string();
        Ok(entry.clone())
    }

    /// Authenticates caller via `Hosted.WhoIs(peer_address)` and mints a lineage-bound SPIFFE SVID.
    pub fn attest_and_mint(&self, peer_address: &str) -> Result<MintedIdentity> {
        let placed = {
            let tbl = self.whois_table.read().unwrap();
            tbl.get(peer_address).cloned()
        };
        let Some(placed) = placed else {
            bail!("Hosted.WhoIs({peer_address}) returned NoSuchCaller — SVID denied");
        };

        self.ca.issue_svid(
            &placed.worker_node,
            &placed.machine_id,
            &placed.parent_lineage,
            self.default_ttl_secs,
        )
    }

    pub fn cluster_ca(&self) -> &Arc<ClusterCa> {
        &self.ca
    }
}
