//! Custom `iroh_relay::server::AccessControl` enforcing stateless Ed25519 `rat_v1` tokens,
//! endpoint-ID binding, per-EID concurrency caps, live revocation, and egress budget circuit-breaking.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use iroh_relay::server::clients::Clients;
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId};
use pair_core::identity::EndpointId;
use pair_core::token::{TokenKeyring, TokenTier};
use tracing::{debug, warn};

use crate::budget::{BudgetStage, BudgetTracker};

/// Default maximum concurrent relay connections permitted per `EndpointId`.
pub const DEFAULT_MAX_CONNS_PER_EID: usize = 2;

type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

/// In-process `AccessControl` implementation embedded in `pair-relay`.
pub struct PairAccessControl {
    keyring: Arc<RwLock<TokenKeyring>>,
    region: String,
    max_conns_per_eid: usize,
    allowlisted_eids: Arc<RwLock<BTreeSet<EndpointId>>>,
    revoked_eids: Arc<RwLock<BTreeSet<EndpointId>>>,
    active_conns: Arc<Mutex<BTreeMap<EndpointId, HashSet<ConnectionId>>>>,
    budget: Arc<BudgetTracker>,
    clock: ClockFn,
}

impl fmt::Debug for PairAccessControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairAccessControl")
            .field("region", &self.region)
            .field("max_conns_per_eid", &self.max_conns_per_eid)
            .field("budget_stage", &self.budget.stage())
            .finish_non_exhaustive()
    }
}

impl PairAccessControl {
    /// Creates a new `PairAccessControl` verifying `rat_v1` tokens against `keyring`.
    pub fn new(
        keyring: TokenKeyring,
        region: impl Into<String>,
        max_conns_per_eid: usize,
        budget: Arc<BudgetTracker>,
    ) -> Self {
        Self {
            keyring: Arc::new(RwLock::new(keyring)),
            region: region.into(),
            max_conns_per_eid: max_conns_per_eid.max(1),
            allowlisted_eids: Arc::new(RwLock::new(BTreeSet::new())),
            revoked_eids: Arc::new(RwLock::new(BTreeSet::new())),
            active_conns: Arc::new(Mutex::new(BTreeMap::new())),
            budget,
            clock: Arc::new(system_unix_seconds),
        }
    }

    /// Overrides the clock function (primarily for deterministic expiry tests).
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Marks `eid` as allowlisted (exempt from 100%-budget bootstrap denial).
    pub fn allowlist_endpoint(&self, eid: EndpointId) {
        if let Ok(mut guard) = self.allowlisted_eids.write() {
            guard.insert(eid);
        }
    }

    /// Revokes `eid` and immediately disconnects all active relay sockets for `eid` when
    /// `clients` is provided.
    pub fn revoke_endpoint(&self, eid: EndpointId, clients: Option<&Clients>) -> bool {
        if let Ok(mut guard) = self.revoked_eids.write() {
            guard.insert(eid);
        }
        if let Some(clients) = clients
            && let Ok(iroh_eid) = eid.to_iroh()
        {
            return clients.disconnect(iroh_eid, None);
        }
        false
    }

    /// Removes `eid` from the revocation set.
    pub fn unrevoke_endpoint(&self, eid: &EndpointId) {
        if let Ok(mut guard) = self.revoked_eids.write() {
            guard.remove(eid);
        }
    }

    /// Returns the number of currently tracked connections for `eid`.
    pub fn active_connection_count(&self, eid: &EndpointId) -> usize {
        self.active_conns
            .lock()
            .ok()
            .and_then(|guard| guard.get(eid).map(HashSet::len))
            .unwrap_or(0)
    }

    fn is_revoked(&self, eid: &EndpointId) -> bool {
        self.revoked_eids
            .read()
            .map_or(true, |guard| guard.contains(eid))
    }

    fn is_allowlisted(&self, eid: &EndpointId) -> bool {
        self.allowlisted_eids
            .read()
            .is_ok_and(|guard| guard.contains(eid))
    }

    fn evaluate_connect(&self, request: &ClientRequest) -> Access {
        let peer_eid = EndpointId::from_iroh(request.endpoint_id());

        if self.is_revoked(&peer_eid) {
            warn!(peer = %peer_eid.short_id(), "relay denied revoked endpoint");
            return Access::Deny {
                reason: Some("endpoint revoked".into()),
            };
        }

        let Some(token) = request.auth_token() else {
            debug!(peer = %peer_eid.short_id(), "relay denied missing rat_v1 token");
            return Access::Deny {
                reason: Some("missing rat_v1 authorization token".into()),
            };
        };

        let now_unix = (self.clock)();
        let claims = {
            let Ok(keyring) = self.keyring.read() else {
                return Access::Deny {
                    reason: Some("relay keyring unavailable".into()),
                };
            };
            match keyring.verify(&token, &peer_eid, &self.region, now_unix) {
                Ok(claims) => claims,
                Err(err) => {
                    debug!(peer = %peer_eid.short_id(), %err, "relay rejected rat_v1 token");
                    return Access::Deny {
                        reason: Some(err.to_string()),
                    };
                }
            }
        };

        if self.budget.stage() == BudgetStage::Exhausted
            && claims.tier == TokenTier::Bootstrap
            && !self.is_allowlisted(&peer_eid)
        {
            warn!(
                peer = %peer_eid.short_id(),
                "relay egress budget exhausted; denying non-allowlisted bootstrap connection"
            );
            return Access::Deny {
                reason: Some("relay egress budget exhausted".into()),
            };
        }

        let Ok(mut active) = self.active_conns.lock() else {
            return Access::Deny {
                reason: Some("connection tracker unavailable".into()),
            };
        };
        let entry = active.entry(peer_eid).or_default();
        if entry.len() >= self.max_conns_per_eid {
            warn!(
                peer = %peer_eid.short_id(),
                active = entry.len(),
                cap = self.max_conns_per_eid,
                "relay denied endpoint exceeding per-EID concurrency cap"
            );
            return Access::Deny {
                reason: Some("per-endpoint concurrency cap exceeded".into()),
            };
        }
        entry.insert(request.connection_id());

        debug!(
            peer = %peer_eid.short_id(),
            conn = %request.connection_id(),
            tier = ?claims.tier,
            "relay admitted endpoint"
        );
        Access::Allow
    }
}

impl AccessControl for PairAccessControl {
    fn on_connect(
        &self,
        request: &ClientRequest,
    ) -> impl std::future::Future<Output = Access> + Send {
        std::future::ready(self.evaluate_connect(request))
    }

    fn on_disconnect(&self, endpoint_id: iroh_base::EndpointId, connection_id: ConnectionId) {
        let peer_eid = EndpointId::from_iroh(endpoint_id);
        if let Ok(mut active) = self.active_conns.lock()
            && let Some(conns) = active.get_mut(&peer_eid)
        {
            conns.remove(&connection_id);
            if conns.is_empty() {
                active.remove(&peer_eid);
            }
        }
    }
}

fn system_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
