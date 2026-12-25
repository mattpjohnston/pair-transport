//! Scoped peer grants and symlink-safe `0600` `trusted_peers.json` persistence.

#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::EndpointId;

#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};

#[cfg(not(target_arch = "wasm32"))]
use crate::fs_secure::{SecureFsError, read_verified_bytes, write_atomic_0600};

/// Authorization scopes granted to a paired peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// Baro telemetry read-only (snapshots + backfill; strictly forbids `Shutdown`).
    BaroReadOnly,
    /// Baro telemetry plus remote daemon configuration and confirmed restart (still forbids `Shutdown`).
    BaroRemoteConfig,
    /// Open Agent Platform read-only run viewer.
    OapViewer,
    /// Open Agent Platform operator (view runs, approve gates, steer runs).
    OapOperator,
    /// Open Agent Platform headless worker (non-admin worker WebSocket session).
    OapWorker,
}

impl GrantScope {
    /// Encodes the scope as a single wire byte for compact binary invites.
    pub const fn to_wire_byte(self) -> u8 {
        match self {
            Self::BaroReadOnly => 1,
            Self::OapViewer => 2,
            Self::OapOperator => 3,
            Self::OapWorker => 4,
            Self::BaroRemoteConfig => 5,
        }
    }

    /// Decodes a scope from its compact binary wire byte.
    pub const fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::BaroReadOnly),
            2 => Some(Self::OapViewer),
            3 => Some(Self::OapOperator),
            4 => Some(Self::OapWorker),
            5 => Some(Self::BaroRemoteConfig),
            _ => None,
        }
    }

    /// Returns whether this scope authorizes `capability`.
    ///
    /// Notice that `Capability::BaroShutdown` and `Capability::LocalPairingAdmin` are NEVER
    /// granted to remote peers.
    pub const fn permits(self, capability: Capability) -> bool {
        matches!(
            (self, capability),
            (
                Self::BaroReadOnly,
                Capability::BaroReadTelemetry | Capability::BaroRequestBackfill,
            ) | (
                Self::BaroRemoteConfig,
                Capability::BaroReadTelemetry
                    | Capability::BaroRequestBackfill
                    | Capability::BaroRemoteConfig,
            ) | (Self::OapViewer, Capability::OapReadRuns)
                | (
                    Self::OapOperator,
                    Capability::OapReadRuns | Capability::OapApproveGate | Capability::OapSteerRun,
                )
                | (Self::OapWorker, Capability::OapWorkerSession)
        )
    }
}

/// Specific capabilities checked at the `pair-helper` stream boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Read live Baro telemetry snapshots.
    BaroReadTelemetry,
    /// Request historical Baro ring-buffer backfill.
    BaroRequestBackfill,
    /// Inspect, modify, reset, and restart a persistent remote `barod` daemon.
    BaroRemoteConfig,
    /// Shut down a remote `barod` daemon (always denied over remote pairing).
    BaroShutdown,
    /// View OAP runs and event streams.
    OapReadRuns,
    /// Approve or reject an OAP approval gate.
    OapApproveGate,
    /// Send steer / control messages to an OAP run.
    OapSteerRun,
    /// Connect as an OAP worker over `/ws/worker`.
    OapWorkerSession,
    /// Confirm or revoke local device pairing (strictly local UDS/pipe only).
    LocalPairingAdmin,
}

/// Persisted authorization record for one trusted peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerGrant {
    /// Authenticated Ed25519 `EndpointId` of the peer.
    pub peer_eid: EndpointId,
    /// Optional human-readable device label.
    pub label: Option<String>,
    /// Granted capability scope.
    pub scope: GrantScope,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix: u64,
    /// Optional expiration timestamp (Unix seconds). `None` means no expiry until revoked.
    pub expires_at_unix: Option<u64>,
    /// Whether this grant has been explicitly revoked.
    pub revoked: bool,
}

impl PeerGrant {
    /// Returns true if the grant is neither revoked nor expired at `now_unix`.
    pub const fn is_active(&self, now_unix: u64) -> bool {
        if self.revoked {
            return false;
        }
        match self.expires_at_unix {
            Some(exp) => now_unix < exp,
            None => true,
        }
    }

    /// Returns true if the grant is active at `now_unix` and permits `capability`.
    pub const fn authorizes(&self, capability: Capability, now_unix: u64) -> bool {
        self.is_active(now_unix) && self.scope.permits(capability)
    }
}

/// Errors returned by [`TrustedPeerStore`].
#[derive(Debug, Error)]
pub enum GrantError {
    /// Failed to serialize or deserialize `trusted_peers.json`.
    #[error("trusted peers JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Filesystem or permission error.
    #[cfg(not(target_arch = "wasm32"))]
    #[error(transparent)]
    Fs(#[from] SecureFsError),
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedPeersFile {
    version: u8,
    peers: Vec<PeerGrant>,
}

/// Symlink-safe, `0600` persisted store of trusted peer grants.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct TrustedPeerStore {
    path: PathBuf,
    peers: BTreeMap<EndpointId, PeerGrant>,
}

#[cfg(not(target_arch = "wasm32"))]
impl TrustedPeerStore {
    /// Loads `trusted_peers.json` from `path`, or initializes an empty store if absent.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> Result<Self, GrantError> {
        let path = path.into();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Self::load(&path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path,
                peers: BTreeMap::new(),
            }),
            Err(source) => Err(GrantError::Fs(SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })),
        }
    }

    /// Loads an existing `trusted_peers.json` file with strict `0600` & no-symlink verification.
    pub fn load(path: &Path) -> Result<Self, GrantError> {
        let raw = read_verified_bytes(path, true)?;
        let parsed: PersistedPeersFile = serde_json::from_slice(&raw)?;
        let mut peers = BTreeMap::new();
        for grant in parsed.peers {
            peers.insert(grant.peer_eid, grant);
        }
        Ok(Self {
            path: path.to_path_buf(),
            peers,
        })
    }

    /// Persists the current trusted peers atomically with `0600` permissions.
    pub fn save(&self) -> Result<(), GrantError> {
        let doc = PersistedPeersFile {
            version: 1,
            peers: self.peers.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;
        write_atomic_0600(&self.path, &bytes)?;
        Ok(())
    }

    /// Inserts or updates a peer grant and persists atomically.
    pub fn upsert(&mut self, grant: PeerGrant) -> Result<(), GrantError> {
        self.peers.insert(grant.peer_eid, grant);
        self.save()
    }

    /// Revokes a peer grant if present, persisting atomically. Returns true if a grant was revoked.
    pub fn revoke(&mut self, peer_eid: &EndpointId) -> Result<bool, GrantError> {
        let Some(grant) = self.peers.get_mut(peer_eid) else {
            return Ok(false);
        };
        grant.revoked = true;
        self.save()?;
        Ok(true)
    }

    /// Returns true if a grant exists for `peer_eid` and has been explicitly revoked.
    pub fn is_revoked(&self, peer_eid: &EndpointId) -> bool {
        self.peers.get(peer_eid).is_some_and(|grant| grant.revoked)
    }

    /// Returns the active (non-revoked, non-expired) grant for `peer_eid`, if any.
    pub fn get_active(&self, peer_eid: &EndpointId, now_unix: u64) -> Option<&PeerGrant> {
        self.peers
            .get(peer_eid)
            .filter(|grant| grant.is_active(now_unix))
    }

    /// Lists all active grants at `now_unix`.
    pub fn active_grants(&self, now_unix: u64) -> Vec<&PeerGrant> {
        self.peers
            .values()
            .filter(|grant| grant.is_active(now_unix))
            .collect()
    }

    /// Returns true if there are zero active peers at `now_unix`.
    pub fn has_no_active_peers(&self, now_unix: u64) -> bool {
        self.peers.values().all(|grant| !grant.is_active(now_unix))
    }
}

/// Outbound paired-host record stored strictly separate from inbound [`TrustedPeerStore`].
///
/// Joining a remote host records outbound connection metadata here without granting that host
/// any reverse inbound capability on the joiner's local services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownHostRecord {
    /// Authenticated Ed25519 `EndpointId` of the remote host.
    pub host_eid: EndpointId,
    /// Optional human-readable host label from the invite.
    pub label: Option<String>,
    /// Scope that the remote host granted to this client.
    pub granted_scope: GrantScope,
    /// Canonical relay URL from the invite.
    pub relay_url: String,
    /// Pairing completion timestamp (Unix seconds).
    pub paired_at_unix: u64,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedKnownHostsFile {
    version: u8,
    hosts: Vec<KnownHostRecord>,
}

/// Symlink-safe, `0600` persisted store of remote hosts this client has joined.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct KnownHostStore {
    path: PathBuf,
    hosts: BTreeMap<EndpointId, KnownHostRecord>,
}

#[cfg(not(target_arch = "wasm32"))]
impl KnownHostStore {
    /// Loads `known_hosts.json` from `path`, or initializes an empty store if absent.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> Result<Self, GrantError> {
        let path = path.into();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Self::load(&path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path,
                hosts: BTreeMap::new(),
            }),
            Err(source) => Err(GrantError::Fs(SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })),
        }
    }

    /// Loads an existing `known_hosts.json` file with strict `0600` & no-symlink verification.
    pub fn load(path: &Path) -> Result<Self, GrantError> {
        let raw = read_verified_bytes(path, true)?;
        let parsed: PersistedKnownHostsFile = serde_json::from_slice(&raw)?;
        let mut hosts = BTreeMap::new();
        for host in parsed.hosts {
            hosts.insert(host.host_eid, host);
        }
        Ok(Self {
            path: path.to_path_buf(),
            hosts,
        })
    }

    /// Persists known hosts atomically with `0600` permissions.
    pub fn save(&self) -> Result<(), GrantError> {
        let doc = PersistedKnownHostsFile {
            version: 1,
            hosts: self.hosts.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;
        write_atomic_0600(&self.path, &bytes)?;
        Ok(())
    }

    /// Inserts or updates a known remote host and persists atomically.
    pub fn upsert(&mut self, record: KnownHostRecord) -> Result<(), GrantError> {
        self.hosts.insert(record.host_eid, record);
        self.save()
    }

    /// Looks up a paired remote host by `host_eid`.
    pub fn get(&self, host_eid: &EndpointId) -> Option<&KnownHostRecord> {
        self.hosts.get(host_eid)
    }

    /// Removes a known remote host if present.
    pub fn remove(&mut self, host_eid: &EndpointId) -> Result<bool, GrantError> {
        let removed = self.hosts.remove(host_eid).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// Lists all paired remote hosts.
    pub fn all(&self) -> Vec<&KnownHostRecord> {
        self.hosts.values().collect()
    }
}
