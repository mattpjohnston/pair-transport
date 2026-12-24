//! Crash-safe `PendingJoin` (joiner side) and idempotent invite reservation (host side).

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::grant::{GrantScope, PeerGrant};
use crate::identity::EndpointId;
use crate::invite::PairInvite;

#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};

#[cfg(not(target_arch = "wasm32"))]
use crate::fs_secure::{SecureFsError, read_verified_bytes, write_atomic_0600};

/// Errors returned during crash-safe join persistence or invite reservation.
#[derive(Debug, Error)]
pub enum PendingError {
    /// Presented join token does not match the active invite.
    #[error("invalid join token")]
    InvalidJoinToken,
    /// Invite has passed its expiration timestamp.
    #[error("invite expired")]
    InviteExpired,
    /// Invite is already reserved by a different peer or has already been consumed.
    #[error("invite already used")]
    InviteAlreadyUsed,
    /// Invite ID was not found in the active store.
    #[error("unknown invite id: {0}")]
    UnknownInvite(String),
    /// Peer ID or SAS did not match the pending reservation during local confirmation.
    #[error("pending reservation mismatch: {0}")]
    ConfirmationMismatch(String),
    /// Failed to serialize or deserialize pending state.
    #[error("pending state JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Failed to hash invite payload.
    #[error("invite error: {0}")]
    Invite(#[from] crate::invite::InviteError),
    /// Filesystem or permission error.
    #[cfg(not(target_arch = "wasm32"))]
    #[error(transparent)]
    Fs(#[from] SecureFsError),
}

/// Client-side crash-safe record persisted atomically (`0600`) *before* dialing the host.
///
/// Ensures that if the joiner crashes mid-handshake, restarting replays the exact same
/// `joiner_eid` against the host's idempotent `reserved_by` lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingJoin {
    /// Hex SHA-256 of the canonical invite payload (never stores raw `join_token` in logs).
    pub invite_hash_hex: String,
    /// Target host `EndpointId`.
    pub host_eid: EndpointId,
    /// Local joiner `EndpointId` committed to this pairing attempt.
    pub joiner_eid: EndpointId,
    /// Relay URL from the invite.
    pub relay_url: String,
    /// Scope requested by the invite.
    pub scope: GrantScope,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix: u64,
    /// Invite expiration timestamp (Unix seconds).
    pub expires_at_unix: u64,
}

impl PendingJoin {
    /// Constructs a `PendingJoin` from a parsed [`PairInvite`] and local `joiner_eid`.
    pub fn from_invite(
        invite: &PairInvite,
        joiner_eid: EndpointId,
        now_unix: u64,
    ) -> Result<Self, PendingError> {
        let hash = invite.invite_hash()?;
        Ok(Self {
            invite_hash_hex: HEXLOWER.encode(&hash),
            host_eid: invite.host_eid,
            joiner_eid,
            relay_url: invite.relay_url.clone(),
            scope: invite.scope,
            created_at_unix: now_unix,
            expires_at_unix: invite.expires_at_unix,
        })
    }

    /// Returns true if `invite` matches this pending join record.
    pub fn matches_invite(&self, invite: &PairInvite) -> Result<bool, PendingError> {
        let hash = HEXLOWER.encode(&invite.invite_hash()?);
        Ok(bool::from(
            self.invite_hash_hex.as_bytes().ct_eq(hash.as_bytes()),
        ))
    }

    /// Persists the pending join atomically with `0600` permissions.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save(&self, path: &Path) -> Result<(), PendingError> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_0600(path, &bytes)?;
        Ok(())
    }

    /// Loads an existing pending join from a symlink-free `0600` file.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load(path: &Path) -> Result<Option<Self>, PendingError> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let raw = read_verified_bytes(path, true)?;
                let parsed: Self = serde_json::from_slice(&raw)?;
                Ok(Some(parsed))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(PendingError::Fs(SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })),
        }
    }

    /// Clears the pending join file after confirmation or cancellation.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn clear(path: &Path) -> Result<(), PendingError> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(PendingError::Fs(SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })),
        }
    }
}

/// Result of attempting to reserve a host pairing invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveOutcome {
    /// First verified joiner claimed the reservation slot.
    Reserved,
    /// The same joiner retried after a crash or transient disconnect; accepted idempotently.
    IdempotentRetry,
}

/// Lifecycle state of a host-side single-use pairing invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    /// Open and awaiting the first joiner presenting the valid `join_token`.
    Open,
    /// Locked exclusively to `reserved_by`; awaiting local host SAS confirmation.
    Reserved,
    /// Confirmed locally and converted into a persisted [`PeerGrant`].
    Confirmed,
    /// Explicitly rejected locally.
    Rejected,
}

/// Host-side persisted reservation record for one single-use invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInviteRecord {
    /// Unique identifier for this pairing window (hex prefix of token hash).
    pub invite_id: String,
    /// SHA-256 hash of the 256-bit `join_token` (raw secret never persisted on disk).
    pub join_token_hash_hex: String,
    /// Scope to be granted on local confirmation.
    pub scope: GrantScope,
    /// Optional TTL (seconds) applied to the resulting [`PeerGrant`].
    pub grant_ttl_secs: Option<u64>,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix: u64,
    /// Expiration timestamp (Unix seconds).
    pub expires_at_unix: u64,
    /// Exclusive lock holding the first verified joiner's `EndpointId`.
    pub reserved_by: Option<EndpointId>,
    /// Latest 6-digit TLS EKM SAS derived with `reserved_by`.
    pub pending_sas: Option<String>,
    /// Optional peer-provided device label.
    pub peer_label: Option<String>,
    /// Current lifecycle state.
    pub status: InviteStatus,
}

impl HostInviteRecord {
    /// Creates a new open invite record from a generated [`PairInvite`].
    pub fn open_from_invite(
        invite: &PairInvite,
        now_unix: u64,
        grant_ttl_secs: Option<u64>,
    ) -> Self {
        let token_hash = hash_join_token(&invite.join_token);
        let token_hash_hex = HEXLOWER.encode(&token_hash);
        let invite_id = token_hash_hex[..16].to_string();
        Self {
            invite_id,
            join_token_hash_hex: token_hash_hex,
            scope: invite.scope,
            grant_ttl_secs,
            created_at_unix: now_unix,
            expires_at_unix: invite.expires_at_unix,
            reserved_by: None,
            pending_sas: None,
            peer_label: None,
            status: InviteStatus::Open,
        }
    }

    /// Verifies `presented_token` in constant time and reserves the invite for `remote_eid`.
    ///
    /// - First verified joiner: sets `reserved_by = Some(remote_eid)` and returns `Reserved`.
    /// - Same joiner retrying after crash/blip: updates `pending_sas` and returns `IdempotentRetry`.
    /// - Any second peer (even with the same valid `join_token`): returns `InviteAlreadyUsed`.
    pub fn try_reserve(
        &mut self,
        presented_token: &[u8; 32],
        remote_eid: EndpointId,
        sas_digits: impl Into<String>,
        peer_label: Option<String>,
        now_unix: u64,
    ) -> Result<ReserveOutcome, PendingError> {
        let presented_hash_hex = HEXLOWER.encode(&hash_join_token(presented_token));
        let token_matches = bool::from(
            presented_hash_hex
                .as_bytes()
                .ct_eq(self.join_token_hash_hex.as_bytes()),
        );
        if !token_matches {
            return Err(PendingError::InvalidJoinToken);
        }

        if now_unix >= self.expires_at_unix {
            return Err(PendingError::InviteExpired);
        }

        let sas = sas_digits.into();
        match self.status {
            InviteStatus::Open => {
                self.reserved_by = Some(remote_eid);
                self.pending_sas = Some(sas);
                self.peer_label = peer_label;
                self.status = InviteStatus::Reserved;
                Ok(ReserveOutcome::Reserved)
            }
            InviteStatus::Reserved => {
                if self
                    .reserved_by
                    .is_some_and(|owner| owner.ct_eq(&remote_eid))
                {
                    self.pending_sas = Some(sas);
                    if peer_label.is_some() {
                        self.peer_label = peer_label;
                    }
                    Ok(ReserveOutcome::IdempotentRetry)
                } else {
                    Err(PendingError::InviteAlreadyUsed)
                }
            }
            InviteStatus::Confirmed | InviteStatus::Rejected => {
                Err(PendingError::InviteAlreadyUsed)
            }
        }
    }

    /// Locally confirms a reserved invite after the operator verifies the 6-digit SAS.
    pub fn confirm_local(
        &mut self,
        expected_peer_eid: &EndpointId,
        expected_sas: &str,
        now_unix: u64,
    ) -> Result<PeerGrant, PendingError> {
        if now_unix >= self.expires_at_unix {
            return Err(PendingError::InviteExpired);
        }
        if self.status != InviteStatus::Reserved {
            return Err(PendingError::ConfirmationMismatch(
                "invite is not awaiting confirmation".into(),
            ));
        }
        let Some(reserved_peer) = self.reserved_by else {
            return Err(PendingError::ConfirmationMismatch(
                "invite has no reserved peer".into(),
            ));
        };
        if !reserved_peer.ct_eq(expected_peer_eid) {
            return Err(PendingError::ConfirmationMismatch(
                "peer endpoint id does not match reservation".into(),
            ));
        }
        let Some(ref pending_sas) = self.pending_sas else {
            return Err(PendingError::ConfirmationMismatch(
                "no pending SAS recorded".into(),
            ));
        };
        let cleaned: String = expected_sas
            .chars()
            .filter(|ch| *ch != ' ' && *ch != '-')
            .collect();
        if !bool::from(pending_sas.as_bytes().ct_eq(cleaned.as_bytes())) {
            return Err(PendingError::ConfirmationMismatch(
                "SAS confirmation code mismatch".into(),
            ));
        }

        self.status = InviteStatus::Confirmed;
        let expires_at_unix = self.grant_ttl_secs.map(|ttl| now_unix.saturating_add(ttl));

        Ok(PeerGrant {
            peer_eid: reserved_peer,
            label: self.peer_label.clone(),
            scope: self.scope,
            created_at_unix: now_unix,
            expires_at_unix,
            revoked: false,
        })
    }

    /// Locally rejects the invite so it can never be reused.
    pub fn reject_local(&mut self) {
        self.status = InviteStatus::Rejected;
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedInvitesFile {
    version: u8,
    invites: Vec<HostInviteRecord>,
}

/// Crash-safe `0600` disk store for host-side active invite reservations.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct HostInviteStore {
    path: PathBuf,
    invites: Vec<HostInviteRecord>,
}

#[cfg(not(target_arch = "wasm32"))]
impl HostInviteStore {
    /// Loads existing host invite records or starts empty if the file does not exist.
    pub fn load_or_empty(path: impl Into<PathBuf>) -> Result<Self, PendingError> {
        let path = path.into();
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                let raw = read_verified_bytes(&path, true)?;
                let parsed: PersistedInvitesFile = serde_json::from_slice(&raw)?;
                Ok(Self {
                    path,
                    invites: parsed.invites,
                })
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                path,
                invites: Vec::new(),
            }),
            Err(source) => Err(PendingError::Fs(SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })),
        }
    }

    /// Persists all invite records atomically with `0600` permissions.
    pub fn save(&self) -> Result<(), PendingError> {
        let doc = PersistedInvitesFile {
            version: 1,
            invites: self.invites.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;
        write_atomic_0600(&self.path, &bytes)?;
        Ok(())
    }

    /// Registers a newly opened invite and persists immediately.
    pub fn add_invite(&mut self, record: HostInviteRecord) -> Result<(), PendingError> {
        self.invites.push(record);
        self.save()
    }

    /// Finds an invite by matching `presented_token` in constant time, applies reservation,
    /// and persists atomically on state change.
    pub fn reserve_by_token(
        &mut self,
        presented_token: &[u8; 32],
        remote_eid: EndpointId,
        sas_digits: impl Into<String>,
        peer_label: Option<String>,
        now_unix: u64,
    ) -> Result<(String, ReserveOutcome), PendingError> {
        let presented_hash_hex = HEXLOWER.encode(&hash_join_token(presented_token));
        let idx = self
            .invites
            .iter()
            .position(|rec| {
                bool::from(
                    rec.join_token_hash_hex
                        .as_bytes()
                        .ct_eq(presented_hash_hex.as_bytes()),
                )
            })
            .ok_or(PendingError::InvalidJoinToken)?;

        let outcome = self.invites[idx].try_reserve(
            presented_token,
            remote_eid,
            sas_digits,
            peer_label,
            now_unix,
        )?;
        let invite_id = self.invites[idx].invite_id.clone();
        self.save()?;
        Ok((invite_id, outcome))
    }

    /// Confirms a reserved invite locally by `invite_id`, persisting atomically.
    pub fn confirm_local(
        &mut self,
        invite_id: &str,
        expected_peer_eid: &EndpointId,
        expected_sas: &str,
        now_unix: u64,
    ) -> Result<PeerGrant, PendingError> {
        let rec = self
            .invites
            .iter_mut()
            .find(|r| r.invite_id == invite_id)
            .ok_or_else(|| PendingError::UnknownInvite(invite_id.to_string()))?;
        let grant = rec.confirm_local(expected_peer_eid, expected_sas, now_unix)?;
        self.save()?;
        Ok(grant)
    }

    /// Rejects an invite locally by `invite_id`, persisting atomically.
    pub fn reject_local(&mut self, invite_id: &str) -> Result<(), PendingError> {
        let rec = self
            .invites
            .iter_mut()
            .find(|r| r.invite_id == invite_id)
            .ok_or_else(|| PendingError::UnknownInvite(invite_id.to_string()))?;
        rec.reject_local();
        self.save()
    }

    /// Returns all currently open or awaiting-confirmation invites at `now_unix`.
    pub fn active_invites(&self, now_unix: u64) -> Vec<&HostInviteRecord> {
        self.invites
            .iter()
            .filter(|rec| {
                now_unix < rec.expires_at_unix
                    && matches!(rec.status, InviteStatus::Open | InviteStatus::Reserved)
            })
            .collect()
    }

    /// Looks up an invite record matching `presented_token` in constant time without mutating state.
    pub fn find_by_token(&self, presented_token: &[u8; 32]) -> Option<&HostInviteRecord> {
        let presented_hash_hex = HEXLOWER.encode(&hash_join_token(presented_token));
        self.invites.iter().find(|rec| {
            bool::from(
                rec.join_token_hash_hex
                    .as_bytes()
                    .ct_eq(presented_hash_hex.as_bytes()),
            )
        })
    }

    /// Looks up an invite record by `invite_id`.
    pub fn get(&self, invite_id: &str) -> Option<&HostInviteRecord> {
        self.invites.iter().find(|r| r.invite_id == invite_id)
    }
}

fn hash_join_token(token: &[u8; 32]) -> [u8; 32] {
    let digest = Sha256::digest(token);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}
