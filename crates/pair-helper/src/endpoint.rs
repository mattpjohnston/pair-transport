//! `iroh 1.7.0` strict PQ endpoint management, `netwatch` hooks, opt-in mDNS, and stream bridging.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use iroh::endpoint::{Connection, Endpoint, presets};
use iroh::{EndpointAddr, RelayMode, RelayProtocolVersion};
use iroh_base::RelayUrl;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use iroh_relay::tls::CaTlsConfig;
use iroh_relay::{RelayConfig, RelayMap};
use pair_core::grant::{Capability, KnownHostRecord, KnownHostStore, PeerGrant, TrustedPeerStore};
use pair_core::identity::{EndpointId, IdentityKeypair};
use pair_core::invite::{PairInvite, render_ansi_qr};
use pair_core::pending::{HostInviteRecord, HostInviteStore, PendingJoin, ReserveOutcome};
use pair_core::policy::{DevicePolicy, evaluate_optional_policy_file};
use pair_core::pq::{strict_pq_provider, verify_strict_pq_provider};
use pair_core::sas::{SAS_EXPORTER_CONTEXT, SAS_EXPORTER_LABEL, SasCode};
use rustls_pki_types::CertificateDer;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use url::Url;

use crate::protocol::{
    ALPN_PAIR_BARO, ALPN_PAIR_CONTROL, ALPN_PAIR_TUNNEL, BaroFrameRequest, BaroFrameResponse,
    ConfirmPairingParams, JoinParams, JoinResult, OpenPairingParams, OpenPairingResult,
    PendingInviteSummary, RejectPairingParams, RemoteControlRequest, RemoteControlResponse,
    StatusResult, TunnelOpenRequest, TunnelOpenResponse,
};

const MAX_CONTROL_LINE_BYTES: usize = 16 * 1024;
const JOIN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);

/// Local backend target bridged by [`ALPN_PAIR_TUNNEL`].
#[derive(Debug, Clone)]
pub enum LocalServiceTarget {
    /// Loopback TCP address (e.g. `127.0.0.1:8080` for `oap server`).
    LoopbackTcp(SocketAddr),
    /// Local Unix domain socket path (e.g. `barod.sock`).
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

/// Service authorization mapping for tunneled streams.
#[derive(Debug, Clone)]
pub struct RegisteredService {
    /// Logical service name requested by remote peers (e.g. `"oap-http"`, `"oap-worker"`).
    pub name: String,
    /// Required capability checked against the peer's active [`PeerGrant`].
    pub required_capability: Capability,
    /// Local target to splice authenticated streams into.
    pub target: LocalServiceTarget,
}

/// Configuration for [`HelperCore`].
#[derive(Debug, Clone)]
pub struct HelperConfig {
    /// Directory storing `identity.key`, `trusted_peers.json`, `known_hosts.json`,
    /// `host_invites.json`, and `pending_join.json`.
    pub state_dir: PathBuf,
    /// Optional path to OS-protected `device-policy.jsonc`.
    pub policy_path: Option<PathBuf>,
    /// Optional relay URL used for NAT traversal and invite generation.
    pub relay_url: Option<String>,
    /// Optional `rat_v1` relay authorization token for connecting to `relay_url`.
    pub relay_auth_token: Option<String>,
    /// Optional custom CA root certificate DER (e.g. local `pair-relay` dev cert).
    pub relay_ca_cert_der: Option<CertificateDer<'static>>,
    /// Disable direct IP UDP transports so 100% of QUIC packets traverse `relay_url`.
    pub relay_only: bool,
    /// Local services exposed to authorized paired peers over [`ALPN_PAIR_TUNNEL`].
    pub services: Vec<RegisteredService>,
}

/// Errors produced by [`HelperCore`].
#[derive(Debug, Error)]
pub enum HelperError {
    /// Pairing is disabled by device policy.
    #[error("remote pairing disabled by policy: {0}")]
    PolicyDisabled(String),
    /// Operation rejected due to insufficient permissions (`403`).
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    /// Post-quantum provider verification failed.
    #[error(transparent)]
    Pq(#[from] pair_core::pq::PqError),
    /// Identity key error.
    #[error(transparent)]
    Identity(#[from] pair_core::identity::IdentityError),
    /// Invite codec error.
    #[error(transparent)]
    Invite(#[from] pair_core::invite::InviteError),
    /// Pending join / reservation error.
    #[error(transparent)]
    Pending(#[from] pair_core::pending::PendingError),
    /// Trusted peer store error.
    #[error(transparent)]
    Grant(#[from] pair_core::grant::GrantError),
    /// Network or QUIC transport error.
    #[error("transport error: {0}")]
    Transport(String),
    /// Invalid request parameter.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

#[derive(Debug)]
struct ActiveEndpoint {
    endpoint: Endpoint,
    cancel: CancellationToken,
    accept_task: JoinHandle<()>,
}

#[derive(Debug)]
struct PendingDecisionWaiter {
    id: u64,
    tx: oneshot::Sender<RemoteControlResponse>,
}

/// Core pairing helper state shared across UDS handlers and incoming QUIC streams.
///
/// Lock ordering invariant (when acquiring multiple mutexes): `invites` -> `waiters`.
#[derive(Debug)]
pub struct HelperCore {
    config: HelperConfig,
    identity: IdentityKeypair,
    policy: DevicePolicy,
    policy_error: Option<String>,
    /// Inbound peer grants (devices authorized to call *this* host's local services).
    peers: Mutex<TrustedPeerStore>,
    /// Outbound paired hosts (remote hosts *this* client joined; never confers inbound access).
    known_hosts: Mutex<KnownHostStore>,
    invites: Mutex<HostInviteStore>,
    waiters: Mutex<BTreeMap<String, PendingDecisionWaiter>>,
    next_waiter_id: AtomicU64,
    active_connections: Mutex<BTreeMap<EndpointId, Vec<Connection>>>,
    endpoint_slot: AsyncMutex<Option<ActiveEndpoint>>,
}

impl HelperCore {
    /// Initializes helper state from `config` without opening any network sockets while idle.
    pub fn new(config: HelperConfig) -> Result<Arc<Self>, HelperError> {
        let key_path = config.state_dir.join("identity.key");
        let peers_path = config.state_dir.join("trusted_peers.json");
        let known_hosts_path = config.state_dir.join("known_hosts.json");
        let invites_path = config.state_dir.join("host_invites.json");

        let identity = IdentityKeypair::load_or_create(&key_path)?;
        let peers = TrustedPeerStore::load_or_empty(&peers_path)?;
        let known_hosts = KnownHostStore::load_or_empty(&known_hosts_path)?;
        let invites = HostInviteStore::load_or_empty(&invites_path)?;

        let (policy, policy_error) = match &config.policy_path {
            Some(path) => {
                let eval = evaluate_optional_policy_file(path);
                (eval.effective, eval.error.map(|e| e.to_string()))
            }
            None => (DevicePolicy::default_workstation(), None),
        };

        Ok(Arc::new(Self {
            config,
            identity,
            policy,
            policy_error,
            peers: Mutex::new(peers),
            known_hosts: Mutex::new(known_hosts),
            invites: Mutex::new(invites),
            waiters: Mutex::new(BTreeMap::new()),
            next_waiter_id: AtomicU64::new(1),
            active_connections: Mutex::new(BTreeMap::new()),
            endpoint_slot: AsyncMutex::new(None),
        }))
    }

    /// Returns this helper's Ed25519 `EndpointId`.
    pub fn endpoint_id(&self) -> EndpointId {
        self.identity.endpoint_id()
    }

    /// Returns whether the `iroh::Endpoint` is currently online.
    pub async fn is_endpoint_online(&self) -> bool {
        self.endpoint_slot.lock().await.is_some()
    }

    /// Returns the currently bound direct socket addresses if the endpoint is online.
    pub async fn direct_addrs(&self) -> Vec<SocketAddr> {
        let guard = self.endpoint_slot.lock().await;
        match guard.as_ref() {
            Some(active) => active.endpoint.addr().ip_addrs().copied().collect(),
            None => Vec::new(),
        }
    }

    /// Brings the endpoint online at daemon startup if policy permits pairing AND active trusted
    /// peers or open invites already exist on disk; stays 100% idle otherwise.
    pub async fn start_if_active(self: &Arc<Self>) -> Result<bool, HelperError> {
        if !self.policy.remote_pairing_enabled {
            return Ok(false);
        }
        let now = now_unix();
        let has_peers = self.peers.lock().is_ok_and(|p| !p.has_no_active_peers(now));
        let has_invites = self
            .invites
            .lock()
            .is_ok_and(|i| !i.active_invites(now).is_empty());
        if has_peers || has_invites {
            let _ = self.ensure_endpoint_online().await?;
            return Ok(true);
        }
        Ok(false)
    }

    fn enforce_policy_enabled(&self) -> Result<(), HelperError> {
        if !self.policy.remote_pairing_enabled {
            let reason = self
                .policy_error
                .clone()
                .unwrap_or_else(|| "remote_pairing_enabled is false".into());
            return Err(HelperError::PolicyDisabled(reason));
        }
        Ok(())
    }

    fn enforce_relay_url_allowed(&self, candidate: &str) -> Result<(), HelperError> {
        if self.policy.relay_urls.is_empty() {
            return Ok(());
        }
        let candidate_norm = normalize_relay_url(candidate)?;
        let allowed = self.policy.relay_urls.iter().any(|allowed_url| {
            normalize_relay_url(allowed_url).is_ok_and(|norm| norm == candidate_norm)
        });
        if allowed {
            Ok(())
        } else {
            Err(HelperError::PolicyDisabled(format!(
                "relay url `{candidate}` is not allowlisted by device-policy.jsonc"
            )))
        }
    }

    /// Brings the `iroh::Endpoint` online lazily if it is not already running.
    ///
    /// Enforces fail-closed `device-policy.jsonc` before binding any network socket.
    pub async fn ensure_endpoint_online(self: &Arc<Self>) -> Result<Endpoint, HelperError> {
        self.enforce_policy_enabled()?;
        if let Some(ref relay_url_str) = self.config.relay_url {
            self.enforce_relay_url_allowed(relay_url_str)?;
        }

        let mut slot = self.endpoint_slot.lock().await;
        if let Some(active) = slot.as_ref() {
            return Ok(active.endpoint.clone());
        }

        let pq_provider = strict_pq_provider();
        verify_strict_pq_provider(&pq_provider)?;

        let mut builder = Endpoint::builder(presets::Empty)
            .secret_key(self.identity.to_iroh_secret_key())
            .crypto_provider(pq_provider)
            .alpns(vec![
                ALPN_PAIR_CONTROL.to_vec(),
                ALPN_PAIR_BARO.to_vec(),
                ALPN_PAIR_TUNNEL.to_vec(),
            ])
            .min_relay_protocol_version(RelayProtocolVersion::V3);

        if self.config.relay_only {
            builder = builder.clear_ip_transports();
        }

        if let Some(ref relay_url_str) = self.config.relay_url {
            let relay_url: RelayUrl = relay_url_str
                .parse()
                .map_err(|err| HelperError::InvalidRequest(format!("invalid relay_url: {err}")))?;
            let mut relay_cfg = RelayConfig::new(relay_url, None);
            if let Some(ref token) = self.config.relay_auth_token {
                relay_cfg = relay_cfg.with_auth_token(token.clone());
            }
            let relay_map = RelayMap::from_iter([relay_cfg]);
            builder = builder.relay_mode(RelayMode::Custom(relay_map));
        } else {
            builder = builder.relay_mode(RelayMode::Disabled);
        }

        if let Some(ref cert_der) = self.config.relay_ca_cert_der {
            builder = builder.ca_tls_config(CaTlsConfig::custom_roots([cert_der.clone()]));
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|err| HelperError::Transport(err.to_string()))?;

        // Opt-in LAN mDNS discovery ONLY when policy enables it (zero multicast when idle/disabled).
        if self.policy.allow_lan_mdns
            && !self.config.relay_only
            && let Ok(mdns) = MdnsAddressLookup::builder().build(endpoint.id())
            && let Ok(lookup) = endpoint.address_lookup()
        {
            lookup.add(mdns);
        }

        if self.config.relay_url.is_some()
            && tokio::time::timeout(Duration::from_secs(5), endpoint.online())
                .await
                .is_err()
        {
            endpoint.close().await;
            return Err(HelperError::Transport(
                "timed out connecting to configured relay".into(),
            ));
        }

        let cancel = CancellationToken::new();
        let accept_task = spawn_accept_loop(Arc::clone(self), endpoint.clone(), cancel.clone());
        info!(
            eid = %self.endpoint_id().short_id(),
            relay_url = ?self.config.relay_url,
            "pair-helper iroh endpoint online (strict X25519MLKEM768)"
        );

        *slot = Some(ActiveEndpoint {
            endpoint: endpoint.clone(),
            cancel,
            accept_task,
        });
        Ok(endpoint)
    }

    /// Shuts down the `iroh::Endpoint` if active, returning to zero outbound connections.
    pub async fn shutdown_endpoint(&self) {
        let taken = self.endpoint_slot.lock().await.take();
        if let Some(active) = taken {
            active.cancel.cancel();
            active.endpoint.close().await;
            let _ = active.accept_task.await;
            if let Ok(mut conns) = self.active_connections.lock() {
                conns.clear();
            }
            debug!(eid = %self.endpoint_id().short_id(), "pair-helper endpoint shut down (idle)");
        }
    }

    /// Notifies the active `iroh::Endpoint` of an OS network interface or suspend/wake change.
    pub async fn notify_network_change(&self) {
        let endpoint = self
            .endpoint_slot
            .lock()
            .await
            .as_ref()
            .map(|a| a.endpoint.clone());
        if let Some(ep) = endpoint {
            ep.network_change().await;
        }
    }

    /// Returns live status summary for local UDS `status`.
    pub async fn status(&self) -> Result<StatusResult, HelperError> {
        let now = now_unix();
        let endpoint_online = self.is_endpoint_online().await;
        let direct_addrs = self.direct_addrs().await;

        let active_peers = self
            .peers
            .lock()
            .map_err(|_| HelperError::Transport("peers lock poisoned".into()))?
            .active_grants(now)
            .into_iter()
            .map(|g| g.peer_eid)
            .collect();

        let pending_invites = self
            .invites
            .lock()
            .map_err(|_| HelperError::Transport("invites lock poisoned".into()))?
            .active_invites(now)
            .into_iter()
            .map(|rec| PendingInviteSummary {
                invite_id: rec.invite_id.clone(),
                scope: rec.scope,
                reserved_by: rec.reserved_by,
                pending_sas: rec.pending_sas.clone(),
                peer_label: rec.peer_label.clone(),
                expires_at_unix: rec.expires_at_unix,
            })
            .collect();

        Ok(StatusResult {
            endpoint_id: self.endpoint_id(),
            endpoint_online,
            relay_url: self.config.relay_url.clone(),
            direct_addrs,
            policy_enabled: self.policy.remote_pairing_enabled,
            active_peers,
            pending_invites,
        })
    }

    /// Lists outbound paired remote hosts recorded in `known_hosts.json`.
    pub fn known_hosts(&self) -> Result<Vec<KnownHostRecord>, HelperError> {
        Ok(self
            .known_hosts
            .lock()
            .map_err(|_| HelperError::Transport("known_hosts lock poisoned".into()))?
            .all()
            .into_iter()
            .cloned()
            .collect())
    }

    /// Opens a single-use pairing window (local UDS only) after checking fail-closed policy.
    pub async fn open_pairing(
        self: &Arc<Self>,
        params: OpenPairingParams,
    ) -> Result<OpenPairingResult, HelperError> {
        self.enforce_policy_enabled()?;
        if !self.policy.allows_scope(params.scope) {
            return Err(HelperError::PermissionDenied(format!(
                "scope {:?} is disallowed by device-policy.jsonc",
                params.scope
            )));
        }

        let effective_grant_ttl = match (params.grant_ttl_secs, self.policy.max_grant_ttl_secs) {
            (Some(req), Some(max)) => Some(req.min(max)),
            (None, Some(max)) => Some(max),
            (req, None) => req,
        };

        let endpoint = self.ensure_endpoint_online().await?;
        let direct_addrs: Vec<SocketAddr> = endpoint.addr().ip_addrs().copied().collect();

        let now = now_unix();
        let expires_at = now.saturating_add(params.ttl_secs.max(10));
        let relay_url = self
            .config
            .relay_url
            .clone()
            .unwrap_or_else(|| "https://localhost/".to_string());

        let mut invite =
            PairInvite::generate(self.endpoint_id(), &relay_url, expires_at, params.scope)?;
        if let Some(label) = params.host_label {
            invite = invite.with_host_label(label)?;
        }

        let record = HostInviteRecord::open_from_invite(&invite, now, effective_grant_ttl);
        let invite_id = record.invite_id.clone();
        self.invites
            .lock()
            .map_err(|_| HelperError::Transport("invites lock poisoned".into()))?
            .add_invite(record)?;

        let encoded = invite.encode()?;
        let fragment_url = match params.base_fragment_url {
            Some(ref base) => Some(invite.to_fragment_url(base)?),
            None => None,
        };
        let (qr, qr_error) = match (params.terminal_cols, params.terminal_rows) {
            (Some(cols), Some(rows)) => {
                let qr_payload = fragment_url.as_deref().unwrap_or(&encoded);
                match render_ansi_qr(qr_payload, cols, rows) {
                    Ok(rendered) => (Some(rendered), None),
                    Err(err) => (None, Some(err.to_string())),
                }
            }
            _ => (None, None),
        };

        Ok(OpenPairingResult {
            invite_id,
            invite: encoded,
            host_eid: self.endpoint_id(),
            relay_url,
            direct_addrs,
            fragment_url,
            qr,
            qr_error,
        })
    }

    /// Confirms a reserved pairing request strictly via local UDS after verifying 6-digit SAS.
    pub fn confirm_pairing_local(
        &self,
        params: ConfirmPairingParams,
    ) -> Result<PeerGrant, HelperError> {
        self.enforce_policy_enabled()?;
        let now = now_unix();

        // Hold `invites` across waiter removal (lock order: `invites` -> `waiters`) to eliminate
        // missed-wakeup races with `handle_remote_join`.
        let (grant, waiter) = {
            let mut invites = self
                .invites
                .lock()
                .map_err(|_| HelperError::Transport("invites lock poisoned".into()))?;
            let grant =
                invites.confirm_local(&params.invite_id, &params.peer_eid, &params.sas, now)?;
            if !self.policy.allows_scope(grant.scope) {
                return Err(HelperError::PermissionDenied(format!(
                    "scope {:?} is disallowed by device-policy.jsonc",
                    grant.scope
                )));
            }
            let waiter = self
                .waiters
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&params.invite_id));
            (grant, waiter)
        };

        self.peers
            .lock()
            .map_err(|_| HelperError::Transport("peers lock poisoned".into()))?
            .upsert(grant.clone())?;

        if let Some(waiter) = waiter {
            let _ = waiter.tx.send(RemoteControlResponse::JoinDecision {
                invite_id: params.invite_id,
                approved: true,
                scope: Some(grant.scope),
                reason: None,
            });
        }

        Ok(grant)
    }

    /// Rejects a pending pairing invite strictly via local UDS.
    pub async fn reject_pairing_local(
        &self,
        params: RejectPairingParams,
    ) -> Result<(), HelperError> {
        let waiter = {
            let mut invites = self
                .invites
                .lock()
                .map_err(|_| HelperError::Transport("invites lock poisoned".into()))?;
            invites.reject_local(&params.invite_id)?;
            self.waiters
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&params.invite_id))
        };

        if let Some(waiter) = waiter {
            let _ = waiter.tx.send(RemoteControlResponse::JoinDecision {
                invite_id: params.invite_id,
                approved: false,
                scope: None,
                reason: params.reason.or_else(|| Some("rejected locally".into())),
            });
        }

        self.maybe_shutdown_if_idle().await;
        Ok(())
    }

    /// Revokes a paired peer grant, drops all active QUIC connections, and returns to idle if none remain.
    pub async fn revoke_peer_local(&self, peer_eid: EndpointId) -> Result<bool, HelperError> {
        let revoked = self
            .peers
            .lock()
            .map_err(|_| HelperError::Transport("peers lock poisoned".into()))?
            .revoke(&peer_eid)?;

        if let Ok(mut conns) = self.active_connections.lock()
            && let Some(list) = conns.remove(&peer_eid)
        {
            for conn in list {
                conn.close(2u32.into(), b"peer revoked");
            }
        }

        self.maybe_shutdown_if_idle().await;
        Ok(revoked)
    }

    /// Joins a remote host using an out-of-band `pair-invite/1:...` or `#fragment` URL.
    pub async fn join_host(
        self: &Arc<Self>,
        params: JoinParams,
    ) -> Result<JoinResult, HelperError> {
        self.enforce_policy_enabled()?;

        let invite = if params.invite.trim().starts_with("http://")
            || params.invite.trim().starts_with("https://")
        {
            PairInvite::from_fragment_url(&params.invite)?
        } else {
            PairInvite::decode(&params.invite)?
        };

        if !self.policy.allows_scope(invite.scope) {
            return Err(HelperError::PermissionDenied(format!(
                "invite scope {:?} is disallowed by device-policy.jsonc",
                invite.scope
            )));
        }
        let effective_relay = self
            .config
            .relay_url
            .as_deref()
            .unwrap_or(invite.relay_url.as_str());
        self.enforce_relay_url_allowed(effective_relay)?;

        let now = now_unix();
        if invite.is_expired(now) {
            return Err(HelperError::Pending(
                pair_core::pending::PendingError::InviteExpired,
            ));
        }

        // Persist crash-safe PendingJoin BEFORE dialing so restarts reuse our exact EndpointId.
        let pending_path = self.config.state_dir.join("pending_join.json");
        let pending = PendingJoin::from_invite(&invite, self.endpoint_id(), now)?;
        pending.save(&pending_path)?;

        let endpoint = self.ensure_endpoint_online().await?;
        let target_addr = build_endpoint_addr(
            invite.host_eid,
            self.config
                .relay_url
                .as_deref()
                .or(Some(invite.relay_url.as_str())),
            &params.direct_addrs,
            self.config.relay_only,
        )?;

        let conn = endpoint
            .connect(target_addr, ALPN_PAIR_CONTROL)
            .await
            .map_err(|err| HelperError::Transport(format!("connect failed: {err}")))?;

        let local_sas = derive_connection_sas(&conn, &invite.host_eid, &self.endpoint_id())?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| HelperError::Transport(format!("open_bi failed: {err}")))?;

        let req = RemoteControlRequest::Join {
            join_token_hex: HEXLOWER.encode(&invite.join_token),
            peer_label: params.peer_label,
            wait_for_decision: params.wait_for_decision,
        };
        write_json_line(&mut send, &req).await?;

        let mut reader = BufReader::new(&mut recv);
        let (invite_id, host_sas, idempotent_retry) =
            parse_join_pending(&conn, read_json_line(&mut reader).await?)?;

        if !local_sas.verify_constant_time(&host_sas) {
            conn.close(3u32.into(), b"sas mismatch");
            return Err(HelperError::PermissionDenied(
                "TLS EKM SAS mismatch between joiner and host".into(),
            ));
        }

        if !params.wait_for_decision {
            conn.close(0u32.into(), b"join reserved");
            return Ok(JoinResult {
                invite_id,
                host_eid: invite.host_eid,
                sas: local_sas.digits(),
                idempotent_retry,
                approved: None,
                scope: None,
                reason: None,
            });
        }

        let decision: RemoteControlResponse = read_json_line(&mut reader).await?;
        conn.close(0u32.into(), b"join complete");
        self.apply_join_decision(
            decision,
            &pending_path,
            &invite,
            invite_id,
            local_sas.digits(),
            idempotent_retry,
        )
    }

    fn apply_join_decision(
        &self,
        decision: RemoteControlResponse,
        pending_path: &Path,
        invite: &PairInvite,
        invite_id: String,
        sas: String,
        idempotent_retry: bool,
    ) -> Result<JoinResult, HelperError> {
        match decision {
            RemoteControlResponse::JoinDecision {
                invite_id: _,
                approved,
                scope,
                reason,
            } => {
                // Always clear pending_join.json once a terminal decision (approved or rejected) arrives.
                let _ = PendingJoin::clear(pending_path);
                if approved {
                    if let Some(decided_scope) = scope
                        && decided_scope != invite.scope
                    {
                        return Err(HelperError::PermissionDenied(format!(
                            "host returned mismatched scope {decided_scope:?} for {:?} invite",
                            invite.scope
                        )));
                    }
                    // Store outbound host metadata in `known_hosts.json` (NEVER inbound `trusted_peers.json`)
                    // so joining a host cannot grant that host reverse inbound privileges on this device!
                    let record = KnownHostRecord {
                        host_eid: invite.host_eid,
                        label: invite.host_label.clone(),
                        granted_scope: invite.scope,
                        relay_url: invite.relay_url.clone(),
                        paired_at_unix: now_unix(),
                    };
                    self.known_hosts
                        .lock()
                        .map_err(|_| HelperError::Transport("known_hosts lock poisoned".into()))?
                        .upsert(record)?;
                }
                Ok(JoinResult {
                    invite_id,
                    host_eid: invite.host_eid,
                    sas,
                    idempotent_retry,
                    approved: Some(approved),
                    scope: if approved { Some(invite.scope) } else { None },
                    reason,
                })
            }
            RemoteControlResponse::Error {
                status,
                code,
                message,
            } => Err(map_remote_error(status, &code, &message)),
            other @ RemoteControlResponse::JoinPending { .. } => Err(HelperError::Transport(
                format!("unexpected decision reply: {other:?}"),
            )),
        }
    }

    /// Sends a capability-checked Baro control frame to a paired peer over [`ALPN_PAIR_BARO`].
    pub async fn send_baro_request(
        self: &Arc<Self>,
        peer_eid: EndpointId,
        op: String,
        direct_addrs: &[SocketAddr],
    ) -> Result<BaroFrameResponse, HelperError> {
        self.enforce_policy_enabled()?;
        let endpoint = self.ensure_endpoint_online().await?;
        let target_addr = build_endpoint_addr(
            peer_eid,
            self.config.relay_url.as_deref(),
            direct_addrs,
            self.config.relay_only,
        )?;
        let conn = endpoint
            .connect(target_addr, ALPN_PAIR_BARO)
            .await
            .map_err(|err| HelperError::Transport(format!("baro connect failed: {err}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| HelperError::Transport(format!("open_bi failed: {err}")))?;
        write_json_line(&mut send, &BaroFrameRequest { op }).await?;
        let _ = send.finish();

        let mut reader = BufReader::new(&mut recv);
        let resp: BaroFrameResponse = read_json_line(&mut reader).await?;
        conn.close(0u32.into(), b"done");
        Ok(resp)
    }

    /// Sends an intentionally unauthorized remote confirmation request to prove `403` enforcement.
    pub async fn attempt_remote_confirm(
        self: &Arc<Self>,
        host_eid: EndpointId,
        invite_id: String,
        peer_eid: EndpointId,
        sas: String,
        direct_addrs: &[SocketAddr],
    ) -> Result<RemoteControlResponse, HelperError> {
        self.enforce_policy_enabled()?;
        let endpoint = self.ensure_endpoint_online().await?;
        let target_addr = build_endpoint_addr(
            host_eid,
            self.config.relay_url.as_deref(),
            direct_addrs,
            self.config.relay_only,
        )?;
        let conn = endpoint
            .connect(target_addr, ALPN_PAIR_CONTROL)
            .await
            .map_err(|err| HelperError::Transport(format!("control connect failed: {err}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| HelperError::Transport(format!("open_bi failed: {err}")))?;
        write_json_line(
            &mut send,
            &RemoteControlRequest::ConfirmPairing {
                invite_id,
                peer_eid,
                sas,
            },
        )
        .await?;
        let _ = send.finish();
        let mut reader = BufReader::new(&mut recv);
        let resp: RemoteControlResponse = read_json_line(&mut reader).await?;
        conn.close(0u32.into(), b"done");
        Ok(resp)
    }

    /// Opens an authenticated raw bidirectional tunnel to `peer_eid`/`service` over [`ALPN_PAIR_TUNNEL`].
    pub async fn open_tunnel(
        self: &Arc<Self>,
        peer_eid: EndpointId,
        service: String,
        direct_addrs: &[SocketAddr],
    ) -> Result<
        (
            Connection,
            iroh::endpoint::SendStream,
            iroh::endpoint::RecvStream,
        ),
        HelperError,
    > {
        self.enforce_policy_enabled()?;
        let endpoint = self.ensure_endpoint_online().await?;
        let target_addr = build_endpoint_addr(
            peer_eid,
            self.config.relay_url.as_deref(),
            direct_addrs,
            self.config.relay_only,
        )?;
        let conn = endpoint
            .connect(target_addr, ALPN_PAIR_TUNNEL)
            .await
            .map_err(|err| HelperError::Transport(format!("tunnel connect failed: {err}")))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| HelperError::Transport(format!("open_bi failed: {err}")))?;
        write_json_line(&mut send, &TunnelOpenRequest { service }).await?;

        let resp: TunnelOpenResponse = read_json_line_unbuffered(&mut recv).await?;
        if !resp.ok {
            conn.close(1u32.into(), b"tunnel rejected");
            return Err(HelperError::PermissionDenied(resp.error.unwrap_or_else(
                || format!("tunnel denied with status {}", resp.status),
            )));
        }

        Ok((conn, send, recv))
    }

    async fn maybe_shutdown_if_idle(&self) {
        let now = now_unix();
        let no_peers = self.peers.lock().is_ok_and(|p| p.has_no_active_peers(now));
        let no_invites = self
            .invites
            .lock()
            .is_ok_and(|i| i.active_invites(now).is_empty());
        if no_peers && no_invites {
            self.shutdown_endpoint().await;
        }
    }

    fn lookup_active_authorized_grant(&self, remote_eid: &EndpointId) -> Option<PeerGrant> {
        if !self.policy.remote_pairing_enabled {
            return None;
        }
        let now = now_unix();
        let grant = self.peers.lock().ok()?.get_active(remote_eid, now)?.clone();
        self.policy.allows_scope(grant.scope).then_some(grant)
    }

    fn track_connection(self: &Arc<Self>, peer_eid: EndpointId, conn: Connection) -> ConnGuard {
        let stable_id = conn.stable_id();
        if let Ok(mut map) = self.active_connections.lock() {
            map.entry(peer_eid).or_default().push(conn);
        }
        ConnGuard {
            core: Arc::clone(self),
            peer_eid,
            stable_id,
        }
    }

    fn untrack_connection(&self, peer_eid: &EndpointId, stable_id: usize) {
        if let Ok(mut map) = self.active_connections.lock()
            && let Some(list) = map.get_mut(peer_eid)
        {
            list.retain(|c| c.stable_id() != stable_id);
            if list.is_empty() {
                map.remove(peer_eid);
            }
        }
    }
}

/// RAII guard removing a closed incoming QUIC connection from `active_connections`.
struct ConnGuard {
    core: Arc<HelperCore>,
    peer_eid: EndpointId,
    stable_id: usize,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.core.untrack_connection(&self.peer_eid, self.stable_id);
    }
}

fn spawn_accept_loop(
    core: Arc<HelperCore>,
    endpoint: Endpoint,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };
                    let core = Arc::clone(&core);
                    tokio::spawn(async move {
                        let Ok(connecting) = incoming.accept() else {
                            return;
                        };
                        let Ok(conn) = connecting.await else {
                            return;
                        };
                        handle_incoming_connection(core, conn).await;
                    });
                }
            }
        }
    })
}

async fn handle_incoming_connection(core: Arc<HelperCore>, conn: Connection) {
    if !core.policy.remote_pairing_enabled {
        conn.close(1u32.into(), b"policy disabled");
        return;
    }
    let alpn = conn.alpn().to_vec();
    let remote_eid = EndpointId::from_iroh(conn.remote_id());
    let _guard = core.track_connection(remote_eid, conn.clone());

    if alpn == ALPN_PAIR_CONTROL {
        handle_control_connection(core, conn, remote_eid).await;
    } else if alpn == ALPN_PAIR_BARO {
        handle_baro_connection(core, conn, remote_eid).await;
    } else if alpn == ALPN_PAIR_TUNNEL {
        handle_tunnel_connection(core, conn, remote_eid).await;
    } else {
        conn.close(1u32.into(), b"unknown alpn");
    }
}

async fn handle_control_connection(
    core: Arc<HelperCore>,
    conn: Connection,
    remote_eid: EndpointId,
) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let mut reader = BufReader::new(&mut recv);
    let req: RemoteControlRequest = match read_json_line(&mut reader).await {
        Ok(req) => req,
        Err(err) => {
            send_control_error(&mut send, 400, "bad_request", err.to_string()).await;
            return;
        }
    };

    match req {
        // HARD SECURITY INVARIANT: Pairing confirmation is STRICTLY local UDS/pipe only!
        RemoteControlRequest::ConfirmPairing { .. } => {
            warn!(
                peer = %remote_eid.short_id(),
                "rejected remote pairing confirmation attempt with 403"
            );
            send_control_error(
                &mut send,
                403,
                "permission_denied",
                "pairing confirmation is strictly local-only",
            )
            .await;
            conn.closed().await;
        }
        RemoteControlRequest::Join {
            join_token_hex,
            peer_label,
            wait_for_decision,
        } => {
            handle_remote_join(
                core,
                conn,
                send,
                remote_eid,
                &join_token_hex,
                peer_label,
                wait_for_decision,
            )
            .await;
        }
    }
}

async fn send_control_error(
    send: &mut iroh::endpoint::SendStream,
    status: u16,
    code: &str,
    message: impl Into<String>,
) {
    let _ = write_json_line(
        send,
        &RemoteControlResponse::Error {
            status,
            code: code.to_string(),
            message: message.into(),
        },
    )
    .await;
    let _ = send.finish();
}

async fn handle_remote_join(
    core: Arc<HelperCore>,
    conn: Connection,
    mut send: iroh::endpoint::SendStream,
    remote_eid: EndpointId,
    join_token_hex: &str,
    peer_label: Option<String>,
    wait_for_decision: bool,
) {
    if !core.policy.remote_pairing_enabled {
        send_control_error(
            &mut send,
            403,
            "policy_disabled",
            "remote pairing disabled by device policy",
        )
        .await;
        conn.closed().await;
        return;
    }

    let Some(token_bytes): Option<[u8; 32]> = HEXLOWER
        .decode(join_token_hex.trim().to_ascii_lowercase().as_bytes())
        .ok()
        .and_then(|v| v.try_into().ok())
    else {
        send_control_error(
            &mut send,
            400,
            "invalid_token",
            "join_token_hex must be 64 hex chars",
        )
        .await;
        return;
    };

    let sas = match derive_connection_sas(&conn, &core.endpoint_id(), &remote_eid) {
        Ok(sas) => sas,
        Err(err) => {
            send_control_error(&mut send, 500, "ekm_error", err.to_string()).await;
            return;
        }
    };

    let reservation = reserve_and_register_waiter(
        &core,
        &token_bytes,
        remote_eid,
        sas.digits(),
        peer_label,
        wait_for_decision,
    );

    let (invite_id, outcome, waiter_rx) = match reservation {
        Ok(tuple) => tuple,
        Err(err) => {
            let status = match err {
                pair_core::pending::PendingError::InviteAlreadyUsed => 409,
                pair_core::pending::PendingError::InviteExpired => 410,
                _ => 403,
            };
            send_control_error(&mut send, status, "join_rejected", err.to_string()).await;
            conn.closed().await;
            return;
        }
    };

    let pending_msg = RemoteControlResponse::JoinPending {
        invite_id: invite_id.clone(),
        sas: sas.digits(),
        idempotent_retry: outcome == ReserveOutcome::IdempotentRetry,
    };
    if write_json_line(&mut send, &pending_msg).await.is_err() {
        if let Some((waiter_id, _)) = waiter_rx {
            cleanup_waiter(&core, &invite_id, waiter_id);
        }
        return;
    }

    if let Some((waiter_id, rx)) = waiter_rx {
        tokio::select! {
            _ = conn.closed() => {
                cleanup_waiter(&core, &invite_id, waiter_id);
                return;
            }
            res = tokio::time::timeout(JOIN_CONFIRM_TIMEOUT, rx) => {
                cleanup_waiter(&core, &invite_id, waiter_id);
                match res {
                    Ok(Ok(decision)) => {
                        let _ = write_json_line(&mut send, &decision).await;
                    }
                    _ => {
                        let _ = write_json_line(
                            &mut send,
                            &RemoteControlResponse::JoinDecision {
                                invite_id,
                                approved: false,
                                scope: None,
                                reason: Some("confirmation timed out".into()),
                            },
                        )
                        .await;
                    }
                }
            }
        }
    }
    let _ = send.finish();
    conn.closed().await;
}

type WaiterRegistration = (
    String,
    ReserveOutcome,
    Option<(u64, oneshot::Receiver<RemoteControlResponse>)>,
);

/// Reserves the invite and registers the decision waiter while holding `core.invites`
/// (preserving lock order `invites` -> `waiters`) to prevent missed-wakeup races.
fn reserve_and_register_waiter(
    core: &HelperCore,
    token_bytes: &[u8; 32],
    remote_eid: EndpointId,
    sas_digits: String,
    peer_label: Option<String>,
    wait_for_decision: bool,
) -> Result<WaiterRegistration, pair_core::pending::PendingError> {
    let mut invites = core.invites.lock().map_err(|_| {
        pair_core::pending::PendingError::ConfirmationMismatch("invites lock poisoned".into())
    })?;
    let (invite_id, outcome) =
        invites.reserve_by_token(token_bytes, remote_eid, sas_digits, peer_label, now_unix())?;
    let rx = if wait_for_decision {
        let waiter_id = core.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut waiters) = core.waiters.lock() {
            waiters.insert(
                invite_id.clone(),
                PendingDecisionWaiter { id: waiter_id, tx },
            );
        }
        Some((waiter_id, rx))
    } else {
        None
    };
    Ok((invite_id, outcome, rx))
}

fn cleanup_waiter(core: &HelperCore, invite_id: &str, waiter_id: u64) {
    if let Ok(mut waiters) = core.waiters.lock()
        && waiters.get(invite_id).is_some_and(|w| w.id == waiter_id)
    {
        waiters.remove(invite_id);
    }
}

async fn handle_baro_connection(core: Arc<HelperCore>, conn: Connection, remote_eid: EndpointId) {
    if core.lookup_active_authorized_grant(&remote_eid).is_none() {
        if let Ok((mut send, _recv)) = conn.accept_bi().await {
            let _ = write_json_line(
                &mut send,
                &BaroFrameResponse {
                    ok: false,
                    status: 403,
                    payload: None,
                    error: Some("permission_denied: peer not authorized".into()),
                },
            )
            .await;
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
        }
        conn.close(1u32.into(), b"unauthorized");
        return;
    }

    while let Ok((send, recv)) = conn.accept_bi().await {
        let stream_core = Arc::clone(&core);
        tokio::spawn(async move {
            handle_baro_stream(stream_core, remote_eid, send, recv).await;
        });
    }
}

async fn handle_baro_stream(
    core: Arc<HelperCore>,
    remote_eid: EndpointId,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) {
    let mut reader = BufReader::new(&mut recv);
    let req: BaroFrameRequest = match read_json_line(&mut reader).await {
        Ok(req) => req,
        Err(err) => {
            let _ = write_json_line(
                &mut send,
                &BaroFrameResponse {
                    ok: false,
                    status: 400,
                    payload: None,
                    error: Some(err.to_string()),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    };

    let Some(grant) = core.lookup_active_authorized_grant(&remote_eid) else {
        let _ = write_json_line(
            &mut send,
            &BaroFrameResponse {
                ok: false,
                status: 403,
                payload: None,
                error: Some("permission_denied: peer grant inactive or revoked".into()),
            },
        )
        .await;
        let _ = send.finish();
        return;
    };

    let required = match req.op.as_str() {
        "snapshot" => Some(Capability::BaroReadTelemetry),
        "request_backfill" => Some(Capability::BaroRequestBackfill),
        "shutdown" => Some(Capability::BaroShutdown),
        _ => None,
    };

    let now = now_unix();
    let resp = match required {
        Some(cap) if grant.authorizes(cap, now) => BaroFrameResponse {
            ok: true,
            status: 200,
            payload: Some(serde_json::json!({
                "op": req.op,
                "host_eid": core.endpoint_id().to_hex(),
                "scope": grant.scope,
            })),
            error: None,
        },
        Some(Capability::BaroShutdown) => BaroFrameResponse {
            ok: false,
            status: 403,
            payload: None,
            error: Some(format!(
                "permission_denied: {:?} scope forbids Shutdown",
                grant.scope
            )),
        },
        _ => BaroFrameResponse {
            ok: false,
            status: 403,
            payload: None,
            error: Some(format!("permission_denied: op `{}` not permitted", req.op)),
        },
    };

    let _ = write_json_line(&mut send, &resp).await;
    let _ = send.finish();
}

async fn handle_tunnel_connection(core: Arc<HelperCore>, conn: Connection, remote_eid: EndpointId) {
    if core.lookup_active_authorized_grant(&remote_eid).is_none() {
        if let Ok((mut send, _recv)) = conn.accept_bi().await {
            send_tunnel_error(&mut send, 403, "permission_denied: peer not authorized").await;
            let _ = tokio::time::timeout(Duration::from_millis(250), send.stopped()).await;
        }
        conn.close(1u32.into(), b"unauthorized");
        return;
    }

    while let Ok((send, recv)) = conn.accept_bi().await {
        let stream_core = Arc::clone(&core);
        tokio::spawn(async move {
            handle_tunnel_stream(stream_core, remote_eid, send, recv).await;
        });
    }
}

async fn handle_tunnel_stream(
    core: Arc<HelperCore>,
    remote_eid: EndpointId,
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) {
    let open_req: TunnelOpenRequest = match read_json_line_unbuffered(&mut recv).await {
        Ok(req) => req,
        Err(err) => {
            send_tunnel_error(&mut send, 400, err.to_string()).await;
            return;
        }
    };

    let Some(active_grant) = core.lookup_active_authorized_grant(&remote_eid) else {
        send_tunnel_error(&mut send, 403, "permission_denied: peer not authorized").await;
        return;
    };

    let Some(service) = core
        .config
        .services
        .iter()
        .find(|s| s.name == open_req.service)
        .cloned()
    else {
        send_tunnel_error(
            &mut send,
            404,
            format!("unknown service `{}`", open_req.service),
        )
        .await;
        return;
    };

    if !active_grant.authorizes(service.required_capability, now_unix()) {
        send_tunnel_error(
            &mut send,
            403,
            format!(
                "permission_denied: scope {:?} lacks {:?} for service `{}`",
                active_grant.scope, service.required_capability, service.name
            ),
        )
        .await;
        return;
    }

    splice_local_service(service.target, send, recv).await;
}

async fn send_tunnel_error(
    send: &mut iroh::endpoint::SendStream,
    status: u16,
    error: impl Into<String>,
) {
    let _ = write_json_line(
        send,
        &TunnelOpenResponse {
            ok: false,
            status,
            error: Some(error.into()),
        },
    )
    .await;
    let _ = send.finish();
}

async fn splice_local_service(
    target: LocalServiceTarget,
    mut send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) {
    match target {
        LocalServiceTarget::LoopbackTcp(addr) => match TcpStream::connect(addr).await {
            Ok(mut local_tcp) => {
                if write_json_line(
                    &mut send,
                    &TunnelOpenResponse {
                        ok: true,
                        status: 200,
                        error: None,
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
                let mut quic_duplex = tokio::io::join(recv, send);
                let _ = tokio::io::copy_bidirectional(&mut quic_duplex, &mut local_tcp).await;
            }
            Err(err) => {
                send_tunnel_error(
                    &mut send,
                    502,
                    format!("failed to connect local target {addr}: {err}"),
                )
                .await;
            }
        },
        #[cfg(unix)]
        LocalServiceTarget::UnixSocket(path) => match UnixStream::connect(&path).await {
            Ok(mut local_uds) => {
                if write_json_line(
                    &mut send,
                    &TunnelOpenResponse {
                        ok: true,
                        status: 200,
                        error: None,
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
                let mut quic_duplex = tokio::io::join(recv, send);
                let _ = tokio::io::copy_bidirectional(&mut quic_duplex, &mut local_uds).await;
            }
            Err(err) => {
                send_tunnel_error(
                    &mut send,
                    502,
                    format!("failed to connect local uds {}: {err}", path.display()),
                )
                .await;
            }
        },
    }
}

fn parse_join_pending(
    conn: &Connection,
    first: RemoteControlResponse,
) -> Result<(String, String, bool), HelperError> {
    match first {
        RemoteControlResponse::JoinPending {
            invite_id,
            sas,
            idempotent_retry,
        } => Ok((invite_id, sas, idempotent_retry)),
        RemoteControlResponse::Error {
            status,
            code,
            message,
        } => {
            conn.close(1u32.into(), b"join rejected");
            Err(map_remote_error(status, &code, &message))
        }
        other @ RemoteControlResponse::JoinDecision { .. } => Err(HelperError::Transport(format!(
            "unexpected control reply: {other:?}"
        ))),
    }
}

fn map_remote_error(status: u16, code: &str, message: &str) -> HelperError {
    if status == 403 {
        HelperError::PermissionDenied(format!("{code}: {message}"))
    } else {
        HelperError::Transport(format!("{status} {code}: {message}"))
    }
}

/// Derives the 6-digit SAS directly from the established QUIC TLS 1.3 connection EKM.
pub fn derive_connection_sas(
    conn: &Connection,
    host_eid: &EndpointId,
    client_eid: &EndpointId,
) -> Result<SasCode, HelperError> {
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, SAS_EXPORTER_LABEL, SAS_EXPORTER_CONTEXT)
        .map_err(|err| HelperError::Transport(format!("TLS EKM export failed: {err:?}")))?;
    Ok(SasCode::derive_from_ekm(&ekm, host_eid, client_eid))
}

fn normalize_relay_url(raw: &str) -> Result<String, HelperError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|err| HelperError::InvalidRequest(format!("invalid relay url `{raw}`: {err}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| HelperError::InvalidRequest(format!("relay url `{raw}` missing host")))?
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);
    Ok(format!("{}://{host}:{port}", parsed.scheme()))
}

fn build_endpoint_addr(
    target_eid: EndpointId,
    relay_url: Option<&str>,
    direct_addrs: &[SocketAddr],
    relay_only: bool,
) -> Result<EndpointAddr, HelperError> {
    let iroh_id = target_eid.to_iroh()?;
    let mut addr = EndpointAddr::from(iroh_id);
    if !relay_only {
        for sock in direct_addrs {
            addr = addr.with_ip_addr(*sock);
        }
    }
    if let Some(relay_str) = relay_url {
        let parsed: RelayUrl = relay_str
            .parse()
            .map_err(|err| HelperError::InvalidRequest(format!("invalid relay url: {err}")))?;
        addr = addr.with_relay_url(parsed);
    }
    Ok(addr)
}

pub(crate) async fn write_json_line<W, T>(writer: &mut W, value: &T) -> Result<(), HelperError>
where
    W: AsyncWrite + Unpin,
    T: serde::Serialize,
{
    let mut bytes = serde_json::to_vec(value)
        .map_err(|err| HelperError::InvalidRequest(format!("json encode: {err}")))?;
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .await
        .map_err(|err| HelperError::Transport(format!("write failed: {err}")))?;
    writer
        .flush()
        .await
        .map_err(|err| HelperError::Transport(format!("flush failed: {err}")))?;
    Ok(())
}

pub(crate) async fn read_json_line<R, T>(reader: &mut BufReader<R>) -> Result<T, HelperError>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut line = Vec::new();
    let mut limited = reader.take((MAX_CONTROL_LINE_BYTES + 1) as u64);
    let n = limited
        .read_until(b'\n', &mut line)
        .await
        .map_err(|err| HelperError::Transport(format!("read failed: {err}")))?;
    if n == 0 {
        return Err(HelperError::Transport("unexpected EOF".into()));
    }
    if line.len() > MAX_CONTROL_LINE_BYTES {
        return Err(HelperError::InvalidRequest(
            "control message exceeds 16 KiB limit".into(),
        ));
    }
    serde_json::from_slice(&line)
        .map_err(|err| HelperError::InvalidRequest(format!("invalid json: {err}")))
}

/// Reads a single newline-delimited JSON line without buffering past `\n`,
/// preserving every subsequent byte intact for raw bidirectional stream splicing.
pub(crate) async fn read_json_line_unbuffered<R, T>(reader: &mut R) -> Result<T, HelperError>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut line = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        let n = reader
            .read(&mut byte)
            .await
            .map_err(|err| HelperError::Transport(format!("read failed: {err}")))?;
        if n == 0 {
            return Err(HelperError::Transport("unexpected EOF".into()));
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if line.len() > MAX_CONTROL_LINE_BYTES {
            return Err(HelperError::InvalidRequest(
                "header line exceeds 16 KiB limit".into(),
            ));
        }
    }
    serde_json::from_slice(&line)
        .map_err(|err| HelperError::InvalidRequest(format!("invalid json: {err}")))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
