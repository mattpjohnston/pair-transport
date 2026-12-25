//! `iroh 1.7.0` strict PQ endpoint management, `netwatch` hooks, opt-in mDNS, and stream bridging.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use iroh::endpoint::{Connection, Endpoint, presets};
use iroh::{EndpointAddr, RelayMode, RelayProtocolVersion};
use iroh_base::RelayUrl;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use iroh_relay::tls::CaTlsConfig;
use iroh_relay::{RelayConfig, RelayMap};
use pair_core::fs_secure::{SecureFsError, read_secret_file_0600};
use pair_core::grant::{Capability, KnownHostRecord, KnownHostStore, PeerGrant, TrustedPeerStore};
use pair_core::identity::{EndpointId, IdentityKeypair};
use pair_core::invite::{MAX_DIRECT_ADDRS, PairInvite, render_ansi_qr, validate_direct_addr};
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
    RetargetServiceParams, RetargetServiceResult, StatusResult, TunnelOpenRequest,
    TunnelOpenResponse,
};

const MAX_CONTROL_LINE_BYTES: usize = 16 * 1024;
const MAX_RELAY_AUTH_TOKEN_BYTES: usize = 16 * 1024;
const JOIN_CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);
const REJECT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
const REJECT_CLOSE_GRACE: Duration = Duration::from_millis(500);
const REVOKE_CLOSE_GRACE: Duration = Duration::from_millis(100);
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const REVOKED_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
const CLOSE_CODE_REVOKED: u32 = 2;
const POLICY_WATCH_INTERVAL: Duration = Duration::from_millis(250);

/// Local backend target bridged by [`ALPN_PAIR_TUNNEL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalServiceTarget {
    /// Loopback TCP address (e.g. `127.0.0.1:8080` for `oap server`).
    LoopbackTcp(SocketAddr),
    /// Loopback TCP address authenticated with a 32-byte raw preface read from `token_file`.
    AuthenticatedLoopbackTcp {
        /// Loopback TCP socket address (e.g. `127.0.0.1:54321`).
        addr: SocketAddr,
        /// Absolute path to a symlink-free owner-only file containing 64 hex characters (32 bytes).
        token_file: PathBuf,
    },
    /// Local Unix domain socket path (e.g. `barod.sock`).
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

impl LocalServiceTarget {
    /// Formats this service target using canonical CLI / RPC notation.
    pub fn to_target_string(&self) -> String {
        match self {
            Self::LoopbackTcp(addr) => addr.to_string(),
            Self::AuthenticatedLoopbackTcp { addr, token_file } => {
                format!("tcp-auth:{addr};token_file={}", token_file.display())
            }
            #[cfg(unix)]
            Self::UnixSocket(path) => format!("unix:{}", path.display()),
        }
    }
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

/// Parses a `--service` CLI specification (`name=capability=target`) where `target` is either a
/// loopback TCP address (`127.0.0.1:port` / `[::1]:port`) or a Unix domain socket
/// (`unix:/abs/path/to.sock` on Unix).
pub fn parse_service_spec(spec: &str) -> Result<RegisteredService, HelperError> {
    let mut parts = spec.splitn(3, '=');
    let name = parts
        .next()
        .filter(|s| !s.is_empty() && s.trim() == *s)
        .ok_or_else(|| {
            HelperError::InvalidRequest(format!("invalid --service `{spec}`: missing name"))
        })?;
    let cap_str = parts.next().filter(|s| !s.is_empty()).ok_or_else(|| {
        HelperError::InvalidRequest(format!("invalid --service `{spec}`: missing capability"))
    })?;
    let target_str = parts.next().filter(|s| !s.is_empty()).ok_or_else(|| {
        HelperError::InvalidRequest(format!("invalid --service `{spec}`: missing target"))
    })?;

    let required_capability: Capability =
        serde_json::from_value(serde_json::Value::String(cap_str.to_string())).map_err(|err| {
            HelperError::InvalidRequest(format!("unknown capability `{cap_str}`: {err}"))
        })?;
    let target = parse_service_target(target_str)?;

    Ok(RegisteredService {
        name: name.to_string(),
        required_capability,
        target,
    })
}

/// Parses and validates a local service target string (`127.0.0.1:port`, `[::1]:port`,
/// `tcp-auth:127.0.0.1:port;token_file=/abs/path`, or `unix:/abs/path/to.sock` on Unix).
pub fn parse_service_target(target_str: &str) -> Result<LocalServiceTarget, HelperError> {
    if target_str.is_empty() {
        return Err(HelperError::InvalidRequest(
            "service target must not be empty".into(),
        ));
    }

    if let Some(rest) = target_str.strip_prefix("tcp-auth:") {
        let Some((addr_str, path_str)) = rest.split_once(";token_file=") else {
            return Err(HelperError::InvalidRequest(format!(
                "invalid tcp-auth target `{target_str}`: expected tcp-auth:host:port;token_file=/abs/path"
            )));
        };
        if path_str.is_empty() || path_str.contains('\0') {
            return Err(HelperError::InvalidRequest(
                "tcp-auth token_file must be non-empty and contain no NUL bytes".into(),
            ));
        }
        let addr: SocketAddr = addr_str.parse().map_err(|err| {
            HelperError::InvalidRequest(format!(
                "invalid tcp-auth address `{addr_str}`: expected loopback host:port ({err})"
            ))
        })?;
        let target = LocalServiceTarget::AuthenticatedLoopbackTcp {
            addr,
            token_file: PathBuf::from(path_str),
        };
        validate_service_target(&target)?;
        return Ok(target);
    }

    if let Some(raw_path) = target_str.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            if raw_path.is_empty() {
                return Err(HelperError::InvalidRequest(
                    "unix service target path must not be empty".into(),
                ));
            }
            if raw_path.contains('\0') {
                return Err(HelperError::InvalidRequest(
                    "unix service target path must not contain NUL bytes".into(),
                ));
            }
            let target = LocalServiceTarget::UnixSocket(PathBuf::from(raw_path));
            validate_service_target(&target)?;
            return Ok(target);
        }
        #[cfg(not(unix))]
        {
            let _ = raw_path;
            return Err(HelperError::InvalidRequest(
                "unix: service targets are only supported on Unix platforms".into(),
            ));
        }
    }

    let addr: SocketAddr = target_str.parse().map_err(|err| {
        HelperError::InvalidRequest(format!(
            "invalid service target `{target_str}`: expected loopback host:port or unix:/abs/path ({err})"
        ))
    })?;
    let target = LocalServiceTarget::LoopbackTcp(addr);
    validate_service_target(&target)?;
    Ok(target)
}

/// Validates security invariants for a [`LocalServiceTarget`] before registering or retargeting it.
pub fn validate_service_target(target: &LocalServiceTarget) -> Result<(), HelperError> {
    match target {
        LocalServiceTarget::LoopbackTcp(addr) => {
            if !addr.ip().is_loopback() {
                return Err(HelperError::InvalidRequest(format!(
                    "service target `{addr}` must be a loopback address"
                )));
            }
            if addr.port() == 0 {
                return Err(HelperError::InvalidRequest(format!(
                    "service target `{addr}` must specify a non-zero port"
                )));
            }
            Ok(())
        }
        LocalServiceTarget::AuthenticatedLoopbackTcp { addr, token_file } => {
            if !addr.ip().is_loopback() {
                return Err(HelperError::InvalidRequest(format!(
                    "service target `{addr}` must be a loopback address"
                )));
            }
            if addr.port() == 0 {
                return Err(HelperError::InvalidRequest(format!(
                    "service target `{addr}` must specify a non-zero port"
                )));
            }
            if !token_file.is_absolute() {
                return Err(HelperError::InvalidRequest(format!(
                    "tcp-auth token_file `{}` must be an absolute path",
                    token_file.display()
                )));
            }
            match std::fs::symlink_metadata(token_file) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(HelperError::PermissionDenied(format!(
                            "refusing tcp-auth token_file symlink `{}`",
                            token_file.display()
                        )));
                    }
                    if !meta.file_type().is_file() {
                        return Err(HelperError::InvalidRequest(format!(
                            "tcp-auth token_file `{}` is not a regular file",
                            token_file.display()
                        )));
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = meta.permissions().mode() & 0o777;
                        if (mode & 0o077) != 0 {
                            return Err(HelperError::PermissionDenied(format!(
                                "insecure permissions {mode:#o} on tcp-auth token_file `{}`",
                                token_file.display()
                            )));
                        }
                    }
                    Ok(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(HelperError::PermissionDenied(format!(
                    "cannot inspect tcp-auth token_file `{}`: {err}",
                    token_file.display()
                ))),
            }
        }
        #[cfg(unix)]
        LocalServiceTarget::UnixSocket(path) => {
            use std::os::unix::fs::FileTypeExt;
            if !path.is_absolute() {
                return Err(HelperError::InvalidRequest(format!(
                    "unix service target `{}` must be an absolute path",
                    path.display()
                )));
            }
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(HelperError::PermissionDenied(format!(
                            "refusing unix service target symlink `{}`",
                            path.display()
                        )));
                    }
                    if !meta.file_type().is_socket() {
                        return Err(HelperError::InvalidRequest(format!(
                            "unix service target `{}` exists and is not a unix socket",
                            path.display()
                        )));
                    }
                    Ok(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(HelperError::PermissionDenied(format!(
                    "cannot inspect unix service target `{}`: {err}",
                    path.display()
                ))),
            }
        }
    }
}

/// Resolves a `rat_v1` relay auth token from at most one mutually exclusive source:
/// direct CLI value, named environment variable, or `0600` symlink-free file.
pub fn load_relay_auth_token(
    direct: Option<&str>,
    env_var: Option<&str>,
    file_path: Option<&Path>,
) -> Result<Option<String>, HelperError> {
    load_relay_auth_token_with_env(direct, env_var, file_path, |name| std::env::var(name))
}

/// Like [`load_relay_auth_token`], with an injectable environment lookup for safe unit testing.
pub fn load_relay_auth_token_with_env<F>(
    direct: Option<&str>,
    env_var: Option<&str>,
    file_path: Option<&Path>,
    lookup_env: F,
) -> Result<Option<String>, HelperError>
where
    F: FnOnce(&str) -> Result<String, std::env::VarError>,
{
    let provided = usize::from(direct.is_some())
        + usize::from(env_var.is_some())
        + usize::from(file_path.is_some());
    if provided > 1 {
        return Err(HelperError::InvalidRequest(
            "only one of --relay-auth-token, --relay-auth-token-env, or --relay-auth-token-file may be specified".into(),
        ));
    }

    if let Some(raw) = direct {
        return sanitize_relay_auth_token(raw, "--relay-auth-token").map(Some);
    }

    if let Some(var_name) = env_var {
        let trimmed_name = var_name.trim();
        if trimmed_name.is_empty() {
            return Err(HelperError::InvalidRequest(
                "--relay-auth-token-env variable name must not be empty".into(),
            ));
        }
        let raw = lookup_env(trimmed_name).map_err(|err| {
            HelperError::InvalidRequest(format!(
                "relay auth token env var `{trimmed_name}` is unset or invalid UTF-8: {err}"
            ))
        })?;
        return sanitize_relay_auth_token(&raw, &format!("env var `{trimmed_name}`")).map(Some);
    }

    if let Some(path) = file_path {
        let bytes = pair_core::fs_secure::read_secret_file_0600(path).map_err(|err| match err {
            pair_core::fs_secure::SecureFsError::SymlinkRejected { .. }
            | pair_core::fs_secure::SecureFsError::NotRegularFile { .. }
            | pair_core::fs_secure::SecureFsError::InsecurePermissions { .. } => {
                HelperError::PermissionDenied(err.to_string())
            }
            other => HelperError::InvalidRequest(other.to_string()),
        })?;
        let raw = String::from_utf8(bytes).map_err(|err| {
            HelperError::InvalidRequest(format!(
                "relay auth token file `{}` is not valid UTF-8: {err}",
                path.display()
            ))
        })?;
        return sanitize_relay_auth_token(&raw, &format!("file `{}`", path.display())).map(Some);
    }

    Ok(None)
}

fn sanitize_relay_auth_token(raw: &str, source: &str) -> Result<String, HelperError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HelperError::InvalidRequest(format!(
            "relay auth token from {source} is empty"
        )));
    }
    if trimmed.len() > MAX_RELAY_AUTH_TOKEN_BYTES {
        return Err(HelperError::InvalidRequest(format!(
            "relay auth token from {source} exceeds maximum length ({MAX_RELAY_AUTH_TOKEN_BYTES} bytes)"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(HelperError::InvalidRequest(format!(
            "relay auth token from {source} contains control characters"
        )));
    }
    Ok(trimmed.to_string())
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
    mdns_active: bool,
    cancel: CancellationToken,
    accept_task: JoinHandle<()>,
}

#[derive(Debug)]
struct PolicyWatcherSlot {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

#[derive(Debug)]
struct PendingDecisionWaiter {
    id: u64,
    tx: oneshot::Sender<RemoteControlResponse>,
}

#[derive(Debug, Default)]
struct RevokedHostsState {
    revoked: HashSet<EndpointId>,
    epochs: HashMap<EndpointId, u64>,
}

impl RevokedHostsState {
    fn epoch(&self, peer_eid: &EndpointId) -> u64 {
        self.epochs.get(peer_eid).copied().unwrap_or(0)
    }

    fn contains(&self, peer_eid: &EndpointId) -> bool {
        self.revoked.contains(peer_eid)
    }

    fn mark_now(&mut self, peer_eid: EndpointId) {
        self.revoked.insert(peer_eid);
    }

    fn mark_if_epoch(&mut self, peer_eid: EndpointId, expected_epoch: u64) {
        if self.epoch(&peer_eid) == expected_epoch {
            self.revoked.insert(peer_eid);
        }
    }

    fn clear_and_bump(&mut self, peer_eid: &EndpointId) -> u64 {
        self.revoked.remove(peer_eid);
        let entry = self.epochs.entry(*peer_eid).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }
}

struct JoinDecisionInput<'a> {
    decision: RemoteControlResponse,
    pending_path: &'a Path,
    invite: &'a PairInvite,
    invite_id: String,
    sas: String,
    idempotent_retry: bool,
    direct_addrs: Vec<SocketAddr>,
}

/// Core pairing helper state shared across UDS handlers and incoming QUIC streams.
///
/// Lock ordering invariant (when acquiring multiple mutexes): `invites` -> `waiters`.
/// `services`, `peers`, `known_hosts`, `active_connections`, `outbound_connections`,
/// `revoked_by_host`, and `policy_watcher` are leaf locks never held while acquiring any other mutex.
#[derive(Debug)]
pub struct HelperCore {
    config: HelperConfig,
    identity: IdentityKeypair,
    services: Mutex<BTreeMap<String, RegisteredService>>,
    /// Inbound peer grants (devices authorized to call *this* host's local services).
    peers: Mutex<TrustedPeerStore>,
    /// Outbound paired hosts (remote hosts *this* client joined; never confers inbound access).
    known_hosts: Mutex<KnownHostStore>,
    invites: Mutex<HostInviteStore>,
    waiters: Mutex<BTreeMap<String, PendingDecisionWaiter>>,
    next_waiter_id: AtomicU64,
    active_connections: Mutex<BTreeMap<EndpointId, Vec<Connection>>>,
    outbound_connections: Mutex<Vec<Connection>>,
    revoked_by_host: Mutex<RevokedHostsState>,
    suspended_by_policy: AtomicBool,
    policy_watcher: Mutex<Option<PolicyWatcherSlot>>,
    endpoint_slot: AsyncMutex<Option<ActiveEndpoint>>,
}

impl Drop for HelperCore {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.policy_watcher.lock()
            && let Some(slot) = guard.take()
        {
            slot.cancel.cancel();
        }
    }
}

impl HelperCore {
    /// Initializes helper state from `config` without opening any network sockets while idle.
    pub fn new(config: HelperConfig) -> Result<Arc<Self>, HelperError> {
        let mut services = BTreeMap::new();
        for svc in &config.services {
            if svc.name.is_empty() || svc.name.trim() != svc.name {
                return Err(HelperError::InvalidRequest(format!(
                    "invalid service name `{}`",
                    svc.name
                )));
            }
            validate_service_target(&svc.target)?;
            services.insert(svc.name.clone(), svc.clone());
        }

        let key_path = config.state_dir.join("identity.key");
        let peers_path = config.state_dir.join("trusted_peers.json");
        let known_hosts_path = config.state_dir.join("known_hosts.json");
        let invites_path = config.state_dir.join("host_invites.json");

        let identity = IdentityKeypair::load_or_create(&key_path)?;
        let peers = TrustedPeerStore::load_or_empty(&peers_path)?;
        let known_hosts = KnownHostStore::load_or_empty(&known_hosts_path)?;
        let invites = HostInviteStore::load_or_empty(&invites_path)?;

        Ok(Arc::new(Self {
            config,
            identity,
            services: Mutex::new(services),
            peers: Mutex::new(peers),
            known_hosts: Mutex::new(known_hosts),
            invites: Mutex::new(invites),
            waiters: Mutex::new(BTreeMap::new()),
            next_waiter_id: AtomicU64::new(1),
            active_connections: Mutex::new(BTreeMap::new()),
            outbound_connections: Mutex::new(Vec::new()),
            revoked_by_host: Mutex::new(RevokedHostsState::default()),
            suspended_by_policy: AtomicBool::new(false),
            policy_watcher: Mutex::new(None),
            endpoint_slot: AsyncMutex::new(None),
        }))
    }

    /// Re-evaluates `config.policy_path` (if configured) using fail-closed semantics.
    pub fn current_policy(&self) -> (DevicePolicy, Option<String>) {
        match &self.config.policy_path {
            Some(path) => {
                let eval = evaluate_optional_policy_file(path);
                (eval.effective, eval.error.map(|e| e.to_string()))
            }
            None => (DevicePolicy::default_workstation(), None),
        }
    }

    /// Evicts any already-open peer connections (inbound & outbound) and pending join waiters
    /// that are no longer authorized under `policy`. Preserves lock ordering (`invites` ->
    /// `waiters`; leaf locks never nested).
    fn evict_unauthorized_sessions(&self, policy: &DevicePolicy, policy_error: Option<&str>) {
        let relay_disallowed = self
            .config
            .relay_url
            .as_deref()
            .is_some_and(|url| Self::enforce_relay_url_allowed(policy, url).is_err());

        if !policy.remote_pairing_enabled || relay_disallowed {
            let reason = if policy.remote_pairing_enabled {
                "configured relay url is disallowed by device-policy.jsonc"
            } else {
                policy_error.unwrap_or("remote pairing disabled by device policy")
            };
            let drained_conns: Vec<Connection> = self
                .active_connections
                .lock()
                .map(|mut map| std::mem::take(&mut *map).into_values().flatten().collect())
                .unwrap_or_default();
            for conn in drained_conns {
                conn.close(1u32.into(), b"policy_disabled");
            }

            let drained_outbound: Vec<Connection> = self
                .outbound_connections
                .lock()
                .map(|mut list| std::mem::take(&mut *list))
                .unwrap_or_default();
            for conn in drained_outbound {
                conn.close(1u32.into(), b"policy_disabled");
            }

            let drained_waiters: Vec<PendingDecisionWaiter> = self
                .waiters
                .lock()
                .map(|mut map| std::mem::take(&mut *map).into_values().collect())
                .unwrap_or_default();
            for waiter in drained_waiters {
                let _ = waiter.tx.send(RemoteControlResponse::Error {
                    status: 403,
                    code: "policy_disabled".into(),
                    message: reason.to_string(),
                });
            }
            return;
        }

        self.evict_disallowed_scope_sessions(policy);
    }

    fn evict_disallowed_scope_sessions(&self, policy: &DevicePolicy) {
        let tracked_eids: Vec<EndpointId> = self
            .active_connections
            .lock()
            .map(|map| map.keys().copied().collect())
            .unwrap_or_default();
        if !tracked_eids.is_empty() {
            let now = now_unix();
            let to_evict: Vec<EndpointId> = self
                .peers
                .lock()
                .map(|peers| {
                    tracked_eids
                        .into_iter()
                        .filter(|eid| {
                            !peers
                                .get_active(eid, now)
                                .is_some_and(|grant| policy.allows_scope(grant.scope))
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !to_evict.is_empty() {
                let conns_to_close: Vec<Connection> = self
                    .active_connections
                    .lock()
                    .map(|mut map| {
                        to_evict
                            .iter()
                            .filter_map(|eid| map.remove(eid))
                            .flatten()
                            .collect()
                    })
                    .unwrap_or_default();
                for conn in conns_to_close {
                    conn.close(1u32.into(), b"policy_disabled");
                }
            }
        }

        // Fail any pending join waiters whose invite scope is no longer permitted (`invites` -> `waiters`).
        let evicted_waiters: Vec<(PendingDecisionWaiter, String)> = {
            let Ok(invites) = self.invites.lock() else {
                return;
            };
            let Ok(mut waiters) = self.waiters.lock() else {
                return;
            };
            let disallowed_ids: Vec<(String, String)> = waiters
                .keys()
                .filter_map(|invite_id| {
                    let rec = invites.get(invite_id)?;
                    (!policy.allows_scope(rec.scope)).then(|| {
                        (
                            invite_id.clone(),
                            format!("scope {:?} is disallowed by device-policy.jsonc", rec.scope),
                        )
                    })
                })
                .collect();
            disallowed_ids
                .into_iter()
                .filter_map(|(id, reason)| waiters.remove(&id).map(|w| (w, reason)))
                .collect()
        };
        for (waiter, reason) in evicted_waiters {
            let _ = waiter.tx.send(RemoteControlResponse::Error {
                status: 403,
                code: "policy_disabled".into(),
                message: reason,
            });
        }
    }

    /// Reconciles active peer connections, mDNS discovery, and relay transport against the live
    /// `device-policy.jsonc`. Automatically suspends a relay endpoint when disallowed/disabled and
    /// brings it back online once policy recovers.
    async fn reconcile_live_policy(self: &Arc<Self>) -> (DevicePolicy, Option<String>) {
        let (policy, policy_error) = self.current_policy();
        self.evict_unauthorized_sessions(&policy, policy_error.as_deref());

        let relay_disallowed = self
            .config
            .relay_url
            .as_deref()
            .is_some_and(|url| Self::enforce_relay_url_allowed(&policy, url).is_err());
        let must_drop_relay_endpoint =
            self.config.relay_url.is_some() && (!policy.remote_pairing_enabled || relay_disallowed);

        if must_drop_relay_endpoint {
            if self.shutdown_endpoint_only().await {
                self.suspended_by_policy.store(true, Ordering::Release);
            }
            return (policy, policy_error);
        }

        if self.suspended_by_policy.load(Ordering::Acquire) {
            if let Err(err) = self.start_if_active().await {
                warn!(%err, "failed to auto-restore policy-suspended endpoint; will retry");
            } else {
                self.suspended_by_policy.store(false, Ordering::Release);
            }
        }

        let mut slot = self.endpoint_slot.lock().await;
        if let Some(active) = slot.as_mut() {
            reconcile_mdns_transport(active, &policy, self.config.relay_only);
        }
        (policy, policy_error)
    }

    fn ensure_policy_watcher(self: &Arc<Self>) {
        if self.config.policy_path.is_none() {
            return;
        }
        if let Ok(mut guard) = self.policy_watcher.lock()
            && guard.is_none()
        {
            let cancel = CancellationToken::new();
            let task = spawn_policy_watcher(Arc::clone(self), cancel.clone());
            *guard = Some(PolicyWatcherSlot { cancel, task });
        }
    }

    /// Atomically updates or registers a local service target in-place (local UDS only) without
    /// dropping the active `iroh::Endpoint` or identity.
    pub fn retarget_service(
        &self,
        params: RetargetServiceParams,
    ) -> Result<RetargetServiceResult, HelperError> {
        if params.name.is_empty() || params.name.trim() != params.name {
            return Err(HelperError::InvalidRequest(
                "service name must be non-empty without leading/trailing whitespace".into(),
            ));
        }
        let parsed_target = parse_service_target(&params.target)?;
        let normalized_target = parsed_target.to_target_string();

        let mut guard = self
            .services
            .lock()
            .map_err(|_| HelperError::Transport("services lock poisoned".into()))?;
        if let Some(existing) = guard.get_mut(&params.name) {
            if let Some(cap) = params.required_capability {
                existing.required_capability = cap;
            }
            existing.target = parsed_target;
            return Ok(RetargetServiceResult {
                name: existing.name.clone(),
                required_capability: existing.required_capability,
                target: normalized_target,
                created: false,
            });
        }

        let Some(required_capability) = params.required_capability else {
            return Err(HelperError::InvalidRequest(format!(
                "service `{}` is not registered; provide required_capability to register it",
                params.name
            )));
        };
        let svc = RegisteredService {
            name: params.name.clone(),
            required_capability,
            target: parsed_target,
        };
        guard.insert(params.name.clone(), svc);
        Ok(RetargetServiceResult {
            name: params.name,
            required_capability,
            target: normalized_target,
            created: true,
        })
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
        let (policy, _) = self.current_policy();
        if !policy.remote_pairing_enabled {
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

    fn enforce_policy_enabled(&self) -> Result<DevicePolicy, HelperError> {
        let (policy, policy_error) = self.current_policy();
        if !policy.remote_pairing_enabled {
            let reason = policy_error.unwrap_or_else(|| "remote_pairing_enabled is false".into());
            return Err(HelperError::PolicyDisabled(reason));
        }
        Ok(policy)
    }

    fn enforce_relay_url_allowed(
        policy: &DevicePolicy,
        candidate: &str,
    ) -> Result<(), HelperError> {
        if policy.relay_urls.is_empty() {
            return Ok(());
        }
        let candidate_norm = normalize_relay_url(candidate)?;
        let allowed = policy.relay_urls.iter().any(|allowed_url| {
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
        let policy = self.enforce_policy_enabled()?;
        if let Some(ref relay_url_str) = self.config.relay_url {
            Self::enforce_relay_url_allowed(&policy, relay_url_str)?;
        }

        let mut slot = self.endpoint_slot.lock().await;
        if let Some(active) = slot.as_mut() {
            reconcile_mdns_transport(active, &policy, self.config.relay_only);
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
        let mut mdns_active = false;
        if policy.allow_lan_mdns
            && !self.config.relay_only
            && let Ok(mdns) = MdnsAddressLookup::builder().build(endpoint.id())
            && let Ok(lookup) = endpoint.address_lookup()
        {
            lookup.add(mdns);
            mdns_active = true;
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
        self.suspended_by_policy.store(false, Ordering::Release);
        info!(
            eid = %self.endpoint_id().short_id(),
            relay_url = ?self.config.relay_url,
            "pair-helper iroh endpoint online (strict X25519MLKEM768)"
        );

        *slot = Some(ActiveEndpoint {
            endpoint: endpoint.clone(),
            mdns_active,
            cancel,
            accept_task,
        });
        drop(slot);
        self.ensure_policy_watcher();
        Ok(endpoint)
    }

    /// Shuts down the `iroh::Endpoint` and any live policy watcher, returning to zero outbound
    /// connections.
    pub async fn shutdown_endpoint(&self) {
        self.suspended_by_policy.store(false, Ordering::Release);
        let watcher = self.policy_watcher.lock().ok().and_then(|mut g| g.take());
        if let Some(slot) = watcher {
            slot.cancel.cancel();
            let _ = slot.task.await;
        }
        let _ = self.shutdown_endpoint_only().await;
    }

    /// Shuts down only the active `iroh::Endpoint` and active connections without cancelling a
    /// running policy watcher (used during temporary policy suspension so recovery stays automatic).
    async fn shutdown_endpoint_only(&self) -> bool {
        let taken = self.endpoint_slot.lock().await.take();
        if let Some(active) = taken {
            active.cancel.cancel();
            active.endpoint.close().await;
            let _ = active.accept_task.await;
            if let Ok(mut conns) = self.active_connections.lock() {
                for conn in std::mem::take(&mut *conns).into_values().flatten() {
                    conn.close(1u32.into(), b"endpoint shutdown");
                }
            }
            if let Ok(mut outbound) = self.outbound_connections.lock() {
                for conn in std::mem::take(&mut *outbound) {
                    conn.close(1u32.into(), b"endpoint shutdown");
                }
            }
            debug!(eid = %self.endpoint_id().short_id(), "pair-helper endpoint shut down (idle)");
            return true;
        }
        false
    }

    /// Notifies the active `iroh::Endpoint` of an OS network interface or suspend/wake change.
    pub async fn notify_network_change(self: &Arc<Self>) {
        let _ = self.reconcile_live_policy().await;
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
    pub async fn status(self: &Arc<Self>) -> Result<StatusResult, HelperError> {
        let (policy, policy_error) = self.reconcile_live_policy().await;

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
            policy_enabled: policy.remote_pairing_enabled,
            policy_error,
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
        let policy = self.enforce_policy_enabled()?;
        if !policy.allows_scope(params.scope) {
            return Err(HelperError::PermissionDenied(format!(
                "scope {:?} is disallowed by device-policy.jsonc",
                params.scope
            )));
        }

        let effective_grant_ttl = match (params.grant_ttl_secs, policy.max_grant_ttl_secs) {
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
        if !self.config.relay_only {
            let embedded = select_invite_direct_addrs(&direct_addrs);
            if !embedded.is_empty() {
                invite = invite.with_direct_addrs(embedded)?;
            }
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
        let policy = self.enforce_policy_enabled()?;
        if let Some(ref relay_url) = self.config.relay_url {
            Self::enforce_relay_url_allowed(&policy, relay_url)?;
        }
        let now = now_unix();

        // Hold `invites` across waiter removal (lock order: `invites` -> `waiters`) to eliminate
        // missed-wakeup races with `handle_remote_join`.
        let (grant, waiter) = {
            let mut invites = self
                .invites
                .lock()
                .map_err(|_| HelperError::Transport("invites lock poisoned".into()))?;
            if let Some(rec) = invites.get(&params.invite_id)
                && !policy.allows_scope(rec.scope)
            {
                let reason = format!("scope {:?} is disallowed by device-policy.jsonc", rec.scope);
                let disallowed_waiter = self
                    .waiters
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(&params.invite_id));
                drop(invites);
                if let Some(w) = disallowed_waiter {
                    let _ = w.tx.send(RemoteControlResponse::Error {
                        status: 403,
                        code: "policy_disabled".into(),
                        message: reason.clone(),
                    });
                }
                return Err(HelperError::PermissionDenied(reason));
            }
            let mut grant =
                invites.confirm_local(&params.invite_id, &params.peer_eid, &params.sas, now)?;
            if let Some(max_ttl) = policy.max_grant_ttl_secs {
                let cap = now.saturating_add(max_ttl);
                grant.expires_at_unix = Some(match grant.expires_at_unix {
                    Some(existing) => existing.min(cap),
                    None => cap,
                });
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

        let closed_any = if let Ok(mut conns) = self.active_connections.lock()
            && let Some(list) = conns.remove(&peer_eid)
        {
            let had_conns = !list.is_empty();
            for conn in list {
                conn.close(CLOSE_CODE_REVOKED.into(), b"peer revoked");
            }
            had_conns
        } else {
            false
        };
        if closed_any {
            // Allow the QUIC application-close frame to depart before idle endpoint teardown.
            tokio::time::sleep(REVOKE_CLOSE_GRACE).await;
        }

        self.maybe_shutdown_if_idle().await;
        Ok(revoked)
    }

    fn parse_and_validate_join_invite(
        &self,
        raw_invite: &str,
    ) -> Result<(PairInvite, u64), HelperError> {
        let policy = self.enforce_policy_enabled()?;
        let invite = if raw_invite.trim().starts_with("http://")
            || raw_invite.trim().starts_with("https://")
        {
            PairInvite::from_fragment_url(raw_invite)?
        } else {
            PairInvite::decode(raw_invite)?
        };

        if !policy.allows_scope(invite.scope) {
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
        Self::enforce_relay_url_allowed(&policy, effective_relay)?;

        let now = now_unix();
        if invite.is_expired(now) {
            return Err(HelperError::Pending(
                pair_core::pending::PendingError::InviteExpired,
            ));
        }
        Ok((invite, now))
    }

    /// Joins a remote host using an out-of-band `pair-invite/1:...` or `#fragment` URL.
    pub async fn join_host(
        self: &Arc<Self>,
        params: JoinParams,
    ) -> Result<JoinResult, HelperError> {
        let (invite, now) = self.parse_and_validate_join_invite(&params.invite)?;

        // Persist crash-safe PendingJoin BEFORE dialing so restarts reuse our exact EndpointId.
        let pending_path = self.config.state_dir.join("pending_join.json");
        let pending = PendingJoin::from_invite(&invite, self.endpoint_id(), now)?;
        pending.save(&pending_path)?;

        let endpoint = self.ensure_endpoint_online().await?;
        let effective_direct_addrs = merge_join_direct_addrs(
            &params.direct_addrs,
            &invite.direct_addrs,
            self.config.relay_only,
        );
        let relay_hint = self.config.relay_url.as_deref().or_else(|| {
            (!is_placeholder_relay_url(&invite.relay_url) || self.config.relay_only)
                .then_some(invite.relay_url.as_str())
        });
        let target_addr = build_endpoint_addr(
            invite.host_eid,
            relay_hint,
            &effective_direct_addrs,
            self.config.relay_only,
        )?;

        let conn = tokio::time::timeout(
            PEER_CONNECT_TIMEOUT,
            endpoint.connect(target_addr, ALPN_PAIR_CONTROL),
        )
        .await
        .map_err(|_| {
            HelperError::Transport("host unreachable (offline or pairing window closed)".into())
        })?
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
                direct_addrs: effective_direct_addrs,
                relay_url: (!is_placeholder_relay_url(&invite.relay_url))
                    .then_some(invite.relay_url),
                host_label: invite.host_label,
            });
        }

        let decision: RemoteControlResponse = read_json_line(&mut reader).await?;
        conn.close(0u32.into(), b"join complete");
        self.apply_join_decision(JoinDecisionInput {
            decision,
            pending_path: &pending_path,
            invite: &invite,
            invite_id,
            sas: local_sas.digits(),
            idempotent_retry,
            direct_addrs: effective_direct_addrs,
        })
    }

    fn apply_join_decision(&self, input: JoinDecisionInput<'_>) -> Result<JoinResult, HelperError> {
        let JoinDecisionInput {
            decision,
            pending_path,
            invite,
            invite_id,
            sas,
            idempotent_retry,
            direct_addrs,
        } = input;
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
                    self.clear_revoked_by_host(&invite.host_eid);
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
                    direct_addrs,
                    relay_url: (!is_placeholder_relay_url(&invite.relay_url))
                        .then_some(invite.relay_url.clone()),
                    host_label: invite.host_label.clone(),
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
        let conn = match tokio::time::timeout(
            self.connect_timeout_for(&peer_eid),
            endpoint.connect(target_addr, ALPN_PAIR_BARO),
        )
        .await
        {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                return Err(self.map_peer_connect_failure(&peer_eid, Some(&err.to_string())));
            }
            Err(_) => return Err(self.map_peer_connect_failure(&peer_eid, None)),
        };
        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                self.record_if_revoked_close(&peer_eid, &conn);
                return Err(self.map_peer_connect_failure(&peer_eid, Some(&err.to_string())));
            }
        };
        if let Err(err) = write_json_line(&mut send, &BaroFrameRequest { op }).await {
            self.record_if_revoked_close(&peer_eid, &conn);
            if self.is_revoked_by_host(&peer_eid) {
                return Err(HelperError::PermissionDenied(
                    "peer_revoked: access was revoked by host".into(),
                ));
            }
            return Err(err);
        }
        let _ = send.finish();

        let mut reader = BufReader::new(&mut recv);
        let resp: BaroFrameResponse = match read_json_line(&mut reader).await {
            Ok(resp) => resp,
            Err(err) => {
                self.record_if_revoked_close(&peer_eid, &conn);
                if self.is_revoked_by_host(&peer_eid) {
                    return Err(HelperError::PermissionDenied(
                        "peer_revoked: access was revoked by host".into(),
                    ));
                }
                return Err(err);
            }
        };
        if !resp.ok
            && resp
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("peer_revoked"))
        {
            self.mark_revoked_by_host(peer_eid);
        } else if resp.ok {
            self.clear_revoked_by_host(&peer_eid);
        }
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
        let (conn, send, recv, _rev_epoch) = self
            .open_tunnel_with_epoch(peer_eid, service, direct_addrs)
            .await?;
        Ok((conn, send, recv))
    }

    /// Opens a tunnel and returns the exact revocation epoch captured when clearing `revoked_by_host`.
    pub(crate) async fn open_tunnel_with_epoch(
        self: &Arc<Self>,
        peer_eid: EndpointId,
        service: String,
        direct_addrs: &[SocketAddr],
    ) -> Result<
        (
            Connection,
            iroh::endpoint::SendStream,
            iroh::endpoint::RecvStream,
            u64,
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
        let conn = match tokio::time::timeout(
            self.connect_timeout_for(&peer_eid),
            endpoint.connect(target_addr, ALPN_PAIR_TUNNEL),
        )
        .await
        {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                return Err(self.map_peer_connect_failure(&peer_eid, Some(&err.to_string())));
            }
            Err(_) => return Err(self.map_peer_connect_failure(&peer_eid, None)),
        };
        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                self.record_if_revoked_close(&peer_eid, &conn);
                return Err(self.map_peer_connect_failure(&peer_eid, Some(&err.to_string())));
            }
        };
        if let Err(err) = write_json_line(&mut send, &TunnelOpenRequest { service }).await {
            self.record_if_revoked_close(&peer_eid, &conn);
            if self.is_revoked_by_host(&peer_eid) {
                return Err(HelperError::PermissionDenied(
                    "peer_revoked: access was revoked by host".into(),
                ));
            }
            return Err(err);
        }

        let resp: TunnelOpenResponse = match read_json_line_unbuffered(&mut recv).await {
            Ok(resp) => resp,
            Err(err) => {
                self.record_if_revoked_close(&peer_eid, &conn);
                if self.is_revoked_by_host(&peer_eid) {
                    return Err(HelperError::PermissionDenied(
                        "peer_revoked: access was revoked by host".into(),
                    ));
                }
                return Err(err);
            }
        };
        if !resp.ok {
            if resp
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("peer_revoked"))
            {
                self.mark_revoked_by_host(peer_eid);
            }
            conn.close(1u32.into(), b"tunnel rejected");
            return Err(HelperError::PermissionDenied(resp.error.unwrap_or_else(
                || format!("tunnel denied with status {}", resp.status),
            )));
        }

        let rev_epoch = self.clear_revoked_by_host(&peer_eid);
        self.track_outbound_connection(peer_eid, conn.clone(), rev_epoch);
        Ok((conn, send, recv, rev_epoch))
    }

    fn connect_timeout_for(&self, peer_eid: &EndpointId) -> Duration {
        if self.is_revoked_by_host(peer_eid) {
            REVOKED_PROBE_TIMEOUT
        } else {
            PEER_CONNECT_TIMEOUT
        }
    }

    /// Preserves a remote `CLOSE_CODE_REVOKED` error when finishing a UDS-spliced tunnel.
    ///
    /// `noq::Connection::close` overwrites `conn.error` with `LocallyClosed`, so calling it after
    /// the peer already closed the connection would erase `ApplicationClosed(2, "peer revoked")`.
    pub(crate) fn finish_outbound_connection(
        &self,
        peer_eid: &EndpointId,
        conn: &Connection,
        expected_epoch: u64,
        close_code: u32,
        close_reason: &[u8],
    ) {
        if let Some(reason) = conn.close_reason() {
            if is_revoked_close_error(&reason)
                && let Ok(mut state) = self.revoked_by_host.lock()
            {
                state.mark_if_epoch(*peer_eid, expected_epoch);
            }
            return;
        }
        conn.close(close_code.into(), close_reason);
    }

    fn is_revoked_by_host(&self, peer_eid: &EndpointId) -> bool {
        self.revoked_by_host
            .lock()
            .is_ok_and(|state| state.contains(peer_eid))
    }

    fn mark_revoked_by_host(&self, peer_eid: EndpointId) {
        if let Ok(mut state) = self.revoked_by_host.lock() {
            state.mark_now(peer_eid);
        }
    }

    fn clear_revoked_by_host(&self, peer_eid: &EndpointId) -> u64 {
        self.revoked_by_host
            .lock()
            .map_or(0, |mut state| state.clear_and_bump(peer_eid))
    }

    fn record_if_revoked_close(&self, peer_eid: &EndpointId, conn: &Connection) {
        if let Some(reason) = conn.close_reason()
            && is_revoked_close_error(&reason)
        {
            self.mark_revoked_by_host(*peer_eid);
        }
    }

    fn map_peer_connect_failure(&self, peer_eid: &EndpointId, detail: Option<&str>) -> HelperError {
        if self.is_revoked_by_host(peer_eid) {
            return HelperError::PermissionDenied(
                "peer_revoked: access was revoked by host".into(),
            );
        }
        match detail {
            Some(msg) => HelperError::Transport(format!(
                "peer unreachable (host offline, pairing idle, or access revoked): {msg}"
            )),
            None => HelperError::Transport(
                "peer unreachable (host offline, pairing idle, or access revoked)".into(),
            ),
        }
    }

    fn track_outbound_connection(
        self: &Arc<Self>,
        peer_eid: EndpointId,
        conn: Connection,
        expected_epoch: u64,
    ) {
        if let Ok(mut list) = self.outbound_connections.lock() {
            list.retain(|c| c.close_reason().is_none());
            list.push(conn.clone());
        }
        let weak_core = Arc::downgrade(self);
        tokio::spawn(async move {
            let reason = conn.closed().await;
            if is_revoked_close_error(&reason)
                && let Some(core) = weak_core.upgrade()
                && let Ok(mut state) = core.revoked_by_host.lock()
            {
                state.mark_if_epoch(peer_eid, expected_epoch);
            }
        });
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

    fn enforce_inbound_policy(&self) -> Result<DevicePolicy, (&'static str, String)> {
        let (policy, policy_error) = self.current_policy();
        if !policy.remote_pairing_enabled {
            return Err((
                "policy_disabled",
                policy_error.unwrap_or_else(|| "remote pairing disabled by device policy".into()),
            ));
        }
        if let Some(ref relay_url) = self.config.relay_url
            && let Err(err) = Self::enforce_relay_url_allowed(&policy, relay_url)
        {
            return Err(("policy_disabled", err.to_string()));
        }
        Ok(policy)
    }

    fn authorize_inbound_grant(
        &self,
        remote_eid: &EndpointId,
    ) -> Result<PeerGrant, (&'static str, String)> {
        let policy = self.enforce_inbound_policy()?;
        let now = now_unix();
        let (grant, was_revoked) = self.peers.lock().ok().map_or((None, false), |peers| {
            (
                peers.get_active(remote_eid, now).cloned(),
                peers.is_revoked(remote_eid),
            )
        });
        let Some(grant) = grant else {
            return if was_revoked {
                Err(("peer_revoked", "peer grant was revoked by host".to_string()))
            } else {
                Err(("permission_denied", "peer not authorized".to_string()))
            };
        };
        if !policy.allows_scope(grant.scope) {
            return Err((
                "policy_disabled",
                format!(
                    "scope {:?} is disallowed by device-policy.jsonc",
                    grant.scope
                ),
            ));
        }
        Ok(grant)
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

fn is_revoked_close_error(err: &iroh::endpoint::ConnectionError) -> bool {
    matches!(
        err,
        iroh::endpoint::ConnectionError::ApplicationClosed(app)
            if app.error_code == CLOSE_CODE_REVOKED.into()
                || app.reason.as_ref() == b"peer revoked"
                || app.reason.as_ref() == b"peer_revoked"
    )
}

fn merge_join_direct_addrs(
    param_addrs: &[SocketAddr],
    invite_addrs: &[SocketAddr],
    relay_only: bool,
) -> Vec<SocketAddr> {
    if relay_only {
        return Vec::new();
    }
    let mut out = Vec::new();
    for addr in param_addrs
        .iter()
        .copied()
        .chain(invite_addrs.iter().copied())
    {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

fn is_placeholder_relay_url(raw: &str) -> bool {
    let Ok(parsed) = Url::parse(raw.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.port().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    parsed.host_str().is_some_and(|host| {
        matches!(
            host.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "[::1]"
        )
    })
}

fn select_invite_direct_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut ranked: Vec<(u8, SocketAddr)> = Vec::new();
    for &addr in addrs {
        if validate_direct_addr(addr).is_err() {
            continue;
        }
        if ranked.iter().any(|(_, existing)| existing == &addr) {
            continue;
        }
        let rank = match addr {
            SocketAddr::V4(v4) => {
                let ip = v4.ip();
                if !ip.is_loopback() && !ip.is_link_local() {
                    0
                } else {
                    2
                }
            }
            SocketAddr::V6(v6) => {
                let ip = v6.ip();
                let is_local_like = ip.to_ipv4_mapped().map_or_else(
                    || ip.is_loopback() || ip.is_unicast_link_local(),
                    |mapped| mapped.is_loopback() || mapped.is_link_local(),
                );
                if is_local_like { 3 } else { 1 }
            }
        };
        ranked.push((rank, addr));
    }
    ranked.sort_by_key(|(rank, _)| *rank);
    ranked
        .into_iter()
        .map(|(_, addr)| addr)
        .take(MAX_DIRECT_ADDRS)
        .collect()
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

fn reconcile_mdns_transport(active: &mut ActiveEndpoint, policy: &DevicePolicy, relay_only: bool) {
    let want_mdns = policy.remote_pairing_enabled && policy.allow_lan_mdns && !relay_only;
    if active.mdns_active && !want_mdns {
        if let Ok(lookup) = active.endpoint.address_lookup() {
            lookup.clear();
        }
        active.mdns_active = false;
    } else if !active.mdns_active
        && want_mdns
        && let Ok(mdns) = MdnsAddressLookup::builder().build(active.endpoint.id())
        && let Ok(lookup) = active.endpoint.address_lookup()
    {
        lookup.add(mdns);
        active.mdns_active = true;
    }
}

fn spawn_policy_watcher(core: Arc<HelperCore>, cancel: CancellationToken) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(POLICY_WATCH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so startup does not duplicate work.
        ticker.tick().await;
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let _ = core.reconcile_live_policy().await;
                }
            }
        }
    })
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
    let alpn = conn.alpn().to_vec();
    let remote_eid = EndpointId::from_iroh(conn.remote_id());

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
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
            conn.close(1u32.into(), b"permission_denied");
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
    let policy = match core.enforce_inbound_policy() {
        Ok(policy) => policy,
        Err((err_code, reason)) => {
            send_control_error(&mut send, 403, err_code, reason).await;
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
            conn.close(1u32.into(), err_code.as_bytes());
            return;
        }
    };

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
        &policy,
        &token_bytes,
        remote_eid,
        sas.digits(),
        peer_label,
        wait_for_decision,
    );

    let (invite_id, outcome, waiter_rx) = match reservation {
        Ok(tuple) => tuple,
        Err(ReserveReject::Policy(reason)) => {
            send_control_error(&mut send, 403, "policy_disabled", reason).await;
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
            conn.close(1u32.into(), b"policy_disabled");
            return;
        }
        Err(ReserveReject::Pending(err)) => {
            let status = match err {
                pair_core::pending::PendingError::InviteAlreadyUsed => 409,
                pair_core::pending::PendingError::InviteExpired => 410,
                _ => 403,
            };
            send_control_error(&mut send, status, "join_rejected", err.to_string()).await;
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
            conn.close(1u32.into(), b"join_rejected");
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
        await_and_send_join_decision(&core, &conn, &mut send, invite_id, waiter_id, rx).await;
    }
    let _ = send.finish();
    let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
}

async fn await_and_send_join_decision(
    core: &HelperCore,
    conn: &Connection,
    send: &mut iroh::endpoint::SendStream,
    invite_id: String,
    waiter_id: u64,
    rx: oneshot::Receiver<RemoteControlResponse>,
) {
    tokio::select! {
        _ = conn.closed() => {
            cleanup_waiter(core, &invite_id, waiter_id);
        }
        res = tokio::time::timeout(JOIN_CONFIRM_TIMEOUT, rx) => {
            cleanup_waiter(core, &invite_id, waiter_id);
            match res {
                Ok(Ok(decision)) => {
                    let _ = write_json_line(send, &decision).await;
                }
                _ => {
                    let _ = write_json_line(
                        send,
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

type WaiterRegistration = (
    String,
    ReserveOutcome,
    Option<(u64, oneshot::Receiver<RemoteControlResponse>)>,
);

enum ReserveReject {
    Policy(String),
    Pending(pair_core::pending::PendingError),
}

/// Reserves the invite and registers the decision waiter while holding `core.invites`
/// (preserving lock order `invites` -> `waiters`) to prevent missed-wakeup races.
fn reserve_and_register_waiter(
    core: &HelperCore,
    policy: &DevicePolicy,
    token_bytes: &[u8; 32],
    remote_eid: EndpointId,
    sas_digits: String,
    peer_label: Option<String>,
    wait_for_decision: bool,
) -> Result<WaiterRegistration, ReserveReject> {
    let mut invites = core.invites.lock().map_err(|_| {
        ReserveReject::Pending(pair_core::pending::PendingError::ConfirmationMismatch(
            "invites lock poisoned".into(),
        ))
    })?;
    if let Some(rec) = invites.find_by_token(token_bytes)
        && !policy.allows_scope(rec.scope)
    {
        return Err(ReserveReject::Policy(format!(
            "scope {:?} is disallowed by device-policy.jsonc",
            rec.scope
        )));
    }
    let (invite_id, outcome) = invites
        .reserve_by_token(token_bytes, remote_eid, sas_digits, peer_label, now_unix())
        .map_err(ReserveReject::Pending)?;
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
    if let Err((err_code, msg)) = core.authorize_inbound_grant(&remote_eid) {
        if let Ok(Ok((mut send, _recv))) =
            tokio::time::timeout(REJECT_ACCEPT_TIMEOUT, conn.accept_bi()).await
        {
            let _ = write_json_line(
                &mut send,
                &BaroFrameResponse {
                    ok: false,
                    status: 403,
                    payload: None,
                    error: Some(format!("{err_code}: {msg}")),
                },
            )
            .await;
            let _ = send.finish();
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
        }
        conn.close(1u32.into(), err_code.as_bytes());
        return;
    }

    let _guard = core.track_connection(remote_eid, conn.clone());
    while let Ok((send, recv)) = conn.accept_bi().await {
        let stream_core = Arc::clone(&core);
        let stream_conn = conn.clone();
        tokio::spawn(async move {
            handle_baro_stream(stream_core, stream_conn, remote_eid, send, recv).await;
        });
    }
}

async fn handle_baro_stream(
    core: Arc<HelperCore>,
    conn: Connection,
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

    let grant = match core.authorize_inbound_grant(&remote_eid) {
        Ok(grant) => grant,
        Err((err_code, msg)) => {
            let _ = write_json_line(
                &mut send,
                &BaroFrameResponse {
                    ok: false,
                    status: 403,
                    payload: None,
                    error: Some(format!("{err_code}: {msg}")),
                },
            )
            .await;
            let _ = send.finish();
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
            conn.close(1u32.into(), err_code.as_bytes());
            return;
        }
    };

    let required = match req.op.as_str() {
        "snapshot" => Some(Capability::BaroReadTelemetry),
        "request_backfill" => Some(Capability::BaroRequestBackfill),
        "remote_config" => Some(Capability::BaroRemoteConfig),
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
    if let Err((err_code, msg)) = core.authorize_inbound_grant(&remote_eid) {
        if let Ok(Ok((mut send, _recv))) =
            tokio::time::timeout(REJECT_ACCEPT_TIMEOUT, conn.accept_bi()).await
        {
            send_tunnel_error(&mut send, 403, format!("{err_code}: {msg}")).await;
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
        }
        conn.close(1u32.into(), err_code.as_bytes());
        return;
    }

    let _guard = core.track_connection(remote_eid, conn.clone());
    while let Ok((send, recv)) = conn.accept_bi().await {
        let stream_core = Arc::clone(&core);
        let stream_conn = conn.clone();
        tokio::spawn(async move {
            handle_tunnel_stream(stream_core, stream_conn, remote_eid, send, recv).await;
        });
    }
}

async fn handle_tunnel_stream(
    core: Arc<HelperCore>,
    conn: Connection,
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

    let active_grant = match core.authorize_inbound_grant(&remote_eid) {
        Ok(grant) => grant,
        Err((err_code, msg)) => {
            send_tunnel_error(&mut send, 403, format!("{err_code}: {msg}")).await;
            let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
            conn.close(1u32.into(), err_code.as_bytes());
            return;
        }
    };

    let service = {
        let Ok(guard) = core.services.lock() else {
            send_tunnel_error(&mut send, 500, "services lock poisoned").await;
            return;
        };
        guard.get(&open_req.service).cloned()
    };
    let Some(service) = service else {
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

#[cfg(unix)]
fn verify_unix_socket_connect_target(path: &Path) -> Result<(), (u16, String)> {
    use std::os::unix::fs::FileTypeExt;
    if !path.is_absolute() {
        return Err((
            403,
            format!(
                "permission_denied: unix target {} must be an absolute path",
                path.display()
            ),
        ));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        (
            502,
            format!("failed to stat local uds {}: {err}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err((
            403,
            format!(
                "permission_denied: refusing to connect to symlink uds {}",
                path.display()
            ),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err((
            403,
            format!(
                "permission_denied: local uds target {} is not a unix socket",
                path.display()
            ),
        ));
    }
    Ok(())
}

async fn splice_local_service(
    target: LocalServiceTarget,
    mut send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) {
    match target {
        LocalServiceTarget::LoopbackTcp(addr) => {
            if !addr.ip().is_loopback() {
                send_tunnel_error(
                    &mut send,
                    403,
                    format!("permission_denied: non-loopback target {addr}"),
                )
                .await;
                return;
            }
            match TcpStream::connect(addr).await {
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
            }
        }
        LocalServiceTarget::AuthenticatedLoopbackTcp { addr, token_file } => {
            splice_authenticated_tcp(addr, &token_file, send, recv).await;
        }
        #[cfg(unix)]
        LocalServiceTarget::UnixSocket(path) => {
            if let Err((status, msg)) = verify_unix_socket_connect_target(&path) {
                send_tunnel_error(&mut send, status, msg).await;
                return;
            }
            match UnixStream::connect(&path).await {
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
            }
        }
    }
}

async fn splice_authenticated_tcp(
    addr: SocketAddr,
    token_file: &Path,
    mut send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) {
    if !addr.ip().is_loopback() {
        send_tunnel_error(
            &mut send,
            403,
            format!("permission_denied: non-loopback target {addr}"),
        )
        .await;
        return;
    }
    if !token_file.is_absolute() {
        send_tunnel_error(
            &mut send,
            403,
            format!(
                "permission_denied: tcp-auth token_file {} must be absolute",
                token_file.display()
            ),
        )
        .await;
        return;
    }
    let secret = match read_admin_auth_secret(token_file) {
        Ok(secret) => secret,
        Err((status, msg)) => {
            send_tunnel_error(&mut send, status, msg).await;
            return;
        }
    };
    match TcpStream::connect(addr).await {
        Ok(mut local_tcp) => {
            if let Err(err) = async {
                local_tcp.write_all(&secret).await?;
                local_tcp.flush().await
            }
            .await
            {
                send_tunnel_error(
                    &mut send,
                    502,
                    format!("failed to authenticate local target {addr}: {err}"),
                )
                .await;
                return;
            }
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
    }
}

fn read_admin_auth_secret(token_file: &Path) -> Result<[u8; 32], (u16, String)> {
    let raw = read_secret_file_0600(token_file).map_err(|err| match err {
        SecureFsError::SymlinkRejected { .. }
        | SecureFsError::NotRegularFile { .. }
        | SecureFsError::InsecurePermissions { .. } => (403, format!("permission_denied: {err}")),
        SecureFsError::FileTooLarge { .. } | SecureFsError::Io { .. } => {
            (502, format!("failed to read tcp-auth token_file: {err}"))
        }
    })?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| {
            (
                502,
                format!(
                    "tcp-auth token_file {} is not valid UTF-8",
                    token_file.display()
                ),
            )
        })?
        .trim();
    if text.len() != 64 {
        return Err((
            502,
            format!(
                "tcp-auth token_file {} must contain 64 hex characters",
                token_file.display()
            ),
        ));
    }
    let decoded = HEXLOWER_PERMISSIVE.decode(text.as_bytes()).map_err(|err| {
        (
            502,
            format!(
                "tcp-auth token_file {} contains invalid hex: {err}",
                token_file.display()
            ),
        )
    })?;
    decoded.try_into().map_err(|_| {
        (
            502,
            format!(
                "tcp-auth token_file {} did not decode to 32 bytes",
                token_file.display()
            ),
        )
    })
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
