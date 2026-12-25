//! Wire protocol types shared between the local UDS control plane and remote PQ QUIC ALPNs.

use std::net::SocketAddr;

use pair_core::grant::{Capability, GrantScope};
use pair_core::identity::EndpointId;
use serde::{Deserialize, Serialize};

/// ALPN for pairing handshakes and local-only enforcement checks.
pub const ALPN_PAIR_CONTROL: &[u8] = b"pair-transport/control/1";

/// ALPN for capability-filtered Baro telemetry frames.
pub const ALPN_PAIR_BARO: &[u8] = b"pair-transport/baro/1";

/// ALPN for authenticated raw bidirectional stream tunneling (OAP HTTP/SSE/WS & UDS bridges).
pub const ALPN_PAIR_TUNNEL: &[u8] = b"pair-transport/tunnel/1";

/// Remote QUIC request sent over [`ALPN_PAIR_CONTROL`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteControlRequest {
    /// Joiner presents its out-of-band 256-bit `join_token` inside the PQ QUIC tunnel.
    Join {
        /// Hex-encoded 32-byte `join_token`.
        join_token_hex: String,
        /// Optional human-readable device label.
        peer_label: Option<String>,
        /// Whether the joiner wants the stream to wait for host local confirmation decision.
        #[serde(default = "default_true")]
        wait_for_decision: bool,
    },
    /// Unauthorized remote attempt to confirm a pairing window — MUST always fail with 403!
    ConfirmPairing {
        invite_id: String,
        peer_eid: EndpointId,
        sas: String,
    },
}

const fn default_true() -> bool {
    true
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Remote QUIC response sent over [`ALPN_PAIR_CONTROL`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteControlResponse {
    /// Host reserved the invite and computed the 6-digit TLS EKM SAS.
    JoinPending {
        invite_id: String,
        sas: String,
        idempotent_retry: bool,
    },
    /// Final local host decision on a pending join.
    JoinDecision {
        invite_id: String,
        approved: bool,
        scope: Option<GrantScope>,
        reason: Option<String>,
    },
    /// Protocol or authorization error.
    Error {
        status: u16,
        code: String,
        message: String,
    },
}

/// Framed Baro operation sent over [`ALPN_PAIR_BARO`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaroFrameRequest {
    /// Operation name: `"snapshot"`, `"request_backfill"`, or `"shutdown"`.
    pub op: String,
}

/// Framed Baro response sent over [`ALPN_PAIR_BARO`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaroFrameResponse {
    pub ok: bool,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Tunnel stream opening header sent over [`ALPN_PAIR_TUNNEL`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelOpenRequest {
    /// Logical service name registered on the remote host (e.g. `"oap-http"`, `"oap-worker"`).
    pub service: String,
}

/// Tunnel stream opening reply sent over [`ALPN_PAIR_TUNNEL`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelOpenResponse {
    pub ok: bool,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Local UDS or authenticated loopback TCP JSON-RPC request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsRequest {
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
}

/// Local UDS JSON-RPC response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdsResponse {
    pub ok: bool,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl UdsResponse {
    pub fn success(result: impl Serialize) -> Self {
        match serde_json::to_value(result) {
            Ok(val) => Self {
                ok: true,
                status: 200,
                result: Some(val),
                error: None,
            },
            Err(err) => Self::error(500, format!("serialization failed: {err}")),
        }
    }

    pub fn error(status: u16, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            status,
            result: None,
            error: Some(message.into()),
        }
    }
}

/// Pending host pairing entry visible to local UDS `status` callers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingInviteSummary {
    pub invite_id: String,
    pub scope: GrantScope,
    pub reserved_by: Option<EndpointId>,
    pub pending_sas: Option<String>,
    pub peer_label: Option<String>,
    pub expires_at_unix: u64,
}

/// Parameters for UDS `pairing.open`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPairingParams {
    pub scope: GrantScope,
    #[serde(default = "default_invite_ttl")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub grant_ttl_secs: Option<u64>,
    #[serde(default)]
    pub host_label: Option<String>,
    #[serde(default)]
    pub base_fragment_url: Option<String>,
    #[serde(default)]
    pub terminal_cols: Option<usize>,
    #[serde(default)]
    pub terminal_rows: Option<usize>,
}

const fn default_invite_ttl() -> u64 {
    300
}

/// Result returned by UDS `pairing.open`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenPairingResult {
    pub invite_id: String,
    pub invite: String,
    pub host_eid: EndpointId,
    pub relay_url: String,
    pub direct_addrs: Vec<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qr_error: Option<String>,
}

/// Parameters for UDS `pairing.confirm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmPairingParams {
    pub invite_id: String,
    pub peer_eid: EndpointId,
    pub sas: String,
}

/// Parameters for UDS `pairing.reject`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectPairingParams {
    pub invite_id: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Parameters for UDS `pairing.revoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokePeerParams {
    pub peer_eid: EndpointId,
}

/// Parameters for UDS `join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinParams {
    pub invite: String,
    #[serde(default)]
    pub peer_label: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub direct_addrs: Vec<SocketAddr>,
    #[serde(default = "default_true")]
    pub wait_for_decision: bool,
}

/// Result returned by UDS `join`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResult {
    pub invite_id: String,
    pub host_eid: EndpointId,
    pub sas: String,
    pub idempotent_retry: bool,
    pub approved: Option<bool>,
    pub scope: Option<GrantScope>,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_addrs: Vec<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
}

/// Parameters for UDS `dial`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DialParams {
    pub peer_eid: EndpointId,
    pub service: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub direct_addrs: Vec<SocketAddr>,
}

/// Parameters for UDS `baro.request`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaroRpcParams {
    pub peer_eid: EndpointId,
    pub op: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub direct_addrs: Vec<SocketAddr>,
}

/// Parameters for local-only UDS `service.retarget`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetargetServiceParams {
    pub name: String,
    pub target: String,
    #[serde(default)]
    pub required_capability: Option<Capability>,
}

/// Result returned by local-only UDS `service.retarget`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetargetServiceResult {
    pub name: String,
    pub required_capability: Capability,
    pub target: String,
    pub created: bool,
}

/// Result returned by local-only UDS `helper.shutdown`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShutdownResult {
    pub shutting_down: bool,
}

/// Result returned by UDS `status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResult {
    pub endpoint_id: EndpointId,
    pub endpoint_online: bool,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<SocketAddr>,
    pub policy_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_error: Option<String>,
    pub active_peers: Vec<EndpointId>,
    pub pending_invites: Vec<PendingInviteSummary>,
}
