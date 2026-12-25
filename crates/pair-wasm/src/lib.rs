//! Browser/PWA post-quantum pairing client compiled to `wasm32-unknown-unknown`.
//!
//! Uses `iroh 1.7.0` (`default-features = false`, `tls-ring-ml-kem`) with
//! [`pair_core::pq::strict_pq_provider`] so browser PWAs speak real QUIC TLS 1.3 +
//! `X25519MLKEM768` over `wss://` (`?token=rat_v1`) straight to a paired workstation.

use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use iroh::endpoint::{Connection, Endpoint, presets};
use iroh::{EndpointAddr, RelayMode, RelayProtocolVersion};
use iroh_base::RelayUrl;
use iroh_relay::{RelayConfig, RelayMap};
use pair_core::grant::GrantScope;
use pair_core::identity::{EndpointId, IdentityKeypair};
use pair_core::invite::PairInvite;
use pair_core::pq::{strict_pq_provider, verify_strict_pq_provider};
use pair_core::sas::{SAS_EXPORTER_CONTEXT, SAS_EXPORTER_LABEL, SasCode};
use serde::Serialize;
use wasm_bindgen::prelude::*;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const ONLINE_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_TOKEN_PROOF_PREFIX: &str = "pair-edge/relay-token/v1";

#[derive(Debug, Serialize)]
struct ParsedInviteView {
    host_eid: String,
    relay_url: String,
    tailscale_url: Option<String>,
    host_label: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    direct_addrs: Vec<String>,
    scope: GrantScope,
    expires_at_unix: u64,
}

fn parse_secret_seed(secret_key_hex: &str) -> Result<IdentityKeypair, JsValue> {
    let normalized = secret_key_hex.trim().to_ascii_lowercase();
    let decoded = HEXLOWER
        .decode(normalized.as_bytes())
        .map_err(|err| JsValue::from_str(&format!("invalid secret_key_hex: {err}")))?;
    let seed: [u8; 32] = decoded.try_into().map_err(|vec: Vec<u8>| {
        JsValue::from_str(&format!(
            "secret_key_hex must decode to 32 bytes, got {}",
            vec.len()
        ))
    })?;
    Ok(IdentityKeypair::from_secret_bytes(seed))
}

/// Generates a fresh 32-byte Ed25519 identity seed encoded as 64 lowercase hex characters.
///
/// The PWA stores this seed in `IndexedDB` / `WebCrypto` storage so its `EndpointId` persists
/// across reconnects and matches both `rat_v1` relay tokens and host `trusted_peers.json`.
#[wasm_bindgen]
pub fn generate_identity_seed_hex() -> Result<String, JsValue> {
    let kp = IdentityKeypair::generate().map_err(|err| JsValue::from_str(&err.to_string()))?;
    Ok(HEXLOWER.encode(&kp.to_secret_bytes()))
}

/// Derives the 64-character hex `EndpointId` for a persisted `secret_key_hex` seed.
#[wasm_bindgen]
pub fn derive_endpoint_id_hex(secret_key_hex: &str) -> Result<String, JsValue> {
    let kp = parse_secret_seed(secret_key_hex)?;
    Ok(kp.endpoint_id().to_hex())
}

/// Signs the `pair-edge` `/v1/relay-token` proof-of-possession payload for `secret_key_hex`.
///
/// Returns the `Base64URL` (no-pad) 64-byte Ed25519 signature over:
/// `pair-edge/relay-token/v1\n{eid}\n{ts_unix}\n{nonce}\n{region}`
#[wasm_bindgen]
pub fn sign_relay_token_proof(
    secret_key_hex: &str,
    ts_unix: u64,
    nonce: &str,
    region: &str,
) -> Result<String, JsValue> {
    let kp = parse_secret_seed(secret_key_hex)?;
    let eid = kp.endpoint_id().to_hex();
    let msg = format!("{RELAY_TOKEN_PROOF_PREFIX}\n{eid}\n{ts_unix}\n{nonce}\n{region}");
    let sig = kp.sign(msg.as_bytes());
    Ok(BASE64URL_NOPAD.encode(&sig))
}

/// Parses a `pair-invite/1:...` token or `#fragment` URL entirely inside WASM memory
/// without sending the embedded `join_token` to any web origin.
#[wasm_bindgen]
pub fn parse_pair_invite(input: &str) -> Result<String, JsValue> {
    let trimmed = input.trim();
    let invite = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        PairInvite::from_fragment_url(trimmed)
    } else {
        PairInvite::decode(trimmed)
    }
    .map_err(|err| JsValue::from_str(&err.to_string()))?;

    let view = ParsedInviteView {
        host_eid: invite.host_eid.to_hex(),
        relay_url: invite.relay_url,
        tailscale_url: invite.tailscale_url,
        host_label: invite.host_label,
        direct_addrs: invite
            .direct_addrs
            .into_iter()
            .map(|a| a.to_string())
            .collect(),
        scope: invite.scope,
        expires_at_unix: invite.expires_at_unix,
    };
    serde_json::to_string(&view).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Authenticated post-quantum WASM client connected to a workstation via `wss://` relay.
#[derive(Debug)]
#[wasm_bindgen]
pub struct PairWasmClient {
    endpoint: Endpoint,
    conn: Connection,
    local_eid: EndpointId,
    host_eid: EndpointId,
    sas: SasCode,
}

#[wasm_bindgen]
impl PairWasmClient {
    /// Connects to a workstation `host_eid_hex` through `relay_url` authenticated by `rat_v1_token`,
    /// using the caller's persisted `secret_key_hex` (whose `EndpointId` matches `rat_v1_token`),
    /// enforcing strict `X25519MLKEM768` + `iroh-relay-v3`, and deriving the 6-digit TLS EKM SAS.
    #[wasm_bindgen]
    pub async fn connect(
        secret_key_hex: String,
        relay_url: String,
        rat_v1_token: String,
        host_eid_hex: String,
        alpn: String,
    ) -> Result<Self, JsValue> {
        let identity = parse_secret_seed(&secret_key_hex)?;
        let pq_provider = strict_pq_provider();
        verify_strict_pq_provider(&pq_provider)
            .map_err(|err| JsValue::from_str(&err.to_string()))?;

        let parsed_relay: RelayUrl = relay_url
            .parse()
            .map_err(|err| JsValue::from_str(&format!("invalid relay url: {err}")))?;
        let host_eid = EndpointId::from_hex(&host_eid_hex)
            .map_err(|err| JsValue::from_str(&err.to_string()))?;
        let host_iroh_id = host_eid
            .to_iroh()
            .map_err(|err| JsValue::from_str(&err.to_string()))?;

        let relay_cfg = RelayConfig::new(parsed_relay.clone(), None).with_auth_token(rat_v1_token);
        let relay_map = RelayMap::from_iter([relay_cfg]);

        let endpoint = Endpoint::builder(presets::Empty)
            .secret_key(identity.to_iroh_secret_key())
            .crypto_provider(pq_provider)
            .relay_mode(RelayMode::Custom(relay_map))
            .min_relay_protocol_version(RelayProtocolVersion::V3)
            .bind()
            .await
            .map_err(|err| JsValue::from_str(&format!("endpoint bind failed: {err}")))?;

        if n0_future::time::timeout(ONLINE_TIMEOUT, endpoint.online())
            .await
            .is_err()
        {
            endpoint.close().await;
            return Err(JsValue::from_str(
                "timed out connecting to relay (check rat_v1 token and relay URL)",
            ));
        }

        let target = EndpointAddr::from(host_iroh_id).with_relay_url(parsed_relay);
        let conn = match endpoint.connect(target, alpn.as_bytes()).await {
            Ok(conn) => conn,
            Err(err) => {
                endpoint.close().await;
                return Err(JsValue::from_str(&format!("connect failed: {err}")));
            }
        };

        let local_eid = EndpointId::from_iroh(endpoint.id());
        let mut ekm = [0u8; 32];
        if let Err(err) =
            conn.export_keying_material(&mut ekm, SAS_EXPORTER_LABEL, SAS_EXPORTER_CONTEXT)
        {
            conn.close(1u32.into(), b"ekm export failed");
            endpoint.close().await;
            return Err(JsValue::from_str(&format!(
                "TLS EKM export failed: {err:?}"
            )));
        }
        let sas = SasCode::derive_from_ekm(&ekm, &host_eid, &local_eid);

        Ok(Self {
            endpoint,
            conn,
            local_eid,
            host_eid,
            sas,
        })
    }

    /// Returns the 6-digit TLS EKM SAS code (e.g. `"042198"`).
    #[wasm_bindgen(getter)]
    pub fn sas_code(&self) -> String {
        self.sas.digits()
    }

    /// Returns the grouped 6-digit SAS code (e.g. `"042 198"`).
    #[wasm_bindgen(getter)]
    pub fn sas_grouped(&self) -> String {
        self.sas.grouped()
    }

    /// Returns this browser client's persisted `EndpointId` hex string.
    #[wasm_bindgen(getter)]
    pub fn local_endpoint_id(&self) -> String {
        self.local_eid.to_hex()
    }

    /// Returns the connected host's `EndpointId` hex string.
    #[wasm_bindgen(getter)]
    pub fn host_endpoint_id(&self) -> String {
        self.host_eid.to_hex()
    }

    /// Opens a bidirectional QUIC stream, writes `payload`, and reads the response up to 1 MiB.
    #[wasm_bindgen]
    pub async fn send_request(&self, payload: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|err| JsValue::from_str(&format!("open_bi failed: {err}")))?;
        send.write_all(&payload)
            .await
            .map_err(|err| JsValue::from_str(&format!("write failed: {err}")))?;
        send.finish()
            .map_err(|err| JsValue::from_str(&format!("finish failed: {err}")))?;
        recv.read_to_end(MAX_RESPONSE_BYTES)
            .await
            .map_err(|err| JsValue::from_str(&format!("read failed: {err}")))
    }

    /// Gracefully closes the QUIC connection and underlying relay WebSocket.
    #[wasm_bindgen]
    pub async fn close(self) {
        self.conn.close(0u32.into(), b"client closed");
        self.endpoint.close().await;
    }
}
