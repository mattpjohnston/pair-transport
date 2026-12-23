//! Stateless Ed25519-signed `rat_v1` relay access token codec and constant-time verifier.

use std::collections::BTreeMap;

use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::identity::{EndpointId, IdentityKeypair};

/// Wire prefix for version 1 relay access tokens (`rat_v1.<payload_b64>.<sig_b64>`).
pub const RAT_V1_PREFIX: &str = "rat_v1";

/// Access tier carried inside a `rat_v1` token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenTier {
    /// Unauthenticated accountless pairing / bootstrap tier (subject to free-tier limits).
    Bootstrap,
    /// Authenticated paired tier.
    Paired,
}

/// Claims encoded in the `Base64URL` payload of a `rat_v1` token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAccessTokenClaims {
    /// Token schema version (must equal `1`).
    pub v: u8,
    /// Signing key identifier used for zero-downtime key rotation.
    pub kid: String,
    /// `EndpointId` to which this token is cryptographically bound.
    pub eid: EndpointId,
    /// Allowed relay region (`"*"` or exact region tag such as `"eu1"`).
    pub rgn: String,
    /// Expiration timestamp (Unix seconds).
    pub exp: u64,
    /// Access tier (`bootstrap` or `paired`).
    pub tier: TokenTier,
    /// Advisory per-client bandwidth limit in KiB/s (e.g. `512`).
    pub kbps: u32,
}

/// Errors returned while signing or verifying a `rat_v1` token.
#[derive(Debug, Error)]
pub enum TokenError {
    /// Token string did not match `rat_v1.<payload>.<sig>`.
    #[error("malformed rat_v1 token: {0}")]
    Malformed(String),
    /// Signing key ID was not present in the verifier's keyring.
    #[error("unknown token signing key id `{0}`")]
    UnknownKeyId(String),
    /// Ed25519 signature over `rat_v1.<payload>` failed verification.
    #[error("invalid rat_v1 signature")]
    InvalidSignature,
    /// Token schema version is unsupported.
    #[error("unsupported rat_v1 version {0}")]
    UnsupportedVersion(u8),
    /// Token has expired (`now_unix >= exp`).
    #[error("rat_v1 token expired")]
    Expired,
    /// Token is bound to a different `EndpointId` than the connecting peer.
    #[error("rat_v1 endpoint_id mismatch")]
    EndpointMismatch,
    /// Token region does not permit this relay region.
    #[error("rat_v1 region `{token_region}` not permitted for relay `{relay_region}`")]
    RegionMismatch {
        token_region: String,
        relay_region: String,
    },
    /// Invalid verifying key bytes when registering into a keyring.
    #[error("invalid ed25519 verifying key: {0}")]
    InvalidVerifyingKey(String),
    /// JSON serialization/deserialization error.
    #[error("rat_v1 JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Minting signer holding an Ed25519 keypair and key ID (`kid`).
#[derive(Debug, Clone)]
pub struct TokenSigner {
    kid: String,
    keypair: IdentityKeypair,
}

impl TokenSigner {
    /// Creates a new `rat_v1` token signer.
    pub fn new(kid: impl Into<String>, keypair: IdentityKeypair) -> Self {
        Self {
            kid: kid.into(),
            keypair,
        }
    }

    /// Returns this signer's key ID (`kid`).
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Returns the public key (`EndpointId` encoding) to register in [`TokenKeyring`].
    pub fn public_key_bytes(&self) -> [u8; 32] {
        *self.keypair.endpoint_id().as_bytes()
    }

    /// Signs `claims` into a compact `rat_v1.<payload_b64>.<sig_b64>` string.
    pub fn sign(&self, claims: &RelayAccessTokenClaims) -> Result<String, TokenError> {
        if claims.v != 1 {
            return Err(TokenError::UnsupportedVersion(claims.v));
        }
        let payload_json = serde_json::to_vec(claims)?;
        let payload_b64 = BASE64URL_NOPAD.encode(&payload_json);
        let signing_input = format!("{RAT_V1_PREFIX}.{payload_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        let sig_b64 = BASE64URL_NOPAD.encode(&sig);
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Convenience helper to construct and sign a `rat_v1` token for `eid`.
    pub fn mint(
        &self,
        eid: EndpointId,
        region: impl Into<String>,
        exp_unix: u64,
        tier: TokenTier,
        kbps: u32,
    ) -> Result<String, TokenError> {
        let claims = RelayAccessTokenClaims {
            v: 1,
            kid: self.kid.clone(),
            eid,
            rgn: region.into(),
            exp: exp_unix,
            tier,
            kbps,
        };
        self.sign(&claims)
    }
}

/// Read-only keyring of trusted Ed25519 public keys used by `pair-relay` to verify `rat_v1` tokens.
#[derive(Debug, Clone, Default)]
pub struct TokenKeyring {
    keys: BTreeMap<String, VerifyingKey>,
}

impl TokenKeyring {
    /// Creates an empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a trusted Ed25519 verifying key under `kid`.
    pub fn insert_public_key(
        &mut self,
        kid: impl Into<String>,
        public_key_bytes: [u8; 32],
    ) -> Result<(), TokenError> {
        let key = VerifyingKey::from_bytes(&public_key_bytes)
            .map_err(|err| TokenError::InvalidVerifyingKey(err.to_string()))?;
        self.keys.insert(kid.into(), key);
        Ok(())
    }

    /// Registers a trusted Ed25519 verifying key encoded as 64-character hex.
    pub fn insert_public_key_hex(
        &mut self,
        kid: impl Into<String>,
        hex: &str,
    ) -> Result<(), TokenError> {
        let eid = EndpointId::from_hex(hex)
            .map_err(|err| TokenError::InvalidVerifyingKey(err.to_string()))?;
        self.insert_public_key(kid, *eid.as_bytes())
    }

    /// Verifies a `rat_v1` token in constant time, binding it to `expected_eid`,
    /// `expected_region`, and `now_unix`.
    pub fn verify(
        &self,
        token: &str,
        expected_eid: &EndpointId,
        expected_region: &str,
        now_unix: u64,
    ) -> Result<RelayAccessTokenClaims, TokenError> {
        let mut parts = token.trim().split('.');
        let prefix = parts
            .next()
            .ok_or_else(|| TokenError::Malformed("missing prefix".into()))?;
        let payload_b64 = parts
            .next()
            .ok_or_else(|| TokenError::Malformed("missing payload".into()))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| TokenError::Malformed("missing signature".into()))?;
        if parts.next().is_some() {
            return Err(TokenError::Malformed("unexpected trailing segments".into()));
        }
        if !bool::from(prefix.as_bytes().ct_eq(RAT_V1_PREFIX.as_bytes())) {
            return Err(TokenError::Malformed(format!(
                "expected `{RAT_V1_PREFIX}` prefix"
            )));
        }

        let sig_bytes = BASE64URL_NOPAD
            .decode(sig_b64.as_bytes())
            .map_err(|err| TokenError::Malformed(format!("invalid signature base64url: {err}")))?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|vec: Vec<u8>| {
            TokenError::Malformed(format!("expected 64-byte signature, got {}", vec.len()))
        })?;

        let payload_bytes = BASE64URL_NOPAD
            .decode(payload_b64.as_bytes())
            .map_err(|err| TokenError::Malformed(format!("invalid payload base64url: {err}")))?;
        let claims: RelayAccessTokenClaims = serde_json::from_slice(&payload_bytes)?;

        if claims.v != 1 {
            return Err(TokenError::UnsupportedVersion(claims.v));
        }

        let verifying_key = self
            .keys
            .get(&claims.kid)
            .ok_or_else(|| TokenError::UnknownKeyId(claims.kid.clone()))?;

        let signing_input = format!("{RAT_V1_PREFIX}.{payload_b64}");
        let signature = Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|_| TokenError::InvalidSignature)?;

        if now_unix >= claims.exp {
            return Err(TokenError::Expired);
        }

        if !claims.eid.ct_eq(expected_eid) {
            return Err(TokenError::EndpointMismatch);
        }

        let region_allowed = bool::from(claims.rgn.as_bytes().ct_eq(b"*"))
            || bool::from(claims.rgn.as_bytes().ct_eq(expected_region.as_bytes()));
        if !region_allowed {
            return Err(TokenError::RegionMismatch {
                token_region: claims.rgn,
                relay_region: expected_region.to_string(),
            });
        }

        Ok(claims)
    }
}
