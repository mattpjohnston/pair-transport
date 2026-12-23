//! Ed25519 device identity keypairs, `EndpointId`, and `0600` symlink-safe persistence.

use std::fmt;
use std::str::FromStr;

use data_encoding::HEXLOWER;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;
use thiserror::Error;

#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

#[cfg(not(target_arch = "wasm32"))]
use crate::fs_secure::{SecureFsError, read_verified_bytes, write_atomic_0600};

/// Errors related to Ed25519 identities and key persistence.
#[derive(Debug, Error)]
pub enum IdentityError {
    /// Key or endpoint ID encoding is invalid.
    #[error("invalid endpoint id: {0}")]
    InvalidEndpointId(String),
    /// Public key bytes are not a valid Ed25519 curve point.
    #[error("invalid ed25519 public key: {0}")]
    InvalidPublicKey(String),
    /// Signature bytes failed verification.
    #[error("signature verification failed")]
    InvalidSignature,
    /// CSPRNG failure while generating key material.
    #[error("failed to generate random key material: {0}")]
    RandomFailure(String),
    /// Key file format or length is invalid.
    #[error("invalid key file format: {0}")]
    InvalidKeyFile(String),
    /// Filesystem or permission error during key persistence.
    #[cfg(not(target_arch = "wasm32"))]
    #[error(transparent)]
    Fs(#[from] SecureFsError),
}

/// 32-byte Ed25519 public key identifying an endpoint across `pair-core`, `iroh`, and `pair-edge`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointId([u8; 32]);

impl EndpointId {
    /// Constructs an `EndpointId` after validating that `bytes` is a valid Ed25519 verifying key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, IdentityError> {
        let _ = VerifyingKey::from_bytes(&bytes)
            .map_err(|err| IdentityError::InvalidPublicKey(err.to_string()))?;
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte public key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the public key as lowercase 64-character hex.
    pub fn to_hex(&self) -> String {
        HEXLOWER.encode(&self.0)
    }

    /// Parses a 64-character hex string into an `EndpointId`.
    pub fn from_hex(s: &str) -> Result<Self, IdentityError> {
        let normalized = s.trim().to_ascii_lowercase();
        let decoded = HEXLOWER
            .decode(normalized.as_bytes())
            .map_err(|err| IdentityError::InvalidEndpointId(err.to_string()))?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|vec: Vec<u8>| {
            IdentityError::InvalidEndpointId(format!("expected 32 bytes, got {}", vec.len()))
        })?;
        Self::from_bytes(bytes)
    }

    /// Returns a short 10-character display prefix for logs and UI labels.
    pub fn short_id(&self) -> String {
        let hex = self.to_hex();
        hex[..10].to_string()
    }

    /// Constant-time equality comparison against another `EndpointId`.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }

    /// Converts into an `iroh_base::EndpointId`.
    pub fn to_iroh(&self) -> Result<iroh_base::EndpointId, IdentityError> {
        iroh_base::EndpointId::from_bytes(&self.0)
            .map_err(|err| IdentityError::InvalidPublicKey(err.to_string()))
    }

    /// Converts from an `iroh_base::EndpointId`.
    pub fn from_iroh(id: iroh_base::EndpointId) -> Self {
        Self(*id.as_bytes())
    }

    /// Verifies an Ed25519 signature over `message`.
    pub fn verify_signature(
        &self,
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), IdentityError> {
        let verifying_key = VerifyingKey::from_bytes(&self.0)
            .map_err(|err| IdentityError::InvalidPublicKey(err.to_string()))?;
        let sig = Signature::from_bytes(signature);
        verifying_key
            .verify(message, &sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

impl fmt::Debug for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EndpointId").field(&self.to_hex()).finish()
    }
}

impl fmt::Display for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for EndpointId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for EndpointId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for EndpointId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Ed25519 identity keypair owning an endpoint's secret key.
#[derive(Clone)]
pub struct IdentityKeypair {
    signing_key: SigningKey,
}

impl fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("endpoint_id", &self.endpoint_id().to_hex())
            .finish_non_exhaustive()
    }
}

impl IdentityKeypair {
    /// Generates a fresh Ed25519 identity keypair using OS cryptographic randomness.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|err| IdentityError::RandomFailure(err.to_string()))?;
        Ok(Self::from_secret_bytes(seed))
    }

    /// Reconstructs an identity keypair from raw 32-byte Ed25519 secret seed bytes.
    pub fn from_secret_bytes(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Returns the raw 32-byte secret key seed.
    pub fn to_secret_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Returns the public [`EndpointId`] corresponding to this keypair.
    pub fn endpoint_id(&self) -> EndpointId {
        EndpointId(self.signing_key.verifying_key().to_bytes())
    }

    /// Returns the underlying `ed25519_dalek::VerifyingKey`.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Signs `message` with Ed25519.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// Converts into an `iroh_base::SecretKey` with the exact same `EndpointId`.
    pub fn to_iroh_secret_key(&self) -> iroh_base::SecretKey {
        iroh_base::SecretKey::from_bytes(&self.to_secret_bytes())
    }

    /// Saves the secret key atomically with `0600` permissions, rejecting symlinks.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn save_to_path(&self, path: &Path) -> Result<(), IdentityError> {
        let payload = format!(
            "pair-ed25519-v1:{}\n",
            HEXLOWER.encode(&self.to_secret_bytes())
        );
        write_atomic_0600(path, payload.as_bytes())?;
        Ok(())
    }

    /// Loads an identity keypair from a symlink-free `0600` key file.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &Path) -> Result<Self, IdentityError> {
        let raw = read_verified_bytes(path, true)?;
        let text = std::str::from_utf8(&raw)
            .map_err(|err| IdentityError::InvalidKeyFile(err.to_string()))?
            .trim();
        let hex = text.strip_prefix("pair-ed25519-v1:").ok_or_else(|| {
            IdentityError::InvalidKeyFile("missing pair-ed25519-v1: prefix".into())
        })?;
        let decoded = HEXLOWER
            .decode(hex.as_bytes())
            .map_err(|err| IdentityError::InvalidKeyFile(err.to_string()))?;
        let seed: [u8; 32] = decoded.try_into().map_err(|vec: Vec<u8>| {
            IdentityError::InvalidKeyFile(format!("expected 32 secret bytes, got {}", vec.len()))
        })?;
        Ok(Self::from_secret_bytes(seed))
    }

    /// Loads an existing identity keypair or generates and persists a new `0600` keypair.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_or_create(path: &Path) -> Result<Self, IdentityError> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Self::load_from_path(path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let keypair = Self::generate()?;
                keypair.save_to_path(path)?;
                Ok(keypair)
            }
            Err(source) => Err(IdentityError::Fs(SecureFsError::Io {
                path: path.display().to_string(),
                source,
            })),
        }
    }
}
