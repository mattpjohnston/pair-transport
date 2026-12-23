//! Strict Post-Quantum TLS `CryptoProvider` pinning pure-Rust `X25519MLKEM768`.

use std::sync::Arc;

use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use thiserror::Error;

/// Errors raised when validating post-quantum TLS provider invariants.
#[derive(Debug, Error)]
pub enum PqError {
    /// The configured provider either lacks `X25519MLKEM768` or allows classical fallback.
    #[error("crypto provider must pin X25519MLKEM768 exclusively, found groups: {found:?}")]
    NotStrictPq { found: Vec<NamedGroup> },
}

/// Returns a pure-Rust `rustls::crypto::CryptoProvider` pinning `X25519MLKEM768` ONLY.
///
/// Uses `rustls`'s `ring` backend plus `noq::crypto::rustls::X25519MLKEM768` (pure Rust
/// `ml-kem`, zero C toolchain, works identically on native targets and `wasm32-unknown-unknown`).
///
/// Any peer or relay offering only classical key exchange (`X25519`, `secp256r1`, etc.) is
/// hard-rejected at the TLS 1.3 handshake in both client and server roles.
pub fn strict_pq_provider() -> Arc<CryptoProvider> {
    // Reason (2026-12-23): rustls 0.23.46 deprecated `ring::default_provider()` because stock
    // ring omits ML-KEM; we immediately replace `kx_groups` with pure-Rust `X25519MLKEM768`
    // from `noq::crypto::rustls` so native and wasm32 both enforce strict PQ with zero C deps.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![noq::crypto::rustls::X25519MLKEM768];
    Arc::new(provider)
}

/// Verifies at runtime that a [`CryptoProvider`] offers strictly `X25519MLKEM768` with no
/// classical fallback groups.
pub fn verify_strict_pq_provider(provider: &CryptoProvider) -> Result<(), PqError> {
    let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    if groups.as_slice() == [NamedGroup::X25519MLKEM768] {
        Ok(())
    } else {
        Err(PqError::NotStrictPq { found: groups })
    }
}

/// Returns a classical-only (`X25519` without ML-KEM) `CryptoProvider` **strictly for negative
/// tests** proving that strict PQ endpoints and relays hard-reject classical-only peers.
pub fn classical_only_provider_for_testing() -> Arc<CryptoProvider> {
    // Reason (2026-12-23): intentionally constructs a classical X25519-only provider solely for
    // negative handshake tests confirming strict PQ rejection.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .kx_groups
        .retain(|g| g.name() == NamedGroup::X25519);
    Arc::new(provider)
}
