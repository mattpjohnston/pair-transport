//! Core post-quantum local-first pairing primitives.
//!
//! Pure Rust library with zero async runtime requirement, compiling cleanly on
//! native hosts and `wasm32-unknown-unknown`.

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod fs_secure;

pub mod grant;
pub mod identity;
pub mod invite;
pub mod pending;
pub mod policy;
pub mod pq;
pub mod sas;
pub mod supervisor;
pub mod token;
