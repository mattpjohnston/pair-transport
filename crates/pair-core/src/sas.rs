//! 6-digit Short Authentication String (SAS) derived via HKDF-SHA256 from RFC 8446 TLS EKM.

use std::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::identity::EndpointId;

/// RFC 8446 TLS Exporter label used by both endpoints to export 32 bytes of session EKM.
pub const SAS_EXPORTER_LABEL: &[u8] = b"pair-v1-sas";

/// Context bytes passed alongside [`SAS_EXPORTER_LABEL`] into `export_keying_material`.
pub const SAS_EXPORTER_CONTEXT: &[u8] = b"pair-transport/v1";

const HKDF_SALT: &[u8] = b"pair-transport/sas/v1";
const SAS_MODULUS: u32 = 1_000_000;
// Largest multiple of 1_000_000 fitting in u32 (for bias-free rejection sampling).
const REJECTION_LIMIT: u32 = 4_294_000_000;

/// 6-digit decimal Short Authentication String bound to a specific TLS session and endpoint pair.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SasCode(u32);

impl SasCode {
    /// Derives a 6-digit SAS from 32 bytes of TLS Exporter Keying Material bound to both
    /// `host_eid` and `client_eid`.
    ///
    /// Both host and client MUST pass `(ekm, &host_eid, &client_eid)` in the same role order
    /// (`host_eid` first, `client_eid` second) so a MITM or role-confusion attack cannot match.
    pub fn derive_from_ekm(ekm: &[u8; 32], host_eid: &EndpointId, client_eid: &EndpointId) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), ekm);
        let mut info = [0u8; 64];
        info[..32].copy_from_slice(host_eid.as_bytes());
        info[32..].copy_from_slice(client_eid.as_bytes());

        let mut okm = [0u8; 64];
        // 64 bytes is well below HKDF-SHA256's 255 * 32 = 8160 byte limit; expand is infallible.
        let _ = hk.expand(&info, &mut okm);

        for chunk in okm.as_chunks::<4>().0 {
            let word = u32::from_be_bytes(*chunk);
            if word < REJECTION_LIMIT {
                return Self(word % SAS_MODULUS);
            }
        }
        // Fallback if all 16 words fell in the top 0.02% tail (probability < 10^-60).
        let tail = u32::from_be_bytes([okm[60], okm[61], okm[62], okm[63]]);
        Self(tail % SAS_MODULUS)
    }

    /// Returns the numeric code in `0..1_000_000`.
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Formats the code as 6 zero-padded ASCII digits (e.g. `"042198"`).
    pub fn digits(self) -> String {
        format!("{:06}", self.0)
    }

    /// Formats the code as two 3-digit groups for human display (e.g. `"042 198"`).
    pub fn grouped(self) -> String {
        format!("{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }

    /// Constant-time comparison against user-supplied SAS digits (ignoring spaces and hyphens).
    pub fn verify_constant_time(self, candidate: &str) -> bool {
        let cleaned: String = candidate
            .chars()
            .filter(|ch| *ch != ' ' && *ch != '-')
            .collect();
        if cleaned.len() != 6 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let expected = self.digits();
        bool::from(expected.as_bytes().ct_eq(cleaned.as_bytes()))
    }
}

impl fmt::Debug for SasCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SasCode").field(&self.digits()).finish()
    }
}

impl fmt::Display for SasCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.digits())
    }
}
