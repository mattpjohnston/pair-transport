//! Compact binary `pair-invite/1:` codec, URL `#fragment` support, and TTY-width-checked ANSI QR.

use data_encoding::BASE64URL_NOPAD;
use qrcode::{Color, EcLevel, QrCode};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::grant::GrantScope;
use crate::identity::EndpointId;

/// Wire prefix for text-encoded invites.
pub const PAIR_INVITE_PREFIX: &str = "pair-invite/1:";

const INVITE_VERSION_V1: u8 = 1;
const FLAG_HAS_TAILSCALE_URL: u8 = 0b0000_0001;
const FLAG_HAS_HOST_LABEL: u8 = 0b0000_0010;
const ALLOWED_FLAGS_MASK: u8 = FLAG_HAS_TAILSCALE_URL | FLAG_HAS_HOST_LABEL;
const MAX_URL_LEN: usize = 512;
const MAX_LABEL_LEN: usize = 64;

/// Errors returned while encoding, decoding, or rendering a pairing invite.
#[derive(Debug, Error)]
pub enum InviteError {
    /// Random token generation failed.
    #[error("failed to generate invite join token: {0}")]
    RandomFailure(String),
    /// Invite prefix is missing or unrecognized.
    #[error("invalid invite prefix: expected `{PAIR_INVITE_PREFIX}`")]
    InvalidPrefix,
    /// `Base64URL` decoding failed.
    #[error("invalid base64url invite payload: {0}")]
    InvalidBase64(String),
    /// Binary framing is truncated, corrupted, or carries an unknown version/flags/scope.
    #[error("invalid binary invite: {0}")]
    InvalidBinary(String),
    /// Relay or Tailscale URL is invalid or uses an unsupported scheme.
    #[error("invalid invite url `{url}`: {reason}")]
    InvalidUrl { url: String, reason: String },
    /// Host label exceeds length limits.
    #[error("host label too long: {len} bytes (max {MAX_LABEL_LEN})")]
    LabelTooLong { len: usize },
    /// Fragment URL did not contain a `#fragment` invite.
    #[error("invite url is missing `#fragment` payload")]
    MissingFragment,
    /// QR encoding failed.
    #[error("failed to encode QR code: {0}")]
    QrEncode(String),
    /// Terminal dimensions are too narrow to render an ungarbled QR code.
    #[error("terminal too narrow: need {need_cols}x{need_rows} (have {have_cols}x{have_rows})")]
    TerminalTooNarrow {
        need_cols: usize,
        need_rows: usize,
        have_cols: usize,
        have_rows: usize,
    },
}

/// Out-of-band pairing invite passed via QR, clipboard, or URL `#fragment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairInvite {
    /// Host's authenticated Ed25519 `EndpointId`.
    pub host_eid: EndpointId,
    /// Canonical relay URL (e.g. `https://eu1.relay.example.com/`).
    pub relay_url: String,
    /// Optional direct Tailscale Serve fast-path URL (`https://<host>.ts.net`).
    pub tailscale_url: Option<String>,
    /// Optional human-readable host label.
    pub host_label: Option<String>,
    /// Single-use 256-bit secret sent strictly inside the established PQ QUIC tunnel.
    pub join_token: [u8; 32],
    /// Expiration timestamp (Unix seconds).
    pub expires_at_unix: u64,
    /// Scoped grant that the host will issue on confirmation.
    pub scope: GrantScope,
}

impl PairInvite {
    /// Creates a new invite with a freshly generated 256-bit cryptographic `join_token`.
    pub fn generate(
        host_eid: EndpointId,
        relay_url: impl Into<String>,
        expires_at_unix: u64,
        scope: GrantScope,
    ) -> Result<Self, InviteError> {
        let relay_url = relay_url.into();
        validate_relay_url(&relay_url)?;
        let mut join_token = [0u8; 32];
        getrandom::fill(&mut join_token)
            .map_err(|err| InviteError::RandomFailure(err.to_string()))?;
        Ok(Self {
            host_eid,
            relay_url,
            tailscale_url: None,
            host_label: None,
            join_token,
            expires_at_unix,
            scope,
        })
    }

    /// Attaches an optional HTTPS Tailscale Serve URL fast-path hint.
    pub fn with_tailscale_url(mut self, url: impl Into<String>) -> Result<Self, InviteError> {
        let url = url.into();
        validate_https_url(&url)?;
        self.tailscale_url = Some(url);
        Ok(self)
    }

    /// Attaches an optional short host label (<= 64 bytes).
    pub fn with_host_label(mut self, label: impl Into<String>) -> Result<Self, InviteError> {
        let label = label.into();
        if label.len() > MAX_LABEL_LEN {
            return Err(InviteError::LabelTooLong { len: label.len() });
        }
        self.host_label = Some(label);
        Ok(self)
    }

    /// Returns true if the invite has expired at `now_unix` (inclusive boundary).
    pub const fn is_expired(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at_unix
    }

    /// Returns the SHA-256 digest of the canonical binary invite representation.
    pub fn invite_hash(&self) -> Result<[u8; 32], InviteError> {
        let bytes = self.to_bytes()?;
        let digest = Sha256::digest(&bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Encodes the invite into its compact binary representation (~110-140 bytes typical).
    pub fn to_bytes(&self) -> Result<Vec<u8>, InviteError> {
        validate_relay_url(&self.relay_url)?;
        if let Some(ref ts) = self.tailscale_url {
            validate_https_url(ts)?;
        }
        if let Some(ref label) = self.host_label
            && label.len() > MAX_LABEL_LEN
        {
            return Err(InviteError::LabelTooLong { len: label.len() });
        }

        let relay_bytes = self.relay_url.as_bytes();
        let relay_len = u16::try_from(relay_bytes.len()).map_err(|_| InviteError::InvalidUrl {
            url: self.relay_url.clone(),
            reason: "relay url exceeds u16 length".into(),
        })?;

        let mut flags = 0u8;
        if self.tailscale_url.is_some() {
            flags |= FLAG_HAS_TAILSCALE_URL;
        }
        if self.host_label.is_some() {
            flags |= FLAG_HAS_HOST_LABEL;
        }

        let mut out = Vec::with_capacity(80 + relay_bytes.len());
        out.push(INVITE_VERSION_V1);
        out.push(flags);
        out.push(self.scope.to_wire_byte());
        out.extend_from_slice(self.host_eid.as_bytes());
        out.extend_from_slice(&self.join_token);
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        out.extend_from_slice(&relay_len.to_be_bytes());
        out.extend_from_slice(relay_bytes);

        if let Some(ref ts) = self.tailscale_url {
            let ts_bytes = ts.as_bytes();
            let ts_len = u16::try_from(ts_bytes.len()).map_err(|_| InviteError::InvalidUrl {
                url: ts.clone(),
                reason: "tailscale url exceeds u16 length".into(),
            })?;
            out.extend_from_slice(&ts_len.to_be_bytes());
            out.extend_from_slice(ts_bytes);
        }

        if let Some(ref label) = self.host_label {
            let label_bytes = label.as_bytes();
            let label_len = u8::try_from(label_bytes.len())
                .map_err(|_| InviteError::LabelTooLong { len: label.len() })?;
            out.push(label_len);
            out.extend_from_slice(label_bytes);
        }

        Ok(out)
    }

    /// Decodes a compact binary invite produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, InviteError> {
        if bytes.len() < 77 {
            return Err(InviteError::InvalidBinary(format!(
                "invite too short: {} bytes",
                bytes.len()
            )));
        }

        let version = bytes[0];
        if version != INVITE_VERSION_V1 {
            return Err(InviteError::InvalidBinary(format!(
                "unsupported invite version {version}"
            )));
        }

        let flags = bytes[1];
        if (flags & !ALLOWED_FLAGS_MASK) != 0 {
            return Err(InviteError::InvalidBinary(format!(
                "unknown invite flags {flags:#x}"
            )));
        }

        let scope = GrantScope::from_wire_byte(bytes[2]).ok_or_else(|| {
            InviteError::InvalidBinary(format!("unknown scope byte {}", bytes[2]))
        })?;

        let mut host_eid_bytes = [0u8; 32];
        host_eid_bytes.copy_from_slice(&bytes[3..35]);
        let host_eid = EndpointId::from_bytes(host_eid_bytes)
            .map_err(|err| InviteError::InvalidBinary(err.to_string()))?;

        let mut join_token = [0u8; 32];
        join_token.copy_from_slice(&bytes[35..67]);

        let mut exp_bytes = [0u8; 8];
        exp_bytes.copy_from_slice(&bytes[67..75]);
        let expires_at_unix = u64::from_be_bytes(exp_bytes);

        let mut cursor = 75usize;
        let relay_url = read_u16_string(bytes, &mut cursor, "relay_url")?;
        validate_relay_url(&relay_url)?;

        let tailscale_url = if (flags & FLAG_HAS_TAILSCALE_URL) != 0 {
            let url = read_u16_string(bytes, &mut cursor, "tailscale_url")?;
            validate_https_url(&url)?;
            Some(url)
        } else {
            None
        };

        let host_label = if (flags & FLAG_HAS_HOST_LABEL) != 0 {
            if cursor >= bytes.len() {
                return Err(InviteError::InvalidBinary(
                    "truncated host_label length".into(),
                ));
            }
            let len = usize::from(bytes[cursor]);
            cursor += 1;
            if len > MAX_LABEL_LEN {
                return Err(InviteError::LabelTooLong { len });
            }
            let end = cursor.saturating_add(len);
            if end > bytes.len() {
                return Err(InviteError::InvalidBinary("truncated host_label".into()));
            }
            let label = std::str::from_utf8(&bytes[cursor..end])
                .map_err(|err| {
                    InviteError::InvalidBinary(format!("invalid host_label utf8: {err}"))
                })?
                .to_string();
            cursor = end;
            Some(label)
        } else {
            None
        };

        if cursor != bytes.len() {
            return Err(InviteError::InvalidBinary(format!(
                "trailing bytes after invite payload: {} extra bytes",
                bytes.len() - cursor
            )));
        }

        Ok(Self {
            host_eid,
            relay_url,
            tailscale_url,
            host_label,
            join_token,
            expires_at_unix,
            scope,
        })
    }

    /// Encodes into the pasteable `pair-invite/1:<base64url>` form.
    pub fn encode(&self) -> Result<String, InviteError> {
        let raw = self.to_bytes()?;
        Ok(format!(
            "{PAIR_INVITE_PREFIX}{}",
            BASE64URL_NOPAD.encode(&raw)
        ))
    }

    /// Decodes a `pair-invite/1:<base64url>` string.
    pub fn decode(input: &str) -> Result<Self, InviteError> {
        let trimmed = input.trim();
        let b64 = trimmed
            .strip_prefix(PAIR_INVITE_PREFIX)
            .ok_or(InviteError::InvalidPrefix)?;
        let raw = BASE64URL_NOPAD
            .decode(b64.as_bytes())
            .map_err(|err| InviteError::InvalidBase64(err.to_string()))?;
        Self::from_bytes(&raw)
    }

    /// Builds a PWA pairing URL placing the secret invite strictly in the `#fragment`.
    ///
    /// Browsers never send `#fragment` to the web origin, keeping `join_token` out of HTTP logs.
    pub fn to_fragment_url(&self, base_url: &str) -> Result<String, InviteError> {
        let mut parsed = Url::parse(base_url).map_err(|err| InviteError::InvalidUrl {
            url: base_url.to_string(),
            reason: err.to_string(),
        })?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(InviteError::InvalidUrl {
                url: base_url.to_string(),
                reason: "base url must use http or https scheme".into(),
            });
        }
        let raw = self.to_bytes()?;
        let frag = BASE64URL_NOPAD.encode(&raw);
        parsed.set_fragment(Some(&frag));
        Ok(parsed.to_string())
    }

    /// Parses a PWA pairing URL carrying the invite in its `#fragment`.
    pub fn from_fragment_url(url_str: &str) -> Result<Self, InviteError> {
        let parsed = Url::parse(url_str.trim()).map_err(|err| InviteError::InvalidUrl {
            url: url_str.to_string(),
            reason: err.to_string(),
        })?;
        let fragment = parsed.fragment().ok_or(InviteError::MissingFragment)?;
        if fragment.starts_with(PAIR_INVITE_PREFIX) {
            return Self::decode(fragment);
        }
        let raw = BASE64URL_NOPAD
            .decode(fragment.as_bytes())
            .map_err(|err| InviteError::InvalidBase64(err.to_string()))?;
        Self::from_bytes(&raw)
    }
}

/// Renders an ANSI UTF-8 half-block QR code after verifying terminal dimensions.
///
/// Fails cleanly with [`InviteError::TerminalTooNarrow`] (`terminal too narrow: need WxH`)
/// instead of emitting a line-wrapped, unscannable QR code.
pub fn render_ansi_qr(
    payload: &str,
    terminal_cols: usize,
    terminal_rows: usize,
) -> Result<String, InviteError> {
    let qr = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::L)
        .map_err(|err| InviteError::QrEncode(err.to_string()))?;
    let width = qr.width();
    let quiet = 2usize;
    let total_size = width + quiet * 2;
    let need_cols = total_size;
    let need_rows = total_size.div_ceil(2);

    if terminal_cols < need_cols || terminal_rows < need_rows {
        return Err(InviteError::TerminalTooNarrow {
            need_cols,
            need_rows,
            have_cols: terminal_cols,
            have_rows: terminal_rows,
        });
    }

    let is_dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= quiet + width || y >= quiet + width {
            false
        } else {
            qr[(x - quiet, y - quiet)] == Color::Dark
        }
    };

    let mut out = String::with_capacity(need_rows * (need_cols * 3 + 1));
    for row_pair in (0..total_size).step_by(2) {
        if row_pair > 0 {
            out.push('\n');
        }
        for col in 0..total_size {
            let top_dark = is_dark(col, row_pair);
            let bottom_dark = row_pair + 1 < total_size && is_dark(col, row_pair + 1);
            // Invert visually for standard dark terminals (light quiet zone = full block).
            let ch = match (top_dark, bottom_dark) {
                (true, true) => ' ',
                (true, false) => '▄',
                (false, true) => '▀',
                (false, false) => '█',
            };
            out.push(ch);
        }
    }

    Ok(out)
}

fn read_u16_string(bytes: &[u8], cursor: &mut usize, field: &str) -> Result<String, InviteError> {
    if cursor.saturating_add(2) > bytes.len() {
        return Err(InviteError::InvalidBinary(format!(
            "truncated {field} length"
        )));
    }
    let len = usize::from(u16::from_be_bytes([bytes[*cursor], bytes[*cursor + 1]]));
    *cursor += 2;
    if len == 0 || len > MAX_URL_LEN {
        return Err(InviteError::InvalidBinary(format!(
            "invalid {field} length {len}"
        )));
    }
    let end = cursor.saturating_add(len);
    if end > bytes.len() {
        return Err(InviteError::InvalidBinary(format!("truncated {field}")));
    }
    let value = std::str::from_utf8(&bytes[*cursor..end])
        .map_err(|err| InviteError::InvalidBinary(format!("invalid {field} utf8: {err}")))?
        .to_string();
    *cursor = end;
    Ok(value)
}

fn validate_relay_url(url: &str) -> Result<(), InviteError> {
    if url.len() > MAX_URL_LEN {
        return Err(InviteError::InvalidUrl {
            url: url.to_string(),
            reason: format!("exceeds {MAX_URL_LEN} bytes"),
        });
    }
    let parsed = Url::parse(url).map_err(|err| InviteError::InvalidUrl {
        url: url.to_string(),
        reason: err.to_string(),
    })?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(InviteError::InvalidUrl {
            url: url.to_string(),
            reason: "relay url must use https or http scheme".into(),
        });
    }
    if parsed.host_str().is_none() {
        return Err(InviteError::InvalidUrl {
            url: url.to_string(),
            reason: "relay url must include host".into(),
        });
    }
    Ok(())
}

fn validate_https_url(url: &str) -> Result<(), InviteError> {
    if url.len() > MAX_URL_LEN {
        return Err(InviteError::InvalidUrl {
            url: url.to_string(),
            reason: format!("exceeds {MAX_URL_LEN} bytes"),
        });
    }
    let parsed = Url::parse(url).map_err(|err| InviteError::InvalidUrl {
        url: url.to_string(),
        reason: err.to_string(),
    })?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return Err(InviteError::InvalidUrl {
            url: url.to_string(),
            reason: "tailscale url must use https with a valid host".into(),
        });
    }
    Ok(())
}
