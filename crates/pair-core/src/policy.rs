//! Fail-closed OS-protected `device-policy.jsonc` loader.
//!
//! Rejects symlinks, group/world-writable files, malformed JSONC, unknown fields,
//! or invalid types by disabling remote pairing cleanly.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::grant::GrantScope;

#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

#[cfg(not(target_arch = "wasm32"))]
use crate::fs_secure::{SecureFsError, read_verified_bytes};

/// Errors produced when loading or validating `device-policy.jsonc`.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Policy file had an unterminated block comment.
    #[error("unterminated /* ... */ comment in device-policy.jsonc")]
    UnterminatedComment,
    /// Policy JSONC failed schema or type validation.
    #[error("invalid device-policy.jsonc schema or type: {0}")]
    InvalidSchema(#[from] serde_json::Error),
    /// Configured relay URL was invalid.
    #[error("invalid relay url in policy: {0}")]
    InvalidRelayUrl(String),
    /// Policy file was not found when explicitly required.
    #[error("device-policy.jsonc not found: {0}")]
    NotFound(String),
    /// Symlink, insecure permissions, or I/O error.
    #[cfg(not(target_arch = "wasm32"))]
    #[error(transparent)]
    Fs(#[from] SecureFsError),
}

/// Effective device pairing policy enforced by `pair-helper` and `go/pairclient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePolicy {
    /// Master switch for remote pairing. Defaults to `false` on any policy load failure.
    pub remote_pairing_enabled: bool,
    /// Allowed grant scopes on this machine.
    #[serde(default = "default_allowed_scopes")]
    pub allowed_scopes: Vec<GrantScope>,
    /// Explicitly opt in to classical TLS on an enterprise outer relay proxy hop only.
    /// Inner E2EE QUIC ALWAYS enforces strict `X25519MLKEM768`.
    #[serde(default)]
    pub allow_classical_relay_proxy: bool,
    /// Whether opt-in LAN mDNS discovery may run during active pairing/LAN sessions.
    #[serde(default)]
    pub allow_lan_mdns: bool,
    /// Optional allowlisted relay URLs (empty means helper default / CLI `--relay-url`).
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// Optional maximum grant TTL enforced on newly issued peer grants.
    #[serde(default)]
    pub max_grant_ttl_secs: Option<u64>,
}

fn default_allowed_scopes() -> Vec<GrantScope> {
    vec![
        GrantScope::BaroReadOnly,
        GrantScope::BaroRemoteConfig,
        GrantScope::OapViewer,
        GrantScope::OapOperator,
        GrantScope::OapWorker,
    ]
}

impl DevicePolicy {
    /// Returns a strictly disabled fail-closed policy.
    pub fn disabled() -> Self {
        Self {
            remote_pairing_enabled: false,
            allowed_scopes: Vec::new(),
            allow_classical_relay_proxy: false,
            allow_lan_mdns: false,
            relay_urls: Vec::new(),
            max_grant_ttl_secs: None,
        }
    }

    /// Returns the default workstation policy used when no OS policy file is provisioned.
    pub fn default_workstation() -> Self {
        Self {
            remote_pairing_enabled: true,
            allowed_scopes: default_allowed_scopes(),
            allow_classical_relay_proxy: false,
            allow_lan_mdns: false,
            relay_urls: Vec::new(),
            max_grant_ttl_secs: None,
        }
    }

    /// Returns true if `scope` is permitted under this policy.
    pub fn allows_scope(&self, scope: GrantScope) -> bool {
        self.remote_pairing_enabled && self.allowed_scopes.contains(&scope)
    }

    /// Parses a JSONC string with strict schema validation.
    pub fn parse_jsonc(raw: &str) -> Result<Self, PolicyError> {
        let stripped = strip_jsonc_comments(raw)?;
        let policy: Self = serde_json::from_str(&stripped)?;
        for url_str in &policy.relay_urls {
            let parsed = url::Url::parse(url_str)
                .map_err(|err| PolicyError::InvalidRelayUrl(format!("{url_str}: {err}")))?;
            if parsed.scheme() != "https" && parsed.scheme() != "http" {
                return Err(PolicyError::InvalidRelayUrl(format!(
                    "{url_str}: scheme must be https or http"
                )));
            }
        }
        Ok(policy)
    }
}

/// Result of evaluating an OS-protected `device-policy.jsonc` file.
///
/// Always carries a safe `effective` policy (disabled on any error) plus any diagnostic error.
#[derive(Debug)]
pub struct PolicyEvaluation {
    /// Safe policy to enforce (`remote_pairing_enabled == false` whenever `error.is_some()`).
    pub effective: DevicePolicy,
    /// Diagnostic reason if the policy file failed validation and fell back to fail-closed disabled.
    pub error: Option<PolicyError>,
}

/// Evaluates an optional OS `device-policy.jsonc` path with fail-closed semantics.
///
/// - If `path` does not exist: returns [`DevicePolicy::default_workstation`] with `error: None`.
/// - If `path` is a symlink, group/world-writable (`mode & 0o022 != 0`), unreadable, malformed
///   JSONC, or contains unknown fields / wrong types: returns [`DevicePolicy::disabled`] AND
///   captures the exact [`PolicyError`].
#[cfg(not(target_arch = "wasm32"))]
pub fn evaluate_optional_policy_file(path: &Path) -> PolicyEvaluation {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => PolicyEvaluation {
            effective: DevicePolicy::default_workstation(),
            error: None,
        },
        _ => evaluate_required_policy_file(path),
    }
}

/// Evaluates a required `device-policy.jsonc` path with strict fail-closed semantics.
///
/// Any failure (including missing file, symlink, group/world-writable mode, or invalid types)
/// disables remote pairing cleanly (`effective.remote_pairing_enabled == false`).
#[cfg(not(target_arch = "wasm32"))]
pub fn evaluate_required_policy_file(path: &Path) -> PolicyEvaluation {
    match load_policy_file(path) {
        Ok(effective) => PolicyEvaluation {
            effective,
            error: None,
        },
        Err(err) => PolicyEvaluation {
            effective: DevicePolicy::disabled(),
            error: Some(err),
        },
    }
}

/// Loads and validates a `device-policy.jsonc` file, returning an error on any policy violation.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_policy_file(path: &Path) -> Result<DevicePolicy, PolicyError> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(PolicyError::NotFound(path.display().to_string()));
        }
        _ => {}
    }
    // Policy files may be root-owned 0644 (readable by user) so reject group/world WRITE (0o022)
    // and symlinks, rather than rejecting group/world read.
    let raw = read_verified_bytes(path, false)?;
    let text = String::from_utf8(raw).map_err(|err| {
        PolicyError::Fs(SecureFsError::Io {
            path: path.display().to_string(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, err),
        })
    })?;
    DevicePolicy::parse_jsonc(&text)
}

/// Strips `//` line comments and `/* ... */` block comments outside JSON string literals.
pub fn strip_jsonc_comments(input: &str) -> Result<String, PolicyError> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        if in_string {
            let ch = input[i..]
                .chars()
                .next()
                .ok_or(PolicyError::UnterminatedComment)?;
            out.push(ch);
            i += ch.len_utf8();
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if bytes[i] == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if !closed {
                return Err(PolicyError::UnterminatedComment);
            }
            continue;
        }

        let ch = input[i..]
            .chars()
            .next()
            .ok_or(PolicyError::UnterminatedComment)?;
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}
