//! Embedded `iroh-relay 1.7.0` v3 server with strict Post-Quantum TLS (`X25519MLKEM768`),
//! stateless Ed25519 `rat_v1` `AccessControl`, `ClientRateLimit`, and egress budget watchdog.

pub mod access;
pub mod budget;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iroh_base::RelayUrl;
use iroh_relay::http::ProtocolVersion;
use iroh_relay::server::{
    AcmeConfig, CertConfig, ClientRateLimit, QuicConfig, RelayConfig, RelayMetrics, RelayUrls,
    Server, ServerConfig, TlsConfig, reloading_resolver,
};
use pair_core::identity::EndpointId;
use pair_core::pq::{strict_pq_provider, verify_strict_pq_provider};
use pair_core::token::TokenKeyring;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::access::{DEFAULT_MAX_CONNS_PER_EID, PairAccessControl};
use crate::budget::{BudgetConfig, BudgetStage, BudgetTracker, read_nic_tx_bytes};

/// Default free-tier steady client RX rate limit (`512 KiB/s`).
pub const DEFAULT_CLIENT_RATE_BYTES_PER_SEC: u32 = 512 * 1024;

/// Default free-tier burst limit (`2 MiB`).
pub const DEFAULT_CLIENT_BURST_BYTES: u32 = 2 * 1024 * 1024;

/// Tuned key cache capacity (`65_536` entries ≈ 3.5 MB RAM for 1 GiB `e2-micro` VMs).
pub const DEFAULT_KEY_CACHE_CAPACITY: usize = 65_536;

/// Errors returned while configuring or starting [`PairRelayServer`].
#[derive(Debug, Error)]
pub enum RelayError {
    /// Post-quantum provider invariant failed.
    #[error("post-quantum provider check failed: {0}")]
    Pq(#[from] pair_core::pq::PqError),
    /// Failed to bind TCP listener prior to server startup.
    #[error("failed to bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    /// Failed to generate or load TLS certificate/key material.
    #[error("TLS certificate configuration error: {0}")]
    Tls(String),
    /// Invalid relay URL configuration.
    #[error("invalid relay url `{url}`: {reason}")]
    InvalidRelayUrl { url: String, reason: String },
    /// Underlying `iroh-relay` server failed to spawn.
    #[error("iroh-relay spawn error: {0}")]
    Spawn(String),
}

/// TLS mode for [`PairRelayServer`].
#[derive(Debug, Clone)]
pub enum RelayTlsMode {
    /// Ephemeral self-signed localhost TLS certificate (for offline dev/test determinism).
    DevLocalhost,
    /// Explicit DER certificate chain and PKCS#8 private key.
    ManualDer {
        certs: Vec<CertificateDer<'static>>,
        private_key_pkcs8: Vec<u8>,
    },
    /// PEM certificate chain and private key reloaded periodically from disk while enforcing
    /// strict `X25519MLKEM768` TLS 1.3 for both HTTPS `/relay` and QUIC QAD.
    ReloadingPem {
        cert_path: PathBuf,
        key_path: PathBuf,
        reload_interval: Duration,
    },
    /// Built-in Let's Encrypt ACME using `TLS-ALPN-01` on TCP 443.
    ///
    /// Note: `iroh-relay 1.7.0` reuses the server `CryptoProvider` for its outbound ACME client;
    /// because `strict_pq_provider()` pins `X25519MLKEM768` exclusively, prefer external ACME
    /// (e.g. `certbot`) with [`RelayTlsMode::ReloadingPem`] in production until the ACME endpoint
    /// negotiates `X25519MLKEM768`.
    LetsEncrypt {
        hostname: String,
        contact_email: String,
        cache_dir: PathBuf,
        is_production: bool,
    },
}

/// Configuration for spawning a [`PairRelayServer`].
#[derive(Debug, Clone)]
pub struct PairRelayConfig {
    /// Region label verified against `rat_v1` `rgn` claims (e.g. `"eu1"` or `"local"`).
    pub region: String,
    /// HTTPS bind address for `/relay` WebSocket + probes (use port `0` for OS-assigned).
    pub https_bind_addr: SocketAddr,
    /// Plain HTTP bind address for `/generate_204` captive-portal probe (use port `0` in dev/test).
    pub http_bind_addr: SocketAddr,
    /// Optional UDP bind address for QUIC Address Discovery (QAD, normally UDP 7842).
    pub quic_bind_addr: Option<SocketAddr>,
    /// Optional Prometheus metrics bind address (bind strictly to `127.0.0.1:9090` in prod!).
    pub metrics_bind_addr: Option<SocketAddr>,
    /// Optional explicit canonical relay URL(s) bound to `iroh-relay-v3` handshake signatures.
    /// In `DevLocalhost` mode, defaults automatically to `https://localhost:{bound_port}/`.
    pub relay_urls: Vec<String>,
    /// TLS mode.
    pub tls_mode: RelayTlsMode,
    /// Keyring of trusted `rat_v1` Ed25519 public keys.
    pub token_keyring: TokenKeyring,
    /// Optional allowlisted owner `EndpointId`s exempt from 100%-budget bootstrap denial.
    pub allowlisted_eids: Vec<EndpointId>,
    /// Per-client steady RX rate limit in bytes/sec (default `512 KiB/s`).
    pub client_rate_bytes_per_sec: u32,
    /// Per-client RX burst limit in bytes (default `2 MiB`).
    pub client_burst_bytes: u32,
    /// Max concurrent sockets per `EndpointId` (default `2`).
    pub max_conns_per_eid: usize,
    /// Key cache capacity (default `65_536`).
    pub key_cache_capacity: usize,
    /// Monthly egress budget watchdog settings.
    pub budget: BudgetConfig,
    /// Optional Linux NIC name (e.g. `"ens4"`) to include NIC `tx_bytes` in budget watchdog.
    pub nic_interface: Option<String>,
    /// Watchdog poll interval (default 30s; shortened in tests).
    pub budget_poll_interval: Duration,
}

impl PairRelayConfig {
    /// Builds a deterministic offline localhost test/dev config using ephemeral TLS certs
    /// pinned to strict `X25519MLKEM768` and OS-assigned ephemeral ports.
    pub fn dev_localhost(token_keyring: TokenKeyring) -> Self {
        Self {
            region: "local".into(),
            https_bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            http_bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            quic_bind_addr: None,
            metrics_bind_addr: None,
            relay_urls: Vec::new(),
            tls_mode: RelayTlsMode::DevLocalhost,
            token_keyring,
            allowlisted_eids: Vec::new(),
            client_rate_bytes_per_sec: DEFAULT_CLIENT_RATE_BYTES_PER_SEC,
            client_burst_bytes: DEFAULT_CLIENT_BURST_BYTES,
            max_conns_per_eid: DEFAULT_MAX_CONNS_PER_EID,
            key_cache_capacity: DEFAULT_KEY_CACHE_CAPACITY,
            budget: BudgetConfig::default(),
            nic_interface: None,
            budget_poll_interval: Duration::from_secs(30),
        }
    }
}

/// Running embedded `pair-relay` instance.
#[derive(Debug)]
pub struct PairRelayServer {
    server: Option<Server>,
    relay_url: RelayUrl,
    https_addr: SocketAddr,
    dev_cert_der: Option<CertificateDer<'static>>,
    access: Arc<PairAccessControl>,
    budget: Arc<BudgetTracker>,
    cancel: CancellationToken,
    watchdog_task: Option<JoinHandle<()>>,
}

impl PairRelayServer {
    /// Spawns the embedded `iroh-relay 1.7.0` v3 server with strict PQ TLS and `rat_v1` auth.
    pub async fn spawn(config: PairRelayConfig) -> Result<Self, RelayError> {
        Self::spawn_with_clock(config, None).await
    }

    /// Spawns the server with an optional custom Unix-seconds clock for deterministic tests.
    pub async fn spawn_with_clock(
        config: PairRelayConfig,
        custom_clock: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    ) -> Result<Self, RelayError> {
        let pq_provider = strict_pq_provider();
        verify_strict_pq_provider(&pq_provider)?;

        // Pre-bind HTTPS and captive-portal HTTP listeners so OS-assigned ports are known
        // before constructing canonical `iroh-relay-v3` `RelayUrls`.
        let https_listener = bind_nonblocking(config.https_bind_addr)?;
        let https_addr = https_listener
            .local_addr()
            .map_err(|source| RelayError::Bind {
                addr: config.https_bind_addr,
                source,
            })?;
        let portal_listener = bind_nonblocking(config.http_bind_addr)?;

        let (primary_relay_url, relay_urls) =
            resolve_relay_urls(&config.relay_urls, &config.tls_mode, https_addr.port())?;

        let (cert_config, quic_server_config, dev_cert_der) =
            build_tls_artifacts(config.tls_mode, &pq_provider).await?;

        let budget = Arc::new(BudgetTracker::new(config.budget));
        let mut access = PairAccessControl::new(
            config.token_keyring,
            config.region,
            config.max_conns_per_eid,
            budget.clone(),
        );
        if let Some(clock) = custom_clock {
            access = access.with_clock(move || clock());
        }
        for eid in config.allowlisted_eids {
            access.allowlist_endpoint(eid);
        }
        let access = Arc::new(access);

        let tls_config =
            TlsConfig::from_https_listener(https_listener, cert_config).map_err(|source| {
                RelayError::Bind {
                    addr: https_addr,
                    source,
                }
            })?;

        let mut relay_cfg = RelayConfig::from_http_listener(portal_listener).map_err(|source| {
            RelayError::Bind {
                addr: config.http_bind_addr,
                source,
            }
        })?;
        relay_cfg.tls = Some(tls_config);
        relay_cfg.key_cache_capacity = Some(config.key_cache_capacity);
        relay_cfg.access = access.clone();
        relay_cfg.min_protocol_version = ProtocolVersion::V3;
        relay_cfg.relay_urls = Some(relay_urls);

        if let Some(rate) = NonZeroU32::new(config.client_rate_bytes_per_sec) {
            let mut limit = ClientRateLimit::new(rate);
            limit.max_burst_bytes = NonZeroU32::new(config.client_burst_bytes);
            relay_cfg.limits.client_rx = Some(limit);
        }

        let mut server_cfg = ServerConfig::default();
        server_cfg.relay = Some(relay_cfg);
        server_cfg.metrics_addr = config.metrics_bind_addr;
        if let Some(quic_bind) = config.quic_bind_addr {
            let mut quic = QuicConfig::new(quic_bind);
            quic.server_config = quic_server_config;
            server_cfg.quic = Some(quic);
        }

        let server = Server::spawn(server_cfg)
            .await
            .map_err(|err| RelayError::Spawn(err.to_string()))?;

        let cancel = CancellationToken::new();
        let watchdog_task = spawn_budget_watchdog(
            &server,
            budget.clone(),
            config.nic_interface,
            config.budget_poll_interval,
            cancel.clone(),
        );

        info!(
            relay_url = %primary_relay_url,
            https_addr = %https_addr,
            key_cache = config.key_cache_capacity,
            rate_bps = config.client_rate_bytes_per_sec,
            "pair-relay started (strict X25519MLKEM768 + iroh-relay-v3)"
        );

        Ok(Self {
            server: Some(server),
            relay_url: primary_relay_url,
            https_addr,
            dev_cert_der,
            access,
            budget,
            cancel,
            watchdog_task,
        })
    }

    /// Returns the canonical HTTPS `RelayUrl` bound into `iroh-relay-v3`.
    pub fn relay_url(&self) -> &RelayUrl {
        &self.relay_url
    }

    /// Returns the bound HTTPS socket address.
    pub const fn https_addr(&self) -> SocketAddr {
        self.https_addr
    }

    /// Returns the bound QUIC QAD socket address if enabled.
    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.server.as_ref().and_then(Server::quic_addr)
    }

    /// Returns the ephemeral localhost DER certificate when started in `DevLocalhost` mode.
    pub fn dev_cert_der(&self) -> Option<&CertificateDer<'static>> {
        self.dev_cert_der.as_ref()
    }

    /// Returns the live `iroh-relay` Prometheus metrics handle.
    pub fn metrics(&self) -> Option<&RelayMetrics> {
        self.server.as_ref().map(Server::metrics)
    }

    /// Returns the custom `PairAccessControl` handle.
    pub fn access(&self) -> &Arc<PairAccessControl> {
        &self.access
    }

    /// Returns the egress budget watchdog tracker.
    pub fn budget(&self) -> &Arc<BudgetTracker> {
        &self.budget
    }

    /// Live-revokes `eid` and disconnects all currently attached relay sockets for `eid`.
    pub fn revoke_endpoint(&self, eid: EndpointId) -> bool {
        let clients = self
            .server
            .as_ref()
            .and_then(Server::relay_service)
            .map(iroh_relay::server::RelayService::clients);
        self.access.revoke_endpoint(eid, clients)
    }

    /// Evaluates egress budget immediately (useful in deterministic tests without waiting for poll).
    pub fn evaluate_budget_now(&self, observed_bytes: u64) -> BudgetStage {
        let update = self.budget.update_observed_bytes(observed_bytes);
        if let Some(ref server) = self.server {
            apply_budget_transition(server, &self.budget, update.previous, update.current);
        }
        update.current
    }

    /// Gracefully shuts down the relay server and background budget watchdog.
    pub async fn shutdown(mut self) -> Result<(), RelayError> {
        self.cancel.cancel();
        if let Some(task) = self.watchdog_task.take() {
            let _ = task.await;
        }
        if let Some(server) = self.server.take() {
            server
                .shutdown()
                .await
                .map_err(|err| RelayError::Spawn(err.to_string()))?;
        }
        Ok(())
    }
}

impl Drop for PairRelayServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn spawn_budget_watchdog(
    server: &Server,
    budget: Arc<BudgetTracker>,
    nic_interface: Option<String>,
    poll_interval: Duration,
    cancel: CancellationToken,
) -> Option<JoinHandle<()>> {
    let relay_service = server.relay_service()?.clone();
    let metrics = server.metrics().server.clone();
    let nic_baseline = nic_interface.as_deref().and_then(read_nic_tx_bytes);

    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let metrics_bytes = metrics.bytes_sent.get();
                    let nic_delta = nic_interface
                        .as_deref()
                        .and_then(read_nic_tx_bytes)
                        .zip(nic_baseline)
                        .map_or(0, |(now, base)| now.saturating_sub(base));
                    let observed = metrics_bytes.max(nic_delta);
                    let update = budget.update_observed_bytes(observed);
                    if update.current != update.previous {
                        match update.current {
                            BudgetStage::Normal => {}
                            BudgetStage::Alert => {
                                warn!(
                                    percent_used = update.percent_used,
                                    observed_bytes = update.observed_bytes,
                                    "relay egress reached >=70% monthly budget threshold"
                                );
                            }
                            BudgetStage::Throttle => {
                                warn!(
                                    percent_used = update.percent_used,
                                    observed_bytes = update.observed_bytes,
                                    "relay egress reached >=90%; throttling client RX rate"
                                );
                                if let Some(limit) = budget.throttle_rate_limit() {
                                    relay_service.set_client_rate_limit(Some(limit));
                                }
                            }
                            BudgetStage::Exhausted => {
                                warn!(
                                    percent_used = update.percent_used,
                                    observed_bytes = update.observed_bytes,
                                    "relay egress reached 100%; denying non-allowlisted bootstrap clients"
                                );
                                if let Some(limit) = budget.throttle_rate_limit() {
                                    relay_service.set_client_rate_limit(Some(limit));
                                }
                            }
                        }
                    }
                }
            }
        }
    }))
}

fn apply_budget_transition(
    server: &Server,
    budget: &BudgetTracker,
    previous: BudgetStage,
    current: BudgetStage,
) {
    if previous != current
        && matches!(current, BudgetStage::Throttle | BudgetStage::Exhausted)
        && let Some(svc) = server.relay_service()
        && let Some(limit) = budget.throttle_rate_limit()
    {
        svc.set_client_rate_limit(Some(limit));
    }
}

fn bind_nonblocking(addr: SocketAddr) -> Result<TcpListener, RelayError> {
    let listener = TcpListener::bind(addr).map_err(|source| RelayError::Bind { addr, source })?;
    listener
        .set_nonblocking(true)
        .map_err(|source| RelayError::Bind { addr, source })?;
    Ok(listener)
}

fn resolve_relay_urls(
    configured: &[String],
    tls_mode: &RelayTlsMode,
    https_port: u16,
) -> Result<(RelayUrl, RelayUrls), RelayError> {
    let canonical_url_strings: Vec<String> = if configured.is_empty() {
        match tls_mode {
            RelayTlsMode::DevLocalhost => {
                vec![format!("https://localhost:{https_port}/")]
            }
            RelayTlsMode::LetsEncrypt { hostname, .. } => {
                if https_port == 443 {
                    vec![format!("https://{hostname}/")]
                } else {
                    vec![format!("https://{hostname}:{https_port}/")]
                }
            }
            RelayTlsMode::ManualDer { .. } | RelayTlsMode::ReloadingPem { .. } => {
                return Err(RelayError::InvalidRelayUrl {
                    url: String::new(),
                    reason: "explicit relay_urls required when using ManualDer or ReloadingPem TLS"
                        .into(),
                });
            }
        }
    } else {
        configured.to_vec()
    };

    let mut parsed_urls = Vec::with_capacity(canonical_url_strings.len());
    for raw in &canonical_url_strings {
        let parsed: RelayUrl = raw.parse().map_err(|err| RelayError::InvalidRelayUrl {
            url: raw.clone(),
            reason: format!("{err}"),
        })?;
        parsed_urls.push(parsed);
    }
    let primary_relay_url =
        parsed_urls
            .first()
            .cloned()
            .ok_or_else(|| RelayError::InvalidRelayUrl {
                url: String::new(),
                reason: "at least one relay url is required".into(),
            })?;
    let relay_urls = RelayUrls::new(parsed_urls).map_err(|err| RelayError::InvalidRelayUrl {
        url: canonical_url_strings.join(","),
        reason: err.to_string(),
    })?;
    Ok((primary_relay_url, relay_urls))
}

async fn build_tls_artifacts(
    tls_mode: RelayTlsMode,
    pq_provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<
    (
        CertConfig,
        Option<rustls::ServerConfig>,
        Option<CertificateDer<'static>>,
    ),
    RelayError,
> {
    match tls_mode {
        RelayTlsMode::DevLocalhost => {
            let (cert_der, server_config) = build_dev_pq_server_config(pq_provider)?;
            let quic_cfg = server_config.clone();
            Ok((
                CertConfig::Manual { server_config },
                Some(quic_cfg),
                Some(cert_der),
            ))
        }
        RelayTlsMode::ManualDer {
            certs,
            private_key_pkcs8,
        } => {
            let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(private_key_pkcs8));
            let server_config = rustls::ServerConfig::builder_with_provider(pq_provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|err| RelayError::Tls(err.to_string()))?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|err| RelayError::Tls(err.to_string()))?;
            let quic_cfg = server_config.clone();
            Ok((CertConfig::Manual { server_config }, Some(quic_cfg), None))
        }
        RelayTlsMode::ReloadingPem {
            cert_path,
            key_path,
            reload_interval,
        } => {
            let resolver = reloading_resolver(pq_provider, cert_path, key_path, reload_interval)
                .await
                .map_err(|err| RelayError::Tls(err.to_string()))?;
            let server_config = rustls::ServerConfig::builder_with_provider(pq_provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|err| RelayError::Tls(err.to_string()))?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
            let quic_cfg = server_config.clone();
            Ok((CertConfig::Manual { server_config }, Some(quic_cfg), None))
        }
        RelayTlsMode::LetsEncrypt {
            hostname,
            contact_email,
            cache_dir,
            is_production,
        } => {
            let server_config_builder =
                rustls::ServerConfig::builder_with_provider(pq_provider.clone())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|err| RelayError::Tls(err.to_string()))?
                    .with_no_client_auth();
            let trimmed_email = contact_email.trim();
            let normalized_email = trimmed_email
                .strip_prefix("mailto:")
                .unwrap_or(trimmed_email);
            let acme = AcmeConfig::letsencrypt(is_production)
                .domains(vec![hostname])
                .contact(vec![format!("mailto:{normalized_email}")])
                .cache_path(cache_dir);
            Ok((
                CertConfig::LetsEncrypt {
                    acme_config: acme,
                    server_config_builder,
                },
                None,
                None,
            ))
        }
    }
}

fn build_dev_pq_server_config(
    pq_provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<(CertificateDer<'static>, rustls::ServerConfig), RelayError> {
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ])
    .map_err(|err| RelayError::Tls(err.to_string()))?;

    let cert_der = cert.cert.der().clone();
    let private_key =
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let server_config = rustls::ServerConfig::builder_with_provider(pq_provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| RelayError::Tls(err.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], private_key)
        .map_err(|err| RelayError::Tls(err.to_string()))?;
    Ok((cert_der, server_config))
}
