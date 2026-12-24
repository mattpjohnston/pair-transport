//! `pair-relay` CLI binary embedding `iroh-relay 1.7.0` with strict PQ TLS and `rat_v1` auth.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use data_encoding::BASE64;
use pair_core::identity::EndpointId;
use pair_core::token::TokenKeyring;
use pair_relay::budget::BudgetConfig;
use pair_relay::{
    DEFAULT_CLIENT_BURST_BYTES, DEFAULT_CLIENT_RATE_BYTES_PER_SEC, DEFAULT_KEY_CACHE_CAPACITY,
    PairRelayConfig, PairRelayServer, RelayTlsMode,
};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "pair-relay",
    about = "Embedded post-quantum iroh-relay v3 server"
)]
struct Args {
    /// Run in offline localhost dev/test mode with an ephemeral PQ TLS certificate.
    #[arg(long)]
    dev_localhost: bool,
    /// Optional path to write the dev localhost certificate DER bytes.
    #[arg(long)]
    dev_cert_out: Option<PathBuf>,
    /// Optional path to write the dev localhost certificate in PEM format.
    #[arg(long)]
    dev_cert_pem_out: Option<PathBuf>,
    /// Region identifier checked against `rat_v1` `rgn` claims.
    #[arg(long, default_value = "local")]
    region: String,
    /// HTTPS bind address (e.g. `0.0.0.0:443` or `127.0.0.1:0`).
    #[arg(long, default_value = "127.0.0.1:0")]
    https_bind: SocketAddr,
    /// HTTP captive-portal bind address.
    #[arg(long, default_value = "127.0.0.1:0")]
    http_bind: SocketAddr,
    /// Optional QUIC QAD UDP bind address (e.g. `0.0.0.0:7842`).
    #[arg(long)]
    quic_bind: Option<SocketAddr>,
    /// Optional Prometheus metrics bind address (keep loopback-only, e.g. `127.0.0.1:9090`).
    #[arg(long)]
    metrics_bind: Option<SocketAddr>,
    /// Canonical relay URL(s) bound to `iroh-relay-v3` handshake signatures.
    #[arg(long)]
    relay_url: Vec<String>,
    /// Trusted `rat_v1` signing key entries in `kid:pubkey_hex` format (repeatable).
    #[arg(long = "token-key", required = true)]
    token_keys: Vec<String>,
    /// Allowlisted owner `EndpointId` hex strings (repeatable).
    #[arg(long = "allow-eid")]
    allowlisted_eids: Vec<String>,
    /// Per-client steady RX rate limit in bytes/sec.
    #[arg(long, default_value_t = DEFAULT_CLIENT_RATE_BYTES_PER_SEC)]
    rate_bytes_per_sec: u32,
    /// Per-client RX burst limit in bytes.
    #[arg(long, default_value_t = DEFAULT_CLIENT_BURST_BYTES)]
    burst_bytes: u32,
    /// Key cache capacity (entries).
    #[arg(long, default_value_t = DEFAULT_KEY_CACHE_CAPACITY)]
    key_cache_capacity: usize,
    /// Monthly egress cap in bytes (0 disables enforcement).
    #[arg(long, default_value_t = 180 * 1024 * 1024 * 1024)]
    monthly_budget_bytes: u64,
    /// Optional Linux NIC interface name to monitor `tx_bytes` alongside relay metrics.
    #[arg(long)]
    nic_interface: Option<String>,
    /// Emit a single JSON readiness line on stdout once listening.
    #[arg(long)]
    print_ready_json: bool,
    /// PEM-encoded TLS certificate chain path (periodically reloaded; recommended for production).
    #[arg(long, requires = "tls_key_pem", conflicts_with_all = ["dev_localhost", "acme_hostname"])]
    tls_cert_pem: Option<PathBuf>,
    /// PEM-encoded TLS private key path (periodically reloaded; requires `--tls-cert-pem`).
    #[arg(long, requires = "tls_cert_pem", conflicts_with_all = ["dev_localhost", "acme_hostname"])]
    tls_key_pem: Option<PathBuf>,
    /// Reload interval in seconds for `--tls-cert-pem` / `--tls-key-pem` (default: 3600).
    #[arg(long, default_value_t = 3600)]
    tls_reload_secs: u64,
    /// ACME hostname for built-in Let's Encrypt `TLS-ALPN-01` (used when neither `--dev-localhost` nor `--tls-cert-pem` is set).
    #[arg(long)]
    acme_hostname: Option<String>,
    /// ACME contact email.
    #[arg(long)]
    acme_email: Option<String>,
    /// ACME cache directory.
    #[arg(long)]
    acme_cache_dir: Option<PathBuf>,
    /// Use Let's Encrypt production directory instead of staging.
    #[arg(long)]
    acme_production: bool,
}

#[derive(Debug, Serialize)]
struct ReadyBanner {
    relay_url: String,
    https_addr: String,
    cert_der_path: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    // Register SIGTERM before spawning listeners or printing readiness so early systemd stops are graceful.
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let mut keyring = TokenKeyring::new();
    for entry in &args.token_keys {
        let Some((kid, hex)) = entry.split_once(':') else {
            return Err(format!("invalid --token-key `{entry}`: expected `kid:pubkey_hex`").into());
        };
        keyring.insert_public_key_hex(kid, hex)?;
    }

    let mut allowlisted = Vec::with_capacity(args.allowlisted_eids.len());
    for raw in &args.allowlisted_eids {
        allowlisted.push(EndpointId::from_hex(raw)?);
    }

    let tls_mode = if args.dev_localhost {
        RelayTlsMode::DevLocalhost
    } else if let (Some(cert_path), Some(key_path)) = (args.tls_cert_pem, args.tls_key_pem) {
        RelayTlsMode::ReloadingPem {
            cert_path,
            key_path,
            reload_interval: Duration::from_secs(args.tls_reload_secs.max(1)),
        }
    } else {
        let hostname = args
            .acme_hostname
            .ok_or("--tls-cert-pem/--tls-key-pem or --acme-hostname is required unless --dev-localhost is set")?;
        let contact_email = args
            .acme_email
            .ok_or("--acme-email is required when using --acme-hostname")?;
        let cache_dir = args
            .acme_cache_dir
            .unwrap_or_else(|| PathBuf::from("/var/lib/pair-relay/acme"));
        RelayTlsMode::LetsEncrypt {
            hostname,
            contact_email,
            cache_dir,
            is_production: args.acme_production,
        }
    };

    let mut config = PairRelayConfig::dev_localhost(keyring);
    config.region = args.region;
    config.https_bind_addr = args.https_bind;
    config.http_bind_addr = args.http_bind;
    config.quic_bind_addr = args.quic_bind;
    config.metrics_bind_addr = args.metrics_bind;
    config.relay_urls = args.relay_url;
    config.tls_mode = tls_mode;
    config.allowlisted_eids = allowlisted;
    config.client_rate_bytes_per_sec = args.rate_bytes_per_sec;
    config.client_burst_bytes = args.burst_bytes;
    config.key_cache_capacity = args.key_cache_capacity;
    config.budget = BudgetConfig {
        monthly_limit_bytes: args.monthly_budget_bytes,
        ..BudgetConfig::default()
    };
    config.nic_interface = args.nic_interface;

    let server = PairRelayServer::spawn(config).await?;

    let mut cert_der_path_str = None;
    if let Some(cert_der) = server.dev_cert_der() {
        if let Some(ref out_path) = args.dev_cert_out {
            fs::write(out_path, cert_der.as_ref())?;
            cert_der_path_str = Some(out_path.display().to_string());
        }
        if let Some(ref pem_path) = args.dev_cert_pem_out {
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                BASE64.encode(cert_der.as_ref())
            );
            fs::write(pem_path, pem)?;
        }
    }

    if args.print_ready_json {
        let banner = ReadyBanner {
            relay_url: server.relay_url().to_string(),
            https_addr: server.https_addr().to_string(),
            cert_der_path: cert_der_path_str,
        };
        println!("{}", serde_json::to_string(&banner)?);
    }

    #[cfg(unix)]
    wait_for_shutdown_signal(&mut sigterm).await?;
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;

    server.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown_signal(
    sigterm: &mut tokio::signal::unix::Signal,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res?;
        }
        _ = sigterm.recv() => {}
    }
    Ok(())
}
