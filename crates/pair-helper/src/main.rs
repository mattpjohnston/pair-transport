//! `pair-net-helper` binary (symlinkable as `baro-net-pair` and `oap-net-pair`).

use std::fs;
use std::path::PathBuf;

use clap::Parser;
use pair_helper::endpoint::{HelperConfig, HelperCore, load_relay_auth_token, parse_service_spec};
use pair_helper::uds::UdsControlServer;
use rustls_pki_types::CertificateDer;
use serde::Serialize;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    version,
    name = "pair-net-helper",
    about = "Local-first post-quantum pairing helper daemon"
)]
struct Args {
    /// Local Unix domain socket path (`0600` permissions).
    #[arg(long)]
    uds_path: PathBuf,
    /// Directory storing `identity.key`, `trusted_peers.json`, `host_invites.json`, `pending_join.json`.
    #[arg(long)]
    state_dir: PathBuf,
    /// Optional path to OS-protected `device-policy.jsonc`.
    #[arg(long)]
    policy_path: Option<PathBuf>,
    /// Optional relay URL (e.g. `https://eu1.relay.example.com/`).
    #[arg(long)]
    relay_url: Option<String>,
    /// Optional `rat_v1` relay authorization token (prefer `--relay-auth-token-env` or `--relay-auth-token-file`).
    #[arg(long, conflicts_with_all = ["relay_auth_token_env", "relay_auth_token_file"])]
    relay_auth_token: Option<String>,
    /// Read `rat_v1` relay authorization token from the named environment variable.
    #[arg(long, conflicts_with_all = ["relay_auth_token", "relay_auth_token_file"])]
    relay_auth_token_env: Option<String>,
    /// Read `rat_v1` relay authorization token from a `0600` non-symlink regular file.
    #[arg(long, conflicts_with_all = ["relay_auth_token", "relay_auth_token_env"])]
    relay_auth_token_file: Option<PathBuf>,
    /// Optional path to a DER-encoded CA root cert for local/self-hosted relays.
    #[arg(long)]
    relay_ca_cert_der: Option<PathBuf>,
    /// Force 100% of QUIC packets through `--relay-url` (disables direct IP transports).
    #[arg(long)]
    relay_only: bool,
    /// Register a local target as `name=capability=host:port` or `name=capability=unix:/abs/path.sock` (repeatable).
    /// Example: `--service oap-http=oap_read_runs=127.0.0.1:8080`.
    #[arg(long = "service")]
    services: Vec<String>,
    /// Emit a single JSON readiness line on stdout once the UDS listener is bound.
    #[arg(long)]
    print_ready_json: bool,
}

#[derive(Debug, Serialize)]
struct ReadyBanner {
    endpoint_id: String,
    uds_path: String,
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
    // Register SIGTERM before binding UDS / starting endpoint / printing readiness so early
    // supervisor stops always remove the UDS socket cleanly.
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let relay_ca_cert_der = match args.relay_ca_cert_der {
        Some(ref path) => Some(CertificateDer::from(fs::read(path)?)),
        None => None,
    };

    let relay_auth_token = load_relay_auth_token(
        args.relay_auth_token.as_deref(),
        args.relay_auth_token_env.as_deref(),
        args.relay_auth_token_file.as_deref(),
    )?;

    let mut registered_services = Vec::with_capacity(args.services.len());
    for spec in &args.services {
        registered_services.push(parse_service_spec(spec)?);
    }

    let config = HelperConfig {
        state_dir: args.state_dir,
        policy_path: args.policy_path,
        relay_url: args.relay_url,
        relay_auth_token,
        relay_ca_cert_der,
        relay_only: args.relay_only,
        services: registered_services,
    };

    let core = HelperCore::new(config)?;
    // Bind local 0600 UDS first so local tools always retain control even when starting offline.
    let server = UdsControlServer::bind(&args.uds_path, core)?;
    // Bring endpoint online automatically if active peers or invites already exist; stay offline
    // when idle and tolerate transient offline/relay blips without aborting the local control socket.
    if let Err(err) = server.core().start_if_active().await {
        tracing::warn!(%err, "deferred endpoint startup (will retry on next UDS request or network change)");
    }

    if args.print_ready_json {
        let banner = ReadyBanner {
            endpoint_id: server.core().endpoint_id().to_hex(),
            uds_path: server.socket_path().display().to_string(),
        };
        println!("{}", serde_json::to_string(&banner)?);
    }

    #[cfg(unix)]
    wait_for_shutdown(&server, &mut sigterm).await?;
    #[cfg(not(unix))]
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res?;
        }
        () = server.wait_for_shutdown() => {}
    }

    server.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown(
    server: &UdsControlServer,
    sigterm: &mut tokio::signal::unix::Signal,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res?;
        }
        _ = sigterm.recv() => {}
        () = server.wait_for_shutdown() => {}
    }
    Ok(())
}
