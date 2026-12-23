//! `pair-net-helper` binary (symlinkable as `baro-net-pair` and `oap-net-pair`).

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use pair_core::grant::Capability;
use pair_helper::endpoint::{HelperConfig, HelperCore, LocalServiceTarget, RegisteredService};
use pair_helper::uds::UdsControlServer;
use rustls_pki_types::CertificateDer;
use serde::Serialize;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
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
    /// Optional `rat_v1` relay authorization token.
    #[arg(long)]
    relay_auth_token: Option<String>,
    /// Optional path to a DER-encoded CA root cert for local/self-hosted relays.
    #[arg(long)]
    relay_ca_cert_der: Option<PathBuf>,
    /// Force 100% of QUIC packets through `--relay-url` (disables direct IP transports).
    #[arg(long)]
    relay_only: bool,
    /// Register a local TCP loopback target as `name=capability=host:port` (repeatable).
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
    let relay_ca_cert_der = match args.relay_ca_cert_der {
        Some(ref path) => Some(CertificateDer::from(fs::read(path)?)),
        None => None,
    };

    let mut registered_services = Vec::with_capacity(args.services.len());
    for spec in &args.services {
        registered_services.push(parse_service_spec(spec)?);
    }

    let config = HelperConfig {
        state_dir: args.state_dir,
        policy_path: args.policy_path,
        relay_url: args.relay_url,
        relay_auth_token: args.relay_auth_token,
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

    tokio::signal::ctrl_c().await?;
    server.shutdown().await;
    Ok(())
}

fn parse_service_spec(spec: &str) -> Result<RegisteredService, Box<dyn std::error::Error>> {
    let mut parts = spec.splitn(3, '=');
    let name = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("invalid --service `{spec}`: missing name"))?;
    let cap_str = parts
        .next()
        .ok_or_else(|| format!("invalid --service `{spec}`: missing capability"))?;
    let target_str = parts
        .next()
        .ok_or_else(|| format!("invalid --service `{spec}`: missing target"))?;

    let required_capability: Capability = serde_json::from_str(&format!("\"{cap_str}\""))
        .map_err(|err| format!("unknown capability `{cap_str}`: {err}"))?;
    let addr: SocketAddr = target_str
        .parse()
        .map_err(|err| format!("invalid socket addr `{target_str}`: {err}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!("service target `{addr}` must be a loopback address").into());
    }

    Ok(RegisteredService {
        name: name.to_string(),
        required_capability,
        target: LocalServiceTarget::LoopbackTcp(addr),
    })
}
