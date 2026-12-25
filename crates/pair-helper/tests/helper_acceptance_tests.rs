//! Acceptance tests for `pair-helper` (Tests 1, 4-helper, 5, plus idle zero-network & UDS 0600).
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "end-to-end integration test sequences use expect/panic and span multi-step flows"
)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
use std::time::Duration;

use iroh::endpoint::{Endpoint, presets};
use iroh::{EndpointAddr, RelayMode};
use pair_core::fs_secure::write_secret_file_0600;
use pair_core::grant::{Capability, GrantScope};
use pair_core::identity::IdentityKeypair;
use pair_core::invite::PairInvite;
use pair_core::pq::classical_only_provider_for_testing;
#[cfg(unix)]
use pair_core::token::{TokenKeyring, TokenSigner, TokenTier};
#[cfg(unix)]
use pair_helper::endpoint::load_relay_auth_token_with_env;
use pair_helper::endpoint::{
    HelperConfig, HelperCore, HelperError, LocalServiceTarget, RegisteredService,
    parse_service_spec,
};
use pair_helper::protocol::{
    ALPN_PAIR_CONTROL, ConfirmPairingParams, JoinParams, OpenPairingParams, RemoteControlResponse,
    RetargetServiceParams, StatusResult, UdsRequest, UdsResponse,
};
#[cfg(unix)]
use pair_helper::uds::UdsControlServer;
use pair_helper::uds::{ControlDescriptor, LoopbackControlServer};
#[cfg(unix)]
use pair_relay::{PairRelayConfig, PairRelayServer};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

fn unique_temp_dir(name: &str) -> PathBuf {
    let kp = IdentityKeypair::generate().expect("csprng");
    let suffix = data_encoding::HEXLOWER.encode(&kp.endpoint_id().as_bytes()[..4]);
    let dir = std::env::temp_dir().join(format!("ph-{name}-{suffix}"));
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn helper_config(state_dir: PathBuf) -> HelperConfig {
    HelperConfig {
        state_dir,
        policy_path: None,
        relay_url: None,
        relay_auth_token: None,
        relay_ca_cert_der: None,
        relay_only: false,
        services: Vec::new(),
    }
}

#[cfg(unix)]
async fn uds_rpc(
    socket_path: &std::path::Path,
    method: &str,
    params: serde_json::Value,
) -> UdsResponse {
    let mut stream = UnixStream::connect(socket_path).await.expect("connect uds");
    let req = UdsRequest {
        method: method.to_string(),
        params,
        auth_token: None,
    };
    let mut line = serde_json::to_vec(&req).expect("serialize");
    line.push(b'\n');
    stream.write_all(&line).await.expect("write uds");
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.expect("read uds");
    serde_json::from_str(&resp_line).expect("parse uds response")
}

/// Test 1: Local direct peer pairing + 6-digit SAS match + local-only `403` remote-confirm
/// rejection + `BaroReadOnly` blocks remote `Shutdown` (while permitting `snapshot` &
/// `request_backfill`) + UDS `0600` + zero outbound when idle.
#[tokio::test]
async fn test1_direct_pairing_sas_local_only_403_and_baro_readonly_blocks_shutdown() {
    let dir = unique_temp_dir("test1");
    let host_core = HelperCore::new(helper_config(dir.join("host"))).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");

    // Idle helpers must have zero active network endpoints.
    assert!(!host_core.is_endpoint_online().await);
    assert!(!client_core.is_endpoint_online().await);

    #[cfg(unix)]
    let host_uds =
        UdsControlServer::bind(dir.join("host.sock"), host_core.clone()).expect("bind host uds");

    #[cfg(unix)]
    {
        let mode = fs::metadata(host_uds.socket_path())
            .expect("stat uds")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "UDS socket must have 0600 permissions");
    }

    // Open single-use BaroReadOnly pairing window on host via local UDS.
    let offer = host_core
        .open_pairing(OpenPairingParams {
            scope: GrantScope::BaroReadOnly,
            ttl_secs: 120,
            grant_ttl_secs: None,
            host_label: Some("ws-baro".into()),
            base_fragment_url: None,
            terminal_cols: Some(20),
            terminal_rows: Some(10),
        })
        .await
        .expect("open pairing");
    assert!(
        offer
            .qr_error
            .as_deref()
            .is_some_and(|e| e.starts_with("terminal too narrow: need "))
    );

    let host_addrs = offer.direct_addrs.clone();
    let invite_str = offer.invite.clone();

    // Start client join concurrently awaiting host confirmation.
    let join_task = tokio::spawn({
        let client_core = client_core.clone();
        let host_addrs = host_addrs.clone();
        async move {
            client_core
                .join_host(JoinParams {
                    invite: invite_str,
                    peer_label: Some("mbp-gui".into()),
                    direct_addrs: host_addrs,
                    wait_for_decision: true,
                })
                .await
        }
    });

    // Wait for host status to show pending SAS reservation from client.
    let host_sas = {
        let mut found = None;
        for _ in 0..100 {
            let st = host_core.status().await.expect("status");
            if let Some(inv) = st
                .pending_invites
                .iter()
                .find(|i| i.invite_id == offer.invite_id && i.pending_sas.is_some())
            {
                assert_eq!(inv.reserved_by, Some(client_core.endpoint_id()));
                found = inv.pending_sas.clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("host recorded pending SAS")
    };

    // SECURITY CHECK: Remote peer attempting to confirm over QUIC MUST be rejected with 403!
    let remote_confirm = client_core
        .attempt_remote_confirm(
            host_core.endpoint_id(),
            offer.invite_id.clone(),
            client_core.endpoint_id(),
            host_sas.clone(),
            &host_addrs,
        )
        .await
        .expect("remote confirm round-trip");
    match remote_confirm {
        RemoteControlResponse::Error {
            status,
            code,
            message,
        } => {
            assert_eq!(status, 403, "remote confirm must return 403");
            assert_eq!(code, "permission_denied");
            assert!(message.contains("local-only"));
        }
        other => panic!("expected 403 error on remote confirm, got {other:?}"),
    }

    // Confirm strictly over local UDS.
    #[cfg(unix)]
    {
        let uds_resp = uds_rpc(
            host_uds.socket_path(),
            "pairing.confirm",
            serde_json::to_value(ConfirmPairingParams {
                invite_id: offer.invite_id.clone(),
                peer_eid: client_core.endpoint_id(),
                sas: host_sas.clone(),
            })
            .expect("json"),
        )
        .await;
        assert!(uds_resp.ok, "local UDS confirm must succeed: {uds_resp:?}");
    }
    #[cfg(not(unix))]
    {
        host_core
            .confirm_pairing_local(ConfirmPairingParams {
                invite_id: offer.invite_id.clone(),
                peer_eid: client_core.endpoint_id(),
                sas: host_sas.clone(),
            })
            .expect("confirm local");
    }

    let join_res = join_task.await.expect("join task").expect("join succeeded");
    assert_eq!(join_res.approved, Some(true));
    assert_eq!(join_res.scope, Some(GrantScope::BaroReadOnly));
    assert_eq!(join_res.sas, host_sas, "6-digit TLS EKM SAS must match");

    // SECURITY CHECK (#1): Joining a host records outbound known_hosts ONLY and MUST NOT grant
    // the remote host reverse inbound privileges on the joiner!
    assert_eq!(client_core.known_hosts().expect("known hosts").len(), 1);
    assert!(
        client_core
            .status()
            .await
            .expect("client status")
            .active_peers
            .is_empty(),
        "joiner must NOT add remote host to inbound trusted_peers"
    );
    let client_addrs = client_core.direct_addrs().await;
    let reverse_attempt = host_core
        .send_baro_request(client_core.endpoint_id(), "snapshot".into(), &client_addrs)
        .await
        .expect("reverse baro reply");
    assert!(!reverse_attempt.ok);
    assert_eq!(
        reverse_attempt.status, 403,
        "remote host must NOT have reverse inbound access to joiner"
    );

    // BaroReadOnly allows `snapshot` and `request_backfill`...
    let snap = client_core
        .send_baro_request(host_core.endpoint_id(), "snapshot".into(), &host_addrs)
        .await
        .expect("snapshot");
    assert!(snap.ok && snap.status == 200);

    let backfill = client_core
        .send_baro_request(
            host_core.endpoint_id(),
            "request_backfill".into(),
            &host_addrs,
        )
        .await
        .expect("backfill");
    assert!(backfill.ok && backfill.status == 200);

    // ...and hard-blocks remote `shutdown` with 403!
    let shutdown = client_core
        .send_baro_request(host_core.endpoint_id(), "shutdown".into(), &host_addrs)
        .await
        .expect("shutdown reply");
    assert!(!shutdown.ok);
    assert_eq!(shutdown.status, 403);
    assert!(
        shutdown
            .error
            .as_deref()
            .is_some_and(|e| e.contains("forbids Shutdown")),
        "unexpected shutdown error: {shutdown:?}"
    );

    // Revoking last peer shuts down host endpoint back to zero outbound idle state.
    assert!(
        host_core
            .revoke_peer_local(client_core.endpoint_id())
            .await
            .expect("revoke")
    );
    assert!(
        !host_core.is_endpoint_online().await,
        "host must return to offline idle once zero peers & invites remain"
    );

    client_core.shutdown_endpoint().await;
    #[cfg(unix)]
    host_uds.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Test 4 (Helper): Classical-only (`X25519`) `iroh` client dialing `pair-helper` MUST be
/// hard-rejected at the QUIC TLS 1.3 handshake!
#[tokio::test]
async fn test4_helper_hard_rejects_classical_only_x25519_client() {
    let dir = unique_temp_dir("test4");
    let host_core = HelperCore::new(helper_config(dir.join("host"))).expect("host core");
    let offer = host_core
        .open_pairing(OpenPairingParams {
            scope: GrantScope::OapViewer,
            ttl_secs: 60,
            grant_ttl_secs: None,
            host_label: None,
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .await
        .expect("open pairing");

    // Construct a classical-only X25519 iroh Endpoint (no X25519MLKEM768).
    let classical_client = Endpoint::builder(presets::Empty)
        .crypto_provider(classical_only_provider_for_testing())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .expect("bind classical client");

    let mut target = EndpointAddr::from(host_core.endpoint_id().to_iroh().expect("iroh id"));
    for addr in &offer.direct_addrs {
        target = target.with_ip_addr(*addr);
    }

    let connect_result = tokio::time::timeout(
        Duration::from_secs(5),
        classical_client.connect(target, ALPN_PAIR_CONTROL),
    )
    .await;
    match connect_result {
        Ok(Ok(_conn)) => {
            panic!("classical-only X25519 client must NEVER succeed against PQ pair-helper")
        }
        Ok(Err(_err)) => {
            // Hard-rejected at TLS handshake as required!
        }
        Err(_timeout) => {
            // Handshake aborted / never completed.
        }
    }

    classical_client.close().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Test 5: Crash-safe `PendingJoin` idempotent retry for the same joiner key across restart
/// AND hard rejection (`"invite already used"`) for a second attacker key.
#[tokio::test]
async fn test5_crash_safe_pending_join_idempotent_retry_and_second_attacker_rejected() {
    let dir = unique_temp_dir("test5");
    let host_state = dir.join("host");
    let joiner_state = dir.join("joiner");
    let attacker_state = dir.join("attacker");

    let host_core = HelperCore::new(helper_config(host_state.clone())).expect("host core");
    let joiner_core = HelperCore::new(helper_config(joiner_state.clone())).expect("joiner core");
    let attacker_core = HelperCore::new(helper_config(attacker_state)).expect("attacker core");

    let offer = host_core
        .open_pairing(OpenPairingParams {
            scope: GrantScope::OapWorker,
            ttl_secs: 120,
            grant_ttl_secs: Some(3600),
            host_label: Some("ws-control".into()),
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .await
        .expect("open pairing");

    // 1. Legit joiner initiates join and disconnects before confirmation (simulating crash mid-join).
    let first_join = joiner_core
        .join_host(JoinParams {
            invite: offer.invite.clone(),
            peer_label: Some("worker-1".into()),
            direct_addrs: offer.direct_addrs.clone(),
            wait_for_decision: false,
        })
        .await
        .expect("first join reserve");
    assert!(!first_join.idempotent_retry);
    assert!(joiner_state.join("pending_join.json").exists());

    // Simulate crash & reload of BOTH host and joiner from disk!
    joiner_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;

    let host_restarted = HelperCore::new(helper_config(host_state)).expect("reload host");
    assert!(
        host_restarted
            .start_if_active()
            .await
            .expect("auto-resume active invite"),
        "restarted host with active pending invite must automatically bring endpoint online"
    );
    let host_addrs_after_restart = host_restarted.direct_addrs().await;
    let joiner_restarted = HelperCore::new(helper_config(joiner_state)).expect("reload joiner");

    // 2. Second attacker key presenting the EXACT same valid invite is rejected ("invite already used")!
    let attack_err = attacker_core
        .join_host(JoinParams {
            invite: offer.invite.clone(),
            peer_label: Some("evil-worker".into()),
            direct_addrs: host_addrs_after_restart.clone(),
            wait_for_decision: false,
        })
        .await
        .expect_err("second attacker must be rejected");
    assert!(
        attack_err.to_string().contains("invite already used"),
        "expected 'invite already used', got: {attack_err}"
    );

    // 3. Same joiner key retries idempotently after restart and completes local confirmation!
    let retry_task = tokio::spawn({
        let joiner_restarted = joiner_restarted.clone();
        let invite = offer.invite.clone();
        let addrs = host_addrs_after_restart.clone();
        async move {
            joiner_restarted
                .join_host(JoinParams {
                    invite,
                    peer_label: Some("worker-1".into()),
                    direct_addrs: addrs,
                    wait_for_decision: true,
                })
                .await
        }
    });

    // Wait for refreshed SAS on restarted host and confirm locally.
    let retry_sas = {
        let mut found = None;
        for _ in 0..100 {
            let st = host_restarted.status().await.expect("status");
            if let Some(inv) = st.pending_invites.iter().find(|i| {
                i.invite_id == offer.invite_id
                    && i.pending_sas.as_deref() != Some(first_join.sas.as_str())
            }) {
                found = inv.pending_sas.clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("host updated pending SAS on retry")
    };

    host_restarted
        .confirm_pairing_local(ConfirmPairingParams {
            invite_id: offer.invite_id.clone(),
            peer_eid: joiner_restarted.endpoint_id(),
            sas: retry_sas.clone(),
        })
        .expect("confirm local");

    let retry_res = retry_task
        .await
        .expect("retry task")
        .expect("retry succeeded");
    assert!(retry_res.idempotent_retry);
    assert_eq!(retry_res.approved, Some(true));
    assert_eq!(retry_res.sas, retry_sas);

    attacker_core.shutdown_endpoint().await;
    joiner_restarted.shutdown_endpoint().await;
    host_restarted.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Regression check (#2): fail-closed `device-policy.jsonc` blocks `ensure_endpoint_online`,
/// `open_pairing`, `join_host`, and unapproved `relay_urls`.
#[tokio::test]
async fn policy_fail_closed_blocks_all_helper_network_operations() {
    let dir = unique_temp_dir("policy-block");
    let policy_path = dir.join("device-policy.jsonc");
    fs::write(&policy_path, r#"{"remote_pairing_enabled": false}"#).expect("write policy");
    #[cfg(unix)]
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let mut cfg = helper_config(dir.join("disabled-helper"));
    cfg.policy_path = Some(policy_path.clone());
    let disabled = HelperCore::new(cfg).expect("helper core");
    assert!(disabled.ensure_endpoint_online().await.is_err());
    assert!(
        disabled
            .open_pairing(OpenPairingParams {
                scope: GrantScope::BaroReadOnly,
                ttl_secs: 60,
                grant_ttl_secs: None,
                host_label: None,
                base_fragment_url: None,
                terminal_cols: None,
                terminal_rows: None,
            })
            .await
            .is_err()
    );
    assert!(!disabled.is_endpoint_online().await);

    // Non-allowlisted relay URL must also be rejected!
    let relay_policy_path = dir.join("relay-policy.jsonc");
    fs::write(
        &relay_policy_path,
        r#"{"remote_pairing_enabled": true, "relay_urls": ["https://approved.relay.example.com/"]}"#,
    )
    .expect("write relay policy");
    #[cfg(unix)]
    fs::set_permissions(&relay_policy_path, fs::Permissions::from_mode(0o644)).expect("chmod");

    let mut cfg2 = helper_config(dir.join("relay-check"));
    cfg2.policy_path = Some(relay_policy_path);
    cfg2.relay_url = Some("https://rogue.relay.example.com/".into());
    let relay_checked = HelperCore::new(cfg2).expect("helper core 2");
    assert!(
        relay_checked.ensure_endpoint_online().await.is_err(),
        "non-allowlisted relay_url must be blocked by device-policy.jsonc"
    );

    let _ = fs::remove_dir_all(&dir);
}

async fn pair_helpers_direct(
    host: &std::sync::Arc<HelperCore>,
    client: &std::sync::Arc<HelperCore>,
    scope: GrantScope,
) -> Vec<std::net::SocketAddr> {
    let offer = host
        .open_pairing(OpenPairingParams {
            scope,
            ttl_secs: 120,
            grant_ttl_secs: None,
            host_label: Some("test-host".into()),
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .await
        .expect("open pairing");
    let host_addrs = offer.direct_addrs.clone();
    let invite_str = offer.invite.clone();
    let join_task = tokio::spawn({
        let client = client.clone();
        let host_addrs = host_addrs.clone();
        async move {
            client
                .join_host(JoinParams {
                    invite: invite_str,
                    peer_label: Some("test-client".into()),
                    direct_addrs: host_addrs,
                    wait_for_decision: true,
                })
                .await
        }
    });

    let host_sas = {
        let mut found = None;
        for _ in 0..100 {
            let st = host.status().await.expect("status");
            if let Some(inv) = st
                .pending_invites
                .iter()
                .find(|i| i.invite_id == offer.invite_id && i.pending_sas.is_some())
            {
                found = inv.pending_sas.clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        found.expect("host recorded pending SAS")
    };

    host.confirm_pairing_local(ConfirmPairingParams {
        invite_id: offer.invite_id,
        peer_eid: client.endpoint_id(),
        sas: host_sas,
    })
    .expect("confirm local");

    let join_res = join_task.await.expect("join task").expect("join ok");
    assert_eq!(join_res.approved, Some(true));
    host_addrs
}

/// Deliverable 1: Unix domain socket service targets (`unix:/abs/path.sock`) with real PQ
/// `ALPN_PAIR_TUNNEL` stream splicing and strict symlink / non-socket rejection.
#[cfg(unix)]
#[tokio::test]
async fn uds_service_target_pq_tunnel_and_symlink_rejection() {
    let dir = unique_temp_dir("uds-target");

    // Verify `--service` parsing for IPv4 loopback, IPv6 loopback, UDS, and invalid specs.
    let v4 = parse_service_spec("svc-v4=oap_read_runs=127.0.0.1:8080").expect("ipv4 spec");
    assert_eq!(v4.name, "svc-v4");
    assert_eq!(v4.required_capability, Capability::OapReadRuns);
    assert!(matches!(v4.target, LocalServiceTarget::LoopbackTcp(_)));

    let v6 = parse_service_spec("svc-v6=oap_read_runs=[::1]:8080").expect("ipv6 spec");
    assert!(matches!(v6.target, LocalServiceTarget::LoopbackTcp(_)));

    assert!(parse_service_spec("bad-ip=oap_read_runs=192.168.1.5:8080").is_err());
    assert!(parse_service_spec("bad-port=oap_read_runs=127.0.0.1:0").is_err());
    assert!(parse_service_spec("rel-uds=baro_read_telemetry=unix:relative.sock").is_err());
    assert!(parse_service_spec("empty-uds=baro_read_telemetry=unix:").is_err());

    // Start a real local UDS echo server.
    let backend_sock = dir.join("barod.sock");
    let uds_listener = UnixListener::bind(&backend_sock).expect("bind backend uds");
    let uds_server = tokio::spawn(async move {
        while let Ok((mut conn, _)) = uds_listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut conn);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let reply = format!("uds-echo:{line}");
                    let _ = conn.write_all(reply.as_bytes()).await;
                    let _ = conn.shutdown().await;
                }
            });
        }
    });

    // Symlink pointing at the real UDS must be rejected at parse time!
    let symlink_sock = dir.join("evil-link.sock");
    std::os::unix::fs::symlink(&backend_sock, &symlink_sock).expect("create symlink");
    assert!(
        parse_service_spec(&format!(
            "evil=baro_read_telemetry=unix:{}",
            symlink_sock.display()
        ))
        .is_err(),
        "symlink unix target must be rejected"
    );

    // Pre-register a non-existent UDS path so we can swap a symlink / regular file onto it
    // before connect time and prove connect-time `symlink_metadata` enforcement!
    let swap_sock = dir.join("swapped.sock");
    let valid_spec = parse_service_spec(&format!(
        "baro-uds=baro_read_telemetry=unix:{}",
        backend_sock.display()
    ))
    .expect("valid uds spec");
    let swap_spec = parse_service_spec(&format!(
        "swap-uds=baro_read_telemetry=unix:{}",
        swap_sock.display()
    ))
    .expect("deferred uds spec");

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.services = vec![valid_spec, swap_spec];
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");
    let host_addrs = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;

    // 1. Real PQ ALPN_PAIR_TUNNEL stream spliced directly into the local Unix domain socket!
    let (conn, mut send, mut recv) = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-uds".into(), &host_addrs)
        .await
        .expect("open PQ tunnel to local UDS");
    send.write_all(b"hello-pq-uds\n").await.expect("write");
    send.finish().expect("finish");
    let reply = recv.read_to_end(1024).await.expect("read reply");
    assert_eq!(String::from_utf8_lossy(&reply), "uds-echo:hello-pq-uds\n");
    conn.close(0u32.into(), b"done");

    // 2. Place a symlink at `swap_sock` after registration -> connect-time check MUST reject!
    std::os::unix::fs::symlink(&backend_sock, &swap_sock).expect("swap symlink");
    let symlink_err = client_core
        .open_tunnel(host_core.endpoint_id(), "swap-uds".into(), &host_addrs)
        .await
        .expect_err("connect-time symlink UDS must be rejected");
    assert!(
        symlink_err.to_string().contains("symlink"),
        "expected symlink rejection error, got: {symlink_err}"
    );
    fs::remove_file(&swap_sock).expect("rm symlink");

    // 3. Place a regular file (not a socket) at `swap_sock` -> connect-time check MUST reject!
    fs::write(&swap_sock, b"not a socket").expect("write regular file");
    let non_sock_err = client_core
        .open_tunnel(host_core.endpoint_id(), "swap-uds".into(), &host_addrs)
        .await
        .expect_err("non-socket UDS target must be rejected");
    assert!(
        non_sock_err.to_string().contains("not a unix socket"),
        "expected non-socket rejection error, got: {non_sock_err}"
    );

    uds_server.abort();
    client_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Deliverable 2: Process-safe relay auth token loading (`--relay-auth-token-env` and
/// `--relay-auth-token-file` with `O_NOFOLLOW` + `0600` enforcement + mutual exclusion).
#[cfg(unix)]
#[tokio::test]
async fn relay_auth_token_env_file_permissions_symlink_and_cli_mutex() {
    let dir = unique_temp_dir("token-load");

    // 1. Env var loading trims newline, fails closed when unset or blank.
    let from_env = load_relay_auth_token_with_env(None, Some("PAIR_TOK"), None, |_| {
        Ok("  rat_v1.payload.sig\n".into())
    })
    .expect("env token");
    assert_eq!(from_env.as_deref(), Some("rat_v1.payload.sig"));

    assert!(
        load_relay_auth_token_with_env(None, Some("MISSING"), None, |_| {
            Err(std::env::VarError::NotPresent)
        })
        .is_err(),
        "unset env var must fail closed"
    );
    assert!(
        load_relay_auth_token_with_env(None, Some("EMPTY"), None, |_| Ok("   \n".into())).is_err(),
        "empty env var must fail closed"
    );

    // 2. 0600 regular file loads cleanly; 0644 and symlink are rejected.
    let secret_file = dir.join("relay.token");
    fs::write(&secret_file, "rat_v1.filepayload.filesig\n").expect("write token file");
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    let from_file =
        load_relay_auth_token_with_env(None, None, Some(&secret_file), |_| unreachable!())
            .expect("0600 file token");
    assert_eq!(from_file.as_deref(), Some("rat_v1.filepayload.filesig"));

    let bad_mode_file = dir.join("world.token");
    fs::write(&bad_mode_file, "rat_v1.badmode.sig\n").expect("write 0644 token");
    fs::set_permissions(&bad_mode_file, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let err_0644 =
        load_relay_auth_token_with_env(None, None, Some(&bad_mode_file), |_| unreachable!())
            .expect_err("0644 token file must be rejected");
    assert!(
        err_0644.to_string().contains("insecure file permissions"),
        "unexpected 0644 error: {err_0644}"
    );

    let link_file = dir.join("link.token");
    std::os::unix::fs::symlink(&secret_file, &link_file).expect("symlink token");
    let err_link = load_relay_auth_token_with_env(None, None, Some(&link_file), |_| unreachable!())
        .expect_err("symlink token file must be rejected");
    assert!(
        err_link.to_string().contains("symlink"),
        "unexpected symlink error: {err_link}"
    );

    // 3. Mutually exclusive combinations must fail closed.
    assert!(
        load_relay_auth_token_with_env(Some("tok"), Some("ENV"), None, |_| Ok("tok".into()))
            .is_err()
    );
    assert!(
        load_relay_auth_token_with_env(Some("tok"), None, Some(&secret_file), |_| unreachable!())
            .is_err()
    );
    assert!(
        load_relay_auth_token_with_env(None, Some("ENV"), Some(&secret_file), |_| Ok("tok".into()))
            .is_err()
    );

    // 4. Exercise real `pair-net-helper` CLI binary for mutual exclusion, 0644 rejection, symlink
    // rejection, env loading, and 0600 file loading!
    let bin = env!("CARGO_BIN_EXE_pair-net-helper");

    let conflict = Command::new(bin)
        .args([
            "--uds-path",
            &dir.join("c.sock").display().to_string(),
            "--state-dir",
            &dir.join("c-state").display().to_string(),
            "--relay-auth-token",
            "rat_v1.a.b",
            "--relay-auth-token-env",
            "PAIR_TEST_TOK",
        ])
        .output()
        .expect("run conflict");
    assert!(
        !conflict.status.success(),
        "conflicting auth token flags must fail"
    );

    let bad_0644_cli = Command::new(bin)
        .args([
            "--uds-path",
            &dir.join("m.sock").display().to_string(),
            "--state-dir",
            &dir.join("m-state").display().to_string(),
            "--relay-auth-token-file",
            &bad_mode_file.display().to_string(),
        ])
        .output()
        .expect("run 0644 cli");
    assert!(
        !bad_0644_cli.status.success(),
        "0644 --relay-auth-token-file must fail"
    );

    let symlink_cli = Command::new(bin)
        .args([
            "--uds-path",
            &dir.join("l.sock").display().to_string(),
            "--state-dir",
            &dir.join("l-state").display().to_string(),
            "--relay-auth-token-file",
            &link_file.display().to_string(),
        ])
        .output()
        .expect("run symlink cli");
    assert!(
        !symlink_cli.status.success(),
        "symlink --relay-auth-token-file must fail"
    );

    let missing_env_cli = Command::new(bin)
        .env_remove("PAIR_MISSING_TOKEN_VAR")
        .args([
            "--uds-path",
            &dir.join("e.sock").display().to_string(),
            "--state-dir",
            &dir.join("e-state").display().to_string(),
            "--relay-auth-token-env",
            "PAIR_MISSING_TOKEN_VAR",
        ])
        .output()
        .expect("run missing env cli");
    assert!(
        !missing_env_cli.status.success(),
        "unset --relay-auth-token-env must fail"
    );

    // Valid `--relay-auth-token-env` starts cleanly and exits 0 on `helper.shutdown`.
    let env_sock = dir.join("env-ok.sock");
    let mut env_child = Command::new(bin)
        .env("PAIR_VALID_TOKEN_VAR", "rat_v1.env.ok\n")
        .args([
            "--uds-path",
            &env_sock.display().to_string(),
            "--state-dir",
            &dir.join("env-ok-state").display().to_string(),
            "--relay-auth-token-env",
            "PAIR_VALID_TOKEN_VAR",
            "--print-ready-json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn env helper");
    read_ready_line(&mut env_child);
    let shut = uds_rpc(&env_sock, "helper.shutdown", serde_json::json!({})).await;
    assert!(shut.ok, "helper.shutdown must succeed: {shut:?}");
    let status = env_child.wait().expect("wait env helper");
    assert!(status.success(), "env helper must exit 0");
    assert!(!env_sock.exists(), "socket must be removed on shutdown");

    let _ = fs::remove_dir_all(&dir);
}

/// Deliverable 3: Dynamic `device-policy.jsonc` re-evaluation on a live running helper with an
/// active grant — immediate `403`/fail-closed rejection and seamless recovery when restored.
#[cfg(unix)]
#[tokio::test]
async fn live_device_policy_reevaluation_rejects_and_recovers_without_restart() {
    let dir = unique_temp_dir("live-policy");
    let policy_path = dir.join("device-policy.jsonc");
    fs::write(&policy_path, r#"{"remote_pairing_enabled": true}"#).expect("write enabled policy");
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    // Local TCP echo service exposed on host.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
    let tcp_server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"live-policy-ok\n").await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.policy_path = Some(policy_path.clone());
    host_cfg.services = vec![RegisteredService {
        name: "baro-stream".into(),
        required_capability: Capability::BaroReadTelemetry,
        target: LocalServiceTarget::LoopbackTcp(tcp_addr),
    }];
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");

    let host_addrs = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;

    // Baseline: policy enabled -> status, baro snapshot, and tunnel all succeed!
    let st_ok = host_core.status().await.expect("status");
    assert!(st_ok.policy_enabled);
    assert!(st_ok.policy_error.is_none());

    let snap_ok = client_core
        .send_baro_request(host_core.endpoint_id(), "snapshot".into(), &host_addrs)
        .await
        .expect("snapshot ok");
    assert!(snap_ok.ok && snap_ok.status == 200);

    let (conn, mut send, mut recv) = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect("tunnel ok");
    let _ = send.finish();
    assert_eq!(
        String::from_utf8_lossy(&recv.read_to_end(256).await.expect("read")),
        "live-policy-ok\n"
    );
    conn.close(0u32.into(), b"done");

    // Admin disables pairing live WITHOUT restarting host!
    fs::write(&policy_path, r#"{"remote_pairing_enabled": false}"#).expect("disable policy");
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let st_disabled = host_core.status().await.expect("status disabled");
    assert!(!st_disabled.policy_enabled);

    assert!(
        host_core
            .open_pairing(OpenPairingParams {
                scope: GrantScope::BaroReadOnly,
                ttl_secs: 60,
                grant_ttl_secs: None,
                host_label: None,
                base_fragment_url: None,
                terminal_cols: None,
                terminal_rows: None,
            })
            .await
            .is_err(),
        "open_pairing must fail immediately when policy disabled live"
    );

    let snap_denied = client_core
        .send_baro_request(host_core.endpoint_id(), "snapshot".into(), &host_addrs)
        .await
        .expect("snapshot denied reply");
    assert!(!snap_denied.ok);
    assert_eq!(snap_denied.status, 403);
    assert!(
        snap_denied
            .error
            .as_deref()
            .is_some_and(|e| e.contains("policy_disabled")),
        "expected policy_disabled in baro error, got: {snap_denied:?}"
    );

    let tunnel_denied = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect_err("tunnel must fail immediately when policy disabled live");
    assert!(
        tunnel_denied.to_string().contains("policy_disabled"),
        "expected policy_disabled on tunnel denial, got: {tunnel_denied}"
    );

    // Malformed JSONC -> fail closed with diagnostic `policy_error`!
    fs::write(&policy_path, "{ malformed jsonc !!!").expect("write malformed");
    let st_malformed = host_core.status().await.expect("status malformed");
    assert!(!st_malformed.policy_enabled);
    assert!(st_malformed.policy_error.is_some());

    // World-writable permissions (`0666`) on valid JSONC -> fail closed with diagnostic `policy_error`!
    fs::write(&policy_path, r#"{"remote_pairing_enabled": true}"#).expect("write valid json");
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o666)).expect("chmod 0666");
    let st_writable = host_core.status().await.expect("status writable");
    assert!(!st_writable.policy_enabled);
    assert!(st_writable.policy_error.is_some());

    // Restore valid `0644` policy -> live helper recovers immediately WITHOUT restart!
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).expect("restore 0644");
    let st_recovered = host_core.status().await.expect("status recovered");
    assert!(st_recovered.policy_enabled);
    assert!(st_recovered.policy_error.is_none());

    let snap_recovered = client_core
        .send_baro_request(host_core.endpoint_id(), "snapshot".into(), &host_addrs)
        .await
        .expect("snapshot recovered");
    assert!(snap_recovered.ok && snap_recovered.status == 200);

    let (conn2, mut send2, mut recv2) = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect("tunnel recovered");
    let _ = send2.finish();
    assert_eq!(
        String::from_utf8_lossy(&recv2.read_to_end(256).await.expect("read 2")),
        "live-policy-ok\n"
    );
    conn2.close(0u32.into(), b"done");

    tcp_server.abort();
    client_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Regression tests for live policy enforcement on already-open spliced streams, scope narrowing,
/// and remote join reservation with disallowed scope.
#[cfg(unix)]
#[tokio::test]
async fn live_policy_severs_open_tunnel_narrows_scopes_and_rejects_disallowed_join_scope() {
    let dir = unique_temp_dir("live-evict");
    let policy_path = dir.join("device-policy.jsonc");
    fs::write(
        &policy_path,
        r#"{"remote_pairing_enabled": true, "allowed_scopes": ["baro_read_only", "oap_viewer"]}"#,
    )
    .expect("write policy");
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    // Long-lived echo backend holding streams open until peer disconnects.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let tcp_addr = tcp_listener.local_addr().expect("echo addr");
    let echo_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.policy_path = Some(policy_path.clone());
    host_cfg.services = vec![RegisteredService {
        name: "baro-long".into(),
        required_capability: Capability::BaroReadTelemetry,
        target: LocalServiceTarget::LoopbackTcp(tcp_addr),
    }];
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");
    let joiner2_core = HelperCore::new(helper_config(dir.join("joiner2"))).expect("joiner2 core");

    let host_addrs = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;

    // 1. Open a long-lived spliced tunnel stream and verify live traffic flows.
    let (conn, mut send, mut recv) = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-long".into(), &host_addrs)
        .await
        .expect("open long tunnel");
    send.write_all(b"ping-1\n").await.expect("write ping");
    let mut ping_buf = [0u8; 7];
    recv.read_exact(&mut ping_buf).await.expect("read pong");
    assert_eq!(&ping_buf, b"ping-1\n");

    // Open a BaroReadOnly invite BEFORE narrowing scopes so we can test disallowed join scope too!
    let open_offer = host_core
        .open_pairing(OpenPairingParams {
            scope: GrantScope::BaroReadOnly,
            ttl_secs: 120,
            grant_ttl_secs: None,
            host_label: Some("scope-test".into()),
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .await
        .expect("open invite");

    // 2. Narrow `allowed_scopes` live to exclude `baro_read_only` WITHOUT calling `status()`!
    // The background policy watcher must sever the already-open BaroReadOnly tunnel within ~1s!
    fs::write(
        &policy_path,
        r#"{"remote_pairing_enabled": true, "allowed_scopes": ["oap_viewer"]}"#,
    )
    .expect("narrow scopes");
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .expect("already-open tunnel connection must be severed when scope is narrowed live");

    // 3. Remote joiner presenting the previously opened `BaroReadOnly` invite must be immediately
    // rejected with `policy_disabled` (never mutating/reserving or hanging for 300s)!
    let join_err = tokio::time::timeout(
        Duration::from_secs(5),
        joiner2_core.join_host(JoinParams {
            invite: open_offer.invite.clone(),
            peer_label: Some("late-joiner".into()),
            direct_addrs: host_addrs.clone(),
            wait_for_decision: true,
        }),
    )
    .await
    .expect("disallowed-scope join must reject immediately without hanging")
    .expect_err("disallowed-scope join must fail");
    assert!(
        join_err.to_string().contains("policy_disabled"),
        "expected policy_disabled rejection, got: {join_err}"
    );

    echo_srv.abort();
    joiner2_core.shutdown_endpoint().await;
    client_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Regression tests (Round 2):
/// 1. A relay-backed helper with `policy_path` disconnects its relay endpoint when policy is
///    disabled AND automatically brings it back online when policy is restored WITHOUT calling `status()`.
/// 2. A direct-LAN client helper with `policy_path` severs its already-open outbound tunnel when
///    its local policy is disabled live.
#[cfg(unix)]
#[tokio::test]
async fn live_policy_relay_auto_recovers_and_client_severs_outbound_direct_tunnel() {
    let dir = unique_temp_dir("r2-policy");

    // --- Part 1: Relay endpoint policy suspension & automatic recovery without calling status() ---
    let signer_kp = IdentityKeypair::generate().expect("signer");
    let signer = TokenSigner::new("kr2", signer_kp);
    let mut keyring = TokenKeyring::new();
    keyring
        .insert_public_key("kr2", signer.public_key_bytes())
        .expect("insert pubkey");
    let relay = PairRelayServer::spawn(PairRelayConfig::dev_localhost(keyring))
        .await
        .expect("spawn relay");
    let cert_der = relay.dev_cert_der().expect("dev cert").clone();

    let host_policy = dir.join("host-policy.jsonc");
    fs::write(&host_policy, r#"{"remote_pairing_enabled": true}"#).expect("write host policy");
    fs::set_permissions(&host_policy, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let host_state = dir.join("relay-host");
    let client_state = dir.join("relay-client");
    let host_kp =
        IdentityKeypair::load_or_create(&host_state.join("identity.key")).expect("host key");
    let client_kp =
        IdentityKeypair::load_or_create(&client_state.join("identity.key")).expect("client key");
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        + 900;
    let host_tok = signer
        .mint(
            host_kp.endpoint_id(),
            "local",
            exp,
            TokenTier::Bootstrap,
            512,
        )
        .expect("host tok");
    let client_tok = signer
        .mint(
            client_kp.endpoint_id(),
            "local",
            exp,
            TokenTier::Bootstrap,
            512,
        )
        .expect("client tok");

    let relay_host = HelperCore::new(HelperConfig {
        state_dir: host_state,
        policy_path: Some(host_policy.clone()),
        relay_url: Some(relay.relay_url().to_string()),
        relay_auth_token: Some(host_tok),
        relay_ca_cert_der: Some(cert_der.clone()),
        relay_only: true,
        services: Vec::new(),
    })
    .expect("relay host");
    let relay_client = HelperCore::new(HelperConfig {
        state_dir: client_state,
        policy_path: None,
        relay_url: Some(relay.relay_url().to_string()),
        relay_auth_token: Some(client_tok),
        relay_ca_cert_der: Some(cert_der),
        relay_only: true,
        services: Vec::new(),
    })
    .expect("relay client");

    let _ = pair_helpers_direct(&relay_host, &relay_client, GrantScope::BaroReadOnly).await;
    assert!(relay_host.is_endpoint_online().await);

    // Disable host policy WITHOUT calling status() -> watcher must drop the relay endpoint!
    fs::write(&host_policy, r#"{"remote_pairing_enabled": false}"#).expect("disable host policy");
    fs::set_permissions(&host_policy, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let mut went_offline = false;
    for _ in 0..40 {
        if !relay_host.is_endpoint_online().await {
            went_offline = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    assert!(
        went_offline,
        "relay endpoint must disconnect automatically when device-policy.jsonc disables pairing"
    );

    // Restore host policy WITHOUT calling status() -> watcher must auto-restore the relay endpoint!
    fs::write(&host_policy, r#"{"remote_pairing_enabled": true}"#).expect("restore host policy");
    fs::set_permissions(&host_policy, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    let mut came_back_online = false;
    for _ in 0..80 {
        if relay_host.is_endpoint_online().await {
            came_back_online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    assert!(
        came_back_online,
        "relay endpoint must auto-recover when device-policy.jsonc is restored without calling status()"
    );

    let snap = relay_client
        .send_baro_request(relay_host.endpoint_id(), "snapshot".into(), &[])
        .await
        .expect("snapshot after auto-recovery");
    assert!(snap.ok && snap.status == 200);

    relay_client.shutdown_endpoint().await;
    relay_host.shutdown_endpoint().await;
    relay.shutdown().await.expect("relay shutdown");

    // --- Part 2: Direct-LAN client severs already-open outbound tunnel when local policy disables ---
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let tcp_addr = tcp_listener.local_addr().expect("echo addr");
    let echo_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let client_policy = dir.join("client-policy.jsonc");
    fs::write(&client_policy, r#"{"remote_pairing_enabled": true}"#).expect("write client policy");
    fs::set_permissions(&client_policy, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let mut lan_host_cfg = helper_config(dir.join("lan-host"));
    lan_host_cfg.services = vec![RegisteredService {
        name: "baro-lan".into(),
        required_capability: Capability::BaroReadTelemetry,
        target: LocalServiceTarget::LoopbackTcp(tcp_addr),
    }];
    let lan_host = HelperCore::new(lan_host_cfg).expect("lan host");

    let mut lan_client_cfg = helper_config(dir.join("lan-client"));
    lan_client_cfg.policy_path = Some(client_policy.clone());
    let lan_client = HelperCore::new(lan_client_cfg).expect("lan client");

    let lan_addrs = pair_helpers_direct(&lan_host, &lan_client, GrantScope::BaroReadOnly).await;
    let (out_conn, mut out_send, mut out_recv) = lan_client
        .open_tunnel(lan_host.endpoint_id(), "baro-lan".into(), &lan_addrs)
        .await
        .expect("open outbound direct tunnel");
    out_send.write_all(b"ok\n").await.expect("write ok");
    let mut reply_buf = [0u8; 3];
    out_recv.read_exact(&mut reply_buf).await.expect("read ok");
    assert_eq!(&reply_buf, b"ok\n");

    // Disable CLIENT's local policy -> outbound direct tunnel MUST be severed automatically!
    fs::write(&client_policy, r#"{"remote_pairing_enabled": false}"#).expect("disable client");
    fs::set_permissions(&client_policy, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    tokio::time::timeout(Duration::from_secs(3), out_conn.closed())
        .await
        .expect("already-open outbound direct tunnel must be severed on local policy disable");

    echo_srv.abort();
    lan_client.shutdown_endpoint().await;
    lan_host.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Deliverable 4: Local-only `service.retarget` (TCP port A -> TCP port B -> UDS socket C through
/// a real PQ `pair-relay`) AND graceful `helper.shutdown` (clean exit 0 + socket cleanup).
#[cfg(unix)]
#[tokio::test]
async fn service_retarget_live_over_pq_relay_and_graceful_helper_shutdown() {
    let dir = unique_temp_dir("retarget-shutdown");

    // 1. Spawn local strict-PQ `pair-relay`.
    let signer_kp = IdentityKeypair::generate().expect("signer");
    let signer = TokenSigner::new("ktest", signer_kp);
    let mut keyring = TokenKeyring::new();
    keyring
        .insert_public_key("ktest", signer.public_key_bytes())
        .expect("insert pubkey");
    let relay = PairRelayServer::spawn(PairRelayConfig::dev_localhost(keyring))
        .await
        .expect("spawn relay");
    let cert_der = relay.dev_cert_der().expect("dev cert").clone();
    let cert_path = dir.join("relay.der");
    fs::write(&cert_path, cert_der.as_ref()).expect("write relay der");

    // 2. Start Backend A (TCP), Backend B (TCP), and Backend C (UDS).
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind A");
    let addr_a = listener_a.local_addr().expect("addr A");
    let srv_a = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_a.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"backend-A\n").await;
                let _ = s.shutdown().await;
            });
        }
    });

    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind B");
    let addr_b = listener_b.local_addr().expect("addr B");
    let srv_b = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_b.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"backend-B\n").await;
                let _ = s.shutdown().await;
            });
        }
    });

    let sock_c = dir.join("backend-c.sock");
    let listener_c = UnixListener::bind(&sock_c).expect("bind C");
    let srv_c = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_c.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"backend-C-uds\n").await;
                let _ = s.shutdown().await;
            });
        }
    });

    // 3. Pre-create host & client identities so we can mint exact `rat_v1` tokens.
    let host_state = dir.join("host-state");
    let host_kp =
        IdentityKeypair::load_or_create(&host_state.join("identity.key")).expect("host key");
    let client_state = dir.join("client-state");
    let client_kp =
        IdentityKeypair::load_or_create(&client_state.join("identity.key")).expect("client key");

    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
        + 900;
    let host_token = signer
        .mint(
            host_kp.endpoint_id(),
            "local",
            exp,
            TokenTier::Bootstrap,
            512,
        )
        .expect("host token");
    let client_token = signer
        .mint(
            client_kp.endpoint_id(),
            "local",
            exp,
            TokenTier::Bootstrap,
            512,
        )
        .expect("client token");

    let host_token_file = dir.join("host.token");
    fs::write(&host_token_file, format!("{host_token}\n")).expect("write host token");
    fs::set_permissions(&host_token_file, fs::Permissions::from_mode(0o600)).expect("chmod 0600");

    // 4. Spawn real `pair-net-helper` host binary (`--relay-only` + `--relay-auth-token-file`).
    let host_sock = dir.join("host.sock");
    let mut host_child = Command::new(env!("CARGO_BIN_EXE_pair-net-helper"))
        .args([
            "--uds-path",
            &host_sock.display().to_string(),
            "--state-dir",
            &host_state.display().to_string(),
            "--relay-url",
            relay.relay_url().as_str(),
            "--relay-auth-token-file",
            &host_token_file.display().to_string(),
            "--relay-ca-cert-der",
            &cert_path.display().to_string(),
            "--relay-only",
            "--service",
            &format!("baro-stream=baro_read_telemetry={addr_a}"),
            "--print-ready-json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host helper");
    let ready = read_ready_line(&mut host_child);
    assert_eq!(ready["endpoint_id"], host_kp.endpoint_id().to_hex());

    // 5. Create relay-only client helper and pair through `pair-relay`.
    let client_core = HelperCore::new(HelperConfig {
        state_dir: client_state,
        policy_path: None,
        relay_url: Some(relay.relay_url().to_string()),
        relay_auth_token: Some(client_token),
        relay_ca_cert_der: Some(cert_der),
        relay_only: true,
        services: Vec::new(),
    })
    .expect("client core");

    let open_resp = uds_rpc(
        &host_sock,
        "pairing.open",
        serde_json::to_value(OpenPairingParams {
            scope: GrantScope::BaroReadOnly,
            ttl_secs: 120,
            grant_ttl_secs: None,
            host_label: Some("retarget-host".into()),
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .expect("open json"),
    )
    .await;
    assert!(open_resp.ok, "pairing.open failed: {open_resp:?}");
    let open_res = open_resp.result.expect("open result");
    let invite_id = open_res["invite_id"]
        .as_str()
        .expect("invite_id")
        .to_string();
    let invite_str = open_res["invite"].as_str().expect("invite").to_string();

    let join_task = tokio::spawn({
        let client_core = client_core.clone();
        async move {
            client_core
                .join_host(JoinParams {
                    invite: invite_str,
                    peer_label: Some("retarget-client".into()),
                    direct_addrs: Vec::new(),
                    wait_for_decision: true,
                })
                .await
        }
    });

    let pending_sas = {
        let mut found = None;
        for _ in 0..150 {
            let st_resp = uds_rpc(&host_sock, "status", serde_json::json!({})).await;
            let st: StatusResult =
                serde_json::from_value(st_resp.result.expect("status result")).expect("status");
            if let Some(inv) = st
                .pending_invites
                .iter()
                .find(|i| i.invite_id == invite_id && i.pending_sas.is_some())
            {
                found = inv.pending_sas.clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found.expect("host pending SAS")
    };

    let confirm_resp = uds_rpc(
        &host_sock,
        "pairing.confirm",
        serde_json::to_value(ConfirmPairingParams {
            invite_id,
            peer_eid: client_core.endpoint_id(),
            sas: pending_sas,
        })
        .expect("confirm json"),
    )
    .await;
    assert!(confirm_resp.ok, "confirm failed: {confirm_resp:?}");
    let join_res = join_task.await.expect("join task").expect("join ok");
    assert_eq!(join_res.approved, Some(true));

    // 6. Dial through PQ relay -> hits Backend A.
    let (conn_a, mut send_a, mut recv_a) = client_core
        .open_tunnel(host_kp.endpoint_id(), "baro-stream".into(), &[])
        .await
        .expect("dial A");
    let _ = send_a.finish();
    assert_eq!(
        String::from_utf8_lossy(&recv_a.read_to_end(256).await.expect("read A")),
        "backend-A\n"
    );
    conn_a.close(0u32.into(), b"done");

    // 7. Retarget live to Backend B via local UDS `service.retarget`!
    let retarget_b = uds_rpc(
        &host_sock,
        "service.retarget",
        serde_json::to_value(RetargetServiceParams {
            name: "baro-stream".into(),
            target: addr_b.to_string(),
            required_capability: None,
        })
        .expect("retarget json"),
    )
    .await;
    assert!(retarget_b.ok, "retarget B failed: {retarget_b:?}");
    assert_eq!(
        retarget_b
            .result
            .as_ref()
            .and_then(|v| v["created"].as_bool()),
        Some(false)
    );

    // Endpoint stayed online with identical identity!
    let st_mid: StatusResult = serde_json::from_value(
        uds_rpc(&host_sock, "status", serde_json::json!({}))
            .await
            .result
            .expect("status"),
    )
    .expect("parse status");
    assert!(st_mid.endpoint_online);
    assert_eq!(st_mid.endpoint_id, host_kp.endpoint_id());

    // Dial through PQ relay -> immediately hits Backend B!
    let (conn_b, mut send_b, mut recv_b) = client_core
        .open_tunnel(host_kp.endpoint_id(), "baro-stream".into(), &[])
        .await
        .expect("dial B");
    let _ = send_b.finish();
    assert_eq!(
        String::from_utf8_lossy(&recv_b.read_to_end(256).await.expect("read B")),
        "backend-B\n"
    );
    conn_b.close(0u32.into(), b"done");

    // 8. Retarget live to Backend C (Unix domain socket) via `service.retarget`!
    let retarget_c = uds_rpc(
        &host_sock,
        "service.retarget",
        serde_json::to_value(RetargetServiceParams {
            name: "baro-stream".into(),
            target: format!("unix:{}", sock_c.display()),
            required_capability: None,
        })
        .expect("retarget C json"),
    )
    .await;
    assert!(retarget_c.ok, "retarget C failed: {retarget_c:?}");

    let (conn_c, mut send_c, mut recv_c) = client_core
        .open_tunnel(host_kp.endpoint_id(), "baro-stream".into(), &[])
        .await
        .expect("dial C");
    let _ = send_c.finish();
    assert_eq!(
        String::from_utf8_lossy(&recv_c.read_to_end(256).await.expect("read C")),
        "backend-C-uds\n"
    );
    conn_c.close(0u32.into(), b"done");

    // Invalid retargets (non-loopback IP, symlink UDS) fail cleanly without breaking existing route.
    let bad_retarget = uds_rpc(
        &host_sock,
        "service.retarget",
        serde_json::json!({ "name": "baro-stream", "target": "203.0.113.10:8080" }),
    )
    .await;
    assert!(!bad_retarget.ok && bad_retarget.status == 400);

    let sym_c = dir.join("sym-c.sock");
    std::os::unix::fs::symlink(&sock_c, &sym_c).expect("symlink c");
    let sym_retarget = uds_rpc(
        &host_sock,
        "service.retarget",
        serde_json::json!({ "name": "baro-stream", "target": format!("unix:{}", sym_c.display()) }),
    )
    .await;
    assert!(!sym_retarget.ok && sym_retarget.status == 403);

    // 9. Graceful `helper.shutdown` -> exits 0 and cleans up UDS socket!
    let shut_resp = uds_rpc(&host_sock, "helper.shutdown", serde_json::json!({})).await;
    assert!(shut_resp.ok, "helper.shutdown failed: {shut_resp:?}");
    assert_eq!(
        shut_resp
            .result
            .as_ref()
            .and_then(|v| v["shutting_down"].as_bool()),
        Some(true)
    );
    let exit_status = tokio::task::spawn_blocking(move || host_child.wait())
        .await
        .expect("join wait")
        .expect("wait host");
    assert!(
        exit_status.success(),
        "host helper must exit cleanly with code 0, got {exit_status:?}"
    );
    assert!(
        !Path::new(&host_sock).exists(),
        "UDS socket must be removed on clean shutdown"
    );

    srv_a.abort();
    srv_b.abort();
    srv_c.abort();
    client_core.shutdown_endpoint().await;
    relay.shutdown().await.expect("relay shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn baro_remote_config_enforces_scope_denies_shutdown_and_revokes_admin_tunnel() {
    let dir = unique_temp_dir("baro-admin");
    let admin_sock = dir.join("baro-admin.sock");
    let admin_listener = UnixListener::bind(&admin_sock).expect("bind admin uds");
    let admin_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = admin_listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let _ = reader
                        .get_mut()
                        .write_all(format!("admin-echo:{line}").as_bytes())
                        .await;
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.services.push(RegisteredService {
        name: "baro-admin".into(),
        required_capability: Capability::BaroRemoteConfig,
        target: LocalServiceTarget::UnixSocket(admin_sock.clone()),
    });
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let admin_client = HelperCore::new(helper_config(dir.join("admin-client"))).expect("admin");
    let ro_client = HelperCore::new(helper_config(dir.join("ro-client"))).expect("ro");

    let host_addrs =
        pair_helpers_direct(&host_core, &admin_client, GrantScope::BaroRemoteConfig).await;
    let _ = pair_helpers_direct(&host_core, &ro_client, GrantScope::BaroReadOnly).await;

    // BaroRemoteConfig allows `remote_config` RPC and `baro-admin` tunnel, still blocks `shutdown`.
    let rc_ok = admin_client
        .send_baro_request(host_core.endpoint_id(), "remote_config".into(), &host_addrs)
        .await
        .expect("admin remote_config rpc");
    assert!(rc_ok.ok && rc_ok.status == 200, "unexpected: {rc_ok:?}");

    let sd_err = admin_client
        .send_baro_request(host_core.endpoint_id(), "shutdown".into(), &host_addrs)
        .await
        .expect("admin shutdown rpc");
    assert!(
        !sd_err.ok && sd_err.status == 403,
        "expected 403: {sd_err:?}"
    );

    let (_conn, mut send, mut recv) = admin_client
        .open_tunnel(host_core.endpoint_id(), "baro-admin".into(), &host_addrs)
        .await
        .expect("admin peer opens baro-admin tunnel");
    send.write_all(b"inspect\n").await.expect("write");
    send.finish().expect("finish");
    let reply = recv.read_to_end(256).await.expect("read");
    assert_eq!(String::from_utf8_lossy(&reply), "admin-echo:inspect\n");

    // BaroReadOnly is rejected on both `remote_config` RPC and `baro-admin` tunnel.
    let ro_rpc = ro_client
        .send_baro_request(host_core.endpoint_id(), "remote_config".into(), &host_addrs)
        .await
        .expect("ro remote_config rpc");
    assert!(
        !ro_rpc.ok && ro_rpc.status == 403,
        "expected 403: {ro_rpc:?}"
    );

    let ro_tunnel = ro_client
        .open_tunnel(host_core.endpoint_id(), "baro-admin".into(), &host_addrs)
        .await;
    assert!(
        ro_tunnel.is_err(),
        "read-only peer must be denied on baro-admin tunnel"
    );

    // Revoking admin peer severs an open `baro-admin` tunnel and blocks redial.
    let (live_conn, live_send, mut live_recv) = admin_client
        .open_tunnel(host_core.endpoint_id(), "baro-admin".into(), &host_addrs)
        .await
        .expect("open live baro-admin tunnel");
    let _ = live_send;
    assert!(
        host_core
            .revoke_peer_local(admin_client.endpoint_id())
            .await
            .expect("revoke admin")
    );
    let closed_res = tokio::time::timeout(Duration::from_secs(3), live_recv.read_to_end(64)).await;
    assert!(
        closed_res.is_ok(),
        "revoked baro-admin tunnel must terminate promptly"
    );
    live_conn.close(0u32.into(), b"done");

    let redial = admin_client
        .open_tunnel(host_core.endpoint_id(), "baro-admin".into(), &host_addrs)
        .await;
    assert!(redial.is_err(), "revoked peer must not redial baro-admin");

    admin_task.abort();
    ro_client.shutdown_endpoint().await;
    admin_client.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn read_ready_line(child: &mut std::process::Child) -> serde_json::Value {
    use std::io::{BufRead, Read};
    let stdout = child.stdout.take().expect("stdout pipe");
    let mut reader = std::io::BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read ready line");
    if line.is_empty() {
        let mut err_out = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut err_out);
        }
        let status = child.try_wait().ok().flatten();
        panic!("child exited before printing ready banner (status={status:?}): {err_out}");
    }
    serde_json::from_str(&line).expect("parse ready banner json")
}

async fn loopback_rpc(
    desc: &ControlDescriptor,
    method: &str,
    params: serde_json::Value,
    auth_token: Option<String>,
) -> UdsResponse {
    let mut stream = TcpStream::connect(&desc.addr)
        .await
        .expect("connect loopback control");
    let req = UdsRequest {
        method: method.to_string(),
        params,
        auth_token,
    };
    let mut line = serde_json::to_vec(&req).expect("serialize");
    line.push(b'\n');
    stream.write_all(&line).await.expect("write rpc");
    stream.flush().await.expect("flush rpc");
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.expect("read rpc");
    serde_json::from_str(&resp_line).expect("parse loopback rpc response")
}

#[tokio::test]
async fn loopback_control_server_auth_dial_retarget_and_shutdown() {
    let dir = unique_temp_dir("loopback-ctrl");
    let desc_path = dir.join("helper-ctrl.json");

    let backend_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind backend tcp");
    let backend_addr = backend_listener.local_addr().expect("backend addr");
    let backend_task = tokio::spawn(async move {
        while let Ok((mut conn, _)) = backend_listener.accept().await {
            tokio::spawn(async move {
                let mut reader = BufReader::new(&mut conn);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let reply = format!("tcp-echo:{line}");
                    let _ = reader.get_mut().write_all(reply.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    let host_core = HelperCore::new(helper_config(dir.join("host"))).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");

    let host_server =
        LoopbackControlServer::bind(&desc_path, host_core.clone()).expect("bind host ctrl");
    let client_desc_path = dir.join("client-ctrl.json");
    let client_server = LoopbackControlServer::bind(&client_desc_path, client_core.clone())
        .expect("bind client ctrl");

    let host_desc: ControlDescriptor =
        serde_json::from_slice(&fs::read(&desc_path).expect("read host desc")).expect("parse desc");
    let client_desc: ControlDescriptor =
        serde_json::from_slice(&fs::read(&client_desc_path).expect("read client desc"))
            .expect("parse client desc");
    assert_eq!(host_desc.version, 1);
    assert_eq!(host_desc.token.len(), 64);

    // Missing or wrong token must receive 403 before touching RPC handlers or shutdown.
    let missing = loopback_rpc(&host_desc, "status", serde_json::json!({}), None).await;
    assert!(
        !missing.ok && missing.status == 403,
        "expected 403: {missing:?}"
    );
    let wrong = loopback_rpc(
        &host_desc,
        "helper.shutdown",
        serde_json::json!({}),
        Some("0".repeat(64)),
    )
    .await;
    assert!(!wrong.ok && wrong.status == 403, "expected 403: {wrong:?}");
    assert!(!host_server.is_shutting_down());

    // Valid token executes status, pairing.open, service.retarget, dial splice, and helper.shutdown.
    let status_resp = loopback_rpc(
        &host_desc,
        "status",
        serde_json::json!({}),
        Some(host_desc.token.clone()),
    )
    .await;
    assert!(status_resp.ok, "status failed: {status_resp:?}");
    let st: StatusResult =
        serde_json::from_value(status_resp.result.expect("status result")).expect("decode status");
    assert_eq!(st.endpoint_id, host_core.endpoint_id());

    let host_addrs = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;

    let open_resp = loopback_rpc(
        &host_desc,
        "pairing.open",
        serde_json::to_value(OpenPairingParams {
            scope: GrantScope::BaroReadOnly,
            ttl_secs: 60,
            grant_ttl_secs: None,
            host_label: Some("win-host".into()),
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .expect("json"),
        Some(host_desc.token.clone()),
    )
    .await;
    assert!(open_resp.ok, "pairing.open failed: {open_resp:?}");

    let retarget_resp = loopback_rpc(
        &host_desc,
        "service.retarget",
        serde_json::to_value(RetargetServiceParams {
            name: "baro-telemetry".into(),
            target: backend_addr.to_string(),
            required_capability: Some(Capability::BaroReadTelemetry),
        })
        .expect("json"),
        Some(host_desc.token.clone()),
    )
    .await;
    assert!(retarget_resp.ok, "retarget failed: {retarget_resp:?}");

    let mut dial_stream = TcpStream::connect(&client_desc.addr)
        .await
        .expect("connect dial");
    let dial_req = UdsRequest {
        method: "dial".into(),
        params: serde_json::json!({
            "peer_eid": host_core.endpoint_id().to_hex(),
            "service": "baro-telemetry",
            "direct_addrs": host_addrs,
        }),
        auth_token: Some(client_desc.token.clone()),
    };
    let mut dial_line = serde_json::to_vec(&dial_req).expect("json");
    dial_line.push(b'\n');
    dial_stream.write_all(&dial_line).await.expect("write dial");
    dial_stream.flush().await.expect("flush dial");
    let mut dial_reader = BufReader::new(dial_stream);
    let mut dial_resp_line = String::new();
    dial_reader
        .read_line(&mut dial_resp_line)
        .await
        .expect("read dial resp");
    let dial_resp: UdsResponse = serde_json::from_str(&dial_resp_line).expect("parse dial resp");
    assert!(dial_resp.ok, "dial failed: {dial_resp:?}");
    dial_reader
        .get_mut()
        .write_all(b"hello-loopback\n")
        .await
        .expect("write payload");
    dial_reader.get_mut().flush().await.expect("flush payload");
    let mut echoed = String::new();
    dial_reader
        .read_line(&mut echoed)
        .await
        .expect("read echoed payload");
    assert_eq!(echoed, "tcp-echo:hello-loopback\n");
    drop(dial_reader);

    let sd_resp = loopback_rpc(
        &host_desc,
        "helper.shutdown",
        serde_json::json!({}),
        Some(host_desc.token.clone()),
    )
    .await;
    assert!(sd_resp.ok, "shutdown failed: {sd_resp:?}");
    tokio::time::timeout(Duration::from_secs(3), host_server.wait_for_shutdown())
        .await
        .expect("shutdown signal");
    host_server.shutdown().await;
    assert!(
        !desc_path.exists(),
        "owned descriptor must be removed on shutdown"
    );

    client_server.shutdown().await;
    assert!(
        !client_desc_path.exists(),
        "client descriptor must be removed on shutdown"
    );
    backend_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tcp_auth_service_target_validation_and_pq_tunnel_preface() {
    let dir = unique_temp_dir("tcp-auth");
    let token_path = dir.join("admin.token");
    let secret = [0xab_u8; 32];
    let secret_hex = data_encoding::HEXLOWER.encode(&secret);
    write_secret_file_0600(&token_path, format!("{secret_hex}\n").as_bytes())
        .expect("write token file");

    // Validate strict target rejection cases.
    assert!(
        parse_service_spec("bad-ip=baro_remote_config=tcp-auth:192.168.1.2:9000;token_file=/tmp/a")
            .is_err()
    );
    assert!(
        parse_service_spec("bad-port=baro_remote_config=tcp-auth:127.0.0.1:0;token_file=/tmp/a")
            .is_err()
    );
    assert!(
        parse_service_spec(
            "rel-tok=baro_remote_config=tcp-auth:127.0.0.1:9000;token_file=rel.token"
        )
        .is_err()
    );
    assert!(parse_service_spec("no-tok=baro_remote_config=tcp-auth:127.0.0.1:9000").is_err());
    #[cfg(unix)]
    {
        let sym = dir.join("sym.token");
        std::os::unix::fs::symlink(&token_path, &sym).expect("symlink");
        assert!(
            parse_service_spec(&format!(
                "sym=baro_remote_config=tcp-auth:127.0.0.1:9000;token_file={}",
                sym.display()
            ))
            .is_err()
        );
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let spec_str = format!(
        "baro-admin=baro_remote_config=tcp-auth:{addr};token_file={}",
        token_path.display()
    );
    let parsed = parse_service_spec(&spec_str).expect("valid tcp-auth spec");
    assert_eq!(
        parsed.target.to_target_string(),
        format!("tcp-auth:{addr};token_file={}", token_path.display())
    );
    assert!(matches!(
        parsed.target,
        LocalServiceTarget::AuthenticatedLoopbackTcp { .. }
    ));

    let backend_task = tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut preface = [0u8; 32];
                if conn.read_exact(&mut preface).await.is_err() || preface != secret {
                    return;
                }
                let mut reader = BufReader::new(&mut conn);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let reply = format!("authed:{line}");
                    let _ = reader.get_mut().write_all(reply.as_bytes()).await;
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.services.push(parsed);
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");
    let host_addrs =
        pair_helpers_direct(&host_core, &client_core, GrantScope::BaroRemoteConfig).await;

    let (_conn, mut send, mut recv) = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-admin".into(), &host_addrs)
        .await
        .expect("open tcp-auth tunnel");
    send.write_all(b"ping\n").await.expect("write");
    send.finish().expect("finish");
    let reply = recv.read_to_end(256).await.expect("read");
    assert_eq!(String::from_utf8_lossy(&reply), "authed:ping\n");

    // Deleting or corrupting token_file must fail tunnel opening cleanly.
    fs::remove_file(&token_path).expect("remove token");
    let missing_res = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-admin".into(), &host_addrs)
        .await;
    assert!(missing_res.is_err(), "missing token_file must fail tunnel");

    backend_task.abort();
    client_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn invite_embeds_direct_addrs_and_relay_only_omits_them() {
    let dir = unique_temp_dir("invite-addrs");
    let host_core = HelperCore::new(helper_config(dir.join("host"))).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");

    let opened = host_core
        .open_pairing(OpenPairingParams {
            scope: GrantScope::BaroRemoteConfig,
            ttl_secs: 60,
            grant_ttl_secs: None,
            host_label: Some("lab-mac".into()),
            base_fragment_url: None,
            terminal_cols: None,
            terminal_rows: None,
        })
        .await
        .expect("open pairing");

    let decoded = PairInvite::decode(&opened.invite).expect("decode invite");
    assert!(
        !decoded.direct_addrs.is_empty(),
        "non-relay-only invite must embed direct_addrs"
    );

    // Join with EMPTY params.direct_addrs — must succeed using embedded invite addresses!
    let joined = client_core
        .join_host(JoinParams {
            invite: opened.invite.clone(),
            peer_label: Some("joiner".into()),
            direct_addrs: Vec::new(),
            wait_for_decision: false,
        })
        .await
        .expect("join using embedded direct_addrs");
    assert!(
        !joined.direct_addrs.is_empty(),
        "JoinResult must return effective direct_addrs"
    );
    assert_eq!(joined.host_label.as_deref(), Some("lab-mac"));
    assert_eq!(
        joined.relay_url, None,
        "placeholder https://localhost/ relay must be omitted from JoinResult"
    );

    // Confirm relay_only omits embedded direct_addrs unconditionally using a local dev relay.
    #[cfg(unix)]
    {
        let signer_kp = IdentityKeypair::generate().expect("signer");
        let signer = TokenSigner::new("kr-ro", signer_kp);
        let mut keyring = TokenKeyring::new();
        keyring
            .insert_public_key("kr-ro", signer.public_key_bytes())
            .expect("insert pubkey");
        let relay = PairRelayServer::spawn(PairRelayConfig::dev_localhost(keyring))
            .await
            .expect("spawn relay");
        let cert_der = relay.dev_cert_der().expect("dev cert").clone();
        let ro_state = dir.join("host-relay-only");
        let ro_kp = IdentityKeypair::load_or_create(&ro_state.join("identity.key")).expect("ro kp");
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs()
            + 900;
        let ro_tok = signer
            .mint(ro_kp.endpoint_id(), "local", exp, TokenTier::Bootstrap, 512)
            .expect("ro tok");
        let ro_core = HelperCore::new(HelperConfig {
            state_dir: ro_state,
            policy_path: None,
            relay_url: Some(relay.relay_url().to_string()),
            relay_auth_token: Some(ro_tok),
            relay_ca_cert_der: Some(cert_der),
            relay_only: true,
            services: Vec::new(),
        })
        .expect("relay-only core");
        let ro_opened = ro_core
            .open_pairing(OpenPairingParams {
                scope: GrantScope::BaroReadOnly,
                ttl_secs: 60,
                grant_ttl_secs: None,
                host_label: None,
                base_fragment_url: None,
                terminal_cols: None,
                terminal_rows: None,
            })
            .await
            .expect("relay-only open_pairing");
        let ro_decoded = PairInvite::decode(&ro_opened.invite).expect("decode ro invite");
        assert_eq!(
            ro_decoded.direct_addrs,
            [] as [std::net::SocketAddr; 0],
            "relay_only invite must not embed direct_addrs"
        );
        ro_core.shutdown_endpoint().await;
    }

    client_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn revocation_reports_peer_revoked_live_and_after_idle_and_dial_times_out() {
    let dir = unique_temp_dir("revoke-ux");
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let tcp_addr = tcp_listener.local_addr().expect("addr");
    let tcp_server = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.services.push(RegisteredService {
        name: "baro-stream".into(),
        required_capability: Capability::BaroReadTelemetry,
        target: LocalServiceTarget::LoopbackTcp(tcp_addr),
    });
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");
    let host_addrs = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;

    // Also keep a second peer authorized so we test live 403 `peer_revoked` while host stays online.
    let other_client = HelperCore::new(helper_config(dir.join("other"))).expect("other core");
    let _ = pair_helpers_direct(&host_core, &other_client, GrantScope::BaroReadOnly).await;

    // 1. Revoke while host stays online -> immediate 403 `peer_revoked` on both tunnel & baro.request.
    assert!(
        host_core
            .revoke_peer_local(client_core.endpoint_id())
            .await
            .expect("revoke live")
    );
    let online_err = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect_err("online revoked peer must get 403");
    assert!(
        matches!(online_err, HelperError::PermissionDenied(ref msg) if msg.contains("peer_revoked")),
        "expected live 403 peer_revoked, got {online_err:?}"
    );
    let baro_resp = client_core
        .send_baro_request(host_core.endpoint_id(), "snapshot".into(), &host_addrs)
        .await
        .expect("baro.request reply");
    assert!(!baro_resp.ok);
    assert!(
        baro_resp
            .error
            .as_deref()
            .is_some_and(|m| m.contains("peer_revoked")),
        "expected peer_revoked in baro.request, got {baro_resp:?}"
    );

    // 2. Re-pair clears revoked_by_host so the client can dial again cleanly.
    let _ = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;
    let (_rc, mut rs, mut rr) = client_core
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect("re-paired tunnel must succeed");
    rs.write_all(b"re").await.expect("write");
    rs.finish().expect("finish");
    assert_eq!(rr.read_to_end(16).await.expect("read"), b"re");
    let _ = host_core.revoke_peer_local(client_core.endpoint_id()).await;

    // 3. Test cached close-frame path when host shuts down idle immediately after revoke.
    let client2 = HelperCore::new(helper_config(dir.join("client2"))).expect("client2 core");
    let _ = pair_helpers_direct(&host_core, &client2, GrantScope::BaroReadOnly).await;
    let _ = host_core
        .revoke_peer_local(other_client.endpoint_id())
        .await;
    let (conn2, mut send2, mut recv2) = client2
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect("initial tunnel");
    send2.write_all(b"ok").await.expect("write");
    send2.finish().expect("finish");
    assert_eq!(recv2.read_to_end(16).await.expect("read"), b"ok");

    assert!(
        host_core
            .revoke_peer_local(client2.endpoint_id())
            .await
            .expect("revoke idle")
    );
    let close_res = tokio::time::timeout(Duration::from_secs(2), conn2.closed()).await;
    assert!(
        close_res.is_ok(),
        "expected conn2 to receive revocation close frame within timeout"
    );
    // Allow the detached Weak<HelperCore> watcher task to observe conn2.closed().
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut after_revoke = client2
        .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
        .await
        .expect_err("revoked peer must fail after idle");
    if !matches!(&after_revoke, HelperError::PermissionDenied(msg) if msg.contains("peer_revoked"))
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
        after_revoke = client2
            .open_tunnel(host_core.endpoint_id(), "baro-stream".into(), &host_addrs)
            .await
            .expect_err("revoked peer must fail after idle on retry");
    }
    assert!(
        matches!(&after_revoke, HelperError::PermissionDenied(msg) if msg.contains("peer_revoked")),
        "expected PermissionDenied(peer_revoked) after idle, got {after_revoke:?}"
    );

    // 4. Dialing a separate unreachable peer must fail cleanly within bounded timeout.
    let ghost = IdentityKeypair::generate().expect("ghost").endpoint_id();
    let started = std::time::Instant::now();
    let unreach = client_core
        .open_tunnel(
            ghost,
            "baro-stream".into(),
            &["127.0.0.1:1".parse().expect("addr")],
        )
        .await
        .expect_err("unreachable peer must fail");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "dial hung too long: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(unreach, HelperError::Transport(ref msg) if msg.contains("peer unreachable")),
        "expected clear unreachable message, got {unreach:?}"
    );

    tcp_server.abort();
    client_core.shutdown_endpoint().await;
    client2.shutdown_endpoint().await;
    other_client.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn uds_dial_preserves_revocation_close_reason_and_fails_fast() {
    let dir = unique_temp_dir("uds-dial-revoke");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let tcp_addr = listener.local_addr().expect("tcp addr");
    let tcp_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut host_cfg = helper_config(dir.join("host"));
    host_cfg.services.push(RegisteredService {
        name: "baro-stream".into(),
        required_capability: Capability::BaroReadTelemetry,
        target: LocalServiceTarget::LoopbackTcp(tcp_addr),
    });
    let host_core = HelperCore::new(host_cfg).expect("host core");
    let client_core = HelperCore::new(helper_config(dir.join("client"))).expect("client core");
    let client_sock = dir.join("client.sock");
    let _uds = UdsControlServer::bind(&client_sock, client_core.clone()).expect("bind client uds");

    let host_addrs = pair_helpers_direct(&host_core, &client_core, GrantScope::BaroReadOnly).await;
    let dial_req = format!(
        "{}\n",
        serde_json::json!({
            "method": "dial",
            "params": {
                "peer_eid": host_core.endpoint_id(),
                "service": "baro-stream",
                "direct_addrs": host_addrs,
            }
        })
    );

    let mut s1 = UnixStream::connect(&client_sock).await.expect("connect s1");
    s1.write_all(dial_req.as_bytes()).await.expect("write dial");
    let mut r1 = BufReader::new(&mut s1);
    let mut line1 = String::new();
    r1.read_line(&mut line1).await.expect("read ok");
    let ok_resp: serde_json::Value = serde_json::from_str(&line1).expect("json");
    assert_eq!(ok_resp["ok"], true, "first dial failed: {ok_resp}");

    // Revoke on host (closes live tunnel and shuts host endpoint down idle).
    assert!(
        host_core
            .revoke_peer_local(client_core.endpoint_id())
            .await
            .expect("revoke")
    );
    let mut drained = Vec::new();
    let eof_res = tokio::time::timeout(Duration::from_secs(2), r1.read_to_end(&mut drained)).await;
    assert!(
        eof_res.as_ref().is_ok_and(Result::is_ok),
        "s1 must hit clean EOF after host revocation: {eof_res:?}"
    );
    drop(s1);

    // Next UDS dial must fail fast (< 3s) with 403 peer_revoked.
    let started = std::time::Instant::now();
    let mut s2 = UnixStream::connect(&client_sock).await.expect("connect s2");
    s2.write_all(dial_req.as_bytes())
        .await
        .expect("write dial 2");
    let mut r2 = BufReader::new(&mut s2);
    let mut line2 = String::new();
    r2.read_line(&mut line2).await.expect("read err");
    let elapsed = started.elapsed();
    let err_resp: serde_json::Value = serde_json::from_str(&line2).expect("json 2");
    assert_eq!(err_resp["ok"], false, "second dial must fail: {err_resp}");
    assert_eq!(err_resp["status"], 403, "expected 403: {err_resp}");
    assert!(
        err_resp["error"]
            .as_str()
            .is_some_and(|m| m.contains("peer_revoked")),
        "expected peer_revoked error, got {err_resp}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "revoked UDS dial took too long: {elapsed:?}"
    );

    tcp_server.abort();
    client_core.shutdown_endpoint().await;
    host_core.shutdown_endpoint().await;
    let _ = fs::remove_dir_all(&dir);
}
