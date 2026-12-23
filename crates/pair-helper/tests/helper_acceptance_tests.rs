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
use std::path::PathBuf;
use std::time::Duration;

use iroh::endpoint::{Endpoint, presets};
use iroh::{EndpointAddr, RelayMode};
use pair_core::grant::GrantScope;
use pair_core::identity::IdentityKeypair;
use pair_core::pq::classical_only_provider_for_testing;
use pair_helper::endpoint::{HelperConfig, HelperCore};
use pair_helper::protocol::{
    ALPN_PAIR_CONTROL, ConfirmPairingParams, JoinParams, OpenPairingParams, RemoteControlResponse,
    UdsRequest, UdsResponse,
};
#[cfg(unix)]
use pair_helper::uds::UdsControlServer;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

fn unique_temp_dir(name: &str) -> PathBuf {
    let mut bytes = [0u8; 8];
    let kp = IdentityKeypair::generate().expect("csprng");
    bytes.copy_from_slice(&kp.endpoint_id().as_bytes()[..8]);
    let suffix = data_encoding::HEXLOWER.encode(&bytes);
    let dir = std::env::temp_dir().join(format!("pair-helper-test-{name}-{suffix}"));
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
