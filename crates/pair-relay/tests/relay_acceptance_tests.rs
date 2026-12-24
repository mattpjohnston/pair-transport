//! Acceptance tests for `pair-relay` (Tests 2, 3, 4-relay, budget watchdog, revocation).
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "end-to-end integration test sequences use expect and span multi-step flows"
)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iroh::endpoint::{Endpoint, presets};
use iroh::{EndpointAddr, RelayMode, RelayProtocolVersion};
use iroh_relay::tls::CaTlsConfig;
use iroh_relay::{RelayConfig, RelayMap};
use pair_core::identity::IdentityKeypair;
use pair_core::pq::{classical_only_provider_for_testing, strict_pq_provider};
use pair_core::token::{TokenKeyring, TokenSigner, TokenTier};
use pair_relay::budget::{BudgetConfig, BudgetStage};
use pair_relay::{PairRelayConfig, PairRelayServer, RelayTlsMode};

const TEST_ALPN: &[u8] = b"pair-relay-test/1";

fn make_token_infra() -> (TokenSigner, TokenKeyring) {
    let signer_kp = IdentityKeypair::generate().expect("signer key");
    let signer = TokenSigner::new("k2026-12", signer_kp);
    let mut keyring = TokenKeyring::new();
    keyring
        .insert_public_key("k2026-12", signer.public_key_bytes())
        .expect("insert pubkey");
    (signer, keyring)
}

async fn bind_relay_only_endpoint(
    kp: &IdentityKeypair,
    relay_server: &PairRelayServer,
    token: Option<String>,
    use_pq: bool,
) -> Endpoint {
    let mut relay_cfg = RelayConfig::new(relay_server.relay_url().clone(), None);
    if let Some(tok) = token {
        relay_cfg = relay_cfg.with_auth_token(tok);
    }
    let provider = if use_pq {
        strict_pq_provider()
    } else {
        classical_only_provider_for_testing()
    };
    let cert = relay_server.dev_cert_der().expect("dev cert").clone();
    Endpoint::builder(presets::Empty)
        .secret_key(kp.to_iroh_secret_key())
        .crypto_provider(provider)
        .alpns(vec![TEST_ALPN.to_vec()])
        .clear_ip_transports()
        .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay_cfg])))
        .min_relay_protocol_version(RelayProtocolVersion::V3)
        .ca_tls_config(CaTlsConfig::custom_roots([cert]))
        .bind()
        .await
        .expect("bind endpoint")
}

/// Test 2: Forced-relay path through local `pair-relay` (`iroh-relay-v3`) verifying
/// `ClientRateLimit` clamping & Prometheus `bytes_rx_ratelimited_total > 0`.
#[tokio::test]
async fn test2_forced_relay_rate_limit_clamps_throughput_and_increments_metric() {
    let (signer, keyring) = make_token_infra();
    let mut cfg = PairRelayConfig::dev_localhost(keyring);
    // Clamp to 32 KiB/s steady, 32 KiB burst so streaming ~192 KiB reliably triggers rate-limiting in ~4-5s.
    cfg.client_rate_bytes_per_sec = 32 * 1024;
    cfg.client_burst_bytes = 32 * 1024;

    let relay = PairRelayServer::spawn(cfg).await.expect("spawn relay");
    let now = 2_000_000_000u64;
    let host_kp = IdentityKeypair::generate().expect("host");
    let client_kp = IdentityKeypair::generate().expect("client");

    let host_tok = signer
        .mint(
            host_kp.endpoint_id(),
            "local",
            now,
            TokenTier::Bootstrap,
            32,
        )
        .expect("host token");
    let client_tok = signer
        .mint(
            client_kp.endpoint_id(),
            "local",
            now,
            TokenTier::Bootstrap,
            32,
        )
        .expect("client token");

    let host = bind_relay_only_endpoint(&host_kp, &relay, Some(host_tok), true).await;
    let client = bind_relay_only_endpoint(&client_kp, &relay, Some(client_tok), true).await;

    tokio::time::timeout(Duration::from_secs(5), host.online())
        .await
        .expect("host online");
    tokio::time::timeout(Duration::from_secs(5), client.online())
        .await
        .expect("client online");

    let host_task = tokio::spawn({
        let host = host.clone();
        async move {
            let incoming = host.accept().await.expect("incoming");
            let conn = incoming.accept().expect("accept").await.expect("connected");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            let data = recv.read_to_end(1024 * 1024).await.expect("read payload");
            send.write_all(&(data.len() as u64).to_be_bytes())
                .await
                .expect("write ack");
            send.finish().expect("finish");
            conn.closed().await;
            data.len()
        }
    });

    let target = EndpointAddr::from(host_kp.endpoint_id().to_iroh().expect("iroh id"))
        .with_relay_url(relay.relay_url().clone());
    let conn = tokio::time::timeout(Duration::from_secs(5), client.connect(target, TEST_ALPN))
        .await
        .expect("connect timeout")
        .expect("connect ok");

    // Stream 192 KiB through forced relay: 32 KiB burst + 160 KiB @ 32 KiB/s >= ~4s.
    let payload_len = 192 * 1024;
    let payload = vec![0xABu8; payload_len];
    let started = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(&payload).await.expect("write payload");
    send.finish().expect("finish");
    let ack = recv.read_to_end(64).await.expect("read ack");
    let elapsed = started.elapsed();

    conn.close(0u32.into(), b"done");
    let received_len = host_task.await.expect("host task");
    assert_eq!(received_len, payload_len);
    assert_eq!(ack, (payload_len as u64).to_be_bytes());

    let metrics = &relay.metrics().expect("relay metrics").server;
    assert!(
        metrics.bytes_sent.get() >= payload_len as u64,
        "expected relayed bytes_sent >= {payload_len}, got {}",
        metrics.bytes_sent.get()
    );
    assert!(
        metrics.bytes_rx_ratelimited_total.get() > 0,
        "expected bytes_rx_ratelimited_total > 0 under ClientRateLimit"
    );
    assert!(
        elapsed >= Duration::from_millis(2500),
        "expected rate-limited transfer to take >= 2.5s, finished in {elapsed:?}"
    );

    client.close().await;
    host.close().await;
    relay.shutdown().await.expect("shutdown");
}

/// Test 3: `pair-relay` rejects (a) missing token, (b) expired `rat_v1`, and (c) valid `rat_v1`
/// minted for a *different* `EndpointId` before registration, plus enforces revocation and budget.
#[tokio::test]
async fn test3_relay_rejects_missing_expired_and_wrong_eid_tokens_and_enforces_revocation_and_budget()
 {
    let (signer, keyring) = make_token_infra();
    let clock_secs = Arc::new(AtomicU64::new(1_000_000));
    let clock_clone = Arc::clone(&clock_secs);

    let owner_kp = IdentityKeypair::generate().expect("owner");
    let mut cfg = PairRelayConfig::dev_localhost(keyring);
    cfg.allowlisted_eids = vec![owner_kp.endpoint_id()];
    cfg.budget = BudgetConfig {
        monthly_limit_bytes: 1_000,
        throttle_bytes_per_sec: 64 * 1024,
        throttle_burst_bytes: 128 * 1024,
    };

    let relay = PairRelayServer::spawn_with_clock(
        cfg,
        Some(Arc::new(move || clock_clone.load(Ordering::Acquire))),
    )
    .await
    .expect("spawn relay");

    let peer_a = IdentityKeypair::generate().expect("peer a");
    let peer_b = IdentityKeypair::generate().expect("peer b");

    // (a) Missing token -> rejected before registration.
    let ep_missing = bind_relay_only_endpoint(&peer_a, &relay, None, true).await;
    let res_missing = tokio::time::timeout(Duration::from_millis(800), ep_missing.online()).await;
    assert!(
        res_missing.is_err(),
        "missing token client must NOT go online"
    );
    assert_eq!(
        relay.metrics().expect("relay metrics").server.accepts.get(),
        0
    );
    ep_missing.close().await;

    // (b) Expired rat_v1 -> rejected before registration.
    let expired_tok = signer
        .mint(
            peer_a.endpoint_id(),
            "local",
            1_000_000, // now == exp -> expired!
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint expired");
    let ep_expired = bind_relay_only_endpoint(&peer_a, &relay, Some(expired_tok), true).await;
    let res_expired = tokio::time::timeout(Duration::from_millis(800), ep_expired.online()).await;
    assert!(
        res_expired.is_err(),
        "expired token client must NOT go online"
    );
    assert_eq!(
        relay.metrics().expect("relay metrics").server.accepts.get(),
        0
    );
    ep_expired.close().await;

    // (c) Valid rat_v1 minted for peer_b presented by peer_a -> rejected before registration.
    let wrong_eid_tok = signer
        .mint(
            peer_b.endpoint_id(),
            "local",
            1_000_900,
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint wrong eid");
    let ep_wrong = bind_relay_only_endpoint(&peer_a, &relay, Some(wrong_eid_tok), true).await;
    let res_wrong = tokio::time::timeout(Duration::from_millis(800), ep_wrong.online()).await;
    assert!(
        res_wrong.is_err(),
        "wrong-EndpointId token client must NOT go online"
    );
    assert_eq!(
        relay.metrics().expect("relay metrics").server.accepts.get(),
        0
    );
    ep_wrong.close().await;

    // Control: valid matching rat_v1 succeeds immediately!
    let valid_tok = signer
        .mint(
            peer_a.endpoint_id(),
            "local",
            1_000_900,
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint valid");
    let ep_valid = bind_relay_only_endpoint(&peer_a, &relay, Some(valid_tok.clone()), true).await;
    tokio::time::timeout(Duration::from_secs(5), ep_valid.online())
        .await
        .expect("valid token client must go online");
    assert_eq!(
        relay.metrics().expect("relay metrics").server.accepts.get(),
        1
    );
    assert_eq!(
        relay
            .access()
            .active_connection_count(&peer_a.endpoint_id()),
        1
    );

    // Live revocation immediately disconnects active socket and blocks reconnect.
    assert!(relay.revoke_endpoint(peer_a.endpoint_id()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        relay
            .metrics()
            .expect("relay metrics")
            .server
            .disconnects
            .get(),
        1
    );
    ep_valid.close().await;

    // Budget circuit breaker transitions: 70% Alert -> 90% Throttle -> 100% Exhausted (monotonic).
    assert_eq!(relay.evaluate_budget_now(699), BudgetStage::Normal);
    assert_eq!(relay.evaluate_budget_now(700), BudgetStage::Alert);
    assert_eq!(relay.evaluate_budget_now(900), BudgetStage::Throttle);
    assert_eq!(relay.evaluate_budget_now(1_000), BudgetStage::Exhausted);
    assert_eq!(
        relay.evaluate_budget_now(0),
        BudgetStage::Exhausted,
        "budget stage must stay monotonic on NIC reset or lower sample"
    );

    // At 100% budget: non-allowlisted bootstrap peer_b is denied, while allowlisted owner is admitted!
    let peer_b_tok = signer
        .mint(
            peer_b.endpoint_id(),
            "local",
            1_000_900,
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint peer_b");
    let ep_b = bind_relay_only_endpoint(&peer_b, &relay, Some(peer_b_tok), true).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(800), ep_b.online())
            .await
            .is_err(),
        "non-allowlisted bootstrap peer must be denied at 100% egress budget"
    );
    ep_b.close().await;

    let owner_tok = signer
        .mint(
            owner_kp.endpoint_id(),
            "local",
            1_000_900,
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint owner");
    let ep_owner = bind_relay_only_endpoint(&owner_kp, &relay, Some(owner_tok), true).await;
    tokio::time::timeout(Duration::from_secs(5), ep_owner.online())
        .await
        .expect("allowlisted owner must remain admitted at 100% budget");
    ep_owner.close().await;

    relay.shutdown().await.expect("shutdown");
}

/// Test 4 (Relay): Classical-only (`X25519`) client dialing `pair-relay` MUST be hard-rejected
/// at the TLS 1.3 handshake because `pair-relay` pins `X25519MLKEM768` exclusively.
#[tokio::test]
async fn test4_relay_hard_rejects_classical_only_x25519_client() {
    let (signer, keyring) = make_token_infra();
    let relay = PairRelayServer::spawn(PairRelayConfig::dev_localhost(keyring))
        .await
        .expect("spawn relay");

    let client_kp = IdentityKeypair::generate().expect("client");
    let token = signer
        .mint(
            client_kp.endpoint_id(),
            "local",
            2_000_000_000,
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint");

    // Even with a completely valid rat_v1 token, a classical-only X25519 client MUST fail TLS handshake!
    let classical_ep =
        bind_relay_only_endpoint(&client_kp, &relay, Some(token.clone()), false).await;
    let res = tokio::time::timeout(Duration::from_millis(900), classical_ep.online()).await;
    assert!(
        res.is_err(),
        "classical-only X25519 client must fail TLS handshake against strict-PQ pair-relay"
    );
    assert_eq!(
        relay.metrics().expect("relay metrics").server.accepts.get(),
        0
    );
    classical_ep.close().await;

    // Strict PQ client with the exact same token connects cleanly.
    let pq_ep = bind_relay_only_endpoint(&client_kp, &relay, Some(token), true).await;
    tokio::time::timeout(Duration::from_secs(5), pq_ep.online())
        .await
        .expect("strict PQ client connects to pair-relay");
    assert_eq!(
        relay.metrics().expect("relay metrics").server.accepts.get(),
        1
    );

    pq_ep.close().await;
    relay.shutdown().await.expect("shutdown");
}

/// Regression test: `RelayTlsMode::ReloadingPem` (used in production with external certbot PEMs)
/// enforces strict `X25519MLKEM768` on both HTTPS `/relay` and QUIC QAD while hard-rejecting
/// classical-only `X25519` clients.
#[tokio::test]
async fn reloading_pem_mode_enforces_strict_pq_and_rejects_classical() {
    let (signer, keyring) = make_token_infra();
    let kp = IdentityKeypair::generate().expect("suffix");
    let dir = std::env::temp_dir().join(format!(
        "pr-pem-{}",
        data_encoding::HEXLOWER.encode(&kp.endpoint_id().as_bytes()[..4])
    ));
    fs::create_dir_all(&dir).expect("mkdir");

    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate self-signed cert");
    let cert_der = cert.cert.der().clone();
    let cert_pem_path = dir.join("fullchain.pem");
    let key_pem_path = dir.join("privkey.pem");
    fs::write(&cert_pem_path, cert.cert.pem()).expect("write cert pem");
    fs::write(&key_pem_path, cert.signing_key.serialize_pem()).expect("write key pem");

    // Pick a free loopback TCP port for explicit `relay_urls`.
    let probe = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("probe bind");
    let https_addr = probe.local_addr().expect("probe addr");
    drop(probe);

    let mut cfg = PairRelayConfig::dev_localhost(keyring);
    cfg.https_bind_addr = https_addr;
    cfg.relay_urls = vec![format!("https://localhost:{}/", https_addr.port())];
    cfg.tls_mode = RelayTlsMode::ReloadingPem {
        cert_path: cert_pem_path,
        key_path: key_pem_path,
        reload_interval: Duration::from_secs(60),
    };

    let relay = PairRelayServer::spawn(cfg).await.expect("spawn pem relay");

    let client_kp = IdentityKeypair::generate().expect("client");
    let token = signer
        .mint(
            client_kp.endpoint_id(),
            "local",
            2_000_000_000,
            TokenTier::Bootstrap,
            512,
        )
        .expect("mint");

    // Classical-only X25519 client MUST fail TLS handshake against ReloadingPem relay!
    let mut relay_cfg = RelayConfig::new(relay.relay_url().clone(), None);
    relay_cfg = relay_cfg.with_auth_token(token.clone());
    let classical_ep = Endpoint::builder(presets::Empty)
        .secret_key(client_kp.to_iroh_secret_key())
        .crypto_provider(classical_only_provider_for_testing())
        .clear_ip_transports()
        .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay_cfg.clone()])))
        .min_relay_protocol_version(RelayProtocolVersion::V3)
        .ca_tls_config(CaTlsConfig::custom_roots([cert_der.clone()]))
        .bind()
        .await
        .expect("bind classical");
    assert!(
        tokio::time::timeout(Duration::from_millis(900), classical_ep.online())
            .await
            .is_err(),
        "classical-only X25519 client must be rejected by ReloadingPem pair-relay"
    );
    classical_ep.close().await;

    // Strict PQ client connects cleanly!
    let pq_ep = Endpoint::builder(presets::Empty)
        .secret_key(client_kp.to_iroh_secret_key())
        .crypto_provider(strict_pq_provider())
        .clear_ip_transports()
        .relay_mode(RelayMode::Custom(RelayMap::from_iter([relay_cfg])))
        .min_relay_protocol_version(RelayProtocolVersion::V3)
        .ca_tls_config(CaTlsConfig::custom_roots([cert_der]))
        .bind()
        .await
        .expect("bind pq");
    tokio::time::timeout(Duration::from_secs(5), pq_ep.online())
        .await
        .expect("strict PQ client connects to ReloadingPem pair-relay");

    pq_ep.close().await;
    relay.shutdown().await.expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}
