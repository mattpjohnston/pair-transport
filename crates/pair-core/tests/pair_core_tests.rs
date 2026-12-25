//! External black-box tests for `pair-core`.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test assertions use expect/panic for concise failure diagnostics"
)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use pair_core::grant::{Capability, GrantScope, PeerGrant, TrustedPeerStore};
use pair_core::identity::{EndpointId, IdentityKeypair};
use pair_core::invite::{InviteError, PairInvite, render_ansi_qr};
use pair_core::pending::{
    HostInviteRecord, HostInviteStore, InviteStatus, PendingError, PendingJoin, ReserveOutcome,
};
use pair_core::policy::{
    DevicePolicy, PolicyError, evaluate_optional_policy_file, evaluate_required_policy_file,
    strip_jsonc_comments,
};
use pair_core::pq::{
    classical_only_provider_for_testing, strict_pq_provider, verify_strict_pq_provider,
};
use pair_core::sas::SasCode;
use pair_core::supervisor::{
    ConnectionSupervisor, RouteKind, SupervisorAction, SupervisorConfig, SupervisorEvent,
    SupervisorState,
};
use pair_core::token::{TokenError, TokenKeyring, TokenSigner, TokenTier};
use rustls::NamedGroup;

fn unique_temp_dir(name: &str) -> std::path::PathBuf {
    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).expect("csprng");
    let suffix = data_encoding::HEXLOWER.encode(&rand_bytes);
    let dir = std::env::temp_dir().join(format!("pair-core-test-{name}-{suffix}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn identity_key_persistence_enforces_0600_and_rejects_symlinks() {
    let dir = unique_temp_dir("identity");
    let key_path = dir.join("host.key");

    let kp = IdentityKeypair::load_or_create(&key_path).expect("create key");
    let loaded = IdentityKeypair::load_or_create(&key_path).expect("reload key");
    assert_eq!(kp.endpoint_id(), loaded.endpoint_id());
    assert_eq!(
        kp.to_iroh_secret_key().public().as_bytes(),
        kp.endpoint_id().as_bytes()
    );

    let msg = b"pair-transport-identity-test";
    let sig = kp.sign(msg);
    kp.endpoint_id()
        .verify_signature(msg, &sig)
        .expect("signature verifies");

    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "key file must be created 0600");

        // Widening permissions to 0644 must fail closed on load.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        assert!(
            IdentityKeypair::load_from_path(&key_path).is_err(),
            "world-readable key file must be rejected"
        );
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("restore 0600");

        // Symlinked key file must be rejected for both load and save.
        let link_path = dir.join("link.key");
        std::os::unix::fs::symlink(&key_path, &link_path).expect("create symlink");
        assert!(IdentityKeypair::load_from_path(&link_path).is_err());
        assert!(kp.save_to_path(&link_path).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn strict_pq_provider_pins_x25519mlkem768_only() {
    let pq = strict_pq_provider();
    verify_strict_pq_provider(&pq).expect("strict pq provider passes check");
    assert_eq!(pq.kx_groups.len(), 1);
    assert_eq!(pq.kx_groups[0].name(), NamedGroup::X25519MLKEM768);

    let classical = classical_only_provider_for_testing();
    assert!(
        verify_strict_pq_provider(&classical).is_err(),
        "classical-only provider must fail strict PQ check"
    );
}

#[test]
fn invite_compact_binary_fragment_and_tty_checked_qr() {
    let host = IdentityKeypair::generate().expect("host key");
    let invite = PairInvite::generate(
        host.endpoint_id(),
        "https://eu1.relay.example.com/",
        1_800_000_000,
        GrantScope::BaroReadOnly,
    )
    .expect("generate invite")
    .with_host_label("ws-fedora")
    .expect("label");

    let raw = invite.to_bytes().expect("binary");
    assert!(
        raw.len() <= 140,
        "compact invite should fit <= 140 raw bytes, got {}",
        raw.len()
    );

    let encoded = invite.encode().expect("encode");
    assert!(encoded.starts_with("pair-invite/1:"));
    let decoded = PairInvite::decode(&encoded).expect("decode");
    assert_eq!(decoded, invite);

    let frag_url = invite
        .to_fragment_url("https://oap.example.com/pair")
        .expect("fragment url");
    assert!(frag_url.contains('#'));
    assert!(
        !frag_url.contains('?'),
        "secret must not go in query string"
    );
    let from_frag = PairInvite::from_fragment_url(&frag_url).expect("parse fragment");
    assert_eq!(from_frag, invite);

    // Expiry boundary: strictly expired at `expires_at_unix`.
    assert!(!invite.is_expired(1_799_999_999));
    assert!(invite.is_expired(1_800_000_000));

    // Narrow TTY must return structured error instead of garbled QR.
    let err = render_ansi_qr(&encoded, 20, 10).expect_err("narrow terminal must fail");
    let msg = err.to_string();
    assert!(
        msg.starts_with("terminal too narrow: need "),
        "unexpected error message: {msg}"
    );
    match err {
        InviteError::TerminalTooNarrow {
            need_cols,
            need_rows,
            ..
        } => {
            let rendered = render_ansi_qr(&encoded, need_cols, need_rows)
                .expect("exact required dimensions render cleanly");
            assert_eq!(rendered.lines().count(), need_rows);
            for line in rendered.lines() {
                assert_eq!(line.chars().count(), need_cols);
            }
        }
        other => panic!("expected TerminalTooNarrow, got {other:?}"),
    }
}

#[test]
fn sas_is_deterministic_role_bound_and_constant_time_verified() {
    let host = IdentityKeypair::generate().expect("host").endpoint_id();
    let client = IdentityKeypair::generate().expect("client").endpoint_id();
    let ekm = [0x42u8; 32];

    let sas_a = SasCode::derive_from_ekm(&ekm, &host, &client);
    let sas_b = SasCode::derive_from_ekm(&ekm, &host, &client);
    assert_eq!(sas_a, sas_b);
    assert_eq!(sas_a.digits().len(), 6);
    assert!(sas_a.verify_constant_time(&sas_a.digits()));
    assert!(sas_a.verify_constant_time(&sas_a.grouped()));
    assert!(!sas_a.verify_constant_time("9999999"));
    assert!(!sas_a.verify_constant_time("abcdef"));

    // Role swap or different EKM must derive a different code.
    let swapped = SasCode::derive_from_ekm(&ekm, &client, &host);
    let other_ekm = SasCode::derive_from_ekm(&[0x43u8; 32], &host, &client);
    assert_ne!(sas_a, swapped);
    assert_ne!(sas_a, other_ekm);
}

#[test]
fn pending_join_and_idempotent_reservation_lock_out_second_attacker() {
    let dir = unique_temp_dir("pending");
    let host = IdentityKeypair::generate().expect("host");
    let legit_joiner = IdentityKeypair::generate().expect("joiner");
    let attacker = IdentityKeypair::generate().expect("attacker");

    let invite = PairInvite::generate(
        host.endpoint_id(),
        "https://eu1.relay.example.com/",
        2_000,
        GrantScope::OapWorker,
    )
    .expect("invite");

    // Joiner persists PendingJoin atomically before dialing.
    let pending_path = dir.join("pending_join.json");
    let pending =
        PendingJoin::from_invite(&invite, legit_joiner.endpoint_id(), 1_000).expect("pending join");
    pending.save(&pending_path).expect("save pending");
    let reloaded = PendingJoin::load(&pending_path)
        .expect("load pending")
        .expect("present");
    assert_eq!(reloaded, pending);
    assert!(reloaded.matches_invite(&invite).expect("match"));

    // Host opens invite and persists reservations.
    let store_path = dir.join("host_invites.json");
    let mut store = HostInviteStore::load_or_empty(&store_path).expect("store");
    let rec = HostInviteRecord::open_from_invite(&invite, 1_000, Some(86_400));
    store.add_invite(rec).expect("add invite");

    // First join succeeds and locks reserved_by = Some(legit_joiner).
    let (invite_id, first) = store
        .reserve_by_token(
            &invite.join_token,
            legit_joiner.endpoint_id(),
            "123456",
            Some("mac-worker".into()),
            1_010,
        )
        .expect("first reserve");
    assert_eq!(first, ReserveOutcome::Reserved);

    // Reload from disk to simulate host crash/restart before retry.
    let mut store_after_restart = HostInviteStore::load_or_empty(&store_path).expect("reload");

    // Same joiner retries after crash -> idempotent retry with refreshed SAS.
    let (retry_id, retry) = store_after_restart
        .reserve_by_token(
            &invite.join_token,
            legit_joiner.endpoint_id(),
            "654321",
            None,
            1_020,
        )
        .expect("idempotent retry");
    assert_eq!(retry_id, invite_id);
    assert_eq!(retry, ReserveOutcome::IdempotentRetry);

    // Second attacker presenting the exact same join_token is rejected with "invite already used".
    let err = store_after_restart
        .reserve_by_token(
            &invite.join_token,
            attacker.endpoint_id(),
            "000000",
            Some("evil".into()),
            1_025,
        )
        .expect_err("second peer must be rejected");
    assert!(matches!(err, PendingError::InviteAlreadyUsed));
    assert_eq!(err.to_string(), "invite already used");

    // Local confirmation with wrong SAS fails; right SAS yields scoped PeerGrant.
    assert!(
        store_after_restart
            .confirm_local(&invite_id, &legit_joiner.endpoint_id(), "123456", 1_030)
            .is_err()
    );
    let grant = store_after_restart
        .confirm_local(&invite_id, &legit_joiner.endpoint_id(), "654 321", 1_030)
        .expect("confirm local");
    assert_eq!(grant.peer_eid, legit_joiner.endpoint_id());
    assert_eq!(grant.scope, GrantScope::OapWorker);
    assert_eq!(grant.expires_at_unix, Some(1_030 + 86_400));
    assert_eq!(
        store_after_restart.get(&invite_id).expect("rec").status,
        InviteStatus::Confirmed
    );

    // Even legit joiner cannot reuse an already-confirmed invite.
    let reuse = store_after_restart.reserve_by_token(
        &invite.join_token,
        legit_joiner.endpoint_id(),
        "111111",
        None,
        1_040,
    );
    assert!(matches!(reuse, Err(PendingError::InviteAlreadyUsed)));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn device_policy_jsonc_fails_closed_on_symlink_writable_or_bad_types() {
    let dir = unique_temp_dir("policy");

    // Missing optional policy defaults to safe workstation policy; required policy fails closed.
    let missing = dir.join("missing.jsonc");
    let opt = evaluate_optional_policy_file(&missing);
    assert!(opt.effective.remote_pairing_enabled);
    assert!(opt.error.is_none());
    let req = evaluate_required_policy_file(&missing);
    assert!(!req.effective.remote_pairing_enabled);
    assert!(matches!(req.error, Some(PolicyError::NotFound(_))));

    // Valid JSONC with line and block comments and URLs containing `//`.
    let valid_path = dir.join("device-policy.jsonc");
    let jsonc = r#"{
        // Enterprise pairing policy
        "remote_pairing_enabled": true,
        /* Allow Baro read-only and OAP viewer only */
        "allowed_scopes": ["baro_read_only", "oap_viewer"],
        "relay_urls": ["https://eu1.relay.example.com/"],
        "allow_classical_relay_proxy": false,
        "allow_lan_mdns": true,
        "max_grant_ttl_secs": 3600
    }"#;
    fs::write(&valid_path, jsonc).expect("write policy");
    #[cfg(unix)]
    fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");

    let ok = evaluate_required_policy_file(&valid_path);
    assert!(ok.error.is_none());
    assert!(ok.effective.remote_pairing_enabled);
    assert!(ok.effective.allows_scope(GrantScope::BaroReadOnly));
    assert!(!ok.effective.allows_scope(GrantScope::OapOperator));
    assert_eq!(ok.effective.max_grant_ttl_secs, Some(3600));

    // Invalid field type fails closed!
    let bad_type_path = dir.join("bad-type.jsonc");
    fs::write(&bad_type_path, r#"{"remote_pairing_enabled": "yes"}"#).expect("write bad type");
    #[cfg(unix)]
    fs::set_permissions(&bad_type_path, fs::Permissions::from_mode(0o644)).expect("chmod");
    let bad_eval = evaluate_optional_policy_file(&bad_type_path);
    assert!(!bad_eval.effective.remote_pairing_enabled);
    assert!(bad_eval.error.is_some());

    // Unknown field fails closed!
    assert!(DevicePolicy::parse_jsonc(r#"{"remote_pairing_enabled": true, "extra": 1}"#).is_err());
    assert!(strip_jsonc_comments("/* unterminated").is_err());

    #[cfg(unix)]
    {
        // Group-writable policy file fails closed!
        fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o664)).expect("chmod 0664");
        let writable_eval = evaluate_optional_policy_file(&valid_path);
        assert!(!writable_eval.effective.remote_pairing_enabled);
        assert!(writable_eval.error.is_some());

        // Restore 0644, test symlink rejection.
        fs::set_permissions(&valid_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let link_path = dir.join("symlink-policy.jsonc");
        std::os::unix::fs::symlink(&valid_path, &link_path).expect("symlink");
        let sym_eval = evaluate_optional_policy_file(&link_path);
        assert!(!sym_eval.effective.remote_pairing_enabled);
        assert!(sym_eval.error.is_some());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn peer_grant_scopes_and_store_persistence() {
    let dir = unique_temp_dir("grants");
    let path = dir.join("trusted_peers.json");
    let peer = IdentityKeypair::generate().expect("peer").endpoint_id();

    let grant = PeerGrant {
        peer_eid: peer,
        label: Some("mbp".into()),
        scope: GrantScope::BaroReadOnly,
        created_at_unix: 100,
        expires_at_unix: Some(500),
        revoked: false,
    };

    assert!(grant.authorizes(Capability::BaroReadTelemetry, 200));
    assert!(grant.authorizes(Capability::BaroRequestBackfill, 200));
    assert!(!grant.authorizes(Capability::BaroShutdown, 200));
    assert!(!grant.authorizes(Capability::LocalPairingAdmin, 200));
    assert!(!grant.authorizes(Capability::BaroReadTelemetry, 500));

    let mut store = TrustedPeerStore::load_or_empty(&path).expect("init store");
    assert!(store.has_no_active_peers(200));
    store.upsert(grant).expect("upsert");

    let reloaded = TrustedPeerStore::load(&path).expect("reload");
    assert!(reloaded.get_active(&peer, 200).is_some());
    assert!(reloaded.get_active(&peer, 500).is_none());

    let mut store_mut = reloaded;
    assert!(store_mut.revoke(&peer).expect("revoke"));
    assert!(store_mut.get_active(&peer, 200).is_none());
    assert!(store_mut.has_no_active_peers(200));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rat_v1_token_signs_verifies_and_rejects_expiry_and_wrong_eid() {
    let signer_key = IdentityKeypair::generate().expect("signer");
    let signer = TokenSigner::new("k2026-12", signer_key);

    let mut keyring = TokenKeyring::new();
    keyring
        .insert_public_key("k2026-12", signer.public_key_bytes())
        .expect("insert pubkey");

    let peer_a = IdentityKeypair::generate().expect("peer a").endpoint_id();
    let peer_b = IdentityKeypair::generate().expect("peer b").endpoint_id();

    let token = signer
        .mint(peer_a, "eu1", 2_000, TokenTier::Bootstrap, 512)
        .expect("mint");
    assert!(token.starts_with("rat_v1."));

    let verified = keyring
        .verify(&token, &peer_a, "eu1", 1_999)
        .expect("valid token");
    assert_eq!(verified.eid, peer_a);
    assert_eq!(verified.kbps, 512);

    // Exact expiry boundary rejected.
    assert!(matches!(
        keyring.verify(&token, &peer_a, "eu1", 2_000),
        Err(TokenError::Expired)
    ));

    // Different EndpointId rejected.
    assert!(matches!(
        keyring.verify(&token, &peer_b, "eu1", 1_999),
        Err(TokenError::EndpointMismatch)
    ));

    // Wrong region rejected.
    assert!(matches!(
        keyring.verify(&token, &peer_a, "us1", 1_999),
        Err(TokenError::RegionMismatch { .. })
    ));

    // Tampered token rejected.
    let mut tampered = token.clone();
    tampered.push('A');
    assert!(keyring.verify(&tampered, &peer_a, "eu1", 1_999).is_err());

    // Wildcard region accepted anywhere.
    let wild = signer
        .mint(peer_a, "*", 2_000, TokenTier::Paired, 2048)
        .expect("mint wild");
    let _ = keyring
        .verify(&wild, &peer_a, "ap1", 1_500)
        .expect("wildcard region");
}

#[test]
fn supervisor_handles_last_working_route_make_before_break_suspend_and_cursor() {
    let mut sup = ConnectionSupervisor::new(SupervisorConfig::default());
    assert_eq!(sup.state(), SupervisorState::Idle);

    // Start probes in default preference order.
    let actions = sup.step(SupervisorEvent::Start);
    assert_eq!(
        actions,
        vec![SupervisorAction::ProbeRoutes(vec![
            RouteKind::Tailscale,
            RouteKind::LanDirect,
            RouteKind::DirectUdp,
            RouteKind::Relay,
        ])]
    );

    // Relay responds first -> connects on Relay.
    let actions = sup.step(SupervisorEvent::ProbeResult {
        route: RouteKind::Relay,
        reachable: true,
    });
    assert!(matches!(
        actions.as_slice(),
        [SupervisorAction::Connect {
            route: RouteKind::Relay,
            ..
        }]
    ));
    sup.step(SupervisorEvent::Connected {
        route: RouteKind::Relay,
        now_ms: 1_000,
    });
    assert_eq!(sup.last_working_route(), Some(RouteKind::Relay));

    // Advance stream cursor.
    assert_eq!(
        sup.step(SupervisorEvent::FrameReceived {
            seq: 42,
            event_log_id: "log-1".into(),
        }),
        Vec::new()
    );
    assert_eq!(sup.cursor().seq, 42);
    assert_eq!(sup.cursor().event_log_id, "log-1");

    // Periodic tick triggers upgrade probe for better routes while staying connected on Relay.
    let tick_actions = sup.step(SupervisorEvent::Tick { now_ms: 20_000 });
    assert_eq!(
        tick_actions,
        vec![SupervisorAction::ProbeRoutes(vec![
            RouteKind::Tailscale,
            RouteKind::LanDirect,
            RouteKind::DirectUdp,
        ])]
    );

    // DirectUdp probes reachable -> make-before-break establishes standby without dropping Relay.
    let standby_actions = sup.step(SupervisorEvent::ProbeResult {
        route: RouteKind::DirectUdp,
        reachable: true,
    });
    assert!(matches!(
        standby_actions.as_slice(),
        [SupervisorAction::EstablishStandby {
            route: RouteKind::DirectUdp,
            cursor
        }] if cursor.seq == 42 && cursor.event_log_id == "log-1"
    ));

    // Standby ready -> promote from Relay to DirectUdp.
    let promote = sup.step(SupervisorEvent::StandbyReady {
        route: RouteKind::DirectUdp,
    });
    assert_eq!(
        promote,
        vec![SupervisorAction::PromoteStandby {
            from: RouteKind::Relay,
            to: RouteKind::DirectUdp,
        }]
    );
    assert_eq!(sup.last_working_route(), Some(RouteKind::DirectUdp));

    // Laptop suspend disconnects cleanly; wake probes last-working-route (DirectUdp) FIRST!
    assert_eq!(
        sup.step(SupervisorEvent::SystemSuspend),
        vec![SupervisorAction::Disconnect]
    );
    assert_eq!(sup.state(), SupervisorState::Suspended);

    let wake_actions = sup.step(SupervisorEvent::SystemWake { now_ms: 50_000 });
    assert_eq!(
        wake_actions,
        vec![SupervisorAction::ProbeRoutes(vec![
            RouteKind::DirectUdp,
            RouteKind::Tailscale,
            RouteKind::LanDirect,
            RouteKind::Relay,
        ])]
    );

    // Log rotation emits explicit CursorLogRotated.
    let rotated = sup.step(SupervisorEvent::FrameReceived {
        seq: 1,
        event_log_id: "log-2".into(),
    });
    assert_eq!(
        rotated,
        vec![SupervisorAction::CursorLogRotated {
            previous_event_log_id: "log-1".into(),
            new_event_log_id: "log-2".into(),
        }]
    );

    // Stop returns laptop (`always_on: false`) to Idle.
    assert_eq!(
        sup.step(SupervisorEvent::Stop),
        vec![SupervisorAction::Disconnect]
    );
    assert_eq!(sup.state(), SupervisorState::Idle);
    let _ = EndpointId::from_bytes;
}

#[test]
fn baro_remote_config_scope_round_trip_capabilities_and_policy_allowlist() {
    assert_eq!(GrantScope::BaroRemoteConfig.to_wire_byte(), 5);
    assert_eq!(
        GrantScope::from_wire_byte(5),
        Some(GrantScope::BaroRemoteConfig)
    );

    let host_kp = IdentityKeypair::generate().expect("csprng");
    let invite = PairInvite::generate(
        host_kp.endpoint_id(),
        "https://relay.example.com/",
        1_800_000_000,
        GrantScope::BaroRemoteConfig,
    )
    .expect("generate invite");
    let decoded =
        PairInvite::decode(&invite.encode().expect("encode invite")).expect("decode invite");
    assert_eq!(decoded.scope, GrantScope::BaroRemoteConfig);

    assert!(GrantScope::BaroRemoteConfig.permits(Capability::BaroReadTelemetry));
    assert!(GrantScope::BaroRemoteConfig.permits(Capability::BaroRequestBackfill));
    assert!(GrantScope::BaroRemoteConfig.permits(Capability::BaroRemoteConfig));
    assert!(!GrantScope::BaroRemoteConfig.permits(Capability::BaroShutdown));
    assert!(!GrantScope::BaroRemoteConfig.permits(Capability::LocalPairingAdmin));

    assert!(GrantScope::BaroReadOnly.permits(Capability::BaroReadTelemetry));
    assert!(GrantScope::BaroReadOnly.permits(Capability::BaroRequestBackfill));
    assert!(!GrantScope::BaroReadOnly.permits(Capability::BaroRemoteConfig));

    let default_policy = DevicePolicy::default_workstation();
    assert!(default_policy.allows_scope(GrantScope::BaroRemoteConfig));

    let ro_only = DevicePolicy::parse_jsonc(
        r#"{"remote_pairing_enabled": true, "allowed_scopes": ["baro_read_only"]}"#,
    )
    .expect("parse read-only policy");
    assert!(ro_only.allows_scope(GrantScope::BaroReadOnly));
    assert!(!ro_only.allows_scope(GrantScope::BaroRemoteConfig));
}

#[test]
fn invite_direct_addrs_round_trip_validate_and_stay_backward_compatible() {
    use std::net::SocketAddr;

    let host = IdentityKeypair::generate().expect("host key");
    let v4: SocketAddr = "192.168.1.42:51234".parse().expect("v4");
    let v6: SocketAddr = "[fd00::10]:51235".parse().expect("v6");

    let base = PairInvite::generate(
        host.endpoint_id(),
        "https://localhost/",
        1_800_000_000,
        GrantScope::BaroRemoteConfig,
    )
    .expect("base invite");
    assert_eq!(base.direct_addrs, [] as [SocketAddr; 0]);
    let base_bytes = base.to_bytes().expect("base bytes");
    // Flag bit 0b0000_0100 must remain unset when direct_addrs is empty.
    assert_eq!(base_bytes[1] & 0b0000_0100, 0);
    assert_eq!(PairInvite::from_bytes(&base_bytes).expect("decode"), base);

    let with_addrs = base
        .clone()
        .with_direct_addrs([v4, v6, v4])
        .expect("valid addrs deduplicated");
    assert_eq!(with_addrs.direct_addrs, vec![v4, v6]);
    let encoded = with_addrs.encode().expect("encode");
    let decoded = PairInvite::decode(&encoded).expect("decode");
    assert_eq!(decoded, with_addrs);

    // Reject port 0, unspecified, multicast, broadcast, mapped IPv4 invalid, and > 8 unique entries.
    for bad in [
        "192.168.1.1:0",
        "0.0.0.0:5000",
        "224.0.0.1:5000",
        "255.255.255.255:5000",
        "[::]:5000",
        "[ff02::1]:5000",
        "[::ffff:0.0.0.0]:5000",
        "[::ffff:224.0.0.1]:5000",
    ] {
        let addr: SocketAddr = bad.parse().expect("parse bad");
        assert!(base.clone().with_direct_addrs([addr]).is_err(), "{bad}");
    }
    let too_many: Vec<SocketAddr> = (1..=9)
        .map(|i| format!("192.168.1.{i}:5000").parse().expect("addr"))
        .collect();
    assert!(base.clone().with_direct_addrs(too_many).is_err());

    // Direct mutation of pub `direct_addrs` (invalid addr or duplicate) must be rejected by `to_bytes()`.
    let mut mutated = base.clone();
    mutated.direct_addrs = vec!["192.168.1.1:0".parse().expect("addr")];
    assert!(mutated.to_bytes().is_err());
    mutated.direct_addrs = vec![v4, v4];
    assert!(mutated.to_bytes().is_err());

    // All three optional flags together round-trip cleanly.
    let all_flags = base
        .clone()
        .with_tailscale_url("https://ws.ts.net")
        .expect("ts")
        .with_host_label("ws-ml")
        .expect("label")
        .with_direct_addrs([v4, v6])
        .expect("addrs");
    let all_bytes = all_flags.to_bytes().expect("all bytes");
    assert_eq!(all_bytes[1], 0b0000_0111);
    assert_eq!(
        PairInvite::from_bytes(&all_bytes).expect("decode"),
        all_flags
    );

    // Reject count=0, count=9, duplicate entry, unknown family, truncation, and trailing bytes.
    assert_corrupt_direct_addrs_rejected(&base_bytes, &decoded);
}

fn assert_corrupt_direct_addrs_rejected(base_bytes: &[u8], decoded: &PairInvite) {
    let mut corrupt_zero = base_bytes.to_vec();
    corrupt_zero[1] |= 0b0000_0100;
    corrupt_zero.push(0);
    assert!(PairInvite::from_bytes(&corrupt_zero).is_err());

    let mut corrupt_nine = base_bytes.to_vec();
    corrupt_nine[1] |= 0b0000_0100;
    corrupt_nine.push(9);
    assert!(PairInvite::from_bytes(&corrupt_nine).is_err());

    let mut corrupt_dup = base_bytes.to_vec();
    corrupt_dup[1] |= 0b0000_0100;
    corrupt_dup.extend_from_slice(&[
        2, 4, 192, 168, 1, 1, 0x13, 0x88, 4, 192, 168, 1, 1, 0x13, 0x88,
    ]);
    assert!(PairInvite::from_bytes(&corrupt_dup).is_err());

    let mut corrupt_family = base_bytes.to_vec();
    corrupt_family[1] |= 0b0000_0100;
    corrupt_family.extend_from_slice(&[1, 9]);
    assert!(PairInvite::from_bytes(&corrupt_family).is_err());

    let mut corrupt_trunc_v4 = base_bytes.to_vec();
    corrupt_trunc_v4[1] |= 0b0000_0100;
    corrupt_trunc_v4.extend_from_slice(&[1, 4, 192, 168]);
    assert!(PairInvite::from_bytes(&corrupt_trunc_v4).is_err());

    let mut corrupt_trunc_v6 = base_bytes.to_vec();
    corrupt_trunc_v6[1] |= 0b0000_0100;
    corrupt_trunc_v6.extend_from_slice(&[1, 6, 0xfd, 0x00]);
    assert!(PairInvite::from_bytes(&corrupt_trunc_v6).is_err());

    let mut corrupt_trailing = decoded.to_bytes().expect("decoded bytes");
    corrupt_trailing.push(0);
    assert!(PairInvite::from_bytes(&corrupt_trailing).is_err());
}

#[test]
fn trusted_peer_store_reports_revoked_state() {
    let dir = unique_temp_dir("is-revoked");
    let mut store = TrustedPeerStore::load_or_empty(dir.join("peers.json")).expect("store");
    let peer = IdentityKeypair::generate().expect("peer").endpoint_id();
    assert!(!store.is_revoked(&peer));
    store
        .upsert(PeerGrant {
            peer_eid: peer,
            label: None,
            scope: GrantScope::BaroReadOnly,
            created_at_unix: 100,
            expires_at_unix: None,
            revoked: false,
        })
        .expect("upsert");
    assert!(!store.is_revoked(&peer));
    assert!(store.revoke(&peer).expect("revoke"));
    assert!(store.is_revoked(&peer));
    let _ = std::fs::remove_dir_all(&dir);
}
