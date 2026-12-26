use super::*;
use crate::{
    auth_material, decode_challenge, descriptor, encode_auth_frame, encode_hello, read_frame,
    sign_bytes, write_frame,
};
use std::io::Write;
use std::sync::atomic::Ordering;

#[test]
fn m8_tls_positive_negotiates_tls13_with_pins_on_both_endpoints() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust.clone());
    let log = rig.listener.observations();
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    let client = client_for(&world, trust, rig.addr);
    let client_log = client.observations();
    let response = exchange_once(&client).unwrap();
    assert_eq!(response.outcome, "host-accepted");
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    let server_records = log.records();
    assert_eq!(server_records.len(), 1);
    let record = &server_records[0];
    assert_eq!(record.protocol, TLS13_PROTOCOL);
    assert!(record.alpn_match);
    assert!(record.pin_match);
    assert_eq!(record.peer_identity.as_deref(), Some(CLIENT));
    assert_eq!(record.role, Some(PeerRole::Client));
    assert_eq!(record.failure_phase, None);
    let client_records = client_log.records();
    assert_eq!(client_records.len(), 1);
    let record = &client_records[0];
    assert_eq!(record.protocol, TLS13_PROTOCOL);
    assert!(record.alpn_match);
    assert!(record.pin_match);
    assert_eq!(record.peer_identity.as_deref(), Some(SERVICE));
    assert_eq!(record.failure_phase, None);
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 1);
}

#[test]
fn m8_tls_wrong_peer_pin_is_refused_before_application_bytes() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust.clone());
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    // A valid fixture certificate that is not enrolled for the service identity.
    let (rogue_material, _) = world.fixture.mint(
        SERVICE,
        99,
        ExtendedKeyUsagePurpose::ServerAuth,
        VALID.0,
        VALID.1,
    );
    let wrong_service = TlsServiceListener::bind(
        TlsServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            service_material: rogue_material,
            trust: trust.clone(),
            framed: ServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                challenge_lifetime: Duration::from_millis(30_000),
                service_identity: SERVICE.into(),
                peers: vec![client_credential()],
            },
        },
        echo_handler(),
    );
    // The rogue listener cannot even be configured usefully for this test;
    // instead connect the pinned client to the genuine listener but present
    // an unenrolled client certificate: the server must refuse pre-dispatch.
    drop(wrong_service);
    let (rogue_client_material, _) = world.fixture.mint(
        CLIENT,
        98,
        ExtendedKeyUsagePurpose::ClientAuth,
        VALID.0,
        VALID.1,
    );
    let rogue_client = TlsClient::new(
        rig.addr,
        client_credential(),
        &rogue_client_material,
        trust.clone(),
        SERVICE,
    )
    .unwrap();
    let error = exchange_once(&rogue_client).unwrap_err();
    assert_eq!(error, TransportError::AuthenticationFailed);
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
    let records = rig.listener.observations().records();
    assert!(!records.is_empty());
    assert!(records.iter().all(|record| !record.pin_match));
}

#[test]
fn m8_tls_expired_and_not_yet_valid_identities_are_refused() {
    let world = world();
    let trust = world.trust();
    for (label, window) in [("expired", EXPIRED), ("not-yet-valid", NOT_YET)] {
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        let (stale_material, stale_digest) = world.fixture.mint(
            CLIENT,
            if label == "expired" { 90 } else { 91 },
            ExtendedKeyUsagePurpose::ClientAuth,
            window.0,
            window.1,
        );
        // Even with the exact leaf pinned, chain validity fails first.
        let mut stale_trust = trust.clone();
        stale_trust
            .pins
            .get_mut(CLIENT)
            .unwrap()
            .leaf_digests
            .insert(stale_digest);
        let client = TlsClient::new(
            rig.addr,
            client_credential(),
            &stale_material,
            stale_trust,
            SERVICE,
        )
        .unwrap();
        let error = exchange_once(&client).unwrap_err();
        assert_eq!(error, TransportError::AuthenticationFailed, "{label}");
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0, "{label}");
    }
}

#[test]
fn m8_tls_revoked_identity_is_refused_before_dispatch() {
    let world = world();
    let mut trust = world.trust();
    trust.revoked_leaf_digests.insert(world.client_digest);
    let rig = start_service(&world, trust.clone());
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    let client = client_for(&world, trust, rig.addr);
    let error = exchange_once(&client).unwrap_err();
    assert_eq!(error, TransportError::AuthenticationFailed);
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
}

#[test]
fn m8_tls_downgrade_and_cleartext_are_refused_before_application_bytes() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust);
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    // 1. A hand-crafted TLS 1.2 ClientHello: record type handshake,
    // legacy version TLS 1.2, no supported_versions extension.
    let mut hello12 = vec![
        0x16, 0x03, 0x01, 0x00, 0x2f, // record header
        0x01, 0x00, 0x00, 0x2b, // client_hello, len 43
        0x03, 0x03, // TLS 1.2 legacy version
    ];
    hello12.extend_from_slice(&[0x42; 32]); // random
    hello12.extend_from_slice(&[0x00]); // session id len
    hello12.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // one TLS1.2 cipher suite
    hello12.extend_from_slice(&[0x01, 0x00]); // null compression
    hello12.extend_from_slice(&[0x00, 0x00]); // no extensions
    let mut stream = TcpStream::connect(rig.addr).unwrap();
    stream.write_all(&hello12).unwrap();
    stream.flush().unwrap();
    // 2. A cleartext framed hello on the TLS port.
    let mut plain = TcpStream::connect(rig.addr).unwrap();
    let framed_hello = encode_hello(CLIENT, &request(), descriptor(&request()).unwrap()).unwrap();
    let len = (framed_hello.len() as u32).to_be_bytes();
    plain.write_all(&len).unwrap();
    plain.write_all(&framed_hello).unwrap();
    plain.flush().unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    cancel.cancel();
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
    let records = rig.listener.observations().records();
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(record.protocol, "none");
        assert!(!record.pin_match);
        assert_eq!(record.failure_phase, Some(TlsPhase::Handshake));
    }
}

#[test]
fn m8_tls_redirect_resolution_is_refused() {
    let world = world();
    let trust = world.trust();
    struct Multi(Vec<SocketAddr>);
    impl ToSocketAddrs for Multi {
        type Iter = std::vec::IntoIter<SocketAddr>;
        fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
            Ok(self.0.clone().into_iter())
        }
    }
    let first = SocketAddr::from(([127, 0, 0, 1], 8080));
    let second = SocketAddr::from(([127, 0, 0, 1], 8081));
    for addresses in [vec![], vec![first, second]] {
        assert_eq!(
            TlsClient::resolve(
                Multi(addresses),
                client_credential(),
                &world.client_material,
                trust.clone(),
                SERVICE,
            )
            .unwrap_err(),
            TransportError::RedirectDenied
        );
    }
}

#[test]
fn m8_tls_replayed_nonce_is_refused() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust.clone());
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    let nonce = [9u8; 16];
    let deadline = Duration::from_secs(5);
    for attempt in 0..2 {
        let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
        let request = request();
        let frame_result = {
            let mut tls = rustls::Stream::new(&mut conn, &mut stream);
            let dl = Deadline::after(deadline);
            let cn = CancellationToken::new();
            write_frame(
                &mut tls,
                &encode_hello(CLIENT, &request, descriptor(&request).unwrap()).unwrap(),
                dl,
                &cn,
            )
            .and_then(|_| read_frame(&mut tls, dl, &cn))
            .and_then(|challenge| {
                let (_, token, session, _) = decode_challenge(&challenge)?;
                let signature = sign_bytes(
                    b"test-peer-secret-32-bytes-long!!!!",
                    &auth_material(&request, token, nonce, session)?,
                );
                write_frame(
                    &mut tls,
                    &encode_auth_frame(&request, token, nonce, &signature)?,
                    dl,
                    &cn,
                )?;
                read_frame(&mut tls, dl, &cn)
            })
        };
        if attempt == 0 {
            assert!(frame_result.is_ok(), "first use of the nonce succeeds");
        } else {
            let bytes = frame_result.unwrap();
            assert!(
                bytes.starts_with(b"pqvcs/hostederror/v1\0"),
                "replayed nonce is refused"
            );
        }
    }
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 1);
}

#[test]
fn m8_tls_changed_body_is_refused_before_dispatch() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust.clone());
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    let dl = Deadline::after(Duration::from_secs(5));
    let cn = CancellationToken::new();
    let request = request();
    write_frame(
        &mut tls,
        &encode_hello(CLIENT, &request, descriptor(&request).unwrap()).unwrap(),
        dl,
        &cn,
    )
    .unwrap();
    let challenge = read_frame(&mut tls, dl, &cn).unwrap();
    let (_, token, session, _) = decode_challenge(&challenge).unwrap();
    // Sign the genuine request, then transmit a changed body in the frame.
    let nonce = [3u8; 16];
    let signature = sign_bytes(
        b"test-peer-secret-32-bytes-long!!!!",
        &auth_material(&request, token, nonce, session).unwrap(),
    );
    let mut changed = request.clone();
    changed.payload = b"HELLO-CHANGED".to_vec();
    write_frame(
        &mut tls,
        &encode_auth_frame(&changed, token, nonce, &signature).unwrap(),
        dl,
        &cn,
    )
    .unwrap();
    let reply = read_frame(&mut tls, dl, &cn).unwrap();
    assert!(
        reply.starts_with(b"pqvcs/hostederror/v1\0"),
        "changed body refused: {reply:x?}"
    );
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
}

#[test]
fn m8_tls_oversize_frame_is_refused_before_allocation() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust.clone());
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    // A frame length prefix beyond the 1 MiB bound followed by nothing.
    let bogus = (crate::MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
    tls.write_all(&bogus).unwrap();
    tls.flush().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    cancel.cancel();
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0);
}

#[test]
fn m8_tls_deadline_is_enforced_on_a_stalled_peer() {
    let world = world();
    let trust = world.trust();
    // A black hole listener: accepts TCP and never speaks.
    let black_hole = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let addr = black_hole.local_addr().unwrap();
    std::thread::spawn(move || loop {
        if let Ok((stream, _)) = black_hole.accept() {
            std::thread::sleep(Duration::from_secs(10));
            drop(stream);
        }
    });
    let client = client_for(&world, trust, addr);
    let started = std::time::Instant::now();
    let error = client
        .exchange(
            request(),
            Deadline::after(Duration::from_millis(400)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(error, TransportError::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn m8_tls_rotation_overlap_accepts_both_pins_then_retires_predecessor() {
    let world = world();
    let base = world.trust();
    // Mint a successor client certificate.
    let (successor_material, successor_digest) = world.fixture.mint(
        CLIENT,
        77,
        ExtendedKeyUsagePurpose::ClientAuth,
        VALID.0,
        VALID.1,
    );
    // Phase 1: overlap enrollment at the service accepts both certificates.
    let mut overlap = base.clone();
    overlap
        .pins
        .get_mut(CLIENT)
        .unwrap()
        .leaf_digests
        .insert(successor_digest);
    let rig = start_service(&world, overlap);
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    for material in [&world.client_material, &successor_material] {
        let client = TlsClient::new(
            rig.addr,
            client_credential(),
            material,
            base.clone(),
            SERVICE,
        )
        .unwrap();
        assert!(exchange_once(&client).is_ok(), "overlap accepts both pins");
    }
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 2);
    // Phase 2: the service retires the predecessor pin; rotation overlap ends.
    let mut rotated = base.clone();
    rotated.pins.get_mut(CLIENT).unwrap().leaf_digests.clear();
    rotated
        .pins
        .get_mut(CLIENT)
        .unwrap()
        .leaf_digests
        .insert(successor_digest);
    let rig2 = start_service(&world, rotated);
    let rig2: &'static Rig = Box::leak(Box::new(rig2));
    let cancel2 = serve_background(&rig2.listener);
    let predecessor = TlsClient::new(
        rig2.addr,
        client_credential(),
        &world.client_material,
        base.clone(),
        SERVICE,
    )
    .unwrap();
    assert_eq!(
        exchange_once(&predecessor).unwrap_err(),
        TransportError::AuthenticationFailed
    );
    let successor = TlsClient::new(
        rig2.addr,
        client_credential(),
        &successor_material,
        base,
        SERVICE,
    )
    .unwrap();
    assert!(
        exchange_once(&successor).is_ok(),
        "successor remains accepted"
    );
    cancel2.cancel();
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(rig2.dispatch_count.load(Ordering::SeqCst), 1);
}

#[test]
fn m8_tls_operator_channel_enforces_operator_role_binding() {
    let world = world();
    let trust = world.trust();
    let rig = start_service(&world, trust.clone());
    let rig: &'static Rig = Box::leak(Box::new(rig));
    let cancel = serve_background(&rig.listener);
    // A client-role credential cannot construct the operator channel.
    let client = TlsClient::new(
        rig.addr,
        client_credential(),
        &world.client_material,
        trust.clone(),
        SERVICE,
    )
    .unwrap();
    assert_eq!(
        TlsOperatorClient::new(client).unwrap_err(),
        TransportError::AuthenticationFailed
    );
    // A correctly enrolled operator identity exchanges with role evidence.
    let operator = TlsClient::new(
        rig.addr,
        operator_credential(),
        &world.operator_material,
        trust.clone(),
        SERVICE,
    )
    .unwrap();
    let operator = TlsOperatorClient::new(operator).unwrap();
    let response = operator
        .exchange_operator(
            request(),
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
    cancel.cancel();
    std::thread::sleep(Duration::from_millis(100));
    let records = rig.listener.observations().records();
    assert!(records
        .iter()
        .any(|record| record.role == Some(PeerRole::Operator)
            && record.peer_identity.as_deref() == Some(OPERATOR)));
}

#[test]
fn m8_tls_stalled_handshake_peer_does_not_block_concurrent_clients() {
    let world = world();
    let trust = world.trust();
    let rig = Arc::new(start_service(&world, trust.clone()));
    let addr = rig.addr;
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_rig = Arc::clone(&rig);
    let server = std::thread::spawn(move || server_rig.listener.serve_until(&server_cancel));

    // Open a stalled TCP peer that never sends a TLS ClientHello.
    let stalled = TcpStream::connect(addr).unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let started = std::time::Instant::now();
    let mut handles = Vec::new();
    for idx in 0..4 {
        let client = client_for(&world, trust.clone(), addr);
        handles.push(std::thread::spawn(move || {
            let mut req = request();
            req.request_id = format!("tls-concurrent-{idx}").into_bytes();
            let resp = client
                .exchange(
                    req,
                    Deadline::after(Duration::from_secs(5)),
                    &CancellationToken::new(),
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "concurrent TLS clients must complete well under the 15s TLS handshake deadline"
    );
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 4);

    // Cancel while the stalled peer is still connected; serve_until must exit promptly.
    let shutdown_start = std::time::Instant::now();
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(1),
        "TlsServiceListener::serve_until must cancel stalled handshakes and join workers promptly"
    );
    drop(stalled);

    let records = rig.listener.observations().records();
    let accepted = records
        .iter()
        .filter(|r| r.failure_phase.is_none() && r.pin_match)
        .count();
    assert_eq!(accepted, 4);
}

#[test]
fn m8_tls_mismatched_cert_and_framed_identity_is_refused() {
    let world = world();
    for (label, revoke_client) in [("active-peer-b", false), ("revoked-peer-b", true)] {
        let mut trust = world.trust();
        if revoke_client {
            trust.revoked_leaf_digests.insert(world.client_digest);
        }
        let rig = start_service(&world, trust.clone());
        let rig: &'static Rig = Box::leak(Box::new(rig));
        let cancel = serve_background(&rig.listener);
        // Present Peer A's (OPERATOR) valid mTLS certificate while claiming
        // Peer B's (CLIENT) framed credential.
        let mismatched = TlsClient::new(
            rig.addr,
            client_credential(),
            &world.operator_material,
            trust.clone(),
            SERVICE,
        )
        .unwrap();
        let error = exchange_once(&mismatched).unwrap_err();
        assert_eq!(error, TransportError::AuthenticationFailed, "{label}");
        cancel.cancel();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 0, "{label}");
        let records = rig.listener.observations().records();
        assert_eq!(records.len(), 1, "{label}");
        assert_eq!(records[0].peer_identity.as_deref(), Some(OPERATOR));
        assert_eq!(records[0].role, Some(PeerRole::Operator));
        assert_eq!(
            records[0].failure_phase,
            Some(TlsPhase::FrameExchange),
            "{label}"
        );
        assert_eq!(records[0].detail, "authentication", "{label}");
    }
}

#[test]
fn m8_tls_bind_rejects_pin_role_mismatch() {
    let world = world();
    let mut trust = world.trust();
    trust.pins.get_mut(CLIENT).unwrap().role = PeerRole::Operator;
    let config = TlsServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        service_material: world.service_material.clone(),
        trust,
        framed: ServiceConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(30_000),
            service_identity: SERVICE.into(),
            peers: vec![client_credential(), operator_credential()],
        },
    };
    let err = match TlsServiceListener::bind(config, echo_handler()) {
        Ok(_) => panic!("expected bind to reject mismatched pin role"),
        Err(err) => err,
    };
    assert_eq!(err, TransportError::AuthenticationFailed);
}
