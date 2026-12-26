use super::*;
use crate::{
    auth_material, decode_challenge, descriptor, encode_auth_frame, encode_hello, read_frame,
    sign_bytes, write_frame,
};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn m8_tls_keep_alive_reuses_single_connection_for_50_sequential_rpcs() {
    let world = world();
    let trust = world.trust();

    // 1. TlsClient: 50 sequential RPCs across original + cloned client reuse 1 TLS 1.3 stream.
    let rig = Arc::new(start_service(&world, trust.clone()));
    let server_log = rig.listener.observations();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_rig = Arc::clone(&rig);
    let server = std::thread::spawn(move || server_rig.listener.serve_until(&server_cancel));

    let client = client_for(&world, trust.clone(), rig.addr);
    let cloned = client.clone();
    let client_log = client.observations();
    for idx in 0..50usize {
        let mut req = request();
        req.request_id = format!("tls-ka-client-{idx}").into_bytes();
        let active = if idx % 2 == 0 { &client } else { &cloned };
        let resp = active
            .exchange(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        assert_eq!(resp.request_id, format!("tls-ka-client-{idx}").into_bytes());
    }
    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 50);
    assert_eq!(
        rig.listener.accepted_connections(),
        1,
        "regression guard: TlsClient must reuse a single TCP + mTLS 1.3 connection"
    );
    assert_eq!(client.idle_pool_len(), 1);
    drop(cloned);
    drop(client);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    let server_records = server_log.records();
    assert_eq!(
        server_records.len(),
        1,
        "regression guard: TlsServiceListener must observe exactly 1 TLS 1.3 handshake"
    );
    assert_eq!(server_records[0].protocol, TLS13_PROTOCOL);
    assert!(server_records[0].alpn_match);
    assert!(server_records[0].pin_match);
    assert_eq!(server_records[0].peer_identity.as_deref(), Some(CLIENT));
    assert_eq!(server_records[0].role, Some(PeerRole::Client));
    assert_eq!(server_records[0].failure_phase, None);

    let client_records = client_log.records();
    assert_eq!(client_records.len(), 50);
    for rec in &client_records {
        assert_eq!(rec.protocol, TLS13_PROTOCOL);
        assert!(rec.alpn_match);
        assert!(rec.pin_match);
        assert_eq!(rec.peer_identity.as_deref(), Some(SERVICE));
        assert_eq!(rec.reached, TlsPhase::FrameExchange);
        assert_eq!(rec.failure_phase, None);
    }

    // 2. TlsOperatorClient: 50 sequential RPCs reuse 1 TLS 1.3 connection.
    let op_rig = Arc::new(start_service(&world, trust.clone()));
    let op_server_log = op_rig.listener.observations();
    let op_cancel = CancellationToken::new();
    let op_server_cancel = op_cancel.clone();
    let op_server_rig = Arc::clone(&op_rig);
    let op_server =
        std::thread::spawn(move || op_server_rig.listener.serve_until(&op_server_cancel));

    let op_base = TlsClient::new(
        op_rig.addr,
        operator_credential(),
        &world.operator_material,
        trust,
        SERVICE,
    )
    .unwrap();
    let operator = TlsOperatorClient::new(op_base).unwrap();
    let op_client_log = operator.observations();
    for idx in 0..50usize {
        let mut req = request();
        req.request_id = format!("tls-ka-op-{idx}").into_bytes();
        let resp = operator
            .exchange_operator(
                req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
    }
    assert_eq!(op_rig.dispatch_count.load(Ordering::SeqCst), 50);
    assert_eq!(op_rig.listener.accepted_connections(), 1);
    drop(operator);
    op_cancel.cancel();
    assert!(op_server.join().unwrap().is_ok());

    let op_server_records = op_server_log.records();
    assert_eq!(op_server_records.len(), 1);
    assert_eq!(op_server_records[0].role, Some(PeerRole::Operator));
    assert_eq!(
        op_server_records[0].peer_identity.as_deref(),
        Some(OPERATOR)
    );
    assert_eq!(op_server_records[0].failure_phase, None);
    assert_eq!(op_client_log.records().len(), 50);
}

#[test]
fn m8_tls_stale_keep_alive_connection_retries_once_and_succeeds() {
    let world = world();
    let trust = world.trust();
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dispatch_count);
    let handler: Box<dyn ServiceHandler> =
        Box::new(move |_role: PeerRole, request: HostedRequest| {
            counter.fetch_add(1, Ordering::SeqCst);
            HostedResponse::accepted(request.request_id, b"ok".to_vec())
        });
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![client_credential(), operator_credential()],
    };
    let config = TlsServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        service_material: world.service_material.clone(),
        trust: trust.clone(),
        framed,
    };
    let listener = Arc::new(
        TlsServiceListener::bind(config, handler)
            .unwrap()
            .with_keep_alive(KeepAliveConfig {
                idle_timeout: Duration::from_millis(80),
                max_requests: 16,
                max_lifetime: Duration::from_secs(10),
            }),
    );
    let addr = listener.local_addr().unwrap();
    let server_log = listener.observations();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

    let client = client_for(&world, trust, addr).with_pool_config(ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(5),
        max_age: Duration::from_secs(30),
    });
    let client_log = client.observations();

    let first = exchange_once(&client).unwrap();
    assert_eq!(first.outcome, "host-accepted");
    assert_eq!(listener.accepted_connections(), 1);
    assert_eq!(client.idle_pool_len(), 1);

    // Wait for server idle timeout to close the keep-alive stream cleanly.
    std::thread::sleep(Duration::from_millis(200));

    let mut second_req = request();
    second_req.request_id = b"tls-retry-after-idle".to_vec();
    let second = client
        .exchange(
            second_req,
            Deadline::after(Duration::from_secs(5)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(second.outcome, "host-accepted");
    assert_eq!(listener.accepted_connections(), 2);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);

    drop(client);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    let server_records = server_log.records();
    assert_eq!(server_records.len(), 2);
    assert!(server_records.iter().all(|r| r.failure_phase.is_none()));
    let client_records = client_log.records();
    assert_eq!(client_records.len(), 2);
    assert!(client_records
        .iter()
        .all(|r| r.failure_phase.is_none() && r.reached == TlsPhase::FrameExchange));
}

#[test]
fn m8_tls_revoked_leaf_and_scope_denied_evict_pooled_connection() {
    let world = world();
    let trust = world.trust();
    let allowed_scope = scope();
    let scoped_client_cred = client_credential().allow_scope(allowed_scope.clone());
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dispatch_count);
    let handler: Box<dyn ServiceHandler> =
        Box::new(move |_role: PeerRole, request: HostedRequest| {
            counter.fetch_add(1, Ordering::SeqCst);
            HostedResponse::accepted(request.request_id, b"ok".to_vec())
        });
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![scoped_client_cred.clone(), operator_credential()],
    };
    let config = TlsServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        service_material: world.service_material.clone(),
        trust: trust.clone(),
        framed,
    };
    let listener = Arc::new(TlsServiceListener::bind(config, handler).unwrap());
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

    // 1. ScopeDenied on a warm pooled stream fails closed and closes the pooled stream.
    let mut client = TlsClient::new(
        addr,
        scoped_client_cred,
        &world.client_material,
        trust.clone(),
        SERVICE,
    )
    .unwrap();
    assert!(exchange_once(&client).is_ok());
    assert_eq!(client.idle_pool_len(), 1);

    let mut denied_req = request();
    denied_req.scope = HostedScope::new([9; 16], [2; 16], [3; 16], [4; 16], "other").unwrap();
    assert_eq!(
        client
            .exchange(
                denied_req,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .unwrap_err(),
        TransportError::ScopeDenied
    );
    assert_eq!(client.idle_pool_len(), 0);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 1);

    // 2. Re-warm the pool, then revoke the cached service leaf digest: the client
    // must discard the pooled stream and fail closed on the next exchange.
    assert!(exchange_once(&client).is_ok());
    assert_eq!(client.idle_pool_len(), 1);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);
    client
        .trust
        .revoked_leaf_digests
        .insert(world.service_digest);
    assert_eq!(
        exchange_once(&client).unwrap_err(),
        TransportError::AuthenticationFailed
    );
    assert_eq!(client.idle_pool_len(), 0);
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 2);

    drop(client);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[test]
fn m8_tls_keep_alive_subsequent_request_enforces_identity_nonce_and_expiry() {
    let world = world();
    let trust = world.trust();
    let rig = Arc::new(start_service(&world, trust.clone()));
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_rig = Arc::clone(&rig);
    let server = std::thread::spawn(move || server_rig.listener.serve_until(&server_cancel));

    let dl = Deadline::after(Duration::from_secs(5));
    let cn = CancellationToken::new();

    // 1. Mismatched framed identity on 2nd request over the same TLS 1.3 connection.
    {
        let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
        let req1 = request();
        let desc1 = descriptor(&req1).unwrap();
        write_frame(
            &mut tls,
            &encode_hello(CLIENT, &req1, desc1).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let ch1 = read_frame(&mut tls, dl, &cn).unwrap();
        let (_, tok1, ses1, _) = decode_challenge(&ch1).unwrap();
        let nonce1 = [0x11; 16];
        let sig1 = sign_bytes(
            b"test-peer-secret-32-bytes-long!!!!",
            &auth_material(&req1, tok1, nonce1, ses1).unwrap(),
        );
        write_frame(
            &mut tls,
            &encode_auth_frame(&req1, tok1, nonce1, &sig1).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let resp1 = read_frame(&mut tls, dl, &cn).unwrap();
        assert!(resp1.starts_with(crate::RESPONSE_TAG));

        // Request 2 on the same stream claims OPERATOR identity over CLIENT's mTLS cert.
        write_frame(
            &mut tls,
            &encode_hello(OPERATOR, &req1, desc1).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let err_frame = read_frame(&mut tls, dl, &cn).unwrap();
        assert!(err_frame.starts_with(b"pqvcs/hostederror/v1\0"));
    }

    // 2. Replayed nonce on 2nd request over the same TLS 1.3 connection.
    {
        let (mut stream, mut conn) = raw_connect(&world, &trust, rig.addr);
        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
        let req1 = request();
        let desc1 = descriptor(&req1).unwrap();
        let reused_nonce = [0x22; 16];
        for attempt in 0..2 {
            write_frame(
                &mut tls,
                &encode_hello(CLIENT, &req1, desc1).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let ch = read_frame(&mut tls, dl, &cn).unwrap();
            let (_, tok, ses, _) = decode_challenge(&ch).unwrap();
            let sig = sign_bytes(
                b"test-peer-secret-32-bytes-long!!!!",
                &auth_material(&req1, tok, reused_nonce, ses).unwrap(),
            );
            write_frame(
                &mut tls,
                &encode_auth_frame(&req1, tok, reused_nonce, &sig).unwrap(),
                dl,
                &cn,
            )
            .unwrap();
            let reply = read_frame(&mut tls, dl, &cn).unwrap();
            if attempt == 0 {
                assert!(reply.starts_with(crate::RESPONSE_TAG));
            } else {
                assert!(reply.starts_with(b"pqvcs/hostederror/v1\0"));
            }
        }
    }

    assert_eq!(rig.dispatch_count.load(Ordering::SeqCst), 2);
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());

    // 3. Expired challenge on 2nd request over the same TLS 1.3 connection.
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(120),
        service_identity: SERVICE.into(),
        peers: vec![client_credential()],
    };
    let exp_listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: world.service_material.clone(),
                trust: trust.clone(),
                framed,
            },
            echo_handler(),
        )
        .unwrap(),
    );
    let exp_addr = exp_listener.local_addr().unwrap();
    let exp_cancel = CancellationToken::new();
    let exp_server_cancel = exp_cancel.clone();
    let exp_server_listener = Arc::clone(&exp_listener);
    let exp_server =
        std::thread::spawn(move || exp_server_listener.serve_until(&exp_server_cancel));
    {
        let (mut stream, mut conn) = raw_connect(&world, &trust, exp_addr);
        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
        let req1 = request();
        let desc1 = descriptor(&req1).unwrap();
        // Request 1 succeeds.
        write_frame(
            &mut tls,
            &encode_hello(CLIENT, &req1, desc1).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let ch1 = read_frame(&mut tls, dl, &cn).unwrap();
        let (_, tok1, ses1, _) = decode_challenge(&ch1).unwrap();
        let sig1 = sign_bytes(
            b"test-peer-secret-32-bytes-long!!!!",
            &auth_material(&req1, tok1, [0x33; 16], ses1).unwrap(),
        );
        write_frame(
            &mut tls,
            &encode_auth_frame(&req1, tok1, [0x33; 16], &sig1).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        assert!(read_frame(&mut tls, dl, &cn)
            .unwrap()
            .starts_with(crate::RESPONSE_TAG));

        // Request 2 lets the 120ms challenge expire before sending auth frame.
        write_frame(
            &mut tls,
            &encode_hello(CLIENT, &req1, desc1).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        let ch2 = read_frame(&mut tls, dl, &cn).unwrap();
        let (_, tok2, ses2, _) = decode_challenge(&ch2).unwrap();
        std::thread::sleep(Duration::from_millis(180));
        let sig2 = sign_bytes(
            b"test-peer-secret-32-bytes-long!!!!",
            &auth_material(&req1, tok2, [0x34; 16], ses2).unwrap(),
        );
        write_frame(
            &mut tls,
            &encode_auth_frame(&req1, tok2, [0x34; 16], &sig2).unwrap(),
            dl,
            &cn,
        )
        .unwrap();
        assert!(read_frame(&mut tls, dl, &cn)
            .unwrap()
            .starts_with(b"pqvcs/hostederror/v1\0"));
    }
    exp_cancel.cancel();
    assert!(exp_server.join().unwrap().is_ok());
}

#[test]
fn m8_tls_worker_pool_releases_idle_keep_alive_workers_on_timeout_and_cancel() {
    let world = world();
    let trust = world.trust();
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![client_credential()],
    };
    let listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: world.service_material.clone(),
                trust: trust.clone(),
                framed,
            },
            echo_handler(),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_millis(120),
            max_requests: 16,
            max_lifetime: Duration::from_secs(10),
        }),
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server =
        std::thread::spawn(move || server_listener.serve_until_with_pool(&server_cancel, 2, 2));

    let c1 = client_for(&world, trust.clone(), addr);
    let c2 = client_for(&world, trust.clone(), addr);
    assert!(exchange_once(&c1).is_ok());
    assert!(exchange_once(&c2).is_ok());

    // All 2 workers are occupied by idle keep-alive TLS streams; a 3rd client must
    // succeed promptly once the 120ms server idle timeout releases a worker.
    let started = Instant::now();
    let c3 = client_for(&world, trust.clone(), addr);
    assert!(exchange_once(&c3).is_ok());
    assert!(started.elapsed() < Duration::from_secs(1));

    let shutdown_started = Instant::now();
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(1),
        "idle keep-alive TLS workers must exit promptly on CancellationToken"
    );
    let records = listener.observations().records();
    assert_eq!(records.len(), 3);
    assert!(records.iter().all(|r| r.failure_phase.is_none()));
    drop((c1, c2, c3));
}

#[test]
fn m8_tls_hello_v1_and_v2_interoperate_with_large_payloads() {
    let world = world();
    let trust = world.trust();
    let framed = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(30_000),
        service_identity: SERVICE.into(),
        peers: vec![client_credential()],
    };
    let listener = Arc::new(
        TlsServiceListener::bind(
            TlsServiceConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 0)),
                service_material: world.service_material.clone(),
                trust: trust.clone(),
                framed,
            },
            echo_handler(),
        )
        .unwrap(),
    );
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_listener = Arc::clone(&listener);
    let server = std::thread::spawn(move || server_listener.serve_until(&server_cancel));

    let v1_client = client_for(&world, trust.clone(), addr).with_hello_version(HelloVersion::V1);
    let v2_client = client_for(&world, trust, addr).with_hello_version(HelloVersion::V2);

    for size in [64usize, 128 * 1024, 512 * 1024] {
        let mut req1 = request();
        req1.payload = vec![0x31; size];
        let resp1 = v1_client
            .exchange(
                req1,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("TLS v1 client must succeed");
        assert_eq!(resp1.outcome, "host-accepted");

        let mut req2 = request();
        req2.payload = vec![0x32; size];
        let resp2 = v2_client
            .exchange(
                req2,
                Deadline::after(Duration::from_secs(5)),
                &CancellationToken::new(),
            )
            .expect("TLS v2 client must succeed");
        assert_eq!(resp2.outcome, "host-accepted");
    }

    drop((v1_client, v2_client));
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}
