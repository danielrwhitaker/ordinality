use super::*;

#[test]
fn request_roundtrip_is_canonical() {
    let r = request();
    assert_eq!(HostedRequest::decode(&r.encode().unwrap()).unwrap(), r);
}
#[test]
fn unknown_operations_are_rejected_before_dispatch() {
    let mut invalid = request();
    invalid.operation = "unknown-operation".into();
    assert_eq!(invalid.encode().unwrap_err(), TransportError::UnknownFrame);
}
#[test]
fn response_roundtrip_is_canonical() {
    let r = HostedResponse::accepted(b"r1".to_vec(), b"ok".to_vec()).unwrap();
    assert_eq!(HostedResponse::decode(&r.encode().unwrap()).unwrap(), r);
}
#[test]
fn authenticated_response_rejects_tampering_wrong_session_and_plaintext() {
    let secret = b"test-peer-secret-32-bytes-long!!!!";
    let token = [7; 16];
    let session = [8; 16];
    let request_descriptor = [9; 48];
    let response = HostedResponse::accepted(b"r1".to_vec(), b"ok".to_vec())
        .unwrap()
        .encode()
        .unwrap();
    let signature = sign_bytes(
        secret,
        &response_material(&response, token, session, request_descriptor).unwrap(),
    );
    let frame = encode_auth_response(&response, token, session, &signature).unwrap();
    assert_eq!(
        decode_auth_response_or_error(&frame, secret, token, session, request_descriptor)
            .unwrap()
            .result,
        b"ok"
    );
    let mut tampered = frame.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        decode_auth_response_or_error(&tampered, secret, token, session, request_descriptor)
            .unwrap_err(),
        TransportError::AuthenticationFailed
    );
    assert_eq!(
        decode_auth_response_or_error(&frame, secret, token, [3; 16], request_descriptor)
            .unwrap_err(),
        TransportError::AuthenticationFailed
    );
    assert!(
        decode_auth_response_or_error(&response, secret, token, session, request_descriptor)
            .is_err()
    );
}

#[test]
fn chunk_roundtrip_and_reassembly_are_bounded() {
    let bytes = b"a larger object".to_vec();
    let digest = {
        let mut out = [0_u8; 48];
        out.copy_from_slice(digest(&SHA384, &bytes).as_ref());
        out
    };
    let first = Chunk::new(0, 2, digest, bytes[..7].to_vec()).unwrap();
    let second = Chunk::new(1, 2, digest, bytes[7..].to_vec()).unwrap();
    let mut assembler = ChunkAssembler::new(2, digest).unwrap();
    assembler
        .push(Chunk::decode(&first.encode().unwrap()).unwrap())
        .unwrap();
    assembler
        .push(Chunk::decode(&second.encode().unwrap()).unwrap())
        .unwrap();
    assert_eq!(assembler.finish().unwrap(), bytes);
}
#[test]
fn public_chunk_fields_cannot_bypass_bounds() {
    let invalid = Chunk {
        index: 2,
        total: 2,
        object_digest: [0; 48],
        data: vec![1],
    };
    assert_eq!(
        invalid.encode().unwrap_err(),
        TransportError::MalformedFrame("chunk")
    );
    let mut assembler = ChunkAssembler::new(1, [0; 48]).unwrap();
    assert_eq!(
        assembler
            .push(Chunk {
                index: 1,
                total: 1,
                object_digest: [0; 48],
                data: vec![1],
            })
            .unwrap_err(),
        TransportError::MalformedFrame("chunk.binding")
    );
}
#[test]
fn socket_exchange_authenticates_and_scopes() {
    let peer = credential();
    let service = ServiceListener::bind(
        ServiceConfig::loopback(peer.clone()),
        |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let thread = std::thread::spawn(move || service.serve_once());
    let c = AuthenticatedClient::new(addr, peer);
    let response = c
        .exchange(request(), Deadline::after(Duration::from_secs(2)), &cancel)
        .unwrap();
    assert_eq!(response.outcome, "host-accepted");
    thread.join().unwrap().unwrap();
}
#[test]
fn oversized_and_unknown_frames_are_rejected() {
    let mut oversized = request();
    oversized.payload = vec![0; MAX_PAYLOAD_BYTES + 1];
    assert_eq!(
        oversized.encode().unwrap_err(),
        TransportError::MalformedFrame("request")
    );
    assert_eq!(
        HostedRequest::decode(b"pqvcs/unknown/v1\0").unwrap_err(),
        TransportError::UnknownFrame
    );
}

struct TestAddrs(Vec<SocketAddr>);
impl ToSocketAddrs for TestAddrs {
    type Iter = std::vec::IntoIter<SocketAddr>;
    fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
        Ok(self.0.clone().into_iter())
    }
}

#[test]
fn endpoint_resolution_rejects_empty_and_multi_address_redirects() {
    let first = SocketAddr::from(([127, 0, 0, 1], 8080));
    let second = SocketAddr::from(([127, 0, 0, 1], 8081));
    for addresses in [vec![], vec![first, second]] {
        assert_eq!(
            AuthenticatedClient::resolve(TestAddrs(addresses), credential()).unwrap_err(),
            TransportError::RedirectDenied
        );
    }
    assert_eq!(
        AuthenticatedClient::resolve(TestAddrs(vec![first]), credential())
            .unwrap()
            .endpoint,
        first
    );
}

#[test]
fn wrong_identity_is_denied_before_a_challenge() {
    let service = ServiceListener::bind(
        ServiceConfig::loopback(credential()),
        |_, r: HostedRequest| HostedResponse::accepted(r.request_id, Vec::new()),
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let client = AuthenticatedClient::new(
        addr,
        PeerCredential::client("stranger", b"test-peer-secret-32-bytes-long!!!!".to_vec()),
    );
    assert_eq!(
        client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new()
            )
            .unwrap_err(),
        TransportError::AuthenticationFailed
    );
    assert_eq!(
        thread.join().unwrap().unwrap_err(),
        TransportError::AuthenticationFailed
    );
}

#[test]
fn handler_refusal_is_returned_as_a_classified_error() {
    let service = ServiceListener::bind(ServiceConfig::loopback(credential()), |_, _| {
        Err(TransportError::Rejected("not dispatchable".into()))
    })
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let client = AuthenticatedClient::new(addr, credential());
    let error = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(matches!(error, TransportError::Rejected(message) if message == "ERR_NET_REJECTED"));
    assert!(matches!(
        thread.join().unwrap().unwrap_err(),
        TransportError::Rejected(message) if message == "not dispatchable"
    ));
}

#[test]
fn unexpected_service_identity_is_rejected_before_authentication() {
    let service = ServiceListener::bind(
        ServiceConfig::loopback(credential()),
        |_, r: HostedRequest| HostedResponse::accepted(r.request_id, Vec::new()),
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let client = AuthenticatedClient::with_service_identity(addr, credential(), "other-service");
    assert_eq!(
        client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new()
            )
            .unwrap_err(),
        TransportError::AuthenticationFailed
    );
    let _ = thread.join();
}

#[test]
fn wrong_secret_is_denied() {
    let configured = credential();
    let service = ServiceListener::bind(
        ServiceConfig::loopback(configured),
        |_, r: HostedRequest| HostedResponse::accepted(r.request_id, Vec::new()),
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let client = AuthenticatedClient::new(
        addr,
        PeerCredential::client("client", b"different-peer-secret-32-bytes-long".to_vec()),
    );
    let err = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(err, TransportError::AuthenticationFailed);
    let _ = thread.join();
}

#[test]
fn changed_authenticated_body_is_denied() {
    let peer = credential();
    let service = ServiceListener::bind(
        ServiceConfig::loopback(peer.clone()),
        |_, r: HostedRequest| HostedResponse::accepted(r.request_id, r.payload),
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let request = request();
    let (mut stream, token, session) = raw_start(addr, &request);
    let mut changed = request;
    changed.payload = b"changed".to_vec();
    let nonce = random_id().unwrap();
    let signature = sign_bytes(
        &peer.secret,
        &auth_material(&changed, token, nonce, session).unwrap(),
    );
    write_frame(
        &mut stream,
        &encode_auth_frame(&changed, token, nonce, &signature).unwrap(),
        Deadline::after(Duration::from_secs(2)),
        &CancellationToken::new(),
    )
    .unwrap();
    let result = decode_auth_response_or_error(
        &read_frame(
            &mut stream,
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap(),
        &peer.secret,
        token,
        session,
        descriptor(&changed).unwrap(),
    );
    assert_eq!(result.unwrap_err(), TransportError::AuthenticationFailed);
    let _ = thread.join();
}

#[test]
fn denied_scope_never_reaches_handler() {
    let peer = credential()
        .allow_scope(HostedScope::new([8; 16], [2; 16], [3; 16], [4; 16], "target").unwrap());
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let called = Arc::clone(&calls);
    let service = ServiceListener::bind(
        ServiceConfig::loopback(peer.clone()),
        move |_, r: HostedRequest| {
            called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            HostedResponse::accepted(r.request_id, Vec::new())
        },
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let client = AuthenticatedClient::new(addr, peer);
    let error = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(error, TransportError::ScopeDenied);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        thread.join().unwrap().unwrap_err(),
        TransportError::ScopeDenied
    );
}

#[test]
fn expired_challenge_is_refused() {
    let peer = credential();
    let mut config = ServiceConfig::loopback(peer.clone());
    config.challenge_lifetime = Duration::from_millis(1);
    let service = ServiceListener::bind(config, |_, r: HostedRequest| {
        HostedResponse::accepted(r.request_id, Vec::new())
    })
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let request = request();
    let (mut stream, token, session) = raw_start(addr, &request);
    std::thread::sleep(Duration::from_millis(10));
    let error = raw_auth(&mut stream, &request, token, session, random_id().unwrap()).unwrap_err();
    assert_eq!(error, TransportError::StaleChallenge);
    assert_eq!(
        thread.join().unwrap().unwrap_err(),
        TransportError::StaleChallenge
    );
}

#[test]
fn challenge_and_nonce_are_single_use() {
    let peer = credential();
    let service = ServiceListener::bind(ServiceConfig::loopback(peer), |_, r: HostedRequest| {
        HostedResponse::accepted(r.request_id, Vec::new())
    })
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || {
        let first = service.serve_once();
        let second = service.serve_once();
        let third = service.serve_once();
        (first, second, third)
    });

    let request = request();
    let nonce = random_id().unwrap();
    let (mut first, first_token, first_session) = raw_start(addr, &request);
    raw_auth(&mut first, &request, first_token, first_session, nonce).unwrap();

    let (mut second, _, _) = raw_start(addr, &request);
    assert_eq!(
        raw_auth(&mut second, &request, first_token, first_session, nonce).unwrap_err(),
        TransportError::StaleChallenge
    );

    let (mut third, third_token, third_session) = raw_start(addr, &request);
    assert_eq!(
        raw_auth(&mut third, &request, third_token, third_session, nonce).unwrap_err(),
        TransportError::StaleChallenge
    );

    let (first_result, second_result, third_result) = thread.join().unwrap();
    assert!(first_result.is_ok());
    assert_eq!(second_result.unwrap_err(), TransportError::StaleChallenge);
    assert_eq!(third_result.unwrap_err(), TransportError::StaleChallenge);
}

#[test]
fn operator_client_requires_operator_credential_and_uses_socket() {
    let peer = PeerCredential::operator("operator", b"test-peer-secret-32-bytes-long!!!!".to_vec());
    let service = ServiceListener::bind(
        ServiceConfig::loopback(peer.clone()),
        |role, r: HostedRequest| {
            assert_eq!(role, PeerRole::Operator);
            HostedResponse::new(r.request_id, "host-unavailable", b"evidence-only".to_vec())
        },
    )
    .unwrap();
    let addr = service.local_addr().unwrap();
    let thread = std::thread::spawn(move || service.serve_once());
    let operator = OperatorClient::new(addr, peer).unwrap();
    let response = operator
        .exchange_operator(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(response.outcome, "host-unavailable");
    assert_eq!(response.result, b"evidence-only");
    assert_eq!(thread.join().unwrap().unwrap(), ());
    assert_eq!(
        OperatorClient::new(addr, credential()).unwrap_err(),
        TransportError::AuthenticationFailed
    );
}

#[test]
fn expired_deadline_and_cancellation_do_not_wait_for_the_peer() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        std::thread::sleep(Duration::from_millis(200));
    });
    let client = AuthenticatedClient::new(endpoint, credential());
    assert_eq!(
        client
            .exchange(
                request(),
                Deadline::at(Instant::now()),
                &CancellationToken::new()
            )
            .unwrap_err(),
        TransportError::DeadlineExceeded
    );
    let cancellation = CancellationToken::new();
    let cancelled_client = client.clone();
    let cancel_for_exchange = cancellation.clone();
    let exchange = std::thread::spawn(move || {
        cancelled_client.exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &cancel_for_exchange,
        )
    });
    std::thread::sleep(Duration::from_millis(20));
    cancellation.cancel();
    assert_eq!(
        exchange.join().unwrap().unwrap_err(),
        TransportError::Cancelled
    );
    server.join().unwrap();
}

#[test]
fn stalled_slow_client_does_not_block_concurrent_service_listener_clients() {
    let peer = credential();
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap(),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

    // Open a stalled peer that connects and never sends a hello frame.
    let stalled = TcpStream::connect(addr).unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let started = Instant::now();
    let mut clients = Vec::new();
    for idx in 0..8 {
        let peer = peer.clone();
        clients.push(std::thread::spawn(move || {
            let client = AuthenticatedClient::new(addr, peer);
            let mut req = request();
            req.request_id = format!("concurrent-{idx}").into_bytes();
            let resp = client
                .exchange(
                    req,
                    Deadline::after(Duration::from_secs(3)),
                    &CancellationToken::new(),
                )
                .unwrap();
            assert_eq!(resp.outcome, "host-accepted");
        }));
    }
    for handle in clients {
        handle.join().unwrap();
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "concurrent clients must not stall behind the 5s hello deadline"
    );

    // Cancel while the stalled peer is still open; serve_until must exit promptly.
    let shutdown_start = Instant::now();
    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(1),
        "serve_until must cancel active worker I/O and join workers promptly"
    );
    drop(stalled);
}

#[test]
fn overload_backpressure_closes_excess_connections_when_queue_is_full() {
    let peer = credential();
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap(),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    // 1 worker + 1 queue slot = at most 2 in-flight connections.
    let server =
        std::thread::spawn(move || server_service.serve_until_with_pool(&server_cancel, 1, 1));

    let stalled_worker = TcpStream::connect(addr).unwrap();
    // Wait for the single worker to dequeue and start serving stalled_worker.
    std::thread::sleep(Duration::from_millis(80));
    let stalled_queued = TcpStream::connect(addr).unwrap();
    // Wait for the accept loop to place stalled_queued into the single queue slot.
    std::thread::sleep(Duration::from_millis(80));

    // Excess connection must be rejected/closed immediately rather than blocking for 5s.
    let started = Instant::now();
    let client = AuthenticatedClient::new(addr, peer.clone());
    let err = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(
        matches!(err, TransportError::Io(_)),
        "expected immediate close on full queue, got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "overload backpressure must not stall waiting for stalled peers"
    );

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
    drop(stalled_worker);
    drop(stalled_queued);
}

#[test]
fn peer_identity_guard_clears_on_panic_and_reused_worker_never_leaks_identity() {
    // Direct unit check of PeerIdentityGuard unwind safety.
    assert_eq!(current_peer_identity(), None);
    let unwind = std::panic::catch_unwind(|| {
        let _guard = PeerIdentityGuard::enter("alice".into());
        assert_eq!(current_peer_identity().as_deref(), Some("alice"));
        panic!("simulated handler panic");
    });
    assert!(unwind.is_err());
    assert_eq!(current_peer_identity(), None);

    // End-to-end check on a single reused worker thread.
    let panicker =
        PeerCredential::client("panicker", b"panicker-secret-32-bytes-long!!!!!".to_vec());
    let observer =
        PeerCredential::client("observer", b"observer-secret-32-bytes-long!!!!!".to_vec());
    let config = ServiceConfig {
        bind: SocketAddr::from(([127, 0, 0, 1], 0)),
        challenge_lifetime: Duration::from_millis(DEFAULT_CHALLENGE_MS),
        service_identity: "service".into(),
        peers: vec![panicker.clone(), observer.clone()],
    };
    let service = Arc::new(
        ServiceListener::bind(config, |_, r: HostedRequest| {
            let id = current_peer_identity().unwrap_or_default();
            if id == "panicker" {
                panic!("handler panic for panicker");
            }
            HostedResponse::accepted(r.request_id, id.into_bytes())
        })
        .unwrap(),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    // Single worker thread guarantees reuse of the exact same thread.
    let server =
        std::thread::spawn(move || server_service.serve_until_with_pool(&server_cancel, 1, 4));

    let panicker_client = AuthenticatedClient::new(addr, panicker);
    assert!(panicker_client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .is_err());

    let observer_client = AuthenticatedClient::new(addr, observer);
    let resp = observer_client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(resp.result, b"observer");

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}
