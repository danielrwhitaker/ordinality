use super::*;

#[test]
fn error_frame_writes_to_slow_reader_do_not_hold_challenge_or_nonce_locks() {
    use std::collections::VecDeque;
    use std::sync::mpsc;

    // A deterministic in-memory stream that delivers hello, captures the server's
    // issued challenge frame, signs an auth frame with a pre-redeemed nonce, and
    // blocks inside write() when the server writes the resulting error frame.
    struct BlockingReplayErrorStream {
        read_buf: VecDeque<u8>,
        write_frames_seen: usize,
        write_buf: Vec<u8>,
        req: HostedRequest,
        secret: Vec<u8>,
        replayed_nonce: [u8; 16],
        on_error_write: Option<mpsc::Sender<()>>,
        unblock_error_write: Option<mpsc::Receiver<()>>,
    }

    impl BlockingReplayErrorStream {
        fn push_frame(&mut self, body: &[u8]) {
            self.read_buf
                .extend((body.len() as u32).to_be_bytes().iter().copied());
            self.read_buf.extend(body.iter().copied());
        }
    }

    impl Read for BlockingReplayErrorStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read_buf.is_empty() {
                return Ok(0);
            }
            let n = buf.len().min(self.read_buf.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.read_buf.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for BlockingReplayErrorStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write_buf.extend_from_slice(buf);
            if self.write_frames_seen == 0 && self.write_buf.len() >= 4 {
                let body_len = u32::from_be_bytes(self.write_buf[..4].try_into().unwrap()) as usize;
                if self.write_buf.len() >= body_len + 4 {
                    let challenge_body = self.write_buf[4..4 + body_len].to_vec();
                    self.write_buf.drain(..4 + body_len);
                    self.write_frames_seen = 1;
                    let (_, token, session, _) = decode_challenge(&challenge_body).unwrap();
                    let sig = sign_bytes(
                        &self.secret,
                        &auth_material(&self.req, token, self.replayed_nonce, session).unwrap(),
                    );
                    let auth_frame =
                        encode_auth_frame(&self.req, token, self.replayed_nonce, &sig).unwrap();
                    self.push_frame(&auth_frame);
                }
            } else if self.write_frames_seen >= 1 && !self.write_buf.is_empty() {
                if let Some(tx) = self.on_error_write.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.unblock_error_write.take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let peer = credential();
    let config = Arc::new(ServiceConfig::loopback(peer.clone()));
    let challenges = Arc::new(Mutex::new(ChallengeTable::new()));
    let nonces = Arc::new(Mutex::new(NonceTable::new()));
    let req = request();
    let desc = descriptor(&req).unwrap();

    // Pre-redeem a nonce so the slow session reaches the nonce-replay error branch
    // (which previously held BOTH challenge_table and nonce_table across write_frame).
    let replayed_nonce = [0xAAu8; 16];
    {
        let now = now_ms();
        nonces
            .lock()
            .unwrap()
            .redeem((peer.identity.clone(), replayed_nonce), now + 30_000, now)
            .unwrap();
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (unblock_tx, unblock_rx) = mpsc::channel();
    let mut slow_stream = BlockingReplayErrorStream {
        read_buf: VecDeque::new(),
        write_frames_seen: 0,
        write_buf: Vec::new(),
        req: req.clone(),
        secret: peer.secret.to_vec(),
        replayed_nonce,
        on_error_write: Some(entered_tx),
        unblock_error_write: Some(unblock_rx),
    };
    slow_stream.push_frame(&encode_hello(&peer.identity, &req, desc).unwrap());

    let config_slow = Arc::clone(&config);
    let challenges_slow = Arc::clone(&challenges);
    let nonces_slow = Arc::clone(&nonces);
    let slow_thread = std::thread::spawn(move || {
        serve_framed_session(
            &mut slow_stream,
            &config_slow,
            &|_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
            &challenges_slow,
            &nonces_slow,
            None,
            KeepAliveConfig::single_request(),
            &CancellationToken::new(),
        )
    });

    // Wait until slow_thread is actively blocked inside write_frame() for the error frame.
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("slow thread should enter error write_frame");

    // Both mutexes must be completely uncontended while error write_frame is blocked,
    // and a concurrent valid request using the same tables must complete immediately.
    assert!(
        challenges.try_lock().is_ok(),
        "challenge_table must not be held during error write_frame"
    );
    assert!(
        nonces.try_lock().is_ok(),
        "nonce_table must not be held during error write_frame"
    );
    let valid_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let valid_addr = valid_listener.local_addr().unwrap();
    let config_valid = Arc::clone(&config);
    let challenges_valid = Arc::clone(&challenges);
    let nonces_valid = Arc::clone(&nonces);
    let valid_server = std::thread::spawn(move || {
        let (mut stream, _) = valid_listener.accept().unwrap();
        serve_framed_session(
            &mut stream,
            &config_valid,
            &|_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
            &challenges_valid,
            &nonces_valid,
            None,
            KeepAliveConfig::single_request(),
            &CancellationToken::new(),
        )
    });
    let valid_client = AuthenticatedClient::new(valid_addr, peer);
    let resp = valid_client
        .exchange(
            req,
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(resp.outcome, "host-accepted");
    valid_server.join().unwrap().unwrap();

    // Unblock the slow error writer and join cleanly.
    let _ = unblock_tx.send(());
    assert_eq!(
        slow_thread.join().unwrap().unwrap_err(),
        TransportError::StaleChallenge
    );
}

#[test]
fn expiry_queues_enforce_bounds_prune_expired_and_reject_replays() {
    let mut challenges = ChallengeTable::new();
    for i in 0..MAX_ACTIVE_CHALLENGES {
        let mut token = [0u8; 16];
        token[..8].copy_from_slice(&(i as u64).to_be_bytes());
        challenges
            .insert(
                token,
                ChallengeState {
                    expires_ms: 1_000 + (i as u64),
                    identity: "client".into(),
                    descriptor: [0u8; 48],
                    session: [1u8; 16],
                },
                500,
            )
            .unwrap();
    }
    assert_eq!(challenges.len(), MAX_ACTIVE_CHALLENGES);
    assert_eq!(
        challenges
            .insert(
                [0xFF; 16],
                ChallengeState {
                    expires_ms: 9_000,
                    identity: "client".into(),
                    descriptor: [0u8; 48],
                    session: [1u8; 16],
                },
                500,
            )
            .unwrap_err(),
        TransportError::CapacityExceeded
    );
    // Advancing past the first 100 expiries frees exactly 100 slots.
    challenges.prune_expired(1_099);
    assert_eq!(challenges.len(), MAX_ACTIVE_CHALLENGES - 100);
    // Lazy-deletion compaction keeps the heap bounded after many redemptions.
    for i in 0..(MAX_ACTIVE_CHALLENGES * 2 + 10) {
        let mut token = [0xAAu8; 16];
        token[..8].copy_from_slice(&(i as u64).to_be_bytes());
        challenges
            .insert(
                token,
                ChallengeState {
                    expires_ms: 50_000,
                    identity: "client".into(),
                    descriptor: [0u8; 48],
                    session: [1u8; 16],
                },
                1_099,
            )
            .unwrap();
        assert!(challenges.remove(&token).is_some());
    }
    assert!(challenges.expiry.len() <= MAX_ACTIVE_CHALLENGES * 2 + 1);

    let mut nonces = NonceTable::new();
    for i in 0..MAX_REDEEMED_NONCES {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
        nonces
            .redeem(("client".into(), nonce), 10_000 + (i as u64), 1_000)
            .unwrap();
    }
    assert_eq!(nonces.len(), MAX_REDEEMED_NONCES);
    let first_nonce = [0u8; 16];
    assert_eq!(
        nonces
            .redeem(("client".into(), first_nonce), 99_000, 1_000)
            .unwrap_err(),
        TransportError::StaleChallenge
    );
    assert_eq!(
        nonces
            .redeem(("client".into(), [0xFF; 16]), 99_000, 1_000)
            .unwrap_err(),
        TransportError::CapacityExceeded
    );
    // Advancing past the first nonce's expiry allows pruning and new inserts,
    // while unexpired nonces remain rejected.
    nonces.prune_expired(10_000);
    assert_eq!(nonces.len(), MAX_REDEEMED_NONCES - 1);
    let mut second_nonce = [0u8; 16];
    second_nonce[..8].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(
        nonces
            .redeem(("client".into(), second_nonce), 99_000, 10_000)
            .unwrap_err(),
        TransportError::StaleChallenge
    );
    nonces
        .redeem(("client".into(), [0xFF; 16]), 99_000, 10_000)
        .unwrap();
    assert_eq!(nonces.len(), MAX_REDEEMED_NONCES);
}

#[test]
fn serve_framed_session_rejects_expected_peer_role_mismatch() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = credential();
    let config = ServiceConfig::loopback(peer.clone());
    let expected_identity = peer.identity.clone();
    let dispatch_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = dispatch_count.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(IO_POLL_INTERVAL))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(IO_POLL_INTERVAL))
            .expect("write timeout");
        let challenges = Mutex::new(ChallengeTable::new());
        let nonces = Mutex::new(NonceTable::new());
        let handler = move |_role: PeerRole, r: HostedRequest| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            HostedResponse::accepted(r.request_id, b"ok".to_vec())
        };
        serve_framed_session(
            &mut stream,
            &config,
            &handler,
            &challenges,
            &nonces,
            Some((expected_identity.as_str(), PeerRole::Operator)),
            KeepAliveConfig::single_request(),
            &CancellationToken::new(),
        )
    });
    let client = AuthenticatedClient::new(addr, peer);
    let err = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(err, TransportError::AuthenticationFailed);
    assert_eq!(
        server.join().unwrap().unwrap_err(),
        TransportError::AuthenticationFailed
    );
    assert_eq!(dispatch_count.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn keep_alive_reuses_single_tcp_connection_for_50_sequential_rpcs() {
    let peer = credential();
    let dispatch_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dispatch_count);
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            move |_, r: HostedRequest| {
                counter.fetch_add(1, Ordering::SeqCst);
                HostedResponse::accepted(r.request_id, b"ok".to_vec())
            },
        )
        .unwrap(),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

    let client = AuthenticatedClient::new(addr, peer);
    let cloned_client = client.clone();
    for idx in 0..50usize {
        let mut req = request();
        req.request_id = format!("plain-ka-{idx}").into_bytes();
        let active = if idx % 2 == 0 {
            &client
        } else {
            &cloned_client
        };
        let resp = active
            .exchange(
                req,
                Deadline::after(Duration::from_secs(3)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(resp.outcome, "host-accepted");
        assert_eq!(resp.request_id, format!("plain-ka-{idx}").into_bytes());
    }
    assert_eq!(dispatch_count.load(Ordering::SeqCst), 50);
    assert_eq!(service.accepted_connections(), 1);
    assert_eq!(client.idle_pool_len(), 1);

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[test]
fn keep_alive_retries_once_on_stale_server_closed_connection() {
    let peer = credential();
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_millis(80),
            max_requests: 16,
            max_lifetime: Duration::from_secs(10),
        }),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

    let client = AuthenticatedClient::new(addr, peer).with_pool_config(ClientPoolConfig {
        max_idle: 4,
        idle_ttl: Duration::from_secs(5),
        max_age: Duration::from_secs(30),
    });

    let first = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(first.outcome, "host-accepted");
    assert_eq!(service.accepted_connections(), 1);
    assert_eq!(client.idle_pool_len(), 1);

    // Wait longer than the server's 80ms idle timeout so the server closes the socket.
    std::thread::sleep(Duration::from_millis(200));

    let mut second_req = request();
    second_req.request_id = b"r2-after-idle-close".to_vec();
    let second = client
        .exchange(
            second_req,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(second.outcome, "host-accepted");
    assert_eq!(service.accepted_connections(), 2);

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[test]
fn keep_alive_does_not_retry_after_request_tag_is_sent() {
    let peer = credential();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_server = Arc::clone(&accepted);
    let secret = peer.secret.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accepted_server.fetch_add(1, Ordering::SeqCst);
        stream
            .set_read_timeout(Some(IO_POLL_INTERVAL))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(IO_POLL_INTERVAL))
            .expect("write timeout");
        let cancel = CancellationToken::new();
        let dl = Deadline::after(Duration::from_secs(3));
        // Request 1: succeed cleanly so client pools the stream.
        let hello1 = read_frame(&mut stream, dl, &cancel).unwrap();
        let (_, _scope1, desc1) = decode_hello(&hello1).unwrap();
        let token1 = [1u8; 16];
        let session1 = [2u8; 16];
        write_frame(
            &mut stream,
            &encode_challenge("service", token1, session1, now_ms() + 30_000).unwrap(),
            dl,
            &cancel,
        )
        .unwrap();
        let auth1 = read_frame(&mut stream, dl, &cancel).unwrap();
        let (req1, _, _, _, _) = decode_auth_frame(&auth1).unwrap();
        let resp1 = HostedResponse::accepted(req1.request_id, b"ok".to_vec())
            .unwrap()
            .encode()
            .unwrap();
        let sig1 = sign_bytes(
            &secret,
            &response_material(&resp1, token1, session1, desc1).unwrap(),
        );
        write_frame(
            &mut stream,
            &encode_auth_response(&resp1, token1, session1, &sig1).unwrap(),
            dl,
            &cancel,
        )
        .unwrap();

        // Request 2: issue challenge, consume REQUEST_TAG auth frame, then drop socket.
        let _hello2 = read_frame(&mut stream, dl, &cancel).unwrap();
        write_frame(
            &mut stream,
            &encode_challenge("service", [3u8; 16], [4u8; 16], now_ms() + 30_000).unwrap(),
            dl,
            &cancel,
        )
        .unwrap();
        let _auth2 = read_frame(&mut stream, dl, &cancel).unwrap();
        drop(stream);
    });

    let client = AuthenticatedClient::new(addr, peer);
    let resp1 = client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(resp1.outcome, "host-accepted");
    assert_eq!(client.idle_pool_len(), 1);

    let mut req2 = request();
    req2.request_id = b"r2-drop-after-request".to_vec();
    let err = client
        .exchange(
            req2,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(matches!(err, TransportError::Io(_)), "got {err:?}");
    assert_eq!(client.idle_pool_len(), 0);
    server.join().unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn keep_alive_scope_denied_closes_pooled_connection() {
    let allowed_scope = scope();
    let peer = credential().allow_scope(allowed_scope.clone());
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

    let client = AuthenticatedClient::new(addr, peer);
    assert!(client
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert_eq!(client.idle_pool_len(), 1);

    let mut denied_req = request();
    denied_req.scope = HostedScope::new([9; 16], [2; 16], [3; 16], [4; 16], "other").unwrap();
    let err = client
        .exchange(
            denied_req,
            Deadline::after(Duration::from_secs(3)),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(err, TransportError::ScopeDenied);
    assert_eq!(client.idle_pool_len(), 0);

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
}

#[test]
fn keep_alive_worker_pool_releases_idle_connections_on_timeout_and_cancel() {
    let peer = credential();
    // Phase 1: idle timeout releases worker threads so new clients are not starved.
    let service = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap()
        .with_keep_alive(KeepAliveConfig {
            idle_timeout: Duration::from_millis(120),
            max_requests: 16,
            max_lifetime: Duration::from_secs(10),
        }),
    );
    let addr = service.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let server_cancel = cancel.clone();
    let server_service = Arc::clone(&service);
    let server =
        std::thread::spawn(move || server_service.serve_until_with_pool(&server_cancel, 2, 2));

    let c1 = AuthenticatedClient::new(addr, peer.clone());
    let c2 = AuthenticatedClient::new(addr, peer.clone());
    assert!(c1
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert!(c2
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .is_ok());

    // Both workers are now holding idle keep-alive streams; a 3rd client must
    // succeed promptly once the 120ms server idle timeout fires.
    let started = Instant::now();
    let c3 = AuthenticatedClient::new(addr, peer.clone());
    assert!(c3
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert!(started.elapsed() < Duration::from_secs(1));

    cancel.cancel();
    assert!(server.join().unwrap().is_ok());
    drop((c1, c2, c3));

    // Phase 2: CancellationToken releases idle keep-alive workers promptly even
    // when idle_timeout is 5s.
    let service2 = Arc::new(
        ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap(),
    );
    let addr2 = service2.local_addr().unwrap();
    let cancel2 = CancellationToken::new();
    let server_cancel2 = cancel2.clone();
    let server_service2 = Arc::clone(&service2);
    let server2 =
        std::thread::spawn(move || server_service2.serve_until_with_pool(&server_cancel2, 2, 2));

    let k1 = AuthenticatedClient::new(addr2, peer.clone());
    let k2 = AuthenticatedClient::new(addr2, peer);
    assert!(k1
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .is_ok());
    assert!(k2
        .exchange(
            request(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .is_ok());

    let shutdown_started = Instant::now();
    cancel2.cancel();
    assert!(server2.join().unwrap().is_ok());
    assert!(
        shutdown_started.elapsed() < Duration::from_secs(1),
        "idle keep-alive workers must exit promptly on CancellationToken"
    );
    drop((k1, k2));
}
