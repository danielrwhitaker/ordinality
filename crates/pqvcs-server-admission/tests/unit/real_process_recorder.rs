use pqvcs_server_admission::real_process_recorder::RealProcessRecorderError;
use pqvcs_server_admission::real_process_recorder::{
    decode_record, encode_record, native_id, validate_history, validate_limits, validate_metadata,
    validate_operation, validate_response, HistoryRecord, FIXED_BYTES, TAG,
};
use pqvcs_server_admission::real_process_recorder::{
    ClientPinCapture, InvocationOperation, OperationClass, RealProcessCompletion, RealProcessEvent,
    RealProcessEventKind, RealProcessIdentity, RealProcessRecorderErrorKind,
    RealProcessRecorderLimits, RealProcessRequestId, RealProcessRole, RealProcessRunMetadata,
    ResponseObservation, ResponseOutcomeClass,
};
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::rec_codec::{TypedId, MAX_RECORD_BYTES};
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_ops::envelope_v2::NativeHash;

fn native() -> NativeHash {
    NativeHash::Sha384
}

fn metadata() -> RealProcessRunMetadata {
    RealProcessRunMetadata {
        run_id: [7; FIXED_BYTES],
        profile: b"AT-C12/AT-09".to_vec(),
        run_seed: b"seed-0001".to_vec(),
        server_version: b"server-test".to_vec(),
        client_version: b"client-test".to_vec(),
        recorder_version: b"recorder-test".to_vec(),
        platform: b"test-platform".to_vec(),
        fixture_digest: TypedId::sha384_filled(9),
        native_hash: native(),
    }
}

fn limits() -> RealProcessRecorderLimits {
    RealProcessRecorderLimits::interface_default()
}

fn actor() -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [3; FIXED_BYTES])
}

fn domain() -> [u8; FIXED_BYTES] {
    [4; FIXED_BYTES]
}

fn land_operation() -> InvocationOperation {
    InvocationOperation::land_submit(RequestToken::from_u64(11), None)
}

fn invocation(sequence: u64, monotonic_ns: u64, id: u64) -> RealProcessEvent {
    let request_bytes = format!("request-{id}").into_bytes();
    RealProcessEvent {
        sequence,
        monotonic_ns,
        actor: actor(),
        domain: domain(),
        kind: RealProcessEventKind::Invocation {
            request_id: RealProcessRequestId::from_u64(id),
            operation: land_operation(),
            request_digest: native_id(native(), &request_bytes),
            request_bytes,
            client_pin: None,
        },
    }
}

fn response(sequence: u64, monotonic_ns: u64, id: u64) -> RealProcessEvent {
    let response_bytes = format!("response-{id}").into_bytes();
    RealProcessEvent {
        sequence,
        monotonic_ns,
        actor: actor(),
        domain: domain(),
        kind: RealProcessEventKind::Response {
            request_id: RealProcessRequestId::from_u64(id),
            outcome: ResponseObservation::accepted(200),
            response_digest: native_id(native(), &response_bytes),
            response_bytes,
            client_pin: None,
        },
    }
}

fn record(events: Vec<RealProcessEvent>) -> HistoryRecord {
    HistoryRecord {
        metadata: metadata(),
        limits: limits(),
        completion: None,
        events,
    }
}

#[test]
fn empty_record_roundtrips_canonically() {
    let original = record(Vec::new());
    let encoded = encode_record(&original).expect("encode empty record");
    assert!(encoded.starts_with(TAG));
    let decoded = decode_record(&encoded).expect("decode empty record");
    assert_eq!(decoded, original);
    assert_eq!(encode_record(&decoded).expect("re-encode"), encoded);
}

#[test]
fn malformed_tags_trailing_bytes_and_bad_limits_are_refused() {
    let encoded = encode_record(&record(Vec::new())).expect("encode");
    let mut bad_tag = encoded.clone();
    bad_tag[0] ^= 1;
    assert_eq!(
        decode_record(&bad_tag).expect_err("bad tag").kind,
        RealProcessRecorderErrorKind::CorruptRecord
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        decode_record(&trailing).expect_err("trailing").kind,
        RealProcessRecorderErrorKind::CorruptRecord
    );

    let mut zero = limits();
    zero.max_events = 0;
    assert_eq!(
        validate_limits(zero).expect_err("zero events").kind,
        RealProcessRecorderErrorKind::BoundsExceeded
    );
    let mut wide = limits();
    wide.max_history_bytes = MAX_RECORD_BYTES + 1;
    assert_eq!(
        validate_limits(wide).expect_err("wide history").kind,
        RealProcessRecorderErrorKind::BoundsExceeded
    );
}

#[test]
fn metadata_requires_nonzero_run_labels_and_native_fixture_width() {
    let mut bad = metadata();
    bad.run_id = [0; FIXED_BYTES];
    assert_eq!(
        validate_metadata(&bad, limits())
            .expect_err("zero run")
            .field,
        "run_id"
    );
    let mut empty_profile = metadata();
    empty_profile.profile.clear();
    assert_eq!(
        validate_metadata(&empty_profile, limits())
            .expect_err("empty profile")
            .field,
        "profile"
    );
    let mut bad_fixture = metadata();
    bad_fixture.fixture_digest.digest.pop();
    assert_eq!(
        validate_metadata(&bad_fixture, limits())
            .expect_err("bad fixture")
            .kind,
        RealProcessRecorderErrorKind::MalformedInput
    );
}

#[test]
fn operation_binding_shape_is_exact() {
    validate_operation(&land_operation(), native(), limits(), 0).expect("valid land");

    let mut missing_token = land_operation();
    missing_token.idempotency = None;
    assert_eq!(
        validate_operation(&missing_token, native(), limits(), 0)
            .expect_err("missing token")
            .field,
        "operation.binding"
    );

    let mut mismatched = land_operation();
    mismatched.hold = Some(TypedId::sha384_filled(8));
    assert_eq!(
        validate_operation(&mismatched, native(), limits(), 0)
            .expect_err("mismatched hold")
            .kind,
        RealProcessRecorderErrorKind::MalformedInput
    );

    let other = InvocationOperation {
        class: OperationClass::OtherAuthenticated,
        idempotency: Some(RequestToken::from_u64(12)),
        conditional_head: None,
        hold: None,
        expected_generation: None,
        operation_label: b"future-operation".to_vec(),
    };
    validate_operation(&other, native(), limits(), 0).expect("valid other");
}

#[test]
fn response_binding_shape_distinguishes_timeout_from_acknowledgement() {
    validate_response(&ResponseObservation::accepted(200), native(), limits(), 0)
        .expect("valid accepted");

    let mut accepted_with_hold = ResponseObservation::accepted(200);
    accepted_with_hold.hold = Some(TypedId::sha384_filled(8));
    assert_eq!(
        validate_response(&accepted_with_hold, native(), limits(), 0)
            .expect_err("accepted hold")
            .field,
        "outcome.binding"
    );

    let mut timeout = ResponseObservation::accepted(0);
    timeout.class = ResponseOutcomeClass::Timeout;
    validate_response(&timeout, native(), limits(), 0).expect("valid timeout");
    timeout.status = 500;
    assert_eq!(
        validate_response(&timeout, native(), limits(), 0)
            .expect_err("timeout status")
            .kind,
        RealProcessRecorderErrorKind::MalformedInput
    );
}

#[test]
fn canonical_history_rejects_nonmonotonic_or_nonsequential_events() {
    let valid = record(vec![invocation(1, 10, 1), response(2, 10, 1)]);
    validate_history(&valid).expect("equal timestamps are monotonic");

    let mut regressed = valid.clone();
    regressed.events[1].monotonic_ns = 9;
    assert_eq!(
        validate_history(&regressed).expect_err("regression").kind,
        RealProcessRecorderErrorKind::NonMonotonic
    );

    let mut gap = valid.clone();
    gap.events[1].sequence = 3;
    assert_eq!(
        validate_history(&gap).expect_err("sequence gap").field,
        "sequence"
    );
}

#[test]
fn canonical_history_rejects_duplicate_unknown_or_scoped_responses() {
    let duplicate = record(vec![invocation(1, 10, 1), invocation(2, 11, 1)]);

    assert_eq!(
        validate_history(&duplicate)
            .expect_err("duplicate request")
            .kind,
        RealProcessRecorderErrorKind::DuplicateRequestId
    );

    let unknown = record(vec![invocation(1, 10, 1), response(2, 11, 2)]);
    assert_eq!(
        validate_history(&unknown)
            .expect_err("unknown response")
            .kind,
        RealProcessRecorderErrorKind::UnknownRequestId
    );

    let mut wrong_actor = record(vec![invocation(1, 10, 1), response(2, 11, 1)]);
    wrong_actor.events[1].actor.instance = [9; FIXED_BYTES];
    assert_eq!(
        validate_history(&wrong_actor)
            .expect_err("wrong actor")
            .kind,
        RealProcessRecorderErrorKind::ScopeMismatch
    );
}

#[test]
fn canonical_history_recomputes_payload_and_pin_digests() {
    let mut bad_payload = record(vec![invocation(1, 10, 1)]);
    let RealProcessEventKind::Invocation { request_digest, .. } = &mut bad_payload.events[0].kind
    else {
        panic!("invocation");
    };
    request_digest.digest[0] ^= 1;
    assert_eq!(
        validate_history(&bad_payload)
            .expect_err("payload digest")
            .field,
        "request_digest"
    );

    let pin = b"pin-file-v1".to_vec();
    let mut pinned = invocation(1, 10, 1);
    let RealProcessEventKind::Invocation { client_pin, .. } = &mut pinned.kind else {
        panic!("invocation");
    };
    *client_pin = Some(ClientPinCapture {
        pin_bytes: pin,
        pin_digest: native_id(native(), b"other-pin"),
    });
    let bad_pin = record(vec![pinned]);
    assert_eq!(
        validate_history(&bad_pin).expect_err("pin digest").field,
        "client_pin.digest"
    );
}

#[test]
fn sha512_native_hash_roundtrips_with_matching_fixture_width() {
    let mut sha512_metadata = metadata();
    sha512_metadata.native_hash = NativeHash::Sha512;
    sha512_metadata.fixture_digest = TypedId {
        alg: HashAlg::Sha512,
        digest: vec![9; HashAlg::Sha512.width()],
    };
    let original = HistoryRecord {
        metadata: sha512_metadata,
        limits: limits(),
        completion: Some(RealProcessCompletion::Complete),
        events: Vec::new(),
    };
    let encoded = encode_record(&original).expect("encode sha512 record");
    assert_eq!(decode_record(&encoded).expect("decode sha512"), original);
}

#[test]
fn error_codes_are_stable_and_positioned() {
    let error = RealProcessRecorderError::new(
        RealProcessRecorderErrorKind::DuplicateRequestId,
        "request_id",
        7,
    );
    assert_eq!(error.code(), "real-process-recorder/duplicate-request-id");
    assert!(error.to_string().contains("position 7"));
    assert_eq!(error.storage, None);
}
