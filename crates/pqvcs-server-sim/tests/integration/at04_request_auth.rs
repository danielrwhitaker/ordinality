use pqvcs_server_sim_test_support::FoldHasher;
// Feature: m4-server-core, Property AT-04: signed request authentication binds canonical method, route, body, TLS session, principal and epoch before dispatch.
// Feature: m4-server-core, Property AT-C08: volatile challenge loss at restart refuses replay without lookup while durable nonce redemption survives restart.

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::seams::Entropy;
use pqvcs_server_foundation::storage::{
    BoundedStorageFs, PublishMode, StorageBounds, StorageFs, StoragePath, DEFAULT_MAX_OBJECT_BYTES,
    MAX_STORAGE_PATH_BYTES,
};
use pqvcs_server_governance::request_auth::{
    ChallengeBinding, RequestAuth, RequestAuthError, RequestAuthInput, RequestSignatureVerifier,
    SessionBinding, REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS, REQUEST_AUTH_UNAUTHORIZED_STATUS,
    REQUEST_AUTH_UNAVAILABLE_STATUS,
};
use pqvcs_server_identity::certificate_lifecycle::SignatureVerificationRefusal;
use pqvcs_server_identity::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_sim::{SimEntropy, SimFs, SimStorageOperation};

/// Shared ownership of one simulated filesystem lets independent issuer
/// instances model a restart without copying private core state.
type SharedStorage = pqvcs_server_sim_test_support::SharedStorage<SimFs>;

#[derive(Debug)]
struct SimRequestVerifier;

impl RequestSignatureVerifier for SimRequestVerifier {
    fn verify_request_signature(
        &self,
        _request: &HttpRequest,
        canonical_payload: &[u8],
        detached_signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        if detached_signature == canonical_payload {
            Ok(())
        } else {
            Err(SignatureVerificationRefusal::Invalid)
        }
    }
}

fn authenticate<S: StorageFs>(
    issuer: &mut RequestAuth<S, FoldHasher>,
    input: &RequestAuthInput,
    wire: &[u8],
) -> Result<HttpRequest, RequestAuthError> {
    issuer.authenticate(input, wire, &ProfileSet::all(), wire, &SimRequestVerifier)
}

fn session_binding(value: u64) -> SessionBinding {
    SessionBinding::from_array((value as u128).to_be_bytes())
}

fn fresh_nonce(entropy: &mut SimEntropy) -> [u8; 16] {
    let mut out = <[u8; 16]>::default();
    entropy.fill(&mut out).expect("entropy");
    out
}

fn test_n(value: usize) -> Vec<u8> {
    u32::try_from(value)
        .expect("test length")
        .to_be_bytes()
        .to_vec()
}

fn append_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn append_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&test_n(bytes.len()));
    out.extend_from_slice(bytes);
}

fn ctx() -> Ctx {
    pqvcs_server_sim_test_support::operations::http_request_ctx(
        [1; 16],
        [2; 16],
        Some([3; 16]),
        [4; 16],
        7,
    )
}

fn signer() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![[0x11; 48]],
    }
}

fn body() -> BodyId {
    BodyId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![6; 48],
    }
}

fn binding(session: u64) -> ChallengeBinding {
    ChallengeBinding::new(
        ctx(),
        session_binding(session),
        signer(),
        Method::Post,
        b"/v1/repos/change".to_vec(),
        body(),
    )
    .expect("valid challenge binding")
}

fn auth(storage: SharedStorage) -> RequestAuth<SharedStorage, FoldHasher> {
    RequestAuth::new(storage, FoldHasher)
}

fn payload_with_key_and_body_digest(
    token: [u8; 16],
    nonce: [u8; 16],
    expires_ms: u64,
    key_id: [u8; 48],
    body_digest: &[u8],
) -> Vec<u8> {
    let mut out = b"pqvcs/http-request/v1\0".to_vec();
    append_field(&mut out, b"pqvcs-profile-strict-v1");
    append_field(&mut out, SignatureAlgorithm::MlDsa87.id());
    out.extend_from_slice(&1u32.to_be_bytes());
    append_field(&mut out, &key_id);
    append_field(&mut out, &[1; 16]);
    append_field(&mut out, &[2; 16]);
    append_field(&mut out, &[3; 16]);
    append_field(&mut out, &[4; 16]);
    append_u64(&mut out, 7);
    append_u64(&mut out, 1);
    append_field(&mut out, b"/v1/repos/change");
    append_field(&mut out, HashAlgorithm::Sha384.name());
    append_field(&mut out, body_digest);
    append_field(&mut out, &token);
    append_field(&mut out, &nonce);
    append_u64(&mut out, expires_ms);
    out
}

fn payload_with_body_digest(
    token: [u8; 16],
    nonce: [u8; 16],
    expires_ms: u64,
    body_digest: &[u8],
) -> Vec<u8> {
    payload_with_key_and_body_digest(token, nonce, expires_ms, [0x11; 48], body_digest)
}

fn payload(token: [u8; 16], nonce: [u8; 16], expires_ms: u64) -> Vec<u8> {
    payload_with_body_digest(token, nonce, expires_ms, &[6; 48])
}

fn input(binding: &ChallengeBinding, token: [u8; 16], now_ms: u64) -> RequestAuthInput {
    RequestAuthInput {
        ctx: binding.ctx,
        session: binding.session,
        method: binding.method,
        route: binding.route.clone(),
        body: binding.body.clone(),
        presented_token: token,
        now_ms,
        zero_rtt: false,
    }
}

fn assert_counts_unchanged(
    before: pqvcs_server_sim::SimStorageCounts,
    after: pqvcs_server_sim::SimStorageCounts,
) {
    assert_eq!(
        after, before,
        "request-auth refusal performed a storage lookup or write"
    );
}

#[test]
fn at04_fresh_challenge_succeeds_and_binds_canonical_request_properties() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_035);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let token = challenge.token();
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(token, nonce, 2_000);

    let before = shared.counts();
    let request = authenticate(&mut issuer, &input(&bound, token, 1_000), &wire)
        .expect("fresh challenge must authenticate");
    assert_eq!(request.signed_header, signer());
    assert_eq!(request.ctx, ctx());
    assert_eq!(request.method, Method::Post);
    assert_eq!(request.route, b"/v1/repos/change");
    assert_eq!(request.body, body());
    assert_eq!(request.token, token);
    assert_eq!(request.nonce, nonce);
    assert_eq!(request.expires_ms, 2_000);
    let after_success = shared.counts();
    assert_eq!(after_success.publish, before.publish + 1);
    assert_eq!(after_success.sync_dir, before.sync_dir + 1);

    let exact_replay_before = shared.counts();
    let exact_replay = authenticate(&mut issuer, &input(&bound, token, 1_001), &wire);
    assert_eq!(exact_replay, Err(RequestAuthError::TokenConsumed));
    assert_eq!(
        exact_replay.expect_err("replay must fail").http_status(),
        REQUEST_AUTH_UNAUTHORIZED_STATUS
    );
    assert_counts_unchanged(exact_replay_before, shared.counts());

    let mut wrong_session = input(&bound, token, 1_001);
    wrong_session.session = session_binding(10);
    assert_eq!(
        authenticate(&mut issuer, &wrong_session, &wire),
        Err(RequestAuthError::BindingMismatch("session"))
    );

    let altered_replay = payload_with_body_digest(token, nonce, 2_000, &[7; 48]);
    let mut altered_input = input(&bound, token, 1_001);
    altered_input.body.digest = vec![7; 48];
    let altered_result = authenticate(&mut issuer, &altered_input, &altered_replay);
    assert_eq!(
        altered_result,
        Err(RequestAuthError::ResentTokenPayloadMismatch)
    );
    assert_eq!(
        altered_result
            .expect_err("altered resent payload must fail")
            .http_status(),
        REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS
    );
    assert_counts_unchanged(exact_replay_before, shared.counts());

    let fresh = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("fresh challenge");
    let reused_nonce = payload(fresh.token(), nonce, 2_000);
    let reused = authenticate(
        &mut issuer,
        &input(&bound, fresh.token(), 1_002),
        &reused_nonce,
    );
    assert_eq!(reused, Err(RequestAuthError::NonceReused));
    assert_eq!(
        reused.expect_err("nonce reuse must fail").http_status(),
        REQUEST_AUTH_UNAUTHORIZED_STATUS
    );

    let distinct = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("distinct challenge");
    let distinct_nonce = fresh_nonce(&mut entropy);
    let distinct_wire = payload(distinct.token(), distinct_nonce, 2_000);
    authenticate(
        &mut issuer,
        &input(&bound, distinct.token(), 1_003),
        &distinct_wire,
    )
    .expect("a fresh challenge with a fresh nonce succeeds");
}

#[test]
fn at04_signed_expiry_cannot_exceed_challenge_ceiling() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_103);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let nonce = fresh_nonce(&mut entropy);
    let before = shared.counts();
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, challenge.token(), 1_000),
            &payload(challenge.token(), nonce, 2_001),
        ),
        Err(RequestAuthError::ExpiryBeyondChallenge)
    );
    assert_counts_unchanged(before, shared.counts());
    authenticate(
        &mut issuer,
        &input(&bound, challenge.token(), 1_000),
        &payload(challenge.token(), nonce, 2_000),
    )
    .expect("challenge expiry itself remains admissible");
}

#[test]
fn at04_same_nonce_is_independent_across_principal_scopes() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared);
    let mut entropy = SimEntropy::new(4_118);
    let first_binding = binding(9);
    let nonce = fresh_nonce(&mut entropy);
    let first = issuer
        .mint_challenge(first_binding.clone(), 2_000, 1_000, &mut entropy)
        .expect("first principal");
    authenticate(
        &mut issuer,
        &input(&first_binding, first.token(), 1_000),
        &payload(first.token(), nonce, 2_000),
    )
    .expect("first principal redemption");

    let mut second_binding = first_binding.clone();
    second_binding.signer = SignedHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![[0x12; 48]],
    };
    let second = issuer
        .mint_challenge(second_binding.clone(), 2_000, 1_000, &mut entropy)
        .expect("second principal");
    let second_wire =
        payload_with_key_and_body_digest(second.token(), nonce, 2_000, [0x12; 48], &[6; 48]);
    authenticate(
        &mut issuer,
        &input(&second_binding, second.token(), 1_001),
        &second_wire,
    )
    .expect("same nonce is independent for another principal");
    let retry = issuer
        .mint_challenge(second_binding.clone(), 2_000, 1_000, &mut entropy)
        .expect("retry challenge");
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&second_binding, retry.token(), 1_002),
            &payload_with_key_and_body_digest(retry.token(), nonce, 2_000, [0x12; 48], &[6; 48],),
        ),
        Err(RequestAuthError::NonceReused)
    );
}

#[test]
fn at04_session_method_route_body_epoch_and_wire_bytes_are_binding_pins() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_104);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let token = challenge.token();
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(token, nonce, 2_000);
    let no_storage_before = shared.counts();

    let mut wrong = input(&bound, token, 1_000);
    wrong.session = session_binding(10);
    assert_eq!(
        authenticate(&mut issuer, &wrong, &wire),
        Err(RequestAuthError::BindingMismatch("session"))
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    wrong = input(&bound, token, 1_000);
    wrong.method = Method::Put;
    assert_eq!(
        authenticate(&mut issuer, &wrong, &wire),
        Err(RequestAuthError::BindingMismatch("method"))
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    wrong = input(&bound, token, 1_000);
    wrong.route = b"/v1/repos/other".to_vec();
    assert_eq!(
        authenticate(&mut issuer, &wrong, &wire),
        Err(RequestAuthError::BindingMismatch("route"))
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    wrong = input(&bound, token, 1_000);
    wrong.body.digest = vec![7; 48];
    assert_eq!(
        authenticate(&mut issuer, &wrong, &wire),
        Err(RequestAuthError::BindingMismatch("body"))
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    wrong = input(&bound, token, 1_000);
    wrong.ctx.policy_epoch = 8;
    assert_eq!(
        authenticate(&mut issuer, &wrong, &wire),
        Err(RequestAuthError::BindingMismatch("ctx"))
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    let altered = payload_with_body_digest(token, nonce, 2_000, &[7; 48]);
    let altered_result = authenticate(&mut issuer, &input(&bound, token, 1_000), &altered);
    assert!(matches!(altered_result, Err(RequestAuthError::Wire(_))));
    assert_eq!(
        altered_result
            .expect_err("altered signed bytes must fail")
            .http_status(),
        REQUEST_AUTH_UNAUTHORIZED_STATUS
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    let wrong_principal =
        payload_with_key_and_body_digest(token, nonce, 2_000, [0x12; 48], &[6; 48]);
    assert_eq!(
        authenticate(&mut issuer, &input(&bound, token, 1_000), &wrong_principal),
        Err(RequestAuthError::PrincipalMismatch)
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    let mut early = input(&bound, token, 1_000);
    early.zero_rtt = true;
    assert_eq!(
        authenticate(&mut issuer, &early, &wire),
        Err(RequestAuthError::EarlyData)
    );
    assert_counts_unchanged(no_storage_before, shared.counts());

    wrong = input(&bound, token, 1_000);
    wrong.session = session_binding(11);
    assert!(authenticate(&mut issuer, &wrong, &wire).is_err());
    assert_counts_unchanged(no_storage_before, shared.counts());
}

#[test]
fn at_c08_replay_after_restart_is_unauthorized_without_lookup_and_nonce_state_survives() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_108);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let token = challenge.token();
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(token, nonce, 2_000);
    authenticate(&mut issuer, &input(&bound, token, 1_000), &wire)
        .expect("initial fresh challenge");

    let before_restart = shared.counts();
    drop(issuer);
    let mut restarted = auth(shared.clone());

    let replay = authenticate(&mut restarted, &input(&bound, token, 1_001), &wire);
    assert_eq!(replay, Err(RequestAuthError::UnknownChallenge));
    let replay_error = replay.expect_err("restart replay must fail");
    assert_eq!(replay_error.http_status(), REQUEST_AUTH_UNAUTHORIZED_STATUS);
    assert!(replay_error.is_unauthorized());
    assert_counts_unchanged(before_restart, shared.counts());

    let fresh = restarted
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("post-restart challenge");
    let reused_wire = payload(fresh.token(), nonce, 2_000);
    let create_before = shared.counts();
    let reused = authenticate(
        &mut restarted,
        &input(&bound, fresh.token(), 1_002),
        &reused_wire,
    );
    assert_eq!(reused, Err(RequestAuthError::NonceReused));
    assert_eq!(
        reused
            .expect_err("durable nonce reuse must fail")
            .http_status(),
        REQUEST_AUTH_UNAUTHORIZED_STATUS
    );
    let after_reuse = shared.counts();
    assert_eq!(after_reuse.stat, create_before.stat);
    assert!(after_reuse.read_at > create_before.read_at);
    assert_eq!(after_reuse.publish, create_before.publish + 1);
    assert_eq!(after_reuse.sync_dir, create_before.sync_dir + 1);
}

#[test]
fn at_c08_nonce_evidence_survives_expiry_and_clock_rollback() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_112);
    let bound = binding(9);
    let first = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("first challenge");
    let nonce = fresh_nonce(&mut entropy);
    authenticate(
        &mut issuer,
        &input(&bound, first.token(), 1_000),
        &payload(first.token(), nonce, 2_000),
    )
    .expect("initial redemption before expiry");

    let same_epoch = issuer
        .mint_challenge(bound.clone(), 2_500, 1_500, &mut entropy)
        .expect("challenge before nonce expiry");
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, same_epoch.token(), 1_500),
            &payload(same_epoch.token(), nonce, 2_500),
        ),
        Err(RequestAuthError::NonceReused)
    );

    let after_expiry = issuer
        .mint_challenge(bound.clone(), 3_000, 2_000, &mut entropy)
        .expect("challenge after nonce expiry");
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, after_expiry.token(), 2_000),
            &payload(after_expiry.token(), nonce, 3_000),
        ),
        Err(RequestAuthError::NonceReused)
    );
    let rollback = issuer
        .mint_challenge(bound.clone(), 3_500, 1_500, &mut entropy)
        .expect("challenge after clock rollback");
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, rollback.token(), 1_500),
            &payload(rollback.token(), nonce, 3_500),
        ),
        Err(RequestAuthError::NonceReused)
    );
}

#[test]
fn at_c08_fresh_redemptions_perform_constant_o1_io_without_stat_or_reads() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_115);
    let bound = binding(9);
    let before = shared.counts();

    for index in 0..256u64 {
        let now_ms = 1_000 + index;
        let expires_ms = now_ms + 1_000;
        let challenge = issuer
            .mint_challenge(bound.clone(), expires_ms, now_ms, &mut entropy)
            .expect("mint fresh challenge");
        let nonce = fresh_nonce(&mut entropy);
        let wire = payload(challenge.token(), nonce, expires_ms);
        authenticate(
            &mut issuer,
            &input(&bound, challenge.token(), now_ms),
            &wire,
        )
        .expect("fresh redemption succeeds with immutable NoReplace object");
    }

    let after = shared.counts();
    assert_eq!(after.stat, before.stat);
    assert_eq!(after.read_at, before.read_at);
    assert_eq!(after.publish, before.publish + 256);
    assert_eq!(after.sync_dir, before.sync_dir + 256);
}

#[test]
fn at_c08_corrupted_or_mismatched_nonce_object_fails_closed() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_116);
    let bound = binding(9);
    let first = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("first challenge");
    let nonce = fresh_nonce(&mut entropy);
    authenticate(
        &mut issuer,
        &input(&bound, first.token(), 1_000),
        &payload(first.token(), nonce, 2_000),
    )
    .expect("initial redemption");

    // Corrupt the stored immutable nonce object at the same path to verify
    // AlreadyExists reads fail closed with NonceStoreCorrupted.
    let prefix = StoragePath::parse(b"request-auth/nonce").expect("nonce prefix");
    let paths = shared
        .inner
        .borrow_mut()
        .list_prefix(&prefix, 16)
        .expect("list_prefix")
        .expect("SimFs supports list_prefix");
    assert_eq!(paths.len(), 1);
    let nonce_path = &paths[0];
    let (generation, fence) = shared
        .inner
        .borrow()
        .durable_metadata(nonce_path)
        .expect("stored nonce metadata");
    shared
        .inner
        .borrow_mut()
        .publish(
            nonce_path,
            b"corrupted-nonce-bytes",
            PublishMode::ReplaceExpected { generation, fence },
        )
        .expect("corrupt stored nonce object");

    let second = issuer
        .mint_challenge(bound.clone(), 2_000, 1_001, &mut entropy)
        .expect("second challenge");
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, second.token(), 1_001),
            &payload(second.token(), nonce, 2_000),
        ),
        Err(RequestAuthError::NonceStoreCorrupted)
    );

    // Also verify that a valid nonce entry stored under a colliding path for a
    // different (scope, nonce) fails closed with NonceStoreCorrupted.
    #[derive(Debug, Clone, Copy, Default)]
    struct ConstantHasher;
    impl ObjectHasher for ConstantHasher {
        fn digest(&self, _bytes: &[u8]) -> Digest48 {
            Digest48::from_array([0x42; 48])
        }
    }
    let colliding_storage = SharedStorage::new();
    let mut colliding_issuer = RequestAuth::new(colliding_storage, ConstantHasher);
    let c1 = colliding_issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("first colliding challenge");
    let nonce_a = fresh_nonce(&mut entropy);
    let wire_a = payload(c1.token(), nonce_a, 2_000);
    colliding_issuer
        .authenticate(
            &input(&bound, c1.token(), 1_000),
            &wire_a,
            &ProfileSet::all(),
            &wire_a,
            &SimRequestVerifier,
        )
        .expect("first nonce succeeds");

    let c2 = colliding_issuer
        .mint_challenge(bound.clone(), 2_000, 1_001, &mut entropy)
        .expect("second colliding challenge");
    let nonce_b = fresh_nonce(&mut entropy);
    let wire_b = payload(c2.token(), nonce_b, 2_000);
    assert_eq!(
        colliding_issuer.authenticate(
            &input(&bound, c2.token(), 1_001),
            &wire_b,
            &ProfileSet::all(),
            &wire_b,
            &SimRequestVerifier,
        ),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
}

#[test]
fn at04_signature_failure_writes_no_nonce_and_leaves_challenge_pending() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_109);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(challenge.token(), nonce, 2_000);
    let request_input = input(&bound, challenge.token(), 1_000);

    let before = shared.counts();
    let invalid = issuer.authenticate(
        &request_input,
        &wire,
        &ProfileSet::all(),
        &[],
        &SimRequestVerifier,
    );
    assert_eq!(
        invalid,
        Err(RequestAuthError::Signature(
            SignatureVerificationRefusal::Invalid
        ))
    );
    assert_counts_unchanged(before, shared.counts());

    authenticate(&mut issuer, &request_input, &wire)
        .expect("same challenge may retry after signature verification succeeds");
}

#[test]
fn at04_inactive_profile_writes_no_nonce_and_leaves_challenge_pending() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_111);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(challenge.token(), nonce, 2_000);
    let request_input = input(&bound, challenge.token(), 1_000);

    let before = shared.counts();
    let inactive = issuer.authenticate(
        &request_input,
        &wire,
        &ProfileSet::singleton(Profile::Default),
        &wire,
        &SimRequestVerifier,
    );
    assert!(matches!(inactive, Err(RequestAuthError::Wire(_))));
    assert_counts_unchanged(before, shared.counts());

    authenticate(&mut issuer, &request_input, &wire)
        .expect("same challenge may retry when its profile is active");
}

#[test]
fn at_c08_publish_failure_leaves_no_partial_nonce_or_consumed_challenge() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_109);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(challenge.token(), nonce, 2_000);
    let request_input = input(&bound, challenge.token(), 1_000);

    shared.inject_failure(
        SimStorageOperation::Publish,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let failed = authenticate(&mut issuer, &request_input, &wire);
    assert!(matches!(failed, Err(RequestAuthError::Storage(_))));
    assert_eq!(
        failed.expect_err("publish failure").http_status(),
        REQUEST_AUTH_UNAVAILABLE_STATUS
    );

    shared.clear_failure(SimStorageOperation::Publish);
    authenticate(&mut issuer, &request_input, &wire)
        .expect("same challenge may retry when no nonce redemption completed");
}

#[test]
fn at_c08_small_storage_read_bound_is_adapted_without_unavailable_redemption() {
    let shared = SharedStorage::new();
    let bounds = StorageBounds::new(3, DEFAULT_MAX_OBJECT_BYTES, MAX_STORAGE_PATH_BYTES)
        .expect("nonzero storage bounds");
    let bounded = BoundedStorageFs::new(shared, bounds);
    let mut issuer = RequestAuth::new(bounded, FoldHasher);
    let mut entropy = SimEntropy::new(4_113);
    let bound = binding(9);
    let first = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("first challenge");
    let nonce = fresh_nonce(&mut entropy);
    let first_wire = payload(first.token(), nonce, 2_000);
    issuer
        .authenticate(
            &input(&bound, first.token(), 1_000),
            &first_wire,
            &ProfileSet::all(),
            &first_wire,
            &SimRequestVerifier,
        )
        .expect("initial redemption");

    let second = issuer
        .mint_challenge(bound.clone(), 2_000, 1_001, &mut entropy)
        .expect("second challenge");
    let second_wire = payload(second.token(), nonce, 2_000);
    assert_eq!(
        issuer.authenticate(
            &input(&bound, second.token(), 1_002),
            &second_wire,
            &ProfileSet::all(),
            &second_wire,
            &SimRequestVerifier,
        ),
        Err(RequestAuthError::NonceReused)
    );
}

#[test]
fn at_c08_sync_failure_after_publish_can_resume_exact_retry() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_114);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(challenge.token(), nonce, 2_000);
    let request_input = input(&bound, challenge.token(), 1_000);

    shared.inject_failure(
        SimStorageOperation::SyncDir,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    let failed = authenticate(&mut issuer, &request_input, &wire);
    assert!(matches!(failed, Err(RequestAuthError::Storage(_))));

    shared.clear_failure(SimStorageOperation::SyncDir);
    let duplicate = issuer
        .mint_challenge(bound.clone(), 2_000, 1_001, &mut entropy)
        .expect("duplicate challenge");
    let before_refusal = shared.counts();
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, duplicate.token(), 1_001),
            &payload(duplicate.token(), nonce, 2_000),
        ),
        Err(RequestAuthError::NonceReused)
    );
    let after_refusal = shared.counts();
    assert_eq!(after_refusal.stat, before_refusal.stat);
    assert_eq!(after_refusal.sync_dir, before_refusal.sync_dir + 1);
    assert_eq!(after_refusal.publish, before_refusal.publish + 1);
    shared.crash();

    authenticate(&mut issuer, &request_input, &wire)
        .expect("exact retry resumes synchronization of the same published redemption");

    let fresh = issuer
        .mint_challenge(bound.clone(), 2_000, 1_001, &mut entropy)
        .expect("fresh challenge");
    let reused_wire = payload(fresh.token(), nonce, 2_000);
    assert_eq!(
        authenticate(
            &mut issuer,
            &input(&bound, fresh.token(), 1_002),
            &reused_wire
        ),
        Err(RequestAuthError::NonceReused)
    );
}

#[test]
fn at_c08_retry_cannot_claim_replacement_nonce_publication_after_crash() {
    let shared = SharedStorage::new();
    let mut first_issuer = auth(shared.clone());
    let mut second_issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_119);
    let bound = binding(9);
    let first = first_issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("first challenge");
    let nonce = fresh_nonce(&mut entropy);
    let first_wire = payload(first.token(), nonce, 2_000);
    shared.inject_failure(
        SimStorageOperation::SyncDir,
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
    );
    assert!(matches!(
        authenticate(
            &mut first_issuer,
            &input(&bound, first.token(), 1_000),
            &first_wire,
        ),
        Err(RequestAuthError::Storage(_))
    ));

    shared.clear_failure(SimStorageOperation::SyncDir);
    shared.crash();
    let replacement = second_issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("replacement challenge");
    authenticate(
        &mut second_issuer,
        &input(&bound, replacement.token(), 1_001),
        &payload(replacement.token(), nonce, 2_000),
    )
    .expect("new publication after crash");

    let before = shared.counts();
    assert_eq!(
        authenticate(
            &mut first_issuer,
            &input(&bound, first.token(), 1_002),
            &first_wire,
        ),
        Err(RequestAuthError::NonceReused)
    );
    let after = shared.counts();
    assert_eq!(after.stat, before.stat);
    assert_eq!(after.publish, before.publish + 1);
    assert_eq!(after.sync_dir, before.sync_dir + 1);
}

#[test]
fn at04_expired_challenge_is_swept_and_zero_rtt_never_uses_a_lookup() {
    let shared = SharedStorage::new();
    let mut issuer = auth(shared.clone());
    let mut entropy = SimEntropy::new(4_110);
    let bound = binding(9);
    let challenge = issuer
        .mint_challenge(bound.clone(), 2_000, 1_000, &mut entropy)
        .expect("mint");
    let nonce = fresh_nonce(&mut entropy);
    let wire = payload(challenge.token(), nonce, 2_000);

    let before = shared.counts();
    assert_eq!(
        authenticate(&mut issuer, &input(&bound, challenge.token(), 2_000), &wire),
        Err(RequestAuthError::ChallengeExpired)
    );
    assert_counts_unchanged(before, shared.counts());

    let unknown = authenticate(&mut issuer, &input(&bound, challenge.token(), 1_999), &wire);
    assert_eq!(unknown, Err(RequestAuthError::UnknownChallenge));
    assert_counts_unchanged(before, shared.counts());

    let mut early = input(&bound, [0xaa; 16], 1_000);
    early.zero_rtt = true;
    assert_eq!(
        authenticate(&mut issuer, &early, &wire),
        Err(RequestAuthError::EarlyData)
    );
    assert_counts_unchanged(before, shared.counts());
}
