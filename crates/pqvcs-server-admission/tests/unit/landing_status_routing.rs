use aws_lc_rs::digest;
use pqvcs_server_admission::delivery_predicate::VerifiedFinalityCursor;
use pqvcs_server_admission::idempotent_status::StoredStatusOutcome;
use pqvcs_server_admission::landing_status_routing::{
    decode_status_body, decode_submit_body, encode_status_body, encode_submit_body,
    route_authenticated_lookup, route_authenticated_submit, AdmissionProbe, BoundedWait,
    DurableHold, DurableRejection, HoldReason, InstalledLanding, LandingAdmissionLane,
    LandingAttemptRef, LandingRouteInput, LandingRouteOutcome, LandingRoutingError,
    LandingStatusBody, LandingStatusKind, LandingStatusLane, LandingSubmitBody,
    LANDING_STATUS_MEDIA_TYPE, LANDING_STATUS_ROUTE, LANDING_SUBMIT_ROUTE, MAX_LANDING_BODY_BYTES,
    MAX_LANDING_POLLS, MAX_LANDING_WAIT_MS,
};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_governance::request_index::{RequestIntent, RequestScope, RequestToken};
use pqvcs_server_identity::http_request::{BodyId, HashAlgorithm, HttpRequest, Method};
use pqvcs_server_identity::http_request::{Ctx, SignatureAlgorithm, SignedHeader};
use pqvcs_server_ops::group_boundary::StorageRole;
use std::collections::VecDeque;

fn cursor(domain: [u8; 16], repo_log: [u8; 16]) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain,
        repo_log,
        publication_size: 2,
        publication_root: [4; 32],
        note_digest: [5; 32],
        cut_size: 1,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![8; 48],
        },
    }
}

fn http_request(method: Method, route: &[u8], body: &[u8]) -> HttpRequest {
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![[7; 48]],
        },
        ctx: Ctx {
            domain: [1; 16],
            journal: [9; 16],
            repo: Some([3; 16]),
            target_log: [2; 16],
            policy_epoch: 4,
        },
        method,
        route: route.to_vec(),
        body: BodyId {
            algorithm: HashAlgorithm::Sha384,
            digest: digest::digest(&digest::SHA384, body).as_ref().to_vec(),
        },
        token: [5; 16],
        nonce: [6; 16],
        expires_ms: 10_000,
    }
}

fn submit_body(token: u64) -> (LandingSubmitBody, Vec<u8>) {
    let body = LandingSubmitBody::new(
        RequestToken::from_u64(token),
        b"canonical land payload".to_vec(),
        b"canonical land payload|signature".to_vec(),
    )
    .expect("valid submit body");
    let encoded = encode_submit_body(&body).expect("encode submit body");
    (body, encoded)
}

fn status_body(token: u64) -> (LandingStatusBody, Vec<u8>) {
    let body = LandingStatusBody::new(
        RequestToken::from_u64(token),
        b"canonical land payload".to_vec(),
    )
    .expect("valid status body");
    let encoded = encode_status_body(&body).expect("encode status body");
    (body, encoded)
}

struct MockAdmission {
    probes: VecDeque<AdmissionProbe>,
    finality: Option<VerifiedFinalityCursor>,
    begin_calls: usize,
    poll_calls: usize,
}

impl MockAdmission {
    fn new(probe: AdmissionProbe, finality: Option<VerifiedFinalityCursor>) -> Self {
        Self {
            probes: VecDeque::from(vec![probe]),
            finality,
            begin_calls: 0,
            poll_calls: 0,
        }
    }

    fn next_probe(&mut self) -> AdmissionProbe {
        if self.probes.len() > 1 {
            self.probes.pop_front().unwrap_or(AdmissionProbe::Pending)
        } else {
            self.probes
                .front()
                .cloned()
                .unwrap_or(AdmissionProbe::Pending)
        }
    }
}

impl LandingAdmissionLane for MockAdmission {
    fn begin_or_repeat(
        &mut self,
        _intent: &RequestIntent,
    ) -> Result<AdmissionProbe, LandingRoutingError> {
        self.begin_calls = self.begin_calls.saturating_add(1);
        Ok(self.next_probe())
    }

    fn poll(&mut self, _attempt: LandingAttemptRef) -> Result<AdmissionProbe, LandingRoutingError> {
        self.poll_calls = self.poll_calls.saturating_add(1);
        Ok(self.next_probe())
    }

    fn verified_finality(
        &mut self,
        _attempt: LandingAttemptRef,
    ) -> Result<Option<VerifiedFinalityCursor>, LandingRoutingError> {
        Ok(self.finality.clone())
    }
}

struct NoStoredOutcomes;

impl LandingStatusLane for NoStoredOutcomes {
    fn lookup_stored(
        &mut self,
        _scope: RequestScope,
        _token: RequestToken,
        _canonical_payload: &[u8],
    ) -> Result<Option<StoredStatusOutcome>, LandingRoutingError> {
        Ok(None)
    }

    fn finish_stored(
        &mut self,
        _intent: &RequestIntent,
        _completion: &InstalledLanding,
    ) -> Result<StoredStatusOutcome, LandingRoutingError> {
        Err(LandingRoutingError::StatusLane("unexpectedFinish"))
    }
}

fn route_input<'a>(
    request: &'a HttpRequest,
    entity: &'a [u8],
    wait: BoundedWait,
) -> LandingRouteInput<'a> {
    LandingRouteInput {
        request,
        entity_body: entity,
        role: StorageRole::A,
        wait,
        disconnected: false,
    }
}

// Feature: m4-server-core, Property AT-08: landing route body codecs round-trip exactly
#[test]
fn landing_positive_submit_and_status_body_codecs_are_exact() {
    let (submit, encoded_submit) = submit_body(77);
    assert_eq!(decode_submit_body(&encoded_submit), Ok(submit));
    let (status, encoded_status) = status_body(77);
    assert_eq!(decode_status_body(&encoded_status), Ok(status));
}

// Feature: m4-server-core, Property AT-C08: malformed landing bodies fail at exact positions
#[test]
fn landing_negative_malformed_body_positions_are_exact() {
    assert_eq!(
        decode_submit_body(b""),
        Err(LandingRoutingError::MalformedBody {
            kind: RecordErrorKind::Truncated,
            position: 0,
        })
    );

    let (_, mut encoded) = submit_body(78);
    let trailing_position = encoded.len();
    encoded.push(0);
    assert_eq!(
        decode_submit_body(&encoded),
        Err(LandingRoutingError::MalformedBody {
            kind: RecordErrorKind::TrailingBytes,
            position: trailing_position,
        })
    );
}

// Feature: m4-server-core, Property AT-C08: route/method/entity binding mutants fail closed
#[test]
fn landing_negative_method_route_and_body_digest_mutants_have_exact_status() {
    let (_, encoded) = submit_body(79);
    let correct = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &encoded);
    let mut admission = MockAdmission::new(AdmissionProbe::Pending, None);
    let mut outcomes = NoStoredOutcomes;
    let mut clock = || 0u64;

    let wrong_method = http_request(Method::Put, LANDING_SUBMIT_ROUTE, &encoded);
    let error = route_authenticated_submit(
        route_input(&wrong_method, &encoded, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect_err("method mutant");
    assert_eq!(error.http_status(), 405);
    assert_eq!(error.position(), Some(0));

    let wrong_route = http_request(Method::Post, b"/api/v1/other", &encoded);
    let error = route_authenticated_submit(
        route_input(&wrong_route, &encoded, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect_err("route mutant");
    assert_eq!(error.http_status(), 404);
    assert_eq!(error.position(), Some(0));

    let mut altered = encoded.clone();
    if let Some(last) = altered.last_mut() {
        *last = last.wrapping_add(1);
    }
    let error = route_authenticated_submit(
        route_input(&correct, &altered, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect_err("digest mutant");
    assert_eq!(error.http_status(), 400);
    assert_eq!(error.position(), Some(0));

    let oversized = vec![0u8; MAX_LANDING_BODY_BYTES.saturating_add(1)];
    let oversized_request = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &oversized);
    let error = route_authenticated_submit(
        route_input(&oversized_request, &oversized, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect_err("oversized entity");
    assert_eq!(error.http_status(), 413);
    assert_eq!(error.position(), Some(MAX_LANDING_BODY_BYTES));
}

// Feature: m4-server-core, Property AT-08: held submit returns exact 202 status DTO
#[test]
fn landing_positive_secret_hold_returns_exact_202_dto_without_receipt() {
    let (_, encoded) = submit_body(80);
    let request = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &encoded);
    let prefix = cursor([1; 16], [2; 16]);
    let hold =
        DurableHold::new(HoldReason::SecretDetected, b"hold-001".to_vec()).expect("valid hold");
    let mut admission = MockAdmission::new(AdmissionProbe::Held(hold), Some(prefix.clone()));
    let mut outcomes = NoStoredOutcomes;
    let mut clock = || 0u64;

    let outcome = route_authenticated_submit(
        route_input(&request, &encoded, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect("held response");
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("held route must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(response.body().status(), LandingStatusKind::Held);
    assert_eq!(response.body().status().as_str(), "held");
    assert_eq!(response.body().code(), Some("ERR_SECRET_DETECTED"));
    assert_eq!(response.body().hold_id(), Some(b"hold-001".as_slice()));
    assert_eq!(
        response.body().next().map(|next| *next.as_bytes()),
        Some(*RequestToken::from_u64(80).as_bytes())
    );
    assert_eq!(response.body().status_link(), Some(LANDING_STATUS_ROUTE));
    assert_eq!(response.body().exposed_prefix(), Some(&prefix));
    assert_eq!(response.body().land_head(), None);
    assert_eq!(response.body().promise_bytes(), None);
    assert_eq!(admission.begin_calls, 1);
    assert_eq!(admission.poll_calls, 0);
}

// Feature: m4-server-core, Property AT-08: pending bounded wait preserves exposed prefix
#[test]
fn landing_positive_bounded_wait_returns_pending_with_unchanged_exposed_prefix() {
    let (_, encoded) = submit_body(81);
    let request = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &encoded);
    let prefix = cursor([1; 16], [2; 16]);
    let mut admission = MockAdmission::new(AdmissionProbe::Pending, Some(prefix.clone()));
    let mut outcomes = NoStoredOutcomes;
    let mut times = vec![0u64, 1, 2, 3].into_iter();
    let mut clock = move || times.next().unwrap_or(3);
    let wait = BoundedWait::new(2, 8).expect("valid wait");

    let outcome = route_authenticated_submit(
        route_input(&request, &encoded, wait),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect("pending response");
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("pending route must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(response.body().status(), LandingStatusKind::Pending);
    assert_eq!(response.body().exposed_prefix(), Some(&prefix));
    assert_eq!(response.body().promise_bytes(), None);
    assert_eq!(response.body().land_head(), None);
    assert_eq!(admission.poll_calls, 1);
}

// Feature: m4-server-core, Property AT-C08: clock regression is exact and not a timeout
#[test]
fn landing_negative_clock_regression_is_exact() {
    let (_, encoded) = submit_body(82);
    let request = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &encoded);
    let mut admission = MockAdmission::new(AdmissionProbe::Pending, None);
    let mut outcomes = NoStoredOutcomes;
    let mut times = vec![5u64, 4].into_iter();
    let mut clock = move || times.next().unwrap_or(4);
    let error = route_authenticated_submit(
        route_input(&request, &encoded, BoundedWait::new(10, 1).expect("wait")),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect_err("clock regression");
    assert_eq!(
        error,
        LandingRoutingError::ClockRegression {
            previous_ms: 5,
            now_ms: 4,
        }
    );
}

// Feature: m4-server-core, Property AT-08: lookup sees durable hold without admission re-execution
#[test]
fn landing_positive_lookup_hold_is_read_only_and_exact() {
    let (_, encoded) = status_body(83);
    let request = http_request(Method::Post, LANDING_STATUS_ROUTE, &encoded);
    let hold = DurableHold::new(HoldReason::Quarantine, b"hold-002".to_vec()).expect("valid hold");
    let mut admission = MockAdmission::new(AdmissionProbe::Held(hold), None);
    let mut outcomes = NoStoredOutcomes;
    let mut clock = || 0u64;

    let outcome = route_authenticated_lookup(
        route_input(&request, &encoded, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect("lookup hold");
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("lookup must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.body().status(), LandingStatusKind::Held);
    assert_eq!(response.body().code(), Some("ERR_QUARANTINE_HELD"));
    assert_eq!(response.body().hold_id(), Some(b"hold-002".as_slice()));
    assert_eq!(response.body().promise_bytes(), None);
    assert_eq!(admission.begin_calls, 0);
}

// Feature: m4-server-core, Property AT-C08: durable rejection keeps original reason
#[test]
fn landing_negative_durable_rejection_is_not_coerced_into_receipt() {
    let (_, encoded) = submit_body(84);
    let request = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &encoded);
    let rejection = DurableRejection::new("ERR_REVIEW_REQUIRED", 403).expect("valid rejection");
    let mut admission = MockAdmission::new(AdmissionProbe::Rejected(rejection), None);
    let mut outcomes = NoStoredOutcomes;
    let mut clock = || 0u64;

    let outcome = route_authenticated_submit(
        route_input(&request, &encoded, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect("rejection response");
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("rejection must respond");
    };
    assert_eq!(response.http_status(), 403);
    assert_eq!(response.body().status(), LandingStatusKind::Rejected);
    assert_eq!(response.body().code(), Some("ERR_REVIEW_REQUIRED"));
    assert_eq!(response.body().promise_bytes(), None);
}

#[test]
fn landing_negative_wait_caps_and_scope_mismatch_are_refused() {
    assert_eq!(
        BoundedWait::new(MAX_LANDING_WAIT_MS.saturating_add(1), 0),
        Err(LandingRoutingError::WaitBudgetExceeded("maxWaitMs"))
    );
    assert_eq!(
        BoundedWait::new(0, MAX_LANDING_POLLS.saturating_add(1)),
        Err(LandingRoutingError::WaitBudgetExceeded("maxPolls"))
    );

    let (_, encoded) = submit_body(85);
    let request = http_request(Method::Post, LANDING_SUBMIT_ROUTE, &encoded);
    let wrong_prefix = cursor([99; 16], [2; 16]);
    let mut admission = MockAdmission::new(AdmissionProbe::Pending, Some(wrong_prefix));
    let mut outcomes = NoStoredOutcomes;
    let mut clock = || 0u64;
    let error = route_authenticated_submit(
        route_input(&request, &encoded, BoundedWait::none()),
        &mut admission,
        &mut outcomes,
        &mut clock,
    )
    .expect_err("wrong finality scope");
    assert_eq!(error, LandingRoutingError::ScopeMismatch("finality.domain"));
}
