//! Task 4.10 landing/status routing integration with task-3.7 stored outcomes.
//! Feature: m4-server-core, AT-08 / AT-C08, requirements 14.3 / 14.7.

use std::collections::VecDeque;

use aws_lc_rs::digest;
use pqvcs_server_core::config::Profile;
use pqvcs_server_core::delivery_predicate::VerifiedFinalityCursor;
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    GroupInstallInput, GroupInstaller, GroupPaths, JournalRootVerifier, MerkleFrontier,
    Rfc9162FrontierVerifier,
};
use pqvcs_server_core::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_core::landing_status_routing::{
    encode_status_body, encode_submit_body, map_status_lane_error, route_authenticated_lookup,
    route_authenticated_submit, AdmissionProbe, BoundedWait, DurableHold, HoldReason,
    InstalledLanding, LandingAttemptRef, LandingRouteInput, LandingRouteOutcome,
    LandingRoutingError, LandingStatusBody, LandingStatusKind, LandingStatusLane,
    LandingSubmitBody, LANDING_STATUS_MEDIA_TYPE, LANDING_STATUS_ROUTE, LANDING_SUBMIT_ROUTE,
};
use pqvcs_server_core::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::status_mapping::{
    cli_result_for_landing_response, cli_result_for_offline_verification, cli_result_for_transient,
    public_http_error_for_transient, BoundedRetryAfter, CliNextAction, OfflineUnverifiedCause,
    OfflineVerificationOutcome, TransientFailure, TransientKind, CLI_EXIT_HELD_QUARANTINE,
    CLI_EXIT_SECRET, CLI_EXIT_SUCCESS, CLI_EXIT_TRANSIENT, CLI_EXIT_UNVERIFIED,
    PUBLIC_UNVERIFIED_CODE,
};
use pqvcs_server_core::{
    CasStore, IdempotentStatusError, IdempotentStatusIndex, RequestIndex, RequestIntent,
    RequestScope, RequestToken, StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};

use crate::common::{root_of, scope, FoldHasher};
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

fn bootstrap_fs(role: StorageRole) -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, role, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

struct Rfc9162Roots(Rfc9162FrontierVerifier);

impl Default for Rfc9162Roots {
    fn default() -> Self {
        Self(Rfc9162FrontierVerifier::new(NativeHash::Sha384))
    }
}

impl JournalRootVerifier for Rfc9162Roots {
    fn reset(&mut self) {
        self.0.reset();
    }

    fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
        self.0.restore_frontier(frontier)
    }

    fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
        self.0.snapshot_frontier()
    }

    fn add_frame(&mut self, position: u64, payload: &[u8]) {
        self.0.add_frame(position, payload);
    }

    fn root(&self) -> Option<Vec<u8>> {
        self.0.root()
    }
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

fn group_input(role: StorageRole, payloads: &[&[u8]]) -> GroupInstallInput {
    assert!(!payloads.is_empty());
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: role
            .header_len()
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    GroupInstallInput::new(
        Descriptor {
            old: Tuple {
                count: 0,
                end: role.header_len(),
                root: vec![0; 48],
            },
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

fn make_installer(fs: SimFs, role: StorageRole) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        role,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

fn installed_group(role: StorageRole) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let input = group_input(role, &[b"genesis payload", b"first land payload"]);
    let mut installer = make_installer(bootstrap_fs(role), role);
    installer.install(&input).expect("install test group");
    (installer, input)
}

fn status_index(storage: SimStorageFs) -> IdempotentStatusIndex<SimStorageFs, FoldHasher> {
    IdempotentStatusIndex::new(RequestIndex::new(CasStore::new(storage, FoldHasher)))
}

fn covering_cursor(scope: RequestScope, tuple: &Tuple) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain: *scope.domain(),
        repo_log: *scope.repo_log(),
        publication_size: 2,
        publication_root: [4; 32],
        note_digest: [5; 32],
        cut_size: tuple.count,
        cut_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: tuple.root.clone(),
        },
    }
}

fn http_request(scope: RequestScope, route: &[u8], body: &[u8]) -> HttpRequest {
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![[7; 48]],
        },
        ctx: Ctx {
            domain: *scope.domain(),
            journal: [9; 16],
            repo: Some(*scope.repo_id()),
            target_log: *scope.repo_log(),
            policy_epoch: 4,
        },
        method: Method::Post,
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

fn submit_wire(token: u64, canonical: &[u8], signed: &[u8]) -> (LandingSubmitBody, Vec<u8>) {
    let body = LandingSubmitBody::new(
        RequestToken::from_u64(token),
        canonical.to_vec(),
        signed.to_vec(),
    )
    .expect("valid submit body");
    let encoded = encode_submit_body(&body).expect("encode submit");
    (body, encoded)
}

fn status_wire(token: u64, canonical: &[u8]) -> (LandingStatusBody, Vec<u8>) {
    let body = LandingStatusBody::new(RequestToken::from_u64(token), canonical.to_vec())
        .expect("valid status body");
    let encoded = encode_status_body(&body).expect("encode status");
    (body, encoded)
}

fn route_input<'a>(
    request: &'a HttpRequest,
    entity: &'a [u8],
    role: StorageRole,
    disconnected: bool,
) -> LandingRouteInput<'a> {
    LandingRouteInput {
        request,
        entity_body: entity,
        role,
        wait: BoundedWait::none(),
        disconnected,
    }
}

struct RealStatusLane<'a> {
    index: &'a mut IdempotentStatusIndex<SimStorageFs, FoldHasher>,
    installer: &'a mut GroupInstaller<SimFs, Rfc9162Roots>,
}

fn status_lane_error(error: IdempotentStatusError) -> LandingRoutingError {
    let code = error.code();
    match error {
        IdempotentStatusError::Index(domain) => map_status_lane_error(&domain),
        _ => LandingRoutingError::StatusLane(code),
    }
}

impl LandingStatusLane for RealStatusLane<'_> {
    fn lookup_stored(
        &mut self,
        scope: RequestScope,
        token: RequestToken,
        canonical_payload: &[u8],
    ) -> Result<Option<pqvcs_server_core::StoredStatusOutcome>, LandingRoutingError> {
        self.index
            .lookup_outcome(self.installer, scope, token, canonical_payload)
            .map_err(status_lane_error)
    }

    fn finish_stored(
        &mut self,
        intent: &RequestIntent,
        completion: &InstalledLanding,
    ) -> Result<pqvcs_server_core::StoredStatusOutcome, LandingRoutingError> {
        self.index
            .finish_outcome(
                self.installer,
                intent,
                completion.group(),
                completion.response_bytes(),
            )
            .map(|outcome| outcome.stored().clone())
            .map_err(status_lane_error)
    }
}

struct ScriptedAdmission {
    probes: VecDeque<AdmissionProbe>,
    finality: Option<VerifiedFinalityCursor>,
    begin_calls: usize,
    poll_calls: usize,
}

impl ScriptedAdmission {
    fn new(probe: AdmissionProbe, finality: Option<VerifiedFinalityCursor>) -> Self {
        Self {
            probes: VecDeque::from(vec![probe]),
            finality,
            begin_calls: 0,
            poll_calls: 0,
        }
    }

    fn next_probe(&mut self) -> AdmissionProbe {
        self.probes.pop_front().unwrap_or(AdmissionProbe::Pending)
    }
}

impl pqvcs_server_core::landing_status_routing::LandingAdmissionLane for ScriptedAdmission {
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

// Feature: m4-server-core, Property AT-08: disconnect then exact retry returns first stored bytes
#[test]
fn at08_positive_disconnect_retry_does_not_reexecute_or_manufacture_second_receipt() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(61);
    let token = 301;
    let canonical = b"canonical land payload for disconnect";
    let (_, encoded) = submit_wire(token, canonical, b"canonical|first-signature");
    let request = http_request(scope, LANDING_SUBMIT_ROUTE, &encoded);
    let exact_response = b"first-exact-internal-response".to_vec();
    let cursor = covering_cursor(scope, &group.descriptor().new);
    let completion = InstalledLanding::new(group.clone(), exact_response.clone())
        .expect("valid installed completion");
    let mut admission = ScriptedAdmission::new(
        AdmissionProbe::Completed(Box::new(completion)),
        Some(cursor.clone()),
    );

    let disconnected = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, true),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("disconnected submit")
    };
    assert!(matches!(
        disconnected,
        LandingRouteOutcome::Disconnected { .. }
    ));
    assert_eq!(admission.begin_calls, 1);

    let replayed = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("exact retry")
    };
    assert_eq!(admission.begin_calls, 1);
    let LandingRouteOutcome::Respond(response) = replayed else {
        panic!("exact retry must respond");
    };
    assert_eq!(response.http_status(), 200);
    assert_eq!(response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(
        response.body().status(),
        LandingStatusKind::WitnessFinalized
    );
    assert_eq!(
        response.body().promise_bytes(),
        Some(exact_response.as_slice())
    );
    assert_eq!(response.body().exposed_prefix(), Some(&cursor));
    assert_eq!(response.body().land_head(), Some(&group.descriptor().new));
}

// Feature: m4-server-core, Property AT-08: native-B exposes promise only after covering finality
#[test]
fn at08_positive_native_b_pending_then_final_lookup_has_exact_media_and_prefix() {
    let role = StorageRole::B;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(71);
    let token = 302;
    let canonical = b"canonical land payload for native B";
    let (_, submit_encoded) = submit_wire(token, canonical, b"canonical|signature-B");
    let submit_request = http_request(scope, LANDING_SUBMIT_ROUTE, &submit_encoded);
    let exact_response = b"native-b-exact-response".to_vec();
    let completion = InstalledLanding::new(group.clone(), exact_response.clone())
        .expect("valid installed completion");
    let mut admission =
        ScriptedAdmission::new(AdmissionProbe::Completed(Box::new(completion)), None);

    let pending = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&submit_request, &submit_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("native-B pending submit")
    };
    let LandingRouteOutcome::Respond(pending_response) = pending else {
        panic!("native-B submit must produce pending response");
    };
    assert_eq!(pending_response.http_status(), 202);
    assert_eq!(pending_response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(pending_response.body().status(), LandingStatusKind::Pending);
    assert_eq!(pending_response.body().promise_bytes(), None);
    assert_eq!(pending_response.body().land_head(), None);
    assert_eq!(pending_response.body().exposed_prefix(), None);

    let cursor = covering_cursor(scope, &group.descriptor().new);
    admission.finality = Some(cursor.clone());
    let (_, lookup_encoded) = status_wire(token, canonical);
    let lookup_request = http_request(scope, LANDING_STATUS_ROUTE, &lookup_encoded);
    let final_lookup = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("final native-B lookup")
    };
    let LandingRouteOutcome::Respond(final_response) = final_lookup else {
        panic!("final lookup must respond");
    };
    assert_eq!(final_response.http_status(), 200);
    assert_eq!(final_response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(
        final_response.body().status(),
        LandingStatusKind::WitnessFinalized
    );
    assert_eq!(
        final_response.body().promise_bytes(),
        Some(exact_response.as_slice())
    );
    assert_eq!(final_response.body().exposed_prefix(), Some(&cursor));

    let repeat_lookup = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("repeat final lookup")
    };
    assert_eq!(repeat_lookup, LandingRouteOutcome::Respond(final_response));
}

// Feature: m4-server-core, Property AT-C08: lookup completion without stored outcome stays pending
#[test]
fn at08_atc08_negative_lookup_never_manufactures_receipt_outside_status_lane() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(81);
    let token = 303;
    let canonical = b"canonical lookup-only payload";
    let completion = InstalledLanding::new(group.clone(), b"uncached-candidate".to_vec())
        .expect("valid completion");
    let mut admission =
        ScriptedAdmission::new(AdmissionProbe::Completed(Box::new(completion)), None);
    let (_, lookup_encoded) = status_wire(token, canonical);
    let lookup_request = http_request(scope, LANDING_STATUS_ROUTE, &lookup_encoded);

    let outcome = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("lookup pending")
    };
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("lookup must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.body().status(), LandingStatusKind::Pending);
    assert_eq!(response.body().promise_bytes(), None);
    let lookup_cli =
        cli_result_for_landing_response(&response).expect("pending lookup CLI projection");
    assert!(!lookup_cli.ok());
    assert_eq!(lookup_cli.exit_code(), CLI_EXIT_TRANSIENT);
    assert_eq!(admission.begin_calls, 0);

    let absent = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(token),
            canonical,
        )
        .expect("read-only lookup state");
    assert!(absent.is_none());
}

// Feature: m4-server-core, Property AT-C08: token payload mismatch is 422 and durable bytes unchanged
#[test]
fn at08_atc08_negative_token_payload_mutant_is_422_with_unchanged_durable_state() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(91);
    let token = 304;
    let canonical = b"original canonical payload";
    let original_intent = RequestIntent::new(
        scope,
        RequestToken::from_u64(token),
        canonical.to_vec(),
        b"original signed intent".to_vec(),
    )
    .expect("original intent");
    let original_response = b"original durable response".to_vec();
    let stored = status
        .finish_outcome(&mut installer, &original_intent, &group, &original_response)
        .expect("store original outcome")
        .stored()
        .clone();
    let original_record_digest = stored.record_digest();

    let (_, lookup_encoded) = status_wire(token, b"different canonical payload");
    let lookup_request = http_request(scope, LANDING_STATUS_ROUTE, &lookup_encoded);
    let completion =
        InstalledLanding::new(group.clone(), b"replacement".to_vec()).expect("valid completion");
    let mut admission =
        ScriptedAdmission::new(AdmissionProbe::Completed(Box::new(completion)), None);
    let error = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect_err("different payload for reused token")
    };
    assert_eq!(error, LandingRoutingError::TokenPayloadMismatch);
    assert_eq!(error.http_status(), 422);

    let unchanged = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(token),
            canonical,
        )
        .expect("original outcome remains readable")
        .expect("original outcome exists");
    assert_eq!(unchanged.record_digest(), original_record_digest);
    assert_eq!(unchanged.response_bytes(), original_response.as_slice());
}

fn submit_response_once(
    probe: AdmissionProbe,
) -> Box<pqvcs_server_core::landing_status_routing::LandingHttpResponse> {
    let role = StorageRole::A;
    let (mut installer, _group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(111);
    let token = 401;
    let canonical = b"canonical status mapping payload";
    let (_, encoded) = submit_wire(token, canonical, b"canonical|status-mapping-signature");
    let request = http_request(scope, LANDING_SUBMIT_ROUTE, &encoded);
    let mut admission = ScriptedAdmission::new(probe, None);
    let outcome = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("status mapping submit")
    };
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("status mapping submit must respond");
    };
    response
}

// Feature: m4-server-core, Property AT-C08: durable held 202 maps exact continuation, no receipt, CLI 4, exact retry
#[test]
fn atc08_positive_quarantine_hold_maps_202_cli_four_and_retries_same_hold() {
    let role = StorageRole::A;
    let (mut installer, _group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(121);
    let token = 402;
    let canonical = b"canonical held mapping payload";
    let (_, encoded) = submit_wire(token, canonical, b"canonical|held-signature");
    let request = http_request(scope, LANDING_SUBMIT_ROUTE, &encoded);
    let hold = DurableHold::new(HoldReason::Quarantine, b"hold-quarantine-1".to_vec())
        .expect("valid hold");
    let mut admission = ScriptedAdmission::new(AdmissionProbe::Held(hold.clone()), None);
    admission
        .probes
        .push_back(AdmissionProbe::Held(hold.clone()));

    let first = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("first held submit")
    };
    let retry = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("exact held retry")
    };
    assert_eq!(retry, first);
    let LandingRouteOutcome::Respond(response) = first else {
        panic!("held submit must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(
        LANDING_STATUS_MEDIA_TYPE,
        "application/vnd.pqvcs.land-status+json"
    );
    assert_eq!(response.body().status(), LandingStatusKind::Held);
    assert_eq!(response.body().code(), Some("ERR_QUARANTINE_HELD"));
    assert_eq!(response.body().hold_id(), Some(hold.hold_id()));
    assert!(response.body().next().is_some());
    assert_eq!(response.body().status_link(), Some(LANDING_STATUS_ROUTE));
    assert_eq!(response.body().promise_bytes(), None);
    assert_eq!(response.body().land_head(), None);

    let cli = cli_result_for_landing_response(&response).expect("held CLI projection");
    assert!(!cli.ok());
    assert_eq!(cli.status(), Some(LandingStatusKind::Held));
    assert_eq!(cli.code(), Some("ERR_QUARANTINE_HELD"));
    assert_eq!(cli.exit_code(), CLI_EXIT_HELD_QUARANTINE);
    let CliNextAction::PollStatus { next, status_link } = cli.next_action() else {
        panic!("held result must poll its authorized status link");
    };
    assert_eq!(Some(*next), response.body().next());
    assert_eq!(status_link.as_slice(), LANDING_STATUS_ROUTE);
}

// Feature: m4-server-core, Property AT-C08: secret hold and pending non-final statuses have distinct exact exits
#[test]
fn atc08_positive_secret_hold_exit_eight_pending_exit_six_and_no_receipt() {
    let secret_hold = DurableHold::new(HoldReason::SecretDetected, b"hold-secret-1".to_vec())
        .expect("valid secret hold");
    let secret = submit_response_once(AdmissionProbe::Held(secret_hold));
    assert_eq!(secret.http_status(), 202);
    assert_eq!(secret.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(secret.body().code(), Some("ERR_SECRET_DETECTED"));
    assert_eq!(secret.body().promise_bytes(), None);
    let secret_cli = cli_result_for_landing_response(&secret).expect("secret CLI projection");
    assert!(!secret_cli.ok());
    assert_eq!(secret_cli.exit_code(), CLI_EXIT_SECRET);
    assert_eq!(secret_cli.code(), Some("ERR_SECRET_DETECTED"));

    let pending = submit_response_once(AdmissionProbe::Pending);
    assert_eq!(pending.http_status(), 202);
    assert_eq!(pending.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(pending.body().status(), LandingStatusKind::Pending);
    assert_eq!(pending.body().promise_bytes(), None);
    assert!(pending.body().next().is_some());
    assert_eq!(pending.body().status_link(), Some(LANDING_STATUS_ROUTE));
    let pending_cli = cli_result_for_landing_response(&pending).expect("pending CLI projection");
    assert!(!pending_cli.ok());
    assert_eq!(pending_cli.exit_code(), CLI_EXIT_TRANSIENT);
    assert_eq!(pending_cli.code(), None);
    assert!(matches!(
        pending_cli.next_action(),
        CliNextAction::PollStatus { .. }
    ));
}

// Feature: m4-server-core, Property AT-C08: final receipt success is separate from proof, hold and auth outcomes
#[test]
fn atc08_positive_final_cli_success_never_collapses_with_unverified_or_transient() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(131);
    let token = 403;
    let canonical = b"canonical final mapping payload";
    let (_, encoded) = submit_wire(token, canonical, b"canonical|final-signature");
    let request = http_request(scope, LANDING_SUBMIT_ROUTE, &encoded);
    let cursor = covering_cursor(scope, &group.descriptor().new);
    let completion = InstalledLanding::new(group.clone(), b"final-exact-response".to_vec())
        .expect("valid final completion");
    let mut admission = ScriptedAdmission::new(
        AdmissionProbe::Completed(Box::new(completion)),
        Some(cursor.clone()),
    );
    let outcome = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("final submit")
    };
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("final submit must respond");
    };
    assert_eq!(response.http_status(), 200);
    assert!(response.body().promise_bytes().is_some());
    let final_cli = cli_result_for_landing_response(&response).expect("final CLI projection");
    assert!(final_cli.ok());
    assert_eq!(final_cli.exit_code(), CLI_EXIT_SUCCESS);

    for cause in [
        OfflineUnverifiedCause::MissingProof,
        OfflineUnverifiedCause::InvalidProof,
        OfflineUnverifiedCause::RequiredWitnessMissing,
        OfflineUnverifiedCause::AssuranceNotEstablished,
    ] {
        let unverified =
            cli_result_for_offline_verification(&OfflineVerificationOutcome::Unverified {
                cause,
                pinned_prefix: Some(cursor.clone()),
            });
        assert!(!unverified.ok());
        assert_eq!(unverified.exit_code(), CLI_EXIT_UNVERIFIED);
        assert_eq!(unverified.code(), Some(PUBLIC_UNVERIFIED_CODE));
        assert_eq!(unverified.verified_prefix(), Some(&cursor));
        assert_ne!(unverified.exit_code(), final_cli.exit_code());
    }

    let retry = BoundedRetryAfter::new(125).expect("bounded retry");
    for (kind, expected_http) in [
        (TransientKind::Transport, 503),
        (TransientKind::WritesAwaitingFreshEvidence, 503),
        (TransientKind::Overload, 429),
    ] {
        let failure = TransientFailure::new(kind, "ERR_TIMEOUT", retry).expect("typed transient");
        let transient_cli = cli_result_for_transient(failure);
        assert!(!transient_cli.ok());
        assert_eq!(transient_cli.exit_code(), CLI_EXIT_TRANSIENT);
        assert_ne!(transient_cli.code(), Some(PUBLIC_UNVERIFIED_CODE));
        let http = public_http_error_for_transient(failure);
        assert_eq!(http.http_status(), expected_http);
        assert_eq!(http.retry_after_ms(), Some(retry));
    }
}

// Feature: m4-server-core, Property AT-C08: held lookup succeeds as a status read without implying land success
#[test]
fn atc08_positive_held_lookup_is_successful_status_read_but_nonfinal_cli() {
    let role = StorageRole::A;
    let (mut installer, _group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(141);
    let token = 404;
    let canonical = b"canonical held lookup payload";
    let (_, encoded) = status_wire(token, canonical);
    let request = http_request(scope, LANDING_STATUS_ROUTE, &encoded);
    let hold = DurableHold::new(HoldReason::Quarantine, b"hold-lookup-1".to_vec())
        .expect("valid lookup hold");
    let mut admission = ScriptedAdmission::new(AdmissionProbe::Held(hold.clone()), None);

    let outcome = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("held lookup")
    };
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("held lookup must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.body().status(), LandingStatusKind::Held);
    assert_eq!(response.body().code(), Some("ERR_QUARANTINE_HELD"));
    assert_eq!(response.body().hold_id(), Some(hold.hold_id()));
    assert_eq!(response.body().promise_bytes(), None);
    assert_eq!(admission.poll_calls, 1);

    let cli = cli_result_for_landing_response(&response).expect("held lookup CLI projection");
    assert!(!cli.ok());
    assert_eq!(cli.exit_code(), CLI_EXIT_HELD_QUARANTINE);
    assert_eq!(cli.code(), Some("ERR_QUARANTINE_HELD"));
}
