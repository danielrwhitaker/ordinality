//! M8-1.5 scoped service admission tests. All facts are generated fixtures;
//! no external tenant data or production approval is present.

use std::collections::BTreeSet;

use pqvcs_hosted_service::admission::{
    g1_signature_message, tenant_consent_message, ControlCredential, FixtureControlDomain,
    PinnedApprovalKeys, ScopedAdmissionRequest, ScopedServiceAdmission, ServiceAdmissionError,
    SignedRevisionInputs,
};
use pqvcs_kernel_primitives::crypto::{KeyPair, Profile};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedOperation, HostedRequestId, HostedScopeService,
};
use pqvcs_server_ops::hosted_terms::{
    ExternalAdmissionError, ExternalApprovalV1, ExternalTermsV1, G1Signature, G2Disposition,
    RolloutAuthority, TenantConsent,
};
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, TransferChoices, TransferKind,
};

const BUILD: [u8; 48] = [5; 48];
const ADMIN: [u8; 16] = [10; 16];
const CLIENT: [u8; 16] = [11; 16];

fn domain() -> FixtureControlDomain {
    FixtureControlDomain::new([42; 16]).unwrap()
}

fn scope_with_target(target: &[u8]) -> HostedScope {
    HostedScope::new(
        [1; 16],
        HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec()).unwrap(),
        [3; 16],
        [4; 16],
        target.to_vec(),
    )
    .unwrap()
}

fn scope() -> HostedScope {
    scope_with_target(b"refs/heads/main")
}

fn terms_for(scope: HostedScope) -> ExternalTermsV1 {
    ExternalTermsV1 {
        tenant_id: [9; 16],
        environment: b"production".to_vec(),
        cohort: b"fixture-cohort".to_vec(),
        scope,
        revision: 1,
        predecessor_digest: [0; 48],
        effective_start_ms: 10,
        effective_end_ms: 1000,
        allowed_data_classes: BTreeSet::from([EvidenceClass::EnrollmentMetadata]),
        excluded_data_classes: BTreeSet::new(),
        locations: vec![b"local-fixture".to_vec()],
        custodians: vec![b"custody-a".to_vec(), b"custody-b".to_vec()],
        key_policy: b"separate scoped keys".to_vec(),
        backup_policy: b"independent backup custody".to_vec(),
        operator_independence: b"verified failure domains".to_vec(),
        limits: b"bounded".to_vec(),
        abuse_rules: b"stop on abuse".to_vec(),
        retention_ms: 100,
        cancellation_export_ms: 50,
        purge_lag_ms: 10,
        backup_deadline_ms: 20,
        permitted_residual_markers: vec![b"deletion-marker".to_vec()],
        recovery_targets: vec![b"rpo-zero".to_vec()],
        incident_owner: b"owner".to_vec(),
        incident_contact: b"contact".to_vec(),
        notification_deadline_ms: 10,
        escalation_deadline_ms: 20,
        legal_review: b"review".to_vec(),
        permitted_claims: b"claims".to_vec(),
        continue_criteria: b"continue".to_vec(),
        revise_criteria: b"revise".to_vec(),
        stop_criteria: b"stop".to_vec(),
    }
}

fn terms() -> ExternalTermsV1 {
    terms_for(scope())
}

fn signature_for(terms: &ExternalTermsV1, seed: u8) -> G1Signature {
    G1Signature {
        signer_identity: vec![seed],
        signer_key_id: [seed; 48],
        signed_terms_digest: terms.digest().unwrap(),
        signature: vec![seed; 4],
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}

fn approval_for(terms: &ExternalTermsV1) -> ExternalApprovalV1 {
    ExternalApprovalV1 {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        terms_digest: terms.digest().unwrap(),
        founder: signature_for(terms, 1),
        operations: signature_for(terms, 2),
        legal: signature_for(terms, 3),
        tenant_consent: TenantConsent {
            tenant_id: terms.tenant_id,
            revision: terms.revision,
            accepted_at_ms: 11,
            accepted_terms_digest: terms.digest().unwrap(),
            accepted: true,
            signature_valid: true,
            exact_scope: true,
            signature: vec![4],
        },
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest: terms.digest().unwrap(),
            build_digest: BUILD,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 10,
        expires_at_ms: 100,
        revoked_at_ms: None,
    }
}

fn inputs_for(
    terms: &ExternalTermsV1,
    approval: &ExternalApprovalV1,
) -> (Vec<u8>, Vec<u8>, SignedRevisionInputs) {
    let terms_bytes = terms.encode_vec().unwrap();
    let approval_bytes = approval.encode_vec().unwrap();
    let inputs = SignedRevisionInputs::decode(&terms_bytes, &approval_bytes).unwrap();
    (terms_bytes, approval_bytes, inputs)
}

fn valid_inputs() -> SignedRevisionInputs {
    let terms = terms();
    let approval = approval_for(&terms);
    inputs_for(&terms, &approval).2
}

fn enroll_fixture(service: &mut HostedScopeService, scope: &HostedScope, request_id: &[u8]) {
    let requested = BTreeSet::from([HostedGrant::Exporter, HostedGrant::RetentionAdministrator]);
    let preview = EnrollmentPreview::new(
        scope.clone(),
        [7; 48],
        requested,
        TransferChoices::none().with(TransferKind::EvidenceRetention),
        BTreeSet::from([
            EvidenceClass::EnrollmentMetadata,
            EvidenceClass::AcceptedProofBytes,
        ]),
        RetentionTerms {
            retention_ms: 100,
            cancellation_export_ms: 50,
        },
        [8; 48],
    )
    .unwrap();
    let outcome = service
        .enroll(
            &HostedRequestId::new(request_id.to_vec()).unwrap(),
            preview,
            vec![
                (ADMIN, BTreeSet::from([HostedGrant::RetentionAdministrator])),
                (CLIENT, BTreeSet::from([HostedGrant::Exporter])),
            ],
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));
}

fn service_for(scope: &HostedScope) -> HostedScopeService {
    let mut service = HostedScopeService::new();
    enroll_fixture(&mut service, scope, b"enroll-fixture");
    service
}

fn request<'a>(
    inputs: &SignedRevisionInputs,
    scope: &'a HostedScope,
    revoked: &'a BTreeSet<[u8; 48]>,
    credential: ControlCredential,
) -> ScopedAdmissionRequest<'a> {
    ScopedAdmissionRequest {
        credential,
        caller: HostedCaller::enrolled(scope.team_id, CLIENT),
        scope,
        operation: HostedOperation::ExportEvidence,
        tenant_id: inputs.terms().tenant_id,
        terms_revision: inputs.revision(),
        terms_digest: Some(inputs.terms_digest()),
        build_digest: Some(BUILD),
        trusted_time: Some(TimeIntervalMs::new(20, 20).unwrap()),
        revoked_signer_keys: revoked,
    }
}

fn control(inputs: &SignedRevisionInputs) -> ScopedServiceAdmission {
    ScopedServiceAdmission::isolated_fixture_control(inputs.clone(), domain())
}

fn deny(
    admission: &ScopedServiceAdmission,
    service: &HostedScopeService,
    request: ScopedAdmissionRequest<'_>,
) -> ServiceAdmissionError {
    let mut loaded = false;
    match admission.admit_scoped_operation(service, request, || {
        loaded = true;
    }) {
        Ok(_) => panic!("payload was admitted unexpectedly"),
        Err(error) => {
            assert!(!loaded, "payload loader ran after denial");
            error
        }
    }
}

fn deny_with_approval(approval: &ExternalApprovalV1, expected: ServiceAdmissionError) {
    let terms = terms();
    let (_, _, inputs) = inputs_for(&terms, approval);
    let admission = control(&inputs);
    let service = service_for(&terms.scope);
    let revoked = BTreeSet::new();
    let credential = ControlCredential::IsolatedFixture(domain());
    let request = request(&inputs, &terms.scope, &revoked, credential);
    assert_eq!(deny(&admission, &service, request), expected);
}

#[test]
fn m8_admission_signed_revision_inputs_are_canonical_and_bound() {
    let terms = terms();
    let approval = approval_for(&terms);
    let (terms_bytes, approval_bytes, inputs) = inputs_for(&terms, &approval);
    assert_eq!(inputs.terms_bytes(), terms_bytes.as_slice());
    assert_eq!(inputs.approval_bytes(), approval_bytes.as_slice());
    assert_eq!(inputs.terms_digest(), terms.digest().unwrap());
    assert_eq!(inputs.revision(), terms.revision);
    assert_eq!(
        SignedRevisionInputs::decode(&[], &approval_bytes).unwrap_err(),
        ServiceAdmissionError::MalformedTermsInput
    );
    assert_eq!(
        SignedRevisionInputs::decode(&terms_bytes, &[]).unwrap_err(),
        ServiceAdmissionError::MalformedApprovalInput
    );

    let mut bad_terms = terms_bytes.clone();
    bad_terms[0] ^= 1;
    assert_eq!(
        SignedRevisionInputs::decode(&bad_terms, &approval_bytes).unwrap_err(),
        ServiceAdmissionError::MalformedTermsInput
    );
    let mut trailing_approval = approval_bytes.clone();
    trailing_approval.push(0);
    assert_eq!(
        SignedRevisionInputs::decode(&terms_bytes, &trailing_approval).unwrap_err(),
        ServiceAdmissionError::MalformedApprovalInput
    );
    let mut stale_approval = approval;
    stale_approval.revision += 1;
    let stale_bytes = stale_approval.encode_vec().unwrap();
    assert_eq!(
        SignedRevisionInputs::decode(&terms_bytes, &stale_bytes).unwrap_err(),
        ServiceAdmissionError::RevisionInputMismatch
    );
}

#[test]
fn m8_admission_missing_checklist_terms_never_reach_dispatch() {
    let mutations: Vec<fn(&mut ExternalTermsV1)> = vec![
        |terms| terms.environment.clear(),
        |terms| terms.cohort.clear(),
        |terms| terms.revision = 0,
        |terms| terms.effective_start_ms = terms.effective_end_ms,
        |terms| terms.predecessor_digest[0] = 1,
        |terms| terms.allowed_data_classes.clear(),
        |terms| {
            terms
                .excluded_data_classes
                .insert(EvidenceClass::EnrollmentMetadata);
        },
        |terms| terms.locations.clear(),
        |terms| terms.custodians.clear(),
        |terms| terms.key_policy.clear(),
        |terms| terms.backup_policy.clear(),
        |terms| terms.operator_independence.clear(),
        |terms| terms.operator_independence = b"placeholder evidence".to_vec(),
        |terms| terms.limits.clear(),
        |terms| terms.abuse_rules.clear(),
        |terms| terms.retention_ms = 0,
        |terms| terms.cancellation_export_ms = 0,
        |terms| terms.purge_lag_ms = 0,
        |terms| terms.backup_deadline_ms = 0,
        |terms| terms.permitted_residual_markers.clear(),
        |terms| terms.recovery_targets.clear(),
        |terms| terms.incident_owner.clear(),
        |terms| terms.incident_contact.clear(),
        |terms| terms.notification_deadline_ms = 0,
        |terms| terms.escalation_deadline_ms = 0,
        |terms| terms.legal_review.clear(),
        |terms| terms.permitted_claims.clear(),
        |terms| terms.continue_criteria.clear(),
        |terms| terms.revise_criteria.clear(),
        |terms| terms.stop_criteria.clear(),
    ];
    for mutate in mutations {
        let mut bad_terms = terms();
        mutate(&mut bad_terms);
        let approval = approval_for(&bad_terms);
        let terms_bytes = bad_terms.encode_vec().unwrap();
        let approval_bytes = approval.encode_vec().unwrap();
        assert_eq!(
            SignedRevisionInputs::decode(&terms_bytes, &approval_bytes).unwrap_err(),
            ServiceAdmissionError::MalformedTermsInput
        );
    }
}

#[test]
fn m8_admission_positive_is_only_isolated_fixture_control() {
    let inputs = valid_inputs();
    let admission = control(&inputs);
    let service = service_for(&inputs.terms().scope);
    let revoked = BTreeSet::new();
    let credential = ControlCredential::IsolatedFixture(domain());
    let mut loads = 0;
    let admitted = admission
        .admit_scoped_operation(
            &service,
            request(&inputs, &inputs.terms().scope, &revoked, credential),
            || {
                loads += 1;
                b"fixture-payload".to_vec()
            },
        )
        .unwrap();
    assert_eq!(loads, 1);
    assert_eq!(admitted.payload().as_slice(), b"fixture-payload");
    assert_eq!(
        admitted.receipt().operation(),
        HostedOperation::ExportEvidence
    );
    assert_eq!(admitted.receipt().fixture_domain(), domain());
    assert_eq!(
        admitted.receipt().terms_admission().terms_digest(),
        &inputs.terms_digest()
    );
    assert_ne!(admitted.receipt().scope_digest(), &[0; 48]);

    let wrong = request(
        &inputs,
        &inputs.terms().scope,
        &revoked,
        ControlCredential::ExternalProduction,
    );
    assert_eq!(
        deny(&admission, &service, wrong),
        ServiceAdmissionError::WrongTrustDomain
    );

    let external = ScopedServiceAdmission::external_closed(inputs.clone());
    let synthetic_on_external = request(&inputs, &inputs.terms().scope, &revoked, credential);
    let error = deny(&external, &service, synthetic_on_external);
    assert_eq!(error, ServiceAdmissionError::ExternalAdmissionClosed);
    assert_eq!(error.public_outcome(), "host-deny-scope");
}

#[test]
fn m8_admission_approval_matrix_denies_before_payload() {
    let terms = terms();
    let mut missing_legal = approval_for(&terms);
    missing_legal.legal.signature.clear();
    deny_with_approval(
        &missing_legal,
        ServiceAdmissionError::External(ExternalAdmissionError::MissingSigner("legal")),
    );

    let mut synthetic_signer = approval_for(&terms);
    synthetic_signer.operations.signer_identity = b"synthetic-operator".to_vec();
    deny_with_approval(
        &synthetic_signer,
        ServiceAdmissionError::External(ExternalAdmissionError::MissingSigner("operations")),
    );

    let mut placeholder_signer = approval_for(&terms);
    placeholder_signer.operations.signer_identity = b"placeholder-operator".to_vec();
    deny_with_approval(
        &placeholder_signer,
        ServiceAdmissionError::External(ExternalAdmissionError::MissingSigner("operations")),
    );

    let mut duplicate = approval_for(&terms);
    duplicate.legal.signer_key_id = duplicate.founder.signer_key_id;
    deny_with_approval(
        &duplicate,
        ServiceAdmissionError::External(ExternalAdmissionError::InvalidApproval(
            "signer-separation",
        )),
    );

    let mut no_consent = approval_for(&terms);
    no_consent.tenant_consent.accepted = false;
    deny_with_approval(
        &no_consent,
        ServiceAdmissionError::External(ExternalAdmissionError::TenantConsentMissing),
    );

    for disposition in [
        G2Disposition::Pending,
        G2Disposition::Revise,
        G2Disposition::Stop,
    ] {
        let mut not_continue = approval_for(&terms);
        not_continue.g2 = disposition;
        deny_with_approval(
            &not_continue,
            ServiceAdmissionError::External(ExternalAdmissionError::G2NotContinue),
        );
    }

    let mut missing_g3 = approval_for(&terms);
    missing_g3.rollout.authorized = false;
    deny_with_approval(
        &missing_g3,
        ServiceAdmissionError::External(ExternalAdmissionError::RolloutAuthorityMissing),
    );
}

#[test]
fn m8_admission_scope_revision_build_time_and_revocations_deny_before_payload() {
    let inputs = valid_inputs();
    let admission = control(&inputs);
    let service = service_for(&inputs.terms().scope);
    let revoked = BTreeSet::new();
    let credential = ControlCredential::IsolatedFixture(domain());
    let base = request(&inputs, &inputs.terms().scope, &revoked, credential);

    let mut stale = base;
    stale.terms_revision += 1;
    assert_eq!(
        deny(&admission, &service, stale),
        ServiceAdmissionError::External(ExternalAdmissionError::ScopeMismatch)
    );

    let mut missing_terms_pin = base;
    missing_terms_pin.terms_digest = None;
    assert_eq!(
        deny(&admission, &service, missing_terms_pin),
        ServiceAdmissionError::External(ExternalAdmissionError::ScopeMismatch)
    );

    for build_digest in [None, Some([6; 48])] {
        let mut wrong_build = base;
        wrong_build.build_digest = build_digest;
        assert_eq!(
            deny(&admission, &service, wrong_build),
            ServiceAdmissionError::External(ExternalAdmissionError::RolloutAuthorityMissing)
        );
    }

    let mut unknown_time = base;
    unknown_time.trusted_time = None;
    assert_eq!(
        deny(&admission, &service, unknown_time),
        ServiceAdmissionError::UnknownTime
    );

    let mut boundary_time = base;
    boundary_time.trusted_time = Some(TimeIntervalMs::new(20, 100).unwrap());
    assert_eq!(
        deny(&admission, &service, boundary_time),
        ServiceAdmissionError::External(ExternalAdmissionError::Expired)
    );

    let mut revoked_signers = BTreeSet::new();
    revoked_signers.insert(inputs.approval().founder.signer_key_id);
    let revoked_signer_request =
        request(&inputs, &inputs.terms().scope, &revoked_signers, credential);
    assert_eq!(
        deny(&admission, &service, revoked_signer_request),
        ServiceAdmissionError::External(ExternalAdmissionError::RevokedSigner("founder"))
    );

    let wrong_scope = scope_with_target(b"refs/heads/other");
    let wrong_scope_service = service_for(&wrong_scope);
    let wrong_scope_request = request(&inputs, &wrong_scope, &revoked, credential);
    assert_eq!(
        deny(&admission, &wrong_scope_service, wrong_scope_request),
        ServiceAdmissionError::External(ExternalAdmissionError::ScopeMismatch)
    );

    let mut revoked_approval = approval_for(&inputs.terms().clone());
    revoked_approval.revoked_at_ms = Some(20);
    deny_with_approval(
        &revoked_approval,
        ServiceAdmissionError::External(ExternalAdmissionError::Revoked),
    );
}

#[test]
fn m8_admission_cross_team_fixture_access_is_uniformly_denied_before_payload() {
    let inputs = valid_inputs();
    let admission = control(&inputs);
    let victim_scope = inputs.terms().scope.clone();
    let beta_scope = HostedScope::new(
        [21; 16],
        HostedRepositoryIdentity::new([22; 16], 5, b"sha384".to_vec(), b"strict".to_vec()).unwrap(),
        [23; 16],
        [24; 16],
        b"refs/heads/beta".to_vec(),
    )
    .unwrap();
    let mut service = service_for(&victim_scope);
    enroll_fixture(&mut service, &beta_scope, b"enroll-beta");
    let revoked = BTreeSet::new();
    let mut foreign = request(
        &inputs,
        &victim_scope,
        &revoked,
        ControlCredential::IsolatedFixture(domain()),
    );
    foreign.caller = HostedCaller::enrolled(beta_scope.team_id, CLIENT);
    let error = deny(&admission, &service, foreign);
    assert_eq!(error, ServiceAdmissionError::ScopedGrantDenied);
    assert_eq!(error.public_outcome(), "host-deny-scope");
}

#[test]
fn m8_admission_revoked_grant_is_rechecked_at_each_boundary() {
    let inputs = valid_inputs();
    let admission = control(&inputs);
    let mut service = service_for(&inputs.terms().scope);
    let revoked = BTreeSet::new();
    let credential = ControlCredential::IsolatedFixture(domain());
    let request = request(&inputs, &inputs.terms().scope, &revoked, credential);
    assert!(admission
        .admit_scoped_operation(&service, request, || ())
        .is_ok());

    let outcome = service
        .revoke_grant(
            HostedCaller::enrolled(inputs.terms().scope.team_id, ADMIN),
            &inputs.terms().scope,
            &HostedRequestId::new(b"revoke-exporter".to_vec()).unwrap(),
            CLIENT,
            HostedGrant::Exporter,
        )
        .unwrap();
    assert!(matches!(outcome, HostOutcome::Accepted(_)));

    let error = deny(&admission, &service, request);
    assert_eq!(error, ServiceAdmissionError::ScopedGrantDenied);
    assert_eq!(error.public_outcome(), "host-deny-scope");
}

#[test]
fn m8_admission_enroll_requires_active_scoped_grant() {
    let inputs = valid_inputs();
    let admission = control(&inputs);
    let service = HostedScopeService::new();
    let revoked = BTreeSet::new();
    let mut enroll_req = request(
        &inputs,
        &inputs.terms().scope,
        &revoked,
        ControlCredential::IsolatedFixture(domain()),
    );
    enroll_req.operation = HostedOperation::Enroll;
    let error = deny(&admission, &service, enroll_req);
    assert_eq!(error, ServiceAdmissionError::ScopedGrantDenied);
    assert_eq!(error.public_outcome(), "host-deny-scope");
}

fn signed_g1(terms_digest: [u8; 48], role: &str, identity: &[u8], key: &KeyPair) -> G1Signature {
    let signer_key_id = *key.key_id().as_bytes();
    let msg = g1_signature_message(role, &signer_key_id, &terms_digest);
    let sig = key.sign(&msg).unwrap();
    G1Signature {
        signer_identity: identity.to_vec(),
        signer_key_id,
        signed_terms_digest: terms_digest,
        signature: sig.bytes().to_vec(),
        signature_valid: true,
        human_verified: true,
        independent: true,
        exact_scope: true,
    }
}

fn signed_approval_and_keys(terms: &ExternalTermsV1) -> (ExternalApprovalV1, PinnedApprovalKeys) {
    let digest = terms.digest().unwrap();
    let founder = KeyPair::generate(Profile::Strict).unwrap();
    let operations = KeyPair::generate(Profile::Strict).unwrap();
    let legal = KeyPair::generate(Profile::Strict).unwrap();
    let consent_key = KeyPair::generate(Profile::Strict).unwrap();

    let mut tenant_consent = TenantConsent {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        accepted_at_ms: 11,
        accepted_terms_digest: digest,
        accepted: true,
        signature_valid: true,
        exact_scope: true,
        signature: Vec::new(),
    };
    let consent_msg = tenant_consent_message(&tenant_consent, &digest);
    tenant_consent.signature = consent_key.sign(&consent_msg).unwrap().bytes().to_vec();

    let approval = ExternalApprovalV1 {
        tenant_id: terms.tenant_id,
        revision: terms.revision,
        terms_digest: digest,
        founder: signed_g1(digest, "founder", b"founder-a", &founder),
        operations: signed_g1(digest, "operations", b"ops-b", &operations),
        legal: signed_g1(digest, "legal", b"legal-c", &legal),
        tenant_consent,
        g2: G2Disposition::Continue,
        rollout: RolloutAuthority {
            cohort: terms.cohort.clone(),
            terms_digest: digest,
            build_digest: BUILD,
            authorized: true,
            exact_scope: true,
        },
        issued_at_ms: 10,
        expires_at_ms: 100,
        revoked_at_ms: None,
    };
    let pinned = PinnedApprovalKeys::new(
        [
            founder.public().clone(),
            operations.public().clone(),
            legal.public().clone(),
        ],
        consent_key.public().clone(),
    );
    (approval, pinned)
}

#[test]
fn m8_admission_decode_and_verify_accepts_valid_pinned_signatures_and_keeps_g1_closed() {
    let terms = terms();
    let (mut approval, pinned) = signed_approval_and_keys(&terms);
    // Even if the wire boolean claims false, cryptographic verification succeeds
    // and preserves the original canonical wire bytes byte-for-byte.
    approval.founder.signature_valid = false;
    approval.tenant_consent.signature_valid = false;

    let terms_bytes = terms.encode_vec().unwrap();
    let approval_bytes = approval.encode_vec().unwrap();

    let inputs =
        SignedRevisionInputs::decode_and_verify(&terms_bytes, &approval_bytes, &pinned).unwrap();
    assert!(inputs.approval().founder.signature_valid);
    assert!(inputs.approval().operations.signature_valid);
    assert!(inputs.approval().legal.signature_valid);
    assert!(inputs.approval().tenant_consent.signature_valid);
    assert_eq!(inputs.terms_bytes(), terms_bytes.as_slice());
    assert_eq!(inputs.approval_bytes(), approval_bytes.as_slice());

    // Isolated fixture control admits after pinned verification.
    let admission = control(&inputs);
    let service = service_for(&terms.scope);
    let revoked = BTreeSet::new();
    let admitted = admission
        .admit_scoped_operation(
            &service,
            request(
                &inputs,
                &terms.scope,
                &revoked,
                ControlCredential::IsolatedFixture(domain()),
            ),
            || b"verified-fixture".to_vec(),
        )
        .unwrap();
    assert_eq!(admitted.payload().as_slice(), b"verified-fixture");

    // External G1 admission remains strictly closed even with valid signatures.
    let external = ScopedServiceAdmission::external_closed(inputs.clone());
    let err = deny(
        &external,
        &service,
        request(
            &inputs,
            &terms.scope,
            &revoked,
            ControlCredential::IsolatedFixture(domain()),
        ),
    );
    assert_eq!(err, ServiceAdmissionError::ExternalAdmissionClosed);
    assert_eq!(err.public_outcome(), "host-deny-scope");
}

#[test]
fn m8_admission_rejects_forged_signature_even_when_signature_valid_is_true() {
    let terms = terms();
    let terms_bytes = terms.encode_vec().unwrap();
    let (base_approval, pinned) = signed_approval_and_keys(&terms);

    for role in ["founder", "operations", "legal", "tenant_consent"] {
        let mut forged = base_approval.clone();
        match role {
            "founder" => {
                forged.founder.signature_valid = true;
                forged.founder.signature[0] ^= 0xFF;
            }
            "operations" => {
                forged.operations.signature_valid = true;
                forged.operations.signature[0] ^= 0xFF;
            }
            "legal" => {
                forged.legal.signature_valid = true;
                forged.legal.signature[0] ^= 0xFF;
            }
            "tenant_consent" => {
                forged.tenant_consent.signature_valid = true;
                forged.tenant_consent.signature[0] ^= 0xFF;
            }
            _ => unreachable!(),
        }
        let approval_bytes = forged.encode_vec().unwrap();
        let err = SignedRevisionInputs::decode_and_verify(&terms_bytes, &approval_bytes, &pinned)
            .unwrap_err();
        assert_eq!(err, ServiceAdmissionError::InvalidSignature(role));
    }

    // Calling verify_signatures directly clears stale true booleans on failure.
    let mut forged = base_approval;
    forged.legal.signature_valid = true;
    forged.legal.signature[0] ^= 0xFF;
    let approval_bytes = forged.encode_vec().unwrap();
    let mut decoded = SignedRevisionInputs::decode(&terms_bytes, &approval_bytes).unwrap();
    assert!(decoded.approval().founder.signature_valid);
    assert_eq!(
        decoded.verify_signatures(&pinned).unwrap_err(),
        ServiceAdmissionError::InvalidSignature("legal")
    );
    assert!(!decoded.approval().founder.signature_valid);
    assert!(!decoded.approval().operations.signature_valid);
    assert!(!decoded.approval().legal.signature_valid);
    assert!(!decoded.approval().tenant_consent.signature_valid);
}

#[test]
fn m8_admission_rejects_unknown_signer_key_id() {
    let terms = terms();
    let terms_bytes = terms.encode_vec().unwrap();
    let (mut approval, pinned) = signed_approval_and_keys(&terms);
    let rogue = KeyPair::generate(Profile::Strict).unwrap();
    approval.operations = signed_g1(terms.digest().unwrap(), "operations", b"rogue-ops", &rogue);
    let approval_bytes = approval.encode_vec().unwrap();

    let err = SignedRevisionInputs::decode_and_verify(&terms_bytes, &approval_bytes, &pinned)
        .unwrap_err();
    assert_eq!(err, ServiceAdmissionError::UnknownSignerKey("operations"));
}

#[test]
fn m8_admission_batch_verify_preserves_exact_role_precedence_across_all_corruption_subsets() {
    let terms = terms();
    let terms_bytes = terms.encode_vec().unwrap();
    let (base_approval, pinned) = signed_approval_and_keys(&terms);

    // Exhaustively test all 15 non-empty subsets of (founder, operations, legal, tenant_consent).
    for mask in 1u8..16u8 {
        let mut forged = base_approval.clone();
        if mask & 0b0001 != 0 {
            forged.founder.signature[0] ^= 0xFF;
        }
        if mask & 0b0010 != 0 {
            forged.operations.signature[0] ^= 0xFF;
        }
        if mask & 0b0100 != 0 {
            forged.legal.signature[0] ^= 0xFF;
        }
        if mask & 0b1000 != 0 {
            forged.tenant_consent.signature[0] ^= 0xFF;
        }
        let expected_role = if mask & 0b0001 != 0 {
            "founder"
        } else if mask & 0b0010 != 0 {
            "operations"
        } else if mask & 0b0100 != 0 {
            "legal"
        } else {
            "tenant_consent"
        };

        let approval_bytes = forged.encode_vec().unwrap();
        let mut decoded = SignedRevisionInputs::decode(&terms_bytes, &approval_bytes).unwrap();
        let err = decoded.verify_signatures(&pinned).unwrap_err();
        assert_eq!(
            err,
            ServiceAdmissionError::InvalidSignature(expected_role),
            "mask={mask:04b}"
        );
        // All signature_valid flags must remain false on any failure.
        assert!(!decoded.approval().founder.signature_valid);
        assert!(!decoded.approval().operations.signature_valid);
        assert!(!decoded.approval().legal.signature_valid);
        assert!(!decoded.approval().tenant_consent.signature_valid);
    }

    // Mixed failure precedence: earlier role invalid signature precedes later role unknown signer key.
    let mut mixed = base_approval.clone();
    mixed.founder.signature[0] ^= 0xFF;
    let rogue = KeyPair::generate(Profile::Strict).unwrap();
    mixed.operations = signed_g1(terms.digest().unwrap(), "operations", b"rogue-ops", &rogue);
    let approval_bytes = mixed.encode_vec().unwrap();
    let err = SignedRevisionInputs::decode_and_verify(&terms_bytes, &approval_bytes, &pinned)
        .unwrap_err();
    assert_eq!(err, ServiceAdmissionError::InvalidSignature("founder"));
}
