use crate::test_fixtures::freeze;
use pqvcs_server_qualification::evidence_gate::HostPlatform;
use pqvcs_server_qualification::public_release_gate::position_platform;
use pqvcs_server_qualification::public_release_gate::{
    evaluate_public_release_gate, ApprovedSignoff, EvidenceGateCompletion, FullVerifierCompletion,
    NamingHoldEvidence, NamingHoldState, NamingLift, PlatformProvenance, PublicReleaseError,
    PublicReleaseIncomplete, PublicReleasePacket, PublicReleaseVerification, SignoffDecision,
    SignoffEvidence, SignoffKind, SourceSanitization, NAMING_HOLD_SCHEMA_VERSION,
    PLATFORM_PROVENANCE_SCHEMA_VERSION, PUBLICATION_RIGHTS_NONE_IMPLIED,
    PUBLIC_RELEASE_PACKET_SCHEMA_VERSION, SIGNOFF_SCHEMA_VERSION,
    SOURCE_SANITIZATION_SCHEMA_VERSION,
};

// Feature: m4-server-core, Property 17.7/G-23: public-release evidence closure and exact mutants
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const SHA_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const SHA_E: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const SHA_F: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const SHA_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SHA_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SHA_3: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const SHA_4: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const SHA_5: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const SHA_6: &str = "6666666666666666666666666666666666666666666666666666666666666666";
const SHA_7: &str = "7777777777777777777777777777777777777777777777777777777777777777";
const SHA_8: &str = "8888888888888888888888888888888888888888888888888888888888888888";
const SHA_9: &str = "9999999999999999999999999999999999999999999999999999999999999999";
const COUNSEL_KEY: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
const CLEARANCE_KEY: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const COUNSEL_DECISION: &str = "0123012301230123012301230123012301230123012301230123012301230123";
const CLEARANCE_DECISION: &str = "4567456745674567456745674567456745674567456745674567456745674567";
const NAMING_DECISION: &str = "789a789a789a789a789a789a789a789a789a789a789a789a789a789a789a789a";

fn platform(
    host: HostPlatform,
    producer: &'static str,
    producer_key: &'static str,
    artifact: &'static str,
    df_report: &'static str,
) -> PlatformProvenance<'static> {
    PlatformProvenance {
        schema_version: PLATFORM_PROVENANCE_SCHEMA_VERSION,
        platform: host,
        freeze: freeze(),
        producer_identity: producer,
        producer_key_id: producer_key,
        independence_verified: true,
        artifact_sha256: artifact,
        source_archive_sha256: SHA_A,
        evidence_gate: EvidenceGateCompletion {
            artifact_sha256: artifact,
            report_sha256: SHA_9,
            comparison: "exact-pass",
            hosts: 2,
            tests: 100,
            mutations: 12,
        },
        full_verifier: FullVerifierCompletion {
            manifest_sha256: SHA_B,
            report_sha256: df_report,
            status: "verified",
            positive_vectors: 35,
            negative_vectors: 86,
        },
    }
}
fn platforms() -> Vec<PlatformProvenance<'static>> {
    vec![
        platform(HostPlatform::Linux, "linux-runner-01", SHA_1, SHA_2, SHA_3),
        platform(
            HostPlatform::Windows,
            "windows-runner-01",
            SHA_4,
            SHA_5,
            SHA_3,
        ),
    ]
}
fn sanitization() -> SourceSanitization<'static> {
    SourceSanitization {
        schema_version: SOURCE_SANITIZATION_SCHEMA_VERSION,
        freeze: freeze(),
        source_archive_sha256: SHA_A,
        scanner_identity: "scanner-01",
        scanner_key_id: SHA_7,
        scanner_independence_verified: true,
        rule_manifest_sha256: SHA_8,
        report_sha256: SHA_B,
        verdict: "clean",
        coverage: "complete",
        scanned_bytes: 1_048_576,
        skipped_bytes: 0,
        tier1_findings: 0,
        tier2_findings: 0,
    }
}
fn approved(
    signer: &'static str,
    key: &'static str,
    decision: &'static str,
) -> SignoffDecision<'static> {
    SignoffDecision::Approved(ApprovedSignoff {
        signer_identity: signer,
        signer_key_id: key,
        decision_sha256: decision,
        human_signer_verified: true,
        exact_scope_verified: true,
        independent_of_release_producers: true,
    })
}
fn signoff(kind: SignoffKind, decision: SignoffDecision<'static>) -> SignoffEvidence<'static> {
    SignoffEvidence {
        schema_version: SIGNOFF_SCHEMA_VERSION,
        kind,
        freeze: freeze(),
        evidence_manifest_sha256: SHA_C,
        artifact_sha256: SHA_D,
        decision,
    }
}
fn signoffs() -> Vec<SignoffEvidence<'static>> {
    vec![
        signoff(
            SignoffKind::LegalCounsel,
            approved("counsel-01", COUNSEL_KEY, COUNSEL_DECISION),
        ),
        signoff(
            SignoffKind::ReleaseClearance,
            approved("clearance-01", CLEARANCE_KEY, CLEARANCE_DECISION),
        ),
    ]
}
fn naming_hold(state: NamingHoldState<'static>) -> NamingHoldEvidence<'static> {
    NamingHoldEvidence {
        schema_version: NAMING_HOLD_SCHEMA_VERSION,
        freeze: freeze(),
        evidence_manifest_sha256: SHA_C,
        artifact_sha256: SHA_E,
        state,
    }
}
fn lifted() -> NamingHoldState<'static> {
    NamingHoldState::Lifted(NamingLift {
        decision_sha256: NAMING_DECISION,
        legal_counsel_decision_sha256: COUNSEL_DECISION,
        lifted_by: "naming-authority-01",
        human_signoff_verified: true,
        exact_scope_verified: true,
    })
}
fn packet() -> PublicReleasePacket<'static> {
    PublicReleasePacket {
        schema_version: PUBLIC_RELEASE_PACKET_SCHEMA_VERSION,
        publication_rights: PUBLICATION_RIGHTS_NONE_IMPLIED,
        freeze: freeze(),
        evidence_manifest_sha256: SHA_C,
        source_archive_sha256: SHA_A,
        platform_provenance: Box::leak(platforms().into_boxed_slice()),
        source_sanitization: sanitization(),
        signoffs: Box::leak(signoffs().into_boxed_slice()),
        naming_hold: naming_hold(lifted()),
    }
}
fn failure(
    result: Result<PublicReleaseVerification, PublicReleaseError>,
) -> PublicReleaseIncomplete {
    match result {
        Err(PublicReleaseError::Incomplete(report)) => *report,
        Ok(_) => panic!("public release mutant unexpectedly passed"),
    }
}

#[test]
fn exact_closed_packet_passes_without_implying_publication_rights() {
    let verified = evaluate_public_release_gate(freeze(), &packet()).unwrap();
    assert_eq!(verified.platforms(), 2);
    assert_eq!(verified.evidence_gate_tests(), 100);
    assert_eq!(verified.full_verifier_cases(), 242);
    assert_eq!(verified.sanitized_bytes(), 1_048_576);
    assert_eq!(verified.external_signoffs(), 2);
    assert!(!verified.implies_publication_rights());
}

#[test]
fn pending_signoffs_and_active_naming_hold_are_distinct_fail_closed_states() {
    let pending = vec![
        signoff(SignoffKind::LegalCounsel, SignoffDecision::Pending),
        signoff(SignoffKind::ReleaseClearance, SignoffDecision::Pending),
    ];
    let mut candidate = packet();
    candidate.signoffs = Box::leak(pending.into_boxed_slice());
    candidate.naming_hold = naming_hold(NamingHoldState::Active);
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert_eq!(
        report.pending_signoffs,
        vec![
            "signoffs[legal-counsel].decision:pending",
            "signoffs[release-clearance].decision:pending"
        ]
    );
    assert_eq!(report.naming_hold_pending, vec!["naming_hold.state:active"]);
    assert!(report.is_only_external_pending());
    assert!(report.refused_signoffs.is_empty());
    assert!(report.invalid_signoffs.is_empty());
    assert!(report.missing_signoffs.is_empty());
}

#[test]
fn missing_and_duplicate_platforms_are_refused() {
    let mut one = packet();
    one.platform_provenance = Box::leak(
        vec![platform(
            HostPlatform::Linux,
            "linux-runner-01",
            SHA_1,
            SHA_2,
            SHA_3,
        )]
        .into_boxed_slice(),
    );
    let report = failure(evaluate_public_release_gate(freeze(), &one));
    assert_eq!(report.missing_platforms, vec!["windows"]);

    let mut duplicate = packet();
    let rows = vec![
        platform(HostPlatform::Linux, "linux-runner-01", SHA_1, SHA_2, SHA_3),
        platform(HostPlatform::Linux, "linux-runner-02", SHA_4, SHA_5, SHA_6),
    ];
    duplicate.platform_provenance = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &duplicate));
    assert_eq!(report.duplicate_platforms, vec!["linux"]);
    assert_eq!(report.missing_platforms, vec!["windows"]);
}

#[test]
fn shared_platform_producers_or_copied_artifacts_are_not_independent() {
    let mut rows = platforms();
    rows[1].producer_identity = rows[0].producer_identity;
    rows[1].producer_key_id = rows[0].producer_key_id;
    rows[1].artifact_sha256 = rows[0].artifact_sha256;
    rows[1].evidence_gate.artifact_sha256 = rows[0].evidence_gate.artifact_sha256;
    let mut candidate = packet();
    candidate.platform_provenance = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .non_independent_platforms
        .contains(&"platform_provenance.producer_identity:shared".to_owned()));
    assert!(report
        .non_independent_platforms
        .contains(&"platform_provenance.producer_key_id:shared".to_owned()));
    assert!(report
        .non_independent_platforms
        .contains(&"platform_provenance.artifact_sha256:shared".to_owned()));
    assert!(report
        .non_independent_platforms
        .contains(&"platform_provenance.evidence_gate.artifact_sha256:shared".to_owned()));
}

#[test]
fn wrong_freeze_bindings_are_refused_at_their_exact_positions() {
    let mut candidate = packet();
    candidate.freeze.tree = "nothex";
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .invalid_freeze_ids
        .contains(&"packet.freeze.tree".to_owned()));
    assert!(report
        .wrong_freeze_bindings
        .contains(&"packet.freeze".to_owned()));
    assert!(!report
        .wrong_freeze_bindings
        .contains(&"platform_provenance[linux]".to_owned()));
    assert!(!report
        .wrong_freeze_bindings
        .contains(&"source_sanitization".to_owned()));
}

#[test]
fn upstream_evidence_must_be_exact_nonempty_and_paired() {
    let mut rows = platforms();
    rows[0].evidence_gate.comparison = "exit-zero";
    rows[0].evidence_gate.tests = 0;
    rows[1].evidence_gate.report_sha256 = SHA_A;
    rows[0].full_verifier.status = "unverified";
    rows[0].full_verifier.negative_vectors = 0;
    rows[1].full_verifier.manifest_sha256 = SHA_A;
    rows[1].full_verifier.report_sha256 = SHA_A;
    let mut candidate = packet();
    candidate.platform_provenance = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .upstream_evidence_failures
        .contains(&position_platform(
            HostPlatform::Linux,
            "evidence_gate.completion"
        )));
    assert!(report
        .upstream_evidence_failures
        .contains(&position_platform(
            HostPlatform::Linux,
            "full_verifier.completion"
        )));
    assert!(report
        .upstream_evidence_failures
        .contains(&"platform_provenance.evidence_gate.report_sha256:not-paired".to_owned()));
    assert!(report
        .upstream_evidence_failures
        .contains(&"platform_provenance.full_verifier.manifest_sha256:not-shared".to_owned()));
    assert!(report
        .upstream_evidence_failures
        .contains(&"platform_provenance.full_verifier.report_sha256:not-shared".to_owned()));
}

#[test]
fn paired_upstream_facts_cannot_disagree_behind_the_same_manifest_or_report() {
    let mut rows = platforms();
    rows[1].evidence_gate.tests = 99;
    rows[1].full_verifier.negative_vectors = 85;
    let mut candidate = packet();
    candidate.platform_provenance = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .upstream_evidence_failures
        .contains(&"platform_provenance.evidence_gate.completion:not-consistent".to_owned()));
    assert!(report
        .upstream_evidence_failures
        .contains(&"platform_provenance.full_verifier.vector_counts:not-shared".to_owned()));
}

#[test]
fn source_archive_mismatch_and_dirty_or_incomplete_sanitization_are_refused() {
    let mut candidate = packet();
    candidate.source_sanitization.source_archive_sha256 = SHA_F;
    candidate.source_sanitization.verdict = "unknown";
    candidate.source_sanitization.coverage = "best-effort";
    candidate.source_sanitization.scanned_bytes = 0;
    candidate.source_sanitization.skipped_bytes = 7;
    candidate.source_sanitization.tier1_findings = 1;
    candidate.source_sanitization.tier2_findings = 1;
    candidate.source_sanitization.scanner_independence_verified = false;
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert_eq!(
        report.source_archive_mismatches,
        vec!["source_sanitization.source_archive_sha256"]
    );
    for position in [
        "source_sanitization.scanner_independence_verified",
        "source_sanitization.verdict",
        "source_sanitization.coverage",
        "source_sanitization.scanned_bytes",
        "source_sanitization.skipped_bytes",
        "source_sanitization.tier1_findings",
        "source_sanitization.tier2_findings",
    ] {
        assert!(
            report.sanitization_failures.contains(&position.to_owned()),
            "{position}"
        );
    }
}

#[test]
fn missing_duplicate_and_refused_signoffs_are_classified_exactly() {
    let mut missing = packet();
    missing.signoffs = Box::leak(
        vec![signoff(
            SignoffKind::LegalCounsel,
            approved("counsel-01", COUNSEL_KEY, COUNSEL_DECISION),
        )]
        .into_boxed_slice(),
    );
    let report = failure(evaluate_public_release_gate(freeze(), &missing));
    assert_eq!(report.missing_signoffs, vec!["release-clearance"]);

    let mut duplicate = packet();
    let rows = vec![
        signoff(
            SignoffKind::LegalCounsel,
            approved("counsel-01", COUNSEL_KEY, COUNSEL_DECISION),
        ),
        signoff(
            SignoffKind::LegalCounsel,
            approved("counsel-02", SHA_A, SHA_B),
        ),
    ];
    duplicate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &duplicate));
    assert_eq!(report.duplicate_signoffs, vec!["legal-counsel"]);
    assert_eq!(report.missing_signoffs, vec!["release-clearance"]);

    let mut refused = packet();
    refused.signoffs = Box::leak(
        vec![
            signoff(
                SignoffKind::LegalCounsel,
                SignoffDecision::Refused {
                    signer_identity: "counsel-01",
                    decision_sha256: COUNSEL_DECISION,
                },
            ),
            signoff(
                SignoffKind::ReleaseClearance,
                approved("clearance-01", CLEARANCE_KEY, CLEARANCE_DECISION),
            ),
        ]
        .into_boxed_slice(),
    );
    let report = failure(evaluate_public_release_gate(freeze(), &refused));
    assert_eq!(
        report.refused_signoffs,
        vec!["signoffs[legal-counsel].decision:refused"]
    );
    assert!(!report.is_only_external_pending());
}

#[test]
fn unverified_or_nonseparate_signoff_facts_are_refused() {
    let mut rows = signoffs();
    let SignoffDecision::Approved(mut counsel) = rows[0].decision else {
        panic!("fixture must be approved")
    };
    counsel.human_signer_verified = false;
    counsel.exact_scope_verified = false;
    counsel.independent_of_release_producers = false;
    rows[0].decision = SignoffDecision::Approved(counsel);
    let mut candidate = packet();
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    for position in [
        "signoffs[legal-counsel].decision.human_signer_verified",
        "signoffs[legal-counsel].decision.exact_scope_verified",
        "signoffs[legal-counsel].decision.independent_of_release_producers",
    ] {
        assert!(
            report.invalid_signoffs.contains(&position.to_owned()),
            "{position}"
        );
    }

    let mut rows = signoffs();
    let SignoffDecision::Approved(mut clearance) = rows[1].decision else {
        panic!("fixture must be approved")
    };
    clearance.signer_key_id = COUNSEL_KEY;
    rows[1].decision = SignoffDecision::Approved(clearance);
    let mut candidate = packet();
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .non_separate_authorities
        .contains(&"signoffs.decision.signer:not-separate".to_owned()));
}

#[test]
fn producer_keys_cannot_double_as_human_release_authorities() {
    let mut rows = signoffs();
    let SignoffDecision::Approved(mut counsel) = rows[0].decision else {
        panic!("fixture must be approved")
    };
    counsel.signer_key_id = SHA_1;
    rows[0].decision = SignoffDecision::Approved(counsel);
    let mut candidate = packet();
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert_eq!(
        report.non_separate_authorities,
        vec!["signoffs[legal-counsel].decision.signer_key_id:release-producer"]
    );

    let mut rows = signoffs();
    let SignoffDecision::Approved(mut counsel) = rows[0].decision else {
        panic!("fixture must be approved")
    };
    counsel.signer_identity = "linux-runner-01";
    rows[0].decision = SignoffDecision::Approved(counsel);
    let mut candidate = packet();
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert_eq!(
        report.non_separate_authorities,
        vec!["signoffs[legal-counsel].decision.signer_identity:release-producer"]
    );
}

#[test]
fn scanner_keys_cannot_double_as_human_release_authorities() {
    let mut rows = signoffs();
    let SignoffDecision::Approved(mut clearance) = rows[1].decision else {
        panic!("fixture must be approved")
    };
    clearance.signer_key_id = SHA_7;
    rows[1].decision = SignoffDecision::Approved(clearance);
    let mut candidate = packet();
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert_eq!(
        report.non_separate_authorities,
        vec!["signoffs[release-clearance].decision.signer_key_id:release-producer"]
    );
}

#[test]
fn naming_lift_must_be_verified_and_bound_to_approved_counsel() {
    let mut candidate = packet();
    candidate.naming_hold = naming_hold(NamingHoldState::Lifted(NamingLift {
        decision_sha256: NAMING_DECISION,
        legal_counsel_decision_sha256: CLEARANCE_DECISION,
        lifted_by: "naming-authority-01",
        human_signoff_verified: false,
        exact_scope_verified: false,
    }));
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .naming_hold_failures
        .contains(&"naming_hold.state.human_signoff_verified".to_owned()));
    assert!(report
        .naming_hold_failures
        .contains(&"naming_hold.state.exact_scope_verified".to_owned()));
    assert!(report
        .naming_hold_failures
        .contains(&"naming_hold.state.legal_counsel_decision_sha256:mismatch".to_owned()));
}

#[test]
fn schema_digest_text_and_rights_mutants_are_refused() {
    let mut candidate = packet();
    candidate.schema_version = "m4-public-release-packet/v0";
    candidate.publication_rights = "granted-by-this-gate";
    candidate.evidence_manifest_sha256 = "not-hex";
    candidate.source_archive_sha256 = "abc";
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report.wrong_schema_version);
    assert_eq!(
        report.publication_rights_violations,
        vec!["packet.publication_rights"]
    );
    assert!(report
        .invalid_digests
        .contains(&"packet.evidence_manifest_sha256".to_owned()));
    assert!(report
        .invalid_digests
        .contains(&"packet.source_archive_sha256".to_owned()));
}

#[test]
fn evidence_manifest_mismatch_is_refused_for_signoff_and_naming_rows() {
    let mut candidate = packet();
    let mut rows = signoffs();
    rows[0].evidence_manifest_sha256 = SHA_A;
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    candidate.naming_hold.evidence_manifest_sha256 = SHA_B;
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .evidence_manifest_mismatches
        .contains(&"signoffs[legal-counsel].evidence_manifest_sha256".to_owned()));
    assert!(report
        .evidence_manifest_mismatches
        .contains(&"naming_hold.evidence_manifest_sha256".to_owned()));
}

#[test]
fn malformed_signoff_material_is_invalid_not_pending() {
    let mut rows = signoffs();
    rows[0].decision = SignoffDecision::Approved(ApprovedSignoff {
        signer_identity: "not a machine identity",
        signer_key_id: "bad",
        decision_sha256: "bad",
        human_signer_verified: true,
        exact_scope_verified: true,
        independent_of_release_producers: true,
    });
    let mut candidate = packet();
    candidate.signoffs = Box::leak(rows.into_boxed_slice());
    let report = failure(evaluate_public_release_gate(freeze(), &candidate));
    assert!(report
        .invalid_signoffs
        .contains(&"signoffs[legal-counsel].decision.signer_identity".to_owned()));
    assert!(report
        .invalid_signoffs
        .contains(&"signoffs[legal-counsel].decision.signer_key_id".to_owned()));
    assert!(report
        .invalid_signoffs
        .contains(&"signoffs[legal-counsel].decision.decision_sha256".to_owned()));
    assert!(report.pending_signoffs.is_empty());
}

#[test]
fn error_display_is_stable_and_does_not_claim_success() {
    let pending = vec![
        signoff(SignoffKind::LegalCounsel, SignoffDecision::Pending),
        signoff(SignoffKind::ReleaseClearance, SignoffDecision::Pending),
    ];
    let mut candidate = packet();
    candidate.signoffs = Box::leak(pending.into_boxed_slice());
    candidate.naming_hold = naming_hold(NamingHoldState::Active);
    let error = evaluate_public_release_gate(freeze(), &candidate).unwrap_err();
    let rendered = error.to_string();
    assert!(rendered.starts_with("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    assert!(rendered.contains("pending_signoffs=2"));
    assert!(rendered.contains("naming_pending=1"));
    assert!(!rendered.contains("authorized"));
}
