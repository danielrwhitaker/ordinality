//! Portable integration evidence for the task-5.100 conditional companion gate.
//!
//! These tests intentionally use only in-memory typed values. They run the same
//! on Linux and Windows and do not depend on path syntax, process execution or
//! wall-clock state.

use pqvcs_server_core::check_stmt::{CheckStatement, Expected, Outcome};
use pqvcs_server_core::conditional_companion::{
    evaluate_conditional_companion_checkpoint, ActivationFacts, CapabilityDecision,
    CapabilityEntry, CapabilityEvidence, CompanionCapability, ConditionalCompanionError,
    PositiveArtifact, RefusalEvidence, RefusalEvidenceKind, RefusalObservation,
    SignedFd00eManifest, CONDITIONAL_COMPANION_SCHEMA_VERSION, FD00E_MANIFEST_SCHEMA_VERSION,
};
use pqvcs_server_core::config::{Profile, ProfileSet};
use pqvcs_server_core::rec_codec::{Ctx, SignedHeader};

use crate::common::fill_id as typed_id;
fn digest(fill: u8) -> [u8; 32] {
    [fill; 32]
}

fn entry(capability: CompanionCapability, decision: CapabilityDecision) -> CapabilityEntry {
    CapabilityEntry {
        capability,
        decision,
        activation: ActivationFacts::signed_manifest_only(),
    }
}

fn entries(decision: CapabilityDecision) -> Vec<CapabilityEntry> {
    CompanionCapability::all()
        .into_iter()
        .map(|capability| entry(capability, decision))
        .collect()
}

fn manifest(entries: &[CapabilityEntry]) -> SignedFd00eManifest<'_> {
    SignedFd00eManifest {
        schema_version: FD00E_MANIFEST_SCHEMA_VERSION,
        manifest_sha256: digest(0x11),
        compensating_refusals_sha256: digest(0x12),
        signer_identity: "fd00e-integration-signer",
        signature_sha256: digest(0x13),
        signature_verified: true,
        signature_binds_manifest: true,
        signer_authorized: true,
        entries,
    }
}

fn positive(capability: CompanionCapability) -> PositiveArtifact<'static> {
    PositiveArtifact {
        capability,
        manifest_sha256: digest(0x11),
        artifact_sha256: digest(0x21),
        producer: "server-sim-integration",
        test_selector: "atc07_atc09_at16_atc18_conditional_companion::positive",
        passed_cases: 1,
        requirements: capability.requirements(),
    }
}

fn observation(code: &'static str, position: u64) -> RefusalObservation<'static> {
    RefusalObservation {
        code,
        position,
        state_before_sha256: digest(0x31),
        state_after_sha256: digest(0x31),
    }
}

fn refusal(
    capability: CompanionCapability,
    kind: RefusalEvidenceKind,
    selector: &'static str,
    code: &'static str,
    position: u64,
) -> RefusalEvidence<'static> {
    let observed = observation(code, position);
    RefusalEvidence {
        kind,
        capability,
        manifest_sha256: digest(0x11),
        artifact_sha256: digest(0x32),
        producer: "server-sim-integration",
        test_selector: selector,
        first: observed,
        repeated: observed,
    }
}

fn generic_refusal(
    capability: CompanionCapability,
    kind: RefusalEvidenceKind,
) -> RefusalEvidence<'static> {
    refusal(capability, kind, kind.id(), "ERR_RECORD_NOT_ENABLED", 0)
}

fn evidence_row(
    capability: CompanionCapability,
    decision: CapabilityDecision,
) -> CapabilityEvidence<'static> {
    let mut row = CapabilityEvidence::empty(capability);
    match decision {
        CapabilityDecision::Enabled => {
            row.positive = vec![positive(capability)];
            row.off_profile_refusal =
                Some(generic_refusal(capability, RefusalEvidenceKind::OffProfile));
        }
        CapabilityDecision::Disabled => {
            row.install_refusal = Some(generic_refusal(
                capability,
                RefusalEvidenceKind::DisabledInstall,
            ));
            row.admission_refusal = Some(generic_refusal(
                capability,
                RefusalEvidenceKind::DisabledAdmission,
            ));
            row.replay_refusal = Some(generic_refusal(
                capability,
                RefusalEvidenceKind::DisabledReplay,
            ));
        }
    }
    row
}

fn rows_for(decision: CapabilityDecision) -> Vec<CapabilityEvidence<'static>> {
    CompanionCapability::all()
        .into_iter()
        .map(|capability| evidence_row(capability, decision))
        .collect()
}

fn evaluate(
    entries: &[CapabilityEntry],
    rows: &[CapabilityEvidence<'_>],
) -> Result<
    pqvcs_server_core::conditional_companion::ConditionalCompanionVerification,
    ConditionalCompanionError,
> {
    let signed = manifest(entries);
    evaluate_conditional_companion_checkpoint(CONDITIONAL_COMPANION_SCHEMA_VERSION, &signed, rows)
}

fn check_statement() -> CheckStatement {
    let inputs = Expected {
        candidate: typed_id(0x41),
        source_tree: typed_id(0x42),
        base_tree: typed_id(0x43),
        result_tree: typed_id(0x44),
        policy: typed_id(0x45),
        toolchain: typed_id(0x46),
        dependencies: typed_id(0x47),
        test_plan: typed_id(0x48),
    };
    let statement = CheckStatement {
        header: SignedHeader {
            profile: Profile::Default,
            algorithm: b"id-MLDSA87-ECDSA-P384-SHA512".to_vec(),
            key_ids: vec![[0x51; 48], [0x52; 48]],
            profile_offset: 0,
        },
        ctx: Ctx {
            domain: [0x53; 16],
            journal: [0x54; 16],
            repo: Some([0x55; 16]),
            target_log: [0x56; 16],
            policy_epoch: 7,
        },
        inputs,
        runner: [0x57; 16],
        outcome: Outcome::Pass,
        started_ms: 10,
        ended_ms: 20,
    };
    let encoded = statement.encode().expect("canonical check statement");
    CheckStatement::decode(&encoded).expect("roundtrip check statement")
}

fn incomplete(error: ConditionalCompanionError) -> String {
    match error {
        ConditionalCompanionError::Incomplete(report) => format!(
            "missing_rows={} duplicate_rows={} missing_disabled={} nondeterministic={} unexpected={}",
            report.missing_evidence_rows.len(),
            report.duplicate_evidence_rows.len(),
            report.missing_disabled_refusals.len(),
            report.nondeterministic_refusals.len(),
            report.unexpected_evidence.len(),
        ),
    }
}

#[test]
fn mixed_signed_manifest_states_pass_with_exact_evidence_polarities() {
    let entries = CompanionCapability::all()
        .into_iter()
        .map(|capability| {
            let decision = if matches!(
                capability,
                CompanionCapability::ReviewCompanion
                    | CompanionCapability::ScanEvidence
                    | CompanionCapability::HttpProofExport
            ) {
                CapabilityDecision::Enabled
            } else {
                CapabilityDecision::Disabled
            };
            entry(capability, decision)
        })
        .collect::<Vec<_>>();
    let rows = entries
        .iter()
        .map(|entry| evidence_row(entry.capability, entry.decision))
        .collect::<Vec<_>>();

    let first = evaluate(&entries, &rows).expect("mixed checkpoint evidence");
    let repeated = evaluate(&entries, &rows).expect("repeated mixed checkpoint evidence");
    assert_eq!(first, repeated);
    assert_eq!(first.enabled_capabilities, 3);
    assert_eq!(first.disabled_capabilities, 6);
    assert_eq!(first.positive_artifacts, 3);
    assert_eq!(first.off_profile_refusals, 3);
    assert_eq!(first.deterministic_refusal_lanes, 18);
}

#[test]
fn actual_checkstmt_companion_refusal_is_deterministic_checkpoint_evidence() {
    let statement = check_statement();
    let active = ProfileSet::all();
    let first = statement
        .admit(&active, false, true)
        .expect_err("companion-gated admission must refuse while disabled");
    let repeated = statement
        .admit(&active, false, true)
        .expect_err("companion-gated admission retry must refuse identically");
    assert_eq!(first, repeated);

    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    let ci = rows
        .iter_mut()
        .find(|row| row.capability == CompanionCapability::CiEvidence)
        .expect("ci evidence row");
    ci.admission_refusal = Some(refusal(
        CompanionCapability::CiEvidence,
        RefusalEvidenceKind::DisabledAdmission,
        "actual-checkstmt-disabled-admission",
        first.kind.code(),
        u64::try_from(first.offset).expect("offset representation"),
    ));

    let verified = evaluate(&entries, &rows).expect("disabled checkpoint evidence");
    assert_eq!(verified.disabled_capabilities, 9);
    assert_eq!(verified.deterministic_refusal_lanes, 27);
}

#[test]
fn actual_checkstmt_off_profile_refusal_supports_enabled_ci_evidence() {
    let statement = check_statement();
    let strict_only = ProfileSet::singleton(Profile::Strict);
    let first = statement
        .admit(&strict_only, true, true)
        .expect_err("default-profile statement is off-profile in a strict-only scope");
    let repeated = statement
        .admit(&strict_only, true, true)
        .expect_err("off-profile retry must refuse identically");
    assert_eq!(first, repeated);

    let entries = entries(CapabilityDecision::Enabled);
    let mut rows = rows_for(CapabilityDecision::Enabled);
    let ci = rows
        .iter_mut()
        .find(|row| row.capability == CompanionCapability::CiEvidence)
        .expect("ci evidence row");
    ci.off_profile_refusal = Some(refusal(
        CompanionCapability::CiEvidence,
        RefusalEvidenceKind::OffProfile,
        "actual-checkstmt-off-profile-admission",
        first.kind.code(),
        u64::try_from(first.offset).expect("offset representation"),
    ));

    let verified = evaluate(&entries, &rows).expect("enabled checkpoint evidence");
    assert_eq!(verified.enabled_capabilities, 9);
    assert_eq!(verified.positive_artifacts, 9);
    assert_eq!(verified.off_profile_refusals, 9);
}

#[test]
fn missing_rows_unexpected_polarity_and_nondeterministic_refusals_fail_closed() {
    let entries = entries(CapabilityDecision::Disabled);
    let mut rows = rows_for(CapabilityDecision::Disabled);
    let review = rows
        .iter_mut()
        .find(|row| row.capability == CompanionCapability::ReviewCompanion)
        .expect("review row");
    review.positive = vec![positive(CompanionCapability::ReviewCompanion)];
    if let Some(replay) = &mut review.replay_refusal {
        replay.repeated.code = "ERR_RECORD_MALFORMED";
    }
    let duplicate = rows[0].clone();
    rows.remove(1);
    rows.push(duplicate);

    let error = evaluate(&entries, &rows).expect_err("checkpoint evidence must fail closed");
    let summary = incomplete(error);
    assert!(summary.contains("missing_rows=1"), "{summary}");
    assert!(summary.contains("duplicate_rows=1"), "{summary}");
    assert!(summary.contains("nondeterministic=1"), "{summary}");
    assert!(summary.contains("unexpected=1"), "{summary}");
}
