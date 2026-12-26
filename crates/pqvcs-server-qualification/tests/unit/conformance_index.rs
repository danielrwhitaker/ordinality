use pqvcs_server_error::error::RefusalReason;
use pqvcs_server_qualification::conformance_index::TAGS_PREFIX_SHA256;
use pqvcs_server_qualification::conformance_index::{
    compile_manifest, m4_conformance_manifest, m4_conformance_manifest_ref, m4_registry_keys,
    pinned_fixture_rows, pinned_producers, ActivationRefusal, ConformanceError, EvidenceKind,
    EvidenceScope, FixtureRow, ProducerPin, RegistryActivation, RegistryCarrier, RegistryEdition,
    RegistryIncomplete, RegistryKey, RegistryRole, CONFORMANCE_EXTENSION_ROWS, FD15_CORPUS_SHA256,
    FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256, FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256,
    PRE_CODE_ADMISSION_ROWS, PRE_CODE_REGISTRY_SCHEMA_VERSION, PRE_CODE_REGISTRY_SHA256,
    REGISTRY_SCHEMA_VERSION,
};

const FD15_PRODUCER_ID: &str = "fd15-python-independent";

// Feature: m4-server-core, Property AT-13/AT-C11: conformance-index positive closure and registry mutants

fn compile_parts() -> (Vec<RegistryKey>, Vec<FixtureRow>, Vec<ProducerPin>) {
    let keys = m4_registry_keys();
    let rows = pinned_fixture_rows(&keys);
    let producers = pinned_producers();
    (keys, rows, producers)
}

fn incomplete(
    keys: &[RegistryKey],
    rows: &[FixtureRow],
    producers: &[ProducerPin],
) -> RegistryIncomplete {
    match compile_manifest(REGISTRY_SCHEMA_VERSION, keys, rows, producers) {
        Err(ConformanceError::RegistryIncomplete(report)) => *report,
        Ok(_) => panic!("registry mutant unexpectedly compiled"),
    }
}

fn key_for(record_type: &'static str, variant: &'static str) -> RegistryKey {
    m4_registry_keys()
        .into_iter()
        .find(|key| key.record_type == record_type && key.variant == variant)
        .unwrap_or_else(|| panic!("missing {record_type}/{variant}"))
}

#[test]
fn pinned_manifest_compiles_as_a_positive_complete_mapping() {
    let manifest = m4_conformance_manifest().unwrap();
    assert!(!manifest.is_empty());
    assert_eq!(manifest.len(), m4_registry_keys().len());
    assert_eq!(
        manifest.len(),
        PRE_CODE_ADMISSION_ROWS + CONFORMANCE_EXTENSION_ROWS
    );
    assert_eq!(PRE_CODE_REGISTRY_SCHEMA_VERSION, "m4-registry-source/v1");
    assert_eq!(PRE_CODE_REGISTRY_SHA256.len(), 64);
    assert_eq!(REGISTRY_SCHEMA_VERSION, "m4-conformance-index/v1");
    let producer = manifest.producer(FD15_PRODUCER_ID).unwrap();
    assert_eq!(producer.implementation, FD15_GENERATOR_IDENTITY);
    assert_eq!(producer.version, FD15_GENERATOR_VERSION);
    assert_eq!(producer.implementation_pin, FD15_GENERATOR_SHA256);
    assert_eq!(producer.input_pin, FD15_INPUTS_SHA256);
    assert_eq!(FD15_CORPUS_SHA256.len(), 64);
}

#[test]
fn registry_contains_every_known_contract_legacy_registration_and_refused_name() {
    let keys = m4_registry_keys();
    for record_type in [
        "authority-event/v1",
        "envelope/v2",
        "logkeycert/v2",
        "rootdigest/v2",
        "checkpoint/v2",
        "strict-witness/v1",
        "identity/v2",
        "approval/v2",
        "delegation/v2",
        "delegation-revocation/v1",
        "merge-record/v1",
        "merge-conflict/v1",
        "merge-resolution/v1",
        "policy/v1",
        "policyreceipt/v1",
        "holdsubject/v1",
        "holdapproval/v1",
        "review-verdict/v1",
        "checkstmt/v1",
        "evidencemanifest/v1",
        "rulemanifest/v1",
        "scanevidence/v1",
        "release-manifest/v1",
        "repo-binding/v1",
        "redaction/v1",
        "redacted/v1",
        "legalhold/v1",
        "intent/v1",
        "agentrun/v1",
        "monitor-state/v1",
        "fork-evidence/v1",
        "http-request/v1",
        "action/v2",
        "land-receipt/v1",
        "capsule/v1",
    ] {
        assert!(
            keys.iter().any(|key| {
                key.record_type == record_type
                    && key.variant == "base"
                    && key.edition == RegistryEdition::M4
            }),
            "missing M4 contract {record_type}"
        );
    }
    for record_type in [
        "blob/v1",
        "chunk/v1",
        "manifest/v1",
        "action/v1",
        "envelope/v1",
        "identity/v1",
        "approval/v1",
        "delegation/v1",
        "localop/v1",
        "checkpoint/v1",
        "logkeycert/v1",
        "rootdigest/v1",
        "storedentry/v1",
        "artifactsig/v1",
        "artifactsigfile/v1",
        "secretkey/v1",
        "tree/v1",
        "change/v1",
        "view/v1",
        "conflict/v1",
        "storedrecord/v1",
        "publickey/v1",
        "wcstate/v1",
        "gitcommit/v1",
        "gitsync/v1",
        "gitlink/v1",
    ] {
        assert!(
            keys.iter().any(|key| {
                key.record_type == record_type
                    && key.variant == "base"
                    && key.activation == RegistryActivation::HistoricalVerify
            }),
            "missing historical registration {record_type}"
        );
    }
    for record_type in [
        "tag/v1",
        "coauthorattestation/v1",
        "deppointer/v1",
        "logfreeze/v1",
        "segmentgenesis/v1",
        "hashtranslation/v1",
        "hashmigration/v1",
        "workspace/v1",
        "workattempt/v1",
        "workcheckpoint/v1",
        "localop/v2",
    ] {
        assert!(
            keys.iter().any(|key| {
                key.record_type == record_type
                    && key.activation == RegistryActivation::ReservedRefused
            }),
            "missing reservation {record_type}"
        );
    }
    for record_type in [
        "review-comments",
        "artifact-provenance-ref",
        "namespace-event",
    ] {
        assert!(
            keys.iter().any(|key| {
                key.record_type == record_type
                    && key.activation == RegistryActivation::UnallocatedRefused
            }),
            "missing unallocated refusal {record_type}"
        );
    }
}

#[test]
fn lookup_is_exact_for_every_tuple_dimension() {
    let manifest = m4_conformance_manifest().unwrap();
    let key = key_for("envelope/v2", "base");
    assert!(manifest.get(&key).is_some());
    for changed in [
        RegistryKey {
            edition: RegistryEdition::HistoricalV1,
            ..key
        },
        RegistryKey {
            record_type: "envelope/v1",
            ..key
        },
        RegistryKey {
            variant: "unknown",
            ..key
        },
        RegistryKey {
            carrier: RegistryCarrier::Object,
            ..key
        },
        RegistryKey {
            role: RegistryRole::Root,
            ..key
        },
        RegistryKey {
            activation: RegistryActivation::InactiveRefused,
            ..key
        },
    ] {
        assert!(
            manifest.get(&changed).is_none(),
            "non-exact key matched: {changed:?}"
        );
    }
}

#[test]
fn deleting_a_fixture_row_is_registry_incomplete() {
    let (keys, rows, producers) = compile_parts();
    let missing = rows[0].key;
    let rows_without: Vec<_> = rows
        .iter()
        .copied()
        .filter(|row| row.key != missing)
        .collect();
    let report = incomplete(&keys, &rows_without, &producers);
    assert_eq!(report.missing_keys, vec![missing]);
    assert!(report.orphan_rows.is_empty());
}

#[test]
fn adding_an_orphan_fixture_row_is_registry_incomplete() {
    let (keys, mut rows, producers) = compile_parts();
    let orphan = RegistryKey::new(
        RegistryEdition::M4,
        "not-in-registry/v1",
        "base",
        RegistryCarrier::Object,
        RegistryRole::NotApplicable,
        RegistryActivation::Core,
    );
    rows.push(FixtureRow {
        key: orphan,
        producer: FD15_PRODUCER_ID,
        artifact: "vectors/tags-prefix.txt",
        artifact_sha256: TAGS_PREFIX_SHA256,
        evidence: EvidenceKind::Positive,
        scope: EvidenceScope::NarrowProduction,
    });
    let report = incomplete(&keys, &rows, &producers);
    assert_eq!(report.orphan_rows, vec![orphan]);
}

#[test]
fn deleting_a_used_producer_is_registry_incomplete() {
    let (keys, rows, producers) = compile_parts();
    let report = incomplete(&keys, &rows, &producers[..0]);
    assert_eq!(report.missing_producers, vec![FD15_PRODUCER_ID]);
    assert!(report.orphan_producers.is_empty());
}

#[test]
fn adding_an_orphan_producer_is_registry_incomplete() {
    let (keys, rows, mut producers) = compile_parts();
    producers.push(ProducerPin {
        id: "orphan-producer",
        implementation: "unused/independent",
        version: "0",
        implementation_pin: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        input_pin: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    });
    let report = incomplete(&keys, &rows, &producers);
    assert_eq!(report.orphan_producers, vec!["orphan-producer"]);
}

#[test]
fn duplicate_tuples_are_registry_incomplete_even_when_bytes_are_identical() {
    let (mut keys, mut rows, producers) = compile_parts();
    keys.push(keys[0]);
    rows.push(rows[0]);
    let report = incomplete(&keys, &rows, &producers);
    assert_eq!(report.duplicate_keys, vec![keys[0]]);
}

#[test]
fn evidence_polarity_must_match_activation() {
    let (keys, mut rows, producers) = compile_parts();
    let core_index = rows
        .iter()
        .position(|row| row.key.activation == RegistryActivation::Core)
        .unwrap();
    rows[core_index].evidence = EvidenceKind::Refusal;
    let inactive_index = rows
        .iter()
        .position(|row| row.key.activation == RegistryActivation::InactiveRefused)
        .unwrap();
    rows[inactive_index].evidence = EvidenceKind::Positive;
    let report = incomplete(&keys, &rows, &producers);
    assert_eq!(report.wrong_evidence.len(), 2);
    assert!(report.wrong_evidence.contains(&rows[core_index].key));
    assert!(report.wrong_evidence.contains(&rows[inactive_index].key));
}

#[test]
fn malformed_pins_are_not_accepted_as_hexadecimal_evidence() {
    let (keys, mut rows, mut producers) = compile_parts();
    rows[0].artifact_sha256 = "not-hex";
    producers[0].implementation_pin = "UPPERCASE-IS-NOT-A-PIN";
    let report = incomplete(&keys, &rows, &producers);
    assert!(report.invalid_pins.contains(&rows[0].artifact));
    assert!(report.invalid_pins.contains(&FD15_PRODUCER_ID));
}

#[test]
fn inactive_and_companion_branches_have_explicit_refusals() {
    let cases = [
        (
            "feature",
            "dedicated-carrier",
            ActivationRefusal::InactiveBranch,
        ),
        (
            "feature",
            "reference-merge",
            ActivationRefusal::InactiveBranch,
        ),
        (
            "time-tier",
            "2-independent-strict",
            ActivationRefusal::InactiveBranch,
        ),
        (
            "authority-event/v1",
            "9-multi-repo-batch",
            ActivationRefusal::InactiveBranch,
        ),
        (
            "capsule/v1",
            "other-kinds",
            ActivationRefusal::InactiveBranch,
        ),
        (
            "feature",
            "review-companion",
            ActivationRefusal::DisabledCapability,
        ),
        (
            "review-verdict/v1",
            "base",
            ActivationRefusal::DisabledCapability,
        ),
    ];
    let manifest = m4_conformance_manifest().unwrap();
    for (record_type, variant, refusal) in cases {
        let key = key_for(record_type, variant);
        assert_eq!(
            manifest.admission(&key),
            Some(Err(refusal)),
            "{record_type}/{variant}"
        );
        assert!(refusal.code().starts_with("ERR_"));
    }
}

#[test]
fn historical_and_reserved_activation_refusals_are_distinct() {
    let legacy = key_for("action/v1", "base");
    let reserved = key_for("tag/v1", "base");
    let unallocated = key_for("namespace-event", "base");
    let manifest = m4_conformance_manifest().unwrap();
    assert_eq!(
        manifest.admission(&legacy),
        Some(Err(ActivationRefusal::LegacyAuthorityWrite))
    );
    assert_eq!(
        manifest.admission(&reserved),
        Some(Err(ActivationRefusal::ReservedValue))
    );
    assert_eq!(
        manifest.admission(&unallocated),
        Some(Err(ActivationRefusal::UnallocatedName))
    );
}

#[test]
fn core_rows_are_the_only_new_authority_admissions() {
    for key in m4_registry_keys() {
        match key.activation {
            RegistryActivation::Core => {
                assert!(key.activation.admits_new_authority());
                assert_eq!(key.activation.admission(), Ok(()));
                assert_eq!(key.activation.required_evidence(), EvidenceKind::Positive);
            }
            RegistryActivation::HistoricalVerify => {
                assert!(!key.activation.admits_new_authority());
                assert_eq!(key.activation.required_evidence(), EvidenceKind::Positive);
            }
            _ => {
                assert!(!key.activation.admits_new_authority());
                assert!(key.activation.refusal().is_some());
                assert_eq!(key.activation.required_evidence(), EvidenceKind::Refusal);
            }
        }
    }
}

#[test]
fn wrong_registry_schema_version_is_registry_incomplete() {
    let (keys, rows, producers) = compile_parts();
    let report = match compile_manifest("m4-conformance-index/v0", &keys, &rows, &producers) {
        Err(ConformanceError::RegistryIncomplete(report)) => report,
        Ok(_) => panic!("wrong registry schema unexpectedly compiled"),
    };
    assert!(report.wrong_schema_version);
}

#[test]
fn duplicate_producer_identity_is_not_an_orphan_or_missing_producer() {
    let (keys, rows, mut producers) = compile_parts();
    producers.push(producers[0]);
    let report = incomplete(&keys, &rows, &producers);
    assert_eq!(report.duplicate_producers, vec![FD15_PRODUCER_ID]);
    assert!(report.missing_producers.is_empty());
    assert!(report.orphan_producers.is_empty());
}

#[test]
fn precise_activation_refusals_map_to_existing_core_refusal_reasons() {
    assert_eq!(
        ActivationRefusal::DisabledCapability.refusal_reason(),
        RefusalReason::CapabilityUnavailable
    );
    assert_eq!(
        ActivationRefusal::ReservedValue.refusal_reason(),
        RefusalReason::CapabilityUnavailable
    );
    assert_eq!(
        ActivationRefusal::InactiveBranch.refusal_reason(),
        RefusalReason::CapabilityUnavailable
    );
    assert_eq!(
        ActivationRefusal::UnallocatedName.refusal_reason(),
        RefusalReason::MalformedInput
    );
    assert_eq!(
        ActivationRefusal::LegacyAuthorityWrite.refusal_reason(),
        RefusalReason::LegacyAuthorityWrite
    );
}

#[test]
fn fixture_rows_preserve_the_fd15_validity_boundary() {
    let keys = m4_registry_keys();
    let rows = pinned_fixture_rows(&keys);
    let scope_of = |record_type: &'static str, variant: &'static str| {
        rows.iter()
            .find(|row| row.key.record_type == record_type && row.key.variant == variant)
            .unwrap_or_else(|| panic!("missing {record_type}/{variant}"))
            .scope
    };
    assert_eq!(scope_of("action/v2", "base"), EvidenceScope::CompleteCorpus);
    assert_eq!(
        scope_of("policyreceipt/v1", "base"),
        EvidenceScope::StructuralOnly
    );
    assert_eq!(
        scope_of("identity/v2", "base"),
        EvidenceScope::NarrowProduction
    );
    assert_eq!(
        scope_of("feature", "review-companion"),
        EvidenceScope::NarrowProduction
    );
}

#[test]
fn cached_conformance_manifest_matches_uncached_compilation() {
    let (keys, rows, producers) = compile_parts();
    let uncached = compile_manifest(REGISTRY_SCHEMA_VERSION, &keys, &rows, &producers).unwrap();
    let first = m4_conformance_manifest_ref().unwrap();
    let second = m4_conformance_manifest_ref().unwrap();
    assert!(std::ptr::eq(first, second));
    assert_eq!(first, &uncached);
    assert_eq!(m4_conformance_manifest().unwrap(), *first);
}
