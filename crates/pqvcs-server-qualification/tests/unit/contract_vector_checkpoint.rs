use crate::test_fixtures::freeze;
use pqvcs_server_qualification::conformance_index::{
    m4_conformance_manifest_ref, FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256,
    FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256, REGISTRY_SCHEMA_VERSION,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    evaluate_checkpoint, CheckpointError, CheckpointIncomplete, ConformanceEvidence,
    ContractVectorCheckpoint, CorpusEvidence, ErrorMatrixEvidence, ErrorPositionRow,
    IndependentProducer, RecordCoverage, SplitReviewEvidence, SupplyChainEvidence,
    VectorFamilyCoverage, WindowsReproEvidence, CANONICAL_VECTOR_ERRORS, CHECKPOINT_SCHEMA_VERSION,
    CONFORMANCE_EVIDENCE_SCHEMA_VERSION, CORPUS_EVIDENCE_SCHEMA_VERSION,
    ERROR_MATRIX_SCHEMA_VERSION, POSITION_RULE_ID, REPRO_EVIDENCE_SCHEMA_VERSION,
    REQUIRED_CRYPTO_PROVIDER, REQUIRED_CRYPTO_PROVIDER_VERSION, REQUIRED_CRYPTO_SYS,
    REQUIRED_CRYPTO_SYS_VERSION, REQUIRED_OPERATIONAL_CONTEXTS, REQUIRED_RESERVED_NAME_REFUSALS,
    REQUIRED_UNALLOCATED_NAME_REFUSALS, REQUIRED_VECTOR_FAMILIES, SELECTED_BALLOT, SELECTED_HEADER,
    SELECTED_HEADER_HEX, SPLIT_REVIEW_SCHEMA_VERSION, SUPPLY_CHAIN_EVIDENCE_SCHEMA_VERSION,
};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus_ref;
use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};

const SHA64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA64B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn producer() -> IndependentProducer<'static> {
    IndependentProducer {
        identity: FD15_GENERATOR_IDENTITY,
        version: FD15_GENERATOR_VERSION,
        implementation_sha256: FD15_GENERATOR_SHA256,
        input_manifest_sha256: FD15_INPUTS_SHA256,
        independence_verified: true,
        no_production_parser_reuse_verified: true,
        no_production_encoder_reuse_verified: true,
    }
}

struct Fixture {
    records: Vec<RecordCoverage<'static>>,
    families: Vec<VectorFamilyCoverage<'static>>,
    errors: Vec<ErrorPositionRow<'static>>,
}

impl Fixture {
    fn new() -> Self {
        let targets = m4_decoder_corpus_ref()
            .unwrap()
            .targets()
            .map(|(record_type, _)| record_type)
            .collect::<Vec<_>>();
        assert_eq!(targets.len(), 35);
        let records = targets
            .iter()
            .map(|record_type| RecordCoverage {
                record_type,
                positive_cases: 1,
                negative_cases: 2,
                single_field_mutations: 1,
                valid_prefix_truncations: 1,
                artifact_sha256: SHA64,
            })
            .collect();
        let families = REQUIRED_VECTOR_FAMILIES
            .iter()
            .map(|family| VectorFamilyCoverage {
                family,
                positive_cases: 1,
                negative_cases: 2,
                single_field_mutations: 1,
                valid_prefix_truncations: 1,
                artifact_sha256: SHA64,
            })
            .collect();
        let errors = (0..90)
            .map(|i| {
                let (error, offset) = match i {
                    88 => ("RunAlreadyConsumed", None),
                    89 => ("Incomplete", None),
                    _ => ("Truncated", Some(1)),
                };
                ErrorPositionRow {
                    case_id: Box::leak(format!("negative-{i:03}").into_boxed_str()),
                    error,
                    field: "tag",
                    offset,
                    artifact_sha256: SHA64,
                }
            })
            .collect();
        Self {
            records,
            families,
            errors,
        }
    }

    fn packet(&self) -> ContractVectorCheckpoint<'_> {
        ContractVectorCheckpoint {
            schema_version: CHECKPOINT_SCHEMA_VERSION,
            freeze: freeze(),
            conformance: ConformanceEvidence {
                schema_version: CONFORMANCE_EVIDENCE_SCHEMA_VERSION,
                freeze: freeze(),
                artifact_sha256: SHA64,
                registry_schema_version: REGISTRY_SCHEMA_VERSION,
                registry_rows: m4_conformance_manifest_ref().unwrap().rows().count(),
                supported_tags: 35,
                canonical_errors: CANONICAL_VECTOR_ERRORS.len(),
                feature_floors: 2,
                positive_vector_hashes: 46,
                negative_mutations: 90,
                producer: producer(),
            },
            corpus: CorpusEvidence {
                schema_version: CORPUS_EVIDENCE_SCHEMA_VERSION,
                freeze: freeze(),
                artifact_sha256: SHA64,
                ballot: SELECTED_BALLOT,
                header: SELECTED_HEADER,
                header_hex: SELECTED_HEADER_HEX,
                operational_contexts: &REQUIRED_OPERATIONAL_CONTEXTS,
                generator_command: "python3 docs/research/pre-m4/fd15-vectors/encode_vectors.py",
                output_sha256: SHA64,
                corpus_sha256: SHA64,
                mutation_manifest_sha256: SHA64,
                polarity_check_sha256: SHA64,
                generator: producer(),
                key_references: 3,
                positive_cases: 46,
                negative_cases: 90,
                reserved_name_refusals: REQUIRED_RESERVED_NAME_REFUSALS,
                unallocated_name_refusals: REQUIRED_UNALLOCATED_NAME_REFUSALS,
                record_coverage: &self.records,
                family_coverage: &self.families,
            },
            supply_chain: SupplyChainEvidence {
                schema_version: SUPPLY_CHAIN_EVIDENCE_SCHEMA_VERSION,
                freeze: freeze(),
                build_firewall_report_sha256: SHA64,
                qualification_report_sha256: SHA64,
                provenance_attestation_sha256: SHA64,
                sbom_sha256: SHA64,
                cargo_deny_report_sha256: SHA64,
                cargo_vet_report_sha256: SHA64,
                offline_source_archive_sha256: SHA64,
                cargo_lock_sha256: SHA64,
                approved_graph_sha256: SHA64,
                registry_packages: 100,
                workspace_packages: 10,
                crypto_provider: REQUIRED_CRYPTO_PROVIDER,
                crypto_provider_version: REQUIRED_CRYPTO_PROVIDER_VERSION,
                crypto_sys: REQUIRED_CRYPTO_SYS,
                crypto_sys_version: REQUIRED_CRYPTO_SYS_VERSION,
                crypto_provider_count: 1,
                test_signer_free_release_dag: true,
                substitute_source_negative_detected: true,
                comparison: "exact-pass",
            },
            windows_repro: WindowsReproEvidence {
                schema_version: REPRO_EVIDENCE_SCHEMA_VERSION,
                freeze: freeze(),
                platform: HostPlatform::Windows,
                left_environment: "runner-windows-a",
                right_environment: "runner-windows-b",
                left_record_sha256: SHA64,
                right_record_sha256: SHA64B,
                report_sha256: SHA64,
                artifact_count: 2,
                comparison: "exact-pass",
                source_date_epoch_pinned: true,
                brepro_used: true,
                path_remapping_used: true,
                toolchain_inputs_match: true,
                artifact_digests_match: true,
            },
            error_matrix: ErrorMatrixEvidence {
                schema_version: ERROR_MATRIX_SCHEMA_VERSION,
                freeze: freeze(),
                artifact_sha256: SHA64,
                position_rule: POSITION_RULE_ID,
                rows: &self.errors,
            },
            split_review: SplitReviewEvidence {
                schema_version: SPLIT_REVIEW_SCHEMA_VERSION,
                freeze: freeze(),
                reviewer_identity: "human-split-reviewer",
                reviewer_key_id: SHA64,
                producer_identity: FD15_GENERATOR_IDENTITY,
                consumer_identity: "pqvcs-rust-consumer",
                artifact_sha256: SHA64,
                decision: "approved",
                reviewed_cases: 136,
                human_reviewer_verified: true,
                exact_scope_verified: true,
                independent_of_producer: true,
                independent_of_consumer: true,
                production_parser_reuse_absent: true,
                production_encoder_reuse_absent: true,
            },
        }
    }
}

fn incomplete(packet: ContractVectorCheckpoint<'_>) -> CheckpointIncomplete {
    match evaluate_checkpoint(freeze(), packet) {
        Err(CheckpointError::Incomplete(report)) => *report,
        Ok(_) => panic!("mutant checkpoint unexpectedly passed"),
    }
}

#[test]
fn complete_checkpoint_packet_passes() {
    let fixture = Fixture::new();
    let verified = evaluate_checkpoint(freeze(), fixture.packet()).unwrap();
    assert_eq!(verified.record_types, 35);
    assert_eq!(verified.vector_families, REQUIRED_VECTOR_FAMILIES.len());
    assert_eq!(verified.positive_cases, 46);
    assert_eq!(verified.negative_cases, 90);
    assert_eq!(verified.error_rows, 90);
}

#[test]
fn wrong_freeze_binding_is_refused() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.corpus.freeze.commit = "ffffffffffffffffffffffffffffffffffffffff";
    let report = incomplete(packet);
    assert!(report.wrong_freeze_bindings.iter().any(|x| x == "corpus"));
}

#[test]
fn missing_required_vector_family_is_refused() {
    let mut fixture = Fixture::new();
    fixture.families.retain(|row| row.family != "strict-hss");
    let report = incomplete(fixture.packet());
    assert!(report
        .missing_vector_families
        .iter()
        .any(|x| x == "strict-hss"));
}

#[test]
fn missing_record_coverage_is_refused() {
    let mut fixture = Fixture::new();
    fixture
        .records
        .retain(|row| row.record_type != "identity/v2");
    let report = incomplete(fixture.packet());
    assert!(report
        .missing_record_coverage
        .iter()
        .any(|x| x == "identity/v2"));
}

#[test]
fn hollow_positive_without_truncation_negative_is_refused() {
    let mut fixture = Fixture::new();
    fixture.records[0].valid_prefix_truncations = 0;
    let report = incomplete(fixture.packet());
    assert!(report
        .hollow_coverage
        .iter()
        .any(|x| x.contains("valid-prefix/truncation")));
}

#[test]
fn malformed_external_freeze_is_refused_even_if_packet_matches_it() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    let bad = FreezeTree {
        commit: "not-a-commit",
        tree: "not-a-tree",
    };
    packet.freeze = bad;
    packet.conformance.freeze = bad;
    packet.corpus.freeze = bad;
    packet.supply_chain.freeze = bad;
    packet.windows_repro.freeze = bad;
    packet.error_matrix.freeze = bad;
    packet.split_review.freeze = bad;
    match evaluate_checkpoint(bad, packet) {
        Err(CheckpointError::Incomplete(report)) => assert!(report
            .invalid_freeze_ids
            .iter()
            .any(|x| x == "external_freeze")),
        Ok(_) => panic!("malformed external freeze unexpectedly passed"),
    }
}

#[test]
fn generator_command_must_name_the_canonical_independent_script() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.corpus.generator_command = "python3 encode_vectors.py";
    let report = incomplete(packet);
    assert!(report
        .corpus_failures
        .iter()
        .any(|x| x.contains("generator command")));
}

#[test]
fn windows_build_records_must_be_distinct_environment_evidence() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.windows_repro.right_record_sha256 = packet.windows_repro.left_record_sha256;
    let report = incomplete(packet);
    assert!(report
        .repro_failures
        .iter()
        .any(|x| x.contains("not distinct environment evidence")));
}

#[test]
fn substitute_source_negative_must_be_detected() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.supply_chain.substitute_source_negative_detected = false;
    let report = incomplete(packet);
    assert!(report
        .supply_chain_failures
        .iter()
        .any(|x| x.contains("substitute-source")));
}

#[test]
fn same_windows_environment_is_not_reproducibility_evidence() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.windows_repro.right_environment = packet.windows_repro.left_environment;
    let report = incomplete(packet);
    assert!(report
        .repro_failures
        .iter()
        .any(|x| x.contains("not independent")));
}

#[test]
fn matrix_must_cover_every_negative_case_with_canonical_error() {
    let mut fixture = Fixture::new();
    fixture.errors.pop();
    let report = incomplete(fixture.packet());
    assert!(report
        .error_matrix_failures
        .iter()
        .any(|x| x.contains("negative vector count")));

    let mut fixture = Fixture::new();
    fixture.errors[0].error = "FabricatedError";
    let report = incomplete(fixture.packet());
    assert!(report
        .error_matrix_failures
        .iter()
        .any(|x| x.contains("noncanonical error")));
}

#[test]
fn split_review_must_be_independent_and_cover_complete_corpus() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.split_review.reviewer_identity = FD15_GENERATOR_IDENTITY;
    let report = incomplete(packet);
    assert!(report
        .split_review_failures
        .iter()
        .any(|x| x.contains("not separate")));

    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.split_review.reviewed_cases -= 1;
    let report = incomplete(packet);
    assert!(report
        .split_review_failures
        .iter()
        .any(|x| x.contains("complete corpus")));
}

#[test]
fn production_reuse_or_unverified_independence_is_refused() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.corpus.generator.no_production_parser_reuse_verified = false;
    let report = incomplete(packet);
    assert!(report
        .corpus_failures
        .iter()
        .any(|x| x.contains("parser reuse")));
}

#[test]
fn matrix_positions_follow_the_exact_state_error_rule() {
    let mut fixture = Fixture::new();
    fixture.errors[0].error = "RunAlreadyConsumed";
    let report = incomplete(fixture.packet());
    assert!(report
        .error_matrix_failures
        .iter()
        .any(|x| x.contains("must not have a byte position")));

    let mut fixture = Fixture::new();
    fixture.errors[0].offset = None;
    let report = incomplete(fixture.packet());
    assert!(report
        .error_matrix_failures
        .iter()
        .any(|x| x.contains("missing its exact position")));
}

#[test]
fn coverage_counts_cannot_exceed_corpus_totals() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.corpus.negative_cases = 83;
    let report = incomplete(packet);
    assert!(report
        .corpus_failures
        .iter()
        .any(|x| x.contains("record coverage counts exceed")));
}

#[test]
fn canonical_error_manifest_count_is_exact() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.conformance.canonical_errors += 1;
    let report = incomplete(packet);
    assert!(report
        .conformance_failures
        .iter()
        .any(|x| x.contains("canonical error count mismatch")));
}

#[test]
fn reviewer_must_be_separate_from_consumer_as_well_as_producer() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.split_review.reviewer_identity = packet.split_review.consumer_identity;
    let report = incomplete(packet);
    assert!(report
        .split_review_failures
        .iter()
        .any(|x| x.contains("not separate")));
}

#[test]
fn wrong_schema_is_refused() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.schema_version = "m4-contract-vector-checkpoint/v0";
    assert!(incomplete(packet).wrong_schema_version);
}

#[test]
fn malformed_digest_is_refused_with_exact_field() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.corpus.corpus_sha256 = "not-a-sha256";
    let report = incomplete(packet);
    assert!(report
        .invalid_digests
        .iter()
        .any(|x| x == "corpus.corpus_sha256"));
}

#[test]
fn ballot_contexts_are_exact_for_selected_native_a_bytes() {
    let fixture = Fixture::new();
    let mut packet = fixture.packet();
    packet.corpus.operational_contexts = &["sor/ticket/1\0"];
    let report = incomplete(packet);
    assert!(report
        .corpus_failures
        .iter()
        .any(|x| x.contains("operational signed contexts")));
}
