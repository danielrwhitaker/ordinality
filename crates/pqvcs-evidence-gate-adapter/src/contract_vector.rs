//! JSON adapter for the task 1.100 contract/vector checkpoint.
//!
//! The adapter parses one immutable packet and forwards exact facts to the
//! sans-I/O checkpoint. It does not execute generators, infer coverage from
//! command success, or treat artifact presence as evidence.

use std::path::Path;

use pqvcs_server_qualification::contract_vector_checkpoint::{
    evaluate_checkpoint, CheckpointError, CheckpointVerification, ConformanceEvidence,
    ContractVectorCheckpoint, CorpusEvidence, ErrorMatrixEvidence, ErrorPositionRow,
    IndependentProducer, RecordCoverage, SplitReviewEvidence, SupplyChainEvidence,
    VectorFamilyCoverage, WindowsReproEvidence,
};
use pqvcs_server_qualification::evidence_gate::FreezeTree;
use serde_json::Value;

use crate::json_util::{
    array, boolean, count, object, parse_freeze, parse_host_platform, parse_producer,
    parse_vector_family, read_json_file, require_keys, shape, text,
};
use crate::AdapterError;

fn optional_count_u64(value: &Value, path: &str, key: &str) -> Result<Option<u64>, AdapterError> {
    match value.get(key) {
        Some(Value::Null) => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or_else(|| {
            shape(
                path,
                format!("missing nonnegative integer or null field {key}"),
            )
        }),
        None => Err(shape(
            path,
            format!("missing nonnegative integer or null field {key}"),
        )),
    }
}
fn parse_conformance<'a>(
    value: &'a Value,
    path: &str,
) -> Result<ConformanceEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "registry_schema_version",
            "registry_rows",
            "supported_tags",
            "canonical_errors",
            "feature_floors",
            "positive_vector_hashes",
            "negative_mutations",
            "producer",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let producer = object(value, path, "producer")?;
    Ok(ConformanceEvidence {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        registry_schema_version: text(value, path, "registry_schema_version")?,
        registry_rows: count(value, path, "registry_rows")?,
        supported_tags: count(value, path, "supported_tags")?,
        canonical_errors: count(value, path, "canonical_errors")?,
        feature_floors: count(value, path, "feature_floors")?,
        positive_vector_hashes: count(value, path, "positive_vector_hashes")?,
        negative_mutations: count(value, path, "negative_mutations")?,
        producer: parse_producer(producer, &format!("{path}.producer"))?,
    })
}
fn parse_record_coverage<'a>(
    value: &'a Value,
    path: &str,
) -> Result<RecordCoverage<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "record_type",
            "positive_cases",
            "negative_cases",
            "single_field_mutations",
            "valid_prefix_truncations",
            "artifact_sha256",
        ],
    )?;
    Ok(RecordCoverage {
        record_type: text(value, path, "record_type")?,
        positive_cases: count(value, path, "positive_cases")?,
        negative_cases: count(value, path, "negative_cases")?,
        single_field_mutations: count(value, path, "single_field_mutations")?,
        valid_prefix_truncations: count(value, path, "valid_prefix_truncations")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}
fn parse_supply_chain<'a>(
    value: &'a Value,
    path: &str,
) -> Result<SupplyChainEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "build_firewall_report_sha256",
            "qualification_report_sha256",
            "provenance_attestation_sha256",
            "sbom_sha256",
            "cargo_deny_report_sha256",
            "cargo_vet_report_sha256",
            "offline_source_archive_sha256",
            "cargo_lock_sha256",
            "approved_graph_sha256",
            "registry_packages",
            "workspace_packages",
            "crypto_provider",
            "crypto_provider_version",
            "crypto_sys",
            "crypto_sys_version",
            "crypto_provider_count",
            "test_signer_free_release_dag",
            "substitute_source_negative_detected",
            "comparison",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(SupplyChainEvidence {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        build_firewall_report_sha256: text(value, path, "build_firewall_report_sha256")?,
        qualification_report_sha256: text(value, path, "qualification_report_sha256")?,
        provenance_attestation_sha256: text(value, path, "provenance_attestation_sha256")?,
        sbom_sha256: text(value, path, "sbom_sha256")?,
        cargo_deny_report_sha256: text(value, path, "cargo_deny_report_sha256")?,
        cargo_vet_report_sha256: text(value, path, "cargo_vet_report_sha256")?,
        offline_source_archive_sha256: text(value, path, "offline_source_archive_sha256")?,
        cargo_lock_sha256: text(value, path, "cargo_lock_sha256")?,
        approved_graph_sha256: text(value, path, "approved_graph_sha256")?,
        registry_packages: count(value, path, "registry_packages")?,
        workspace_packages: count(value, path, "workspace_packages")?,
        crypto_provider: text(value, path, "crypto_provider")?,
        crypto_provider_version: text(value, path, "crypto_provider_version")?,
        crypto_sys: text(value, path, "crypto_sys")?,
        crypto_sys_version: text(value, path, "crypto_sys_version")?,
        crypto_provider_count: count(value, path, "crypto_provider_count")?,
        test_signer_free_release_dag: boolean(value, path, "test_signer_free_release_dag")?,
        substitute_source_negative_detected: boolean(
            value,
            path,
            "substitute_source_negative_detected",
        )?,
        comparison: text(value, path, "comparison")?,
    })
}
fn parse_repro<'a>(value: &'a Value, path: &str) -> Result<WindowsReproEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "platform",
            "left_environment",
            "right_environment",
            "left_record_sha256",
            "right_record_sha256",
            "report_sha256",
            "artifact_count",
            "comparison",
            "source_date_epoch_pinned",
            "brepro_used",
            "path_remapping_used",
            "toolchain_inputs_match",
            "artifact_digests_match",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(WindowsReproEvidence {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        platform: parse_host_platform(value, path)?,
        left_environment: text(value, path, "left_environment")?,
        right_environment: text(value, path, "right_environment")?,
        left_record_sha256: text(value, path, "left_record_sha256")?,
        right_record_sha256: text(value, path, "right_record_sha256")?,
        report_sha256: text(value, path, "report_sha256")?,
        artifact_count: count(value, path, "artifact_count")?,
        comparison: text(value, path, "comparison")?,
        source_date_epoch_pinned: boolean(value, path, "source_date_epoch_pinned")?,
        brepro_used: boolean(value, path, "brepro_used")?,
        path_remapping_used: boolean(value, path, "path_remapping_used")?,
        toolchain_inputs_match: boolean(value, path, "toolchain_inputs_match")?,
        artifact_digests_match: boolean(value, path, "artifact_digests_match")?,
    })
}
fn parse_error_row<'a>(value: &'a Value, path: &str) -> Result<ErrorPositionRow<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &["case_id", "error", "field", "offset", "artifact_sha256"],
    )?;
    Ok(ErrorPositionRow {
        case_id: text(value, path, "case_id")?,
        error: text(value, path, "error")?,
        field: text(value, path, "field")?,
        offset: optional_count_u64(value, path, "offset")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
    })
}
fn parse_matrix<'a>(
    value: &'a Value,
    path: &str,
) -> Result<(ErrorMatrixEvidence<'a>, Vec<ErrorPositionRow<'a>>), AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "position_rule",
            "rows",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let mut rows = Vec::new();
    for row in array(value, path, "rows")? {
        rows.push(parse_error_row(row, &format!("{path}.rows[]"))?);
    }
    Ok((
        ErrorMatrixEvidence {
            schema_version: text(value, path, "schema_version")?,
            freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
            artifact_sha256: text(value, path, "artifact_sha256")?,
            position_rule: text(value, path, "position_rule")?,
            rows: &[],
        },
        rows,
    ))
}
fn parse_split_review<'a>(
    value: &'a Value,
    path: &str,
) -> Result<SplitReviewEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "reviewer_identity",
            "reviewer_key_id",
            "producer_identity",
            "consumer_identity",
            "artifact_sha256",
            "decision",
            "reviewed_cases",
            "human_reviewer_verified",
            "exact_scope_verified",
            "independent_of_producer",
            "independent_of_consumer",
            "production_parser_reuse_absent",
            "production_encoder_reuse_absent",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    Ok(SplitReviewEvidence {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        reviewer_identity: text(value, path, "reviewer_identity")?,
        reviewer_key_id: text(value, path, "reviewer_key_id")?,
        producer_identity: text(value, path, "producer_identity")?,
        consumer_identity: text(value, path, "consumer_identity")?,
        artifact_sha256: text(value, path, "artifact_sha256")?,
        decision: text(value, path, "decision")?,
        reviewed_cases: count(value, path, "reviewed_cases")?,
        human_reviewer_verified: boolean(value, path, "human_reviewer_verified")?,
        exact_scope_verified: boolean(value, path, "exact_scope_verified")?,
        independent_of_producer: boolean(value, path, "independent_of_producer")?,
        independent_of_consumer: boolean(value, path, "independent_of_consumer")?,
        production_parser_reuse_absent: boolean(value, path, "production_parser_reuse_absent")?,
        production_encoder_reuse_absent: boolean(value, path, "production_encoder_reuse_absent")?,
    })
}

struct CheckpointParts<'a> {
    schema_version: &'a str,
    freeze: FreezeTree<'a>,
    conformance: ConformanceEvidence<'a>,
    corpus_schema: &'a str,
    corpus_freeze: FreezeTree<'a>,
    corpus_artifact_sha256: &'a str,
    ballot: &'a str,
    header: &'a str,
    header_hex: &'a str,
    operational_contexts: Vec<&'a str>,
    generator_command: &'a str,
    output_sha256: &'a str,
    corpus_sha256: &'a str,
    mutation_manifest_sha256: &'a str,
    polarity_check_sha256: &'a str,
    generator: IndependentProducer<'a>,
    key_references: usize,
    positive_cases: usize,
    negative_cases: usize,
    reserved_name_refusals: usize,
    unallocated_name_refusals: usize,
    record_coverage: Vec<RecordCoverage<'a>>,
    family_coverage: Vec<VectorFamilyCoverage<'a>>,
    supply_chain: SupplyChainEvidence<'a>,
    windows_repro: WindowsReproEvidence<'a>,
    matrix_schema: &'a str,
    matrix_freeze: FreezeTree<'a>,
    matrix_artifact_sha256: &'a str,
    position_rule: &'a str,
    error_rows: Vec<ErrorPositionRow<'a>>,
    split_review: SplitReviewEvidence<'a>,
}

impl<'a> CheckpointParts<'a> {
    fn packet(&self) -> ContractVectorCheckpoint<'_> {
        ContractVectorCheckpoint {
            schema_version: self.schema_version,
            freeze: self.freeze,
            conformance: self.conformance,
            corpus: CorpusEvidence {
                schema_version: self.corpus_schema,
                freeze: self.corpus_freeze,
                artifact_sha256: self.corpus_artifact_sha256,
                ballot: self.ballot,
                header: self.header,
                header_hex: self.header_hex,
                operational_contexts: &self.operational_contexts,
                generator_command: self.generator_command,
                output_sha256: self.output_sha256,
                corpus_sha256: self.corpus_sha256,
                mutation_manifest_sha256: self.mutation_manifest_sha256,
                polarity_check_sha256: self.polarity_check_sha256,
                generator: self.generator,
                key_references: self.key_references,
                positive_cases: self.positive_cases,
                negative_cases: self.negative_cases,
                reserved_name_refusals: self.reserved_name_refusals,
                unallocated_name_refusals: self.unallocated_name_refusals,
                record_coverage: &self.record_coverage,
                family_coverage: &self.family_coverage,
            },
            supply_chain: self.supply_chain,
            windows_repro: self.windows_repro,
            error_matrix: ErrorMatrixEvidence {
                schema_version: self.matrix_schema,
                freeze: self.matrix_freeze,
                artifact_sha256: self.matrix_artifact_sha256,
                position_rule: self.position_rule,
                rows: &self.error_rows,
            },
            split_review: self.split_review,
        }
    }
}

fn parse_parts(value: &Value) -> Result<CheckpointParts<'_>, AdapterError> {
    require_keys(
        value,
        "packet",
        &[
            "schema_version",
            "freeze",
            "conformance",
            "corpus",
            "supply_chain",
            "windows_repro",
            "error_matrix",
            "split_review",
        ],
    )?;
    let freeze_value = object(value, "packet", "freeze")?;
    let conformance_value = object(value, "packet", "conformance")?;
    let corpus = object(value, "packet", "corpus")?;
    require_keys(
        corpus,
        "corpus",
        &[
            "schema_version",
            "freeze",
            "artifact_sha256",
            "ballot",
            "header",
            "header_hex",
            "operational_contexts",
            "generator_command",
            "output_sha256",
            "corpus_sha256",
            "mutation_manifest_sha256",
            "polarity_check_sha256",
            "generator",
            "key_references",
            "positive_cases",
            "negative_cases",
            "reserved_name_refusals",
            "unallocated_name_refusals",
            "record_coverage",
            "family_coverage",
        ],
    )?;
    let corpus_freeze_value = object(corpus, "corpus", "freeze")?;
    let generator_value = object(corpus, "corpus", "generator")?;
    let mut operational_contexts = Vec::new();
    for row in array(corpus, "corpus", "operational_contexts")? {
        operational_contexts.push(
            row.as_str()
                .ok_or_else(|| shape("corpus.operational_contexts[]", "expected string"))?,
        );
    }
    let mut record_coverage = Vec::new();
    for row in array(corpus, "corpus", "record_coverage")? {
        record_coverage.push(parse_record_coverage(row, "corpus.record_coverage[]")?);
    }
    let mut family_coverage = Vec::new();
    for row in array(corpus, "corpus", "family_coverage")? {
        family_coverage.push(parse_vector_family(row, "corpus.family_coverage[]")?);
    }
    let supply_value = object(value, "packet", "supply_chain")?;
    let repro_value = object(value, "packet", "windows_repro")?;
    let matrix_value = object(value, "packet", "error_matrix")?;
    let split_value = object(value, "packet", "split_review")?;
    let (matrix, error_rows) = parse_matrix(matrix_value, "error_matrix")?;
    Ok(CheckpointParts {
        schema_version: text(value, "packet", "schema_version")?,
        freeze: parse_freeze(freeze_value, "packet.freeze")?,
        conformance: parse_conformance(conformance_value, "conformance")?,
        corpus_schema: text(corpus, "corpus", "schema_version")?,
        corpus_freeze: parse_freeze(corpus_freeze_value, "corpus.freeze")?,
        corpus_artifact_sha256: text(corpus, "corpus", "artifact_sha256")?,
        ballot: text(corpus, "corpus", "ballot")?,
        header: text(corpus, "corpus", "header")?,
        header_hex: text(corpus, "corpus", "header_hex")?,
        operational_contexts,
        generator_command: text(corpus, "corpus", "generator_command")?,
        output_sha256: text(corpus, "corpus", "output_sha256")?,
        corpus_sha256: text(corpus, "corpus", "corpus_sha256")?,
        mutation_manifest_sha256: text(corpus, "corpus", "mutation_manifest_sha256")?,
        polarity_check_sha256: text(corpus, "corpus", "polarity_check_sha256")?,
        generator: parse_producer(generator_value, "corpus.generator")?,
        key_references: count(corpus, "corpus", "key_references")?,
        positive_cases: count(corpus, "corpus", "positive_cases")?,
        negative_cases: count(corpus, "corpus", "negative_cases")?,
        reserved_name_refusals: count(corpus, "corpus", "reserved_name_refusals")?,
        unallocated_name_refusals: count(corpus, "corpus", "unallocated_name_refusals")?,
        record_coverage,
        family_coverage,
        supply_chain: parse_supply_chain(supply_value, "supply_chain")?,
        windows_repro: parse_repro(repro_value, "windows_repro")?,
        matrix_schema: matrix.schema_version,
        matrix_freeze: matrix.freeze,
        matrix_artifact_sha256: matrix.artifact_sha256,
        position_rule: matrix.position_rule,
        error_rows,
        split_review: parse_split_review(split_value, "split_review")?,
    })
}

/// Validate one immutable checkpoint packet against exact freeze object IDs.
pub fn verify_checkpoint_packet(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<CheckpointVerification, AdapterError> {
    let value = read_json_file(path)?;
    let parts = parse_parts(&value)?;
    evaluate_checkpoint(FreezeTree { commit, tree }, parts.packet())
        .map_err(AdapterError::Checkpoint)
}

impl From<CheckpointError> for AdapterError {
    fn from(error: CheckpointError) -> Self {
        Self::Checkpoint(error)
    }
}
