//! Fail-closed contract and wire-vector checkpoint (task 1.100).
//!
//! This sans-I/O module compares immutable evidence for the selected Ballot 1A
//! wire bytes. It never manufactures evidence: every closure fact is supplied
//! as an independently produced artifact digest or externally verified fact,
//! and every row is bound to the exact externally supplied freeze tree.

use std::collections::BTreeSet;
use std::fmt;

use crate::conformance_index::{
    m4_conformance_manifest_ref, FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256,
    FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256, REGISTRY_SCHEMA_VERSION,
};
use crate::decoder_corpus::m4_decoder_corpus_ref;
use crate::evidence_gate::{FreezeTree, HostPlatform};
use crate::validation;

/// Schema/version identifier for a complete checkpoint packet.
pub const CHECKPOINT_SCHEMA_VERSION: &str = "m4-contract-vector-checkpoint/v1";
/// Schema/version identifier for independent conformance evidence.
pub const CONFORMANCE_EVIDENCE_SCHEMA_VERSION: &str = "m4-contract-conformance-evidence/v1";
/// Schema/version identifier for FD-15 corpus evidence.
pub const CORPUS_EVIDENCE_SCHEMA_VERSION: &str = "m4-fd15-corpus-evidence/v1";
/// Schema/version identifier for locked dependency evidence.
pub const SUPPLY_CHAIN_EVIDENCE_SCHEMA_VERSION: &str = "m4-supply-chain-evidence/v1";
/// Schema/version identifier for Windows reproducibility evidence.
pub const REPRO_EVIDENCE_SCHEMA_VERSION: &str = "m4-windows-repro-evidence/v1";
/// Schema/version identifier for the exact error/position matrix.
pub const ERROR_MATRIX_SCHEMA_VERSION: &str = "m4-error-position-matrix/v1";
/// Schema/version identifier for independent producer/consumer split review.
pub const SPLIT_REVIEW_SCHEMA_VERSION: &str = "m4-producer-consumer-split-review/v1";

/// The selected ballot answer and native-A header bytes it approves.
pub const SELECTED_BALLOT: &str = "1A";
/// Stable identifier of the selected wire header profile.
pub const SELECTED_HEADER: &str = "native-a";
/// Exact 16-byte native-A header selected by Ballot 1A.
pub const SELECTED_HEADER_HEX: &str = "50515643534c000100000000cb027352";
/// Exact operational signed contexts required by Ballot 1A.
pub const REQUIRED_OPERATIONAL_CONTEXTS: [&str; 7] = [
    "ord/ticket/1\0",
    "ord/intake/1\0",
    "ord/floor/1\0",
    "ord/floor-read/1\0",
    "ord/f3-ack/1\0",
    "ord/copy/1\0",
    "ord/auth/1\0",
];
/// Required deterministic Req 16.3 vector families.
pub const REQUIRED_VECTOR_FAMILIES: [&str; 12] = [
    "hdr-a-hwm-h48-h64",
    "authority-event-v1",
    "genesis-container",
    "logkeycert-rootdigest",
    "strict-hss",
    "envelope-action",
    "merge-triples",
    "land-receipt-issuance-seal",
    "stop-floor-intake-contexts",
    "monitor-fork-evidence",
    "reserved-names-capsule",
    "locator",
];
/// Exact canonical vector-error spellings admitted in the error matrix.
pub const CANONICAL_VECTOR_ERRORS: [&str; 17] = [
    "UnknownRecord",
    "NotEnabled",
    "Truncated",
    "TrailingBytes",
    "Malformed",
    "InvalidValue",
    "ScopeMismatch",
    "MonotonicityViolation",
    "BaseOrdering",
    "NonAdjacentSeal",
    "StaleNonce",
    "StaleResolution",
    "RunAlreadyConsumed",
    "Incomplete",
    "EcdsaFailed",
    "HssFailed",
    "MlDsaFailed",
];
/// Required count of reserved-name refusal vectors in the Ballot 1 table.
pub const REQUIRED_RESERVED_NAME_REFUSALS: usize = 11;
/// Required count of unallocated-name refusal vectors.
pub const REQUIRED_UNALLOCATED_NAME_REFUSALS: usize = 3;
/// Canonical independent generator script required by Req 16.2.
pub const REQUIRED_GENERATOR_SCRIPT: &str = "docs/research/pre-m4/fd15-vectors/encode_vectors.py";
/// Exact FD-15 checker position rule named by the standalone error mapping.
pub const POSITION_RULE_ID: &str = "fd15-checker/3.1a";
/// Exact aws-lc provider pins approved by the locked dependency evidence.
pub const REQUIRED_CRYPTO_PROVIDER: &str = "aws-lc-rs";
/// Exact aws-lc-rs version pin.
pub const REQUIRED_CRYPTO_PROVIDER_VERSION: &str = "1.19.0";
/// Exact aws-lc-sys crate name pin.
pub const REQUIRED_CRYPTO_SYS: &str = "aws-lc-sys";
/// Exact aws-lc-sys version pin.
pub const REQUIRED_CRYPTO_SYS_VERSION: &str = "0.47.0";

/// Identity and implementation pin of the independent corpus producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndependentProducer<'a> {
    /// Stable producer identity.
    pub identity: &'a str,
    /// Producer implementation version.
    pub version: &'a str,
    /// SHA-256 of the exact generator implementation.
    pub implementation_sha256: &'a str,
    /// SHA-256 of the exact generator input manifest.
    pub input_manifest_sha256: &'a str,
    /// Externally verified independence fact; a self-label is insufficient.
    pub independence_verified: bool,
    /// Externally verified absence of production Rust parser reuse.
    pub no_production_parser_reuse_verified: bool,
    /// Externally verified absence of production Rust encoder reuse.
    pub no_production_encoder_reuse_verified: bool,
}

/// Independent conformance-manifest facts for the exact freeze.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConformanceEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable conformance artifact.
    pub artifact_sha256: &'a str,
    /// Schema emitted by the conformance registry compiler.
    pub registry_schema_version: &'a str,
    /// Number of conformance rows in the artifact.
    pub registry_rows: usize,
    /// Number of supported wire tags named by the manifest.
    pub supported_tags: usize,
    /// Number of canonical errors named by the manifest.
    pub canonical_errors: usize,
    /// Number of feature floors named by the manifest.
    pub feature_floors: usize,
    /// Number of positive vector hashes named by the manifest.
    pub positive_vector_hashes: usize,
    /// Number of negative mutation rows named by the manifest.
    pub negative_mutations: usize,
    /// Independent producer identity/version/implementation pins.
    pub producer: IndependentProducer<'a>,
}

/// Coverage facts for one enabled wire record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordCoverage<'a> {
    /// Exact wire record type, for example `identity/v2`.
    pub record_type: &'a str,
    /// Positive vectors for this record.
    pub positive_cases: usize,
    /// Negative vectors for this record.
    pub negative_cases: usize,
    /// At least one single-field mutation per positive.
    pub single_field_mutations: usize,
    /// At least one valid-prefix/truncation negative per positive.
    pub valid_prefix_truncations: usize,
    /// SHA-256 of the immutable coverage artifact.
    pub artifact_sha256: &'a str,
}

/// Coverage facts for one deterministic Req 16.3 family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorFamilyCoverage<'a> {
    /// Exact family identifier.
    pub family: &'a str,
    /// Positive vectors in the family.
    pub positive_cases: usize,
    /// Negative vectors in the family.
    pub negative_cases: usize,
    /// Single-field mutations in the family.
    pub single_field_mutations: usize,
    /// Valid-prefix/truncation negatives in the family.
    pub valid_prefix_truncations: usize,
    /// SHA-256 of the immutable family artifact.
    pub artifact_sha256: &'a str,
}

/// Independent positive/negative wire-corpus facts for Ballot 1A.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable corpus manifest artifact.
    pub artifact_sha256: &'a str,
    /// Answered ballot; must be `1A`.
    pub ballot: &'a str,
    /// Selected header profile; must be `native-a`.
    pub header: &'a str,
    /// Exact selected header bytes as lowercase hex.
    pub header_hex: &'a str,
    /// Operational signed contexts used by the corpus.
    pub operational_contexts: &'a [&'a str],
    /// Exact generator command recorded by the independent producer.
    pub generator_command: &'a str,
    /// SHA-256 of the complete generated output tree.
    pub output_sha256: &'a str,
    /// SHA-256 of the canonical corpus bytes/manifest.
    pub corpus_sha256: &'a str,
    /// SHA-256 of the negative mutation manifest.
    pub mutation_manifest_sha256: &'a str,
    /// SHA-256 of the independent positive/negative polarity check.
    pub polarity_check_sha256: &'a str,
    /// Independent generator identity/version/implementation pins.
    pub generator: IndependentProducer<'a>,
    /// Number of signature-key references used by signed positives.
    pub key_references: usize,
    /// Positive vector count; zero is hollow.
    pub positive_cases: usize,
    /// Negative vector count; zero is hollow.
    pub negative_cases: usize,
    /// Reserved-name refusal vectors.
    pub reserved_name_refusals: usize,
    /// Unallocated-name refusal vectors.
    pub unallocated_name_refusals: usize,
    /// Exact coverage for every enabled wire record type.
    pub record_coverage: &'a [RecordCoverage<'a>],
    /// Exact coverage for every deterministic Req 16.3 family.
    pub family_coverage: &'a [VectorFamilyCoverage<'a>],
}

/// Locked dependency and supply-chain qualification facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupplyChainEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the build-firewall report.
    pub build_firewall_report_sha256: &'a str,
    /// SHA-256 of the locked dependency qualification report.
    pub qualification_report_sha256: &'a str,
    /// SHA-256 of the provenance attestation.
    pub provenance_attestation_sha256: &'a str,
    /// SHA-256 of the SBOM.
    pub sbom_sha256: &'a str,
    /// SHA-256 of the cargo-deny report.
    pub cargo_deny_report_sha256: &'a str,
    /// SHA-256 of the cargo-vet report.
    pub cargo_vet_report_sha256: &'a str,
    /// SHA-256 of the offline source archive.
    pub offline_source_archive_sha256: &'a str,
    /// SHA-256 of the exact Cargo.lock input.
    pub cargo_lock_sha256: &'a str,
    /// SHA-256 of the approved dependency graph.
    pub approved_graph_sha256: &'a str,
    /// Registry packages counted in the lockfile.
    pub registry_packages: usize,
    /// Workspace packages counted in the lockfile.
    pub workspace_packages: usize,
    /// Sole cryptographic provider name.
    pub crypto_provider: &'a str,
    /// Sole cryptographic provider version.
    pub crypto_provider_version: &'a str,
    /// Sole cryptographic sys crate name.
    pub crypto_sys: &'a str,
    /// Sole cryptographic sys crate version.
    pub crypto_sys_version: &'a str,
    /// Number of cryptographic providers in the approved graph; must be one.
    pub crypto_provider_count: usize,
    /// Release DAG must not depend on test-only signers.
    pub test_signer_free_release_dag: bool,
    /// The substitute-source intended mutant must be detected.
    pub substitute_source_negative_detected: bool,
    /// Exact comparison outcome from the locked dependency comparator.
    pub comparison: &'a str,
}

/// Reproducible Windows artifact-comparison facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsReproEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// Platform under test; must be Windows.
    pub platform: HostPlatform,
    /// Machine identity of the first build environment.
    pub left_environment: &'a str,
    /// Machine identity of the second build environment.
    pub right_environment: &'a str,
    /// SHA-256 of the first BuildRecord artifact.
    pub left_record_sha256: &'a str,
    /// SHA-256 of the second BuildRecord artifact.
    pub right_record_sha256: &'a str,
    /// SHA-256 of the immutable comparison report.
    pub report_sha256: &'a str,
    /// Number of compared artifacts; zero is hollow.
    pub artifact_count: usize,
    /// Comparator outcome; must be exactly `exact-pass`.
    pub comparison: &'a str,
    /// Both records used the same pinned source-date epoch.
    pub source_date_epoch_pinned: bool,
    /// Both records used `brepro`.
    pub brepro_used: bool,
    /// Both records used required path remapping.
    pub path_remapping_used: bool,
    /// Required input key/value pairs match except environment identity.
    pub toolchain_inputs_match: bool,
    /// Artifact digests match exactly.
    pub artifact_digests_match: bool,
}

/// One exact negative-vector error/position row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorPositionRow<'a> {
    /// Unique corpus case identifier.
    pub case_id: &'a str,
    /// Canonical vector-error spelling.
    pub error: &'a str,
    /// Exact field or wire slot that failed.
    pub field: &'a str,
    /// Exact byte offset/position. State and proof-state errors have no byte
    /// position and must use `None`; byte-backed errors must use `Some`.
    pub offset: Option<u64>,
    /// SHA-256 of the immutable row evidence.
    pub artifact_sha256: &'a str,
}

/// Exact error/position matrix for all negative vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorMatrixEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable matrix artifact.
    pub artifact_sha256: &'a str,
    /// Exact position-rule identifier; must be `fd15-checker/3.1a`.
    pub position_rule: &'a str,
    /// Complete negative-vector rows.
    pub rows: &'a [ErrorPositionRow<'a>],
}

/// Independent review of the producer/consumer split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitReviewEvidence<'a> {
    /// Evidence schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by this evidence.
    pub freeze: FreezeTree<'a>,
    /// Stable identity of the independent human reviewer.
    pub reviewer_identity: &'a str,
    /// SHA-256 of the reviewer key identity.
    pub reviewer_key_id: &'a str,
    /// Stable producer identity under review.
    pub producer_identity: &'a str,
    /// Stable consumer identity under review.
    pub consumer_identity: &'a str,
    /// SHA-256 of the immutable review transcript.
    pub artifact_sha256: &'a str,
    /// Review decision; must be exactly `approved`.
    pub decision: &'a str,
    /// Number of corpus cases reviewed; must cover the complete corpus.
    pub reviewed_cases: usize,
    /// Externally verified human-reviewer fact.
    pub human_reviewer_verified: bool,
    /// Externally verified exact corpus/freeze scope fact.
    pub exact_scope_verified: bool,
    /// Reviewer is independent of the producer.
    pub independent_of_producer: bool,
    /// Reviewer is independent of the consumer.
    pub independent_of_consumer: bool,
    /// Review confirms no production parser reuse.
    pub production_parser_reuse_absent: bool,
    /// Review confirms no production encoder reuse.
    pub production_encoder_reuse_absent: bool,
}

/// Complete machine-readable input to the task 1.100 checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractVectorCheckpoint<'a> {
    /// Packet schema version.
    pub schema_version: &'a str,
    /// Exact freeze this packet claims to cover.
    pub freeze: FreezeTree<'a>,
    /// Independent conformance-manifest evidence.
    pub conformance: ConformanceEvidence<'a>,
    /// Complete independent wire-corpus evidence.
    pub corpus: CorpusEvidence<'a>,
    /// Locked dependency evidence.
    pub supply_chain: SupplyChainEvidence<'a>,
    /// Windows reproducible-build comparison evidence.
    pub windows_repro: WindowsReproEvidence<'a>,
    /// Exact error/position matrix evidence.
    pub error_matrix: ErrorMatrixEvidence<'a>,
    /// Independent producer/consumer split review.
    pub split_review: SplitReviewEvidence<'a>,
}

/// Classified ways the checkpoint fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckpointIncomplete {
    /// Unsupported packet or nested schema version.
    pub wrong_schema_version: bool,
    /// Malformed freeze object IDs.
    pub invalid_freeze_ids: Vec<String>,
    /// Evidence bound to a different freeze.
    pub wrong_freeze_bindings: Vec<String>,
    /// Missing or malformed digest fields.
    pub invalid_digests: Vec<String>,
    /// Missing or malformed identities/text fields.
    pub invalid_text_fields: Vec<String>,
    /// In-repo prerequisite registries do not compile or are inconsistent.
    pub prerequisite_failures: Vec<String>,
    /// Independent conformance evidence is wrong or hollow.
    pub conformance_failures: Vec<String>,
    /// Corpus provenance, selection, or integrity evidence is wrong or hollow.
    pub corpus_failures: Vec<String>,
    /// Required record coverage is absent.
    pub missing_record_coverage: Vec<String>,
    /// Record coverage rows are duplicated.
    pub duplicate_record_coverage: Vec<String>,
    /// Record coverage rows are not enabled wire contracts.
    pub orphan_record_coverage: Vec<String>,
    /// Required Req 16.3 family coverage is absent.
    pub missing_vector_families: Vec<String>,
    /// Family coverage rows are duplicated.
    pub duplicate_vector_families: Vec<String>,
    /// Family coverage rows are not in the closed Req 16.3 set.
    pub orphan_vector_families: Vec<String>,
    /// Coverage rows are hollow or lack required negative mutations.
    pub hollow_coverage: Vec<String>,
    /// Locked dependency evidence is wrong, hollow, or mutation-negative.
    pub supply_chain_failures: Vec<String>,
    /// Windows reproducibility evidence is wrong, hollow, or not independent.
    pub repro_failures: Vec<String>,
    /// Error/position matrix is incomplete or uses noncanonical errors.
    pub error_matrix_failures: Vec<String>,
    /// Producer/consumer split review is missing, unapproved, or non-independent.
    pub split_review_failures: Vec<String>,
}

impl CheckpointIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || !self.invalid_freeze_ids.is_empty()
            || !self.wrong_freeze_bindings.is_empty()
            || !self.invalid_digests.is_empty()
            || !self.invalid_text_fields.is_empty()
            || !self.prerequisite_failures.is_empty()
            || !self.conformance_failures.is_empty()
            || !self.corpus_failures.is_empty()
            || !self.missing_record_coverage.is_empty()
            || !self.duplicate_record_coverage.is_empty()
            || !self.orphan_record_coverage.is_empty()
            || !self.missing_vector_families.is_empty()
            || !self.duplicate_vector_families.is_empty()
            || !self.orphan_vector_families.is_empty()
            || !self.hollow_coverage.is_empty()
            || !self.supply_chain_failures.is_empty()
            || !self.repro_failures.is_empty()
            || !self.error_matrix_failures.is_empty()
            || !self.split_review_failures.is_empty()
    }
}

/// Checkpoint refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointError {
    /// One or more closure predicates failed.
    Incomplete(Box<CheckpointIncomplete>),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "contract-vector checkpoint incomplete: wrong_schema={} invalid_freeze={} wrong_freeze={} invalid_digests={} invalid_text={} prerequisite={} conformance={} corpus={} missing_records={} duplicate_records={} orphan_records={} missing_families={} duplicate_families={} orphan_families={} hollow={} supply_chain={} repro={} error_matrix={} split_review={}",
                report.wrong_schema_version,
                report.invalid_freeze_ids.len(),
                report.wrong_freeze_bindings.len(),
                report.invalid_digests.len(),
                report.invalid_text_fields.len(),
                report.prerequisite_failures.len(),
                report.conformance_failures.len(),
                report.corpus_failures.len(),
                report.missing_record_coverage.len(),
                report.duplicate_record_coverage.len(),
                report.orphan_record_coverage.len(),
                report.missing_vector_families.len(),
                report.duplicate_vector_families.len(),
                report.orphan_vector_families.len(),
                report.hollow_coverage.len(),
                report.supply_chain_failures.len(),
                report.repro_failures.len(),
                report.error_matrix_failures.len(),
                report.split_review_failures.len()
            ),
        }
    }
}
impl std::error::Error for CheckpointError {}

/// Successful machine-readable closure counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointVerification {
    /// Number of enabled wire record types covered.
    pub record_types: usize,
    /// Number of Req 16.3 deterministic families covered.
    pub vector_families: usize,
    /// Positive vector count.
    pub positive_cases: usize,
    /// Negative vector count.
    pub negative_cases: usize,
    /// Exact error/position rows verified.
    pub error_rows: usize,
}

impl validation::IncompleteReport for CheckpointIncomplete {
    const MAX_IDENTITY_LEN: usize = 160;

    fn invalid_freeze_ids(&mut self) -> &mut Vec<String> {
        &mut self.invalid_freeze_ids
    }

    fn freeze_mismatches(&mut self) -> &mut Vec<String> {
        &mut self.wrong_freeze_bindings
    }

    fn invalid_digests(&mut self) -> &mut Vec<String> {
        &mut self.invalid_digests
    }

    fn invalid_identities(&mut self) -> &mut Vec<String> {
        &mut self.invalid_text_fields
    }
}

fn check_producer(out: &mut CheckpointIncomplete, label: &str, producer: IndependentProducer<'_>) {
    validation::check_identity(out, &format!("{label}.identity"), producer.identity);
    validation::check_digest(
        out,
        &format!("{label}.implementation_sha256"),
        producer.implementation_sha256,
    );
    validation::check_digest(
        out,
        &format!("{label}.input_manifest_sha256"),
        producer.input_manifest_sha256,
    );
    if producer.identity != FD15_GENERATOR_IDENTITY
        || producer.version != FD15_GENERATOR_VERSION
        || producer.implementation_sha256 != FD15_GENERATOR_SHA256
        || producer.input_manifest_sha256 != FD15_INPUTS_SHA256
    {
        out.corpus_failures
            .push(format!("{label}: independent generator pin mismatch"));
    }
    if !producer.independence_verified {
        out.corpus_failures
            .push(format!("{label}: independence not externally verified"));
    }
    if !producer.no_production_parser_reuse_verified {
        out.corpus_failures
            .push(format!("{label}: production parser reuse not excluded"));
    }
    if !producer.no_production_encoder_reuse_verified {
        out.corpus_failures
            .push(format!("{label}: production encoder reuse not excluded"));
    }
}

fn coverage_valid(
    out: &mut CheckpointIncomplete,
    label: &str,
    positive: usize,
    negative: usize,
    single: usize,
    truncation: usize,
    artifact: &str,
) {
    validation::check_digest(out, &format!("{label}.artifact_sha256"), artifact);
    if positive == 0 || negative == 0 {
        out.hollow_coverage.push(format!("{label}: zero cases"));
    }
    if single < positive {
        out.hollow_coverage.push(format!(
            "{label}: missing single-field mutation per positive"
        ));
    }
    if truncation < positive {
        out.hollow_coverage.push(format!(
            "{label}: missing valid-prefix/truncation per positive"
        ));
    }
    if negative < single.saturating_add(truncation) {
        out.hollow_coverage.push(format!(
            "{label}: negative count excludes declared mutations"
        ));
    }
}

/// Evaluate a complete task 1.100 packet against an exact external freeze.
pub fn evaluate_checkpoint(
    freeze: FreezeTree<'_>,
    packet: ContractVectorCheckpoint<'_>,
) -> Result<CheckpointVerification, CheckpointError> {
    let mut out = CheckpointIncomplete::default();

    if !validation::freeze_ids_valid(freeze) {
        out.invalid_freeze_ids.push("external_freeze".to_string());
    }
    if packet.schema_version != CHECKPOINT_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "packet", packet.freeze, freeze);

    // Compile in-repo prerequisite registries. This catches accidental drift in
    // tasks 1.48/1.49 without trusting the packet's own claims.
    let registry_rows = match m4_conformance_manifest_ref() {
        Ok(manifest) => manifest.rows().count(),
        Err(_) => {
            out.prerequisite_failures
                .push("m4_conformance_manifest does not compile".to_string());
            0
        }
    };
    let decoder_targets: Vec<&'static str> = match m4_decoder_corpus_ref() {
        Ok(corpus) => corpus
            .targets()
            .map(|(record_type, _)| record_type)
            .collect(),
        Err(_) => {
            out.prerequisite_failures
                .push("m4_decoder_corpus does not compile".to_string());
            Vec::new()
        }
    };

    let c = packet.conformance;
    if c.schema_version != CONFORMANCE_EVIDENCE_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "conformance", c.freeze, freeze);
    validation::check_digest(&mut out, "conformance.artifact_sha256", c.artifact_sha256);
    check_producer(&mut out, "conformance.producer", c.producer);
    if c.registry_schema_version != REGISTRY_SCHEMA_VERSION {
        out.conformance_failures
            .push("registry schema mismatch".to_string());
    }
    if registry_rows != 0 && c.registry_rows != registry_rows {
        out.conformance_failures
            .push("registry row count mismatch".to_string());
    }
    if !decoder_targets.is_empty() && c.supported_tags != decoder_targets.len() {
        out.conformance_failures
            .push("supported tag count mismatch".to_string());
    }
    if c.canonical_errors != CANONICAL_VECTOR_ERRORS.len() {
        out.conformance_failures
            .push("canonical error count mismatch".to_string());
    }
    if c.feature_floors == 0 || c.positive_vector_hashes == 0 || c.negative_mutations == 0 {
        out.conformance_failures
            .push("manifest closure counts are hollow".to_string());
    }

    let v = packet.corpus;
    if v.schema_version != CORPUS_EVIDENCE_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "corpus", v.freeze, freeze);
    for (label, value) in [
        ("corpus.artifact_sha256", v.artifact_sha256),
        ("corpus.output_sha256", v.output_sha256),
        ("corpus.corpus_sha256", v.corpus_sha256),
        (
            "corpus.mutation_manifest_sha256",
            v.mutation_manifest_sha256,
        ),
        ("corpus.polarity_check_sha256", v.polarity_check_sha256),
    ] {
        validation::check_digest(&mut out, label, value);
    }
    check_producer(&mut out, "corpus.generator", v.generator);
    if v.ballot != SELECTED_BALLOT
        || v.header != SELECTED_HEADER
        || v.header_hex != SELECTED_HEADER_HEX
    {
        out.corpus_failures
            .push("selected Ballot 1A bytes mismatch".to_string());
    }
    if v.operational_contexts != REQUIRED_OPERATIONAL_CONTEXTS {
        out.corpus_failures
            .push("operational signed contexts mismatch".to_string());
    }
    if v.generator_command.is_empty() || !v.generator_command.contains(REQUIRED_GENERATOR_SCRIPT) {
        out.corpus_failures
            .push("independent generator command missing".to_string());
    }
    if v.key_references == 0 || v.positive_cases == 0 || v.negative_cases == 0 {
        out.corpus_failures
            .push("key references or vector counts are hollow".to_string());
    }
    if v.reserved_name_refusals != REQUIRED_RESERVED_NAME_REFUSALS
        || v.unallocated_name_refusals != REQUIRED_UNALLOCATED_NAME_REFUSALS
    {
        out.corpus_failures
            .push("reserved/unallocated refusal counts mismatch".to_string());
    }
    if c.positive_vector_hashes != v.positive_cases || c.negative_mutations != v.negative_cases {
        out.conformance_failures
            .push("conformance vector hashes do not match corpus counts".to_string());
    }

    let mut records = BTreeSet::new();
    for row in v.record_coverage {
        if !decoder_targets.contains(&row.record_type) {
            out.orphan_record_coverage.push(row.record_type.to_string());
        }
        if !records.insert(row.record_type) {
            out.duplicate_record_coverage
                .push(row.record_type.to_string());
        }
        coverage_valid(
            &mut out,
            &format!("record.{}", row.record_type),
            row.positive_cases,
            row.negative_cases,
            row.single_field_mutations,
            row.valid_prefix_truncations,
            row.artifact_sha256,
        );
    }
    for target in decoder_targets {
        if !records.contains(target) {
            out.missing_record_coverage.push(target.to_string());
        }
    }

    let mut families = BTreeSet::new();
    for row in v.family_coverage {
        if !REQUIRED_VECTOR_FAMILIES.contains(&row.family) {
            out.orphan_vector_families.push(row.family.to_string());
        }
        if !families.insert(row.family) {
            out.duplicate_vector_families.push(row.family.to_string());
        }
        coverage_valid(
            &mut out,
            &format!("family.{}", row.family),
            row.positive_cases,
            row.negative_cases,
            row.single_field_mutations,
            row.valid_prefix_truncations,
            row.artifact_sha256,
        );
    }
    for family in REQUIRED_VECTOR_FAMILIES {
        if !families.contains(family) {
            out.missing_vector_families.push(family.to_string());
        }
    }

    let sum = |rows: &[RecordCoverage<'_>], positive: bool| {
        rows.iter().fold(0_usize, |total, row| {
            total.saturating_add(if positive {
                row.positive_cases
            } else {
                row.negative_cases
            })
        })
    };
    let record_positive_total = sum(v.record_coverage, true);
    let record_negative_total = sum(v.record_coverage, false)
        .saturating_add(v.reserved_name_refusals)
        .saturating_add(v.unallocated_name_refusals);
    if record_positive_total > v.positive_cases || record_negative_total > v.negative_cases {
        out.corpus_failures
            .push("record coverage counts exceed corpus totals".to_string());
    }
    let family_positive_total = v.family_coverage.iter().fold(0_usize, |total, row| {
        total.saturating_add(row.positive_cases)
    });
    let family_negative_total = v.family_coverage.iter().fold(0_usize, |total, row| {
        total.saturating_add(row.negative_cases)
    });
    if family_positive_total > v.positive_cases || family_negative_total > v.negative_cases {
        out.corpus_failures
            .push("family coverage counts exceed corpus totals".to_string());
    }

    let s = packet.supply_chain;
    if s.schema_version != SUPPLY_CHAIN_EVIDENCE_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "supply_chain", s.freeze, freeze);
    for (label, value) in [
        (
            "supply_chain.build_firewall_report_sha256",
            s.build_firewall_report_sha256,
        ),
        (
            "supply_chain.qualification_report_sha256",
            s.qualification_report_sha256,
        ),
        (
            "supply_chain.provenance_attestation_sha256",
            s.provenance_attestation_sha256,
        ),
        ("supply_chain.sbom_sha256", s.sbom_sha256),
        (
            "supply_chain.cargo_deny_report_sha256",
            s.cargo_deny_report_sha256,
        ),
        (
            "supply_chain.cargo_vet_report_sha256",
            s.cargo_vet_report_sha256,
        ),
        (
            "supply_chain.offline_source_archive_sha256",
            s.offline_source_archive_sha256,
        ),
        ("supply_chain.cargo_lock_sha256", s.cargo_lock_sha256),
        (
            "supply_chain.approved_graph_sha256",
            s.approved_graph_sha256,
        ),
    ] {
        validation::check_digest(&mut out, label, value);
    }
    if s.registry_packages == 0 || s.workspace_packages == 0 {
        out.supply_chain_failures
            .push("dependency counts are hollow".to_string());
    }
    if s.crypto_provider != REQUIRED_CRYPTO_PROVIDER
        || s.crypto_provider_version != REQUIRED_CRYPTO_PROVIDER_VERSION
        || s.crypto_sys != REQUIRED_CRYPTO_SYS
        || s.crypto_sys_version != REQUIRED_CRYPTO_SYS_VERSION
        || s.crypto_provider_count != 1
    {
        out.supply_chain_failures
            .push("cryptographic provider pin mismatch".to_string());
    }
    if !s.test_signer_free_release_dag {
        out.supply_chain_failures
            .push("release DAG contains test signer".to_string());
    }
    if !s.substitute_source_negative_detected {
        out.supply_chain_failures
            .push("substitute-source intended mutant not detected".to_string());
    }
    if s.comparison != "exact-pass" {
        out.supply_chain_failures
            .push("locked dependency comparison is not exact-pass".to_string());
    }

    let r = packet.windows_repro;
    if r.schema_version != REPRO_EVIDENCE_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "windows_repro", r.freeze, freeze);
    if r.platform != HostPlatform::Windows {
        out.repro_failures
            .push("not a Windows comparison".to_string());
    }
    validation::check_identity(
        &mut out,
        "windows_repro.left_environment",
        r.left_environment,
    );
    validation::check_identity(
        &mut out,
        "windows_repro.right_environment",
        r.right_environment,
    );
    validation::check_digest(
        &mut out,
        "windows_repro.left_record_sha256",
        r.left_record_sha256,
    );
    validation::check_digest(
        &mut out,
        "windows_repro.right_record_sha256",
        r.right_record_sha256,
    );
    validation::check_digest(&mut out, "windows_repro.report_sha256", r.report_sha256);
    if r.left_environment == r.right_environment {
        out.repro_failures
            .push("comparison environments are not independent".to_string());
    }
    if r.left_record_sha256 == r.right_record_sha256 {
        out.repro_failures
            .push("build records are not distinct environment evidence".to_string());
    }
    if r.artifact_count == 0 || r.comparison != "exact-pass" {
        out.repro_failures
            .push("comparison is hollow or not exact-pass".to_string());
    }
    if !(r.source_date_epoch_pinned
        && r.brepro_used
        && r.path_remapping_used
        && r.toolchain_inputs_match
        && r.artifact_digests_match)
    {
        out.repro_failures
            .push("required reproducibility predicate is false".to_string());
    }

    let m = packet.error_matrix;
    if m.schema_version != ERROR_MATRIX_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "error_matrix", m.freeze, freeze);
    validation::check_digest(&mut out, "error_matrix.artifact_sha256", m.artifact_sha256);
    if m.position_rule != POSITION_RULE_ID {
        out.error_matrix_failures
            .push("position rule mismatch".to_string());
    }
    if m.rows.len() != v.negative_cases {
        out.error_matrix_failures
            .push("matrix rows do not equal negative vector count".to_string());
    }
    let mut case_ids = BTreeSet::new();
    for row in m.rows {
        if !validation::valid_identity(row.case_id, 160)
            || row.field.is_empty()
            || row.field.len() > 160
        {
            out.error_matrix_failures
                .push(format!("{}: malformed case or field", row.case_id));
        }
        if !CANONICAL_VECTOR_ERRORS.contains(&row.error) {
            out.error_matrix_failures
                .push(format!("{}: noncanonical error {}", row.case_id, row.error));
        }
        let state_error = matches!(row.error, "RunAlreadyConsumed" | "Incomplete");
        if state_error && row.offset.is_some() {
            out.error_matrix_failures.push(format!(
                "{}: state/proof error must not have a byte position",
                row.case_id
            ));
        }
        if !state_error && row.offset.is_none() {
            out.error_matrix_failures.push(format!(
                "{}: byte-backed error is missing its exact position",
                row.case_id
            ));
        }
        if !case_ids.insert(row.case_id) {
            out.error_matrix_failures
                .push(format!("{}: duplicate matrix row", row.case_id));
        }
        validation::check_digest(
            &mut out,
            &format!("error_matrix.{}.artifact_sha256", row.case_id),
            row.artifact_sha256,
        );
    }

    let p = packet.split_review;
    if p.schema_version != SPLIT_REVIEW_SCHEMA_VERSION {
        out.wrong_schema_version = true;
    }
    validation::check_freeze(&mut out, "split_review", p.freeze, freeze);
    validation::check_identity(
        &mut out,
        "split_review.reviewer_identity",
        p.reviewer_identity,
    );
    validation::check_identity(
        &mut out,
        "split_review.producer_identity",
        p.producer_identity,
    );
    validation::check_identity(
        &mut out,
        "split_review.consumer_identity",
        p.consumer_identity,
    );
    validation::check_digest(&mut out, "split_review.reviewer_key_id", p.reviewer_key_id);
    validation::check_digest(&mut out, "split_review.artifact_sha256", p.artifact_sha256);
    if p.producer_identity != v.generator.identity {
        out.split_review_failures
            .push("review does not cover corpus producer".to_string());
    }
    if p.consumer_identity == p.producer_identity
        || p.reviewer_identity == p.producer_identity
        || p.reviewer_identity == p.consumer_identity
    {
        out.split_review_failures
            .push("producer/consumer/reviewer identities are not separate".to_string());
    }
    if p.decision != "approved"
        || p.reviewed_cases != v.positive_cases.saturating_add(v.negative_cases)
    {
        out.split_review_failures
            .push("review is not approved for the complete corpus".to_string());
    }
    if !(p.human_reviewer_verified
        && p.exact_scope_verified
        && p.independent_of_producer
        && p.independent_of_consumer
        && p.production_parser_reuse_absent
        && p.production_encoder_reuse_absent)
    {
        out.split_review_failures
            .push("required independence/reuse predicate is false".to_string());
    }

    if out.any() {
        return Err(CheckpointError::Incomplete(Box::new(out)));
    }
    Ok(CheckpointVerification {
        record_types: records.len(),
        vector_families: families.len(),
        positive_cases: v.positive_cases,
        negative_cases: v.negative_cases,
        error_rows: m.rows.len(),
    })
}

#[cfg(test)]
mod tests;
