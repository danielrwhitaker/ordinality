//! Fail-closed public release evidence gate (task 8.4).
//!
//! This sans-I/O module evaluates the automated closure evidence required
//! before a public-release candidate may even be presented to the separate
//! publication authority. It binds every input to an externally supplied exact
//! freeze tree, requires independently produced Linux and Windows platform
//! provenance, requires task 8.1/8.3 upstream evidence facts, requires a clean
//! whole-source sanitization report, and requires explicit counsel, clearance,
//! and naming-hold dispositions.
//!
//! The module cannot and does not manufacture human approval. Sign-off rows
//! are externally verified facts supplied by the caller; `pending` and
//! `refused` rows are first-class schema states and always fail closed. Even a
//! successful result is only an automated-evidence verification. It is not a
//! publication authorization and implies no publication rights.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::evidence_gate::{FreezeTree, HostPlatform};
use crate::validation;

/// Schema/version identifier for a complete public-release packet.
pub const PUBLIC_RELEASE_PACKET_SCHEMA_VERSION: &str = "m4-public-release-packet/v1";
/// Schema/version identifier for one platform provenance row.
pub const PLATFORM_PROVENANCE_SCHEMA_VERSION: &str = "m4-public-release-platform-provenance/v1";
/// Schema/version identifier for the source sanitization report fact.
pub const SOURCE_SANITIZATION_SCHEMA_VERSION: &str = "m4-public-release-source-sanitization/v1";
/// Schema/version identifier for one external sign-off fact.
pub const SIGNOFF_SCHEMA_VERSION: &str = "m4-public-release-signoff/v1";
/// Schema/version identifier for the naming-hold disposition fact.
pub const NAMING_HOLD_SCHEMA_VERSION: &str = "m4-public-release-naming-hold/v1";
/// The only supported packet publication-rights declaration.
pub const PUBLICATION_RIGHTS_NONE_IMPLIED: &str = "none-implied";

const MAX_MACHINE_IDENTITY_BYTES: usize = 128;

/// Upstream task 8.1 evidence-gate completion facts for one platform artifact.
///
/// Counts and the exact-pass comparison are facts produced by the upstream
/// comparator, not process success inferred by the release packet producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceGateCompletion<'a> {
    /// SHA-256 digest of the immutable host platform artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 digest of the immutable paired Linux/Windows verification report.
    pub report_sha256: &'a str,
    /// Upstream comparator result; must be exactly `exact-pass`.
    pub comparison: &'a str,
    /// Number of host artifacts closed by the paired comparator; must be two.
    pub hosts: usize,
    /// Number of accepted test outcomes in the upstream report; zero is hollow.
    pub tests: usize,
    /// Number of detected intended mutants in the upstream report; zero is hollow.
    pub mutations: usize,
}

/// Upstream task 8.3 DF-09 full-verifier completion facts for one platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FullVerifierCompletion<'a> {
    /// SHA-256 digest of the pinned DF-09 vector manifest.
    pub manifest_sha256: &'a str,
    /// SHA-256 digest of the immutable full-verifier report.
    pub report_sha256: &'a str,
    /// Machine-readable report status; must be exactly `verified`.
    pub status: &'a str,
    /// Positive vector count; zero is hollow.
    pub positive_vectors: usize,
    /// Negative vector count; zero is hollow.
    pub negative_vectors: usize,
}

/// Independent provenance facts for one platform's release evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformProvenance<'a> {
    /// Row schema version.
    pub schema_version: &'a str,
    /// Producing host platform.
    pub platform: HostPlatform,
    /// Exact freeze recorded by the producer.
    pub freeze: FreezeTree<'a>,
    /// Stable machine identity of the independent producer.
    pub producer_identity: &'a str,
    /// SHA-256 digest of the producer signing/key identity.
    pub producer_key_id: &'a str,
    /// Externally verified independence fact; a self-label is not sufficient.
    pub independence_verified: bool,
    /// SHA-256 digest of the immutable platform provenance attestation.
    pub artifact_sha256: &'a str,
    /// SHA-256 digest of the exact source archive examined on this platform.
    pub source_archive_sha256: &'a str,
    /// Task 8.1 evidence-gate completion facts.
    pub evidence_gate: EvidenceGateCompletion<'a>,
    /// Task 8.3 independent full-verifier completion facts.
    pub full_verifier: FullVerifierCompletion<'a>,
}

/// Clean whole-source sanitization facts for the exact freeze.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSanitization<'a> {
    /// Report schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by the report.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 digest of the exact source archive scanned.
    pub source_archive_sha256: &'a str,
    /// Stable machine identity of the scanner/producer.
    pub scanner_identity: &'a str,
    /// SHA-256 digest of the scanner signing/key identity.
    pub scanner_key_id: &'a str,
    /// Externally verified scanner-independence fact; a self-label is not sufficient.
    pub scanner_independence_verified: bool,
    /// SHA-256 digest of the exact scan rule manifest.
    pub rule_manifest_sha256: &'a str,
    /// SHA-256 digest of the immutable raw scan report.
    pub report_sha256: &'a str,
    /// Scanner verdict; must be exactly `clean`.
    pub verdict: &'a str,
    /// Scanner coverage; must be exactly `complete`.
    pub coverage: &'a str,
    /// Bytes scanned; zero is hollow evidence.
    pub scanned_bytes: u64,
    /// Bytes skipped; any nonzero value is incomplete coverage.
    pub skipped_bytes: u64,
    /// Tier-one findings; must be zero.
    pub tier1_findings: usize,
    /// Tier-two findings; must be zero for a clean public-source candidate.
    pub tier2_findings: usize,
}

/// Required external human sign-off classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignoffKind {
    /// Independent legal counsel review.
    LegalCounsel,
    /// Separate release-clearance authority.
    ReleaseClearance,
}

impl SignoffKind {
    /// Stable machine-readable kind identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::LegalCounsel => "legal-counsel",
            Self::ReleaseClearance => "release-clearance",
        }
    }

    /// All required kinds in deterministic order.
    pub const fn all() -> [Self; 2] {
        [Self::LegalCounsel, Self::ReleaseClearance]
    }
}

/// Externally verified approval facts for one required human sign-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedSignoff<'a> {
    /// Stable machine identity of the human signer.
    pub signer_identity: &'a str,
    /// SHA-256 digest of the signer key identity.
    pub signer_key_id: &'a str,
    /// SHA-256 digest of the exact immutable decision bytes.
    pub decision_sha256: &'a str,
    /// Caller verified that the signer is the required human, not an agent or automation.
    pub human_signer_verified: bool,
    /// Caller verified that the decision covers this exact freeze and evidence manifest.
    pub exact_scope_verified: bool,
    /// Caller verified that the signer is independent of the release producers.
    pub independent_of_release_producers: bool,
}

/// Machine-readable decision state of one required sign-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignoffDecision<'a> {
    /// The required external decision has not been made or verified.
    Pending,
    /// The required external decision was refused.
    Refused {
        /// Stable machine identity of the refusing signer.
        signer_identity: &'a str,
        /// SHA-256 digest of the exact immutable refusal bytes.
        decision_sha256: &'a str,
    },
    /// The required external decision was approved and externally verified.
    Approved(ApprovedSignoff<'a>),
}

/// One external human sign-off fact bound to the release evidence manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignoffEvidence<'a> {
    /// Sign-off schema version.
    pub schema_version: &'a str,
    /// Required sign-off class.
    pub kind: SignoffKind,
    /// Exact freeze covered by the decision.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 digest of the release evidence manifest approved by the signer.
    pub evidence_manifest_sha256: &'a str,
    /// SHA-256 digest of the immutable sign-off evidence transcript.
    pub artifact_sha256: &'a str,
    /// Pending, refused, or approved decision state.
    pub decision: SignoffDecision<'a>,
}

/// Externally verified facts for lifting the naming hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamingLift<'a> {
    /// SHA-256 digest of the exact immutable naming decision bytes.
    pub decision_sha256: &'a str,
    /// SHA-256 digest of the legal-counsel decision that authorizes the lift.
    pub legal_counsel_decision_sha256: &'a str,
    /// Stable machine identity of the person or authority recording the lift.
    pub lifted_by: &'a str,
    /// Caller verified that the lift is a human decision, not agent output.
    pub human_signoff_verified: bool,
    /// Caller verified that the lift covers this exact freeze and evidence manifest.
    pub exact_scope_verified: bool,
}

/// Naming-hold state for the exact release candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamingHoldState<'a> {
    /// The naming hold remains active and blocks public release.
    Active,
    /// The hold was explicitly lifted with externally verified counsel authority.
    Lifted(NamingLift<'a>),
}

/// Naming-hold evidence bound to the release evidence manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamingHoldEvidence<'a> {
    /// Naming-hold schema version.
    pub schema_version: &'a str,
    /// Exact freeze covered by the naming decision.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 digest of the release evidence manifest covered by the decision.
    pub evidence_manifest_sha256: &'a str,
    /// SHA-256 digest of the immutable naming-hold evidence transcript.
    pub artifact_sha256: &'a str,
    /// Active or explicitly lifted state.
    pub state: NamingHoldState<'a>,
}

/// Complete machine-readable input to the public release gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicReleasePacket<'a> {
    /// Packet schema version.
    pub schema_version: &'a str,
    /// Publication-rights declaration; must be exactly `none-implied`.
    pub publication_rights: &'a str,
    /// Exact freeze the packet claims to cover.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 digest of the canonical release evidence manifest.
    pub evidence_manifest_sha256: &'a str,
    /// SHA-256 digest of the canonical source archive under evaluation.
    pub source_archive_sha256: &'a str,
    /// Exactly one Linux and one Windows independent platform provenance row.
    pub platform_provenance: &'a [PlatformProvenance<'a>],
    /// Whole-source sanitization facts.
    pub source_sanitization: SourceSanitization<'a>,
    /// Exactly one legal-counsel and one release-clearance sign-off row.
    pub signoffs: &'a [SignoffEvidence<'a>],
    /// Naming-hold disposition.
    pub naming_hold: NamingHoldEvidence<'a>,
}

/// Classified ways the public release gate fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicReleaseIncomplete {
    /// Unsupported packet or nested evidence schema.
    pub wrong_schema_version: bool,
    /// Malformed Git object IDs.
    pub invalid_freeze_ids: Vec<String>,
    /// Freeze claims that differ from the externally supplied exact freeze.
    pub wrong_freeze_bindings: Vec<String>,
    /// Missing or malformed SHA-256 digests.
    pub invalid_digests: Vec<String>,
    /// Malformed or empty machine identity fields.
    pub invalid_text_fields: Vec<String>,
    /// Evidence manifest digests that differ from the packet binding.
    pub evidence_manifest_mismatches: Vec<String>,
    /// Required host provenance rows absent from the packet.
    pub missing_platforms: Vec<String>,
    /// Host provenance rows supplied more than once.
    pub duplicate_platforms: Vec<String>,
    /// Platform evidence is not independent in producer, key, or artifact identity.
    pub non_independent_platforms: Vec<String>,
    /// Upstream task 8.1/8.3 evidence is wrong, hollow, mismatched, or unpaired.
    pub upstream_evidence_failures: Vec<String>,
    /// Source archive digest disagreement.
    pub source_archive_mismatches: Vec<String>,
    /// Sanitization evidence is not a complete clean scan of the exact source.
    pub sanitization_failures: Vec<String>,
    /// Required sign-off rows absent from the packet.
    pub missing_signoffs: Vec<String>,
    /// Sign-off rows supplied more than once.
    pub duplicate_signoffs: Vec<String>,
    /// Malformed, unverified, or internally inconsistent sign-off facts.
    pub invalid_signoffs: Vec<String>,
    /// Required sign-offs explicitly pending.
    pub pending_signoffs: Vec<String>,
    /// Required sign-offs explicitly refused.
    pub refused_signoffs: Vec<String>,
    /// Counsel/clearance are not separate from each other or release producers.
    pub non_separate_authorities: Vec<String>,
    /// The naming hold remains active.
    pub naming_hold_pending: Vec<String>,
    /// Naming-hold evidence is malformed, unverified, or not bound to counsel.
    pub naming_hold_failures: Vec<String>,
    /// The packet attempts to claim publication rights or omits the required disclaimer.
    pub publication_rights_violations: Vec<String>,
}

impl PublicReleaseIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || !self.invalid_freeze_ids.is_empty()
            || !self.wrong_freeze_bindings.is_empty()
            || !self.invalid_digests.is_empty()
            || !self.invalid_text_fields.is_empty()
            || !self.evidence_manifest_mismatches.is_empty()
            || !self.missing_platforms.is_empty()
            || !self.duplicate_platforms.is_empty()
            || !self.non_independent_platforms.is_empty()
            || !self.upstream_evidence_failures.is_empty()
            || !self.source_archive_mismatches.is_empty()
            || !self.sanitization_failures.is_empty()
            || !self.missing_signoffs.is_empty()
            || !self.duplicate_signoffs.is_empty()
            || !self.invalid_signoffs.is_empty()
            || !self.pending_signoffs.is_empty()
            || !self.refused_signoffs.is_empty()
            || !self.non_separate_authorities.is_empty()
            || !self.naming_hold_pending.is_empty()
            || !self.naming_hold_failures.is_empty()
            || !self.publication_rights_violations.is_empty()
    }

    /// Whether every failure is an external pending decision rather than malformed
    /// evidence or an affirmative refusal. Adapters use this only to choose a
    /// distinct nonzero status; pending is never success.
    pub fn is_only_external_pending(&self) -> bool {
        (!self.pending_signoffs.is_empty() || !self.naming_hold_pending.is_empty())
            && !self.wrong_schema_version
            && self.invalid_freeze_ids.is_empty()
            && self.wrong_freeze_bindings.is_empty()
            && self.invalid_digests.is_empty()
            && self.invalid_text_fields.is_empty()
            && self.evidence_manifest_mismatches.is_empty()
            && self.missing_platforms.is_empty()
            && self.duplicate_platforms.is_empty()
            && self.non_independent_platforms.is_empty()
            && self.upstream_evidence_failures.is_empty()
            && self.source_archive_mismatches.is_empty()
            && self.sanitization_failures.is_empty()
            && self.missing_signoffs.is_empty()
            && self.duplicate_signoffs.is_empty()
            && self.invalid_signoffs.is_empty()
            && self.refused_signoffs.is_empty()
            && self.non_separate_authorities.is_empty()
            && self.naming_hold_failures.is_empty()
            && self.publication_rights_violations.is_empty()
    }
}

/// Error returned when the public release gate refuses closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicReleaseError {
    /// Evidence is missing, pending, mismatched, hollow, non-independent, or refused.
    Incomplete(Box<PublicReleaseIncomplete>),
}

impl fmt::Display for PublicReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(r) => write!(
                f,
                "ERR_PUBLIC_RELEASE_GATE_INCOMPLETE missing_platforms={} duplicate_platforms={} non_independent_platforms={} upstream_failures={} sanitization_failures={} missing_signoffs={} invalid_signoffs={} pending_signoffs={} refused_signoffs={} naming_pending={} naming_failures={} wrong_schema={}",
                r.missing_platforms.len(),
                r.duplicate_platforms.len(),
                r.non_independent_platforms.len(),
                r.upstream_evidence_failures.len(),
                r.sanitization_failures.len(),
                r.missing_signoffs.len(),
                r.invalid_signoffs.len(),
                r.pending_signoffs.len(),
                r.refused_signoffs.len(),
                r.naming_hold_pending.len(),
                r.naming_hold_failures.len(),
                r.wrong_schema_version
            ),
        }
    }
}
impl std::error::Error for PublicReleaseError {}

/// Automated closure counts proven by the gate. This token is deliberately not
/// constructible outside this module and is not a publication authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicReleaseVerification {
    platforms: usize,
    evidence_gate_tests: usize,
    full_verifier_cases: usize,
    sanitized_bytes: u64,
    external_signoffs: usize,
}

impl PublicReleaseVerification {
    /// Number of independent platform provenance rows accepted.
    pub const fn platforms(self) -> usize {
        self.platforms
    }
    /// Maximum upstream evidence-gate test count reported by the paired platforms.
    pub const fn evidence_gate_tests(self) -> usize {
        self.evidence_gate_tests
    }
    /// Sum of positive and negative DF-09 vector cases across both platforms.
    pub const fn full_verifier_cases(self) -> usize {
        self.full_verifier_cases
    }
    /// Bytes covered by the complete clean source sanitization scan.
    pub const fn sanitized_bytes(self) -> u64 {
        self.sanitized_bytes
    }
    /// Number of required external human sign-offs verified as approved.
    pub const fn external_signoffs(self) -> usize {
        self.external_signoffs
    }
    /// This gate never implies publication rights. A separate explicit authority
    /// must make any publication decision after reviewing this evidence.
    pub const fn implies_publication_rights(self) -> bool {
        false
    }
}

fn position_platform(platform: HostPlatform, field: &str) -> String {
    format!("platform_provenance[{}].{field}", platform.id())
}
fn position_signoff(kind: SignoffKind, field: &str) -> String {
    format!("signoffs[{}].{field}", kind.id())
}
fn require_digest(report: &mut PublicReleaseIncomplete, value: &str, position: String) {
    if !validation::valid_sha256(value) {
        report.invalid_digests.push(position);
    }
}
fn require_identity(report: &mut PublicReleaseIncomplete, value: &str, position: String) {
    if !validation::valid_identity(value, MAX_MACHINE_IDENTITY_BYTES) {
        report.invalid_text_fields.push(position);
    }
}
fn validate_freeze(
    report: &mut PublicReleaseIncomplete,
    expected: FreezeTree<'_>,
    actual: FreezeTree<'_>,
    position: &str,
) {
    if !validation::valid_object_id(actual.commit) {
        report.invalid_freeze_ids.push(format!("{position}.commit"));
    }
    if !validation::valid_object_id(actual.tree) {
        report.invalid_freeze_ids.push(format!("{position}.tree"));
    }
    if actual != expected {
        report.wrong_freeze_bindings.push(position.to_owned());
    }
}

fn validate_platform(
    report: &mut PublicReleaseIncomplete,
    expected: FreezeTree<'_>,
    row: &PlatformProvenance<'_>,
) -> (usize, usize) {
    if row.schema_version != PLATFORM_PROVENANCE_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    let base = format!("platform_provenance[{}]", row.platform.id());
    validate_freeze(report, expected, row.freeze, &base);
    require_identity(
        report,
        row.producer_identity,
        position_platform(row.platform, "producer_identity"),
    );
    require_digest(
        report,
        row.producer_key_id,
        position_platform(row.platform, "producer_key_id"),
    );
    if !row.independence_verified {
        report
            .non_independent_platforms
            .push(position_platform(row.platform, "independence_verified"));
    }
    require_digest(
        report,
        row.artifact_sha256,
        position_platform(row.platform, "artifact_sha256"),
    );
    require_digest(
        report,
        row.source_archive_sha256,
        position_platform(row.platform, "source_archive_sha256"),
    );

    let eg = row.evidence_gate;
    require_digest(
        report,
        eg.artifact_sha256,
        position_platform(row.platform, "evidence_gate.artifact_sha256"),
    );
    require_digest(
        report,
        eg.report_sha256,
        position_platform(row.platform, "evidence_gate.report_sha256"),
    );
    if eg.comparison != "exact-pass" || eg.hosts != 2 || eg.tests == 0 || eg.mutations == 0 {
        report
            .upstream_evidence_failures
            .push(position_platform(row.platform, "evidence_gate.completion"));
    }

    let df = row.full_verifier;
    require_digest(
        report,
        df.manifest_sha256,
        position_platform(row.platform, "full_verifier.manifest_sha256"),
    );
    require_digest(
        report,
        df.report_sha256,
        position_platform(row.platform, "full_verifier.report_sha256"),
    );
    if df.status != "verified" || df.positive_vectors == 0 || df.negative_vectors == 0 {
        report
            .upstream_evidence_failures
            .push(position_platform(row.platform, "full_verifier.completion"));
    }
    (
        eg.tests,
        df.positive_vectors.saturating_add(df.negative_vectors),
    )
}

fn validate_platform_closure(
    report: &mut PublicReleaseIncomplete,
    expected: FreezeTree<'_>,
    packet: &PublicReleasePacket<'_>,
) -> (usize, usize, usize) {
    let mut seen = BTreeSet::new();
    for row in packet.platform_provenance {
        if !seen.insert(row.platform) {
            report
                .duplicate_platforms
                .push(row.platform.id().to_owned());
        }
    }
    for host in HostPlatform::all() {
        if !seen.contains(&host) {
            report.missing_platforms.push(host.id().to_owned());
        }
    }

    let mut max_tests = 0usize;
    let mut full_verifier_cases = 0usize;
    for row in packet.platform_provenance {
        let (tests, df_cases) = validate_platform(report, expected, row);
        max_tests = max_tests.max(tests);
        full_verifier_cases = full_verifier_cases.saturating_add(df_cases);
        if row.source_archive_sha256 != packet.source_archive_sha256 {
            report
                .source_archive_mismatches
                .push(position_platform(row.platform, "source_archive_sha256"));
        }
    }

    let mut by_host = BTreeMap::new();
    for row in packet.platform_provenance {
        by_host.entry(row.platform).or_insert(row);
    }
    if let (Some(linux), Some(windows)) = (
        by_host.get(&HostPlatform::Linux).copied(),
        by_host.get(&HostPlatform::Windows).copied(),
    ) {
        if linux.producer_identity == windows.producer_identity {
            report
                .non_independent_platforms
                .push("platform_provenance.producer_identity:shared".to_owned());
        }
        if linux.producer_key_id == windows.producer_key_id {
            report
                .non_independent_platforms
                .push("platform_provenance.producer_key_id:shared".to_owned());
        }
        if linux.artifact_sha256 == windows.artifact_sha256 {
            report
                .non_independent_platforms
                .push("platform_provenance.artifact_sha256:shared".to_owned());
        }
        if linux.evidence_gate.artifact_sha256 == windows.evidence_gate.artifact_sha256 {
            report
                .non_independent_platforms
                .push("platform_provenance.evidence_gate.artifact_sha256:shared".to_owned());
        }
        if linux.evidence_gate.report_sha256 != windows.evidence_gate.report_sha256 {
            report
                .upstream_evidence_failures
                .push("platform_provenance.evidence_gate.report_sha256:not-paired".to_owned());
        }
        if linux.evidence_gate.comparison != windows.evidence_gate.comparison
            || linux.evidence_gate.hosts != windows.evidence_gate.hosts
            || linux.evidence_gate.tests != windows.evidence_gate.tests
            || linux.evidence_gate.mutations != windows.evidence_gate.mutations
        {
            report
                .upstream_evidence_failures
                .push("platform_provenance.evidence_gate.completion:not-consistent".to_owned());
        }
        if linux.full_verifier.manifest_sha256 != windows.full_verifier.manifest_sha256 {
            report
                .upstream_evidence_failures
                .push("platform_provenance.full_verifier.manifest_sha256:not-shared".to_owned());
        }
        if linux.full_verifier.positive_vectors != windows.full_verifier.positive_vectors
            || linux.full_verifier.negative_vectors != windows.full_verifier.negative_vectors
        {
            report
                .upstream_evidence_failures
                .push("platform_provenance.full_verifier.vector_counts:not-shared".to_owned());
        }
        if linux.full_verifier.report_sha256 != windows.full_verifier.report_sha256 {
            report
                .upstream_evidence_failures
                .push("platform_provenance.full_verifier.report_sha256:not-shared".to_owned());
        }
    }
    (seen.len(), max_tests, full_verifier_cases)
}

fn validate_sanitization(
    report: &mut PublicReleaseIncomplete,
    expected: FreezeTree<'_>,
    packet: &PublicReleasePacket<'_>,
) {
    let scan = packet.source_sanitization;
    if scan.schema_version != SOURCE_SANITIZATION_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    validate_freeze(report, expected, scan.freeze, "source_sanitization");
    require_digest(
        report,
        scan.source_archive_sha256,
        "source_sanitization.source_archive_sha256".to_owned(),
    );
    if scan.source_archive_sha256 != packet.source_archive_sha256 {
        report
            .source_archive_mismatches
            .push("source_sanitization.source_archive_sha256".to_owned());
    }
    require_identity(
        report,
        scan.scanner_identity,
        "source_sanitization.scanner_identity".to_owned(),
    );
    require_digest(
        report,
        scan.scanner_key_id,
        "source_sanitization.scanner_key_id".to_owned(),
    );
    if !scan.scanner_independence_verified {
        report
            .sanitization_failures
            .push("source_sanitization.scanner_independence_verified".to_owned());
    }
    require_digest(
        report,
        scan.rule_manifest_sha256,
        "source_sanitization.rule_manifest_sha256".to_owned(),
    );
    require_digest(
        report,
        scan.report_sha256,
        "source_sanitization.report_sha256".to_owned(),
    );
    if scan.verdict != "clean" {
        report
            .sanitization_failures
            .push("source_sanitization.verdict".to_owned());
    }
    if scan.coverage != "complete" {
        report
            .sanitization_failures
            .push("source_sanitization.coverage".to_owned());
    }
    if scan.scanned_bytes == 0 {
        report
            .sanitization_failures
            .push("source_sanitization.scanned_bytes".to_owned());
    }
    if scan.skipped_bytes != 0 {
        report
            .sanitization_failures
            .push("source_sanitization.skipped_bytes".to_owned());
    }
    if scan.tier1_findings != 0 {
        report
            .sanitization_failures
            .push("source_sanitization.tier1_findings".to_owned());
    }
    if scan.tier2_findings != 0 {
        report
            .sanitization_failures
            .push("source_sanitization.tier2_findings".to_owned());
    }
}

fn validate_signoff_decision<'a>(
    report: &mut PublicReleaseIncomplete,
    row: &SignoffEvidence<'a>,
) -> Option<ApprovedSignoff<'a>> {
    match row.decision {
        SignoffDecision::Pending => {
            report
                .pending_signoffs
                .push(position_signoff(row.kind, "decision:pending"));
            None
        }
        SignoffDecision::Refused {
            signer_identity,
            decision_sha256,
        } => {
            require_identity(
                report,
                signer_identity,
                position_signoff(row.kind, "decision.signer_identity"),
            );
            require_digest(
                report,
                decision_sha256,
                position_signoff(row.kind, "decision.decision_sha256"),
            );
            report
                .refused_signoffs
                .push(position_signoff(row.kind, "decision:refused"));
            None
        }
        SignoffDecision::Approved(approved) => {
            let mut valid = true;
            if !validation::valid_identity(approved.signer_identity, MAX_MACHINE_IDENTITY_BYTES) {
                report
                    .invalid_signoffs
                    .push(position_signoff(row.kind, "decision.signer_identity"));
                valid = false;
            }
            if !validation::valid_sha256(approved.signer_key_id) {
                report
                    .invalid_signoffs
                    .push(position_signoff(row.kind, "decision.signer_key_id"));
                valid = false;
            }
            if !validation::valid_sha256(approved.decision_sha256) {
                report
                    .invalid_signoffs
                    .push(position_signoff(row.kind, "decision.decision_sha256"));
                valid = false;
            }
            if !approved.human_signer_verified {
                report
                    .invalid_signoffs
                    .push(position_signoff(row.kind, "decision.human_signer_verified"));
                valid = false;
            }
            if !approved.exact_scope_verified {
                report
                    .invalid_signoffs
                    .push(position_signoff(row.kind, "decision.exact_scope_verified"));
                valid = false;
            }
            if !approved.independent_of_release_producers {
                report.invalid_signoffs.push(position_signoff(
                    row.kind,
                    "decision.independent_of_release_producers",
                ));
                valid = false;
            }
            valid.then_some(approved)
        }
    }
}

fn validate_signoffs<'a>(
    report: &mut PublicReleaseIncomplete,
    expected: FreezeTree<'_>,
    packet: &PublicReleasePacket<'a>,
) -> BTreeMap<SignoffKind, ApprovedSignoff<'a>> {
    let mut seen = BTreeSet::new();
    for row in packet.signoffs {
        if !seen.insert(row.kind) {
            report.duplicate_signoffs.push(row.kind.id().to_owned());
        }
    }
    for kind in SignoffKind::all() {
        if !seen.contains(&kind) {
            report.missing_signoffs.push(kind.id().to_owned());
        }
    }

    let mut approved = BTreeMap::new();
    for row in packet.signoffs {
        if row.schema_version != SIGNOFF_SCHEMA_VERSION {
            report.wrong_schema_version = true;
        }
        let base = format!("signoffs[{}]", row.kind.id());
        validate_freeze(report, expected, row.freeze, &base);
        require_digest(
            report,
            row.evidence_manifest_sha256,
            position_signoff(row.kind, "evidence_manifest_sha256"),
        );
        if row.evidence_manifest_sha256 != packet.evidence_manifest_sha256 {
            report
                .evidence_manifest_mismatches
                .push(position_signoff(row.kind, "evidence_manifest_sha256"));
        }
        require_digest(
            report,
            row.artifact_sha256,
            position_signoff(row.kind, "artifact_sha256"),
        );
        if let Some(decision) = validate_signoff_decision(report, row) {
            approved.entry(row.kind).or_insert(decision);
        }
    }

    let counsel = approved.get(&SignoffKind::LegalCounsel);
    let clearance = approved.get(&SignoffKind::ReleaseClearance);
    if let (Some(counsel), Some(clearance)) = (counsel, clearance)
        && (counsel.signer_key_id == clearance.signer_key_id
            || counsel.signer_identity == clearance.signer_identity)
    {
        report
            .non_separate_authorities
            .push("signoffs.decision.signer:not-separate".to_owned());
    }
    let mut producer_keys = packet
        .platform_provenance
        .iter()
        .map(|row| row.producer_key_id)
        .collect::<BTreeSet<_>>();
    producer_keys.insert(packet.source_sanitization.scanner_key_id);
    let mut producer_identities = packet
        .platform_provenance
        .iter()
        .map(|row| row.producer_identity)
        .collect::<BTreeSet<_>>();
    producer_identities.insert(packet.source_sanitization.scanner_identity);
    for (kind, decision) in &approved {
        if producer_keys.contains(decision.signer_key_id) {
            report.non_separate_authorities.push(position_signoff(
                *kind,
                "decision.signer_key_id:release-producer",
            ));
        }
        if producer_identities.contains(decision.signer_identity) {
            report.non_separate_authorities.push(position_signoff(
                *kind,
                "decision.signer_identity:release-producer",
            ));
        }
    }
    approved
}

fn validate_naming_hold(
    report: &mut PublicReleaseIncomplete,
    expected: FreezeTree<'_>,
    packet: &PublicReleasePacket<'_>,
    approved: &BTreeMap<SignoffKind, ApprovedSignoff<'_>>,
) {
    let hold = packet.naming_hold;
    if hold.schema_version != NAMING_HOLD_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    validate_freeze(report, expected, hold.freeze, "naming_hold");
    require_digest(
        report,
        hold.evidence_manifest_sha256,
        "naming_hold.evidence_manifest_sha256".to_owned(),
    );
    if hold.evidence_manifest_sha256 != packet.evidence_manifest_sha256 {
        report
            .evidence_manifest_mismatches
            .push("naming_hold.evidence_manifest_sha256".to_owned());
    }
    require_digest(
        report,
        hold.artifact_sha256,
        "naming_hold.artifact_sha256".to_owned(),
    );
    match hold.state {
        NamingHoldState::Active => {
            report
                .naming_hold_pending
                .push("naming_hold.state:active".to_owned());
        }
        NamingHoldState::Lifted(lift) => {
            require_digest(
                report,
                lift.decision_sha256,
                "naming_hold.state.decision_sha256".to_owned(),
            );
            require_digest(
                report,
                lift.legal_counsel_decision_sha256,
                "naming_hold.state.legal_counsel_decision_sha256".to_owned(),
            );
            require_identity(
                report,
                lift.lifted_by,
                "naming_hold.state.lifted_by".to_owned(),
            );
            if !lift.human_signoff_verified {
                report
                    .naming_hold_failures
                    .push("naming_hold.state.human_signoff_verified".to_owned());
            }
            if !lift.exact_scope_verified {
                report
                    .naming_hold_failures
                    .push("naming_hold.state.exact_scope_verified".to_owned());
            }
            match approved.get(&SignoffKind::LegalCounsel) {
                Some(counsel) if counsel.decision_sha256 == lift.legal_counsel_decision_sha256 => {}
                Some(_) => {
                    report.naming_hold_failures.push(
                        "naming_hold.state.legal_counsel_decision_sha256:mismatch".to_owned(),
                    );
                }
                None => {
                    report.naming_hold_failures.push(
                        "naming_hold.state.legal_counsel_decision_sha256:counsel-not-approved"
                            .to_owned(),
                    );
                }
            }
        }
    }
}

fn sort_report(report: &mut PublicReleaseIncomplete) {
    report.invalid_freeze_ids.sort();
    report.invalid_freeze_ids.dedup();
    report.wrong_freeze_bindings.sort();
    report.wrong_freeze_bindings.dedup();
    report.invalid_digests.sort();
    report.invalid_digests.dedup();
    report.invalid_text_fields.sort();
    report.invalid_text_fields.dedup();
    report.evidence_manifest_mismatches.sort();
    report.evidence_manifest_mismatches.dedup();
    report.missing_platforms.sort();
    report.missing_platforms.dedup();
    report.duplicate_platforms.sort();
    report.duplicate_platforms.dedup();
    report.non_independent_platforms.sort();
    report.non_independent_platforms.dedup();
    report.upstream_evidence_failures.sort();
    report.upstream_evidence_failures.dedup();
    report.source_archive_mismatches.sort();
    report.source_archive_mismatches.dedup();
    report.sanitization_failures.sort();
    report.sanitization_failures.dedup();
    report.missing_signoffs.sort();
    report.missing_signoffs.dedup();
    report.duplicate_signoffs.sort();
    report.duplicate_signoffs.dedup();
    report.invalid_signoffs.sort();
    report.invalid_signoffs.dedup();
    report.pending_signoffs.sort();
    report.pending_signoffs.dedup();
    report.refused_signoffs.sort();
    report.refused_signoffs.dedup();
    report.non_separate_authorities.sort();
    report.non_separate_authorities.dedup();
    report.naming_hold_pending.sort();
    report.naming_hold_pending.dedup();
    report.naming_hold_failures.sort();
    report.naming_hold_failures.dedup();
    report.publication_rights_violations.sort();
    report.publication_rights_violations.dedup();
}

/// Evaluate the fail-closed public release evidence packet against the exact
/// externally supplied freeze. Success proves only automated evidence closure
/// and the presence of externally verified approval facts; it never publishes
/// and never implies publication rights.
pub fn evaluate_public_release_gate(
    expected_freeze: FreezeTree<'_>,
    packet: &PublicReleasePacket<'_>,
) -> Result<PublicReleaseVerification, PublicReleaseError> {
    let mut report = PublicReleaseIncomplete::default();
    if packet.schema_version != PUBLIC_RELEASE_PACKET_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    if packet.publication_rights != PUBLICATION_RIGHTS_NONE_IMPLIED {
        report
            .publication_rights_violations
            .push("packet.publication_rights".to_owned());
    }
    validate_freeze(&mut report, expected_freeze, packet.freeze, "packet.freeze");
    require_digest(
        &mut report,
        packet.evidence_manifest_sha256,
        "packet.evidence_manifest_sha256".to_owned(),
    );
    require_digest(
        &mut report,
        packet.source_archive_sha256,
        "packet.source_archive_sha256".to_owned(),
    );

    let (platforms, evidence_gate_tests, full_verifier_cases) =
        validate_platform_closure(&mut report, expected_freeze, packet);
    validate_sanitization(&mut report, expected_freeze, packet);
    let approved = validate_signoffs(&mut report, expected_freeze, packet);
    validate_naming_hold(&mut report, expected_freeze, packet, &approved);

    sort_report(&mut report);
    if report.any() {
        return Err(PublicReleaseError::Incomplete(Box::new(report)));
    }
    Ok(PublicReleaseVerification {
        platforms,
        evidence_gate_tests,
        full_verifier_cases,
        sanitized_bytes: packet.source_sanitization.scanned_bytes,
        external_signoffs: approved.len(),
    })
}

#[cfg(test)]
mod tests;
