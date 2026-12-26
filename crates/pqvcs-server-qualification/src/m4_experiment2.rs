//! M4 Experiment 2 concurrent-server-land IDE evidence harness (task 7.2).
//!
//! This sans-I/O checker validates exact facts recorded by a Linux or Windows
//! experiment adapter. It does not open an IDE, run a server, or claim storage
//! or performance qualification. Linux evidence never substitutes for Windows
//! evidence; missing matrix rows are explicit non-passes. M3 local-fidelity E9
//! and later M6 mirror-checkout evidence are distinct provenance values and are
//! never accepted as M4 Experiment 2 evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::validation;

/// Stable schema identifier for M4 Experiment 2 evidence records.
pub const M4_EXPERIMENT2_SCHEMA: &str = "pqvcs/m4-experiment2/v1";
/// Exact mandatory NH-13 span names, in required report order.
pub const NH13_SPAN_NAMES: [&str; 7] = [
    "eligibility_to_preseal_dispatch",
    "signer_wait_to_verified_return",
    "promise_file_dir_durable",
    "journal_flush",
    "hwm_file_dir_durable",
    "hwm_to_response_to_client_sync",
    "independent_witnessed_coverage",
];
/// Maximum accepted attempts in one evidence row.
pub const MAX_EXPERIMENT2_ATTEMPTS: usize = 8192;
/// Maximum accepted path observations in one evidence row.
pub const MAX_EXPERIMENT2_PATH_OBSERVATIONS: usize = 8192;
/// M2 snapshot operation type, valid only for genuine local preparation.
pub const M2_SNAPSHOT_OPERATION_TYPE: u64 = 2;
/// M2 restore operation type, valid only for explicit restore.
pub const M2_RESTORE_OPERATION_TYPE: u64 = 5;
/// M3 Git-import operation type.
pub const M3_GIT_IMPORT_OPERATION_TYPE: u64 = 11;
/// M3 Git-export operation type.
pub const M3_GIT_EXPORT_OPERATION_TYPE: u64 = 12;
/// Required Tier 2 audit population from the pass bar.
pub const TIER2_PASS_BAR_ENTRIES: u64 = 30_000;
/// Required Tier 2 audit elapsed-time bound in milliseconds.
pub const TIER2_PASS_BAR_ELAPSED_MS: u64 = 60_000;
/// Ten percent expressed in basis points.
pub const TIER1_PASS_BAR_BASIS_POINTS: u32 = 1_000;
/// One second expressed in milliseconds.
pub const MEDIAN_LAND_PASS_BAR_MS: u64 = 1_000;

/// Operating-system lane for one evidence row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExperimentPlatform {
    /// Linux evidence.
    Linux,
    /// Windows evidence.
    Windows,
}

impl ExperimentPlatform {
    /// Stable machine-readable platform label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    /// Whether this lane uses Windows case-insensitive path comparison.
    pub const fn case_insensitive_paths(self) -> bool {
        matches!(self, Self::Windows)
    }
}

/// IDE lane open during the colocated experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdeKind {
    /// Visual Studio Code or a compatible captive replay of its Git commands.
    VsCode,
    /// A JetBrains IDE or a compatible captive replay of its Git commands.
    JetBrains,
}

impl IdeKind {
    /// Stable machine-readable IDE label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VsCode => "vscode",
            Self::JetBrains => "jetbrains",
        }
    }
}

/// Concurrent-write topology represented by the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExperimentTopology {
    /// Many writers land disjoint paths on one remote `main`.
    SingleMainDisjointPaths,
    /// Many writers contend for overlapping paths on one remote `main`.
    SingleMainConflictingPaths,
    /// Writers land in distinct repositories on the same authority domain.
    DistinctRepositories,
}

impl ExperimentTopology {
    /// Stable machine-readable topology label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleMainDisjointPaths => "single-main-disjoint-paths",
            Self::SingleMainConflictingPaths => "single-main-conflicting-paths",
            Self::DistinctRepositories => "distinct-repositories",
        }
    }
}

/// Experiment provenance. Only the M4 value can satisfy this checker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExperimentProvenance {
    /// M4 Experiment 2: concurrent server lands with an open colocated IDE.
    M4ConcurrentServerLand,
    /// M3 Experiment 2/E9 local-fidelity qualification. Never M4 evidence.
    M3LocalFidelityE9,
    /// M6 mirror-checkout evidence. Never M4 evidence.
    M6MirrorCheckout,
}

impl ExperimentProvenance {
    /// Stable machine-readable provenance label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::M4ConcurrentServerLand => "m4-concurrent-server-land-ide",
            Self::M3LocalFidelityE9 => "m3-local-fidelity-e9",
            Self::M6MirrorCheckout => "m6-mirror-checkout",
        }
    }
}

/// Exact digest set binding one executed row to its inputs and environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvidenceDigests {
    /// Canonical experiment input/manifest digest.
    pub input: [u8; 48],
    /// Exact host, filesystem, cache and OS environment digest.
    pub environment: [u8; 48],
    /// Exact server/client executable or executable-set digest.
    pub executable: [u8; 48],
    /// Exact locked dependency/set digest.
    pub dependencies: [u8; 48],
}

impl EvidenceDigests {
    /// Validates that every required pin is present and nonzero.
    pub fn validate(&self) -> Result<(), Experiment2Error> {
        if !validation::nonzero_digest(&self.input) {
            return Err(Experiment2Error::InvalidConfiguration("digest.input"));
        }
        if !validation::nonzero_digest(&self.environment) {
            return Err(Experiment2Error::InvalidConfiguration("digest.environment"));
        }
        if !validation::nonzero_digest(&self.executable) {
            return Err(Experiment2Error::InvalidConfiguration("digest.executable"));
        }
        if !validation::nonzero_digest(&self.dependencies) {
            return Err(Experiment2Error::InvalidConfiguration(
                "digest.dependencies",
            ));
        }
        Ok(())
    }
}

/// One measured span in a measurement row.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpanMeasurement {
    /// Exact span name. Mandatory NH-13 names must not be renamed or merged.
    pub name: String,
    /// Number of non-censored samples represented by the span.
    pub sample_count: u64,
    /// Number of censored samples in the same denominator.
    pub censored_count: u64,
    /// Total denominator before censoring.
    pub denominator: u64,
}

impl SpanMeasurement {
    /// Constructs one validated measurement fact.
    pub fn new(
        name: impl Into<String>,
        sample_count: u64,
        censored_count: u64,
        denominator: u64,
    ) -> Result<Self, Experiment2Error> {
        let measurement = Self {
            name: name.into(),
            sample_count,
            censored_count,
            denominator,
        };
        if measurement.name.is_empty() {
            return Err(Experiment2Error::InvalidConfiguration("span.name"));
        }
        if measurement.sample_count == 0 {
            return Err(Experiment2Error::InvalidConfiguration("span.sampleCount"));
        }
        let accounted = measurement
            .sample_count
            .checked_add(measurement.censored_count)
            .ok_or(Experiment2Error::InvalidConfiguration("span.censored"))?;
        if measurement.denominator == 0 || accounted != measurement.denominator {
            return Err(Experiment2Error::InvalidConfiguration("span.censored"));
        }
        Ok(measurement)
    }
}

/// Measurement evidence attached to one experiment row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasurementEvidence {
    /// Spans with exact names. Additional spans are permitted.
    pub spans: Vec<SpanMeasurement>,
    /// Whether overlapping-span accounting is explicitly present.
    pub overlapping_span_accounting: bool,
    /// Queueing sample count; `None` means missing evidence, not zero.
    pub queueing_samples: Option<u64>,
    /// Contention sample count; `None` means missing evidence, not zero.
    pub contention_samples: Option<u64>,
    /// Object-wait sample count; `None` means missing evidence, not zero.
    pub object_wait_samples: Option<u64>,
    /// Receipt-persistence sample count; `None` means missing evidence, not zero.
    pub receipt_persistence_samples: Option<u64>,
    /// Count of unavailable pre-final replies; `None` means missing evidence, not zero.
    pub unavailable_pre_final_replies: Option<u64>,
    /// Exact cold/warm cache-state label.
    pub cache_state_label: String,
    /// Exact hardware description or hardware-manifest digest label.
    pub hardware_label: String,
    /// Exact filesystem/mount description or filesystem-manifest digest label.
    pub filesystem_label: String,
    /// Digest of the exact median/tail latency summary artifact.
    pub latency_summary_digest: [u8; 48],
    /// Digest of the exact command trace archive.
    pub command_trace_digest: [u8; 48],
}

impl MeasurementEvidence {
    fn validate(&self) -> Result<(), Experiment2Error> {
        let mut names = BTreeSet::new();
        for span in &self.spans {
            if !names.insert(span.name.clone()) {
                return Err(Experiment2Error::DuplicateMeasurementSpan);
            }
        }
        for required in NH13_SPAN_NAMES {
            if !names.contains(required) {
                return Err(Experiment2Error::MissingMeasurementSpan(required));
            }
        }
        if !self.overlapping_span_accounting {
            return Err(Experiment2Error::MissingMeasurementField(
                "overlappingSpanAccounting",
            ));
        }
        if self.queueing_samples.is_none() {
            return Err(Experiment2Error::MissingMeasurementField("queueingSamples"));
        }
        if self.contention_samples.is_none() {
            return Err(Experiment2Error::MissingMeasurementField(
                "contentionSamples",
            ));
        }
        if self.object_wait_samples.is_none() {
            return Err(Experiment2Error::MissingMeasurementField(
                "objectWaitSamples",
            ));
        }
        if self.receipt_persistence_samples.is_none() {
            return Err(Experiment2Error::MissingMeasurementField(
                "receiptPersistenceSamples",
            ));
        }
        if self.unavailable_pre_final_replies.is_none() {
            return Err(Experiment2Error::MissingMeasurementField(
                "unavailablePreFinalReplies",
            ));
        }
        if self.cache_state_label.is_empty() {
            return Err(Experiment2Error::MissingMeasurementField("cacheState"));
        }
        if self.hardware_label.is_empty() {
            return Err(Experiment2Error::MissingMeasurementField("hardware"));
        }
        if self.filesystem_label.is_empty() {
            return Err(Experiment2Error::MissingMeasurementField("filesystem"));
        }
        if !validation::nonzero_digest(&self.latency_summary_digest) {
            return Err(Experiment2Error::MissingMeasurementField("latencySummary"));
        }
        if !validation::nonzero_digest(&self.command_trace_digest) {
            return Err(Experiment2Error::MissingMeasurementField("commandTraces"));
        }
        Ok(())
    }
}

/// Exact scoped identity of one concurrent land attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttemptKey {
    /// Zero-based writer lane in the experiment.
    pub writer: u32,
    /// Repository scope identifier.
    pub repo: [u8; 16],
    /// Client-selected idempotency token.
    pub token: [u8; 16],
}

/// Exact durable or finalized fact for an accepted land.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LandFact {
    /// Digest of the exact receipt bytes.
    pub receipt_digest: [u8; 48],
    /// Digest of the exact remote head/cursor fact.
    pub remote_head_digest: [u8; 48],
    /// Monotone server serialization position.
    pub serial: u64,
}

impl LandFact {
    fn validate(&self, field: &'static str) -> Result<(), Experiment2Error> {
        if !validation::nonzero_digest(&self.receipt_digest)
            || !validation::nonzero_digest(&self.remote_head_digest)
        {
            return Err(Experiment2Error::InvalidConfiguration(field));
        }
        Ok(())
    }

    fn same_fact_as(&self, other: &Self) -> bool {
        self.receipt_digest == other.receipt_digest
            && self.remote_head_digest == other.remote_head_digest
    }
}

/// Public outcome kind observed by a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClientOutcomeKind {
    /// Successful final response.
    Success,
    /// Still pending; carries no success evidence.
    Pending,
    /// Durable non-final hold.
    Held,
    /// Durable or admission rejection.
    Rejected,
    /// Strict If-Match precondition failure.
    PreconditionFailed,
    /// Token reuse with a different payload.
    TokenPayloadMismatch,
    /// Transport/transient failure without authority meaning.
    TransportFailure,
}

/// One externally observed client result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientResult {
    /// Public outcome kind.
    pub kind: ClientOutcomeKind,
    /// Fact exposed by the response. It is meaningful only for `Success`.
    pub exposed: Option<LandFact>,
    /// Server serialization basis at which the response was computed.
    pub visible_serial: u64,
}

/// Recorded facts for one concurrent land attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandAttemptRecord {
    /// Scoped attempt identity.
    pub key: AttemptKey,
    /// Digest of the exact canonical payload bytes.
    pub payload_digest: [u8; 48],
    /// Repository paths touched by the candidate, repo-relative and exact.
    pub touched_paths: BTreeSet<Vec<u8>>,
    /// Durable promise/HWM fact, when the attempt reached it.
    pub durable: Option<LandFact>,
    /// Witnessed-finality fact, when independently witnessed coverage exists.
    pub finality: Option<LandFact>,
    /// Client-visible responses/retries in observed order.
    pub results: Vec<ClientResult>,
}

/// Actor responsible for a path observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathActor {
    /// The open IDE itself or its file watcher/indexer.
    Ide,
    /// A Git command spawned by the IDE.
    IdeGitCommand,
    /// The remote/server land completion lane.
    RemoteLand,
    /// The remote fetch/sync lane.
    RemoteFetch,
    /// An explicit user-selected restore lane.
    ExplicitRestore,
    /// The genuine M3 colocated Git bridge.
    GitBridge,
}

/// Access performed against a repository path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PathAccess {
    /// Metadata-only observation, such as directory enumeration or ignored-status display.
    Metadata,
    /// Content read.
    Read,
    /// Content or metadata write.
    Write,
    /// Deletion.
    Delete,
    /// Exclusive lock or lock-like open that would prevent another writer.
    ExclusiveLock,
}

impl PathAccess {
    const fn mutating(self) -> bool {
        matches!(self, Self::Write | Self::Delete | Self::ExclusiveLock)
    }
}

/// One path access observed while the IDE was open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathObservation {
    /// Actor responsible for the access.
    pub actor: PathActor,
    /// Access kind.
    pub access: PathAccess,
    /// Repo-relative exact path bytes. Both `/` and `\` separators are accepted.
    pub path: Vec<u8>,
}

/// Repository area selected from a repo-relative path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepositoryArea {
    /// Ordinary working-tree payload.
    WorkingTree,
    /// `.git` metadata or working-copy control files.
    GitMetadata,
    /// `.ord/oplog`, the local operation log.
    OrdOperationLog,
    /// `.ord/objects`, the immutable object store.
    OrdObjects,
    /// `.ord/remote` or `.ord/remotes` per-remote sidecar state.
    OrdRemoteSidecar,
    /// Other private `.ord` state.
    OrdPrivate,
}

fn normalized_components(path: &[u8], case_insensitive: bool) -> Vec<Vec<u8>> {
    path.split(|byte| *byte == b'/' || *byte == b'\\')
        .filter(|component| !component.is_empty() && *component != b".")
        .map(|component| {
            if case_insensitive {
                component.to_ascii_lowercase()
            } else {
                component.to_vec()
            }
        })
        .collect()
}

/// Classifies a repo-relative path under platform-specific separator/case rules.
pub fn classify_repository_path(platform: ExperimentPlatform, path: &[u8]) -> RepositoryArea {
    let components = normalized_components(path, platform.case_insensitive_paths());
    let mut in_ord = false;
    let mut ord_child: Option<Vec<u8>> = None;
    let mut in_git = false;
    for component in components {
        if in_ord {
            if ord_child.is_none() {
                ord_child = Some(component);
            }
            continue;
        }
        if component == b".ord" {
            in_ord = true;
        } else if component == b".git" {
            in_git = true;
        }
    }
    if in_ord {
        if let Some(child) = ord_child.as_deref() {
            if child == b"oplog" {
                return RepositoryArea::OrdOperationLog;
            }
            if child == b"objects" {
                return RepositoryArea::OrdObjects;
            }
            if child == b"remote" || child == b"remotes" {
                return RepositoryArea::OrdRemoteSidecar;
            }
        }
        return RepositoryArea::OrdPrivate;
    }
    if in_git {
        return RepositoryArea::GitMetadata;
    }
    RepositoryArea::WorkingTree
}

/// Lane responsible for one observed local operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalOperationLane {
    /// Genuine local preparation snapshot after content changed.
    OrdinaryPreparationSnapshot,
    /// Genuine M3 Git import/export bridge operation.
    GitBridge,
    /// Explicit user-selected restore of a fetched revision.
    ExplicitRestore,
    /// Remote land completion lane.
    RemoteLand,
    /// Remote fetch/sync lane.
    RemoteFetch,
}

/// One local operation observed in the colocated repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocalOperationObservation {
    /// Lane that caused the operation.
    pub lane: LocalOperationLane,
    /// Exact localop/v1 numeric operation type.
    pub op_type: u64,
    /// Whether the operation was the real transaction of its lane rather than a synthetic marker.
    pub real_transaction: bool,
}

/// Evidence row for one platform/IDE/topology combination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Experiment2Row {
    /// Experiment provenance. Must be M4 concurrent server land.
    pub provenance: ExperimentProvenance,
    /// Platform lane.
    pub platform: ExperimentPlatform,
    /// Open IDE lane.
    pub ide: IdeKind,
    /// Concurrent topology.
    pub topology: ExperimentTopology,
    /// Number of distinct concurrent writer lanes intended for the row.
    pub writers: u32,
    /// Maximum simultaneously in-flight submissions observed.
    pub max_in_flight: u32,
    /// Exact deterministic input seed.
    pub seed: u64,
    /// Exact input/environment/executable/dependency pins.
    pub digests: EvidenceDigests,
    /// Concurrent land attempt facts in nondecreasing submission order.
    /// The first record for one scoped token is the original payload binding.
    pub attempts: Vec<LandAttemptRecord>,
    /// IDE and repository path observations.
    pub path_observations: Vec<PathObservation>,
    /// Local operation observations.
    pub local_operations: Vec<LocalOperationObservation>,
    /// Local `main` before the experiment.
    pub local_main_before: [u8; 48],
    /// Local `main` after the experiment.
    pub local_main_after: [u8; 48],
    /// Local View before the experiment.
    pub local_view_before: [u8; 48],
    /// Local View after the experiment.
    pub local_view_after: [u8; 48],
    /// Host evidence that the IDE process was open for the whole row.
    pub ide_open_verified: bool,
    /// Host evidence that the repository was a live colocated Git/Ordinality checkout.
    pub colocated_git_verified: bool,
    /// NH-13 measurement evidence.
    pub measurements: MeasurementEvidence,
}

/// Stable machine-readable violation kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Experiment2Error {
    /// Configuration or scalar input is malformed/missing.
    InvalidConfiguration(&'static str),
    /// Evidence came from M3, M6 or another experiment rather than M4 Experiment 2.
    WrongExperimentProvenance,
    /// A mandatory NH-13 measurement span is absent.
    MissingMeasurementSpan(&'static str),
    /// One span name appears more than once.
    DuplicateMeasurementSpan,
    /// A mandatory measurement field is absent.
    MissingMeasurementField(&'static str),
    /// The evidence does not demonstrate concurrent writers.
    NotConcurrent,
    /// Fewer distinct writer lanes appeared than the row declares.
    MissingDeclaredWriters,
    /// A writer lane outside the declared range appeared.
    WriterOutOfRange,
    /// A success was visible before witnessed finality.
    PrematureSuccess,
    /// Success evidence differs from the exact finality/durable fact.
    SuccessFactMismatch,
    /// Durable and finality facts for one attempt differ.
    FinalityFactMismatch,
    /// Exact retries diverged to different accepted facts.
    RetryDivergence,
    /// A conflicting token payload gained durable/final evidence.
    ConflictingTokenAccepted,
    /// A conflicting token payload was not explicitly refused as a conflict/rejection.
    ConflictingTokenNotRejected,
    /// Repository topology facts do not match the declared topology.
    TopologyMismatch(&'static str),
    /// Local `main` moved during the remote land/fetch experiment.
    LocalMainMoved,
    /// Local View moved during the remote land/fetch experiment.
    LocalViewMoved,
    /// A remote lane or wrong operation type wrote localop/v1.
    ForbiddenLocalOperation {
        /// Lane responsible for the operation.
        lane: LocalOperationLane,
        /// Numeric operation type.
        op_type: u64,
    },
    /// IDE or IDE-spawned Git mutated Ordinality private state.
    IdeMutatedOrdinaryStore,
    /// A remote lane mutated local working tree, `.git` or the local operation log.
    RemoteMutatedLocalState,
    /// A path/attempt observation bound was exceeded.
    BoundExceeded(&'static str),
}

impl Experiment2Error {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "ERR_M4E2_INVALID_CONFIGURATION",
            Self::WrongExperimentProvenance => "ERR_M4E2_WRONG_EXPERIMENT",
            Self::MissingMeasurementSpan(_) => "ERR_M4E2_MISSING_MEASUREMENT_SPAN",
            Self::DuplicateMeasurementSpan => "ERR_M4E2_DUPLICATE_MEASUREMENT_SPAN",
            Self::MissingMeasurementField(_) => "ERR_M4E2_MISSING_MEASUREMENT_FIELD",
            Self::NotConcurrent => "ERR_M4E2_NOT_CONCURRENT",
            Self::MissingDeclaredWriters => "ERR_M4E2_MISSING_DECLARED_WRITERS",
            Self::WriterOutOfRange => "ERR_M4E2_WRITER_OUT_OF_RANGE",
            Self::PrematureSuccess => "ERR_M4E2_PREMATURE_SUCCESS",
            Self::SuccessFactMismatch => "ERR_M4E2_SUCCESS_FACT_MISMATCH",
            Self::FinalityFactMismatch => "ERR_M4E2_FINALITY_FACT_MISMATCH",
            Self::RetryDivergence => "ERR_M4E2_RETRY_DIVERGENCE",
            Self::ConflictingTokenAccepted => "ERR_M4E2_CONFLICTING_TOKEN_ACCEPTED",
            Self::ConflictingTokenNotRejected => "ERR_M4E2_CONFLICTING_TOKEN_NOT_REJECTED",
            Self::TopologyMismatch(_) => "ERR_M4E2_TOPOLOGY_MISMATCH",
            Self::LocalMainMoved => "ERR_M4E2_LOCAL_MAIN_MOVED",
            Self::LocalViewMoved => "ERR_M4E2_LOCAL_VIEW_MOVED",
            Self::ForbiddenLocalOperation { .. } => "ERR_M4E2_FORBIDDEN_LOCAL_OPERATION",
            Self::IdeMutatedOrdinaryStore => "ERR_M4E2_IDE_MUTATED_ORDINALITY_STORE",
            Self::RemoteMutatedLocalState => "ERR_M4E2_REMOTE_MUTATED_LOCAL_STATE",
            Self::BoundExceeded(_) => "ERR_M4E2_BOUND_EXCEEDED",
        }
    }
}

impl fmt::Display for Experiment2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(field)
            | Self::MissingMeasurementSpan(field)
            | Self::MissingMeasurementField(field)
            | Self::TopologyMismatch(field)
            | Self::BoundExceeded(field) => write!(f, "{} in {field}", self.code()),
            Self::ForbiddenLocalOperation { lane, op_type } => {
                write!(f, "{} in lane {lane:?} op_type {op_type}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for Experiment2Error {}

fn validate_attempt(
    row: &Experiment2Row,
    attempt: &LandAttemptRecord,
) -> Result<(), Experiment2Error> {
    if attempt.key.writer >= row.writers {
        return Err(Experiment2Error::WriterOutOfRange);
    }
    if !validation::nonzero_digest(&attempt.payload_digest) {
        return Err(Experiment2Error::InvalidConfiguration(
            "attempt.payloadDigest",
        ));
    }
    if let Some(durable) = attempt.durable {
        durable.validate("attempt.durable")?;
    }
    if let Some(finality) = attempt.finality {
        finality.validate("attempt.finality")?;
    }
    match (attempt.durable, attempt.finality) {
        (Some(durable), Some(finality)) => {
            if !durable.same_fact_as(&finality) || finality.serial < durable.serial {
                return Err(Experiment2Error::FinalityFactMismatch);
            }
        }
        (None, Some(_)) => return Err(Experiment2Error::FinalityFactMismatch),
        _ => {}
    }
    for result in &attempt.results {
        match result.kind {
            ClientOutcomeKind::Success => {
                let Some(exposed) = result.exposed else {
                    return Err(Experiment2Error::SuccessFactMismatch);
                };
                let Some(finality) = attempt.finality else {
                    return Err(Experiment2Error::PrematureSuccess);
                };
                if result.visible_serial < finality.serial {
                    return Err(Experiment2Error::PrematureSuccess);
                }
                if !exposed.same_fact_as(&finality) {
                    return Err(Experiment2Error::SuccessFactMismatch);
                }
            }
            ClientOutcomeKind::Pending
            | ClientOutcomeKind::Held
            | ClientOutcomeKind::Rejected
            | ClientOutcomeKind::PreconditionFailed
            | ClientOutcomeKind::TokenPayloadMismatch
            | ClientOutcomeKind::TransportFailure => {
                if result.exposed.is_some() {
                    return Err(Experiment2Error::SuccessFactMismatch);
                }
            }
        }
    }
    Ok(())
}

fn validate_retry_and_token_facts(row: &Experiment2Row) -> Result<(), Experiment2Error> {
    type Scope = ([u8; 16], [u8; 16]);
    let mut first_payload: BTreeMap<Scope, [u8; 48]> = BTreeMap::new();
    let mut exact_fact: BTreeMap<(Scope, [u8; 48]), Option<LandFact>> = BTreeMap::new();

    for attempt in &row.attempts {
        let scope = (attempt.key.repo, attempt.key.token);
        let accepted = attempt.finality.or(attempt.durable).is_some()
            || attempt
                .results
                .iter()
                .any(|result| result.kind == ClientOutcomeKind::Success);
        let explicit_conflict_refusal = attempt
            .results
            .iter()
            .any(|result| result.kind == ClientOutcomeKind::TokenPayloadMismatch);
        if let Some(first) = first_payload.get(&scope) {
            if *first != attempt.payload_digest {
                if accepted {
                    return Err(Experiment2Error::ConflictingTokenAccepted);
                }
                if !explicit_conflict_refusal {
                    return Err(Experiment2Error::ConflictingTokenNotRejected);
                }
            }
        } else {
            first_payload.insert(scope, attempt.payload_digest);
        }

        let final_fact = attempt.finality.or(attempt.durable);
        let exact_key = (scope, attempt.payload_digest);
        if let Some(previous) = exact_fact.get_mut(&exact_key) {
            if let Some(current) = final_fact {
                if let Some(existing) = *previous
                    && existing != current
                {
                    return Err(Experiment2Error::RetryDivergence);
                }
                *previous = Some(current);
            }
        } else {
            exact_fact.insert(exact_key, final_fact);
        }
    }

    Ok(())
}

fn path_overlaps(left: &BTreeSet<Vec<u8>>, right: &BTreeSet<Vec<u8>>) -> bool {
    left.iter().any(|path| right.contains(path))
}

fn validate_topology(row: &Experiment2Row) -> Result<(), Experiment2Error> {
    let repos: BTreeSet<[u8; 16]> = row
        .attempts
        .iter()
        .map(|attempt| attempt.key.repo)
        .collect();
    match row.topology {
        ExperimentTopology::DistinctRepositories => {
            if repos.len() < 2 {
                return Err(Experiment2Error::TopologyMismatch("distinctRepositories"));
            }
        }
        ExperimentTopology::SingleMainDisjointPaths
        | ExperimentTopology::SingleMainConflictingPaths => {
            if repos.len() != 1 {
                return Err(Experiment2Error::TopologyMismatch("singleMainRepos"));
            }
        }
    }

    if row.topology != ExperimentTopology::DistinctRepositories {
        for attempt in &row.attempts {
            if attempt.touched_paths.is_empty() {
                return Err(Experiment2Error::TopologyMismatch("touchedPaths"));
            }
        }
    }

    let mut shared_path_seen = false;
    let mut disjoint_violation = false;
    for (index, left) in row.attempts.iter().enumerate() {
        for right in row.attempts.iter().skip(index) {
            if std::ptr::eq(left, right) || left.key.writer == right.key.writer {
                continue;
            }
            if path_overlaps(&left.touched_paths, &right.touched_paths) {
                shared_path_seen = true;
                if row.topology == ExperimentTopology::SingleMainDisjointPaths {
                    disjoint_violation = true;
                }
            }
        }
    }
    if disjoint_violation {
        return Err(Experiment2Error::TopologyMismatch("disjointPaths"));
    }
    if row.topology == ExperimentTopology::SingleMainConflictingPaths && !shared_path_seen {
        return Err(Experiment2Error::TopologyMismatch("conflictingPaths"));
    }
    Ok(())
}

fn validate_path_observations(row: &Experiment2Row) -> Result<(), Experiment2Error> {
    for observation in &row.path_observations {
        if observation.path.is_empty() {
            return Err(Experiment2Error::InvalidConfiguration(
                "pathObservation.path",
            ));
        }
        let area = classify_repository_path(row.platform, &observation.path);
        if matches!(observation.actor, PathActor::Ide | PathActor::IdeGitCommand)
            && observation.access.mutating()
            && matches!(
                area,
                RepositoryArea::OrdOperationLog
                    | RepositoryArea::OrdObjects
                    | RepositoryArea::OrdRemoteSidecar
                    | RepositoryArea::OrdPrivate
            )
        {
            return Err(Experiment2Error::IdeMutatedOrdinaryStore);
        }
        if matches!(
            observation.actor,
            PathActor::RemoteLand | PathActor::RemoteFetch
        ) && observation.access.mutating()
            && matches!(
                area,
                RepositoryArea::WorkingTree
                    | RepositoryArea::GitMetadata
                    | RepositoryArea::OrdOperationLog
            )
        {
            return Err(Experiment2Error::RemoteMutatedLocalState);
        }
    }
    Ok(())
}

fn validate_local_operations(row: &Experiment2Row) -> Result<(), Experiment2Error> {
    for operation in &row.local_operations {
        let valid = match operation.lane {
            LocalOperationLane::OrdinaryPreparationSnapshot => {
                operation.op_type == M2_SNAPSHOT_OPERATION_TYPE
            }
            LocalOperationLane::GitBridge => matches!(
                operation.op_type,
                M3_GIT_IMPORT_OPERATION_TYPE | M3_GIT_EXPORT_OPERATION_TYPE
            ),
            LocalOperationLane::ExplicitRestore => {
                operation.op_type == M2_RESTORE_OPERATION_TYPE && operation.real_transaction
            }
            LocalOperationLane::RemoteLand | LocalOperationLane::RemoteFetch => false,
        };
        if !valid {
            return Err(Experiment2Error::ForbiddenLocalOperation {
                lane: operation.lane,
                op_type: operation.op_type,
            });
        }
    }
    Ok(())
}

fn validate_row(row: &Experiment2Row) -> Result<(), Experiment2Error> {
    if row.provenance != ExperimentProvenance::M4ConcurrentServerLand {
        return Err(Experiment2Error::WrongExperimentProvenance);
    }
    if !row.ide_open_verified || !row.colocated_git_verified {
        return Err(Experiment2Error::InvalidConfiguration("openColocatedIde"));
    }
    if row.writers < 2 || row.max_in_flight < row.writers {
        return Err(Experiment2Error::NotConcurrent);
    }
    if row.attempts.is_empty() || row.attempts.len() > MAX_EXPERIMENT2_ATTEMPTS {
        return Err(Experiment2Error::BoundExceeded("attempts"));
    }
    if row.path_observations.len() > MAX_EXPERIMENT2_PATH_OBSERVATIONS {
        return Err(Experiment2Error::BoundExceeded("pathObservations"));
    }
    row.digests.validate()?;
    row.measurements.validate()?;
    let distinct_writers: BTreeSet<u32> = row
        .attempts
        .iter()
        .map(|attempt| attempt.key.writer)
        .collect();
    if distinct_writers.len() < usize::try_from(row.writers).unwrap_or(usize::MAX) {
        return Err(Experiment2Error::MissingDeclaredWriters);
    }
    for attempt in &row.attempts {
        validate_attempt(row, attempt)?;
    }
    validate_retry_and_token_facts(row)?;
    validate_topology(row)?;
    validate_path_observations(row)?;
    validate_local_operations(row)?;
    if row.local_main_before != row.local_main_after {
        return Err(Experiment2Error::LocalMainMoved);
    }
    if row.local_view_before != row.local_view_after {
        return Err(Experiment2Error::LocalViewMoved);
    }
    Ok(())
}

/// Successful evidence-row report. This is an invariant pass only, not a
/// production deployment or performance qualification claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Experiment2RowReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// Platform lane.
    pub platform: ExperimentPlatform,
    /// IDE lane.
    pub ide: IdeKind,
    /// Topology lane.
    pub topology: ExperimentTopology,
    /// Number of declared writer lanes.
    pub writers: u32,
    /// Number of attempt records checked.
    pub attempt_count: usize,
    /// Number of successful final client outcomes checked.
    pub successful_outcomes: usize,
    /// Number of path observations checked.
    pub path_observation_count: usize,
}

/// Validates one complete evidence row and returns its bounded report.
pub fn check_experiment2_row(
    row: &Experiment2Row,
) -> Result<Experiment2RowReport, Experiment2Error> {
    validate_row(row)?;
    let successful_outcomes = row
        .attempts
        .iter()
        .flat_map(|attempt| attempt.results.iter())
        .filter(|result| result.kind == ClientOutcomeKind::Success)
        .count();
    Ok(Experiment2RowReport {
        schema: M4_EXPERIMENT2_SCHEMA,
        platform: row.platform,
        ide: row.ide,
        topology: row.topology,
        writers: row.writers,
        attempt_count: row.attempts.len(),
        successful_outcomes,
        path_observation_count: row.path_observations.len(),
    })
}

/// Required platform/IDE/topology coverage in the M4 Experiment 2 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MatrixExpectation {
    /// Required platform.
    pub platform: ExperimentPlatform,
    /// Required open IDE lane.
    pub ide: IdeKind,
    /// Required topology.
    pub topology: ExperimentTopology,
}

/// Returns the required platform/IDE/topology matrix rows.
pub fn required_matrix_expectations() -> Vec<MatrixExpectation> {
    let mut rows = Vec::new();
    for platform in [ExperimentPlatform::Linux, ExperimentPlatform::Windows] {
        for ide in [IdeKind::VsCode, IdeKind::JetBrains] {
            for topology in [
                ExperimentTopology::SingleMainDisjointPaths,
                ExperimentTopology::SingleMainConflictingPaths,
                ExperimentTopology::DistinctRepositories,
            ] {
                rows.push(MatrixExpectation {
                    platform,
                    ide,
                    topology,
                });
            }
        }
    }
    rows
}

/// Status of one required matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatrixRowStatus {
    /// Exact evidence exists and passed the checker.
    Pass(Experiment2RowReport),
    /// Exact evidence exists but failed the checker.
    Fail(Experiment2Error),
    /// No exact evidence row exists. Missing evidence is not a pass.
    Missing,
}

/// One matrix row report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRowReport {
    /// Required row identity.
    pub expectation: MatrixExpectation,
    /// Evidence status.
    pub status: MatrixRowStatus,
}

/// Complete platform-separated matrix report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Experiment2MatrixReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// All required row reports.
    pub rows: Vec<MatrixRowReport>,
    /// True only when every required Linux and Windows row passed.
    pub complete: bool,
}

/// Evaluates the M4 Experiment 2 matrix without merging platform evidence.
pub fn evaluate_matrix(evidence: &[Experiment2Row]) -> Experiment2MatrixReport {
    let rows = required_matrix_expectations()
        .into_iter()
        .map(|expectation| {
            let matching = evidence
                .iter()
                .filter(|row| {
                    row.provenance == ExperimentProvenance::M4ConcurrentServerLand
                        && row.platform == expectation.platform
                        && row.ide == expectation.ide
                        && row.topology == expectation.topology
                })
                .collect::<Vec<_>>();
            let status = if matching.len() > 1 {
                MatrixRowStatus::Fail(Experiment2Error::InvalidConfiguration("duplicateMatrixRow"))
            } else if let Some(row) = matching.first() {
                match check_experiment2_row(row) {
                    Ok(report) => MatrixRowStatus::Pass(report),
                    Err(error) => MatrixRowStatus::Fail(error),
                }
            } else {
                MatrixRowStatus::Missing
            };
            MatrixRowReport {
                expectation,
                status,
            }
        })
        .collect::<Vec<_>>();
    let complete = rows
        .iter()
        .all(|row| matches!(row.status, MatrixRowStatus::Pass(_)));
    Experiment2MatrixReport {
        schema: M4_EXPERIMENT2_SCHEMA,
        rows,
        complete,
    }
}

/// Measurement facts for the exact requirement-15.5 pass bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassBarMeasurement {
    /// Median land latency in milliseconds for the explicit 1,000-writer workload.
    pub median_land_ms_1000_writers: u64,
    /// Bytes-per-signed-action cap. `None` means no cap, as required.
    pub bytes_per_signed_action_cap: Option<u64>,
    /// Whether signing time per land is published.
    pub signing_time_published: bool,
    /// Whether verification time per land is published.
    pub verification_time_published: bool,
    /// Tier 1 additional fetch cost in basis points (1% = 100).
    pub tier1_additional_fetch_basis_points: u32,
    /// Number of entries in the Tier 2 one-day audit sample.
    pub tier2_audit_entries: u64,
    /// Elapsed Tier 2 audit time in milliseconds.
    pub tier2_audit_elapsed_ms: u64,
}

/// One requirement-15.5 target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PassBarTarget {
    /// Median 1,000-writer land latency under one second.
    MedianLandUnderOneSecond,
    /// Bytes per signed action published without a cap.
    BytesPerSignedActionUncapped,
    /// Signing time per land published.
    SigningTimePublished,
    /// Verification time per land published.
    VerificationTimePublished,
    /// Tier 1 verification adds under ten percent to fetch time.
    Tier1UnderTenPercent,
    /// Tier 2 offline audit of 30,000 entries completes under sixty seconds.
    Tier2OneDayUnderSixtySeconds,
}

impl PassBarTarget {
    /// Stable machine-readable target label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MedianLandUnderOneSecond => "median-land-under-one-second",
            Self::BytesPerSignedActionUncapped => "bytes-per-signed-action-uncapped",
            Self::SigningTimePublished => "signing-time-published",
            Self::VerificationTimePublished => "verification-time-published",
            Self::Tier1UnderTenPercent => "tier1-under-ten-percent",
            Self::Tier2OneDayUnderSixtySeconds => "tier2-one-day-under-sixty-seconds",
        }
    }
}

/// Exact pass/fail result for one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassBarTargetResult {
    /// Target being evaluated.
    pub target: PassBarTarget,
    /// True only when the exact target is met.
    pub passed: bool,
}

/// Complete pass-bar outcome. `all_passed` is derived, never supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassBarOutcome {
    /// Per-target exact results.
    pub results: Vec<PassBarTargetResult>,
    /// Whether every exact target passed.
    pub all_passed: bool,
}

/// Evaluates the requirement-15.5 targets exactly and separately.
pub fn evaluate_pass_bar(measurement: PassBarMeasurement) -> PassBarOutcome {
    let rows = [
        (
            PassBarTarget::MedianLandUnderOneSecond,
            measurement.median_land_ms_1000_writers < MEDIAN_LAND_PASS_BAR_MS,
        ),
        (
            PassBarTarget::BytesPerSignedActionUncapped,
            measurement.bytes_per_signed_action_cap.is_none(),
        ),
        (
            PassBarTarget::SigningTimePublished,
            measurement.signing_time_published,
        ),
        (
            PassBarTarget::VerificationTimePublished,
            measurement.verification_time_published,
        ),
        (
            PassBarTarget::Tier1UnderTenPercent,
            measurement.tier1_additional_fetch_basis_points < TIER1_PASS_BAR_BASIS_POINTS,
        ),
        (
            PassBarTarget::Tier2OneDayUnderSixtySeconds,
            measurement.tier2_audit_entries >= TIER2_PASS_BAR_ENTRIES
                && measurement.tier2_audit_elapsed_ms < TIER2_PASS_BAR_ELAPSED_MS,
        ),
    ];
    let results = rows
        .into_iter()
        .map(|(target, passed)| PassBarTargetResult { target, passed })
        .collect::<Vec<_>>();
    let all_passed = results.iter().all(|result| result.passed);
    PassBarOutcome {
        results,
        all_passed,
    }
}

#[cfg(test)]
mod tests;
