//! DF-02 real Linux SSD storage/performance evidence checker (M4 task 7.1).
//!
//! This sans-I/O checker validates exact facts recorded by a real-filesystem
//! DF-02 adapter. It does not mount storage, flush files, run writers, or claim
//! that a measurement campaign has been executed. Linux SSD evidence is the
//! only evidence that can satisfy DF-02; simulator output, M1 Experiment 1
//! benchmark output, Windows rows, rotating-disk rows and missing rows are
//! explicit non-passes rather than implicit substitutes.
//!
//! The checker keeps exactness at the durability boundary: a successful client
//! outcome must be bound to the same durable promise/HWM fact and to witnessed
//! finality, and its visible timing must place response and client
//! synchronization after the exact HWM file/directory durability points. Exact
//! retries are required to converge to the first accepted fact, while a changed
//! payload under the same scoped token must be explicitly refused. Censored
//! witness tails are counted in the span denominator instead of being dropped
//! from the median.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::m4_experiment2::{
    evaluate_pass_bar, PassBarMeasurement, PassBarOutcome, NH13_SPAN_NAMES,
};
use crate::validation;

/// Stable schema identifier for DF-02 storage/performance evidence records.
pub const STORAGE_PERFORMANCE_SCHEMA: &str = "pqvcs/storage-performance/v1";
/// Exact sealed-group frame-count sweep required for DF-02 rows.
///
/// The sweep covers every power-of-two group size in the ordinary sealed-group
/// unpublished-work envelope through its hard limit of 64 frames, so an
/// adapter cannot select only a flattering region of the production storage
/// shape or demand rows outside the ordinary safety envelope.
pub const DF02_GROUP_FRAME_SWEEP: [u32; 7] = [1, 2, 4, 8, 16, 32, 64];
/// Exact writer population required by the hot-main and disjoint cases.
pub const REQUIRED_DF02_WRITERS: u32 = 1000;
/// Maximum accepted attempt records in one evidence row.
pub const MAX_STORAGE_ATTEMPTS: usize = 8192;
/// Maximum accepted object-durability records in one evidence row.
pub const MAX_STORAGE_DURABILITY_OBJECTS: usize = 8192;
/// Maximum accepted distribution measurements of one kind in one row.
pub const MAX_STORAGE_DISTRIBUTIONS: usize = 64;
/// Maximum accepted touched paths in one attempt record.
pub const MAX_STORAGE_TOUCHED_PATHS_PER_ATTEMPT: usize = 64;
/// Maximum accepted bytes in one touched repository-relative path.
pub const MAX_STORAGE_TOUCHED_PATH_BYTES: usize = 4096;
/// Exact storage-cost measurements required in addition to the NH-13 spans.
pub const REQUIRED_STORAGE_COST_NAMES: [&str; 5] = [
    "promise_file_sync_cost",
    "promise_dir_sync_cost",
    "journal_flush_cost",
    "hwm_file_sync_cost",
    "hwm_dir_sync_cost",
];

fn checked_sum_u64(left: u64, right: u64) -> Option<u64> {
    left.checked_add(right)
}

/// Operating-system lane for one storage row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageOs {
    /// Real Linux evidence.
    Linux,
    /// Real Windows evidence. It is useful cross-platform evidence, but never DF-02 evidence.
    Windows,
}

impl StorageOs {
    /// Stable machine-readable operating-system label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// Physical storage medium represented by one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageMedium {
    /// A real local solid-state disk.
    Ssd,
    /// A rotating disk.
    RotationalDisk,
    /// A RAM disk, tmpfs or volatile filesystem.
    VolatileMemory,
    /// Network or remote block storage.
    NetworkStorage,
}

impl StorageMedium {
    /// Stable machine-readable storage-medium label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssd => "ssd",
            Self::RotationalDisk => "rotational-disk",
            Self::VolatileMemory => "volatile-memory",
            Self::NetworkStorage => "network-storage",
        }
    }
}

/// Evidence provenance. Only real M4 DF-02 storage evidence is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoragePerformanceProvenance {
    /// M4 DF-02 real Linux storage/crash matrix measurement.
    Df02RealLinuxStorage,
    /// M1 Experiment 1 local-kernel benchmark output. Never DF-02 evidence.
    Experiment1M1LocalKernel,
    /// Simulator or synthetic filesystem output. Never DF-02 evidence.
    SimulationOnly,
}

impl StoragePerformanceProvenance {
    /// Stable machine-readable provenance label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Df02RealLinuxStorage => "df02-real-linux-storage",
            Self::Experiment1M1LocalKernel => "experiment1-m1-local-kernel",
            Self::SimulationOnly => "simulation-only",
        }
    }
}

/// Concurrent-write topology represented by a DF-02 row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageWorkloadTopology {
    /// All declared writers contend for one hot remote `main` serialization lane.
    HotMain,
    /// Declared writers write disjoint path namespaces while sharing the same authority domain.
    DisjointWriters,
}

impl StorageWorkloadTopology {
    /// Stable machine-readable topology label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotMain => "hot-main",
            Self::DisjointWriters => "disjoint-writers",
        }
    }
}

/// Required performance-result label. `[ESTIMATE]` and `[UNRUN]` are explicit
/// non-evidence for DF-02 even when a row is otherwise well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PerformanceResultLabel {
    /// Measured on the exact clean host/configuration.
    MeasuredClean,
    /// Measured under a stated load upper bound.
    MeasuredLoadUpperBound,
    /// Estimated rather than measured.
    Estimate,
    /// Not executed.
    Unrun,
}

impl PerformanceResultLabel {
    /// Stable exact performance label required by the measurement rules.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MeasuredClean => "[MEASURED - CLEAN]",
            Self::MeasuredLoadUpperBound => "[MEASURED - LOAD UPPER BOUND]",
            Self::Estimate => "[ESTIMATE]",
            Self::Unrun => "[UNRUN]",
        }
    }

    /// Whether this label is actual measured evidence.
    pub const fn is_measured(self) -> bool {
        matches!(self, Self::MeasuredClean | Self::MeasuredLoadUpperBound)
    }
}

/// Exact pipeline scope included in a reported measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasurementScope {
    /// Includes signing work at the preseal/receipt boundary.
    pub includes_signing: bool,
    /// Includes signature verification work.
    pub includes_verification: bool,
    /// Includes file and directory fsync/durability work.
    pub includes_fsync: bool,
    /// Includes network response/client synchronization work.
    pub includes_network: bool,
    /// Includes independent witness coverage.
    pub includes_witness_coverage: bool,
}

impl MeasurementScope {
    /// The complete end-to-end DF-02 scope required by the NH-13 span set.
    pub const COMPLETE: Self = Self {
        includes_signing: true,
        includes_verification: true,
        includes_fsync: true,
        includes_network: true,
        includes_witness_coverage: true,
    };

    const fn complete(self) -> bool {
        self.includes_signing
            && self.includes_verification
            && self.includes_fsync
            && self.includes_network
            && self.includes_witness_coverage
    }
}

/// Exact digest set binding one executed row to inputs, executable and host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StorageEvidenceDigests {
    /// Canonical workload input/manifest digest.
    pub input: [u8; 48],
    /// Exact OS/kernel/mount/cache/environment digest.
    pub environment: [u8; 48],
    /// Exact server/client/helper executable-set digest.
    pub executable: [u8; 48],
    /// Exact locked dependency-set digest.
    pub dependencies: [u8; 48],
    /// Exact hardware-manifest digest.
    pub hardware: [u8; 48],
    /// Exact filesystem/block-device/mount-manifest digest.
    pub filesystem: [u8; 48],
    /// Exact command/trace archive digest.
    pub command_trace: [u8; 48],
    /// Exact measurement output/report artifact digest.
    pub output: [u8; 48],
}

impl StorageEvidenceDigests {
    /// Validates that every required reproducibility pin is present and nonzero.
    pub fn validate(&self) -> Result<(), StoragePerformanceError> {
        for (field, digest) in [
            ("digest.input", &self.input[..]),
            ("digest.environment", &self.environment[..]),
            ("digest.executable", &self.executable[..]),
            ("digest.dependencies", &self.dependencies[..]),
            ("digest.hardware", &self.hardware[..]),
            ("digest.filesystem", &self.filesystem[..]),
            ("digest.commandTrace", &self.command_trace[..]),
            ("digest.output", &self.output[..]),
        ] {
            if !validation::nonzero_digest(digest) {
                return Err(StoragePerformanceError::InvalidConfiguration(field));
            }
        }
        Ok(())
    }
}

/// One latency/cost distribution with exact right-censor accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageDistribution {
    /// Exact measurement name.
    pub name: String,
    /// Number of completed samples.
    pub sample_count: u64,
    /// Number of right-censored samples retained in the denominator.
    pub censored_count: u64,
    /// Exact denominator: completed plus censored samples.
    pub denominator: u64,
    /// Minimum completed latency/cost in nanoseconds.
    pub min_ns: u64,
    /// Median completed latency/cost in nanoseconds.
    pub median_ns: u64,
    /// 95th percentile completed latency/cost in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile completed latency/cost in nanoseconds.
    pub p99_ns: u64,
    /// Maximum completed latency/cost in nanoseconds.
    pub max_ns: u64,
    /// Digest of the exact sample artifact used to derive these statistics.
    pub samples_digest: [u8; 48],
}

impl StorageDistribution {
    /// Constructs one validated distribution.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        sample_count: u64,
        censored_count: u64,
        denominator: u64,
        min_ns: u64,
        median_ns: u64,
        p95_ns: u64,
        p99_ns: u64,
        max_ns: u64,
        samples_digest: [u8; 48],
    ) -> Result<Self, StoragePerformanceError> {
        let measurement = Self {
            name: name.into(),
            sample_count,
            censored_count,
            denominator,
            min_ns,
            median_ns,
            p95_ns,
            p99_ns,
            max_ns,
            samples_digest,
        };
        measurement.validate()?;
        Ok(measurement)
    }

    /// Validates count accounting, ordering and artifact binding.
    pub fn validate(&self) -> Result<(), StoragePerformanceError> {
        if self.name.is_empty() {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "distribution.name",
            ));
        }
        if self.sample_count == 0 {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "distribution.sampleCount",
            ));
        }
        let accounted = checked_sum_u64(self.sample_count, self.censored_count);
        if self.denominator == 0 || accounted != Some(self.denominator) {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "distribution.denominator",
            ));
        }
        if self.max_ns == 0
            || self.min_ns > self.median_ns
            || self.median_ns > self.p95_ns
            || self.p95_ns > self.p99_ns
            || self.p99_ns > self.max_ns
        {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "distribution.percentiles",
            ));
        }
        if !validation::nonzero_digest(&self.samples_digest) {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "distribution.samplesDigest",
            ));
        }
        Ok(())
    }
}

/// Exact scoped key of one client submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StorageAttemptKey {
    /// Authority domain identifier.
    pub domain: [u8; 16],
    /// Repository identifier within the authority domain.
    pub repository: [u8; 16],
    /// Concurrent writer lane.
    pub writer: u32,
    /// Client-selected idempotency token.
    pub token: [u8; 16],
}

/// Terminal or non-terminal outcome observed for one submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageAttemptOutcome {
    /// The client received and synchronized a success only after witnessed finality.
    Success,
    /// The scoped token was already bound to different payload bytes and was refused.
    TokenConflict,
    /// Admission or validation refused the submission before durable installation.
    Refused,
    /// The client-side timeout expired without a definitive outcome.
    Timeout,
    /// Transport failed after submission without a definitive client outcome.
    TransportFailure,
    /// Witness coverage remained incomplete at the measurement horizon.
    WitnessCensored,
    /// The attempt remained pending at the measurement horizon.
    Pending,
}

impl StorageAttemptOutcome {
    /// Whether this outcome is a definitive client-visible success or refusal.
    pub const fn definitive(self) -> bool {
        matches!(self, Self::Success | Self::TokenConflict | Self::Refused)
    }
}

/// Exact durable/final fact for one installed land.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StorageDurableFact {
    /// Repository identifier.
    pub repository: [u8; 16],
    /// Domain serialization position.
    pub serial: u64,
    /// Exact payload digest bound by the promise.
    pub payload_digest: [u8; 48],
    /// Exact persisted promise bytes digest.
    pub promise_digest: [u8; 48],
    /// Exact number of frames in the sealed group installed at this fact.
    pub group_frames: u32,
    /// Exact installed HWM bytes digest.
    pub hwm_digest: [u8; 48],
    /// Exact signed receipt bytes digest.
    pub receipt_digest: [u8; 48],
    /// Exact resulting head digest.
    pub head_digest: [u8; 48],
}

impl StorageDurableFact {
    /// Validates nonzero fact pins and serialization position.
    pub fn validate(&self, field: &'static str) -> Result<(), StoragePerformanceError> {
        if self.serial == 0 || !validation::nonzero_digest(&self.repository) {
            return Err(StoragePerformanceError::InvalidConfiguration(field));
        }
        if self.group_frames == 0 {
            return Err(StoragePerformanceError::InvalidConfiguration(field));
        }
        for digest in [
            &self.payload_digest[..],
            &self.promise_digest[..],
            &self.hwm_digest[..],
            &self.receipt_digest[..],
            &self.head_digest[..],
        ] {
            if !validation::nonzero_digest(digest) {
                return Err(StoragePerformanceError::InvalidConfiguration(field));
            }
        }
        Ok(())
    }

    /// Whether two facts are exactly the same installed fact.
    pub fn same_fact_as(&self, other: &Self) -> bool {
        self == other
    }
}

/// Monotonic host-clock instants for the durability/visibility pipeline.
///
/// All instants are nanoseconds on one host-monotonic timeline. `None` means
/// the stage was not reached; it never means zero cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageTiming {
    /// Eligibility was established for the serialized candidate.
    pub eligibility_ns: Option<u64>,
    /// Preseal work was dispatched to the signer boundary.
    pub preseal_dispatch_ns: Option<u64>,
    /// The verified preseal signer result returned.
    pub signer_verified_return_ns: Option<u64>,
    /// Promise file contents were durable.
    pub promise_file_durable_ns: Option<u64>,
    /// The containing promise directory was durable.
    pub promise_dir_durable_ns: Option<u64>,
    /// The complete journal image was flushed durably.
    pub journal_flush_durable_ns: Option<u64>,
    /// HWM file contents were durable.
    pub hwm_file_durable_ns: Option<u64>,
    /// The containing HWM directory was durable.
    pub hwm_dir_durable_ns: Option<u64>,
    /// Independent witness coverage required for finality was visible.
    pub witness_coverage_ns: Option<u64>,
    /// The server response was sent.
    pub response_sent_ns: Option<u64>,
    /// The client synchronized the response outcome.
    pub client_sync_ns: Option<u64>,
}

impl StorageTiming {
    fn ordered_pairs() -> [&'static str; 11] {
        [
            "eligibility",
            "presealDispatch",
            "signerVerifiedReturn",
            "promiseFileDurable",
            "promiseDirDurable",
            "journalFlushDurable",
            "hwmFileDurable",
            "hwmDirDurable",
            "witnessCoverage",
            "responseSent",
            "clientSync",
        ]
    }

    fn values(&self) -> [Option<u64>; 11] {
        [
            self.eligibility_ns,
            self.preseal_dispatch_ns,
            self.signer_verified_return_ns,
            self.promise_file_durable_ns,
            self.promise_dir_durable_ns,
            self.journal_flush_durable_ns,
            self.hwm_file_durable_ns,
            self.hwm_dir_durable_ns,
            self.witness_coverage_ns,
            self.response_sent_ns,
            self.client_sync_ns,
        ]
    }

    /// Validates monotonic order for every pair of observations that exists.
    pub fn validate_order(&self) -> Result<(), StoragePerformanceError> {
        let mut max_seen: Option<u64> = None;
        for (index, (value, name)) in self
            .values()
            .into_iter()
            .zip(Self::ordered_pairs())
            .enumerate()
        {
            let Some(ts) = value else {
                continue;
            };
            if max_seen > Some(ts) {
                return Err(StoragePerformanceError::TimingOrderViolation(name));
            }
            // Witness coverage is not part of the ordinary monotonic storage
            // chain: observing a response before it is the semantic FD-02(B)
            // premature-success violation, not merely a clock-order inversion.
            if index != 8 {
                max_seen = Some(ts);
            }
        }
        Ok(())
    }

    /// Requires the complete successful-land milestone chain.
    pub fn validate_success_complete(&self) -> Result<(), StoragePerformanceError> {
        let names = Self::ordered_pairs();
        for (name, value) in names.iter().zip(self.values()) {
            if value.is_none() {
                return Err(StoragePerformanceError::MissingTimingMilestone(name));
            }
        }
        self.validate_order()?;
        if self.witness_coverage_ns > self.response_sent_ns {
            return Err(StoragePerformanceError::PrematureSuccess);
        }
        Ok(())
    }
}

/// One submission attempt, including exact retry linkage through its scoped key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageAttemptRecord {
    /// Scoped idempotency key.
    pub key: StorageAttemptKey,
    /// Nondecreasing submission sequence in the evidence row.
    pub sequence: u64,
    /// Exact payload digest first bound to the scoped token.
    pub payload_digest: [u8; 48],
    /// Observed outcome.
    pub outcome: StorageAttemptOutcome,
    /// Durable promise/HWM fact, when installation reached durability.
    pub durable: Option<StorageDurableFact>,
    /// Independently witnessed finality fact, when visible.
    pub finality: Option<StorageDurableFact>,
    /// Pipeline timing milestones.
    pub timing: StorageTiming,
    /// Touched path namespaces. Linux separators are retained exactly by the adapter.
    pub touched_paths: Vec<Vec<u8>>,
}

/// Retry and idempotency evidence totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryEvidence {
    /// Number of exact same-token/same-payload retry records.
    pub exact_retries: u64,
    /// Number of exact retries that converged to the first accepted fact.
    pub converged_exact_retries: u64,
    /// Number of same-token/different-payload submissions explicitly refused.
    pub conflicting_token_refusals: u64,
    /// Number of observed retry divergences. Must be zero in valid evidence.
    pub divergent_exact_retries: u64,
}

/// Client timeout evidence totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutEvidence {
    /// Number of client timeout outcomes.
    pub timeout_count: u64,
    /// Number of timeout timers that actually expired.
    pub expired_timer_count: u64,
    /// Longest configured timeout in nanoseconds.
    pub max_timeout_ns: u64,
    /// Digest of exact timeout schedule/artifact.
    pub timeout_digest: [u8; 48],
}

/// Right-censored independent witness-tail evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessTailEvidence {
    /// Exact witness-tail denominator.
    pub denominator: u64,
    /// Number of completed witness observations.
    pub completed_count: u64,
    /// Number of right-censored witness observations retained in the denominator.
    pub censored_count: u64,
    /// Number of censored observations caused by timeout.
    pub timeout_count: u64,
    /// Longest lower-bound time for a censored tail in nanoseconds.
    pub longest_censored_lower_bound_ns: u64,
    /// Digest of the exact witness tail/censoring artifact.
    pub tail_digest: [u8; 48],
}

/// Durable object kind checked across a storage crash boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DurabilityObjectKind {
    /// Content-addressed object needed by the land closure.
    CasObject,
    /// Persisted promise object.
    Promise,
    /// Complete journal object.
    Journal,
    /// Installed high-water-mark object.
    Hwm,
}

/// Exact storage crash/checkpoint boundary after which recovery is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageCrashBoundary {
    /// After CAS object contents and containing directory are durable.
    AfterCasObjectSync,
    /// After promise file contents are durable.
    AfterPromiseFileSync,
    /// After the promise directory is durable.
    AfterPromiseDirSync,
    /// After the complete journal image is durable.
    AfterJournalFlush,
    /// After HWM file contents are durable.
    AfterHwmFileSync,
    /// After the HWM directory is durable.
    AfterHwmDirSync,
}

impl StorageCrashBoundary {
    const fn rank(self) -> u8 {
        match self {
            Self::AfterCasObjectSync => 0,
            Self::AfterPromiseFileSync => 1,
            Self::AfterPromiseDirSync => 2,
            Self::AfterJournalFlush => 3,
            Self::AfterHwmFileSync => 4,
            Self::AfterHwmDirSync => 5,
        }
    }
}

impl DurabilityObjectKind {
    const fn minimum_boundary(self) -> StorageCrashBoundary {
        match self {
            Self::CasObject => StorageCrashBoundary::AfterCasObjectSync,
            Self::Promise => StorageCrashBoundary::AfterPromiseDirSync,
            Self::Journal => StorageCrashBoundary::AfterJournalFlush,
            Self::Hwm => StorageCrashBoundary::AfterHwmDirSync,
        }
    }
}

/// Exact object recovery fact at one crash boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDurabilityRecord {
    /// Durable object kind.
    pub kind: DurabilityObjectKind,
    /// Exact object digest before the crash/checkpoint.
    pub object_digest: [u8; 48],
    /// Exact encoded object length before the crash/checkpoint.
    pub encoded_len: u64,
    /// Crash/checkpoint boundary at which recovery was checked.
    pub crash_boundary: StorageCrashBoundary,
    /// Exact recovered object digest.
    pub recovered_digest: [u8; 48],
    /// Exact recovered encoded length.
    pub recovered_len: u64,
    /// Whether the containing directory was durable before the crash/checkpoint.
    pub directory_synced_before_crash: bool,
    /// Whether recovered object metadata exactly matched the pre-crash metadata.
    pub metadata_exact: bool,
}

/// One complete DF-02 storage/performance evidence row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePerformanceRow {
    /// Evidence provenance. Must be DF-02 real Linux storage.
    pub provenance: StoragePerformanceProvenance,
    /// Operating-system lane. Must be Linux.
    pub os: StorageOs,
    /// Physical storage medium. Must be SSD.
    pub medium: StorageMedium,
    /// Concurrent workload topology.
    pub topology: StorageWorkloadTopology,
    /// Sealed-group frame count represented by this sweep row.
    pub group_frames: u32,
    /// Exact concurrent writer population.
    pub writers: u32,
    /// Maximum simultaneously in-flight submissions observed.
    pub max_in_flight: u32,
    /// Exact deterministic workload seed.
    pub seed: u64,
    /// Required measured-result label.
    pub measurement_label: PerformanceResultLabel,
    /// Exact pipeline scope included in all reported end-to-end spans.
    pub measurement_scope: MeasurementScope,
    /// Exact reproducibility pins.
    pub digests: StorageEvidenceDigests,
    /// Exact process/command description or process-manifest label.
    pub process_label: String,
    /// Exact hardware description or manifest label.
    pub hardware_label: String,
    /// Exact filesystem/mount description or manifest label.
    pub filesystem_label: String,
    /// Exact cold/warm cache-state label.
    pub cache_state_label: String,
    /// Attempt records in nondecreasing submission order.
    pub attempts: Vec<StorageAttemptRecord>,
    /// Mandatory NH-13 timed spans plus any additional spans.
    pub spans: Vec<StorageDistribution>,
    /// Required disaggregated file/directory/journal flush cost distributions.
    pub costs: Vec<StorageDistribution>,
    /// Whether overlapping-span accounting is explicitly present.
    pub overlapping_span_accounting: bool,
    /// Retry/idempotency totals.
    pub retry_evidence: RetryEvidence,
    /// Timeout totals.
    pub timeout_evidence: TimeoutEvidence,
    /// Right-censored witness-tail totals.
    pub witness_tail: WitnessTailEvidence,
    /// Host evidence that measurement ran against real non-simulated storage.
    pub real_storage_control_verified: bool,
    /// Host evidence that crash/recovery observations used a real process/filesystem boundary.
    pub real_crash_recovery_verified: bool,
    /// Exact object durability records.
    pub durability_objects: Vec<ObjectDurabilityRecord>,
}

/// Stable machine-readable violation kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoragePerformanceError {
    /// Configuration or scalar input is malformed/missing.
    InvalidConfiguration(&'static str),
    /// Evidence came from M1 Experiment 1, simulation or another non-DF-02 source.
    WrongEvidenceProvenance,
    /// DF-02 row is not real Linux evidence.
    WrongOperatingSystem,
    /// DF-02 row is not real local SSD evidence.
    WrongStorageMedium,
    /// A mandatory NH-13 measurement span is absent.
    MissingMeasurementSpan(&'static str),
    /// One measurement distribution name appears more than once.
    DuplicateMeasurementName,
    /// A mandatory disaggregated storage-cost measurement is absent.
    MissingStorageCost(&'static str),
    /// A required timing milestone is absent.
    MissingTimingMilestone(&'static str),
    /// Observed monotonic milestones are out of causal order.
    TimingOrderViolation(&'static str),
    /// A success was visible before independent witnessed finality.
    PrematureSuccess,
    /// Success evidence differs from the exact finality/durable fact.
    SuccessFactMismatch,
    /// A durable/finality fact does not bind the exact payload and group shape of its attempt.
    FactBindingMismatch,
    /// Durable and finality facts for one attempt differ.
    FinalityFactMismatch,
    /// Exact retries diverged to different accepted facts.
    RetryDivergence,
    /// A conflicting token payload gained durable/final evidence.
    ConflictingTokenAccepted,
    /// A conflicting token payload was not explicitly refused as a conflict.
    ConflictingTokenNotRejected,
    /// Two accepted facts claim incompatible heads at one repository serialization position.
    SerializationConflict,
    /// Installed serialized groups do not contain the exact declared frame count.
    GroupSweepMismatch,
    /// The evidence does not demonstrate the required concurrent writer population.
    NotConcurrent,
    /// Fewer distinct writer lanes appeared than the exact required population.
    MissingDeclaredWriters,
    /// A writer lane outside the declared range appeared.
    WriterOutOfRange,
    /// No successful final client outcome is present.
    NoSuccessfulLand,
    /// At least one declared writer lacks a successful final client outcome.
    MissingSuccessfulWriter,
    /// Repository/path facts do not match the declared workload topology.
    TopologyMismatch(&'static str),
    /// Retry or timeout totals do not match the exact attempt records.
    EvidenceCountMismatch(&'static str),
    /// Censored witness-tail totals do not match the exact witness span denominator.
    WitnessTailMismatch,
    /// Object durability evidence is missing, wrong, or recovered bytes differ.
    ObjectDurabilityMismatch(&'static str),
    /// A path/attempt/object observation bound was exceeded.
    BoundExceeded(&'static str),
}

impl StoragePerformanceError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "ERR_DF02_INVALID_CONFIGURATION",
            Self::WrongEvidenceProvenance => "ERR_DF02_WRONG_PROVENANCE",
            Self::WrongOperatingSystem => "ERR_DF02_WRONG_OS",
            Self::WrongStorageMedium => "ERR_DF02_WRONG_STORAGE_MEDIUM",
            Self::MissingMeasurementSpan(_) => "ERR_DF02_MISSING_MEASUREMENT_SPAN",
            Self::DuplicateMeasurementName => "ERR_DF02_DUPLICATE_MEASUREMENT",
            Self::MissingStorageCost(_) => "ERR_DF02_MISSING_STORAGE_COST",
            Self::MissingTimingMilestone(_) => "ERR_DF02_MISSING_TIMING",
            Self::TimingOrderViolation(_) => "ERR_DF02_TIMING_ORDER",
            Self::PrematureSuccess => "ERR_DF02_PREMATURE_SUCCESS",
            Self::SuccessFactMismatch => "ERR_DF02_SUCCESS_FACT_MISMATCH",
            Self::FactBindingMismatch => "ERR_DF02_FACT_BINDING_MISMATCH",
            Self::FinalityFactMismatch => "ERR_DF02_FINALITY_FACT_MISMATCH",
            Self::RetryDivergence => "ERR_DF02_RETRY_DIVERGENCE",
            Self::ConflictingTokenAccepted => "ERR_DF02_CONFLICTING_TOKEN_ACCEPTED",
            Self::ConflictingTokenNotRejected => "ERR_DF02_CONFLICTING_TOKEN_NOT_REJECTED",
            Self::SerializationConflict => "ERR_DF02_SERIALIZATION_CONFLICT",
            Self::GroupSweepMismatch => "ERR_DF02_GROUP_SWEEP_MISMATCH",
            Self::NotConcurrent => "ERR_DF02_NOT_CONCURRENT",
            Self::MissingDeclaredWriters => "ERR_DF02_MISSING_WRITERS",
            Self::WriterOutOfRange => "ERR_DF02_WRITER_OUT_OF_RANGE",
            Self::NoSuccessfulLand => "ERR_DF02_NO_SUCCESSFUL_LAND",
            Self::MissingSuccessfulWriter => "ERR_DF02_MISSING_SUCCESSFUL_WRITER",
            Self::TopologyMismatch(_) => "ERR_DF02_TOPOLOGY_MISMATCH",
            Self::EvidenceCountMismatch(_) => "ERR_DF02_EVIDENCE_COUNT_MISMATCH",
            Self::WitnessTailMismatch => "ERR_DF02_WITNESS_TAIL_MISMATCH",
            Self::ObjectDurabilityMismatch(_) => "ERR_DF02_OBJECT_DURABILITY_MISMATCH",
            Self::BoundExceeded(_) => "ERR_DF02_BOUND_EXCEEDED",
        }
    }
}

impl fmt::Display for StoragePerformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(field)
            | Self::MissingMeasurementSpan(field)
            | Self::MissingStorageCost(field)
            | Self::MissingTimingMilestone(field)
            | Self::TimingOrderViolation(field)
            | Self::TopologyMismatch(field)
            | Self::EvidenceCountMismatch(field)
            | Self::ObjectDurabilityMismatch(field)
            | Self::BoundExceeded(field) => write!(f, "{} in {field}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for StoragePerformanceError {}

fn validate_distribution_names(
    distributions: &[StorageDistribution],
    required: &[&'static str],
    missing_error: fn(&'static str) -> StoragePerformanceError,
    bound_field: &'static str,
) -> Result<(), StoragePerformanceError> {
    if distributions.len() > MAX_STORAGE_DISTRIBUTIONS {
        return Err(StoragePerformanceError::BoundExceeded(bound_field));
    }
    let mut seen = BTreeSet::new();
    for distribution in distributions {
        distribution.validate()?;
        if !seen.insert(distribution.name.as_str()) {
            return Err(StoragePerformanceError::DuplicateMeasurementName);
        }
    }
    for name in required {
        if !seen.contains(name) {
            return Err(missing_error(name));
        }
    }
    Ok(())
}

fn validate_attempt(
    row: &StoragePerformanceRow,
    attempt: &StorageAttemptRecord,
) -> Result<(), StoragePerformanceError> {
    if attempt.key.writer >= row.writers {
        return Err(StoragePerformanceError::WriterOutOfRange);
    }
    if !validation::nonzero_digest(&attempt.key.domain)
        || !validation::nonzero_digest(&attempt.key.repository)
        || !validation::nonzero_digest(&attempt.key.token)
        || !validation::nonzero_digest(&attempt.payload_digest)
    {
        return Err(StoragePerformanceError::InvalidConfiguration("attempt.key"));
    }
    if attempt.touched_paths.len() > MAX_STORAGE_TOUCHED_PATHS_PER_ATTEMPT {
        return Err(StoragePerformanceError::BoundExceeded(
            "attempt.touchedPaths",
        ));
    }
    if attempt.touched_paths.is_empty() || attempt.touched_paths.iter().any(Vec::is_empty) {
        return Err(StoragePerformanceError::InvalidConfiguration(
            "attempt.touchedPaths",
        ));
    }
    for path in &attempt.touched_paths {
        if path.len() > MAX_STORAGE_TOUCHED_PATH_BYTES {
            return Err(StoragePerformanceError::BoundExceeded(
                "attempt.touchedPathBytes",
            ));
        }
        let linux_relative = !path.starts_with(b"/")
            && path
                .split(|byte| *byte == b'/')
                .all(|segment| !segment.is_empty() && segment != b"." && segment != b"..");
        if !linux_relative {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "attempt.touchedPaths",
            ));
        }
    }
    attempt
        .durable
        .as_ref()
        .map_or(Ok(()), |fact| fact.validate("attempt.durable"))?;
    attempt
        .finality
        .as_ref()
        .map_or(Ok(()), |fact| fact.validate("attempt.finality"))?;
    for fact in [attempt.durable, attempt.finality].into_iter().flatten() {
        if fact.payload_digest != attempt.payload_digest || fact.group_frames != row.group_frames {
            return Err(StoragePerformanceError::FactBindingMismatch);
        }
    }
    if let (Some(durable), Some(finality)) = (&attempt.durable, &attempt.finality)
        && !durable.same_fact_as(finality)
    {
        return Err(StoragePerformanceError::FinalityFactMismatch);
    }
    if attempt.durable.is_none() && attempt.finality.is_some() {
        return Err(StoragePerformanceError::FinalityFactMismatch);
    }
    attempt.timing.validate_order()?;
    match attempt.outcome {
        StorageAttemptOutcome::Success => {
            attempt.timing.validate_success_complete()?;
            let (Some(durable), Some(finality)) = (&attempt.durable, &attempt.finality) else {
                return Err(StoragePerformanceError::SuccessFactMismatch);
            };
            if !durable.same_fact_as(finality) {
                return Err(StoragePerformanceError::SuccessFactMismatch);
            }
        }
        StorageAttemptOutcome::TokenConflict | StorageAttemptOutcome::Refused => {
            if attempt.durable.is_some() || attempt.finality.is_some() {
                return Err(StoragePerformanceError::ConflictingTokenAccepted);
            }
        }
        StorageAttemptOutcome::Timeout
        | StorageAttemptOutcome::TransportFailure
        | StorageAttemptOutcome::WitnessCensored
        | StorageAttemptOutcome::Pending => {}
    }
    if attempt.outcome == StorageAttemptOutcome::WitnessCensored
        && attempt.timing.witness_coverage_ns.is_some()
    {
        return Err(StoragePerformanceError::WitnessTailMismatch);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BindingFacts {
    payload: [u8; 48],
    durable_fact: Option<StorageDurableFact>,
    success_fact: Option<StorageDurableFact>,
    definitive_seen: bool,
}

#[derive(Debug)]
enum GroupPromises {
    Single([u8; 48]),
    Multiple(BTreeSet<[u8; 48]>),
}

impl GroupPromises {
    fn insert(&mut self, promise: [u8; 48]) {
        match self {
            Self::Single(existing) => {
                if *existing != promise {
                    let mut set = BTreeSet::new();
                    set.insert(*existing);
                    set.insert(promise);
                    *self = Self::Multiple(set);
                }
            }
            Self::Multiple(set) => {
                set.insert(promise);
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(set) => set.len(),
        }
    }
}

#[derive(Debug)]
struct StorageGroupEntry {
    promises: GroupPromises,
    hwm_digest: [u8; 48],
    head_digest: [u8; 48],
}

#[derive(Debug, Default)]
struct RetryCounters {
    exact_retries: u64,
    converged_exact_retries: u64,
    conflicting_refusals: u64,
}

fn record_retry_binding(
    bindings: &mut BTreeMap<StorageAttemptKey, BindingFacts>,
    attempt: &StorageAttemptRecord,
    counters: &mut RetryCounters,
) -> Result<(), StoragePerformanceError> {
    let Some(binding) = bindings.get_mut(&attempt.key) else {
        bindings.insert(
            attempt.key,
            BindingFacts {
                payload: attempt.payload_digest,
                durable_fact: attempt.durable,
                success_fact: if attempt.outcome == StorageAttemptOutcome::Success {
                    attempt.finality
                } else {
                    None
                },
                definitive_seen: attempt.outcome.definitive(),
            },
        );
        return Ok(());
    };

    if binding.payload != attempt.payload_digest {
        if attempt.durable.is_some() || attempt.finality.is_some() {
            return Err(StoragePerformanceError::ConflictingTokenAccepted);
        }
        if attempt.outcome != StorageAttemptOutcome::TokenConflict {
            return Err(StoragePerformanceError::ConflictingTokenNotRejected);
        }
        counters.conflicting_refusals = counters.conflicting_refusals.saturating_add(1);
        return Ok(());
    }

    counters.exact_retries = counters.exact_retries.saturating_add(1);
    if let (Some(existing), Some(observed)) = (binding.durable_fact, attempt.durable)
        && existing != observed
    {
        return Err(StoragePerformanceError::RetryDivergence);
    }
    if binding.durable_fact.is_none() && attempt.durable.is_some() {
        binding.durable_fact = attempt.durable;
    }
    match attempt.outcome {
        StorageAttemptOutcome::Success => {
            let fact = attempt
                .finality
                .ok_or(StoragePerformanceError::SuccessFactMismatch)?;
            if let Some(existing) = binding.success_fact {
                if existing != fact {
                    return Err(StoragePerformanceError::RetryDivergence);
                }
                counters.converged_exact_retries =
                    counters.converged_exact_retries.saturating_add(1);
            } else if binding
                .durable_fact
                .is_some_and(|existing| existing != fact)
                || binding.definitive_seen
            {
                return Err(StoragePerformanceError::RetryDivergence);
            } else {
                binding.success_fact = Some(fact);
                binding.definitive_seen = true;
                counters.converged_exact_retries =
                    counters.converged_exact_retries.saturating_add(1);
            }
        }
        StorageAttemptOutcome::TokenConflict | StorageAttemptOutcome::Refused => {
            if binding.success_fact.is_some() {
                return Err(StoragePerformanceError::RetryDivergence);
            }
            binding.definitive_seen = true;
        }
        StorageAttemptOutcome::Timeout
        | StorageAttemptOutcome::TransportFailure
        | StorageAttemptOutcome::WitnessCensored
        | StorageAttemptOutcome::Pending => {}
    }
    Ok(())
}

fn validate_retry_evidence(
    row: &StoragePerformanceRow,
    observed: &RetryCounters,
) -> Result<(), StoragePerformanceError> {
    let evidence = row.retry_evidence;
    if observed.exact_retries == 0
        || observed.converged_exact_retries == 0
        || evidence.exact_retries != observed.exact_retries
        || evidence.converged_exact_retries != observed.converged_exact_retries
        || evidence.conflicting_token_refusals != observed.conflicting_refusals
        || evidence.divergent_exact_retries != 0
    {
        return Err(StoragePerformanceError::EvidenceCountMismatch(
            "retryEvidence",
        ));
    }
    Ok(())
}

fn validate_timeout_evidence(
    row: &StoragePerformanceRow,
    timeout_count: u64,
) -> Result<(), StoragePerformanceError> {
    let evidence = row.timeout_evidence;
    if timeout_count == 0
        || evidence.timeout_count != timeout_count
        || evidence.expired_timer_count != timeout_count
        || evidence.max_timeout_ns == 0
        || !validation::nonzero_digest(&evidence.timeout_digest)
    {
        return Err(StoragePerformanceError::EvidenceCountMismatch(
            "timeoutEvidence",
        ));
    }
    Ok(())
}

fn validate_witness_tail(row: &StoragePerformanceRow) -> Result<(), StoragePerformanceError> {
    let tail = row.witness_tail;
    if tail.denominator == 0
        || checked_sum_u64(tail.completed_count, tail.censored_count) != Some(tail.denominator)
        || tail.censored_count == 0
        || tail.timeout_count == 0
        || tail.timeout_count > tail.censored_count
        || tail.longest_censored_lower_bound_ns == 0
        || !validation::nonzero_digest(&tail.tail_digest)
    {
        return Err(StoragePerformanceError::WitnessTailMismatch);
    }
    let coverage = row
        .spans
        .iter()
        .find(|span| span.name == "independent_witnessed_coverage")
        .ok_or(StoragePerformanceError::MissingMeasurementSpan(
            "independent_witnessed_coverage",
        ))?;
    if coverage.censored_count != tail.censored_count || coverage.denominator != tail.denominator {
        return Err(StoragePerformanceError::WitnessTailMismatch);
    }
    Ok(())
}

fn validate_object_durability(row: &StoragePerformanceRow) -> Result<(), StoragePerformanceError> {
    if row.durability_objects.is_empty()
        || row.durability_objects.len() > MAX_STORAGE_DURABILITY_OBJECTS
    {
        return Err(StoragePerformanceError::BoundExceeded("durabilityObjects"));
    }
    let mut kinds = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for object in &row.durability_objects {
        kinds.insert(object.kind);
        if !identities.insert((object.kind, object.crash_boundary, object.object_digest)) {
            return Err(StoragePerformanceError::ObjectDurabilityMismatch(
                "duplicateObject",
            ));
        }
        if object.encoded_len == 0
            || !validation::nonzero_digest(&object.object_digest)
            || object.object_digest != object.recovered_digest
            || object.encoded_len != object.recovered_len
            || !object.directory_synced_before_crash
            || !object.metadata_exact
        {
            return Err(StoragePerformanceError::ObjectDurabilityMismatch("object"));
        }
        if object.crash_boundary.rank() < object.kind.minimum_boundary().rank() {
            return Err(StoragePerformanceError::ObjectDurabilityMismatch(
                "crashBoundary",
            ));
        }
    }
    for required in [
        DurabilityObjectKind::CasObject,
        DurabilityObjectKind::Promise,
        DurabilityObjectKind::Journal,
        DurabilityObjectKind::Hwm,
    ] {
        if !kinds.contains(&required) {
            return Err(StoragePerformanceError::ObjectDurabilityMismatch(
                "requiredKind",
            ));
        }
    }
    Ok(())
}

fn validate_measurement_denominators(
    row: &StoragePerformanceRow,
) -> Result<(), StoragePerformanceError> {
    let minimum = u64::from(row.writers);
    if row
        .spans
        .iter()
        .chain(row.costs.iter())
        .any(|distribution| distribution.denominator < minimum)
    {
        return Err(StoragePerformanceError::InvalidConfiguration(
            "distribution.denominator",
        ));
    }
    Ok(())
}

type StorageGroupKey = ([u8; 16], u64);

fn validate_row(row: &StoragePerformanceRow) -> Result<usize, StoragePerformanceError> {
    if row.provenance != StoragePerformanceProvenance::Df02RealLinuxStorage {
        return Err(StoragePerformanceError::WrongEvidenceProvenance);
    }
    if row.os != StorageOs::Linux {
        return Err(StoragePerformanceError::WrongOperatingSystem);
    }
    if row.medium != StorageMedium::Ssd {
        return Err(StoragePerformanceError::WrongStorageMedium);
    }
    if !DF02_GROUP_FRAME_SWEEP.contains(&row.group_frames) {
        return Err(StoragePerformanceError::InvalidConfiguration("groupFrames"));
    }
    if row.writers != REQUIRED_DF02_WRITERS || row.max_in_flight < row.writers {
        return Err(StoragePerformanceError::NotConcurrent);
    }
    if !row.measurement_label.is_measured() || !row.measurement_scope.complete() {
        return Err(StoragePerformanceError::InvalidConfiguration(
            "measurementScope",
        ));
    }
    if row.process_label.is_empty()
        || row.hardware_label.is_empty()
        || row.filesystem_label.is_empty()
        || row.cache_state_label.is_empty()
    {
        return Err(StoragePerformanceError::InvalidConfiguration("hostLabels"));
    }
    if !row.real_storage_control_verified || !row.real_crash_recovery_verified {
        return Err(StoragePerformanceError::InvalidConfiguration(
            "realStorageEvidence",
        ));
    }
    row.digests.validate()?;
    if row.attempts.len() > MAX_STORAGE_ATTEMPTS {
        return Err(StoragePerformanceError::BoundExceeded("attempts"));
    }
    if row.attempts.is_empty() {
        return Err(StoragePerformanceError::BoundExceeded("attempts"));
    }
    validate_distribution_names(
        &row.spans,
        &NH13_SPAN_NAMES,
        StoragePerformanceError::MissingMeasurementSpan,
        "spans",
    )?;
    validate_distribution_names(
        &row.costs,
        &REQUIRED_STORAGE_COST_NAMES,
        StoragePerformanceError::MissingStorageCost,
        "costs",
    )?;
    validate_measurement_denominators(row)?;
    if !row.overlapping_span_accounting {
        return Err(StoragePerformanceError::InvalidConfiguration(
            "overlappingSpanAccounting",
        ));
    }

    let writers_len = usize::try_from(row.writers).unwrap_or(usize::MAX);
    let mut seen_writers = vec![false; writers_len];
    let mut distinct_writer_count = 0usize;
    let mut successful_writers = vec![false; writers_len];
    let mut successful_writer_count = 0usize;
    let mut successful_outcomes = 0usize;
    let mut timeout_count = 0u64;
    let mut previous_sequence: Option<u64> = None;

    let mut groups: BTreeMap<StorageGroupKey, StorageGroupEntry> = BTreeMap::new();
    let mut group_hwm_conflict = false;

    let mut bindings: BTreeMap<StorageAttemptKey, BindingFacts> = BTreeMap::new();
    let mut retry_counters = RetryCounters::default();
    let mut retry_and_serial_error: Option<StoragePerformanceError> = None;

    let mut hot_main_repo: Option<[u8; 16]> = None;
    let mut disjoint_owners: BTreeMap<&[u8], u32> = BTreeMap::new();
    let mut topology_error: Option<&'static str> = None;

    for attempt in &row.attempts {
        if previous_sequence.is_some_and(|previous| attempt.sequence <= previous) {
            return Err(StoragePerformanceError::InvalidConfiguration(
                "attempt.sequence",
            ));
        }
        previous_sequence = Some(attempt.sequence);

        validate_attempt(row, attempt)?;

        let writer_idx = usize::try_from(attempt.key.writer).unwrap_or(usize::MAX);
        if let Some(seen) = seen_writers.get_mut(writer_idx)
            && !*seen
        {
            *seen = true;
            distinct_writer_count = distinct_writer_count.saturating_add(1);
        }
        if attempt.outcome == StorageAttemptOutcome::Success {
            successful_outcomes = successful_outcomes.saturating_add(1);
            if let Some(succeeded) = successful_writers.get_mut(writer_idx)
                && !*succeeded
            {
                *succeeded = true;
                successful_writer_count = successful_writer_count.saturating_add(1);
            }
        } else if attempt.outcome == StorageAttemptOutcome::Timeout {
            timeout_count = timeout_count.saturating_add(1);
        }

        if let Some(fact) = attempt.durable.or(attempt.finality) {
            match groups.entry((fact.repository, fact.serial)) {
                Entry::Vacant(vacant) => {
                    vacant.insert(StorageGroupEntry {
                        promises: GroupPromises::Single(fact.promise_digest),
                        hwm_digest: fact.hwm_digest,
                        head_digest: fact.head_digest,
                    });
                }
                Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    if entry.hwm_digest != fact.hwm_digest {
                        group_hwm_conflict = true;
                    }
                    entry.promises.insert(fact.promise_digest);
                    if entry.head_digest != fact.head_digest && retry_and_serial_error.is_none() {
                        retry_and_serial_error =
                            Some(StoragePerformanceError::SerializationConflict);
                    }
                }
            }
        }

        if retry_and_serial_error.is_none()
            && let Err(error) = record_retry_binding(&mut bindings, attempt, &mut retry_counters)
        {
            retry_and_serial_error = Some(error);
        }

        if topology_error.is_none() {
            match row.topology {
                StorageWorkloadTopology::HotMain => match hot_main_repo {
                    None => hot_main_repo = Some(attempt.key.repository),
                    Some(repository) if repository != attempt.key.repository => {
                        topology_error = Some("hotMain.repository");
                    }
                    Some(_) => {}
                },
                StorageWorkloadTopology::DisjointWriters => {
                    for path in &attempt.touched_paths {
                        let namespace = path
                            .split(|byte| *byte == b'/')
                            .next()
                            .unwrap_or(path.as_slice());
                        match disjoint_owners.entry(namespace) {
                            Entry::Vacant(vacant) => {
                                vacant.insert(attempt.key.writer);
                            }
                            Entry::Occupied(occupied) => {
                                if *occupied.get() != attempt.key.writer {
                                    topology_error = Some("disjointWriters.touchedPaths");
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if distinct_writer_count < writers_len {
        return Err(StoragePerformanceError::MissingDeclaredWriters);
    }
    if successful_outcomes == 0 {
        return Err(StoragePerformanceError::NoSuccessfulLand);
    }
    if successful_writer_count < writers_len {
        return Err(StoragePerformanceError::MissingSuccessfulWriter);
    }
    if group_hwm_conflict {
        return Err(StoragePerformanceError::SerializationConflict);
    }
    if groups.is_empty() {
        return Err(StoragePerformanceError::GroupSweepMismatch);
    }
    let expected_frames = usize::try_from(row.group_frames).unwrap_or(usize::MAX);
    let mut current_repo: Option<[u8; 16]> = None;
    let mut expected_serial: Option<u64> = None;
    for (&(repository, serial), entry) in &groups {
        if entry.promises.len() != expected_frames {
            return Err(StoragePerformanceError::GroupSweepMismatch);
        }
        if current_repo != Some(repository) {
            current_repo = Some(repository);
            expected_serial = None;
        }
        if let Some(expected) = expected_serial
            && serial != expected
        {
            return Err(StoragePerformanceError::GroupSweepMismatch);
        }
        expected_serial = Some(
            serial
                .checked_add(1)
                .ok_or(StoragePerformanceError::GroupSweepMismatch)?,
        );
    }
    if let Some(error) = retry_and_serial_error {
        return Err(error);
    }
    validate_retry_evidence(row, &retry_counters)?;
    validate_timeout_evidence(row, timeout_count)?;
    validate_witness_tail(row)?;
    validate_object_durability(row)?;
    if let Some(field) = topology_error {
        return Err(StoragePerformanceError::TopologyMismatch(field));
    }
    Ok(successful_outcomes)
}

/// Successful evidence-row report. This is an invariant pass only, not a
/// production durability profile or performance-target pass claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePerformanceRowReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// Topology lane.
    pub topology: StorageWorkloadTopology,
    /// Sealed-group frame count.
    pub group_frames: u32,
    /// Exact writer population.
    pub writers: u32,
    /// Number of attempt records checked.
    pub attempt_count: usize,
    /// Number of successful final client outcomes checked.
    pub successful_outcomes: usize,
    /// Number of durable object records checked.
    pub durability_object_count: usize,
}

/// Validates one complete DF-02 row and returns its bounded report.
pub fn check_storage_performance_row(
    row: &StoragePerformanceRow,
) -> Result<StoragePerformanceRowReport, StoragePerformanceError> {
    let successful_outcomes = validate_row(row)?;
    Ok(StoragePerformanceRowReport {
        schema: STORAGE_PERFORMANCE_SCHEMA,
        topology: row.topology,
        group_frames: row.group_frames,
        writers: row.writers,
        attempt_count: row.attempts.len(),
        successful_outcomes,
        durability_object_count: row.durability_objects.len(),
    })
}

/// Required topology/group-frame coverage in the DF-02 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StorageMatrixExpectation {
    /// Required workload topology.
    pub topology: StorageWorkloadTopology,
    /// Required sealed-group frame count.
    pub group_frames: u32,
}

/// Returns the exact DF-02 topology/group-frame matrix rows.
pub fn required_storage_matrix_expectations() -> Vec<StorageMatrixExpectation> {
    let mut rows = Vec::new();
    for topology in [
        StorageWorkloadTopology::HotMain,
        StorageWorkloadTopology::DisjointWriters,
    ] {
        for group_frames in DF02_GROUP_FRAME_SWEEP {
            rows.push(StorageMatrixExpectation {
                topology,
                group_frames,
            });
        }
    }
    rows
}

/// Status of one required DF-02 matrix row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageMatrixRowStatus {
    /// Exact evidence exists and passed the checker.
    Pass(StoragePerformanceRowReport),
    /// Exact evidence exists but failed the checker.
    Fail(StoragePerformanceError),
    /// No exact evidence row exists. Missing evidence is not a pass.
    Missing,
}

/// One DF-02 matrix row report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageMatrixRowReport {
    /// Required row identity.
    pub expectation: StorageMatrixExpectation,
    /// Evidence status.
    pub status: StorageMatrixRowStatus,
}

/// Complete DF-02 matrix and pass-bar report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePerformanceMatrixReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// All required row reports.
    pub rows: Vec<StorageMatrixRowReport>,
    /// True only when every required Linux SSD row passed the invariant checker.
    pub complete: bool,
    /// Exact requirement-15.5 pass/fail outcome, reported independently.
    pub pass_bar: PassBarOutcome,
}

/// Evaluates the DF-02 matrix. Missing rows and non-Linux/non-SSD/simulated
/// rows never fill a required row, and duplicate exact rows are ambiguous.
pub fn evaluate_storage_performance_matrix(
    evidence: &[StoragePerformanceRow],
    pass_bar_measurement: PassBarMeasurement,
) -> StoragePerformanceMatrixReport {
    let rows = required_storage_matrix_expectations()
        .into_iter()
        .map(|expectation| {
            let matching = evidence
                .iter()
                .filter(|row| {
                    row.provenance == StoragePerformanceProvenance::Df02RealLinuxStorage
                        && row.os == StorageOs::Linux
                        && row.medium == StorageMedium::Ssd
                        && row.topology == expectation.topology
                        && row.group_frames == expectation.group_frames
                })
                .collect::<Vec<_>>();
            let status = if matching.len() > 1 {
                StorageMatrixRowStatus::Fail(StoragePerformanceError::InvalidConfiguration(
                    "duplicateMatrixRow",
                ))
            } else if let Some(row) = matching.first() {
                match check_storage_performance_row(row) {
                    Ok(report) => StorageMatrixRowStatus::Pass(report),
                    Err(error) => StorageMatrixRowStatus::Fail(error),
                }
            } else {
                StorageMatrixRowStatus::Missing
            };
            StorageMatrixRowReport {
                expectation,
                status,
            }
        })
        .collect::<Vec<_>>();
    let complete = rows
        .iter()
        .all(|row| matches!(row.status, StorageMatrixRowStatus::Pass(_)));
    StoragePerformanceMatrixReport {
        schema: STORAGE_PERFORMANCE_SCHEMA,
        rows,
        complete,
        pass_bar: evaluate_pass_bar(pass_bar_measurement),
    }
}

#[cfg(test)]
mod tests;
