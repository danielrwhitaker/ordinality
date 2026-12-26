//! Sans-I/O real-crash evidence matrix verifier (M4 task 7.3).
//!
//! This module composes the task-6.1 recorder contract, the task-6.2 M-LAND
//! checker and the task-6.3 atomic-publication oracle into the real-crash
//! qualification boundary. It validates a closed simulation matrix plus two
//! independently labeled real-storage matrices: Linux dm-flakey write-loss
//! evidence and whole-host power-cut evidence, each on ext4, xfs and btrfs.
//! Every required row covers one exact recorder write class at one exact
//! filesystem boundary and is rechecked from canonical bytes; the adapter's
//! verdict is never trusted.
//!
//! The verifier is deliberately not a fault runner. It does not mount a real
//! filesystem, configure device-mapper, cut power, or infer that a campaign
//! executed from a process exit code. Successful validation mints only an
//! evidence-qualified permit. That permit is a necessary input to any later
//! production durability-profile decision; it is not itself a production
//! durability profile or production authorization.

use std::collections::{BTreeMap, BTreeSet};

use crate::real_os_fault_runner::{
    RealOsCanonicalOracle, RealOsCanonicalVersion, RealOsCrashOracleReport, RealOsFaultError,
    RealOsFaultObservation, RealOsFenceEvidence, RealOsReadOnlyEvidence, RealOsRecoveredObject,
    RealOsRecoveryView, RealOsWriteStage, MAX_REAL_OS_CANONICAL_VERSIONS,
};
use pqvcs_server_error::impl_positioned_error;

/// Stable schema identifier for verified real-crash matrix reports.
pub const REAL_CRASH_MATRIX_SCHEMA: &str = "pqvcs/real-crash-matrix/v1";
/// Exact schema version required on matrix evidence input.
pub const REAL_CRASH_MATRIX_EVIDENCE_SCHEMA: &str = "pqvcs/real-crash-matrix-evidence/v1";
/// Exact write stages in the closed filesystem-boundary matrix.
pub const REAL_CRASH_WRITE_STAGES: [RealOsWriteStage; 7] = [
    RealOsWriteStage::BeforeLock,
    RealOsWriteStage::LockAcquired,
    RealOsWriteStage::TempWritten,
    RealOsWriteStage::TempSynced,
    RealOsWriteStage::Renamed,
    RealOsWriteStage::OperationReturned,
    RealOsWriteStage::DirectorySynced,
];
/// Rows required for one simulation lane or one real filesystem/configuration lane.
pub const REAL_CRASH_ROWS_PER_CONFIGURATION: usize = 21;
/// Total rows in the closed matrix: one simulated configuration plus six real configurations.
pub const REAL_CRASH_TOTAL_ROWS: usize = 147;
/// Minimum canonical version count needed to distinguish create, replacement and seal writes.
pub const MIN_REAL_CRASH_CANONICAL_VERSIONS: usize = 3;

fn nonzero_digest(digest: &[u8; 48]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}

/// Recorder write class represented by one crash-matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealCrashWriteClass {
    /// Initial creation of the canonical history object.
    InitialCreate,
    /// Compare-and-publish replacement that appends an ordinary event.
    EventReplacement,
    /// Final compare-and-publish replacement that seals the completion statement.
    CompletionSeal,
}

impl RealCrashWriteClass {
    /// Every write class in canonical matrix order.
    pub const fn all() -> [Self; 3] {
        [
            Self::InitialCreate,
            Self::EventReplacement,
            Self::CompletionSeal,
        ]
    }

    /// Stable machine-readable write-class label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InitialCreate => "initial-create",
            Self::EventReplacement => "event-replacement",
            Self::CompletionSeal => "completion-seal",
        }
    }

    /// Exact canonical version index this write class must target.
    ///
    /// The ordinary replacement representative is version one. The completion
    /// seal is always the final canonical version. At least three versions are
    /// therefore required so the three classes cannot alias.
    pub fn target_index(self, canonical_versions: usize) -> Option<usize> {
        if canonical_versions < MIN_REAL_CRASH_CANONICAL_VERSIONS {
            return None;
        }
        match self {
            Self::InitialCreate => Some(0),
            Self::EventReplacement => Some(1),
            Self::CompletionSeal => canonical_versions.checked_sub(1),
        }
    }
}

/// Evidence lane represented by one crash-matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealCrashLane {
    /// Deterministic simulation with explicit volatile and durable views.
    Simulation,
    /// Linux device-mapper flakey write-loss evidence on real storage.
    DmFlakey,
    /// Independently controlled whole-host power-cut evidence on real storage.
    PowerCut,
}

impl RealCrashLane {
    /// Stable machine-readable lane label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Simulation => "simulation",
            Self::DmFlakey => "dm-flakey",
            Self::PowerCut => "power-cut",
        }
    }

    const fn real(self) -> bool {
        matches!(self, Self::DmFlakey | Self::PowerCut)
    }
}

/// Real Linux filesystem configuration required by the matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealCrashFilesystem {
    /// Linux ext4 on a real block device.
    Ext4,
    /// Linux xfs on a real block device.
    Xfs,
    /// Linux btrfs on a real block device.
    Btrfs,
}

impl RealCrashFilesystem {
    /// Every required filesystem in canonical order.
    pub const fn all() -> [Self; 3] {
        [Self::Ext4, Self::Xfs, Self::Btrfs]
    }

    /// Stable machine-readable filesystem label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Xfs => "xfs",
            Self::Btrfs => "btrfs",
        }
    }
}

/// Adapter facts for deterministic simulation rows.
///
/// The two unsynced-data models are both mandatory. A simulation that cannot
/// represent a dropped write and a torn prefix is not a sufficient negative
/// model for real crash behavior, even though correct atomic publication must
/// never accept either result as a canonical object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulationCrashFacts {
    /// Nonzero deterministic seed used by the simulation campaign.
    pub deterministic_seed: u64,
    /// Number of independent deterministic repetitions. At least two are required.
    pub independent_repetitions: u64,
    /// The simulator explicitly separated volatile and durable views.
    pub explicit_volatile_durable_views: bool,
    /// Before-operation and after-operation crash positions were enumerated.
    pub before_after_positions_enumerated: bool,
    /// The dropped-unsynced-data model was executed and checked.
    pub drop_unsynced_model_checked: bool,
    /// The torn-prefix model was executed and rejected unless exactly canonical.
    pub torn_prefix_model_checked: bool,
    /// Digest of the exact simulation fixture/campaign manifest.
    pub fixture_digest: [u8; 48],
}

/// Host/environment facts common to dm-flakey and power-cut rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealCrashHostFacts {
    /// Exact filesystem configuration honestly reported by the adapter.
    pub filesystem: RealCrashFilesystem,
    /// The row executed on a Linux host.
    pub linux_host: bool,
    /// The filesystem was backed by real block storage, not tmpfs/overlay/network storage.
    pub real_block_storage: bool,
    /// Write-cache and flush/barrier behavior was controlled or explicitly measured.
    pub write_cache_or_barriers_controlled: bool,
    /// The crash happened without a clean unmount or shutdown of the tested filesystem.
    pub crash_without_clean_unmount: bool,
    /// Digest of the exact hardware manifest.
    pub hardware_manifest_digest: [u8; 48],
    /// Digest of the exact kernel and module-manifest facts.
    pub kernel_manifest_digest: [u8; 48],
    /// Digest of the exact filesystem creation/configuration manifest.
    pub filesystem_manifest_digest: [u8; 48],
    /// Digest of the exact mount and mount-option manifest.
    pub mount_manifest_digest: [u8; 48],
    /// Digest of the exact commands and captured trace archive for this row.
    pub command_trace_digest: [u8; 48],
}

/// Additional facts required for dm-flakey evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmFlakeyFacts {
    /// Common real Linux host facts.
    pub host: RealCrashHostFacts,
    /// The tested device was a device-mapper flakey target.
    pub device_mapper_flakey_target: bool,
    /// The flakey target injected write loss/error behavior rather than only latency.
    pub write_loss_injected: bool,
    /// Post-crash recovery used a fresh device-mapper activation or remount rather
    /// than trusting the same volatile page-cache view.
    pub fresh_activation_or_remount: bool,
    /// Volatile cached state was invalidated or bypassed before durable recovery was read.
    pub volatile_cache_invalidated: bool,
    /// Digest of the exact device-mapper table and activation sequence.
    pub device_mapper_table_digest: [u8; 48],
}

/// Additional facts required for power-cut evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerCutFacts {
    /// Common real Linux host facts.
    pub host: RealCrashHostFacts,
    /// Power was controlled independently of the machine under test.
    pub independent_power_controller: bool,
    /// The whole host under test lost power, not merely one user-space process.
    pub whole_host_power_cut: bool,
    /// Power was removed before any clean shutdown or unmount completed.
    pub power_removed_before_clean_shutdown: bool,
    /// The post-crash boot/machine identity differed from the pre-crash identity.
    pub boot_identity_changed: bool,
    /// Digest of the independent power-controller event log.
    pub power_controller_log_digest: [u8; 48],
}

/// Lane-specific adapter facts for one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealCrashLaneFacts {
    /// Deterministic simulation evidence facts.
    Simulation(SimulationCrashFacts),
    /// Linux dm-flakey real-storage evidence facts.
    DmFlakey(DmFlakeyFacts),
    /// Independently controlled power-cut real-storage evidence facts.
    PowerCut(PowerCutFacts),
}

impl RealCrashLaneFacts {
    /// Evidence lane implied by these adapter facts.
    pub const fn lane(self) -> RealCrashLane {
        match self {
            Self::Simulation(_) => RealCrashLane::Simulation,
            Self::DmFlakey(_) => RealCrashLane::DmFlakey,
            Self::PowerCut(_) => RealCrashLane::PowerCut,
        }
    }

    /// Real filesystem implied by these facts, or `None` for simulation.
    pub const fn filesystem(self) -> Option<RealCrashFilesystem> {
        match self {
            Self::Simulation(_) => None,
            Self::DmFlakey(facts) => Some(facts.host.filesystem),
            Self::PowerCut(facts) => Some(facts.host.filesystem),
        }
    }
}

/// One recovered recorder/checker observation at one filesystem boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealCrashRunEvidence {
    /// Lane and host/simulator facts honestly supplied by the adapter.
    pub facts: RealCrashLaneFacts,
    /// Recorder write class targeted by this row.
    pub write_class: RealCrashWriteClass,
    /// Instrumented filesystem write boundary.
    pub stage: RealOsWriteStage,
    /// Canonical version targeted by this write. It must exactly match `write_class`.
    pub target_version: usize,
    /// Logical object recovered after the real or simulated crash, if any.
    pub recovered: Option<RealOsRecoveredObject>,
    /// Mandatory mutation-free recovery evidence. Rows are evaluated as isolated
    /// single-recorder namespaces: the scan must agree with whether a logical object
    /// was recovered and may contain at most one interrupted temporary file and one
    /// interrupted lock directory.
    pub read_only: RealOsReadOnlyEvidence,
    /// Optional generation/fence compare-and-publish control evidence.
    pub fence: Option<RealOsFenceEvidence>,
}

/// Complete crash-matrix evidence input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealCrashMatrixInput {
    /// Exact input schema version. Must be [`REAL_CRASH_MATRIX_EVIDENCE_SCHEMA`].
    pub schema_version: String,
    /// Canonical recorder versions shared by every row, in exact write order.
    pub canonical_versions: Vec<RealOsCanonicalVersion>,
    /// Adapter-supplied rows. Input order need not be canonical; reporting order is canonical.
    pub rows: Vec<RealCrashRunEvidence>,
}

/// One canonical row requirement in the closed matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealCrashRowRequirement {
    /// Required evidence lane.
    pub lane: RealCrashLane,
    /// Required real filesystem, or `None` for simulation.
    pub filesystem: Option<RealCrashFilesystem>,
    /// Required recorder write class.
    pub write_class: RealCrashWriteClass,
    /// Required filesystem write boundary.
    pub stage: RealOsWriteStage,
}

type RowKey = (
    RealCrashLane,
    Option<RealCrashFilesystem>,
    RealCrashWriteClass,
    RealOsWriteStage,
);

impl RealCrashRowRequirement {
    fn key(self) -> RowKey {
        (self.lane, self.filesystem, self.write_class, self.stage)
    }
}

fn evidence_key(row: &RealCrashRunEvidence) -> RowKey {
    (
        row.facts.lane(),
        row.facts.filesystem(),
        row.write_class,
        row.stage,
    )
}

/// Exact rows required before crash evidence may qualify.
///
/// The order is deterministic: the complete simulation configuration first,
/// then every dm-flakey filesystem configuration, then every power-cut
/// filesystem configuration. Within one configuration every write class is
/// crossed with every instrumented filesystem boundary.
pub fn required_real_crash_rows() -> Vec<RealCrashRowRequirement> {
    let mut rows = Vec::with_capacity(REAL_CRASH_TOTAL_ROWS);
    for write_class in RealCrashWriteClass::all() {
        for stage in REAL_CRASH_WRITE_STAGES {
            rows.push(RealCrashRowRequirement {
                lane: RealCrashLane::Simulation,
                filesystem: None,
                write_class,
                stage,
            });
        }
    }
    for lane in [RealCrashLane::DmFlakey, RealCrashLane::PowerCut] {
        for filesystem in RealCrashFilesystem::all() {
            for write_class in RealCrashWriteClass::all() {
                for stage in REAL_CRASH_WRITE_STAGES {
                    rows.push(RealCrashRowRequirement {
                        lane,
                        filesystem: Some(filesystem),
                        write_class,
                        stage,
                    });
                }
            }
        }
    }
    rows
}

/// Accepted row report in canonical matrix order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealCrashRowReport {
    /// Evidence lane.
    pub lane: RealCrashLane,
    /// Real filesystem, or `None` for simulation.
    pub filesystem: Option<RealCrashFilesystem>,
    /// Recorder write class.
    pub write_class: RealCrashWriteClass,
    /// Filesystem write boundary.
    pub stage: RealOsWriteStage,
    /// Canonical target version checked.
    pub target_version: usize,
    /// Exact task-6.3 crash oracle outcome.
    pub oracle: RealOsCrashOracleReport,
}

/// Production durability-profile enablement represented by crash evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DurabilityProfileEnablement {
    /// Crash-evidence completion alone grants no production durability profile.
    NotGrantedByCrashEvidence,
}

impl DurabilityProfileEnablement {
    /// Stable machine-readable production-enablement state.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NotGrantedByCrashEvidence => "not-granted-by-crash-evidence",
        }
    }
}

/// Evidence-qualified real-crash permit minted only after complete verification.
///
/// This is deliberately not a production durability profile. It proves only
/// that the closed simulation and real-evidence matrices supplied to this
/// verifier passed every recorder/checker and crash-oracle comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealCrashEvidencePermit {
    boundary_rows: usize,
    simulation_rows: usize,
    dm_flakey_rows: usize,
    power_cut_rows: usize,
    filesystem_configurations: usize,
}

impl RealCrashEvidencePermit {
    /// Total accepted rows in the closed matrix.
    pub const fn boundary_rows(&self) -> usize {
        self.boundary_rows
    }

    /// Accepted deterministic-simulation rows.
    pub const fn simulation_rows(&self) -> usize {
        self.simulation_rows
    }

    /// Accepted dm-flakey real-storage rows.
    pub const fn dm_flakey_rows(&self) -> usize {
        self.dm_flakey_rows
    }

    /// Accepted power-cut real-storage rows.
    pub const fn power_cut_rows(&self) -> usize {
        self.power_cut_rows
    }

    /// Number of distinct real filesystem configurations covered by each real lane.
    pub const fn filesystem_configurations(&self) -> usize {
        self.filesystem_configurations
    }

    /// Production durability-profile state represented by this permit.
    pub const fn production_profile_enablement(&self) -> DurabilityProfileEnablement {
        DurabilityProfileEnablement::NotGrantedByCrashEvidence
    }
}

/// Complete verified real-crash matrix report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealCrashMatrixReport {
    /// Stable report schema identifier.
    pub schema: &'static str,
    /// Accepted rows in canonical requirement order.
    pub rows: Vec<RealCrashRowReport>,
    /// Evidence-qualified permit. This object cannot be constructed by adapters.
    pub permit: RealCrashEvidencePermit,
}

/// Exact real-crash matrix refusal family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealCrashMatrixErrorKind {
    /// Evidence schema version differs from the closed input schema.
    WrongSchemaVersion,
    /// A closed row or canonical-version bound was exceeded.
    BoundExceeded,
    /// Evidence is malformed, zero-pinned, or internally inconsistent.
    MalformedInput,
    /// A required row is absent.
    MissingRow,
    /// A required row identity appears more than once.
    DuplicateRow,
    /// Write class and target canonical version do not match exactly.
    TargetMismatch,
    /// Required real-process, real-storage, fault-injection or simulation facts are absent.
    AdapterEvidenceMissing,
    /// Rows claiming one configuration carry inconsistent host identity manifests.
    EnvironmentMismatch,
    /// The task-6.3 recorder/checker crash oracle rejected the row.
    CrashOracleFailure,
}

impl RealCrashMatrixErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongSchemaVersion => "real-crash-matrix/wrong-schema-version",
            Self::BoundExceeded => "real-crash-matrix/bounds-exceeded",
            Self::MalformedInput => "real-crash-matrix/malformed-input",
            Self::MissingRow => "real-crash-matrix/missing-row",
            Self::DuplicateRow => "real-crash-matrix/duplicate-row",
            Self::TargetMismatch => "real-crash-matrix/target-mismatch",
            Self::AdapterEvidenceMissing => "real-crash-matrix/adapter-evidence-missing",
            Self::EnvironmentMismatch => "real-crash-matrix/environment-mismatch",
            Self::CrashOracleFailure => "real-crash-matrix/crash-oracle-failure",
        }
    }
}

/// Exact matrix refusal with stable field and position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealCrashMatrixError {
    /// Failure family.
    pub kind: RealCrashMatrixErrorKind,
    /// Responsible evidence field.
    pub field: &'static str,
    /// Input row position or canonical requirement ordinal, depending on `field`.
    pub position: usize,
    /// Exact task-6.3 oracle refusal when `kind` is [`RealCrashMatrixErrorKind::CrashOracleFailure`].
    pub oracle: Option<RealOsFaultError>,
}

impl_positioned_error!(
    RealCrashMatrixError,
    position,
    "{} at {} position {}",
    optional_suffix: oracle,
);

impl RealCrashMatrixError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    const fn new(kind: RealCrashMatrixErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
            oracle: None,
        }
    }

    fn oracle_failure(position: usize, oracle: RealOsFaultError) -> Self {
        Self {
            kind: RealCrashMatrixErrorKind::CrashOracleFailure,
            field: "crash_oracle",
            position,
            oracle: Some(oracle),
        }
    }
}

fn matrix_error(
    kind: RealCrashMatrixErrorKind,
    field: &'static str,
    position: usize,
) -> RealCrashMatrixError {
    RealCrashMatrixError::new(kind, field, position)
}

fn validate_simulation_facts(
    facts: SimulationCrashFacts,
    position: usize,
) -> Result<(), RealCrashMatrixError> {
    if !facts.explicit_volatile_durable_views || !facts.before_after_positions_enumerated {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "simulation.views",
            position,
        ));
    }
    if !facts.drop_unsynced_model_checked || !facts.torn_prefix_model_checked {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "simulation.crash_models",
            position,
        ));
    }
    if facts.deterministic_seed == 0
        || facts.independent_repetitions < 2
        || !nonzero_digest(&facts.fixture_digest)
    {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "simulation.fixture",
            position,
        ));
    }
    Ok(())
}

fn validate_host_facts(
    host: RealCrashHostFacts,
    position: usize,
) -> Result<(), RealCrashMatrixError> {
    if !host.linux_host {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "host.linux",
            position,
        ));
    }
    if !host.real_block_storage {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "host.real_block_storage",
            position,
        ));
    }
    if !host.write_cache_or_barriers_controlled {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "host.write_cache_control",
            position,
        ));
    }
    if !host.crash_without_clean_unmount {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "host.crash_without_clean_unmount",
            position,
        ));
    }
    for digest in [
        &host.hardware_manifest_digest,
        &host.kernel_manifest_digest,
        &host.filesystem_manifest_digest,
        &host.mount_manifest_digest,
        &host.command_trace_digest,
    ] {
        if !nonzero_digest(digest) {
            return Err(matrix_error(
                RealCrashMatrixErrorKind::MalformedInput,
                "host.digests",
                position,
            ));
        }
    }
    Ok(())
}

fn validate_dm_flakey_facts(
    facts: DmFlakeyFacts,
    position: usize,
) -> Result<(), RealCrashMatrixError> {
    validate_host_facts(facts.host, position)?;
    if !facts.device_mapper_flakey_target || !facts.write_loss_injected {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "dm_flakey.target",
            position,
        ));
    }
    if !facts.fresh_activation_or_remount || !facts.volatile_cache_invalidated {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "dm_flakey.durable_recovery_view",
            position,
        ));
    }
    if !nonzero_digest(&facts.device_mapper_table_digest) {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "dm_flakey.table_digest",
            position,
        ));
    }
    Ok(())
}

fn validate_power_cut_facts(
    facts: PowerCutFacts,
    position: usize,
) -> Result<(), RealCrashMatrixError> {
    validate_host_facts(facts.host, position)?;
    if !facts.independent_power_controller
        || !facts.whole_host_power_cut
        || !facts.power_removed_before_clean_shutdown
        || !facts.boot_identity_changed
    {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::AdapterEvidenceMissing,
            "power_cut.controls",
            position,
        ));
    }
    if !nonzero_digest(&facts.power_controller_log_digest) {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "power_cut.log_digest",
            position,
        ));
    }
    Ok(())
}

fn validate_lane_facts(
    facts: RealCrashLaneFacts,
    position: usize,
) -> Result<(), RealCrashMatrixError> {
    match facts {
        RealCrashLaneFacts::Simulation(simulation) => {
            validate_simulation_facts(simulation, position)
        }
        RealCrashLaneFacts::DmFlakey(dm_flakey) => validate_dm_flakey_facts(dm_flakey, position),
        RealCrashLaneFacts::PowerCut(power_cut) => validate_power_cut_facts(power_cut, position),
    }
}

fn validate_artifact_consistency(
    row: &RealCrashRunEvidence,
    position: usize,
) -> Result<(), RealCrashMatrixError> {
    let scan = row.read_only.after;
    let expected_logical_objects = if row.recovered.is_some() { 1 } else { 0 };
    if scan.logical_objects != expected_logical_objects {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "read_only.logical_objects",
            position,
        ));
    }
    if scan.temporary_files > 1 || scan.lock_directories > 1 {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "read_only.artifact_counts",
            position,
        ));
    }
    Ok(())
}

fn validate_row<'a>(
    canonical_versions: &'a [RealOsCanonicalVersion],
    canonical_oracle: &mut Option<RealOsCanonicalOracle<'a>>,
    row: &RealCrashRunEvidence,
    position: usize,
) -> Result<RealCrashRowReport, RealCrashMatrixError> {
    let Some(target_version) = row.write_class.target_index(canonical_versions.len()) else {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "canonical_versions",
            canonical_versions.len(),
        ));
    };
    if row.target_version != target_version {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::TargetMismatch,
            "target_version",
            position,
        ));
    }
    validate_lane_facts(row.facts, position)?;
    validate_artifact_consistency(row, position)?;
    let oracle_state = match canonical_oracle {
        Some(existing) => existing,
        None => {
            let initialized = RealOsCanonicalOracle::new(canonical_versions)
                .map_err(|source| RealCrashMatrixError::oracle_failure(position, source))?;
            canonical_oracle.insert(initialized)
        }
    };
    let oracle = oracle_state
        .evaluate(&RealOsFaultObservation {
            target_version: row.target_version,
            stage: row.stage,
            view: RealOsRecoveryView::DurableCrash,
            recovered: row.recovered.as_ref(),
            read_only: row.read_only,
            fence: row.fence,
        })
        .map_err(|source| RealCrashMatrixError::oracle_failure(position, source))?;
    Ok(RealCrashRowReport {
        lane: row.facts.lane(),
        filesystem: row.facts.filesystem(),
        write_class: row.write_class,
        stage: row.stage,
        target_version: row.target_version,
        oracle,
    })
}

fn host_identity(host: RealCrashHostFacts) -> ([u8; 48], [u8; 48], [u8; 48], [u8; 48]) {
    (
        host.hardware_manifest_digest,
        host.kernel_manifest_digest,
        host.filesystem_manifest_digest,
        host.mount_manifest_digest,
    )
}

fn validate_environment_consistency(
    rows: &[RealCrashRunEvidence],
) -> Result<(), RealCrashMatrixError> {
    let mut identities = BTreeMap::new();
    let mut filesystem_manifests = BTreeMap::new();
    let mut simulation_identity = None;
    for (position, row) in rows.iter().enumerate() {
        let (lane, filesystem, host) = match row.facts {
            RealCrashLaneFacts::Simulation(facts) => {
                if let Some(existing) = simulation_identity {
                    if existing != facts {
                        return Err(matrix_error(
                            RealCrashMatrixErrorKind::EnvironmentMismatch,
                            "simulation.identity",
                            position,
                        ));
                    }
                } else {
                    simulation_identity = Some(facts);
                }
                continue;
            }
            RealCrashLaneFacts::DmFlakey(facts) => {
                (RealCrashLane::DmFlakey, facts.host.filesystem, facts.host)
            }
            RealCrashLaneFacts::PowerCut(facts) => {
                (RealCrashLane::PowerCut, facts.host.filesystem, facts.host)
            }
        };
        let identity = host_identity(host);
        if let Some(existing) = identities.insert((lane, filesystem), identity)
            && existing != identity
        {
            return Err(matrix_error(
                RealCrashMatrixErrorKind::EnvironmentMismatch,
                "host.identity",
                position,
            ));
        }
        let manifest_key = (lane, host.filesystem_manifest_digest);
        if let Some(existing_filesystem) = filesystem_manifests.insert(manifest_key, filesystem)
            && existing_filesystem != filesystem
        {
            return Err(matrix_error(
                RealCrashMatrixErrorKind::EnvironmentMismatch,
                "host.filesystem_manifest_digest",
                position,
            ));
        }
    }
    Ok(())
}

/// Verifies the closed simulation and real crash matrices.
///
/// Every row is evaluated in durable-crash view. A directory-synced seal row
/// must recover the exact sealed canonical version, while rows in the
/// rename/directory-sync durability window may recover either complete side of
/// the atomic publication, never a torn or mixed object. Missing rows, extra
/// rows, substituted filesystems, simulated evidence in a real lane, uncertain
/// power/device facts, checker contradictions and oracle mismatches all refuse
/// before a permit exists.
pub fn verify_real_crash_matrix(
    input: &RealCrashMatrixInput,
) -> Result<RealCrashMatrixReport, RealCrashMatrixError> {
    if input.schema_version != REAL_CRASH_MATRIX_EVIDENCE_SCHEMA {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::WrongSchemaVersion,
            "schema_version",
            0,
        ));
    }
    if input.rows.len() > REAL_CRASH_TOTAL_ROWS {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::BoundExceeded,
            "rows",
            input.rows.len(),
        ));
    }
    if input.canonical_versions.len() < MIN_REAL_CRASH_CANONICAL_VERSIONS
        || input.canonical_versions.len() > MAX_REAL_OS_CANONICAL_VERSIONS
    {
        return Err(matrix_error(
            RealCrashMatrixErrorKind::MalformedInput,
            "canonical_versions",
            input.canonical_versions.len(),
        ));
    }

    let requirements = required_real_crash_rows();
    let mut seen = BTreeSet::new();
    let mut validated = BTreeMap::new();
    let mut canonical_oracle = None;
    for (position, row) in input.rows.iter().enumerate() {
        let key = evidence_key(row);
        if !seen.insert(key) {
            return Err(matrix_error(
                RealCrashMatrixErrorKind::DuplicateRow,
                "rows.key",
                position,
            ));
        }
        let report = validate_row(
            &input.canonical_versions,
            &mut canonical_oracle,
            row,
            position,
        )?;
        validated.insert(key, report);
    }
    for (ordinal, requirement) in requirements.iter().copied().enumerate() {
        if !seen.contains(&requirement.key()) {
            return Err(matrix_error(
                RealCrashMatrixErrorKind::MissingRow,
                "rows",
                ordinal,
            ));
        }
    }
    validate_environment_consistency(&input.rows)?;

    let mut rows = Vec::with_capacity(requirements.len());
    for (ordinal, requirement) in requirements.iter().copied().enumerate() {
        let Some(report) = validated.remove(&requirement.key()) else {
            return Err(matrix_error(
                RealCrashMatrixErrorKind::MissingRow,
                "rows",
                ordinal,
            ));
        };
        rows.push(report);
    }
    let simulation_rows = rows
        .iter()
        .filter(|row| row.lane == RealCrashLane::Simulation)
        .count();
    let dm_flakey_rows = rows
        .iter()
        .filter(|row| row.lane == RealCrashLane::DmFlakey)
        .count();
    let power_cut_rows = rows
        .iter()
        .filter(|row| row.lane == RealCrashLane::PowerCut)
        .count();
    let filesystem_configurations = rows
        .iter()
        .filter(|row| row.lane.real())
        .filter_map(|row| row.filesystem)
        .collect::<BTreeSet<_>>()
        .len();
    let permit = RealCrashEvidencePermit {
        boundary_rows: rows.len(),
        simulation_rows,
        dm_flakey_rows,
        power_cut_rows,
        filesystem_configurations,
    };
    Ok(RealCrashMatrixReport {
        schema: REAL_CRASH_MATRIX_SCHEMA,
        rows,
        permit,
    })
}

#[cfg(test)]
mod tests;
