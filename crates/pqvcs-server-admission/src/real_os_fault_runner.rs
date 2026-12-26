//! Sans-I/O crash oracle and evidence comparator for the real-OS fault runner (task 6.3).
//!
//! The runner executes the task-6.1 recorder through an actual filesystem adapter in a
//! separate operating-system process. This module owns the portable part of the verdict:
//! atomic publication may expose only the prior or candidate canonical version selected by
//! the §5.1 write boundary, the recovered object must be one exact canonical version with
//! its exact generation/fence metadata, read-only recovery must not mutate artifacts, and a
//! complete recovered record is checked by the task-6.2 history checker. It performs no
//! filesystem, process, clock or network I/O.

use crate::history_checker::{check_real_process_record, HistoryCheckOutcome};
use crate::real_process_recorder::{decode_real_process_history, RealProcessCompletion};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::storage::StorageObjectMetadata;

/// Maximum canonical object versions accepted in one runner comparison.
pub const MAX_REAL_OS_CANONICAL_VERSIONS: usize = 64;
/// Machine-readable schema label for real-OS fault-runner evidence.
pub const REAL_OS_FAULT_RUNNER_SCHEMA: &str = "pqvcs/real-os-fault-runner/v1";

/// Instrumented write boundary used by the real filesystem runner.
///
/// The first four stages are before the atomic rename. `Renamed` and
/// `OperationReturned` are after atomic publication but before the parent
/// directory synchronization that makes the new directory entry durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealOsWriteStage {
    /// The write operation has not acquired its mutation serialization point.
    BeforeLock,
    /// The mutation lock exists but neither temp bytes nor the target changed.
    LockAcquired,
    /// Temporary bytes were written but not yet synchronized.
    TempWritten,
    /// Temporary bytes were synchronized but not yet renamed.
    TempSynced,
    /// The temporary file was atomically renamed over the target.
    Renamed,
    /// The write operation returned; its parent directory has not yet been synchronized.
    OperationReturned,
    /// The parent directory synchronization returned.
    DirectorySynced,
}

impl RealOsWriteStage {
    /// Stable machine-readable stage label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeLock => "before-lock",
            Self::LockAcquired => "lock-acquired",
            Self::TempWritten => "temp-written",
            Self::TempSynced => "temp-synced",
            Self::Renamed => "renamed",
            Self::OperationReturned => "operation-returned",
            Self::DirectorySynced => "directory-synced",
        }
    }

    /// Parses a stable machine-readable stage label.
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "before-lock" => Some(Self::BeforeLock),
            "lock-acquired" => Some(Self::LockAcquired),
            "temp-written" => Some(Self::TempWritten),
            "temp-synced" => Some(Self::TempSynced),
            "renamed" => Some(Self::Renamed),
            "operation-returned" => Some(Self::OperationReturned),
            "directory-synced" => Some(Self::DirectorySynced),
            _ => None,
        }
    }

    const fn before_rename(self) -> bool {
        matches!(
            self,
            Self::BeforeLock | Self::LockAcquired | Self::TempWritten | Self::TempSynced
        )
    }
}

/// Observation view being qualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealOsRecoveryView {
    /// A process was killed and the same kernel continues to serve its volatile view.
    ProcessVolatile,
    /// A machine/storage crash is being evaluated against the §5.1 durability oracle.
    DurableCrash,
}

/// One canonical object version in write order.
///
/// Version zero is the initially created empty history. Each later version is
/// one successful compare-and-publish replacement. The metadata is the exact
/// compare-and-publish metadata a correct adapter exposes for that version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsCanonicalVersion {
    /// Exact object payload bytes visible through `StorageFs::read_at`.
    pub bytes: Vec<u8>,
    /// Exact generation/fence metadata for this version.
    pub metadata: StorageObjectMetadata,
}

/// Recovered logical object bytes and metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsRecoveredObject {
    /// Exact object payload bytes visible through read-only recovery.
    pub bytes: Vec<u8>,
    /// Recovered compare-and-publish metadata.
    pub metadata: StorageObjectMetadata,
}

/// Artifact counts observed by a read-only recursive scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RealOsArtifactObservation {
    /// Temporary files left by interrupted writes.
    pub temporary_files: u64,
    /// Mutation lock directories left by interrupted writes.
    pub lock_directories: u64,
    /// Logical objects in the storage namespace.
    pub logical_objects: u64,
    /// Logical-looking objects whose runner framing is corrupt.
    pub corrupt_objects: u64,
    /// Entries outside every runner-owned class.
    pub unexpected_entries: u64,
}

/// Read-only recovery evidence. `before` and `after` are whole-tree artifact
/// observations surrounding the recovery pass, not claims by the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealOsReadOnlyEvidence {
    /// Artifact scan before recovery.
    pub before: RealOsArtifactObservation,
    /// Artifact scan after recovery.
    pub after: RealOsArtifactObservation,
    /// Mutation probe through the read-only facade.
    pub mutation_probe_failure: Option<StorageFailure>,
}

/// Direct fence/comparison evidence exercised on the real filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealOsFenceEvidence {
    /// Failure returned by a writer holding pre-write metadata.
    pub stale_writer_failure: Option<StorageFailure>,
    /// Whether the object bytes after the stale-writer refusal equal the winning bytes.
    pub stale_writer_state_unchanged: bool,
    /// Failure returned by a write with the right generation and wrong fence.
    pub wrong_fence_failure: Option<StorageFailure>,
    /// Whether the object bytes after the wrong-fence refusal were unchanged.
    pub wrong_fence_state_unchanged: bool,
}

/// Comparator input for one recovered process/filesystem run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsFaultRunInput {
    /// Canonical versions in exact write order. Version zero is the initial object.
    pub versions: Vec<RealOsCanonicalVersion>,
    /// Version targeted by the write containing the selected crash boundary.
    pub target_version: usize,
    /// Selected write boundary.
    pub stage: RealOsWriteStage,
    /// Volatile-process or durable-crash oracle view.
    pub view: RealOsRecoveryView,
    /// Logical object recovered after the process exit, if any.
    pub recovered: Option<RealOsRecoveredObject>,
    /// Read-only recovery evidence. This is mandatory: a runner that cannot
    /// demonstrate mutation-free recovery does not qualify.
    pub read_only: RealOsReadOnlyEvidence,
    /// Direct fence evidence when this run exercises the fence lane.
    pub fence: Option<RealOsFenceEvidence>,
}

/// Borrowed per-row observation evaluated against a validated canonical sequence.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct RealOsFaultObservation<'a> {
    pub target_version: usize,
    pub stage: RealOsWriteStage,
    pub view: RealOsRecoveryView,
    pub recovered: Option<&'a RealOsRecoveredObject>,
    pub read_only: RealOsReadOnlyEvidence,
    pub fence: Option<RealOsFenceEvidence>,
}

/// Accepted real-OS crash-oracle comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealOsCrashOracleReport {
    /// Stable schema label.
    pub schema: &'static str,
    /// Canonical version index matched by the recovered object.
    pub recovered_version: usize,
    /// Number of recorder events in the recovered canonical record.
    pub recovered_events: usize,
    /// Completion statement in the recovered record, if it was sealed.
    pub completion: Option<RealProcessCompletion>,
    /// Task-6.2 checker outcome for the exact recovered canonical record.
    pub history_outcome: HistoryCheckOutcome,
}

/// Exact failure family for real-OS fault-runner evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RealOsFaultErrorKind {
    /// Canonical runner evidence is malformed or exceeds a closed bound.
    MalformedInput,
    /// A canonical sequence is not an exact recorder prefix sequence.
    NonCanonicalSequence,
    /// The recovered object is absent even though every allowed version exists.
    MissingObject,
    /// The recovered object exists even though the only allowed state is absence.
    UnexpectedObject,
    /// Recovered bytes are not one of the exact versions allowed by the oracle.
    OracleVersionMismatch,
    /// Recovered generation/fence metadata differs from the matched canonical version.
    MetadataMismatch,
    /// The read-only recovery pass mutated artifacts or failed its mutation probe.
    ReadOnlyViolation,
    /// Corrupt or unexpected entries escaped the runner-owned artifact classes.
    ArtifactViolation,
    /// Required generation/fence refusal evidence is absent, wrong, or mutating.
    FenceViolation,
    /// The exact recovered record is contradictory under the task-6.2 checker.
    HistoryContradiction,
}

impl RealOsFaultErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "real-os-fault/malformed-input",
            Self::NonCanonicalSequence => "real-os-fault/non-canonical-sequence",
            Self::MissingObject => "real-os-fault/missing-object",
            Self::UnexpectedObject => "real-os-fault/unexpected-object",
            Self::OracleVersionMismatch => "real-os-fault/oracle-version-mismatch",
            Self::MetadataMismatch => "real-os-fault/metadata-mismatch",
            Self::ReadOnlyViolation => "real-os-fault/read-only-violation",
            Self::ArtifactViolation => "real-os-fault/artifact-violation",
            Self::FenceViolation => "real-os-fault/fence-violation",
            Self::HistoryContradiction => "real-os-fault/history-contradiction",
        }
    }
}

/// Exact real-OS fault-runner refusal with stable field and position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealOsFaultError {
    /// Failure family.
    pub kind: RealOsFaultErrorKind,
    /// Responsible evidence field.
    pub field: &'static str,
    /// Version index, event position, or zero for run-level evidence.
    pub position: usize,
}

impl RealOsFaultError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    const fn new(kind: RealOsFaultErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }
}

impl_positioned_error!(RealOsFaultError, position, "{} at {} position {}");

fn malformed(field: &'static str, position: usize) -> RealOsFaultError {
    RealOsFaultError::new(RealOsFaultErrorKind::MalformedInput, field, position)
}

fn validate_canonical_sequence(
    versions: &[RealOsCanonicalVersion],
) -> Result<Vec<crate::real_process_recorder::RealProcessHistory>, RealOsFaultError> {
    if versions.is_empty() || versions.len() > MAX_REAL_OS_CANONICAL_VERSIONS {
        return Err(malformed("versions", versions.len()));
    }
    let mut records = Vec::with_capacity(versions.len());
    for (index, version) in versions.iter().enumerate() {
        if version.bytes.is_empty() {
            return Err(malformed("versions.bytes", index));
        }
        let record = decode_real_process_history(&version.bytes)
            .map_err(|_| malformed("versions.record", index))?;
        if index == 0 && (record.completion.is_some() || !record.events.is_empty()) {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions[0]",
                0,
            ));
        }
        records.push(record);
    }
    for index in 1..records.len() {
        let previous = records
            .get(index.wrapping_sub(1))
            .ok_or_else(|| malformed("versions", index))?;
        let current = records
            .get(index)
            .ok_or_else(|| malformed("versions", index))?;
        if current.metadata != previous.metadata || current.limits != previous.limits {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.metadata",
                index,
            ));
        }
        if current.events.len() < previous.events.len()
            || current.events.len().saturating_sub(previous.events.len()) > 1
            || !current.events.starts_with(previous.events.as_slice())
            || (previous.completion.is_some() && current.events.len() != previous.events.len())
        {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.events",
                index,
            ));
        }
        match (previous.completion, current.completion) {
            (None, None) | (None, Some(_)) | (Some(_), Some(_)) => {}
            (Some(_), None) => {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::NonCanonicalSequence,
                    "versions.completion",
                    index,
                ))
            }
        }
        if let (Some(left), Some(right)) = (previous.completion, current.completion)
            && left != right
        {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.completion",
                index,
            ));
        }
        let previous_metadata = versions
            .get(index.wrapping_sub(1))
            .map(|version| version.metadata)
            .ok_or_else(|| malformed("versions", index))?;
        let current_metadata = versions
            .get(index)
            .map(|version| version.metadata)
            .ok_or_else(|| malformed("versions", index))?;
        if current_metadata.generation != previous_metadata.generation.saturating_add(1)
            || current_metadata.fence <= previous_metadata.fence
        {
            return Err(RealOsFaultError::new(
                RealOsFaultErrorKind::NonCanonicalSequence,
                "versions.storage-metadata",
                index,
            ));
        }
    }
    Ok(records)
}

fn validate_read_only(evidence: RealOsReadOnlyEvidence) -> Result<(), RealOsFaultError> {
    if evidence.before != evidence.after {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::ReadOnlyViolation,
            "read_only.scan",
            0,
        ));
    }
    if evidence.mutation_probe_failure != Some(StorageFailure::PermissionDenied) {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::ReadOnlyViolation,
            "read_only.mutation_probe",
            0,
        ));
    }
    if evidence.after.corrupt_objects != 0 || evidence.after.unexpected_entries != 0 {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::ArtifactViolation,
            "read_only.artifacts",
            0,
        ));
    }
    Ok(())
}

fn validate_fence(evidence: RealOsFenceEvidence) -> Result<(), RealOsFaultError> {
    let stale_matches = matches!(
        evidence.stale_writer_failure,
        Some(StorageFailure::GenerationMismatch { .. } | StorageFailure::FenceMismatch { .. })
    );
    if !stale_matches || !evidence.stale_writer_state_unchanged {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::FenceViolation,
            "fence.stale_writer",
            0,
        ));
    }
    if !matches!(
        evidence.wrong_fence_failure,
        Some(StorageFailure::FenceMismatch { .. })
    ) || !evidence.wrong_fence_state_unchanged
    {
        return Err(RealOsFaultError::new(
            RealOsFaultErrorKind::FenceViolation,
            "fence.wrong_fence",
            0,
        ));
    }
    Ok(())
}

fn target_visibility(stage: RealOsWriteStage, view: RealOsRecoveryView) -> (bool, bool) {
    if stage.before_rename() {
        return (false, false);
    }
    match view {
        RealOsRecoveryView::ProcessVolatile => (true, true),
        RealOsRecoveryView::DurableCrash => {
            if stage == RealOsWriteStage::DirectorySynced {
                (true, true)
            } else {
                (false, true)
            }
        }
    }
}

impl<'a> RealOsFaultObservation<'a> {
    #[doc(hidden)]
    pub fn from_input(input: &'a RealOsFaultRunInput) -> Self {
        Self {
            target_version: input.target_version,
            stage: input.stage,
            view: input.view,
            recovered: input.recovered.as_ref(),
            read_only: input.read_only,
            fence: input.fence,
        }
    }
}

/// Compares one real-OS recovery observation with the §5.1 atomic-publication oracle.
///
/// In process-volatile view the atomic rename is deterministic: before it only the prior
/// version can be visible, and after it only the candidate can be visible. In durable-crash
/// view the window between rename and parent-directory synchronization may expose either
/// complete version, never a mixture or torn object. `INCONCLUSIVE` checker outcomes for
/// strict prefixes are valid crash evidence; a checker contradiction is not.
pub fn evaluate_real_os_fault_run(
    input: &RealOsFaultRunInput,
) -> Result<RealOsCrashOracleReport, RealOsFaultError> {
    evaluate_real_os_fault_run_parts(
        input.versions.as_slice(),
        &RealOsFaultObservation::from_input(input),
    )
}

/// Validated canonical sequence with per-version cached history checker outcomes.
#[derive(Debug)]
#[doc(hidden)]
pub struct RealOsCanonicalOracle<'a> {
    versions: &'a [RealOsCanonicalVersion],
    records: Vec<crate::real_process_recorder::RealProcessHistory>,
    history_outcomes: Vec<Option<Result<HistoryCheckOutcome, RealOsFaultError>>>,
}

impl<'a> RealOsCanonicalOracle<'a> {
    /// Validates and decodes the canonical sequence once for repeated row checks.
    #[doc(hidden)]
    pub fn new(versions: &'a [RealOsCanonicalVersion]) -> Result<Self, RealOsFaultError> {
        let records = validate_canonical_sequence(versions)?;
        let history_outcomes = vec![None; records.len()];
        Ok(Self {
            versions,
            records,
            history_outcomes,
        })
    }

    /// Evaluates one recovery observation reusing decoded records and cached history checks.
    #[doc(hidden)]
    pub fn evaluate(
        &mut self,
        input: &RealOsFaultObservation<'_>,
    ) -> Result<RealOsCrashOracleReport, RealOsFaultError> {
        if input.target_version >= self.versions.len() {
            return Err(malformed("target_version", input.target_version));
        }
        validate_read_only(input.read_only)?;
        if let Some(fence) = input.fence {
            validate_fence(fence)?;
        }

        let (minimum_target_visible, maximum_target_visible) =
            target_visibility(input.stage, input.view);
        let mut allowed = Vec::new();
        if minimum_target_visible {
            allowed.push(input.target_version);
        } else if input.target_version == 0 {
            allowed.push(usize::MAX);
        } else {
            allowed.push(input.target_version.wrapping_sub(1));
        }
        if maximum_target_visible && !allowed.contains(&input.target_version) {
            allowed.push(input.target_version);
        }

        let absence_allowed = allowed.contains(&usize::MAX);
        let object_version_allowed = allowed.iter().any(|index| *index != usize::MAX);
        let recovered_version = match input.recovered {
            None if absence_allowed => usize::MAX,
            None => {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::MissingObject,
                    "recovered",
                    input.target_version,
                ))
            }
            Some(_) if !object_version_allowed => {
                return Err(RealOsFaultError::new(
                    RealOsFaultErrorKind::UnexpectedObject,
                    "recovered",
                    input.target_version,
                ))
            }
            Some(recovered) => {
                let mut matched = None;
                for version_index in allowed.iter().copied().filter(|index| *index != usize::MAX) {
                    let Some(version) = self.versions.get(version_index) else {
                        return Err(malformed("versions", version_index));
                    };
                    if recovered.bytes == version.bytes {
                        matched = Some(version_index);
                        if recovered.metadata != version.metadata {
                            return Err(RealOsFaultError::new(
                                RealOsFaultErrorKind::MetadataMismatch,
                                "recovered.metadata",
                                version_index,
                            ));
                        }
                        break;
                    }
                }
                matched.ok_or_else(|| {
                    RealOsFaultError::new(
                        RealOsFaultErrorKind::OracleVersionMismatch,
                        "recovered.bytes",
                        input.target_version,
                    )
                })?
            }
        };

        if recovered_version == usize::MAX {
            return Ok(RealOsCrashOracleReport {
                schema: REAL_OS_FAULT_RUNNER_SCHEMA,
                recovered_version,
                recovered_events: 0,
                completion: None,
                history_outcome: HistoryCheckOutcome::Inconclusive(
                    crate::history_checker::HistoryInconclusive {
                        dimension:
                            crate::history_checker::HistoryInconclusiveDimension::CaptureIncomplete,
                        domain: None,
                        detail: "history object absent at crash boundary",
                        events_checked: 0,
                        operations_checked: 0,
                        pending_unknowns: Vec::new(),
                    },
                ),
            });
        }

        let record = self
            .records
            .get(recovered_version)
            .ok_or_else(|| malformed("versions", recovered_version))?;
        let slot = self
            .history_outcomes
            .get_mut(recovered_version)
            .ok_or_else(|| malformed("versions", recovered_version))?;
        let history_outcome = match slot {
            Some(cached) => cached.clone()?,
            None => {
                let computed = match check_real_process_record(
                    record,
                    crate::history_checker::HistoryCheckerLimits::interface_default(),
                ) {
                    Ok(HistoryCheckOutcome::Contradiction(_)) => Err(RealOsFaultError::new(
                        RealOsFaultErrorKind::HistoryContradiction,
                        "recovered.record",
                        recovered_version,
                    )),
                    Ok(outcome) => Ok(outcome),
                    Err(_) => Err(malformed("recovered.record", recovered_version)),
                };
                *slot = Some(computed.clone());
                computed?
            }
        };
        Ok(RealOsCrashOracleReport {
            schema: REAL_OS_FAULT_RUNNER_SCHEMA,
            recovered_version,
            recovered_events: record.events.len(),
            completion: record.completion,
            history_outcome,
        })
    }
}

/// Compares borrowed real-OS recovery evidence with the atomic-publication oracle.
pub(crate) fn evaluate_real_os_fault_run_parts(
    versions: &[RealOsCanonicalVersion],
    observation: &RealOsFaultObservation<'_>,
) -> Result<RealOsCrashOracleReport, RealOsFaultError> {
    RealOsCanonicalOracle::new(versions)?.evaluate(observation)
}
