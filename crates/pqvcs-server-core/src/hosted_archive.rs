//! Staged selected proof-set retention for the M6 hosted pilot.
//!
//! This reducer is sans-I/O. Its caller supplies the authenticated caller, an
//! already enrolled scope, explicit service time and a [`HostedArchiveStore`]
//! implementation. Proof bytes are verified with the M5 canonical reader before
//! any staging call. The mutation then stages one immutable archive package,
//! synchronizes and independently rereads it, publishes it with no replacement,
//! synchronizes its parent and rereads the published inventory before returning
//! acceptance. A post-publication failure is indeterminate and must be
//! reconciled before retrying.
//!
//! Logical service time is an input on every operation. Retention expiry is
//! pinned at intake, cancellation opens only the disclosed export/read window,
//! and deletion leaves a tombstone so restores cannot resurrect expired proof
//! bytes. The reducer never signs as a client, changes proof semantics or uses
//! diagnostic JSON as proof input.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;

use crate::change_proof::{
    evaluate_verified_with_objects, ProofEnvelope, ProofVerdict, RefusalCode,
};
use crate::error::StorageFailure;
use crate::hosted_enrollment::{EvidenceClass, HostedScope};
use crate::hosted_scope::{
    validate_proof_scope as validate_hosted_proof_scope, HostOutcome, HostedCaller,
    HostedOperation, HostedRequestId, HostedScopeService, ProofScopeValidationError,
};
use crate::offline_bundle::{
    read_change_proof_bundle, ChangeProofBundleIndex, OfflineBundleBudget, SliceBundleBytes,
};
use crate::rec_codec::{put_b, put_n, put_u64, Reader, RecordError};

/// Canonical immutable hosted archive package tag.
pub const ARCHIVE_PACKAGE_TAG: &[u8] = b"pqvcs/hosted-archive-package/v1\0";
/// Canonical immutable hosted export package tag.
pub const EXPORT_PACKAGE_TAG: &[u8] = b"pqvcs/hosted-archive-export/v1\0";
/// Input digest domain for archive intake idempotency.
const INTAKE_INPUT_TAG: &[u8] = b"pqvcs/hosted-archive/input/v1\0";
/// Input digest domain for export idempotency.
const EXPORT_INPUT_TAG: &[u8] = b"pqvcs/hosted-export/input/v1\0";
/// Canonical persisted archive reducer snapshot tag.
const STATE_SNAPSHOT_TAG: &[u8] = b"pqvcs/hosted-archive-state/v1\0";

/// Maximum aggregate object bytes in one archive request.
pub const MAX_ARCHIVE_REQUEST_BYTES: u64 = 16_777_216;
/// Maximum object descriptors in one selected proof set, including the proof.
pub const MAX_ARCHIVE_OBJECTS_PER_PROOF: usize = 512;
/// Maximum selected proofs in one export.
pub const MAX_SELECTED_PROOFS_PER_EXPORT: usize = 32;
/// Maximum aggregate object bytes in one export.
pub const MAX_EXPORT_AGGREGATE_BYTES: u64 = 67_108_864;
/// Maximum object descriptors in one export.
pub const MAX_EXPORT_OBJECTS: usize = 2_048;
/// Maximum indeterminate archive jobs outstanding in one scope.
pub const MAX_OUTSTANDING_ARCHIVE_JOBS: usize = 4;
/// Maximum bytes in a target, object name or object-root label.
pub const MAX_ARCHIVE_NAME_BYTES: usize = 4_096;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn u64_len(len: usize) -> Result<u64, HostedArchiveError> {
    u64::try_from(len).map_err(|_| HostedArchiveError::ResourceLimit("byte length"))
}

fn checked_u64_add(
    left: u64,
    right: u64,
    resource: &'static str,
) -> Result<u64, HostedArchiveError> {
    left.checked_add(right)
        .ok_or(HostedArchiveError::ResourceLimit(resource))
}

fn decode_archive_proof_bundle(
    proof_bytes: &[u8],
) -> Result<ChangeProofBundleIndex, HostedArchiveError> {
    let mut source = SliceBundleBytes::new(proof_bytes);
    read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|error| HostedArchiveError::ProofRefused(error.code()))
}

fn archive_proof_scope_matches(
    envelope: &ProofEnvelope,
    input: &ProofSetInput,
) -> Result<bool, HostedArchiveError> {
    if input.target != input.scope.target {
        return Ok(false);
    }
    match validate_hosted_proof_scope(envelope, &input.scope) {
        Ok(()) => Ok(true),
        Err(ProofScopeValidationError::Mismatch) => Ok(false),
        Err(ProofScopeValidationError::MalformedInput(what)) => {
            Err(HostedArchiveError::MalformedInput(what))
        }
    }
}

/// Caller-implemented staged archive storage. Implementations may be memory,
/// filesystem or object-store adapters, but every operation must be atomic at
/// the stated boundary and must not perform network proof lookup.
pub trait HostedArchiveStore: fmt::Debug {
    /// Stages the complete package beside its final subject.
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure>;
    /// Flushes the staged package bytes.
    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Independently reads the complete staged package.
    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Publishes the staged package only when the subject is absent.
    /// Returns `false` on a lost no-replace race.
    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure>;
    /// Synchronizes the parent namespace entry after publication.
    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Independently reads the complete published package.
    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Purges the package for an approved expiry deletion job.
    fn delete_package(
        &mut self,
        scope: &HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
}

/// Closed object type in a selected proof set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArchiveObjectKind {
    /// Canonical `.ocp` proof bytes.
    Proof,
    /// Canonical policy release evidence.
    Policy,
    /// Public agent-change warrant evidence.
    Warrant,
    /// Witness/publication evidence.
    WitnessEvidence,
    /// Git mapping observation.
    GitMapping,
    /// Read-only dependency object.
    Dependency,
    /// Labeled refusal report, never success-shaped proof bytes.
    RefusalReport,
}

impl ArchiveObjectKind {
    /// Stable numeric encoding used by adapter records.
    pub const fn code(self) -> u64 {
        match self {
            Self::Proof => 1,
            Self::Policy => 2,
            Self::Warrant => 3,
            Self::WitnessEvidence => 4,
            Self::GitMapping => 5,
            Self::Dependency => 6,
            Self::RefusalReport => 7,
        }
    }

    /// Decodes a stable numeric object-kind encoding.
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::Proof,
            2 => Self::Policy,
            3 => Self::Warrant,
            4 => Self::WitnessEvidence,
            5 => Self::GitMapping,
            6 => Self::Dependency,
            7 => Self::RefusalReport,
            _ => return None,
        })
    }
}

/// One non-proof object supplied by the client for explicit retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveObjectInput {
    /// Safe relative object name in strictly sorted order.
    pub name: String,
    /// Closed object kind.
    pub kind: ArchiveObjectKind,
    /// Enrollment evidence class disclosed for this object.
    pub class: EvidenceClass,
    /// Canonical object ID pinned by the proof or selection.
    pub object_id: [u8; 48],
    /// Exact object bytes; the ID must be their SHA-384 digest.
    pub bytes: Vec<u8>,
    /// Whether the object is inside the declared proof closure.
    pub in_declared_closure: bool,
}

/// Complete proof-set intake input. No clock or storage state is implicit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSetInput {
    /// Exact hosted repository/target scope.
    pub scope: HostedScope,
    /// Repository target bytes disclosed in the inventory.
    pub target: Vec<u8>,
    /// Safe relative proof object name.
    pub proof_name: String,
    /// Canonical `.ocp` proof bytes.
    pub proof_bytes: Vec<u8>,
    /// Additional selected closure objects in strictly ascending name order.
    pub objects: Vec<ArchiveObjectInput>,
    /// Explicit logical evaluation time used for proof verification.
    pub evaluation_time_ms: Option<u64>,
    /// Explicit read-only object-root names needed to reproduce verification.
    pub object_roots: Vec<String>,
}

/// One disclosed archive item in the pre-upload preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePreviewItem {
    /// Safe relative object name.
    pub name: String,
    /// Closed object kind.
    pub kind: ArchiveObjectKind,
    /// Disclosed evidence class.
    pub class: EvidenceClass,
    /// SHA-384 content identifier.
    pub object_id: [u8; 48],
    /// Exact byte length.
    pub byte_len: u64,
    /// Whether this item is inside the declared closure.
    pub in_declared_closure: bool,
}

/// Pre-upload disclosure of names, classes, IDs and content exposure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePreview {
    /// Proof and dependency items in canonical name order.
    pub items: Vec<ArchivePreviewItem>,
    /// Aggregate object bytes that would be uploaded.
    pub aggregate_bytes: u64,
}

/// Builds the deterministic pre-upload disclosure without mutating state.
pub fn preview_proof_set(input: &ProofSetInput) -> Result<ArchivePreview, HostedArchiveError> {
    validate_target(&input.target)?;
    validate_name(&input.proof_name)?;
    let mut source = SliceBundleBytes::new(&input.proof_bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|error| HostedArchiveError::ProofRefused(error.code()))?;
    let closure_roots = crate::change_proof::checked_object_closure_roots(&bundle.envelope)
        .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
    let mut items = Vec::new();
    items.push(ArchivePreviewItem {
        name: input.proof_name.clone(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: sha384(&input.proof_bytes),
        byte_len: u64_len(input.proof_bytes.len())?,
        in_declared_closure: true,
    });
    for object in &input.objects {
        validate_name(&object.name)?;
        items.push(ArchivePreviewItem {
            name: object.name.clone(),
            kind: object.kind,
            class: object.class,
            object_id: object.object_id,
            byte_len: u64_len(object.bytes.len())?,
            in_declared_closure: closure_roots.contains(&object.object_id),
        });
    }
    let aggregate_bytes = items.iter().try_fold(0_u64, |total, item| {
        checked_u64_add(total, item.byte_len, "archive request bytes")
    })?;
    Ok(ArchivePreview {
        items,
        aggregate_bytes,
    })
}

/// Successful archive retention receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReceipt {
    /// SHA-384 proof identity.
    pub proof_id: [u8; 48],
    /// M5 proof envelope digest.
    pub proof_digest: [u8; 48],
    /// Scope-local inventory revision.
    pub inventory_revision: u64,
    /// Digest of the immutable archive package.
    pub package_digest: [u8; 48],
    /// Inclusive logical expiry time pinned at intake.
    pub expires_at_ms: u64,
}

/// Retained object returned by scoped reads and exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedObject {
    /// Safe relative object name.
    pub name: String,
    /// Closed object kind.
    pub kind: ArchiveObjectKind,
    /// Disclosed evidence class.
    pub class: EvidenceClass,
    /// SHA-384 content identifier.
    pub object_id: [u8; 48],
    /// Exact object bytes.
    pub bytes: Vec<u8>,
}

/// Complete retained proof-set projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedProofSet {
    /// Exact hosted scope.
    pub scope: HostedScope,
    /// Repository target bytes.
    pub target: Vec<u8>,
    /// SHA-384 proof identity.
    pub proof_id: [u8; 48],
    /// M5 proof envelope digest.
    pub proof_digest: [u8; 48],
    /// Intake inventory revision.
    pub inventory_revision: u64,
    /// Logical intake time.
    pub intake_time_ms: u64,
    /// Inclusive expiry time.
    pub expires_at_ms: u64,
    /// Explicit proof evaluation time.
    pub evaluation_time_ms: Option<u64>,
    /// Explicit verification object roots.
    pub object_roots: Vec<String>,
    /// Proof and dependencies in sorted name order.
    pub objects: Vec<ArchivedObject>,
}

/// Successful export receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReceipt {
    /// Frozen scope-local export inventory revision.
    pub export_revision: u64,
    /// Sorted selected proof IDs.
    pub proof_ids: Vec<[u8; 48]>,
    /// Aggregate bytes in the frozen export package.
    pub aggregate_bytes: u64,
    /// Total object descriptors in the package.
    pub object_count: usize,
    /// SHA-384 digest of the exact export bytes.
    pub export_digest: [u8; 48],
}

/// Frozen export artifact returned by a download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportArtifact {
    /// Export receipt.
    pub receipt: ExportReceipt,
    /// Canonical immutable export package bytes.
    pub bytes: Vec<u8>,
}

/// One proof set decoded from an export package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedProofSet {
    /// Exact hosted scope.
    pub scope: HostedScope,
    /// Repository target bytes.
    pub target: Vec<u8>,
    /// Proof identity.
    pub proof_id: [u8; 48],
    /// M5 proof envelope digest.
    pub proof_digest: [u8; 48],
    /// Explicit proof evaluation time.
    pub evaluation_time_ms: Option<u64>,
    /// Explicit verification object roots.
    pub object_roots: Vec<String>,
    /// Proof and dependencies in sorted name order.
    pub objects: Vec<ArchivedObject>,
}

/// Decoded immutable export inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedExport {
    /// Frozen export revision.
    pub export_revision: u64,
    /// Sorted selected proof IDs.
    pub proof_ids: Vec<[u8; 48]>,
    /// Frozen proof sets in proof-ID order.
    pub proof_sets: Vec<ExportedProofSet>,
}

/// Cancellation receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancellationReceipt {
    /// Logical cancellation time.
    pub cancelled_at_ms: u64,
    /// Inclusive end of the disclosed export/read window.
    pub export_cutoff_ms: u64,
}

/// Expiry deletion report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionReport {
    /// Proof IDs purged by this job.
    pub purged_proof_ids: Vec<[u8; 48]>,
    /// Export artifacts purged because they contained expired bytes.
    pub purged_exports: usize,
}

/// Restore report. Expired entries remain inaccessible even when present in a
/// pre-expiry backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveRestoreReport {
    /// Entries in the restored backup.
    pub restored_entries: usize,
    /// Entries already expired at the supplied logical restore time.
    pub expired_entries: usize,
    /// Deletion tombstones preserved across the restore.
    pub deletion_markers_preserved: usize,
}

/// Hosted archive error. These are malformed-input, proof, storage or resource
/// failures; service outcomes use [`HostOutcome`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedArchiveError {
    /// Input shape, safe-name, ordering or disclosure rule was violated.
    MalformedInput(&'static str),
    /// A fixed fixture/protocol budget was exceeded.
    ResourceLimit(&'static str),
    /// Canonical proof decoding or semantic verification failed.
    ProofRefused(&'static str),
    /// Proof verification was incomplete rather than accepted.
    ProofIncomplete,
    /// Canonical archive/export record decoding failed.
    Record(RecordError),
    /// Caller-supplied archive store failed.
    Store(StorageFailure),
    /// A backup cannot be restored without violating expiry ordering.
    Restore(&'static str),
}

impl HostedArchiveError {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_HOSTED_ARCHIVE_MALFORMED",
            Self::ResourceLimit(_) => "ERR_RESOURCE_LIMIT",
            Self::ProofRefused(code) => code,
            Self::ProofIncomplete => "ERR_PCC_MISSING_OBJECT",
            Self::Record(error) => error.kind.code(),
            Self::Store(failure) => failure.code(),
            Self::Restore(_) => "ERR_HOSTED_ARCHIVE_RESTORE",
        }
    }
}

impl fmt::Display for HostedArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) => write!(f, "malformed hosted archive input: {field}"),
            Self::ResourceLimit(resource) => write!(f, "hosted archive resource limit: {resource}"),
            Self::ProofRefused(code) => write!(f, "proof verification refused: {code}"),
            Self::ProofIncomplete => f.write_str("proof verification is incomplete"),
            Self::Record(error) => error.fmt(f),
            Self::Store(failure) => failure.fmt(f),
            Self::Restore(message) => write!(f, "hosted archive restore refused: {message}"),
        }
    }
}

impl std::error::Error for HostedArchiveError {}

impl From<RecordError> for HostedArchiveError {
    fn from(value: RecordError) -> Self {
        Self::Record(value)
    }
}

impl From<StorageFailure> for HostedArchiveError {
    fn from(value: StorageFailure) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryState {
    Pending,
    Stored,
}

#[derive(Debug, Clone)]
struct ArchiveEntry {
    proof: ArchivedProofSet,
    input_digest: [u8; 48],
    package_digest: [u8; 48],
    package_len: u64,
    receipt: ArchiveReceipt,
    state: EntryState,
}

#[derive(Debug, Clone)]
enum IntakeRecord {
    Completed {
        input_digest: [u8; 48],
        receipt: ArchiveReceipt,
    },
    Pending {
        input_digest: [u8; 48],
        proof_id: [u8; 48],
    },
}

#[derive(Debug, Clone)]
struct ExportRecord {
    input_digest: [u8; 48],
    artifact: ExportArtifact,
}

#[derive(Debug, Clone, Copy)]
struct CancellationState {
    cancelled_at_ms: u64,
    export_cutoff_ms: u64,
}

#[derive(Debug, Clone)]
struct DeletionMarker {
    expires_at_ms: u64,
    deleted_at_ms: u64,
}

/// Sans-I/O hosted archive reducer. Clone it to take a deterministic backup;
/// restore through [`Self::restore_from_snapshot`] rather than assignment so
/// expiry and deletion tombstones are reapplied before service resumes.
#[derive(Debug, Clone, Default)]
pub struct HostedArchiveService {
    intakes: BTreeMap<(HostedScope, Vec<u8>), IntakeRecord>,
    entries: BTreeMap<(HostedScope, [u8; 48]), ArchiveEntry>,
    exports: BTreeMap<(HostedScope, Vec<u8>), ExportRecord>,
    cancellations: BTreeMap<HostedScope, CancellationState>,
    deletion_markers: BTreeMap<(HostedScope, [u8; 48]), DeletionMarker>,
    inventory_revisions: BTreeMap<HostedScope, u64>,
    mutation_counts: BTreeMap<HostedScope, u64>,
    audit: Vec<String>,
}

impl HostedArchiveService {
    /// Constructs an empty reducer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Scoped mutation count exposed for fixture audit comparison.
    pub fn mutation_count(&self, scope: &HostedScope) -> u64 {
        self.mutation_counts.get(scope).copied().unwrap_or(0)
    }

    /// Metadata-only audit operation names in deterministic order.
    pub fn audit_operations(&self) -> &[String] {
        &self.audit
    }

    fn next_revision(&mut self, scope: &HostedScope) -> u64 {
        let next = self
            .inventory_revisions
            .get(scope)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.inventory_revisions.insert(scope.clone(), next);
        next
    }

    fn record_mutation(&mut self, scope: &HostedScope, operation: &'static str) {
        self.mutation_counts
            .entry(scope.clone())
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
        self.audit.push(operation.to_owned());
    }

    fn cancellation_cutoff(&self, scope: &HostedScope, now_ms: u64) -> Option<u64> {
        self.cancellations.get(scope).and_then(|state| {
            if now_ms > state.export_cutoff_ms {
                Some(state.export_cutoff_ms)
            } else {
                None
            }
        })
    }

    fn cancelled(&self, scope: &HostedScope, now_ms: u64) -> bool {
        self.cancellations
            .get(scope)
            .is_some_and(|state| now_ms >= state.cancelled_at_ms)
    }

    fn marker_expired(&self, scope: &HostedScope, proof_id: &[u8; 48]) -> bool {
        self.deletion_markers
            .contains_key(&(scope.clone(), *proof_id))
    }

    fn entry_expired(entry: &ArchiveEntry, now_ms: u64) -> bool {
        now_ms > entry.proof.expires_at_ms
    }

    /// Length of the immutable staged archive package for a stored proof, when
    /// present. This is metadata-only audit state, not proof evidence.
    pub fn archived_package_len(&self, scope: &HostedScope, proof_id: [u8; 48]) -> Option<u64> {
        self.entries
            .get(&(scope.clone(), proof_id))
            .map(|entry| entry.package_len)
    }

    /// Expiry and deletion times preserved in a deletion tombstone.
    pub fn deletion_marker_times(
        &self,
        scope: &HostedScope,
        proof_id: [u8; 48],
    ) -> Option<(u64, u64)> {
        self.deletion_markers
            .get(&(scope.clone(), proof_id))
            .map(|marker| (marker.expires_at_ms, marker.deleted_at_ms))
    }

    /// Retains a verified proof set through the complete staged publication
    /// lifecycle. `now_ms` is the logical service clock and is never read here.
    pub fn retain_proof_set(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        input: &ProofSetInput,
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ArchiveReceipt>, HostedArchiveError> {
        let scope = &input.scope;
        if !scope_service.authorized(caller, scope, HostedOperation::WriteEvidence)
            || self.cancelled(scope, now_ms)
        {
            return Ok(HostOutcome::DenyScope);
        }
        validate_target(&input.target)?;
        let bundle = decode_archive_proof_bundle(&input.proof_bytes)?;
        if !archive_proof_scope_matches(&bundle.envelope, input)? {
            return Ok(HostOutcome::DenyScope);
        }
        let input_digest = intake_input_digest(input)?;
        let proof_id = sha384(&input.proof_bytes);
        if self.marker_expired(scope, &proof_id) {
            return Ok(HostOutcome::RetentionExpired);
        }
        let intake_key = (scope.clone(), request_id.as_bytes().to_vec());
        match self.intakes.get(&intake_key) {
            Some(IntakeRecord::Completed {
                input_digest: existing,
                receipt,
            }) if *existing == input_digest => {
                return if now_ms > receipt.expires_at_ms {
                    Ok(HostOutcome::RetentionExpired)
                } else {
                    Ok(HostOutcome::InertRetry(receipt.clone()))
                };
            }
            Some(IntakeRecord::Pending {
                input_digest: existing,
                ..
            }) if *existing == input_digest => return Ok(HostOutcome::Indeterminate),
            Some(_) => return Ok(HostOutcome::Conflict),
            None => {}
        }
        if let Some(existing) = self.entries.get(&(scope.clone(), proof_id)) {
            return if existing.input_digest == input_digest {
                if Self::entry_expired(existing, now_ms) {
                    Ok(HostOutcome::RetentionExpired)
                } else if existing.state == EntryState::Pending {
                    Ok(HostOutcome::Indeterminate)
                } else {
                    Ok(HostOutcome::InertRetry(existing.receipt.clone()))
                }
            } else {
                Ok(HostOutcome::Conflict)
            };
        }
        let pending_count = self
            .entries
            .values()
            .filter(|entry| entry.proof.scope == *scope && entry.state == EntryState::Pending)
            .count();
        if pending_count >= MAX_OUTSTANDING_ARCHIVE_JOBS {
            return Err(HostedArchiveError::ResourceLimit(
                "outstanding archive jobs",
            ));
        }

        let mut prepared = match prepare_proof_set(input, now_ms, scope_service, &bundle)? {
            ProofSetPreparation::Ready(prepared) => *prepared,
            ProofSetPreparation::DenyScope => return Ok(HostOutcome::DenyScope),
        };
        let revision = self.next_revision(scope);
        prepared.inventory_revision = revision;
        let package = encode_archive_package(&prepared)?;
        let package_digest = sha384(&package);
        let package_len = u64_len(package.len())?;
        let mut post_publish = false;
        let outcome = (|| {
            store.stage_package(scope, &proof_id, &package)?;
            store.sync_staged_package(scope, &proof_id)?;
            let staged = store.read_staged_package(scope, &proof_id)?;
            if sha384(&staged) != package_digest {
                return Err(StorageFailure::Corrupted);
            }
            post_publish = true;
            let published = store.publish_package_no_replace(scope, &proof_id, &package)?;
            post_publish = published;
            if !published {
                return Err(StorageFailure::AlreadyExists);
            }
            store.sync_package_parent(scope, &proof_id)?;
            let published_bytes = store.read_published_package(scope, &proof_id)?;
            if sha384(&published_bytes) != package_digest {
                return Err(StorageFailure::Corrupted);
            }
            Ok(())
        })();

        let receipt = ArchiveReceipt {
            proof_id,
            proof_digest: prepared.proof_digest,
            inventory_revision: revision,
            package_digest,
            expires_at_ms: prepared.expires_at_ms,
        };
        match outcome {
            Ok(()) => {
                let entry = ArchiveEntry {
                    proof: prepared,
                    input_digest,
                    package_digest,
                    package_len,
                    receipt: receipt.clone(),
                    state: EntryState::Stored,
                };
                self.entries.insert((scope.clone(), proof_id), entry);
                self.intakes.insert(
                    intake_key,
                    IntakeRecord::Completed {
                        input_digest,
                        receipt: receipt.clone(),
                    },
                );
                self.record_mutation(scope, "archive-retain");
                Ok(HostOutcome::Accepted(receipt))
            }
            Err(StorageFailure::AlreadyExists) => Ok(HostOutcome::Conflict),
            Err(_failure) if post_publish => {
                let entry = ArchiveEntry {
                    proof: prepared,
                    input_digest,
                    package_digest,
                    package_len,
                    receipt,
                    state: EntryState::Pending,
                };
                self.entries.insert((scope.clone(), proof_id), entry);
                self.intakes.insert(
                    intake_key,
                    IntakeRecord::Pending {
                        input_digest,
                        proof_id,
                    },
                );
                Ok(HostOutcome::Indeterminate)
            }
            Err(_) => Ok(HostOutcome::Unavailable),
        }
    }

    /// Reconciles a post-publication indeterminate archive. The parent entry
    /// must synchronize, then the package must be reread and match its pinned
    /// digest before the entry becomes readable.
    pub fn reconcile_archive(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        proof_id: [u8; 48],
        now_ms: u64,
        scope_service: &HostedScopeService,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<HostOutcome<ArchiveReceipt>, HostedArchiveError> {
        if !scope_service.authorized(caller, scope, HostedOperation::WriteEvidence)
            || self.cancellation_cutoff(scope, now_ms).is_some()
        {
            return Ok(HostOutcome::DenyScope);
        }
        if self.marker_expired(scope, &proof_id) {
            return Ok(HostOutcome::RetentionExpired);
        }
        let key = (scope.clone(), proof_id);
        let Some(entry) = self.entries.get(&key) else {
            return Ok(HostOutcome::Incomplete);
        };
        if Self::entry_expired(entry, now_ms) {
            return Ok(HostOutcome::RetentionExpired);
        }
        if entry.state == EntryState::Stored {
            return Ok(HostOutcome::InertRetry(entry.receipt.clone()));
        }
        if store.sync_package_parent(scope, &proof_id).is_err() {
            return Ok(HostOutcome::Indeterminate);
        }
        let bytes = match store.read_published_package(scope, &proof_id) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(HostOutcome::Indeterminate),
        };
        if sha384(&bytes) != entry.package_digest {
            return Ok(HostOutcome::Indeterminate);
        }
        let receipt = entry.receipt.clone();
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.state = EntryState::Stored;
        }
        for ((intake_scope, _), record) in self.intakes.iter_mut() {
            if intake_scope == scope {
                if let IntakeRecord::Pending {
                    input_digest,
                    proof_id: pending_proof,
                } = record
                {
                    if *pending_proof == proof_id {
                        *record = IntakeRecord::Completed {
                            input_digest: *input_digest,
                            receipt: receipt.clone(),
                        };
                    }
                }
            }
        }
        self.record_mutation(scope, "archive-reconcile");
        Ok(HostOutcome::Accepted(receipt))
    }

    /// Reads a stored proof set only after scoped authorization, cancellation
    /// cutoff and expiry checks.
    pub fn read_proof_set(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        proof_id: [u8; 48],
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> HostOutcome<ArchivedProofSet> {
        if !scope_service.authorized(caller, scope, HostedOperation::ReadEvidence)
            || self.cancellation_cutoff(scope, now_ms).is_some()
        {
            return HostOutcome::DenyScope;
        }
        if self.marker_expired(scope, &proof_id) {
            return HostOutcome::RetentionExpired;
        }
        let Some(entry) = self.entries.get(&(scope.clone(), proof_id)) else {
            return HostOutcome::Incomplete;
        };
        if Self::entry_expired(entry, now_ms) {
            return HostOutcome::RetentionExpired;
        }
        if entry.state == EntryState::Pending {
            return HostOutcome::Indeterminate;
        }
        HostOutcome::Accepted(entry.proof.clone())
    }

    /// Creates a frozen immutable export inventory for selected proof IDs.
    pub fn create_export(
        &mut self,
        caller: HostedCaller,
        request_id: &HostedRequestId,
        scope: &HostedScope,
        proof_ids: &BTreeSet<[u8; 48]>,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<ExportArtifact>, HostedArchiveError> {
        if !scope_service.authorized(caller, scope, HostedOperation::ExportEvidence)
            || self.cancelled(scope, now_ms)
        {
            return Ok(HostOutcome::DenyScope);
        }
        if proof_ids.is_empty() || proof_ids.len() > MAX_SELECTED_PROOFS_PER_EXPORT {
            return Err(HostedArchiveError::ResourceLimit(
                "selected proofs per export",
            ));
        }
        let input_digest = export_input_digest(scope, proof_ids)?;
        let key = (scope.clone(), request_id.as_bytes().to_vec());
        let mut sets = Vec::new();
        let mut aggregate_bytes = 0_u64;
        let mut object_count = 0_usize;
        let mut portable_names = BTreeSet::new();
        for proof_id in proof_ids {
            if self.marker_expired(scope, proof_id) {
                return Ok(HostOutcome::RetentionExpired);
            }
            let Some(entry) = self.entries.get(&(scope.clone(), *proof_id)) else {
                return Ok(HostOutcome::Incomplete);
            };
            if Self::entry_expired(entry, now_ms) {
                return Ok(HostOutcome::RetentionExpired);
            }
            if entry.state == EntryState::Pending {
                return Ok(HostOutcome::Indeterminate);
            }
            if object_closure_incomplete(&entry.proof.objects)? {
                return Ok(HostOutcome::Incomplete);
            }
            object_count = object_count
                .checked_add(entry.proof.objects.len())
                .ok_or(HostedArchiveError::ResourceLimit("export object count"))?;
            for object in &entry.proof.objects {
                if !portable_names.insert(object.name.to_ascii_lowercase()) {
                    return Err(HostedArchiveError::MalformedInput("duplicate object name"));
                }
                aggregate_bytes = checked_u64_add(
                    aggregate_bytes,
                    u64_len(object.bytes.len())?,
                    "export aggregate bytes",
                )?;
            }
            sets.push(entry.proof.clone());
        }
        if let Some(record) = self.exports.get(&key) {
            return if record.input_digest == input_digest {
                Ok(HostOutcome::InertRetry(record.artifact.clone()))
            } else {
                Ok(HostOutcome::Conflict)
            };
        }
        if object_count > MAX_EXPORT_OBJECTS {
            return Err(HostedArchiveError::ResourceLimit("export object count"));
        }
        if aggregate_bytes > MAX_EXPORT_AGGREGATE_BYTES {
            return Err(HostedArchiveError::ResourceLimit("export aggregate bytes"));
        }
        let revision = self.next_revision(scope);
        let bytes = encode_export_package(revision, &sets)?;
        let receipt = ExportReceipt {
            export_revision: revision,
            proof_ids: proof_ids.iter().copied().collect(),
            aggregate_bytes,
            object_count,
            export_digest: sha384(&bytes),
        };
        let artifact = ExportArtifact { receipt, bytes };
        self.exports.insert(
            key,
            ExportRecord {
                input_digest,
                artifact: artifact.clone(),
            },
        );
        self.record_mutation(scope, "archive-export");
        Ok(HostOutcome::Accepted(artifact))
    }

    /// Downloads a frozen export. Grants, cancellation cutoff and expiry are
    /// rechecked on every download, including exact retries.
    pub fn download_export(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> HostOutcome<ExportArtifact> {
        if !scope_service.authorized(caller, scope, HostedOperation::ExportEvidence)
            || self.cancellation_cutoff(scope, now_ms).is_some()
        {
            return HostOutcome::DenyScope;
        }
        let key = (scope.clone(), request_id.as_bytes().to_vec());
        let Some(record) = self.exports.get(&key) else {
            return HostOutcome::Incomplete;
        };
        for proof_id in &record.artifact.receipt.proof_ids {
            if self.marker_expired(scope, proof_id) {
                return HostOutcome::RetentionExpired;
            }
            if let Some(entry) = self.entries.get(&(scope.clone(), *proof_id)) {
                if Self::entry_expired(entry, now_ms) {
                    return HostOutcome::RetentionExpired;
                }
            }
        }
        HostOutcome::InertRetry(record.artifact.clone())
    }

    /// Cancels paid hosted evidence work while preserving only the disclosed
    /// post-cancellation export/read window.
    pub fn cancel_service(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        now_ms: u64,
        scope_service: &HostedScopeService,
    ) -> Result<HostOutcome<CancellationReceipt>, HostedArchiveError> {
        if !scope_service.authorized(caller, scope, HostedOperation::ChangeRetention) {
            return Ok(HostOutcome::DenyScope);
        }
        if let Some(existing) = self.cancellations.get(scope) {
            let receipt = CancellationReceipt {
                cancelled_at_ms: existing.cancelled_at_ms,
                export_cutoff_ms: existing.export_cutoff_ms,
            };
            return Ok(HostOutcome::InertRetry(receipt));
        }
        let terms = scope_service
            .retention_terms(scope)
            .ok_or(HostedArchiveError::MalformedInput("retention terms"))?;
        let cutoff = now_ms.checked_add(terms.cancellation_export_ms).ok_or(
            HostedArchiveError::ResourceLimit("cancellation export cutoff"),
        )?;
        let state = CancellationState {
            cancelled_at_ms: now_ms,
            export_cutoff_ms: cutoff,
        };
        self.cancellations.insert(scope.clone(), state);
        self.record_mutation(scope, "archive-cancel");
        Ok(HostOutcome::Accepted(CancellationReceipt {
            cancelled_at_ms: now_ms,
            export_cutoff_ms: cutoff,
        }))
    }

    /// Runs the service-owner expiry deletion job at explicit logical time.
    /// Expiry is inclusive: exactly `expires_at_ms` is still readable, while
    /// one millisecond later is expired.
    pub fn run_deletion_job(
        &mut self,
        scope: &HostedScope,
        now_ms: u64,
        store: &mut dyn HostedArchiveStore,
    ) -> Result<DeletionReport, HostedArchiveError> {
        let expired = self
            .entries
            .iter()
            .filter(|((entry_scope, _), entry)| {
                entry_scope == scope && Self::entry_expired(entry, now_ms)
            })
            .map(|((_, proof_id), entry)| (*proof_id, entry.proof.expires_at_ms))
            .collect::<Vec<_>>();
        let mut purged = Vec::new();
        for (proof_id, expires_at_ms) in expired {
            store.delete_package(scope, &proof_id)?;
            self.entries.remove(&(scope.clone(), proof_id));
            self.deletion_markers.insert(
                (scope.clone(), proof_id),
                DeletionMarker {
                    expires_at_ms,
                    deleted_at_ms: now_ms,
                },
            );
            purged.push(proof_id);
        }
        let before_exports = self.exports.len();
        if !purged.is_empty() {
            self.exports.retain(|(export_scope, _), record| {
                export_scope != scope
                    || !record
                        .artifact
                        .receipt
                        .proof_ids
                        .iter()
                        .any(|proof_id| purged.contains(proof_id))
            });
        }
        let purged_exports = before_exports.saturating_sub(self.exports.len());
        if !purged.is_empty() {
            self.record_mutation(scope, "archive-expiry-delete");
        }
        Ok(DeletionReport {
            purged_proof_ids: purged,
            purged_exports,
        })
    }

    /// Restores a cloned backup while preserving every current deletion
    /// tombstone and cancellation fact. Expiry is evaluated before the restored
    /// service can serve data; inconsistent retention pins fail closed.
    pub fn restore_from_snapshot(
        &mut self,
        mut backup: Self,
        now_ms: u64,
    ) -> Result<ArchiveRestoreReport, HostedArchiveError> {
        for entry in backup.entries.values() {
            let expected = entry
                .proof
                .intake_time_ms
                .checked_add(entry.proof.retention_ms())
                .ok_or(HostedArchiveError::Restore("retention overflow"))?;
            if expected != entry.proof.expires_at_ms {
                return Err(HostedArchiveError::Restore("expiry pin mismatch"));
            }
        }
        let current_markers = self.deletion_markers.clone();
        let current_cancellations = self.cancellations.clone();
        for (key, marker) in current_markers {
            backup.deletion_markers.entry(key).or_insert(marker);
        }
        for (scope, cancellation) in current_cancellations {
            backup.cancellations.entry(scope).or_insert(cancellation);
        }
        let restored_entries = backup.entries.len();
        let expired_entries = backup
            .entries
            .values()
            .filter(|entry| Self::entry_expired(entry, now_ms))
            .count();
        let deletion_markers_preserved = backup.deletion_markers.len();
        *self = backup;
        Ok(ArchiveRestoreReport {
            restored_entries,
            expired_entries,
            deletion_markers_preserved,
        })
    }

    /// Encodes the complete reducer state in a deterministic bounded record.
    /// The byte format is authoritative adapter state; it is not proof evidence
    /// and is never accepted as a substitute for verification of archived PCCs.
    pub fn encode_state_snapshot(&self) -> Result<Vec<u8>, HostedArchiveError> {
        encode_state_snapshot(self)
    }

    /// Decodes a complete reducer snapshot. Every map key is unique, package
    /// digests and inventory facts are recomputed, and export inventory is
    /// strictly decoded before the state can be used.
    pub fn decode_state_snapshot(bytes: &[u8]) -> Result<Self, HostedArchiveError> {
        decode_state_snapshot(bytes)
    }
}

impl ArchivedProofSet {
    fn retention_ms(&self) -> u64 {
        self.expires_at_ms.saturating_sub(self.intake_time_ms)
    }
}

fn validate_target(target: &[u8]) -> Result<(), HostedArchiveError> {
    if target.is_empty() || target.len() > MAX_ARCHIVE_NAME_BYTES {
        Err(HostedArchiveError::MalformedInput("repository target"))
    } else {
        Ok(())
    }
}

fn validate_name(name: &str) -> Result<(), HostedArchiveError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_ARCHIVE_NAME_BYTES
        || bytes.contains(&0)
        || name.starts_with('/')
        || name.ends_with('/')
    {
        return Err(HostedArchiveError::MalformedInput("object name"));
    }
    for segment in name.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > 255
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(HostedArchiveError::MalformedInput("object name"));
        }
    }
    Ok(())
}

fn validate_names_sorted(input: &ProofSetInput) -> Result<(), HostedArchiveError> {
    validate_name(&input.proof_name)?;
    let mut previous: Option<&str> = None;
    let mut portable_names = BTreeSet::new();
    portable_names.insert(input.proof_name.to_ascii_lowercase());
    for object in &input.objects {
        validate_name(&object.name)?;
        if !portable_names.insert(object.name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        if let Some(before) = previous {
            if object.name.as_str() <= before {
                return Err(HostedArchiveError::MalformedInput("object name ordering"));
            }
        }
        previous = Some(&object.name);
    }
    Ok(())
}

enum ProofSetPreparation {
    Ready(Box<ArchivedProofSet>),
    DenyScope,
}

fn prepare_proof_set(
    input: &ProofSetInput,
    now_ms: u64,
    scope_service: &HostedScopeService,
    bundle: &ChangeProofBundleIndex,
) -> Result<ProofSetPreparation, HostedArchiveError> {
    validate_target(&input.target)?;
    validate_names_sorted(input)?;
    if input.object_roots.len() > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    for root in &input.object_roots {
        validate_name(root)?;
    }
    let total_objects = input
        .objects
        .len()
        .checked_add(1)
        .ok_or(HostedArchiveError::ResourceLimit("archive object count"))?;
    if total_objects > MAX_ARCHIVE_OBJECTS_PER_PROOF {
        return Err(HostedArchiveError::ResourceLimit("archive object count"));
    }
    let aggregate =
        input
            .objects
            .iter()
            .try_fold(u64_len(input.proof_bytes.len())?, |total, object| {
                checked_u64_add(total, u64_len(object.bytes.len())?, "archive request bytes")
            })?;
    if aggregate > MAX_ARCHIVE_REQUEST_BYTES {
        return Err(HostedArchiveError::ResourceLimit("archive request bytes"));
    }
    if !archive_proof_scope_matches(&bundle.envelope, input)? {
        return Ok(ProofSetPreparation::DenyScope);
    }
    if !scope_service.evidence_class_permitted(&input.scope, EvidenceClass::AcceptedProofBytes) {
        return Err(HostedArchiveError::MalformedInput(
            "proof evidence disclosure",
        ));
    }
    if let Some(caller_time) = input.evaluation_time_ms {
        if caller_time < now_ms {
            return Err(HostedArchiveError::MalformedInput("evaluation time"));
        }
    }
    let Some(trust_anchors) = scope_service.proof_trust_anchors(&input.scope) else {
        return Err(HostedArchiveError::ProofRefused(
            RefusalCode::AcwSignatureInvalid.as_str(),
        ));
    };
    let closure_roots = crate::change_proof::object_closure_roots(&bundle.envelope);
    let mut supplied_closure = BTreeSet::new();
    let mut evaluation_objects = BTreeMap::new();
    for object in &input.objects {
        evaluation_objects.insert(object.object_id.to_vec(), object.bytes.clone());
        if object.in_declared_closure {
            if !closure_roots.contains(&object.object_id) {
                return Err(HostedArchiveError::MalformedInput(
                    "unselected closure object",
                ));
            }
            supplied_closure.insert(object.object_id);
        } else if object.kind == ArchiveObjectKind::Dependency {
            return Err(HostedArchiveError::MalformedInput(
                "unselected closure object",
            ));
        }
        if !scope_service.evidence_class_permitted(&input.scope, object.class) {
            return Err(HostedArchiveError::MalformedInput(
                "object evidence disclosure",
            ));
        }
        if object.kind == ArchiveObjectKind::Proof {
            return Err(HostedArchiveError::MalformedInput("duplicate proof object"));
        }
        if sha384(&object.bytes) != object.object_id {
            return Err(HostedArchiveError::MalformedInput("object content id"));
        }
    }
    let proof_digest = match evaluate_verified_with_objects(
        &input.proof_bytes,
        now_ms,
        &evaluation_objects,
        trust_anchors,
    ) {
        ProofVerdict::Accepted(accepted) => accepted.digests.change_proof_envelope,
        ProofVerdict::Refused(refusal) => {
            return Err(HostedArchiveError::ProofRefused(refusal.code_str()))
        }
        ProofVerdict::Incomplete(_) => return Err(HostedArchiveError::ProofIncomplete),
    };
    if let Some(caller_time) = input.evaluation_time_ms {
        if caller_time > now_ms {
            match evaluate_verified_with_objects(
                &input.proof_bytes,
                caller_time,
                &evaluation_objects,
                trust_anchors,
            ) {
                ProofVerdict::Accepted(_) => {}
                ProofVerdict::Refused(refusal) => {
                    return Err(HostedArchiveError::ProofRefused(refusal.code_str()))
                }
                ProofVerdict::Incomplete(_) => return Err(HostedArchiveError::ProofIncomplete),
            }
        }
    }
    let closure_roots = crate::change_proof::checked_object_closure_roots(&bundle.envelope)
        .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
    if supplied_closure != closure_roots {
        return Err(HostedArchiveError::ProofIncomplete);
    }
    let terms = scope_service
        .retention_terms(&input.scope)
        .ok_or(HostedArchiveError::MalformedInput("retention terms"))?;
    let expires_at_ms = now_ms
        .checked_add(terms.retention_ms)
        .ok_or(HostedArchiveError::ResourceLimit("retention expiry"))?;
    let proof_id = sha384(&input.proof_bytes);
    let mut objects = Vec::new();
    objects.push(ArchivedObject {
        name: input.proof_name.clone(),
        kind: ArchiveObjectKind::Proof,
        class: EvidenceClass::AcceptedProofBytes,
        object_id: proof_id,
        bytes: input.proof_bytes.clone(),
    });
    for object in &input.objects {
        objects.push(ArchivedObject {
            name: object.name.clone(),
            kind: object.kind,
            class: object.class,
            object_id: object.object_id,
            bytes: object.bytes.clone(),
        });
    }
    objects.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(ProofSetPreparation::Ready(Box::new(ArchivedProofSet {
        scope: input.scope.clone(),
        target: input.target.clone(),
        proof_id,
        proof_digest,
        inventory_revision: 0,
        intake_time_ms: now_ms,
        expires_at_ms,
        evaluation_time_ms: Some(input.evaluation_time_ms.unwrap_or(now_ms)),
        object_roots: input.object_roots.clone(),
        objects,
    })))
}

fn object_closure_incomplete(objects: &[ArchivedObject]) -> Result<bool, HostedArchiveError> {
    let Some(proof) = objects
        .iter()
        .find(|object| object.kind == ArchiveObjectKind::Proof)
    else {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    };
    let mut source = SliceBundleBytes::new(&proof.bytes);
    let bundle = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
        .map_err(|error| HostedArchiveError::ProofRefused(error.code()))?;
    let required = crate::change_proof::checked_object_closure_roots(&bundle.envelope)
        .map_err(|error| HostedArchiveError::ProofRefused(error.code_str()))?;
    if required.is_empty() {
        return Ok(false);
    }
    let supplied = objects
        .iter()
        .filter(|object| {
            object.kind != ArchiveObjectKind::Proof && required.contains(&object.object_id)
        })
        .map(|object| object.object_id)
        .collect::<BTreeSet<_>>();
    Ok(required != supplied)
}

fn encode_object(out: &mut Vec<u8>, object: &ArchivedObject) -> Result<(), RecordError> {
    put_u64(out, object.kind.code());
    put_u64(out, object.class.code());
    put_b(out, &object.object_id)?;
    put_b(out, object.name.as_bytes())?;
    put_b(out, &object.bytes)?;
    Ok(())
}

fn encode_proof_set(
    out: &mut Vec<u8>,
    proof: &ArchivedProofSet,
    include_retention: bool,
) -> Result<(), RecordError> {
    proof.scope.encode(out)?;
    put_b(out, &proof.target)?;
    put_b(out, &proof.proof_id)?;
    put_b(out, &proof.proof_digest)?;
    put_u64(out, proof.inventory_revision);
    put_u64(out, proof.evaluation_time_ms.is_some() as u64);
    put_u64(out, proof.evaluation_time_ms.unwrap_or(0));
    put_n(out, proof.object_roots.len())?;
    for root in &proof.object_roots {
        put_b(out, root.as_bytes())?;
    }
    if include_retention {
        put_u64(out, proof.intake_time_ms);
        put_u64(out, proof.expires_at_ms);
    }
    put_n(out, proof.objects.len())?;
    for object in &proof.objects {
        encode_object(out, object)?;
    }
    Ok(())
}

fn encode_archive_package(proof: &ArchivedProofSet) -> Result<Vec<u8>, HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(ARCHIVE_PACKAGE_TAG);
    encode_proof_set(&mut out, proof, true)?;
    Ok(out)
}

fn encode_export_package(
    revision: u64,
    sets: &[ArchivedProofSet],
) -> Result<Vec<u8>, HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(EXPORT_PACKAGE_TAG);
    put_u64(&mut out, revision);
    put_n(&mut out, sets.len())?;
    for proof in sets {
        encode_proof_set(&mut out, proof, false)?;
    }
    Ok(out)
}

fn intake_input_digest(input: &ProofSetInput) -> Result<[u8; 48], HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(INTAKE_INPUT_TAG);
    input.scope.encode(&mut out)?;
    put_b(&mut out, &input.target)?;
    put_b(&mut out, input.proof_name.as_bytes())?;
    put_b(&mut out, &input.proof_bytes)?;
    put_n(&mut out, input.objects.len())?;
    for object in &input.objects {
        put_b(&mut out, object.name.as_bytes())?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id)?;
        put_b(&mut out, &object.bytes)?;
        put_u64(&mut out, object.in_declared_closure as u64);
    }
    put_u64(&mut out, input.evaluation_time_ms.is_some() as u64);
    put_u64(&mut out, input.evaluation_time_ms.unwrap_or(0));
    put_n(&mut out, input.object_roots.len())?;
    for root in &input.object_roots {
        put_b(&mut out, root.as_bytes())?;
    }
    Ok(sha384(&out))
}

fn export_input_digest(
    scope: &HostedScope,
    proof_ids: &BTreeSet<[u8; 48]>,
) -> Result<[u8; 48], HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(EXPORT_INPUT_TAG);
    scope.encode(&mut out)?;
    put_n(&mut out, proof_ids.len())?;
    for proof_id in proof_ids {
        put_b(&mut out, proof_id)?;
    }
    Ok(sha384(&out))
}

fn decode_object(reader: &mut Reader<'_>) -> Result<ArchivedObject, HostedArchiveError> {
    let at = reader.pos();
    let kind = ArchiveObjectKind::from_code(reader.u64()?)
        .ok_or(HostedArchiveError::MalformedInput("object kind"))?;
    let class_at = reader.pos();
    let class = EvidenceClass::from_code(reader.u64()?, class_at)?;
    if at == usize::MAX {
        return Err(HostedArchiveError::MalformedInput("object offset"));
    }
    let object_id = reader.k()?;
    let name_bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| HostedArchiveError::MalformedInput("object name"))?
        .to_owned();
    validate_name(&name)?;
    let bytes = reader.b()?.bytes.to_vec();
    if sha384(&bytes) != object_id {
        return Err(HostedArchiveError::MalformedInput("object content id"));
    }
    Ok(ArchivedObject {
        name,
        kind,
        class,
        object_id,
        bytes,
    })
}

fn decode_proof_set(
    reader: &mut Reader<'_>,
    include_retention: bool,
) -> Result<ExportedProofSet, HostedArchiveError> {
    let scope = HostedScope::decode(reader)?;
    let target = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes.to_vec();
    validate_target(&target)?;
    let proof_id = reader.k()?;
    let proof_digest = reader.k()?;
    let _inventory_revision = reader.u64()?;
    let has_evaluation_time = reader.u64_range(0, 1)? == 1;
    let evaluation_time_raw = reader.u64()?;
    let evaluation_time_ms = has_evaluation_time.then_some(evaluation_time_raw);
    let roots_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("object roots"))?;
    if roots_len > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    let mut object_roots = Vec::new();
    for _ in 0..roots_len {
        let bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
        let root = std::str::from_utf8(bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("object root"))?
            .to_owned();
        validate_name(&root)?;
        object_roots.push(root);
    }
    if include_retention {
        let _intake = reader.u64()?;
        let _expires = reader.u64()?;
    }
    let object_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?;
    if object_len == 0 || object_len > MAX_EXPORT_OBJECTS {
        return Err(HostedArchiveError::ResourceLimit("export object count"));
    }
    let mut objects = Vec::new();
    let mut portable_names = BTreeSet::new();
    for _ in 0..object_len {
        let object = decode_object(reader)?;
        if !portable_names.insert(object.name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        objects.push(object);
    }
    let proof_count = objects
        .iter()
        .filter(|object| object.kind == ArchiveObjectKind::Proof && object.object_id == proof_id)
        .count();
    if proof_count != 1 {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    }
    let mut previous: Option<&str> = None;
    for object in &objects {
        if let Some(before) = previous {
            if object.name.as_str() <= before {
                return Err(HostedArchiveError::MalformedInput("object name ordering"));
            }
        }
        previous = Some(&object.name);
    }
    if object_closure_incomplete(&objects)? {
        return Err(HostedArchiveError::ProofIncomplete);
    }
    Ok(ExportedProofSet {
        scope,
        target,
        proof_id,
        proof_digest,
        evaluation_time_ms,
        object_roots,
        objects,
    })
}

fn decode_archived_proof_set(
    reader: &mut Reader<'_>,
) -> Result<ArchivedProofSet, HostedArchiveError> {
    let scope = HostedScope::decode(reader)?;
    let target = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes.to_vec();
    validate_target(&target)?;
    let proof_id = reader.k()?;
    let proof_digest = reader.k()?;
    let inventory_revision = reader.u64()?;
    let has_evaluation_time = reader.u64_range(0, 1)? == 1;
    let evaluation_time_raw = reader.u64()?;
    let evaluation_time_ms = has_evaluation_time.then_some(evaluation_time_raw);
    let roots_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("object roots"))?;
    if roots_len > 512 {
        return Err(HostedArchiveError::ResourceLimit("object roots"));
    }
    let mut object_roots = Vec::new();
    for _ in 0..roots_len {
        let bytes = reader.b_max(MAX_ARCHIVE_NAME_BYTES)?.bytes;
        let root = std::str::from_utf8(bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("object root"))?
            .to_owned();
        validate_name(&root)?;
        object_roots.push(root);
    }
    let intake_time_ms = reader.u64()?;
    let expires_at_ms = reader.u64()?;
    let object_len = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("archive object count"))?;
    if object_len == 0 || object_len > MAX_ARCHIVE_OBJECTS_PER_PROOF {
        return Err(HostedArchiveError::ResourceLimit("archive object count"));
    }
    let mut objects = Vec::new();
    let mut portable_names = BTreeSet::new();
    for _ in 0..object_len {
        let object = decode_object(reader)?;
        if !portable_names.insert(object.name.to_ascii_lowercase()) {
            return Err(HostedArchiveError::MalformedInput("duplicate object name"));
        }
        objects.push(object);
    }
    let proof_count = objects
        .iter()
        .filter(|object| object.kind == ArchiveObjectKind::Proof && object.object_id == proof_id)
        .count();
    if proof_count != 1 {
        return Err(HostedArchiveError::MalformedInput("proof object ordering"));
    }
    let mut previous: Option<&str> = None;
    for object in &objects {
        if let Some(before) = previous {
            if object.name.as_str() <= before {
                return Err(HostedArchiveError::MalformedInput("object name ordering"));
            }
        }
        previous = Some(&object.name);
    }
    if object_closure_incomplete(&objects)? {
        return Err(HostedArchiveError::ProofIncomplete);
    }
    Ok(ArchivedProofSet {
        scope,
        target,
        proof_id,
        proof_digest,
        inventory_revision,
        intake_time_ms,
        expires_at_ms,
        evaluation_time_ms,
        object_roots,
        objects,
    })
}

/// Strictly decodes an immutable archive package. This validates inventory,
/// names and content identifiers; it does not re-evaluate the embedded proof.
pub fn decode_archive_package(bytes: &[u8]) -> Result<ArchivedProofSet, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(ARCHIVE_PACKAGE_TAG)?;
    let proof = decode_archived_proof_set(&mut reader)?;
    reader.finish()?;
    Ok(proof)
}

fn snapshot_count(
    reader: &mut Reader<'_>,
    maximum: usize,
    resource: &'static str,
) -> Result<usize, HostedArchiveError> {
    let count =
        usize::try_from(reader.n()?).map_err(|_| HostedArchiveError::ResourceLimit(resource))?;
    if count > maximum {
        return Err(HostedArchiveError::ResourceLimit(resource));
    }
    Ok(count)
}

fn snapshot_request_id(reader: &mut Reader<'_>) -> Result<Vec<u8>, HostedArchiveError> {
    let bytes = reader
        .b_max(crate::hosted_scope::MAX_HOSTED_REQUEST_ID_BYTES)?
        .bytes;
    if bytes.is_empty() {
        return Err(HostedArchiveError::MalformedInput("request identifier"));
    }
    Ok(bytes.to_vec())
}

fn snapshot_encode_receipt(out: &mut Vec<u8>, receipt: &ArchiveReceipt) -> Result<(), RecordError> {
    put_b(out, &receipt.proof_id)?;
    put_b(out, &receipt.proof_digest)?;
    put_u64(out, receipt.inventory_revision);
    put_b(out, &receipt.package_digest)?;
    put_u64(out, receipt.expires_at_ms);
    Ok(())
}

fn snapshot_decode_receipt(reader: &mut Reader<'_>) -> Result<ArchiveReceipt, HostedArchiveError> {
    Ok(ArchiveReceipt {
        proof_id: reader.k()?,
        proof_digest: reader.k()?,
        inventory_revision: reader.u64()?,
        package_digest: reader.k()?,
        expires_at_ms: reader.u64()?,
    })
}

fn encode_state_snapshot(service: &HostedArchiveService) -> Result<Vec<u8>, HostedArchiveError> {
    let mut out = Vec::new();
    out.extend_from_slice(STATE_SNAPSHOT_TAG);

    put_n(&mut out, service.entries.len())?;
    for ((scope, proof_id), entry) in &service.entries {
        scope.encode(&mut out)?;
        put_b(&mut out, proof_id)?;
        put_u64(
            &mut out,
            match entry.state {
                EntryState::Pending => 1,
                EntryState::Stored => 2,
            },
        );
        put_b(&mut out, &entry.input_digest)?;
        let package = encode_archive_package(&entry.proof)?;
        if sha384(&package) != entry.package_digest {
            return Err(HostedArchiveError::Restore("package digest mismatch"));
        }
        put_b(&mut out, &package)?;
        snapshot_encode_receipt(&mut out, &entry.receipt)?;
    }

    put_n(&mut out, service.exports.len())?;
    for ((scope, request_id), record) in &service.exports {
        scope.encode(&mut out)?;
        put_b(&mut out, request_id)?;
        put_b(&mut out, &record.input_digest)?;
        let receipt = &record.artifact.receipt;
        put_u64(&mut out, receipt.export_revision);
        put_n(&mut out, receipt.proof_ids.len())?;
        for proof_id in &receipt.proof_ids {
            put_b(&mut out, proof_id)?;
        }
        put_u64(&mut out, receipt.aggregate_bytes);
        put_u64(
            &mut out,
            u64::try_from(receipt.object_count)
                .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?,
        );
        put_b(&mut out, &receipt.export_digest)?;
        put_b(&mut out, &record.artifact.bytes)?;
    }

    put_n(&mut out, service.intakes.len())?;
    for ((scope, request_id), record) in &service.intakes {
        scope.encode(&mut out)?;
        put_b(&mut out, request_id)?;
        match record {
            IntakeRecord::Pending {
                input_digest,
                proof_id,
            } => {
                put_u64(&mut out, 1);
                put_b(&mut out, input_digest)?;
                put_b(&mut out, proof_id)?;
            }
            IntakeRecord::Completed {
                input_digest,
                receipt,
            } => {
                put_u64(&mut out, 2);
                put_b(&mut out, input_digest)?;
                snapshot_encode_receipt(&mut out, receipt)?;
            }
        }
    }

    put_n(&mut out, service.cancellations.len())?;
    for (scope, cancellation) in &service.cancellations {
        scope.encode(&mut out)?;
        put_u64(&mut out, cancellation.cancelled_at_ms);
        put_u64(&mut out, cancellation.export_cutoff_ms);
    }

    put_n(&mut out, service.deletion_markers.len())?;
    for ((scope, proof_id), marker) in &service.deletion_markers {
        scope.encode(&mut out)?;
        put_b(&mut out, proof_id)?;
        put_u64(&mut out, marker.expires_at_ms);
        put_u64(&mut out, marker.deleted_at_ms);
    }

    put_n(&mut out, service.inventory_revisions.len())?;
    for (scope, revision) in &service.inventory_revisions {
        scope.encode(&mut out)?;
        put_u64(&mut out, *revision);
    }

    put_n(&mut out, service.mutation_counts.len())?;
    for (scope, count) in &service.mutation_counts {
        scope.encode(&mut out)?;
        put_u64(&mut out, *count);
    }

    put_n(&mut out, service.audit.len())?;
    for operation in &service.audit {
        if operation.is_empty() || operation.len() > 64 || !operation.is_ascii() {
            return Err(HostedArchiveError::MalformedInput("audit operation"));
        }
        put_b(&mut out, operation.as_bytes())?;
    }
    Ok(out)
}

fn decode_state_snapshot(bytes: &[u8]) -> Result<HostedArchiveService, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(STATE_SNAPSHOT_TAG)?;
    let mut service = HostedArchiveService::new();

    let entry_count = snapshot_count(&mut reader, 65_536, "archive entries")?;
    for _ in 0..entry_count {
        let scope = HostedScope::decode(&mut reader)?;
        let proof_id = reader.k()?;
        let state = match reader.u64()? {
            1 => EntryState::Pending,
            2 => EntryState::Stored,
            _ => return Err(HostedArchiveError::MalformedInput("archive entry state")),
        };
        let input_digest = reader.k()?;
        let package = reader.b()?.bytes.to_vec();
        let proof = decode_archive_package(&package)?;
        if proof.scope != scope || proof.proof_id != proof_id {
            return Err(HostedArchiveError::MalformedInput("archive entry binding"));
        }
        let package_digest = sha384(&package);
        let receipt = ArchiveReceipt {
            proof_id,
            proof_digest: proof.proof_digest,
            inventory_revision: proof.inventory_revision,
            package_digest,
            expires_at_ms: proof.expires_at_ms,
        };
        if encode_archive_package(&proof)? != package {
            return Err(HostedArchiveError::MalformedInput(
                "archive package canonical form",
            ));
        }
        let encoded_receipt = snapshot_decode_receipt(&mut reader)?;
        if encoded_receipt != receipt {
            return Err(HostedArchiveError::MalformedInput(
                "archive receipt binding",
            ));
        }
        if service
            .entries
            .insert(
                (scope, proof_id),
                ArchiveEntry {
                    proof,
                    input_digest,
                    package_digest,
                    package_len: u64_len(package.len())?,
                    receipt,
                    state,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate archive entry",
            ));
        }
    }

    let export_count = snapshot_count(&mut reader, 65_536, "archive exports")?;
    for _ in 0..export_count {
        let scope = HostedScope::decode(&mut reader)?;
        let request_id = snapshot_request_id(&mut reader)?;
        let input_digest = reader.k()?;
        let export_revision = reader.u64()?;
        let proof_count = snapshot_count(
            &mut reader,
            MAX_SELECTED_PROOFS_PER_EXPORT,
            "selected proofs per export",
        )?;
        if proof_count == 0 {
            return Err(HostedArchiveError::ResourceLimit(
                "selected proofs per export",
            ));
        }
        let mut proof_ids = Vec::new();
        for _ in 0..proof_count {
            proof_ids.push(reader.k()?);
        }
        let aggregate_bytes = reader.u64()?;
        let object_count = usize::try_from(reader.u64()?)
            .map_err(|_| HostedArchiveError::ResourceLimit("export object count"))?;
        let export_digest = reader.k()?;
        let package = reader.b()?.bytes.to_vec();
        let decoded = decode_export_package(&package)?;
        if decoded.export_revision != export_revision
            || decoded.proof_ids != proof_ids
            || sha384(&package) != export_digest
        {
            return Err(HostedArchiveError::MalformedInput("export package binding"));
        }
        let mut computed_aggregate = 0_u64;
        let mut computed_objects = 0_usize;
        for proof in &decoded.proof_sets {
            if proof.scope != scope {
                return Err(HostedArchiveError::MalformedInput("export scope binding"));
            }
            computed_objects = computed_objects
                .checked_add(proof.objects.len())
                .ok_or(HostedArchiveError::ResourceLimit("export object count"))?;
            for object in &proof.objects {
                computed_aggregate = checked_u64_add(
                    computed_aggregate,
                    u64_len(object.bytes.len())?,
                    "export aggregate bytes",
                )?;
            }
        }
        if computed_aggregate != aggregate_bytes || computed_objects != object_count {
            return Err(HostedArchiveError::MalformedInput("export inventory"));
        }
        let artifact = ExportArtifact {
            receipt: ExportReceipt {
                export_revision,
                proof_ids,
                aggregate_bytes,
                object_count,
                export_digest,
            },
            bytes: package,
        };
        if service
            .exports
            .insert(
                (scope, request_id),
                ExportRecord {
                    input_digest,
                    artifact,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate export record",
            ));
        }
    }

    let intake_count = snapshot_count(&mut reader, 65_536, "archive intake records")?;
    for _ in 0..intake_count {
        let scope = HostedScope::decode(&mut reader)?;
        let request_id = snapshot_request_id(&mut reader)?;
        let status = reader.u64()?;
        let input_digest = reader.k()?;
        let record = match status {
            1 => {
                let proof_id = reader.k()?;
                let Some(entry) = service.entries.get(&(scope.clone(), proof_id)) else {
                    return Err(HostedArchiveError::MalformedInput("pending intake subject"));
                };
                if entry.input_digest != input_digest || entry.state != EntryState::Pending {
                    return Err(HostedArchiveError::MalformedInput("pending intake binding"));
                }
                IntakeRecord::Pending {
                    input_digest,
                    proof_id,
                }
            }
            2 => {
                let receipt = snapshot_decode_receipt(&mut reader)?;
                let proof_id = receipt.proof_id;
                if let Some(entry) = service.entries.get(&(scope.clone(), proof_id)) {
                    if entry.input_digest != input_digest
                        || entry.state != EntryState::Stored
                        || entry.receipt != receipt
                    {
                        return Err(HostedArchiveError::MalformedInput(
                            "completed intake binding",
                        ));
                    }
                }
                IntakeRecord::Completed {
                    input_digest,
                    receipt,
                }
            }
            _ => return Err(HostedArchiveError::MalformedInput("intake record state")),
        };
        if service
            .intakes
            .insert((scope, request_id), record)
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate intake record",
            ));
        }
    }

    let cancellation_count = snapshot_count(&mut reader, 65_536, "cancellation records")?;
    for _ in 0..cancellation_count {
        let scope = HostedScope::decode(&mut reader)?;
        let cancelled_at_ms = reader.u64()?;
        let export_cutoff_ms = reader.u64()?;
        if export_cutoff_ms < cancelled_at_ms {
            return Err(HostedArchiveError::MalformedInput("cancellation ordering"));
        }
        if service
            .cancellations
            .insert(
                scope,
                CancellationState {
                    cancelled_at_ms,
                    export_cutoff_ms,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput("duplicate cancellation"));
        }
    }

    let marker_count = snapshot_count(&mut reader, 65_536, "deletion markers")?;
    for _ in 0..marker_count {
        let scope = HostedScope::decode(&mut reader)?;
        let proof_id = reader.k()?;
        let expires_at_ms = reader.u64()?;
        let deleted_at_ms = reader.u64()?;
        if deleted_at_ms <= expires_at_ms {
            return Err(HostedArchiveError::MalformedInput(
                "deletion marker ordering",
            ));
        }
        if service.entries.contains_key(&(scope.clone(), proof_id)) {
            return Err(HostedArchiveError::MalformedInput(
                "deletion marker resurrection",
            ));
        }
        if service
            .deletion_markers
            .insert(
                (scope, proof_id),
                DeletionMarker {
                    expires_at_ms,
                    deleted_at_ms,
                },
            )
            .is_some()
        {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate deletion marker",
            ));
        }
    }

    let revision_count = snapshot_count(&mut reader, 65_536, "inventory revisions")?;
    for _ in 0..revision_count {
        let scope = HostedScope::decode(&mut reader)?;
        let revision = reader.u64()?;
        if revision == 0
            || service
                .inventory_revisions
                .insert(scope, revision)
                .is_some()
        {
            return Err(HostedArchiveError::MalformedInput("inventory revision"));
        }
    }

    let mutation_count = snapshot_count(&mut reader, 65_536, "mutation counts")?;
    for _ in 0..mutation_count {
        let scope = HostedScope::decode(&mut reader)?;
        let count = reader.u64()?;
        if service.mutation_counts.insert(scope, count).is_some() {
            return Err(HostedArchiveError::MalformedInput(
                "duplicate mutation count",
            ));
        }
    }

    let audit_count = snapshot_count(&mut reader, 65_536, "audit operations")?;
    for _ in 0..audit_count {
        let operation_bytes = reader.b_max(64)?.bytes;
        if operation_bytes.is_empty() || !operation_bytes.is_ascii() {
            return Err(HostedArchiveError::MalformedInput("audit operation"));
        }
        let operation = std::str::from_utf8(operation_bytes)
            .map_err(|_| HostedArchiveError::MalformedInput("audit operation"))?
            .to_owned();
        service.audit.push(operation);
    }

    for ((scope, proof_id), entry) in &service.entries {
        let Some(revision) = service.inventory_revisions.get(scope) else {
            return Err(HostedArchiveError::MalformedInput(
                "entry inventory revision",
            ));
        };
        if entry.proof.inventory_revision == 0 || entry.proof.inventory_revision > *revision {
            return Err(HostedArchiveError::MalformedInput(
                "entry inventory revision",
            ));
        }
        if *proof_id != entry.proof.proof_id {
            return Err(HostedArchiveError::MalformedInput("entry proof binding"));
        }
    }
    for ((scope, _), record) in &service.exports {
        let Some(revision) = service.inventory_revisions.get(scope) else {
            return Err(HostedArchiveError::MalformedInput(
                "export inventory revision",
            ));
        };
        if record.artifact.receipt.export_revision == 0
            || record.artifact.receipt.export_revision > *revision
        {
            return Err(HostedArchiveError::MalformedInput(
                "export inventory revision",
            ));
        }
    }

    for ((scope, _), record) in &service.intakes {
        if let IntakeRecord::Completed { receipt, .. } = record {
            let key = (scope.clone(), receipt.proof_id);
            if !service.entries.contains_key(&key) && !service.deletion_markers.contains_key(&key) {
                return Err(HostedArchiveError::MalformedInput(
                    "completed intake subject",
                ));
            }
        }
    }
    reader.finish()?;
    Ok(service)
}

/// Strictly decodes an immutable export package for local export handling.
/// This is transport decoding only; proof acceptance still belongs to the M5
/// verifier consuming the extracted `.ocp` bytes and explicit object roots.
pub fn decode_export_package(bytes: &[u8]) -> Result<DecodedExport, HostedArchiveError> {
    let mut reader = Reader::new(bytes);
    reader.tag(EXPORT_PACKAGE_TAG)?;
    let export_revision = reader.u64()?;
    let count = usize::try_from(reader.n()?)
        .map_err(|_| HostedArchiveError::ResourceLimit("selected proofs per export"))?;
    if count == 0 || count > MAX_SELECTED_PROOFS_PER_EXPORT {
        return Err(HostedArchiveError::ResourceLimit(
            "selected proofs per export",
        ));
    }
    let mut proof_sets = Vec::new();
    let mut proof_ids = Vec::new();
    let mut portable_names = BTreeSet::new();
    for _ in 0..count {
        let proof_set = decode_proof_set(&mut reader, false)?;
        for object in &proof_set.objects {
            if !portable_names.insert(object.name.to_ascii_lowercase()) {
                return Err(HostedArchiveError::MalformedInput("duplicate object name"));
            }
        }
        proof_ids.push(proof_set.proof_id);
        proof_sets.push(proof_set);
    }
    reader.finish()?;
    Ok(DecodedExport {
        export_revision,
        proof_ids,
        proof_sets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::change_proof::{
        decode as decode_change_proof, encode as encode_change_proof, PccValue, RecordKind,
    };
    use crate::hosted_enrollment::{
        EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity, RetentionTerms,
        TransferChoices, TransferKind,
    };

    const POSITIVE_PROOF: &[u8] =
        include_bytes!("../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp");

    fn arr16(bytes: &[u8]) -> [u8; 16] {
        bytes.try_into().expect("16-byte proof field")
    }

    fn positive_scope() -> HostedScope {
        let envelope = decode_change_proof(POSITIVE_PROOF).expect("positive fixture decodes");
        let header = envelope.record(RecordKind::Header).expect("header");
        let repository = envelope.record(RecordKind::Repository).expect("repository");
        let publication = envelope
            .record(RecordKind::Publication)
            .expect("publication");
        HostedScope::new(
            [1; 16],
            HostedRepositoryIdentity::new(
                arr16(repository.bytes(2).expect("repository id")),
                header.uint(4).expect("format"),
                header.bytes(5).expect("hash algorithm").to_vec(),
                header.bytes(6).expect("signature profile").to_vec(),
            )
            .expect("repository identity"),
            arr16(repository.bytes(3).expect("authority journal")),
            arr16(repository.bytes(4).expect("target log")),
            publication.bytes(2).expect("publication target").to_vec(),
        )
        .expect("hosted scope")
    }

    fn scope_service() -> (HostedScopeService, HostedScope, HostedCaller) {
        let scope = positive_scope();
        let preview = EnrollmentPreview::new(
            scope.clone(),
            [7; 48],
            BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::EvidenceWriter,
                HostedGrant::EvidenceReader,
                HostedGrant::Exporter,
            ]),
            TransferChoices::none().with(TransferKind::EvidenceRetention),
            BTreeSet::from([
                EvidenceClass::AcceptedProofBytes,
                EvidenceClass::DependencyObjects,
            ]),
            RetentionTerms {
                retention_ms: 100_000,
                cancellation_export_ms: 10_000,
            },
            [8; 48],
        )
        .unwrap();
        let caller = HostedCaller::enrolled(scope.team_id, [11; 16]);
        let mut service = HostedScopeService::new();
        assert!(matches!(
            service
                .enroll(
                    &HostedRequestId::new(b"enroll".to_vec()).unwrap(),
                    preview,
                    vec![(
                        caller.principal_id,
                        BTreeSet::from([
                            HostedGrant::EnrolledReader,
                            HostedGrant::EvidenceWriter,
                            HostedGrant::EvidenceReader,
                            HostedGrant::Exporter,
                        ])
                    )],
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        (service, scope, caller)
    }

    fn strip_capsule_objects(capsule_bytes: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; 48], [u8; 48]) {
        let capsule = crate::capsule::decode(capsule_bytes).unwrap();
        let m = &capsule.manifest;
        let mut manifest = Vec::new();
        put_u64(&mut manifest, 1); // SubjectKind::Land
        put_b(&mut manifest, &m.domain).unwrap();
        put_b(&mut manifest, &m.repo).unwrap();
        for (alg, digest) in [&m.subject, &m.result] {
            put_b(&mut manifest, alg).unwrap();
            put_b(&mut manifest, digest).unwrap();
        }
        put_u64(&mut manifest, m.seq);
        put_u64(&mut manifest, m.index);
        put_n(&mut manifest, 0).unwrap(); // objects = []
        put_n(&mut manifest, m.statements.len()).unwrap();
        for (alg, digest) in &m.statements {
            put_b(&mut manifest, alg).unwrap();
            put_b(&mut manifest, digest).unwrap();
        }
        let manifest_hash = sha384(&manifest);
        let mut out = Vec::new();
        out.extend_from_slice(crate::capsule::TAG);
        put_u64(&mut out, crate::capsule::KIND_PROVENANCE_RECEIPT);
        put_b(&mut out, &manifest).unwrap();
        put_b(&mut out, &manifest_hash).unwrap();
        let sections_offset = capsule.manifest_hash_at + 48;
        out.extend_from_slice(&capsule_bytes[sections_offset..]);
        let capsule_digest = sha384(&out);
        (manifest, out, manifest_hash, capsule_digest)
    }

    fn self_contained_proof_bytes() -> Vec<u8> {
        let mut source = SliceBundleBytes::new(POSITIVE_PROOF);
        let bundle =
            read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
        let mut envelope =
            decode_change_proof(&encode_change_proof(&bundle.envelope).unwrap()).unwrap();
        let mut rebuilt_capsule = None;
        for record in &mut envelope.records {
            match record.kind {
                RecordKind::Proposal => {
                    for field in &mut record.fields {
                        if field.id == 4 || field.id == 5 {
                            field.value = PccValue::BytesList(Vec::new());
                        }
                    }
                }
                RecordKind::Policy => {
                    for field in &mut record.fields {
                        if field.id == 5 {
                            field.value = PccValue::Bytes(Vec::new());
                        }
                    }
                }
                RecordKind::Capsule => {
                    if let Some(PccValue::Bytes(bytes)) = record
                        .fields
                        .iter()
                        .find(|field| field.id == 4)
                        .map(|field| &field.value)
                    {
                        rebuilt_capsule = Some(strip_capsule_objects(bytes));
                    }
                    if let Some((new_manifest, new_bytes, new_manifest_hash, new_capsule_digest)) =
                        rebuilt_capsule.take()
                    {
                        for field in &mut record.fields {
                            match field.id {
                                2 => field.value = PccValue::Bytes(new_manifest.clone()),
                                3 => field.value = PccValue::Bytes(new_manifest_hash.to_vec()),
                                4 => field.value = PccValue::Bytes(new_bytes.clone()),
                                5 => field.value = PccValue::Bytes(new_capsule_digest.to_vec()),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let provisional = encode_change_proof(&envelope).unwrap();
        let envelope_digest = decode_change_proof(&provisional).unwrap().transport_digest;
        let capsule_digest = envelope
            .record(RecordKind::Capsule)
            .and_then(|record| record.bytes(5))
            .unwrap()
            .to_vec();
        if let Some(result) = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
        {
            for field in &mut result.fields {
                match field.id {
                    6 => field.value = PccValue::Bytes(envelope_digest.to_vec()),
                    14 => field.value = PccValue::Bytes(capsule_digest.clone()),
                    _ => {}
                }
            }
        }
        encode_change_proof(&envelope).unwrap()
    }

    #[test]
    fn positive_proof_with_empty_object_roots_is_refused_at_intake() {
        let (proof_bytes, anchors) = crate::change_proof::tests::signed_agent_proof_fixture();
        let mut source = SliceBundleBytes::new(&proof_bytes);
        let bundle =
            read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
        assert!(
            !crate::change_proof::object_closure_roots(&bundle.envelope).is_empty(),
            "signed agent proof must declare closure roots for this regression test"
        );
        let header = bundle.envelope.record(RecordKind::Header).unwrap();
        let repository = bundle.envelope.record(RecordKind::Repository).unwrap();
        let publication = bundle.envelope.record(RecordKind::Publication).unwrap();
        let scope = HostedScope::new(
            [1; 16],
            HostedRepositoryIdentity::new(
                repository.bytes(2).unwrap().try_into().unwrap(),
                header.uint(4).unwrap(),
                header.bytes(5).unwrap().to_vec(),
                header.bytes(6).unwrap().to_vec(),
            )
            .unwrap(),
            repository.bytes(3).unwrap().try_into().unwrap(),
            repository.bytes(4).unwrap().try_into().unwrap(),
            publication.bytes(2).unwrap().to_vec(),
        )
        .unwrap();
        let preview = EnrollmentPreview::new(
            scope.clone(),
            [7; 48],
            BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::EvidenceWriter,
                HostedGrant::EvidenceReader,
                HostedGrant::Exporter,
            ]),
            TransferChoices::none().with(TransferKind::EvidenceRetention),
            BTreeSet::from([
                EvidenceClass::AcceptedProofBytes,
                EvidenceClass::DependencyObjects,
            ]),
            RetentionTerms {
                retention_ms: 100_000,
                cancellation_export_ms: 10_000,
            },
            [8; 48],
        )
        .unwrap();
        let caller = HostedCaller::enrolled(scope.team_id, [11; 16]);
        let mut scopes = HostedScopeService::new();
        assert!(matches!(
            scopes
                .enroll(
                    &HostedRequestId::new(b"enroll-signed".to_vec()).unwrap(),
                    preview,
                    vec![(
                        caller.principal_id,
                        BTreeSet::from([
                            HostedGrant::EnrolledReader,
                            HostedGrant::EvidenceWriter,
                            HostedGrant::EvidenceReader,
                            HostedGrant::Exporter,
                        ])
                    )],
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        scopes.set_proof_trust_anchors(&scope, anchors).unwrap();
        let input = ProofSetInput {
            scope: scope.clone(),
            target: scope.target.clone(),
            proof_name: "objects/positive.ocp".to_owned(),
            proof_bytes,
            objects: Vec::new(),
            evaluation_time_ms: None,
            object_roots: Vec::new(),
        };
        assert!(
            matches!(
                prepare_proof_set(&input, 150, &scopes, &bundle),
                Err(HostedArchiveError::ProofIncomplete)
            ),
            "intake must refuse missing closure objects even when object_roots is empty"
        );
    }

    #[test]
    fn self_contained_proof_with_no_closure_roots_remains_complete() {
        let proof_bytes = self_contained_proof_bytes();
        let mut source = SliceBundleBytes::new(&proof_bytes);
        let bundle =
            read_change_proof_bundle(&mut source, &OfflineBundleBudget::default()).unwrap();
        assert!(
            crate::change_proof::object_closure_roots(&bundle.envelope).is_empty(),
            "stripped envelope must declare zero closure roots"
        );
        let proof_id = sha384(&proof_bytes);
        let (_scopes, scope, _caller) = scope_service();
        let proof_set = ArchivedProofSet {
            scope: scope.clone(),
            target: scope.target.clone(),
            proof_id,
            proof_digest: [9; 48],
            inventory_revision: 1,
            intake_time_ms: 1_000,
            expires_at_ms: 101_000,
            evaluation_time_ms: None,
            object_roots: Vec::new(),
            objects: vec![ArchivedObject {
                name: "objects/self-contained.ocp".to_owned(),
                kind: ArchiveObjectKind::Proof,
                class: EvidenceClass::AcceptedProofBytes,
                object_id: proof_id,
                bytes: proof_bytes,
            }],
        };
        assert!(!object_closure_incomplete(&proof_set.objects).unwrap());
        let exported = encode_export_package(1, &[proof_set]).unwrap();
        assert!(decode_export_package(&exported).is_ok());
    }

    #[test]
    fn empty_object_roots_does_not_skip_closure_check_at_export_or_decode() {
        let proof_bytes = POSITIVE_PROOF.to_vec();
        let proof_id = sha384(&proof_bytes);
        let (scopes, scope, caller) = scope_service();
        let proof_set = ArchivedProofSet {
            scope: scope.clone(),
            target: scope.target.clone(),
            proof_id,
            proof_digest: [9; 48],
            inventory_revision: 1,
            intake_time_ms: 1_000,
            expires_at_ms: 101_000,
            evaluation_time_ms: None,
            object_roots: Vec::new(),
            objects: vec![ArchivedObject {
                name: "objects/incomplete.ocp".to_owned(),
                kind: ArchiveObjectKind::Proof,
                class: EvidenceClass::AcceptedProofBytes,
                object_id: proof_id,
                bytes: proof_bytes,
            }],
        };

        assert!(
            object_closure_incomplete(&proof_set.objects).unwrap(),
            "empty object_roots must not bypass closure completeness check"
        );

        let exported = encode_export_package(1, std::slice::from_ref(&proof_set)).unwrap();
        assert!(
            matches!(
                decode_export_package(&exported),
                Err(HostedArchiveError::ProofIncomplete)
            ),
            "decode_export_package must refuse missing closure objects even when object_roots is empty"
        );

        let mut archive = HostedArchiveService::new();
        archive.entries.insert(
            (scope.clone(), proof_id),
            ArchiveEntry {
                state: EntryState::Stored,
                proof: proof_set,
                input_digest: [4; 48],
                package_digest: [5; 48],
                package_len: 0,
                receipt: ArchiveReceipt {
                    proof_id,
                    proof_digest: [9; 48],
                    inventory_revision: 1,
                    package_digest: [5; 48],
                    expires_at_ms: 101_000,
                },
            },
        );
        let selected = BTreeSet::from([proof_id]);
        let outcome = archive
            .create_export(
                caller,
                &HostedRequestId::new(b"export-incomplete".to_vec()).unwrap(),
                &scope,
                &selected,
                1_000,
                &scopes,
            )
            .unwrap();
        assert!(
            matches!(outcome, HostOutcome::Incomplete),
            "create_export must return Incomplete for missing closure objects even when object_roots is empty, got {outcome:?}"
        );
    }
}
