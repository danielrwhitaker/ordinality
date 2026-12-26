//! Fenced physical disposal of regional object copies (M4 task 5.21).
//!
//! This module is the narrow regional-storage effect owner for destructive copy
//! disposition. It adds no route, authority admission or destructive endpoint:
//! the caller must already have a synchronized phase-2 tombstone witness from
//! the independently pinned tombstone log. Before any unlink the same
//! generation/fence pair that a restore or copy compare-and-publish operation
//! would use is compared with the caller's current durable hold snapshot. An
//! open hold, a stale fence or undrained readers refuses before mutation.
//!
//! The physical journal is append-only and contains only identifiers, fence
//! metadata, outcomes and acknowledgement bytes: never object bytes or secret
//! key material. A purge intent is compare-published, re-read and directory
//! synchronized before unlink. The outcome is likewise compare-published,
//! verified and synchronized before the operation is reported. Exact retry is
//! idempotent. An unlink error is never assumed to be a no-effect result.
//! Before an error outcome is durable the copy metadata is reconciled; if the
//! copy is already absent the directory is synchronized and the outcome is
//! `missing`. When reconciliation or synchronization itself fails, the attempt
//! remains open for a later exact retry. A crash while an intent is open is
//! never success: if the bytes are gone before the outcome was durable the
//! recovered outcome is `missing` (4), preserving partial/unknown status and
//! every surviving copy. At most three attempts are made for one copy
//! generation; afterwards the copy requires a manual incident rather than
//! silent retry.

use std::collections::BTreeMap;
use std::fmt;

use crate::tombstones::SyncedTombstone;
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_n, put_u64, Reader, TypedId, MAX_LIST_ITEMS,
};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_ops::group_boundary::crc32c;
use pqvcs_server_ops::legal_hold_order::PurgeStatusFacts;
use pqvcs_server_ops::redaction::{CopyRow, Redaction};

mod frame_len;

/// Internal storage tag for a physical-disposal journal image.
pub const PHYSICAL_DISPOSAL_JOURNAL_TAG: &[u8] = b"PDJ1";
/// Maximum journal image accepted by this module.
pub const MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES: usize = 1_048_576;
/// Maximum framed records in one journal.
pub const MAX_PHYSICAL_DISPOSAL_RECORDS: usize = MAX_LIST_ITEMS;
/// Maximum acknowledgement bytes carried by one outcome.
pub const MAX_COPY_ACK_BYTES: usize = 16_384;
/// Maximum attempts for one object generation/copy before manual incident handling.
pub const MAX_PHYSICAL_DISPOSAL_ATTEMPTS: usize = 3;

const HEADER_LEN: usize = 4;
const FRAME_CRC_LEN: usize = 4;
#[doc(hidden)]
pub const KIND_INTENT: u64 = 1;
#[doc(hidden)]
pub const KIND_OUTCOME: u64 = 2;
const KIND_PROGRESS: u64 = 3;
#[doc(hidden)]
pub const OUTCOME_INTENT: u64 = 1;
const OUTCOME_REMOVED: u64 = 2;
const OUTCOME_RETAINED_UNDER_HOLD: u64 = 3;
const OUTCOME_MISSING: u64 = 4;
#[doc(hidden)]
pub const OUTCOME_ERROR: u64 = 5;
const PROGRESS_UNLINK_DISPATCHED: u64 = 1;
const PROGRESS_UNLINKED_SYNC_PENDING: u64 = 2;

const FACT_PRIOR_AUTHORIZATION_BINDING: u64 = 1 << 0;
const FACT_REGIONAL_SERVICE_ENDORSED: u64 = 1 << 1;
const FACT_AUTHENTICATED_STORAGE_RESULT: u64 = 1 << 2;
const FACT_FRESH_OBJECT_FENCE: u64 = 1 << 3;
const FACT_NO_HOLD_RECHECKED_UNDER_FENCE: u64 = 1 << 4;
const FACT_COPY_INVENTORY_COMPLETE: u64 = 1 << 5;
const FACT_COPY_ACKNOWLEDGEMENTS_VALID: u64 = 1 << 6;
const FACT_BACKUP_INVENTORY_COMPLETE: u64 = 1 << 7;
const FACT_RESTORE_FENCE_DURABLE: u64 = 1 << 8;
const FACT_WITNESSED_RESULT: u64 = 1 << 9;
const FACTS_MASK: u64 = (1 << 10) - 1;
#[doc(hidden)]
pub const BASE_OUTCOME_FACTS: u64 = FACT_PRIOR_AUTHORIZATION_BINDING
    | FACT_REGIONAL_SERVICE_ENDORSED
    | FACT_AUTHENTICATED_STORAGE_RESULT
    | FACT_COPY_ACKNOWLEDGEMENTS_VALID;

fn corrupt(field: &'static str) -> PhysicalDisposalError {
    PhysicalDisposalError::Corrupt(field)
}

fn publication_error(error: StorageFailure) -> PhysicalDisposalError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => PhysicalDisposalError::PublicationConflict(error),
        other => PhysicalDisposalError::Storage(other),
    }
}

/// Destructive regional storage capability needed only by the physical-disposal owner.
///
/// This is deliberately not part of [`StorageFs`]: ordinary storage users still
/// have no delete primitive. Implementations must atomically compare both the
/// generation and fence with the currently visible object before unlinking it.
/// There is intentionally no unconditional unlink operation.
pub trait PhysicalDisposalFs: StorageFs {
    /// Atomically unlinks `path` only when its current generation and fence match.
    ///
    /// An error does not prove that the object remains in place: an adapter may
    /// apply the unlink and then report `Timeout` or another backend failure.
    /// The implementation must nevertheless linearize the attempted mutation
    /// before returning an error, so no unlink can appear after that return.
    /// `NotFound` and compare mismatches mean this call did not unlink the
    /// object. Every other error has an unknown effect until the caller
    /// reconciles the object with a fresh linearized `stat`.
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure>;
}

impl<T: PhysicalDisposalFs + ?Sized> PhysicalDisposalFs for &mut T {
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        (**self).unlink_expected(path, generation, fence)
    }
}

impl<T: PhysicalDisposalFs> PhysicalDisposalFs
    for pqvcs_server_foundation::storage::BoundedStorageFs<T>
{
    fn unlink_expected(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        self.check_file_path(path)?;
        self.inner_mut().unlink_expected(path, generation, fence)
    }
}

/// Signing boundary for copy-service acknowledgements.
///
/// The implementation owns certificate/key resolution and never exposes key
/// material to this crate. `input` is the exact `ord/copy/1` payload produced
/// by [`Redaction::ack_input`]. Returning `None` means unavailable or invalid;
/// it is never treated as a successful acknowledgement.
pub trait CopyAcknowledgementSigner: fmt::Debug {
    /// Signs `input` under the provisioned acknowledgement key `ack_key`.
    fn sign_copy_ack(&self, input: &[u8], ack_key: &[u8; 48]) -> Option<Vec<u8>>;
}

/// Durable hold state captured under the object fence shared with restore/copy.
///
/// `metadata` is the exact compare-and-publish metadata of the copy object at
/// the time the exclusive object fence was taken. `hold_digest` is a digest of
/// the durable open-hold projection re-read under that fence. The physical
/// owner compares the metadata again immediately before unlink and the
/// compare-and-unlink operation repeats the same comparison atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectFenceHold {
    /// Copy-object generation/fence observed under the exclusive object fence.
    pub metadata: StorageObjectMetadata,
    /// Whether the durable hold projection currently covers the original object.
    pub open_hold: bool,
    /// Digest of the durable hold projection; 48 or 64 bytes.
    pub hold_digest: Vec<u8>,
    /// Whether all readers active before the fence have drained.
    pub readers_drained: bool,
}

impl ObjectFenceHold {
    /// Constructs a fence-hold snapshot. This constructor creates no evidence;
    /// the caller must have captured the inputs under the shared object fence.
    pub fn new(
        metadata: StorageObjectMetadata,
        open_hold: bool,
        hold_digest: Vec<u8>,
        readers_drained: bool,
    ) -> Self {
        Self {
            metadata,
            open_hold,
            hold_digest,
            readers_drained,
        }
    }

    fn validate(&self) -> Result<(), PhysicalDisposalError> {
        if !matches!(self.hold_digest.len(), 48 | 64) {
            return Err(PhysicalDisposalError::InvalidInput("hold digest width"));
        }
        if !self.readers_drained {
            return Err(PhysicalDisposalError::InvalidInput("readers not drained"));
        }
        Ok(())
    }
}

/// One copy-disposal request bound to a synchronized phase-2 tombstone.
#[derive(Debug, Clone)]
pub struct CopyDisposalRequest<'a> {
    /// Proof-shaped synchronized unlink-intent tombstone.
    pub intent: &'a SyncedTombstone,
    /// Zero-based row in the intent's exact sorted copy inventory.
    pub copy_index: usize,
    /// Regional storage object path for the selected copy.
    pub copy_path: StoragePath,
    /// Durable hold state captured under the object fence shared with restore/copy.
    pub hold: ObjectFenceHold,
}

/// Why physical disposal was refused or left uncertain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhysicalDisposalError {
    /// Caller input is structurally invalid; the field is stable detail.
    InvalidInput(&'static str),
    /// The durable physical journal is malformed or noncanonical.
    Corrupt(&'static str),
    /// The tombstone witness is not a synchronized unlink-intent for this copy.
    IntentMismatch(&'static str),
    /// A durable open hold blocks unlink before mutation.
    HoldOpen,
    /// The object generation/fence differs from the hold snapshot.
    StaleObjectFence,
    /// Existing durable evidence conflicts with the requested copy or generation.
    EvidenceConflict(&'static str),
    /// Three attempts already exist for this generation/copy.
    RetryExhausted,
    /// The object vanished before a removal outcome was durable; manual incident handling is required.
    ManualIncidentRequired,
    /// The copy acknowledgement signer was unavailable or refused.
    AcknowledgementUnavailable,
    /// A compare-and-publish precondition was lost.
    PublicationConflict(StorageFailure),
    /// A storage operation failed.
    Storage(StorageFailure),
}

impl PhysicalDisposalError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "ERR_PHYSICAL_DISPOSAL_INVALID_INPUT",
            Self::Corrupt(_) => "ERR_PHYSICAL_DISPOSAL_CORRUPT",
            Self::IntentMismatch(_) => "ERR_PHYSICAL_DISPOSAL_INTENT_MISMATCH",
            Self::HoldOpen => "ERR_PHYSICAL_DISPOSAL_HOLD_OPEN",
            Self::StaleObjectFence => "ERR_PHYSICAL_DISPOSAL_STALE_FENCE",
            Self::EvidenceConflict(_) => "ERR_PHYSICAL_DISPOSAL_EVIDENCE_CONFLICT",
            Self::RetryExhausted => "ERR_PHYSICAL_DISPOSAL_RETRY_EXHAUSTED",
            Self::ManualIncidentRequired => "ERR_PHYSICAL_DISPOSAL_MANUAL_INCIDENT",
            Self::AcknowledgementUnavailable => "ERR_PHYSICAL_DISPOSAL_ACK_UNAVAILABLE",
            Self::PublicationConflict(_) => "ERR_PHYSICAL_DISPOSAL_PUBLICATION_CONFLICT",
            Self::Storage(failure) => failure.code(),
        }
    }
}

impl fmt::Display for PhysicalDisposalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field)
            | Self::Corrupt(field)
            | Self::IntentMismatch(field)
            | Self::EvidenceConflict(field) => {
                write!(f, "{} at {field}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for PhysicalDisposalError {}

impl From<StorageFailure> for PhysicalDisposalError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DisposalRecord {
    #[doc(hidden)]
    pub kind: u64,
    #[doc(hidden)]
    pub original: TypedId,
    #[doc(hidden)]
    pub original_seq: u64,
    #[doc(hidden)]
    pub intent_payload: TypedId,
    #[doc(hidden)]
    pub witness_entry_index: u64,
    #[doc(hidden)]
    pub generation: u64,
    #[doc(hidden)]
    pub copy_id: [u8; 16],
    #[doc(hidden)]
    pub ack_key: [u8; 48],
    #[doc(hidden)]
    pub copy_generation: u64,
    #[doc(hidden)]
    pub copy_fence: u64,
    #[doc(hidden)]
    pub hold_digest: Vec<u8>,
    #[doc(hidden)]
    pub outcome: u64,
    #[doc(hidden)]
    pub ack: Vec<u8>,
    #[doc(hidden)]
    pub attempt: u64,
    #[doc(hidden)]
    pub copy_path: Vec<u8>,
    #[doc(hidden)]
    pub status_fact_flags: u64,
}

impl DisposalRecord {
    fn key(&self) -> (u64, [u8; 16]) {
        (self.generation, self.copy_id)
    }

    fn same_execution_scope(&self, other: &Self) -> bool {
        self.original == other.original
            && self.original_seq == other.original_seq
            && self.intent_payload == other.intent_payload
            && self.witness_entry_index == other.witness_entry_index
            && self.generation == other.generation
            && self.copy_id == other.copy_id
            && self.ack_key == other.ack_key
            && self.copy_generation == other.copy_generation
            && self.copy_fence == other.copy_fence
            && self.attempt == other.attempt
            && self.copy_path == other.copy_path
    }

    fn encode_body(&self) -> Result<Vec<u8>, PhysicalDisposalError> {
        let mut out = Vec::new();
        put_u64(&mut out, self.kind);
        put_id(&mut out, &self.original)
            .map_err(|_| PhysicalDisposalError::InvalidInput("original id encode"))?;
        put_u64(&mut out, self.original_seq);
        put_id(&mut out, &self.intent_payload)
            .map_err(|_| PhysicalDisposalError::InvalidInput("intent payload encode"))?;
        put_u64(&mut out, self.witness_entry_index);
        put_u64(&mut out, self.generation);
        put_b(&mut out, &self.copy_id)
            .map_err(|_| PhysicalDisposalError::InvalidInput("copy id encode"))?;
        put_b(&mut out, &self.ack_key)
            .map_err(|_| PhysicalDisposalError::InvalidInput("ack key encode"))?;
        put_u64(&mut out, self.copy_generation);
        put_u64(&mut out, self.copy_fence);
        put_b(&mut out, &self.hold_digest)
            .map_err(|_| PhysicalDisposalError::InvalidInput("hold digest encode"))?;
        put_u64(&mut out, self.outcome);
        put_b(&mut out, &self.ack)
            .map_err(|_| PhysicalDisposalError::InvalidInput("ack encode"))?;
        put_u64(&mut out, self.attempt);
        put_b(&mut out, &self.copy_path)
            .map_err(|_| PhysicalDisposalError::InvalidInput("copy path encode"))?;
        put_u64(&mut out, self.status_fact_flags);
        Ok(out)
    }

    fn decode_body(bytes: &[u8]) -> Result<Self, PhysicalDisposalError> {
        let mut r = Reader::new(bytes);
        let kind = r
            .u64_in(&[KIND_INTENT, KIND_OUTCOME, KIND_PROGRESS])
            .map_err(|_| corrupt("record kind"))?;
        let original = r.id().map_err(|_| corrupt("original id"))?;
        let original_seq = r.u64().map_err(|_| corrupt("original sequence"))?;
        let intent_payload = r.id().map_err(|_| corrupt("intent payload"))?;
        let witness_entry_index = r.u64().map_err(|_| corrupt("witness entry index"))?;
        let generation = r.u64().map_err(|_| corrupt("generation"))?;
        let copy_id = r.d().map_err(|_| corrupt("copy id"))?;
        let ack_key = r.k().map_err(|_| corrupt("ack key"))?;
        let copy_generation = r.u64().map_err(|_| corrupt("copy generation"))?;
        let copy_fence = r.u64().map_err(|_| corrupt("copy fence"))?;
        let hold_span = r.b().map_err(|_| corrupt("hold digest"))?;
        if !matches!(hold_span.bytes.len(), 48 | 64) {
            return Err(corrupt("hold digest width"));
        }
        let outcome = r.u64().map_err(|_| corrupt("outcome"))?;
        let ack = r.b().map_err(|_| corrupt("ack"))?;
        if ack.bytes.len() > MAX_COPY_ACK_BYTES {
            return Err(corrupt("ack bound"));
        }
        let attempt = r.u64().map_err(|_| corrupt("attempt"))?;
        let path_span = r.b().map_err(|_| corrupt("copy path"))?;
        let status_fact_flags = r.u64().map_err(|_| corrupt("status fact flags"))?;
        if r.pos() != bytes.len() {
            return Err(corrupt("record trailing bytes"));
        }
        if status_fact_flags & !FACTS_MASK != 0 {
            return Err(corrupt("status fact flags"));
        }
        if kind == KIND_INTENT {
            if outcome != OUTCOME_INTENT || !ack.bytes.is_empty() || status_fact_flags != 0 {
                return Err(corrupt("intent outcome shape"));
            }
        } else if kind == KIND_PROGRESS {
            if !matches!(
                outcome,
                PROGRESS_UNLINK_DISPATCHED | PROGRESS_UNLINKED_SYNC_PENDING
            ) || !ack.bytes.is_empty()
                || status_fact_flags != 0
            {
                return Err(corrupt("progress shape"));
            }
        } else if !matches!(
            outcome,
            OUTCOME_REMOVED | OUTCOME_RETAINED_UNDER_HOLD | OUTCOME_MISSING | OUTCOME_ERROR
        ) || ack.bytes.is_empty()
        {
            return Err(corrupt("outcome shape"));
        }
        Ok(Self {
            kind,
            original,
            original_seq,
            intent_payload,
            witness_entry_index,
            generation,
            copy_id,
            ack_key,
            copy_generation,
            copy_fence,
            hold_digest: hold_span.bytes.to_vec(),
            outcome,
            ack: ack.bytes.to_vec(),
            attempt,
            copy_path: path_span.bytes.to_vec(),
            status_fact_flags,
        })
    }
}

fn frame_encode(record: &DisposalRecord) -> Result<Vec<u8>, PhysicalDisposalError> {
    let body = record.encode_body()?;
    let mut frame = Vec::new();
    put_n(&mut frame, body.len())
        .map_err(|_| PhysicalDisposalError::InvalidInput("frame bound"))?;
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&crc32c(&body).to_be_bytes());
    Ok(frame)
}

fn parse_frame(
    bytes: &[u8],
    position: &mut usize,
) -> Result<DisposalRecord, PhysicalDisposalError> {
    let len_end = position
        .checked_add(4)
        .ok_or(corrupt("frame length overflow"))?;
    let len_bytes = bytes
        .get(*position..len_end)
        .ok_or(corrupt("frame length truncated"))?;
    let mut len_fixed = [0u8; 4];
    len_fixed.copy_from_slice(len_bytes);
    let body_len = usize::try_from(u32::from_be_bytes(len_fixed))
        .map_err(|_| corrupt("frame length does not fit"))?;
    *position = len_end;
    let body_end = position
        .checked_add(body_len)
        .ok_or(corrupt("frame body overflow"))?;
    let body = bytes
        .get(*position..body_end)
        .ok_or(corrupt("frame body truncated"))?;
    *position = body_end;
    let crc_end = position
        .checked_add(FRAME_CRC_LEN)
        .ok_or(corrupt("frame crc overflow"))?;
    let crc_bytes = bytes
        .get(*position..crc_end)
        .ok_or(corrupt("frame crc truncated"))?;
    let mut crc_fixed = [0u8; 4];
    crc_fixed.copy_from_slice(crc_bytes);
    if crc32c(body) != u32::from_be_bytes(crc_fixed) {
        return Err(corrupt("frame checksum mismatch"));
    }
    *position = crc_end;
    DisposalRecord::decode_body(body)
}

#[derive(Debug, Clone)]
struct CopyAttempt {
    intent: DisposalRecord,
    progress: Vec<DisposalRecord>,
    outcome: Option<DisposalRecord>,
}

impl CopyAttempt {
    fn has_progress(&self, progress: u64) -> bool {
        self.progress
            .iter()
            .any(|record| record.outcome == progress)
    }
}

/// Replayed durable physical-disposal state for one journal.
#[derive(Debug, Clone)]
pub struct PhysicalDisposalJournal {
    records: Vec<DisposalRecord>,
    attempts: BTreeMap<(u64, [u8; 16]), Vec<CopyAttempt>>,
}

impl PhysicalDisposalJournal {
    /// Number of durable journal records.
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// Latest durable outcome for one generation/copy, if present.
    pub fn latest_outcome(&self, generation: u64, copy_id: [u8; 16]) -> Option<u64> {
        self.attempts
            .get(&(generation, copy_id))
            .and_then(|attempts| attempts.last())
            .and_then(|attempt| attempt.outcome.as_ref())
            .map(|outcome| outcome.outcome)
    }

    /// Number of attempts for one generation/copy.
    pub fn attempt_count(&self, generation: u64, copy_id: [u8; 16]) -> usize {
        self.attempts
            .get(&(generation, copy_id))
            .map_or(0, Vec::len)
    }

    /// Latest acknowledgement for one generation/copy, if present.
    pub fn latest_ack(&self, generation: u64, copy_id: [u8; 16]) -> Option<&[u8]> {
        self.attempts
            .get(&(generation, copy_id))
            .and_then(|attempts| attempts.last())
            .and_then(|attempt| attempt.outcome.as_ref())
            .map(|outcome| outcome.ack.as_slice())
    }

    fn open_attempt(&self, key: &(u64, [u8; 16])) -> Option<&CopyAttempt> {
        self.attempts
            .get(key)
            .and_then(|attempts| attempts.last().filter(|attempt| attempt.outcome.is_none()))
    }
}

#[doc(hidden)]
pub fn validate_journal(
    records: Vec<DisposalRecord>,
) -> Result<PhysicalDisposalJournal, PhysicalDisposalError> {
    let mut attempts: BTreeMap<(u64, [u8; 16]), Vec<CopyAttempt>> = BTreeMap::new();
    let mut journal_object: Option<(TypedId, u64)> = None;
    for record in &records {
        let object_key = (record.original.clone(), record.original_seq);
        if let Some(existing) = &journal_object {
            if *existing != object_key {
                return Err(corrupt("journal object changed"));
            }
        } else {
            journal_object = Some(object_key);
        }
        let key = record.key();
        if record.kind == KIND_INTENT {
            let list = attempts.entry(key).or_default();
            if list.len() >= MAX_PHYSICAL_DISPOSAL_ATTEMPTS {
                return Err(corrupt("attempt bound exceeded"));
            }
            if let Some(open) = list.last().filter(|attempt| attempt.outcome.is_none())
                && (open.intent.intent_payload == record.intent_payload
                    || !open.progress.is_empty())
            {
                return Err(corrupt("overlapping intents"));
            }
            if let Some(previous) = list.last() {
                let same_witness = record.intent_payload == previous.intent.intent_payload
                    && record.witness_entry_index == previous.intent.witness_entry_index;
                let forward_witness =
                    record.witness_entry_index > previous.intent.witness_entry_index;
                if !same_witness && !forward_witness {
                    return Err(corrupt("nonforward supersession"));
                }
            }
            if list
                .last()
                .and_then(|attempt| attempt.outcome.as_ref())
                .is_some_and(|outcome| matches!(outcome.outcome, OUTCOME_REMOVED | OUTCOME_MISSING))
            {
                return Err(corrupt("terminal outcome retried"));
            }
            list.push(CopyAttempt {
                intent: record.clone(),
                progress: Vec::new(),
                outcome: None,
            });
            continue;
        }

        let error_field = if record.kind == KIND_PROGRESS {
            "progress without intent"
        } else {
            "outcome without intent"
        };
        let Some(list) = attempts.get_mut(&key) else {
            return Err(corrupt(error_field));
        };
        let Some(attempt) = list.last_mut() else {
            return Err(corrupt(error_field));
        };
        if attempt.outcome.is_some() || !attempt.intent.same_execution_scope(record) {
            return Err(corrupt("record intent mismatch"));
        }
        if record.kind == KIND_PROGRESS {
            match record.outcome {
                PROGRESS_UNLINK_DISPATCHED => {
                    if attempt.has_progress(PROGRESS_UNLINK_DISPATCHED)
                        || attempt.has_progress(PROGRESS_UNLINKED_SYNC_PENDING)
                    {
                        return Err(corrupt("duplicate unlink dispatch progress"));
                    }
                }
                PROGRESS_UNLINKED_SYNC_PENDING => {
                    if !attempt.has_progress(PROGRESS_UNLINK_DISPATCHED)
                        || attempt.has_progress(PROGRESS_UNLINKED_SYNC_PENDING)
                    {
                        return Err(corrupt("sync-pending progress order"));
                    }
                }
                _ => return Err(corrupt("progress shape")),
            }
            attempt.progress.push(record.clone());
        } else {
            attempt.outcome = Some(record.clone());
        }
    }
    Ok(PhysicalDisposalJournal { records, attempts })
}

fn decode_journal(bytes: &[u8]) -> Result<PhysicalDisposalJournal, PhysicalDisposalError> {
    if bytes.len() > MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES {
        return Err(corrupt("journal bound exceeded"));
    }
    if bytes.len() < HEADER_LEN || bytes.get(..HEADER_LEN) != Some(PHYSICAL_DISPOSAL_JOURNAL_TAG) {
        return Err(corrupt("journal header mismatch"));
    }
    let mut records = Vec::new();
    let mut position = HEADER_LEN;
    while position < bytes.len() {
        if records.len() >= MAX_PHYSICAL_DISPOSAL_RECORDS {
            return Err(corrupt("journal record count exceeded"));
        }
        records.push(parse_frame(bytes, &mut position)?);
    }
    validate_journal(records)
}

/// Result of one copy-disposal operation or exact retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyDisposalReport {
    /// Copy identity from the synchronized inventory.
    pub copy_id: [u8; 16],
    /// Final durable outcome for this attempt: 2 removed, 3 retained under hold, 4 missing, 5 error.
    pub outcome: u64,
    /// One-based attempt number.
    pub attempt: u64,
    /// Copy acknowledgement bytes for the durable outcome.
    pub ack: Vec<u8>,
    /// Whether the outcome already existed and this call was an exact idempotent retry.
    pub idempotent: bool,
    /// Whether the copy object is verifiably absent after a synchronized removal outcome.
    pub removed: bool,
    /// Whether the outcome preserves partial/unknown rather than completion status.
    pub partial_or_unknown: bool,
    /// Whether bytes were retained because a hold ordered before unlink.
    pub retained_under_hold: bool,
    status_fact_flags: u64,
}

impl CopyDisposalReport {
    /// Mechanical status facts established by this fence for the legal-hold/purge sequencer.
    ///
    /// This never asserts backup completeness, copy-inventory completeness or a
    /// witnessed final result; those remain owned by the status composition
    /// boundary. Fence and hold bits are replayed from the durable outcome
    /// rather than asserted unconditionally.
    pub fn status_facts(&self) -> PurgeStatusFacts {
        let flags = self.status_fact_flags;
        PurgeStatusFacts {
            prior_authorization_binding: flags & FACT_PRIOR_AUTHORIZATION_BINDING != 0,
            regional_service_endorsed: flags & FACT_REGIONAL_SERVICE_ENDORSED != 0,
            authenticated_storage_result: flags & FACT_AUTHENTICATED_STORAGE_RESULT != 0,
            fresh_object_fence: flags & FACT_FRESH_OBJECT_FENCE != 0,
            no_hold_rechecked_under_fence: flags & FACT_NO_HOLD_RECHECKED_UNDER_FENCE != 0,
            copy_inventory_complete: flags & FACT_COPY_INVENTORY_COMPLETE != 0,
            copy_acknowledgements_valid: flags & FACT_COPY_ACKNOWLEDGEMENTS_VALID != 0,
            backup_inventory_complete: flags & FACT_BACKUP_INVENTORY_COMPLETE != 0,
            restore_fence_durable: flags & FACT_RESTORE_FENCE_DURABLE != 0,
            witnessed_result: flags & FACT_WITNESSED_RESULT != 0,
        }
    }
}

/// Durable physical-disposal journal owner for one original object.
#[derive(Debug)]
pub struct PhysicalDisposalStore<S> {
    storage: S,
    journal_path: StoragePath,
}

#[derive(Debug, Clone, Copy)]
struct OutcomeContext<'a> {
    redaction: &'a Redaction,
    row_index: usize,
    row: &'a CopyRow,
    witness: &'a SyncedTombstone,
    hold_digest: &'a [u8],
}

impl<S: PhysicalDisposalFs> PhysicalDisposalStore<S> {
    /// Creates a store. The journal path must be a non-root file path.
    pub fn new(storage: S, journal_path: StoragePath) -> Result<Self, PhysicalDisposalError> {
        if journal_path.is_root() {
            return Err(PhysicalDisposalError::InvalidInput("journal path is root"));
        }
        Ok(Self {
            storage,
            journal_path,
        })
    }

    /// Borrows the underlying regional storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the underlying regional storage adapter.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    fn journal_parent(&self) -> StoragePath {
        self.journal_path.parent()
    }

    fn read_exact_optional(&mut self) -> Result<Option<Vec<u8>>, PhysicalDisposalError> {
        let max_read = self.storage.max_read_bytes().min(65_536);
        if max_read == 0 {
            return Err(PhysicalDisposalError::InvalidInput(
                "zero storage read bound",
            ));
        }
        let mut bytes = Vec::new();
        let mut offset = 0u64;
        let mut chunk = vec![0u8; max_read];
        loop {
            match self.storage.read_at(&self.journal_path, offset, &mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    if count > chunk.len() {
                        return Err(corrupt("storage read count exceeds buffer"));
                    }
                    let end = count
                        .checked_add(bytes.len())
                        .ok_or(corrupt("journal length overflow"))?;
                    if end > MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES {
                        return Err(corrupt("journal bound exceeded"));
                    }
                    if let Some(slice) = chunk.get(..count) {
                        bytes.extend_from_slice(slice);
                    }
                    let count64 =
                        u64::try_from(count).map_err(|_| corrupt("read count does not fit"))?;
                    offset = offset
                        .checked_add(count64)
                        .ok_or(corrupt("storage offset overflow"))?;
                }
                Err(StorageFailure::OutOfRange) => break,
                Err(StorageFailure::NotFound) => {
                    if bytes.is_empty() && offset == 0 {
                        return Ok(None);
                    }
                    return Err(PhysicalDisposalError::Storage(StorageFailure::NotFound));
                }
                Err(failure) => return Err(PhysicalDisposalError::Storage(failure)),
            }
        }
        Ok(Some(bytes))
    }

    fn verify_exact(&mut self, expected: &[u8]) -> Result<(), PhysicalDisposalError> {
        match self.read_exact_optional()? {
            Some(actual) if actual == expected => Ok(()),
            _ => Err(corrupt("post-write journal verification failed")),
        }
    }

    fn journal_metadata(&mut self) -> Result<Option<StorageObjectMetadata>, PhysicalDisposalError> {
        match self.storage.stat(&self.journal_path) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(StorageFailure::NotFound) => Ok(None),
            Err(failure) => Err(PhysicalDisposalError::Storage(failure)),
        }
    }

    fn write_image(
        &mut self,
        image: &[u8],
        metadata: Option<StorageObjectMetadata>,
    ) -> Result<(), PhysicalDisposalError> {
        let mode = metadata.map_or(PublishMode::NoReplace, |metadata| {
            PublishMode::ReplaceExpected {
                generation: metadata.generation,
                fence: metadata.fence,
            }
        });
        self.storage
            .publish(&self.journal_path, image, mode)
            .map_err(publication_error)?;
        self.verify_exact(image)?;
        self.storage
            .sync_dir(&self.journal_parent())
            .map_err(PhysicalDisposalError::Storage)?;
        Ok(())
    }

    fn max_outcome_frame_len(intent: &DisposalRecord) -> Result<usize, PhysicalDisposalError> {
        frame_len::max_outcome_frame_len(intent)
    }

    fn outstanding_recovery_reserve(
        journal: &PhysicalDisposalJournal,
    ) -> Result<usize, PhysicalDisposalError> {
        let mut reserved = 0usize;
        for attempt in journal
            .attempts
            .values()
            .flat_map(|attempts| attempts.iter())
        {
            if attempt.outcome.is_some() || !attempt.has_progress(PROGRESS_UNLINK_DISPATCHED) {
                continue;
            }
            if !attempt.has_progress(PROGRESS_UNLINKED_SYNC_PENDING) {
                let sync_pending =
                    Self::progress_record(&attempt.intent, PROGRESS_UNLINKED_SYNC_PENDING);
                reserved = reserved
                    .checked_add(frame_encode(&sync_pending)?.len())
                    .ok_or(PhysicalDisposalError::InvalidInput(
                        "journal length overflow",
                    ))?;
            }
            reserved = reserved
                .checked_add(Self::max_outcome_frame_len(&attempt.intent)?)
                .ok_or(PhysicalDisposalError::InvalidInput(
                    "journal length overflow",
                ))?;
        }
        Ok(reserved)
    }

    fn append_record(&mut self, record: &DisposalRecord) -> Result<(), PhysicalDisposalError> {
        let metadata = self.journal_metadata()?;
        let existing = self.read_exact_optional()?;
        let mut image = existing.unwrap_or_else(|| PHYSICAL_DISPOSAL_JOURNAL_TAG.to_vec());
        if image.len() < HEADER_LEN
            || image.get(..HEADER_LEN) != Some(PHYSICAL_DISPOSAL_JOURNAL_TAG)
        {
            return Err(corrupt("journal header mismatch"));
        }
        let frame = frame_encode(record)?;
        let new_len =
            image
                .len()
                .checked_add(frame.len())
                .ok_or(PhysicalDisposalError::InvalidInput(
                    "journal length overflow",
                ))?;
        if new_len > MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES {
            return Err(PhysicalDisposalError::InvalidInput("journal bound"));
        }
        let mut records = decode_journal(&image)?.records;
        records.push(record.clone());
        let journal = validate_journal(records)?;
        let reserved = Self::outstanding_recovery_reserve(&journal)?;
        let required = new_len
            .checked_add(reserved)
            .ok_or(PhysicalDisposalError::InvalidInput(
                "journal length overflow",
            ))?;
        if required > MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES {
            return Err(PhysicalDisposalError::InvalidInput(
                "journal outcome reservation",
            ));
        }
        if required > self.storage.max_object_bytes() {
            return Err(PhysicalDisposalError::Storage(
                StorageFailure::BoundsExceeded,
            ));
        }
        image.extend_from_slice(&frame);
        self.write_image(&image, metadata)
    }

    /// Replays the durable physical journal, failing closed on malformed tails.
    pub fn replay(&mut self) -> Result<PhysicalDisposalJournal, PhysicalDisposalError> {
        match self.read_exact_optional()? {
            None => validate_journal(Vec::new()),
            Some(bytes) => decode_journal(&bytes),
        }
    }

    fn validate_request<'a>(
        request: &CopyDisposalRequest<'a>,
    ) -> Result<(&'a Redaction, &'a CopyRow), PhysicalDisposalError> {
        if request.intent.phase() != 2 {
            return Err(PhysicalDisposalError::IntentMismatch(
                "phase is not unlink intent",
            ));
        }
        let redaction = request.intent.redaction();
        let Some(row) = redaction.copy_rows.get(request.copy_index) else {
            return Err(PhysicalDisposalError::IntentMismatch(
                "copy index outside inventory",
            ));
        };
        if row.outcome != OUTCOME_INTENT || !row.ack.is_empty() {
            return Err(PhysicalDisposalError::IntentMismatch(
                "copy row is not intent",
            ));
        }
        if request.copy_path.is_root() {
            return Err(PhysicalDisposalError::InvalidInput("copy path"));
        }
        request.hold.validate()?;
        Ok((redaction, row))
    }

    fn request_intent(
        redaction: &Redaction,
        row: &CopyRow,
        request: &CopyDisposalRequest<'_>,
        attempt: u64,
    ) -> DisposalRecord {
        DisposalRecord {
            kind: KIND_INTENT,
            original: redaction.original.clone(),
            original_seq: redaction.original_seq,
            intent_payload: request.intent.payload_id().clone(),
            witness_entry_index: request.intent.entry_index(),
            generation: redaction.generation,
            copy_id: row.copy_id,
            ack_key: row.ack_key,
            copy_generation: request.hold.metadata.generation,
            copy_fence: request.hold.metadata.fence.get(),
            hold_digest: request.hold.hold_digest.clone(),
            outcome: OUTCOME_INTENT,
            ack: Vec::new(),
            attempt,
            copy_path: request.copy_path.as_bytes(),
            status_fact_flags: 0,
        }
    }

    fn progress_record(intent: &DisposalRecord, progress: u64) -> DisposalRecord {
        let mut record = intent.clone();
        record.kind = KIND_PROGRESS;
        record.outcome = progress;
        record.ack = Vec::new();
        record.status_fact_flags = 0;
        record
    }

    fn request_matches_intent(
        intent: &DisposalRecord,
        redaction: &Redaction,
        row: &CopyRow,
        request: &CopyDisposalRequest<'_>,
        require_same_payload: bool,
    ) -> Result<(), PhysicalDisposalError> {
        if intent.original != redaction.original || intent.original_seq != redaction.original_seq {
            return Err(PhysicalDisposalError::EvidenceConflict("original"));
        }
        if require_same_payload && intent.intent_payload != *request.intent.payload_id() {
            return Err(PhysicalDisposalError::EvidenceConflict("intent payload"));
        }
        if intent.generation != redaction.generation {
            return Err(PhysicalDisposalError::EvidenceConflict("generation"));
        }
        if intent.copy_id != row.copy_id || intent.ack_key != row.ack_key {
            return Err(PhysicalDisposalError::EvidenceConflict("copy identity"));
        }
        if intent.copy_generation != request.hold.metadata.generation
            || intent.copy_fence != request.hold.metadata.fence.get()
        {
            return Err(PhysicalDisposalError::StaleObjectFence);
        }
        if intent.copy_path != request.copy_path.as_bytes() {
            return Err(PhysicalDisposalError::EvidenceConflict("copy path"));
        }
        Ok(())
    }

    fn sign_outcome(
        redaction: &Redaction,
        row_index: usize,
        row: &CopyRow,
        outcome: u64,
        intent: &SyncedTombstone,
        signer: &dyn CopyAcknowledgementSigner,
    ) -> Result<Vec<u8>, PhysicalDisposalError> {
        let mut outcome_record = redaction.clone();
        let Some(outcome_row) = outcome_record.copy_rows.get_mut(row_index) else {
            return Err(PhysicalDisposalError::IntentMismatch(
                "copy index outside inventory",
            ));
        };
        outcome_row.outcome = outcome;
        let input = outcome_record
            .ack_input(row_index, intent.payload_id())
            .map_err(|_| PhysicalDisposalError::InvalidInput("copy ack input"))?;
        let ack = signer
            .sign_copy_ack(&input, &row.ack_key)
            .ok_or(PhysicalDisposalError::AcknowledgementUnavailable)?;
        if ack.is_empty() || ack.len() > MAX_COPY_ACK_BYTES {
            return Err(PhysicalDisposalError::InvalidInput("copy ack length"));
        }
        Ok(ack)
    }

    fn outcome_fact_flags(fence_established: bool, no_hold: bool) -> u64 {
        let mut flags = BASE_OUTCOME_FACTS;
        if fence_established {
            flags |= FACT_FRESH_OBJECT_FENCE | FACT_RESTORE_FENCE_DURABLE;
        }
        if no_hold {
            flags |= FACT_NO_HOLD_RECHECKED_UNDER_FENCE;
        }
        flags
    }

    fn finish_outcome(
        &mut self,
        context: OutcomeContext<'_>,
        outcome: u64,
        intent: &DisposalRecord,
        ack: Vec<u8>,
        status_fact_flags: u64,
    ) -> Result<CopyDisposalReport, PhysicalDisposalError> {
        let mut record = intent.clone();
        record.kind = KIND_OUTCOME;
        record.outcome = outcome;
        record.hold_digest = context.hold_digest.to_vec();
        record.ack = ack;
        record.status_fact_flags = status_fact_flags;
        self.append_record(&record)?;
        Ok(CopyDisposalReport {
            copy_id: context.row.copy_id,
            outcome,
            attempt: intent.attempt,
            ack: record.ack,
            idempotent: false,
            removed: outcome == OUTCOME_REMOVED,
            partial_or_unknown: outcome != OUTCOME_REMOVED,
            retained_under_hold: outcome == OUTCOME_RETAINED_UNDER_HOLD,
            status_fact_flags,
        })
    }

    fn finish_signed_outcome(
        &mut self,
        context: OutcomeContext<'_>,
        outcome: u64,
        intent: &DisposalRecord,
        signer: &dyn CopyAcknowledgementSigner,
        status_fact_flags: u64,
    ) -> Result<CopyDisposalReport, PhysicalDisposalError> {
        let ack = Self::sign_outcome(
            context.redaction,
            context.row_index,
            context.row,
            outcome,
            context.witness,
            signer,
        )?;
        self.finish_outcome(context, outcome, intent, ack, status_fact_flags)
    }

    fn report_existing(attempt: &CopyAttempt) -> Option<CopyDisposalReport> {
        attempt.outcome.as_ref().map(|outcome| CopyDisposalReport {
            copy_id: outcome.copy_id,
            outcome: outcome.outcome,
            attempt: outcome.attempt,
            ack: outcome.ack.clone(),
            idempotent: true,
            removed: outcome.outcome == OUTCOME_REMOVED,
            partial_or_unknown: outcome.outcome != OUTCOME_REMOVED,
            retained_under_hold: outcome.outcome == OUTCOME_RETAINED_UNDER_HOLD,
            status_fact_flags: outcome.status_fact_flags,
        })
    }

    /// Disposes one registered copy or recovers its exact pending disposal.
    ///
    /// The object metadata in `request.hold` must have been captured under the
    /// same exclusive object fence used by restore/copy/hold installation. This
    /// method compares it before every mutation and passes both values to the
    /// backend's atomic compare-and-unlink. The method performs no work at all
    /// when a hold is already open before a purge intent exists.
    pub fn dispose_copy(
        &mut self,
        request: CopyDisposalRequest<'_>,
        signer: &dyn CopyAcknowledgementSigner,
    ) -> Result<CopyDisposalReport, PhysicalDisposalError> {
        let (redaction, row) = Self::validate_request(&request)?;
        if request.copy_path.parent() == self.journal_parent() {
            return Err(PhysicalDisposalError::InvalidInput(
                "copy path shares journal directory",
            ));
        }
        let key = (redaction.generation, row.copy_id);
        let journal = self.replay()?;
        if journal.record_count() != 0 {
            self.storage
                .sync_dir(&self.journal_parent())
                .map_err(PhysicalDisposalError::Storage)?;
        }
        if let Some(first) = journal.records.first()
            && (first.original != redaction.original
                || first.original_seq != redaction.original_seq)
        {
            return Err(PhysicalDisposalError::EvidenceConflict("original"));
        }
        let context = OutcomeContext {
            redaction,
            row_index: request.copy_index,
            row,
            witness: request.intent,
            hold_digest: &request.hold.hold_digest,
        };

        if let Some(attempts) = journal.attempts.get(&key)
            && let Some(latest) = attempts.last()
            && let Some(outcome) = &latest.outcome
        {
            let reusable = matches!(outcome.outcome, OUTCOME_REMOVED | OUTCOME_MISSING)
                || (outcome.outcome == OUTCOME_RETAINED_UNDER_HOLD && request.hold.open_hold);
            Self::request_matches_intent(&latest.intent, redaction, row, &request, reusable)?;
            if reusable && let Some(report) = Self::report_existing(latest) {
                return Ok(report);
            }
            if attempts.len() >= MAX_PHYSICAL_DISPOSAL_ATTEMPTS {
                return Err(PhysicalDisposalError::RetryExhausted);
            }
        }

        let open_attempt = journal.open_attempt(&key).cloned();
        let existing_open = if let Some(attempt) = open_attempt {
            Self::request_matches_intent(&attempt.intent, redaction, row, &request, false)?;
            if attempt.intent.intent_payload == *request.intent.payload_id() {
                let unlink_dispatched = attempt.has_progress(PROGRESS_UNLINK_DISPATCHED);
                let sync_pending = attempt.has_progress(PROGRESS_UNLINKED_SYNC_PENDING);
                Some((attempt.intent, unlink_dispatched, sync_pending))
            } else if attempt.progress.is_empty()
                && request.intent.entry_index() > attempt.intent.witness_entry_index
            {
                None
            } else {
                return Err(PhysicalDisposalError::EvidenceConflict("intent payload"));
            }
        } else {
            None
        };
        let (intent, unlink_dispatched, sync_pending) = if let Some(existing) = existing_open {
            existing
        } else {
            if request.hold.open_hold {
                return Err(PhysicalDisposalError::HoldOpen);
            }
            let prior_attempts = journal.attempt_count(redaction.generation, row.copy_id);
            if prior_attempts >= MAX_PHYSICAL_DISPOSAL_ATTEMPTS {
                return Err(PhysicalDisposalError::RetryExhausted);
            }
            if let Some(previous) = journal
                .attempts
                .get(&key)
                .and_then(|attempts| attempts.last())
            {
                let same_witness = previous.intent.intent_payload == *request.intent.payload_id()
                    && previous.intent.witness_entry_index == request.intent.entry_index();
                let forward_witness =
                    request.intent.entry_index() > previous.intent.witness_entry_index;
                if !same_witness && !forward_witness {
                    return Err(PhysicalDisposalError::EvidenceConflict("intent payload"));
                }
            }
            let metadata = self
                .storage
                .stat(&request.copy_path)
                .map_err(PhysicalDisposalError::Storage)?;
            if metadata != request.hold.metadata {
                return Err(PhysicalDisposalError::StaleObjectFence);
            }
            let attempt = u64::try_from(prior_attempts.saturating_add(1))
                .map_err(|_| PhysicalDisposalError::InvalidInput("attempt does not fit"))?;
            let intent = Self::request_intent(redaction, row, &request, attempt);
            self.append_record(&intent)?;
            (intent, false, false)
        };

        let current = match self.storage.stat(&request.copy_path) {
            Ok(metadata) => Some(metadata),
            Err(StorageFailure::NotFound) => None,
            Err(failure) => {
                if unlink_dispatched || sync_pending {
                    return Err(PhysicalDisposalError::Storage(failure));
                }
                if request.hold.open_hold {
                    return self.finish_signed_outcome(
                        context,
                        OUTCOME_ERROR,
                        &intent,
                        signer,
                        BASE_OUTCOME_FACTS,
                    );
                }
                return Err(PhysicalDisposalError::Storage(failure));
            }
        };

        if request.hold.open_hold {
            if unlink_dispatched && current.is_none() {
                return Err(PhysicalDisposalError::HoldOpen);
            }
            let Some(metadata) = current else {
                return self.finish_signed_outcome(
                    context,
                    OUTCOME_MISSING,
                    &intent,
                    signer,
                    Self::outcome_fact_flags(false, false),
                );
            };
            if metadata.generation != intent.copy_generation
                || metadata.fence.get() != intent.copy_fence
            {
                return Err(PhysicalDisposalError::StaleObjectFence);
            }
            let outcome = if unlink_dispatched {
                OUTCOME_ERROR
            } else {
                OUTCOME_RETAINED_UNDER_HOLD
            };
            return self.finish_signed_outcome(
                context,
                outcome,
                &intent,
                signer,
                Self::outcome_fact_flags(true, false),
            );
        }

        if let Some(metadata) = current
            && (metadata.generation != intent.copy_generation
                || metadata.fence.get() != intent.copy_fence)
        {
            return Err(PhysicalDisposalError::StaleObjectFence);
        }

        if sync_pending {
            if current.is_some() {
                return self.finish_signed_outcome(
                    context,
                    OUTCOME_ERROR,
                    &intent,
                    signer,
                    Self::outcome_fact_flags(true, true),
                );
            }
            self.storage
                .sync_dir(&request.copy_path.parent())
                .map_err(PhysicalDisposalError::Storage)?;
            return self.finish_signed_outcome(
                context,
                OUTCOME_REMOVED,
                &intent,
                signer,
                Self::outcome_fact_flags(true, true),
            );
        }

        if unlink_dispatched {
            if current.is_none() {
                self.storage
                    .sync_dir(&request.copy_path.parent())
                    .map_err(PhysicalDisposalError::Storage)?;
                return self.finish_signed_outcome(
                    context,
                    OUTCOME_MISSING,
                    &intent,
                    signer,
                    Self::outcome_fact_flags(true, true),
                );
            }
            return self.finish_signed_outcome(
                context,
                OUTCOME_ERROR,
                &intent,
                signer,
                Self::outcome_fact_flags(true, true),
            );
        }

        let Some(metadata) = current else {
            return self.finish_signed_outcome(
                context,
                OUTCOME_MISSING,
                &intent,
                signer,
                Self::outcome_fact_flags(true, true),
            );
        };

        let removed_ack = Self::sign_outcome(
            redaction,
            request.copy_index,
            row,
            OUTCOME_REMOVED,
            request.intent,
            signer,
        )?;
        let dispatch_progress = Self::progress_record(&intent, PROGRESS_UNLINK_DISPATCHED);
        self.append_record(&dispatch_progress)?;

        match self
            .storage
            .unlink_expected(&request.copy_path, metadata.generation, metadata.fence)
        {
            Ok(()) => {
                if let Err(failure) = self.storage.sync_dir(&request.copy_path.parent()) {
                    if matches!(
                        failure,
                        StorageFailure::GenerationMismatch { .. }
                            | StorageFailure::FenceMismatch { .. }
                    ) {
                        return Err(PhysicalDisposalError::StaleObjectFence);
                    }
                    let sync_pending =
                        Self::progress_record(&intent, PROGRESS_UNLINKED_SYNC_PENDING);
                    self.append_record(&sync_pending)?;
                    return Err(PhysicalDisposalError::Storage(failure));
                }
                self.finish_outcome(
                    context,
                    OUTCOME_REMOVED,
                    &intent,
                    removed_ack,
                    Self::outcome_fact_flags(true, true),
                )
            }
            Err(StorageFailure::NotFound) => self.finish_signed_outcome(
                context,
                OUTCOME_MISSING,
                &intent,
                signer,
                Self::outcome_fact_flags(true, true),
            ),
            Err(
                StorageFailure::GenerationMismatch { .. } | StorageFailure::FenceMismatch { .. },
            ) => Err(PhysicalDisposalError::StaleObjectFence),
            Err(_) => {
                let copy_survives = match self.storage.stat(&request.copy_path) {
                    Ok(current_metadata) => {
                        if current_metadata.generation != metadata.generation
                            || current_metadata.fence != metadata.fence
                        {
                            return Err(PhysicalDisposalError::StaleObjectFence);
                        }
                        true
                    }
                    Err(StorageFailure::NotFound) => false,
                    Err(failure) => return Err(PhysicalDisposalError::Storage(failure)),
                };
                if copy_survives {
                    self.finish_signed_outcome(
                        context,
                        OUTCOME_ERROR,
                        &intent,
                        signer,
                        Self::outcome_fact_flags(true, true),
                    )
                } else {
                    self.storage
                        .sync_dir(&request.copy_path.parent())
                        .map_err(PhysicalDisposalError::Storage)?;
                    self.finish_signed_outcome(
                        context,
                        OUTCOME_MISSING,
                        &intent,
                        signer,
                        Self::outcome_fact_flags(true, true),
                    )
                }
            }
        }
    }
}
