//! Local operation records (`pqvcs/localop/v1`, Requirements 12.1, 12.2, 12.5).
//!
//! Fields after the signed header, in the Requirement 12.1 order:
//!
//! | # | Field | Encoding |
//! | --- | --- | --- |
//! | 1 | operation type | u64 (codes are defined by M2) |
//! | 2 | repository ID | bytes |
//! | 3 | signer Key_ID | bytes (48): a device key, or an agent key for agent runs |
//! | 4 | delegation Entry_ID | bytes, absent for people |
//! | 5 | agent run ID | bytes, absent for people; present exactly when field 4 is (Requirement 12.7) |
//! | 6 | previous operation hash | bytes |
//! | 7 | input Object_IDs | list<(bytes alg, bytes digest)> |
//! | 8 | output Object_IDs | list<(bytes alg, bytes digest)> |
//! | 9 | client time | u64 |
//!
//! **Chain links use payloads only (Requirements 12.2, 12.5, 8.6).** The
//! previous operation hash is `H(previous record's signed payload)`, never a
//! hash that covers its signature, and the all-zero hash for a signer's first
//! operation. Re-signing or malleating an earlier record therefore never
//! breaks the chain. [`previous_operation_hash`] computes it.

use crate::crypto::KeyId;
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::action::{
    check_agent_fields, decode_key_id, decode_object_ids, encode_agent_fields,
};
use crate::record::{Signable, SignedRecord};

/// A signed record of one device-local operation (Requirement 12.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOperationRecord {
    /// The operation type. M1 fixes only the field; M2 defines the codes.
    pub operation_type: u64,
    /// The repository ID.
    pub repository: Vec<u8>,
    /// The signer's Key_ID: a device key, or an agent key for agent runs.
    pub signer: KeyId,
    /// The delegation's Entry_ID, for agent runs (non-empty when present).
    pub delegation: Option<Vec<u8>>,
    /// The agent run ID, for agent runs (non-empty when present).
    pub agent_run: Option<Vec<u8>>,
    /// `H(previous record's signed payload)`, or the zero hash for the first
    /// operation; see [`previous_operation_hash`].
    pub previous: Vec<u8>,
    /// Input Object_IDs.
    pub inputs: Vec<ObjectId>,
    /// Output Object_IDs.
    pub outputs: Vec<ObjectId>,
    /// Client time in milliseconds since the Unix epoch.
    pub client_time: u64,
}

impl Signable for LocalOperationRecord {
    const TAG: DomainTag = DomainTag::LOCAL_OP;

    fn encode_fields(&self, e: &mut Encoder) {
        e.u64(self.operation_type);
        e.bytes(&self.repository);
        e.bytes(self.signer.as_bytes());
        encode_agent_fields(e, self.delegation.as_deref(), self.agent_run.as_deref());
        e.bytes(&self.previous);
        e.list(&self.inputs, |e, id| id.encode_into(e));
        e.list(&self.outputs, |e, id| id.encode_into(e));
        e.u64(self.client_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let operation_type = d.u64()?;
        let repository = d.bytes()?.to_vec();
        let signer = decode_key_id(d, "signer key id")?;
        let delegation = d.optional()?.map(<[u8]>::to_vec);
        let agent_run = d.optional()?.map(<[u8]>::to_vec);
        check_agent_fields(delegation.as_deref(), agent_run.as_deref())?;
        Ok(Self {
            operation_type,
            repository,
            signer,
            delegation,
            agent_run,
            previous: d.bytes()?.to_vec(),
            inputs: decode_object_ids(d)?,
            outputs: decode_object_ids(d)?,
            client_time: d.u64()?,
        })
    }
}

/// The Operation type codes M2 defines (M2 Requirement 5.2; M2 design.md,
/// Data Models, "Operation"), plus M3's Git bridge codes. The record itself is
/// unchanged; these are the values of its operation type field.
pub mod op_type {
    /// 1: `ord init`.
    pub const INIT: u64 = 1;
    /// 2: a snapshot of the working copy.
    pub const SNAPSHOT: u64 = 2;
    /// 3: `ord save`.
    pub const SAVE: u64 = 3;
    /// 4: `ord undo`.
    pub const UNDO: u64 = 4;
    /// 5: `ord restore`.
    pub const RESTORE: u64 = 5;
    /// 6: an agent run's start.
    pub const RUN_START: u64 = 6;
    /// 7: an agent run's end.
    pub const RUN_END: u64 = 7;
    /// 8: `ord undo --run`.
    pub const UNDO_RUN: u64 = 8;
    /// 9: a rescue of unrecorded disk content before checkout.
    pub const RESCUE: u64 = 9;
    /// 10: a run closed after its `ord agent` wrapper died.
    pub const RUN_CLOSED: u64 = 10;
    /// 11: a Git import.
    pub const GIT_IMPORT: u64 = 11;
    /// 12: a Git export.
    pub const GIT_EXPORT: u64 = 12;
    /// 13: `ord rebase`.
    pub const REBASE: u64 = 13;
    /// 14: `ord merge`.
    pub const MERGE: u64 = 14;
    /// 15: `ord duplicate`.
    pub const DUPLICATE: u64 = 15;
    /// 16: `ord tag`.
    pub const TAG: u64 = 16;
    /// 17: `ord op restore`.
    pub const OP_RESTORE: u64 = 17;
    /// 18: `ord undo --op <OP> --selective`.
    pub const UNDO_SELECTIVE: u64 = 18;
    /// 19: `ord workspace`.
    pub const WORKSPACE: u64 = 19;
    /// 20: `ord branch`.
    pub const BRANCH: u64 = 20;
    /// 21: `ord switch`.
    pub const SWITCH: u64 = 21;
    /// 22: `ord stash push`.
    pub const STASH_PUSH: u64 = 22;
    /// 23: `ord stash pop`.
    pub const STASH_POP: u64 = 23;
    /// 24: `ord stash drop`.
    pub const STASH_DROP: u64 = 24;
    /// 25: `ord gc` oplog compaction checkpoint.
    pub const CHECKPOINT: u64 = 25;
}

/// Canonical manifest object anchored by a device-signed `op_type::CHECKPOINT`
/// operation (`pqvcs/oplog-checkpoint/v1`).
///
/// Captures the exact state at the end of a compacted operation-log prefix:
/// the active `View`, each signer's prior `Op_Log_Head_Hash`, all Git sync
/// entries accumulated up to the checkpoint, the hash of the raw archived
/// prefix bytes, and the cumulative number of compacted operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpLogCheckpoint {
    /// Active `View` Object_ID at the checkpoint boundary.
    pub view: ObjectId,
    /// Per-signer `Op_Log_Head_Hash` at the end of the compacted prefix,
    /// strictly sorted by `KeyId` bytes.
    pub signer_heads: Vec<(KeyId, Vec<u8>)>,
    /// Accumulated `(operation_type, Git_Sync_Record Object_ID)` pairs from
    /// the compacted prefix, in log order.
    pub git_sync_entries: Vec<(u64, ObjectId)>,
    /// Digest of the raw uncompressed framed oplog bytes of the compacted
    /// prefix under the repository's hash algorithm.
    pub archived_prefix_hash: Vec<u8>,
    /// Cumulative number of compacted operations represented by this checkpoint.
    pub compacted_ops: u64,
}

impl OpLogCheckpoint {
    /// Looks up a signer's prior `Op_Log_Head_Hash` recorded in this checkpoint.
    pub fn signer_head(&self, signer: &KeyId) -> Option<&[u8]> {
        self.signer_heads
            .binary_search_by(|(k, _)| k.as_bytes().cmp(signer.as_bytes()))
            .ok()
            .and_then(|idx| self.signer_heads.get(idx))
            .map(|(_, h)| h.as_slice())
    }

    /// Returns the latest `Git_Sync_Record` Object_ID recorded in this checkpoint, if any.
    pub fn latest_git_sync(&self) -> Option<&ObjectId> {
        self.git_sync_entries.last().map(|(_, id)| id)
    }
}

impl Canonical for OpLogCheckpoint {
    const TAG: DomainTag = DomainTag::OPLOG_CHECKPOINT;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        // Validate strict sorting of signer_heads and valid git_sync_entries.
        for pair in self.signer_heads.windows(2) {
            let Some([(a, _), (b, _)]) = Some(pair) else {
                continue;
            };
            if a.as_bytes() >= b.as_bytes() {
                return Err(KernelError::InvalidParams(
                    "checkpoint signer_heads must be strictly sorted by KeyId",
                ));
            }
        }
        for (_, head) in &self.signer_heads {
            if head.is_empty() {
                return Err(KernelError::InvalidParams(
                    "checkpoint signer head hash must be non-empty",
                ));
            }
        }
        for &(op_t, _) in &self.git_sync_entries {
            if !matches!(op_t, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
                return Err(KernelError::InvalidParams(
                    "checkpoint git_sync_entries must only contain GIT_IMPORT or GIT_EXPORT",
                ));
            }
        }
        if self.archived_prefix_hash.is_empty() {
            return Err(KernelError::InvalidParams(
                "checkpoint archived_prefix_hash must be non-empty",
            ));
        }
        let mut e = Encoder::new(Self::TAG);
        self.view.encode_into(&mut e);
        e.list(&self.signer_heads, |e, (key_id, head)| {
            e.bytes(key_id.as_bytes());
            e.bytes(head);
        });
        e.list(&self.git_sync_entries, |e, (op_t, sync_id)| {
            e.u64(*op_t);
            sync_id.encode_into(e);
        });
        e.bytes(&self.archived_prefix_hash);
        e.u64(self.compacted_ops);
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let view = ObjectId::decode_from(&mut d)?;
        let head_item_min = Decoder::MIN_BYTES_LEN.saturating_mul(2);
        let signer_heads = d.list(head_item_min, |d| {
            let key_id = decode_key_id(d, "checkpoint signer key id")?;
            let head = d.bytes()?.to_vec();
            if head.is_empty() {
                return Err(DecodeError::InvalidValue {
                    field: "checkpoint signer head hash",
                });
            }
            Ok((key_id, head))
        })?;
        for pair in signer_heads.windows(2) {
            if let [(a, _), (b, _)] = pair
                && a.as_bytes() >= b.as_bytes()
            {
                return Err(DecodeError::InvalidValue {
                    field: "checkpoint signer_heads order",
                });
            }
        }
        let sync_item_min = Decoder::MIN_U64_LEN.saturating_add(ObjectId::MIN_ENCODED_LEN);
        let git_sync_entries = d.list(sync_item_min, |d| {
            let op_t = d.u64()?;
            if !matches!(op_t, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
                return Err(DecodeError::InvalidValue {
                    field: "checkpoint git sync operation type",
                });
            }
            let sync_id = ObjectId::decode_from(d)?;
            Ok((op_t, sync_id))
        })?;
        let archived_prefix_hash = d.bytes()?.to_vec();
        if archived_prefix_hash.is_empty() {
            return Err(DecodeError::InvalidValue {
                field: "checkpoint archived prefix hash",
            });
        }
        let compacted_ops = d.u64()?;
        d.finish()?;
        Ok(Self {
            view,
            signer_heads,
            git_sync_entries,
            archived_prefix_hash,
            compacted_ops,
        })
    }
}

/// The Op_ID of `op`: `alg` applied to its signed payload only, written as an
/// Object_ID of `alg` (M2 Requirements 5.4, 5.7). It equals
/// [`previous_operation_hash`] of the same record, so a chain link and an
/// undo reference to the same Operation are the same value.
pub fn op_id(op: &SignedRecord<LocalOperationRecord>, alg: HashAlgorithm) -> ObjectId {
    ObjectId::of_encoded(alg, &op.payload)
}

/// The previous operation hash for the record that follows `previous`:
/// `alg` applied to `previous`'s signed payload, excluding its signature
/// (Requirement 12.5), or the all-zero hash of `alg`'s length when there is
/// no previous operation (Requirement 12.2).
pub fn previous_operation_hash(
    previous: Option<&SignedRecord<LocalOperationRecord>>,
    alg: HashAlgorithm,
) -> Vec<u8> {
    match previous {
        Some(p) => alg.digest(&p.payload),
        None => alg.zero(),
    }
}
