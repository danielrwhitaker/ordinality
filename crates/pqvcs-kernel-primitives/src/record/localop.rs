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
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::DecodeError;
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
