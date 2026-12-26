//! Action records (`pqvcs/action/v1`, Requirements 8.1, 8.2, 8.5).
//!
//! Fields after the signed header, in order:
//!
//! | # | Field | Encoding |
//! | --- | --- | --- |
//! | 1 | action type | u64, 1 to 10 |
//! | 2 | actor Key_ID | bytes (48) |
//! | 3 | device or workload ID | bytes |
//! | 4 | delegation Entry_ID | bytes, absent unless an agent acts |
//! | 5 | agent run ID | bytes, absent unless an agent acts; present exactly when field 4 is |
//! | 6 | scope | repository ID (bytes), paths (list<bytes>) |
//! | 7 | base | log index (u64), Entry_ID (bytes); zero and empty when there is no base |
//! | 8 | input Object_IDs | list<(bytes alg, bytes digest)> |
//! | 9 | output Object_IDs | list<(bytes alg, bytes digest)> |
//! | 10 | intent attachment ID | Object_ID (two byte strings), or absent (one empty byte string) |
//! | 11 | client time | u64 |
//!
//! There is no log index, previous entry hash or server time: those belong to
//! the server envelope (Requirement 8.2).
//!
//! Absent fields are zero-length byte strings, so a present value of one of
//! the optional fields must be non-empty; the decoder reads an empty value as
//! absent. Fields 4 and 5 are both present or both absent (Requirement 8.7).

use crate::crypto::KeyId;
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::DecodeError;
use crate::hash::ObjectId;
use crate::record::Signable;

/// The kinds of action (Requirement 8.5). The code is the encoded value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ActionType {
    /// 1: land a change.
    Land,
    /// 2: review.
    Review,
    /// 3: approval.
    Approval,
    /// 4: permission change.
    PermissionChange,
    /// 5: agent run start.
    AgentRunStart,
    /// 6: redaction.
    Redaction,
    /// 7: undo.
    Undo,
    /// 8: quarantine decision.
    QuarantineDecision,
    /// 9: attestation.
    Attestation,
    /// 10: key change.
    KeyChange,
}

impl ActionType {
    /// Every action type, in code order.
    pub const ALL: [Self; 10] = [
        Self::Land,
        Self::Review,
        Self::Approval,
        Self::PermissionChange,
        Self::AgentRunStart,
        Self::Redaction,
        Self::Undo,
        Self::QuarantineDecision,
        Self::Attestation,
        Self::KeyChange,
    ];

    /// The encoded code, 1 to 10.
    pub fn code(&self) -> u64 {
        match self {
            Self::Land => 1,
            Self::Review => 2,
            Self::Approval => 3,
            Self::PermissionChange => 4,
            Self::AgentRunStart => 5,
            Self::Redaction => 6,
            Self::Undo => 7,
            Self::QuarantineDecision => 8,
            Self::Attestation => 9,
            Self::KeyChange => 10,
        }
    }

    /// The action type with this code.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }
}

/// The repository and paths an action touches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActionScope {
    /// The repository ID.
    pub repository: Vec<u8>,
    /// Repo-relative, `/`-separated paths.
    pub paths: Vec<Vec<u8>>,
}

/// The log entry an action builds on.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Base {
    /// The base entry's log index.
    pub index: u64,
    /// The base entry's Entry_ID (non-empty).
    pub entry_id: Vec<u8>,
}

/// An action record: what a client signs for one action (Requirement 8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionRecord {
    /// The action type.
    pub action_type: ActionType,
    /// The actor's Key_ID (composite or strict).
    pub actor: KeyId,
    /// The device or workload ID.
    pub device: Vec<u8>,
    /// The delegation's Entry_ID, when an agent acts (non-empty when present).
    pub delegation: Option<Vec<u8>>,
    /// The agent run ID, when an agent acts (non-empty when present).
    pub agent_run: Option<Vec<u8>>,
    /// The scope.
    pub scope: ActionScope,
    /// The base entry, if any.
    pub base: Option<Base>,
    /// Input Object_IDs.
    pub inputs: Vec<ObjectId>,
    /// Output Object_IDs.
    pub outputs: Vec<ObjectId>,
    /// The intent attachment's Object_ID, if any.
    pub intent: Option<ObjectId>,
    /// Client time in milliseconds since the Unix epoch. Informational only.
    pub client_time: u64,
}

/// Writes an optional Object_ID: two byte strings, or one empty byte string when absent.
#[doc(hidden)]
pub fn encode_optional_object_id(e: &mut Encoder, id: Option<&ObjectId>) {
    match id {
        Some(id) => id.encode_into(e),
        None => e.absent(),
    }
}

/// Reads an optional Object_ID written by [`encode_optional_object_id`].
/// An Object_ID's algorithm name is never empty, so an empty first byte
/// string can only mean "absent".
#[doc(hidden)]
pub fn decode_optional_object_id(d: &mut Decoder<'_>) -> Result<Option<ObjectId>, DecodeError> {
    let name = d.bytes()?;
    if name.is_empty() {
        return Ok(None);
    }
    let alg = crate::hash::HashAlgorithm::from_name(name).ok_or(DecodeError::InvalidValue {
        field: "object id algorithm",
    })?;
    let digest = d.bytes()?;
    ObjectId::from_digest(alg, digest)
        .map(Some)
        .map_err(|_| DecodeError::InvalidValue {
            field: "object id digest",
        })
}

/// Encodes `(delegation, agent_run)`, refusing empty values or a half-present
/// pair (Requirements 8.7, 12.7).
#[doc(hidden)]
pub fn encode_agent_fields(e: &mut Encoder, delegation: Option<&[u8]>, agent_run: Option<&[u8]>) {
    if delegation.is_some_and(<[u8]>::is_empty) {
        e.refuse("delegation Entry_ID is empty");
    }
    if agent_run.is_some_and(<[u8]>::is_empty) {
        e.refuse("agent run ID is empty");
    }
    if delegation.is_some() != agent_run.is_some() {
        e.refuse("delegation and agent run must both be present or both be absent");
    }
    e.optional(delegation);
    e.optional(agent_run);
}

/// The delegation Entry_ID and agent run ID are both present (an agent acts)
/// or both absent (a person acts); anything else is
/// [`DecodeError::InvalidValue`] for `"agent run"` (Requirements 8.7, 12.7).
#[doc(hidden)]
pub fn check_agent_fields(
    delegation: Option<&[u8]>,
    agent_run: Option<&[u8]>,
) -> Result<(), DecodeError> {
    if delegation.is_some() == agent_run.is_some() {
        Ok(())
    } else {
        Err(DecodeError::InvalidValue { field: "agent run" })
    }
}

/// Reads a 48-byte Key_ID.
#[doc(hidden)]
pub fn decode_key_id(d: &mut Decoder<'_>, field: &'static str) -> Result<KeyId, DecodeError> {
    KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue { field })
}

/// Reads a list of byte strings.
#[doc(hidden)]
pub fn decode_byte_list(d: &mut Decoder<'_>) -> Result<Vec<Vec<u8>>, DecodeError> {
    d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes().map(<[u8]>::to_vec))
}

/// Reads a list of Object_IDs.
#[doc(hidden)]
pub fn decode_object_ids(d: &mut Decoder<'_>) -> Result<Vec<ObjectId>, DecodeError> {
    d.list(ObjectId::MIN_ENCODED_LEN, ObjectId::decode_from)
}

impl Signable for ActionRecord {
    const TAG: DomainTag = DomainTag::ACTION;

    fn encode_fields(&self, e: &mut Encoder) {
        e.u64(self.action_type.code());
        e.bytes(self.actor.as_bytes());
        e.bytes(&self.device);
        encode_agent_fields(e, self.delegation.as_deref(), self.agent_run.as_deref());
        e.bytes(&self.scope.repository);
        e.list(&self.scope.paths, |e, p| e.bytes(p));
        match &self.base {
            Some(b) => {
                if b.entry_id.is_empty() {
                    e.refuse("base Entry_ID is empty");
                }
                e.u64(b.index);
                e.bytes(&b.entry_id);
            }
            None => {
                e.u64(0);
                e.absent();
            }
        }
        e.list(&self.inputs, |e, id| id.encode_into(e));
        e.list(&self.outputs, |e, id| id.encode_into(e));
        encode_optional_object_id(e, self.intent.as_ref());
        e.u64(self.client_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let action_type = ActionType::from_code(d.u64()?).ok_or(DecodeError::InvalidValue {
            field: "action type",
        })?;
        let actor = decode_key_id(d, "actor key id")?;
        let device = d.bytes()?.to_vec();
        let delegation = d.optional()?.map(<[u8]>::to_vec);
        let agent_run = d.optional()?.map(<[u8]>::to_vec);
        check_agent_fields(delegation.as_deref(), agent_run.as_deref())?;
        let scope = ActionScope {
            repository: d.bytes()?.to_vec(),
            paths: decode_byte_list(d)?,
        };
        let base_index = d.u64()?;
        let base = match d.optional()? {
            Some(entry_id) => Some(Base {
                index: base_index,
                entry_id: entry_id.to_vec(),
            }),
            // "No base" has exactly one encoding: index zero and an empty Entry_ID.
            None if base_index == 0 => None,
            None => return Err(DecodeError::InvalidValue { field: "base" }),
        };
        let inputs = decode_object_ids(d)?;
        let outputs = decode_object_ids(d)?;
        let intent = decode_optional_object_id(d)?;
        let client_time = d.u64()?;
        Ok(Self {
            action_type,
            actor,
            device,
            delegation,
            agent_run,
            scope,
            base,
            inputs,
            outputs,
            intent,
            client_time,
        })
    }
}
