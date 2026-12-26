//! Reference encoders for M2's formats, written from the Data Models tables in
//! `.kiro/specs/m2-local-daily-driver/design.md` without calling production
//! code.
//!
//! - **Tree** (`pqvcs/tree/v1`): entries, a list of (name bytes, kind u64,
//!   target Object_ID), strictly ascending by name bytes; kinds 1 file,
//!   2 executable file, 3 symlink, 4 directory, 5 conflict, 6 submodule.
//! - **Change** (`pqvcs/change/v1`): Change_ID (16 bytes), parents
//!   (list<Object_ID>), predecessors (list<Object_ID>), tree (Object_ID),
//!   description (bytes), time (u64).
//! - **View** (`pqvcs/view/v1`): working-copy Revision (Object_ID), branches
//!   (list of name bytes and Revision Object_ID), strictly ascending by name.
//! - **Conflict** (`pqvcs/conflict/v1`): origin (u64, 1 undo by agent run),
//!   then base, current and other, each a kind (u64, 0 for absent) and an
//!   Object_ID (absent: one empty byte string, as M1's ActionRecord intent).
//! - **StoredRecord** (`pqvcs/storedrecord/v1`): payload (bytes), signature
//!   algorithm ID (bytes), signature (bytes).
//! - **PublicKeyFile** (`pqvcs/publickey/v1`): one Typed_Public_Key, the
//!   algorithm ID (bytes) then the key (bytes).
//! - **Local operation** (`pqvcs/localop/v1`, M1 Data Models, unchanged): the
//!   signed header, then operation type (u64), repository ID, signer Key_ID,
//!   delegation Entry_ID and agent run ID (absent for people), previous
//!   operation hash, input and output Object_IDs (lists), client time (u64).
//!   M2 fixes the type codes 1 to 10.
//! - **Op_ID** (M2 Requirement 5.7): the repository hash of the payload only.
//!
//! Object_IDs are passed in as the reference encoder's fields (an algorithm
//! name and a digest, from [`super::encoding::object_id`]), or [`absent_id`].

use super::encoding::{encode_fields, encode_record, Field};
use super::hash::digest_by_name;

/// `pqvcs/tree/v1`
pub const TAG_TREE: &str = "pqvcs/tree/v1";
/// `pqvcs/change/v1`
pub const TAG_CHANGE: &str = "pqvcs/change/v1";
/// `pqvcs/view/v1`
pub const TAG_VIEW: &str = "pqvcs/view/v1";
/// `pqvcs/conflict/v1`
pub const TAG_CONFLICT: &str = "pqvcs/conflict/v1";
/// `pqvcs/conflict/v2`
pub(crate) const TAG_CONFLICT_V2: &str = "pqvcs/conflict/v2";
/// `pqvcs/storedrecord/v1`
pub const TAG_STORED_RECORD: &str = "pqvcs/storedrecord/v1";
/// `pqvcs/publickey/v1`
pub const TAG_PUBLIC_KEY: &str = "pqvcs/publickey/v1";
/// `pqvcs/localop/v1` (M1)
pub(crate) const TAG_LOCAL_OP: &str = "pqvcs/localop/v1";

/// Entry_Kind numbers (M2 Requirement 2.3).
pub const KIND_FILE: u64 = 1;
/// Entry_Kind numbers (M2 Requirement 2.3).
pub const KIND_EXECUTABLE: u64 = 2;
/// Entry_Kind numbers (M2 Requirement 2.3).
pub const KIND_SYMLINK: u64 = 3;
/// Entry_Kind numbers (M2 Requirement 2.3).
pub const KIND_DIRECTORY: u64 = 4;
/// Entry_Kind numbers (M2 Requirement 2.3).
pub const KIND_CONFLICT: u64 = 5;
/// Entry_Kind numbers (M3 Requirement 2.5).
pub const KIND_SUBMODULE: u64 = 6;
/// The kind number of an absent Conflict side.
pub const KIND_ABSENT: u64 = 0;

/// Conflict origin: undo by agent run.
pub const ORIGIN_UNDO_RUN: u64 = 1;
/// Conflict origin: merge.
pub const ORIGIN_MERGE: u64 = 2;
/// Conflict origin: rebase or duplicate.
pub const ORIGIN_REBASE: u64 = 3;

/// Local operation type codes covered by `vectors/history/operations.txt`, in
/// order: init, snapshot, save, undo, restore, agent run start, agent run end,
/// undo by agent run, rescue, run closed, rebase, merge, duplicate, tag.
pub const OP_TYPES: [(u64, &str); 14] = [
    (1, "init"),
    (2, "snapshot"),
    (3, "save"),
    (4, "undo"),
    (5, "restore"),
    (6, "run-start"),
    (7, "run-end"),
    (8, "undo-run"),
    (9, "rescue"),
    (10, "run-closed"),
    (13, "rebase"),
    (14, "merge"),
    (15, "duplicate"),
    (16, "tag"),
];

/// Frame overhead of the Operation_Log (M2 Requirement 4.2): a 4-byte length
/// and a 4-byte CRC32C.
pub const FRAME_OVERHEAD: usize = 8;

/// The longest Stored_Record an Operation_Log frame may hold (M2 Requirement 4.10).
pub const MAX_OP_RECORD: usize = 64 * 1024;

/// An absent Object_ID: one empty byte string.
pub fn absent_id() -> Vec<Field> {
    vec![Field::Absent]
}

/// One Tree_Entry, in reference vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The name bytes.
    pub name: Vec<u8>,
    /// The Entry_Kind number.
    pub kind: u64,
    /// The target Object_ID's fields.
    pub target: Vec<Field>,
}

fn entry_item(e: &Entry) -> Vec<Field> {
    let mut item = vec![Field::Bytes(e.name.clone()), Field::U64(e.kind)];
    item.extend(e.target.iter().cloned());
    item
}

/// A Tree's encoding with the entries in the order given (for malformed cases).
pub fn tree_in_order(entries: &[Entry]) -> Vec<u8> {
    encode_record(
        TAG_TREE,
        &[Field::List(entries.iter().map(entry_item).collect())],
    )
}

/// A Tree's encoding: the entries sorted by name bytes, as the format requires.
pub fn tree(entries: &[Entry]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    tree_in_order(&sorted)
}

/// A Change's encoding.
pub fn change(
    change_id: &[u8],
    parents: &[Vec<Field>],
    predecessors: &[Vec<Field>],
    tree: &[Field],
    description: &[u8],
    time: u64,
) -> Vec<u8> {
    let mut fields = vec![
        Field::Bytes(change_id.to_vec()),
        Field::List(parents.to_vec()),
        Field::List(predecessors.to_vec()),
    ];
    fields.extend(tree.iter().cloned());
    fields.push(Field::Bytes(description.to_vec()));
    fields.push(Field::U64(time));
    encode_record(TAG_CHANGE, &fields)
}

fn branch_item((name, id): &(Vec<u8>, Vec<Field>)) -> Vec<Field> {
    let mut item = vec![Field::Bytes(name.clone())];
    item.extend(id.iter().cloned());
    item
}

/// A View's encoding with the branches in the order given (for malformed cases).
pub fn view_in_order(working_copy: &[Field], branches: &[(Vec<u8>, Vec<Field>)]) -> Vec<u8> {
    let mut fields = working_copy.to_vec();
    fields.push(Field::List(branches.iter().map(branch_item).collect()));
    encode_record(TAG_VIEW, &fields)
}

/// A View's encoding: branches sorted by name bytes, as the format requires.
pub fn view(working_copy: &[Field], branches: &[(Vec<u8>, Vec<Field>)]) -> Vec<u8> {
    let mut sorted = branches.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    view_in_order(working_copy, &sorted)
}

/// One Conflict side: a kind number and the target's fields ([`absent_id`]
/// when absent). No check: malformed sides are built with this too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Side {
    /// The kind number, 0 for absent.
    pub kind: u64,
    /// The target's fields.
    pub target: Vec<Field>,
}

impl Side {
    /// An absent side: kind 0 and an absent Object_ID.
    pub fn absent() -> Self {
        Self {
            kind: KIND_ABSENT,
            target: absent_id(),
        }
    }
}

/// A Conflict's encoding.
pub fn conflict(origin: u64, base: &Side, current: &Side, other: &Side) -> Vec<u8> {
    let mut fields = vec![Field::U64(origin)];
    for side in [base, current, other] {
        fields.push(Field::U64(side.kind));
        fields.extend(side.target.iter().cloned());
    }
    encode_record(TAG_CONFLICT, &fields)
}

fn side_item(side: &Side) -> Vec<Field> {
    let mut item = vec![Field::U64(side.kind)];
    item.extend(side.target.iter().cloned());
    item
}

/// A MultiConflict's encoding (`pqvcs/conflict/v2`).
pub fn multi_conflict(origin: u64, bases: &[Side], adds: &[Side]) -> Vec<u8> {
    encode_record(
        TAG_CONFLICT_V2,
        &[
            Field::U64(origin),
            Field::List(bases.iter().map(side_item).collect()),
            Field::List(adds.iter().map(side_item).collect()),
        ],
    )
}

/// A Stored_Record's encoding.
pub fn stored_record(payload: &[u8], sig_alg_id: &str, signature: &[u8]) -> Vec<u8> {
    encode_record(
        TAG_STORED_RECORD,
        &[
            Field::Bytes(payload.to_vec()),
            Field::Bytes(sig_alg_id.as_bytes().to_vec()),
            Field::Bytes(signature.to_vec()),
        ],
    )
}

/// A signer public key file's encoding: algorithm ID, then the encoded key
/// (the ML-DSA key, followed by the ECDSA point for composite keys).
pub fn public_key_file(alg_id: &str, encoded_key: &[u8]) -> Vec<u8> {
    encode_record(
        TAG_PUBLIC_KEY,
        &[
            Field::Bytes(alg_id.as_bytes().to_vec()),
            Field::Bytes(encoded_key.to_vec()),
        ],
    )
}

/// The fields of a Local_Operation_Record after the signed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOp {
    /// Operation type code.
    pub op_type: u64,
    /// Repository ID bytes.
    pub repository: Vec<u8>,
    /// Signer Key_ID.
    pub signer: Vec<u8>,
    /// Delegation Entry_ID, `None` for people.
    pub delegation: Option<Vec<u8>>,
    /// Agent run ID, `None` for people.
    pub agent_run: Option<Vec<u8>>,
    /// Previous operation hash.
    pub previous: Vec<u8>,
    /// Inputs, each an Object_ID's fields.
    pub inputs: Vec<Vec<Field>>,
    /// Outputs, each an Object_ID's fields.
    pub outputs: Vec<Vec<Field>>,
    /// Client time.
    pub client_time: u64,
}

/// A Local_Operation_Record payload: tag, the signed header fields
/// (`header`, from [`super::keys::header_fields`]), then the record's fields.
pub fn local_op(header: &[Field], op: &LocalOp) -> Vec<u8> {
    let optional = |b: &Option<Vec<u8>>| b.clone().map_or(Field::Absent, Field::Bytes);
    let mut fields = header.to_vec();
    fields.extend([
        Field::U64(op.op_type),
        Field::Bytes(op.repository.clone()),
        Field::Bytes(op.signer.clone()),
        optional(&op.delegation),
        optional(&op.agent_run),
        Field::Bytes(op.previous.clone()),
        Field::List(op.inputs.clone()),
        Field::List(op.outputs.clone()),
        Field::U64(op.client_time),
    ]);
    encode_record(TAG_LOCAL_OP, &fields)
}

/// The Op_ID digest of a payload under `alg_name`: the hash of the payload
/// alone, never of signature bytes.
pub fn op_id(alg_name: &str, payload: &[u8]) -> Vec<u8> {
    digest_by_name(alg_name, payload)
}

/// One Operation_Log frame: 4-byte big-endian length, the Stored_Record, and
/// its CRC32C (Castagnoli), computed bit by bit here.
pub fn frame(stored_record: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_fields(&mut out, &[Field::Bytes(stored_record.to_vec())]);
    out.extend_from_slice(&crc32c(stored_record).to_be_bytes());
    out
}

/// CRC-32C (Castagnoli): reflected polynomial 0x82F63B78, initial value and
/// final XOR 0xFFFFFFFF.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// The Change_ID text form: one letter per hex digit, `0` as `z` down to
/// `f` as `k` (M2 Requirement 11.7).
pub fn render_change_id(id: &[u8]) -> String {
    const LETTERS: &[u8; 16] = b"zyxwvutsrqponmlk";
    id.iter()
        .flat_map(|b| [b >> 4, b & 0x0f])
        .map(|n| LETTERS[usize::from(n)] as char)
        .collect()
}

/// Whether `name` is a valid Tree_Entry name (M2 Requirements 2.8, 2.9),
/// decided from the requirement text alone.
///
/// Invalid: empty; longer than 255 bytes; `.` or `..`; containing `/` or a
/// zero byte; or, after removing trailing spaces and periods and folding each
/// character to its Unicode simple uppercase (ASCII uppercase for a name that
/// isn't valid UTF-8), equal to `.ORD` or `.GIT`, or to `ORD~` or `GIT~`
/// followed by one or more digits.
pub fn name_is_valid(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 255 || name == b"." || name == b".." {
        return false;
    }
    if name.contains(&b'/') || name.contains(&0) {
        return false;
    }
    let mut end = name.len();
    while end > 0 && (name[end - 1] == b' ' || name[end - 1] == b'.') {
        end -= 1;
    }
    let stripped = &name[..end];
    let folded: Vec<u8> = match std::str::from_utf8(stripped) {
        Ok(text) => {
            let mut s = String::new();
            for c in text.chars() {
                // Simple uppercase: a full uppercase mapping of more than one
                // character (such as ß to SS) has no simple form.
                let upper: Vec<char> = c.to_uppercase().collect();
                s.push(if upper.len() == 1 { upper[0] } else { c });
            }
            s.into_bytes()
        }
        Err(_) => stripped.iter().map(u8::to_ascii_uppercase).collect(),
    };
    if folded == b".ORD" || folded == b".GIT" {
        return false;
    }
    for stem in [&b"ORD~"[..], b"GIT~"] {
        if folded.len() > stem.len()
            && folded.starts_with(stem)
            && folded[stem.len()..].iter().all(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    true
}
