//! Reference encoder, written from the spec rules without calling production code.
//!
//! - Requirement 1.1: a byte string is a 4-byte big-endian length, then the bytes.
//! - Requirement 1.2: an integer is an 8-byte big-endian unsigned value.
//! - Requirement 1.3: a list is a 4-byte big-endian item count, then the items in order.
//! - Requirement 1.4: an absent field is a zero-length byte string.
//! - Requirements 2.1, 2.2: every record starts with its domain tag
//!   `pqvcs/<record type>/v<version>` and one zero byte, not length-prefixed.
//! - design.md "Hashing and object IDs": inside an encoding, an Object_ID is
//!   two byte strings, the algorithm name and the raw digest.

/// The domain tags from the design.md table, in table order, then the three
/// on-ramp tags (`.kiro/specs/signing-onramp/design.md`, "Kernel: domain tags
/// and streaming digests"), then the seven M2 tags
/// (`.kiro/specs/m2-local-daily-driver/design.md`, "Kernel: history objects"),
/// then the three M3 tags (`.kiro/specs/m3-colocated-git/design.md`, "Data Models"),
/// then the M5 Agent_Change_Warrant tag (`docs/m5/design.md`, "Agent Change Warrant"),
/// then the two M5 hosted-policy adapter tags.
pub const TAGS: [&str; 33] = [
    "pqvcs/blob/v1",
    "pqvcs/chunk/v1",
    "pqvcs/manifest/v1",
    "pqvcs/action/v1",
    "pqvcs/envelope/v1",
    "pqvcs/identity/v1",
    "pqvcs/approval/v1",
    "pqvcs/delegation/v1",
    "pqvcs/localop/v1",
    "pqvcs/checkpoint/v1",
    "pqvcs/logkeycert/v1",
    "pqvcs/rootdigest/v1",
    "pqvcs/storedentry/v1",
    "pqvcs/artifactsig/v1",
    "pqvcs/artifactsigfile/v1",
    "pqvcs/secretkey/v1",
    "pqvcs/tree/v1",
    "pqvcs/change/v1",
    "pqvcs/view/v1",
    "pqvcs/view/v2",
    "pqvcs/view/v3",
    "pqvcs/conflict/v1",
    "pqvcs/conflict/v2",
    "pqvcs/storedrecord/v1",
    "pqvcs/publickey/v1",
    "pqvcs/wcstate/v1",
    "pqvcs/gitcommit/v1",
    "pqvcs/gitsync/v1",
    "pqvcs/gitlink/v1",
    "pqvcs/agent-change-warrant/v1",
    "pqvcs/hosted-policy-release/v2",
    "pqvcs/hosted-policy-decision/v1",
    "pqvcs/oplog-checkpoint/v1",
];

/// One encoded field, in the spec's vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    /// A byte string.
    Bytes(Vec<u8>),
    /// An unsigned integer.
    U64(u64),
    /// A list. Each item is itself a sequence of fields (a compound item such
    /// as an Object_ID is two byte strings).
    List(Vec<Vec<Field>>),
    /// An absent field.
    Absent,
}

/// 4-byte big-endian, by shifting.
fn be32(n: usize) -> [u8; 4] {
    assert!(n <= 0xFFFF_FFFF, "reference encoder: prefix too large");
    [(n >> 24) as u8, (n >> 16) as u8, (n >> 8) as u8, n as u8]
}

/// 8-byte big-endian, by shifting.
fn be64(v: u64) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (v >> (56 - 8 * i)) as u8;
    }
    out
}

/// Appends the encoding of `fields` to `out`.
pub fn encode_fields(out: &mut Vec<u8>, fields: &[Field]) {
    for f in fields {
        match f {
            Field::Bytes(b) => {
                out.extend_from_slice(&be32(b.len()));
                out.extend_from_slice(b);
            }
            Field::U64(v) => out.extend_from_slice(&be64(*v)),
            Field::List(items) => {
                out.extend_from_slice(&be32(items.len()));
                for item in items {
                    encode_fields(out, item);
                }
            }
            Field::Absent => out.extend_from_slice(&[0, 0, 0, 0]),
        }
    }
}

/// A full record: the tag, one zero byte, then the fields.
pub fn encode_record(tag: &str, fields: &[Field]) -> Vec<u8> {
    let mut out = tag.as_bytes().to_vec();
    out.push(0);
    encode_fields(&mut out, fields);
    out
}

/// The fields of an Object_ID inside an encoding: algorithm name, then raw digest.
pub fn object_id(alg_name: &str, digest: &[u8]) -> Vec<Field> {
    vec![
        Field::Bytes(alg_name.as_bytes().to_vec()),
        Field::Bytes(digest.to_vec()),
    ]
}

// ---- Log key certificates and stored entries ------------------------------
//
// Field lists written from design.md "Data Models". The Key_ID comes from the
// reference key module, not from the kernel.

/// The fields of a `pqvcs/logkeycert/v1` record: log Key_ID, log public key as
/// a Typed_Public_Key (the algorithm ID it is bound to, then the ML-DSA key
/// followed, for composite keys, by the ECDSA point), profile ID, not-before,
/// not-after and root Key_ID.
pub fn log_key_cert_fields(
    bound_alg_id: &str,
    profile_id: &str,
    mldsa_pk: &[u8],
    ecdsa_pk: &[u8],
    not_before: u64,
    not_after: u64,
    root_key_id: &[u8],
) -> Vec<Field> {
    use super::keys;
    let (key_id, encoded_pk) = if bound_alg_id == keys::ALG_STRICT {
        (
            keys::component_key_id(keys::COMPONENT_MLDSA, mldsa_pk),
            mldsa_pk.to_vec(),
        )
    } else {
        (
            keys::composite_key_id(bound_alg_id, mldsa_pk, ecdsa_pk),
            [mldsa_pk, ecdsa_pk].concat(),
        )
    };
    vec![
        Field::Bytes(key_id),
        Field::Bytes(bound_alg_id.as_bytes().to_vec()),
        Field::Bytes(encoded_pk),
        Field::Bytes(profile_id.as_bytes().to_vec()),
        Field::U64(not_before),
        Field::U64(not_after),
        Field::Bytes(root_key_id.to_vec()),
    ]
}

/// The fields of a `pqvcs/storedentry/v1` record: envelope bytes, payload
/// bytes, signature algorithm ID and signature bytes.
pub fn stored_entry_fields(
    envelope: &[u8],
    payload: &[u8],
    sig_alg_id: &str,
    sig_bytes: &[u8],
) -> Vec<Field> {
    vec![
        Field::Bytes(envelope.to_vec()),
        Field::Bytes(payload.to_vec()),
        Field::Bytes(sig_alg_id.as_bytes().to_vec()),
        Field::Bytes(sig_bytes.to_vec()),
    ]
}

/// The fields of a `pqvcs/envelope/v1` record (design.md Data Models): log
/// index, previous entry hash, Entry_ID, signature hash, server time,
/// Identity_Position, merge record (absent in M1).
#[allow(clippy::too_many_arguments)]
pub fn envelope_fields(
    index: u64,
    prev_entry_hash: &[u8],
    entry_id: &[u8],
    sig_hash: &[u8],
    server_time: u64,
    identity_position: u64,
    merge_record: Option<&[u8]>,
) -> Vec<Field> {
    vec![
        Field::U64(index),
        Field::Bytes(prev_entry_hash.to_vec()),
        Field::Bytes(entry_id.to_vec()),
        Field::Bytes(sig_hash.to_vec()),
        Field::U64(server_time),
        Field::U64(identity_position),
        merge_record.map_or(Field::Absent, |m| Field::Bytes(m.to_vec())),
    ]
}

// ---- lane A (10.2) ----

/// The fields of a `pqvcs/checkpoint/v1` record after the signed header
/// (design.md Data Models): log ID, tree size, root hash, time, log Key_ID.
pub fn checkpoint_fields(
    log_id: &[u8],
    tree_size: u64,
    root_hash: &[u8],
    time: u64,
    log_key_id: &[u8],
) -> Vec<Field> {
    vec![
        Field::Bytes(log_id.to_vec()),
        Field::U64(tree_size),
        Field::Bytes(root_hash.to_vec()),
        Field::U64(time),
        Field::Bytes(log_key_id.to_vec()),
    ]
}
