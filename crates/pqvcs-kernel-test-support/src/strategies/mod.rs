//! Shared `proptest` strategies for the property tests.
//!
//! Test crates include this file with `mod strategies;`. Cargo also builds it
//! as its own (empty) test crate, which is harmless.
//!
//! Covered so far: both hash algorithms, both profiles, Object_IDs, generic
//! records (any domain tag followed by an arbitrary tree of fields), Blob,
//! Chunk, FileManifest, and payloads (signed header plus record) of
//! ActionRecord, IdentityRecord, ApprovalRecord, DelegationRecord and
//! LocalOperationRecord, LogKeyCertificate, StoredEntry and ServerEnvelope. `AnySigned` holds
//! the signed record types for the signing properties.
//! Each record type is added to `Record` by the task that implements it, so
//! that Properties 1, 2, 3 and 5 cover it.

// Each test crate uses a different subset.
#![allow(dead_code)]
// Generated test values; their size doesn't matter.
#![allow(clippy::large_enum_variant)]

use pqvcs_kernel::chunk::ChunkerParams;
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::{Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::{Checkpoint, ServerEnvelope, StoredEntry};
use pqvcs_kernel::object::{Blob, Chunk, FileManifest};
use pqvcs_kernel::record::{
    verify_payload, ActionRecord, ActionScope, ActionType, ApprovalRecord, ApproverRole, Base,
    DelegationRecord, DelegationScope, IdentityChange, IdentityRecord, LocalOperationRecord,
    Payload, Signable, SignedHeader, SignedRecord,
};
use pqvcs_kernel::root::LogKeyCertificate;
use pqvcs_kernel::{DecodeError, KernelError};
use proptest::prelude::{any, prop, prop_oneof, Just, Strategy};

/// Either hash algorithm.
pub fn hash_algorithm() -> impl Strategy<Value = HashAlgorithm> {
    prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)]
}

/// Either profile.
pub fn profile() -> impl Strategy<Value = Profile> {
    prop_oneof![Just(Profile::Default), Just(Profile::Strict)]
}

/// An Object_ID with a random digest for `alg`.
pub fn object_id_for(alg: HashAlgorithm) -> impl Strategy<Value = ObjectId> {
    prop::collection::vec(any::<u8>(), alg.len())
        .prop_map(move |d| ObjectId::from_digest(alg, &d).expect("digest has the right length"))
}

/// An Object_ID with either algorithm and a random digest.
pub fn object_id() -> impl Strategy<Value = ObjectId> {
    hash_algorithm().prop_flat_map(object_id_for)
}

/// An index into [`DomainTag::ALL`] (and the reference model's tag table).
pub fn tag_index() -> impl Strategy<Value = usize> {
    0..DomainTag::ALL.len()
}

/// Byte-string contents, sometimes longer than 255 bytes so that more than
/// one byte of the length prefix is non-zero.
pub fn byte_string() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => prop::collection::vec(any::<u8>(), 0..40),
        1 => prop::collection::vec(any::<u8>(), 250..300),
    ]
}

/// One field of a generic record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A byte string.
    Bytes(Vec<u8>),
    /// An integer.
    U64(u64),
    /// An absent field.
    Absent,
    /// An Object_ID (two byte strings).
    Id(ObjectId),
    /// A list; each item is a non-empty sequence of fields.
    List(Vec<Vec<Value>>),
}

/// A field, with lists nested up to three deep.
pub fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        byte_string().prop_map(Value::Bytes),
        any::<u64>().prop_map(Value::U64),
        Just(Value::Absent),
        object_id().prop_map(Value::Id),
    ];
    leaf.prop_recursive(3, 32, 4, |inner| {
        prop::collection::vec(prop::collection::vec(inner, 1..4), 0..4).prop_map(Value::List)
    })
}

/// A real domain tag followed by arbitrary fields. Not an M1 record type: it
/// exercises the Encoder and Decoder on shapes no record type has yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericRecord {
    /// Index into [`DomainTag::ALL`].
    pub tag_index: usize,
    /// The fields, in order.
    pub fields: Vec<Value>,
}

impl GenericRecord {
    /// The record's domain tag.
    pub fn tag(&self) -> DomainTag {
        DomainTag::ALL[self.tag_index]
    }
}

/// A generic record with up to eight top-level fields.
pub(crate) fn generic_record() -> impl Strategy<Value = GenericRecord> {
    (tag_index(), prop::collection::vec(value(), 0..8))
        .prop_map(|(tag_index, fields)| GenericRecord { tag_index, fields })
}

// ---- Production codec for generic records ----------------------------------
//
// These helpers drive the production Encoder and Decoder. They are shared
// test support, not a reference model.

fn write_value(e: &mut Encoder, v: &Value) {
    match v {
        Value::Bytes(b) => e.bytes(b),
        Value::U64(n) => e.u64(*n),
        Value::Absent => e.absent(),
        Value::Id(id) => id.encode_into(e),
        Value::List(items) => e.list(items, |e, item| {
            for v in item {
                write_value(e, v);
            }
        }),
    }
}

/// Encodes a generic record with the production [`Encoder`].
pub(crate) fn encode_generic(r: &GenericRecord) -> Vec<u8> {
    let mut e = Encoder::new(r.tag());
    for v in &r.fields {
        write_value(&mut e, v);
    }
    e.finish().expect("generated records are small")
}

/// Smallest encoded size of one field of this shape.
fn min_len(v: &Value) -> usize {
    match v {
        Value::Bytes(_) | Value::Absent | Value::List(_) => Decoder::MIN_BYTES_LEN,
        Value::U64(_) => Decoder::MIN_U64_LEN,
        Value::Id(_) => ObjectId::MIN_ENCODED_LEN,
    }
}

/// Reads one field with the same shape as `shape`.
fn read_value(d: &mut Decoder<'_>, shape: &Value) -> Result<Value, DecodeError> {
    Ok(match shape {
        Value::Bytes(_) => Value::Bytes(d.bytes()?.to_vec()),
        Value::U64(_) => Value::U64(d.u64()?),
        Value::Absent => match d.optional()? {
            None => Value::Absent,
            Some(_) => return Err(DecodeError::InvalidValue { field: "absent" }),
        },
        Value::Id(_) => Value::Id(ObjectId::decode_from(d)?),
        Value::List(items) => {
            let min = items
                .iter()
                .map(|item| item.iter().map(min_len).sum::<usize>())
                .min()
                .unwrap_or(Decoder::MIN_BYTES_LEN);
            let mut shapes = items.iter();
            Value::List(d.list(min, |d| {
                let item = shapes
                    .next()
                    .ok_or(DecodeError::InvalidValue { field: "list item" })?;
                item.iter().map(|s| read_value(d, s)).collect()
            })?)
        }
    })
}

// ---- M1 record types --------------------------------------------------------

/// A blob with random content.
pub fn blob() -> impl Strategy<Value = Blob> {
    byte_string().prop_map(|content| Blob { content })
}

/// A chunk with random content.
pub fn chunk() -> impl Strategy<Value = Chunk> {
    byte_string().prop_map(|content| Chunk { content })
}

/// Any chunker parameters, valid or not: manifests record what they were given.
pub(crate) fn any_chunker_params() -> impl Strategy<Value = ChunkerParams> {
    (any::<u32>(), any::<u32>(), any::<u32>(), any::<u8>()).prop_map(
        |(min, avg, max, normalization)| ChunkerParams {
            min,
            avg,
            max,
            normalization,
        },
    )
}

/// A structurally valid file manifest. Lengths need not add up.
pub fn file_manifest() -> impl Strategy<Value = FileManifest> {
    (
        "\\PC{0,16}",
        any_chunker_params(),
        any::<u64>(),
        prop::collection::vec((object_id(), any::<u64>()), 0..6),
    )
        .prop_map(|(chunker_id, params, total_length, chunks)| FileManifest {
            chunker_id,
            params,
            total_length,
            chunks,
        })
}

/// Valid chunker parameters across the `fastcdc` v2020 limits: even sizes,
/// 64 B <= min <= 1 MiB, 256 B <= avg <= 4 MiB, 1 KiB <= max <= 16 MiB,
/// min <= avg <= max, normalization 0 to 3.
pub fn valid_chunker_params() -> impl Strategy<Value = ChunkerParams> {
    let even = |v: u32| v & !1;
    let min = prop_oneof![64u32..4096, 4096u32..65_536, 65_536u32..=(1 << 20)];
    (min, 1u32..=8, 1u32..=8, 0u8..=3).prop_map(move |(min, f, g, normalization)| {
        let min = even(min);
        let avg = even((min.max(256) * f).min(4 << 20));
        let max = even((avg.max(1024) * g).min(16 << 20));
        ChunkerParams {
            min,
            avg,
            max,
            normalization,
        }
    })
}

/// The kind of content a large-file strategy produces.
#[derive(Debug, Clone, Copy)]
pub(crate) enum FileKind {
    /// Pseudo-random bytes.
    Random,
    /// All zero bytes: no content-defined cut points, so chunks hit the maximum size.
    Zeros,
    /// A short repeating pattern.
    Pattern,
    /// Random bytes with long zero runs.
    Mixed,
}

/// Expands a seed into `len` bytes of the given kind (xorshift64).
pub(crate) fn file_bytes(kind: FileKind, seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut next_u64 = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    match kind {
        FileKind::Random | FileKind::Mixed => {
            let mut random = Vec::with_capacity(len.saturating_add(8));
            while random.len() < len {
                random.extend_from_slice(&next_u64().to_le_bytes());
            }
            random.truncate(len);
            if let FileKind::Mixed = kind {
                // Zero out every other 256 KiB stretch.
                for (n, part) in random.chunks_mut(256 << 10).enumerate() {
                    if n % 2 == 1 {
                        part.fill(0);
                    }
                }
            }
            random
        }
        FileKind::Zeros => vec![0; len],
        FileKind::Pattern => {
            let unit_len = (seed % 47 + 1) as usize;
            let mut unit = Vec::with_capacity(unit_len + 8);
            while unit.len() < unit_len {
                unit.extend_from_slice(&next_u64().to_le_bytes());
            }
            unit.truncate(unit_len);
            unit.iter().copied().cycle().take(len).collect()
        }
    }
}

/// A file of at least the 1 MiB chunking threshold, up to 3 MiB.
pub fn large_file() -> impl Strategy<Value = Vec<u8>> {
    let kind = prop_oneof![
        4 => Just(FileKind::Random),
        1 => Just(FileKind::Zeros),
        1 => Just(FileKind::Pattern),
        2 => Just(FileKind::Mixed),
    ];
    (kind, any::<u64>(), (1usize << 20)..(3 << 20))
        .prop_map(|(kind, seed, len)| file_bytes(kind, seed, len))
}

/// One record of any M1 record type, or a generic record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Arbitrary fields under a real tag.
    Generic(GenericRecord),
    /// A blob.
    Blob(Blob),
    /// A chunk.
    Chunk(Chunk),
    /// A file manifest.
    Manifest(FileManifest),
    /// An action record payload.
    Action(Payload<ActionRecord>),
    /// An identity record payload.
    Identity(Payload<IdentityRecord>),
    /// An approval record payload.
    Approval(Payload<ApprovalRecord>),
    /// A delegation record payload.
    Delegation(Payload<DelegationRecord>),
    /// A local operation record payload.
    LocalOp(Payload<LocalOperationRecord>),
    /// A Log_Key_Certificate.
    LogKeyCertificate(LogKeyCertificate),
    /// A stored log entry.
    StoredEntry(StoredEntry),
    /// A server envelope.
    Envelope(ServerEnvelope),
    /// A checkpoint payload.
    Checkpoint(Payload<Checkpoint>),
}

/// A record of any type.
pub fn any_record() -> impl Strategy<Value = Record> {
    prop_oneof![
        generic_record().prop_map(Record::Generic),
        blob().prop_map(Record::Blob),
        chunk().prop_map(Record::Chunk),
        file_manifest().prop_map(Record::Manifest),
        action_payload().prop_map(Record::Action),
        payload_for(identity_record_for).prop_map(Record::Identity),
        payload_of(approval_record()).prop_map(Record::Approval),
        payload_for(delegation_record_for).prop_map(Record::Delegation),
        payload_of(local_operation_record()).prop_map(Record::LocalOp),
        log_key_certificate().prop_map(Record::LogKeyCertificate),
        stored_entry().prop_map(Record::StoredEntry),
        server_envelope().prop_map(Record::Envelope),
        payload_of(checkpoint()).prop_map(Record::Checkpoint),
    ]
}

impl Record {
    /// Production encoding.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Generic(r) => encode_generic(r),
            Self::Blob(r) => r.encode().expect("small record"),
            Self::Chunk(r) => r.encode().expect("small record"),
            Self::Manifest(r) => r.encode().expect("small record"),
            Self::Action(r) => r.encode().expect("small record"),
            Self::Identity(r) => r.encode().expect("small record"),
            Self::Approval(r) => r.encode().expect("small record"),
            Self::Delegation(r) => r.encode().expect("small record"),
            Self::LocalOp(r) => r.encode().expect("small record"),
            Self::LogKeyCertificate(r) => r.encode().expect("small record"),
            Self::StoredEntry(r) => r.encode().expect("small record"),
            Self::Envelope(r) => r.encode().expect("small record"),
            Self::Checkpoint(r) => r.encode().expect("small record"),
        }
    }

    /// Production decoding of `bytes` as the same record type as `self`.
    pub fn decode_same_type(&self, bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(match self {
            Self::Generic(shape) => Self::Generic(decode_generic(bytes, shape)?),
            Self::Blob(_) => Self::Blob(Blob::decode(bytes)?),
            Self::Chunk(_) => Self::Chunk(Chunk::decode(bytes)?),
            Self::Manifest(_) => Self::Manifest(FileManifest::decode(bytes)?),
            Self::Action(_) => Self::Action(Payload::decode(bytes)?),
            Self::Identity(_) => Self::Identity(Payload::decode(bytes)?),
            Self::Approval(_) => Self::Approval(Payload::decode(bytes)?),
            Self::Delegation(_) => Self::Delegation(Payload::decode(bytes)?),
            Self::LocalOp(_) => Self::LocalOp(Payload::decode(bytes)?),
            Self::LogKeyCertificate(_) => {
                Self::LogKeyCertificate(LogKeyCertificate::decode(bytes)?)
            }
            Self::StoredEntry(_) => Self::StoredEntry(StoredEntry::decode(bytes)?),
            Self::Envelope(_) => Self::Envelope(ServerEnvelope::decode(bytes)?),
            Self::Checkpoint(_) => Self::Checkpoint(Payload::decode(bytes)?),
        })
    }

    /// The production Object_ID: `ObjectId::of` for record types.
    pub fn object_id(&self, alg: HashAlgorithm) -> ObjectId {
        match self {
            Self::Generic(r) => ObjectId::of_encoded(alg, &encode_generic(r)),
            Self::Blob(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Chunk(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Manifest(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Action(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Identity(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Approval(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Delegation(r) => ObjectId::of(alg, r).expect("small record"),
            Self::LocalOp(r) => ObjectId::of(alg, r).expect("small record"),
            Self::LogKeyCertificate(r) => ObjectId::of(alg, r).expect("small record"),
            Self::StoredEntry(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Envelope(r) => ObjectId::of(alg, r).expect("small record"),
            Self::Checkpoint(r) => ObjectId::of(alg, r).expect("small record"),
        }
    }
}

/// Decodes `bytes` with the production [`Decoder`], reading fields with the
/// shapes of `shape`'s fields and expecting `shape`'s tag.
pub(crate) fn decode_generic(
    bytes: &[u8],
    shape: &GenericRecord,
) -> Result<GenericRecord, DecodeError> {
    let mut d = Decoder::new(bytes, shape.tag())?;
    let fields = shape
        .fields
        .iter()
        .map(|s| read_value(&mut d, s))
        .collect::<Result<Vec<_>, _>>()?;
    d.finish()?;
    Ok(GenericRecord {
        tag_index: shape.tag_index,
        fields,
    })
}

// ---- Signed records -----------------------------------------------------------
//
// Properties 10 to 14 sign "any record". Each signed record type joins
// `AnySigned` in the task that implements it (6.1, 6.2). Until then a
// test-only record stands in. It borrows the `pqvcs/action/v1` tag because
// domain tags are fixed by the kernel; it never reaches an action log.

/// A test-only signed record: a byte string, an integer and a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestNote {
    /// A byte string.
    pub text: Vec<u8>,
    /// An integer.
    pub n: u64,
    /// A list of byte strings.
    pub items: Vec<Vec<u8>>,
}

impl Signable for TestNote {
    const TAG: DomainTag = DomainTag::ACTION;

    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(&self.text);
        e.u64(self.n);
        e.list(&self.items, |e, b| e.bytes(b));
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            text: d.bytes()?.to_vec(),
            n: d.u64()?,
            items: d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes().map(<[u8]>::to_vec))?,
        })
    }
}

/// A test note with random fields.
pub(crate) fn test_note() -> impl Strategy<Value = TestNote> {
    (
        byte_string(),
        any::<u64>(),
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..24), 0..4),
    )
        .prop_map(|(text, n, items)| TestNote { text, n, items })
}

/// A record of any signed record type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnySigned {
    /// The test-only note.
    Note(TestNote),
    /// An action record.
    Action(ActionRecord),
    /// An identity record.
    Identity(IdentityRecord),
    /// An approval record.
    Approval(ApprovalRecord),
    /// A delegation record.
    Delegation(DelegationRecord),
    /// A local operation record.
    LocalOp(LocalOperationRecord),
}

/// A signed record of any type whose carried keys belong to `profile`.
pub fn any_signed_for(profile: Profile) -> impl Strategy<Value = AnySigned> {
    prop_oneof![
        test_note().prop_map(AnySigned::Note),
        action_record().prop_map(AnySigned::Action),
        identity_record_for(profile).prop_map(AnySigned::Identity),
        approval_record().prop_map(AnySigned::Approval),
        delegation_record_for(profile).prop_map(AnySigned::Delegation),
        local_operation_record().prop_map(AnySigned::LocalOp),
    ]
}

/// A profile and a signed record of any type for it.
pub fn signed_case() -> impl Strategy<Value = (Profile, AnySigned)> {
    profile().prop_flat_map(|p| (Just(p), any_signed_for(p)))
}

impl AnySigned {
    /// The record type's domain tag.
    pub fn tag(&self) -> DomainTag {
        match self {
            Self::Note(_) => TestNote::TAG,
            Self::Action(_) => ActionRecord::TAG,
            Self::Identity(_) => IdentityRecord::TAG,
            Self::Approval(_) => ApprovalRecord::TAG,
            Self::Delegation(_) => DelegationRecord::TAG,
            Self::LocalOp(_) => LocalOperationRecord::TAG,
        }
    }

    /// Signs with the production [`SignedRecord::sign`]; returns payload and signature.
    pub fn sign(&self, key: &KeyPair, profile: Profile) -> (Vec<u8>, Signature) {
        fn parts<T>(r: Result<SignedRecord<T>, KernelError>) -> (Vec<u8>, Signature) {
            let r = r.expect("signing succeeds");
            (r.payload, r.signature)
        }
        match self {
            Self::Note(n) => parts(SignedRecord::<TestNote>::sign(n, key, profile)),
            Self::Action(r) => parts(SignedRecord::<ActionRecord>::sign(r, key, profile)),
            Self::Identity(r) => parts(SignedRecord::<IdentityRecord>::sign(r, key, profile)),
            Self::Approval(r) => parts(SignedRecord::<ApprovalRecord>::sign(r, key, profile)),
            Self::Delegation(r) => parts(SignedRecord::<DelegationRecord>::sign(r, key, profile)),
            Self::LocalOp(r) => parts(SignedRecord::<LocalOperationRecord>::sign(r, key, profile)),
        }
    }

    /// Verifies a payload of this record's type with the production [`verify_payload`].
    pub fn verify(
        &self,
        profile: Profile,
        pk: &PublicKey,
        payload: &[u8],
        sig: &Signature,
    ) -> Result<(), KernelError> {
        verify_payload(self.tag(), profile, pk, payload, sig)
    }

    /// The production [`SignedRecord::entry_id`] of a stored payload and signature.
    pub fn entry_id(&self, payload: &[u8], sig: &Signature, alg: HashAlgorithm) -> Vec<u8> {
        fn id<T>(payload: &[u8], sig: &Signature, alg: HashAlgorithm) -> Vec<u8> {
            SignedRecord::<T>::from_parts(payload.to_vec(), sig.clone()).entry_id(alg)
        }
        match self {
            Self::Note(_) => id::<TestNote>(payload, sig, alg),
            Self::Action(_) => id::<ActionRecord>(payload, sig, alg),
            Self::Identity(_) => id::<IdentityRecord>(payload, sig, alg),
            Self::Approval(_) => id::<ApprovalRecord>(payload, sig, alg),
            Self::Delegation(_) => id::<DelegationRecord>(payload, sig, alg),
            Self::LocalOp(_) => id::<LocalOperationRecord>(payload, sig, alg),
        }
    }
}

// ---- Signed record types -----------------------------------------------------

/// A non-empty byte string, for optional fields (absent is the empty string).
pub fn non_empty_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 1..56)
}

/// A random Key_ID.
pub fn key_id() -> impl Strategy<Value = KeyId> {
    prop::array::uniform32(any::<u8>()).prop_flat_map(|a| {
        prop::array::uniform16(any::<u8>()).prop_map(move |b| {
            let mut id = [0u8; 48];
            id[..32].copy_from_slice(&a);
            id[32..].copy_from_slice(&b);
            KeyId(id)
        })
    })
}

/// A structurally valid signed header with random Key_IDs.
pub(crate) fn signed_header() -> impl Strategy<Value = SignedHeader> {
    let alg = prop_oneof![
        Just(SigAlgorithm::CompositeMlDsa87EcdsaP384),
        Just(SigAlgorithm::InterimMlDsa87EcdsaP384),
        Just(SigAlgorithm::MlDsa87),
    ];
    alg.prop_flat_map(|alg| {
        let n = if alg.is_composite() { 2 } else { 1 };
        prop::collection::vec(key_id(), n).prop_map(move |component_key_ids| SignedHeader {
            profile: alg.profile(),
            alg,
            component_key_ids,
        })
    })
}

/// Any action type.
pub fn action_type() -> impl Strategy<Value = ActionType> {
    prop::sample::select(ActionType::ALL.to_vec())
}

/// A list of up to four Object_IDs.
pub fn object_ids() -> impl Strategy<Value = Vec<ObjectId>> {
    prop::collection::vec(object_id(), 0..4)
}

/// A list of up to four short byte strings.
pub(crate) fn byte_list() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..24), 0..4)
}

/// The delegation Entry_ID and agent run ID of an action or local operation:
/// both present (an agent acts) or both absent (Requirements 8.7, 12.7).
pub(crate) fn agent_fields() -> impl Strategy<Value = (Option<Vec<u8>>, Option<Vec<u8>>)> {
    prop::option::of((non_empty_bytes(), non_empty_bytes())).prop_map(Option::unzip)
}

/// An action record with every optional field sometimes present.
pub(crate) fn action_record() -> impl Strategy<Value = ActionRecord> {
    let base = prop::option::of(
        (any::<u64>(), non_empty_bytes()).prop_map(|(index, entry_id)| Base { index, entry_id }),
    );
    (
        (action_type(), key_id(), byte_string()),
        agent_fields(),
        (byte_string(), byte_list()),
        base,
        (object_ids(), object_ids(), prop::option::of(object_id())),
        any::<u64>(),
    )
        .prop_map(
            |(
                (action_type, actor, device),
                (delegation, agent_run),
                (repository, paths),
                base,
                (inputs, outputs, intent),
                client_time,
            )| ActionRecord {
                action_type,
                actor,
                device,
                delegation,
                agent_run,
                scope: ActionScope { repository, paths },
                base,
                inputs,
                outputs,
                intent,
                client_time,
            },
        )
}

/// An action record payload with a random header.
pub fn action_payload() -> impl Strategy<Value = Payload<ActionRecord>> {
    (signed_header(), action_record()).prop_map(|(header, record)| Payload { header, record })
}

/// A payload whose record is generated for its header's profile.
pub(crate) fn payload_for<T: std::fmt::Debug, S: Strategy<Value = T>>(
    record: impl Fn(Profile) -> S,
) -> impl Strategy<Value = Payload<T>> {
    signed_header().prop_flat_map(move |header| {
        let profile = header.profile;
        record(profile).prop_map(move |record| Payload {
            header: header.clone(),
            record,
        })
    })
}

/// A payload of `record`s with a random header.
pub fn payload_of<T: std::fmt::Debug>(
    record: impl Strategy<Value = T>,
) -> impl Strategy<Value = Payload<T>> {
    (signed_header(), record).prop_map(|(header, record)| Payload { header, record })
}

/// The uncompressed P-384 public point for a private scalar: decoders reject
/// points off the curve (Requirement 5.11), so generated keys use real points.
/// The scalar's top bit is cleared and its low bit set, so it is in
/// `[1, n − 1]`.
pub(crate) fn ecdsa_point(mut scalar: [u8; 48]) -> Vec<u8> {
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P384_SHA384_ASN1_SIGNING};
    scalar[0] &= 0x7f;
    scalar[47] |= 1;
    // RFC 5915 ECPrivateKey: version 1, the scalar, curve secp384r1.
    let mut der = vec![0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
    der.extend_from_slice(&scalar);
    der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, &der)
        .expect("scalar in range")
        .public_key()
        .as_ref()
        .to_vec()
}

/// A typed public key of `profile` with random key bytes: either composite
/// binding for the Default_Profile, ML-DSA-87 for the Strict_Profile. The
/// ECDSA half is a real point ([`ecdsa_point`]); no ML-DSA key is generated.
pub fn typed_key_for(profile: Profile) -> impl Strategy<Value = PublicKey> {
    let alg = match profile {
        Profile::Default => prop_oneof![
            Just(SigAlgorithm::CompositeMlDsa87EcdsaP384),
            Just(SigAlgorithm::InterimMlDsa87EcdsaP384),
        ]
        .boxed(),
        Profile::Strict => Just(SigAlgorithm::MlDsa87).boxed(),
    };
    (
        alg,
        prop::collection::vec(any::<u8>(), 2592),
        any::<[u8; 48]>(),
    )
        .prop_map(|(alg, m, scalar)| {
            if alg.is_composite() {
                PublicKey::composite(alg, &m, &ecdsa_point(scalar)).expect("valid key")
            } else {
                PublicKey::strict(&m).expect("valid size")
            }
        })
}

/// Any identity change, with the fields its kind carries and keys of `profile`.
pub(crate) fn identity_change_for(profile: Profile) -> impl Strategy<Value = IdentityChange> {
    prop_oneof![
        typed_key_for(profile)
            .prop_map(|public_key| IdentityChange::FirstDeviceEnrollment { public_key }),
        typed_key_for(profile).prop_map(|public_key| IdentityChange::DeviceAddition { public_key }),
        (typed_key_for(profile), key_id()).prop_map(|(public_key, retired)| {
            IdentityChange::Rotation {
                public_key,
                retired,
            }
        }),
        Just(IdentityChange::Expiry),
        prop::option::of(any::<u64>()).prop_map(|suspected_compromise| {
            IdentityChange::Revocation {
                suspected_compromise,
            }
        }),
    ]
}

/// An identity record of any kind for a record of `profile`. When the change
/// carries a key, the subject Key_ID is that key's Key_ID (Requirement 5.10).
pub(crate) fn identity_record_for(profile: Profile) -> impl Strategy<Value = IdentityRecord> {
    (
        byte_string(),
        key_id(),
        identity_change_for(profile),
        any::<u64>(),
    )
        .prop_map(
            |(account, other_subject, change, client_time)| IdentityRecord {
                account,
                subject: change.public_key().map_or(other_subject, PublicKey::key_id),
                change,
                client_time,
            },
        )
}

/// An approval record.
pub(crate) fn approval_record() -> impl Strategy<Value = ApprovalRecord> {
    let role = prop_oneof![
        Just(ApproverRole::AccountDevice),
        Just(ApproverRole::OrgAdmin)
    ];
    (byte_string(), role, any::<u64>()).prop_map(|(approved, role, client_time)| ApprovalRecord {
        approved,
        role,
        client_time,
    })
}

/// A delegation scope.
pub(crate) fn delegation_scope() -> impl Strategy<Value = DelegationScope> {
    (
        byte_string(),
        byte_list(),
        prop::collection::vec(action_type(), 0..4),
    )
        .prop_map(|(repository, patterns, actions)| DelegationScope {
            repository,
            patterns,
            actions,
        })
}

/// A delegation record for a record of `profile`. Windows are arbitrary:
/// decoding doesn't check them.
pub(crate) fn delegation_record_for(profile: Profile) -> impl Strategy<Value = DelegationRecord> {
    (
        (
            key_id(),
            typed_key_for(profile),
            byte_string(),
            byte_string(),
        ),
        prop::collection::vec(delegation_scope(), 0..3),
        (any::<u64>(), any::<u64>()),
    )
        .prop_map(
            |((delegator, agent_public_key, workload, agent_run), scopes, (not_before, expiry))| {
                DelegationRecord {
                    delegator,
                    agent_public_key,
                    workload,
                    agent_run,
                    scopes,
                    not_before,
                    expiry,
                }
            },
        )
}

/// A local operation record.
pub fn local_operation_record() -> impl Strategy<Value = LocalOperationRecord> {
    (
        (any::<u64>(), byte_string(), key_id()),
        agent_fields(),
        byte_string(),
        (object_ids(), object_ids(), any::<u64>()),
    )
        .prop_map(
            |(
                (operation_type, repository, signer),
                (delegation, agent_run),
                previous,
                (inputs, outputs, client_time),
            )| LocalOperationRecord {
                operation_type,
                repository,
                signer,
                delegation,
                agent_run,
                previous,
                inputs,
                outputs,
                client_time,
            },
        )
}

// ---- Log storage and root records ------------------------------------------

/// A log key certificate with a typed log key of either profile. The validity
/// period is any pair of times: encoding doesn't check their order.
pub(crate) fn log_key_certificate() -> impl Strategy<Value = LogKeyCertificate> {
    (
        profile().prop_flat_map(typed_key_for),
        any::<u64>(),
        any::<u64>(),
        key_id(),
    )
        .prop_map(
            |(log_public_key, not_before, not_after, root_key_id)| LogKeyCertificate {
                log_public_key,
                not_before,
                not_after,
                root_key_id,
            },
        )
}

/// A stored entry with any signature algorithm and random bytes.
pub(crate) fn stored_entry() -> impl Strategy<Value = StoredEntry> {
    (
        byte_string(),
        byte_string(),
        prop::sample::select(SigAlgorithm::ALL.to_vec()),
        byte_string(),
    )
        .prop_map(|(envelope, payload, alg, sig)| StoredEntry {
            envelope,
            payload,
            signature: Signature::new(alg, sig),
        })
}

/// A server envelope with arbitrary hashes and times, and a merge record
/// sometimes present (M1 never writes one, but the format has the field).
pub(crate) fn server_envelope() -> impl Strategy<Value = ServerEnvelope> {
    (
        any::<u64>(),
        (byte_string(), byte_string(), byte_string()),
        (any::<u64>(), any::<u64>()),
        prop::option::of(non_empty_bytes()),
    )
        .prop_map(
            |(
                index,
                (prev_entry_hash, entry_id, sig_hash),
                (server_time, identity_position),
                merge_record,
            )| {
                ServerEnvelope {
                    index,
                    prev_entry_hash,
                    entry_id,
                    sig_hash,
                    server_time,
                    identity_position,
                    merge_record,
                }
            },
        )
}

// ---- lane A (10.2) ----

/// A checkpoint with arbitrary log ID, size, root, time and log Key_ID.
pub fn checkpoint() -> impl Strategy<Value = Checkpoint> {
    (
        byte_string(),
        any::<u64>(),
        byte_string(),
        any::<u64>(),
        key_id(),
    )
        .prop_map(
            |(log_id, tree_size, root_hash, time, log_key_id)| Checkpoint {
                log_id,
                tree_size,
                root_hash,
                time,
                log_key_id,
            },
        )
}

mod extra;
pub use extra::{
    alias_name, artifact_bytes, artifact_digest, artifact_statement_payload, branch_ref_name,
    change, change_for, claim, claims, conflict, conflict_for, entry_name, exportable_key,
    git_commit_record, git_commit_record_for, git_id_for, git_link, git_link_for, git_record,
    git_sync_record_for, head_state_for, history_record, invalid_entry_name, managed_ref_name,
    object_format, public_key_file, secret_key_alg, signature_file, stored_operation,
    stored_record, tree, tree_for, view, view_for, GitRecord, HistoryRecord,
};
