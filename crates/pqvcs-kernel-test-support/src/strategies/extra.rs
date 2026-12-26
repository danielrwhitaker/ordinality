//! Signing on-ramp, M2 history, and M3 Git `proptest` strategies.

#![allow(dead_code)]
#![allow(clippy::large_enum_variant)]

use pqvcs_kernel::crypto::{KeyPair, Profile, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::{Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::record::{Payload, SignedHeader, SignedRecord};
use pqvcs_kernel::DecodeError;
use proptest::prelude::{any, prop, prop_oneof, Just, Strategy};

use super::{
    byte_string, hash_algorithm, local_operation_record, object_id, object_id_for, object_ids,
    payload_of, profile, typed_key_for,
};

// ---- signing on-ramp (tasks 2.3 and later): secret keys ----

use pqvcs_kernel::crypto::SecretKey;

/// A key binding this build can load: strict, the interim composite ID, and
/// in a Default_Build also the RFC 10073 composite ID. Both profiles and both
/// composite bindings where the build supports them.
pub fn secret_key_alg() -> impl Strategy<Value = SigAlgorithm> {
    let mut algs = vec![SigAlgorithm::MlDsa87, SigAlgorithm::InterimMlDsa87EcdsaP384];
    if pqvcs_kernel::crypto::default_backend().supports_context() {
        algs.push(SigAlgorithm::CompositeMlDsa87EcdsaP384);
    }
    prop::sample::select(algs)
}

/// A fresh exportable key bound to `alg`, with its Secret_Key. Keys come from
/// AWS-LC's random generator, so a test makes them in its body, as the M1
/// signing properties do with `KeyPair::generate`.
///
/// `generate_exportable` binds Default_Profile keys to this build's default
/// composite ID; for the other composite binding the same private key is
/// re-recorded under `alg` with that binding's Key_ID and loaded back.
pub fn exportable_key(alg: SigAlgorithm) -> (KeyPair, SecretKey) {
    let (pair, secret) = KeyPair::generate_exportable(alg.profile()).unwrap();
    if pair.alg() == alg {
        return (pair, secret);
    }
    let encoded = secret.encode().unwrap();
    let mut d = Decoder::new(&encoded, DomainTag::SECRET_KEY).unwrap();
    d.bytes().unwrap();
    let private = d.bytes().unwrap();
    let key_id = PublicKey::from_encoded(alg, &pair.public().encode())
        .unwrap()
        .key_id();
    let mut e = Encoder::new(DomainTag::SECRET_KEY);
    e.bytes(alg.id());
    e.bytes(private);
    e.bytes(key_id.as_bytes());
    let rebound = SecretKey::decode(&e.finish().unwrap()).unwrap();
    let pair = rebound.key_pair().unwrap();
    assert_eq!(pair.alg(), alg);
    (pair, rebound)
}

// ---- signing on-ramp (task 3.2): artifact statements and signature files ----

use pqvcs_kernel::artifact::{
    ArtifactDigest, ArtifactStatement, Claims, SignatureFile, MAX_CLAIM_LEN,
};

/// An Artifact_Digest with a random digest for `alg`.
pub fn artifact_digest_for(alg: HashAlgorithm) -> impl Strategy<Value = ArtifactDigest> {
    prop::collection::vec(any::<u8>(), alg.len())
        .prop_map(move |d| ArtifactDigest::new(alg, &d).expect("digest has the right length"))
}

/// An Artifact_Digest with either algorithm.
pub fn artifact_digest() -> impl Strategy<Value = ArtifactDigest> {
    hash_algorithm().prop_flat_map(artifact_digest_for)
}

/// One claim: absent, short, longer than 255 bytes, or exactly at the 4,096-byte limit.
pub fn claim() -> impl Strategy<Value = Option<Vec<u8>>> {
    prop_oneof![
        3 => Just(None),
        4 => prop::collection::vec(any::<u8>(), 1..40).prop_map(Some),
        1 => prop::collection::vec(any::<u8>(), 250..300).prop_map(Some),
        1 => prop::collection::vec(any::<u8>(), MAX_CLAIM_LEN).prop_map(Some),
    ]
}

/// Claims with each field present or absent, and any signing time.
pub fn claims() -> impl Strategy<Value = Claims> {
    (claim(), claim(), claim(), claim(), claim(), any::<u64>()).prop_map(
        |(name, source_repository, source_revision, release_tag, ci_run, signing_time)| Claims {
            name,
            source_repository,
            source_revision,
            release_tag,
            ci_run,
            signing_time,
        },
    )
}

/// A statement by a random typed key of `profile` (no ML-DSA key is generated).
pub fn artifact_statement_for(profile: Profile) -> impl Strategy<Value = ArtifactStatement> {
    (
        typed_key_for(profile),
        artifact_digest(),
        any::<u64>(),
        claims(),
    )
        .prop_map(|(signer, digest, length, claims)| ArtifactStatement {
            signer,
            digest,
            length,
            claims,
        })
}

/// A statement payload of either profile, with the header that matches its signer.
pub fn artifact_statement_payload() -> impl Strategy<Value = Payload<ArtifactStatement>> {
    profile()
        .prop_flat_map(artifact_statement_for)
        .prop_map(|record| Payload {
            header: SignedHeader::for_key(&record.signer),
            record,
        })
}

/// A Signature_File around a random statement, with random signature bytes
/// of a plausible length for the algorithm. It decodes; it doesn't verify.
pub fn signature_file() -> impl Strategy<Value = SignatureFile> {
    (
        artifact_statement_payload(),
        prop::collection::vec(any::<u8>(), 1..=104),
        any::<u8>(),
    )
        .prop_map(|(payload, ecdsa, fill)| {
            let alg = payload.header.alg;
            let mut sig = vec![fill; pqvcs_kernel::crypto::MLDSA87_SIGNATURE_LEN];
            if alg.is_composite() {
                sig.extend_from_slice(&ecdsa);
            }
            SignatureFile {
                signed: SignedRecord::from_parts(
                    payload.encode().expect("claims within limits"),
                    Signature::new(alg, sig),
                ),
            }
        })
}

/// Artifact bytes for signing properties (design.md, testing strategy): empty,
/// short, up to 1 MiB on a log scale, and in about 1 case in 12 a
/// multi-megabyte artifact of 2 to 6 MiB, filled cheaply.
pub fn artifact_bytes() -> impl Strategy<Value = Vec<u8>> {
    const MIB: usize = 1 << 20;
    (
        prop_oneof![
            1 => Just(0usize),
            20 => (0u32..=20).prop_flat_map(|e| 0usize..(1usize << e).max(1)),
            2 => (2 * MIB)..=(6 * MIB),
        ],
        any::<u64>(),
    )
        .prop_map(|(len, seed)| {
            let mut x = seed | 1;
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 32) as u8
                })
                .collect()
        })
}

// ---- M2 history formats (M2 task 2.4) ----
//
// Names, entries of every kind, Trees, Changes, Views, Conflicts,
// Stored_Records and public key files, for both hash algorithms and both
// profiles. Valid names are filtered with the kernel's `check_entry_name`;
// Property 3 checks that function against the reference predicate in
// `tests/reference/history.rs` on arbitrary names.

use pqvcs_kernel::history::{
    check_entry_name, Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree,
    TreeEntry, View,
};
use pqvcs_kernel::record::{PublicKeyFile, StoredRecord};

/// A valid Tree_Entry name: short ASCII, arbitrary bytes (often not UTF-8),
/// non-ASCII text, and names close to the 255-byte limit.
pub fn entry_name() -> impl Strategy<Value = Vec<u8>> {
    let not_sep = (1u8..=255).prop_filter("no slash", |b| *b != b'/');
    prop_oneof![
        4 => "[A-Za-z0-9._ ~-]{1,16}".prop_map(String::into_bytes),
        3 => prop::collection::vec(not_sep.clone(), 1..24),
        1 => "[a-zé日ſı.~ ]{1,12}".prop_map(String::into_bytes),
        1 => prop::collection::vec(not_sep, 240..=255),
    ]
    .prop_filter("valid name", |n| check_entry_name(n).is_ok())
}

/// A name that is an alias of `.ord` or `.git` (M2 Requirement 2.9): any
/// case, `ſ` for `s` and `ı` for `i`, short-name forms with digits, and
/// trailing spaces and periods.
pub fn alias_name() -> impl Strategy<Value = Vec<u8>> {
    let base = prop_oneof![
        Just(".ord".to_owned()),
        Just(".git".to_owned()),
        "[0-9]{1,4}".prop_map(|d| format!("ord~{d}")),
        "[0-9]{1,4}".prop_map(|d| format!("git~{d}")),
    ];
    (base, prop::collection::vec(0u8..4, 8), "[ .]{0,3}").prop_map(|(base, styles, tail)| {
        let mut s: String = base
            .chars()
            .zip(styles.iter().chain(std::iter::repeat(&0)))
            .map(|(c, style)| match (c, style) {
                ('s', 1) => 'ſ',
                ('i', 1) => 'ı',
                (c, 2 | 3) => c.to_ascii_uppercase(),
                (c, _) => c,
            })
            .collect();
        s.push_str(&tail);
        s.into_bytes()
    })
}

/// A name every reader must reject, with the rule it breaks.
pub fn invalid_entry_name() -> impl Strategy<Value = Vec<u8>> {
    let text = prop::collection::vec(any::<u8>(), 0..12);
    prop_oneof![
        Just(Vec::new()),
        Just(b".".to_vec()),
        Just(b"..".to_vec()),
        prop::collection::vec(1u8..=255, 256..300).prop_map(|mut n| {
            n.retain(|b| *b != b'/');
            n.resize(256.max(n.len()), b'x');
            n
        }),
        (text.clone(), text.clone()).prop_map(|(a, b)| [a, b"/".to_vec(), b].concat()),
        (text.clone(), text).prop_map(|(a, b)| [a, vec![0], b].concat()),
        alias_name(),
    ]
}

/// Any Entry_Kind.
pub fn entry_kind() -> impl Strategy<Value = EntryKind> {
    prop::sample::select(EntryKind::ALL.to_vec())
}

/// A Tree of up to eight entries with distinct names, targets of `alg`.
pub fn tree_for(alg: HashAlgorithm) -> impl Strategy<Value = Tree> {
    prop::collection::btree_map(entry_name(), (entry_kind(), object_id_for(alg)), 0..8).prop_map(
        |m| {
            Tree::new(
                m.into_iter()
                    .map(|(name, (kind, target))| TreeEntry { name, kind, target })
                    .collect(),
            )
            .expect("distinct valid names")
        },
    )
}

/// A Tree with either hash algorithm.
pub fn tree() -> impl Strategy<Value = Tree> {
    hash_algorithm().prop_flat_map(tree_for)
}

/// A random Change_ID.
pub fn change_id() -> impl Strategy<Value = ChangeId> {
    any::<[u8; 16]>().prop_map(ChangeId)
}

/// A Change whose Object_IDs use `alg`, with up to two parents and
/// predecessors (M2 writes at most one of each; the format allows more).
pub fn change_for(alg: HashAlgorithm) -> impl Strategy<Value = Change> {
    (
        change_id(),
        prop::collection::vec(object_id_for(alg), 0..3),
        prop::collection::vec(object_id_for(alg), 0..3),
        object_id_for(alg),
        byte_string(),
        any::<u64>(),
    )
        .prop_map(
            |(id, parents, predecessors, tree, description, time)| Change {
                id,
                parents,
                predecessors,
                tree,
                description,
                time,
            },
        )
}

/// A Change with either hash algorithm.
pub fn change() -> impl Strategy<Value = Change> {
    hash_algorithm().prop_flat_map(change_for)
}

/// A View whose Object_IDs use `alg`, with up to four branches, often `main`.
pub fn view_for(alg: HashAlgorithm) -> impl Strategy<Value = View> {
    let name = prop_oneof![
        Just(b"main".to_vec()),
        prop::collection::vec(any::<u8>(), 0..12),
    ];
    (
        object_id_for(alg),
        prop::collection::btree_map(name, object_id_for(alg), 0..4),
    )
        .prop_map(|(wc, branches)| {
            View::new(wc, branches.into_iter().collect()).expect("distinct names")
        })
}

/// A View with either hash algorithm.
pub fn view() -> impl Strategy<Value = View> {
    hash_algorithm().prop_flat_map(view_for)
}

/// A valid Conflict side: absent, or any kind but 5 with a target of `alg`.
pub fn conflict_side_for(alg: HashAlgorithm) -> impl Strategy<Value = ConflictSide> {
    let kind = prop::sample::select(EntryKind::ALL[..4].to_vec());
    prop_oneof![
        Just(ConflictSide::absent()),
        (kind, object_id_for(alg)).prop_map(|(k, t)| ConflictSide::entry(k, t)),
    ]
}

/// A Conflict whose sides use `alg`.
pub fn conflict_for(alg: HashAlgorithm) -> impl Strategy<Value = Conflict> {
    let origin = prop_oneof![
        Just(ConflictOrigin::UndoRun),
        Just(ConflictOrigin::Merge),
        Just(ConflictOrigin::Rebase),
    ];
    (
        origin,
        conflict_side_for(alg),
        conflict_side_for(alg),
        conflict_side_for(alg),
    )
        .prop_map(|(origin, base, current, other)| Conflict {
            origin,
            base,
            current,
            other,
        })
}

/// A Conflict with either hash algorithm.
pub fn conflict() -> impl Strategy<Value = Conflict> {
    hash_algorithm().prop_flat_map(conflict_for)
}

/// A Stored_Record of a local operation payload of either profile, with
/// signature bytes of the header's algorithm (not a real signature: nothing
/// that stores records checks one).
pub fn stored_operation() -> impl Strategy<Value = StoredRecord> {
    (
        payload_of(local_operation_record()),
        prop::collection::vec(any::<u8>(), 0..200),
    )
        .prop_map(|(payload, sig)| StoredRecord {
            payload: payload.encode().expect("small record"),
            signature: Signature::new(payload.header.alg, sig),
        })
}

/// A Stored_Record: an operation as above, or any payload bytes with any
/// algorithm (the container doesn't look inside its payload).
pub fn stored_record() -> impl Strategy<Value = StoredRecord> {
    let alg = prop::sample::select(SigAlgorithm::ALL.to_vec());
    prop_oneof![
        stored_operation(),
        (byte_string(), alg, byte_string()).prop_map(|(payload, alg, sig)| StoredRecord {
            payload,
            signature: Signature::new(alg, sig),
        }),
    ]
}

/// A public key file of either profile, every algorithm binding.
pub fn public_key_file() -> impl Strategy<Value = PublicKeyFile> {
    profile()
        .prop_flat_map(typed_key_for)
        .prop_map(|key| PublicKeyFile { key })
}

/// One M2 record of any of the six formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryRecord {
    /// A Tree.
    Tree(Tree),
    /// A Change.
    Change(Change),
    /// A View.
    View(View),
    /// A Conflict.
    Conflict(Conflict),
    /// A Stored_Record.
    Stored(StoredRecord),
    /// A public key file.
    PublicKey(PublicKeyFile),
}

/// A record of any M2 format.
pub fn history_record() -> impl Strategy<Value = HistoryRecord> {
    prop_oneof![
        tree().prop_map(HistoryRecord::Tree),
        change().prop_map(HistoryRecord::Change),
        view().prop_map(HistoryRecord::View),
        conflict().prop_map(HistoryRecord::Conflict),
        stored_record().prop_map(HistoryRecord::Stored),
        public_key_file().prop_map(HistoryRecord::PublicKey),
    ]
}

impl HistoryRecord {
    /// Production encoding.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Tree(r) => r.encode(),
            Self::Change(r) => r.encode(),
            Self::View(r) => r.encode(),
            Self::Conflict(r) => r.encode(),
            Self::Stored(r) => r.encode(),
            Self::PublicKey(r) => r.encode(),
        }
        .expect("small record")
    }

    /// Production decoding of `bytes` as the same format as `self`.
    pub fn decode_same_type(&self, bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(match self {
            Self::Tree(_) => Self::Tree(Tree::decode(bytes)?),
            Self::Change(_) => Self::Change(Change::decode(bytes)?),
            Self::View(_) => Self::View(View::decode(bytes)?),
            Self::Conflict(_) => Self::Conflict(Conflict::decode(bytes)?),
            Self::Stored(_) => Self::Stored(StoredRecord::decode(bytes)?),
            Self::PublicKey(_) => Self::PublicKey(PublicKeyFile::decode(bytes)?),
        })
    }

    /// The record's domain tag name.
    pub fn tag_name(&self) -> &'static str {
        match self {
            Self::Tree(_) => Tree::TAG.name(),
            Self::Change(_) => Change::TAG.name(),
            Self::View(_) => View::TAG.name(),
            Self::Conflict(_) => Conflict::TAG.name(),
            Self::Stored(_) => StoredRecord::TAG.name(),
            Self::PublicKey(_) => PublicKeyFile::TAG.name(),
        }
    }
}

// ---- M3 Git bridge formats (M3 task 1.2) ----
//
// Both object formats, every record, foreign entries and every HEAD kind.

use pqvcs_kernel::git::{
    ForeignEntry, GitCommitRecord, GitId, GitLink, GitSyncRecord, HeadState, ObjectFormat, Origin,
};

/// Either Git object format.
pub fn object_format() -> impl Strategy<Value = ObjectFormat> {
    prop_oneof![Just(ObjectFormat::Sha1), Just(ObjectFormat::Sha256)]
}

/// A Git_ID with a random digest of `format`'s length.
pub fn git_id_for(format: ObjectFormat) -> impl Strategy<Value = GitId> {
    prop::collection::vec(any::<u8>(), format.digest_len())
        .prop_map(move |bytes| GitId::new(format, &bytes).expect("digest has the right length"))
}

/// A Git_ID of either object format.
pub fn git_id() -> impl Strategy<Value = GitId> {
    object_format().prop_flat_map(git_id_for)
}

/// Either Git_Commit_Record origin.
pub fn git_origin() -> impl Strategy<Value = Origin> {
    prop_oneof![Just(Origin::Exported), Just(Origin::Observed)]
}

/// Up to four foreign entries of one object format, with distinct paths.
pub fn foreign_entries_for(format: ObjectFormat) -> impl Strategy<Value = Vec<ForeignEntry>> {
    prop::collection::btree_map(byte_string(), (any::<u32>(), git_id_for(format)), 0..4).prop_map(
        |entries| {
            entries
                .into_iter()
                .map(|(path, (mode, id))| ForeignEntry { path, mode, id })
                .collect()
        },
    )
}

/// A Git_Commit_Record of `format`.
pub fn git_commit_record_for(format: ObjectFormat) -> impl Strategy<Value = GitCommitRecord> {
    (
        git_id_for(format),
        byte_string(),
        object_id(),
        git_origin(),
        foreign_entries_for(format),
        prop::collection::btree_set(git_id_for(format), 0..4),
    )
        .prop_map(|(id, body, revision, origin, foreign, boundary_parents)| {
            GitCommitRecord::with_boundary_parents(
                id,
                body,
                revision,
                origin,
                foreign,
                boundary_parents.into_iter().collect(),
            )
            .expect("valid generated record")
        })
}

/// A Git_Commit_Record of either object format.
pub fn git_commit_record() -> impl Strategy<Value = GitCommitRecord> {
    object_format().prop_flat_map(git_commit_record_for)
}

/// A branch ref name.
pub fn branch_ref_name() -> impl Strategy<Value = Vec<u8>> {
    byte_string().prop_map(|suffix| [b"refs/heads/x".as_slice(), &suffix].concat())
}

/// A managed ref name: a branch or a parked branch with a decimal number.
pub fn managed_ref_name() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        branch_ref_name(),
        (byte_string(), any::<u64>()).prop_map(|(suffix, n)| {
            let mut name = b"refs/ord/parked/x".to_vec();
            name.extend(suffix);
            name.push(b'/');
            name.extend(n.to_string().as_bytes());
            name
        }),
    ]
}

/// A HEAD state of `format`; all three kinds are possible.
pub fn head_state_for(format: ObjectFormat) -> impl Strategy<Value = HeadState> {
    prop_oneof![
        branch_ref_name().prop_map(HeadState::Attached),
        git_id_for(format).prop_map(HeadState::Detached),
        branch_ref_name().prop_map(HeadState::Unborn),
    ]
}

/// Up to four managed refs of one object format, with distinct names.
pub fn git_refs_for(format: ObjectFormat) -> impl Strategy<Value = Vec<(Vec<u8>, GitId)>> {
    prop::collection::btree_map(managed_ref_name(), git_id_for(format), 0..4)
        .prop_map(|refs| refs.into_iter().collect())
}

/// A Git_Sync_Record of `format`.
pub fn git_sync_record_for(format: ObjectFormat) -> impl Strategy<Value = GitSyncRecord> {
    (
        head_state_for(format),
        git_refs_for(format),
        object_ids(),
        object_ids(),
    )
        .prop_map(move |(head, refs, commits, revisions)| {
            GitSyncRecord::new(format, head, refs, commits, revisions)
                .expect("valid generated record")
        })
}

/// A Git_Sync_Record of either object format.
pub fn git_sync_record() -> impl Strategy<Value = GitSyncRecord> {
    object_format().prop_flat_map(git_sync_record_for)
}

/// A Git_Link of `format`.
pub fn git_link_for(format: ObjectFormat) -> impl Strategy<Value = GitLink> {
    git_id_for(format).prop_map(|id| GitLink { id })
}

/// A Git_Link of either object format.
pub fn git_link() -> impl Strategy<Value = GitLink> {
    object_format().prop_flat_map(git_link_for)
}

/// One M3 bridge record of any of the three formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitRecord {
    /// A Git_Commit_Record.
    Commit(GitCommitRecord),
    /// A Git_Sync_Record.
    Sync(GitSyncRecord),
    /// A Git_Link.
    Link(GitLink),
}

/// A record of any M3 bridge format.
pub fn git_record() -> impl Strategy<Value = GitRecord> {
    prop_oneof![
        git_commit_record().prop_map(GitRecord::Commit),
        git_sync_record().prop_map(GitRecord::Sync),
        git_link().prop_map(GitRecord::Link),
    ]
}

impl GitRecord {
    /// Production encoding.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Commit(r) => r.encode(),
            Self::Sync(r) => r.encode(),
            Self::Link(r) => r.encode(),
        }
        .expect("small record")
    }

    /// Production decoding of `bytes` as the same format as `self`.
    pub fn decode_same_type(&self, bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(match self {
            Self::Commit(_) => Self::Commit(GitCommitRecord::decode(bytes)?),
            Self::Sync(_) => Self::Sync(GitSyncRecord::decode(bytes)?),
            Self::Link(_) => Self::Link(GitLink::decode(bytes)?),
        })
    }

    /// The record's domain tag name.
    pub fn tag_name(&self) -> &'static str {
        match self {
            Self::Commit(_) => GitCommitRecord::TAG.name(),
            Self::Sync(_) => GitSyncRecord::TAG.name(),
            Self::Link(_) => GitLink::TAG.name(),
        }
    }
}
