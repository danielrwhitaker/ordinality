//! Malformed M3 Git bridge input (m3-colocated-git design.md, Property 3).
//!
//! Framing cases come from valid records produced by the shared strategies.
//! Invalid-value cases are encoded with the independent reference encoder; the
//! small raw field writers below exist only for numeric values the typed
//! reference API cannot represent (an undefined object format, origin or HEAD
//! kind).

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    ForeignEntry, GitCommitRecord, GitId, GitLink, GitSyncRecord, HeadState, ObjectFormat,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::DecodeError;
use proptest::prelude::*;

use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::reference::encoding::{encode_record, Field};
use pqvcs_kernel_test_support::reference::git as spec;
use pqvcs_kernel_test_support::spec_git::spec_format;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::strategies::{
    byte_string, git_commit_record_for, git_id_for, git_link_for, git_record, git_sync_record_for,
    managed_ref_name, object_format,
};

fn spec_object_id(id: &ObjectId) -> Vec<Field> {
    reference::encoding::object_id(alg_name(id.alg()), id.digest())
}

fn spec_object_ids(ids: &[ObjectId]) -> Vec<Vec<Field>> {
    ids.iter().map(spec_object_id).collect()
}

fn spec_foreign_entries(entries: &[ForeignEntry]) -> Vec<spec::ForeignEntry> {
    entries
        .iter()
        .map(|entry| spec::ForeignEntry {
            path: entry.path.clone(),
            mode: u64::from(entry.mode),
            id: entry.id.bytes().to_vec(),
        })
        .collect()
}

fn spec_refs(refs: &[(Vec<u8>, GitId)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    refs.iter()
        .map(|(name, id)| (name.clone(), id.bytes().to_vec()))
        .collect()
}

fn head_parts(head: &HeadState) -> (u64, Vec<u8>) {
    match head {
        HeadState::Attached(name) => (spec::HEAD_ATTACHED, name.clone()),
        HeadState::Detached(id) => (spec::HEAD_DETACHED, id.bytes().to_vec()),
        HeadState::Unborn(name) => (spec::HEAD_UNBORN, name.clone()),
    }
}

fn foreign_item(entry: &spec::ForeignEntry) -> Vec<Field> {
    vec![
        Field::Bytes(entry.path.clone()),
        Field::U64(entry.mode),
        Field::Bytes(entry.id.clone()),
    ]
}

/// A Git_Commit_Record with numeric values the typed reference API cannot hold.
fn raw_commit_encoding(
    format_code: u64,
    id: &[u8],
    body: &[u8],
    revision: &[Field],
    origin: u64,
    foreign: &[spec::ForeignEntry],
) -> Vec<u8> {
    let mut fields = vec![
        Field::U64(format_code),
        Field::Bytes(id.to_vec()),
        Field::Bytes(body.to_vec()),
    ];
    fields.extend(revision.iter().cloned());
    fields.push(Field::U64(origin));
    fields.push(Field::List(foreign.iter().map(foreign_item).collect()));
    fields.push(Field::List(Vec::new()));
    encode_record(spec::TAG_GIT_COMMIT, &fields)
}

fn ref_item((name, id): &(Vec<u8>, Vec<u8>)) -> Vec<Field> {
    vec![Field::Bytes(name.clone()), Field::Bytes(id.clone())]
}

/// A Git_Sync_Record with numeric values the typed reference API cannot hold.
fn raw_sync_encoding(
    format_code: u64,
    head_kind: u64,
    head_value: &[u8],
    refs: &[(Vec<u8>, Vec<u8>)],
    commits: &[Vec<Field>],
    revisions: &[Vec<Field>],
) -> Vec<u8> {
    encode_record(
        spec::TAG_GIT_SYNC,
        &[
            Field::U64(format_code),
            Field::U64(head_kind),
            Field::Bytes(head_value.to_vec()),
            Field::List(refs.iter().map(ref_item).collect()),
            Field::List(commits.to_vec()),
            Field::List(revisions.to_vec()),
        ],
    )
}

/// A Git_Link with an object-format number the typed reference API cannot hold.
fn raw_link_encoding(format_code: u64, id: &[u8]) -> Vec<u8> {
    encode_record(
        spec::TAG_GIT_LINK,
        &[Field::U64(format_code), Field::Bytes(id.to_vec())],
    )
}

/// One way to break a bridge record that is otherwise well formed.
#[derive(Debug, Clone)]
enum Breakage {
    /// A Git_Commit_Record with an undefined object format.
    CommitFormat(u64),
    /// A Git_Commit_Record whose commit Git_ID has the wrong length.
    CommitId(Vec<u8>),
    /// A Git_Commit_Record with an undefined origin.
    CommitOrigin(u64),
    /// A foreign entry whose Git_ID has the wrong length.
    CommitForeignId(Vec<u8>),
    /// Foreign entries in descending path order.
    CommitForeignUnsorted,
    /// Foreign entries with one path repeated.
    CommitForeignRepeated,
    /// A Git_Sync_Record with an undefined object format.
    SyncFormat(u64),
    /// A Git_Sync_Record with an undefined HEAD kind.
    SyncHeadKind(u64),
    /// A detached HEAD whose Git_ID has the wrong length.
    SyncHeadId(Vec<u8>),
    /// A managed ref whose Git_ID has the wrong length.
    SyncRefId(Vec<u8>),
    /// Managed refs in descending name order.
    SyncRefsUnsorted,
    /// Managed refs with one name repeated.
    SyncRefsRepeated,
    /// A Git_Link with an undefined object format.
    LinkFormat(u64),
    /// A Git_Link whose Git_ID has the wrong length.
    LinkId(Vec<u8>),
}

impl Breakage {
    fn field(&self) -> &'static str {
        match self {
            Self::CommitFormat(_) | Self::SyncFormat(_) | Self::LinkFormat(_) => "object format",
            Self::CommitId(_) | Self::LinkId(_) => "git id",
            Self::CommitOrigin(_) => "origin",
            Self::CommitForeignId(_) => "foreign entry git id",
            Self::CommitForeignUnsorted | Self::CommitForeignRepeated => "foreign entry order",
            Self::SyncHeadKind(_) => "head kind",
            Self::SyncHeadId(_) => "head git id",
            Self::SyncRefId(_) => "ref git id",
            Self::SyncRefsUnsorted | Self::SyncRefsRepeated => "ref order",
        }
    }
}

fn undefined_format_code() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0u64), 3u64..]
}

fn undefined_origin_code() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0u64), 3u64..]
}

fn undefined_head_kind() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0u64), 4u64..]
}

fn wrong_id_bytes(format: ObjectFormat) -> impl Strategy<Value = Vec<u8>> {
    let valid = format.digest_len();
    prop::collection::vec(any::<u8>(), 0..48)
        .prop_filter("Git_ID length fits the object format", move |bytes| {
            bytes.len() != valid
        })
}

fn breakage_for(format: ObjectFormat) -> impl Strategy<Value = Breakage> {
    prop_oneof![
        undefined_format_code().prop_map(Breakage::CommitFormat),
        wrong_id_bytes(format).prop_map(Breakage::CommitId),
        undefined_origin_code().prop_map(Breakage::CommitOrigin),
        wrong_id_bytes(format).prop_map(Breakage::CommitForeignId),
        Just(Breakage::CommitForeignUnsorted),
        Just(Breakage::CommitForeignRepeated),
        undefined_format_code().prop_map(Breakage::SyncFormat),
        undefined_head_kind().prop_map(Breakage::SyncHeadKind),
        wrong_id_bytes(format).prop_map(Breakage::SyncHeadId),
        wrong_id_bytes(format).prop_map(Breakage::SyncRefId),
        Just(Breakage::SyncRefsUnsorted),
        Just(Breakage::SyncRefsRepeated),
        undefined_format_code().prop_map(Breakage::LinkFormat),
        wrong_id_bytes(format).prop_map(Breakage::LinkId),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderKind {
    Commit,
    Sync,
    Link,
}

/// A malformed encoding, the decoder that must reject it, and how it was broken.
#[derive(Debug, Clone)]
struct Malformed {
    bytes: Vec<u8>,
    decoder: DecoderKind,
    breakage: Breakage,
}

fn ordered_pair(names: &(Vec<u8>, Vec<u8>)) -> (Vec<u8>, Vec<u8>) {
    if names.0 < names.1 {
        (names.0.clone(), names.1.clone())
    } else {
        (names.1.clone(), names.0.clone())
    }
}

fn foreign_entry(path: &[u8], mode: u32, id: &GitId) -> spec::ForeignEntry {
    spec::ForeignEntry {
        path: path.to_vec(),
        mode: u64::from(mode),
        id: id.bytes().to_vec(),
    }
}

fn ref_pair(name: &[u8], id: &GitId) -> (Vec<u8>, Vec<u8>) {
    (name.to_vec(), id.bytes().to_vec())
}

#[allow(clippy::too_many_arguments)]
fn build_malformed(
    commit: &GitCommitRecord,
    sync: &GitSyncRecord,
    link: &GitLink,
    broken: &Breakage,
    names: &(Vec<u8>, Vec<u8>),
    sync_names: &(Vec<u8>, Vec<u8>),
    ids: &(GitId, GitId),
    mode: u32,
) -> Malformed {
    let foreign = spec_foreign_entries(commit.foreign_entries());
    let revision = spec_object_id(&commit.revision);
    let commit_format = spec_format(commit.id.format());
    let refs = spec_refs(sync.refs());
    let commits = spec_object_ids(&sync.commits);
    let revisions = spec_object_ids(&sync.revisions);
    let sync_format = spec_format(sync.format);
    let (lo, hi) = ordered_pair(names);
    let (sync_lo, sync_hi) = ordered_pair(sync_names);

    let (bytes, decoder) = match broken {
        Breakage::CommitFormat(code) => (
            raw_commit_encoding(
                *code,
                commit.id.bytes(),
                &commit.body,
                &revision,
                commit.origin.code(),
                &foreign,
            ),
            DecoderKind::Commit,
        ),
        Breakage::CommitId(id) => (
            spec::git_commit_in_order(
                commit_format,
                id,
                &commit.body,
                &revision,
                commit.origin.code(),
                &foreign,
                &[],
            ),
            DecoderKind::Commit,
        ),
        Breakage::CommitOrigin(origin) => (
            raw_commit_encoding(
                commit_format.code(),
                commit.id.bytes(),
                &commit.body,
                &revision,
                *origin,
                &foreign,
            ),
            DecoderKind::Commit,
        ),
        Breakage::CommitForeignId(id) => (
            spec::git_commit_in_order(
                commit_format,
                commit.id.bytes(),
                &commit.body,
                &revision,
                commit.origin.code(),
                &[spec::ForeignEntry {
                    path: lo.clone(),
                    mode: u64::from(mode),
                    id: id.clone(),
                }],
                &[],
            ),
            DecoderKind::Commit,
        ),
        Breakage::CommitForeignUnsorted => (
            spec::git_commit_in_order(
                commit_format,
                commit.id.bytes(),
                &commit.body,
                &revision,
                commit.origin.code(),
                &[
                    foreign_entry(&hi, mode, &ids.0),
                    foreign_entry(&lo, mode, &ids.1),
                ],
                &[],
            ),
            DecoderKind::Commit,
        ),
        Breakage::CommitForeignRepeated => (
            spec::git_commit_in_order(
                commit_format,
                commit.id.bytes(),
                &commit.body,
                &revision,
                commit.origin.code(),
                &[
                    foreign_entry(&lo, mode, &ids.0),
                    foreign_entry(&lo, mode, &ids.1),
                ],
                &[],
            ),
            DecoderKind::Commit,
        ),
        Breakage::SyncFormat(code) => {
            let (kind, value) = head_parts(&sync.head);
            (
                raw_sync_encoding(*code, kind, &value, &refs, &commits, &revisions),
                DecoderKind::Sync,
            )
        }
        Breakage::SyncHeadKind(kind) => {
            let (_, value) = head_parts(&sync.head);
            (
                raw_sync_encoding(
                    sync_format.code(),
                    *kind,
                    &value,
                    &refs,
                    &commits,
                    &revisions,
                ),
                DecoderKind::Sync,
            )
        }
        Breakage::SyncHeadId(id) => (
            spec::git_sync_in_order(
                sync_format,
                &spec::HeadState::Detached(id.clone()),
                &refs,
                &commits,
                &revisions,
            ),
            DecoderKind::Sync,
        ),
        Breakage::SyncRefId(id) => (
            spec::git_sync_in_order(
                sync_format,
                &spec::HeadState::Attached(sync_lo.clone()),
                &[(sync_lo.clone(), id.clone())],
                &commits,
                &revisions,
            ),
            DecoderKind::Sync,
        ),
        Breakage::SyncRefsUnsorted => (
            spec::git_sync_in_order(
                sync_format,
                &spec::HeadState::Attached(sync_lo.clone()),
                &[ref_pair(&sync_hi, &ids.0), ref_pair(&sync_lo, &ids.1)],
                &commits,
                &revisions,
            ),
            DecoderKind::Sync,
        ),
        Breakage::SyncRefsRepeated => (
            spec::git_sync_in_order(
                sync_format,
                &spec::HeadState::Attached(sync_lo.clone()),
                &[ref_pair(&sync_lo, &ids.0), ref_pair(&sync_lo, &ids.1)],
                &commits,
                &revisions,
            ),
            DecoderKind::Sync,
        ),
        Breakage::LinkFormat(code) => {
            (raw_link_encoding(*code, link.id.bytes()), DecoderKind::Link)
        }
        Breakage::LinkId(id) => (
            spec::git_link(spec_format(link.id.format()), id),
            DecoderKind::Link,
        ),
    };
    Malformed {
        bytes,
        decoder,
        breakage: broken.clone(),
    }
}

fn distinct_names() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    (byte_string(), byte_string()).prop_filter("distinct names", |(a, b)| a != b)
}

fn distinct_managed_names() -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    (managed_ref_name(), managed_ref_name())
        .prop_filter("distinct managed ref names", |(a, b)| a != b)
}

fn malformed_input() -> impl Strategy<Value = Malformed> {
    object_format().prop_flat_map(|format| {
        (
            git_commit_record_for(format),
            git_sync_record_for(format),
            git_link_for(format),
            breakage_for(format),
            distinct_names(),
            distinct_managed_names(),
            (git_id_for(format), git_id_for(format)),
            any::<u32>(),
        )
            .prop_map(
                |(commit, sync, link, broken, names, sync_names, ids, mode)| {
                    build_malformed(
                        &commit,
                        &sync,
                        &link,
                        &broken,
                        &names,
                        &sync_names,
                        &ids,
                        mode,
                    )
                },
            )
    })
}

fn invalid_value_field<T>(r: Result<T, DecodeError>) -> Option<&'static str> {
    match r {
        Err(DecodeError::InvalidValue { field }) => Some(field),
        _ => None,
    }
}

fn decode_invalid_value_field(kind: DecoderKind, bytes: &[u8]) -> Option<&'static str> {
    match kind {
        DecoderKind::Commit => invalid_value_field(GitCommitRecord::decode(bytes)),
        DecoderKind::Sync => invalid_value_field(GitSyncRecord::decode(bytes)),
        DecoderKind::Link => invalid_value_field(GitLink::decode(bytes)),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // Feature: m3-colocated-git, Property 3: Malformed bridge input produces the specific error
    #[test]
    fn prop_3_malformed_bridge_input_produces_the_specific_error(
        record in git_record(),
        suffix in prop::collection::vec(any::<u8>(), 1..16),
        cut in any::<prop::sample::Index>(),
        malformed in malformed_input(),
    ) {
        // Framing: appended bytes are trailing input, and every strict prefix is truncated input.
        let bytes = record.encode();
        let longer = [&bytes[..], &suffix].concat();
        prop_assert_eq!(record.decode_same_type(&longer).unwrap_err(), DecodeError::TrailingBytes);

        let n = cut.index(bytes.len());
        let err = record.decode_same_type(&bytes[..n]).unwrap_err();
        prop_assert!(
            matches!(
                err,
                DecodeError::Truncated | DecodeError::LengthExceedsInput | DecodeError::CountExceedsInput
            ),
            "prefix of {} of {} bytes gave {:?}",
            n,
            bytes.len(),
            err
        );

        // Values the bridge formats do not allow are invalid-value errors
        // naming the field that was broken.
        prop_assert_eq!(
            decode_invalid_value_field(malformed.decoder, &malformed.bytes),
            Some(malformed.breakage.field()),
            "{:?} was not rejected with the specific invalid-value error",
            malformed.breakage
        );
    }
}
