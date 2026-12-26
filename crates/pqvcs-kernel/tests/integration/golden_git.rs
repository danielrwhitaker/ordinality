//! Golden vectors for M3's Git bridge formats (vectors/git/), Requirement 2.10.
//!
//! Every expected record byte comes from the independent reference encoder in
//! `tests/reference/git.rs`, never from production code. The ignored test
//! [`write_git_vectors`] wrote the files from fixed inputs using only that
//! encoder:
//!
//! ```text
//! cargo test -p pqvcs-kernel --test integration golden_git::write_git_vectors -- --ignored
//! ```
//!
//! The Git object IDs in `object-ids.txt` are known answers produced by `git
//! hash-object`; the command is written beside each case. The other tests read
//! each case's inputs from the files, check that the reference encoder still
//! gives the file's bytes, then build the value with the kernel and check its
//! encoding, its Object_IDs and its decoding byte for byte. Nothing here
//! depends on the ML-DSA context-string feature, so both builds run the same
//! checks. These files are part of the open format spec: if a test fails, the
//! format changed.

use pqvcs_kernel::crypto::{KeyId, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType, GitSyncRecord, HeadState,
    ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::ObjectKind;
use pqvcs_kernel::record::{op_id, op_type, LocalOperationRecord, Payload, SignedRecord};

use pqvcs_kernel_test_support::golden::{
    check_reference, header, ids, one_spec_id, spec_header, spec_ids, Out,
};
use pqvcs_kernel_test_support::reference::encoding::{object_id, Field};
use pqvcs_kernel_test_support::reference::git as spec;
use pqvcs_kernel_test_support::reference::hash::digest_by_name;
use pqvcs_kernel_test_support::reference::history as spec_history;
use pqvcs_kernel_test_support::vector_file::{self, parse, Case};

const COMMIT_RECORDS: &str = include_str!("../../vectors/git/commit-records.txt");
const SYNC_RECORDS: &str = include_str!("../../vectors/git/sync-records.txt");
const LINKS: &str = include_str!("../../vectors/git/links.txt");
const SUBMODULE_TREE: &str = include_str!("../../vectors/git/tree-submodule.txt");
const OPERATIONS: &str = include_str!("../../vectors/git/operations.txt");
const OBJECT_IDS: &str = include_str!("../../vectors/git/object-ids.txt");

// ---- Reading cases ------------------------------------------------------------

fn spec_format(code: u64) -> spec::ObjectFormat {
    spec::ObjectFormat::from_code(code).unwrap()
}

fn production_format(code: u64) -> ObjectFormat {
    ObjectFormat::from_code(code).unwrap()
}

fn present_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    ids(case, prefix).into_iter().map(Option::unwrap).collect()
}

fn one_id(case: &Case, prefix: &str) -> ObjectId {
    let mut all = present_ids(case, prefix);
    assert_eq!(all.len(), 1, "{}: {prefix}", case.id);
    all.remove(0)
}

/// Checks an object's encoding and both Object_IDs against the case.
fn check_encoding<T: Canonical + PartialEq + std::fmt::Debug>(case: &Case, value: &T) {
    let encoding = case.one("encoding");
    assert_eq!(
        hex::encode(value.encode().unwrap()),
        hex::encode(encoding),
        "{}: encoding",
        case.id
    );
    assert_eq!(&T::decode(encoding).unwrap(), value, "{}: decode", case.id);
    for (alg, key) in [
        (HashAlgorithm::Sha384, "sha384"),
        (HashAlgorithm::Sha512, "sha512"),
    ] {
        assert_eq!(
            ObjectId::of(alg, value).unwrap().digest(),
            case.one(key),
            "{}: {key}",
            case.id
        );
    }
}

fn check_object_kind(case: &Case, kind: ObjectKind) {
    assert_eq!(
        pqvcs_kernel::object::check_object(case.one("encoding")),
        Ok(kind),
        "{}: object kind",
        case.id
    );
}

fn foreign_parts(case: &Case) -> Vec<(Vec<u8>, u64, Vec<u8>)> {
    let paths = case.all("foreign_path");
    let modes = case.all("foreign_mode");
    let ids = case.all("foreign_id");
    assert_eq!(paths.len(), modes.len(), "{}: foreign modes", case.id);
    assert_eq!(paths.len(), ids.len(), "{}: foreign ids", case.id);
    paths
        .iter()
        .zip(modes.iter().zip(ids.iter()))
        .map(|(path, (mode, id))| (path.to_vec(), vector_file::be_u64(mode), id.to_vec()))
        .collect()
}

fn spec_foreign(case: &Case) -> Vec<spec::ForeignEntry> {
    foreign_parts(case)
        .into_iter()
        .map(|(path, mode, id)| spec::ForeignEntry { path, mode, id })
        .collect()
}

fn production_foreign(format: ObjectFormat, case: &Case) -> Vec<ForeignEntry> {
    foreign_parts(case)
        .into_iter()
        .map(|(path, mode, id)| ForeignEntry {
            path,
            mode: u32::try_from(mode).unwrap(),
            id: GitId::new(format, &id).unwrap(),
        })
        .collect()
}

fn ref_parts(case: &Case) -> Vec<(Vec<u8>, Vec<u8>)> {
    let names = case.all("ref_name");
    let ids = case.all("ref_id");
    assert_eq!(names.len(), ids.len(), "{}: ref ids", case.id);
    names
        .iter()
        .zip(ids.iter())
        .map(|(name, id)| (name.to_vec(), id.to_vec()))
        .collect()
}

fn spec_head(case: &Case) -> spec::HeadState {
    let value = case.one("head_value").to_vec();
    match case.u64("head_kind") {
        spec::HEAD_ATTACHED => spec::HeadState::Attached(value),
        spec::HEAD_DETACHED => spec::HeadState::Detached(value),
        spec::HEAD_UNBORN => spec::HeadState::Unborn(value),
        other => panic!("{}: undefined head kind {other}", case.id),
    }
}

fn production_head(format: ObjectFormat, case: &Case) -> HeadState {
    let value = case.one("head_value");
    match case.u64("head_kind") {
        spec::HEAD_ATTACHED => HeadState::Attached(value.to_vec()),
        spec::HEAD_DETACHED => HeadState::Detached(GitId::new(format, value).unwrap()),
        spec::HEAD_UNBORN => HeadState::Unborn(value.to_vec()),
        other => panic!("{}: undefined head kind {other}", case.id),
    }
}

// ---- Record vectors -----------------------------------------------------------

#[test]
fn git_commit_vectors() {
    let cases = parse(COMMIT_RECORDS);
    assert_eq!(cases.len(), 8);
    for case in &cases {
        let format = spec_format(case.u64("format"));
        let foreign = spec_foreign(case);
        let boundary_parents: Vec<Vec<u8>> = case
            .all("boundary_parent")
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let reference = spec::git_commit(
            format,
            case.one("git_id"),
            case.one("body"),
            &one_spec_id(case, "revision"),
            case.u64("origin"),
            &foreign,
            &boundary_parents,
        );
        check_reference(case, &reference);

        let format = production_format(case.u64("format"));
        let prod_boundary_parents = boundary_parents
            .iter()
            .map(|id| GitId::new(format, id).unwrap())
            .collect();
        let record = GitCommitRecord::with_boundary_parents(
            GitId::new(format, case.one("git_id")).unwrap(),
            case.one("body").to_vec(),
            one_id(case, "revision"),
            Origin::from_code(case.u64("origin")).unwrap(),
            production_foreign(format, case),
            prod_boundary_parents,
        )
        .unwrap();
        check_encoding(case, &record);
        check_object_kind(case, ObjectKind::GitCommit);
    }
    for format in [spec::FORMAT_SHA1, spec::FORMAT_SHA256] {
        for origin in [spec::ORIGIN_EXPORTED, spec::ORIGIN_OBSERVED] {
            for foreign in [false, true] {
                assert!(
                    cases.iter().any(|case| {
                        case.u64("format") == format
                            && case.u64("origin") == origin
                            && !case.all("foreign_path").is_empty() == foreign
                    }),
                    "missing format {format}, origin {origin}, foreign {foreign}"
                );
            }
        }
    }
}

#[test]
fn git_sync_vectors() {
    let cases = parse(SYNC_RECORDS);
    assert_eq!(cases.len(), 6);
    for case in &cases {
        let format = spec_format(case.u64("format"));
        let reference = spec::git_sync(
            format,
            &spec_head(case),
            &ref_parts(case),
            &spec_ids(case, "commit"),
            &spec_ids(case, "revision"),
        );
        check_reference(case, &reference);

        let format = production_format(case.u64("format"));
        let refs = ref_parts(case)
            .into_iter()
            .map(|(name, id)| (name, GitId::new(format, &id).unwrap()))
            .collect();
        let record = GitSyncRecord::new(
            format,
            production_head(format, case),
            refs,
            present_ids(case, "commit"),
            present_ids(case, "revision"),
        )
        .unwrap();
        check_encoding(case, &record);
        check_object_kind(case, ObjectKind::GitSync);
    }
    for format in [spec::FORMAT_SHA1, spec::FORMAT_SHA256] {
        for head in [spec::HEAD_ATTACHED, spec::HEAD_DETACHED, spec::HEAD_UNBORN] {
            assert!(
                cases
                    .iter()
                    .any(|case| case.u64("format") == format && case.u64("head_kind") == head),
                "missing format {format}, head kind {head}"
            );
        }
    }
}

#[test]
fn git_link_vectors() {
    let cases = parse(LINKS);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let format = spec_format(case.u64("format"));
        check_reference(case, &spec::git_link(format, case.one("git_id")));

        let format = production_format(case.u64("format"));
        let link = GitLink {
            id: GitId::new(format, case.one("git_id")).unwrap(),
        };
        check_encoding(case, &link);
        check_object_kind(case, ObjectKind::GitLink);
    }
}

#[test]
fn submodule_tree_vector() {
    let cases = parse(SUBMODULE_TREE);
    assert_eq!(cases.len(), 1);
    let case = &cases[0];
    let names = case.all("entry_name");
    let kinds = case.all("entry_kind");
    let spec_targets = spec_ids(case, "entry");
    let targets = present_ids(case, "entry");
    assert_eq!(names.len(), kinds.len());
    assert_eq!(kinds.len(), spec_targets.len());
    let spec_entries: Vec<_> = names
        .iter()
        .zip(&kinds)
        .zip(spec_targets)
        .map(|((name, kind), target)| spec_history::Entry {
            name: name.to_vec(),
            kind: vector_file::be_u64(kind),
            target,
        })
        .collect();
    check_reference(case, &spec_history::tree(&spec_entries));
    assert!(
        spec_entries
            .iter()
            .any(|entry| entry.kind == spec_history::KIND_SUBMODULE),
        "the tree has a submodule entry"
    );

    let tree = Tree::new(
        names
            .iter()
            .zip(&kinds)
            .zip(targets)
            .map(|((name, kind), target)| TreeEntry {
                name: name.to_vec(),
                kind: EntryKind::from_code(vector_file::be_u64(kind)).unwrap(),
                target,
            })
            .collect(),
    )
    .unwrap();
    check_encoding(case, &tree);
    check_object_kind(case, ObjectKind::Tree);
}

// ---- Operation vectors ----------------------------------------------------------

fn opt(b: &[u8]) -> Option<Vec<u8>> {
    (!b.is_empty()).then(|| b.to_vec())
}

#[test]
fn git_operation_vectors() {
    let cases = parse(OPERATIONS);
    assert_eq!(cases.len(), 2);
    for (case, (name, constant)) in cases.iter().zip([
        ("git-import", op_type::GIT_IMPORT),
        ("git-export", op_type::GIT_EXPORT),
    ]) {
        assert_eq!(case.id, name);
        assert_eq!(case.u64("operation_type"), constant, "{name}");
        let reference = spec_history::local_op(
            &spec_header(case),
            &spec_history::LocalOp {
                op_type: constant,
                repository: case.one("repository").to_vec(),
                signer: case.one("signer").to_vec(),
                delegation: opt(case.one("delegation")),
                agent_run: opt(case.one("agent_run")),
                previous: case.one("previous").to_vec(),
                inputs: spec_ids(case, "input"),
                outputs: spec_ids(case, "output"),
                client_time: case.u64("client_time"),
            },
        );
        check_reference(case, &reference);

        let payload = Payload {
            header: header(case),
            record: LocalOperationRecord {
                operation_type: constant,
                repository: case.one("repository").to_vec(),
                signer: KeyId::from_slice(case.one("signer")).unwrap(),
                delegation: opt(case.one("delegation")),
                agent_run: opt(case.one("agent_run")),
                previous: case.one("previous").to_vec(),
                inputs: present_ids(case, "input"),
                outputs: present_ids(case, "output"),
                client_time: case.u64("client_time"),
            },
        };
        let enc = payload.encode().unwrap();
        assert_eq!(
            hex::encode(&enc),
            hex::encode(case.one("encoding")),
            "{name}"
        );
        assert_eq!(
            Payload::<LocalOperationRecord>::decode(&enc).unwrap(),
            payload
        );
        // Op_IDs hash the payload only (E1): any signature gives the same ID.
        let signed: SignedRecord<LocalOperationRecord> =
            SignedRecord::from_parts(enc, Signature::new(payload.header.alg, vec![1, 2, 3]));
        for (alg, key) in [
            (HashAlgorithm::Sha384, "sha384"),
            (HashAlgorithm::Sha512, "sha512"),
        ] {
            assert_eq!(op_id(&signed, alg).digest(), case.one(key), "{name} {key}");
        }
    }
    let import = &cases[0];
    let export = &cases[1];
    assert_eq!(import.one("previous"), [0; 48]);
    assert_eq!(export.one("previous"), import.one("sha384"));
}

// ---- Git object-ID known answers -------------------------------------------------

fn spec_type(ty: &[u8]) -> spec::GitObjectType {
    if ty == b"blob" {
        spec::GitObjectType::Blob
    } else if ty == b"tree" {
        spec::GitObjectType::Tree
    } else if ty == b"commit" {
        spec::GitObjectType::Commit
    } else if ty == b"tag" {
        spec::GitObjectType::Tag
    } else {
        panic!("unknown object type {}", hex::encode(ty))
    }
}

fn production_type(ty: &[u8]) -> GitObjectType {
    match spec_type(ty) {
        spec::GitObjectType::Blob => GitObjectType::Blob,
        spec::GitObjectType::Tree => GitObjectType::Tree,
        spec::GitObjectType::Commit => GitObjectType::Commit,
        spec::GitObjectType::Tag => GitObjectType::Tag,
    }
}

#[test]
fn git_object_id_vectors() {
    let cases = parse(OBJECT_IDS);
    assert_eq!(cases.len(), 8);
    assert_eq!(OBJECT_IDS.matches("# command:").count(), cases.len());
    for case in &cases {
        let format = spec_format(case.u64("format"));
        let ty = spec_type(case.one("type"));
        assert_eq!(
            spec::git_object_id(format, ty, case.one("body")),
            case.one("id"),
            "{}: reference git id",
            case.id
        );

        let format = production_format(case.u64("format"));
        let id = pqvcs_kernel::git::git_object_id(
            format,
            production_type(case.one("type")),
            case.one("body"),
        );
        assert_eq!(id.bytes(), case.one("id"), "{}: production git id", case.id);
        assert_eq!(id.bytes().len(), format.digest_len());
    }
}

// ---- Writing the vector files ---------------------------------------------------
//
// Only the reference encoder, the reference hashes and the fixed Git known
// answers are used below.

type RefId = (&'static str, Vec<u8>);

fn fields(id: &RefId) -> Vec<Field> {
    object_id(id.0, &id.1)
}

fn id_of(alg: &'static str, encoding: &[u8]) -> RefId {
    (alg, digest_by_name(alg, encoding))
}

fn hex_bytes(text: &str) -> Vec<u8> {
    hex::decode(text).unwrap()
}

const FORMAT_NOTE: &str = "Format: `key = lowercasehex`; each case starts with tcId. Text fields are their ASCII bytes.
Integers are 8-byte big-endian. Repeated keys are list items in order. An Object_ID is two keys,
<name>_alg (the algorithm name) and <name>_digest (the raw digest); both are empty when it is absent.
`encoding` is the canonical bytes; `sha384` and `sha512` are its Object_ID digests.
Expected bytes come from the reference encoder in tests/reference/git.rs, not from production code.";

const T0: u64 = 1_796_536_800_000;

const COMMIT_BODY_SHA1: &str = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A U Thor <author@example.com> 1700000000 +0000\ncommitter C O Mitter <committer@example.com> 1700000000 +0000\nord-change zyxwvutsrqponmlkzyxwvutsrqponmlk\n\nM3 golden commit\n";
const COMMIT_BODY_SHA256: &str = "tree 6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321\nauthor A U Thor <author@example.com> 1700000000 +0000\ncommitter C O Mitter <committer@example.com> 1700000000 +0000\nord-change zyxwvutsrqponmlkzyxwvutsrqponmlk\n\nM3 golden commit\n";

const EMPTY_BLOB_SHA1: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
const HELLO_BLOB_SHA1: &str = "ce013625030ba8dba906f756967f9e9ca394464a";
const EMPTY_TREE_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const FIXED_COMMIT_SHA1: &str = "64ae1fb64118eb18ff1b9ba6924a86923bcf276e";
const EMPTY_BLOB_SHA256: &str = "473a0f4c3be8a93681a267e3b1e9a7dcda1185436fe141f7749120a303721813";
const HELLO_BLOB_SHA256: &str = "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4";
const EMPTY_TREE_SHA256: &str = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";
const FIXED_COMMIT_SHA256: &str =
    "7e998dcf5805813c48774ec4a3b9cfc712418bdf699ad84a4aa1ff41d8e0fc6a";

fn format_name(format: spec::ObjectFormat) -> &'static str {
    match format {
        spec::ObjectFormat::Sha1 => "sha1",
        spec::ObjectFormat::Sha256 => "sha256",
    }
}

fn empty_blob_id(format: spec::ObjectFormat) -> Vec<u8> {
    hex_bytes(match format {
        spec::ObjectFormat::Sha1 => EMPTY_BLOB_SHA1,
        spec::ObjectFormat::Sha256 => EMPTY_BLOB_SHA256,
    })
}

fn fixed_commit_id(format: spec::ObjectFormat) -> Vec<u8> {
    hex_bytes(match format {
        spec::ObjectFormat::Sha1 => FIXED_COMMIT_SHA1,
        spec::ObjectFormat::Sha256 => FIXED_COMMIT_SHA256,
    })
}

fn fixed_commit_body(format: spec::ObjectFormat) -> &'static [u8] {
    match format {
        spec::ObjectFormat::Sha1 => COMMIT_BODY_SHA1.as_bytes(),
        spec::ObjectFormat::Sha256 => COMMIT_BODY_SHA256.as_bytes(),
    }
}

fn foreign_entries(format: spec::ObjectFormat, present: bool) -> Vec<spec::ForeignEntry> {
    if !present {
        return Vec::new();
    }
    vec![
        spec::ForeignEntry {
            path: b".ord/notes".to_vec(),
            mode: 0o100644,
            id: empty_blob_id(format),
        },
        spec::ForeignEntry {
            path: b"vendor/module".to_vec(),
            mode: 0o160000,
            id: fixed_commit_id(format),
        },
    ]
}

fn revision_fields(byte: u8) -> Vec<Field> {
    object_id("sha384", &[byte; 48])
}

/// English's lowercase indefinite article for the fixed lowercase ASCII descriptors below.
fn indefinite_article(word: &str) -> &'static str {
    match word.as_bytes().first() {
        Some(b'a' | b'e' | b'i' | b'o' | b'u') => "an",
        _ => "a",
    }
}

/// [`indefinite_article`] at the start of a sentence.
fn sentence_indefinite_article(word: &str) -> &'static str {
    match indefinite_article(word) {
        "an" => "An",
        _ => "A",
    }
}

fn commit_record_reference(format: spec::ObjectFormat, origin: u64, with_foreign: bool) -> Vec<u8> {
    spec::git_commit(
        format,
        &fixed_commit_id(format),
        fixed_commit_body(format),
        &revision_fields(0x41),
        origin,
        &foreign_entries(format, with_foreign),
        &[],
    )
}

fn write_commit_records() {
    let mut out = Out::new(&format!(
        "Golden vectors for Git_Commit_Record objects (pqvcs/gitcommit/v1). Part of the open file-format spec.
Fields after the domain tag: object format (u64), Git_ID (bytes), commit body (bytes), revision
Object_ID, origin (u64: 1 exported, 2 observed), foreign entries (list of path bytes, mode u64,
Git_ID bytes), strictly ascending by path, and boundary parents (list of Git_ID bytes), strictly
ascending by Git_ID bytes. The body is object-ids.txt's fixed commit for the same format, so
git_id is that commit's Git object ID. Foreign IDs are illustrative Git object IDs.
{FORMAT_NOTE}"
    ));
    for format in [spec::ObjectFormat::Sha1, spec::ObjectFormat::Sha256] {
        for (origin, origin_name) in [
            (spec::ORIGIN_EXPORTED, "exported"),
            (spec::ORIGIN_OBSERVED, "observed"),
        ] {
            for with_foreign in [false, true] {
                let id = format!(
                    "{}-{}-{}",
                    format_name(format),
                    origin_name,
                    if with_foreign { "foreign" } else { "empty" }
                );
                let foreign = foreign_entries(format, with_foreign);
                let revision_digest = vec![0x41; 48];
                let encoding = spec::git_commit(
                    format,
                    &fixed_commit_id(format),
                    fixed_commit_body(format),
                    &object_id("sha384", &revision_digest),
                    origin,
                    &foreign,
                    &[],
                );
                out.case(
                    &id,
                    &format!(
                        "{} {origin_name} Git_Commit_Record in the {} format, {} foreign entries.",
                        sentence_indefinite_article(origin_name),
                        format_name(format),
                        if with_foreign { "with two" } else { "with no" }
                    ),
                );
                out.kv("format", &format.code().to_be_bytes());
                out.kv("git_id", &fixed_commit_id(format));
                out.kv("body", fixed_commit_body(format));
                out.id("revision", &Some(("sha384", revision_digest)));
                out.kv("origin", &origin.to_be_bytes());
                for entry in &foreign {
                    out.kv("foreign_path", &entry.path);
                    out.kv("foreign_mode", &entry.mode.to_be_bytes());
                    out.kv("foreign_id", &entry.id);
                }
                out.ids_of(&encoding);
            }
        }
    }
    out.write("vectors/git", "commit-records.txt");
}

type SyncFixtureParts = (
    Vec<u8>,
    spec::HeadState,
    Vec<(Vec<u8>, Vec<u8>)>,
    Vec<Vec<Field>>,
    Vec<Vec<Field>>,
    Vec<u8>,
    Vec<u8>,
);

fn sync_fixture(format: spec::ObjectFormat, head_kind: u64) -> SyncFixtureParts {
    let commit_encoding = commit_record_reference(format, spec::ORIGIN_EXPORTED, true);
    let commit_digest = digest_by_name("sha384", &commit_encoding);
    let revision_digest = vec![0x44; 48];
    let head_id = fixed_commit_id(format);
    let head = match head_kind {
        spec::HEAD_ATTACHED => spec::HeadState::Attached(b"refs/heads/main".to_vec()),
        spec::HEAD_DETACHED => spec::HeadState::Detached(head_id.clone()),
        spec::HEAD_UNBORN => spec::HeadState::Unborn(b"refs/heads/main".to_vec()),
        _ => unreachable!(),
    };
    let refs = if head_kind == spec::HEAD_UNBORN {
        Vec::new()
    } else {
        vec![
            (b"refs/heads/main".to_vec(), head_id.clone()),
            (b"refs/ord/parked/main/1".to_vec(), head_id),
        ]
    };
    let (commits, revisions) = if head_kind == spec::HEAD_UNBORN {
        (Vec::new(), Vec::new())
    } else {
        (
            vec![object_id("sha384", &commit_digest)],
            vec![object_id("sha384", &revision_digest)],
        )
    };
    let encoding = spec::git_sync(format, &head, &refs, &commits, &revisions);
    (
        encoding,
        head,
        refs,
        commits,
        revisions,
        commit_digest,
        revision_digest,
    )
}

fn write_sync_records() {
    let mut out = Out::new(&format!(
        "Golden vectors for Git_Sync_Record objects (pqvcs/gitsync/v1). Part of the open file-format spec.
Fields after the domain tag: object format (u64), HEAD kind (u64: 1 attached, 2 detached, 3 unborn),
HEAD value (ref name bytes for kinds 1 and 3, Git_ID bytes for kind 2), refs (list of name bytes and
Git_ID bytes), commits (list<Object_ID>) and revisions (list<Object_ID>). Ref names are strictly
ascending. Commit Object_IDs name commit-records.txt's exported-with-foreign case of the same format.
The unborn cases have empty refs, commits and revisions, as an unborn branch has no commit.
{FORMAT_NOTE}"
    ));
    for format in [spec::ObjectFormat::Sha1, spec::ObjectFormat::Sha256] {
        for (head_kind, head_name) in [
            (spec::HEAD_ATTACHED, "attached"),
            (spec::HEAD_DETACHED, "detached"),
            (spec::HEAD_UNBORN, "unborn"),
        ] {
            let (encoding, head, refs, commits, revisions, commit_digest, revision_digest) =
                sync_fixture(format, head_kind);
            out.case(
                &format!("{}-{}", format_name(format), head_name),
                &format!(
                    "A Git_Sync_Record in the {} format with {} {head_name} HEAD.",
                    format_name(format),
                    indefinite_article(head_name)
                ),
            );
            out.kv("format", &format.code().to_be_bytes());
            out.kv("head_kind", &head_kind.to_be_bytes());
            let head_value = match &head {
                spec::HeadState::Attached(name) | spec::HeadState::Unborn(name) => name,
                spec::HeadState::Detached(id) => id,
            };
            out.kv("head_value", head_value);
            for (name, id) in &refs {
                out.kv("ref_name", name);
                out.kv("ref_id", id);
            }
            if !commits.is_empty() {
                out.id("commit", &Some(("sha384", commit_digest)));
            }
            if !revisions.is_empty() {
                out.id("revision", &Some(("sha384", revision_digest)));
            }
            out.ids_of(&encoding);
        }
    }
    out.write("vectors/git", "sync-records.txt");
}

fn write_links() {
    let mut out = Out::new(&format!(
        "Golden vectors for Git_Link objects (pqvcs/gitlink/v1). Part of the open file-format spec.
Fields after the domain tag: object format (u64), Git_ID (bytes). The IDs are object-ids.txt's fixed
commits of the same object format.
{FORMAT_NOTE}"
    ));
    for format in [spec::ObjectFormat::Sha1, spec::ObjectFormat::Sha256] {
        let id = fixed_commit_id(format);
        let encoding = spec::git_link(format, &id);
        out.case(
            format_name(format),
            &format!("A Git_Link in the {} object format.", format_name(format)),
        );
        out.kv("format", &format.code().to_be_bytes());
        out.kv("git_id", &id);
        out.ids_of(&encoding);
    }
    out.write("vectors/git", "links.txt");
}

fn write_submodule_tree() {
    let link_encoding = spec::git_link(
        spec::ObjectFormat::Sha1,
        &fixed_commit_id(spec::ObjectFormat::Sha1),
    );
    let link_id = id_of("sha384", &link_encoding);
    let entries = [spec_history::Entry {
        name: b"module".to_vec(),
        kind: spec_history::KIND_SUBMODULE,
        target: fields(&link_id),
    }];
    let encoding = spec_history::tree(&entries);
    let mut out = Out::new(&format!(
        "Golden vector for a Tree (pqvcs/tree/v1) with a submodule entry. Part of the open file-format spec.
Entry_Kind 6 is submodule; its target is the Object_ID of links.txt's sha1 Git_Link. The Tree's own
encoding rules are M2's: entries are a list of (name bytes, kind u64, target Object_ID), strictly
ascending by name.
{FORMAT_NOTE}"
    ));
    out.case(
        "submodule",
        "One submodule entry, module, pointing at the sha1 Git_Link.",
    );
    for entry in &entries {
        out.kv("entry_name", &entry.name);
        out.kv("entry_kind", &entry.kind.to_be_bytes());
        out.id("entry", &Some(link_id.clone()));
    }
    out.ids_of(&encoding);
    out.write("vectors/git", "tree-submodule.txt");
}

fn strict_key_id() -> Vec<u8> {
    hex_bytes("4e5859bce2977f8937d496d48484c197d85ba17dd7b9aa1a3ec2c8ee78786101464b43d30069b63847b96ae8ac363394")
}

fn strict_header() -> Vec<Field> {
    vec![
        Field::Bytes(b"pqvcs-profile-strict-v1".to_vec()),
        Field::Bytes(b"ML-DSA-87".to_vec()),
        Field::List(vec![vec![Field::Bytes(strict_key_id())]]),
    ]
}

fn write_operations() {
    let repository = b"sor-repo-id-0001".to_vec();
    let signer = strict_key_id();
    let view0: RefId = ("sha384", vec![0x10; 48]);
    let view1: RefId = ("sha384", vec![0x11; 48]);
    let import_sync = sync_fixture(spec::ObjectFormat::Sha1, spec::HEAD_ATTACHED).0;
    let export_sync = sync_fixture(spec::ObjectFormat::Sha1, spec::HEAD_DETACHED).0;
    let import_sync_id = id_of("sha384", &import_sync);
    let export_sync_id = id_of("sha384", &export_sync);
    let rows = [
        (
            "git-import",
            spec::OP_GIT_IMPORT,
            "A git import: the previous View is its input; the changed View and the Git_Sync_Record are its outputs.",
            vec![0; 48],
            view0.clone(),
            view1.clone(),
            import_sync_id,
            T0,
        ),
        (
            "git-export",
            spec::OP_GIT_EXPORT,
            "A git export: the View is unchanged; the output View and Git_Sync_Record follow the git import. Its previous link is the import's Op_ID.",
            Vec::new(),
            view1.clone(),
            view1,
            export_sync_id,
            T0 + 1000,
        ),
    ];
    let mut out = Out::new(&format!(
        "Golden vectors for the M3 git import and git export Operations: Local_Operation_Record payloads
(pqvcs/localop/v1, the M1 format, unchanged). Part of the open file-format spec. Operation rows:
type 11 git import has input [previous View] and outputs [View, Git_Sync_Record]; type 12 git export
has input [previous View] and outputs [the same View, Git_Sync_Record]. The device is the strict key
of vectors/keys/key-ids.txt. View digests are illustrative. The Git_Sync_Record outputs are the
sha384 Object_IDs of sync-records.txt's sha1 attached and detached cases. The export's previous link
is the import's Op_ID; the import's is the zero hash as a fixed example.
{FORMAT_NOTE}"
    ));
    let mut import_op_id = None;
    for (name, code, comment, mut previous, input, output, sync_id, time) in rows {
        if name == "git-export" {
            previous = import_op_id.clone().unwrap();
        }
        let op = spec_history::LocalOp {
            op_type: code,
            repository: repository.clone(),
            signer: signer.clone(),
            delegation: None,
            agent_run: None,
            previous: previous.clone(),
            inputs: vec![fields(&input)],
            outputs: vec![fields(&output), fields(&sync_id)],
            client_time: time,
        };
        let encoding = spec_history::local_op(&strict_header(), &op);
        out.case(name, comment);
        out.kv("profile_id", b"pqvcs-profile-strict-v1");
        out.kv("alg_id", b"ML-DSA-87");
        out.kv("header_key_id", &signer);
        out.kv("operation_type", &code.to_be_bytes());
        out.kv("repository", &repository);
        out.kv("signer", &signer);
        out.kv("delegation", b"");
        out.kv("agent_run", b"");
        out.kv("previous", &previous);
        out.id("input", &Some(input));
        out.id("output", &Some(output));
        out.id("output", &Some(sync_id));
        out.kv("client_time", &time.to_be_bytes());
        out.kv("encoding", &encoding);
        out.kv("sha384", &spec_history::op_id("sha384", &encoding));
        out.kv("sha512", &spec_history::op_id("sha512", &encoding));
        if name == "git-import" {
            import_op_id = Some(spec_history::op_id("sha384", &encoding));
        }
    }
    out.write("vectors/git", "operations.txt");
}

fn write_object_ids() {
    let rows = [
        (
            spec::ObjectFormat::Sha1,
            spec::GitObjectType::Blob,
            &b""[..],
            "git init -q --object-format=sha1 repo && printf '' | git -C repo hash-object -t blob --stdin",
            EMPTY_BLOB_SHA1,
            "sha1-empty-blob",
        ),
        (
            spec::ObjectFormat::Sha1,
            spec::GitObjectType::Blob,
            b"hello\n",
            "git init -q --object-format=sha1 repo && printf 'hello\\n' | git -C repo hash-object -t blob --stdin",
            HELLO_BLOB_SHA1,
            "sha1-hello-blob",
        ),
        (
            spec::ObjectFormat::Sha1,
            spec::GitObjectType::Tree,
            &b""[..],
            "git init -q --object-format=sha1 repo && printf '' | git -C repo hash-object -t tree --stdin",
            EMPTY_TREE_SHA1,
            "sha1-empty-tree",
        ),
        (
            spec::ObjectFormat::Sha1,
            spec::GitObjectType::Commit,
            COMMIT_BODY_SHA1.as_bytes(),
            "git init -q --object-format=sha1 repo && git -C repo hash-object -t commit commit-body-sha1.txt",
            FIXED_COMMIT_SHA1,
            "sha1-fixed-commit",
        ),
        (
            spec::ObjectFormat::Sha256,
            spec::GitObjectType::Blob,
            &b""[..],
            "git init -q --object-format=sha256 repo && printf '' | git -C repo hash-object -t blob --stdin",
            EMPTY_BLOB_SHA256,
            "sha256-empty-blob",
        ),
        (
            spec::ObjectFormat::Sha256,
            spec::GitObjectType::Blob,
            b"hello\n",
            "git init -q --object-format=sha256 repo && printf 'hello\\n' | git -C repo hash-object -t blob --stdin",
            HELLO_BLOB_SHA256,
            "sha256-hello-blob",
        ),
        (
            spec::ObjectFormat::Sha256,
            spec::GitObjectType::Tree,
            &b""[..],
            "git init -q --object-format=sha256 repo && printf '' | git -C repo hash-object -t tree --stdin",
            EMPTY_TREE_SHA256,
            "sha256-empty-tree",
        ),
        (
            spec::ObjectFormat::Sha256,
            spec::GitObjectType::Commit,
            COMMIT_BODY_SHA256.as_bytes(),
            "git init -q --object-format=sha256 repo && git -C repo hash-object -t commit commit-body-sha256.txt",
            FIXED_COMMIT_SHA256,
            "sha256-fixed-commit",
        ),
    ];
    let mut out = Out::new(
        "Golden known answers for git_object_id under both object formats. Part of the open file-format spec.
Fields: object format (u64), Git object type (ASCII bytes), object body bytes exactly as Git stores
them after the object header, and the expected Git_ID. Expected IDs come from Git itself, never from
the kernel or the reference model; the `git hash-object` command is written beside each case. For the
commit cases, commit-body-<format>.txt means a file containing the hex-decoded body bytes below.
Format: `key = lowercasehex`; each case starts with tcId. Integers are 8-byte big-endian.",
    );
    for (format, ty, body, command, expected, name) in rows {
        out.case(
            name,
            &format!(
                "A {} {} known answer.\ncommand: {command}",
                format_name(format),
                ty.as_str()
            ),
        );
        out.kv("format", &format.code().to_be_bytes());
        out.kv("type", ty.as_str().as_bytes());
        out.kv("body", body);
        out.kv("id", &hex_bytes(expected));
    }
    out.write("vectors/git", "object-ids.txt");
}

#[test]
#[ignore = "writes the vector files; run by hand only when the format changes"]
fn write_git_vectors() {
    write_commit_records();
    write_sync_records();
    write_links();
    write_submodule_tree();
    write_operations();
    write_object_ids();
}
