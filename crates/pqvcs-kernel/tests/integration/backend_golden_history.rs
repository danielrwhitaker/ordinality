//! Golden vectors for M2's formats (vectors/history/), M2 Requirement 2.12.
//!
//! Every expected byte comes from the independent reference encoder in
//! `tests/reference/history.rs`, never from production code. The ignored test
//! [`write_history_vectors`] wrote the files from fixed inputs using only that
//! encoder:
//!
//! ```text
//! cargo test -p pqvcs-kernel --test integration -- --ignored backend_golden_history::write_history_vectors
//! ```
//!
//! The other tests read each case's inputs from the files, check that the
//! reference encoder still gives the file's bytes, then build the value with
//! the kernel and check its encoding, its IDs and its decoding byte for byte.
//! Nothing here depends on the ML-DSA context-string feature, so both builds
//! run the same checks. These files are part of the open format spec: if a
//! test fails, the format changed.

use pqvcs_kernel_test_support::golden::{
    check_reference, header, ids, one_spec_id, spec_header, spec_ids, Out,
};
use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::vector_file;

use pqvcs_kernel::crypto::{KeyId, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree,
    TreeEntry, View,
};
use pqvcs_kernel::record::{
    op_id, op_type, LocalOperationRecord, Payload, PublicKeyFile, SignedRecord, StoredRecord,
};
use reference::encoding::{encode_record, object_id, Field};
use reference::hash::{digest_by_name, lower_hex};
use reference::history as spec;
use reference::keys as spec_keys;
use vector_file::{parse, Case};

const TREE: &str = include_str!("../../vectors/history/tree.txt");
const CHANGE: &str = include_str!("../../vectors/history/change.txt");
const VIEW: &str = include_str!("../../vectors/history/view.txt");
const VIEW_V2: &str = include_str!("../../vectors/history/view-v2.txt");
const CONFLICT: &str = include_str!("../../vectors/history/conflict.txt");
const CONFLICT_V2: &str = include_str!("../../vectors/history/conflict-v2.txt");
const STORED_RECORD: &str = include_str!("../../vectors/history/stored-record.txt");
const PUBLIC_KEY: &str = include_str!("../../vectors/history/public-key.txt");
const OPERATIONS: &str = include_str!("../../vectors/history/operations.txt");

// ---- Reading cases ------------------------------------------------------------

fn ascii(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

fn present_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    ids(case, prefix).into_iter().map(Option::unwrap).collect()
}

fn one_id(case: &Case, prefix: &str) -> Option<ObjectId> {
    let mut all = ids(case, prefix);
    assert_eq!(all.len(), 1, "{}: {prefix}", case.id);
    all.remove(0)
}

/// Checks an object's encoding and both Object_IDs against the case.
fn check_object<T: Canonical + PartialEq + std::fmt::Debug>(case: &Case, value: &T) {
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

fn kind(code: &[u8]) -> EntryKind {
    EntryKind::from_code(vector_file::be_u64(code)).unwrap()
}

// ---- Tests --------------------------------------------------------------------

#[test]
fn tree_vectors() {
    let cases = parse(TREE);
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let names = case.all("entry_name");
        let kinds = case.all("entry_kind");
        let spec_targets = spec_ids(case, "entry");
        let targets = present_ids(case, "entry");
        assert_eq!(names.len(), kinds.len());
        let spec_entries: Vec<_> = names
            .iter()
            .zip(&kinds)
            .zip(spec_targets)
            .map(|((n, k), target)| spec::Entry {
                name: n.to_vec(),
                kind: vector_file::be_u64(k),
                target,
            })
            .collect();
        check_reference(case, &spec::tree(&spec_entries));
        let tree = Tree::new(
            names
                .iter()
                .zip(&kinds)
                .zip(targets)
                .map(|((n, k), target)| TreeEntry {
                    name: n.to_vec(),
                    kind: kind(k),
                    target,
                })
                .collect(),
        )
        .unwrap();
        check_object(case, &tree);
    }
    // One entry of every kind, in kind order 1 to 5 once sorted by name.
    let every = cases.iter().find(|c| c.id == "every-kind").unwrap();
    let codes: Vec<u64> = every
        .all("entry_kind")
        .iter()
        .map(|k| vector_file::be_u64(k))
        .collect();
    let mut sorted = codes.clone();
    sorted.sort();
    assert_eq!(sorted, [1, 2, 3, 4, 5]);
}

#[test]
fn change_vectors() {
    let cases = parse(CHANGE);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let id = case.one("change_id");
        let reference = spec::change(
            id,
            &spec_ids(case, "parent"),
            &spec_ids(case, "predecessor"),
            &one_spec_id(case, "tree"),
            case.one("description"),
            case.u64("time"),
        );
        check_reference(case, &reference);
        assert_eq!(
            spec::render_change_id(id),
            ascii(case.one("change_id_text")),
            "{}",
            case.id
        );
        let change = Change {
            id: ChangeId(id.try_into().unwrap()),
            parents: present_ids(case, "parent"),
            predecessors: present_ids(case, "predecessor"),
            tree: one_id(case, "tree").unwrap(),
            description: case.one("description").to_vec(),
            time: case.u64("time"),
        };
        check_object(case, &change);
        assert_eq!(change.id.render(), ascii(case.one("change_id_text")));
    }
}

#[test]
fn view_vectors() {
    let cases = parse(VIEW);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let names = case.all("branch_name");
        let spec_branches: Vec<_> = names
            .iter()
            .map(|n| n.to_vec())
            .zip(spec_ids(case, "branch"))
            .collect();
        check_reference(
            case,
            &spec::view(&one_spec_id(case, "working_copy"), &spec_branches),
        );
        let view = View::new(
            one_id(case, "working_copy").unwrap(),
            names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "branch"))
                .collect(),
        )
        .unwrap();
        check_object(case, &view);
    }
}

#[test]
fn view_v2_vectors() {
    let cases = parse(VIEW_V2);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let branch_names = case.all("branch_name");
        let tag_names = case.all("tag_name");
        let view = View::new_with_tags(
            one_id(case, "working_copy").unwrap(),
            branch_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "branch"))
                .collect(),
            tag_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "tag"))
                .collect(),
        )
        .unwrap();
        check_object(case, &view);
    }
}

#[test]
fn conflict_vectors() {
    let cases = parse(CONFLICT);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let sides = ["base", "current", "other"].map(|s| {
            let k = case.u64(&format!("{s}_kind"));
            let spec_side = spec::Side {
                kind: k,
                target: one_spec_id(case, s),
            };
            let side = ConflictSide {
                kind: EntryKind::from_code(k),
                target: one_id(case, s),
            };
            (spec_side, side)
        });
        check_reference(
            case,
            &spec::conflict(case.u64("origin"), &sides[0].0, &sides[1].0, &sides[2].0),
        );
        let [base, current, other] = sides.map(|(_, side)| side);
        let conflict = Conflict {
            origin: ConflictOrigin::from_code(case.u64("origin")).unwrap(),
            base,
            current,
            other,
        };
        check_object(case, &conflict);
    }
}

#[test]
fn conflict_v2_vectors() {
    let cases = parse(CONFLICT_V2);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let parse_side_list = |prefix: &str| {
            let kinds = case.all(&format!("{prefix}_kind"));
            let spec_targets = spec_ids(case, prefix);
            let targets = ids(case, prefix);
            assert_eq!(kinds.len(), spec_targets.len(), "{}: {prefix}", case.id);
            assert_eq!(kinds.len(), targets.len(), "{}: {prefix}", case.id);
            let mut spec_sides = Vec::with_capacity(kinds.len());
            let mut sides = Vec::with_capacity(kinds.len());
            for ((k, spec_target), target) in kinds.into_iter().zip(spec_targets).zip(targets) {
                let code = vector_file::be_u64(k);
                spec_sides.push(spec::Side {
                    kind: code,
                    target: spec_target,
                });
                sides.push(ConflictSide {
                    kind: EntryKind::from_code(code),
                    target,
                });
            }
            (spec_sides, sides)
        };
        let (spec_bases, bases) = parse_side_list("base");
        let (spec_adds, adds) = parse_side_list("add");
        check_reference(
            case,
            &spec::multi_conflict(case.u64("origin"), &spec_bases, &spec_adds),
        );
        let conflict = MultiConflict {
            origin: ConflictOrigin::from_code(case.u64("origin")).unwrap(),
            bases,
            adds,
        };
        check_object(case, &conflict);
        assert_eq!(
            MultiConflict::decode_any(case.one("encoding")).unwrap(),
            conflict,
            "{}: decode_any",
            case.id
        );
    }
}

#[test]
fn stored_record_vectors() {
    let cases = parse(STORED_RECORD);
    assert_eq!(cases.len(), 1);
    let case = &cases[0];
    let payload = case.one("payload");
    let alg_id = case.one("sig_alg");
    let sig = case.one("sig_bytes");
    let reference = spec::stored_record(payload, ascii(alg_id), sig);
    assert_eq!(lower_hex(&reference), lower_hex(case.one("encoding")));
    assert_eq!(
        lower_hex(&spec::frame(&reference)),
        lower_hex(case.one("frame"))
    );

    let stored = StoredRecord {
        payload: payload.to_vec(),
        signature: Signature::new(SigAlgorithm::from_id(alg_id).unwrap(), sig.to_vec()),
    };
    assert_eq!(stored.encode().unwrap(), case.one("encoding"));
    assert_eq!(StoredRecord::decode(case.one("encoding")).unwrap(), stored);
    // The payload is the snapshot operation from operations.txt, and its
    // Op_ID ignores the signature bytes.
    let ops = parse(OPERATIONS);
    let snapshot = ops.iter().find(|c| c.id == "snapshot").unwrap();
    assert_eq!(payload, snapshot.one("encoding"));
    let signed = stored.to_signed::<LocalOperationRecord>().unwrap();
    assert_eq!(
        op_id(&signed, HashAlgorithm::Sha384).digest(),
        snapshot.one("sha384")
    );
}

#[test]
fn stored_record_frames_are_what_the_operation_log_writes() {
    let case = &parse(STORED_RECORD)[0];
    let dir = std::env::temp_dir().join(format!("pqvcs-golden-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("oplog");
    let (mut log, _) = pqvcs_kernel::log::OpLogFile::open(&path).unwrap();
    log.append(&StoredRecord::decode(case.one("encoding")).unwrap())
        .unwrap();
    let written = std::fs::read(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(lower_hex(&written), lower_hex(case.one("frame")));
}

#[test]
fn public_key_vectors() {
    let cases = parse(PUBLIC_KEY);
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let alg_id = case.one("alg");
        let key = case.one("public_key");
        let reference = spec::public_key_file(ascii(alg_id), key);
        assert_eq!(lower_hex(&reference), lower_hex(case.one("encoding")));
        let alg = SigAlgorithm::from_id(alg_id).unwrap();
        let file = PublicKeyFile {
            key: PublicKey::from_encoded(alg, key).unwrap(),
        };
        assert_eq!(file.encode().unwrap(), case.one("encoding"), "{}", case.id);
        assert_eq!(PublicKeyFile::decode(case.one("encoding")).unwrap(), file);
        assert_eq!(
            file.key.key_id().as_bytes(),
            case.one("key_id"),
            "{}",
            case.id
        );
    }
}

fn opt(b: &[u8]) -> Option<Vec<u8>> {
    (!b.is_empty()).then(|| b.to_vec())
}

#[test]
fn operation_vectors() {
    let cases = parse(OPERATIONS);
    assert_eq!(cases.len(), 14);
    let codes = [
        op_type::INIT,
        op_type::SNAPSHOT,
        op_type::SAVE,
        op_type::UNDO,
        op_type::RESTORE,
        op_type::RUN_START,
        op_type::RUN_END,
        op_type::UNDO_RUN,
        op_type::RESCUE,
        op_type::RUN_CLOSED,
        op_type::REBASE,
        op_type::MERGE,
        op_type::DUPLICATE,
        op_type::TAG,
    ];
    for ((case, (code, name)), constant) in cases.iter().zip(spec::OP_TYPES).zip(codes) {
        assert_eq!(case.id, name);
        assert_eq!(case.u64("operation_type"), code, "{name}");
        assert_eq!(constant, code, "{name}");
        let reference = spec::local_op(
            &spec_header(case),
            &spec::LocalOp {
                op_type: code,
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

    // Each signer's Operations form one chain; undo, undo by agent run and
    // run closed name an earlier Operation by its Op_ID.
    let by_name = |n: &str| cases.iter().find(|c| c.id == n).unwrap();
    let device = [
        "init",
        "snapshot",
        "save",
        "undo",
        "restore",
        "undo-run",
        "rescue",
        "run-closed",
        "rebase",
        "merge",
        "duplicate",
        "tag",
    ];
    let agent = ["run-start", "run-end"];
    for chain in [&device[..], &agent] {
        assert_eq!(by_name(chain[0]).one("previous"), [0; 48]);
        for pair in chain.windows(2) {
            assert_eq!(
                by_name(pair[1]).one("previous"),
                by_name(pair[0]).one("sha384"),
                "{} follows {}",
                pair[1],
                pair[0]
            );
        }
    }
    for (op, named) in [
        ("undo", "save"),
        ("undo-run", "run-start"),
        ("run-closed", "run-start"),
    ] {
        assert_eq!(
            by_name(op).all("input_digest")[1],
            by_name(named).one("sha384"),
            "{op} names {named}"
        );
    }
}

// ---- Writing the vector files ---------------------------------------------------
//
// Only the reference encoder, the reference hashes and the M1 key vectors
// are used below.

const KEY_IDS: &str = include_str!("../../vectors/keys/key-ids.txt");

type RefId = (&'static str, Vec<u8>);

fn fields(id: &RefId) -> Vec<Field> {
    object_id(id.0, &id.1)
}

fn id_of(alg: &'static str, encoding: &[u8]) -> RefId {
    (alg, digest_by_name(alg, encoding))
}

fn blob(content: &[u8]) -> Vec<u8> {
    encode_record("pqvcs/blob/v1", &[Field::Bytes(content.to_vec())])
}

const FORMAT_NOTE: &str = "Format: `key = lowercasehex`; each case starts with tcId. Text fields are their ASCII bytes.
Integers are 8-byte big-endian. Repeated keys are list items in order. An Object_ID is two keys,
<name>_alg (the algorithm name) and <name>_digest (the raw digest); both are empty when it is absent.
`encoding` is the canonical bytes; `sha384` and `sha512` are its Object_ID digests.
Expected bytes come from the reference encoder in tests/reference/history.rs, not from production code.";

const T0: u64 = 1_796_536_800_000;

#[test]
#[ignore = "writes the vector files; run by hand only when the format changes"]
fn write_history_vectors() {
    // Targets for the trees. The secret.bin target is an object of a kind
    // this version doesn't define (an illustrative Phase 2 sealed object), so
    // the tree shows E11's rule: a Tree accepts any target.
    let empty_tree = spec::tree(&[]);
    let sealed = encode_record("pqvcs/sealed/v1", &[Field::Bytes(b"ciphertext".to_vec())]);

    // ---- conflict.txt
    let side = |kind: u64, content: &[u8]| spec::Side {
        kind,
        target: fields(&id_of("sha384", &blob(content))),
    };
    let conflict_cases = [
        (
            "all-sides",
            "A path the agent run changed (base) that the user changed again (current);\nother is the entry before the run.",
            [
                (spec::KIND_FILE, Some(&b"after the run\n"[..])),
                (spec::KIND_EXECUTABLE, Some(&b"the user's edit\n"[..])),
                (spec::KIND_FILE, Some(&b"before the run\n"[..])),
            ],
        ),
        (
            "absent-side",
            "A file the run added and the user then edited: before the run it didn't exist,\nso the other side is absent (kind 0, absent Object_ID).",
            [
                (spec::KIND_FILE, Some(&b"added by the agent\n"[..])),
                (spec::KIND_FILE, Some(&b"added, then edited\n"[..])),
                (spec::KIND_ABSENT, None),
            ],
        ),
    ];
    let mut out = Out::new(&format!(
        "Golden vectors for Conflict objects (pqvcs/conflict/v1). Part of the open file-format spec.
Fields after the domain tag: origin (u64, 1 undo by agent run), then base, current and other,
each a kind (u64: 0 absent, 1 file, 2 executable, 3 symlink, 4 directory; never 5) and an
Object_ID (one empty byte string when the kind is 0). Side targets are SHA-384 Object_IDs of blobs.
{FORMAT_NOTE}"
    ));
    let mut all_sides_conflict = Vec::new();
    for (id, comment, sides) in conflict_cases {
        out.case(id, comment);
        out.kv("origin", &spec::ORIGIN_UNDO_RUN.to_be_bytes());
        let mut spec_sides = Vec::new();
        for (name, (kind, content)) in ["base", "current", "other"].iter().zip(sides) {
            let s = match content {
                Some(c) => side(kind, c),
                None => spec::Side::absent(),
            };
            out.kv(&format!("{name}_kind"), &kind.to_be_bytes());
            out.id(name, &content.map(|c| id_of("sha384", &blob(c))));
            spec_sides.push(s);
        }
        let enc = spec::conflict(
            spec::ORIGIN_UNDO_RUN,
            &spec_sides[0],
            &spec_sides[1],
            &spec_sides[2],
        );
        if id == "all-sides" {
            all_sides_conflict = enc.clone();
        }
        out.ids_of(&enc);
    }
    out.write("vectors/history", "conflict.txt");

    // ---- conflict-v2.txt
    let conflict_v2_cases = [
        (
            "three-way-merge",
            "A three-parent merge conflict with two base terms and three added terms.",
            spec::ORIGIN_MERGE,
            vec![
                (spec::KIND_FILE, Some(&b"base one\n"[..])),
                (spec::KIND_FILE, Some(&b"base two\n"[..])),
            ],
            vec![
                (spec::KIND_FILE, Some(&b"side one\n"[..])),
                (spec::KIND_EXECUTABLE, Some(&b"side two\n"[..])),
                (spec::KIND_FILE, Some(&b"side three\n"[..])),
            ],
        ),
        (
            "rebase-with-absent-side",
            "A multi-sided rebase conflict with an absent base and an absent added side.",
            spec::ORIGIN_REBASE,
            vec![
                (spec::KIND_FILE, Some(&b"rebase base\n"[..])),
                (spec::KIND_ABSENT, None),
            ],
            vec![
                (spec::KIND_FILE, Some(&b"ours edit\n"[..])),
                (spec::KIND_ABSENT, None),
                (spec::KIND_FILE, Some(&b"theirs edit\n"[..])),
            ],
        ),
    ];
    let mut out = Out::new(&format!(
        "Golden vectors for MultiConflict objects (pqvcs/conflict/v2). Part of the open file-format spec.
Fields after the domain tag: origin (u64: 1 undo by agent run, 2 merge, 3 rebase), bases (non-empty
list of sides), and adds (list of sides with len == bases.len() + 1). Each side is a kind (u64:
0 absent, 1 file, 2 executable, 3 symlink, 4 directory; never 5) and an Object_ID (one empty byte
string when the kind is 0). Side targets are SHA-384 Object_IDs of blobs.
{FORMAT_NOTE}"
    ));
    for (id, comment, origin, bases, adds) in conflict_v2_cases {
        out.case(id, comment);
        out.kv("origin", &origin.to_be_bytes());
        let mut spec_bases = Vec::new();
        for (kind, content) in bases {
            let s = match content {
                Some(c) => side(kind, c),
                None => spec::Side::absent(),
            };
            out.kv("base_kind", &kind.to_be_bytes());
            out.id("base", &content.map(|c| id_of("sha384", &blob(c))));
            spec_bases.push(s);
        }
        let mut spec_adds = Vec::new();
        for (kind, content) in adds {
            let s = match content {
                Some(c) => side(kind, c),
                None => spec::Side::absent(),
            };
            out.kv("add_kind", &kind.to_be_bytes());
            out.id("add", &content.map(|c| id_of("sha384", &blob(c))));
            spec_adds.push(s);
        }
        let enc = spec::multi_conflict(origin, &spec_bases, &spec_adds);
        out.ids_of(&enc);
    }
    out.write("vectors/history", "conflict-v2.txt");

    // ---- tree.txt
    let every_kind: Vec<(&[u8], u64, RefId)> = vec![
        (
            b"conflicted.txt",
            spec::KIND_CONFLICT,
            id_of("sha384", &all_sides_conflict),
        ),
        (b"docs", spec::KIND_DIRECTORY, id_of("sha384", &empty_tree)),
        (
            b"link",
            spec::KIND_SYMLINK,
            id_of("sha384", &blob(b"../README")),
        ),
        (
            b"run.sh",
            spec::KIND_EXECUTABLE,
            id_of("sha384", &blob(b"#!/bin/sh\necho hi\n")),
        ),
        (b"secret.bin", spec::KIND_FILE, id_of("sha384", &sealed)),
    ];
    let sha512_tree: Vec<(&[u8], u64, RefId)> =
        vec![(b"a", spec::KIND_FILE, id_of("sha512", &blob(b"a")))];
    let mut out = Out::new(&format!(
        "Golden vectors for Tree objects (pqvcs/tree/v1). Part of the open file-format spec.
Fields after the domain tag: entries, a list of (name bytes, kind u64, target Object_ID), strictly
ascending by name bytes. Kinds: 1 file, 2 executable file, 3 symlink, 4 directory, 5 conflict.
Each entry is four keys: entry_name, entry_kind, entry_alg and entry_digest.
{FORMAT_NOTE}"
    ));
    let mut every_kind_tree = Vec::new();
    for (id, comment, entries) in [
        ("empty", "The empty Tree.", Vec::new()),
        (
            "every-kind",
            "One entry of every kind. conflicted.txt points at conflict.txt's all-sides case,
docs at the empty Tree, link and run.sh at blobs. secret.bin points at an object of a kind this
version doesn't define (an illustrative pqvcs/sealed/v1 object): a Tree accepts any target (E11).",
            every_kind,
        ),
        (
            "sha512",
            "A Tree of a SHA-512 repository: one file pointing at the blob \"a\".",
            sha512_tree,
        ),
    ] {
        out.case(id, comment);
        let mut spec_entries = Vec::new();
        for (name, kind, target) in &entries {
            out.kv("entry_name", name);
            out.kv("entry_kind", &kind.to_be_bytes());
            out.id("entry", &Some(target.clone()));
            spec_entries.push(spec::Entry {
                name: name.to_vec(),
                kind: *kind,
                target: fields(target),
            });
        }
        let enc = spec::tree(&spec_entries);
        if id == "every-kind" {
            every_kind_tree = enc.clone();
        }
        out.ids_of(&enc);
    }
    out.write("vectors/history", "tree.txt");

    // ---- change.txt
    let root_id: Vec<u8> = (0u8..16).collect();
    let second_id: Vec<u8> = (0u8..16).map(|i| 0xf0 | i).collect();
    let root = spec::change(
        &root_id,
        &[],
        &[],
        &fields(&id_of("sha384", &empty_tree)),
        b"",
        T0,
    );
    let earlier = spec::change(
        &second_id,
        &[fields(&id_of("sha384", &root))],
        &[],
        &fields(&id_of("sha384", &empty_tree)),
        b"",
        T0 + 500,
    );
    let mut out = Out::new(&format!(
        "Golden vectors for Change objects (pqvcs/change/v1), one Revision each. Part of the open
file-format spec. Fields after the domain tag: Change_ID (exactly 16 bytes), parents
(list<Object_ID>), predecessors (list<Object_ID>), tree (Object_ID), description (bytes),
time (u64, ms since the Unix epoch). change_id_text is the Change_ID's text form: one letter per
hex digit, 0 as z down to f as k.
{FORMAT_NOTE}"
    ));
    out.case(
        "root",
        "The first Revision of a repository's first Change: no parents, no predecessors, the empty Tree.",
    );
    out.kv("change_id", &root_id);
    out.kv(
        "change_id_text",
        spec::render_change_id(&root_id).as_bytes(),
    );
    out.id("tree", &Some(id_of("sha384", &empty_tree)));
    out.kv("description", b"");
    out.kv("time", &T0.to_be_bytes());
    out.ids_of(&root);
    let with_parent = spec::change(
        &second_id,
        &[fields(&id_of("sha384", &root))],
        &[fields(&id_of("sha384", &earlier))],
        &fields(&id_of("sha384", &every_kind_tree)),
        b"Add docs\n",
        T0 + 1000,
    );
    out.case(
        "with-parent",
        "A described Revision whose parent is root and whose predecessor is an earlier Revision of
the same Change (the same Change_ID, parent root, the empty Tree, no description, time T + 500).
Its Tree is tree.txt's every-kind case.",
    );
    out.kv("change_id", &second_id);
    out.kv(
        "change_id_text",
        spec::render_change_id(&second_id).as_bytes(),
    );
    out.id("parent", &Some(id_of("sha384", &root)));
    out.id("predecessor", &Some(id_of("sha384", &earlier)));
    out.id("tree", &Some(id_of("sha384", &every_kind_tree)));
    out.kv("description", b"Add docs\n");
    out.kv("time", &(T0 + 1000).to_be_bytes());
    out.ids_of(&with_parent);
    out.write("vectors/history", "change.txt");

    // ---- view.txt
    let mut out = Out::new(&format!(
        "Golden vectors for View objects (pqvcs/view/v1). Part of the open file-format spec.
Fields after the domain tag: working-copy Revision (Object_ID), branches (list of name bytes and
Revision Object_ID, strictly ascending by name). Each branch is three keys: branch_name,
branch_alg and branch_digest. The Revisions are change.txt's cases.
{FORMAT_NOTE}"
    ));
    out.case(
        "without-main",
        "Right after init: the working copy is root and main is unset.",
    );
    out.id("working_copy", &Some(id_of("sha384", &root)));
    out.ids_of(&spec::view(&fields(&id_of("sha384", &root)), &[]));
    out.case(
        "with-main",
        "After a save: the working copy is with-parent and main points at root.",
    );
    out.id("working_copy", &Some(id_of("sha384", &with_parent)));
    out.kv("branch_name", b"main");
    out.id("branch", &Some(id_of("sha384", &root)));
    out.ids_of(&spec::view(
        &fields(&id_of("sha384", &with_parent)),
        &[(b"main".to_vec(), fields(&id_of("sha384", &root)))],
    ));
    out.write("vectors/history", "view.txt");

    // ---- public-key.txt
    let keys = parse(KEY_IDS);
    let mut out = Out::new(&format!(
        "Golden vectors for signer public key files (pqvcs/publickey/v1), the content of
.ord/signers/<Key_ID hex>. Part of the open file-format spec. Fields after the domain tag: one
Typed_Public_Key, the algorithm ID it is bound to (bytes), then the key (bytes: the ML-DSA-87 key,
followed by the 97-byte uncompressed ECDSA P-384 point for composite keys). The keys and Key_IDs
are vectors/keys/key-ids.txt's. These files are neither hashed nor signed.
{FORMAT_NOTE}"
    ));
    for case in &keys {
        let alg = ascii(case.one("alg"));
        let encoded = if alg == spec_keys::ALG_STRICT {
            case.one("mldsa_pk").to_vec()
        } else {
            [case.one("mldsa_pk"), case.one("ecdsa_pk")].concat()
        };
        out.case(&case.id, "");
        out.kv("alg", alg.as_bytes());
        out.kv("public_key", &encoded);
        out.kv("key_id", case.one("key_id"));
        out.kv("encoding", &spec::public_key_file(alg, &encoded));
    }
    out.write("vectors/history", "public-key.txt");

    // ---- operations.txt
    let strict = keys.iter().find(|c| c.id == "strict").unwrap();
    let device_header = spec_keys::header_fields(
        spec_keys::PROFILE_STRICT,
        spec_keys::ALG_STRICT,
        strict.one("mldsa_pk"),
    );
    let device_key_id = strict.one("key_id").to_vec();
    let agent_key_id = vec![0xaa; 48];
    let agent_header = vec![
        Field::Bytes(spec_keys::PROFILE_STRICT.as_bytes().to_vec()),
        Field::Bytes(spec_keys::ALG_STRICT.as_bytes().to_vec()),
        Field::List(vec![vec![Field::Bytes(agent_key_id.clone())]]),
    ];
    let repository = b"sor-repo-id-0001".to_vec();
    let delegation = vec![0x5d; 48];
    let run = b"run-0123456789ab".to_vec();
    let view = |n: u8| -> RefId { ("sha384", vec![0x10 + n; 48]) };
    let rev = |n: u8| -> RefId { ("sha384", vec![0x40 + n; 48]) };
    let mut out = Out::new(&format!(
        "Golden vectors for M2 Operations: Local_Operation_Record payloads (pqvcs/localop/v1,
the M1 format, unchanged), one of each M2 operation type. Part of the open file-format spec.
Fields after the signed header (profile ID, algorithm ID, component Key_IDs): operation type (u64),
repository ID (the config's 16 bytes), signer Key_ID, delegation Entry_ID and agent run ID (absent
for people), previous operation hash, input Object_IDs, output Object_IDs, client time (u64).
Types: 1 init, 2 snapshot, 3 save, 4 undo, 5 restore, 6 agent run start, 7 agent run end,
8 undo by agent run, 9 rescue, 10 run closed, 13 rebase, 14 merge, 15 duplicate, 16 tag.
Inputs: [previous View], plus the undone Op_ID for undo and the run start's Op_ID for undo by
agent run and run closed; init has none. Outputs: [the View after] followed by the Revisions
the Operation created (zero for undo, run start, run end, and tag).
`sha384` and `sha512` are Op_IDs: the hash of the payload only, never of signature bytes. The device
is the strict key of vectors/keys/key-ids.txt; the agent key's Key_ID (aa...) and the delegation
Entry_ID (5d...) are illustrative, and so are the View (1x...) and Revision (4x...) digests. Each
signer's Operations form one chain: previous is the Op_ID of that signer's last Operation (the
zero hash for its first). Fields with an empty value are absent.
{FORMAT_NOTE}"
    ));
    let mut last: std::collections::HashMap<bool, Vec<u8>> = Default::default();
    let mut encodings: std::collections::HashMap<&str, Vec<u8>> = Default::default();
    for (n, (code, name)) in spec::OP_TYPES.into_iter().enumerate() {
        let agent = matches!(name, "run-start" | "run-end");
        let op_ref = |of: &str| -> RefId { id_of("sha384", &encodings[of]) };
        let (comment, inputs, outputs): (&str, Vec<RefId>, Vec<RefId>) = match name {
            "init" => ("ord init: no inputs; the first View and Revision.", vec![], vec![view(1), rev(1)]),
            "snapshot" => ("A snapshot: a new Revision of the working-copy Change.", vec![view(1)], vec![view(2), rev(2)]),
            "save" => ("ord save: the described Revision and the new working-copy Change's first Revision.", vec![view(2)], vec![view(3), rev(3), rev(4)]),
            "undo" => ("ord undo of the save: its View is the save's input View; the second input is the save's Op_ID.", vec![view(3), op_ref("save")], vec![view(2)]),
            "restore" => ("ord restore.", vec![view(2)], vec![view(5), rev(5)]),
            "run-start" => ("An agent run's start, signed by the agent key: the View is unchanged.", vec![view(5)], vec![view(5)]),
            "run-end" => ("The run's end, after the agent's own snapshots (not shown).", vec![view(6)], vec![view(6)]),
            "undo-run" => ("ord undo --run: the second input is the run start's Op_ID.", vec![view(6), op_ref("run-start")], vec![view(8), rev(8)]),
            "rescue" => ("A rescue before checkout: the View is unchanged; the output names the Rescue_Revision.", vec![view(8)], vec![view(8), rev(9)]),
            "run-closed" => ("A run closed by a later command after its wrapper died, signed by the device; the\nsecond input is the run start's Op_ID.", vec![view(8), op_ref("run-start")], vec![view(10), rev(10)]),
            "rebase" => ("ord rebase: one or more created Revisions.", vec![view(10)], vec![view(11), rev(11), rev(12)]),
            "merge" => ("ord merge: one or more created Revisions.", vec![view(11)], vec![view(12), rev(13)]),
            "duplicate" => ("ord duplicate: one or more created Revisions.", vec![view(12)], vec![view(13), rev(14)]),
            "tag" => ("ord tag: View output only, with zero created Revisions.", vec![view(13)], vec![view(14)]),
            _ => unreachable!(),
        };
        let previous = last.get(&agent).cloned().unwrap_or(vec![0; 48]);
        let op = spec::LocalOp {
            op_type: code,
            repository: repository.clone(),
            signer: if agent {
                agent_key_id.clone()
            } else {
                device_key_id.clone()
            },
            delegation: agent.then(|| delegation.clone()),
            agent_run: agent.then(|| run.clone()),
            previous: previous.clone(),
            inputs: inputs.iter().map(fields).collect(),
            outputs: outputs.iter().map(fields).collect(),
            client_time: T0 + 1000 * n as u64,
        };
        let header = if agent { &agent_header } else { &device_header };
        let enc = spec::local_op(header, &op);
        out.case(name, comment);
        out.kv("profile_id", spec_keys::PROFILE_STRICT.as_bytes());
        out.kv("alg_id", spec_keys::ALG_STRICT.as_bytes());
        out.kv("header_key_id", &op.signer);
        out.kv("operation_type", &code.to_be_bytes());
        out.kv("repository", &op.repository);
        out.kv("signer", &op.signer);
        out.kv("delegation", op.delegation.as_deref().unwrap_or_default());
        out.kv("agent_run", op.agent_run.as_deref().unwrap_or_default());
        out.kv("previous", &previous);
        for i in &inputs {
            out.id("input", &Some(i.clone()));
        }
        for o in &outputs {
            out.id("output", &Some(o.clone()));
        }
        out.kv("client_time", &op.client_time.to_be_bytes());
        out.kv("encoding", &enc);
        out.kv("sha384", &spec::op_id("sha384", &enc));
        out.kv("sha512", &spec::op_id("sha512", &enc));
        last.insert(agent, spec::op_id("sha384", &enc));
        encodings.insert(name, enc);
    }
    out.write("vectors/history", "operations.txt");

    // ---- stored-record.txt
    let payload = &encodings["snapshot"];
    let sig: Vec<u8> = (0..spec_keys::MLDSA87_SIG_LEN)
        .map(|i| (i % 251) as u8)
        .collect();
    let stored = spec::stored_record(payload, spec_keys::ALG_STRICT, &sig);
    let mut out = Out::new(&format!(
        "Golden vector for a Stored_Record (pqvcs/storedrecord/v1), the body of one Operation_Log
frame. Part of the open file-format spec. Fields after the domain tag: signed payload (bytes),
signature algorithm ID (bytes; equal to the payload header's), signature (bytes). The payload is
operations.txt's snapshot case; the signature bytes are fixed (byte i is i mod 251), not a real
signature. frame is the Operation_Log frame: u32 BE length of encoding || encoding || u32 BE
CRC32C (Castagnoli) of encoding. Stored_Records are neither hashed nor signed.
{FORMAT_NOTE}"
    ));
    out.case("snapshot-operation", "");
    out.kv("payload", payload);
    out.kv("sig_alg", spec_keys::ALG_STRICT.as_bytes());
    out.kv("sig_bytes", &sig);
    out.kv("encoding", &stored);
    out.kv("frame", &spec::frame(&stored));
    out.write("vectors/history", "stored-record.txt");
}
