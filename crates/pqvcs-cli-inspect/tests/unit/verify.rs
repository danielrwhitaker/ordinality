use pqvcs_cli_inspect::commands::verify::walk::{Expect, Walk};
use pqvcs_cli_inspect::commands::verify::{shape, Op, Verify};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{
    op_id, op_type, LocalOperationRecord, SignedHeader, SignedRecord, StoredRecord,
};
use std::fs;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use std::path::{Path, PathBuf};

use pqvcs_cli_inspect::commands::verify::verify_repo;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::{FsStore, ObjectStore};

fn object(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn operation(
    operation_type: u64,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
    delegation: Option<Vec<u8>>,
    agent_run: Option<Vec<u8>>,
) -> Op {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let rec = LocalOperationRecord {
        operation_type,
        repository: vec![1; 16],
        signer: key.key_id(),
        delegation,
        agent_run,
        previous: vec![],
        inputs,
        outputs,
        client_time: 0,
    };
    let signed = if rec.delegation.is_some() == rec.agent_run.is_some() {
        SignedRecord::sign(&rec, &key, Profile::Default).unwrap()
    } else {
        // Half-present agent fields are now refused at encode time; sign a
        // placeholder so `shape` can still be tested directly on `rec`.
        let valid = LocalOperationRecord {
            delegation: None,
            agent_run: None,
            ..rec.clone()
        };
        SignedRecord::sign(&valid, &key, Profile::Default).unwrap()
    };
    let header = SignedHeader::for_key(key.public());
    let id = op_id(&signed, HashAlgorithm::Sha384);
    Op {
        signed,
        header,
        rec,
        id,
    }
}

fn ids(range: std::ops::RangeInclusive<u8>) -> Vec<ObjectId> {
    range.map(object).collect()
}

#[test]
fn operation_shape_rejects_each_malformed_operation_class() {
    let agent = || (Some(vec![2; 48]), Some(vec![3; 16]));
    let cases: Vec<(Op, usize, &str)> = vec![
        (
            operation(op_type::INIT, vec![], ids(1..=2), None, None),
            1,
            "init must be the first operation, and only the first",
        ),
        (
            operation(op_type::SNAPSHOT, ids(1..=1), ids(2..=3), None, None),
            0,
            "init must be the first operation, and only the first",
        ),
        (
            operation(op_type::SNAPSHOT, vec![], ids(2..=3), None, None),
            1,
            "wrong number of inputs",
        ),
        (
            operation(op_type::SNAPSHOT, ids(1..=2), ids(3..=4), None, None),
            1,
            "wrong number of inputs",
        ),
        (
            operation(op_type::UNDO, ids(1..=1), ids(2..=2), None, None),
            1,
            "wrong number of inputs",
        ),
        (
            operation(
                op_type::SNAPSHOT,
                ids(1..=1),
                ids(2..=3),
                Some(vec![2; 48]),
                None,
            ),
            1,
            "but not both",
        ),
        (
            operation(
                op_type::SNAPSHOT,
                ids(1..=1),
                ids(2..=3),
                None,
                Some(vec![3; 16]),
            ),
            1,
            "but not both",
        ),
        (
            operation(op_type::RUN_START, ids(1..=1), ids(1..=1), None, None),
            1,
            "can't be signed by this kind of key",
        ),
        (
            {
                let (delegation, agent_run) = agent();
                operation(op_type::INIT, vec![], ids(1..=2), delegation, agent_run)
            },
            0,
            "can't be signed by this kind of key",
        ),
        (
            {
                let (delegation, agent_run) = agent();
                operation(
                    op_type::RUN_CLOSED,
                    ids(1..=2),
                    ids(3..=3),
                    delegation,
                    agent_run,
                )
            },
            2,
            "can't be signed by this kind of key",
        ),
    ];
    for (op, position, expected) in cases {
        let err = shape(&op, position).unwrap_err();
        assert!(err.contains(expected), "{err}");
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = pqvcs_cli_core::test_tmp::temp_root().join(format!(
            "ord-verify-unit-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_test_repo(label: &str) -> (TempDir, Repo) {
    let dir = TempDir::new(label);
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    (dir, repo)
}

fn store_raw_object(store: &FsStore, bytes: &[u8]) -> ObjectId {
    let id = ObjectId::of_encoded(store.alg(), bytes);
    let path = store.object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, bytes).unwrap();
    id
}

#[test]
fn parallel_batch_reports_deterministic_first_failure_in_frontier_order() {
    use pqvcs_kernel::chunk::ChunkerParams;
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::{Blob, Chunk, FileManifest};

    let (_dir, repo) = init_test_repo("parallel-first-failure");
    let store = repo.store();

    // Build a tree with 12 blobs (> PARALLEL_OBJECT_THRESHOLD).
    // `Walk::walk` pops children LIFO, so entry 11 is popped first, then 10, ..., 0.
    let mut blob_ids = Vec::new();
    let mut entries = Vec::new();
    for i in 0u8..12 {
        let encoded = Blob {
            content: vec![i; 64],
        }
        .encode()
        .unwrap();
        let id = store.put(&encoded).unwrap();
        blob_ids.push((id.clone(), encoded));
        entries.push(TreeEntry {
            name: format!("file-{i:02}").into_bytes(),
            kind: EntryKind::File,
            target: id,
        });
    }
    let tree_id = store
        .put(&Tree::new(entries).unwrap().encode().unwrap())
        .unwrap();

    // Make multiple objects in the same parallel batch fail simultaneously:
    // index 9 missing, index 7 corrupted, index 5 missing.
    let path9 = store.object_path(&blob_ids[9].0);
    let path7 = store.object_path(&blob_ids[7].0);
    let path5 = store.object_path(&blob_ids[5].0);
    fs::remove_file(&path9).unwrap();
    fs::write(&path7, b"corrupted payload").unwrap();
    fs::remove_file(&path5).unwrap();

    let expected9 = format!("missing object {}", blob_ids[9].0.render());
    for _ in 0..8 {
        let mut walk = Walk::new(&repo);
        let err = walk.walk(&tree_id, Expect::Tree, 0).unwrap().unwrap_err();
        assert_eq!(err, expected9);
    }

    // Restore index 9; index 7 (corrupted) must now win over index 5 (missing).
    fs::write(&path9, &blob_ids[9].1).unwrap();
    let expected7 = format!("object {} doesn't hash to its ID", blob_ids[7].0.render());
    for _ in 0..8 {
        let mut walk = Walk::new(&repo);
        let err = walk.walk(&tree_id, Expect::Tree, 0).unwrap().unwrap_err();
        assert_eq!(err, expected7);
    }

    // Now test a FileManifest with 10 entries (> PARALLEL_OBJECT_THRESHOLD)
    // mixing wrong kind (index 8), wrong chunk length (index 6), and missing (index 4).
    let mut chunks = Vec::new();
    let mut manifest_chunks = Vec::new();
    for i in 0u8..10 {
        let encoded = Chunk {
            content: vec![i; 16],
        }
        .encode()
        .unwrap();
        let id = store.put(&encoded).unwrap();
        chunks.push((id.clone(), encoded));
        manifest_chunks.push((id, 16u64));
    }
    let wrong_kind_blob = store
        .put(
            &Blob {
                content: vec![0xAA; 16],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    // Index 8: wrong kind (Blob instead of Chunk).
    manifest_chunks[8].0 = wrong_kind_blob.clone();
    // Index 6: declared length 17, actual chunk length 16.
    manifest_chunks[6].1 = 17;
    // Index 4: missing chunk file.
    fs::remove_file(store.object_path(&chunks[4].0)).unwrap();

    let total_length: u64 = manifest_chunks.iter().map(|(_, len)| *len).sum();
    let manifest = FileManifest {
        chunker_id: "fastcdc-2020".into(),
        params: ChunkerParams {
            min: 1,
            avg: 2,
            max: 3,
            normalization: 1,
        },
        total_length,
        chunks: manifest_chunks.clone(),
    };
    let manifest_id = store.put(&manifest.encode().unwrap()).unwrap();

    let expected_kind = format!("object {} is not a chunk", wrong_kind_blob.render());
    for _ in 0..8 {
        let mut walk = Walk::new(&repo);
        let err = walk
            .walk(&manifest_id, Expect::Any, 0)
            .unwrap()
            .unwrap_err();
        assert_eq!(err, expected_kind);
    }

    // Fix index 8; index 6 (chunk length mismatch) must now win over index 4 (missing).
    manifest_chunks[8].0 = chunks[8].0.clone();
    let manifest2 = FileManifest {
        chunks: manifest_chunks,
        ..manifest
    };
    let manifest2_id = store.put(&manifest2.encode().unwrap()).unwrap();
    let expected_len = format!(
        "object {} does not have the chunk length its manifest entry declares",
        chunks[6].0.render()
    );
    for _ in 0..8 {
        let mut walk = Walk::new(&repo);
        let err = walk
            .walk(&manifest2_id, Expect::Any, 0)
            .unwrap()
            .unwrap_err();
        assert_eq!(err, expected_len);
    }
}

#[test]
fn check_bridge_uses_cached_walk_records_without_reading_store() {
    use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
    use pqvcs_kernel::history::{Change, ChangeId, Tree, View};

    let (_dir, repo) = init_test_repo("bridge-cache");
    let store = repo.store();

    let empty_tree = store
        .put(&Tree::new(vec![]).unwrap().encode().unwrap())
        .unwrap();
    let change1 = Change {
        id: ChangeId([1; 16]),
        parents: vec![],
        predecessors: vec![],
        tree: empty_tree.clone(),
        description: b"root".to_vec(),
        time: 1,
    };
    let change1_id = store.put(&change1.encode().unwrap()).unwrap();
    let change2 = Change {
        id: ChangeId([2; 16]),
        parents: vec![change1_id.clone()],
        predecessors: vec![],
        tree: empty_tree,
        description: b"child".to_vec(),
        time: 2,
    };
    let change2_id = store.put(&change2.encode().unwrap()).unwrap();

    let view1_id = store
        .put(
            &View::new(change1_id.clone(), vec![])
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();
    let view2_id = store
        .put(
            &View::new(change2_id.clone(), vec![])
                .unwrap()
                .encode()
                .unwrap(),
        )
        .unwrap();

    let body1 = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author Test <test@example.invalid> 1 +0000\n\
committer Test <test@example.invalid> 1 +0000\n\
\n\
root\n"
        .to_vec();
    let git_id1 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body1);
    let body2 = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
parent {}\n\
author Test <test@example.invalid> 2 +0000\n\
committer Test <test@example.invalid> 2 +0000\n\
\n\
child\n",
        hex::encode(git_id1.bytes())
    )
    .into_bytes();
    let git_id2 = git_object_id(ObjectFormat::Sha1, GitObjectType::Commit, &body2);

    let commit1 =
        GitCommitRecord::new(git_id1, body1, change1_id.clone(), Origin::Observed, vec![]).unwrap();
    let commit1_id = store.put(&commit1.encode().unwrap()).unwrap();
    let commit2 =
        GitCommitRecord::new(git_id2, body2, change2_id.clone(), Origin::Observed, vec![]).unwrap();
    let commit2_id = store.put(&commit2.encode().unwrap()).unwrap();

    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![commit1_id.clone(), commit2_id.clone()],
        vec![change1_id.clone(), change2_id.clone()],
    )
    .unwrap();
    let sync_id = store.put(&sync.encode().unwrap()).unwrap();

    let ops = vec![
        operation(
            op_type::INIT,
            vec![],
            vec![view1_id.clone(), change1_id.clone()],
            None,
            None,
        ),
        operation(
            op_type::GIT_IMPORT,
            vec![view1_id],
            vec![view2_id, sync_id.clone()],
            None,
            None,
        ),
    ];

    let mut verify = Verify::new(&repo);
    let walk = verify.check_objects(&ops).unwrap();
    assert!(verify.first.is_none(), "{:?}", verify.first);
    assert!(walk.git_syncs.contains_key(&sync_id));
    assert!(walk.git_commit_records.contains_key(&commit1_id));
    assert!(walk.git_commit_records.contains_key(&commit2_id));
    assert_eq!(
        walk.changes.get(&change2_id).map(|c| &c.parents),
        Some(&vec![commit1.revision])
    );

    // Delete the entire on-disk object store before running check_bridge so any
    // extra FsStore::get read would fail.
    fs::remove_dir_all(repo.dir().join("objects")).unwrap();

    verify.check_bridge(&ops, &walk).unwrap();
    assert!(verify.first.is_none(), "{:?}", verify.first);

    // Also verify negative bridge checks still fire from cached walk data
    // with the on-disk object store deleted.
    let mut bad_walk = walk;
    let bad_sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![commit2_id.clone(), commit1_id],
        vec![change2_id.clone(), change1_id],
    )
    .unwrap();
    bad_walk.git_syncs.insert(sync_id, bad_sync);
    let mut verify_bad = Verify::new(&repo);
    verify_bad.check_bridge(&ops, &bad_walk).unwrap();
    assert_eq!(
        verify_bad.first,
        Some((
            1,
            format!(
                "git commit record {} has mapped parents that aren't the revision's parents in order",
                commit2_id.render()
            )
        ))
    );

    // When the child revision claims no parents, validate_commit_record passes and
    // the sync-order check catches child-before-parent from cache.
    bad_walk
        .changes
        .get_mut(&change2_id)
        .unwrap()
        .parents
        .clear();
    let mut verify_order = Verify::new(&repo);
    verify_order.check_bridge(&ops, &bad_walk).unwrap();
    assert_eq!(
        verify_order.first,
        Some((
            1,
            "git sync record lists a child before its parent".to_string()
        ))
    );
}

#[test]
fn deeply_nested_tree_and_unknown_kinds_walk_without_panicking() {
    use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
    use pqvcs_kernel::object::Blob;

    let (_dir, repo) = init_test_repo("deep-tree");
    let store = repo.store();

    // Leaf tree with 8 blobs and 2 unknown-kind objects (> PARALLEL_OBJECT_THRESHOLD).
    let mut leaf_entries = Vec::new();
    for i in 0u8..8 {
        let id = store
            .put(
                &Blob {
                    content: vec![i; 8],
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        leaf_entries.push(TreeEntry {
            name: format!("b{i}").into_bytes(),
            kind: EntryKind::File,
            target: id,
        });
    }
    for i in 0u8..2 {
        let raw = format!("pqvcs/future/v99\0payload-{i}").into_bytes();
        let id = store_raw_object(store, &raw);
        leaf_entries.push(TreeEntry {
            name: format!("u{i}").into_bytes(),
            kind: EntryKind::File,
            target: id,
        });
    }
    let mut current = store
        .put(&Tree::new(leaf_entries).unwrap().encode().unwrap())
        .unwrap();

    // Wrap in 400 nested trees to ensure the explicit stack never overflows.
    for _ in 0..400 {
        let tree = Tree::new(vec![TreeEntry {
            name: b"sub".to_vec(),
            kind: EntryKind::Directory,
            target: current,
        }])
        .unwrap();
        current = store.put(&tree.encode().unwrap()).unwrap();
    }

    let mut walk = Walk::new(&repo);
    walk.walk(&current, Expect::Tree, 0).unwrap().unwrap();
    assert_eq!(walk.not_decoded, 2);
    assert_eq!(walk.seen.len(), 401 + 10);
}

#[test]
fn verify_repo_reports_corrupt_frame_bad_signature_and_broken_chain_positions() {
    use pqvcs_cli_core::keys::Signer;
    use pqvcs_cli_core::ops::{record, OpIndex};
    use pqvcs_kernel::history::{Change, ChangeId, Tree};

    let (_dir, repo) = init_test_repo("verify-error-positions");
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let (mut idx, _) = OpIndex::open(&repo).unwrap();

    let make_rev = |desc: &[u8]| {
        let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![],
            tree,
            description: desc.to_vec(),
            time: 0,
        };
        repo.store().put(&change.encode().unwrap()).unwrap()
    };

    let r0 = make_rev(b"init");
    let v0 = View::new(r0.clone(), vec![]).unwrap();
    record(&repo, &mut idx, &signer, op_type::INIT, &v0, &[r0], None).unwrap();

    let r1 = make_rev(b"s1");
    let v1 = View::new(r1.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::SNAPSHOT,
        &v1,
        &[r1],
        None,
    )
    .unwrap();

    let r2 = make_rev(b"s2");
    let v2 = View::new(r2.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::SNAPSHOT,
        &v2,
        &[r2],
        None,
    )
    .unwrap();

    let original_records = idx.read_all_records().unwrap();
    drop(idx);

    // Baseline clean repo verifies cleanly.
    let summary = verify_repo(&repo).unwrap();
    assert_eq!(summary.operations, 3);

    let oplog_path = repo.dir().join("oplog");
    let clean_bytes = fs::read(&oplog_path).unwrap();

    // Helper to rewrite oplog from a Vec<StoredRecord>.
    let rewrite = |recs: &[StoredRecord]| {
        fs::remove_file(&oplog_path).unwrap();
        let (mut log, _) = OpLogFile::open(&oplog_path).unwrap();
        log.append_batch(recs).unwrap();
    };

    // 1. Bad signature at position 2 -> Verify { position: 2 }.
    let mut bad_sig = original_records.clone();
    let mut sig_bytes = bad_sig[2].signature.bytes().to_vec();
    sig_bytes[0] ^= 0xFF;
    bad_sig[2].signature =
        pqvcs_kernel::crypto::Signature::new(bad_sig[2].signature.alg(), sig_bytes);
    rewrite(&bad_sig);
    let err = verify_repo(&repo).unwrap_err();
    assert!(
        matches!(err, CliError::Verify { position: 2, .. }),
        "expected Verify failure at position 2 for bad signature, got {err:?}"
    );

    // 2. Broken chain (tampered previous hash, validly re-signed) at position 2 -> Verify { position: 2 }.
    let mut broken_chain = original_records.clone();
    let mut rec2 = broken_chain[2]
        .decode_signed_payload::<LocalOperationRecord>()
        .unwrap()
        .record;
    rec2.previous[0] ^= 0x01;
    let resigned = SignedRecord::sign(&rec2, signer.key(), Profile::Default).unwrap();
    broken_chain[2] = StoredRecord::from_signed(&resigned);
    rewrite(&broken_chain);
    let err = verify_repo(&repo).unwrap_err();
    assert!(
        matches!(err, CliError::Verify { position: 2, .. }),
        "expected Verify failure at position 2 for broken chain, got {err:?}"
    );

    // 3. Corrupt frame at position 1 (middle frame bitflip) -> Verify { position: 1 }.
    fs::write(&oplog_path, &clean_bytes).unwrap();
    let frame0_len =
        usize::try_from(u32::from_be_bytes(clean_bytes[0..4].try_into().unwrap())).unwrap();
    let frame1_start = 4 + frame0_len + 4;
    let mut corrupt_bytes = clean_bytes;
    corrupt_bytes[frame1_start + 10] ^= 0x10;
    fs::write(&oplog_path, &corrupt_bytes).unwrap();
    let err = verify_repo(&repo).unwrap_err();
    assert!(
        matches!(err, CliError::Verify { position: 1, .. }),
        "expected Verify failure at position 1 for corrupt frame, got {err:?}"
    );
}
