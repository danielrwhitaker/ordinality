//! CLI integration tests for `ord undo` (Requirements 12, 18.4).
//!
//! These tests build repositories and Operations through the library API so
//! each undo case has an exact shape, then run `ord undo` itself as the
//! compiled CLI.

use std::fs;
use std::path::PathBuf;

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::Sor;

struct InitFixture {
    init_op: ObjectId,
    init_revision: ObjectId,
}

struct Recorded {
    op: ObjectId,
    view: ObjectId,
}

fn init_repo(sor: &Sor) -> InitFixture {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = key_store(sor);
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();

    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: empty_tree,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    let init_op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    assert!(snapshot_in(&repo, &mut idx, &signer).is_none());

    InitFixture {
        init_op,
        init_revision: revision,
    }
}

fn key_store(sor: &Sor) -> KeyStore {
    let dir = sor.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn with_write_repo<T>(sor: &Sor, f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = key_store(sor);
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    f(&repo, &idx)
}

fn snapshot_in(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Option<Recorded> {
    let scan::RevisionScan { changed, state, .. } = scan::scan_revision(repo, idx, &[]).unwrap();
    let recorded = changed.map(|(view, revision)| {
        let op = record(
            repo,
            idx,
            signer,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&revision),
            None,
        )
        .unwrap();
        let view = idx.by_id(&op).unwrap().output_view.clone();
        Recorded { op, view }
    });
    state.save(repo).unwrap();
    recorded
}

fn snapshot(sor: &Sor) -> Recorded {
    with_write_repo(sor, |repo, idx, signer| {
        snapshot_in(repo, idx, signer).expect("the edit should make a snapshot")
    })
}

fn write_work(sor: &Sor, name: &str, bytes: &[u8]) {
    fs::write(sor.work().join(name), bytes).unwrap();
}

fn read_work(sor: &Sor, name: &str) -> Vec<u8> {
    fs::read(sor.work().join(name)).unwrap()
}

fn run_undo(sor: &Sor) {
    let out = sor.run(["undo"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn load_view(repo: &Repo, id: &ObjectId) -> View {
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    Change::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn root_target(repo: &Repo, view_id: &ObjectId, name: &[u8]) -> Option<ObjectId> {
    let view = load_view(repo, view_id);
    let change = load_change(repo, &view.working_copy);
    let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
    tree.entries()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.target.clone())
}

fn op_prefix(id: &ObjectId) -> String {
    hex::encode(id.digest()).chars().take(12).collect()
}

fn object_path(sor: &Sor, id: &ObjectId) -> PathBuf {
    let hex = hex::encode(id.digest());
    let (shard, rest) = hex.split_at(2);
    sor.work()
        .join(".sor")
        .join("objects")
        .join(id.alg().name())
        .join(shard)
        .join(rest)
}

fn agent_for(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    let device_key = match device {
        Signer::Device(key) => key,
        Signer::Agent { .. } => panic!("the fixture signer is the device key"),
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:undo-test".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now,
        expiry: now + 3_600_000,
    };
    let delegation = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

/// Adds rescue and run closed Operations that do not change the View.
fn record_rescue_and_run_closed(sor: &Sor) {
    with_write_repo(sor, |repo, idx, signer| {
        let view_id = idx.current_view().cloned().unwrap();
        let view = load_view(repo, &view_id);
        let current = load_change(repo, &view.working_copy);
        let rescue_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: Vec::new(),
            tree: current.tree.clone(),
            description: b"rescued by the undo test".to_vec(),
            time: SystemClock.now(),
        };
        let rescue_revision = repo.store().put(&rescue_change.encode().unwrap()).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RESCUE,
            &view,
            std::slice::from_ref(&rescue_revision),
            None,
        )
        .unwrap();

        let agent = agent_for(repo, signer, [9; 16]);
        let start = record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();
        record(
            repo,
            idx,
            signer,
            op_type::RUN_CLOSED,
            &view,
            &[],
            Some(&start),
        )
        .unwrap();
    });
}

#[test]
fn undo_restores_the_view_before_the_latest_undoable_operation() {
    let sor = Sor::new("undo-latest");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let operations_before = inspect(&sor, |_, idx| idx.ops().len());

    run_undo(&sor);

    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), operations_before + 1);
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert_eq!(undo.input_view.as_ref(), Some(&second.view));
        assert_eq!(
            Some(&undo.output_view),
            idx.by_id(&second.op).unwrap().input_view.as_ref()
        );
        assert!(idx.by_id(&first.op).is_some());
    });
}

#[test]
fn a_second_undo_walks_to_the_next_earlier_undoable_operation() {
    let sor = Sor::new("undo-twice");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    snapshot(&sor);

    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    run_undo(&sor);

    assert!(!sor.work().join("a.txt").exists());
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&first.op));
    });
}

#[test]
fn undo_op_restores_the_view_before_the_named_operation() {
    let sor = Sor::new("undo-op");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    write_work(&sor, "a.txt", b"three");
    snapshot(&sor);

    let prefix = op_prefix(&second.op);
    let out = sor.run(["undo", "--op", &prefix]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --op failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert_eq!(
            Some(&undo.output_view),
            idx.by_id(&second.op).unwrap().input_view.as_ref()
        );
        assert!(idx.by_id(&second.op).unwrap().undone);
    });
}

#[test]
fn undo_op_accepts_the_hash_algorithm_prefix_and_refuses_bad_or_unknown_prefixes() {
    let sor = Sor::new("undo-op-prefix-resolution");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let before = inspect(&sor, |_, idx| idx.ops().len());
    let prefix = op_prefix(&second.op);
    let unmatched = inspect(&sor, |_, idx| {
        ('0'..='f')
            .map(|digit| digit.to_string().repeat(12))
            .find(|candidate| {
                !idx.ops()
                    .iter()
                    .any(|op| hex::encode(op.op_id.digest()).starts_with(candidate))
            })
            .unwrap()
    });

    for argument in [
        format!("sha512:{prefix}"),
        prefix[..5].to_owned(),
        format!("A{}", &prefix[1..]),
        unmatched,
    ] {
        let out = sor.run(["undo", "--op", &argument]);
        assert_eq!(out.status.code(), Some(1), "ord undo --op {argument}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unknown operation"),
            "--op {argument}, stderr: {stderr}"
        );
        assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), before);
        assert_eq!(read_work(&sor, "a.txt"), b"two");
    }

    let algorithm_prefixed = format!("sha384:{prefix}");
    let out = sor.run(["undo", "--op", &algorithm_prefixed]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --op {algorithm_prefixed}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::UNDO);
        assert_eq!(
            idx.ops().last().unwrap().second_input.as_ref(),
            Some(&second.op)
        );
    });
}

#[test]
fn undo_op_refuses_a_prefix_matching_two_operations() {
    let sor = Sor::new("undo-op-ambiguous-prefix");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);

    let log_path = sor.work().join(".sor/oplog");
    let (mut log, _) = OpLogFile::open(&log_path).unwrap();
    let duplicate = log.records().last().unwrap().clone();
    log.append(&duplicate).unwrap();
    drop(log);

    let prefix = op_prefix(&first.op);
    let before = inspect(&sor, |_, idx| idx.ops().len());
    let out = sor.run(["undo", "--op", &prefix]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ambiguous operation"), "stderr: {stderr}");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), before);
        assert!(!idx.ops().iter().any(|op| op.op_type == op_type::UNDO));
    });
}

#[test]
fn undoing_an_undo_is_a_redo_and_the_next_undo_targets_the_redone_operation() {
    let sor = Sor::new("undo-redo");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);

    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    let first_undo = inspect(&sor, |_, idx| idx.ops().last().unwrap().op_id.clone());
    let prefix = op_prefix(&first_undo);
    let out = sor.run(["undo", "--op", &prefix]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "redo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(read_work(&sor, "a.txt"), b"two");
    inspect(&sor, |_, idx| {
        assert!(!idx.by_id(&second.op).unwrap().undone);
        let redo = idx.ops().last().unwrap();
        assert_eq!(redo.second_input.as_ref(), Some(&first_undo));
    });

    run_undo(&sor);
    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
    });
}

#[test]
fn undo_never_removes_operations_revisions_or_objects() {
    let sor = Sor::new("undo-keeps-history");
    let fixture = init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    let first = snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let (operations_before, revisions_before, objects_before) = inspect(&sor, |repo, idx| {
        let operations: Vec<ObjectId> = idx.ops().iter().map(|op| op.op_id.clone()).collect();
        let revisions = idx.revisions().to_vec();
        let objects = [
            root_target(repo, &first.view, b"a.txt").unwrap(),
            root_target(repo, &second.view, b"a.txt").unwrap(),
        ];
        (operations, revisions, objects)
    });
    let operation_count_before = operations_before.len();

    run_undo(&sor);

    inspect(&sor, |repo, idx| {
        assert_eq!(idx.ops().len(), operation_count_before + 1);
        for op in operations_before {
            assert!(idx.by_id(&op).is_some(), "operation {op} remains");
        }
        assert_eq!(idx.revisions(), revisions_before.as_slice());
        for revision in revisions_before {
            assert!(repo.store().contains(&revision).unwrap());
        }
        for object in objects_before {
            assert!(repo.store().contains(&object).unwrap());
        }
        assert!(repo.store().contains(&fixture.init_revision).unwrap());
        assert!(idx.by_id(&fixture.init_op).is_some());
    });
}

#[test]
fn a_fresh_repository_reports_nothing_to_undo_and_records_nothing() {
    let sor = Sor::new("undo-fresh");
    init_repo(&sor);
    let operations_before = inspect(&sor, |_, idx| idx.ops().len());

    let out = sor.run(["undo"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nothing to undo"), "stderr: {stderr}");
    inspect(&sor, |_, idx| {
        assert_eq!(idx.ops().len(), operations_before);
    });
}

#[test]
fn rescue_and_run_closed_operations_are_never_plain_undo_targets() {
    let sor = Sor::new("undo-skips-non-targets");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    record_rescue_and_run_closed(&sor);

    run_undo(&sor);

    assert_eq!(read_work(&sor, "a.txt"), b"one");
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert!(idx.by_id(&second.op).unwrap().undone);
    });
}

#[test]
fn a_checkout_failure_after_the_operation_is_recorded_reports_the_operation() {
    let sor = Sor::new("undo-recorded-then-failed");
    init_repo(&sor);
    write_work(&sor, "a.txt", b"one");
    snapshot(&sor);
    write_work(&sor, "a.txt", b"two");
    let second = snapshot(&sor);
    let missing = inspect(&sor, |repo, idx| {
        let before = idx.by_id(&second.op).unwrap().input_view.clone().unwrap();
        root_target(repo, &before, b"a.txt").unwrap()
    });
    fs::remove_file(object_path(&sor, &missing)).unwrap();

    let out = sor.run(["undo"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("recorded operation sha384:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("run 'ord undo' to take it back"),
        "stderr: {stderr}"
    );
    inspect(&sor, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
    });
}

#[test]
fn undo_run_unknown_prefix_is_refused() {
    let sor = Sor::new("undo-run-unknown-from-core-tests");
    init_repo(&sor);

    let out = sor.run(["undo", "--run", "abcd", "--yes"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown agent run abcd"),
        "stderr: {stderr}"
    );
}

#[test]
fn undo_dry_run_previews_latest_and_op_without_mutating_oplog_or_working_copy() {
    let sor = Sor::new("undo-dry-run");
    init_repo(&sor);

    // Fresh repo: dry-run reports nothing to undo without touching oplog.
    let oplog_path = sor.work().join(".sor/oplog");
    let fresh_oplog = fs::read(&oplog_path).unwrap();
    let empty = sor.run(["undo", "--dry-run"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&empty.stderr).contains("nothing to undo"));
    assert_eq!(fs::read(&oplog_path).unwrap(), fresh_oplog);

    write_work(&sor, "keep.txt", b"v1\n");
    write_work(&sor, "modify.txt", b"v1\n");
    write_work(&sor, "remove_me.txt", b"gone\n");
    snapshot(&sor);

    write_work(&sor, "modify.txt", b"v2\n");
    write_work(&sor, "added.txt", b"new\n");
    fs::remove_file(sor.work().join("remove_me.txt")).unwrap();
    let op1 = snapshot(&sor);

    write_work(&sor, "keep.txt", b"v2\n");
    let op2 = snapshot(&sor);

    let oplog_before = fs::read(&oplog_path).unwrap();

    // Plain `ord undo --dry-run` previews undoing op2.
    let dry = sor.run(["undo", "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_text = String::from_utf8(dry.stdout).unwrap();
    let op2_prefix = &hex::encode(op2.op.digest())[..12];
    assert!(dry_text.contains(op2_prefix), "{dry_text}");
    assert!(dry_text.contains("revert keep.txt\n"), "{dry_text}");
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
    assert_eq!(read_work(&sor, "keep.txt"), b"v2\n");

    // Short flag `-n` with `--op <prefix>` previews undoing op1.
    let op1_prefix = &hex::encode(op1.op.digest())[..12];
    let dry_op = sor.run(["undo", "--op", op1_prefix, "-n"]);
    assert_eq!(
        dry_op.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry_op.stderr)
    );
    let dry_op_text = String::from_utf8(dry_op.stdout).unwrap();
    assert!(dry_op_text.contains(op1_prefix), "{dry_op_text}");
    assert!(dry_op_text.contains("remove added.txt\n"), "{dry_op_text}");
    assert!(dry_op_text.contains("revert keep.txt\n"), "{dry_op_text}");
    assert!(dry_op_text.contains("revert modify.txt\n"), "{dry_op_text}");
    assert!(
        dry_op_text.contains("restore remove_me.txt\n"),
        "{dry_op_text}"
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
    assert_eq!(read_work(&sor, "keep.txt"), b"v2\n");
    assert_eq!(read_work(&sor, "modify.txt"), b"v2\n");
    assert!(sor.work().join("added.txt").exists());
    assert!(!sor.work().join("remove_me.txt").exists());
}

fn collect_dir_bytes(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_dir_bytes(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap().to_path_buf();
            out.insert(rel, fs::read(&path).unwrap());
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SorStoreSnapshot {
    oplog: Vec<u8>,
    wc_state: Option<Vec<u8>>,
    objects: std::collections::BTreeMap<PathBuf, Vec<u8>>,
}

fn sor_store_snapshot(sor: &Sor) -> SorStoreSnapshot {
    let sor_dir = sor.work().join(".sor");
    let oplog = fs::read(sor_dir.join("oplog")).unwrap();
    let wc_state = fs::read(sor_dir.join("wc-state")).ok();
    let mut objects = std::collections::BTreeMap::new();
    let objects_dir = sor_dir.join("objects");
    collect_dir_bytes(&objects_dir, &objects_dir, &mut objects);
    SorStoreSnapshot {
        oplog,
        wc_state,
        objects,
    }
}

#[test]
fn undo_dry_run_simulates_unsaved_working_copy_edits_without_mutation() {
    let sor = Sor::new("undo-dry-run-dirty");
    init_repo(&sor);

    write_work(&sor, "keep.txt", b"v1\n");
    write_work(&sor, "modify.txt", b"v1\n");
    write_work(&sor, "delete_me.txt", b"gone\n");
    snapshot(&sor);

    // Unsaved edits: modify one file, add one file, delete one file.
    write_work(&sor, "modify.txt", b"unsaved\n");
    write_work(&sor, "unsaved_new.txt", b"new\n");
    fs::remove_file(sor.work().join("delete_me.txt")).unwrap();

    let state_before = sor_store_snapshot(&sor);

    for flag in ["--dry-run", "-n"] {
        let dry = sor.run(["undo", flag]);
        assert_eq!(
            dry.status.code(),
            Some(0),
            "flag={flag}: {}",
            String::from_utf8_lossy(&dry.stderr)
        );
        let stdout = String::from_utf8(dry.stdout).unwrap();
        assert!(
            stdout.contains("would undo unsaved working-copy changes (snapshot)\n"),
            "flag={flag}: {stdout}"
        );
        assert!(
            stdout.contains("revert modify.txt\n"),
            "flag={flag}: {stdout}"
        );
        assert!(
            stdout.contains("remove unsaved_new.txt\n"),
            "flag={flag}: {stdout}"
        );
        assert!(
            stdout.contains("restore delete_me.txt\n"),
            "flag={flag}: {stdout}"
        );
        assert!(
            stdout.contains("3 paths to change: 1 revert, 1 remove, 1 restore\n"),
            "flag={flag}: {stdout}"
        );
        assert_eq!(sor_store_snapshot(&sor), state_before);
        assert_eq!(read_work(&sor, "modify.txt"), b"unsaved\n");
        assert!(sor.work().join("unsaved_new.txt").exists());
        assert!(!sor.work().join("delete_me.txt").exists());
    }

    // Real `ord undo` performs the exact changes previewed above.
    run_undo(&sor);
    assert_eq!(read_work(&sor, "modify.txt"), b"v1\n");
    assert!(!sor.work().join("unsaved_new.txt").exists());
    assert_eq!(read_work(&sor, "delete_me.txt"), b"gone\n");
}

#[test]
fn undo_op_dry_run_includes_unsaved_files_without_mutation() {
    let sor = Sor::new("undo-op-dry-run-dirty");
    init_repo(&sor);

    write_work(&sor, "a.txt", b"v1\n");
    snapshot(&sor);

    write_work(&sor, "a.txt", b"v2\n");
    let op2 = snapshot(&sor);

    // Unsaved edits on top of op2.
    write_work(&sor, "a.txt", b"v3\n");
    write_work(&sor, "unsaved.txt", b"local\n");

    let state_before = sor_store_snapshot(&sor);
    let op2_prefix = &hex::encode(op2.op.digest())[..12];

    let dry = sor.run(["undo", "--op", op2_prefix, "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(stdout.contains(op2_prefix), "{stdout}");
    assert!(stdout.contains("revert a.txt\n"), "{stdout}");
    assert!(stdout.contains("remove unsaved.txt\n"), "{stdout}");
    assert!(
        stdout.contains("2 paths to change: 1 revert, 1 remove, 0 restore\n"),
        "{stdout}"
    );
    assert_eq!(sor_store_snapshot(&sor), state_before);

    // Real `ord undo --op` overwrites a.txt and removes unsaved.txt.
    let real = sor.run(["undo", "--op", op2_prefix]);
    assert_eq!(
        real.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&real.stderr)
    );
    assert_eq!(read_work(&sor, "a.txt"), b"v1\n");
    assert!(!sor.work().join("unsaved.txt").exists());
}

#[test]
fn undo_dry_run_refuses_active_git_operation_unless_forced() {
    let sor = Sor::new("undo-dry-run-git-in-progress");
    crate::common::git::init_git(&sor, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = sor.command(args);
        crate::common::git::isolate_git(&mut cmd, &sor);
        cmd.output().unwrap()
    };

    let init = run_isolated(&["init", "--git"]);
    assert!(init.status.success(), "{init:?}");

    write_work(&sor, "a.txt", b"v1\n");
    let save = run_isolated(&["save", "-m", "first"]);
    assert!(save.status.success(), "{save:?}");

    let op_prefix = inspect(&sor, |_, idx| {
        let target = idx.undo_target().unwrap();
        hex::encode(target.op_id.digest())[..12].to_owned()
    });

    // Simulate an active Git merge.
    fs::write(
        sor.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let state_before = sor_store_snapshot(&sor);

    for args in [
        &["undo", "--dry-run"][..],
        &["undo", "--op", &op_prefix, "--dry-run"][..],
    ] {
        let out = run_isolated(args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Git merge is in progress"),
            "args={args:?}, stderr: {stderr}"
        );
        assert_eq!(sor_store_snapshot(&sor), state_before);
    }

    // Passing --force bypasses the refusal and previews without mutating .sor/.
    let forced = run_isolated(&["undo", "--dry-run", "--force"]);
    assert_eq!(
        forced.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_eq!(sor_store_snapshot(&sor), state_before);
}

#[test]
fn undo_dry_run_warns_on_pending_markers_and_colocated_git_drift() {
    let sor = Sor::new("undo-dry-run-preflight-warnings");
    crate::common::git::init_git(&sor, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = sor.command(args);
        crate::common::git::isolate_git(&mut cmd, &sor);
        cmd.output().unwrap()
    };

    let init = run_isolated(&["init", "--git"]);
    assert!(init.status.success(), "{init:?}");

    write_work(&sor, "a.txt", b"v1\n");
    let save = run_isolated(&["save", "-m", "first"]);
    assert!(save.status.success(), "{save:?}");

    // Advance Git externally so colocated Git refs drift from the last sync point.
    write_work(&sor, "git_only.txt", b"from git\n");
    let add = crate::common::git::git(&sor, ["add", "git_only.txt"]);
    assert!(add.status.success(), "{add:?}");
    let commit = crate::common::git::git(&sor, ["commit", "-m", "external git commit"]);
    assert!(commit.status.success(), "{commit:?}");

    // Also plant pending checkout and export markers to verify read-only warnings.
    fs::write(sor.work().join(".sor/checkout-pending"), b"pending\n").unwrap();
    fs::write(sor.work().join(".sor/git/export-pending"), b"pending\n").unwrap();

    let state_before = sor_store_snapshot(&sor);
    let dry = run_isolated(&["undo", "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(
        stderr.contains("interrupted checkout is pending"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("interrupted Git export is pending"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("colocated Git refs have changed since the last sync"),
        "stderr: {stderr}"
    );
    assert_eq!(sor_store_snapshot(&sor), state_before);
}
