//! CLI integration tests for `ord undo` (Requirements 12, 18.4).
//!
//! These tests build repositories and Operations through the library API so
//! each undo case has an exact shape, then run `ord undo` itself as the
//! compiled CLI.

use std::fs;
use std::path::PathBuf;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{ord_store_snapshot, Hist, OrdStoreSnapshot};
use pqvcs_cli_test_support::{
    agent_signer, inspect, load_change, load_view, read_work, with_write_repo, OrdHarness,
};

struct InitFixture {
    init_op: ObjectId,
    init_revision: ObjectId,
}

struct Recorded {
    op: ObjectId,
    view: ObjectId,
}

fn init_repo(ord: &OrdHarness) -> InitFixture {
    let mut hist = Hist::for_ord(ord);
    let init_op = hist.init_wc();
    let init_revision = hist.view().working_copy;
    hist.close();

    InitFixture {
        init_op,
        init_revision,
    }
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

fn snapshot(ord: &OrdHarness) -> Recorded {
    with_write_repo(ord, |repo, idx, signer| {
        snapshot_in(repo, idx, signer).expect("the edit should make a snapshot")
    })
}

fn write_work(ord: &OrdHarness, name: &str, bytes: &[u8]) {
    fs::write(ord.work().join(name), bytes).unwrap();
}

fn run_undo(ord: &OrdHarness) {
    let out = ord.run_in_process(["undo"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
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

fn object_path(ord: &OrdHarness, id: &ObjectId) -> PathBuf {
    let hex = hex::encode(id.digest());
    let (shard, rest) = hex.split_at(2);
    ord.work()
        .join(".ord")
        .join("objects")
        .join(id.alg().name())
        .join(shard)
        .join(rest)
}

fn agent_for(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    agent_signer(repo, device, run, b"local:undo-test", false)
}

/// Adds rescue and run closed Operations that do not change the View.
fn record_rescue_and_run_closed(ord: &OrdHarness) {
    with_write_repo(ord, |repo, idx, signer| {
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
    let ord = OrdHarness::shared("undo-latest");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    let first = snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);
    let operations_before = inspect(&ord, |_, idx| idx.ops().len());

    run_undo(&ord);

    assert_eq!(read_work(&ord, "a.txt"), b"one");
    inspect(&ord, |_, idx| {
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
    let ord = OrdHarness::shared("undo-twice");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    let first = snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    snapshot(&ord);

    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"one");
    run_undo(&ord);

    assert!(!ord.work().join("a.txt").exists());
    inspect(&ord, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&first.op));
    });
}

#[test]
fn undo_op_restores_the_view_before_the_named_operation() {
    let ord = OrdHarness::shared("undo-op");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);
    write_work(&ord, "a.txt", b"three");
    snapshot(&ord);

    let prefix = op_prefix(&second.op);
    let out = ord.run_in_process(["undo", "--op", &prefix]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --op failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(read_work(&ord, "a.txt"), b"one");
    inspect(&ord, |_, idx| {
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
    let ord = OrdHarness::shared("undo-op-prefix-resolution");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);
    let before = inspect(&ord, |_, idx| idx.ops().len());
    let prefix = op_prefix(&second.op);
    let unmatched = inspect(&ord, |_, idx| {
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
        let out = ord.run_in_process(["undo", "--op", &argument]);
        assert_eq!(out.status.code(), Some(1), "ord undo --op {argument}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unknown operation"),
            "--op {argument}, stderr: {stderr}"
        );
        assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), before);
        assert_eq!(read_work(&ord, "a.txt"), b"two");
    }

    let algorithm_prefixed = format!("sha384:{prefix}");
    let out = ord.run_in_process(["undo", "--op", &algorithm_prefixed]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "ord undo --op {algorithm_prefixed}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_work(&ord, "a.txt"), b"one");
    inspect(&ord, |_, idx| {
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::UNDO);
        assert_eq!(
            idx.ops().last().unwrap().second_input.as_ref(),
            Some(&second.op)
        );
    });
}

#[test]
fn undo_op_refuses_a_prefix_matching_two_operations() {
    let ord = OrdHarness::shared("undo-op-ambiguous-prefix");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    let first = snapshot(&ord);

    let log_path = ord.work().join(".ord/oplog");
    let (mut log, _) = OpLogFile::open(&log_path).unwrap();
    let duplicate = log.get(log.len() - 1).unwrap();
    log.append(&duplicate).unwrap();
    drop(log);

    let prefix = op_prefix(&first.op);
    let before = inspect(&ord, |_, idx| idx.ops().len());
    let out = ord.run_in_process(["undo", "--op", &prefix]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ambiguous operation"), "stderr: {stderr}");
    inspect(&ord, |_, idx| {
        assert_eq!(idx.ops().len(), before);
        assert!(!idx.ops().iter().any(|op| op.op_type == op_type::UNDO));
    });
}

#[test]
fn undoing_an_undo_is_a_redo_and_the_next_undo_targets_the_redone_operation() {
    let ord = OrdHarness::shared("undo-redo");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);

    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"one");
    let first_undo = inspect(&ord, |_, idx| idx.ops().last().unwrap().op_id.clone());
    let prefix = op_prefix(&first_undo);
    let out = ord.run_in_process(["undo", "--op", &prefix]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "redo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(read_work(&ord, "a.txt"), b"two");
    inspect(&ord, |_, idx| {
        assert!(!idx.by_id(&second.op).unwrap().undone);
        let redo = idx.ops().last().unwrap();
        assert_eq!(redo.second_input.as_ref(), Some(&first_undo));
    });

    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"one");
    inspect(&ord, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
    });
}

#[test]
fn undo_never_removes_operations_revisions_or_objects() {
    let ord = OrdHarness::shared("undo-keeps-history");
    let fixture = init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    let first = snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);
    let (operations_before, revisions_before, objects_before) = inspect(&ord, |repo, idx| {
        let operations: Vec<ObjectId> = idx.ops().iter().map(|op| op.op_id.clone()).collect();
        let revisions = idx.revisions().unwrap().to_vec();
        let objects = [
            root_target(repo, &first.view, b"a.txt").unwrap(),
            root_target(repo, &second.view, b"a.txt").unwrap(),
        ];
        (operations, revisions, objects)
    });
    let operation_count_before = operations_before.len();

    run_undo(&ord);

    inspect(&ord, |repo, idx| {
        assert_eq!(idx.ops().len(), operation_count_before + 1);
        for op in operations_before {
            assert!(idx.by_id(&op).is_some(), "operation {op} remains");
        }
        assert_eq!(idx.revisions().unwrap(), revisions_before.as_slice());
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
    let ord = OrdHarness::shared("undo-fresh");
    init_repo(&ord);
    let operations_before = inspect(&ord, |_, idx| idx.ops().len());

    let out = ord.run_in_process(["undo"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nothing to undo"), "stderr: {stderr}");
    inspect(&ord, |_, idx| {
        assert_eq!(idx.ops().len(), operations_before);
    });
}

#[test]
fn rescue_and_run_closed_operations_are_never_plain_undo_targets() {
    let ord = OrdHarness::shared("undo-skips-non-targets");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);
    record_rescue_and_run_closed(&ord);

    run_undo(&ord);

    assert_eq!(read_work(&ord, "a.txt"), b"one");
    inspect(&ord, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
        assert!(idx.by_id(&second.op).unwrap().undone);
    });
}

#[test]
fn a_checkout_failure_after_the_operation_is_recorded_reports_the_operation() {
    let ord = OrdHarness::shared("undo-recorded-then-failed");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"two");
    let second = snapshot(&ord);
    let missing = inspect(&ord, |repo, idx| {
        let before = idx.by_id(&second.op).unwrap().input_view.clone().unwrap();
        root_target(repo, &before, b"a.txt").unwrap()
    });
    fs::remove_file(object_path(&ord, &missing)).unwrap();

    let out = ord.run_in_process(["undo"]);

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
    inspect(&ord, |_, idx| {
        let undo = idx.ops().last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO);
        assert_eq!(undo.second_input.as_ref(), Some(&second.op));
    });
}

#[test]
fn undo_run_unknown_prefix_is_refused() {
    let ord = OrdHarness::shared("undo-run-unknown-from-core-tests");
    init_repo(&ord);

    let out = ord.run_in_process(["undo", "--run", "abcd", "--yes"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unknown agent run abcd"),
        "stderr: {stderr}"
    );
}

#[test]
fn undo_dry_run_previews_latest_and_op_without_mutating_oplog_or_working_copy() {
    let ord = OrdHarness::shared("undo-dry-run");
    init_repo(&ord);

    // Fresh repo: dry-run reports nothing to undo without touching oplog.
    let oplog_path = ord.work().join(".ord/oplog");
    let fresh_oplog = fs::read(&oplog_path).unwrap();
    let empty = ord.run_in_process(["undo", "--dry-run"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&empty.stderr).contains("nothing to undo"));
    assert_eq!(fs::read(&oplog_path).unwrap(), fresh_oplog);

    write_work(&ord, "keep.txt", b"v1\n");
    write_work(&ord, "modify.txt", b"v1\n");
    write_work(&ord, "remove_me.txt", b"gone\n");
    snapshot(&ord);

    write_work(&ord, "modify.txt", b"v2\n");
    write_work(&ord, "added.txt", b"new\n");
    fs::remove_file(ord.work().join("remove_me.txt")).unwrap();
    let op1 = snapshot(&ord);

    write_work(&ord, "keep.txt", b"v2\n");
    let op2 = snapshot(&ord);

    let oplog_before = fs::read(&oplog_path).unwrap();

    // Plain `ord undo --dry-run` previews undoing op2.
    let dry = ord.run_in_process(["undo", "--dry-run"]);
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
    assert_eq!(read_work(&ord, "keep.txt"), b"v2\n");

    // Short flag `-n` with `--op <prefix>` previews undoing op1.
    let op1_prefix = &hex::encode(op1.op.digest())[..12];
    let dry_op = ord.run_in_process(["undo", "--op", op1_prefix, "-n"]);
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
    assert_eq!(read_work(&ord, "keep.txt"), b"v2\n");
    assert_eq!(read_work(&ord, "modify.txt"), b"v2\n");
    assert!(ord.work().join("added.txt").exists());
    assert!(!ord.work().join("remove_me.txt").exists());
}

#[test]
fn undo_dry_run_simulates_unsaved_working_copy_edits_without_mutation() {
    let ord = OrdHarness::shared("undo-dry-run-dirty");
    init_repo(&ord);

    write_work(&ord, "keep.txt", b"v1\n");
    write_work(&ord, "modify.txt", b"v1\n");
    write_work(&ord, "delete_me.txt", b"gone\n");
    snapshot(&ord);

    // Unsaved edits: modify one file, add one file, delete one file.
    write_work(&ord, "modify.txt", b"unsaved\n");
    write_work(&ord, "unsaved_new.txt", b"new\n");
    fs::remove_file(ord.work().join("delete_me.txt")).unwrap();

    let state_before: OrdStoreSnapshot = ord_store_snapshot(&ord);

    for flag in ["--dry-run", "-n"] {
        let dry = ord.run_in_process(["undo", flag]);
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
        assert_eq!(ord_store_snapshot(&ord), state_before);
        assert_eq!(read_work(&ord, "modify.txt"), b"unsaved\n");
        assert!(ord.work().join("unsaved_new.txt").exists());
        assert!(!ord.work().join("delete_me.txt").exists());
    }

    // Real `ord undo` performs the exact changes previewed above.
    run_undo(&ord);
    assert_eq!(read_work(&ord, "modify.txt"), b"v1\n");
    assert!(!ord.work().join("unsaved_new.txt").exists());
    assert_eq!(read_work(&ord, "delete_me.txt"), b"gone\n");
}

#[test]
fn undo_op_dry_run_includes_unsaved_files_without_mutation() {
    let ord = OrdHarness::shared("undo-op-dry-run-dirty");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"v1\n");
    snapshot(&ord);

    write_work(&ord, "a.txt", b"v2\n");
    let op2 = snapshot(&ord);

    // Unsaved edits on top of op2.
    write_work(&ord, "a.txt", b"v3\n");
    write_work(&ord, "unsaved.txt", b"local\n");

    let state_before = ord_store_snapshot(&ord);
    let op2_prefix = &hex::encode(op2.op.digest())[..12];

    let dry = ord.run_in_process(["undo", "--op", op2_prefix, "--dry-run"]);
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
    assert_eq!(ord_store_snapshot(&ord), state_before);

    // Real `ord undo --op` overwrites a.txt and removes unsaved.txt.
    let real = ord.run_in_process(["undo", "--op", op2_prefix]);
    assert_eq!(
        real.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&real.stderr)
    );
    assert_eq!(read_work(&ord, "a.txt"), b"v1\n");
    assert!(!ord.work().join("unsaved.txt").exists());
}

#[test]
fn undo_dry_run_refuses_active_git_operation_unless_forced() {
    let ord = OrdHarness::shared("undo-dry-run-git-in-progress");
    pqvcs_cli_test_support::git::init_git(&ord, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = ord.command(args);
        pqvcs_cli_test_support::git::isolate_git(&mut cmd, &ord);
        cmd.output().unwrap()
    };

    let init = run_isolated(&["init", "--git"]);
    assert!(init.status.success(), "{init:?}");

    write_work(&ord, "a.txt", b"v1\n");
    let save = run_isolated(&["save", "-m", "first"]);
    assert!(save.status.success(), "{save:?}");

    let op_prefix = inspect(&ord, |_, idx| {
        let target = idx.undo_target().unwrap();
        hex::encode(target.op_id.digest())[..12].to_owned()
    });

    // Simulate an active Git merge.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let state_before = ord_store_snapshot(&ord);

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
        assert_eq!(ord_store_snapshot(&ord), state_before);
    }

    // Passing --force bypasses the refusal and previews without mutating .ord/.
    let forced = run_isolated(&["undo", "--dry-run", "--force"]);
    assert_eq!(
        forced.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);
}

#[test]
fn undo_dry_run_warns_on_pending_markers_and_colocated_git_drift() {
    let ord = OrdHarness::shared("undo-dry-run-preflight-warnings");
    pqvcs_cli_test_support::git::init_git(&ord, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = ord.command(args);
        pqvcs_cli_test_support::git::isolate_git(&mut cmd, &ord);
        cmd.output().unwrap()
    };

    let init = run_isolated(&["init", "--git"]);
    assert!(init.status.success(), "{init:?}");

    write_work(&ord, "a.txt", b"v1\n");
    let save = run_isolated(&["save", "-m", "first"]);
    assert!(save.status.success(), "{save:?}");

    // Advance Git externally so colocated Git refs drift from the last sync point.
    write_work(&ord, "git_only.txt", b"from git\n");
    let add = pqvcs_cli_test_support::git::git(&ord, ["add", "git_only.txt"]);
    assert!(add.status.success(), "{add:?}");
    let commit = pqvcs_cli_test_support::git::git(&ord, ["commit", "-m", "external git commit"]);
    assert!(commit.status.success(), "{commit:?}");

    // Also plant pending checkout and export markers to verify read-only warnings.
    fs::write(ord.work().join(".ord/checkout-pending"), b"pending\n").unwrap();
    fs::write(ord.work().join(".ord/git/export-pending"), b"pending\n").unwrap();

    let state_before = ord_store_snapshot(&ord);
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
    assert_eq!(ord_store_snapshot(&ord), state_before);
}

#[test]
fn redo_restores_undone_state_and_clears_undone_flags() {
    let ord = OrdHarness::shared("redo-single");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one\n");
    let first = snapshot(&ord);
    write_work(&ord, "a.txt", b"two\n");
    let second = snapshot(&ord);

    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"one\n");
    inspect(&ord, |_, idx| {
        assert!(idx.by_id(&second.op).unwrap().undone);
        assert_eq!(idx.current_view(), Some(&first.view));
    });

    // Dry-run redo previews the change without mutating repository or files.
    let second_prefix = op_prefix(&second.op);
    let state_before = ord_store_snapshot(&ord);
    for flag in ["--dry-run", "-n"] {
        let dry = ord.run_in_process(["redo", flag]);
        assert_eq!(
            dry.status.code(),
            Some(0),
            "flag={flag}: {}",
            String::from_utf8_lossy(&dry.stderr)
        );
        let stdout = String::from_utf8(dry.stdout).unwrap();
        assert!(
            stdout.contains(&format!("would redo sha384:{second_prefix} (snapshot)\n")),
            "flag={flag}: {stdout}"
        );
        assert!(!stdout.contains("(undo)"), "flag={flag}: {stdout}");
        assert!(stdout.contains("revert a.txt\n"), "flag={flag}: {stdout}");
        assert!(
            stdout.contains("1 path to change: 1 revert, 0 remove, 0 restore\n"),
            "flag={flag}: {stdout}"
        );
        assert_eq!(ord_store_snapshot(&ord), state_before);
        assert_eq!(read_work(&ord, "a.txt"), b"one\n");
    }

    // Real `ord redo` restores the pre-undo view, prints completion feedback, and clears `undone`.
    let redo = ord.run_in_process(["redo"]);
    assert_eq!(
        redo.status.code(),
        Some(0),
        "ord redo failed: {}",
        String::from_utf8_lossy(&redo.stderr)
    );
    let redo_stdout = String::from_utf8(redo.stdout).unwrap();
    assert!(
        redo_stdout.contains(&format!("redid sha384:{second_prefix} (snapshot)\n")),
        "stdout: {redo_stdout}"
    );
    assert!(
        redo_stdout.contains("1 path changed: 1 written, 0 removed\n"),
        "stdout: {redo_stdout}"
    );
    assert_eq!(read_work(&ord, "a.txt"), b"two\n");
    inspect(&ord, |_, idx| {
        assert!(!idx.by_id(&second.op).unwrap().undone);
        assert_eq!(idx.current_view(), Some(&second.view));
        assert!(idx.redo_target().is_none());
    });

    // Running `ord redo` again fails with exit 1 and "nothing to redo".
    let again = ord.run_in_process(["redo"]);
    assert_eq!(again.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&again.stderr);
    assert!(stderr.contains("nothing to redo"), "stderr: {stderr}");
}

#[test]
fn redo_reverses_repeated_undo_chain_and_stops_when_superseded() {
    let ord = OrdHarness::shared("redo-chain");
    init_repo(&ord);

    // Nothing to redo right after init.
    let empty = ord.run_in_process(["redo"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&empty.stderr).contains("nothing to redo"),
        "stderr: {}",
        String::from_utf8_lossy(&empty.stderr)
    );

    write_work(&ord, "a.txt", b"v1\n");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"v2\n");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"v3\n");
    snapshot(&ord);

    // Undo twice: v3 -> v2 -> v1.
    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"v2\n");
    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"v1\n");

    // Redo twice: v1 -> v2 -> v3.
    let r1 = ord.run_in_process(["redo"]);
    assert_eq!(r1.status.code(), Some(0));
    assert_eq!(read_work(&ord, "a.txt"), b"v2\n");
    let r2 = ord.run_in_process(["redo"]);
    assert_eq!(r2.status.code(), Some(0));
    assert_eq!(read_work(&ord, "a.txt"), b"v3\n");

    // Third redo has nothing left.
    let r3 = ord.run_in_process(["redo"]);
    assert_eq!(r3.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r3.stderr).contains("nothing to redo"));

    // Undo once, then make a new edit: redo (both dry-run and real) must fail.
    run_undo(&ord);
    assert_eq!(read_work(&ord, "a.txt"), b"v2\n");
    write_work(&ord, "a.txt", b"diverged\n");

    let state_before = ord_store_snapshot(&ord);
    let dry_superseded = ord.run_in_process(["redo", "--dry-run"]);
    assert_eq!(dry_superseded.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dry_superseded.stderr).contains("nothing to redo"));
    assert_eq!(ord_store_snapshot(&ord), state_before);

    let real_superseded = ord.run_in_process(["redo"]);
    assert_eq!(real_superseded.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&real_superseded.stderr).contains("nothing to redo"));
    assert_eq!(read_work(&ord, "a.txt"), b"diverged\n");
}

#[test]
fn redo_dry_run_warns_with_command_name_and_respects_git_in_progress() {
    let ord = OrdHarness::shared("redo-dry-run-preflight");
    pqvcs_cli_test_support::git::init_git(&ord, "false");
    let run_isolated = |args: &[&str]| {
        let mut cmd = ord.command(args);
        pqvcs_cli_test_support::git::isolate_git(&mut cmd, &ord);
        cmd.output().unwrap()
    };

    assert!(run_isolated(&["init", "--git"]).status.success());
    write_work(&ord, "a.txt", b"v1\n");
    assert!(run_isolated(&["save", "-m", "first"]).status.success());
    assert!(run_isolated(&["undo"]).status.success());

    // Plant a pending checkout marker and check preflight warning names `ord redo`.
    fs::write(ord.work().join(".ord/checkout-pending"), b"pending\n").unwrap();
    let state_before = ord_store_snapshot(&ord);
    let dry = run_isolated(&["redo", "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(
        stderr.contains("real 'ord redo' will recover it"),
        "stderr: {stderr}"
    );
    assert_eq!(ord_store_snapshot(&ord), state_before);

    // Active Git merge blocks `ord redo --dry-run` unless `--force` is passed.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    let blocked = run_isolated(&["redo", "--dry-run"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("Git merge is in progress"));
    let forced = run_isolated(&["redo", "--dry-run", "--force"]);
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(ord_store_snapshot(&ord), state_before);
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            let _ = chars.by_ref().find(|&ch| ch == 'm');
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn undo_and_redo_emit_color_aware_feedback_matching_plain_output() {
    let ord = OrdHarness::shared("undo-redo-color-feedback");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"v1\n");
    snapshot(&ord);
    write_work(&ord, "a.txt", b"v2\n");
    write_work(&ord, "b.txt", b"new\n");
    let prefix = op_prefix(&snapshot(&ord).op);

    let dry_plain = String::from_utf8(ord.run(["--color=never", "undo", "-n"]).stdout).unwrap();
    let dry_color = String::from_utf8(ord.run(["--color=always", "undo", "-n"]).stdout).unwrap();
    assert!(!dry_plain.contains('\x1b') && dry_color.contains("\x1b["));
    assert_eq!(strip_ansi(&dry_color), dry_plain);

    let undo_out = ord.run(["--color=always", "undo"]);
    assert_eq!(undo_out.status.code(), Some(0));
    let undo_color = String::from_utf8(undo_out.stdout).unwrap();
    assert!(undo_color.contains("\x1b["));
    assert_eq!(
        strip_ansi(&undo_color),
        format!("undid sha384:{prefix} (snapshot)\n2 paths changed: 1 written, 1 removed\n")
    );

    let redo_dry_plain =
        String::from_utf8(ord.run(["--color=never", "redo", "-n"]).stdout).unwrap();
    let redo_dry_color =
        String::from_utf8(ord.run(["--color=always", "redo", "-n"]).stdout).unwrap();
    assert!(!redo_dry_plain.contains('\x1b') && redo_dry_color.contains("\x1b["));
    assert_eq!(strip_ansi(&redo_dry_color), redo_dry_plain);
    assert!(redo_dry_plain.contains(&format!("would redo sha384:{prefix} (snapshot)\n")));

    let redo_out = ord.run(["--color=always", "redo"]);
    assert_eq!(redo_out.status.code(), Some(0));
    let redo_color = String::from_utf8(redo_out.stdout).unwrap();
    assert!(redo_color.contains("\x1b["));
    assert_eq!(
        strip_ansi(&redo_color),
        format!("redid sha384:{prefix} (snapshot)\n2 paths changed: 2 written, 0 removed\n")
    );
}
