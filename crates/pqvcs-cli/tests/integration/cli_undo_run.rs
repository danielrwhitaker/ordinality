//! CLI integration tests for `ord undo --run` (Requirement 14).
//!
//! These tests build repositories and run Operations through the library API
//! in the shape the commands write, then run `ord undo --run` itself as the
//! compiled CLI.

use std::fs::{self, File};

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Conflict, ConflictOrigin, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::Sor;

struct RunInfo {
    run: [u8; 16],
    hex: String,
    start: ObjectId,
}

fn key_store(sor: &Sor) -> KeyStore {
    KeyStore::file(sor.key_dir())
}

fn init_repo(sor: &Sor) {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        &[revision],
        None,
    )
    .unwrap();
}

fn with_write_repo<T>(sor: &Sor, f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(sor);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    f(&repo, &idx)
}

fn load_view(repo: &Repo, id: &ObjectId) -> View {
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    Change::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    load_view(repo, idx.current_view().unwrap())
}

fn write_work(sor: &Sor, name: &str, bytes: &[u8]) {
    let path = sor.work().join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn read_work(sor: &Sor, name: &str) -> Vec<u8> {
    fs::read(sor.work().join(name)).unwrap()
}

/// An Agent signer whose Delegation is stored exactly as `ord agent` stores it.
fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    let device_key = match device {
        Signer::Device(key) => key,
        Signer::Agent { .. } => panic!("fixture signer is not a device"),
    };
    let key = KeyPair::generate(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:undo-run-test".to_vec(),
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
    publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

fn start_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> ObjectId {
    let view = current_view(repo, idx);
    record(repo, idx, agent, op_type::RUN_START, &view, &[], None).unwrap()
}

fn end_run(repo: &Repo, idx: &mut OpIndex, agent: &Signer) -> ObjectId {
    let view = current_view(repo, idx);
    record(repo, idx, agent, op_type::RUN_END, &view, &[], None).unwrap()
}

/// The standard interleaved history: a baseline, agent changes, a device-only
/// change inside the run, a normal end operation, then a later edit to one file
/// the agent changed.
// shortcut: replace the write/save portions with `ord save` and `ord agent` child operations once tasks 9.1 and 9.2 are merged on this base
fn standard_run(sor: &Sor, run: [u8; 16]) -> RunInfo {
    with_write_repo(sor, |repo, idx, device| {
        write_work(sor, "conflict.txt", b"before\n");
        write_work(sor, "revert.txt", b"before revert\n");
        write_work(sor, "device-only.txt", b"person before\n");
        write_work(sor, "keep.txt", b"keep\n");
        write_work(sor, "removed.txt", b"bring me back\n");
        write_work(sor, "nested/revert.txt", b"nested before\n");
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(sor, "conflict.txt", b"agent after\n");
        write_work(sor, "revert.txt", b"agent revert\n");
        write_work(sor, "added.txt", b"agent added\n");
        write_work(sor, "nested/revert.txt", b"nested agent\n");
        fs::remove_file(sor.work().join("removed.txt")).unwrap();
        scan::snapshot(repo, idx, &agent).unwrap();

        write_work(sor, "device-only.txt", b"person during\n");
        scan::snapshot(repo, idx, device).unwrap();
        end_run(repo, idx, &agent);

        write_work(sor, "conflict.txt", b"person later\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    })
}

fn run_hex_prefix(info: &RunInfo) -> String {
    info.hex.chars().take(8).collect()
}

fn undo_yes(sor: &Sor, prefix: &str) -> std::process::Output {
    sor.run(["undo", "--run", prefix, "--yes"])
}

fn operations(sor: &Sor) -> Vec<IndexedOp> {
    inspect(sor, |_, idx| idx.ops().to_vec())
}

fn root_entry(sor: &Sor, name: &[u8]) -> Option<(EntryKind, ObjectId)> {
    inspect(sor, |repo, idx| {
        let view = current_view(repo, idx);
        let change = load_change(repo, &view.working_copy);
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        tree.get(name)
            .map(|entry| (entry.kind, entry.target.clone()))
    })
}

#[test]
fn undo_run_reverts_removes_conflicts_and_keeps_device_work() {
    let sor = Sor::new("undo-run-main");
    init_repo(&sor);
    let info = standard_run(&sor, [0x42; 16]);
    let prefix = run_hex_prefix(&info);
    let before_count = operations(&sor).len();

    let out = undo_yes(&sor, &prefix);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("remove added.txt\n"), "{stdout}");
    assert!(stdout.contains("conflict conflict.txt\n"), "{stdout}");
    assert!(stdout.contains("revert revert.txt\n"), "{stdout}");
    assert!(stdout.contains("restore removed.txt\n"), "{stdout}");
    assert!(stdout.contains("revert nested/revert.txt\n"), "{stdout}");
    assert!(
        stdout.contains("5 paths to undo: 2 revert, 1 remove, 1 restore, 1 conflict\n"),
        "{stdout}"
    );
    assert!(stdout.contains("undid agent run "), "{stdout}");

    assert_eq!(read_work(&sor, "revert.txt"), b"before revert\n");
    assert!(!sor.work().join("added.txt").exists());
    assert_eq!(read_work(&sor, "device-only.txt"), b"person during\n");
    assert_eq!(read_work(&sor, "keep.txt"), b"keep\n");
    assert_eq!(read_work(&sor, "removed.txt"), b"bring me back\n");
    assert_eq!(read_work(&sor, "nested/revert.txt"), b"nested before\n");
    let conflict_text = read_work(&sor, "conflict.txt");
    assert!(
        conflict_text.starts_with(b"<<<<<<< current\nperson later\n"),
        "{}",
        String::from_utf8_lossy(&conflict_text)
    );
    assert!(conflict_text
        .windows(b"||||||| after agent run\nagent after\n".len())
        .any(|w| w == b"||||||| after agent run\nagent after\n"));
    assert!(conflict_text
        .windows(b"=======\nbefore\n".len())
        .any(|w| w == b"=======\nbefore\n"));

    let (kind, conflict_id) = root_entry(&sor, b"conflict.txt").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&sor, |repo, idx| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        for side in [&conflict.base, &conflict.current, &conflict.other] {
            assert_eq!(side.kind, Some(EntryKind::File));
        }
        assert_eq!(
            read_file(repo.store(), conflict.base.target.as_ref().unwrap()).unwrap(),
            b"agent after\n"
        );
        assert_eq!(
            read_file(repo.store(), conflict.current.target.as_ref().unwrap()).unwrap(),
            b"person later\n"
        );
        assert_eq!(
            read_file(repo.store(), conflict.other.target.as_ref().unwrap()).unwrap(),
            b"before\n"
        );

        let ops = idx.ops();
        assert_eq!(ops.len(), before_count + 1);
        let undo = ops.last().unwrap();
        assert_eq!(undo.op_type, op_type::UNDO_RUN);
        assert_eq!(undo.second_input.as_ref(), Some(&info.start));
        assert!(ops.iter().any(|op| op.op_id == info.start));
        assert!(ops
            .iter()
            .any(|op| op.op_type == op_type::RUN_END && op.run.as_deref() == Some(&info.run[..])));
        for op in ops.iter().filter(|op| op.op_type != op_type::UNDO_RUN) {
            for revision in &op.created {
                assert!(
                    repo.store().contains(revision).unwrap(),
                    "history revision remains"
                );
            }
        }
    });
}

#[test]
fn dead_run_is_closed_then_undo_uses_the_run_closed_operation() {
    let sor = Sor::new("undo-run-closed");
    init_repo(&sor);
    let run = [0x51; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "base.txt", b"base\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        let active = repo
            .dir()
            .join("runs")
            .join(hex::encode(run))
            .join("active");
        File::create(active).unwrap();
        write_work(&sor, "dead.txt", b"dead run bytes\n");
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !sor.work().join("dead.txt").exists(),
        "run closed addition is removed"
    );
    assert_eq!(read_work(&sor, "base.txt"), b"base\n");

    let ops = operations(&sor);
    let closed = ops
        .iter()
        .find(|op| {
            op.op_type == op_type::RUN_CLOSED && op.second_input.as_ref() == Some(&info.start)
        })
        .expect("the undo command closed the dead run");
    assert!(ops.iter().all(|op| op.op_type != op_type::RUN_END));
    let undo = ops.last().unwrap();
    assert_eq!(undo.op_type, op_type::UNDO_RUN);
    assert_eq!(undo.second_input.as_ref(), Some(&info.start));
    assert!(closed.position < undo.position);
}

#[test]
fn restored_file_colliding_with_a_later_directory_becomes_one_conflict() {
    let sor = Sor::new("undo-run-file-dir-collision");
    init_repo(&sor);
    let run = [0x63; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "collision", b"file before\n");
        write_work(&sor, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        fs::remove_file(sor.work().join("collision")).unwrap();
        write_work(&sor, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::create_dir(sor.work().join("collision")).unwrap();
        write_work(&sor, "collision/local.toml", b"later work\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });
    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict collision\n"), "{stdout}");
    assert!(!stdout.contains("restore collision\n"), "{stdout}");
    assert_eq!(read_work(&sor, "unrelated.txt"), b"before\n");
    assert!(!sor.work().join("collision").exists());

    let (kind, conflict_id) = root_entry(&sor, b"collision").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&sor, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, None);
        assert_eq!(conflict.current.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.other.kind, Some(EntryKind::File));
    });
}

#[test]
fn child_change_colliding_with_a_later_file_becomes_one_conflict() {
    let sor = Sor::new("undo-run-dir-file-collision");
    init_repo(&sor);
    let run = [0x64; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "dir/a.txt", b"before\n");
        write_work(&sor, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "dir/a.txt", b"agent\n");
        write_work(&sor, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_dir_all(sor.work().join("dir")).unwrap();
        write_work(&sor, "dir", b"person's later file\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict dir\n"), "{stdout}");
    assert!(!stdout.contains("conflict dir/a.txt\n"), "{stdout}");
    assert_eq!(read_work(&sor, "unrelated.txt"), b"before\n");
    assert_eq!(read_work(&sor, "dir"), b"person's later file\n");

    let (kind, conflict_id) = root_entry(&sor, b"dir").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&sor, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.current.kind, Some(EntryKind::File));
        assert_eq!(conflict.other.kind, Some(EntryKind::Directory));
    });
}

#[test]
fn conflicted_collision_parent_is_refused_in_the_preview() {
    let sor = Sor::new("undo-run-conflicted-parent");
    init_repo(&sor);
    let run = [0x75; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "dir/a.txt", b"before\n");
        write_work(&sor, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "dir/a.txt", b"agent\n");
        write_work(&sor, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_dir_all(sor.work().join("dir")).unwrap();
        write_work(&sor, "dir", b"person's later file\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let first = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let (kind, _) = root_entry(&sor, b"dir").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    let undo_ops_after_first = operations(&sor)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let second = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(second.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("refusing dir"), "{stdout}");
    assert!(!stdout.contains("conflict dir/a.txt\n"), "{stdout}");
    assert!(
        stdout.contains("resolve it, then run 'ord save'"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("can't make a conflict side from an existing conflict entry"),
        "the refusal happened only after confirmation: {stderr}"
    );
    assert_eq!(
        operations(&sor)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_first,
        "the refused undo recorded another undo-by-run operation"
    );
}

#[test]
fn changed_file_replaced_by_a_later_directory_conflicts_with_that_directory() {
    let sor = Sor::new("undo-run-changed-file-later-dir");
    init_repo(&sor);
    let run = [0x65; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "edited", b"before\n");
        write_work(&sor, "unrelated.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "edited", b"agent\n");
        write_work(&sor, "unrelated.txt", b"agent\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_file(sor.work().join("edited")).unwrap();
        write_work(&sor, "edited/later.txt", b"later work\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict edited\n"), "{stdout}");
    assert_eq!(read_work(&sor, "unrelated.txt"), b"before\n");

    let (kind, conflict_id) = root_entry(&sor, b"edited").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&sor, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, Some(EntryKind::File));
        assert_eq!(conflict.current.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.other.kind, Some(EntryKind::File));
    });
}

#[test]
fn unknown_and_ambiguous_prefixes_are_refused() {
    let sor = Sor::new("undo-run-prefixes");
    init_repo(&sor);
    let runs = [
        [0xab, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        [0xab, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ];
    with_write_repo(&sor, |repo, idx, device| {
        for run in runs {
            let agent = agent_signer(repo, device, run);
            start_run(repo, idx, &agent);
            end_run(repo, idx, &agent);
        }
    });
    let count = operations(&sor).len();

    let unknown = undo_yes(&sor, "ffff");
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown agent run ffff"));
    let ambiguous = undo_yes(&sor, "ab");
    assert_eq!(ambiguous.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("ambiguous agent run prefix"));
    assert_eq!(
        operations(&sor).len(),
        count,
        "neither lookup wrote an undo operation"
    );
}

#[test]
fn non_terminal_requires_yes_after_printing_the_preview() {
    let sor = Sor::new("undo-run-needs-yes");
    init_repo(&sor);
    let info = standard_run(&sor, [0x62; 16]);
    let count = operations(&sor).len();

    let out = sor.run(["undo", "--run", &run_hex_prefix(&info)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("pass --yes"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("remove added.txt\n"), "{stdout}");
    assert!(stdout.contains("conflict conflict.txt\n"), "{stdout}");
    assert_eq!(read_work(&sor, "revert.txt"), b"agent revert\n");
    assert!(sor.work().join("added.txt").exists());
    assert_eq!(operations(&sor).len(), count);
}

#[test]
fn open_run_uses_its_last_agent_operation_as_the_after_tree() {
    let sor = Sor::new("undo-run-open");
    init_repo(&sor);
    let run = [0x71; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "live.txt", b"before\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "live.txt", b"agent first\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        write_work(&sor, "live.txt", b"agent last\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        write_work(&sor, "person.txt", b"person outside the run\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read_work(&sor, "live.txt"), b"before\n");
    assert_eq!(read_work(&sor, "person.txt"), b"person outside the run\n");
}

#[test]
fn added_file_replaced_by_a_later_directory_conflicts_instead_of_nothing_to_undo() {
    let sor = Sor::new("undo-run-added-file-later-dir");
    init_repo(&sor);
    let run = [0x66; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(
            &sor,
            "unrelated.txt",
            b"before
",
        );
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(
            &sor,
            "config",
            b"agent file
",
        );
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        fs::remove_file(sor.work().join("config")).unwrap();
        write_work(
            &sor,
            "config/local.toml",
            b"later work
",
        );
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("nothing to undo"), "{stdout}");
    assert!(
        stdout.contains(
            "conflict config
"
        ),
        "{stdout}"
    );

    let (kind, conflict_id) = root_entry(&sor, b"config").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    inspect(&sor, |repo, _| {
        let conflict = Conflict::decode(&repo.store().get(&conflict_id).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
        assert_eq!(conflict.base.kind, Some(EntryKind::File));
        assert_eq!(conflict.current.kind, Some(EntryKind::Directory));
        assert_eq!(conflict.other.kind, None);
    });
}

#[test]
fn conflicted_child_below_a_collapsed_collision_is_still_refused() {
    let sor = Sor::new("undo-run-collapsed-child-refusal");
    init_repo(&sor);
    let run_a = [0x67; 16];
    let run_b = [0x68; 16];
    let (info_a, info_b) = with_write_repo(&sor, |repo, idx, device| {
        write_work(
            &sor,
            "config",
            b"file before
",
        );
        scan::snapshot(repo, idx, device).unwrap();

        let agent_a = agent_signer(repo, device, run_a);
        let start_a = start_run(repo, idx, &agent_a);
        fs::remove_file(sor.work().join("config")).unwrap();
        write_work(
            &sor,
            "config/app.toml",
            b"run a
",
        );
        scan::snapshot(repo, idx, &agent_a).unwrap();
        end_run(repo, idx, &agent_a);

        let agent_b = agent_signer(repo, device, run_b);
        let start_b = start_run(repo, idx, &agent_b);
        write_work(
            &sor,
            "config/app.toml",
            b"run b
",
        );
        scan::snapshot(repo, idx, &agent_b).unwrap();
        end_run(repo, idx, &agent_b);

        write_work(
            &sor,
            "config/app.toml",
            b"person later
",
        );
        scan::snapshot(repo, idx, device).unwrap();
        (
            RunInfo {
                run: run_a,
                hex: hex::encode(run_a),
                start: start_a,
            },
            RunInfo {
                run: run_b,
                hex: hex::encode(run_b),
                start: start_b,
            },
        )
    });

    let undo_b = undo_yes(&sor, &run_hex_prefix(&info_b));
    assert_eq!(
        undo_b.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&undo_b.stderr)
    );
    let stdout = String::from_utf8_lossy(&undo_b.stdout);
    assert!(
        stdout.contains(
            "conflict config/app.toml
"
        ),
        "{stdout}"
    );
    let undo_ops_after_b = operations(&sor)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let undo_a = undo_yes(&sor, &run_hex_prefix(&info_a));
    assert_eq!(undo_a.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&undo_a.stdout);
    assert!(stdout.contains("refusing config/app.toml"), "{stdout}");
    assert!(stdout.contains("undo refused"), "{stdout}");
    assert_eq!(
        operations(&sor)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_b,
        "the refused undo recorded an undo-by-run operation for run A"
    );
}

#[test]
fn second_undo_with_every_path_already_reverted_records_nothing() {
    let sor = Sor::new("undo-run-twice-clean");
    init_repo(&sor);
    let run = [0x73; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "revert.txt", b"before revert\n");
        write_work(&sor, "removed.txt", b"before removed\n");
        scan::snapshot(repo, idx, device).unwrap();
        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "revert.txt", b"agent revert\n");
        write_work(&sor, "added.txt", b"agent added\n");
        fs::remove_file(sor.work().join("removed.txt")).unwrap();
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let first = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let undo_ops_after_first = operations(&sor)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let second = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        second.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let stdout = String::from_utf8_lossy(&second.stdout);
    let expected = format!("nothing to undo for run {}\n", info.hex);
    assert!(stdout.contains(&expected), "{stdout}");
    assert!(!stdout.contains("conflict "), "{stdout}");
    assert_eq!(
        operations(&sor)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_first,
        "the second undo recorded another undo-by-run operation"
    );
    assert_eq!(read_work(&sor, "revert.txt"), b"before revert\n");
    assert!(!sor.work().join("added.txt").exists());
    assert_eq!(read_work(&sor, "removed.txt"), b"before removed\n");
}

#[test]
fn existing_conflict_is_refused_in_the_preview_before_confirmation() {
    let sor = Sor::new("undo-run-existing-conflict");
    init_repo(&sor);
    let info = standard_run(&sor, [0x74; 16]);
    let first = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        first.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let undo_ops_after_first = operations(&sor)
        .iter()
        .filter(|op| op.op_type == op_type::UNDO_RUN)
        .count();

    let second = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(second.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(stdout.contains("refusing conflict.txt"), "{stdout}");
    assert!(
        stdout.contains("resolve it, then run 'ord save'"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("can't make a conflict side from an existing conflict entry"),
        "the refusal happened only after confirmation: {stderr}"
    );
    assert_eq!(
        operations(&sor)
            .iter()
            .filter(|op| op.op_type == op_type::UNDO_RUN)
            .count(),
        undo_ops_after_first,
        "the refused undo recorded another undo-by-run operation"
    );
}

#[cfg(target_os = "linux")]
fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// A real terminal decline through util-linux `script` on Linux. Windows has
/// no standard-library ConPTY API; the confirmation decision itself is also
/// unit-tested in undo_run.rs on every platform.
#[cfg(target_os = "linux")]
#[test]
fn terminal_question_declined_applies_nothing() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let sor = Sor::new("undo-run-tty-decline");
    init_repo(&sor);
    let info = standard_run(&sor, [0x72; 16]);
    let count = operations(&sor).len();
    let command_text = format!(
        "cd {} && {} undo --run {}",
        shell_quote(&sor.work().to_string_lossy()),
        shell_quote(&crate::common::binary().to_string_lossy()),
        shell_quote(&run_hex_prefix(&info)),
    );
    let spawned = Command::new("script")
        .args(["-q", "-e", "-c", &command_text, "/dev/null"])
        .env("PQVCS_KEY_DIR", sor.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", sor.sign_key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("could not start script: {e}"),
    };
    child.stdin.as_mut().unwrap().write_all(b"n\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Undo these changes? [y/N]"), "{text}");
    assert!(text.contains("not undoing; no changes applied"), "{text}");
    assert_eq!(read_work(&sor, "revert.txt"), b"agent revert\n");
    assert!(sor.work().join("added.txt").exists());
    assert_eq!(operations(&sor).len(), count);
}

#[test]
fn undo_run_dry_run_previews_off_tty_without_yes_or_mutation() {
    let sor = Sor::new("undo-run-dry-run");
    init_repo(&sor);
    let info = standard_run(&sor, [0x42; 16]);
    // Unsnapshotted working-copy file proves commands::prepare is not called.
    write_work(&sor, "untracked_unsaved.txt", b"must not be snapshotted\n");

    let oplog_path = sor.work().join(".sor/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    for flag in ["--dry-run", "-n"] {
        let out = sor.run(["undo", "--run", &run_hex_prefix(&info), flag]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "flag={flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            stdout,
            "remove added.txt\n\
             conflict conflict.txt\n\
             revert nested/revert.txt\n\
             restore removed.txt\n\
             revert revert.txt\n\
             5 paths to undo: 2 revert, 1 remove, 1 restore, 1 conflict\n",
            "flag={flag}: {stdout}"
        );
        assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
        assert_eq!(read_work(&sor, "revert.txt"), b"agent revert\n");
        assert!(sor.work().join("added.txt").exists());
        assert!(!sor.work().join("removed.txt").exists());
    }
}

#[test]
fn undo_run_dry_run_refuses_existing_conflict_without_mutation() {
    let sor = Sor::new("undo-run-dry-run-refuse");
    init_repo(&sor);
    let info = standard_run(&sor, [0x79; 16]);

    // First real undo creates a conflict on conflict.txt.
    let first = sor.run(["undo", "--run", &run_hex_prefix(&info), "--yes"]);
    assert_eq!(
        first.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let oplog_path = sor.work().join(".sor/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // Dry-run against the same run detects the existing conflict, prints the
    // refusal preview, exits non-zero, and leaves .sor/oplog byte-identical.
    let dry = sor.run(["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(dry.status.code(), Some(1));
    let stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(stdout.contains("refusing conflict.txt"), "{stdout}");
    assert!(
        stdout.contains("undo refused; no changes will be applied"),
        "{stdout}"
    );
    let stderr = String::from_utf8_lossy(&dry.stderr);
    assert!(stderr.contains("conflict.txt"), "{stderr}");
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
}

#[test]
fn non_overlapping_text_edit_previews_as_merge_and_completes_without_conflict() {
    let sor = Sor::new("undo-run-3way-clean-merge");
    init_repo(&sor);
    let run = [0x81; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(
            &sor,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(
            &sor,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n",
        );
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(
            &sor,
            "notes.txt",
            b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let objects_before: Vec<_> = {
        let mut paths = Vec::new();
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        walk(&sor.work().join(".sor/objects"), &mut paths);
        paths.sort();
        paths
    };
    let oplog_before = fs::read(sor.work().join(".sor/oplog")).unwrap();

    // Dry-run previews `merge` and writes zero objects.
    let dry = sor.run(["undo", "--run", &run_hex_prefix(&info), "--dry-run"]);
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_out = String::from_utf8(dry.stdout).unwrap();
    assert_eq!(
        dry_out,
        "merge notes.txt\n1 path to undo: 0 revert, 0 remove, 0 restore, 1 merge, 0 conflict\n"
    );
    assert_eq!(
        fs::read(sor.work().join(".sor/oplog")).unwrap(),
        oplog_before
    );
    let objects_after_dry: Vec<_> = {
        let mut paths = Vec::new();
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        walk(&sor.work().join(".sor/objects"), &mut paths);
        paths.sort();
        paths
    };
    assert_eq!(objects_after_dry, objects_before);

    // Real undo cleanly merges with zero conflict entries.
    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("merge notes.txt\n"), "{stdout}");
    assert!(stdout.contains("1 merge, 0 conflict\n"), "{stdout}");
    assert!(!stdout.contains("conflict notes.txt"), "{stdout}");
    assert!(!stdout.contains("conflict files written"), "{stdout}");
    assert_eq!(
        read_work(&sor, "notes.txt"),
        b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n"
    );
    let (kind, _) = root_entry(&sor, b"notes.txt").unwrap();
    assert_eq!(kind, EntryKind::File);

    let list = sor.run(["resolve", "--list"]);
    assert_eq!(list.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&list.stdout), "no conflicts\n");

    let verify = sor.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn overlapping_multiline_edit_writes_hunk_markers_and_status_detects_untouched_conflict() {
    let sor = Sor::new("undo-run-hunk-conflict");
    init_repo(&sor);
    let run = [0x82; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(
            &sor,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(
            &sor,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n",
        );
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(
            &sor,
            "notes.txt",
            b"line 1\nline 2\nline 3\nline 4\nline 5 (user)\nline 6\n",
        );
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let expected = b"line 1\nline 2\nline 3\nline 4\n\
<<<<<<< current\n\
line 5 (user)\n\
||||||| after agent run\n\
line 5 (agent)\n\
=======\n\
line 5 (before)\n\
>>>>>>> before agent run\n\
line 6\n";
    assert_eq!(read_work(&sor, "notes.txt"), expected);

    // `ord status` still sees the untouched conflict via WC_State.
    let status = sor.run(["status"]);
    assert_eq!(
        status.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(status_out.contains("conflicts:"), "{status_out}");
    assert!(status_out.contains("notes.txt (text;"), "{status_out}");

    // `ord save` keeps the untouched conflict entry as EntryKind::Conflict.
    let save = sor.run(["save", "-m", "still conflicted"]);
    assert_eq!(
        save.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&save.stderr)
    );
    let (kind, _) = root_entry(&sor, b"notes.txt").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
}

#[cfg(unix)]
#[test]
fn mode_mismatch_with_non_overlapping_text_stays_conflict() {
    use std::os::unix::fs::PermissionsExt;

    let sor = Sor::new("undo-run-mode-mismatch");
    init_repo(&sor);
    let run = [0x83; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "run.sh", b"line 1\nline 2\nline 3\nline 4\nbefore\n");
        fs::set_permissions(sor.work().join("run.sh"), fs::Permissions::from_mode(0o644)).unwrap();
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "run.sh", b"line 1\nline 2\nline 3\nline 4\nagent\n");
        fs::set_permissions(sor.work().join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(&sor, "run.sh", b"USER 1\nline 2\nline 3\nline 4\nagent\n");
        fs::set_permissions(sor.work().join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict run.sh\n"), "{stdout}");
    assert!(!stdout.contains("merge run.sh\n"), "{stdout}");
    let (kind, _) = root_entry(&sor, b"run.sh").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
}

#[test]
fn binary_non_overlapping_bytes_stay_conflict() {
    let sor = Sor::new("undo-run-binary-no-merge");
    init_repo(&sor);
    let run = [0x84; 16];
    let info = with_write_repo(&sor, |repo, idx, device| {
        write_work(&sor, "data.bin", b"line 1\n\x00\nline 3\n");
        scan::snapshot(repo, idx, device).unwrap();

        let agent = agent_signer(repo, device, run);
        let start = start_run(repo, idx, &agent);
        write_work(&sor, "data.bin", b"line 1\n\x00\nagent 3\n");
        scan::snapshot(repo, idx, &agent).unwrap();
        end_run(repo, idx, &agent);

        write_work(&sor, "data.bin", b"user 1\n\x00\nagent 3\n");
        scan::snapshot(repo, idx, device).unwrap();
        RunInfo {
            run,
            hex: hex::encode(run),
            start,
        }
    });

    let out = undo_yes(&sor, &run_hex_prefix(&info));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("conflict data.bin\n"), "{stdout}");
    let (kind, _) = root_entry(&sor, b"data.bin").unwrap();
    assert_eq!(kind, EntryKind::Conflict);
    assert_eq!(read_work(&sor, "data.bin"), b"user 1\n\x00\nagent 3\n");
}
