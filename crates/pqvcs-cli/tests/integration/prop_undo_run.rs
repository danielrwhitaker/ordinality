// Feature: m2-local-daily-driver, Property 17: Undo by agent run reverts exactly the run
//! Requirements 13.9, 13.10, 14.3, 14.4, 14.5, 14.6, 14.7.
//!
//! Like Property 15, this seeds init through the library. The run fixture
//! holds the real `active` lock and releases it without an end record to
//! simulate wrapper death without a platform-specific process or timing race.
//! The compiled CLI records interleaved device work, saves as the agent,
//! closes dead runs, and performs the undo and checkout.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Output;

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer, AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::{self, inspect_read_only, join, Rng, Sor};
use crate::reference::undo_run_model::{
    Conflict as ModelConflict, FileState, OpKind, ResultTree, Side, UndoRunModel,
};

fn init_repo(sor: &Sor) {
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
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    let report = scan::snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    assert!(report.op.is_none());
}

fn key_store(sor: &Sor) -> KeyStore {
    let dir = sor.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn with_write_repo<T>(sor: &Sor, run: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = key_store(sor);
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    run(&repo, &mut idx, &signer)
}

fn load_view(repo: &Repo, id: &ObjectId) -> View {
    View::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    Change::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn agent_for(repo: &Repo, device: &Signer, run: [u8; 16]) -> (Signer, SecretKey) {
    let Signer::Device(device_key) = device else {
        panic!("the fixture signer is the device key");
    };
    let (key, secret) = KeyPair::generate_exportable(repo.config().profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:undo-run-property".to_vec(),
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
    (
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        },
        secret,
    )
}

fn record_boundary(repo: &Repo, idx: &mut OpIndex, agent: &Signer, kind: u64) {
    let view = load_view(repo, idx.current_view().unwrap());
    record(repo, idx, agent, kind, &view, &[], None).unwrap();
}

fn run_ok(out: Output, command: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_work(sor: &Sor, path: &str, bytes: &[u8]) {
    let path = sor.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn remove_work(sor: &Sor, path: &str) {
    let work = sor.work();
    let path = work.join(path);
    fs::remove_file(&path).unwrap();
    for parent in path.ancestors().skip(1) {
        if parent == work.as_path() {
            break;
        }
        if fs::remove_dir(parent).is_err() {
            break;
        }
    }
}

fn edit_work(sor: &Sor, before: &FileState, after: &FileState) {
    for path in before.keys().filter(|path| !after.contains_key(*path)) {
        remove_work(sor, std::str::from_utf8(path).unwrap());
    }
    for (path, bytes) in after {
        if before.get(path) != Some(bytes) {
            write_work(sor, std::str::from_utf8(path).unwrap(), bytes);
        }
    }
}

fn disk_files(root: &Path) -> FileState {
    let mut out = FileState::new();
    collect_disk(root, b"", &mut out);
    out
}

fn collect_disk(dir: &Path, prefix: &[u8], out: &mut FileState) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let os_name = entry.file_name();
        let name = os_name.to_str().unwrap().as_bytes();
        if prefix.is_empty() && name == b".sor" {
            continue;
        }
        let path = join(prefix, name);
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            collect_disk(&entry.path(), &path, out);
        } else if file_type.is_file() {
            out.insert(path, fs::read(entry.path()).unwrap());
        } else {
            panic!("unexpected non-file entry in the generated working copy: {entry:?}");
        }
    }
}

fn tree_in_view(repo: &Repo, view_id: &ObjectId) -> ResultTree {
    let view = load_view(repo, view_id);
    let change = load_change(repo, &view.working_copy);
    let mut out = ResultTree::default();
    flatten_tree(repo, &change.tree, b"", &mut out);
    out
}

fn flatten_tree(repo: &Repo, tree_id: &ObjectId, prefix: &[u8], out: &mut ResultTree) {
    let tree = Tree::decode(&repo.store().get(tree_id).unwrap()).unwrap();
    assert!(prefix.is_empty() || !tree.entries().is_empty());
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_tree(repo, &entry.target, &path, out),
            EntryKind::File => {
                out.files
                    .insert(path, read_file(repo.store(), &entry.target).unwrap());
            }
            EntryKind::Conflict => {
                let conflict = Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
                assert_eq!(conflict.origin, ConflictOrigin::UndoRun);
                out.conflicts.insert(
                    path,
                    ModelConflict {
                        base: read_side(repo, &conflict.base),
                        current: read_side(repo, &conflict.current),
                        other: read_side(repo, &conflict.other),
                    },
                );
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

fn read_side(repo: &Repo, side: &ConflictSide) -> Option<Side> {
    match (side.kind, &side.target) {
        (None, None) => None,
        (Some(EntryKind::File), Some(target)) => {
            Some(Side::File(read_file(repo.store(), target).unwrap()))
        }
        (Some(EntryKind::Directory), Some(target)) => {
            let mut subtree = ResultTree::default();
            flatten_tree(repo, target, b"", &mut subtree);
            assert!(subtree.conflicts.is_empty());
            assert!(!subtree.files.is_empty());
            Some(Side::Directory(subtree.files))
        }
        _ => panic!("unexpected conflict side: {side:?}"),
    }
}

fn object_inventory(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let objects = root.join(".sor").join("objects");
    let mut out = BTreeMap::new();
    collect_objects(&objects, &mut out);
    out
}

fn collect_objects(dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_objects(&path, out);
        } else {
            let bytes = fs::read(&path).unwrap();
            out.insert(path, bytes);
        }
    }
}

fn sync_model(sor: &Sor, expected: &FileState, context: &str) -> Vec<IndexedOp> {
    inspect_read_only(sor, |repo, idx| {
        assert_eq!(&disk_files(&sor.work()), expected, "disk after {context}");
        assert_files_in_view(repo, idx.current_view().unwrap(), expected, context);
        idx.ops().to_vec()
    })
}

fn assert_files_in_view(repo: &Repo, view: &ObjectId, expected: &FileState, context: &str) {
    let actual = tree_in_view(repo, view);
    assert!(
        actual.conflicts.is_empty(),
        "unexpected conflict in {context}"
    );
    assert_eq!(&actual.files, expected, "view tree after {context}");
}

fn appended<'a>(before: &[IndexedOp], after: &'a [IndexedOp]) -> &'a [IndexedOp] {
    assert!(after.starts_with(before), "an earlier Operation changed");
    let new = &after[before.len()..];
    for (previous, next) in after
        .iter()
        .zip(after.iter().skip(1))
        .skip(before.len().saturating_sub(1))
    {
        assert_eq!(next.input_view.as_ref(), Some(&previous.output_view));
    }
    new
}

fn assert_op(
    op: &IndexedOp,
    kind: u64,
    signer: KeyId,
    run: Option<&[u8]>,
    second_input: Option<&ObjectId>,
    revisions: usize,
) {
    assert_eq!(op.op_type, kind, "Operation at position {}", op.position);
    assert_eq!(op.signer, signer, "wrong signer for Operation {op:?}");
    assert_eq!(op.run.as_deref(), run);
    assert_eq!(op.second_input.as_ref(), second_input);
    assert_eq!(op.created.len(), revisions);
}

#[derive(Clone, Copy)]
enum Ending {
    Normal,
    Dead,
    Live,
}

struct Scenario {
    before: FileState,
    first_agent: FileState,
    device: FileState,
    saved: FileState,
    after: FileState,
    later: FileState,
    ending: Ending,
}

const PATHS: &[&[u8]] = &[
    b"a.txt",
    b"b.txt",
    b"notes.md",
    b"dir/a.txt",
    b"dir/sub/c.txt",
];

fn generated_bytes(rng: &mut Rng, phase: u8) -> Vec<u8> {
    if rng.chance(1, 2) {
        let mut bytes = format!("{phase}:{:016x}", rng.next_u64()).into_bytes();
        if rng.chance(1, 2) {
            bytes.push(b'\n');
        }
        bytes
    } else {
        let mut bytes = vec![0, phase];
        bytes.extend((0..rng.range(0, 48)).map(|_| rng.below(256) as u8));
        bytes
    }
}

fn write_generated(files: &mut FileState, rng: &mut Rng, phase: u8, paths: &[&[u8]]) {
    for path in paths {
        files.insert(path.to_vec(), generated_bytes(rng, phase));
    }
}

fn do_edit(files: &mut FileState, rng: &mut Rng, phase: u8) {
    for _ in 0..rng.range(1, 3) {
        let path = *rng.pick(PATHS);
        if !rng.chance(1, 4) || files.remove(path).is_none() {
            files.insert(path.to_vec(), generated_bytes(rng, phase));
        }
    }
}

impl Scenario {
    fn generate(case: u64) -> Self {
        let mut rng = Rng::new(case);
        let ending = match case % 3 {
            0 => Ending::Normal,
            1 => Ending::Dead,
            _ => Ending::Live,
        };
        let file_first = case % 4 != 2;
        let dir_first = case % 4 != 1;
        let mut before = FileState::new();
        write_generated(
            &mut before,
            &mut rng,
            1,
            &[
                b"shared.txt",
                b"revert.txt",
                b"removed.txt",
                b"reset.txt",
                b"device.txt",
                b"deleted-later.txt",
                b"shape/keep.txt",
            ],
        );
        if file_first {
            write_generated(&mut before, &mut rng, 1, &[b"shape/file-first"]);
        }
        if dir_first {
            write_generated(
                &mut before,
                &mut rng,
                1,
                &[
                    b"shape/dir-first/nested/agent.txt",
                    b"shape/dir-first/keep.txt",
                ],
            );
        }
        do_edit(&mut before, &mut rng, 1);

        let mut first_agent = before.clone();
        first_agent.remove(b"removed.txt".as_slice());
        write_generated(
            &mut first_agent,
            &mut rng,
            2,
            &[
                b"shared.txt",
                b"revert.txt",
                b"added.txt",
                b"reset.txt",
                b"deleted-later.txt",
            ],
        );
        if file_first {
            if case % 8 < 4 {
                first_agent.remove(b"shape/file-first".as_slice());
            } else {
                write_generated(&mut first_agent, &mut rng, 2, &[b"shape/file-first"]);
            }
        }
        if dir_first {
            write_generated(
                &mut first_agent,
                &mut rng,
                2,
                &[b"shape/dir-first/nested/agent.txt"],
            );
        }
        do_edit(&mut first_agent, &mut rng, 2);

        let mut device = first_agent.clone();
        write_generated(&mut device, &mut rng, 3, &[b"device.txt", b"shared.txt"]);
        do_edit(&mut device, &mut rng, 3);

        let mut saved = device.clone();
        let reset = b"reset.txt".as_slice();
        saved.insert(reset.to_vec(), before[reset].clone());
        do_edit(&mut saved, &mut rng, 4);

        let mut after = saved.clone();
        if !matches!(ending, Ending::Live) {
            write_generated(&mut after, &mut rng, 5, &[b"end-only.txt"]);
            do_edit(&mut after, &mut rng, 5);
        }

        let mut later = after.clone();
        later.remove(b"deleted-later.txt".as_slice());
        write_generated(
            &mut later,
            &mut rng,
            6,
            &[b"shared.txt", b"later.txt", b"reset.txt"],
        );
        if file_first {
            later.remove(b"shape/file-first".as_slice());
            write_generated(
                &mut later,
                &mut rng,
                6,
                &[
                    b"shape/file-first/one.txt",
                    b"shape/file-first/nested/two.txt",
                ],
            );
        }
        if dir_first {
            later.remove(b"shape/dir-first/nested/agent.txt".as_slice());
            later.remove(b"shape/dir-first/keep.txt".as_slice());
            write_generated(&mut later, &mut rng, 6, &[b"shape/dir-first"]);
        }
        do_edit(&mut later, &mut rng, 6);

        Self {
            before,
            first_agent,
            device,
            saved,
            after,
            later,
            ending,
        }
    }
}

fn run_case(case: u64) {
    let scenario = Scenario::generate(case);
    let sor = Sor::new(&format!("prop-undo-run-{case}"));
    init_repo(&sor);
    let initial = sync_model(&sor, &FileState::new(), "init");
    let [init] = initial.as_slice() else {
        panic!("expected one init Operation");
    };
    let device_key = init.signer;
    assert_op(init, op_type::INIT, device_key, None, None, 1);
    let mut model = UndoRunModel::new(&scenario.before);

    let run = u128::from(case).to_le_bytes();
    let run_hex = hex::encode(run);
    let (agent, secret, active) = with_write_repo(&sor, |repo, idx, device| {
        edit_work(&sor, &FileState::new(), &scenario.before);
        assert!(scan::snapshot(repo, idx, device).unwrap().is_some());
        let (agent, secret) = agent_for(repo, device, run);
        let active = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(repo.dir().join("runs").join(&run_hex).join("active"))
            .unwrap();
        active.lock().unwrap();
        record_boundary(repo, idx, &agent, op_type::RUN_START);
        edit_work(&sor, &scenario.before, &scenario.first_agent);
        assert!(scan::snapshot(repo, idx, &agent).unwrap().is_some());
        (agent, secret, active)
    });
    let agent_key = agent.key().key_id();
    let agent_run = Some(run.as_slice());
    model.record(OpKind::Agent, &scenario.first_agent);
    let started = sync_model(&sor, &scenario.first_agent, "first agent snapshot");
    let [baseline, start, first] = appended(&initial, &started) else {
        panic!("expected baseline, run start and first agent snapshot");
    };
    assert_op(baseline, op_type::SNAPSHOT, device_key, None, None, 1);
    assert_op(start, op_type::RUN_START, agent_key, agent_run, None, 0);
    assert_eq!(baseline.output_view, start.output_view);
    assert_op(first, op_type::SNAPSHOT, agent_key, agent_run, None, 1);
    inspect_read_only(&sor, |repo, _| {
        assert_files_in_view(repo, &baseline.output_view, &scenario.before, "run start");
    });

    edit_work(&sor, &scenario.first_agent, &scenario.device);
    run_ok(sor.run(["status"]), "ord status with active lock held");
    model.record(OpKind::Device, &scenario.device);
    let interleaved = sync_model(&sor, &scenario.device, "interleaved device status");
    let [snapshot] = appended(&started, &interleaved) else {
        panic!("an active run must not be closed by the device command");
    };
    assert_op(snapshot, op_type::SNAPSHOT, device_key, None, None, 1);

    edit_work(&sor, &scenario.device, &scenario.saved);
    let secret_text = secret.to_text().unwrap();
    run_ok(
        sor.command(["save", "--allow-empty", "-m", "undo run property"])
            .env(AGENT_RUN_VAR, &run_hex)
            .env(AGENT_KEY_VAR, secret_text.as_str())
            .output()
            .unwrap(),
        "agent-signed ord save",
    );
    drop(secret_text);
    drop(secret);
    model.record(OpKind::Agent, &scenario.saved);
    let saved = sync_model(&sor, &scenario.saved, "agent save");
    let [snapshot, save] = appended(&interleaved, &saved) else {
        panic!("expected an agent snapshot and save");
    };
    assert_op(snapshot, op_type::SNAPSHOT, agent_key, agent_run, None, 1);
    assert_op(save, op_type::SAVE, agent_key, agent_run, None, 2);
    let main = inspect_read_only(&sor, |repo, _| {
        let view = load_view(repo, &save.output_view);
        assert_eq!(view.branch(b"main"), save.created.first());
        view.branches().to_vec()
    });

    edit_work(&sor, &scenario.saved, &scenario.after);
    let mut live = Some((agent, active));
    let history = match scenario.ending {
        Ending::Normal => {
            let (agent, active) = live.take().unwrap();
            with_write_repo(&sor, |repo, idx, _| {
                assert!(scan::snapshot(repo, idx, &agent).unwrap().is_some());
                record_boundary(repo, idx, &agent, op_type::RUN_END);
            });
            drop(agent);
            drop(active);
            model.record(OpKind::Agent, &scenario.after);
            let ended = sync_model(&sor, &scenario.after, "normal run end");
            let [snapshot, end] = appended(&saved, &ended) else {
                panic!("expected an agent end snapshot and run end");
            };
            assert_op(snapshot, op_type::SNAPSHOT, agent_key, agent_run, None, 1);
            assert_op(end, op_type::RUN_END, agent_key, agent_run, None, 0);
            assert_eq!(snapshot.output_view, end.output_view);
            ended
        }
        Ending::Dead => {
            drop(live.take());
            run_ok(sor.run(["status"]), "ord status after wrapper death");
            model.record(OpKind::RunClosed, &scenario.after);
            let closed = sync_model(&sor, &scenario.after, "dead run closure");
            let [close] = appended(&saved, &closed) else {
                panic!("expected a single run closed Operation before the status snapshot");
            };
            assert_op(
                close,
                op_type::RUN_CLOSED,
                device_key,
                None,
                Some(&start.op_id),
                1,
            );
            closed
        }
        Ending::Live => saved,
    };

    edit_work(&sor, &scenario.after, &scenario.later);
    let expected = model.undo(&scenario.later);
    let objects = object_inventory(&sor.work());
    let log_path = sor.work().join(".sor/oplog");
    let log_before = fs::read(&log_path).unwrap();
    run_ok(
        sor.run(["undo", "--run", &run_hex, "--yes"]),
        "ord undo --run",
    );
    drop(live);
    inspect_read_only(&sor, |repo, idx| {
        let [snapshot, undo] = appended(&history, idx.ops()) else {
            panic!("expected the later device snapshot and one undo-by-run Operation");
        };
        assert_op(snapshot, op_type::SNAPSHOT, device_key, None, None, 1);
        assert_files_in_view(
            repo,
            &snapshot.output_view,
            &scenario.later,
            "pre-undo snapshot",
        );
        assert_op(
            undo,
            op_type::UNDO_RUN,
            device_key,
            None,
            Some(&start.op_id),
            1,
        );
        let view = load_view(repo, &undo.output_view);
        assert_eq!(
            undo.created.as_slice(),
            std::slice::from_ref(&view.working_copy)
        );
        assert_eq!(view.branches(), main.as_slice(), "undo moved a branch");
        assert_eq!(
            tree_in_view(repo, &undo.output_view),
            expected,
            "undo tree and conflict sides"
        );
    });
    let expected_disk = expected.disk();
    assert_eq!(disk_files(&sor.work()), expected_disk, "undo checkout");
    for path in expected.conflicts.keys() {
        if !expected_disk.contains_key(path) {
            let path = sor.work().join(std::str::from_utf8(path).unwrap());
            assert!(!path.exists(), "unexpected materialization at {path:?}");
        }
    }
    assert!(
        fs::read(log_path).unwrap().starts_with(&log_before),
        "undo rewrote the signed log"
    );
    for (path, bytes) in objects {
        assert_eq!(
            fs::read(&path).unwrap(),
            bytes,
            "undo changed object {path:?}"
        );
    }
}

fn undo_by_agent_run_reverts_exactly_the_run_shard(shard: usize) {
    let cases = common::shard_indices(common::cases(100), shard, 8);
    common::run_parallel(
        &cases,
        |case| format!("undo-by-run property case seed {case} failed"),
        |&case| {
            run_case(case);
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_0() {
    undo_by_agent_run_reverts_exactly_the_run_shard(0);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_1() {
    undo_by_agent_run_reverts_exactly_the_run_shard(1);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_2() {
    undo_by_agent_run_reverts_exactly_the_run_shard(2);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_3() {
    undo_by_agent_run_reverts_exactly_the_run_shard(3);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_4() {
    undo_by_agent_run_reverts_exactly_the_run_shard(4);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_5() {
    undo_by_agent_run_reverts_exactly_the_run_shard(5);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_6() {
    undo_by_agent_run_reverts_exactly_the_run_shard(6);
}

#[test]
fn undo_by_agent_run_reverts_exactly_the_run_shard_7() {
    undo_by_agent_run_reverts_exactly_the_run_shard(7);
}
