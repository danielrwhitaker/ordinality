// Feature: m2-local-daily-driver, Property 15: Undo restores the state before the undone operation
//! Property 15: Undo restores the state before the undone operation.
//!
//! Requirements 12.1, 12.2, 12.3, 12.4, 12.5.
//!
//! Each case builds its initial repository and init Operation through the
//! library API so the generated operations have exact shapes. `ord save`
//! itself is driven as the compiled CLI.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Output;

use pqvcs_cli::keys::{device_signer, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::Repo;
use pqvcs_cli::wc::scan;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile, SecretKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::{disk_files as read_disk_files, DiskSkip};
use pqvcs_cli_test_support::reference::undo_model::{
    FileState, ModelOp, OpKind, SaveResult, UndoModel,
};
use pqvcs_cli_test_support::{
    self as common, agent_signer_with_key, inspect_read_only, join, key_store, load_change,
    load_view, with_write_repo, write_work, OrdHarness, Rng,
};

const PATHS: &[&str] = &[
    "a.txt",
    "b.txt",
    "notes.md",
    "z.txt",
    "dir/a.txt",
    "dir/sub/c.txt",
    "x/y.bin",
];

struct InitFixture {
    op: ObjectId,
    view: ObjectId,
}

fn init_repo(ord: &OrdHarness) -> InitFixture {
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = key_store(ord);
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
    let init_view = idx.by_id(&init_op).unwrap().output_view.clone();
    let report = scan::snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    assert!(report.op.is_none());

    InitFixture {
        op: init_op,
        view: init_view,
    }
}

fn agent_for(repo: &Repo, device: &Signer, agent_secret: &SecretKey, run: [u8; 16]) -> Signer {
    agent_signer_with_key(
        repo,
        device,
        agent_secret.key_pair().unwrap(),
        run,
        b"local:undo-property",
        false,
    )
}

/// Adds rescue and run closed Operations that do not change the View. The
/// reference model has the same three records, so a later plain undo must skip
/// all of them when it chooses a target.
fn inject_rescue_and_run_closed(ord: &OrdHarness, agent_secret: &SecretKey) {
    with_write_repo(ord, |repo, idx, signer| {
        let view_id = idx.current_view().cloned().unwrap();
        let view = load_view(repo, &view_id);
        let current = load_change(repo, &view.working_copy);
        let rescue_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![view.working_copy.clone()],
            predecessors: Vec::new(),
            tree: current.tree.clone(),
            description: b"rescued by the undo property".to_vec(),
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

        let agent = agent_for(repo, signer, agent_secret, [15; 16]);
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

fn run_ok(out: Output, command: &str) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn path_bytes(path: &str) -> Vec<u8> {
    path.as_bytes().to_vec()
}

fn remove_work(ord: &OrdHarness, path: &str) {
    fs::remove_file(ord.work().join(path)).unwrap();
}

fn disk_files(root: &Path) -> FileState {
    read_disk_files(root, DiskSkip::AnyOrdAndGit)
}

fn files_in_view(repo: &Repo, view_id: &ObjectId) -> FileState {
    let view = load_view(repo, view_id);
    let change = load_change(repo, &view.working_copy);
    let mut out = FileState::new();
    flatten_tree(repo, &change.tree, b"", &mut out);
    out
}

fn flatten_tree(repo: &Repo, tree_id: &ObjectId, prefix: &[u8], out: &mut FileState) {
    let tree = Tree::decode(&repo.store().get(tree_id).unwrap()).unwrap();
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        match entry.kind {
            EntryKind::Directory => flatten_tree(repo, &entry.target, &path, out),
            EntryKind::File | EntryKind::Executable => {
                out.insert(path, read_file(repo.store(), &entry.target).unwrap());
            }
            other => panic!("the generated trees contain no {other:?} entries"),
        }
    }
}

fn object_inventory(root: &Path) -> BTreeMap<String, u64> {
    let objects = root.join(".ord").join("objects");
    let mut out = BTreeMap::new();
    if objects.exists() {
        collect_objects(&objects, &objects, &mut out);
    }
    out
}

fn collect_objects(dir: &Path, root: &Path, out: &mut BTreeMap<String, u64>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            collect_objects(&path, root, out);
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            out.insert(rel, entry.metadata().unwrap().len());
        }
    }
}

fn assert_objects_preserved(before: &BTreeMap<String, u64>, ord: &OrdHarness, context: &str) {
    let after = object_inventory(&ord.work());
    for (path, len) in before {
        assert_eq!(
            after.get(path),
            Some(len),
            "undo removed or changed object {path} in {context}"
        );
    }
}

/// Checks the whole Operation_Log against the model, learns the object IDs of
/// newly appended Operations and Views, and compares both the disk and the
/// current View's Tree with the model file state.
fn sync_model(
    ord: &OrdHarness,
    model: &UndoModel,
    op_ids: &mut Vec<ObjectId>,
    view_ids: &mut Vec<ObjectId>,
    new_positions: &[usize],
    context: &str,
) {
    inspect_read_only(ord, |repo, idx| {
        assert_eq!(
            idx.ops().len(),
            model.ops().len(),
            "operation count mismatch in {context}"
        );
        for &position in new_positions {
            assert_eq!(
                position,
                op_ids.len(),
                "model positions are not contiguous in {context}"
            );
            op_ids.push(idx.ops()[position].op_id.clone());
        }
        assert_eq!(op_ids.len(), model.ops().len());

        let flags = model.undone_flags();
        for (position, (actual, expected)) in idx.ops().iter().zip(model.ops()).enumerate() {
            let expected: &ModelOp = expected;
            assert_eq!(
                actual.op_type,
                expected.kind.code(),
                "operation type mismatch at {position} in {context}"
            );
            assert_eq!(
                actual.undone, flags[position],
                "undone flag mismatch at {position} in {context}"
            );
            assert_eq!(
                actual.op_id, op_ids[position],
                "operation id mismatch at {position} in {context}"
            );
            match expected.input_view {
                Some(input) => assert_eq!(
                    actual.input_view.as_ref(),
                    Some(&view_ids[input]),
                    "input View mismatch at {position} in {context}"
                ),
                None => assert!(actual.input_view.is_none()),
            }
            if expected.output_view == view_ids.len() {
                let output = actual.output_view.clone();
                view_ids.push(output);
            }
            assert_eq!(
                actual.output_view, view_ids[expected.output_view],
                "output View mismatch at {position} in {context}"
            );
            if position > 0 {
                assert_eq!(
                    actual.input_view.as_ref(),
                    Some(&idx.ops()[position - 1].output_view),
                    "view chain mismatch at {position} in {context}"
                );
            }
            match expected.second_input {
                Some(target) => assert_eq!(
                    actual.second_input.as_ref(),
                    Some(&op_ids[target]),
                    "second input mismatch at {position} in {context}"
                ),
                None => assert!(actual.second_input.is_none()),
            }
            let created = match expected.kind {
                OpKind::Init | OpKind::Snapshot | OpKind::Restore | OpKind::Rescue => Some(1),
                OpKind::Save => Some(2),
                OpKind::Undo | OpKind::RunStart | OpKind::RunEnd | OpKind::RunClosed => Some(0),
                OpKind::UndoRun => None,
            };
            if let Some(count) = created {
                assert_eq!(
                    actual.created.len(),
                    count,
                    "created Revision count mismatch at {position} in {context}"
                );
            }
        }

        assert_eq!(
            idx.current_view(),
            Some(&view_ids[model.current_view()]),
            "current View mismatch in {context}"
        );
        let want_disk = model.disk().clone();
        assert_eq!(
            disk_files(&ord.work()),
            want_disk,
            "working copy mismatch in {context}"
        );
        assert_eq!(
            files_in_view(repo, idx.current_view().unwrap()),
            model.current_files().clone(),
            "current View tree mismatch in {context}"
        );
    });
}

fn generated_bytes(rng: &mut Rng) -> Vec<u8> {
    let len = rng.range(0, 48);
    (0..len).map(|_| rng.below(256) as u8).collect()
}

fn do_edit(ord: &OrdHarness, model: &mut UndoModel, rng: &mut Rng) {
    for _ in 0..rng.range(1, 3) {
        let path = *rng.pick(PATHS);
        let bytes_path = path_bytes(path);
        if model.disk().contains_key(&bytes_path) && rng.chance(1, 4) {
            remove_work(ord, path);
            model.remove(&bytes_path);
        } else {
            let bytes = generated_bytes(rng);
            write_work(ord, path, &bytes);
            model.write(&bytes_path, &bytes);
        }
    }
}

fn do_save(
    ord: &OrdHarness,
    model: &mut UndoModel,
    op_ids: &mut Vec<ObjectId>,
    view_ids: &mut Vec<ObjectId>,
    save_revisions: &mut Vec<String>,
    case: u64,
    step: usize,
) {
    let expected: SaveResult = model.save();
    let message = format!("case {case} step {step}");
    run_ok(
        ord.run(["save", "--allow-empty", "-m", message.as_str()]),
        "ord save",
    );
    let context = format!("save at case {case} step {step}");
    sync_model(ord, model, op_ids, view_ids, &expected.positions, &context);
    assert_eq!(save_revisions.len(), expected.save_point);
    let revision = inspect_read_only(ord, |_, idx| {
        hex::encode(idx.ops()[expected.op_position].created[0].digest())
    });
    save_revisions.push(revision);
}

fn path_ancestors(path: &[u8], out: &mut BTreeSet<Vec<u8>>) {
    for (index, _) in path.iter().enumerate().filter(|&(_, &b)| b == b'/') {
        out.insert(path[..index].to_vec());
    }
}

fn choose_restore_paths(rng: &mut Rng, current: &FileState, source: &FileState) -> Vec<Vec<u8>> {
    if rng.chance(1, 2) {
        return Vec::new();
    }
    let mut candidates = BTreeSet::new();
    for path in current.keys().chain(source.keys()) {
        candidates.insert(path.clone());
        path_ancestors(path, &mut candidates);
    }
    candidates.remove(&Vec::new());
    if candidates.is_empty() {
        return Vec::new();
    }
    let candidates: Vec<Vec<u8>> = candidates.into_iter().collect();
    vec![rng.pick(&candidates).clone()]
}

fn do_restore(
    ord: &OrdHarness,
    model: &mut UndoModel,
    op_ids: &mut Vec<ObjectId>,
    view_ids: &mut Vec<ObjectId>,
    save_revisions: &[String],
    rng: &mut Rng,
    context: &str,
) {
    let save_point = rng.below(model.save_point_count());
    let source = model.save_point_files(save_point).unwrap().clone();
    let paths = choose_restore_paths(rng, model.disk(), &source);
    let expected = model.restore(save_point, &paths);
    let revision = save_revisions[save_point].clone();
    let mut args = vec!["restore".to_string(), "--from".to_string(), revision];
    for path in &paths {
        args.push(String::from_utf8(path.clone()).unwrap());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_ok(ord.run(arg_refs), "ord restore");
    sync_model(ord, model, op_ids, view_ids, &expected, context);
}

fn do_plain_undo(
    ord: &OrdHarness,
    model: &mut UndoModel,
    op_ids: &mut Vec<ObjectId>,
    view_ids: &mut Vec<ObjectId>,
    case: u64,
    step: usize,
) {
    let before = object_inventory(&ord.work());
    let positions = model.undo_plain();
    assert_eq!(
        model.ops()[*positions.last().unwrap()].kind,
        OpKind::Undo,
        "the model produced no undo Operation"
    );
    run_ok(ord.run(["undo"]), "ord undo");
    let context = format!("plain undo at case {case} step {step}");
    sync_model(ord, model, op_ids, view_ids, &positions, &context);
    assert_objects_preserved(&before, ord, &context);
}

fn choose_op_target(model: &UndoModel, rng: &mut Rng) -> Option<usize> {
    let undo_positions: Vec<usize> = model
        .ops()
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, op)| op.kind == OpKind::Undo)
        .map(|(position, _)| position)
        .collect();
    if !undo_positions.is_empty() && rng.chance(7, 10) {
        return Some(*rng.pick(&undo_positions));
    }
    let positions: Vec<usize> = model
        .ops()
        .iter()
        .enumerate()
        .skip(1)
        .map(|(p, _)| p)
        .collect();
    (!positions.is_empty()).then(|| *rng.pick(&positions))
}

fn do_op_undo(
    ord: &OrdHarness,
    model: &mut UndoModel,
    op_ids: &mut Vec<ObjectId>,
    view_ids: &mut Vec<ObjectId>,
    rng: &mut Rng,
    case: u64,
    step: usize,
) -> bool {
    let Some(target) = choose_op_target(model, rng) else {
        return false;
    };
    let is_redo = model.ops()[target].kind == OpKind::Undo;
    let target_hex = inspect_read_only(ord, |_, idx| hex::encode(idx.ops()[target].op_id.digest()));
    let before = object_inventory(&ord.work());
    let positions = model.undo_op(target);
    run_ok(
        ord.run(["undo", "--op", target_hex.as_str()]),
        "ord undo --op",
    );
    let context = format!("undo --op at case {case} step {step}, target {target}");
    sync_model(ord, model, op_ids, view_ids, &positions, &context);
    assert_objects_preserved(&before, ord, &context);
    is_redo
}

fn do_inject(
    ord: &OrdHarness,
    agent_secret: &SecretKey,
    model: &mut UndoModel,
    op_ids: &mut Vec<ObjectId>,
    view_ids: &mut Vec<ObjectId>,
    case: u64,
    step: usize,
) {
    let positions = model.inject_rescue_and_run_closed();
    inject_rescue_and_run_closed(ord, agent_secret);
    let context = format!("rescue/run closed injection at case {case} step {step}");
    sync_model(ord, model, op_ids, view_ids, &positions, &context);
}

/// Edit is weight 4, save 2, restore 2, plain undo 3, undo --op 2, and the
/// non-target injection 1. Unavailable actions contribute no weight.
fn choose_action(
    rng: &mut Rng,
    can_restore: bool,
    can_plain_undo: bool,
    can_op_undo: bool,
    can_inject: bool,
) -> usize {
    let weights = [
        (0, 4),
        (1, 2),
        (2, if can_restore { 2 } else { 0 }),
        (3, if can_plain_undo { 3 } else { 0 }),
        (4, if can_op_undo { 2 } else { 0 }),
        (5, if can_inject { 1 } else { 0 }),
    ];
    let total: usize = weights.iter().map(|(_, weight)| weight).sum();
    let mut choice = rng.below(total);
    for (action, weight) in weights {
        if choice < weight {
            return action;
        }
        choice -= weight;
    }
    unreachable!("weighted action choice fell through")
}

fn run_case(case: u64, holder: &OrdHarness, agent_secret: &SecretKey) -> bool {
    let mut rng = Rng::new(case);
    let name = format!("prop-undo-{case}");
    let ord = OrdHarness::sharing_keys(&name, holder);
    let fixture = init_repo(&ord);
    let mut model = UndoModel::new();
    let mut op_ids = vec![fixture.op];
    let mut view_ids = vec![fixture.view];
    let mut save_revisions = Vec::new();
    let mut injected = false;
    let mut redo_seen = false;
    sync_model(
        &ord,
        &model,
        &mut op_ids,
        &mut view_ids,
        &[],
        "initial repository",
    );

    let steps = rng.range(8, 11);
    for step in 0..steps {
        let action = choose_action(
            &mut rng,
            model.save_point_count() != 0,
            model.plain_undo_possible(),
            model.ops().len() > 1,
            !injected,
        );
        match action {
            0 => do_edit(&ord, &mut model, &mut rng),
            1 => do_save(
                &ord,
                &mut model,
                &mut op_ids,
                &mut view_ids,
                &mut save_revisions,
                case,
                step,
            ),
            2 => {
                let context = format!("restore at case {case} step {step}");
                do_restore(
                    &ord,
                    &mut model,
                    &mut op_ids,
                    &mut view_ids,
                    &save_revisions,
                    &mut rng,
                    &context,
                );
            }
            3 => do_plain_undo(&ord, &mut model, &mut op_ids, &mut view_ids, case, step),
            4 => {
                redo_seen |= do_op_undo(
                    &ord,
                    &mut model,
                    &mut op_ids,
                    &mut view_ids,
                    &mut rng,
                    case,
                    step,
                );
            }
            5 => {
                do_inject(
                    &ord,
                    agent_secret,
                    &mut model,
                    &mut op_ids,
                    &mut view_ids,
                    case,
                    step,
                );
                injected = true;
            }
            other => unreachable!("unknown undo property action {other}"),
        }
    }
    redo_seen
}

fn undo_restores_the_state_before_the_undone_operation_shard(shard: usize) {
    let total = common::cases(100);
    let cases =
        common::shard_indices_with_offset(total, shard, 8, common::shard_offset("prop_undo"));
    if cases.is_empty() {
        return;
    }
    let holder = OrdHarness::key_holder(&format!("prop-undo-keys-s{shard}"));
    let (_, agent_secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let cases_with_redo = std::sync::atomic::AtomicUsize::new(0);
    common::run_parallel(
        &cases,
        |case| format!("undo property case seed {case} failed"),
        |&case| {
            if run_case(case, &holder, &agent_secret) {
                cases_with_redo.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok(())
        },
    )
    .unwrap_or_else(|failure| panic!("{failure}"));
    if total >= 100 {
        assert!(
            cases_with_redo.into_inner() > 0,
            "the generated cases never exercised undo --op of an undo Operation"
        );
    }
}

// Feature: m2-local-daily-driver, Property 15: Undo restores the state before the undone operation
#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_0() {
    undo_restores_the_state_before_the_undone_operation_shard(0);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_1() {
    undo_restores_the_state_before_the_undone_operation_shard(1);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_2() {
    undo_restores_the_state_before_the_undone_operation_shard(2);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_3() {
    undo_restores_the_state_before_the_undone_operation_shard(3);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_4() {
    undo_restores_the_state_before_the_undone_operation_shard(4);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_5() {
    undo_restores_the_state_before_the_undone_operation_shard(5);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_6() {
    undo_restores_the_state_before_the_undone_operation_shard(6);
}

#[test]
fn undo_restores_the_state_before_the_undone_operation_shard_7() {
    undo_restores_the_state_before_the_undone_operation_shard(7);
}
