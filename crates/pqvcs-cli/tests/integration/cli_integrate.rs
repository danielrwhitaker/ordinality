//! CLI integration tests for `ord rebase`, `ord merge`, and `ord duplicate`.

use std::fs;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, EntryKind, MultiConflict, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::Hist;
use pqvcs_cli_test_support::git::git_ok;
use pqvcs_cli_test_support::git::{colocated_repo, ok_ord_in_process};
use pqvcs_cli_test_support::{
    current_view, inspect_read_only, load_change as load_change_from_repo, read_work, text,
    write_work, OrdHarness,
};

fn init_repo(ord: &OrdHarness) {
    let mut hist = Hist::for_ord(ord);
    hist.init_wc();
    hist.close();
}

fn save_repo(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn load_view(ord: &OrdHarness) -> View {
    inspect_read_only(ord, current_view)
}

fn load_change(ord: &OrdHarness, id: &ObjectId) -> Change {
    inspect_read_only(ord, |repo, _| load_change_from_repo(repo, id))
}

fn set_branch_and_wc(
    ord: &OrdHarness,
    branch_name: &[u8],
    tip: ObjectId,
    new_wc_parent: Option<ObjectId>,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let mut branches = view.branches().to_vec();
    branches.retain(|(n, _)| n.as_slice() != branch_name);
    branches.push((branch_name.to_vec(), tip.clone()));
    let (wc_id, created) = if let Some(parent_id) = new_wc_parent {
        let parent_change = Change::decode(&repo.store().get(&parent_id).unwrap()).unwrap();
        let wc = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent_id],
            predecessors: Vec::new(),
            tree: parent_change.tree,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    } else {
        let cur = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        let wc = Change {
            id: cur.id,
            parents: cur.parents,
            predecessors: vec![view.working_copy.clone()],
            tree: cur.tree,
            description: cur.description,
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    };
    let next_view = View::new(wc_id.clone(), branches).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        &created,
        None,
    )
    .unwrap();
    let old_wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    let new_wc = Change::decode(&repo.store().get(&wc_id).unwrap()).unwrap();
    if old_wc.tree != new_wc.tree {
        pqvcs_cli::wc::checkout::begin(&repo, &old_wc.tree, &new_wc.tree).unwrap();
        pqvcs_cli::wc::checkout::checkout(&repo, &mut idx, &signer, &old_wc.tree, &new_wc.tree)
            .unwrap();
    }
    wc_id
}

/// Creates a commit with explicit `parents`, `files`, and `description`,
/// returning its revision ID.
fn create_commit(
    ord: &OrdHarness,
    parents: Vec<ObjectId>,
    files: &[(&[u8], EntryKind, &[u8])],
    description: &str,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut flat = std::collections::BTreeMap::new();
    for &(path, kind, content) in files {
        let target = store_file(
            repo.store(),
            repo.config().hash,
            content,
            &ChunkerParams::default(),
        )
        .unwrap();
        flat.insert(path.to_vec(), pqvcs_cli::wc::state::Entry { kind, target });
    }
    let tree = pqvcs_cli::wc::build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree,
        description: description.as_bytes().to_vec(),
        time: SystemClock.now(),
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

fn verify_ok(ord: &OrdHarness) {
    let out = ord.run_in_process(["verify"]);
    assert!(
        out.status.success(),
        "ord verify failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

#[test]
fn rebase_source_and_descendants_updates_branches_predecessors_and_undo() {
    let ord = OrdHarness::shared("rebase-source");
    init_repo(&ord);

    write_work(&ord, "shared.txt", b"line1\nline2\nline3\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Advance main with a non-overlapping edit + new file.
    write_work(&ord, "shared.txt", b"line1-main\nline2\nline3\n");
    write_work(&ord, "main.txt", b"from main\n");
    save_repo(&ord, "main work");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Create a 2-commit feature stack off base_id and switch working copy onto feat2.
    let feat1 = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (
                b"shared.txt",
                EntryKind::File,
                b"line1\nline2\nline3-feat\n",
            ),
            (b"feat1.txt", EntryKind::File, b"one\n"),
        ],
        "feat 1",
    );
    let feat2 = create_commit(
        &ord,
        vec![feat1.clone()],
        &[
            (
                b"shared.txt",
                EntryKind::File,
                b"line1\nline2\nline3-feat\n",
            ),
            (b"feat1.txt", EntryKind::File, b"one\n"),
            (b"feat2.txt", EntryKind::File, b"two\n"),
        ],
        "feat 2",
    );
    set_branch_and_wc(&ord, b"feat", feat2.clone(), Some(feat2.clone()));

    let before_view = load_view(&ord);

    let out = ord.run_in_process(["rebase", "-s", "feat-", "-d", "main"]);
    assert!(out.status.success(), "rebase failed: {}", text(&out.stderr));
    assert!(text(&out.stdout).contains("rebased 3 revisions"));

    let after_view = load_view(&ord);
    let new_feat2_id = after_view.branch(b"feat").unwrap().clone();
    assert_ne!(new_feat2_id, feat2);
    let new_feat2 = load_change(&ord, &new_feat2_id);
    assert_eq!(new_feat2.predecessors, vec![feat2.clone()]);
    assert_eq!(new_feat2.parents.len(), 1);

    let new_feat1_id = new_feat2.parents[0].clone();
    let new_feat1 = load_change(&ord, &new_feat1_id);
    assert_eq!(new_feat1.predecessors, vec![feat1.clone()]);
    assert_eq!(new_feat1.parents, vec![main_id.clone()]);

    // Working copy has merged shared.txt plus main.txt, feat1.txt, feat2.txt.
    assert_eq!(
        read_work(&ord, "shared.txt"),
        b"line1-main\nline2\nline3-feat\n"
    );
    assert_eq!(read_work(&ord, "main.txt"), b"from main\n");
    assert_eq!(read_work(&ord, "feat1.txt"), b"one\n");
    assert_eq!(read_work(&ord, "feat2.txt"), b"two\n");

    let ops = ord.run_in_process(["log", "--ops"]);
    assert!(ops.status.success());
    assert!(text(&ops.stdout).contains("rebase"));
    verify_ok(&ord);

    // Undo restores the exact prior View and working-copy files in one step.
    let undo_out = ord.run_in_process(["undo"]);
    assert!(
        undo_out.status.success(),
        "undo failed: {}",
        text(&undo_out.stderr)
    );
    assert_eq!(load_view(&ord), before_view);
    assert!(!ord.work().join("main.txt").exists());
    assert_eq!(read_work(&ord, "shared.txt"), b"line1\nline2\nline3-feat\n");
    verify_ok(&ord);
}

#[test]
fn rebase_single_revision_extracts_from_stack_and_rebases_children() {
    let ord = OrdHarness::shared("rebase-rev");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "c1.txt", b"c1\n");
    save_repo(&ord, "c1");
    let c1_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "c2.txt", b"c2\n");
    save_repo(&ord, "c2");
    let c2_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Sibling branch off base.
    let other_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"other.txt", EntryKind::File, b"other\n"),
        ],
        "other",
    );
    set_branch_and_wc(&ord, b"other", other_id.clone(), None);

    let c1_hex = hex::encode(c1_id.digest());
    let out = ord.run_in_process(["rebase", "-r", &c1_hex[..12], "-d", "other"]);
    assert!(
        out.status.success(),
        "rebase -r failed: {}",
        text(&out.stderr)
    );

    // `main` (was c2) is now directly on `base` without c1.txt, while c2.txt remains.
    let after_view = load_view(&ord);
    let new_c2_id = after_view.branch(b"main").unwrap().clone();
    assert_ne!(new_c2_id, c2_id);
    let new_c2 = load_change(&ord, &new_c2_id);
    assert_eq!(new_c2.parents, vec![base_id]);
    assert_eq!(new_c2.predecessors, vec![c2_id]);
    assert!(!ord.work().join("c1.txt").exists());
    assert_eq!(read_work(&ord, "c2.txt"), b"c2\n");
    verify_ok(&ord);
}

#[test]
fn rebase_branch_mode_and_multi_destination() {
    let ord = OrdHarness::shared("rebase-branch-multi");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "m.txt", b"m\n");
    save_repo(&ord, "m");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let extra_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"extra.txt", EntryKind::File, b"extra\n"),
        ],
        "extra",
    );
    set_branch_and_wc(&ord, b"extra", extra_id.clone(), None);

    let feat_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"feat.txt", EntryKind::File, b"feat\n"),
        ],
        "feat",
    );
    set_branch_and_wc(&ord, b"feat", feat_id.clone(), Some(feat_id.clone()));

    let out = ord.run_in_process(["rebase", "-b", "feat", "-d", "main", "-d", "extra"]);
    assert!(
        out.status.success(),
        "rebase -b multi-dest failed: {}",
        text(&out.stderr)
    );

    let after_view = load_view(&ord);
    let new_feat_id = after_view.branch(b"feat").unwrap().clone();
    let new_feat = load_change(&ord, &new_feat_id);
    assert_eq!(new_feat.parents, vec![main_id, extra_id]);
    assert_eq!(read_work(&ord, "m.txt"), b"m\n");
    assert_eq!(read_work(&ord, "extra.txt"), b"extra\n");
    assert_eq!(read_work(&ord, "feat.txt"), b"feat\n");
    verify_ok(&ord);
}

#[test]
fn rebase_refuses_cycle_and_existing_conflicts() {
    let ord = OrdHarness::shared("rebase-refusals");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"1\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "a.txt", b"2\n");
    save_repo(&ord, "tip");

    let base_hex = hex::encode(base_id.digest());
    let cycle = ord.run_in_process(["rebase", "-s", &base_hex[..12], "-d", "main"]);
    assert!(!cycle.status.success());
    assert!(text(&cycle.stderr).contains("descendant"));

    // Create a conflicted merge, then verify rebasing it refuses cleanly with guidance.
    let other_id = create_commit(
        &ord,
        vec![base_id],
        &[(b"a.txt", EntryKind::File, b"3\n")],
        "other",
    );
    set_branch_and_wc(&ord, b"other", other_id, None);
    let merge_out = ord.run_in_process(["merge", "other", "-m", "conflicted"]);
    assert!(merge_out.status.success());

    let rebase_conflicted = ord.run_in_process(["rebase", "-s", "@", "-d", "other"]);
    assert!(!rebase_conflicted.status.success());
    assert!(text(&rebase_conflicted.stderr).contains("ord resolve"));
}

#[test]
fn merge_two_and_three_parents_fast_forward_and_undo() {
    let ord = OrdHarness::shared("merge-multi");
    init_repo(&ord);

    write_work(&ord, "shared.txt", b"top\nmid\nbot\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "shared.txt", b"top-main\nmid\nbot\n");
    save_repo(&ord, "main edit");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let feat_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"shared.txt", EntryKind::File, b"top\nmid\nbot-feat\n"),
            (b"feat.txt", EntryKind::File, b"feat\n"),
        ],
        "feat edit",
    );
    set_branch_and_wc(&ord, b"feat", feat_id.clone(), None);

    let before_merge = load_view(&ord);
    let out = ord.run_in_process(["merge", "feat", "-m", "merge feat"]);
    assert!(out.status.success(), "merge failed: {}", text(&out.stderr));

    let after_merge = load_view(&ord);
    let merge_id = after_merge.branch(b"main").unwrap().clone();
    let merge_change = load_change(&ord, &merge_id);
    assert_eq!(merge_change.parents, vec![main_id, feat_id]);
    assert_eq!(merge_change.description, b"merge feat");
    assert_eq!(read_work(&ord, "shared.txt"), b"top-main\nmid\nbot-feat\n");
    assert_eq!(read_work(&ord, "feat.txt"), b"feat\n");

    let log_out = ord.run_in_process(["log"]);
    assert!(log_out.status.success());
    assert!(text(&log_out.stdout).contains("merge feat"));

    let ops_out = ord.run_in_process(["log", "--ops"]);
    assert!(ops_out.status.success());
    assert!(text(&ops_out.stdout).contains("merge"));
    verify_ok(&ord);

    // Undo restores previous view and working copy completely.
    assert!(ord.run_in_process(["undo"]).status.success());
    assert_eq!(load_view(&ord), before_merge);
    assert!(!ord.work().join("feat.txt").exists());
    assert_eq!(read_work(&ord, "shared.txt"), b"top-main\nmid\nbot\n");
    verify_ok(&ord);

    // 3-parent octopus merge.
    let b2 = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"shared.txt", EntryKind::File, b"top\nmid\nbot\n"),
            (b"b2.txt", EntryKind::File, b"b2\n"),
        ],
        "b2",
    );
    let b3 = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"shared.txt", EntryKind::File, b"top\nmid\nbot\n"),
            (b"b3.txt", EntryKind::File, b"b3\n"),
        ],
        "b3",
    );
    set_branch_and_wc(&ord, b"b2", b2.clone(), None);
    set_branch_and_wc(&ord, b"b3", b3.clone(), None);

    let octo = ord.run_in_process(["merge", "main", "b2", "b3", "-m", "octopus"]);
    assert!(
        octo.status.success(),
        "3-parent merge failed: {}",
        text(&octo.stderr)
    );
    let octo_tip = load_view(&ord).branch(b"main").unwrap().clone();
    assert_eq!(load_change(&ord, &octo_tip).parents.len(), 3);
    assert_eq!(read_work(&ord, "b2.txt"), b"b2\n");
    assert_eq!(read_work(&ord, "b3.txt"), b"b3\n");
    verify_ok(&ord);
}

#[test]
fn merge_crisscross_records_conflict_instead_of_dropping_edits() {
    let ord = OrdHarness::shared("merge-crisscross");
    init_repo(&ord);

    write_work(&ord, "x.txt", b"0\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    let a_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[(b"x.txt", EntryKind::File, b"1\n")],
        "a",
    );
    let b_id = create_commit(
        &ord,
        vec![base_id],
        &[(b"x.txt", EntryKind::File, b"2\n")],
        "b",
    );
    let m1_id = create_commit(
        &ord,
        vec![a_id.clone(), b_id.clone()],
        &[(b"x.txt", EntryKind::File, b"1\n")],
        "m1",
    );
    let m2_id = create_commit(
        &ord,
        vec![b_id, a_id],
        &[(b"x.txt", EntryKind::File, b"2\n")],
        "m2",
    );
    set_branch_and_wc(&ord, b"m1", m1_id, None);
    set_branch_and_wc(&ord, b"m2", m2_id, None);

    let out = ord.run_in_process(["merge", "m1", "m2", "-m", "crisscross"]);
    assert!(
        out.status.success(),
        "crisscross merge failed: {}",
        text(&out.stderr)
    );
    assert!(text(&out.stdout).contains("conflicts:"));
    assert!(text(&out.stdout).contains("x.txt"));

    let list = ord.run_in_process(["resolve", "--list"]);
    assert!(list.status.success());
    assert!(text(&list.stdout).contains("x.txt [text, merge]"));
    verify_ok(&ord);
}

#[test]
fn duplicate_preserves_source_generates_fresh_change_id_and_undoes() {
    let ord = OrdHarness::shared("duplicate-undo");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main\n");
    save_repo(&ord, "main");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let fix_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"fix.txt", EntryKind::File, b"hotfix\n"),
        ],
        "hotfix",
    );
    set_branch_and_wc(&ord, b"fix", fix_id.clone(), None);

    let orig_fix = load_change(&ord, &fix_id);
    let before_view = load_view(&ord);

    let out = ord.run_in_process(["duplicate", "fix", "-d", "main"]);
    assert!(
        out.status.success(),
        "duplicate failed: {}",
        text(&out.stderr)
    );

    let after_view = load_view(&ord);
    // Original `fix` and `main` branches are completely untouched.
    assert_eq!(after_view.branch(b"fix"), Some(&fix_id));
    assert_eq!(after_view.branch(b"main"), Some(&main_id));

    let dup_change = load_change(&ord, &after_view.working_copy);
    assert_ne!(dup_change.id, orig_fix.id);
    assert!(dup_change.predecessors.is_empty());
    assert_eq!(dup_change.parents, vec![main_id]);
    assert_eq!(dup_change.description, b"hotfix");
    assert_eq!(read_work(&ord, "main.txt"), b"main\n");
    assert_eq!(read_work(&ord, "fix.txt"), b"hotfix\n");

    let ops = ord.run_in_process(["log", "--ops"]);
    assert!(ops.status.success());
    assert!(text(&ops.stdout).contains("duplicate"));
    verify_ok(&ord);

    // Undo restores prior View and working copy completely.
    assert!(ord.run_in_process(["undo"]).status.success());
    assert_eq!(load_view(&ord), before_view);
    assert!(!ord.work().join("fix.txt").exists());
    verify_ok(&ord);
}

#[test]
fn conflicts_from_merge_rebase_and_duplicate_resolve_with_origin_labels_and_aliases() {
    let ord = OrdHarness::shared("integrate-conflicts");
    init_repo(&ord);

    write_work(&ord, "conflict.txt", b"a\nbase\nc\n");
    write_work(&ord, "bin.dat", b"\x00\x01");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "conflict.txt", b"a\nours\nc\n");
    write_work(&ord, "bin.dat", b"\x00\x02");
    save_repo(&ord, "ours");

    let theirs_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"conflict.txt", EntryKind::File, b"a\ntheirs\nc\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x03"),
        ],
        "theirs",
    );
    set_branch_and_wc(&ord, b"theirs", theirs_id, None);

    // 1. Merge conflict (text + binary).
    let merge_out = ord.run_in_process(["merge", "theirs", "-m", "merge conflict"]);
    assert!(merge_out.status.success());
    let disk_text = text(&read_work(&ord, "conflict.txt"));
    assert!(disk_text.contains("<<<<<<< ours\n"), "{disk_text}");
    assert!(disk_text.contains("||||||| base\n"), "{disk_text}");
    assert!(disk_text.contains(">>>>>>> theirs\n"), "{disk_text}");

    let list = ord.run_in_process(["resolve", "--list"]);
    let list_text = text(&list.stdout);
    assert!(
        list_text.contains("conflict.txt [text, merge]"),
        "{list_text}"
    );
    assert!(list_text.contains("bin.dat [binary, merge]"), "{list_text}");
    assert!(list_text.contains("ours:"), "{list_text}");
    assert!(list_text.contains("base:"), "{list_text}");
    assert!(list_text.contains("theirs:"), "{list_text}");

    // Verify stored Conflict has ConflictOrigin::Merge.
    {
        let view = load_view(&ord);
        let wc = load_change(&ord, &view.working_copy);
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let tree = Tree::decode(&repo.store().get(&wc.tree).unwrap()).unwrap();
        let c_entry = tree.get(b"conflict.txt").unwrap();
        let c = Conflict::decode(&repo.store().get(&c_entry.target).unwrap()).unwrap();
        assert_eq!(c.origin, ConflictOrigin::Merge);
    }

    // Resolve binary with `--take theirs` alias, text with `--mark-resolved`.
    let take_bin = ord.run_in_process(["resolve", "--take", "theirs", "bin.dat"]);
    assert!(
        take_bin.status.success(),
        "take theirs failed: {}",
        text(&take_bin.stderr)
    );
    assert_eq!(read_work(&ord, "bin.dat"), b"\x00\x03");

    // Refuses --mark-resolved while merge markers remain.
    assert!(!ord
        .run_in_process(["resolve", "--mark-resolved", "conflict.txt"])
        .status
        .success());
    write_work(&ord, "conflict.txt", b"a\nresolved\nc\n");
    assert!(ord
        .run_in_process(["resolve", "--mark-resolved", "conflict.txt"])
        .status
        .success());
    assert!(ord
        .run_in_process(["save", "-m", "resolved merge"])
        .status
        .success());
    verify_ok(&ord);

    // 2. Duplicate conflict onto main -> rebase markers + `--take base` alias.
    let dup_out = ord.run_in_process(["duplicate", "theirs", "-d", "main"]);
    assert!(
        dup_out.status.success(),
        "duplicate conflict failed: {}",
        text(&dup_out.stderr)
    );
    let dup_disk = text(&read_work(&ord, "conflict.txt"));
    assert!(
        dup_disk.contains("<<<<<<< ours (destination)\n"),
        "{dup_disk}"
    );
    assert!(
        dup_disk.contains(">>>>>>> theirs (rebased)\n"),
        "{dup_disk}"
    );

    let dup_list = text(&ord.run_in_process(["resolve", "--list"]).stdout);
    assert!(
        dup_list.contains("conflict.txt [text, rebase]"),
        "{dup_list}"
    );
    // `bin.dat` already matches `theirs` (`\x00\x03`), so only `conflict.txt` conflicts.
    assert_eq!(read_work(&ord, "bin.dat"), b"\x00\x03");
    let take_base = ord.run_in_process(["resolve", "--take", "base", "conflict.txt"]);
    assert!(
        take_base.status.success(),
        "take base failed: {}",
        text(&take_base.stderr)
    );
    assert_eq!(read_work(&ord, "conflict.txt"), b"a\nbase\nc\n");
    verify_ok(&ord);

    // 3. Rebase conflict -> resolve with `--take ours`.
    let rebase_src = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"conflict.txt", EntryKind::File, b"a\nrebased_edit\nc\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x01"),
        ],
        "rebase src",
    );
    set_branch_and_wc(&ord, b"rebase_src", rebase_src.clone(), Some(rebase_src));
    let rebase_out = ord.run_in_process(["rebase", "-s", "rebase_src", "-d", "main"]);
    assert!(
        rebase_out.status.success(),
        "rebase conflict failed: {}",
        text(&rebase_out.stderr)
    );
    let take_ours = ord.run_in_process(["resolve", "--take", "ours", "conflict.txt"]);
    assert!(
        take_ours.status.success(),
        "take ours failed: {}",
        text(&take_ours.stderr)
    );
    assert_eq!(read_work(&ord, "conflict.txt"), b"a\nresolved\nc\n");
    verify_ok(&ord);
}

#[test]
fn colocated_git_exports_merge_commit_and_rebased_commits() {
    let ord = colocated_repo("colocated-integrate");

    write_work(&ord, "shared.txt", b"a\nb\nc\n");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "base"]);
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "shared.txt", b"a-main\nb\nc\n");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "main edit"]);

    let feat_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"shared.txt", EntryKind::File, b"a\nb\nc-feat\n"),
            (b"feat.txt", EntryKind::File, b"feat\n"),
        ],
        "feat edit",
    );
    set_branch_and_wc(&ord, b"feat", feat_id, None);

    // Merge in ord and verify Git sees a real 2-parent merge commit on HEAD.
    ok_ord_in_process(&ord, &["merge", "feat", "-m", "ord merge feat"]);
    let parents_line =
        String::from_utf8(git_ok(&ord, &["rev-list", "--parents", "-n", "1", "HEAD"])).unwrap();
    let hashes: Vec<&str> = parents_line.split_whitespace().collect();
    assert_eq!(
        hashes.len(),
        3,
        "expected commit + 2 parents in Git, got: {parents_line}"
    );
    let msg = String::from_utf8(git_ok(&ord, &["log", "-1", "--format=%s", "HEAD"])).unwrap();
    assert_eq!(msg.trim(), "ord merge feat");
    verify_ok(&ord);

    // Rebase a commit off base onto main and verify Git export succeeds cleanly.
    let side_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"shared.txt", EntryKind::File, b"a\nb\nc\n"),
            (b"side.txt", EntryKind::File, b"side\n"),
        ],
        "side work",
    );
    set_branch_and_wc(&ord, b"side", side_id.clone(), Some(side_id));
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["rebase", "-s", "side", "-d", "main"]);
    assert_eq!(read_work(&ord, "side.txt"), b"side\n");
    assert_eq!(read_work(&ord, "feat.txt"), b"feat\n");
    let side_parents = String::from_utf8(git_ok(
        &ord,
        &["rev-list", "--parents", "-n", "1", "refs/heads/side"],
    ))
    .unwrap();
    let main_git = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();
    assert!(
        side_parents.contains(&main_git),
        "expected rebased Git branch 'side' parent to be main ({main_git}), got: {side_parents}"
    );
    verify_ok(&ord);
}

fn collect_dir_bytes(
    root: &std::path::Path,
    dir: &std::path::Path,
    out: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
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
struct StoreSnapshot {
    oplog: Vec<u8>,
    wc_state: Option<Vec<u8>>,
    objects: std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
}

fn store_snapshot(ord: &OrdHarness) -> StoreSnapshot {
    let ord_dir = ord.work().join(".ord");
    let oplog = fs::read(ord_dir.join("oplog")).unwrap();
    let wc_state = fs::read(ord_dir.join("wc-state")).ok();
    let mut objects = std::collections::BTreeMap::new();
    let objects_dir = ord_dir.join("objects");
    collect_dir_bytes(&objects_dir, &objects_dir, &mut objects);
    StoreSnapshot {
        oplog,
        wc_state,
        objects,
    }
}

fn run_ok<const N: usize>(ord: &OrdHarness, args: [&str; N]) -> std::process::Output {
    let out = ord.run_in_process(args);
    assert!(
        out.status.success(),
        "ord {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        text(&out.stdout),
        text(&out.stderr)
    );
    out
}

#[test]
fn rebase_merge_and_duplicate_dry_run_preview_conflicts_and_unsaved_edits_without_mutation() {
    let ord = OrdHarness::shared("integrate-dry-run");
    run_ok(&ord, ["init", "--no-git"]);

    write_work(&ord, "shared.txt", b"base\n");
    write_work(&ord, "keep.txt", b"keep\n");
    run_ok(&ord, ["save", "-m", "base"]);
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Create a divergent `other` branch that modifies `shared.txt` and adds `other.txt`.
    let other_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"shared.txt", EntryKind::File, b"other-change\n"),
            (b"keep.txt", EntryKind::File, b"keep\n"),
            (b"other.txt", EntryKind::File, b"from-other\n"),
        ],
        "other edit",
    );
    set_branch_and_wc(&ord, b"other", other_id.clone(), None);

    // Unsaved working-copy edit on top of `base` that conflicts with `other` on `shared.txt`.
    write_work(&ord, "shared.txt", b"unsaved-local-change\n");
    let state_before = store_snapshot(&ord);

    // 1. `ord rebase --dry-run` / `-n` on unsaved working copy `@` onto `other`.
    for flag in ["--dry-run", "-n"] {
        let dry = run_ok(&ord, ["rebase", "-s", "@", "-d", "other", flag]);
        let out = text(&dry.stdout);
        assert!(
            out.contains("would rebase 1 revision\n"),
            "flag={flag}: {out}"
        );
        assert!(
            out.contains("conflicts:\n  shared.txt\n"),
            "flag={flag}: {out}"
        );
        assert!(out.contains("restore other.txt\n"), "flag={flag}: {out}");
        assert!(out.contains("revert shared.txt\n"), "flag={flag}: {out}");
        assert_eq!(store_snapshot(&ord), state_before);
        assert_eq!(read_work(&ord, "shared.txt"), b"unsaved-local-change\n");
        assert!(!ord.work().join("other.txt").exists());
    }

    // 2. `ord merge --dry-run` / `-n` merging `other` into dirty working copy.
    for flag in ["--dry-run", "-n"] {
        let dry = run_ok(&ord, ["merge", "other", "-m", "preview merge", flag]);
        let out = text(&dry.stdout);
        assert!(
            out.contains("would merge 2 parents into "),
            "flag={flag}: {out}"
        );
        assert!(out.contains("preview merge\n"), "flag={flag}: {out}");
        assert!(
            out.contains("conflicts:\n  shared.txt\n"),
            "flag={flag}: {out}"
        );
        assert!(out.contains("restore other.txt\n"), "flag={flag}: {out}");
        assert!(out.contains("revert shared.txt\n"), "flag={flag}: {out}");
        assert_eq!(store_snapshot(&ord), state_before);
        assert_eq!(read_work(&ord, "shared.txt"), b"unsaved-local-change\n");
    }

    // 3. `ord duplicate --dry-run` / `-n` duplicating `@` onto `other`.
    for flag in ["--dry-run", "-n"] {
        let dry = run_ok(&ord, ["duplicate", "@", "-d", "other", flag]);
        let out = text(&dry.stdout);
        assert!(out.contains("would duplicate "), "flag={flag}: {out}");
        assert!(
            out.contains("conflicts:\n  shared.txt\n"),
            "flag={flag}: {out}"
        );
        assert!(out.contains("restore other.txt\n"), "flag={flag}: {out}");
        assert!(out.contains("revert shared.txt\n"), "flag={flag}: {out}");
        assert_eq!(store_snapshot(&ord), state_before);
        assert_eq!(read_work(&ord, "shared.txt"), b"unsaved-local-change\n");
    }

    // 4. Up-to-date merge dry-run (merging `main` when already based on `main` and clean).
    write_work(&ord, "shared.txt", b"base\n");
    let clean_before = store_snapshot(&ord);
    let up_to_date = run_ok(&ord, ["merge", "main", "--dry-run"]);
    assert_eq!(text(&up_to_date.stdout), "already up to date\n");
    assert_eq!(store_snapshot(&ord), clean_before);

    // 5. Fast-forward merge dry-run when working copy is clean at `base` and merging `other`.
    let ff = run_ok(&ord, ["merge", "other", "--dry-run"]);
    let ff_out = text(&ff.stdout);
    assert!(ff_out.contains("would fast-forward to "), "{ff_out}");
    assert!(ff_out.contains("restore other.txt\n"), "{ff_out}");
    assert!(ff_out.contains("revert shared.txt\n"), "{ff_out}");
    assert_eq!(store_snapshot(&ord), clean_before);
}

#[test]
fn rebase_multi_commit_stack_with_conflicts_resolves_via_revision_and_replays_descendants() {
    let ord = OrdHarness::shared("rebase-stack-rev-resolve");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "file.txt", b"a\nbase\nc\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "file.txt", b"a\nmain\nc\n");
    assert!(ord
        .run_in_process(["save", "-m", "main edit"])
        .status
        .success());

    // Stack of two commits off base: c1 conflicts on line 2, c2 edits line 3 on top of c1.
    let c1 = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"file.txt", EntryKind::File, b"a\nc1\nc\n"),
            (b"one.txt", EntryKind::File, b"one\n"),
        ],
        "c1",
    );
    let c2 = create_commit(
        &ord,
        vec![c1.clone()],
        &[
            (b"file.txt", EntryKind::File, b"a\nc1\nc2\n"),
            (b"one.txt", EntryKind::File, b"one\n"),
            (b"two.txt", EntryKind::File, b"two\n"),
        ],
        "c2",
    );
    set_branch_and_wc(&ord, b"stack", c2, None);

    let rebase_out = ord.run_in_process(["rebase", "-s", "stack-", "-d", "main"]);
    assert!(
        rebase_out.status.success(),
        "multi-commit rebase with consecutive conflicts failed: {}",
        text(&rebase_out.stderr)
    );
    let rebase_stdout = text(&rebase_out.stdout);
    let rebase_stderr = text(&rebase_out.stderr);
    let combined = format!("{rebase_stdout}\n{rebase_stderr}");
    assert!(
        combined.contains("ord resolve -r "),
        "expected revision-targeted hint in rebase output:\n{combined}"
    );

    // Find rebased c1 (parent of stack tip c2').
    let view_after_rebase = load_view(&ord);
    let c2_rebased_id = view_after_rebase.branch(b"stack").unwrap().clone();
    let c2_rebased = load_change(&ord, &c2_rebased_id);
    assert_eq!(c2_rebased.parents.len(), 1);
    let c1_rebased_id = c2_rebased.parents[0].clone();
    let c1_rebased_hex = hex::encode(c1_rebased_id.digest());
    let c1_prefix = &c1_rebased_hex[..12];

    // Another integrate command targeting the conflicted revision should fail with `-r <prefix>`.
    let blocked = ord.run_in_process(["merge", "stack"]);
    assert!(!blocked.status.success());
    let blocked_err = text(&blocked.stderr);
    assert!(
        blocked_err.contains("ord resolve -r "),
        "expected -r hint from ensure_no_existing_conflicts, got: {blocked_err}"
    );

    // `--list` on the non-WC rebased parent lists `file.txt`.
    let list_out = ord.run_in_process(["resolve", "-r", c1_prefix, "--list"]);
    assert!(
        list_out.status.success(),
        "resolve -r --list failed: {}",
        text(&list_out.stderr)
    );
    assert!(
        text(&list_out.stdout).contains("file.txt"),
        "{}",
        text(&list_out.stdout)
    );

    // `--mark-resolved` must be rejected on a non-WC revision.
    let mark_bad = ord.run_in_process(["resolve", "-r", c1_prefix, "--mark-resolved", "file.txt"]);
    assert!(!mark_bad.status.success());
    let mark_err = text(&mark_bad.stderr);
    assert!(
        mark_err.contains("--take") && mark_err.contains("--tool"),
        "expected actionable hint for --mark-resolved on non-WC rev, got: {mark_err}"
    );

    // Resolving c1' with `--take ours` rewrites c1', replays c2' cleanly, and updates branch `stack`.
    let take_out = ord.run_in_process(["resolve", "-r", c1_prefix, "--take", "ours", "file.txt"]);
    assert!(
        take_out.status.success(),
        "resolve -r --take ours failed: {}",
        text(&take_out.stderr)
    );
    let take_stdout = text(&take_out.stdout);
    assert!(
        take_stdout.contains("(took ours)"),
        "expected origin-aware 'ours' label, got: {take_stdout}"
    );

    // `stack` tip (replayed c2') should now have clean `file.txt = "a\nmain\nc2\n"`.
    let view_after_resolve = load_view(&ord);
    let c2_final_id = view_after_resolve.branch(b"stack").unwrap().clone();
    let c2_final_hex = hex::encode(c2_final_id.digest());
    let list_final = ord.run_in_process(["resolve", "-r", &c2_final_hex[..12], "--list"]);
    assert!(list_final.status.success());
    assert!(
        text(&list_final.stdout).contains("no conflicts"),
        "expected descendant c2' to collapse cleanly after parent resolve, got: {}",
        text(&list_final.stdout)
    );

    // Merging `stack` into `main` now succeeds cleanly with no remaining conflicts.
    let merge_clean = ord.run_in_process(["merge", "stack", "-m", "merge resolved stack"]);
    assert!(
        merge_clean.status.success(),
        "merge after resolving stack failed: {}",
        text(&merge_clean.stderr)
    );
    assert_eq!(read_work(&ord, "file.txt"), b"a\nmain\nc2\n");
    assert_eq!(read_work(&ord, "one.txt"), b"one\n");
    assert_eq!(read_work(&ord, "two.txt"), b"two\n");
    verify_ok(&ord);
}

#[test]
fn merge_three_parents_records_multi_conflict_v2_and_resolves_with_side_indices_and_undo() {
    let ord = OrdHarness::shared("octopus-multi-conflict-v2");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "file.txt", b"a\nbase\nc\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "file.txt", b"a\nmain\nc\n");
    assert!(ord
        .run_in_process(["save", "-m", "main edit"])
        .status
        .success());

    let feat1 = create_commit(
        &ord,
        vec![base_id.clone()],
        &[(b"file.txt", EntryKind::File, b"a\nfeat1\nc\n")],
        "feat1 edit",
    );
    set_branch_and_wc(&ord, b"feat1", feat1, None);

    let feat2 = create_commit(
        &ord,
        vec![base_id],
        &[(b"file.txt", EntryKind::File, b"a\nfeat2\nc\n")],
        "feat2 edit",
    );
    set_branch_and_wc(&ord, b"feat2", feat2, None);

    let merge_out = ord.run_in_process(["merge", "main", "feat1", "feat2", "-m", "octopus merge"]);
    assert!(
        merge_out.status.success(),
        "3-parent merge failed: {}",
        text(&merge_out.stderr)
    );
    let merge_stdout = text(&merge_out.stdout);
    let merge_stderr = text(&merge_out.stderr);
    let combined = format!("{merge_stdout}\n{merge_stderr}");
    assert!(
        combined.contains("ord resolve -r "),
        "expected -r hint on conflicted merge: {combined}"
    );

    // Inspect the stored conflict object on the merge commit (`main` tip): must be `pqvcs/conflict/v2`.
    let view_conflicted = load_view(&ord);
    let merge_id = view_conflicted.branch(b"main").unwrap().clone();
    let merge_hex = hex::encode(merge_id.digest());
    let merge_prefix = &merge_hex[..12];
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let merge_change = Change::decode(&repo.store().get(&merge_id).unwrap()).unwrap();
        assert_eq!(merge_change.parents.len(), 3);
        let root = Tree::decode(&repo.store().get(&merge_change.tree).unwrap()).unwrap();
        let entry = root
            .entries()
            .iter()
            .find(|e| e.name.as_slice() == b"file.txt")
            .expect("file.txt entry");
        assert_eq!(entry.kind, EntryKind::Conflict);
        let raw = repo.store().get(&entry.target).unwrap();
        let mc = MultiConflict::decode_any(&raw).unwrap();
        assert!(mc.is_multi_sided(), "expected multi-sided conflict v2");
        assert_eq!(mc.adds.len(), 3);
        assert_eq!(mc.bases.len(), 2);
    }

    // Working copy must contain stacked diff3 markers for the 3-sided conflict.
    let disk = text(&read_work(&ord, "file.txt"));
    assert!(disk.contains("<<<<<<< conflict (3 sides)"), "{disk}");
    assert!(disk.contains("+++++++ side 1"), "{disk}");
    assert!(disk.contains("------- base 1"), "{disk}");
    assert!(disk.contains(">>>>>>> conflict ends"), "{disk}");

    // `--list` reports 3 sides.
    let list_out = ord.run_in_process(["resolve", "-r", merge_prefix, "--list"]);
    assert!(list_out.status.success(), "{}", text(&list_out.stderr));
    let list_text = text(&list_out.stdout);
    assert!(
        list_text.contains("3 sides") && list_text.contains("file.txt"),
        "{list_text}"
    );

    // 3-way side names like `ours` are refused on a multi-sided conflict with guidance.
    let bad_side =
        ord.run_in_process(["resolve", "-r", merge_prefix, "--take", "ours", "file.txt"]);
    assert!(!bad_side.status.success());
    let bad_err = text(&bad_side.stderr);
    assert!(
        bad_err.contains("side-1") && bad_err.contains("3-sided"),
        "expected multi-sided guidance, got: {bad_err}"
    );

    // `--extract --side side-2` extracts feat1 cleanly.
    let extracted_path = ord.work().join("extracted_side2.txt");
    let extract_out = ord.run_in_process([
        "resolve",
        "-r",
        merge_prefix,
        "--extract",
        extracted_path.to_str().unwrap(),
        "--side",
        "side-2",
        "file.txt",
    ]);
    assert!(
        extract_out.status.success(),
        "extract side-2 failed: {}",
        text(&extract_out.stderr)
    );
    assert_eq!(fs::read(&extracted_path).unwrap(), b"a\nfeat1\nc\n");
    fs::remove_file(&extracted_path).unwrap();

    // `--take side-2` resolves the merge commit, replays WC, and preserves 3 parents.
    let take_out = ord.run_in_process([
        "resolve",
        "-r",
        merge_prefix,
        "--take",
        "side-2",
        "file.txt",
    ]);
    assert!(
        take_out.status.success(),
        "take side-2 failed: {}",
        text(&take_out.stderr)
    );
    assert_eq!(read_work(&ord, "file.txt"), b"a\nfeat1\nc\n");
    let resolved_merge_id = load_view(&ord).branch(b"main").unwrap().clone();
    assert_ne!(resolved_merge_id, merge_id);
    assert_eq!(load_change(&ord, &resolved_merge_id).parents.len(), 3);

    // `ord blame` traverses cleanly across the resolved merge commit.
    let blame_out = ord.run_in_process(["blame", "file.txt"]);
    assert!(
        blame_out.status.success(),
        "blame after multi-sided resolve failed: {}",
        text(&blame_out.stderr)
    );
    verify_ok(&ord);

    // Single `ord undo` restores prior View, branch tip, and conflicted working copy.
    let undo_out = ord.run_in_process(["undo"]);
    assert!(
        undo_out.status.success(),
        "undo after resolve -r failed: {}",
        text(&undo_out.stderr)
    );
    assert_eq!(load_view(&ord).branch(b"main").unwrap(), &merge_id);
    let restored_disk = text(&read_work(&ord, "file.txt"));
    assert!(
        restored_disk.contains("<<<<<<< conflict (3 sides)"),
        "{restored_disk}"
    );
    verify_ok(&ord);
}

#[test]
fn merge_non_tty_without_message_records_empty_description_without_editor() {
    let ord = OrdHarness::shared("merge-non-tty-empty");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "base.txt", b"base\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "ours.txt", b"ours\n");
    assert!(ord.run_in_process(["save", "-m", "ours"]).status.success());

    let theirs_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"theirs.txt", EntryKind::File, b"theirs\n"),
        ],
        "theirs",
    );
    set_branch_and_wc(&ord, b"theirs", theirs_id, None);

    let out = ord
        .command(["merge", "theirs"])
        .env("VISUAL", "nonexistent-editor-binary")
        .env("EDITOR", "nonexistent-editor-binary")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let view = load_view(&ord);
    let merge_id = view.branch(b"main").unwrap();
    let merge_change = load_change(&ord, merge_id);
    assert_eq!(merge_change.parents.len(), 2);
    assert!(merge_change.description.is_empty());
    verify_ok(&ord);
}

#[cfg(unix)]
#[test]
fn duplicate_multi_revision_with_conflicts_and_resolve_tool_on_non_wc_revision() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared("duplicate-multi-tool-non-wc");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "file.txt", b"a\nbase\nc\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "file.txt", b"a\nmain\nc\n");
    assert!(ord
        .run_in_process(["save", "-m", "main edit"])
        .status
        .success());

    let src1 = create_commit(
        &ord,
        vec![base_id],
        &[(b"file.txt", EntryKind::File, b"a\nsrc1\nc\n")],
        "src1",
    );
    let src2 = create_commit(
        &ord,
        vec![src1.clone()],
        &[(b"file.txt", EntryKind::File, b"a\nsrc1\nc2\n")],
        "src2",
    );
    set_branch_and_wc(&ord, b"src", src2.clone(), None);

    let dup_out = ord.run_in_process(["duplicate", "src-", "src", "-d", "main"]);
    assert!(
        dup_out.status.success(),
        "multi-revision duplicate failed: {}",
        text(&dup_out.stderr)
    );
    let combined = format!("{}\n{}", text(&dup_out.stdout), text(&dup_out.stderr));
    assert!(
        combined.contains("ord resolve -r "),
        "expected -r hint on multi-revision duplicate: {combined}"
    );

    // Find dup1 (parent of working copy dup2).
    let view = load_view(&ord);
    let wc = load_change(&ord, &view.working_copy);
    let dup1_id = wc.parents[0].clone();
    let dup1_hex = hex::encode(dup1_id.digest());
    let dup1_prefix = &dup1_hex[..12];

    // Write a tiny merge tool script outside the working tree.
    let tool_path = ord.key_dir().join("resolve-tool.sh");
    fs::write(&tool_path, "#!/bin/sh\nprintf 'a\\ntool\\nc\\n' > \"$4\"\n").unwrap();
    fs::set_permissions(&tool_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Run `ord resolve -r <dup1> --tool custom file.txt` on the non-WC revision.
    let template = format!("{} $BASE $LOCAL $REMOTE $MERGED", tool_path.display());
    let tool_out = ord
        .command(["resolve", "-r", dup1_prefix, "--tool", "custom", "file.txt"])
        .env("ORD_MERGETOOL", &template)
        .output()
        .unwrap();
    assert!(
        tool_out.status.success(),
        "resolve -r --tool failed: {}",
        text(&tool_out.stderr)
    );

    // Descendant dup2 and working copy should now have clean `a\ntool\nc2\n`.
    assert_eq!(read_work(&ord, "file.txt"), b"a\ntool\nc2\n");
    verify_ok(&ord);
}

#[test]
fn resolve_extract_uses_origin_aware_side_labels() {
    let ord = OrdHarness::shared("resolve-origin-labels");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "file.txt", b"a\nbase\nc\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "file.txt", b"a\nmain\nc\n");
    assert!(ord.run_in_process(["save", "-m", "main"]).status.success());

    let feat = create_commit(
        &ord,
        vec![base_id],
        &[(b"file.txt", EntryKind::File, b"a\nfeat\nc\n")],
        "feat",
    );
    set_branch_and_wc(&ord, b"feat", feat, None);

    let merge_out = ord.run_in_process(["merge", "feat", "-m", "merge feat"]);
    assert!(merge_out.status.success(), "{}", text(&merge_out.stderr));

    let out_file = ord.work().join("out_theirs.txt");
    let extract = ord.run_in_process([
        "resolve",
        "--extract",
        out_file.to_str().unwrap(),
        "--side",
        "theirs",
        "file.txt",
    ]);
    assert!(extract.status.success(), "{}", text(&extract.stderr));
    let stdout = text(&extract.stdout);
    assert!(
        stdout.contains("theirs") && !stdout.contains("before"),
        "expected origin-aware 'theirs' label in extract output, got: {stdout}"
    );
    assert_eq!(fs::read(&out_file).unwrap(), b"a\nfeat\nc\n");
}

#[cfg(unix)]
#[test]
fn merge_tty_skips_editor_for_up_to_date_and_ff_and_prompts_for_real_merge() {
    use std::os::unix::fs::PermissionsExt;

    use pqvcs_cli::commands::merge::{merge_with_terminal_for_test, MergeArgs};
    use pqvcs_cli::commands::RunContext;
    use pqvcs_cli::test_env::EnvGuard;

    let ord = OrdHarness::shared("merge-tty-editor");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "shared.txt", b"a\nbase\nc\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    let ff_id = create_commit(
        &ord,
        vec![base_id.clone()],
        &[(b"shared.txt", EntryKind::File, b"a\nff\nc\n")],
        "ff",
    );
    set_branch_and_wc(&ord, b"ff", ff_id.clone(), None);

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.set("EDITOR", "nonexistent-editor-binary");

    // 1. UpToDate must not launch the editor.
    let up_to_date_args = MergeArgs {
        revisions: vec!["main".to_owned()],
        message: None,
        no_ff: false,
        force: false,
        dry_run: false,
    };
    merge_with_terminal_for_test(&up_to_date_args, &ctx, &key_store, true).unwrap();

    // 2. Fast-forward must not launch the editor.
    let ff_args = MergeArgs {
        revisions: vec!["ff".to_owned()],
        message: None,
        no_ff: false,
        force: false,
        dry_run: false,
    };
    merge_with_terminal_for_test(&ff_args, &ctx, &key_store, true).unwrap();
    assert_eq!(load_view(&ord).branch(b"main"), Some(&ff_id));

    // 3. Real conflicting merge launches $EDITOR outside LockMode::Write with
    //    parent and conflict comments.
    let side_id = create_commit(
        &ord,
        vec![base_id],
        &[(b"shared.txt", EntryKind::File, b"a\nside\nc\n")],
        "side",
    );
    set_branch_and_wc(&ord, b"side", side_id, None);

    let helper_dir = pqvcs_cli_test_support::TestDir::new("merge-editor-script");
    let template_dump = helper_dir.path().join("template.txt");
    let script = helper_dir.path().join("fake-merge-editor.sh");
    let ord_bin = pqvcs_cli_test_support::binary();
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nset -e\n\
             cp \"$1\" '{}'\n\
             PQVCS_KEY_DIR='{}' '{}' -C '{}' status >/dev/null\n\
             printf 'Interactive merge message\\n# ignored comment\\n' > \"$1\"\n",
            template_dump.display(),
            ord.key_dir().display(),
            ord_bin.display(),
            ord.work().display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    env.set("EDITOR", script.as_os_str());

    let real_merge_args = MergeArgs {
        revisions: vec!["side".to_owned()],
        message: None,
        no_ff: false,
        force: false,
        dry_run: false,
    };
    merge_with_terminal_for_test(&real_merge_args, &ctx, &key_store, true).unwrap();

    let template = fs::read_to_string(&template_dump).unwrap();
    assert!(template.contains("# Merging parents:\n"), "{template}");
    assert!(template.contains("# Conflicts:\n"), "{template}");
    assert!(template.contains("#   shared.txt\n"), "{template}");

    let view = load_view(&ord);
    let merge_id = view.branch(b"main").unwrap();
    let merge_change = load_change(&ord, merge_id);
    assert_eq!(merge_change.parents.len(), 2);
    assert_eq!(merge_change.description, b"Interactive merge message");
    verify_ok(&ord);
}

#[cfg(unix)]
#[test]
fn merge_tty_abort_and_missing_editor_leave_oplog_unchanged() {
    use std::os::unix::fs::PermissionsExt;

    use pqvcs_cli::commands::merge::{merge_with_terminal_for_test, MergeArgs};
    use pqvcs_cli::commands::RunContext;
    use pqvcs_cli::test_env::EnvGuard;

    let ord = OrdHarness::new("merge-tty-abort");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "shared.txt", b"a\nbase\nc\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    let side_id = create_commit(
        &ord,
        vec![base_id],
        &[(b"shared.txt", EntryKind::File, b"a\nside\nc\n")],
        "side",
    );
    set_branch_and_wc(&ord, b"side", side_id, None);

    // Dirty the working copy with an unsaved edit so a buggy pre-editor snapshot
    // would mutate `.ord/oplog` and `.ord/wc-state`.
    write_work(&ord, "shared.txt", b"a\nlocal-unsaved\nc\n");

    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let wc_state_before = fs::read(ord.work().join(".ord/wc-state")).unwrap();

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let helper_dir = pqvcs_cli_test_support::TestDir::new("merge-abort-helpers");
    let merge_args = MergeArgs {
        revisions: vec!["side".to_owned()],
        message: None,
        no_ff: false,
        force: false,
        dry_run: false,
    };

    // 1. No editor configured and empty PATH -> actionable error, zero oplog/wc-state mutation.
    {
        let mut env = EnvGuard::new();
        env.set("ORD_CONFIG_HOME", helper_dir.path().as_os_str());
        env.set("PATH", "");
        env.remove("VISUAL");
        env.remove("EDITOR");
        let err = merge_with_terminal_for_test(&merge_args, &ctx, &key_store, true).unwrap_err();
        assert!(
            err.to_string()
                .contains("ord config set --global core.editor"),
            "{err}"
        );
    }
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );

    // 2. Editor writes empty/comment-only message -> aborts cleanly, zero oplog/wc-state mutation.
    let empty_editor = helper_dir.path().join("empty-merge-editor.sh");
    fs::write(
        &empty_editor,
        "#!/bin/sh\nprintf '# comment only\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&empty_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", empty_editor.as_os_str());
        let err = merge_with_terminal_for_test(&merge_args, &ctx, &key_store, true).unwrap_err();
        assert!(err.to_string().contains("empty description"), "{err}");
    }
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );

    // 3. Editor exits non-zero -> aborts cleanly, zero oplog/wc-state mutation.
    let fail_editor = helper_dir.path().join("fail-merge-editor.sh");
    fs::write(&fail_editor, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fail_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", fail_editor.as_os_str());
        let err = merge_with_terminal_for_test(&merge_args, &ctx, &key_store, true).unwrap_err();
        assert!(err.to_string().contains("aborting"), "{err}");
    }
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/wc-state")).unwrap(),
        wc_state_before
    );
}

#[test]
fn rebase_merge_and_duplicate_resolve_author_agent_and_mine_revsets() {
    use pqvcs_cli::keys::{delegation_path, Signer};
    use pqvcs_kernel::crypto::KeyPair;
    use pqvcs_kernel::record::{
        ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
    };

    let ord = OrdHarness::shared("integrate-signer-revsets");
    assert!(ord.run_in_process(["init", "--no-git"]).status.success());

    write_work(&ord, "shared.txt", b"base\n");
    assert!(ord.run_in_process(["save", "-m", "base"]).status.success());
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main work\n");
    assert!(ord
        .run_in_process(["save", "-m", "main work"])
        .status
        .success());
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    // Create an agent-signed revision off `base_id` with workload `run1`.
    let agent_rev = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"shared.txt", EntryKind::File, b"base\n"),
            (b"agent.txt", EntryKind::File, b"from agent\n"),
        ],
        "agent change",
    );
    let other_rev = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"shared.txt", EntryKind::File, b"base\n"),
            (b"other.txt", EntryKind::File, b"from other\n"),
        ],
        "other device change",
    );

    {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let keys = KeyStore::file(ord.key_dir());
        let dev_signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
        let profile = repo.config().profile;
        let run_id = [0x42; 16];
        let agent_key = KeyPair::generate(profile).unwrap();
        let now = SystemClock.now();
        let delegation = SignedRecord::sign(
            &DelegationRecord {
                delegator: dev_signer.key().key_id(),
                agent_public_key: agent_key.public().clone(),
                workload: b"run1".to_vec(),
                agent_run: run_id.to_vec(),
                scopes: vec![DelegationScope {
                    repository: repo.config().repository.to_vec(),
                    patterns: vec![b"**".to_vec()],
                    actions: vec![ActionType::Land],
                }],
                not_before: now.saturating_sub(60_000),
                expiry: now.saturating_add(3_600_000),
            },
            dev_signer.key(),
            profile,
        )
        .unwrap();
        let dpath = delegation_path(&repo, &run_id);
        fs::create_dir_all(dpath.parent().unwrap()).unwrap();
        fs::write(
            &dpath,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(repo.config().hash);
        let agent_signer = Signer::Agent {
            key: agent_key,
            delegation,
            delegation_id,
            run: run_id,
        };
        let other_signer = Signer::Device(KeyPair::generate(profile).unwrap());

        let cur_view =
            View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
        let mut branches = cur_view.branches().to_vec();
        branches.push((b"agent-branch".to_vec(), agent_rev.clone()));
        let v1 = View::new(cur_view.working_copy.clone(), branches.clone()).unwrap();
        record(
            &repo,
            &mut idx,
            &agent_signer,
            op_type::SNAPSHOT,
            &v1,
            std::slice::from_ref(&agent_rev),
            None,
        )
        .unwrap();

        branches.push((b"other-branch".to_vec(), other_rev.clone()));
        let v2 = View::new(cur_view.working_copy, branches).unwrap();
        record(
            &repo,
            &mut idx,
            &other_signer,
            op_type::SNAPSHOT,
            &v2,
            std::slice::from_ref(&other_rev),
            None,
        )
        .unwrap();
    }

    // 1. `ord rebase -s "main.. & agent(run1)" -d main` succeeds instead of UnknownRevision.
    let rebase_out = ord.run_in_process(["rebase", "-s", "main.. & agent(run1)", "-d", "main"]);
    assert!(
        rebase_out.status.success(),
        "rebase with agent(run1) failed: {}",
        text(&rebase_out.stderr)
    );
    let rebased_agent = load_view(&ord).branch(b"agent-branch").unwrap().clone();
    assert_eq!(
        load_change(&ord, &rebased_agent).parents,
        vec![main_id.clone()]
    );

    // 2. `ord duplicate "author(\"other device\")" -d main` succeeds using shared signer context.
    let dup_out = ord.run_in_process(["duplicate", "author(\"other device\")", "-d", "main"]);
    assert!(
        dup_out.status.success(),
        "duplicate with author(...) failed: {}",
        text(&dup_out.stderr)
    );
    assert!(
        text(&dup_out.stdout).contains("duplicated "),
        "{}",
        text(&dup_out.stdout)
    );

    // 3. `ord merge "heads() & mine() & description(\"main work\")" "author(\"other device\")"`
    //    resolves both `mine()` and `author(...)` cleanly.
    let merge_out = ord.run_in_process([
        "merge",
        "heads(ancestors(main)) & mine()",
        "author(\"other device\")",
        "-m",
        "merge mine and other",
    ]);
    assert!(
        merge_out.status.success(),
        "merge with mine()/author() failed: {}",
        text(&merge_out.stderr)
    );
    let wc_after = load_view(&ord).working_copy;
    let merge_rev = load_change(&ord, &wc_after).parents[0].clone();
    assert_eq!(load_change(&ord, &merge_rev).parents.len(), 2);
    assert_eq!(read_work(&ord, "other.txt"), b"from other\n");
    assert_eq!(read_work(&ord, "main.txt"), b"main work\n");
    verify_ok(&ord);
}
