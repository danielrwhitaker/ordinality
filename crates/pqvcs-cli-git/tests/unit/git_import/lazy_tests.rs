use std::fs;

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::record;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;

use super::{
    branch_revision, change, commit_empty, commit_tree, current_view, git, import_now, mapped_git,
    root, start_repo,
};
use pqvcs_cli_git::git::import::lazy::{
    take_import_caches_inits, take_latest_revisions_loads, take_parked_numbering_calls,
    take_parked_numbering_view_loads, take_reachable_from_sync_calls, take_shallow_commits_calls,
};
use pqvcs_cli_git::git::import::{import_with_summary, store};

fn reset_lazy_import_counters() {
    let _ = pqvcs_cli_git::git::objects::take_cat_file_starts();
    let _ = take_shallow_commits_calls();
    let _ = take_reachable_from_sync_calls();
    let _ = take_latest_revisions_loads();
    let _ = take_parked_numbering_calls();
    let _ = take_parked_numbering_view_loads();
    let _ = take_import_caches_inits();
}

#[test]
fn ref_only_import_without_head_move_skips_cat_file_revisions_and_parked_numbering() {
    let (mut f, _env) = start_repo("lazy-ref-only-no-head-move");
    let root = root(&f);
    let c1 = commit_empty(&f, "c1");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let c2 = commit_empty(&f, "c2");
    let c3 = commit_empty(&f, "c3");
    import_now(&mut f);
    assert!(
        f.idx.revisions().unwrap().len() >= 3,
        "test fixture should have historical revisions"
    );

    // Create a branch pointing to an already-mapped commit.
    git(&root, &["branch", "topic", &c1]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 0);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), c1);

    // Move the branch and add a tag pointing to already-mapped commits.
    git(&root, &["update-ref", "refs/heads/topic", &c2]);
    git(&root, &["tag", "v1", &c3]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 0);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), c2);
    let view = current_view(&f);
    assert!(view.tags().iter().any(|(name, _)| name == b"v1"));

    // Delete the branch and tag.
    git(&root, &["branch", "-D", "topic"]);
    git(&root, &["tag", "-d", "v1"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 0);
    let view = current_view(&f);
    assert!(!view.branches().iter().any(|(name, _)| name == b"topic"));
    assert!(!view.tags().iter().any(|(name, _)| name == b"v1"));
}

#[test]
fn ref_only_head_move_starts_cat_file_for_checkout_and_skips_history_scans() {
    let (mut f, _env) = start_repo("lazy-ref-only-head-move");
    let root = root(&f);
    fs::write(root.join("file.txt"), b"v1\n").unwrap();
    git(&root, &["add", "file.txt"]);
    let c1 = commit_empty(&f, "c1");
    git(&root, &["branch", "other", &c1]);

    fs::write(root.join("file.txt"), b"v2\n").unwrap();
    git(&root, &["add", "file.txt"]);
    commit_empty(&f, "c2");

    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Switch HEAD to an already-mapped branch at a different commit.
    git(&root, &["checkout", "-q", "other"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 1);
    let wc = change(&f, &current_view(&f).working_copy);
    assert_eq!(wc.parents, vec![branch_revision(&f, b"other")]);

    // Switch HEAD to an unborn branch.
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/orphan"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 0);
    assert_eq!(take_reachable_from_sync_calls(), 0);
    assert_eq!(take_latest_revisions_loads(), 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 1);
    let wc = change(&f, &current_view(&f).working_copy);
    assert!(wc.parents.is_empty());
}

#[test]
fn commit_import_without_drift_skips_parked_numbering() {
    let (mut f, _env) = start_repo("lazy-commit-import-no-drift");
    let root = root(&f);
    commit_empty(&f, "c1");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let c2 = commit_empty(&f, "c2");
    reset_lazy_import_counters();
    import_now(&mut f);

    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(take_shallow_commits_calls(), 1);
    assert_eq!(take_reachable_from_sync_calls(), 1);
    assert!(take_latest_revisions_loads() > 0);
    assert_eq!(take_parked_numbering_calls(), 0);
    assert_eq!(take_parked_numbering_view_loads(), 0);
    assert_eq!(take_import_caches_inits(), 1);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), c2);

    // Repacked objects are read in-process without spawning git cat-file --batch.
    let c3 = commit_empty(&f, "c3");
    git(&root, &["gc", "--quiet", "--prune=now"]);
    reset_lazy_import_counters();
    import_now(&mut f);
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), c3);
}

#[test]
fn ref_and_head_drift_loads_parked_numbering_once_and_preserves_numbering() {
    let (mut f, _env) = start_repo("lazy-parked-numbering-on-drift");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    git(&root, &["branch", "topic", &base]);
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Record a historical parked:main:1 branch in the oplog, then remove it in
    // the current view while advancing main, topic, and working_copy on the
    // ord side so all three will drift against Git.
    let old_view = current_view(&f);
    let base_rev = branch_revision(&f, b"main");
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let repo_change = |desc: &[u8]| {
        store(
            f.repo.store(),
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![base_rev.clone()],
                predecessors: Vec::new(),
                tree: empty_tree.clone(),
                description: desc.to_vec(),
                time: SystemClock.now(),
            },
        )
        .unwrap()
    };
    let historical_parked_view = View::new_with_tags(
        old_view.working_copy.clone(),
        vec![
            (b"main".to_vec(), base_rev.clone()),
            (b"parked:main:1".to_vec(), base_rev.clone()),
            (b"topic".to_vec(), base_rev.clone()),
        ],
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &historical_parked_view).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &historical_parked_view,
        &[base_rev.clone(), old_view.working_copy.clone()],
        None,
    )
    .unwrap();

    let ord_main = repo_change(b"ord main");
    let ord_topic = repo_change(b"ord topic");
    let ord_wc = store(
        f.repo.store(),
        &Change {
            id: ChangeId::random().unwrap(),
            parents: vec![ord_main.clone()],
            predecessors: Vec::new(),
            tree: empty_tree,
            description: Vec::new(),
            time: SystemClock.now(),
        },
    )
    .unwrap();
    let drifted_ord_view = View::new_with_tags(
        ord_wc.clone(),
        vec![
            (b"main".to_vec(), ord_main.clone()),
            (b"topic".to_vec(), ord_topic),
        ],
        Vec::new(),
    )
    .unwrap();
    store(f.repo.store(), &drifted_ord_view).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device.resolve().unwrap(),
        op_type::SAVE,
        &drifted_ord_view,
        &[ord_main, ord_wc],
        None,
    )
    .unwrap();

    // Diverge Git's main, topic, and detached HEAD on three distinct commits.
    let git_main = commit_tree(&f, &base, "git main drift");
    let git_topic = commit_tree(&f, &base, "git topic drift");
    let git_head = commit_tree(&f, &base, "git detached head drift");
    git(&root, &["update-ref", "refs/heads/main", &git_main]);
    git(&root, &["update-ref", "refs/heads/topic", &git_topic]);
    git(&root, &["checkout", "-q", "--detach", &git_head]);

    reset_lazy_import_counters();
    let summary = import_with_summary(&f.repo, &mut f.idx, &f.device).unwrap();

    assert_eq!(take_parked_numbering_calls(), 1);
    assert!(take_parked_numbering_view_loads() > 0);
    assert_eq!(
        summary.parked_refs,
        vec![
            b"refs/ord/parked/main/2".to_vec(),
            b"refs/ord/parked/topic/1".to_vec(),
            b"refs/ord/parked/HEAD/1".to_vec(),
        ]
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"parked:main:2")),
        git_main
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"parked:topic:1")),
        git_topic
    );
    assert_eq!(
        mapped_git(&f, &branch_revision(&f, b"parked:HEAD:1")),
        git_head
    );
}
