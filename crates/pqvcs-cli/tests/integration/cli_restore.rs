//! CLI integration tests for `ord restore` (Requirements 11.5, 11.6).

use std::fs;
use std::process::Output;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::{inspect, Sor};

fn init_repo(sor: &Sor) {
    let repo = Repo::init(&sor.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(sor.key_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let key_store = KeyStore::file(sor.key_dir());
    let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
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
    snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    drop(idx);
    drop(repo);
}

fn write(sor: &Sor, path: &str, bytes: &[u8]) {
    let path = sor.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn read(sor: &Sor, path: &str) -> Vec<u8> {
    fs::read(sor.work().join(path)).unwrap()
}

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn save(sor: &Sor, message: &str) {
    ok(sor.run(["save", "-m", message]));
}

fn get<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn saved_revisions(sor: &Sor) -> Vec<(ObjectId, Change)> {
    inspect(sor, |repo, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::SAVE)
            .map(|op| {
                let id = op.created[0].clone();
                let change: Change = get(repo, &id);
                (id, change)
            })
            .collect()
    })
}

fn root_target(repo: &Repo, tree_id: &ObjectId, name: &[u8]) -> Option<ObjectId> {
    let tree: Tree = get(repo, tree_id);
    tree.entries()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.target.clone())
}

fn object_path(sor: &Sor, id: &ObjectId) -> std::path::PathBuf {
    let hex = hex::encode(id.digest());
    let (shard, rest) = hex.split_at(2);
    sor.work()
        .join(".sor")
        .join("objects")
        .join(id.alg().name())
        .join(shard)
        .join(rest)
}

fn last_restore(sor: &Sor) -> IndexedOp {
    inspect(sor, |_, idx| {
        idx.ops()
            .iter()
            .rev()
            .find(|op| op.op_type == op_type::RESTORE)
            .unwrap()
            .clone()
    })
}

fn two_save_history(sor: &Sor) -> Vec<(ObjectId, Change)> {
    init_repo(sor);
    write(sor, "a", b"one");
    write(sor, "b", b"one");
    save(sor, "one");
    write(sor, "a", b"two");
    write(sor, "b", b"two");
    save(sor, "two");
    saved_revisions(sor)
}

#[test]
fn restore_defaults_to_parent_restores_everything_and_records_one_revision() {
    let sor = Sor::new("restore-default-all");
    two_save_history(&sor);
    write(&sor, "a", b"bad");
    write(&sor, "extra", b"extra");
    fs::remove_file(sor.work().join("b")).unwrap();

    let target_tree = saved_revisions(&sor)[1].1.tree.clone();
    let before = inspect(&sor, |_, idx| idx.ops().len());
    let out = ok(sor.run(["restore"]));
    assert_eq!(stdout(&out), "restored all paths\n");
    assert_eq!(read(&sor, "a"), b"two");
    assert_eq!(read(&sor, "b"), b"two");
    assert!(!sor.work().join("extra").exists());
    assert!(!sor.work().join(".sor/checkout-pending").exists());

    let op = last_restore(&sor);
    assert_eq!(op.created.len(), 1);
    assert_eq!(
        inspect(&sor, |_, idx| idx.ops().len()),
        before.checked_add(2).unwrap()
    );
    inspect(&sor, |repo, _| {
        let input_view: View = get(repo, op.input_view.as_ref().unwrap());
        let input_change: Change = get(repo, &input_view.working_copy);
        let restored: Change = get(repo, &op.created[0]);
        assert_eq!(restored.id, input_change.id);
        assert_eq!(restored.parents, input_change.parents);
        assert_eq!(
            restored.predecessors,
            std::slice::from_ref(&input_view.working_copy)
        );
        assert_eq!(restored.tree, target_tree);
    });
}

#[test]
fn restore_named_path_leaves_other_paths_alone() {
    let sor = Sor::new("restore-one-path");
    two_save_history(&sor);
    write(&sor, "a", b"bad a");
    write(&sor, "b", b"bad b");
    let out = ok(sor.run(["restore", "a"]));
    assert_eq!(stdout(&out), "restored a\n");
    assert_eq!(read(&sor, "a"), b"two");
    assert_eq!(read(&sor, "b"), b"bad b");
}

#[test]
fn restore_directory_from_a_change_prefix_replaces_that_subtree() {
    let sor = Sor::new("restore-directory-change");
    init_repo(&sor);
    write(&sor, "dir/a", b"one");
    write(&sor, "dir/sub/b", b"one");
    write(&sor, "other", b"one");
    save(&sor, "one");
    let first = saved_revisions(&sor)[0].clone();
    write(&sor, "dir/a", b"two");
    write(&sor, "dir/new", b"new");
    write(&sor, "other", b"two");
    save(&sor, "two");

    let prefix: String = first.1.id.render().chars().take(8).collect();
    ok(sor.run(["restore", "--from", &prefix, "dir"]));
    assert_eq!(read(&sor, "dir/a"), b"one");
    assert_eq!(read(&sor, "dir/sub/b"), b"one");
    assert!(!sor.work().join("dir/new").exists());
    assert_eq!(read(&sor, "other"), b"two");
}

#[test]
fn restore_accepts_at_at_minus_main_and_revision_digest_prefixes() {
    let sor = Sor::new("restore-revision-syntax");
    let saved = two_save_history(&sor);
    for expr in ["@", "@-", "main"] {
        ok(sor.run(["restore", "--from", expr, "a"]));
        assert_eq!(read(&sor, "a"), b"two");
    }

    let hex = hex::encode(saved[0].0.digest());
    for expr in [hex[..8].to_owned(), format!("sha384:{}", &hex[..8])] {
        ok(sor.run(["restore", "--from", &expr, "a"]));
        assert_eq!(read(&sor, "a"), b"one");
        ok(sor.run(["restore", "--from", "main", "a"]));
        assert_eq!(read(&sor, "a"), b"two");
    }
}

#[test]
fn restore_output_escapes_printed_path_names() {
    let sor = Sor::new("restore-escaped-path");
    init_repo(&sor);
    write(&sor, "caf\u{e9}.txt", b"one");
    save(&sor, "one");
    let out = ok(sor.run(["restore", "caf\u{e9}.txt"]));
    assert_eq!(stdout(&out), "restored caf\\xc3\\xa9.txt\n");

    let missing = sor.run(["restore", "line\nfeed"]);
    assert_eq!(missing.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("path not found: line\\x0afeed"),
        "stderr: {stderr}"
    );
    assert!(!stderr.trim_end().contains('\n'), "stderr: {stderr}");
}

#[test]
fn restore_path_is_relative_to_the_command_directory() {
    let sor = Sor::new("restore-relative-subdir");
    init_repo(&sor);
    write(&sor, "dir/a", b"one");
    save(&sor, "one");
    write(&sor, "dir/a", b"bad");
    let cwd = sor.work().join("dir");
    ok(sor.command_in(&cwd, ["restore", "a"]).output().unwrap());
    assert_eq!(read(&sor, "dir/a"), b"one");
}

#[test]
fn restore_unknown_from_revision_is_refused_without_recording_or_checking_out() {
    let sor = Sor::new("restore-unknown-from");
    two_save_history(&sor);
    let before = inspect(&sor, |_, idx| idx.ops().len());

    let out = sor.run(["restore", "--from", "deadbeef0000", "a"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("deadbeef0000"), "stderr: {stderr}");
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), before);
    assert_eq!(read(&sor, "a"), b"two");
}

#[test]
fn a_restore_checkout_failure_after_recording_reports_the_operation() {
    let sor = Sor::new("restore-recorded-then-failed");
    let saved = two_save_history(&sor);
    let missing = inspect(&sor, |repo, _| {
        root_target(repo, &saved[0].1.tree, b"a").unwrap()
    });
    fs::remove_file(object_path(&sor, &missing)).unwrap();
    let from = hex::encode(saved[0].0.digest());
    let from = &from[..12];

    let out = sor.run(["restore", "--from", from, "a"]);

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
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::RESTORE);
    });
}

fn set_case_insensitive(sor: &Sor, ci: bool) {
    let path = sor.work().join(".sor/config");
    let text = fs::read_to_string(&path).unwrap();
    let updated = if ci {
        text.replace("case_insensitive = false", "case_insensitive = true")
    } else {
        text.replace("case_insensitive = true", "case_insensitive = false")
    };
    fs::write(path, updated).unwrap();
}

#[cfg(unix)]
#[test]
fn restore_case_ambiguity_is_refused_without_recording() {
    let sor = Sor::new("restore-case-ambiguity");
    init_repo(&sor);
    write(&sor, "Notes.txt", b"upper");
    write(&sor, "notes.txt", b"lower");
    save(&sor, "case spellings");
    set_case_insensitive(&sor, true);
    let before = inspect(&sor, |_, idx| idx.ops().len());

    let out = sor.run(["restore", "NOTES.txt"]);

    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pass the exact spelling"),
        "stderr: {stderr}"
    );
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), before);
    assert_eq!(read(&sor, "Notes.txt"), b"upper");
    assert_eq!(read(&sor, "notes.txt"), b"lower");
}

/// On an NTFS-like volume (case-insensitive, normalization-sensitive), a
/// targeted restore of `caf\u{e9}.txt` leaves an ignored `cafe\u{301}.txt`
/// beside it alone: the disk keeps the two spellings apart.
#[test]
fn restore_keeps_an_ignored_normalization_equivalent_sibling() {
    let sor = Sor::new("restore-nfd-sibling");
    init_repo(&sor);
    let (nfc, nfd) = ("caf\u{e9}.txt", "cafe\u{301}.txt");
    write(&sor, ".gitignore", format!("{nfd}\n").as_bytes());
    write(&sor, nfc, b"saved");
    save(&sor, "initial");
    write(&sor, nfd, b"ignored");
    if fs::read_dir(sor.work()).unwrap().count() < 4 || read(&sor, nfc) != b"saved" {
        // This disk folds the two spellings into one name.
        return;
    }
    write(&sor, nfc, b"edited");
    set_case_insensitive(&sor, true);
    let config = fs::read_to_string(sor.work().join(".sor/config")).unwrap();
    assert!(config.contains("normalization = none"), "{config}");

    let out = ok(sor.run(["restore", nfc]));

    assert_eq!(stdout(&out), "restored caf\\xc3\\xa9.txt\n");
    assert_eq!(read(&sor, nfc), b"saved");
    assert_eq!(read(&sor, nfd), b"ignored");
}

#[test]
fn restore_case_alias_follows_repo_case_sensitivity() {
    let sor = Sor::new("restore-case-alias");
    init_repo(&sor);
    write(&sor, "Notes.txt", b"original");
    write(&sor, "Dir/Item.txt", b"dir-original");
    save(&sor, "initial");

    write(&sor, "Notes.txt", b"edited");
    write(&sor, "Dir/Item.txt", b"dir-edited");

    set_case_insensitive(&sor, false);
    let restore_count_before = inspect(&sor, |_, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::RESTORE)
            .count()
    });
    let out = sor.run(["restore", "notes.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: notes.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(
        inspect(&sor, |_, idx| {
            idx.ops()
                .iter()
                .filter(|op| op.op_type == op_type::RESTORE)
                .count()
        }),
        restore_count_before
    );
    assert_eq!(read(&sor, "Notes.txt"), b"edited");

    set_case_insensitive(&sor, true);
    let out = ok(sor.run(["restore", "notes.txt"]));
    assert_eq!(stdout(&out), "restored Notes.txt\n");
    assert_eq!(read(&sor, "Notes.txt"), b"original");

    fs::remove_file(sor.work().join("Notes.txt")).unwrap();
    let out = ok(sor.run(["restore", "notes.txt"]));
    assert_eq!(stdout(&out), "restored Notes.txt\n");
    assert_eq!(read(&sor, "Notes.txt"), b"original");

    let out = ok(sor.run(["restore", "dir"]));
    assert_eq!(stdout(&out), "restored Dir\n");
    assert_eq!(read(&sor, "Dir/Item.txt"), b"dir-original");
}

#[cfg(windows)]
#[test]
fn restore_case_alias_works_on_ntfs_by_default() {
    let sor = Sor::new("restore-ntfs-case-alias");
    init_repo(&sor);
    write(&sor, "Notes.txt", b"saved");
    save(&sor, "initial");

    write(&sor, "Notes.txt", b"dirty");
    let out = ok(sor.run(["restore", "notes.txt"]));
    assert_eq!(stdout(&out), "restored Notes.txt\n");
    assert_eq!(read(&sor, "Notes.txt"), b"saved");
}

#[test]
fn restore_resolves_non_main_branches_and_ancestor_offsets() {
    let sor = Sor::new("restore-non-main-branch");
    init_repo(&sor);
    write(&sor, "a", b"v1");
    save(&sor, "v1");
    write(&sor, "a", b"v2");
    save(&sor, "v2");
    write(&sor, "a", b"v3");
    save(&sor, "v3");
    let saved = saved_revisions(&sor);

    // Record a view with non-main branches (including hyphenated and parked names).
    {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(sor.key_dir());
        let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let current_view: View = get(&repo, idx.current_view().unwrap());
        let mut branches = current_view.branches().to_vec();
        branches.push((b"topic".to_vec(), saved[2].0.clone()));
        branches.push((b"fix-auth".to_vec(), saved[1].0.clone()));
        branches.push((b"parked:HEAD:1".to_vec(), saved[0].0.clone()));
        let next_view = View::new(current_view.working_copy.clone(), branches).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::SNAPSHOT,
            &next_view,
            std::slice::from_ref(&current_view.working_copy),
            None,
        )
        .unwrap();
    }

    write(&sor, "a", b"dirty");
    ok(sor.run(["restore", "--from", "topic~2", "a"]));
    assert_eq!(read(&sor, "a"), b"v1");

    ok(sor.run(["restore", "--from", "fix-auth", "a"]));
    assert_eq!(read(&sor, "a"), b"v2");

    ok(sor.run(["restore", "--from", "parked:HEAD:1", "a"]));
    assert_eq!(read(&sor, "a"), b"v1");

    ok(sor.run(["restore", "--from", "topic", "a"]));
    assert_eq!(read(&sor, "a"), b"v3");
}

#[test]
fn restore_missing_path_fails_without_recording_and_preserves_undo_target() {
    let sor = Sor::new("restore-missing-preserves-undo");
    two_save_history(&sor);
    write(&sor, "a", b"edited");
    ok(sor.run(["restore", "a"]));
    assert_eq!(read(&sor, "a"), b"two");

    let undo_before = inspect(&sor, |_, idx| idx.undo_target().map(|op| op.position));
    let ops_before = inspect(&sor, |_, idx| idx.ops().len());

    let out = sor.run(["restore", "does-not-exist.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: does-not-exist.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), ops_before);
    assert_eq!(
        inspect(&sor, |_, idx| idx.undo_target().map(|op| op.position)),
        undo_before
    );

    // `ord undo` still undoes the real `restore a` rather than a no-op restore.
    ok(sor.run(["undo"]));
    assert_eq!(read(&sor, "a"), b"edited");
}

#[test]
fn restore_missing_path_fails_on_case_insensitive_repo_without_recording() {
    let sor = Sor::new("restore-missing-case-insensitive");
    two_save_history(&sor);
    set_case_insensitive(&sor, true);
    let ops_before = inspect(&sor, |_, idx| idx.ops().len());

    let out = sor.run(["restore", "missing.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: missing.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(inspect(&sor, |_, idx| idx.ops().len()), ops_before);
}

#[test]
fn restore_multi_path_with_missing_is_atomic() {
    let sor = Sor::new("restore-multi-path-missing");
    two_save_history(&sor);
    write(&sor, "a", b"dirty");
    let restore_count_before = inspect(&sor, |_, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::RESTORE)
            .count()
    });

    let out = sor.run(["restore", "a", "missing.txt"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("path not found: missing.txt"),
        "stderr: {stderr}"
    );
    assert_eq!(read(&sor, "a"), b"dirty");
    assert_eq!(
        inspect(&sor, |_, idx| {
            idx.ops()
                .iter()
                .filter(|op| op.op_type == op_type::RESTORE)
                .count()
        }),
        restore_count_before
    );
}

#[test]
fn restore_dot_restores_all_paths() {
    let sor = Sor::new("restore-dot");
    two_save_history(&sor);
    write(&sor, "a", b"dirty");
    let out = ok(sor.run(["restore", "."]));
    assert_eq!(stdout(&out), "restored .\n");
    assert_eq!(read(&sor, "a"), b"two");
}
