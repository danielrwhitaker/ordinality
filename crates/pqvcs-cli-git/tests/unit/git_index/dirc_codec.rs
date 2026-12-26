//! Roundtrip, spawn-regression, and fallback tests for the in-process DIRC
//! v2/v3 index codec.

use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::Path;

use pqvcs_kernel::git::ObjectFormat;
#[cfg(unix)]
use pqvcs_kernel::git::{git_index_checksum, GitObjectType};

use super::*;
#[cfg(unix)]
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
use pqvcs_cli_git::git::index::dirc;
#[cfg(unix)]
use pqvcs_cli_git::git::index::{
    capture_staged_once_in_session, reset_to_head_in_session, IndexSession,
};
#[cfg(unix)]
use pqvcs_cli_git::git::objects::CatFile;

fn init_scratch_format(name: &str, format: ObjectFormat) -> Option<Scratch> {
    let scratch = Scratch::new(name);
    let format_arg = match format {
        ObjectFormat::Sha1 => "--object-format=sha1",
        ObjectFormat::Sha256 => "--object-format=sha256",
    };
    let init = run_git(
        &scratch,
        &["init", "--quiet", "--template=", format_arg, "-b", "main"],
    );
    if !init.status.success() {
        eprintln!("skipping Git-dependent {format:?} index test: {init:?}");
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    Some(scratch)
}

fn config_for_format(format: ObjectFormat) -> GitConfig {
    let mut cfg = test_config(false);
    cfg.object_format = format;
    cfg
}

fn commit_path_bytes(scratch: &Scratch, rel: &str, bytes: &[u8]) {
    let target = scratch.work.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&target, bytes).unwrap();
    git_ok(scratch, &["add", "--", rel]);
    git_ok(scratch, &["commit", "--quiet", "-m", rel]);
}

/// Strips any extensions (such as `TREE`) from a DIRC v2/v3 index buffer and
/// recomputes the trailing checksum so we can test pure hierarchical hashing.
fn strip_extensions(format: ObjectFormat, buf: &[u8]) -> Vec<u8> {
    let parsed = dirc::parse_dirc(format, buf).expect("valid DIRC v2/v3 index");
    let entries: Vec<dirc::DircEntry> = parsed
        .entries
        .iter()
        .map(|entry| dirc::DircEntry {
            stat: entry.stat,
            mode: entry.mode,
            oid: entry.oid.to_vec(),
            path: entry.path.to_vec(),
        })
        .collect();
    dirc::serialize_dirc(format, &entries).expect("serialize stripped DIRC")
}

fn status_tracked(scratch: &Scratch) -> String {
    output_text(&git_ok(
        scratch,
        &["status", "--porcelain", "--untracked-files=no"],
    ))
}

fn verify_roundtrip_for_format(format: ObjectFormat, name: &str) {
    let Some(scratch) = init_scratch_format(name, format) else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    commit_path_bytes(&scratch, "root.txt", b"root content\n");
    commit_path_bytes(&scratch, "dir/sub/nested.txt", b"nested\n");
    commit_path_bytes(&scratch, "dir-dash/file.txt", b"dash ordering\n");
    commit_path_bytes(&scratch, "dir0/file.txt", b"digit ordering\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let exec_path = scratch.work.join("bin/run.sh");
        fs::create_dir_all(exec_path.parent().unwrap()).unwrap();
        fs::write(&exec_path, b"#!/bin/sh\necho ok\n").unwrap();
        let mut perms = fs::metadata(&exec_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&exec_path, perms).unwrap();
        symlink("root.txt", scratch.work.join("link.txt")).unwrap();
        git_ok(&scratch, &["add", "bin/run.sh", "link.txt"]);
        git_ok(&scratch, &["commit", "--quiet", "-m", "exec-and-symlink"]);
    }

    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    // 1. Compare in-process staged tree ID (with TREE extension and without)
    // against `git write-tree`.
    let raw_index = fs::read(scratch.git_dir().join("index")).unwrap();
    let parsed_with_ext = dirc::parse_dirc(format, &raw_index).expect("parse DIRC with ext");
    assert_eq!(
        dirc::compute_staged_tree(&parsed_with_ext),
        Some(first_tree.clone()),
        "in-process staged tree with TREE extension must match git write-tree ({format:?})"
    );

    let stripped = strip_extensions(format, &raw_index);
    let parsed_no_ext = dirc::parse_dirc(format, &stripped).expect("parse DIRC without ext");
    assert!(parsed_no_ext.tree_extension.is_none());
    assert_eq!(
        dirc::compute_staged_tree(&parsed_no_ext),
        Some(first_tree.clone()),
        "in-process hierarchical tree hash must match git write-tree ({format:?})"
    );
    assert_eq!(
        write_tree(&scratch),
        first_tree,
        "git write-tree sanity check ({format:?})"
    );

    // 2. Make a second commit modifying one file and adding another, rewind
    // the index to first_head, then compare in-process reset against Git.
    commit_path_bytes(&scratch, "root.txt", b"updated root\n");
    commit_path_bytes(&scratch, "added/new.txt", b"brand new\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let cfg = config_for_format(format);
    let outcome = reset_with(
        &git,
        &cfg,
        &ResetTarget::Commit(second_head.clone()),
        &expected,
        ResetPlan::Fresh,
        Some(&second_tree),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    // Verify no stale TREE or REUC extensions were written by in-process reset
    // (must be checked before `git status` or `git write-tree` rewrites the index).
    let reset_bytes = fs::read(scratch.git_dir().join("index")).unwrap();
    let parsed_reset = dirc::parse_dirc(format, &reset_bytes).expect("parse reset index");
    assert!(
        parsed_reset.tree_extension.is_none(),
        "in-process reset must not emit stale TREE extension"
    );

    assert_eq!(
        status_tracked(&scratch),
        "",
        "git status must be clean after in-process reset ({format:?})"
    );
    assert_eq!(
        write_tree(&scratch),
        second_tree,
        "reset index tree must match target commit tree ({format:?})"
    );

    // Compare entry list (mode, oid, path) with a fresh `git read-tree --reset`.
    let in_process_ls = output_text(&git_ok(&scratch, &["ls-files", "--stage"]));
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second_head.bytes())],
    );
    let git_ls = output_text(&git_ok(&scratch, &["ls-files", "--stage"]));
    assert_eq!(
        in_process_ls, git_ls,
        "in-process reset entries must match git read-tree --reset ({format:?})"
    );
}

#[test]
fn dirc_roundtrip_matches_git_for_sha1_and_sha256() {
    verify_roundtrip_for_format(ObjectFormat::Sha1, "dirc-roundtrip-sha1");
    verify_roundtrip_for_format(ObjectFormat::Sha256, "dirc-roundtrip-sha256");
}

#[cfg(unix)]
#[test]
fn standard_save_capture_and_reset_spawn_no_write_tree_or_read_tree() {
    let Some(scratch) = init_scratch("dirc-no-spawns") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"v1\n");
    commit_path_bytes(&scratch, "sub/b.txt", b"unchanged\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    commit_path_bytes(&scratch, "a.txt", b"v2\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    // Put index at first_head (simulating HEAD moving to second_head during ord save)
    // with no .ord/git/last-index-state cache yet (initial save).
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    git_ok(&scratch, &["status", "--porcelain"]);

    let log = scratch.root.join("save-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let cfg = test_config(false);
    let mut session = IndexSession::new();
    let mut cat_file: Option<CatFile> = None;

    let captured = match capture_staged_once_in_session(
        &mut session,
        &git,
        Some(&first_tree),
        Some(&second_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(captured) => captured,
        other => panic!("expected clean capture, got {other:?}"),
    };
    assert_eq!(captured.staged, first_tree);

    let reset = reset_to_head_in_session(
        &mut session,
        &git,
        &cfg,
        &ResetTarget::Commit(second_head.clone()),
        &captured.snapshot,
        Some(&second_tree),
        &mut cat_file,
    )
    .unwrap();
    assert_eq!(reset, ResetOutcome::Updated);
    drop(cat_file);

    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !spawns.contains("write-tree"),
        "standard capture must not spawn git write-tree: {spawns}"
    );
    assert!(
        !spawns.contains("read-tree"),
        "standard reset must not spawn git read-tree: {spawns}"
    );
    assert!(
        !spawns.contains("update-index"),
        "standard reset must not spawn git update-index: {spawns}"
    );
    assert_eq!(status_tracked(&scratch), "");

    // Second save after `git status` touches nothing or refreshes stats:
    // still zero write-tree / read-tree / update-index spawns.
    commit_path_bytes(&scratch, "a.txt", b"v3\n");
    let third_head = head_id(&scratch);
    let third_tree = head_tree(&scratch);
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second_head.bytes())],
    );
    let _ = fs::remove_file(&log);

    let mut session2 = IndexSession::new();
    let mut cat_file2: Option<CatFile> = None;
    let captured2 = match capture_staged_once_in_session(
        &mut session2,
        &git,
        Some(&second_tree),
        Some(&third_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(captured) => captured,
        other => panic!("expected clean capture on second save, got {other:?}"),
    };
    let reset2 = reset_to_head_in_session(
        &mut session2,
        &git,
        &cfg,
        &ResetTarget::Commit(third_head),
        &captured2.snapshot,
        Some(&third_tree),
        &mut cat_file2,
    )
    .unwrap();
    assert_eq!(reset2, ResetOutcome::Updated);
    drop(cat_file2);

    let spawns2 = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !spawns2.contains("write-tree"),
        "subsequent capture must not spawn git write-tree: {spawns2}"
    );
    assert!(
        !spawns2.contains("read-tree"),
        "subsequent reset must not spawn git read-tree: {spawns2}"
    );
    assert!(
        !spawns2.contains("update-index"),
        "subsequent reset must not spawn git update-index: {spawns2}"
    );
    assert_eq!(status_tracked(&scratch), "");
}

#[cfg(unix)]
#[test]
fn reset_empty_target_runs_in_process_without_git_spawns() {
    let Some(scratch) = init_scratch("dirc-reset-empty") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"hello\n");

    let log = scratch.root.join("empty-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let empty_id = empty_tree(ObjectFormat::Sha1);
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Empty,
        &expected,
        ResetPlan::Fresh,
        Some(&empty_id),
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);

    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.trim().is_empty(),
        "ResetTarget::Empty must spawn no git subprocesses: {spawns}"
    );
    assert_eq!(output_text(&git_ok(&scratch, &["ls-files"])), "");

    let index_bytes = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(index_bytes.len(), 32);
    assert_eq!(
        index_bytes.get(0..12),
        Some(b"DIRC\0\0\0\x02\0\0\0\0".as_slice())
    );
    assert_eq!(
        git_index_checksum(ObjectFormat::Sha1, index_bytes.get(0..12).unwrap()).as_slice(),
        index_bytes.get(12..32).unwrap()
    );
}

#[cfg(unix)]
#[test]
fn rescue_falls_back_to_write_tree_so_staged_tree_exists_in_git_odb() {
    let Some(scratch) = init_scratch("dirc-rescue-odb") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"base\n");
    let base_tree = head_tree(&scratch);

    // Stage an index-only edit without committing or running git write-tree.
    fs::write(scratch.work.join("a.txt"), b"staged-only\n").unwrap();
    git_ok(&scratch, &["add", "a.txt"]);

    let log = scratch.root.join("rescue-spawns.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let captured = match capture_staged_with(&git, Some(&base_tree), None, &FAST).unwrap() {
        CaptureOutcome::Rescue(captured) => captured,
        other => panic!("expected rescue, got {other:?}"),
    };
    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.contains("write-tree"),
        "rescue must fall back to git write-tree so ensure_rescue can read the tree: {spawns}"
    );
    let mut reader = CatFile::start_without_replacements(&git).unwrap();
    let (kind, _) = reader
        .read(&captured.staged)
        .unwrap()
        .expect("staged tree must be present in Git object store");
    assert_eq!(kind, GitObjectType::Tree);
}

#[cfg(unix)]
#[test]
fn non_standard_indexes_and_replacement_refs_fall_back_to_git() {
    let Some(scratch) = init_scratch("dirc-fallbacks") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"one\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);
    commit_path_bytes(&scratch, "a.txt", b"two\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    let log = scratch.root.join("fallback-all.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // 1. DIRC v4 falls back to git write-tree and git read-tree --reset.
    git_ok(&scratch, &["update-index", "--index-version", "4"]);
    let _ = fs::remove_file(&log);
    let cap_v4 = capture_staged_with(&git, Some(&second_tree), None, &FAST).unwrap();
    assert!(matches!(cap_v4, CaptureOutcome::Clean(_)));
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));

    // Reset back to DIRC v2 for subsequent cases.
    git_ok(&scratch, &["update-index", "--index-version", "2"]);

    // 2. Split-index ("link") falls back to git write-tree and git read-tree --reset.
    git_ok(&scratch, &["update-index", "--split-index"]);
    let _ = fs::remove_file(&log);
    let cap_split = capture_staged_with(&git, Some(&second_tree), None, &FAST).unwrap();
    assert!(matches!(cap_split, CaptureOutcome::Clean(_)));
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
    git_ok(&scratch, &["update-index", "--no-split-index"]);

    // 3. Intent-to-add (`git add -N`) falls back to git write-tree and read-tree.
    fs::write(scratch.work.join("ita.txt"), b"intent\n").unwrap();
    git_ok(&scratch, &["add", "-N", "ita.txt"]);
    let _ = fs::remove_file(&log);
    let cap_ita = capture_staged_with(&git, Some(&second_tree), None, &FAST).unwrap();
    assert!(matches!(cap_ita, CaptureOutcome::Clean(_)));
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
    let _ = fs::remove_file(scratch.work.join("ita.txt"));

    // 4. Replacement refs fall back to git read-tree --reset.
    git_ok(
        &scratch,
        &[
            "replace",
            &hex::encode(second_head.bytes()),
            &hex::encode(first_head.bytes()),
        ],
    );
    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
    // Because `second_head` was replaced by `first_head`, `read-tree` installed `first_tree`.
    assert_eq!(write_tree(&scratch), first_tree);
    let replace_dir = scratch.git_dir().join("refs").join("replace");
    let _ = fs::remove_dir_all(Path::new(&replace_dir));

    // 5. Non-zero merge stage entries fall back to git write-tree and read-tree.
    let blob_id = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a.txt"]));
    let stage_info = format!("100644 {blob_id} 2\ta.txt\n");
    let mut update = Command::new("git");
    update
        .current_dir(&scratch.work)
        .args(["update-index", "--index-info"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    isolate(&mut update, &scratch);
    let mut child = update.spawn().unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stage_info.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");

    let _ = fs::remove_file(&log);
    let cap_stage = capture_staged_with(&git, Some(&second_tree), None, &FAST);
    assert!(
        cap_stage.is_err(),
        "unmerged stage-2 index must fail via git write-tree fallback: {cap_stage:?}"
    );
    assert!(fs::read_to_string(&log).unwrap().contains("write-tree"));

    let _ = fs::remove_file(&log);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &test_config(false),
            &ResetTarget::Commit(second_head),
            &expected,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    assert!(fs::read_to_string(&log).unwrap().contains("read-tree"));
}

#[test]
fn pruned_dual_tree_rebuild_matches_full_rebuild_byte_for_byte() {
    let Some(scratch) = init_scratch("dirc-dual-tree-eq") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // Seed with prefix-adjacent directory names and nested trees.
    commit_path_bytes(&scratch, "root.txt", b"root-v1\n");
    commit_path_bytes(&scratch, "dir-dash/a.txt", b"dash\n");
    commit_path_bytes(&scratch, "dir/sub/nested.txt", b"nested-v1\n");
    commit_path_bytes(&scratch, "dir/keep.txt", b"keep\n");
    commit_path_bytes(&scratch, "dir0/b.txt", b"digit\n");
    commit_path_bytes(&scratch, "sibling/one.txt", b"one\n");
    commit_path_bytes(&scratch, "sibling/two.txt", b"two\n");
    commit_path_bytes(&scratch, "to_delete/bye.txt", b"bye\n");
    commit_path_bytes(&scratch, "file_to_dir", b"was-a-file\n");
    commit_path_bytes(&scratch, "dir_to_file/inner.txt", b"was-a-dir\n");

    let assert_pruned_matches_full = |prior_head: &pqvcs_kernel::git::GitId,
                                      prior_tree: &pqvcs_kernel::git::GitId,
                                      target_head: &pqvcs_kernel::git::GitId,
                                      target_tree: &pqvcs_kernel::git::GitId,
                                      label: &str| {
        git_ok(
            &scratch,
            &["read-tree", "--reset", &hex::encode(prior_head.bytes())],
        );
        git_ok(&scratch, &["update-index", "-q", "--refresh"]);
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        let target = ResetTarget::Commit(target_head.clone());

        let mut pruned_cat = None;
        let pruned = dirc::build_replacement_index(
            &git,
            ObjectFormat::Sha1,
            &target,
            &expected,
            Some(prior_tree),
            Some(target_tree),
            &mut pruned_cat,
        )
        .unwrap_or_else(|| panic!("pruned rebuild failed for {label}"));

        let mut full_cat = None;
        let full = dirc::build_replacement_index(
            &git,
            ObjectFormat::Sha1,
            &target,
            &expected,
            None,
            Some(target_tree),
            &mut full_cat,
        )
        .unwrap_or_else(|| panic!("full rebuild failed for {label}"));

        assert_eq!(
            pruned, full,
            "pruned dual-tree DIRC bytes must equal full-walk bytes for {label}"
        );
    };

    // 1. Unchanged root tree skips all Git object reads and matches full walk.
    let h0 = head_id(&scratch);
    let t0 = head_tree(&scratch);
    #[cfg(debug_assertions)]
    let _ = dirc::take_dirc_object_read_count();
    assert_pruned_matches_full(&h0, &t0, &h0, &t0, "unchanged root tree");
    // Verify the pruned call itself performs 0 object reads on identical root.
    {
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        let target = ResetTarget::Commit(h0.clone());
        let mut cat = None;
        #[cfg(debug_assertions)]
        let _ = dirc::take_dirc_object_read_count();
        let _ = dirc::build_replacement_index(
            &git,
            ObjectFormat::Sha1,
            &target,
            &expected,
            Some(&t0),
            Some(&t0),
            &mut cat,
        )
        .expect("unchanged root fast path");
        #[cfg(debug_assertions)]
        assert_eq!(
            dirc::take_dirc_object_read_count(),
            0,
            "unchanged root tree must perform zero Git object reads"
        );
    }

    // 2. Single-file edit in a nested directory.
    commit_path_bytes(&scratch, "dir/sub/nested.txt", b"nested-v2\n");
    let h1 = head_id(&scratch);
    let t1 = head_tree(&scratch);
    assert_pruned_matches_full(&h0, &t0, &h1, &t1, "single-file edit");

    // 3. File addition and directory deletion.
    fs::remove_dir_all(scratch.work.join("to_delete")).unwrap();
    git_ok(&scratch, &["rm", "-q", "-r", "to_delete"]);
    commit_path_bytes(&scratch, "added_dir/new.txt", b"added\n");
    let h2 = head_id(&scratch);
    let t2 = head_tree(&scratch);
    assert_pruned_matches_full(&h1, &t1, &h2, &t2, "addition and deletion");

    // 4. File rename across directories.
    git_ok(&scratch, &["mv", "sibling/one.txt", "dir0/renamed.txt"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "rename"]);
    let h3 = head_id(&scratch);
    let t3 = head_tree(&scratch);
    assert_pruned_matches_full(&h2, &t2, &h3, &t3, "cross-dir rename");

    // 5. Mode change (100644 -> 100755) on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch.work.join("root.txt");
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        git_ok(&scratch, &["add", "root.txt"]);
        git_ok(&scratch, &["commit", "--quiet", "-m", "chmod 755"]);
        let h_mode = head_id(&scratch);
        let t_mode = head_tree(&scratch);
        assert_pruned_matches_full(&h3, &t3, &h_mode, &t_mode, "mode change");
    }
    let h_pre_replace = head_id(&scratch);
    let t_pre_replace = head_tree(&scratch);

    // 6. File-to-directory and directory-to-file replacements.
    fs::remove_file(scratch.work.join("file_to_dir")).unwrap();
    fs::create_dir_all(scratch.work.join("file_to_dir")).unwrap();
    fs::write(scratch.work.join("file_to_dir/child.txt"), b"now-a-dir\n").unwrap();
    fs::remove_dir_all(scratch.work.join("dir_to_file")).unwrap();
    fs::write(scratch.work.join("dir_to_file"), b"now-a-file\n").unwrap();
    git_ok(&scratch, &["add", "-A"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "dir-file-swap"]);
    let h_replace = head_id(&scratch);
    let t_replace = head_tree(&scratch);
    assert_pruned_matches_full(
        &h_pre_replace,
        &t_pre_replace,
        &h_replace,
        &t_replace,
        "file-to-dir and dir-to-file replacement",
    );

    // 7. Non-clean flags (assume-valid / skip-worktree) in an unchanged subtree
    // must not blindly reuse cached stat metadata.
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(h_pre_replace.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    git_ok(
        &scratch,
        &["update-index", "--assume-unchanged", "dir-dash/a.txt"],
    );
    let expected_flagged = snapshot_index(&scratch.git_dir()).unwrap();
    let target = ResetTarget::Commit(h_replace.clone());
    let mut pruned_cat = None;
    let pruned_flagged = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_flagged,
        Some(&t_pre_replace),
        Some(&t_replace),
        &mut pruned_cat,
    )
    .expect("pruned rebuild with assume-valid");
    let mut full_cat = None;
    let full_flagged = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_flagged,
        None,
        Some(&t_replace),
        &mut full_cat,
    )
    .expect("full rebuild with assume-valid");
    assert_eq!(
        pruned_flagged, full_flagged,
        "non-clean flags in unchanged subtree must produce identical DIRC bytes to full walk"
    );
    let parsed_flagged = dirc::parse_dirc(ObjectFormat::Sha1, &pruned_flagged).unwrap();
    let flagged_entry = parsed_flagged
        .entries
        .iter()
        .find(|e| e.path == b"dir-dash/a.txt")
        .expect("dir-dash/a.txt entry present");
    assert_eq!(
        flagged_entry.stat,
        dirc::StatFields::default(),
        "assume-valid entry stat metadata must be zeroed rather than blindly reused"
    );
}

#[cfg(debug_assertions)]
#[test]
fn single_file_rebuild_prunes_unchanged_sibling_subtrees_and_uses_single_open_loose_reads() {
    let Some(scratch) = init_scratch("dirc-prune-count") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // Create 20 sibling directories plus one nested target directory.
    for i in 0..20 {
        let dir = scratch.work.join(format!("sib_{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("sibling {i}\n")).unwrap();
    }
    fs::create_dir_all(scratch.work.join("changed/sub")).unwrap();
    fs::write(scratch.work.join("changed/sub/target.txt"), b"v1\n").unwrap();
    git_ok(&scratch, &["add", "-A"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "initial"]);
    let prior_head = head_id(&scratch);
    let prior_tree = head_tree(&scratch);

    // Edit one file inside changed/sub/target.txt (Git writes deflate-compressed loose trees).
    commit_path_bytes(&scratch, "changed/sub/target.txt", b"v2\n");
    let target_head = head_id(&scratch);
    let target_tree = head_tree(&scratch);

    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(prior_head.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let target = ResetTarget::Commit(target_head.clone());

    // 1. Loose deflate-compressed trees: only 6 tree reads (root, changed, changed/sub x2),
    // zero git cat-file --batch spawns, and byte-identical output to full walk.
    let _ = dirc::take_dirc_object_read_count();
    let _ = pqvcs_cli_git::git::objects::take_cat_file_starts();
    let mut pruned_cat = None;
    let pruned_loose = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected,
        Some(&prior_tree),
        Some(&target_tree),
        &mut pruned_cat,
    )
    .expect("pruned loose rebuild");
    let pruned_reads = dirc::take_dirc_object_read_count();
    let cat_starts = pqvcs_cli_git::git::objects::take_cat_file_starts();

    let mut full_cat = None;
    let full_loose = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected,
        None,
        Some(&target_tree),
        &mut full_cat,
    )
    .expect("full loose rebuild");
    let full_reads = dirc::take_dirc_object_read_count();

    assert_eq!(pruned_loose, full_loose);
    assert_eq!(
        pruned_reads, 6,
        "expected only 6 tree reads (root, changed, changed/sub for prior+target), got {pruned_reads}"
    );
    assert_eq!(
        full_reads, 23,
        "full walk sanity check: 1 root + 20 siblings + changed + changed/sub"
    );
    assert_eq!(
        cat_starts, 0,
        "deflate-compressed loose trees must inflate in-process without spawning git cat-file"
    );

    // 2. Packed repository (`git gc`): still only 6 tree reads instead of 23.
    git_ok(&scratch, &["gc", "--quiet"]);
    let _ = dirc::take_dirc_object_read_count();
    let mut packed_cat = None;
    let pruned_packed = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected,
        Some(&prior_tree),
        Some(&target_tree),
        &mut packed_cat,
    )
    .expect("pruned packed rebuild");
    let packed_reads = dirc::take_dirc_object_read_count();
    assert_eq!(pruned_packed, full_loose);
    assert_eq!(
        packed_reads, 6,
        "packed repo must still read only 6 changed ancestor trees, got {packed_reads}"
    );
}
