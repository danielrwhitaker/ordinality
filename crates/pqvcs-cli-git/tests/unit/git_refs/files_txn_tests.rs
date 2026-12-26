#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use pqvcs_kernel::git::{HeadState, ObjectFormat};

use super::{commit_file, git_ok, init_scratch, test_config};
#[cfg(not(windows))]
use pqvcs_cli_git::git::binary::test_support::shell_quote;
use pqvcs_cli_git::git::binary::test_support::{fake_git, EnvGuard, TestDir};
use pqvcs_cli_git::git::binary::{find_on_path, Git};
use pqvcs_cli_git::git::config::RefStorage;
use pqvcs_cli_git::git::refs::barriers::file_sync_log;
use pqvcs_cli_git::git::refs::{read_state, transaction, HeadUpdate, RefError, RefUpdate};

#[cfg(windows)]
fn batch_path(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| text.clone(), str::to_owned)
}

fn logging_git_wrapper(bin_dir: &Path, log_path: &Path) -> std::path::PathBuf {
    let real_git = find_on_path().unwrap();
    #[cfg(not(windows))]
    let unix = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
        shell_quote(log_path),
        shell_quote(&real_git),
    );
    #[cfg(not(windows))]
    let windows = String::new();
    #[cfg(windows)]
    let unix = String::new();
    #[cfg(windows)]
    let windows = format!(
        "@echo off\r\necho %* >> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
        batch_path(log_path),
        batch_path(&real_git),
    );
    fake_git(bin_dir, "git-wrap", &unix, &windows)
}

#[test]
fn ignorecase_non_colliding_update_and_head_runs_in_process_without_git() {
    let scratch = init_scratch("files-txn-ignorecase-inproc");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);

    let bin_dir = TestDir::new_executable("files-txn-ic-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg.ignorecase = true;

    fs::write(&log_path, "").unwrap();
    let updates = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    transaction(&cfg, &git, &updates, Some(&head), "ic save").unwrap();

    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "non-colliding ignorecase update must not spawn git; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.refs.get(b"refs/heads/main".as_slice()), Some(&first));
    let head_log = fs::read_to_string(git.git_dir().join("logs/HEAD")).unwrap();
    assert!(head_log.contains("ord: ic save"));
    let ref_log = fs::read_to_string(git.git_dir().join("logs/refs/heads/main")).unwrap();
    assert!(ref_log.contains("ord: ic save"));

    // Create a new non-colliding branch and switch HEAD in process.
    fs::write(&log_path, "").unwrap();
    let create_and_switch = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let switch_head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/topic".to_vec()),
    };
    transaction(
        &cfg,
        &git,
        &create_and_switch,
        Some(&switch_head),
        "ic switch",
    )
    .unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "non-colliding ignorecase branch create + switch must not spawn git; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        state.head,
        HeadState::Attached(b"refs/heads/topic".to_vec())
    );
    assert_eq!(
        state.refs.get(b"refs/heads/topic".as_slice()),
        Some(&second)
    );
}

#[test]
fn linked_worktree_transaction_and_barriers_run_in_process_for_both_ignorecase_modes() {
    for ignorecase in [false, true] {
        let label = if ignorecase {
            "files-txn-wt-ic"
        } else {
            "files-txn-wt-cs"
        };
        let scratch = init_scratch(label);
        let first = commit_file(&scratch, "a.txt", "first");
        git_ok(&scratch, &["checkout", "-q", "-b", "feat"]);
        let second = commit_file(&scratch, "b.txt", "second");
        git_ok(&scratch, &["checkout", "-q", "main"]);
        if ignorecase {
            git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);
        }

        let wt_dir = scratch.work.parent().unwrap().join(format!("{label}-wt"));
        git_ok(
            &scratch,
            &["worktree", "add", "-q", wt_dir.to_str().unwrap(), "feat"],
        );

        let bin_dir = TestDir::new_executable(label);
        let log_path = bin_dir.path().join("git-spawns.log");
        let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);

        let git = Git::find(&wt_dir).unwrap();
        assert_ne!(git.git_dir(), git.common_dir());
        let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        cfg.ignorecase = ignorecase;

        fs::write(&log_path, "").unwrap();
        file_sync_log::take();
        let updates = [RefUpdate {
            name: b"refs/heads/feat".to_vec(),
            new: Some(first.clone()),
            old: Some(second.clone()),
        }];
        let head = HeadUpdate {
            old: HeadState::Attached(b"refs/heads/feat".to_vec()),
            new: HeadState::Attached(b"refs/heads/feat".to_vec()),
        };
        transaction(&cfg, &git, &updates, Some(&head), "wt save").unwrap();

        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "linked worktree (ignorecase={ignorecase}) must not spawn git; got:\n{logged}"
        );
        let synced = file_sync_log::take();
        let common_feat = git.common_dir().join("refs/heads/feat");
        let wt_head = git.git_dir().join("HEAD");
        assert!(
            synced.contains(&common_feat),
            "common_dir loose ref must be synced in linked worktree: {synced:?}"
        );
        assert!(
            synced.contains(&wt_head),
            "git_dir HEAD must be synced in linked worktree: {synced:?}"
        );
        assert!(
            !git.git_dir().join("refs/heads/feat").exists(),
            "shared branch ref must not be written inside worktree git_dir"
        );
        assert_eq!(
            fs::read_to_string(&common_feat).unwrap().trim(),
            hex::encode(first.bytes())
        );
        let wt_head_log = fs::read_to_string(git.git_dir().join("logs/HEAD")).unwrap();
        assert!(wt_head_log.contains("ord: wt save"));
        let common_ref_log =
            fs::read_to_string(git.common_dir().join("logs/refs/heads/feat")).unwrap();
        assert!(common_ref_log.contains("ord: wt save"));

        // Detach HEAD in linked worktree without affecting main repo HEAD.
        fs::write(&log_path, "").unwrap();
        let detach = HeadUpdate {
            old: HeadState::Attached(b"refs/heads/feat".to_vec()),
            new: HeadState::Detached(first.clone()),
        };
        transaction(&cfg, &git, &[], Some(&detach), "wt detach").unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "linked worktree HEAD detach must not spawn git; got:\n{logged}"
        );
        assert_eq!(
            fs::read_to_string(&wt_head).unwrap().trim(),
            hex::encode(first.bytes())
        );
        assert_eq!(
            fs::read_to_string(git.common_dir().join("HEAD"))
                .unwrap()
                .trim(),
            "ref: refs/heads/main"
        );
    }
}

#[test]
fn loose_only_deletion_with_packed_refs_present_runs_in_process() {
    for ignorecase in [false, true] {
        let label = if ignorecase {
            "files-txn-loose-del-ic"
        } else {
            "files-txn-loose-del-cs"
        };
        let scratch = init_scratch(label);
        let first = commit_file(&scratch, "a.txt", "first");
        git_ok(&scratch, &["pack-refs", "--all"]);
        assert!(scratch.git_dir().join("packed-refs").is_file());

        // Create a loose-only branch after packing.
        git_ok(
            &scratch,
            &["branch", "loose-only", &hex::encode(first.bytes())],
        );
        let loose_path = scratch.git_dir().join("refs/heads/loose-only");
        assert!(loose_path.is_file());
        let packed_before = fs::read_to_string(scratch.git_dir().join("packed-refs")).unwrap();
        assert!(!packed_before.contains("refs/heads/loose-only"));

        let bin_dir = TestDir::new_executable(label);
        let log_path = bin_dir.path().join("git-spawns.log");
        let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);

        let git = Git::find(&scratch.work).unwrap();
        let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        cfg.ignorecase = ignorecase;

        fs::write(&log_path, "").unwrap();
        let delete = [RefUpdate {
            name: b"refs/heads/loose-only".to_vec(),
            new: None,
            old: Some(first.clone()),
        }];
        transaction(&cfg, &git, &delete, None, "delete loose").unwrap();

        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "loose-only deletion with packed-refs (ignorecase={ignorecase}) must not spawn git; got:\n{logged}"
        );
        assert!(!loose_path.exists());
        assert!(!scratch
            .git_dir()
            .join("logs/refs/heads/loose-only")
            .exists());
        let packed_after = fs::read_to_string(scratch.git_dir().join("packed-refs")).unwrap();
        assert_eq!(packed_after, packed_before);
    }
}

#[test]
fn packed_ref_deletion_falls_back_to_git() {
    let scratch = init_scratch("files-txn-packed-del-fallback");
    let first = commit_file(&scratch, "a.txt", "first");
    git_ok(
        &scratch,
        &["branch", "packed-branch", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(scratch.git_dir().join("packed-refs").is_file());
    assert!(!scratch.git_dir().join("refs/heads/packed-branch").exists());

    let bin_dir = TestDir::new_executable("files-txn-packed-del-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    fs::write(&log_path, "").unwrap();
    let delete = [RefUpdate {
        name: b"refs/heads/packed-branch".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "delete packed").unwrap();

    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "deleting a packed ref must fall back to git update-ref; got:\n{logged}"
    );
    let state = read_state(git.git_dir(), &cfg, &git).unwrap();
    assert!(!state
        .refs
        .contains_key(b"refs/heads/packed-branch".as_slice()));
}

#[test]
fn ignorecase_case_collisions_and_mixed_case_head_fall_back_to_git() {
    let scratch = init_scratch("files-txn-ic-fallbacks");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);

    // Create a packed ref with mixed case `refs/heads/PackedCase`.
    git_ok(
        &scratch,
        &["branch", "PackedCase", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Create a loose ref with mixed case `refs/heads/LooseCase`.
    git_ok(
        &scratch,
        &["branch", "LooseCase", &hex::encode(first.bytes())],
    );

    let bin_dir = TestDir::new_executable("files-txn-ic-fb-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg.ignorecase = true;

    // 1. Two updates sharing a folded key in a single transaction -> fallback to Git.
    fs::write(&log_path, "").unwrap();
    let dup_folded = [
        RefUpdate {
            name: b"refs/heads/DupFold".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/dupfold".to_vec(),
            new: Some(second.clone()),
            old: None,
        },
    ];
    let _ = transaction(&cfg, &git, &dup_folded, None, "dup folded");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "duplicate folded keys must fall back to git update-ref; got:\n{logged}"
    );

    // 2. Loose ref exists with different on-disk casing -> fallback to Git.
    fs::write(&log_path, "").unwrap();
    let loose_collision = [RefUpdate {
        name: b"refs/heads/loosecase".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let _ = transaction(&cfg, &git, &loose_collision, None, "loose case collision");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "differently-cased loose ref must fall back to git update-ref; got:\n{logged}"
    );

    // 3. Differently-cased entry in packed-refs -> fallback to Git.
    fs::write(&log_path, "").unwrap();
    let packed_collision = [RefUpdate {
        name: b"refs/heads/packedcase".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let _ = transaction(&cfg, &git, &packed_collision, None, "packed case collision");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("update-ref"),
        "differently-cased packed ref must fall back to git update-ref; got:\n{logged}"
    );

    // 4. Mixed-case HEAD spelling relative to head.old -> fallback to Git.
    fs::write(git.git_dir().join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    fs::write(&log_path, "").unwrap();
    let mixed_head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    let res = transaction(&cfg, &git, &[], Some(&mixed_head), "mixed head");
    assert!(
        res.is_ok() || matches!(res, Err(RefError::Moved)),
        "unexpected error on mixed-case HEAD: {res:?}"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains("symbolic-ref") || logged.contains("update-ref"),
        "mixed-case HEAD must fall back to git; got:\n{logged}"
    );
}
