//! CLI examples for Git discovery, colocation and non-interference.

use std::env;
use std::fs;
use std::path::PathBuf;

use pqvcs_cli::ops::OpIndex;
use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::fixture::Hist;
pub(super) use pqvcs_cli_test_support::git::{git_ok, git_sync_ids, ok, ord_command, GitProbe};
use pqvcs_cli_test_support::OrdHarness;

mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::atomic_rename::rename_with_retry;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::history::{Change, View};
    use pqvcs_kernel::store::ObjectStore;

    use super::*;
    use pqvcs_cli_test_support::git::{colocated_repo, colocated_with_save_repo};
    use pqvcs_cli_test_support::git::{git_ignorecase, init_git};

    fn tree(path: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        fn visit(root: &Path, path: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
            let metadata = fs::symlink_metadata(path).unwrap();
            let name = path.strip_prefix(root).unwrap().to_owned();
            if metadata.is_dir() {
                entries.insert(name, None);
                for entry in fs::read_dir(path).unwrap() {
                    visit(root, &entry.unwrap().path(), entries);
                }
            } else {
                assert!(metadata.is_file(), "unexpected entry: {path:?}");
                entries.insert(name, Some(fs::read(path).unwrap()));
            }
        }
        let mut entries = BTreeMap::new();
        visit(path, path, &mut entries);
        entries
    }

    fn assert_colocated(ord: &OrdHarness) {
        let root = ord.work();
        assert!(root.join(".git/HEAD").is_file());
        assert_eq!(
            fs::read(root.join(".ord/git/config")).unwrap(),
            b"format = 1\nobject_format = sha1\n"
        );
        assert_eq!(
            git_ok(
                ord,
                &["--git-dir=.ord/.git", "rev-parse", "--is-bare-repository"],
            ),
            b"true\n"
        );
        assert!(git_ok(ord, &["--git-dir=.ord/.git", "for-each-ref"]).is_empty());
        assert!(fs::read_dir(root.join(".ord/git/no-hooks"))
            .unwrap()
            .next()
            .is_none());
        assert_eq!(
            fs::read_to_string(root.join(".git/info/exclude"))
                .unwrap()
                .lines()
                .filter(|line| *line == "/.ord/")
                .count(),
            1
        );
        let repo = Repo::open(&root, LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(git_sync_ids(&index).len(), 1, "expected the first sync");
        assert_eq!(index.ops().last().unwrap().op_type, op_type::GIT_EXPORT);
    }

    #[test]
    fn git_binary_meets_minimum_version() {
        pqvcs_cli_test_support::git::verify_git_version();
    }

    #[test]
    fn colocated_templates_pass_ord_verify() {
        let empty = colocated_repo("template-verify-empty");
        assert_colocated(&empty);
        ok(ord_command(&empty, &["verify"]));

        let saved = colocated_with_save_repo("template-verify-saved");
        ok(ord_command(&saved, &["verify"]));
        assert_eq!(fs::read(saved.work().join("note.txt")).unwrap(), b"first\n");
    }

    #[test]
    fn git_probe_executable_uses_disk_temp_storage() {
        let ord = OrdHarness::shared("colocate-probe-storage");
        let probe = GitProbe::new(&ord);
        assert!(
            probe.exe.starts_with(std::env::temp_dir()),
            "probe executable left system temp storage: {:?}",
            probe.exe
        );
    }

    #[test]
    fn init_colocates_with_an_existing_empty_git() {
        let ord = OrdHarness::shared("colocate-existing");
        init_git(&ord, "false");
        let exclude = ord.work().join(".git/info/exclude");
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        fs::write(&exclude, b"/local-only").unwrap();

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "colocate"]);
        assert_colocated(&ord);
        assert_eq!(fs::read(&exclude).unwrap(), b"/local-only\n/.ord/\n");
    }

    #[test]
    fn init_creates_git_by_default() {
        let ord = OrdHarness::shared("colocate-default");
        assert!(!ord.work().join(".git").exists());
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        assert_colocated(&ord);
    }

    #[test]
    fn no_git_opts_out_and_explicit_colocate_can_create_git() {
        let ord = OrdHarness::shared("colocate-opt-out");
        let probe = GitProbe::new(&ord);
        ok(probe.command(&ord, &["init", "--no-git"]));
        assert!(probe.starts().is_empty());
        for path in [".git", ".ord/.git", ".ord/git/config"] {
            assert!(!ord.work().join(path).exists(), "unexpected {path}");
        }
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "colocate"]);
        assert_colocated(&ord);
    }

    #[test]
    fn explicit_colocate_keeps_an_existing_exclude_line() {
        let ord = OrdHarness::shared("colocate-exclude");
        init_git(&ord, "false");
        let exclude = ord.work().join(".git/info/exclude");
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        let original = b"/.ord/\r\n/local-only\r\n";
        fs::write(&exclude, original).unwrap();

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init", "--no-git"]);
        assert!(!ord.work().join(".ord/git/config").exists());
        assert_eq!(fs::read(&exclude).unwrap(), original);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "colocate"]);
        assert_colocated(&ord);
        assert_eq!(fs::read(&exclude).unwrap(), original);
    }

    fn assert_refused(ord: &OrdHarness, reason: &str) {
        let dot_git = ord.work().join(".git");
        let before = tree(&dot_git);
        let out = pqvcs_cli_test_support::git::run_ord_in_process(ord, &["init"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(reason), "{stderr}");
        assert!(stderr.contains("ord init --no-git"), "{stderr}");
        assert!(!ord.work().join(".ord").exists());
        assert_eq!(tree(&dot_git), before);

        pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init", "--no-git"]);
        assert_eq!(tree(&dot_git), before);
        let out = pqvcs_cli_test_support::git::run_ord_in_process(ord, &["git", "colocate"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
        assert_eq!(tree(&dot_git), before);
        assert!(!ord.work().join(".ord/git/config").exists());
        assert!(!ord.work().join(".ord/.git").exists());
    }

    #[test]
    fn gitfile_is_refused_without_writing_git() {
        let ord = OrdHarness::shared("colocate-gitfile");
        git_ok(
            &ord,
            &["init", "-q", "--template=", "--separate-git-dir=../git-dir"],
        );
        let backing_git = ord.dir().join("git-dir");
        let before = tree(&backing_git);
        assert_refused(&ord, ".git is a file");
        assert_eq!(tree(&backing_git), before);
    }

    #[test]
    fn bare_repository_is_refused_without_writing_git() {
        let ord = OrdHarness::shared("colocate-bare");
        git_ok(&ord, &["init", "-q", "--bare", "--template=", ".git"]);
        assert_refused(&ord, "the Git repository is bare");
    }

    #[test]
    fn core_worktree_is_refused_without_writing_git() {
        let ord = OrdHarness::shared("colocate-worktree");
        init_git(&ord, "false");
        git_ok(&ord, &["config", "--local", "core.worktree", ".."]);
        assert_refused(&ord, "core.worktree");
    }

    #[test]
    fn existing_commits_are_colocated_instead_of_refused() {
        let ord = OrdHarness::shared("colocate-history-import");
        init_git(&ord, "false");
        git_ok(&ord, &["commit", "--allow-empty", "-qm", "Git history"]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        assert!(ord.work().join(".ord/git/config").exists());
    }

    // Task 6.1 replaces the one-way bridge's deliberate history refusal with import.
    #[test]
    fn init_imports_tips_without_boundary_parents_or_a_redundant_snapshot() {
        let ord = OrdHarness::shared("colocate-import-tips");
        init_git(&ord, "false");
        git_ok(&ord, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        fs::write(ord.work().join("note.txt"), b"matches HEAD\n").unwrap();
        git_ok(&ord, &["add", "note.txt"]);
        git_ok(&ord, &["commit", "-qm", "boundary"]);
        git_ok(&ord, &["commit", "--allow-empty", "-qm", "main tip"]);
        let main_git = git_ok(&ord, &["rev-parse", "HEAD"]);
        let main_git = std::str::from_utf8(&main_git).unwrap().trim();
        let side_git = git_ok(
            &ord,
            &[
                "commit-tree",
                "HEAD^{tree}",
                "-p",
                "HEAD^",
                "-m",
                "side tip",
            ],
        );
        let side_git = std::str::from_utf8(&side_git).unwrap().trim();
        git_ok(&ord, &["update-ref", "refs/heads/side", side_git]);

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert!(!index.ops().iter().any(|op| op.op_type == op_type::SNAPSHOT));
        assert_eq!(
            index
                .ops()
                .iter()
                .filter(|op| op.op_type == op_type::GIT_IMPORT)
                .count(),
            1
        );
        let sync_ids = git_sync_ids(&index);
        let sync = GitSyncRecord::decode(&repo.store().get(&sync_ids[0]).unwrap()).unwrap();
        assert_eq!(sync.commits.len(), 2);
        assert_eq!(sync.revisions.len(), 2);
        let view = View::decode(&repo.store().get(index.current_view().unwrap()).unwrap()).unwrap();
        for (branch, git_id) in [(b"main".as_slice(), main_git), (b"side", side_git)] {
            let revision = view.branch(branch).unwrap();
            let record = sync
                .commits
                .iter()
                .map(|id| GitCommitRecord::decode(&repo.store().get(id).unwrap()).unwrap())
                .find(|record| &record.revision == revision)
                .unwrap();
            assert_eq!(record.origin, Origin::Observed);
            assert_eq!(hex::encode(record.id.bytes()), git_id);
            let change = Change::decode(&repo.store().get(revision).unwrap()).unwrap();
            assert!(change.parents.is_empty(), "boundary parent was imported");
        }
        let main = view.branch(b"main").unwrap();
        let working = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        assert_eq!(working.parents.as_slice(), std::slice::from_ref(main));
        let parent = Change::decode(&repo.store().get(main).unwrap()).unwrap();
        assert_eq!(working.tree, parent.tree);
    }

    #[test]
    fn old_git_override_disables_colocation_with_one_warning() {
        let ord = OrdHarness::shared("colocate-old-git");
        let probe = GitProbe::new(&ord);
        let mut init = probe.command(&ord, &["init"]);
        init.env("TEST_GIT_MODE", "old")
            .env("PATH", env::var_os("PATH").unwrap());
        let out = ok(init);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.starts_with("initialized ord repository at "),
            "{stdout}"
        );
        assert!(
            stdout.contains("git colocation: off (git unavailable)\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains("next: ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\n"),
            "{stdout}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.matches("git older than 2.34").count(), 1, "{stderr}");
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        let starts = probe.starts();
        assert!(!starts.is_empty());
        assert!(starts.lines().all(|verb| verb == "version"), "{starts}");
        assert!(ord.work().join(".ord/oplog").is_file());
        assert!(!ord.work().join(".git").exists());
        assert!(!ord.work().join(".ord/git/config").exists());
    }

    #[test]
    fn missing_git_does_not_prevent_init_and_is_reported_once() {
        let ord = OrdHarness::shared("colocate-missing-git");
        let mut init = ord_command(&ord, &["init"]);
        init.env("ORD_GIT", ord.dir().join("missing-git"));
        let out = ok(init);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.starts_with("initialized ord repository at "),
            "{stdout}"
        );
        assert!(
            stdout.contains("git colocation: off (git unavailable)\n"),
            "{stdout}"
        );
        assert!(
            stdout.contains("next: ord status, ord save -m \"<message>\", ord agent -- <cmd>, ord proof create, ord verify\n"),
            "{stdout}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.matches("git not found").count(), 1, "{stderr}");
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        assert!(ord.work().join(".ord/oplog").is_file());
        assert!(!ord.work().join(".git").exists());
        assert!(!ord.work().join(".ord/git/config").exists());
    }

    #[test]
    fn git_children_do_not_inherit_repository_redirects_or_agent_key() {
        let ord = OrdHarness::shared("colocate-git-env");
        init_git(&ord, "false");
        let probe = GitProbe::new(&ord);
        let wrong_git = ord.dir().join("wrong-git");
        let wrong_index = ord.dir().join("wrong-index");
        let mut init = probe.command(&ord, &["init"]);
        init.env("TEST_GIT_MODE", "env")
            .env("GIT_DIR", &wrong_git)
            .env("GIT_INDEX_FILE", &wrong_index)
            .env("ORD_AGENT_KEY", "test sentinel, not a key");
        ok(init);
        let starts = probe.starts();
        assert!(starts.lines().any(|verb| verb == "config"), "{starts}");
        assert!(!starts.contains("environment leaked"), "{starts}");
        assert!(!wrong_git.exists());
        assert!(!wrong_index.exists());
        assert_colocated(&ord);
    }

    #[test]
    fn ownership_refusal_turns_the_bridge_off_before_config_or_ref_writes() {
        let ord = colocated_repo("colocate-unsafe-git");
        let probe = GitProbe::new(&ord);
        let dot_git = ord.work().join(".git");
        let before = tree(&dot_git);
        let mut save = probe.command(&ord, &["save", "--allow-empty"]);
        save.env("TEST_GIT_MODE", "unsafe");
        let out = ok(save);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.matches("detected dubious ownership").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("bridge is off"), "{stderr}");
        let starts = probe.starts();
        assert!(starts.lines().any(|verb| verb == "rev-parse"), "{starts}");
        assert!(
            starts
                .lines()
                .all(|verb| matches!(verb, "rev-parse" | "version")),
            "{starts}"
        );
        assert_eq!(tree(&dot_git), before);
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        assert_eq!(index.ops().last().unwrap().op_type, op_type::SAVE);
    }

    #[test]
    fn config_cache_is_reused_and_refreshed_when_git_config_changes() {
        let ord = OrdHarness::shared("colocate-cache");
        let probe = GitProbe::new(&ord);
        ok(probe.command(&ord, &["init"]));
        assert!(probe.starts().lines().any(|verb| verb == "config"));
        let ic = git_ignorecase(&ord);
        probe.clear();

        ok(probe.command(&ord, &["save", "--allow-empty", "-m", "cached config"]));
        let starts = probe.starts();
        assert!(!starts.lines().any(|verb| verb == "config"), "{starts}");
        assert!(ic || starts.is_empty(), "{starts}");
        assert_eq!(
            git_ok(&ord, &["log", "-1", "--format=%s"]),
            b"cached config\n"
        );
        probe.clear();

        git_ok(
            &ord,
            &["config", "--local", "user.name", "New Cache Identity"],
        );
        ok(probe.command(&ord, &["save", "--allow-empty", "-m", "fresh config"]));
        assert!(probe.starts().lines().any(|verb| verb == "config"));
        assert_eq!(
            git_ok(&ord, &["log", "-1", "--format=%an"]),
            b"New Cache Identity\n"
        );
    }

    #[test]
    fn version_cache_is_reused_during_a_later_export() {
        let ord = OrdHarness::shared("colocate-version-cache");
        let probe = GitProbe::new(&ord);
        ok(probe.command(&ord, &["init"]));
        assert!(probe.starts().lines().any(|verb| verb == "version"));
        let ic = git_ignorecase(&ord);
        probe.clear();
        ok(probe.command(&ord, &["save", "--allow-empty"]));
        let starts = probe.starts();
        assert!(!starts.lines().any(|verb| verb == "version"), "{starts}");
        assert!(ic || starts.is_empty(), "{starts}");
        assert!(!git_ok(&ord, &["rev-parse", "HEAD"]).is_empty());
    }

    #[test]
    fn read_only_commands_do_not_run_the_bridge_or_snapshot() {
        let ord = colocated_repo("colocate-read-only");
        fs::write(
            ord.work().join("unsnapshotted.txt"),
            "working-copy change\n",
        )
        .unwrap();
        let pending = ord.work().join(".ord/git/export-pending");
        fs::write(&pending, "unreadable to export recovery\n").unwrap();
        let oplog = ord.work().join(".ord/oplog");
        let before = fs::read(&oplog).unwrap();
        let probe = GitProbe::new(&ord);
        for verb in ["log", "who"] {
            ok(probe.command(&ord, &[verb]));
            assert_eq!(probe.starts(), "", "ord {verb} started Git");
            assert_eq!(fs::read(&oplog).unwrap(), before, "ord {verb}");
        }
        let verified = probe.command(&ord, &["verify"]).output().unwrap();
        assert!(
            probe.starts().is_empty(),
            "verify started Git: {verified:?}"
        );
        assert_eq!(fs::read(&oplog).unwrap(), before, "ord verify");
        assert_eq!(
            fs::read(&pending).unwrap(),
            b"unreadable to export recovery\n"
        );
    }

    #[test]
    fn verify_works_offline_on_a_colocated_repo_without_running_the_bridge() {
        let ord = colocated_repo("colocate-offline-verify");
        rename_with_retry(&ord.work().join(".git"), &ord.dir().join("offline-git")).unwrap();
        let probe = GitProbe::new(&ord);
        let oplog = ord.work().join(".ord/oplog");
        let before = fs::read(&oplog).unwrap();
        let out = probe.command(&ord, &["verify"]).output().unwrap();
        assert!(probe.starts().is_empty(), "verify started Git");
        assert_eq!(fs::read(&oplog).unwrap(), before);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    }

    #[test]
    fn bridge_does_not_run_hooks_or_rewrite_hooks_and_config() {
        let ord = OrdHarness::new_executable("colocate-hooks");
        init_git(&ord, "false");
        let dot_git = ord.work().join(".git");
        let hooks = dot_git.join("hooks");
        fs::create_dir_all(&hooks).unwrap();
        for name in ["post-commit", "reference-transaction"] {
            let hook = hooks.join(name);
            fs::write(&hook, format!("#!/bin/sh\necho ran > {name}-ran\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let before = tree(&hooks);
        let config = fs::read(dot_git.join("config")).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["save", "--allow-empty", "-m", "Bridge commit"],
        );
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(
            git_ok(&ord, &["log", "-1", "--format=%s"]),
            b"Bridge commit\n"
        );
        assert_eq!(tree(&hooks), before);
        assert_eq!(fs::read(dot_git.join("config")).unwrap(), config);
        for name in ["post-commit-ran", "reference-transaction-ran"] {
            assert!(!ord.work().join(name).exists(), "Bridge ran {name}");
        }

        git_ok(
            &ord,
            &["commit", "--allow-empty", "-qm", "Git hook control"],
        );
        for name in ["post-commit-ran", "reference-transaction-ran"] {
            assert!(ord.work().join(name).is_file(), "inactive hook: {name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn first_status_export_ignores_hooks_in_legacy_directory() {
        use std::os::unix::fs::PermissionsExt;

        let ord = OrdHarness::new_executable("colocate-legacy-hooks");
        let root = ord.work();
        init_git(&ord, "false");
        git_ok(&ord, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        {
            let mut hist = Hist::for_ord(&ord);
            hist.init_wc();
            fs::write(root.join("note.txt"), b"first export\n").unwrap();
            hist.save_worktree("First export");
            hist.close();
        }

        git_ok(&ord, &["init", "--bare", "-q", "--template=", ".ord/.git"]);
        fs::create_dir_all(root.join(".git/info")).unwrap();
        fs::write(root.join(".git/info/exclude"), b"/.ord/\n").unwrap();
        let hooks = root.join(".ord/git/no-hooks");
        fs::create_dir_all(&hooks).unwrap();
        fs::write(
            root.join(".ord/git/config"),
            b"format = 1\nobject_format = sha1\n",
        )
        .unwrap();
        {
            let repo = Repo::open(&root, LockMode::Read).unwrap();
            let (index, _) = OpIndex::open_read_only(&repo).unwrap();
            assert!(git_sync_ids(&index).is_empty());
        }
        assert!(git_ok(&ord, &["for-each-ref", "refs/heads/"]).is_empty());
        assert!(!root.join(".git/index").exists());

        let names = ["reference-transaction", "post-index-change"];
        for name in names {
            let hook = hooks.join(name);
            fs::write(
                &hook,
                format!("#!/bin/sh\n: > \"$TEST_HOOK_MARKERS/{name}\"\n"),
            )
            .unwrap();
            fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut command = ord_command(&ord, &["status"]);
        command.env("TEST_HOOK_MARKERS", ord.dir());
        ok(command);

        assert_eq!(
            git_ok(&ord, &["log", "-1", "--format=%s", "refs/heads/main"]),
            b"First export\n"
        );
        assert_eq!(git_ok(&ord, &["ls-files", "-z"]), b"note.txt\0");
        for name in names {
            assert!(!ord.dir().join(name).exists(), "Bridge ran {name}");
        }
    }

    #[test]
    fn git_clean_keeps_the_marker_and_operation_log() {
        let ord = OrdHarness::shared("colocate-clean");
        init_git(&ord, "false");
        let exclude = ord.work().join(".git/info/exclude");
        fs::create_dir_all(exclude.parent().unwrap()).unwrap();
        fs::write(exclude, b"/ignored/\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        let oplog = ord.work().join(".ord/oplog");
        let before = fs::read(&oplog).unwrap();

        for flag in ["-fdx", "-fdX"] {
            let ignored = ord.work().join("ignored");
            fs::create_dir(&ignored).unwrap();
            fs::write(ignored.join("throwaway"), "clean me\n").unwrap();
            git_ok(&ord, &["clean", flag]);
            assert!(
                !ignored.exists(),
                "git clean {flag} did not remove the control"
            );
            assert_eq!(fs::read(&oplog).unwrap(), before, "git clean {flag}");
            assert!(ord.work().join(".ord/.git/HEAD").is_file(), "{flag}");
        }
    }

    #[test]
    fn explicit_git_sync_retries_branch_deferred_by_merge() {
        let ord = colocated_with_save_repo("colocate-deferred-merge-sync");
        let base_tip = git_ok(&ord, &["rev-parse", "refs/heads/main"]);

        git_ok(&ord, &["checkout", "-q", "-b", "topic"]);
        git_ok(
            &ord,
            &["commit", "-q", "--allow-empty", "-m", "topic-empty"],
        );
        git_ok(&ord, &["checkout", "-q", "main"]);
        git_ok(&ord, &["merge", "--no-commit", "--no-ff", "topic"]);

        pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["save", "--allow-empty", "-m", "saved-during-merge"],
        );
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/main"]),
            base_tip,
            "checked-out main must not move during an in-progress Git merge"
        );

        git_ok(&ord, &["merge", "--abort"]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(
            git_ok(&ord, &["log", "-1", "--format=%s", "refs/heads/main"]),
            b"saved-during-merge\n",
            "explicit 'ord git sync' must retry the deferred branch update"
        );
    }

    #[test]
    fn verify_accepts_colocated_repo_with_exported_commits() {
        let ord = colocated_with_save_repo("colocate-verify-with-commits");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
    }

    #[test]
    fn explicit_git_sync_does_not_resurrect_git_deleted_branch() {
        let ord = colocated_with_save_repo("colocate-sync-deleted-branch");
        git_ok(&ord, &["checkout", "-q", "-b", "other"]);
        git_ok(&ord, &["branch", "-D", "main"]);

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let check = std::process::Command::new("git")
            .args(["show-ref", "--verify", "--quiet", "refs/heads/main"])
            .current_dir(ord.work())
            .status()
            .unwrap();
        assert!(
            !check.success(),
            "explicit 'ord git sync' must not silently resurrect a branch deleted in Git"
        );
    }

    #[test]
    fn git_sync_fails_without_colocation_and_leaves_repo_unchanged() {
        let ord = OrdHarness::shared("colocate-sync-without-git");
        {
            let mut hist = Hist::for_ord(&ord);
            hist.init_wc();
            hist.close();
        }
        fs::write(ord.work().join("dirty.txt"), b"unsnapshotted\n").unwrap();
        let oplog_path = ord.work().join(".ord/oplog");
        let oplog_before = fs::read(&oplog_path).unwrap();

        let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("ord git colocate"),
            "expected 'ord git colocate' hint in stderr: {stderr}"
        );
        assert_eq!(
            fs::read(&oplog_path).unwrap(),
            oplog_before,
            "ord git sync without colocation must not snapshot or modify the oplog"
        );
    }

    #[test]
    fn git_sync_reports_import_export_refs_and_noop() {
        let ord = colocated_repo("colocate-sync-stats");

        // 1. Report imported commits from Git.
        fs::write(ord.work().join("from-git.txt"), b"from git\n").unwrap();
        git_ok(&ord, &["add", "from-git.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "git commit"]);

        let imported = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let imported_stdout = String::from_utf8_lossy(&imported.stdout);
        assert!(
            imported_stdout.contains("Imported 1 commit from Git."),
            "{imported_stdout}"
        );

        // 2. Report no changes when already synchronized.
        let noop = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let noop_stdout = String::from_utf8_lossy(&noop.stdout);
        assert_eq!(noop_stdout, "Git sync: nothing changed.\n");

        // 3. Report exported commits and updated branch refs when an ord save
        //    could not export while Git was unavailable.
        fs::write(ord.work().join("from-ord.txt"), b"from ord\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let mut save_cmd = ord_command(&ord, &["save", "-m", "ord commit"]);
        save_cmd.env("ORD_GIT", &missing_git);
        let save_out = save_cmd.output().unwrap();
        assert!(save_out.status.success(), "{save_out:?}");

        let exported = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let exported_stdout = String::from_utf8_lossy(&exported.stdout);
        assert!(
            exported_stdout.contains("Exported 1 commit to Git."),
            "{exported_stdout}"
        );
        assert!(
            exported_stdout.contains("Updated refs:"),
            "{exported_stdout}"
        );
        assert!(
            exported_stdout.contains("updated refs/heads/main"),
            "{exported_stdout}"
        );

        // 4. Report no changes again once synchronized.
        let noop_after = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(
            String::from_utf8_lossy(&noop_after.stdout),
            "Git sync: nothing changed.\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn runtime_commands_refuse_symlinked_dot_git_and_leave_foreign_repo_untouched() {
        use std::os::unix::fs::symlink;

        let ord = colocated_with_save_repo("runtime-symlink-dot-git");

        // Set up a separate foreign Git repository with its own commit.
        let foreign = OrdHarness::shared("foreign-git-repo");
        init_git(&foreign, "false");
        fs::write(foreign.work().join("foreign.txt"), b"foreign\n").unwrap();
        git_ok(&foreign, &["add", "foreign.txt"]);
        git_ok(&foreign, &["commit", "-q", "-m", "foreign commit"]);
        let foreign_head_before = git_ok(&foreign, &["rev-parse", "HEAD"]);
        let foreign_refs_before = git_ok(&foreign, &["show-ref"]);

        // Replace local .git with a symlink pointing to the foreign .git directory.
        fs::remove_dir_all(ord.work().join(".git")).unwrap();
        symlink(foreign.work().join(".git"), ord.work().join(".git")).unwrap();

        fs::write(ord.work().join("local.txt"), b"mutated\n").unwrap();
        for args in [
            &["status"][..],
            &["save", "-m", "should fail"][..],
            &["git", "sync"][..],
        ] {
            let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, args);
            assert!(
                !out.status.success(),
                "expected ord {args:?} to fail on symlinked .git; stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(".git is a symlink"),
                "ord {args:?}: unexpected stderr: {stderr}"
            );
        }

        // Foreign repository HEAD and refs must remain completely untouched.
        let foreign_head_after = git_ok(&foreign, &["rev-parse", "HEAD"]);
        let foreign_refs_after = git_ok(&foreign, &["show-ref"]);
        assert_eq!(foreign_head_after, foreign_head_before);
        assert_eq!(foreign_refs_after, foreign_refs_before);
    }

    #[test]
    fn runtime_commands_refuse_gitfile_missing_dot_git_and_missing_git_config() {
        let ord = colocated_with_save_repo("runtime-invalid-dot-git");

        // 1. Missing .git/config in a colocated repository fails closed.
        let saved_config = fs::read(ord.work().join(".git/config")).unwrap();
        fs::remove_file(ord.work().join(".git/config")).unwrap();
        let status_missing_cfg = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["status"]);
        assert!(
            !status_missing_cfg.status.success(),
            "{status_missing_cfg:?}"
        );
        let sync_missing_cfg =
            pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["git", "sync"]);
        assert!(!sync_missing_cfg.status.success(), "{sync_missing_cfg:?}");
        fs::write(ord.work().join(".git/config"), &saved_config).unwrap();

        // 2. Replacing .git with a gitfile fails closed.
        let backup = ord.dir().join("git-backup");
        rename_with_retry(&ord.work().join(".git"), &backup).unwrap();
        fs::write(
            ord.work().join(".git"),
            format!("gitdir: {}\n", backup.display()),
        )
        .unwrap();
        fs::write(ord.work().join("a.txt"), b"two\n").unwrap();
        for args in [
            &["status"][..],
            &["save", "-m", "fail"][..],
            &["git", "sync"][..],
        ] {
            let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, args);
            assert!(!out.status.success(), "ord {args:?} should fail on gitfile");
        }

        // 3. Removing .git altogether fails closed.
        fs::remove_file(ord.work().join(".git")).unwrap();
        for args in [
            &["status"][..],
            &["save", "-m", "fail"][..],
            &["git", "sync"][..],
        ] {
            let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, args);
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on missing .git"
            );
        }
    }

    #[test]
    fn runtime_commands_refuse_post_colocation_bare_and_worktree_on_fresh_and_cached_reads() {
        let ord = colocated_with_save_repo("runtime-bare-worktree");
        // Warm config-cache for this instantiated worktree before tampering it.
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);

        // Cache hit path: tamper config-cache to bare = true without touching .git/config.
        let cache_path = ord.work().join(".ord/git/config-cache");
        let valid_cache = fs::read_to_string(&cache_path).unwrap();
        fs::write(
            &cache_path,
            valid_cache.replacen("bare = false\n", "bare = true\n", 1),
        )
        .unwrap();
        fs::write(ord.work().join("a.txt"), b"two\n").unwrap();
        for args in [&["save", "-m", "cached bare"][..], &["git", "sync"][..]] {
            let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, args);
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on cached bare = true"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("bare"), "ord {args:?}: {stderr}");
        }

        // Fresh read path: restore cache, then set core.bare = true in .git/config.
        fs::write(&cache_path, &valid_cache).unwrap();
        git_ok(&ord, &["config", "core.bare", "true"]);
        for args in [&["save", "-m", "fresh bare"][..], &["git", "sync"][..]] {
            let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, args);
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on fresh core.bare = true"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("bare"), "ord {args:?}: {stderr}");
        }

        // Fresh read path: unset core.bare and set core.worktree.
        git_ok(&ord, &["config", "core.bare", "false"]);
        let elsewhere = ord.dir().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        git_ok(
            &ord,
            &["config", "core.worktree", elsewhere.to_str().unwrap()],
        );
        for args in [&["save", "-m", "fresh worktree"][..], &["git", "sync"][..]] {
            let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, args);
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on fresh core.worktree"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("core.worktree"), "ord {args:?}: {stderr}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtime_commands_succeed_under_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let ord = colocated_with_save_repo("runtime-symlink-parent");
        let link_work = ord.dir().join("work-link");
        symlink(ord.work(), &link_work).unwrap();
        fs::write(link_work.join("a.txt"), b"two\n").unwrap();
        let mut status_cmd = ord_command(&ord, &["status"]);
        status_cmd.current_dir(&link_work);
        ok(status_cmd);
        let mut save_cmd = ord_command(&ord, &["save", "-m", "via symlink parent"]);
        save_cmd.current_dir(&link_work);
        ok(save_cmd);
    }

    #[cfg(unix)]
    #[test]
    fn save_tty_uses_colocated_git_core_editor_read_only_without_writing_config_cache() {
        use std::os::unix::fs::PermissionsExt;

        use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
        use pqvcs_cli::commands::RunContext;
        use pqvcs_cli::test_env::EnvGuard;
        use pqvcs_keystore::KeyStore;

        let ord = OrdHarness::new("colocate-git-core-editor");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

        // Remove any config-cache written by `ord init` to verify read-only editor lookup.
        let cache_path = ord.work().join(".ord/git/config-cache");
        let _ = fs::remove_file(&cache_path);
        assert!(!cache_path.exists());
        let helper_dir = pqvcs_cli_test_support::TestDir::new("colocate-git-editor-helper");
        let abort_editor = helper_dir.path().join("git-abort-editor.sh");
        fs::write(&abort_editor, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&abort_editor, fs::Permissions::from_mode(0o755)).unwrap();

        let ok_editor = helper_dir.path().join("git-ok-editor.sh");
        fs::write(
            &ok_editor,
            "#!/bin/sh\nprintf 'from git core.editor\\n' > \"$1\"\n",
        )
        .unwrap();
        fs::set_permissions(&ok_editor, fs::Permissions::from_mode(0o755)).unwrap();

        // Point Git's `core.editor` at the aborting script first.
        git_ok(
            &ord,
            &["config", "core.editor", abort_editor.to_str().unwrap()],
        );
        fs::write(ord.work().join("hello.txt"), b"hi\n").unwrap();
        let oplog_path = ord.work().join(".ord/oplog");
        let oplog_before = fs::read(&oplog_path).unwrap();
        let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
        let args = SaveArgs {
            message: None,
            include: Vec::new(),
            allow_empty: false,
            no_verify: false,
            amend: false,
            verbose: false,
            patch: false,
            paths: Vec::new(),
        };
        let run_save = || {
            let mut env = EnvGuard::new();
            env.set("ORD_CONFIG_HOME", helper_dir.path().as_os_str());
            env.remove("VISUAL");
            env.remove("EDITOR");
            save_with_terminal_for_test(&args, &ctx, &key_store, true)
        };
        let err = run_save().unwrap_err();
        assert!(err.to_string().contains("aborting"), "{err}");
        assert!(
            !cache_path.exists(),
            "colocated git core.editor lookup must not write config-cache"
        );
        assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);
        // Now point Git's `core.editor` at the succeeding script and verify it wins over PATH.
        git_ok(
            &ord,
            &["config", "core.editor", ok_editor.to_str().unwrap()],
        );
        run_save().unwrap();
        let log_out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["log"]);
        assert!(log_out.status.success());
        let log_text = String::from_utf8_lossy(&log_out.stdout);
        assert!(
            log_text.contains("from git core.editor"),
            "expected git core.editor description in log: {log_text}"
        );
    }
}
