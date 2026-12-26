//! CLI examples for Git import, drift reporting and save branch selection.

mod tests {
    use std::fs;
    use std::process::Output;
    use std::sync::OnceLock;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::store::ObjectStore;

    use crate::cli_git_colocate::{git_ok, git_sync_ids, ok, ord_command};
    use pqvcs_cli_test_support::git::git;
    use pqvcs_cli_test_support::git::{
        colocated_repo, colocated_with_save_repo, init_git, RepoTemplate,
    };
    use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness};

    fn save(ord: &OrdHarness, path: &str, text: &str, message: &str) {
        fs::write(ord.work().join(path), text).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["save", "-m", message]);
    }

    fn make_drift(ord: &OrdHarness, git_message: &str) -> Output {
        fs::write(ord.work().join("ord-side.txt"), "ord side\n").unwrap();
        let mut save = ord_command(ord, &["save", "-m", "ord side"]);
        save.env("ORD_GIT", ord.dir().join("missing-git"));
        let saved = ok(save);
        assert!(stderr(&saved).contains("git not found"), "{saved:?}");

        fs::write(ord.work().join("git-side.txt"), "git side\n").unwrap();
        let add = git(ord, ["add", "git-side.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(ord, ["commit", "-q", "-m", git_message]);
        assert!(commit.status.success(), "{commit:?}");

        pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"])
    }

    #[test]
    fn ord_alias_paths_import_as_foreign_entries_with_warnings() {
        let ord = colocated_repo("git-import-ord-aliases");
        fs::write(ord.work().join("payload.tmp"), b"reserved path payload\n").unwrap();
        let blob = git_ok(&ord, &["hash-object", "-w", "payload.tmp"]);
        let blob = std::str::from_utf8(&blob).unwrap().trim().to_owned();
        fs::remove_file(ord.work().join("payload.tmp")).unwrap();
        for path in [".ord/oplog", "ord~1/x"] {
            let cacheinfo = format!("100644,{blob},{path}");
            let out = git(
                &ord,
                ["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
            );
            assert!(out.status.success(), "{out:?}");
        }
        let commit = git(&ord, ["commit", "-q", "-m", "reserved paths"]);
        assert!(commit.status.success(), "{commit:?}");
        let commit_id = git_ok(&ord, &["rev-parse", "HEAD"]);
        let commit_id = std::str::from_utf8(&commit_id).unwrap().trim().to_owned();

        let out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "imported commit {commit_id} leaves Git path .ord inside .ord as a foreign entry"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "imported commit {commit_id} leaves Git path ord~1 inside .ord as a foreign entry"
            )),
            "{err}"
        );

        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_ids = git_sync_ids(&index);
        let sync =
            GitSyncRecord::decode(&repo.store().get(sync_ids.last().unwrap()).unwrap()).unwrap();
        assert_eq!(sync.commits.len(), 1);
        let record =
            GitCommitRecord::decode(&repo.store().get(sync.commits.first().unwrap()).unwrap())
                .unwrap();
        assert_eq!(record.origin, Origin::Observed);
        let paths: Vec<&[u8]> = record
            .foreign_entries()
            .iter()
            .map(|entry| entry.path.as_slice())
            .collect();
        assert_eq!(paths, [b".ord".as_slice(), b"ord~1".as_slice()]);
    }

    #[test]
    fn parked_commit_report_names_branch_ref_message_and_both_recovery_commands() {
        let ord = colocated_with_save_repo("git-import-parked-report");
        let message = "git side \u{1b}[31mfirst\nsecond line";
        let out = make_drift(&ord, message);
        let err = stderr(&out);
        let line = err
            .lines()
            .find(|line| line.starts_with("parked "))
            .unwrap_or_else(|| panic!("no parked report: {err}"));
        assert!(
            line.starts_with(
                "parked parked:main:1 (git ref refs/ord/parked/main/1): git side \\x1b[31mfirst; get it back with 'ord restore --from "
            ),
            "{line}"
        );
        assert!(
            line.contains("' or 'git cherry-pick refs/ord/parked/main/1'"),
            "{line}"
        );
        assert!(!line.contains(['\u{1b}', '\n']), "{line}");

        let parked = git_ok(&ord, &["rev-parse", "refs/ord/parked/main/1"]);
        let parked = std::str::from_utf8(&parked).unwrap().trim().to_owned();
        let subject = git_ok(&ord, &["show", "-s", "--format=%B", &parked]);
        let shown = format!("{message}\n\n");
        assert_eq!(subject, shown.as_bytes());
        let main = git_ok(&ord, &["show", "refs/heads/main:ord-side.txt"]);
        assert_eq!(main, b"ord side\n");
    }

    #[test]
    fn save_moves_the_feature_branch_head_is_attached_to() {
        let ord = colocated_with_save_repo("git-save-feature-branch");
        let checkout = git(&ord, ["checkout", "-q", "-b", "feature"]);
        assert!(checkout.status.success(), "{checkout:?}");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let feature_before = git_ok(&ord, &["rev-parse", "refs/heads/feature"]);

        save(&ord, "feature.txt", "feature work\n", "feature work");

        let main_after = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let feature_after = git_ok(&ord, &["rev-parse", "refs/heads/feature"]);
        assert_eq!(main_after, main_before);
        assert_ne!(feature_after, feature_before);
        assert_eq!(
            git_ok(&ord, &["show", "refs/heads/feature:feature.txt"]),
            b"feature work\n"
        );
        let missing = git(&ord, ["cat-file", "-e", "refs/heads/main:feature.txt"]);
        assert!(!missing.status.success(), "main moved to the feature save");
    }

    #[test]
    fn save_with_detached_head_keeps_the_main_branch_rule() {
        let ord = colocated_with_save_repo("git-save-detached-head");
        let detach = git(&ord, ["checkout", "-q", "--detach", "HEAD"]);
        assert!(detach.status.success(), "{detach:?}");
        assert!(
            !git(&ord, ["symbolic-ref", "-q", "HEAD"]).status.success(),
            "HEAD should be detached before ord save"
        );
        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);

        save(&ord, "detached.txt", "detached work\n", "detached work");

        let main_after = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        assert_eq!(main_after, main_before);
        assert!(
            !git(&ord, ["symbolic-ref", "-q", "HEAD"]).status.success(),
            "HEAD should remain detached after detached ord save"
        );
        let missing = git(&ord, ["cat-file", "-e", "refs/heads/main:detached.txt"]);
        assert!(
            !missing.status.success(),
            "main should not advance on a detached colocated save"
        );
        let log = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["log"]);
        assert!(
            stdout(&log).contains("detached work"),
            "detached save should still be recorded in Ordinality: {}",
            stdout(&log)
        );
    }

    static CONFLICTING_REBASE: OnceLock<RepoTemplate> = OnceLock::new();

    fn conflicting_interactive_rebase(name: &str) -> OrdHarness {
        CONFLICTING_REBASE
            .get_or_init(|| {
                RepoTemplate::sharing_keys("git-rebase-template", shared_keys(), |ord| {
                    init_git(ord, "false");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                    save(ord, "conflict.txt", "base\n", "base");

                    let checkout = git(ord, ["checkout", "-q", "-b", "topic"]);
                    assert!(checkout.status.success(), "{checkout:?}");
                    fs::write(ord.work().join("conflict.txt"), "topic\n").unwrap();
                    let add = git(ord, ["add", "conflict.txt"]);
                    assert!(add.status.success(), "{add:?}");
                    let commit = git(ord, ["commit", "-q", "-m", "topic edit"]);
                    assert!(commit.status.success(), "{commit:?}");
                    let checkout = git(ord, ["checkout", "-q", "main"]);
                    assert!(checkout.status.success(), "{checkout:?}");
                    fs::write(ord.work().join("conflict.txt"), "main\n").unwrap();
                    let add = git(ord, ["add", "conflict.txt"]);
                    assert!(add.status.success(), "{add:?}");
                    let commit = git(ord, ["commit", "-q", "-m", "main edit"]);
                    assert!(commit.status.success(), "{commit:?}");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
                    let checkout = git(ord, ["checkout", "-q", "topic"]);
                    assert!(checkout.status.success(), "{checkout:?}");
                    let rebase = git(ord, ["-c", "sequence.editor=true", "rebase", "-i", "main"]);
                    assert!(!rebase.status.success(), "rebase should stop: {rebase:?}");
                    assert!(ord.work().join(".git/rebase-merge").is_dir());
                })
            })
            .instantiate(name)
    }

    #[test]
    fn save_during_rebase_leaves_head_and_index_and_undo_refuses_without_force() {
        let ord = conflicting_interactive_rebase("git-rebase-in-progress");

        let head_before = fs::read(ord.work().join(".git/HEAD")).unwrap();
        let index_before = fs::read(ord.work().join(".git/index")).unwrap();
        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let topic_before = git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
        fs::write(ord.work().join("during.txt"), "during rebase\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "during rebase"]);
        assert_eq!(fs::read(ord.work().join(".git/HEAD")).unwrap(), head_before);
        assert_eq!(
            fs::read(ord.work().join(".git/index")).unwrap(),
            index_before
        );
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );

        let status = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
        assert!(
            stdout(&status).contains("  git rebase in progress\n"),
            "{}",
            stdout(&status)
        );
        let undo = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["undo"]);
        assert_eq!(undo.status.code(), Some(1), "{undo:?}");
        let err = stderr(&undo);
        assert!(err.contains("Git rebase is in progress"), "{err}");
        assert!(err.contains("finish or abort it in Git"), "{err}");
        assert!(err.contains("--force"), "{err}");

        let abort = git(&ord, ["rebase", "--abort"]);
        assert!(abort.status.success(), "{abort:?}");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );
    }

    #[test]
    fn save_during_rebase_then_continue_and_git_sync_reconciles() {
        let ord = conflicting_interactive_rebase("git-rebase-continue-sync");

        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let topic_before = git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
        fs::write(ord.work().join("during.txt"), "during rebase\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "during rebase"]);
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );

        fs::write(ord.work().join("conflict.txt"), "resolved\n").unwrap();
        let add = git(&ord, ["add", "conflict.txt"]);
        assert!(add.status.success(), "{add:?}");
        let cont = git(&ord, ["-c", "core.editor=true", "rebase", "--continue"]);
        assert!(cont.status.success(), "{cont:?}");

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_ne!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );
    }

    #[test]
    fn drifted_git_tag_is_parked_with_warning_and_avoids_same_name_branch_collision() {
        let ord = colocated_with_save_repo("git-import-drifted-tag");

        // Create both a branch `v1` and a tag `v1` at the same synced base commit.
        let checkout = git(&ord, ["checkout", "-q", "-b", "v1"]);
        assert!(checkout.status.success(), "{checkout:?}");
        ok(ord_command(&ord, &["tag", "set", "v1"]));
        ok(ord_command(&ord, &["git", "sync"]));
        let base_oid = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        // Advance branch `v1` and tag `v1` in Ordinality without exporting to Git.
        fs::write(ord.work().join("ord-v1.txt"), "ord v1\n").unwrap();
        let mut ord_save = ord_command(&ord, &["save", "-m", "ord v1"]);
        ord_save.env("ORD_GIT", ord.dir().join("missing-git"));
        ok(ord_save);
        let mut ord_tag = ord_command(&ord, &["tag", "set", "--force", "v1"]);
        ord_tag.env("ORD_GIT", ord.dir().join("missing-git"));
        ok(ord_tag);

        // On the Git side, create a diverging commit for tag `v1` and another for branch `v1`.
        assert!(git(&ord, ["checkout", "-q", "--detach", &base_oid])
            .status
            .success());
        fs::write(ord.work().join("git-tag-v1.txt"), "git tag v1\n").unwrap();
        assert!(git(&ord, ["add", "git-tag-v1.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "git tag v1 commit"])
            .status
            .success());
        let git_tag_oid = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        assert!(git(&ord, ["tag", "-f", "v1", &git_tag_oid])
            .status
            .success());

        assert!(git(&ord, ["checkout", "-q", "v1"]).status.success());
        fs::write(ord.work().join("git-branch-v1.txt"), "git branch v1\n").unwrap();
        assert!(git(&ord, ["add", "git-branch-v1.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "git branch v1 commit"])
            .status
            .success());
        let git_branch_oid = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        let sync = ok(ord_command(&ord, &["git", "sync"]));
        let out = stdout(&sync);
        let err = stderr(&sync);

        // Both the drifted branch and drifted tag are parked under distinct refs.
        assert!(out.contains("Parked refs:\n"), "{out}");
        assert!(out.contains("  refs/ord/parked/v1/1\n"), "{out}");
        assert!(out.contains("  refs/ord/parked/tags%2Fv1/1\n"), "{out}");

        let tag_warn = err
            .lines()
            .find(|line| line.starts_with("parked parked:tags/v1:1 "))
            .unwrap_or_else(|| panic!("missing parked tag warning on stderr:\n{err}"));
        assert!(
            tag_warn.contains("(git ref refs/ord/parked/tags%2Fv1/1): git tag v1 commit;"),
            "{tag_warn}"
        );
        assert!(tag_warn.contains("ord restore --from "), "{tag_warn}");
        assert!(
            tag_warn.contains("git cherry-pick ")
                && tag_warn.contains("refs/ord/parked/tags%2Fv1/1"),
            "{tag_warn}"
        );

        let parked_tag =
            String::from_utf8(git_ok(&ord, &["rev-parse", "refs/ord/parked/tags%2Fv1/1"]))
                .unwrap()
                .trim()
                .to_owned();
        let parked_branch = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/ord/parked/v1/1"]))
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(parked_tag, git_tag_oid);
        assert_eq!(parked_branch, git_branch_oid);

        // Ordinality's branch `v1` and tag `v1` win after export.
        assert_eq!(
            git_ok(&ord, &["show", "refs/tags/v1:ord-v1.txt"]),
            b"ord v1\n"
        );
        assert_eq!(
            git_ok(&ord, &["show", "refs/heads/v1:ord-v1.txt"]),
            b"ord v1\n"
        );
    }

    #[test]
    fn tag_drift_skips_parking_when_git_deletes_tag_or_ord_reaches_git_commit() {
        let ord = colocated_with_save_repo("git-import-tag-drift-edge-cases");

        // Create two synced tags `v-del` and `v-anc` at the base commit.
        ok(ord_command(&ord, &["tag", "set", "v-del"]));
        ok(ord_command(&ord, &["tag", "set", "v-anc"]));
        ok(ord_command(&ord, &["git", "sync"]));

        // Create a synced commit A on main so it's in the mapping, then advance Ordinality
        // to commit B (a child of A) without exporting to Git.
        save(&ord, "a.txt", "a\n", "commit A");
        let commit_a = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        fs::write(ord.work().join("b.txt"), "b\n").unwrap();
        let mut ord_save = ord_command(&ord, &["save", "-m", "commit B"]);
        ord_save.env("ORD_GIT", ord.dir().join("missing-git"));
        ok(ord_save);

        // In Ordinality (without Git), move both tags to commit B.
        for tag_name in ["v-del", "v-anc"] {
            let mut ord_tag = ord_command(&ord, &["tag", "set", "--force", tag_name]);
            ord_tag.env("ORD_GIT", ord.dir().join("missing-git"));
            ok(ord_tag);
        }

        // In Git, delete `v-del` and move `v-anc` to commit A (an ancestor of commit B).
        assert!(git(&ord, ["tag", "-d", "v-del"]).status.success());
        assert!(git(&ord, ["tag", "-f", "v-anc", &commit_a])
            .status
            .success());

        let sync = ok(ord_command(&ord, &["git", "sync"]));
        let out = stdout(&sync);
        let err = stderr(&sync);
        assert!(!out.contains("Parked refs:"), "{out}");
        assert!(!err.contains("parked "), "{err}");

        // Both tags point to commit B in Git after export.
        assert_eq!(git_ok(&ord, &["show", "refs/tags/v-del:b.txt"]), b"b\n");
        assert_eq!(git_ok(&ord, &["show", "refs/tags/v-anc:b.txt"]), b"b\n");
    }
}
