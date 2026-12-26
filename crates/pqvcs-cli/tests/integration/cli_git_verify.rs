//! CLI examples for offline verification of the Git bridge records.

mod tests {
    use std::fs;
    use std::sync::OnceLock;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::record::LocalOperationRecord;
    use pqvcs_kernel::store::ObjectStore;

    use pqvcs_cli_test_support::git::git;
    use pqvcs_cli_test_support::git::{
        git_text as git_ok, init_git, init_git_on_branch, RepoTemplate,
    };
    use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness};

    static MIXED_GIT_HISTORY: OnceLock<RepoTemplate> = OnceLock::new();

    fn mixed_git_history(name: &str) -> OrdHarness {
        MIXED_GIT_HISTORY
            .get_or_init(|| {
                RepoTemplate::sharing_keys("git-verify-mixed-template", shared_keys(), |ord| {
                    init_git(ord, "false");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                    fs::write(ord.work().join("exported.txt"), b"exported\n").unwrap();
                    pqvcs_cli_test_support::git::ok_ord_in_process(
                        ord,
                        &["save", "-m", "exported save"],
                    );
                    fs::write(ord.work().join("imported.txt"), b"imported\n").unwrap();
                    let add = git(ord, ["add", "imported.txt"]);
                    assert!(add.status.success(), "{add:?}");
                    let commit = git(ord, ["commit", "-q", "-m", "observed git commit"]);
                    assert!(commit.status.success(), "{commit:?}");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
                })
            })
            .instantiate(name)
    }

    #[allow(clippy::disallowed_methods)]
    fn move_git_away(ord: &OrdHarness) {
        fs::rename(ord.work().join(".git"), ord.dir().join("git-away")).unwrap();
    }

    fn observed_commit(ord: &OrdHarness) -> (usize, ObjectId) {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let records = index.read_all_records().unwrap();
        for (op, stored) in index.ops().iter().zip(&records) {
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            let Some(sync_id) = record.outputs.get(1) else {
                continue;
            };
            let Ok(sync) = GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()) else {
                continue;
            };
            for commit_id in &sync.commits {
                let commit =
                    GitCommitRecord::decode(&repo.store().get(commit_id).unwrap()).unwrap();
                if commit.origin == Origin::Observed {
                    return (op.position, commit_id.clone());
                }
            }
        }
        panic!("no observed Git commit record");
    }

    #[test]
    fn verify_passes_offline_after_git_is_removed() {
        let ord = mixed_git_history("git-verify-offline-pass");
        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");

        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
        assert_eq!(stdout(&online), stdout(&offline));
    }

    #[test]
    fn verify_without_git_fails_at_the_first_operation_naming_a_missing_bridge_object() {
        let ord = mixed_git_history("git-verify-missing-object");
        let (position, commit_id) = observed_commit(&ord);
        {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let path = repo.store().object_path(&commit_id);
            assert!(path.is_file(), "{path:?}");
            fs::remove_file(path).unwrap();
        }
        move_git_away(&ord);

        let out = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["verify"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let err = stderr(&out);
        assert!(
            err.contains(&format!("verification failed at operation {position}:")),
            "{err}"
        );
        assert!(
            err.contains(&format!("missing object {}", commit_id.render())),
            "{err}"
        );
    }

    #[test]
    fn verify_passes_after_shallow_import_with_mapped_ancestor() {
        let ord = OrdHarness::shared("git-verify-shallow-mapped-ancestor");
        init_git_on_branch(&ord, "main");
        fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "base commit"]);
        let base_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        fs::write(ord.work().join("file.txt"), b"tip\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "tip commit"]);
        let tip_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        // Another branch points to the shallow parent, and the tip is marked shallow.
        git_ok(&ord, &["branch", "base", &base_sha]);
        fs::write(
            ord.work().join(".git").join("shallow"),
            format!("{tip_sha}\n"),
        )
        .unwrap();

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

        // Confirm the shallow commit's GitCommitRecord explicitly recorded `base_sha` as a boundary parent.
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let mut found_boundary = false;
        for stored in index.read_all_records().unwrap() {
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .unwrap()
                .decode_record()
                .unwrap();
            let Some(sync_id) = record.outputs.get(1) else {
                continue;
            };
            let Ok(sync) = GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()) else {
                continue;
            };
            for commit_id in &sync.commits {
                let commit =
                    GitCommitRecord::decode(&repo.store().get(commit_id).unwrap()).unwrap();
                if hex::encode(commit.id.bytes()) == tip_sha {
                    let boundaries: Vec<String> = commit
                        .boundary_parents()
                        .iter()
                        .map(|id| hex::encode(id.bytes()))
                        .collect();
                    assert_eq!(boundaries, vec![base_sha.clone()]);
                    found_boundary = true;
                }
            }
        }
        drop(index);
        drop(repo);
        assert!(
            found_boundary,
            "expected shallow commit record for {tip_sha}"
        );

        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");
        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
    }

    #[test]
    fn verify_passes_after_tips_only_reexport_and_preserves_git_commit_id() {
        let ord = OrdHarness::shared("git-verify-tips-only-reexport");
        init_git_on_branch(&ord, "main");
        fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "base commit"]);
        let base_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        fs::write(ord.work().join("file.txt"), b"tip\n").unwrap();
        git_ok(&ord, &["add", "file.txt"]);
        git_ok(&ord, &["commit", "-q", "-m", "tip commit"]);
        let tip_sha = git_ok(&ord, &["rev-parse", "HEAD"]);

        // Initial colocated init uses tips_only, importing only `tip_sha` with `base_sha` as a boundary parent.
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);

        // Now import an older branch pointing to `base_sha` so `base_sha` becomes mapped.
        git_ok(&ord, &["branch", "older", &base_sha]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

        // Advance `main` with a new save, then prune the loose `tip_sha` commit object in Git.
        fs::write(ord.work().join("file.txt"), b"next\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "next commit"]);
        let tip_obj_path = ord
            .work()
            .join(".git")
            .join("objects")
            .join(&tip_sha[..2])
            .join(&tip_sha[2..]);
        assert!(
            tip_obj_path.is_file(),
            "expected loose object at {tip_obj_path:?}"
        );
        fs::remove_file(&tip_obj_path).unwrap();

        // Undo the save so the bridge re-exports `tip_sha` with its exact original body and boundary_parents.
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
        let restored_sha = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        assert_eq!(
            restored_sha, tip_sha,
            "re-export must preserve original Git commit ID"
        );

        let online = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&online).starts_with("verified "), "{online:?}");
        move_git_away(&ord);
        let offline = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
        assert!(stdout(&offline).starts_with("verified "), "{offline:?}");
    }
}
