//! Integration tests for scratch Git repository helpers and basic Git bridge flows.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Output;

    use ::pqvcs_kernel::record::op_type;
    use pqvcs_cli_test_support::git::{
        colocated_repo, git, init_git, isolate_git, parse_cat_file_batch,
    };
    use pqvcs_cli_test_support::{op_types, OrdHarness};

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
        pqvcs_cli_test_support::git::run_ord_in_process(ord, args)
    }

    #[test]
    fn git_helpers_leave_m2_commands_working() {
        let ord = OrdHarness::shared("git-scaffold");
        init_git(&ord, "true");
        assert!(ord.work().join(".git").is_dir());
        let config = git(&ord, ["config", "--local", "--get", "core.autocrlf"]);
        assert!(config.status.success(), "{config:?}");
        assert_eq!(String::from_utf8_lossy(&config.stdout).trim(), "true");
        for (var, identity) in [
            ("GIT_AUTHOR_IDENT", "Ord Test Author <author@ord.invalid>"),
            (
                "GIT_COMMITTER_IDENT",
                "Ord Test Committer <committer@ord.invalid>",
            ),
        ] {
            let out = git(&ord, ["var", var]);
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).starts_with(identity));
        }

        let conflict = run_ord(&ord, &["init", "--git", "--no-git"]);
        assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");

        for args in [
            &["init", "--git"][..],
            &["status"],
            &["save", "--allow-empty"],
            &["restore", "--force"],
            &["undo", "--force"],
        ] {
            let out = run_ord(&ord, args);
            assert!(out.status.success(), "ord {args:?}: {out:?}");
        }
        assert!(ord.work().join(".ord/git/config").is_file());

        for action in ["colocate", "sync"] {
            let out = run_ord(&ord, &["git", action]);
            assert!(out.status.success(), "ord git {action}: {out:?}");
        }
    }

    #[test]
    fn git_colocate_records_the_first_sync_and_a_second_one_is_a_noop() {
        let ord = OrdHarness::shared("git-colocate-live");
        let init = run_ord(&ord, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");
        assert!(!ord.work().join(".git").exists());
        assert!(!ord.work().join(".ord/git/config").exists());

        let first = run_ord(&ord, &["git", "colocate"]);
        assert!(first.status.success(), "{first:?}");
        let stdout = String::from_utf8_lossy(&first.stdout);
        assert!(stdout.contains("colocated with Git"), "{stdout}");
        assert!(ord.work().join(".git").is_dir());
        assert!(ord.work().join(".ord/.git").is_dir());
        assert!(ord.work().join(".ord/git/config").is_file());
        assert!(
            op_types(&ord).contains(&op_type::GIT_EXPORT),
            "colocate did not record the first export: {:?}",
            op_types(&ord)
        );

        let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
        let second = run_ord(&ord, &["git", "colocate"]);
        assert!(second.status.success(), "{second:?}");
        let stdout = String::from_utf8_lossy(&second.stdout);
        assert!(stdout.contains("already colocated"), "{stdout}");
        assert_eq!(
            fs::read(ord.work().join(".ord/oplog")).unwrap(),
            oplog_before,
            "a second colocate changed the operation log"
        );
    }

    #[test]
    fn git_sync_prepares_the_working_copy_and_reports() {
        let ord = colocated_repo("git-sync-live");
        assert!(ord.work().join(".ord/git/config").is_file());
        fs::write(ord.work().join("new.txt"), b"new\n").unwrap();
        let before = op_types(&ord);

        let out = run_ord(&ord, &["git", "sync"]);
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Git sync: nothing changed."), "{stdout}");
        let after = op_types(&ord);
        assert_eq!(after.len(), before.len() + 1, "{before:?} -> {after:?}");
        assert_eq!(after.last(), Some(&op_type::SNAPSHOT));
    }

    #[test]
    fn enabled_git_commands_do_not_create_extra_device_keys() {
        let ord = OrdHarness::new("git-command-keys");
        let init = run_ord(&ord, &["init"]);
        assert!(init.status.success(), "{init:?}");
        let keys_before = fs::read_dir(ord.key_dir()).unwrap().count();
        assert!(keys_before > 0, "ord init created no device key");

        for action in ["colocate", "sync"] {
            let out = run_ord(&ord, &["git", action]);
            assert!(out.status.success(), "ord git {action}: {out:?}");
            assert_eq!(
                fs::read_dir(ord.key_dir()).unwrap().count(),
                keys_before,
                "ord git {action} created another device key"
            );
        }
    }

    #[test]
    fn init_git_optout_and_unusable_git_leave_the_repository_usable() {
        let opted_out = OrdHarness::new("git-init-opted-out");
        let init = run_ord(&opted_out, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");
        assert!(!opted_out.work().join(".git").exists());
        assert!(!opted_out.work().join(".ord/git/config").exists());
        assert!(fs::read_dir(opted_out.key_dir()).unwrap().next().is_some());
        let status = run_ord(&opted_out, &["status"]);
        assert!(status.status.success(), "{status:?}");

        let no_git = OrdHarness::new("git-init-unavailable");
        let missing_git = no_git.dir().join("missing-git");
        let mut init = no_git.command(["init"]);
        isolate_git(&mut init, &no_git);
        init.env("ORD_GIT", &missing_git);
        let init = init.output().unwrap();
        assert!(init.status.success(), "{init:?}");
        let stderr = String::from_utf8_lossy(&init.stderr);
        assert_eq!(
            stderr.matches("Git colocation is off").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        assert!(!no_git.work().join(".git").exists());
        assert!(!no_git.work().join(".ord/git/config").exists());
        assert!(fs::read_dir(no_git.key_dir()).unwrap().next().is_some());
        let status = no_git.run(["status"]);
        assert!(status.status.success(), "{status:?}");
    }

    #[test]
    fn log_who_and_verify_do_not_run_the_bridge() {
        let ord = colocated_repo("git-readonly-commands");
        assert!(ord.work().join(".ord/git/config").is_file());

        // A malformed pending export would make `prepare` fail before the
        // command's own work. The read-only commands must not call it.
        fs::write(
            ord.work().join(".ord/git/export-pending"),
            b"not a valid marker\n",
        )
        .unwrap();
        for args in [&["log"][..], &["who"]] {
            let out = run_ord(&ord, args);
            assert!(out.status.success(), "ord {args:?}: {out:?}");
        }

        // verify reads the signed log and does not sync, so it must not run
        // the bridge's recovery path, which would report this malformed marker.
        let verify = run_ord(&ord, &["verify"]);
        let stderr = String::from_utf8_lossy(&verify.stderr);
        assert!(
            !stderr.contains("export marker"),
            "verify ran the Git bridge: {verify:?}"
        );
    }

    #[test]
    fn two_ord_saves_do_not_drop_a_git_only_commit_from_main() {
        let ord = colocated_repo("git-commit-preserved");
        let run_ord = |args: &[&str]| {
            let mut command = ord.command(args);
            isolate_git(&mut command, &ord);
            command.output().unwrap()
        };

        assert!(ord.work().join(".git").is_dir());
        assert!(ord.work().join(".ord/git/config").is_file());

        std::fs::write(ord.work().join("git-only.txt"), "from git\n").unwrap();
        let add = git(&ord, ["add", "git-only.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(&ord, ["commit", "-m", "git-only commit"]);
        assert!(commit.status.success(), "{commit:?}");

        let head = git(&ord, ["symbolic-ref", "HEAD"]);
        assert!(head.status.success(), "{head:?}");
        assert_eq!(
            String::from_utf8_lossy(&head.stdout).trim(),
            "refs/heads/main"
        );
        let tip_before = git(&ord, ["rev-parse", "refs/heads/main"]);
        assert!(tip_before.status.success(), "{tip_before:?}");
        let git_tip = String::from_utf8_lossy(&tip_before.stdout)
            .trim()
            .to_owned();
        assert!(!git_tip.is_empty());

        for (i, content) in [(1, "first ord edit\n"), (2, "second ord edit\n")] {
            std::fs::write(ord.work().join("ord-edit.txt"), content).unwrap();
            let save = run_ord(&["save", "-m", &format!("ord save {i}")]);
            assert!(save.status.success(), "save {i}: {save:?}");

            let tip_after = git(&ord, ["rev-parse", "refs/heads/main"]);
            assert!(tip_after.status.success(), "save {i}: {tip_after:?}");
            assert_ne!(
                String::from_utf8_lossy(&tip_after.stdout).trim(),
                git_tip,
                "save {i} was not exported to refs/heads/main"
            );
            let ancestor = git(
                &ord,
                [
                    "merge-base",
                    "--is-ancestor",
                    git_tip.as_str(),
                    "refs/heads/main",
                ],
            );
            assert!(
                ancestor.status.success(),
                "save {i} dropped the Git-only commit from refs/heads/main: {ancestor:?}"
            );
        }
    }

    #[test]
    fn a_save_editing_a_reused_directory_keeps_its_git_only_paths() {
        let ord = colocated_repo("git-reused-foreign");
        let ok = |out: Output| {
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        fs::create_dir_all(ord.work().join("docs")).unwrap();
        fs::write(ord.work().join("docs/readme"), "readme\n").unwrap();
        ok(git(&ord, ["add", "docs/readme"]));
        let data = ok(git(&ord, ["hash-object", "-w", "--stdin"]));
        let alias = format!("100644,{data},docs/ord~1/data");
        ok(git(&ord, ["update-index", "--add", "--cacheinfo", &alias]));
        ok(git(
            &ord,
            ["commit", "-q", "-m", "docs with a reserved alias"],
        ));
        fs::write(ord.work().join("top.txt"), "top\n").unwrap();
        ok(git(&ord, ["add", "top.txt"]));
        ok(git(&ord, ["commit", "-q", "-m", "root file only"]));

        fs::write(ord.work().join("docs/readme"), "edited\n").unwrap();
        let save = run_ord(&ord, &["save", "-m", "edit docs"]);
        assert!(save.status.success(), "{save:?}");

        let paths = ok(git(
            &ord,
            ["ls-tree", "-r", "--name-only", "refs/heads/main"],
        ));
        assert!(
            paths.lines().any(|path| path == "docs/ord~1/data"),
            "{paths}"
        );
        let readme = ok(git(&ord, ["show", "refs/heads/main:docs/readme"]));
        assert_eq!(readme, "edited");
    }

    #[test]
    fn git_commands_refuse_key_dir_inside_working_copy_without_creating_key() {
        let ord = OrdHarness::new("git-key-dir-in-wc");
        let init = ord.run(["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");

        let inside_keys = ord.work().join("leaked-keys");
        for action in ["colocate", "sync"] {
            let mut command = ord.command(["git", action]);
            isolate_git(&mut command, &ord);
            command.env("PQVCS_KEY_DIR", &inside_keys);
            let out = command.output().unwrap();
            assert!(
                !out.status.success(),
                "ord git {action} should refuse PQVCS_KEY_DIR inside working copy: {out:?}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("refusing to use key store")
                    && stderr.contains("inside working copy"),
                "ord git {action}: {stderr}"
            );
            assert!(
                !stderr.contains("Created device key"),
                "ord git {action} unexpectedly created a key: {stderr}"
            );
            assert!(
                !inside_keys.exists(),
                "ord git {action} created PQVCS_KEY_DIR inside the working copy"
            );
        }
    }

    #[test]
    fn parse_cat_file_batch_handles_binary_frames_and_errors() {
        assert!(parse_cat_file_batch(b"", Some(&[])).unwrap().is_empty());
        assert!(parse_cat_file_batch(b"", None).unwrap().is_empty());

        let id1 = "1111111111111111111111111111111111111111";
        let id2 = "2222222222222222222222222222222222222222";
        let body1 = b"\x00hello\r\nworld\n\xff";
        let body2 = b"";
        let mut stream = Vec::new();
        stream.extend_from_slice(format!("{id1} blob {}\r\n", body1.len()).as_bytes());
        stream.extend_from_slice(body1);
        stream.push(b'\n');
        stream.extend_from_slice(format!("{id2} tree {}\n", body2.len()).as_bytes());
        stream.extend_from_slice(body2);
        stream.push(b'\n');

        let parsed = parse_cat_file_batch(&stream, Some(&[id1, id2])).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[id1], ("blob".to_owned(), body1.to_vec()));
        assert_eq!(parsed[id2], ("tree".to_owned(), body2.to_vec()));

        let parsed_all = parse_cat_file_batch(&stream, None).unwrap();
        assert_eq!(parsed_all, parsed);

        assert!(parse_cat_file_batch(format!("{id1} missing\n").as_bytes(), Some(&[id1])).is_err());
        assert!(parse_cat_file_batch(&stream, Some(&[id2, id1])).is_err());
        assert!(parse_cat_file_batch(&stream, Some(&[id1])).is_err());
        assert!(parse_cat_file_batch(&stream[..stream.len() - 1], Some(&[id1, id2])).is_err());
        assert!(parse_cat_file_batch(b"bad header\n", None).is_err());
    }
}
