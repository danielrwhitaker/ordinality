//! Submodule round trip and Git LFS pointer reporting (M9 R16, AC-15).
//!
//! No Tree or wire change: a submodule is the frozen `pqvcs/gitlink/v1`
//! record, and an LFS pointer is an ordinary small file.

mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::OnceLock;

    use pqvcs_cli_test_support::git::{colocated_repo, ok, ord_command, RepoTemplate};
    use pqvcs_cli_test_support::git::{git, git_executable, init_git, isolate_git};
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness};

    fn git_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> String {
        let mut command = Command::new(git_executable());
        command
            .current_dir(dir)
            .args(["-c", "protocol.file.allow=always"])
            .args(args);
        isolate_git(&mut command, ord);
        let out = command.output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        stdout(&out).trim().to_owned()
    }

    static SUPER_WITH_SUBMODULE: OnceLock<(RepoTemplate, String)> = OnceLock::new();

    /// A Git repository with one submodule at `libs/sub`, committed, with
    /// Ord initialised on top. Returns the harness and the submodule's first commit.
    fn super_with_submodule(name: &str) -> (OrdHarness, String) {
        let (template, first) = SUPER_WITH_SUBMODULE.get_or_init(|| {
            let mut first = String::new();
            let template = RepoTemplate::sharing_keys("submodule-template", shared_keys(), |ord| {
                let source = ord.dir().join("subsrc");
                fs::create_dir_all(&source).unwrap();
                git_in(ord, &source, &["init", "--quiet", "-b", "main"]);
                fs::write(source.join("f.txt"), b"sub\n").unwrap();
                git_in(ord, &source, &["add", "f.txt"]);
                git_in(ord, &source, &["commit", "--quiet", "-m", "sub one"]);
                first = git_in(ord, &source, &["rev-parse", "HEAD"]);

                init_git(ord, "true");
                fs::write(ord.work().join("top.txt"), b"top\n").unwrap();
                let url = source.to_string_lossy().into_owned();
                git_in(
                    ord,
                    &ord.work(),
                    &["submodule", "add", "--quiet", &url, "libs/sub"],
                );
                git_in(ord, &ord.work(), &["add", "-A"]);
                git_in(
                    ord,
                    &ord.work(),
                    &["commit", "--quiet", "-m", "add submodule"],
                );
                pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
            });
            (template, first)
        });
        (template.instantiate(name), first.clone())
    }

    #[test]
    fn gitlink_and_gitmodules_round_trip_through_save_and_export() {
        let (ord, first) = super_with_submodule("submodule-round-trip");
        let gitmodules = git_in(&ord, &ord.work(), &["show", "HEAD:.gitmodules"]);

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        assert!(!status.contains("submodules"), "{status}");

        fs::write(ord.work().join("top.txt"), b"changed\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "edit top"]);

        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(
            entry.starts_with(&format!("160000 commit {first}\t")),
            "{entry}"
        );
        assert_eq!(
            git_in(&ord, &ord.work(), &["show", "HEAD:.gitmodules"]),
            gitmodules
        );
        assert_eq!(
            fs::read(ord.work().join("libs/sub/f.txt")).unwrap(),
            b"sub\n"
        );
    }

    #[test]
    fn a_moved_submodule_is_reported_and_its_pointer_and_files_stay_put() {
        let (ord, first) = super_with_submodule("submodule-moved");
        let sub = ord.work().join("libs/sub");
        git_in(
            &ord,
            &sub,
            &["commit", "--quiet", "--allow-empty", "-m", "two"],
        );
        let second = git_in(&ord, &sub, &["rev-parse", "HEAD"]);

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        let expected = format!(
            "  libs/sub: checked out at {}, recorded {}; run: ord git submodule update",
            &second[..12],
            &first[..12]
        );
        assert!(status.contains(&expected), "{status}");

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "no submodule edit"]);
        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(
            entry.contains(&first),
            "ord must not move the pointer: {entry}"
        );
        assert_eq!(
            git_in(&ord, &sub, &["rev-parse", "HEAD"]),
            second,
            "ord must not touch the submodule checkout"
        );
    }

    #[test]
    fn a_submodule_that_is_not_checked_out_is_reported_with_the_git_command() {
        let (ord, first) = super_with_submodule("submodule-not-checked-out");
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "deinit", "--quiet", "-f", "libs/sub"],
        );

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        let expected = format!(
            "  libs/sub: not checked out (recorded {}); run: ord git submodule update --init",
            &first[..12]
        );
        assert!(status.contains(&expected), "{status}");
        let entry = git_in(&ord, &ord.work(), &["ls-tree", "HEAD", "libs/sub"]);
        assert!(entry.contains(&first), "{entry}");
    }

    #[test]
    fn a_nested_submodule_keeps_only_the_outer_pointer() {
        let ord = OrdHarness::new("submodule-nested");
        let inner = ord.dir().join("innersrc");
        fs::create_dir_all(&inner).unwrap();
        git_in(&ord, &inner, &["init", "--quiet", "-b", "main"]);
        fs::write(inner.join("i.txt"), b"inner\n").unwrap();
        git_in(&ord, &inner, &["add", "i.txt"]);
        git_in(&ord, &inner, &["commit", "--quiet", "-m", "inner"]);
        let outer = ord.dir().join("subsrc");
        fs::create_dir_all(&outer).unwrap();
        git_in(&ord, &outer, &["init", "--quiet", "-b", "main"]);
        let inner_url = inner.to_string_lossy().into_owned();
        git_in(
            &ord,
            &outer,
            &["submodule", "add", "--quiet", &inner_url, "deep"],
        );
        git_in(&ord, &outer, &["commit", "--quiet", "-m", "outer"]);
        let outer_head = git_in(&ord, &outer, &["rev-parse", "HEAD"]);

        init_git(&ord, "true");
        let url = outer.to_string_lossy().into_owned();
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "add", "--quiet", &url, "libs/sub"],
        );
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "update", "--init", "--recursive", "--quiet"],
        );
        git_in(&ord, &ord.work(), &["add", "-A"]);
        git_in(&ord, &ord.work(), &["commit", "--quiet", "-m", "nested"]);
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("top.txt"), b"x\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "edit"]);

        let entry = git_in(&ord, &ord.work(), &["ls-tree", "-r", "HEAD", "libs"]);
        assert_eq!(entry.lines().count(), 1, "{entry}");
        assert!(entry.contains(&outer_head), "{entry}");
        assert!(ord.work().join("libs/sub/deep/i.txt").is_file());
    }
    const OID: &str = "aaaaaaaaaaaa1111111111111111111111111111111111111111222222222222";

    fn pointer() -> String {
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{OID}\nsize 12345\n")
    }

    #[test]
    fn an_lfs_pointer_with_a_missing_object_is_reported_and_kept() {
        let ord = colocated_repo("lfs-missing-object");
        let attributes = "*.bin filter=lfs diff=lfs merge=lfs -text\n";
        fs::write(ord.work().join(".gitattributes"), attributes).unwrap();
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "pointer"]);

        let status = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        assert!(status.contains("lfs objects missing"), "{status}");
        assert!(
            status.contains("  a.bin (oid aaaaaaaaaaaa, 12345 bytes); run: ord git lfs pull"),
            "{status}"
        );
        assert_eq!(
            git_in(&ord, &ord.work(), &["show", "HEAD:a.bin"]),
            pointer().trim_end()
        );
        assert_eq!(
            git_in(&ord, &ord.work(), &["show", "HEAD:.gitattributes"]),
            attributes.trim_end()
        );

        let object = ord.work().join(".git/lfs/objects/aa/aa").join(OID);
        fs::create_dir_all(object.parent().unwrap()).unwrap();
        fs::write(&object, b"large").unwrap();
        let after = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["status"],
        ));
        assert!(!after.contains("lfs objects missing"), "{after}");
        assert!(git(&ord, ["status", "--porcelain"]).status.success());
    }

    #[test]
    fn custom_lfs_storage_resolves_objects_without_false_positive_missing() {
        let ord = colocated_repo("lfs-custom-storage");
        let attributes = "*.bin filter=lfs diff=lfs merge=lfs -text\n";
        fs::write(ord.work().join(".gitattributes"), attributes).unwrap();
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        ok(ord_command(&ord, &["save", "-m", "pointer"]));

        // Configure an absolute custom lfs.storage path.
        let custom_dir = ord.dir().join("custom-lfs-cache");
        git_in(
            &ord,
            &ord.work(),
            &["config", "lfs.storage", custom_dir.to_str().unwrap()],
        );

        // Object is not yet in custom_dir -> still reported missing.
        let before = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(before.contains("lfs objects missing"), "{before}");

        // Store the object under <custom_dir>/objects/<aa>/<aa>/<oid>.
        let object = custom_dir.join("objects/aa/aa").join(OID);
        fs::create_dir_all(object.parent().unwrap()).unwrap();
        fs::write(&object, b"large-custom").unwrap();

        let after = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(
            !after.contains("lfs objects missing"),
            "expected no false-positive missing LFS object with custom lfs.storage:\n{after}"
        );

        // Relative lfs.storage path is resolved against the working tree root.
        git_in(&ord, &ord.work(), &["config", "lfs.storage", ".rel-lfs"]);
        let rel_missing = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(rel_missing.contains("lfs objects missing"), "{rel_missing}");

        let rel_object = ord.work().join(".rel-lfs/objects/aa/aa").join(OID);
        fs::create_dir_all(rel_object.parent().unwrap()).unwrap();
        fs::write(&rel_object, b"large-rel").unwrap();

        let rel_after = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(
            !rel_after.contains("lfs objects missing"),
            "expected no false-positive missing LFS object with relative lfs.storage:\n{rel_after}"
        );
    }

    #[test]
    fn ord_git_submodule_update_init_and_status_delegate_and_sync() {
        let (ord, first) = super_with_submodule("submodule-ord-delegate");
        // Allow file:// protocol for local submodule clone in tests.
        git_in(
            &ord,
            &ord.work(),
            &["config", "protocol.file.allow", "always"],
        );
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "deinit", "--quiet", "-f", "libs/sub"],
        );

        let before = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(
            before.contains("run: ord git submodule update --init"),
            "{before}"
        );

        // Run `ord git submodule update --init` — must check out the submodule
        // and automatically sync so `ord status` reports no mismatch.
        ok(ord_command(&ord, &["git", "submodule", "update", "--init"]));
        assert!(ord.work().join("libs/sub/f.txt").is_file());
        let after = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(
            !after.contains("submodules"),
            "expected submodule to be aligned after ord git submodule update --init:\n{after}"
        );

        // `ord git submodule status` delegates cleanly and prints the recorded commit.
        let sub_status = stdout(&ok(ord_command(&ord, &["git", "submodule", "status"])));
        assert!(
            sub_status.contains(&first[..12]),
            "expected submodule status output to contain recorded commit:\n{sub_status}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn ord_git_lfs_delegates_releases_write_lock_and_syncs() {
        use std::os::unix::fs::PermissionsExt;

        let ord = colocated_repo("lfs-ord-delegate");
        let attributes = "*.bin filter=lfs diff=lfs merge=lfs -text\n";
        fs::write(ord.work().join(".gitattributes"), attributes).unwrap();
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        ok(ord_command(&ord, &["save", "-m", "pointer"]));

        // Create a fake `git-lfs` on PATH that verifies `.ord/lock` is released
        // (by running a concurrent read-only `ord log` while executing), records
        // its arguments, and populates `.git/lfs/objects/...` on `pull`.
        let fake_bin = ord.dir().join("fake-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let args_log = ord.dir().join("git-lfs-args.log");
        let ord_bin = pqvcs_cli_test_support::binary();
        let script = format!(
            "#!/bin/sh\nset -e\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             '{}' log -n 1 >/dev/null\n\
             if [ \"$1\" = \"pull\" ]; then\n\
               mkdir -p .git/lfs/objects/aa/aa\n\
               printf 'fetched-bytes' > .git/lfs/objects/aa/aa/{OID}\n\
             fi\n",
            args_log.display(),
            ord_bin.display(),
        );
        let fake_lfs = fake_bin.join("git-lfs");
        fs::write(&fake_lfs, script).unwrap();
        fs::set_permissions(&fake_lfs, fs::Permissions::from_mode(0o755)).unwrap();

        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![fake_bin];
        paths.extend(std::env::split_paths(&existing_path));
        let new_path = std::env::join_paths(paths).unwrap();

        let run_with_fake_lfs = |args: &[&str]| {
            let mut cmd = ord.command(args);
            isolate_git(&mut cmd, &ord);
            cmd.env("PATH", &new_path);
            ok(cmd)
        };

        run_with_fake_lfs(&["git", "lfs", "status"]);
        run_with_fake_lfs(&["git", "lfs", "fetch", "--all"]);
        run_with_fake_lfs(&["git", "lfs", "pull"]);

        let recorded = fs::read_to_string(&args_log).unwrap();
        assert!(recorded.contains("status\n"), "{recorded}");
        assert!(recorded.contains("fetch --all\n"), "{recorded}");
        assert!(recorded.contains("pull\n"), "{recorded}");

        // After `ord git lfs pull`, the object is present and `ord status` is clean.
        let status = stdout(&ok(ord_command(&ord, &["status"])));
        assert!(!status.contains("lfs objects missing"), "{status}");
    }

    #[test]
    fn init_and_colocate_surface_detected_submodules_and_lfs_pointers() {
        let ord = OrdHarness::new("init-interop-notices");
        let sub_src = ord.dir().join("subsrc");
        fs::create_dir_all(&sub_src).unwrap();
        git_in(&ord, &sub_src, &["init", "--quiet", "-b", "main"]);
        fs::write(sub_src.join("s.txt"), b"sub\n").unwrap();
        git_in(&ord, &sub_src, &["add", "s.txt"]);
        git_in(&ord, &sub_src, &["commit", "--quiet", "-m", "sub"]);

        init_git(&ord, "false");
        let url = sub_src.to_string_lossy().into_owned();
        git_in(
            &ord,
            &ord.work(),
            &["submodule", "add", "--quiet", &url, "libs/sub"],
        );
        fs::write(ord.work().join("a.bin"), pointer()).unwrap();
        git_in(&ord, &ord.work(), &["add", "-A"]);
        git_in(&ord, &ord.work(), &["commit", "--quiet", "-m", "seed"]);

        let init_out = stdout(&ok(ord_command(&ord, &["init"])));
        assert!(
            init_out.contains("ord git submodule update --init"),
            "expected submodule notice in ord init:\n{init_out}"
        );
        assert!(
            init_out.contains("ord git lfs pull"),
            "expected LFS notice in ord init:\n{init_out}"
        );
    }
}
