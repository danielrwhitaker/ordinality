//! Windows-only Git bridge integration tests.
//!
//! These tests need Git for Windows' filesystem and conversion behavior. Linux
//! CI compiles the module to nothing; the Windows gate runs them.
#![cfg(windows)]

mod tests {
    use std::fs;
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use crate::cli_git_colocate::{git_ok, ok, ord_command};
    use pqvcs_cli_test_support::git::{colocated_repo, git, init_git};
    use pqvcs_cli_test_support::{stderr, OrdHarness};

    fn save(ord: &OrdHarness, path: &str, bytes: &[u8], message: &str) {
        fs::write(ord.work().join(path), bytes).unwrap();
        ok(ord_command(ord, &["save", "-m", message]));
    }

    fn write_payload_blob(ord: &OrdHarness, bytes: &[u8]) -> String {
        fs::write(ord.work().join("payload.tmp"), bytes).unwrap();
        let blob = git_ok(ord, &["hash-object", "-w", "payload.tmp"]);
        fs::remove_file(ord.work().join("payload.tmp")).unwrap();
        String::from_utf8(blob).unwrap().trim().to_owned()
    }

    fn stage_cacheinfo(ord: &OrdHarness, mode: &str, blob: &str, path: &str) {
        let cacheinfo = format!("{mode},{blob},{path}");
        let out = git(
            ord,
            ["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
        );
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    fn autocrlf_true_round_trips_with_a_clean_git_status() {
        let ord = OrdHarness::shared("windows-autocrlf-roundtrip");
        init_git(&ord, "true");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "a.txt", b"one\r\ntwo\r\n", "crlf one");
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&ord, &["show", "HEAD:a.txt"]), b"one\ntwo\n");

        save(&ord, "a.txt", b"one\r\nthree\r\n", "crlf two");
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&ord, &["show", "HEAD:a.txt"]), b"one\nthree\n");
        assert_eq!(
            fs::read(ord.work().join("a.txt")).unwrap(),
            b"one\r\nthree\r\n"
        );
    }

    #[test]
    fn filemode_false_keeps_executable_entries() {
        let ord = OrdHarness::shared("windows-filemode-executable");
        init_git(&ord, "false");
        let config = git(&ord, ["config", "--local", "core.filemode", "false"]);
        assert!(config.status.success(), "{config:?}");
        let blob = write_payload_blob(&ord, b"echo executable\r\n");
        stage_cacheinfo(&ord, "100755", &blob, "tool.sh");
        let commit = git(&ord, ["commit", "-q", "-m", "executable"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(&ord, ["checkout", "-f", "HEAD", "--", "tool.sh"]);
        assert!(checkout.status.success(), "{checkout:?}");

        ok(ord_command(&ord, &["init"]));
        let status = ok(ord_command(&ord, &["status"]));
        assert!(status.status.success(), "{status:?}");
        ok(ord_command(
            &ord,
            &["save", "--allow-empty", "-m", "keep executable"],
        ));
        let entry = git_ok(&ord, &["ls-files", "-s", "tool.sh"]);
        assert!(entry.starts_with(b"100755 "), "{entry:?}");
        let tree = git_ok(&ord, &["ls-tree", "HEAD", "tool.sh"]);
        assert!(tree.starts_with(b"100755 "), "{tree:?}");
    }

    #[test]
    fn symlinks_git_writes_as_files_stay_symlinks() {
        let ord = OrdHarness::shared("windows-symlink-file");
        init_git(&ord, "false");
        let config = git(&ord, ["config", "--local", "core.symlinks", "false"]);
        assert!(config.status.success(), "{config:?}");
        let blob = write_payload_blob(&ord, b"target.txt");
        stage_cacheinfo(&ord, "120000", &blob, "link");
        let commit = git(&ord, ["commit", "-q", "-m", "symlink"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(&ord, ["checkout", "-f", "HEAD", "--", "link"]);
        assert!(checkout.status.success(), "{checkout:?}");
        assert_eq!(fs::read(ord.work().join("link")).unwrap(), b"target.txt");

        ok(ord_command(&ord, &["init"]));
        let status = ok(ord_command(&ord, &["status"]));
        let text = String::from_utf8_lossy(&status.stdout);
        assert!(!text.contains("deleted link"), "{text}");
        assert!(!text.contains("kind changed link"), "{text}");
        ok(ord_command(
            &ord,
            &["save", "--allow-empty", "-m", "keep link"],
        ));
        let tree = git_ok(&ord, &["ls-tree", "HEAD", "link"]);
        assert!(tree.starts_with(b"120000 "), "{tree:?}");
    }

    #[test]
    fn case_only_git_mv_imports_and_verifies() {
        let ord = colocated_repo("windows-case-only-git-mv");
        save(&ord, "Name.txt", b"case rename\n", "before rename");
        let mv = git(&ord, ["mv", "-f", "Name.txt", "name.txt"]);
        assert!(mv.status.success(), "{mv:?}");
        let commit = git(&ord, ["commit", "-q", "-m", "case-only rename"]);
        assert!(commit.status.success(), "{commit:?}");

        ok(ord_command(&ord, &["git", "sync"]));
        ok(ord_command(&ord, &["verify"]));
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
        assert_eq!(git_ok(&ord, &["show", "HEAD:name.txt"]), b"case rename\n");
    }

    #[test]
    fn index_lock_held_by_a_second_process_retries_then_completes() {
        let ord = colocated_repo("windows-index-lock-process");
        save(&ord, "note.txt", b"first\r\n", "first");
        let lock = ord.work().join(".git/index.lock");
        fs::write(&lock, b"held by a second process\r\n").unwrap();
        let ready = ord.dir().join("lock-ready");
        let release = ord.dir().join("lock-release");
        let script = ord.dir().join("hold-index-lock.ps1");
        fs::write(
            &script,
            "$lock = [System.IO.File]::Open($env:TEST_INDEX_LOCK, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)\r\n[System.IO.File]::WriteAllText($env:TEST_LOCK_READY, \"ready\")\r\nwhile (-not (Test-Path $env:TEST_LOCK_RELEASE)) { Start-Sleep -Milliseconds 25 }\r\n$lock.Close()\r\n",
        )
        .unwrap();
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(&script)
            .env("TEST_INDEX_LOCK", &lock)
            .env("TEST_LOCK_READY", &ready)
            .env("TEST_LOCK_RELEASE", &release)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !ready.exists() {
            if start.elapsed() >= Duration::from_secs(60) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("lock holder never started");
            }
            assert!(child.try_wait().unwrap().is_none(), "lock holder exited");
            thread::sleep(Duration::from_millis(10));
        }

        fs::write(ord.work().join("note.txt"), b"second\r\n").unwrap();
        let saved = ok(ord_command(&ord, &["save", "-m", "second"]));
        assert!(
            stderr(&saved).contains("Git index update is pending"),
            "{saved:?}"
        );
        fs::write(&release, b"release\r\n").unwrap();
        let holder = child.wait_with_output().unwrap();
        assert!(holder.status.success(), "{holder:?}");
        fs::remove_file(&lock).unwrap();

        ok(ord_command(&ord, &["git", "sync"]));
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn marker_repo_survives_git_clean_fdx_and_fd_x() {
        let ord = colocated_repo("windows-marker-clean");
        let oplog = ord.work().join(".ord/oplog");
        let before = fs::read(&oplog).unwrap();

        for flag in ["-fdx", "-fdX"] {
            let clean = git(&ord, ["clean", flag]);
            assert!(clean.status.success(), "git clean {flag}: {clean:?}");
            assert_eq!(fs::read(&oplog).unwrap(), before, "git clean {flag}");
            assert!(ord.work().join(".ord/.git/HEAD").is_file(), "{flag}");
            assert!(ord.work().join(".ord/git/config").is_file(), "{flag}");
        }
    }

    #[test]
    fn git_for_windows_reads_a_loose_object_written_by_ord() {
        let ord = colocated_repo("windows-loose-object");
        save(&ord, "loose.txt", b"loose object bytes\r\n", "loose object");
        let id = git_ok(&ord, &["rev-parse", "HEAD"]);
        let id = String::from_utf8(id).unwrap().trim().to_owned();
        let (dir, rest) = id.split_at(2);
        let object = ord.work().join(".git/objects").join(dir).join(rest);
        assert!(
            object.is_file(),
            "HEAD was not written as a loose object: {object:?}"
        );

        let body = git_ok(&ord, &["cat-file", "commit", &id]);
        assert!(body.windows(10).any(|w| w == b"ord-change"), "{body:?}");
        let fsck = git(&ord, ["fsck", "--strict"]);
        assert!(fsck.status.success(), "{fsck:?}");
    }

    #[test]
    fn case_only_directory_rename_checkout_replaces_empty_and_protects_non_empty() {
        let ord = colocated_repo("windows-case-dir-rename");

        fs::create_dir_all(ord.work().join("Dir")).unwrap();
        save(&ord, "Dir/file.txt", b"upper dir\r\n", "upper dir");

        // Rename `Dir/file.txt` to `dir/file.txt` via Git and sync into Ordinality.
        let mv = git(&ord, ["mv", "-f", "Dir/file.txt", "dir/file.txt"]);
        assert!(mv.status.success(), "{mv:?}");
        let commit = git(&ord, ["commit", "-q", "-m", "lower dir"]);
        assert!(commit.status.success(), "{commit:?}");
        ok(ord_command(&ord, &["git", "sync"]));

        // 1) Empty wrong-case ancestor: restoring back to `@--` replaces empty
        //    `dir` with `Dir` and writes `Dir/file.txt`.
        ok(ord_command(&ord, &["restore", "--from", "@--"]));
        let listed: Vec<String> = fs::read_dir(ord.work())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            listed.iter().any(|name| name == "Dir"),
            "expected empty ancestor to be replaced with `Dir`, got {listed:?}"
        );
        assert_eq!(
            fs::read(ord.work().join("Dir/file.txt")).unwrap(),
            b"upper dir\r\n"
        );

        // 2) Non-empty wrong-case ancestor: place an untracked file in `Dir` and
        //    restore to the lower-case revision `@-`. Ordinality must preserve the
        //    untracked file and refuse to write into the wrong-case directory.
        // Ord snapshots every file, so the file must be ignored to stay untouched.
        fs::write(ord.work().join(".git/info/exclude"), b"untracked.txt\n").unwrap();
        fs::write(ord.work().join("Dir/untracked.txt"), b"keep untracked\r\n").unwrap();
        let restored = ok(ord_command(&ord, &["restore", "--from", "@-"]));
        let stdout = String::from_utf8_lossy(&restored.stdout);
        assert_eq!(
            fs::read(ord.work().join("Dir/untracked.txt")).unwrap(),
            b"keep untracked\r\n"
        );
        assert!(
            !ord.work().join("Dir/file.txt").exists(),
            "must not write renamed file into wrong-case non-empty Dir; stdout={stdout}"
        );
    }

    #[test]
    fn mixed_case_head_syncs_and_saves_without_git_busy() {
        let ord = colocated_repo("windows-mixed-case-head");
        save(&ord, "note.txt", b"first\r\n", "first");

        // Point `.git/HEAD` at a mixed-case spelling of `refs/heads/main`.
        fs::write(ord.work().join(".git/HEAD"), b"ref: refs/heads/Main\n").unwrap();

        ok(ord_command(&ord, &["git", "sync"]));
        save(&ord, "note.txt", b"second\r\n", "second");

        let head = git_ok(&ord, &["rev-parse", "HEAD"]);
        let main = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        assert_eq!(head, main);
        assert!(git_ok(&ord, &["status", "--porcelain"]).is_empty());
    }

    #[test]
    fn loose_ref_overrides_packed_ref_differing_only_in_case() {
        let ord = colocated_repo("windows-loose-over-packed-case");
        save(&ord, "a.txt", b"one\r\n", "one");
        let first = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        save(&ord, "a.txt", b"two\r\n", "two");

        let pack = git(&ord, ["pack-refs", "--all"]);
        assert!(pack.status.success(), "{pack:?}");
        // Write a loose ref with different case from the packed `refs/heads/main`.
        fs::write(
            ord.work().join(".git/refs/heads/Main"),
            format!("{first}\n"),
        )
        .unwrap();

        ok(ord_command(&ord, &["git", "sync"]));
        ok(ord_command(&ord, &["verify"]));
    }

    #[test]
    fn case_colliding_branch_export_warns_without_git_busy() {
        let ord = colocated_repo("windows-case-colliding-branches");
        save(&ord, "a.txt", b"one\r\n", "one");
        let first = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        save(&ord, "a.txt", b"two\r\n", "two");
        let second = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        let pack = git(&ord, ["pack-refs", "--all"]);
        assert!(pack.status.success(), "{pack:?}");
        let packed_path = ord.work().join(".git/packed-refs");
        // Appended refs are unsorted, so drop the `sorted` trait Git binary-searches on.
        let mut packed = fs::read_to_string(&packed_path)
            .unwrap()
            .replace(" sorted", "");
        packed.push_str(&format!("{first} refs/heads/Feature\n"));
        packed.push_str(&format!("{second} refs/heads/feature\n"));
        fs::write(&packed_path, packed).unwrap();

        // Sync imports both packed branches and warns instead of looping into GitBusy.
        ok(ord_command(&ord, &["git", "sync"]));
        let saved = ok(ord_command(
            &ord,
            &["save", "--allow-empty", "-m", "after collision"],
        ));
        let err_text = stderr(&saved);
        assert!(
            !err_text.contains("GitBusy") && !err_text.contains("busy"),
            "unexpected busy failure: {err_text}"
        );
    }

    #[test]
    fn sparse_checkout_case_folding_avoids_duplicate_entries() {
        let ord = colocated_repo("windows-sparse-case-folding");
        fs::create_dir_all(ord.work().join("Sparse")).unwrap();
        save(&ord, "Sparse/Hidden.txt", b"original\r\n", "initial sparse");
        save(&ord, "visible.txt", b"shown\r\n", "visible");

        let cfg_sparse = git(&ord, ["config", "--local", "core.sparseCheckout", "true"]);
        assert!(cfg_sparse.status.success(), "{cfg_sparse:?}");
        // NTFS finds the wrong-case file, so Git would otherwise clear skip-worktree.
        let cfg_outside = git(
            &ord,
            [
                "config",
                "--local",
                "sparse.expectFilesOutsideOfPatterns",
                "true",
            ],
        );
        assert!(cfg_outside.status.success(), "{cfg_outside:?}");
        let skip = git(
            &ord,
            ["update-index", "--skip-worktree", "Sparse/Hidden.txt"],
        );
        assert!(skip.status.success(), "{skip:?}");
        fs::remove_file(ord.work().join("Sparse/Hidden.txt")).unwrap();
        fs::remove_dir(ord.work().join("Sparse")).unwrap();
        fs::create_dir_all(ord.work().join("sparse")).unwrap();
        fs::write(
            ord.work().join("sparse/hidden.txt"),
            b"wrong-case stale on disk\r\n",
        )
        .unwrap();

        ok(ord_command(&ord, &["status"]));
        ok(ord_command(
            &ord,
            &["save", "--allow-empty", "-m", "sparse scan"],
        ));
        let names =
            String::from_utf8(git_ok(&ord, &["ls-tree", "-r", "--name-only", "HEAD"])).unwrap();
        let lines: Vec<&str> = names.lines().collect();
        assert!(lines.contains(&"Sparse/Hidden.txt"), "{lines:?}");
        assert!(
            !lines.contains(&"sparse/hidden.txt"),
            "sparse skip-worktree must not create duplicate case-colliding entries: {lines:?}"
        );
    }
}
