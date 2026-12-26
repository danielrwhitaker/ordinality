use super::*;

#[test]
fn recovery_after_ref_write_before_barrier_flushes_planned_refs_and_deletions() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let initial_main = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
    let initial_main = initial_main.trim().to_string();

    // Seed a branch to be deleted (`gone/old`) alongside a surviving sibling
    // (`gone/sibling`, keeping `refs/heads/gone` present) and a branch that
    // Git will move independently during the crash window (`keep/moved`).
    scratch.git(&["update-ref", "refs/heads/gone/old", &initial_main]);
    scratch.git(&["update-ref", "refs/heads/gone/sibling", &initial_main]);
    scratch.git(&["update-ref", "refs/heads/keep/moved", &initial_main]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    // Build a View that creates `topic/new`, deletes `gone/old`, and keeps
    // `main`, `gone/sibling`, and `keep/moved`.
    let old_view_id = scratch.fixture.idx.current_view().unwrap().clone();
    let old_view = View::decode(&scratch.fixture.repo.store().get(&old_view_id).unwrap()).unwrap();
    let main_tip = old_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .expect("main branch")
        .1
        .clone();
    let wc = old_view.working_copy.clone();
    let new_view = View::new(
        wc.clone(),
        vec![
            (b"gone/sibling".to_vec(), main_tip.clone()),
            (b"keep/moved".to_vec(), main_tip.clone()),
            (b"main".to_vec(), main_tip.clone()),
            (b"topic/new".to_vec(), main_tip.clone()),
        ],
    )
    .unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::SAVE,
        &new_view,
        &[main_tip, wc],
        None,
    )
    .unwrap();

    // Fail after `git update-ref` commits, before `flush_transaction_dirs`.
    interrupt_export_at(&mut scratch, fault::Point::BeforeRefsBarrier);
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/topic/new"]),
        format!("{initial_main}\n").as_bytes(),
        "topic/new should already be committed in Git before the barrier fault"
    );
    let gone_check = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "refs/heads/gone/old"],
    );
    assert!(
        !gone_check.status.success(),
        "gone/old should already be deleted in Git before the barrier fault"
    );

    // Move `keep/moved` independently in Git while export is interrupted.
    let moved_commit = String::from_utf8(scratch.git(&[
        "commit-tree",
        &format!("{initial_main}^{{tree}}"),
        "-p",
        &initial_main,
        "-m",
        "independent git move",
    ]))
    .unwrap();
    let moved_commit = moved_commit.trim().to_string();
    scratch.git(&["update-ref", "refs/heads/keep/moved", &moved_commit]);

    pqvcs_cli_core::repo::dir_flush_log::take();
    scratch.resume().unwrap();
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();

    let git_dir = Git::find(scratch.fixture.repo.root())
        .unwrap()
        .git_dir()
        .to_path_buf();
    let marker_dir_flush = flushed
        .iter()
        .rposition(|dir| *dir == scratch.fixture.repo.dir().join("git"))
        .expect("marker removal must flush .ord/git");
    for expected in [
        git_dir.clone(),
        git_dir.join("refs"),
        git_dir.join("refs/heads"),
        git_dir.join("refs/heads/gone"),
        git_dir.join("refs/heads/topic"),
    ] {
        let pos = flushed.iter().position(|dir| *dir == expected);
        assert!(
            pos.is_some_and(|pos| pos < marker_dir_flush),
            "{expected:?} was not flushed before marker removal on recovery: {flushed:?}"
        );
    }
    assert_eq!(
        scratch.git(&["rev-parse", "refs/heads/keep/moved"]),
        format!("{moved_commit}\n").as_bytes(),
        "recovery must not overwrite a ref that moved independently in Git"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_head_write_before_barrier_flushes_git_dir() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let initial_main = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
    let initial_main = initial_main.trim().to_string();

    // Detach HEAD at the exact same commit so the next export changes ONLY
    // HEAD (no ref updates, no index rewrite). That ensures `.git` is
    // flushed solely because of the HEAD recovery barrier.
    scratch.git(&["checkout", "-q", "--detach", &initial_main]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();

    // Fail after `update_head` writes `.git/HEAD`, before its barrier.
    interrupt_export_at(&mut scratch, fault::Point::BeforeHeadBarrier);
    assert_eq!(
        scratch.git(&["symbolic-ref", "HEAD"]),
        b"refs/heads/main\n",
        "HEAD should already be updated before the barrier fault"
    );

    pqvcs_cli_core::repo::dir_flush_log::take();
    scratch.resume().unwrap();
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();

    let git_dir = Git::find(scratch.fixture.repo.root())
        .unwrap()
        .git_dir()
        .to_path_buf();
    assert!(
        !flushed.contains(&git_dir.join("refs")),
        "HEAD-only recovery should not rely on ref barriers: {flushed:?}"
    );
    let marker_dir_flush = flushed
        .iter()
        .rposition(|dir| *dir == scratch.fixture.repo.dir().join("git"))
        .expect("marker removal must flush .ord/git");
    let head_dir_flush = flushed.iter().position(|dir| *dir == git_dir);
    assert!(
        head_dir_flush.is_some_and(|pos| pos < marker_dir_flush),
        "{git_dir:?} was not flushed for HEAD before marker removal: {flushed:?}"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn parse_marker_rejects_oversized_and_non_regular_files() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    fs::create_dir_all(f.repo.dir().join("git")).unwrap();
    let path = marker_path(&f.repo);

    // Oversized export-pending marker fails closed.
    fs::File::create(&path)
        .unwrap()
        .set_len(MAX_EXPORT_MARKER_BYTES + 1)
        .unwrap();
    assert!(matches!(
        parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
        Err(CliError::GitData(_))
    ));
    fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // FIFO does not block and fails closed.
        pqvcs_cli_git::mkfifo_for_test(&path, "0600");
        assert!(matches!(
            parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&path).unwrap();

        // Symlink to /dev/null fails closed.
        symlink("/dev/null", &path).unwrap();
        assert!(matches!(
            parse_marker(&f.repo, pqvcs_kernel::git::ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn sync_parks_foo_and_foo_slash_1_without_directory_file_collision_in_both_orders() {
    for (order, first_branch, second_branch) in [
        ("foo then foo/1", "foo", "foo/1"),
        ("foo/1 then foo", "foo/1", "foo"),
    ] {
        let mut scratch = Scratch::new();
        scratch.save_empty(1);
        scratch.export().unwrap();

        let mut parked_commits = BTreeMap::new();
        for (step, branch) in [(2u8, first_branch), (3u8, second_branch)] {
            scratch.git(&["checkout", "-qb", branch, "main"]);
            sync_round_trip(&mut scratch);

            // Diverge the branch in both ord and Git so sync parks the Git commit.
            save_branch_tip(&mut scratch, branch.as_bytes(), step);
            let message = format!("git drift on {branch} ({order})");
            scratch.git(&["commit", "--allow-empty", "-qm", &message]);
            let drifted = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
                .unwrap()
                .trim()
                .to_owned();
            parked_commits.insert(branch, drifted);

            sync_round_trip(&mut scratch);

            // Delete the head branch before creating the colliding sibling branch.
            scratch.git(&["checkout", "-q", "main"]);
            scratch.git(&["branch", "-D", branch]);
            sync_round_trip(&mut scratch);
        }

        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo/1"]))
                .unwrap()
                .trim(),
            parked_commits["foo"],
            "wrong parked ref for foo ({order})"
        );
        assert_eq!(
            String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo%2F1/1"]))
                .unwrap()
                .trim(),
            parked_commits["foo/1"],
            "wrong parked ref for foo/1 ({order})"
        );
    }
}

#[test]
fn rescue_tree_importer_stages_in_batch_and_ensure_rescue_flushes_before_marker() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::write(root.join("nested/staged.txt"), b"staged rescue content\n").unwrap();
    scratch.git(&["add", "nested/staged.txt"]);
    let tree_hex = String::from_utf8(scratch.git(&["write-tree"])).unwrap();
    let staged_tree = GitId::new(
        pqvcs_kernel::git::ObjectFormat::Sha1,
        &hex::decode(tree_hex.trim()).unwrap(),
    )
    .unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git).unwrap();
    let attrs =
        Attributes::from_git_tree(&scratch.fixture.repo, &mut reader, &staged_tree, &cfg).unwrap();

    // RescueTreeImporter stages objects in &batch without publishing before finish().
    let batch = scratch.fixture.repo.store().batch();
    let changed_attr_dirs = std::collections::HashSet::new();
    let mut tree_cache = pqvcs_cli_git::git::import::tree_cache::ParsedGitTreeCache::default();
    let staged_id = {
        let mut importer = RescueTreeImporter {
            repo: &scratch.fixture.repo,
            store: &batch,
            git: &git,
            cfg: &cfg,
            attrs: &attrs,
            parent_attrs: None,
            changed_attr_dirs: &changed_attr_dirs,
            reader: &mut reader,
            tree_cache: &mut tree_cache,
            scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
            warnings: Vec::new(),
        };
        importer.tree(&staged_tree, b"", None, None).unwrap()
    };
    assert!(batch.contains(&staged_id).unwrap());
    assert!(
        !scratch.fixture.repo.store().contains(&staged_id).unwrap(),
        "staged rescue tree must not be visible before finish()"
    );
    drop(batch);

    // End-to-end ensure_rescue commits the batch before writing marker and op.
    let sync_id = store(
        &scratch.fixture.repo,
        &GitSyncRecord::new(
            cfg.object_format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut marker = empty_marker(sync_id);
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        None,
        &mut marker,
    )
    .unwrap();

    let rescue = marker.rescue.expect("marker should record rescue");
    assert!(scratch
        .fixture
        .repo
        .store()
        .contains(&rescue.revision)
        .unwrap());
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert!(scratch
        .fixture
        .idx
        .creator(&rescue.revision)
        .unwrap()
        .is_some());
}

#[test]
fn aborted_rescue_leaves_zero_stray_temp_files_and_untouched_marker_and_oplog() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    let valid_blob = String::from_utf8(git_with_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"valid-staged-rescue-file\n",
    ))
    .unwrap();
    // Put a valid file before a missing blob so RescueTreeImporter stages
    // the valid file's blob into &batch and then returns CliError::GitData.
    let missing_blob = "1111111111111111111111111111111111111111";
    let bad_tree_input = format!(
        "100644 blob {}\ta.txt\n100644 blob {}\tz.txt\n",
        valid_blob.trim(),
        missing_blob
    );
    let bad_tree_hex = String::from_utf8(git_with_stdin(
        &root,
        &["mktree", "--missing"],
        bad_tree_input.as_bytes(),
    ))
    .unwrap();
    let bad_staged_tree = GitId::new(
        pqvcs_kernel::git::ObjectFormat::Sha1,
        &hex::decode(bad_tree_hex.trim()).unwrap(),
    )
    .unwrap();

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let sync_id = store(
        &scratch.fixture.repo,
        &GitSyncRecord::new(
            cfg.object_format,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut marker = empty_marker(sync_id);

    let objects_dir = scratch.fixture.repo.dir().join("objects");
    let before_objects = collect_object_files(&objects_dir);
    let before_ops = scratch.fixture.idx.ops().len();
    assert!(!marker_path(&scratch.fixture.repo).exists());

    let err = ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &bad_staged_tree,
        None,
        &mut marker,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::GitData(_)));

    let after_objects = collect_object_files(&objects_dir);
    assert_eq!(
        after_objects, before_objects,
        "aborted batched rescue must not leave published objects or temp files"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.fixture.idx.ops().len(), before_ops);
}

#[test]
fn sync_skips_legacy_unencoded_parked_ref_slot_without_deleting_it() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let initial = scratch.main().unwrap();

    // Pre-existing legacy unencoded parked ref under refs/ord/parked/foo/1/1.
    scratch.git(&["update-ref", "refs/ord/parked/foo/1/1", &initial]);
    scratch.git(&["checkout", "-qb", "foo", "main"]);
    sync_round_trip(&mut scratch);

    save_branch_tip(&mut scratch, b"foo", 2);
    scratch.git(&["commit", "--allow-empty", "-qm", "git drift on foo"]);
    let drifted = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();

    sync_round_trip(&mut scratch);

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo/1/1"]))
            .unwrap()
            .trim(),
        initial,
        "legacy unencoded parked ref must be preserved"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/foo/2"]))
            .unwrap()
            .trim(),
        drifted,
        "foo should skip colliding slot 1 and park at slot 2"
    );
}

#[cfg(unix)]
#[test]
fn steady_state_export_skips_index_cat_file_and_update_index_refresh() {
    let mut scratch = Scratch::new();
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"one\n").unwrap();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();

    let log_path = scratch.fixture.repo.dir().join("steady-spawns.log");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("sync-steady-log");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-steady-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    scratch._env.set("ORD_GIT", &wrapper);
    // Warm config/version cache for wrapper executable.
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"two\n").unwrap();
    scratch.save_file(2, b"a.txt", b"two\n");
    scratch.export().unwrap();
    fs::write(&log_path, b"").unwrap();

    // Steady-state export with single-file edit.
    let _ = pqvcs_cli_git::git::objects::take_cat_file_starts();
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"three\n").unwrap();
    scratch.save_file(3, b"a.txt", b"three\n");
    scratch.export().unwrap();
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    let log = fs::read_to_string(&log_path).unwrap();
    let spawns: Vec<&str> = log.lines().collect();
    let update_index_spawns = spawns.iter().filter(|l| l.contains("update-index")).count();
    let cat_file_spawns = spawns.iter().filter(|l| l.contains("cat-file")).count();
    assert_eq!(
        update_index_spawns, 0,
        "steady-state DIRC v2/v3 export should skip git update-index: {spawns:?}"
    );
    assert_eq!(
        cat_file_spawns, 0,
        "steady-state export on loose objects must not spawn cat-file --batch: {spawns:?}"
    );
    let status = scratch.git(&["status", "--porcelain"]);
    assert!(
        status.is_empty(),
        "working tree should be clean after steady-state export, got: {}",
        String::from_utf8_lossy(&status)
    );
}

#[cfg(unix)]
#[test]
fn packed_steady_state_export_skips_all_cat_file_spawns() {
    let mut scratch = Scratch::new();
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"one\n").unwrap();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();

    // Repack all Git objects so parent commit, trees, and blobs only exist in .pack.
    scratch.git(&["gc", "--quiet", "--prune=now"]);

    let log_path = scratch.fixture.repo.dir().join("packed-steady-spawns.log");
    let real_git_path = pqvcs_cli_git::git::binary::find_on_path().unwrap();
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("sync-packed-log");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-packed-log",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
            pqvcs_cli_git::git::binary::test_support::shell_quote(&log_path),
            pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git_path),
        ),
        "",
    );
    scratch._env.set("ORD_GIT", &wrapper);
    // Warm config/version cache for wrapper executable, then repack again.
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"two\n").unwrap();
    scratch.save_file(2, b"a.txt", b"two\n");
    scratch.export().unwrap();
    scratch.git(&["gc", "--quiet", "--prune=now"]);
    fs::write(&log_path, b"").unwrap();

    // Steady-state single-file edit and export in a fully packed repository.
    let _ = pqvcs_cli_git::git::objects::take_cat_file_starts();
    fs::write(scratch.fixture.repo.root().join("a.txt"), b"three\n").unwrap();
    scratch.save_file(3, b"a.txt", b"three\n");
    scratch.export().unwrap();
    assert_eq!(pqvcs_cli_git::git::objects::take_cat_file_starts(), 0);
    let log = fs::read_to_string(&log_path).unwrap();
    let spawns: Vec<&str> = log.lines().collect();
    let cat_file_spawns = spawns.iter().filter(|l| l.contains("cat-file")).count();
    assert_eq!(
        cat_file_spawns, 0,
        "packed steady-state export must not spawn any git cat-file process: {spawns:?}"
    );
    let status = scratch.git(&["status", "--porcelain"]);
    assert!(
        status.is_empty(),
        "working tree should be clean after packed steady-state export, got: {}",
        String::from_utf8_lossy(&status)
    );
}

#[test]
fn foreign_staged_index_entry_is_skipped_with_warning_and_export_completes() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    scratch.save_empty(1);
    scratch.export().unwrap();

    fs::write(root.join("staged.txt"), b"keep me\n").unwrap();
    scratch.git(&["add", "staged.txt"]);
    let blob = String::from_utf8(scratch.git(&["hash-object", "-w", "staged.txt"]))
        .unwrap()
        .trim()
        .to_owned();
    // Stage an HFS repository alias path that ord cannot represent alongside a normal file.
    let alias_cacheinfo = format!("100644,{blob},.git\u{200c}");
    scratch.git(&[
        "-c",
        "core.protectHFS=false",
        "update-index",
        "--add",
        "--cacheinfo",
        &alias_cacheinfo,
    ]);

    // Also verify RescueTreeImporter directly records a warning for both invalid names
    // and unsupported modes without returning CliError::GitData.
    let staged_tree_hex = String::from_utf8(scratch.git(&["write-tree"]))
        .unwrap()
        .trim()
        .to_owned();
    let staged_tree =
        GitId::new(ObjectFormat::Sha1, &hex::decode(&staged_tree_hex).unwrap()).unwrap();
    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git).unwrap();
    let attrs =
        Attributes::from_git_tree(&scratch.fixture.repo, &mut reader, &staged_tree, &cfg).unwrap();
    let changed_attr_dirs = std::collections::HashSet::new();
    let mut tree_cache = pqvcs_cli_git::git::import::tree_cache::ParsedGitTreeCache::default();
    let mut importer = RescueTreeImporter {
        repo: &scratch.fixture.repo,
        store: scratch.fixture.repo.store(),
        git: &git,
        cfg: &cfg,
        attrs: &attrs,
        parent_attrs: None,
        changed_attr_dirs: &changed_attr_dirs,
        reader: &mut reader,
        tree_cache: &mut tree_cache,
        scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
        warnings: Vec::new(),
    };
    let direct_tree = importer.tree(&staged_tree, b"", None, None).unwrap();
    assert_eq!(
        importer.warnings.len(),
        1,
        "expected one warning for the skipped foreign path: {:?}",
        importer.warnings
    );
    assert!(importer.warnings[0].contains("ord cannot represent"));
    let direct_loaded: Tree = load(&scratch.fixture.repo, &direct_tree).unwrap();
    assert!(direct_loaded.get(b"staged.txt").is_some());
    assert!(direct_loaded.get(".git\u{200c}".as_bytes()).is_none());

    // Now run the full export path (mirroring `ord save`) and verify the export marker
    // is cleared, the representable file is rescued, and subsequent resume/status works.
    scratch.save_empty(2);
    scratch.export().unwrap();
    assert!(
        !marker_exists(&scratch.fixture.repo),
        "export marker must not be stranded after rescuing a foreign index entry"
    );
    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1);
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"staged.txt"),
        b"keep me\n"
    );
    let rescued_change: Change = load(&scratch.fixture.repo, &rescues[0]).unwrap();
    let rescued_tree: Tree = load(&scratch.fixture.repo, &rescued_change.tree).unwrap();
    assert!(rescued_tree.get(".git\u{200c}".as_bytes()).is_none());

    // A subsequent resume (as run at the start of `ord status`) succeeds cleanly.
    scratch.resume().unwrap();
    assert!(!marker_exists(&scratch.fixture.repo));
}

#[test]
fn index_rescue_smudges_using_staged_gitattributes_instead_of_working_tree() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();
    // Working tree starts with `.gitattributes` disabling text conversion and no `ident`.
    let working_attrs = b"*.txt -text\n";
    fs::write(root.join(".gitattributes"), working_attrs).unwrap();
    scratch.git(&["add", ".gitattributes"]);
    scratch.save_file(1, b".gitattributes", working_attrs);
    scratch.export().unwrap();

    // Stage a modified `.gitattributes` in `.git/index` enabling CRLF smudging and `ident`,
    // while keeping the working tree's `.gitattributes` unchanged.
    let staged_attrs = b"line.txt text eol=crlf\nnotes.txt ident\n";
    let hash_stdin = |bytes: &[u8]| -> String {
        let mut child = std::process::Command::new("git")
            .current_dir(&root)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let staged_attrs_blob = hash_stdin(staged_attrs);
    let line_blob = hash_stdin(b"one\ntwo\n");
    let notes_blob = hash_stdin(b"$Id$\n");
    scratch.git(&[
        "update-index",
        "--cacheinfo",
        &format!("100644,{staged_attrs_blob},.gitattributes"),
    ]);
    scratch.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("100644,{line_blob},line.txt"),
    ]);
    scratch.git(&[
        "update-index",
        "--add",
        "--cacheinfo",
        &format!("100644,{notes_blob},notes.txt"),
    ]);

    // Advance ord without changing working-tree `.gitattributes`, triggering index rescue.
    scratch.save_file(2, b".gitattributes", working_attrs);
    scratch.export().unwrap();

    let rescues = rescue_operations(&scratch);
    assert_eq!(rescues.len(), 1, "staged index must be rescued");
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"line.txt"),
        b"one\r\ntwo\r\n",
        "rescued line.txt must be smudged with staged eol=crlf attributes"
    );
    assert_eq!(
        rescued_file(&scratch, &rescues[0], b"notes.txt"),
        format!("$Id: {notes_blob} $\n").into_bytes(),
        "rescued notes.txt must be smudged with staged ident attributes via AttributeScratch"
    );
}

#[test]
fn head_matches_plan_detects_concurrent_head_changes_without_scanning_unrelated_branches() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"one\n");
    scratch.export().unwrap();
    let main_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"])).unwrap();
    let main_tip_id =
        pqvcs_kernel::git::GitId::new(ObjectFormat::Sha1, &hex::decode(main_tip.trim()).unwrap())
            .unwrap();
    scratch.git(&["branch", "other", main_tip.trim()]);
    scratch.git(&["branch", "unrelated", main_tip.trim()]);

    let git = Git::find(scratch.fixture.repo.root()).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let planned_main = HeadState::Attached(b"refs/heads/main".to_vec());

    // Matching attached HEAD.
    assert!(
        head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "attached main at expected tip must match"
    );

    // Concurrent branch-tip change on main.
    let moved_commit = String::from_utf8(scratch.git(&[
        "commit-tree",
        &format!("{}^{{tree}}", main_tip.trim()),
        "-p",
        main_tip.trim(),
        "-m",
        "concurrent move",
    ]))
    .unwrap();
    let moved_hex = moved_commit.trim();
    scratch.git(&["update-ref", "refs/heads/main", moved_hex]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "branch tip movement must be detected"
    );

    // Concurrent detachment to a different commit.
    scratch.git(&["checkout", "-q", "--detach", moved_hex]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "detachment to another commit must be detected"
    );

    // Concurrent attachment to a different branch at a different commit.
    scratch.git(&["update-ref", "refs/heads/other", moved_hex]);
    scratch.git(&["checkout", "-q", "other"]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_main, Some(&main_tip_id)).unwrap(),
        "attachment to another branch at different tip must be detected"
    );

    // Unborn branch target mismatch when HEAD moves to another unborn branch.
    let planned_unborn = HeadState::Unborn(b"refs/heads/unborn-a".to_vec());
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/unborn-a"]);
    assert!(
        head_matches_plan(&git, &cfg, &planned_unborn, None).unwrap(),
        "matching unborn HEAD must match"
    );
    scratch.git(&["symbolic-ref", "HEAD", "refs/heads/unborn-b"]);
    assert!(
        !head_matches_plan(&git, &cfg, &planned_unborn, None).unwrap(),
        "different unborn HEAD must not match"
    );

    // On Unix, also verify zero full `for-each-ref` scans occur on Files and Reftable.
    #[cfg(unix)]
    {
        scratch.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
        let real_exe = git.exe().display().to_string();
        let log_path = scratch.fixture.repo.dir().join("head-check-calls.log");
        let unix_script = format!(
            "#!/bin/sh\n\
             echo \"$@\" >> \"{}\"\n\
             exec \"{}\" \"$@\"\n",
            log_path.display(),
            real_exe
        );
        let _bin_dir = pqvcs_cli_git::git::binary::test_support::TestDir::new_executable(
            "sync-head-check-wrap",
        );
        let wrapper = fake_git(
            _bin_dir.path(),
            "git-head-check-wrap",
            &unix_script,
            "@echo off\r\n",
        );
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);
        let wrapped = Git::find(scratch.fixture.repo.root()).unwrap();
        let _ = fs::write(&log_path, "");
        let moved_id =
            pqvcs_kernel::git::GitId::new(ObjectFormat::Sha1, &hex::decode(moved_hex).unwrap())
                .unwrap();
        assert!(head_matches_plan(&wrapped, &cfg, &planned_main, Some(&moved_id)).unwrap());
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.trim().is_empty(),
            "Files backend loose HEAD check should spawn zero git subprocesses, got:\n{logged}"
        );
    }
}

#[test]
fn filter_updates_defers_all_branch_refs_during_git_operation_even_when_detached() {
    let old_id = GitId::new(pqvcs_kernel::git::ObjectFormat::Sha1, &[0x11; 20]).unwrap();
    let new_id = GitId::new(pqvcs_kernel::git::ObjectFormat::Sha1, &[0x22; 20]).unwrap();
    let make_update = |name: &[u8]| RefUpdate {
        name: name.to_vec(),
        old: Some(old_id.clone()),
        new: Some(new_id.clone()),
    };

    // Detached HEAD during a rebase: every refs/heads/* update is deferred.
    let planned = vec![
        make_update(b"refs/heads/main"),
        make_update(b"refs/heads/topic"),
        make_update(b"refs/tags/v1"),
    ];
    let (kept, deferred) = filter_updates(planned, Some("rebase"), None);
    assert!(deferred);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].name, b"refs/tags/v1");

    // Attached HEAD during a merge: both the attached branch and other
    // refs/heads/* branches are deferred.
    let planned = vec![
        make_update(b"refs/heads/main"),
        make_update(b"refs/heads/topic"),
    ];
    let (kept, deferred) = filter_updates(planned, Some("merge"), Some(b"refs/heads/topic"));
    assert!(deferred);
    assert!(kept.is_empty());

    // No active Git operation: all updates are kept and deferred is false.
    let planned = vec![
        make_update(b"refs/heads/main"),
        make_update(b"refs/heads/topic"),
    ];
    let (kept, deferred) = filter_updates(planned, None, None);
    assert!(!deferred);
    assert_eq!(kept.len(), 2);
}
