use super::*;

#[test]
fn import_limit_stops_at_boundary_commits() {
    let (mut f, mut env) = start_repo("limit");
    commit_empty(&f, "base");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    for message in ["c1", "c2", "c3", "c4"] {
        commit_empty(&f, message);
    }
    env.set(IMPORT_LIMIT_ENV, "2");
    import_now(&mut f);

    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 2);
    let records: Vec<GitCommitRecord> = sync.commits.iter().map(|id| object(&f, id)).collect();
    assert_eq!(
        hex::encode(records[0].id.bytes()),
        text(&git(&root(&f), &["rev-parse", "HEAD~1"]))
    );
    assert_eq!(
        hex::encode(records[1].id.bytes()),
        text(&git(&root(&f), &["rev-parse", "HEAD"]))
    );
    let older = change(&f, &records[0].revision);
    let newer = change(&f, &records[1].revision);
    assert!(
        older.parents.is_empty(),
        "commit beyond the limit is a boundary"
    );
    assert_eq!(newer.parents, vec![records[0].revision.clone()]);
}

#[test]
fn changed_tips_are_imported_before_ancestors_use_the_limit() {
    let (mut f, mut env) = start_repo("tips-before-ancestors");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let mut main = base.clone();
    let mut topic = base;
    for n in 0..3 {
        main = commit_tree(&f, &main, &format!("main {n}"));
        topic = commit_tree(&f, &topic, &format!("topic {n}"));
    }
    git(&root, &["update-ref", "refs/heads/main", &main]);
    git(&root, &["update-ref", "refs/heads/topic", &topic]);
    env.set(IMPORT_LIMIT_ENV, "3");
    import_now(&mut f);

    assert_eq!(latest_sync(&f).commits.len(), 3);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), main);
    assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), topic);
}

#[test]
fn conversion_modes_submodules_foreign_entries_and_ord_warning() {
    let (mut f, _env) = start_repo("conversion");
    let root = root(&f);
    let base = commit_empty(&f, "base");
    fs::write(root.join("exec"), b"#!/bin/sh\n").unwrap();
    git(&root, &["add", "exec"]);
    git(&root, &["update-index", "--chmod=+x", "exec"]);
    let blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"content",
    ));
    let link_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"target",
    ));
    let attrs_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"crlf.txt text eol=crlf\n",
    ));
    let lf_blob = text(&git_stdin(
        &root,
        &["hash-object", "-w", "--stdin"],
        b"a\nb\n",
    ));
    for (mode, oid, path) in [
        ("100644", blob.as_str(), "file"),
        ("100644", attrs_blob.as_str(), ".gitattributes"),
        ("100644", lf_blob.as_str(), "crlf.txt"),
        ("100644", blob.as_str(), ".ord/in"),
        ("120000", link_blob.as_str(), "link"),
        ("160000", base.as_str(), "sub"),
    ] {
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("{mode},{oid},{path}"),
            ],
        );
    }
    commit_empty(&f, "tip");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let sync = latest_sync(&f);
    assert_eq!(sync.commits.len(), 1);
    let record: GitCommitRecord = object(&f, &sync.commits[0]);
    assert_eq!(record.origin, Origin::Observed);
    let imported = change(&f, &record.revision);
    let flat = flat(&f, &imported.tree);
    assert_eq!(flat[b"file".as_slice()].kind, EntryKind::File);
    assert_eq!(flat[b"exec".as_slice()].kind, EntryKind::Executable);
    assert_eq!(flat[b"link".as_slice()].kind, EntryKind::Symlink);
    assert_eq!(flat[b"sub".as_slice()].kind, EntryKind::Submodule);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"crlf.txt".as_slice()].target)
            .unwrap(),
        b"a\r\nb\r\n"
    );
    let link: GitLink = object(&f, &flat[b"sub".as_slice()].target);
    assert_eq!(hex::encode(link.id.bytes()), base);
    assert!(!flat.contains_key(b".ord/in".as_slice()));
    assert_eq!(record.foreign_entries().len(), 1);
    assert_eq!(record.foreign_entries()[0].path, b".ord");
    let warning = foreign_warning(b".ord", &record.id).unwrap();
    assert!(warning.contains(".ord"));
    assert!(warning.contains(&hex::encode(record.id.bytes())));
}

#[test]
fn revision_reachability_follows_only_first_class_parents() {
    let f = fixture();
    let parent_change = Change {
        id: ChangeId([90; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: store(f.repo.store(), &Tree::empty()).unwrap(),
        description: b"parent".to_vec(),
        time: 0,
    };
    let parent = store(f.repo.store(), &parent_change).unwrap();
    let child = store(
        f.repo.store(),
        &Change {
            id: ChangeId([91; 16]),
            parents: vec![parent.clone()],
            predecessors: Vec::new(),
            tree: parent_change.tree.clone(),
            description: b"child".to_vec(),
            time: 0,
        },
    )
    .unwrap();
    let unrelated = store(
        f.repo.store(),
        &Change {
            id: ChangeId([92; 16]),
            parents: Vec::new(),
            predecessors: vec![parent.clone()],
            tree: parent_change.tree,
            description: b"predecessor is not ancestry".to_vec(),
            time: 0,
        },
    )
    .unwrap();
    assert!(revision_reaches(f.repo.store(), &child, &parent).unwrap());
    assert!(!revision_reaches(f.repo.store(), &unrelated, &parent).unwrap());
    assert!(revision_reaches(f.repo.store(), &parent, &parent).unwrap());
}

#[test]
fn rejects_30_level_shared_subtree_git_dag_within_budget() {
    let (mut f, _env) = start_repo("dag-30");
    let root = root(&f);
    let (tree_id, commit_id) = build_shared_subtree_dag(&root, 30);
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();

    let git_handle = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
    assert_eq!(
        available_commit_tree(&mut reader, &commit_id).unwrap(),
        Some(tree_id.clone())
    );
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    assert!(matches!(
        attribute_probe_tree(
            &f.repo,
            f.repo.store(),
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            None,
            None,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));
    let mut shape = GitTreeShape::default();
    let mut budget_cache = TreeBudgetCache::new();
    assert!(matches!(
        flatten_git_tree(
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            b"",
            true,
            &mut budget_cache,
            &mut tree_cache,
            &mut shape
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));

    let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            ))
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn rejects_300_level_nested_git_and_ord_trees_within_budget() {
    let (mut f, _env) = start_repo("deep-300");
    let root = root(&f);
    let (tree_id, commit_id) = build_nested_git_tree(&root, 300);
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();

    let git_handle = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
    assert!(matches!(
        available_commit_tree(&mut reader, &commit_id),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    assert!(matches!(
        attribute_probe_tree(
            &f.repo,
            f.repo.store(),
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            None,
            None,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    let mut shape = GitTreeShape::default();
    let mut budget_cache = TreeBudgetCache::new();
    assert!(matches!(
        flatten_git_tree(
            &mut reader,
            ObjectFormat::Sha1,
            &tree_id,
            b"",
            true,
            &mut budget_cache,
            &mut tree_cache,
            &mut shape
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            ))
        ),
        "unexpected error: {err:?}"
    );

    let batch = f.repo.store().batch();
    let mut ord_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
    for _ in 0..300 {
        ord_tree = batch
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"d".to_vec(),
                    kind: EntryKind::Directory,
                    target: ord_tree,
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
    }
    batch.finish().unwrap();
    let mut flat_out = BTreeMap::new();
    assert!(matches!(
        flatten_tree(f.repo.store(), &ord_tree, b"", &mut flat_out),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
}

#[test]
fn attribute_probe_prunes_unchanged_sibling_with_gitattributes() {
    let (mut f, _env) = start_repo("probe-unchanged-sibling");
    let root = root(&f);
    fs::create_dir_all(root.join("alpha")).unwrap();
    fs::create_dir_all(root.join("beta")).unwrap();
    fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("alpha/a.txt"), b"one\ntwo\n").unwrap();
    fs::write(root.join("beta/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("beta/b.txt"), b"first\nsecond\n").unwrap();
    git(&root, &["add", "."]);
    commit_empty(&f, "initial");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    fs::write(root.join("beta/b.txt"), b"first\nsecond\nthird\n").unwrap();
    git(&root, &["add", "beta/b.txt"]);
    commit_empty(&f, "modify beta only");

    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);
    let reads = take_attribute_probe_tree_reads();
    assert!(
        reads <= 6,
        "unchanged sibling directory should be pruned (expected <= 6 tree reads, got {reads})"
    );

    let tip = branch_revision(&f, b"main");
    let tip_flat = flat(&f, &change(&f, &tip).tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &tip_flat[b"alpha/a.txt".as_slice()].target)
            .unwrap(),
        b"one\r\ntwo\r\n"
    );
    assert_eq!(
        pqvcs_kernel::chunk::read_file(f.repo.store(), &tip_flat[b"beta/b.txt".as_slice()].target)
            .unwrap(),
        b"first\r\nsecond\r\nthird\r\n"
    );
}

#[test]
fn checkout_tree_for_move_probes_directory_deleted_from_working_copy() {
    let (mut f, _env) = start_repo("probe-wc-delete-move");
    let root = root(&f);
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("sub/keep.txt"), b"x\ny\n").unwrap();
    fs::write(root.join("top.txt"), b"v1\n").unwrap();
    git(&root, &["add", "."]);
    let c1 = commit_empty(&f, "c1");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Create a second commit where `sub/` is unchanged relative to `c1`,
    // while `top.txt` changes.
    fs::write(root.join("top.txt"), b"v2\n").unwrap();
    git(&root, &["add", "top.txt"]);
    let c2 = commit_empty(&f, "c2");

    // Simulate a working copy that deleted `sub/` before HEAD moved from c1 to c2.
    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();
    let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
    let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
    let c1_tree = parse_commit_body(
        cfg.object_format,
        &pqvcs_cli_git::git::import::walk::object(&mut reader, &c1_id, GitObjectType::Commit)
            .unwrap(),
    )
    .unwrap()
    .tree;
    let c2_tree = parse_commit_body(
        cfg.object_format,
        &pqvcs_cli_git::git::import::walk::object(&mut reader, &c2_id, GitObjectType::Commit)
            .unwrap(),
    )
    .unwrap()
    .tree;

    // With `old_working_tree` missing `sub/`, `attribute_probe_tree` must NOT
    // prune `sub/` even though its Git tree ID matches `c1_tree`.
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let probe = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        Some(&c1_tree),
        Some(&empty_tree),
        &mut cache,
        &mut tree_cache,
    )
    .unwrap()
    .expect("probe must include sub/.gitattributes when parent_ord lacks sub/");
    let probe_flat = flat(&f, &probe);
    assert!(probe_flat.contains_key(b"sub/.gitattributes".as_slice()));

    // Also exercise `checkout_tree_for_move` end-to-end when `sub/` was deleted
    // in `old_working_tree` and `c2` adds a new file under `sub/`.
    fs::write(root.join("sub/added.txt"), b"hello\nworld\n").unwrap();
    git(&root, &["add", "sub/added.txt"]);
    let c3 = commit_empty(&f, "c3");
    let c3_id = GitId::new(cfg.object_format, &hex::decode(&c3).unwrap()).unwrap();
    let mut budget_cache = TreeBudgetCache::new();
    let mut attrs_loader = AttributesLoader::new(&f.repo, &cfg);
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);
    let wc_tree = checkout_tree_for_move(
        &f.repo,
        f.repo.store(),
        &git_bin,
        &cfg,
        &mut reader,
        &empty_tree,
        CheckoutMove {
            old_commit: Some(&c1_id),
            new_commit: &c3_id,
            old_working_tree: &empty_tree,
            fallback_tree: &empty_tree,
            target_reuse: TargetTreeReuse::Disabled,
            new_commit_has_foreign: true,
        },
        &mut cache,
        &mut budget_cache,
        &mut tree_cache,
        &mut attrs_loader,
        &mut scratch,
    )
    .unwrap();
    let wc_flat = flat(&f, &wc_tree);
    assert_eq!(
        pqvcs_kernel::chunk::read_file(
            f.repo.store(),
            &wc_flat[b"sub/added.txt".as_slice()].target,
        )
        .unwrap(),
        b"hello\r\nworld\r\n"
    );
}

#[test]
fn incremental_import_does_not_walk_unchanged_subtrees_in_attribute_probe() {
    let (mut f, _env) = start_repo("probe-incremental-read-count");
    let root = root(&f);
    let dir_count = 64_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    commit_empty(&f, "initial 64 dirs");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    // Create 5 incremental commits, each modifying only 1 directory.
    let commit_count = 5_usize;
    for step in 0..commit_count {
        let target = root.join(format!("d{step:03}/file.txt"));
        fs::write(&target, format!("updated {step}\n")).unwrap();
        git(&root, &["add", &format!("d{step:03}/file.txt")]);
        commit_empty(&f, &format!("update {step}"));
    }

    let _ = take_attribute_probe_tree_reads();
    import_now(&mut f);
    let reads = take_attribute_probe_tree_reads();
    // Each commit visits root + parent root + 1 changed leaf dir = 3 reads,
    // plus checkout_tree_for_move at most 2 + commit_count reads.
    // Without pruning, 5 commits + checkout_tree_for_move would read > 300 trees.
    assert!(
        reads < dir_count,
        "expected O(changed_directories) tree reads (< {dir_count}), got {reads}"
    );
}

#[test]
fn attribute_probe_memoizes_full_probes_and_never_caches_pruned_results() {
    let (mut f, _env) = start_repo("probe-memoize-cache");
    let root = root(&f);
    fs::create_dir_all(root.join("alpha")).unwrap();
    fs::create_dir_all(root.join("beta")).unwrap();
    fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
    fs::write(root.join("alpha/a.txt"), b"one\n").unwrap();
    fs::write(root.join("beta/b.txt"), b"v1\n").unwrap();
    git(&root, &["add", "."]);
    let c1 = commit_empty(&f, "c1");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let c1_rev = branch_revision(&f, b"main");
    let c1_ord_tree = change(&f, &c1_rev).tree;

    fs::write(root.join("beta/b.txt"), b"v2\n").unwrap();
    git(&root, &["add", "beta/b.txt"]);
    let c2 = commit_empty(&f, "c2");

    let git_bin = Git::find(f.repo.root()).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
    let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
    let c1_tree = parse_commit_body(
        cfg.object_format,
        &pqvcs_cli_git::git::import::walk::object(&mut reader, &c1_id, GitObjectType::Commit)
            .unwrap(),
    )
    .unwrap()
    .tree;
    let c2_tree = parse_commit_body(
        cfg.object_format,
        &pqvcs_cli_git::git::import::walk::object(&mut reader, &c2_id, GitObjectType::Commit)
            .unwrap(),
    )
    .unwrap()
    .tree;

    // Pruned probe of c2 skips unchanged `alpha/` and must NOT cache `c2_tree`.
    let mut cache = HashMap::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let pruned = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        Some(&c1_tree),
        Some(&c1_ord_tree),
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    assert!(pruned.is_none());
    assert!(
        !cache.contains_key(&c2_tree),
        "pruned probe result must not be stored in cache"
    );

    // Full (unpruned) probe of c2 must still find `alpha/.gitattributes` and cache it.
    let full = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        None,
        None,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap()
    .expect("unpruned probe must find alpha/.gitattributes");
    let full_flat = flat(&f, &full);
    assert!(full_flat.contains_key(b"alpha/.gitattributes".as_slice()));
    assert!(cache.contains_key(&c2_tree));

    // Second unpruned probe of c2 must hit the cache with zero tree reads.
    let _ = take_attribute_probe_tree_reads();
    let cached = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c2_tree,
        None,
        None,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    assert_eq!(cached, Some(full));
    assert_eq!(
        take_attribute_probe_tree_reads(),
        0,
        "cached full probe should perform zero Git tree reads"
    );
}

#[test]
fn incremental_import_does_not_reread_unchanged_subtrees_in_budget_validation() {
    let (mut f, _env) = start_repo("budget-incremental-read-count");
    let root = root(&f);
    let dir_count = 64_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
    }
    git(&root, &["add", "."]);
    commit_empty(&f, "initial 64 dirs");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);

    let commit_count = 5_usize;
    for step in 0..commit_count {
        let target = root.join(format!("d{step:03}/file.txt"));
        fs::write(&target, format!("updated {step}\n")).unwrap();
        git(&root, &["add", &format!("d{step:03}/file.txt")]);
        commit_empty(&f, &format!("update {step}"));
    }

    let _ = take_tree_budget_reads();
    import_now(&mut f);
    let reads = take_tree_budget_reads();
    // First imported commit walks all 64 dirs + root (65 reads) for skip_invalid_names=true,
    // each of the remaining 4 commits walks only root + 1 changed dir (8 reads),
    // and checkout_tree_for_move's flatten_git_tree walks old + new roots plus dirs once
    // for skip_invalid_names=false (<= dir_count + commit_count + 2 reads).
    // Without cross-commit caching, 5 commits + 3 checkout walks would read > 500 trees.
    let max_expected = 2 * dir_count + 4 * commit_count + 10;
    assert!(
        reads <= max_expected,
        "unchanged subtrees should not be re-read across commits (expected <= {max_expected}, got {reads})"
    );
}

#[test]
fn cached_tree_budget_still_enforces_depth_and_path_byte_limits() {
    let (f, _env) = start_repo("budget-cached-limits");
    let root = root(&f);
    let (deep_tree, _) = build_nested_git_tree(&root, 200);

    let git_handle = Git::find(&root).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
    let mut cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();

    // Depth 200 fits at root (depth 0) and populates the cache.
    validate_git_tree_budget(
        &mut reader,
        ObjectFormat::Sha1,
        &deep_tree,
        b"",
        true,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    assert!(cache.contains_key(&(deep_tree.clone(), true)));

    // Reusing the cached subtree at a prefix of depth 60 exceeds MAX_DEPTH (256)
    // without performing any additional Git tree reads.
    let deep_prefix = vec!["p"; 60].join("/");
    let _ = take_tree_budget_reads();
    assert!(matches!(
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &deep_tree,
            deep_prefix.as_bytes(),
            true,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
    assert_eq!(take_tree_budget_reads(), 0);

    // Also verify nesting a cached subtree inside a new parent tree enforces MAX_DEPTH.
    let blob_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"x");
    let writer = pqvcs_cli_git::git::objects::LooseWriter::new(
        root.join(".git").join("objects"),
        ObjectFormat::Sha1,
    );
    let _ = writer.write(GitObjectType::Blob, b"x").unwrap();
    let mut wrapped = deep_tree.clone();
    for _ in 0..60 {
        let body =
            pqvcs_cli_git::git::objects::tree_body(&[pqvcs_cli_git::git::objects::GitTreeEntry {
                mode: 0o040000,
                name: b"w".to_vec(),
                id: wrapped,
            }])
            .unwrap();
        wrapped = writer.write(GitObjectType::Tree, &body).unwrap();
    }
    writer.flush().unwrap();
    assert!(matches!(
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &wrapped,
            b"",
            true,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    // Build a wide single-level tree (2000 entries), cache it at root, then verify
    // a large prefix still triggers the path byte limit (128 MiB) on cache hit.
    let wide_entries: Vec<_> = (0..2000)
        .map(|i| pqvcs_cli_git::git::objects::GitTreeEntry {
            mode: 0o100644,
            name: format!("f{i:04}").into_bytes(),
            id: blob_id.clone(),
        })
        .collect();
    let wide_tree = writer
        .write(
            GitObjectType::Tree,
            &pqvcs_cli_git::git::objects::tree_body(&wide_entries).unwrap(),
        )
        .unwrap();
    writer.flush().unwrap();
    validate_git_tree_budget(
        &mut reader,
        ObjectFormat::Sha1,
        &wide_tree,
        b"",
        true,
        &mut cache,
        &mut tree_cache,
    )
    .unwrap();
    let huge_prefix = vec![b'a'; 70_000];
    let _ = take_tree_budget_reads();
    assert!(matches!(
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &wide_tree,
            &huge_prefix,
            true,
            &mut cache,
            &mut tree_cache,
        ),
        Err(CliError::Kernel(KernelError::Decode(
            pqvcs_kernel::DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }
        )))
    ));
    assert_eq!(take_tree_budget_reads(), 0);
}

#[test]
fn sequential_import_parses_each_changed_tree_once_and_loads_disk_attributes_once() {
    let (mut f, _env) = start_repo("import-shared-parsed-tree-cache");
    let root = root(&f);
    let dir_count = 32_usize;
    for i in 0..dir_count {
        let dir = root.join(format!("d{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        git(&root, &["add", &format!("d{i:02}")]);
    }
    let c0 = commit_empty(&f, "initial 32 dirs");
    pqvcs_cli_git::git::colocate::colocate(&f.repo).unwrap();
    import_now(&mut f);
    let c0_rev = branch_revision(&f, b"main");
    let c0_ord_tree = change(&f, &c0_rev).tree;

    // First verify directly that attribute_probe_tree + validate_git_tree_budget +
    // Conversion::directory share ParsedGitTreeCache and read each changed Git tree once.
    fs::write(root.join("d00/file.txt"), "single-commit-edit\n").unwrap();
    git(&root, &["add", "d00/file.txt"]);
    let c1 = commit_empty(&f, "edit d00");

    let git_bin = Git::find(&root).unwrap();
    let cfg = config::read(&git_bin, &f.repo).unwrap();
    let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
    let c0_id = GitId::new(cfg.object_format, &hex::decode(&c0).unwrap()).unwrap();
    let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
    let c0_tree = parse_commit_body(
        cfg.object_format,
        &pqvcs_cli_git::git::import::walk::object(&mut reader, &c0_id, GitObjectType::Commit)
            .unwrap(),
    )
    .unwrap()
    .tree;
    let c1_tree = parse_commit_body(
        cfg.object_format,
        &pqvcs_cli_git::git::import::walk::object(&mut reader, &c1_id, GitObjectType::Commit)
            .unwrap(),
    )
    .unwrap()
    .tree;

    let mut probe_cache = ProbeCache::new();
    let mut budget_cache = TreeBudgetCache::new();
    let mut tree_cache = ParsedGitTreeCache::default();
    let mut attrs_loader = AttributesLoader::new(&f.repo, &cfg);
    let empty_tree = store(f.repo.store(), &Tree::empty()).unwrap();

    // Warm budget_cache for the 31 unchanged sibling dirs as prior commits would have.
    validate_git_tree_budget(
        &mut reader,
        cfg.object_format,
        &c0_tree,
        b"",
        true,
        &mut budget_cache,
        &mut tree_cache,
    )
    .unwrap();
    tree_cache = ParsedGitTreeCache::default();

    let _ = take_parsed_git_tree_misses();
    let _ = pqvcs_cli_git::git::attributes::take_disk_attribute_reads();
    let attrs_tree = attribute_probe_tree(
        &f.repo,
        f.repo.store(),
        &mut reader,
        cfg.object_format,
        &c1_tree,
        Some(&c0_tree),
        Some(&c0_ord_tree),
        &mut probe_cache,
        &mut tree_cache,
    )
    .unwrap()
    .unwrap_or_else(|| empty_tree.clone());
    let attrs = attrs_loader.load(&f.repo, &attrs_tree).unwrap();
    let mut scratch = AttributeScratch::new(&f.repo, &cfg);
    let mut conversion = Conversion {
        repo: &f.repo,
        store: f.repo.store(),
        git: &git_bin,
        cfg: &cfg,
        attrs: &attrs,
        attr_reuse: AttrReuse::Ignore,
        reader: &mut reader,
        budget_cache: &mut budget_cache,
        tree_cache: &mut tree_cache,
        inherited: &[],
        scratch: &mut scratch,
        foreign: Vec::new(),
        warnings: Vec::new(),
        pending_smudge: Vec::new(),
        pending_trees: Vec::new(),
    };
    let _ = conversion
        .directory(&c1_tree, b"", Some(&c0_tree), Some(&c0_ord_tree), &c1_id)
        .unwrap();
    // Across attribute_probe_tree + validate_git_tree_budget + Conversion::directory,
    // only c1_tree, c0_tree, and the changed d00 tree + parent d00 tree (4 total)
    // are read/parsed once instead of 3x!
    assert_eq!(
        take_parsed_git_tree_misses(),
        4,
        "changed Git trees must be read and parsed at most once across probe, budget, and conversion"
    );
    let expected_disk_reads = 1 + usize::from(cfg.attributes_file.is_some());
    assert_eq!(
        pqvcs_cli_git::git::attributes::take_disk_attribute_reads(),
        expected_disk_reads
    );

    // Now add 4 more sequential commits and import all 5 in one session.
    for step in 1..5_usize {
        let rel = format!("d{step:02}/file.txt");
        fs::write(root.join(&rel), format!("updated {step}\n")).unwrap();
        git(&root, &["add", &rel]);
        commit_empty(&f, &format!("update {step}"));
    }

    let _ = take_parsed_git_tree_misses();
    let _ = pqvcs_cli_git::git::attributes::take_disk_attribute_reads();
    import_now(&mut f);
    assert_eq!(
        pqvcs_cli_git::git::attributes::take_disk_attribute_reads(),
        expected_disk_reads,
        "multi-commit import must read disk attributes only once per session"
    );
    // 32 base dirs + 5 commits * (root + 1 changed dir) + parent root = 43 unique trees.
    // Without ParsedGitTreeCache, 5 commits + checkout move would parse > 120 trees.
    let misses = take_parsed_git_tree_misses();
    assert!(
        misses <= dir_count + 5 * 2 + 2,
        "expected each unique Git tree to be parsed at most once (got {misses})"
    );
}
