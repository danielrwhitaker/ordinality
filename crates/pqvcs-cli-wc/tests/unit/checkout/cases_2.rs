use super::*;

#[test]
fn link_names_dir_ignores_case_clash_loser_directories() {
    let mut f = setup();
    // Winning file `Docs` clashes with losing directory `docs/index`.
    let map = with(BTreeMap::new(), "Docs", Some(file(&f, b"file")));
    let map = with(map, "docs/index", Some(file(&f, b"dir leaf")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let mut cache = TreeCache::new(f.repo.store());
    let to_root = cache.load(&to).unwrap();
    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
        None,
        &to_root,
        b"",
        0,
        NTFS,
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .unwrap();
    let parent = f.idx.ops()[0].output_view.clone();
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &to,
        plan.unmat.keys().cloned().collect(),
        cache,
        false,
        None,
    )
    .unwrap();
    assert!(plan.unmat.contains_key(b"docs".as_slice()));
    assert!(!ctx.link_names_dir(b"l", b"DOCS"));
    assert!(!ctx.link_names_dir(b"l", b"docs"));
    drop(ctx);

    // Reverse: winning directory `Docs/index` clashes with losing file `docs`.
    let map = with(BTreeMap::new(), "Docs/index", Some(file(&f, b"dir leaf")));
    let map = with(map, "docs", Some(file(&f, b"file")));
    let to2 = tree_of(&f, &map);
    let mut cache2 = TreeCache::new(f.repo.store());
    let to_root2 = cache2.load(&to2).unwrap();
    let mut plan2 = Plan::default();
    plan_and_diff_trees(
        &mut cache2,
        None,
        &to_root2,
        b"",
        0,
        NTFS,
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan2,
    )
    .unwrap();
    let parent2 = f.idx.ops()[0].output_view.clone();
    let mut ctx2 = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent2,
        &from,
        &to2,
        plan2.unmat.keys().cloned().collect(),
        cache2,
        false,
        None,
    )
    .unwrap();
    assert!(plan2.unmat.contains_key(b"docs".as_slice()));
    assert_eq!(
        ctx2.link_names_dir(b"l", b"DOCS"),
        f.repo.config().case_insensitive
    );
    assert!(ctx2.link_names_dir(b"l", b"Docs"));
}

#[test]
fn plan_tree_reads_each_changed_directory_once_and_skips_unchanged_subtrees() {
    use std::cell::RefCell;

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mk_file = |content: &[u8]| {
        let blob = pqvcs_kernel::object::Blob {
            content: content.to_vec(),
        };
        Entry {
            kind: EntryKind::File,
            target: store.put(&blob.encode().unwrap()).unwrap(),
        }
    };

    let mut from_map = BTreeMap::new();
    for d in 0..20 {
        for f in 0..5 {
            let p = format!("pkg_{d:02}/sub/f_{f:02}.txt").into_bytes();
            from_map.insert(p.clone(), mk_file(&p));
        }
    }
    let from_id = build_tree(&store, &from_map).unwrap();

    let mut to_map = from_map.clone();
    to_map.insert(b"pkg_00/sub/f_00.txt".to_vec(), mk_file(b"edited"));
    let to_id = build_tree(&store, &to_map).unwrap();

    let counting = CountingStore {
        inner: &store,
        gets: RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&counting);
    let to_root = cache.load(&to_id).unwrap();
    let from_root = cache.load(&from_id).unwrap();
    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .unwrap();
    assert_eq!(plan.wanted.len(), 1);
    assert_eq!(plan.diff.len(), 1);

    let gets = counting.gets.borrow();
    let unique: HashSet<ObjectId> = gets.iter().cloned().collect();
    assert_eq!(
        gets.len(),
        unique.len(),
        "no object should be read more than once across plan_tree and diff_trees_with"
    );
    // At most: to_root, from_root, to pkg_00, from pkg_00, to pkg_00/sub, from pkg_00/sub, edited blob (7 reads).
    assert!(
        gets.len() <= 7,
        "unchanged sibling subtrees must not be read (got {} reads)",
        gets.len()
    );
}

#[test]
fn put_path_removes_descendants_and_ancestors_without_touching_neighbors() {
    let mk = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, tag),
    };
    let mut map = BTreeMap::new();
    map.insert(b"a-1".to_vec(), mk(b"a-1"));
    map.insert(b"a.txt".to_vec(), mk(b"a.txt"));
    map.insert(b"a/x".to_vec(), mk(b"ax"));
    map.insert(b"a/y/z".to_vec(), mk(b"ayz"));
    map.insert(b"a0".to_vec(), mk(b"a0"));

    put_path(&mut map, b"a".to_vec(), mk(b"file-a"));
    assert_eq!(map.get(b"a".as_slice()), Some(&mk(b"file-a")));
    assert!(!map.contains_key(b"a/x".as_slice()));
    assert!(!map.contains_key(b"a/y/z".as_slice()));
    assert!(map.contains_key(b"a-1".as_slice()));
    assert!(map.contains_key(b"a.txt".as_slice()));
    assert!(map.contains_key(b"a0".as_slice()));

    put_path(&mut map, b"a/new".to_vec(), mk(b"anew"));
    assert!(!map.contains_key(b"a".as_slice()));
    assert_eq!(map.get(b"a/new".as_slice()), Some(&mk(b"anew")));
}

#[test]
fn batched_checkout_cleans_up_unused_temps_on_mid_batch_fault_and_flushes_dirty_dirs() {
    let mut f = setup();
    let paths = [
        "d1/a.txt", "d1/b.txt", "d2/c.txt", "d2/d.txt", "d3/e.txt", "d3/f.txt",
    ];
    for p in paths {
        write(&f, p, b"v1");
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to_v2 = tree_of(&f, &map);
    let from = record_restore(&mut f, &to_v2);

    // Mid-batch fault at BeforeReplace on the 3rd file of a 6-file same-depth batch:
    // its own temp and all remaining unused staged temps must be cleaned up immediately.
    fault::set(|p| matches!(p, Point::BeforeReplace(path) if path == b"d2/c.txt"));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to_v2);
    fault::clear();
    assert!(crashed.is_err());
    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "d1/a.txt").unwrap(), b"v2-d1/a.txt");
    assert_eq!(read(&f, "d1/b.txt").unwrap(), b"v2-d1/b.txt");
    assert_eq!(read(&f, "d2/c.txt").unwrap(), b"v1");

    // Resuming finishes the remaining files and flushes all dirty directories before WC_State.
    pqvcs_cli_core::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(
        report.written,
        vec![
            b"d2/c.txt".to_vec(),
            b"d2/d.txt".to_vec(),
            b"d3/e.txt".to_vec(),
            b"d3/f.txt".to_vec(),
        ]
    );
    assert_no_temp_files(&root(&f));
    for p in paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (d == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 3,
        "resume must flush .ord for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [
        root(&f).join("d1"),
        root(&f).join("d2"),
        root(&f).join("d3"),
    ] {
        let position = flushed.iter().position(|d| *d == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on resume: {flushed:?}"
        );
    }

    // Mid-batch fault at TempCreated on the 3rd file: only that file's abandoned temp
    // remains for recovery, while unused staged temps for later files are cleaned up.
    let mut map3 = current_flat(&f);
    for p in paths {
        map3 = with(map3, p, Some(file(&f, format!("v3-{p}").as_bytes())));
    }
    let to_v3 = tree_of(&f, &map3);
    let from3 = record_restore(&mut f, &to_v3);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"d2/c.txt"));
    let crashed3 = checkout(&f.repo, &mut f.idx, &f.device, &from3, &to_v3);
    fault::clear();
    assert!(crashed3.is_err());

    let d2_temps: Vec<String> = dir_entries(root(&f).join("d2"))
        .into_iter()
        .filter(|n| n.contains(".ord-tmp-"))
        .collect();
    let d3_temps: Vec<String> = dir_entries(root(&f).join("d3"))
        .into_iter()
        .filter(|n| n.contains(".ord-tmp-"))
        .collect();
    assert_eq!(
        d2_temps.len(),
        1,
        "expected only d2/c.txt abandoned temp in d2: {d2_temps:?}"
    );
    assert!(
        d2_temps[0].starts_with(".c.txt.ord-tmp-"),
        "unexpected temp in d2: {d2_temps:?}"
    );
    assert!(
        d3_temps.is_empty(),
        "unused temps in d3 should be cleaned up on mid-batch fault: {d3_temps:?}"
    );

    let report3 = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(report3.written.len(), 4);
    assert_no_temp_files(&root(&f));
    for p in paths {
        assert_eq!(read(&f, p).unwrap(), format!("v3-{p}").as_bytes());
    }
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to_v3);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_syncfs_batches_writes_and_dirty_dirs_into_two_barriers() {
    let mut f = setup();
    let mut map = current_flat(&f);
    // 80 same-depth files across 16 subdirectories (>= WRITE_BATCH_SIZE and
    // >= LINUX_SYNCFS_WRITE_THRESHOLD, with 17 surviving dirty dirs >=
    // LINUX_SYNCFS_DIR_THRESHOLD) should stage in a single byte-bounded wave
    // and require only 2 syncfs calls: one pre-rename barrier and one
    // dirty-directory barrier.
    let mut paths = Vec::new();
    for d in 0..pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD {
        for i in 0..5 {
            let p = format!("d{d:02}/file{i:02}.txt");
            map = with(map, &p, Some(file(&f, format!("payload-{p}").as_bytes())));
            paths.push(p);
        }
    }
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
    let calls = pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count();
    assert_eq!(
        calls, 2,
        "expected exactly 2 syncfs barriers (pre-rename + dirty dirs), got {calls}"
    );
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("payload-{p}").as_bytes());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_syncfs_enosys_and_eperm_fall_back_to_sync_all() {
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        // Include depth-1 files (> WRITE_BATCH_SIZE) and depth-2 files across
        // LINUX_SYNCFS_DIR_THRESHOLD subdirectories so fallback covers the
        // in-progress wave, subsequent depth batches, and flush_dirty_dirs()
        // without re-invoking syncfs.
        for i in 0..70 {
            let p = format!("top{i:02}.txt");
            map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
            paths.push(p);
        }
        for d in 0..pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD {
            for name in ["keep.txt", "drop.txt"] {
                let p = format!("sub{d:02}/{name}");
                map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::fail_on_call_errno(0, errno);
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        assert_eq!(
            pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
            1,
            "syncfs should be disabled for the rest of the checkout after errno {errno}"
        );
        assert_no_temp_files(&root(&f));
        for p in &paths {
            assert_eq!(read(&f, p).unwrap(), format!("v1-{p}").as_bytes());
        }

        // Also test fallback when the first syncfs call happens in flush_dirty_dirs()
        // during a removals-only checkout with >= LINUX_SYNCFS_DIR_THRESHOLD
        // surviving dirty directories.
        let mut kept_map = current_flat(&f);
        let mut removed_paths = Vec::new();
        for d in 0..pqvcs_cli_wc::wc::checkout::sync::LINUX_SYNCFS_DIR_THRESHOLD {
            let p = format!("sub{d:02}/drop.txt");
            kept_map = with(kept_map, &p, None);
            removed_paths.push(p);
        }
        let rm_to = tree_of(&f, &kept_map);
        let from_rm = record_restore(&mut f, &rm_to);
        pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::fail_on_call_errno(0, errno);
        checkout(&f.repo, &mut f.idx, &f.device, &from_rm, &rm_to).unwrap();
        assert_eq!(
            pqvcs_cli_wc::wc::checkout::sync::syncfs_hook::take_count(),
            1
        );
        assert_no_temp_files(&root(&f));
        for p in &removed_paths {
            assert!(!root(&f).join(p).exists(), "{p} should have been removed");
        }
    }
}

#[test]
fn resume_replaces_case_renamed_parent_file_with_directory() {
    // Unchanged blocker: recovery removes `CONFIG` and writes
    // `config/defaults`.
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    write(&f, "CONFIG", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    crash_before_changes(&mut f, &to);
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty(), "{r:?}");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert_eq!(r.removed, vec![b"CONFIG".to_vec()]);
    assert_eq!(r.written, vec![b"config/defaults".to_vec()]);
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(dir_entries(root(&f)), vec!["config"]);
    assert_eq!(read(&f, "config/defaults").unwrap(), b"d1");
    assert_no_temp_files(&root(&f));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Edited blocker: recovery leaves both the edit and the write.
    let mut f = setup();
    write(&f, "CONFIG", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    crash_before_changes(&mut f, &to);
    write(&f, "CONFIG", b"user edit");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(r.removed.is_empty(), "{r:?}");
    assert!(r.written.is_empty(), "{r:?}");
    assert!(r.left.contains(&b"CONFIG".to_vec()));
    assert!(r.left.contains(&b"config/defaults".to_vec()));
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(dir_entries(root(&f)), vec!["CONFIG"]);
    assert_eq!(read(&f, "CONFIG").unwrap(), b"user edit");
    assert!(snap(&mut f));
    let wc = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .working_copy;
    assert_eq!(content_in(&f, &wc, "CONFIG").unwrap(), b"user edit");
}

#[test]
fn checkout_flushes_changed_working_tree_directories_before_committing() {
    let mut f = setup();
    write(&f, "dir/old.txt", b"old");
    assert!(snap(&mut f));
    // An untracked sibling keeps `dir` present, so its changed directory
    // entry must itself be flushed rather than only its parent.
    write(&f, "dir/.keep", b"keep");
    let mut map = current_flat(&f);
    map.remove(b"dir/old.txt".as_slice());
    let map = with(map, "new/nested.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);
    pqvcs_cli_core::repo::dir_flush_log::take();

    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    let ord_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        ord_flushes.len() >= 2,
        "WC_State and marker removal must flush .ord: {flushed:?}"
    );
    let state_flush = ord_flushes[ord_flushes.len() - 2];
    for expected in [root(&f), root(&f).join("dir"), root(&f).join("new")] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State: {flushed:?}"
        );
    }
}

#[test]
fn make_parents_handles_ancestor_aliases_across_ntfs_apfs_and_hfsx() {
    const HFSX: NameFolding = NameFolding {
        case: false,
        normalization: Normalization::Hfs,
    };
    // Test both empty and non-empty wrong-case / normalization-alias
    // ancestor directories using NTFS, APFS, and HFSX NameFolding fixtures.
    let cases: [(&str, NameFolding, &str, &str); 3] = [
        ("ntfs-case", NTFS, "Dir", "dir"),
        ("apfs-nfd", APFS, "Caf\u{00e9}", "cafe\u{0301}"),
        ("hfsx-nfd", HFSX, "Caf\u{00e9}", "Cafe\u{0301}"),
    ];
    for (label, folding, old_dir, new_dir) in cases {
        let mut f = with_folding(setup(), folding);
        let old_file = format!("{old_dir}/file.txt");
        let new_file = format!("{new_dir}/file.txt");
        write(&f, &old_file, b"v1");
        assert!(snap(&mut f), "{label}");

        let on_disk_aliases =
            same_entry(&root(&f).join(old_dir), &root(&f).join(new_dir)).unwrap_or(false);

        // 1) Empty alias ancestor directory: checkout renames `old_dir/file.txt`
        //    to `new_dir/file.txt`. On a volume that aliases the two spellings,
        //    `make_parents` clears the empty wrong-spelling directory and creates
        //    `new_dir` with the target spelling.
        let mut map = current_flat(&f);
        let old_entry = map.remove(old_file.as_bytes()).unwrap();
        map.insert(new_file.as_bytes().to_vec(), old_entry.clone());
        let to = tree_of(&f, &map);
        let r = go(&mut f, &to);
        assert!(r.unmaterialized.is_empty(), "{label}: {r:?}");
        assert_eq!(read(&f, &new_file).unwrap(), b"v1", "{label}");
        let listed: Vec<Vec<u8>> = fs::read_dir(root(&f))
            .unwrap()
            .filter_map(|e| os_bytes(&e.unwrap().file_name()))
            .collect();
        assert!(
            listed.iter().any(|n| n.as_slice() == new_dir.as_bytes()),
            "{label}: expected {new_dir:?} on disk, got {listed:?}"
        );

        // 2) Non-empty alias ancestor directory: place an untracked file inside
        //    `old_dir` (switching back to `old_dir` if needed). On a volume that
        //    aliases the two spellings, `make_parents` must refuse to write into
        //    the wrong-spelling non-empty directory and record `PATH_IN_THE_WAY`.
        let mut f2 = with_folding(setup(), folding);
        write(&f2, &old_file, b"v1");
        assert!(snap(&mut f2), "{label}");
        let untracked = format!("{old_dir}/untracked.txt");
        write(&f2, &untracked, b"keep me");

        let mut map2 = current_flat(&f2);
        let entry2 = map2.remove(old_file.as_bytes()).unwrap();
        map2.insert(new_file.as_bytes().to_vec(), entry2);
        let to2 = tree_of(&f2, &map2);
        let r2 = go(&mut f2, &to2);
        assert_eq!(read(&f2, &untracked).unwrap(), b"keep me", "{label}");
        if on_disk_aliases {
            assert_eq!(
                with_reasons(&f2, &r2.unmaterialized),
                vec![(
                    new_file.as_bytes().to_vec(),
                    reason::PATH_IN_THE_WAY.to_vec()
                )],
                "{label}: expected PATH_IN_THE_WAY when alias dir is non-empty"
            );
            assert!(!root(&f2).join(&new_file).exists(), "{label}");
        } else {
            // On a case-/normalization-sensitive host volume, `new_dir` is a
            // distinct directory from `old_dir`, so `other_alias_of` returns None
            // and checkout succeeds cleanly without touching `old_dir`.
            assert!(r2.unmaterialized.is_empty(), "{label}: {r2:?}");
            assert_eq!(read(&f2, &new_file).unwrap(), b"v1", "{label}");
        }
    }
}

#[test]
fn nested_wrong_case_ancestor_rename_replaces_empty_and_protects_non_empty() {
    // 1) Empty nested wrong-case ancestor chain: `Dir/sub/file.txt` -> `dir/sub/file.txt`.
    let mut f = with_folding(setup(), NTFS);
    write(&f, "Dir/sub/file.txt", b"v1");
    assert!(snap(&mut f));

    let on_disk_aliases = same_entry(&root(&f).join("Dir"), &root(&f).join("dir")).unwrap_or(false);

    let mut map = current_flat(&f);
    let entry = map.remove(b"Dir/sub/file.txt".as_slice()).unwrap();
    map.insert(b"dir/sub/file.txt".to_vec(), entry);
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert_eq!(read(&f, "dir/sub/file.txt").unwrap(), b"v1");
    let listed: Vec<Vec<u8>> = fs::read_dir(root(&f))
        .unwrap()
        .filter_map(|e| os_bytes(&e.unwrap().file_name()))
        .collect();
    assert!(
        listed.iter().any(|n| n.as_slice() == b"dir"),
        "expected `dir` on disk, got {listed:?}"
    );

    // 2) Non-empty nested wrong-case ancestor (`Dir/sub/untracked.txt`): must
    //    not mark `dir` or `dir/sub` verified or write into `Dir/sub`.
    let mut f2 = with_folding(setup(), NTFS);
    write(&f2, "Dir/sub/file.txt", b"v1");
    assert!(snap(&mut f2));
    write(&f2, "Dir/sub/untracked.txt", b"keep nested");

    let mut map2 = current_flat(&f2);
    let entry2 = map2.remove(b"Dir/sub/file.txt".as_slice()).unwrap();
    map2.insert(b"dir/sub/file.txt".to_vec(), entry2);
    let to2 = tree_of(&f2, &map2);
    let r2 = go(&mut f2, &to2);
    assert_eq!(read(&f2, "Dir/sub/untracked.txt").unwrap(), b"keep nested");
    if on_disk_aliases {
        assert_eq!(
            with_reasons(&f2, &r2.unmaterialized),
            vec![(
                b"dir/sub/file.txt".to_vec(),
                reason::PATH_IN_THE_WAY.to_vec()
            )],
            "expected PATH_IN_THE_WAY when nested alias dir is non-empty"
        );
        assert!(!root(&f2).join("dir/sub/file.txt").exists());
    } else {
        assert!(r2.unmaterialized.is_empty(), "{r2:?}");
        assert_eq!(read(&f2, "dir/sub/file.txt").unwrap(), b"v1");
    }

    // 3) Outer wrong-case ancestor non-empty (`Dir/keep.txt`) while inner
    //    `Dir/sub` is empty: `dir` cannot be replaced, so `dir/sub/file.txt`
    //    must record PATH_IN_THE_WAY rather than writing into `Dir/sub`.
    let mut f3 = with_folding(setup(), NTFS);
    write(&f3, "Dir/sub/file.txt", b"v1");
    assert!(snap(&mut f3));
    write(&f3, "Dir/keep.txt", b"keep outer");

    let mut map3 = current_flat(&f3);
    let entry3 = map3.remove(b"Dir/sub/file.txt".as_slice()).unwrap();
    map3.insert(b"dir/sub/file.txt".to_vec(), entry3);
    let to3 = tree_of(&f3, &map3);
    let r3 = go(&mut f3, &to3);
    assert_eq!(read(&f3, "Dir/keep.txt").unwrap(), b"keep outer");
    if on_disk_aliases {
        assert_eq!(
            with_reasons(&f3, &r3.unmaterialized),
            vec![(
                b"dir/sub/file.txt".to_vec(),
                reason::PATH_IN_THE_WAY.to_vec()
            )],
            "expected PATH_IN_THE_WAY when outer alias dir is non-empty"
        );
        assert!(!root(&f3).join("dir/sub/file.txt").exists());
    } else {
        assert!(r3.unmaterialized.is_empty(), "{r3:?}");
        assert_eq!(read(&f3, "dir/sub/file.txt").unwrap(), b"v1");
    }
}

#[test]
fn dir_cache_invalidate_evicts_folded_aliases_and_descendants() {
    let mut cache = DirCache::default();
    assert!(cache.is_verified(b""));
    cache.mark_verified(b"");

    // Case-folding (NTFS): invalidating `Dir` evicts `Dir`, `dir`, and folded
    // descendants while keeping siblings and unrelated prefixes.
    for d in [
        b"Dir".as_slice(),
        b"dir",
        b"dir/sub",
        b"DIR/sub/leaf",
        b"dir2",
        b"other/dir",
    ] {
        cache.mark_verified(d);
    }
    cache.invalidate(b"Dir", NTFS);
    assert!(!cache.is_verified(b"Dir"));
    assert!(!cache.is_verified(b"dir"));
    assert!(!cache.is_verified(b"dir/sub"));
    assert!(!cache.is_verified(b"DIR/sub/leaf"));
    assert!(cache.is_verified(b"dir2"));
    assert!(cache.is_verified(b"other/dir"));

    // Normalization-folding (APFS): invalidating NFC evicts NFD alias and
    // descendants while preserving unrelated siblings.
    cache.mark_verified("cafe\u{0301}".as_bytes());
    cache.mark_verified("cafe\u{0301}/sub".as_bytes());
    cache.mark_verified(b"cafe2");
    cache.invalidate("Caf\u{00e9}".as_bytes(), APFS);
    assert!(!cache.is_verified("cafe\u{0301}".as_bytes()));
    assert!(!cache.is_verified("cafe\u{0301}/sub".as_bytes()));
    assert!(cache.is_verified(b"cafe2"));

    // Exact-byte mode (no folding): invalidating `Dir` keeps `dir` and `dir/sub`.
    let exact = NameFolding::default();
    for d in [b"Dir".as_slice(), b"Dir/sub", b"dir", b"dir/sub"] {
        cache.mark_verified(d);
    }
    cache.invalidate(b"Dir", exact);
    assert!(!cache.is_verified(b"Dir"));
    assert!(!cache.is_verified(b"Dir/sub"));
    assert!(cache.is_verified(b"dir"));
    assert!(cache.is_verified(b"dir/sub"));

    // Empty path clears the entire cache.
    cache.invalidate(b"", NTFS);
    assert!(!cache.is_verified(b"dir"));
    assert!(!cache.is_verified(b"dir2"));
    assert!(cache.is_verified(b""));
}

#[test]
fn short_alias_reuses_cached_listings_and_handles_folding_mismatch() {
    let mut f = setup();
    write(&f, "dir/PROGRA~1", b"a");
    write(&f, "dir/ANOTHE~1", b"b");
    write(&f, "dir/plain", b"c");

    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    // Non-short-name paths do not touch the directory listing cache.
    assert!(!ctx.is_short_alias(b"dir/plain").unwrap());
    assert_eq!(ctx.listing_reads, 0);

    // Multiple `~[0-9]` probes in the same parent read the directory once.
    assert!(!ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert!(!ctx.is_short_alias(b"dir/ANOTHE~1").unwrap());
    assert!(!ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert_eq!(ctx.listing_reads, 1);

    // When `note_listing` removes the listed name while the path still
    // answers to `symlink_metadata` (modeling an 8.3 short alias), the
    // cached listing reports an alias without re-reading the directory.
    ctx.note_listing(b"dir/PROGRA~1", false);
    assert!(ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert_eq!(ctx.listing_reads, 1);

    // Re-adding via `note_listing` updates the cache in place.
    ctx.note_listing(b"dir/PROGRA~1", true);
    assert!(!ctx.is_short_alias(b"dir/PROGRA~1").unwrap());
    assert_eq!(ctx.listing_reads, 1);

    // When `folding` does not match `portable::fold_key` (for example, a
    // case-sensitive directory or a normalizing volume), `listing_has_folded_name`
    // still finds case-folded matches in memory without assuming identical keys.
    let cs_folding = NameFolding {
        case: false,
        normalization: Normalization::None,
    };
    let mut cs_listing: Listing = HashMap::new();
    cs_listing.insert(b"PROGRA~1".to_vec(), vec![b"PROGRA~1".to_vec()]);
    assert!(listing_has_folded_name(
        &cs_listing,
        cs_folding,
        b"progra~1"
    ));
    assert!(!listing_has_folded_name(
        &cs_listing,
        cs_folding,
        b"OTHER~1"
    ));

    let norm_folding = NameFolding {
        case: true,
        normalization: Normalization::Canonical,
    };
    let mut norm_listing: Listing = HashMap::new();
    let key = norm_folding.key(b"PROGRA~1");
    norm_listing.insert(key, vec![b"PROGRA~1".to_vec()]);
    assert!(listing_has_folded_name(
        &norm_listing,
        norm_folding,
        b"progra~1"
    ));
    assert!(!listing_has_folded_name(
        &norm_listing,
        norm_folding,
        b"OTHER~1"
    ));
}
