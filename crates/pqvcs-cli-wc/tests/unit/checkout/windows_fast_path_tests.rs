use super::*;

#[test]
fn dir_cache_indexed_invalidation_avoids_rescanning_1000_cached_dirs() {
    let mut cache = DirCache::new(NTFS);
    for i in 0..1_000usize {
        let top = format!("Dir_{i:04}");
        let sub = format!("Dir_{i:04}/Sub");
        cache.mark_verified(top.as_bytes());
        cache.mark_verified(sub.as_bytes());
    }
    assert_eq!(cache.len(), 2_000);

    // Benchmark 1,000 invalidations (mix of hits with case-folding and misses)
    // across 1,000 cached parent directories (2,000 entries total).
    // With the folded-key BTreeMap index, each `invalidate` computes
    // `folding.key(rel)` exactly once instead of scanning and re-folding all D
    // cached entries (O(N * D) = 2,000,000 calls).
    cache.reset_fold_key_calls();
    let start = std::time::Instant::now();
    for i in 0..500usize {
        let hit_upper = format!("DIR_{i:04}");
        cache.invalidate(hit_upper.as_bytes(), NTFS);
        let miss = format!("Missing_{i:04}");
        cache.invalidate(miss.as_bytes(), NTFS);
    }
    let elapsed = start.elapsed();

    assert_eq!(
        cache.fold_key_calls(),
        1_000,
        "expected exactly 1 folding.key() call per invalidate (no scan over cached entries)"
    );
    assert_eq!(cache.len(), 1_000);
    for i in 0..500usize {
        assert!(!cache.is_verified(format!("Dir_{i:04}").as_bytes()));
        assert!(!cache.is_verified(format!("Dir_{i:04}/Sub").as_bytes()));
    }
    for i in 500..1_000usize {
        assert!(cache.is_verified(format!("Dir_{i:04}").as_bytes()));
        assert!(cache.is_verified(format!("Dir_{i:04}/Sub").as_bytes()));
    }
    // Sanity bound: 1,000 indexed invalidations should stay well under 1s even
    // on slow debug CI runners.
    assert!(
        elapsed < Duration::from_secs(1),
        "1,000 indexed DirCache invalidations took unexpectedly long: {elapsed:?}"
    );
}

#[test]
fn regular_file_unlinks_skip_dir_cache_invalidation() {
    let mut f = setup();
    write(&f, "d0/keep.txt", b"stay");
    for i in 0..10 {
        write(&f, &format!("d0/f{i}.txt"), b"remove-me");
    }
    assert!(snap(&mut f));

    // Removing regular files when `d0/keep.txt` remains (so `d0` is not pruned
    // as an empty directory) must perform zero dir-cache invalidations.
    let mut map = current_flat(&f);
    for i in 0..10 {
        map = with(map, &format!("d0/f{i}.txt"), None);
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();
    assert_eq!(r.removed.len(), 10);
    assert_eq!(
        counts.dir_cache_invalidations, 0,
        "regular-file unlinks must not trigger dir-cache invalidation: {counts:?}"
    );
    assert_eq!(read(&f, "d0/keep.txt").unwrap(), b"stay");

    // Replacing a regular file at `blocker` with a directory `blocker/child.txt`
    // calls `clear_in_the_way` on the regular file (`dir_link == false`), which
    // also skips dir-cache invalidation.
    write(&f, "blocker", b"file-in-the-way");
    assert!(snap(&mut f));
    let mut map2 = current_flat(&f);
    map2 = with(map2, "blocker", None);
    map2 = with(map2, "blocker/child.txt", Some(file(&f, b"child")));
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let counts2 = checkout_probe::counts();
    assert_eq!(r2.removed, vec![b"blocker".to_vec()]);
    assert_eq!(r2.written, vec![b"blocker/child.txt".to_vec()]);
    assert_eq!(
        counts2.dir_cache_invalidations, 0,
        "clearing a regular file in the way must not invalidate dir cache: {counts2:?}"
    );
    assert_eq!(read(&f, "blocker/child.txt").unwrap(), b"child");
}

#[cfg(not(unix))]
#[test]
fn non_unix_flush_dirty_dirs_records_log_without_spawning_sync_pool_workers() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("a")).unwrap();
    fs::create_dir_all(wc_root.join("b")).unwrap();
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
    ctx.dirty_dirs.insert(wc_root.join("a"));
    ctx.dirty_dirs.insert(wc_root.join("b"));
    ctx.dirty_dirs.insert(wc_root.join("missing"));

    pqvcs_cli_core::repo::dir_flush_log::take();
    ctx.flush_dirty_dirs().unwrap();
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert_eq!(flushed.len(), 2);
    assert!(flushed.contains(&wc_root.join("a")));
    assert!(flushed.contains(&wc_root.join("b")));
    assert_eq!(
        ctx.sync_pool.dispatched_batches(),
        0,
        "non-Unix flush_dirty_dirs must not dispatch to SyncPool workers"
    );
}

#[cfg(windows)]
#[test]
fn windows_settled_prepass_and_step4_reuse_and_fallbacks() {
    let mut f = setup();
    let initial_files = [
        ("a.txt", b"alpha-01".as_slice()),
        ("b.txt", b"bravo-02".as_slice()),
        ("c.txt", b"charl-03".as_slice()),
        ("d.txt", b"delta-04".as_slice()),
        ("ro.txt", b"reado-05".as_slice()),
    ];
    for (p, data) in initial_files {
        write(&f, p, data);
    }
    // Let files settle past FAST_PATH_MARGIN_NS (2s), then snapshot so
    // `.ord/wc-state` records settled Windows fingerprints.
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    let state = WcState::load(&f.repo).unwrap();
    assert!(matches!(
        state
            .records
            .get(b"a.txt".as_slice())
            .and_then(|r| r.fingerprint),
        Some(WcFingerprint::Windows { .. })
    ));

    // Part 1: Settled regular files hit Step 3 settled prepass AND reuse Step 3
    // in Step 4 with zero working-copy file reads.
    let mut map1 = current_flat(&f);
    map1 = with(map1, "a.txt", Some(file(&f, b"alpha-v2")));
    map1 = with(map1, "b.txt", Some(file(&f, b"bravo-v2")));
    let to1 = tree_of(&f, &map1);
    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 2);
    assert!(r1.rescues.is_empty());
    assert_eq!(c1.settled_prepass_hits, 2, "settled hits: {c1:?}");
    assert_eq!(c1.recheck_hits, 2, "step 4 reuse hits: {c1:?}");
    assert_eq!(c1.file_reads, 0, "zero full-file reads: {c1:?}");
    assert_eq!(read(&f, "a.txt").unwrap(), b"alpha-v2");
    assert_eq!(read(&f, "b.txt").unwrap(), b"bravo-v2");

    // Part 2: Just-written file is inside FAST_PATH_MARGIN_NS (racy), so it
    // must fall back to full reads in both Step 3 and Step 4.
    // Write a distinct value and re-snapshot immediately so `snap` records
    // a fresh racy fingerprint regardless of how long Part 1 took under load.
    write(&f, "a.txt", b"alpha-v2-racy");
    assert!(snap(&mut f));
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a.txt", Some(file(&f, b"alpha-v3")));
    let to2 = tree_of(&f, &map2);
    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 1);
    assert_eq!(c2.settled_prepass_hits, 0, "racy must miss settled: {c2:?}");
    assert_eq!(c2.recheck_hits, 0, "racy must miss reuse: {c2:?}");
    assert_eq!(
        c2.file_reads, 2,
        "racy must read in Step 3 & Step 4: {c2:?}"
    );

    // Part 3: Advancing observed_ns past FAST_PATH_MARGIN_NS allows Step 4
    // reuse of a Step 3 read (1 read total, 0 duplicate reads).
    let _clock = checkout_probe::set_now_ns_offset(
        pqvcs_cli_wc::wc::state::FAST_PATH_MARGIN_NS + 1_000_000_000,
    );
    let mut map3 = current_flat(&f);
    map3 = with(map3, "b.txt", Some(file(&f, b"bravo-v3")));
    let to3 = tree_of(&f, &map3);
    checkout_probe::reset();
    let r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(r3.written.len(), 1);
    assert_eq!(
        c3.recheck_hits, 1,
        "non-racy file must reuse Step 3: {c3:?}"
    );
    assert_eq!(c3.file_reads, 1, "must read once in Step 3 only: {c3:?}");
    drop(_clock);

    // Part 4: File replacement (new file index with preserved mtime and size)
    // misses settled prepass and rescues the replacement bytes.
    let c_path = root(&f).join("c.txt");
    let c_mtime = fs::metadata(&c_path).unwrap().modified().unwrap();
    let c_tmp = root(&f).join(".tmp-replace-c");
    fs::write(&c_tmp, b"REPLA-03").unwrap();
    File::options()
        .write(true)
        .open(&c_tmp)
        .unwrap()
        .set_modified(c_mtime)
        .unwrap();
    fs::remove_file(&c_path).unwrap();
    #[allow(clippy::disallowed_methods)]
    fs::rename(&c_tmp, &c_path).unwrap();

    let mut map4 = current_flat(&f);
    map4 = with(map4, "c.txt", Some(file(&f, b"charl-v2")));
    let to4 = tree_of(&f, &map4);
    checkout_probe::reset();
    let r4 = go(&mut f, &to4);
    let c4 = checkout_probe::counts();
    assert_eq!(c4.settled_prepass_hits, 0);
    assert!(c4.file_reads >= 1);
    assert_eq!(r4.rescues.len(), 1);
    assert_eq!(
        content_in(&f, &r4.rescues[0].revision, "c.txt").unwrap(),
        b"REPLA-03"
    );

    // Part 5: A persisted fingerprint carrying FILE_ATTRIBUTE_REPARSE_POINT is
    // rejected from settled prepass, forcing a full read.
    let mut st5 = WcState::load(&f.repo).unwrap();
    if let Some(WcFingerprint::Windows {
        file_attributes, ..
    }) = st5
        .records
        .get_mut(b"d.txt".as_slice())
        .and_then(|r| r.fingerprint.as_mut())
    {
        *file_attributes |= 0x0000_0400; // FILE_ATTRIBUTE_REPARSE_POINT
    }
    st5.save(&f.repo).unwrap();
    let mut map5 = current_flat(&f);
    map5 = with(map5, "d.txt", Some(file(&f, b"delta-v2")));
    let to5 = tree_of(&f, &map5);
    checkout_probe::reset();
    let r5 = go(&mut f, &to5);
    let c5 = checkout_probe::counts();
    assert_eq!(r5.written.len(), 1);
    assert_eq!(c5.settled_prepass_hits, 0);
    assert!(c5.file_reads >= 1);

    // Part 6: Read-only file handling (`state::reason::READ_ONLY`) is preserved.
    let ro_path = root(&f).join("ro.txt");
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_path, perms).unwrap();
    let mut map6 = current_flat(&f);
    map6 = with(map6, "ro.txt", None);
    let to6 = tree_of(&f, &map6);
    let r6 = go(&mut f, &to6);
    assert!(
        with_reasons(&f, &r6.pending)
            .iter()
            .any(|(p, reason)| p == b"ro.txt" && reason == state::reason::READ_ONLY),
        "read-only file must remain pending with READ_ONLY: {r6:?}"
    );
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&ro_path, perms).unwrap();

    // Part 7: 8.3 short-name alias is rejected from settled prepass and Step 4
    // reuse, returning Disk::Alias instead of trusting the cached fingerprint.
    write(&f, "alias_dir/PROGRA~1", b"alias-07");
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));
    let old_state = WcState::load(&f.repo).unwrap();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old_state,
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
    // Prime the directory listing and remove `PROGRA~1` from it to model an
    // 8.3 short-name alias that answers to `symlink_metadata` but is not a
    // listed long name.
    assert!(!ctx.is_short_alias(b"alias_dir/PROGRA~1").unwrap());
    ctx.note_listing(b"alias_dir/PROGRA~1", false);
    checkout_probe::reset();
    let disk = ctx.inspect(b"alias_dir/PROGRA~1", true).unwrap();
    let c7 = checkout_probe::counts();
    assert!(
        matches!(disk, Disk::Alias),
        "8.3 alias must return Disk::Alias instead of hitting settled prepass: {disk:?}"
    );
    assert_eq!(c7.settled_prepass_hits, 0);
}
