use super::*;

#[test]
fn link_names_dir_uses_folded_index_when_folding_is_enabled() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "d/e/f", Some(file(&f, b"x")));
    let to = tree_of(&f, &map);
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
        &to,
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

    assert!(ctx.link_names_dir(b"l", b"D/E"));
    assert!(ctx.link_names_dir(b"x/l", b"../D"));
    assert!(!ctx.link_names_dir(b"l", b"D/E/F"));
    assert!(!ctx.link_names_dir(b"l", b"MISSING"));
}

#[test]
fn stage_link_fallback_queues_pending_sync_and_commits_in_batch() {
    let mut f = setup();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let sym_a = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target_a"),
    };
    let sym_b = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target_b"),
    };

    let wc_root = root(&f);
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
    ctx.force_link_fallback = true;

    // `stage_write` returns `PendingSync::File(_)` instead of syncing
    // synchronously inside `stage_link`.
    let mut prepared = ctx.stage_write(b"link_a", &sym_a).unwrap();
    match &prepared {
        PreparedWrite::Staged {
            staged:
                Staged::Temp {
                    dir_link,
                    state: PathState::SymlinkAsFile { target },
                    ..
                },
            pending_sync,
            ..
        } => {
            assert!(!dir_link);
            assert_eq!(target, &sym_a.target);
            assert!(
                matches!(pending_sync, PendingSync::File(_)),
                "fallback link should queue its file handle in pending_sync"
            );
        }
        _ => panic!("expected Staged fallback symlink with pending_sync"),
    }
    prepared.cleanup();
    assert_no_temp_files(&wc_root);

    // `write_same_depth` syncs and commits fallback links alongside the batch.
    let batch = vec![
        (b"link_a".to_vec(), sym_a.clone()),
        (b"link_b".to_vec(), sym_b.clone()),
    ];
    let actions = HashMap::from([
        (b"link_a".to_vec(), Action::Proceed),
        (b"link_b".to_vec(), Action::Proceed),
    ]);
    ctx.write_same_depth(&batch, &actions).unwrap();

    assert!(matches!(
        ctx.next_record(b"link_a").map(|r| &r.state),
        Some(PathState::SymlinkAsFile { target }) if target == &sym_a.target
    ));
    assert!(matches!(
        ctx.next_record(b"link_b").map(|r| &r.state),
        Some(PathState::SymlinkAsFile { target }) if target == &sym_b.target
    ));
    drop(ctx);

    assert_no_temp_files(&wc_root);
    assert_eq!(read(&f, "link_a").unwrap(), b"target_a");
    assert_eq!(read(&f, "link_b").unwrap(), b"target_b");
}

#[test]
fn ancestor_lookups_scale_with_unique_directories() {
    let mut f = setup();
    let mut paths = Vec::new();
    // 40 depth-3 files across 8 unique ancestor directories:
    // d0, d0/s0, d0/s0/t0, d0/s0/t1, d1, d1/s0, d1/s0/t0, d1/s0/t1.
    for d in 0..2 {
        for t in 0..2 {
            for i in 0..10 {
                let p = format!("d{d}/s0/t{t}/file_{i}.txt");
                write(&f, &p, format!("v1-{p}").as_bytes());
                paths.push(p);
            }
        }
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in &paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();

    assert_eq!(r.written.len(), 40);
    // Uncached checkout walks 4 * W * d = 4 * 40 * 3 = 480 ancestors.
    // With DirFdCache / DirCache, each of the 8 unique ancestor directories
    // is verified once.
    assert_eq!(
        counts.ancestor_lookups, 8,
        "expected 1 lookup per unique ancestor dir (8), got {counts:?}"
    );
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
}

#[cfg(unix)]
#[test]
fn non_racy_recheck_reuses_step3_read_while_racy_and_edited_files_reread() {
    let mut f = setup();
    let paths = [
        "a/b/c/f0.txt",
        "a/b/c/f1.txt",
        "a/b/c/f2.txt",
        "a/b/c/f3.txt",
    ];
    for p in paths {
        write(&f, p, b"v1-data");
    }
    assert!(snap(&mut f));

    // Part 1: files just created are inside the racy-clean window, so Step 4
    // must re-read every file instead of reusing Step 3.
    let mut map_v2 = current_flat(&f);
    for p in paths {
        map_v2 = with(map_v2, p, Some(file(&f, b"v2-data")));
    }
    let to_v2 = tree_of(&f, &map_v2);
    checkout_probe::reset();
    let r1 = go(&mut f, &to_v2);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 4);
    assert_eq!(
        c1.recheck_hits, 0,
        "racy files must not skip Step 4 re-read: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 8,
        "racy files must be read in both Step 3 and Step 4: {c1:?}"
    );

    // Part 2: once observed_ns is strictly past ctime + FAST_PATH_MARGIN_NS (2s),
    // Step 4 verifies the fstat fingerprint via statat and reuses Step 3.
    let _clock = checkout_probe::set_now_ns_offset(
        pqvcs_cli_wc::wc::state::FAST_PATH_MARGIN_NS + 1_000_000_000,
    );
    let mut map_v3 = current_flat(&f);
    for p in paths {
        map_v3 = with(map_v3, p, Some(file(&f, b"v3-data")));
    }
    let to_v3 = tree_of(&f, &map_v3);
    checkout_probe::reset();
    let r2 = go(&mut f, &to_v3);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 4);
    assert_eq!(
        c2.recheck_hits, 4,
        "non-racy files should reuse Step 3 reads: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 4,
        "non-racy files should be read only once (Step 3): {c2:?}"
    );

    // Part 3: even outside the racy-clean window, a same-size same-mtime
    // rewrite at BeforeReplace updates ctime, forcing a re-read and rescue.
    let mut map_v4 = current_flat(&f);
    for p in paths {
        map_v4 = with(map_v4, p, Some(file(&f, b"v4-data")));
    }
    let to_v4 = tree_of(&f, &map_v4);
    let target = root(&f).join("a/b/c/f1.txt");
    fault::set(move |p| {
        use std::os::unix::fs::MetadataExt;
        if *p == Point::BeforeReplace(b"a/b/c/f1.txt".to_vec()) {
            let before = fs::metadata(&target).unwrap();
            let time = before.modified().unwrap();
            let before_ctime = (before.ctime(), before.ctime_nsec());
            fs::write(&target, b"late-ed").unwrap();
            let file = File::options().write(true).open(&target).unwrap();
            file.set_modified(time).unwrap();
            // On Linux filesystems with coarse kernel timestamp ticks (1–4 ms),
            // Part 2 and Part 3 can execute in the same tick; re-apply
            // set_modified until the real filesystem ctime advances.
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while std::time::Instant::now() < deadline {
                let after = fs::metadata(&target).unwrap();
                if (after.ctime(), after.ctime_nsec()) != before_ctime {
                    break;
                }
                std::thread::yield_now();
                file.set_modified(time).unwrap();
            }
        }
        false
    });
    checkout_probe::reset();
    let r3 = go(&mut f, &to_v4);
    fault::clear();
    let c3 = checkout_probe::counts();
    assert_eq!(r3.written.len(), 4);
    assert_eq!(r3.rescues.len(), 1, "late edit must be rescued: {r3:?}");
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "a/b/c/f1.txt").unwrap(),
        b"late-ed"
    );
    assert_eq!(
        c3.recheck_hits, 3,
        "unchanged siblings reuse Step 3 while edited file forces re-read: {c3:?}"
    );
    assert_eq!(
        c3.file_reads, 5,
        "4 Step 3 reads + 1 forced Step 4 re-read for the edited file: {c3:?}"
    );
}

#[cfg(unix)]
#[test]
fn dir_fd_cache_eviction_and_invalidation_preserve_safety_and_symlink_rejection() {
    struct CapReset;
    impl Drop for CapReset {
        fn drop(&mut self) {
            checkout_probe::set_dir_fd_cache_cap(None);
        }
    }
    let _reset = CapReset;
    checkout_probe::set_dir_fd_cache_cap(Some(2));

    let mut f = setup();
    let mut map = BTreeMap::new();
    for i in 0..6 {
        let p = format!("a{i}/b{i}/c{i}/file.txt");
        map = with(map, &p, Some(file(&f, format!("v1-{i}").as_bytes())));
    }
    let to_v1 = tree_of(&f, &map);

    checkout_probe::reset();
    let r1 = go(&mut f, &to_v1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 6);
    assert!(
        c1.dir_fd_evictions > 0,
        "cap=2 across 6 depth-3 trees must trigger LRU evictions: {c1:?}"
    );
    for i in 0..6 {
        assert_eq!(
            read(&f, &format!("a{i}/b{i}/c{i}/file.txt")).unwrap(),
            format!("v1-{i}").as_bytes()
        );
    }

    // Remove `a0/b0/c0/file.txt` so empty-dir pruning deletes `a0/b0/c0`,
    // `a0/b0`, and `a0`, invalidating cached FDs for that subtree.
    let map_removed = with(current_flat(&f), "a0/b0/c0/file.txt", None);
    let to_removed = tree_of(&f, &map_removed);
    let r2 = go(&mut f, &to_removed);
    assert_eq!(r2.removed, vec![b"a0/b0/c0/file.txt".to_vec()]);
    assert!(!root(&f).join("a0").exists());

    // Plant a symlink at `a0` pointing outside the working copy, then check
    // out `a0/b0/c0/new.txt`. The symlink must be replaced, never followed.
    let outside = f._dir.0.join("outside-eviction-target");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root(&f).join("a0")).unwrap();

    let map_recreated = with(
        current_flat(&f),
        "a0/b0/c0/new.txt",
        Some(file(&f, b"safe-inside")),
    );
    let to_recreated = tree_of(&f, &map_recreated);
    let r3 = go(&mut f, &to_recreated);
    assert_eq!(r3.written, vec![b"a0/b0/c0/new.txt".to_vec()]);
    assert!(!fs::symlink_metadata(root(&f).join("a0"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(read(&f, "a0/b0/c0/new.txt").unwrap(), b"safe-inside");
    assert!(
        fs::read_dir(&outside).unwrap().next().is_none(),
        "checkout must never write through a symlinked ancestor"
    );
}

#[test]
fn rescue_batches_prepass_and_step4_objects_durably_before_record() {
    let mut f = setup();
    for i in 0..20 {
        write(
            &f,
            &format!("src/d{}/f{i}.txt", i % 4),
            format!("base-{i}").as_bytes(),
        );
    }
    assert!(snap(&mut f));

    let mut target = BTreeMap::new();
    for i in 0..20 {
        let path = format!("src/d{}/f{i}.txt", i % 4);
        // Dirty every file on disk so Step 3 prepass must rescue all 20.
        write(&f, &path, format!("dirty-{i}").as_bytes());
        target = with(
            target,
            &path,
            Some(file(&f, format!("next-{i}").as_bytes())),
        );
    }
    let to = tree_of(&f, &target);

    // Also mutate one file during Step 4 BeforeReplace to exercise Step 4
    // batched rescue durability.
    let step4_path = b"src/d0/f0.txt".to_vec();
    let step4_disk = root(&f).join("src/d0/f0.txt");
    let mut mutated = false;
    fault::set(move |p| {
        if !mutated && matches!(p, Point::BeforeReplace(path) if path == &step4_path) {
            mutated = true;
            fs::write(&step4_disk, b"step4-late-edit").unwrap();
        }
        false
    });
    let report = go(&mut f, &to);
    fault::clear();

    assert_eq!(report.rescues.len(), 2, "expected Step 3 + Step 4 rescues");
    let prepass_rev = &report.rescues[0].revision;
    let step4_rev = &report.rescues[1].revision;

    for i in 0..20 {
        let path = format!("src/d{}/f{i}.txt", i % 4);
        assert_eq!(
            content_in(&f, prepass_rev, &path).unwrap(),
            format!("dirty-{i}").as_bytes()
        );
        assert_eq!(read(&f, &path).unwrap(), format!("next-{i}").as_bytes());
    }
    assert_eq!(
        content_in(&f, step4_rev, "src/d0/f0.txt").unwrap(),
        b"step4-late-edit"
    );
}

#[test]
fn blob_handoff_reuses_planning_reads_and_respects_budget_and_manifests() {
    struct BudgetReset;
    impl Drop for BudgetReset {
        fn drop(&mut self) {
            checkout_probe::set_blob_cache_budget(None);
        }
    }

    let mut f = setup();
    write(&f, "a.txt", b"initial-a");
    write(&f, "b.txt", b"initial-b");
    assert!(snap(&mut f));

    // Part 1: Multiple changed Blob entries (including duplicate target ObjectId,
    // an executable, and a symlink on Unix) fit within the default memory cap,
    // so Step 4 stages every entry from the planning handoff cache without
    // calling read_file / ObjectStore::get a second time.
    let shared_blob = blob(&f, b"shared-payload-12345");
    let unique_blob = blob(&f, b"unique-payload-67890");
    let exec_blob = blob(&f, b"#!/bin/sh\necho hi\n");
    let mut map = BTreeMap::new();
    map.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: shared_blob.clone(),
        },
    );
    map.insert(
        b"b.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: shared_blob.clone(),
        },
    );
    map.insert(
        b"c.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: unique_blob.clone(),
        },
    );
    map.insert(
        b"run.sh".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: exec_blob.clone(),
        },
    );
    #[cfg(unix)]
    let expected_hits = {
        let sym_blob = blob(&f, b"a.txt");
        map.insert(
            b"link".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: sym_blob,
            },
        );
        5u64
    };
    #[cfg(not(unix))]
    let expected_hits = 4u64;

    let to = tree_of(&f, &map);
    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();
    assert_eq!(r.written.len(), expected_hits as usize);
    assert_eq!(
        counts.blob_handoff_hits, expected_hits,
        "all blobs within budget should stage from handoff cache: {counts:?}"
    );
    assert_eq!(
        counts.blob_handoff_misses, 0,
        "no blob within budget should re-read from object store in Step 4: {counts:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"shared-payload-12345");
    assert_eq!(read(&f, "b.txt").unwrap(), b"shared-payload-12345");
    assert_eq!(read(&f, "c.txt").unwrap(), b"unique-payload-67890");
    assert_eq!(read(&f, "run.sh").unwrap(), b"#!/bin/sh\necho hi\n");

    // Part 2: Blobs exceeding the per-object or total cache budget and
    // FileManifest targets must fall back to read_file / streaming without
    // exceeding the configured byte budget.
    let _reset = BudgetReset;
    checkout_probe::set_blob_cache_budget(Some((16, 10)));

    let small1 = file(&f, b"12345678"); // 8 bytes (fits: 8 <= 10, total 8 <= 16)
    let small2 = file(&f, b"abcdefgh"); // 8 bytes (fits: 8 <= 10, total 16 <= 16)
    let over_budget = file(&f, b"overflow"); // 8 bytes (exceeds remaining 0 budget)
    let over_per_blob = file(&f, b"twelve-bytes"); // 12 bytes (exceeds max_blob_bytes 10)
    let chunked_payload = vec![b'M'; 1_200_000]; // > 1 MiB -> stored as FileManifest
    let manifest_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        &chunked_payload,
        &ChunkerParams::default(),
    )
    .unwrap();
    let manifest_entry = Entry {
        kind: EntryKind::File,
        target: manifest_id,
    };

    let mut map2 = BTreeMap::new();
    map2.insert(b"s1.txt".to_vec(), small1);
    map2.insert(b"s2.txt".to_vec(), small2);
    map2.insert(b"over_budget.txt".to_vec(), over_budget);
    map2.insert(b"over_single.txt".to_vec(), over_per_blob);
    map2.insert(b"manifest.bin".to_vec(), manifest_entry);
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 5);
    assert!(
        c2.blob_cache_peak_bytes <= 16,
        "blob cache must never exceed configured byte budget (16): {c2:?}"
    );
    assert_eq!(
        c2.blob_handoff_hits, 2,
        "only the two blobs fitting the 16-byte budget should hit: {c2:?}"
    );
    assert_eq!(
        c2.blob_handoff_misses, 3,
        "over-budget, oversized, and FileManifest targets must fall back: {c2:?}"
    );
    assert_eq!(read(&f, "s1.txt").unwrap(), b"12345678");
    assert_eq!(read(&f, "s2.txt").unwrap(), b"abcdefgh");
    assert_eq!(read(&f, "over_budget.txt").unwrap(), b"overflow");
    assert_eq!(read(&f, "over_single.txt").unwrap(), b"twelve-bytes");
    assert_eq!(read(&f, "manifest.bin").unwrap(), chunked_payload);
}

#[cfg(unix)]
#[test]
fn settled_prepass_skips_step3_read_and_falls_back_on_racy_or_modified_or_missing_object() {
    let mut f = setup();
    let initial_files = [
        ("a.txt", b"alpha-01".as_slice()),
        ("b.txt", b"bravo-02".as_slice()),
        ("c.txt", b"charl-03".as_slice()),
        ("d.txt", b"delta-04".as_slice()),
        ("e.txt", b"echoo-05".as_slice()),
        ("f.txt", b"foxtr-06".as_slice()),
    ];
    for (p, data) in initial_files {
        write(&f, p, data);
    }
    // Let files settle past FAST_PATH_MARGIN_NS (2s), then snapshot (like `ord status`)
    // so `.ord/wc-state` records settled Unix fingerprints with `written_ms > ctime_ns + 2s`.
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    // Part 1: Settled regular files with matching wc-state fingerprints and
    // present store objects skip Step 3 disk reads AND reuse Step 3 in Step 4.
    let mut map1 = current_flat(&f);
    map1 = with(map1, "a.txt", Some(file(&f, b"alpha-v2")));
    map1 = with(map1, "b.txt", Some(file(&f, b"bravo-v2")));
    let to1 = tree_of(&f, &map1);
    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 2);
    assert!(r1.rescues.is_empty());
    assert_eq!(
        c1.settled_prepass_hits, 2,
        "settled files should hit Step 3 fast path: {c1:?}"
    );
    assert_eq!(
        c1.recheck_hits, 2,
        "settled files should also reuse Step 3 in Step 4: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 0,
        "settled files should require zero working-copy file reads: {c1:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"alpha-v2");
    assert_eq!(read(&f, "b.txt").unwrap(), b"bravo-v2");

    // Part 2: A file just written by Part 1 has a racy ctime_ns within
    // FAST_PATH_MARGIN_NS, so it must fall back to full disk reads in Step 3
    // and Step 4.
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a.txt", Some(file(&f, b"alpha-v3")));
    let to2 = tree_of(&f, &map2);
    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 1);
    assert_eq!(
        c2.settled_prepass_hits, 0,
        "racy file must not hit Step 3 settled fast path: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 2,
        "racy file must be read in both Step 3 and Step 4: {c2:?}"
    );

    // Part 3: Modified content with preserved mtime_ns and size still updates
    // ctime_ns on Unix, forcing Step 3 fallback and rescue.
    let c_path = root(&f).join("c.txt");
    let c_mtime = fs::metadata(&c_path).unwrap().modified().unwrap();
    fs::write(&c_path, b"MODIF-03").unwrap();
    File::options()
        .write(true)
        .open(&c_path)
        .unwrap()
        .set_modified(c_mtime)
        .unwrap();
    let mut map3 = current_flat(&f);
    map3 = with(map3, "c.txt", Some(file(&f, b"charl-v2")));
    let to3 = tree_of(&f, &map3);
    checkout_probe::reset();
    let r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(c3.settled_prepass_hits, 0);
    assert!(c3.file_reads >= 1);
    assert_eq!(
        r3.rescues.len(),
        1,
        "modified c.txt must be rescued: {r3:?}"
    );
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "c.txt").unwrap(),
        b"MODIF-03"
    );

    // Part 4: Changed inode (atomic rename replacement with same size & mtime)
    // must miss Step 3 settled fast path and rescue the replacement bytes.
    let d_path = root(&f).join("d.txt");
    let d_mtime = fs::metadata(&d_path).unwrap().modified().unwrap();
    let d_tmp = root(&f).join(".tmp-replace-d");
    fs::write(&d_tmp, b"INODE-04").unwrap();
    File::options()
        .write(true)
        .open(&d_tmp)
        .unwrap()
        .set_modified(d_mtime)
        .unwrap();
    #[allow(clippy::disallowed_methods)]
    fs::rename(&d_tmp, &d_path).unwrap();
    let mut map4 = current_flat(&f);
    map4 = with(map4, "d.txt", Some(file(&f, b"delta-v2")));
    let to4 = tree_of(&f, &map4);
    checkout_probe::reset();
    let r4 = go(&mut f, &to4);
    let c4 = checkout_probe::counts();
    assert_eq!(c4.settled_prepass_hits, 0);
    assert!(c4.file_reads >= 1);
    assert_eq!(
        r4.rescues.len(),
        1,
        "replaced-inode d.txt must be rescued: {r4:?}"
    );
    assert_eq!(
        content_in(&f, &r4.rescues[0].revision, "d.txt").unwrap(),
        b"INODE-04"
    );

    // Part 5: Missing store object forces Step 3 fallback even when the disk
    // fingerprint is settled and unchanged, re-storing the missing blob.
    let old_e_id = WcState::load(&f.repo)
        .unwrap()
        .records
        .get(b"e.txt".as_slice())
        .unwrap()
        .state
        .disk_content()
        .unwrap()
        .clone();
    let digest_hex = hex::encode(old_e_id.digest());
    let obj_path = f
        .repo
        .dir()
        .join("objects")
        .join(old_e_id.alg().name())
        .join(&digest_hex[..2])
        .join(&digest_hex[2..]);
    assert!(obj_path.exists(), "expected object file at {obj_path:?}");
    fs::remove_file(&obj_path).unwrap();
    assert!(!f.repo.store().contains(&old_e_id).unwrap());

    let mut map5 = current_flat(&f);
    map5 = with(map5, "e.txt", Some(file(&f, b"echoo-v2")));
    let to5 = tree_of(&f, &map5);
    checkout_probe::reset();
    let r5 = go(&mut f, &to5);
    let c5 = checkout_probe::counts();
    assert_eq!(r5.written.len(), 1);
    assert_eq!(
        c5.settled_prepass_hits, 0,
        "missing store object must disable Step 3 fast path: {c5:?}"
    );
    assert!(c5.file_reads >= 1);
    assert!(
        f.repo.store().contains(&old_e_id).unwrap(),
        "fallback Step 3 read must re-store the missing object before replacing e.txt"
    );

    // Part 6: Older wc-state record without fingerprint metadata falls back to
    // reading from disk in Step 3.
    let mut state = WcState::load(&f.repo).unwrap();
    state
        .records
        .get_mut(b"f.txt".as_slice())
        .unwrap()
        .fingerprint = None;
    state.save(&f.repo).unwrap();

    let mut map6 = current_flat(&f);
    map6 = with(map6, "f.txt", Some(file(&f, b"foxtr-v2")));
    let to6 = tree_of(&f, &map6);
    checkout_probe::reset();
    let r6 = go(&mut f, &to6);
    let c6 = checkout_probe::counts();
    assert_eq!(r6.written.len(), 1);
    assert_eq!(c6.settled_prepass_hits, 0);
    assert_eq!(
        c6.file_reads, 1,
        "record without fingerprint must read in Step 3 (and reuse in Step 4): {c6:?}"
    );
}

#[test]
fn macos_rejects_non_utf8_names_as_not_utf8_while_linux_allows_raw_bytes() {
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", false, true),
        Some(Problem::NotUtf8)
    );
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", false, false),
        None
    );
    assert_eq!(
        name_problem_for_platform(b"nonutf8-\xff", true, false),
        Some(Problem::NotUtf8)
    );
    assert_eq!(name_problem_for_platform(b"CON", false, true), None);
    assert_eq!(
        name_problem_for_platform(b"CON", true, false),
        Some(Problem::ReservedName)
    );
    assert_eq!(name_problem_for_platform(b"valid.txt", false, true), None);

    #[cfg(unix)]
    {
        assert!(os_name_for_unix(b"nonutf8-\xff", true).is_none());
        assert!(os_name_for_unix(b"nonutf8-\xff", false).is_some());
        assert!(os_name_for_unix(b"valid.txt", true).is_some());
        assert!(os_name_for_unix(b".git", true).is_none());
        assert!(os_name_for_unix(b".git", false).is_none());
    }
}
