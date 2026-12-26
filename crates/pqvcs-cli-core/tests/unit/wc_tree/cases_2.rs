use super::*;

#[test]
fn splice_two_pointer_merge_byte_identical_for_add_replace_remove_and_noop() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let mut base_map = BTreeMap::new();
    for i in 0..50 {
        let p = format!("wide/f_{i:03}.txt").into_bytes();
        base_map.insert(p.clone(), mk_entry(&p));
    }
    base_map.insert(b"alpha.txt".to_vec(), mk_entry(b"alpha"));
    base_map.insert(b"zeta.txt".to_vec(), mk_entry(b"zeta"));
    let base_root = build_tree(&store, &base_map).unwrap();

    // No-op patches (setting an entry to its existing value, removing a missing entry)
    // must return the exact same ObjectId and write 0 objects to the store.
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let noop_root = cache
        .splice(
            &base_root,
            &[
                (
                    b"wide/f_025.txt".to_vec(),
                    TreePatch::Set(mk_entry(b"wide/f_025.txt")),
                ),
                (b"wide/missing.txt".to_vec(), TreePatch::Remove),
                (b"missing_root.txt".to_vec(), TreePatch::Remove),
            ],
        )
        .unwrap();
    assert_eq!(noop_root, base_root);
    assert_eq!(counting.put_ids().len(), 0);

    // Mixed add (before first, middle, after last), replace, and remove in one batch
    // must produce byte-identical ObjectId to build_tree.
    let patches = vec![
        (
            b"000_first.txt".to_vec(),
            TreePatch::Set(mk_entry(b"first")),
        ),
        (b"alpha.txt".to_vec(), TreePatch::Remove),
        (
            b"wide/000_head.txt".to_vec(),
            TreePatch::Set(mk_entry(b"head")),
        ),
        (b"wide/f_000.txt".to_vec(), TreePatch::Remove),
        (
            b"wide/f_025.txt".to_vec(),
            TreePatch::Set(mk_entry(b"edited_25")),
        ),
        (b"wide/f_049.txt".to_vec(), TreePatch::Remove),
        (
            b"wide/zzz_tail.txt".to_vec(),
            TreePatch::Set(mk_entry(b"tail")),
        ),
        (b"zzz_last.txt".to_vec(), TreePatch::Set(mk_entry(b"last"))),
    ];
    let spliced = cache.splice(&base_root, &patches).unwrap();

    let mut expected = base_map;
    expected.insert(b"000_first.txt".to_vec(), mk_entry(b"first"));
    expected.remove(b"alpha.txt".as_slice());
    expected.insert(b"wide/000_head.txt".to_vec(), mk_entry(b"head"));
    expected.remove(b"wide/f_000.txt".as_slice());
    expected.insert(b"wide/f_025.txt".to_vec(), mk_entry(b"edited_25"));
    expected.remove(b"wide/f_049.txt".as_slice());
    expected.insert(b"wide/zzz_tail.txt".to_vec(), mk_entry(b"tail"));
    expected.insert(b"zzz_last.txt".to_vec(), mk_entry(b"last"));
    assert_eq!(spliced, build_tree(&store, &expected).unwrap());
}

#[test]
fn build_tree_enforces_tree_budget_depth_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut deep_path = Vec::new();
    for i in 0..MAX_DEPTH {
        if i > 0 {
            deep_path.push(b'/');
        }
        deep_path.push(b'a');
    }
    deep_path.extend_from_slice(b"/leaf.txt");

    let mut entries = BTreeMap::new();
    entries.insert(
        deep_path,
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        },
    );
    let err = build_tree(&store, &entries).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "expected depth limit error, got {err:?}"
    );
}

#[test]
fn diff_from_empty_with_omit_matches_flatten_omit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_dir = put_tree(&store, Vec::new());
    let sub_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"nested.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"nested"),
        }],
    );
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"a"),
            },
            TreeEntry {
                name: b"empty_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"sub".to_vec(),
                kind: EntryKind::Directory,
                target: sub_dir,
            },
        ],
    );

    let mut expected_flat = BTreeMap::new();
    flatten(
        &store,
        &Tree::decode(&store.get(&root).unwrap()).unwrap(),
        &mut expected_flat,
        None,
        EmptyDirs::Omit,
    )
    .unwrap();
    let expected: BTreeMap<Vec<u8>, TreeDiffEntry> = expected_flat
        .into_iter()
        .map(|(path, entry)| {
            (
                path,
                TreeDiffEntry {
                    old: None,
                    new: Some(entry),
                },
            )
        })
        .collect();

    let mut cache = TreeCache::new(&store);
    let actual = cache.diff_from_empty_with(&root, EmptyDirs::Omit).unwrap();
    assert_eq!(actual, expected);
}

#[test]
fn tree_cache_with_max_entries_evicts_least_recently_used() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let t1 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"one.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"one"),
        }],
    );
    let t2 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"two.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"two"),
        }],
    );
    let t3 = put_tree(
        &store,
        vec![TreeEntry {
            name: b"three.txt".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"three"),
        }],
    );

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::with_max_entries(&counting, 2);

    cache.load(&t1).unwrap();
    cache.load(&t2).unwrap();
    assert_eq!(cache.trees.len(), 2);
    assert_eq!(counting.read_ids().len(), 2);

    // Touch t1 so t2 becomes least recently used.
    cache.load(&t1).unwrap();
    assert_eq!(counting.read_ids().len(), 2);

    // Loading t3 must evict t2 while keeping t1 cached.
    cache.load(&t3).unwrap();
    assert_eq!(cache.trees.len(), 2);
    assert_eq!(counting.read_ids().len(), 3);

    // t1 is still a cache hit; t2 requires a fresh store read.
    cache.load(&t1).unwrap();
    assert_eq!(counting.read_ids().len(), 3);
    cache.load(&t2).unwrap();
    assert_eq!(counting.read_ids().len(), 4);
    assert_eq!(cache.trees.len(), 2);
}

#[test]
fn inspect_object_caches_blobs_within_budget_and_skips_oversized_or_manifest() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::object::Blob;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let b1 = store
        .put(
            &Blob {
                content: b"12345678".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let b2 = store
        .put(
            &Blob {
                content: b"abcdefgh".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let b_over_budget = store
        .put(
            &Blob {
                content: b"overflow".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let b_over_single = store
        .put(
            &Blob {
                content: b"twelve-bytes".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let manifest_id = store_file(
        &store,
        HashAlgorithm::Sha384,
        &vec![b'x'; 1_200_000],
        &ChunkerParams::default(),
    )
    .unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::with_blob_budget(&counting, 16, 10);

    // Inspect b1 twice: read once from store, cached in blobs (8 bytes).
    assert!(matches!(
        cache.inspect_object(&b1).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        cache.inspect_object(&b1).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(cache.blob_bytes(), 8);
    assert_eq!(cache.get_blob(&b1).as_deref(), Some(b"12345678".as_slice()));

    // Inspect b2: fits remaining 8 bytes (total 16 == budget).
    assert!(matches!(
        cache.inspect_object(&b2).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(cache.blob_bytes(), 16);

    // Inspect b_over_budget and b_over_single: skipped without exceeding budget.
    assert!(matches!(
        cache.inspect_object(&b_over_budget).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        cache.inspect_object(&b_over_single).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(cache.get_blob(&b_over_budget).is_none());
    assert!(cache.get_blob(&b_over_single).is_none());
    assert_eq!(cache.blob_bytes(), 16);
    assert_eq!(cache.peak_blob_bytes(), 16);

    // FileManifest is inspected as FileManifest and never cached in blobs.
    assert!(matches!(
        cache.inspect_object(&manifest_id).unwrap(),
        CachedObject::Other(Some(ObjectKind::FileManifest))
    ));
    assert!(cache.get_blob(&manifest_id).is_none());

    // Exactly one store.get per unique object inspected.
    assert_eq!(counting.read_ids().len(), 5);

    // take_blob removes entry and releases bytes; retain_blobs prunes the rest.
    assert_eq!(
        cache.take_blob(&b1).as_deref(),
        Some(b"12345678".as_slice())
    );
    assert!(cache.get_blob(&b1).is_none());
    assert_eq!(cache.blob_bytes(), 8);
    cache.retain_blobs(|_| false);
    assert_eq!(cache.blob_bytes(), 0);
}
