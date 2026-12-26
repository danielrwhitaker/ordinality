use super::*;

#[test]
fn patch_tree_single_file_writes_only_ancestor_trees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let mut flat = BTreeMap::new();
    for d1 in 0..5u8 {
        for d2 in 0..4u8 {
            for f in 0..3u8 {
                let path = format!("d{d1}/s{d2}/f{f}.txt").into_bytes();
                flat.insert(
                    path,
                    Entry {
                        kind: EntryKind::File,
                        target: blob(&[d1, d2, f]),
                    },
                );
            }
        }
    }
    let old_root = build_tree(&store, &flat).unwrap();
    let target_path = b"d2/s1/f0.txt".to_vec();
    let updated = Entry {
        kind: EntryKind::File,
        target: blob(b"edited"),
    };
    flat.insert(target_path.clone(), updated.clone());
    let expected_root = build_tree(&store, &flat).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let mut delta = BTreeMap::new();
    delta.insert(target_path, Some(updated));
    let patched_root = cache.patch_tree(&counting, &old_root, &delta).unwrap();
    assert_eq!(patched_root, expected_root);
    // Only root + d2 + d2/s1 = 3 trees should be encoded and stored.
    assert_eq!(
        counting.put_ids().len(),
        3,
        "expected only 3 ancestor tree puts, got {}",
        counting.put_ids().len()
    );
}

#[test]
fn patch_tree_and_validate_cached_enforce_dag_budgets_identically() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");
    let empty_root = put_tree(&store, Vec::new());

    // 1. DAG exceeding MAX_ENTRIES (binary doubling 2^20 > 1_000_000).
    let mut cur = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..20 {
        cur = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }
    let mut delta = BTreeMap::new();
    delta.insert(
        b"dag".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: cur.clone(),
        }),
    );
    let mut cache = TreeCache::new(&store);
    let patch_err = cache.patch_tree(&store, &empty_root, &delta).unwrap_err();
    let val_cached_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &cur, b"").unwrap_err();
    let cur_tree = Tree::decode(&store.get(&cur).unwrap()).unwrap();
    let validate_err = validate(&store, &cur_tree).unwrap_err();
    for err in [patch_err, val_cached_err, validate_err] {
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }))
            ),
            "unexpected error: {err:?}"
        );
    }

    // 2. DAG exceeding MAX_PATH_BYTES while staying under MAX_ENTRIES.
    // 512-byte directory names doubled 18 times -> ~262k entries, > 128 MiB path bytes.
    let long_a = vec![b'a'; 200];
    let long_b = vec![b'b'; 200];
    let mut wide = put_tree(
        &store,
        vec![TreeEntry {
            name: vec![b'f'; 200],
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..17 {
        wide = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: long_a.clone(),
                    kind: EntryKind::Directory,
                    target: wide.clone(),
                },
                TreeEntry {
                    name: long_b.clone(),
                    kind: EntryKind::Directory,
                    target: wide,
                },
            ],
        );
    }
    let mut wide_delta = BTreeMap::new();
    wide_delta.insert(
        b"wide".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: wide.clone(),
        }),
    );
    let patch_path_err = TreeCache::new(&store)
        .patch_tree(&store, &empty_root, &wide_delta)
        .unwrap_err();
    let val_path_err =
        validate_ord_tree_budget_cached(&mut TreeCache::new(&store), &wide, b"").unwrap_err();
    for err in [patch_path_err, val_path_err] {
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                    field: "working-copy tree path byte limit",
                }))
            ),
            "unexpected error: {err:?}"
        );
    }

    // 3. Tree exceeding MAX_DEPTH.
    let mut deep_path = Vec::new();
    for i in 0..MAX_DEPTH {
        if i > 0 {
            deep_path.push(b'/');
        }
        deep_path.push(b'd');
    }
    deep_path.extend_from_slice(b"/leaf");
    let mut deep_delta = BTreeMap::new();
    deep_delta.insert(
        deep_path,
        Some(Entry {
            kind: EntryKind::File,
            target: leaf_target,
        }),
    );
    let deep_err = TreeCache::new(&store)
        .patch_tree(&store, &empty_root, &deep_delta)
        .unwrap_err();
    assert!(matches!(
        deep_err,
        CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
            field: "working-copy tree depth limit",
        }))
    ));

    // 4. validate_ord_tree_budget_cached reads each unique Tree in a valid DAG once.
    let leaf_tree = put_tree(
        &store,
        vec![TreeEntry {
            name: b"file".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"f"),
        }],
    );
    let shared_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"d1".to_vec(),
                kind: EntryKind::Directory,
                target: leaf_tree.clone(),
            },
            TreeEntry {
                name: b"d2".to_vec(),
                kind: EntryKind::Directory,
                target: leaf_tree.clone(),
            },
        ],
    );
    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    validate_ord_tree_budget_cached(&mut cache, &shared_root, b"").unwrap();
    let reads = counting.read_ids();
    assert_eq!(reads.len(), 2);
    assert!(reads.contains(&shared_root));
    assert!(reads.contains(&leaf_tree));
}

#[test]
fn diff_trees_omit_matches_flatten_oracle_and_skips_unchanged() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };

    let empty_dir = put_tree(&store, Vec::new());
    let nested_empty = put_tree(
        &store,
        vec![TreeEntry {
            name: b"inner".to_vec(),
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        }],
    );
    let unchanged_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"stay.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"stay"),
        }],
    );
    let changed_old = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v1"),
        }],
    );
    let changed_new = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"v2"),
        }],
    );

    let old_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"changed".to_vec(),
                kind: EntryKind::Directory,
                target: changed_old,
            },
            TreeEntry {
                name: b"empty_only".to_vec(),
                kind: EntryKind::Directory,
                target: nested_empty,
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );
    let new_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"changed".to_vec(),
                kind: EntryKind::Directory,
                target: changed_new,
            },
            TreeEntry {
                name: b"empty_added".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );

    let mut old_flat = BTreeMap::new();
    let mut new_flat = BTreeMap::new();
    flatten(
        &store,
        &Tree::decode(&store.get(&old_root).unwrap()).unwrap(),
        &mut old_flat,
        None,
        EmptyDirs::Omit,
    )
    .unwrap();
    flatten(
        &store,
        &Tree::decode(&store.get(&new_root).unwrap()).unwrap(),
        &mut new_flat,
        None,
        EmptyDirs::Omit,
    )
    .unwrap();
    let all: BTreeSet<Vec<u8>> = old_flat.keys().chain(new_flat.keys()).cloned().collect();
    let mut expected = BTreeMap::new();
    for p in all {
        let old = old_flat.get(&p).cloned();
        let new = new_flat.get(&p).cloned();
        if old != new {
            expected.insert(p, TreeDiffEntry { old, new });
        }
    }

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let actual = cache
        .diff_trees_with(&old_root, &new_root, EmptyDirs::Omit)
        .unwrap();
    assert_eq!(actual, expected);
    assert!(
        !counting.read_ids().contains(&unchanged_dir),
        "unchanged sibling directory must not be read"
    );
}

#[test]
fn inspect_object_reads_each_unique_object_at_most_once() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &pqvcs_kernel::object::Blob {
                content: b"hello".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let tree_id = put_tree(
        &store,
        vec![TreeEntry {
            name: b"f.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_id.clone(),
        }],
    );

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    assert!(matches!(
        cache.inspect_object(&tree_id).unwrap(),
        CachedObject::Tree(_)
    ));
    assert!(matches!(
        cache.inspect_object(&tree_id).unwrap(),
        CachedObject::Tree(_)
    ));
    assert!(matches!(
        cache.inspect_object(&blob_id).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert!(matches!(
        cache.inspect_object(&blob_id).unwrap(),
        CachedObject::Other(Some(ObjectKind::Blob))
    ));
    assert_eq!(counting.read_ids().len(), 2);
}

#[test]
fn splice_matches_build_tree_and_only_reads_and_writes_ancestors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mk_entry = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    };
    let mut base_map = BTreeMap::new();
    for dir in 0..10 {
        for f in 0..5 {
            let p = format!("dir_{dir:02}/sub/f_{f:02}.txt").into_bytes();
            base_map.insert(p.clone(), mk_entry(&p));
        }
    }
    base_map.insert(b"solo.txt".to_vec(), mk_entry(b"solo"));
    let base_root = build_tree(&store, &base_map).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let spliced = cache
        .splice(
            &base_root,
            &[(
                b"dir_00/sub/f_00.txt".to_vec(),
                TreePatch::Set(mk_entry(b"new")),
            )],
        )
        .unwrap();

    let mut expected_map = base_map.clone();
    expected_map.insert(b"dir_00/sub/f_00.txt".to_vec(), mk_entry(b"new"));
    assert_eq!(spliced, build_tree(&store, &expected_map).unwrap());
    // Only root, dir_00, and dir_00/sub are read (3 reads).
    assert_eq!(counting.read_ids().len(), 3);

    // Removing a non-existent child beneath an existing file must leave the file intact.
    let untouched = cache
        .splice(
            &base_root,
            &[(b"solo.txt/child".to_vec(), TreePatch::Remove)],
        )
        .unwrap();
    assert_eq!(untouched, base_root);

    // Replacing a file with a nested file removes the ancestor leaf, and removing
    // all files in a directory prunes the empty parent directories.
    let mut complex_map = BTreeMap::new();
    complex_map.insert(b"a".to_vec(), mk_entry(b"file-a"));
    complex_map.insert(b"b/c/d.txt".to_vec(), mk_entry(b"d"));
    let complex_root = build_tree(&store, &complex_map).unwrap();
    let patched = cache
        .splice(
            &complex_root,
            &[
                (
                    b"a/nested.txt".to_vec(),
                    TreePatch::Set(mk_entry(b"nested")),
                ),
                (b"b/c/d.txt".to_vec(), TreePatch::Remove),
            ],
        )
        .unwrap();
    let mut expected_complex = BTreeMap::new();
    expected_complex.insert(b"a/nested.txt".to_vec(), mk_entry(b"nested"));
    assert_eq!(patched, build_tree(&store, &expected_complex).unwrap());
}
