use super::*;

#[test]
fn has_conflict_matches_unmemoized_oracle_for_clean_conflicted_nested_and_opaque_dirs() {
    use pqvcs_kernel::object::Blob;

    fn oracle_has_conflict(store: &dyn ObjectStore, root: &ObjectId) -> Result<bool, CliError> {
        fn walk(
            store: &dyn ObjectStore,
            tree: &Tree,
            depth: usize,
            prefix_len: usize,
            budget: &mut TreeBudget,
        ) -> Result<bool, CliError> {
            budget.enter_raw(
                depth,
                prefix_len,
                tree.entries().iter().map(|entry| entry.name.len()),
            )?;
            let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
            let child_depth = depth.saturating_add(1);
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Conflict => return Ok(true),
                    EntryKind::Directory => {
                        let bytes = store.get(&entry.target)?;
                        if let Ok(sub) = Tree::decode(&bytes)
                            && walk(
                                store,
                                &sub,
                                child_depth,
                                sep_prefix_len.saturating_add(entry.name.len()),
                                budget,
                            )?
                        {
                            return Ok(true);
                        }
                    }
                    EntryKind::File
                    | EntryKind::Executable
                    | EntryKind::Symlink
                    | EntryKind::Submodule => {}
                }
            }
            Ok(false)
        }

        let tree = Tree::decode(&store.get(root)?).map_err(KernelError::from)?;
        let mut budget = TreeBudget::default();
        walk(store, &tree, 0, 0, &mut budget)
    }

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_id = store
        .put(
            &Blob {
                content: b"opaque-not-a-tree".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let file_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"file");
    let conflict_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"conflict");

    let empty_tree = put_tree(&store, Vec::new());
    let clean_leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: file_target.clone(),
        }],
    );
    let opaque_dir_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"clean".to_vec(),
                kind: EntryKind::Directory,
                target: clean_leaf.clone(),
            },
            TreeEntry {
                name: b"opaque".to_vec(),
                kind: EntryKind::Directory,
                target: blob_id.clone(),
            },
        ],
    );
    let direct_conflict = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: file_target.clone(),
            },
            TreeEntry {
                name: b"c.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_target.clone(),
            },
        ],
    );
    let nested_conflict_mid = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"clean".to_vec(),
                kind: EntryKind::Directory,
                target: clean_leaf.clone(),
            },
            TreeEntry {
                name: b"inner".to_vec(),
                kind: EntryKind::Directory,
                target: direct_conflict.clone(),
            },
        ],
    );
    let nested_conflict_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"empty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
            TreeEntry {
                name: b"mid".to_vec(),
                kind: EntryKind::Directory,
                target: nested_conflict_mid.clone(),
            },
            TreeEntry {
                name: b"opaque".to_vec(),
                kind: EntryKind::Directory,
                target: blob_id.clone(),
            },
        ],
    );

    let roots = [
        (&empty_tree, false),
        (&clean_leaf, false),
        (&opaque_dir_root, false),
        (&direct_conflict, true),
        (&nested_conflict_mid, true),
        (&nested_conflict_root, true),
    ];

    // Check against oracle on both cold and warm cache passes.
    let mut cache = TreeCache::new(&store);
    for _pass in 0..2 {
        for &(root, expected) in &roots {
            let oracle = oracle_has_conflict(&store, root).unwrap();
            assert_eq!(oracle, expected);
            assert_eq!(cache.has_conflict(root).unwrap(), oracle);
        }
    }

    // Calling has_conflict directly on a non-tree object still returns a decode error.
    assert!(cache.has_conflict(&blob_id).is_err());
}

#[test]
fn has_conflict_memoizes_unchanged_subtrees_across_revisions_without_rewalking() {
    const TOP_DIRS: usize = 16;
    const SUB_DIRS: usize = 8;
    const FILES_PER_SUB: usize = 4;
    const REVISIONS: usize = 20;

    use std::collections::HashSet;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut unique_trees: HashSet<ObjectId> = HashSet::new();
    let mut put_tracked_tree = |entries: Vec<TreeEntry>| -> ObjectId {
        let id = put_tree(&store, entries);
        unique_trees.insert(id.clone());
        id
    };

    let mut sub_entries: Vec<Vec<Vec<TreeEntry>>> = Vec::with_capacity(TOP_DIRS);
    let mut top_entries: Vec<Vec<TreeEntry>> = Vec::with_capacity(TOP_DIRS);
    let mut root_entries: Vec<TreeEntry> = Vec::with_capacity(TOP_DIRS);

    for t in 0..TOP_DIRS {
        let mut t_subs = Vec::with_capacity(SUB_DIRS);
        let mut t_entries = Vec::with_capacity(SUB_DIRS);
        for s in 0..SUB_DIRS {
            let mut files = Vec::with_capacity(FILES_PER_SUB);
            for f in 0..FILES_PER_SUB {
                files.push(TreeEntry {
                    name: format!("f_{f}.txt").into_bytes(),
                    kind: EntryKind::File,
                    target: ObjectId::of_encoded(
                        HashAlgorithm::Sha384,
                        format!("init-{t}-{s}-{f}").as_bytes(),
                    ),
                });
            }
            let sub_id = put_tracked_tree(files.clone());
            t_subs.push(files);
            t_entries.push(TreeEntry {
                name: format!("sub_{s:02}").into_bytes(),
                kind: EntryKind::Directory,
                target: sub_id,
            });
        }
        let top_id = put_tracked_tree(t_entries.clone());
        sub_entries.push(t_subs);
        top_entries.push(t_entries);
        root_entries.push(TreeEntry {
            name: format!("top_{t:02}").into_bytes(),
            kind: EntryKind::Directory,
            target: top_id,
        });
    }

    let mut revision_roots = Vec::with_capacity(REVISIONS + 1);
    revision_roots.push(put_tracked_tree(root_entries.clone()));
    for rev in 0..REVISIONS {
        let t = rev % TOP_DIRS;
        let s = (rev / TOP_DIRS) % SUB_DIRS;
        let f = rev % FILES_PER_SUB;
        sub_entries[t][s][f].target =
            ObjectId::of_encoded(HashAlgorithm::Sha384, format!("rev-{rev}").as_bytes());
        let new_sub = put_tracked_tree(sub_entries[t][s].clone());
        top_entries[t][s].target = new_sub;
        let new_top = put_tracked_tree(top_entries[t].clone());
        root_entries[t].target = new_top;
        revision_roots.push(put_tracked_tree(root_entries.clone()));
    }

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    // Shrink decoded-tree LRU below the tree count so any re-descent into an
    // unchanged subtree would miss `trees` and trigger a CountingStore read.
    cache.trees = BoundedLruMap::new(4);

    for root in &revision_roots {
        assert!(!cache.has_conflict(root).unwrap());
    }
    // Re-checking an already-scanned root is a direct O(1) cache hit with zero reads.
    let reads_after_pass = counting.read_ids().len();
    assert!(!cache.has_conflict(&revision_roots[0]).unwrap());
    assert_eq!(counting.read_ids().len(), reads_after_pass);

    // Every unique tree ObjectId was read at most once across all K revisions.
    let reads = counting.read_ids();
    let unique_reads: HashSet<ObjectId> = reads.iter().cloned().collect();
    assert_eq!(
        reads.len(),
        unique_reads.len(),
        "unchanged subtrees were read more than once: total_reads={}, unique_reads={}",
        reads.len(),
        unique_reads.len()
    );
    assert_eq!(unique_reads.len(), unique_trees.len());

    // Bounded LRU capacity is respected when configured with a small cap.
    let mut bounded = TreeCache::with_max_entries(&store, 8);
    for root in &revision_roots {
        assert!(!bounded.has_conflict(root).unwrap());
        assert!(bounded.conflict_summaries.len() <= 8);
    }
}

#[test]
fn has_conflict_enforces_tree_budget_on_cached_clean_dag_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");

    // 1. Cached clean subtree mounted deep enough to exceed MAX_DEPTH.
    let deep_leaf = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    let cached_two_level = put_tree(
        &store,
        vec![TreeEntry {
            name: b"inner".to_vec(),
            kind: EntryKind::Directory,
            target: deep_leaf,
        }],
    );
    let mut depth_cache = TreeCache::new(&store);
    // Warm the conflict summary cache for `cached_two_level` (max_depth == 1).
    assert!(!depth_cache.has_conflict(&cached_two_level).unwrap());
    // Wrap `cached_two_level` under MAX_DEPTH - 1 directories so `depth + max_depth == MAX_DEPTH`.
    let mut deep_root = cached_two_level;
    for _ in 0..(MAX_DEPTH - 1) {
        deep_root = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: deep_root,
            }],
        );
    }
    let depth_err = depth_cache.has_conflict(&deep_root).unwrap_err();
    assert!(
        matches!(
            depth_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "unexpected depth error: {depth_err:?}"
    );

    // 2. Cached clean subtree reused in a DAG exceeding MAX_ENTRIES.
    let mut entry_dag = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    let mut entry_cache = TreeCache::new(&store);
    for _ in 0..19 {
        // Warm cache on each level before mounting it twice in the next level.
        assert!(!entry_cache.has_conflict(&entry_dag).unwrap());
        entry_dag = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: entry_dag.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: entry_dag,
                },
            ],
        );
    }
    // 2^20 - 1 > MAX_ENTRIES (1_000_000)
    let entry_err = entry_cache.has_conflict(&entry_dag).unwrap_err();
    assert!(
        matches!(
            entry_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }))
        ),
        "unexpected entry error: {entry_err:?}"
    );

    // 3. Cached clean subtree reused in a DAG exceeding MAX_PATH_BYTES while under MAX_ENTRIES.
    let long_a = vec![b'a'; 200];
    let long_b = vec![b'b'; 200];
    let mut path_dag = put_tree(
        &store,
        vec![TreeEntry {
            name: vec![b'f'; 200],
            kind: EntryKind::File,
            target: leaf_target,
        }],
    );
    let mut path_cache = TreeCache::new(&store);
    for _ in 0..13 {
        assert!(!path_cache.has_conflict(&path_dag).unwrap());
        path_dag = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: long_a.clone(),
                    kind: EntryKind::Directory,
                    target: path_dag.clone(),
                },
                TreeEntry {
                    name: long_b.clone(),
                    kind: EntryKind::Directory,
                    target: path_dag,
                },
            ],
        );
    }
    // Warm the last clean level just below MAX_PATH_BYTES, then double once more to exceed it.
    assert!(!path_cache.has_conflict(&path_dag).unwrap());
    path_dag = put_tree(
        &store,
        vec![
            TreeEntry {
                name: long_a,
                kind: EntryKind::Directory,
                target: path_dag.clone(),
            },
            TreeEntry {
                name: long_b,
                kind: EntryKind::Directory,
                target: path_dag,
            },
        ],
    );
    let path_err = path_cache.has_conflict(&path_dag).unwrap_err();
    assert!(
        matches!(
            path_err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }))
        ),
        "unexpected path byte error: {path_err:?}"
    );
}
