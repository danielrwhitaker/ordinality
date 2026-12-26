use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{build_tree, EmptyDirs, TreeCache, MAX_DEPTH};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};
use std::collections::BTreeMap;

use crate::wc_tree::{put_tree, CountingStore};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;

#[test]
fn flatten_then_patch_tree_reuses_cached_stats_without_extra_reads() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let mut flat = BTreeMap::new();
    for d1 in 0..6u8 {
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
    let mut flattened = BTreeMap::new();
    let mut opaque = Vec::new();
    cache
        .flatten(
            &old_root,
            &mut flattened,
            Some(&mut opaque),
            EmptyDirs::Keep,
        )
        .unwrap();
    let reads_after_flatten = counting.read_ids().len();
    assert!(reads_after_flatten > 0);

    let mut delta = BTreeMap::new();
    delta.insert(target_path, Some(updated));
    let patched_root = cache.patch_tree(&counting, &old_root, &delta).unwrap();
    assert_eq!(patched_root, expected_root);
    assert_eq!(
        counting.read_ids().len(),
        reads_after_flatten,
        "patch_tree after flatten should perform zero extra ObjectStore::get calls"
    );
}

#[test]
fn patch_tree_twice_reuses_cached_stats_and_written_trees() {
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
    let current_root = build_tree(&store, &flat).unwrap();

    let edit1 = Entry {
        kind: EntryKind::File,
        target: blob(b"base-edit"),
    };
    let edit2 = Entry {
        kind: EntryKind::File,
        target: blob(b"theirs-edit"),
    };

    let mut delta1 = BTreeMap::new();
    delta1.insert(b"d2/s1/f0.txt".to_vec(), Some(edit1.clone()));
    let mut delta2 = BTreeMap::new();
    delta2.insert(b"d2/s1/f1.txt".to_vec(), Some(edit2.clone()));

    let mut expected_flat1 = flat.clone();
    expected_flat1.insert(b"d2/s1/f0.txt".to_vec(), edit1);
    let expected1 = build_tree(&store, &expected_flat1).unwrap();

    let mut expected_flat2 = flat.clone();
    expected_flat2.insert(b"d2/s1/f1.txt".to_vec(), edit2.clone());
    let expected2 = build_tree(&store, &expected_flat2).unwrap();

    let mut expected_flat12 = expected_flat1;
    expected_flat12.insert(b"d2/s1/f1.txt".to_vec(), edit2);
    let expected12 = build_tree(&store, &expected_flat12).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);

    // First patch_tree against current.tree populates self.stats and caches newly written trees.
    let tree1 = cache.patch_tree(&counting, &current_root, &delta1).unwrap();
    assert_eq!(tree1, expected1);
    let reads_after_first = counting.read_ids().len();
    assert!(reads_after_first > 0);

    // Second patch_tree against current.tree (three-way apply) reuses cached stats with zero reads.
    let tree2 = cache.patch_tree(&counting, &current_root, &delta2).unwrap();
    assert_eq!(tree2, expected2);
    assert_eq!(
        counting.read_ids().len(),
        reads_after_first,
        "second patch_tree on current.tree should perform zero extra ObjectStore::get calls"
    );

    // Patching the newly written tree1 also requires zero store reads because its trees & stats were cached.
    let tree12 = cache.patch_tree(&counting, &tree1, &delta2).unwrap();
    assert_eq!(tree12, expected12);
    assert_eq!(
        counting.read_ids().len(),
        reads_after_first,
        "newly written trees and their stats should be cached in TreeCache"
    );
}

#[test]
fn cached_stats_still_enforce_dag_bomb_limits() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf_target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf");
    let empty_root = put_tree(&store, Vec::new());

    // 1. MAX_ENTRIES: build a valid DAG subtree with 3 * 2^18 - 2 = 786,430 entries (<= MAX_ENTRIES).
    // Mounting it once succeeds and populates cache.stats; mounting it twice exceeds MAX_ENTRIES.
    let mut half = put_tree(
        &store,
        vec![TreeEntry {
            name: b"x".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..18 {
        half = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: half.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: half,
                },
            ],
        );
    }
    let mut cache = TreeCache::new(&store);
    let mut ok_delta = BTreeMap::new();
    ok_delta.insert(
        b"single".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: half.clone(),
        }),
    );
    cache.patch_tree(&store, &empty_root, &ok_delta).unwrap();
    assert!(cache.stats.get(&half).is_some());

    let mut bomb_entries = BTreeMap::new();
    bomb_entries.insert(
        b"left".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: half.clone(),
        }),
    );
    bomb_entries.insert(
        b"right".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: half,
        }),
    );
    let err = cache
        .patch_tree(&store, &empty_root, &bomb_entries)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }))
        ),
        "expected entry limit error on cached DAG bomb, got {err:?}"
    );

    // 2. MAX_PATH_BYTES: valid DAG with 3 * 2^16 - 2 = 196,606 entries fits at root,
    // but mounting the cached subtree under a ~800-byte prefix exceeds 128 MiB.
    let mut wide = put_tree(
        &store,
        vec![TreeEntry {
            name: b"f".to_vec(),
            kind: EntryKind::File,
            target: leaf_target.clone(),
        }],
    );
    for _ in 0..16 {
        wide = put_tree(
            &store,
            vec![
                TreeEntry {
                    name: b"a".to_vec(),
                    kind: EntryKind::Directory,
                    target: wide.clone(),
                },
                TreeEntry {
                    name: b"b".to_vec(),
                    kind: EntryKind::Directory,
                    target: wide,
                },
            ],
        );
    }
    let mut ok_wide = BTreeMap::new();
    ok_wide.insert(
        b"w".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: wide.clone(),
        }),
    );
    cache.patch_tree(&store, &empty_root, &ok_wide).unwrap();
    assert!(cache.stats.get(&wide).is_some());

    let mut long_prefix = Vec::new();
    for ch in *b"pqrs" {
        if !long_prefix.is_empty() {
            long_prefix.push(b'/');
        }
        long_prefix.extend(std::iter::repeat_n(ch, 200));
    }
    let mut bomb_path = BTreeMap::new();
    bomb_path.insert(
        long_prefix,
        Some(Entry {
            kind: EntryKind::Directory,
            target: wide,
        }),
    );
    let err = cache
        .patch_tree(&store, &empty_root, &bomb_path)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }))
        ),
        "expected path byte limit error on cached DAG bomb, got {err:?}"
    );

    // 3. MAX_DEPTH: valid chain of max_depth = MAX_DEPTH - 2 fits at depth 1,
    // but mounting the cached subtree at depth 2 exceeds MAX_DEPTH.
    let mut chain = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: leaf_target,
        }],
    );
    for _ in 0..(MAX_DEPTH - 2) {
        chain = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: chain,
            }],
        );
    }
    let mut ok_depth = BTreeMap::new();
    ok_depth.insert(
        b"d1".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: chain.clone(),
        }),
    );
    cache.patch_tree(&store, &empty_root, &ok_depth).unwrap();
    assert!(cache.stats.get(&chain).is_some());

    let mut bomb_depth = BTreeMap::new();
    bomb_depth.insert(
        b"x/y".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: chain,
        }),
    );
    let err = cache
        .patch_tree(&store, &empty_root, &bomb_depth)
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::Kernel(KernelError::Decode(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }))
        ),
        "expected depth limit error on cached subtree, got {err:?}"
    );
}

#[test]
fn cached_stats_preserve_opaque_and_empty_directory_semantics() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let empty_dir = put_tree(&store, Vec::new());
    let opaque_blob = blob(b"opaque-dir-target");
    let root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            },
            TreeEntry {
                name: b"empty_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"opaque_dir".to_vec(),
                kind: EntryKind::Directory,
                target: opaque_blob.clone(),
            },
        ],
    );

    let mut delta = BTreeMap::new();
    delta.insert(
        b"a.txt".to_vec(),
        Some(Entry {
            kind: EntryKind::File,
            target: blob(b"v2"),
        }),
    );

    let uncached_root = TreeCache::new(&store)
        .patch_tree(&store, &root, &delta)
        .unwrap();

    for mode in [EmptyDirs::Keep, EmptyDirs::Omit] {
        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let mut flat = BTreeMap::new();
        let mut opaque = Vec::new();
        cache
            .flatten(&root, &mut flat, Some(&mut opaque), mode)
            .unwrap();
        let reads_after_flatten = counting.read_ids().len();

        assert!(
            matches!(cache.stats.get(&empty_dir), Some(Some(_))),
            "empty directory Tree should be cached with Some(TreeStats)"
        );
        assert!(
            matches!(cache.stats.get(&opaque_blob), Some(None)),
            "opaque non-tree directory target should be cached as None"
        );

        let cached_root = cache.patch_tree(&counting, &root, &delta).unwrap();
        assert_eq!(cached_root, uncached_root);
        assert_eq!(
            counting.read_ids().len(),
            reads_after_flatten,
            "patch_tree should reuse cached stats for empty and opaque dirs"
        );
    }
}

#[test]
fn tree_cache_stats_evicts_least_recently_used() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut flat = BTreeMap::new();
    for d in 0..5u8 {
        let path = format!("d{d}/f.txt").into_bytes();
        flat.insert(
            path,
            Entry {
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, &[d]),
            },
        );
    }
    let root = build_tree(&store, &flat).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::with_max_entries(&counting, 2);
    let mut out = BTreeMap::new();
    cache
        .flatten(&root, &mut out, None, EmptyDirs::Keep)
        .unwrap();
    assert_eq!(cache.trees.len(), 2);
    assert_eq!(cache.stats.len(), 2);
}
