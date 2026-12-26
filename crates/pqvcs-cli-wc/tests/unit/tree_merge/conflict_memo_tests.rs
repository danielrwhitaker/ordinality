use super::CountingStore;
use pqvcs_cli_wc::wc::tree::{TreeBudget, TreeCache};
use pqvcs_cli_wc::wc::tree_merge::conflicts::collect_conflict_paths_in_tree;
use pqvcs_cli_wc::wc::tree_merge::conflicts::conflict_paths;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;
use std::collections::HashMap;

#[test]
fn conflict_paths_memoizes_clean_subtrees_and_enforces_dag_bombs() {
    let store = CountingStore::new();
    let file_id = store_file(
        &store.inner,
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, file_id.clone()),
        other: ConflictSide::entry(EntryKind::File, file_id.clone()),
    };
    let conflict_id = store.inner.put(&conflict_obj.encode().unwrap()).unwrap();

    // Build a 10-level binary shared clean DAG (2^10 = 1,024 leaves, 11 unique trees).
    let leaf_tree = Tree::new(vec![TreeEntry {
        name: b"ok.txt".to_vec(),
        kind: EntryKind::File,
        target: file_id,
    }])
    .unwrap();
    let mut clean_cur = store.inner.put(&leaf_tree.encode().unwrap()).unwrap();
    let mut clean_nodes = vec![clean_cur.clone()];
    for _ in 0..10 {
        let t = Tree::new(vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: clean_cur.clone(),
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: clean_cur,
            },
        ])
        .unwrap();
        clean_cur = store.inner.put(&t.encode().unwrap()).unwrap();
        clean_nodes.push(clean_cur.clone());
    }

    // Build a shared conflicted subtree mounted under two paths.
    let conflicted_sub = store
        .inner
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"boom.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: conflict_id,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let root = store
        .inner
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"c1".to_vec(),
                    kind: EntryKind::Directory,
                    target: conflicted_sub.clone(),
                },
                TreeEntry {
                    name: b"c2".to_vec(),
                    kind: EntryKind::Directory,
                    target: conflicted_sub,
                },
                TreeEntry {
                    name: b"clean1".to_vec(),
                    kind: EntryKind::Directory,
                    target: clean_cur.clone(),
                },
                TreeEntry {
                    name: b"clean2".to_vec(),
                    kind: EntryKind::Directory,
                    target: clean_cur.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    store.clear_gets();
    let found = conflict_paths(&store, &root).unwrap();
    assert_eq!(
        found,
        vec![b"c1/boom.txt".to_vec(), b"c2/boom.txt".to_vec()]
    );
    // Every unique clean DAG tree node is loaded from the store exactly once.
    for node in &clean_nodes {
        assert_eq!(store.get_count(node), 1);
    }

    // Shallow entry-limit DAG-bomb of clean shared subtrees (> 1,000,000 entries, depth 20)
    // must still fail fast with working-copy tree entry limit despite clean_trees memoization.
    let mut entry_bomb = clean_cur.clone();
    for _ in 0..10 {
        let t = Tree::new(vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: entry_bomb.clone(),
            },
            TreeEntry {
                name: b"b".to_vec(),
                kind: EntryKind::Directory,
                target: entry_bomb,
            },
        ])
        .unwrap();
        entry_bomb = store.inner.put(&t.encode().unwrap()).unwrap();
    }
    let err = conflict_paths(&store, &entry_bomb).unwrap_err();
    assert!(
        err.to_string().contains("entry limit"),
        "expected entry limit error, got: {err}"
    );

    // Shallow path-byte-limit DAG-bomb of clean shared subtrees (> 128 MiB path bytes, < 1,000,000 entries)
    // must fail fast with working-copy tree path byte limit.
    let long_a = [vec![b'x'; 200], b"a".to_vec()].concat();
    let long_b = [vec![b'x'; 200], b"b".to_vec()].concat();
    let mut bytes_bomb = clean_nodes[0].clone();
    for _ in 0..16 {
        let t = Tree::new(vec![
            TreeEntry {
                name: long_a.clone(),
                kind: EntryKind::Directory,
                target: bytes_bomb.clone(),
            },
            TreeEntry {
                name: long_b.clone(),
                kind: EntryKind::Directory,
                target: bytes_bomb,
            },
        ])
        .unwrap();
        bytes_bomb = store.inner.put(&t.encode().unwrap()).unwrap();
    }
    let err = conflict_paths(&store, &bytes_bomb).unwrap_err();
    assert!(
        err.to_string().contains("path byte limit"),
        "expected path byte limit error, got: {err}"
    );
}

#[test]
#[ignore]
fn shared_dag_walk_scaling_benchmark() {
    use std::time::Instant;

    let store = CountingStore::new();
    let file_id = store_file(
        &store.inner,
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let leaf = Tree::new(vec![TreeEntry {
        name: b"ok.txt".to_vec(),
        kind: EntryKind::File,
        target: file_id,
    }])
    .unwrap();
    let mut cur = store.inner.put(&leaf.encode().unwrap()).unwrap();
    let levels = 16usize;
    for _ in 0..levels {
        let t = Tree::new(vec![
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
        ])
        .unwrap();
        cur = store.inner.put(&t.encode().unwrap()).unwrap();
    }

    let iters = 5usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let mut cache = TreeCache::new(&store);
        assert!(!cache.has_conflict(&cur).unwrap());
    }
    let has_conflict_us = t0.elapsed().as_micros() / iters as u128;

    let t1 = Instant::now();
    for _ in 0..iters {
        let mut cache = TreeCache::new(&store);
        assert_eq!(cache.leaf_count(&cur).unwrap(), 1usize << levels);
    }
    let leaf_count_us = t1.elapsed().as_micros() / iters as u128;

    store.clear_gets();
    let t2 = Instant::now();
    for _ in 0..iters {
        assert!(conflict_paths(&store, &cur).unwrap().is_empty());
    }
    let conflict_paths_us = t2.elapsed().as_micros() / iters as u128;
    let conflict_gets_per_iter = store.gets.borrow().len() / iters;

    // Verify collect_conflict_paths_in_tree performs exactly 1 store.get per unique node.
    store.clear_gets();
    let mut cache = TreeCache::new(&store);
    let mut budget = TreeBudget::default();
    let mut clean_trees = HashMap::new();
    let mut out = Vec::new();
    let root_tree = cache.load(&cur).unwrap();
    collect_conflict_paths_in_tree(
        &mut cache,
        &cur,
        &root_tree,
        b"",
        0,
        &mut budget,
        &mut clean_trees,
        &mut out,
    )
    .unwrap();
    let direct_gets = store.gets.borrow().len();

    println!(
        "levels={levels} unique_nodes={} expanded_leaves={} | has_conflict={has_conflict_us}us leaf_count={leaf_count_us}us conflict_paths={conflict_paths_us}us conflict_gets={conflict_gets_per_iter} direct_gets={direct_gets}",
        levels + 1,
        1usize << levels
    );
}
