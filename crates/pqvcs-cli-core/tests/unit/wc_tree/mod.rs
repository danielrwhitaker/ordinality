use budget::TreeBudget;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{
    budget, build_tree, flatten, flatten_at, join, validate, validate_ord_tree_budget_cached,
    CachedObject, EmptyDirs, TreeCache, TreeDiffEntry, TreePatch, MAX_DEPTH,
};
use pqvcs_cli_core::wc::tree_snapshot::BoundedLruMap;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};
use pqvcs_kernel::object::ObjectKind;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};
use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::TreeEntry;
use pqvcs_kernel::store::MemoryStore;

#[test]
fn flatten_counts_reused_subtree_at_each_path() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let leaf = Tree::new(vec![TreeEntry {
        name: b"leaf".to_vec(),
        kind: EntryKind::File,
        target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
    }])
    .unwrap();
    let child = store.put(&leaf.encode().unwrap()).unwrap();
    let root = Tree::new(
        [b"a", b"b", b"c"]
            .into_iter()
            .map(|name| TreeEntry {
                name: name.to_vec(),
                kind: EntryKind::Directory,
                target: child.clone(),
            })
            .collect(),
    )
    .unwrap();
    let mut budget = TreeBudget {
        entries: 5,
        ..TreeBudget::default()
    };
    let mut flat = BTreeMap::new();
    assert!(matches!(
        flatten_at(
            &store,
            &root,
            b"",
            Some(&mut flat),
            None,
            EmptyDirs::Omit,
            &mut budget
        ),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));
    assert_eq!(flat.len(), 2);
}

#[test]
fn tree_budget_rejects_excessive_depth_and_path_bytes() {
    let tree = Tree::new(Vec::new()).unwrap();
    let mut budget = TreeBudget::default();
    assert!(budget.enter(&tree, &b"a/".repeat(MAX_DEPTH)).is_err());
    let tree = Tree::new(vec![TreeEntry {
        name: b"leaf".to_vec(),
        kind: EntryKind::File,
        target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
    }])
    .unwrap();
    budget.path_bytes = 5;
    assert!(budget.enter(&tree, b"ab").is_err());
}

#[test]
fn tree_budget_enter_raw_enforces_depth_entries_and_path_bytes() {
    let mut budget = TreeBudget::default();
    assert!(matches!(
        budget.enter_raw(MAX_DEPTH, 0, []),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));

    let mut budget = TreeBudget {
        entries: 2,
        ..TreeBudget::default()
    };
    assert!(matches!(
        budget.enter_raw(0, 0, [1, 1, 1]),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree entry limit",
            }
        )))
    ));

    let mut budget = TreeBudget {
        path_bytes: 5,
        ..TreeBudget::default()
    };
    // prefix_len=2 ("ab") -> sep_prefix_len=3 ("ab/") + name_len=3 = 6 > 5
    assert!(matches!(
        budget.enter_raw(1, 2, [3]),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree path byte limit",
            }
        )))
    ));
}

#[test]
fn build_tree_round_trips_through_flatten() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut expected = BTreeMap::new();
    expected.insert(
        b"a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"a"),
        },
    );
    expected.insert(
        b"dir/nested/b.txt".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"b"),
        },
    );
    expected.insert(
        b"dir/c.txt".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"c"),
        },
    );

    let root_id = build_tree(&store, &expected).unwrap();
    let root = Tree::decode(&store.get(&root_id).unwrap()).unwrap();
    let mut actual = BTreeMap::new();
    flatten(&store, &root, &mut actual, None, EmptyDirs::Omit).unwrap();
    assert_eq!(actual, expected);

    let empty_id = build_tree(&store, &BTreeMap::new()).unwrap();
    let empty = Tree::decode(&store.get(&empty_id).unwrap()).unwrap();
    assert!(empty.entries().is_empty());
}

pub(crate) struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: std::cell::RefCell<Vec<ObjectId>>,
    puts: std::cell::RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    pub(crate) fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: std::cell::RefCell::new(Vec::new()),
            puts: std::cell::RefCell::new(Vec::new()),
        }
    }

    pub(crate) fn read_ids(&self) -> Vec<ObjectId> {
        self.gets.borrow().clone()
    }

    fn put_ids(&self) -> Vec<ObjectId> {
        self.puts.borrow().clone()
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.inner.put(encoded)?;
        self.puts.borrow_mut().push(id.clone());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn oracle_diff(
    store: &dyn ObjectStore,
    old_root: &ObjectId,
    new_root: &ObjectId,
) -> BTreeMap<Vec<u8>, TreeDiffEntry> {
    let old_tree = Tree::decode(&store.get(old_root).unwrap()).unwrap();
    let new_tree = Tree::decode(&store.get(new_root).unwrap()).unwrap();
    let mut old_flat = BTreeMap::new();
    let mut new_flat = BTreeMap::new();
    flatten(store, &old_tree, &mut old_flat, None, EmptyDirs::Keep).unwrap();
    flatten(store, &new_tree, &mut new_flat, None, EmptyDirs::Keep).unwrap();
    let all_paths: BTreeSet<Vec<u8>> = old_flat.keys().chain(new_flat.keys()).cloned().collect();
    let mut out = BTreeMap::new();
    for path in all_paths {
        let old = old_flat.get(&path).cloned();
        let new = new_flat.get(&path).cloned();
        if old != new {
            out.insert(path, TreeDiffEntry { old, new });
        }
    }
    out
}

pub(crate) fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

#[test]
fn diff_trees_matches_flatten_oracle_across_entry_kinds_and_shapes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };

    let empty_dir = put_tree(&store, Vec::new());
    let non_tree_blob = blob(b"not a tree");

    let sub_old_dir = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v1"),
            },
            TreeEntry {
                name: b"removed.txt".to_vec(),
                kind: EntryKind::Executable,
                target: blob(b"rm"),
            },
            TreeEntry {
                name: b"same.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"same"),
            },
        ],
    );
    let sub_new_dir = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"added.txt".to_vec(),
                kind: EntryKind::Symlink,
                target: blob(b"sym"),
            },
            TreeEntry {
                name: b"edit.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"v2"),
            },
            TreeEntry {
                name: b"same.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"same"),
            },
        ],
    );

    let dir_to_file_old = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"child.txt".to_vec(),
                kind: EntryKind::File,
                target: blob(b"child"),
            },
            TreeEntry {
                name: b"empty_child".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
        ],
    );
    let file_to_dir_new = put_tree(
        &store,
        vec![TreeEntry {
            name: b"nested.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"nested"),
        }],
    );
    let empty_to_nonempty_new = put_tree(
        &store,
        vec![TreeEntry {
            name: b"now_here.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"now"),
        }],
    );
    let unchanged_dir = put_tree(
        &store,
        vec![TreeEntry {
            name: b"untouched.txt".to_vec(),
            kind: EntryKind::File,
            target: blob(b"untouched"),
        }],
    );

    let old_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"conflict_path".to_vec(),
                kind: EntryKind::Conflict,
                target: blob(b"conflict-v1"),
            },
            TreeEntry {
                name: b"dir_edit".to_vec(),
                kind: EntryKind::Directory,
                target: sub_old_dir,
            },
            TreeEntry {
                name: b"dir_to_file".to_vec(),
                kind: EntryKind::Directory,
                target: dir_to_file_old,
            },
            TreeEntry {
                name: b"empty_stays".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"empty_to_nonempty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"file_to_dir".to_vec(),
                kind: EntryKind::File,
                target: blob(b"was-file"),
            },
            TreeEntry {
                name: b"non_tree_dir".to_vec(),
                kind: EntryKind::Directory,
                target: non_tree_blob.clone(),
            },
            TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::Submodule,
                target: blob(b"submod-v1"),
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
                name: b"conflict_path".to_vec(),
                kind: EntryKind::File,
                target: blob(b"resolved"),
            },
            TreeEntry {
                name: b"dir_edit".to_vec(),
                kind: EntryKind::Directory,
                target: sub_new_dir,
            },
            TreeEntry {
                name: b"dir_to_file".to_vec(),
                kind: EntryKind::File,
                target: blob(b"now-file"),
            },
            TreeEntry {
                name: b"empty_added".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"empty_stays".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir.clone(),
            },
            TreeEntry {
                name: b"empty_to_nonempty".to_vec(),
                kind: EntryKind::Directory,
                target: empty_to_nonempty_new,
            },
            TreeEntry {
                name: b"file_to_dir".to_vec(),
                kind: EntryKind::Directory,
                target: file_to_dir_new,
            },
            TreeEntry {
                name: b"non_tree_dir".to_vec(),
                kind: EntryKind::Directory,
                target: empty_dir,
            },
            TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::Submodule,
                target: blob(b"submod-v2"),
            },
            TreeEntry {
                name: b"unchanged".to_vec(),
                kind: EntryKind::Directory,
                target: unchanged_dir.clone(),
            },
        ],
    );

    let expected = oracle_diff(&store, &old_root, &new_root);

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let actual = cache.diff_trees(&old_root, &new_root).unwrap();
    assert_eq!(actual, expected);
    assert!(
        !counting.read_ids().contains(&unchanged_dir),
        "unchanged sibling directory must not be read from the object store"
    );

    // Verify diff_paths_into matches the exact key set.
    let mut paths = BTreeSet::new();
    cache
        .diff_paths_into(&old_root, &new_root, &mut paths)
        .unwrap();
    let expected_paths: BTreeSet<Vec<u8>> = expected.keys().cloned().collect();
    assert_eq!(paths, expected_paths);

    // Verify flat_entry_at and has_descendant match flatten(..., EmptyDirs::Keep).
    let mut old_flat = BTreeMap::new();
    flatten(
        &store,
        &Tree::decode(&store.get(&old_root).unwrap()).unwrap(),
        &mut old_flat,
        None,
        EmptyDirs::Keep,
    )
    .unwrap();
    for probe in [
        b"conflict_path".as_slice(),
        b"dir_edit",
        b"dir_edit/edit.txt",
        b"dir_to_file",
        b"dir_to_file/empty_child",
        b"empty_stays",
        b"non_tree_dir",
        b"non_tree_dir/child",
        b"submod",
        b"missing",
    ] {
        assert_eq!(
            cache.flat_entry_at(&old_root, probe).unwrap(),
            old_flat.get(probe).cloned(),
            "flat_entry_at mismatch for {:?}",
            String::from_utf8_lossy(probe)
        );
        let prefix = [probe, b"/"].concat();
        let expected_has_desc = old_flat.keys().any(|k| k.starts_with(&prefix));
        assert_eq!(
            cache.has_descendant(&old_root, probe).unwrap(),
            expected_has_desc,
            "has_descendant mismatch for {:?}",
            String::from_utf8_lossy(probe)
        );
    }

    // Verify has_descendant_not_in prunes and accurately detects full vs partial exclusion.
    let all_dir_to_file: BTreeSet<Vec<u8>> = [
        b"dir_to_file/child.txt".to_vec(),
        b"dir_to_file/empty_child".to_vec(),
    ]
    .into_iter()
    .collect();
    assert!(!cache
        .has_descendant_not_in(&old_root, b"dir_to_file", &all_dir_to_file)
        .unwrap());
    let partial_dir_to_file: BTreeSet<Vec<u8>> =
        [b"dir_to_file/child.txt".to_vec()].into_iter().collect();
    assert!(cache
        .has_descendant_not_in(&old_root, b"dir_to_file", &partial_dir_to_file)
        .unwrap());
}

#[test]
fn diff_trees_enforces_depth_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut deep_id = put_tree(
        &store,
        vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }],
    );
    for _ in 0..MAX_DEPTH {
        deep_id = put_tree(
            &store,
            vec![TreeEntry {
                name: b"d".to_vec(),
                kind: EntryKind::Directory,
                target: deep_id,
            }],
        );
    }
    let empty_root = put_tree(&store, Vec::new());
    let mut cache = TreeCache::new(&store);
    assert!(matches!(
        cache.diff_trees(&empty_root, &deep_id),
        Err(CliError::Kernel(KernelError::Decode(
            DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            }
        )))
    ));
}

fn collect_tree_structure(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, ObjectId>,
) {
    out.insert(prefix.to_vec(), root_id.clone());
    let tree = Tree::decode(&store.get(root_id).unwrap()).unwrap();
    for entry in tree.entries() {
        if entry.kind == EntryKind::Directory
            && Tree::decode(&store.get(&entry.target).unwrap()).is_ok()
        {
            let child_prefix = join(prefix, &entry.name);
            collect_tree_structure(store, &entry.target, &child_prefix, out);
        }
    }
}

#[test]
fn patch_tree_matches_build_tree_across_all_mutation_shapes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = |tag: &[u8]| {
        let obj = pqvcs_kernel::object::Blob {
            content: tag.to_vec(),
        };
        store.put(&obj.encode().unwrap()).unwrap()
    };
    let empty_dir = put_tree(&store, Vec::new());
    let non_tree_blob = blob(b"opaque-non-tree");

    let mut old_flat = BTreeMap::new();
    old_flat.insert(
        b"a".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"file-a"),
        },
    );
    old_flat.insert(
        b"a-foo".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"a-foo-v1"),
        },
    );
    old_flat.insert(
        b"dir_to_file/c1.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"c1"),
        },
    );
    old_flat.insert(
        b"dir_to_file/nested/c2.txt".to_vec(),
        Entry {
            kind: EntryKind::Executable,
            target: blob(b"c2"),
        },
    );
    old_flat.insert(
        b"empty_keep".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        },
    );
    old_flat.insert(
        b"opaque_dir".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: non_tree_blob.clone(),
        },
    );
    old_flat.insert(
        b"prune/deep/only.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"only"),
        },
    );
    old_flat.insert(
        b"keep_parent/empty_child".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        },
    );
    old_flat.insert(
        b"keep_parent/gone.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"gone"),
        },
    );
    old_flat.insert(
        b"submod".to_vec(),
        Entry {
            kind: EntryKind::Submodule,
            target: blob(b"submod-v1"),
        },
    );
    old_flat.insert(
        b"conflict".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: blob(b"conflict-v1"),
        },
    );
    old_flat.insert(
        b"unchanged/x/y.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"stay"),
        },
    );

    let old_root = build_tree(&store, &old_flat).unwrap();

    let mut new_flat = old_flat.clone();
    // File-to-directory swap with intervening "a-foo" in ASCII byte order.
    new_flat.remove(b"a".as_slice());
    new_flat.insert(
        b"a/b.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"a-b"),
        },
    );
    new_flat.insert(
        b"a-foo".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"a-foo-v2"),
        },
    );
    // Directory-to-file swap.
    new_flat.remove(b"dir_to_file/c1.txt".as_slice());
    new_flat.remove(b"dir_to_file/nested/c2.txt".as_slice());
    new_flat.insert(
        b"dir_to_file".to_vec(),
        Entry {
            kind: EntryKind::Symlink,
            target: blob(b"now-symlink"),
        },
    );
    // Nested delete that empties "prune/deep" and "prune".
    new_flat.remove(b"prune/deep/only.txt".as_slice());
    // Delete file next to opaque empty dir: parent stays because empty_child remains.
    new_flat.remove(b"keep_parent/gone.txt".as_slice());
    // Add new opaque empty directory, update submodule and conflict.
    new_flat.insert(
        b"new_empty".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir,
        },
    );
    new_flat.insert(
        b"submod".to_vec(),
        Entry {
            kind: EntryKind::Submodule,
            target: blob(b"submod-v2"),
        },
    );
    new_flat.insert(
        b"conflict".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: blob(b"resolved"),
        },
    );

    let mut delta = BTreeMap::new();
    for (k, v) in &old_flat {
        match new_flat.get(k) {
            None => {
                delta.insert(k.clone(), None);
            }
            Some(nv) if nv != v => {
                delta.insert(k.clone(), Some(nv.clone()));
            }
            _ => {}
        }
    }
    for (k, nv) in &new_flat {
        if !old_flat.contains_key(k) {
            delta.insert(k.clone(), Some(nv.clone()));
        }
    }

    let expected_root = build_tree(&store, &new_flat).unwrap();
    let mut cache = TreeCache::new(&store);
    let patched_root = cache.patch_tree(&store, &old_root, &delta).unwrap();
    assert_eq!(patched_root, expected_root);

    let mut expected_structure = BTreeMap::new();
    let mut patched_structure = BTreeMap::new();
    collect_tree_structure(&store, &expected_root, b"", &mut expected_structure);
    collect_tree_structure(&store, &patched_root, b"", &mut patched_structure);
    assert_eq!(patched_structure, expected_structure);

    // Deleting every remaining entry yields the canonical empty root tree.
    let delete_all: BTreeMap<Vec<u8>, Option<Entry>> =
        new_flat.keys().map(|k| (k.clone(), None)).collect();
    let empty_patched = cache
        .patch_tree(&store, &patched_root, &delete_all)
        .unwrap();
    let empty_built = build_tree(&store, &BTreeMap::new()).unwrap();
    assert_eq!(empty_patched, empty_built);
}

mod cases_1;
mod cases_2;
mod conflict_cache_tests;
