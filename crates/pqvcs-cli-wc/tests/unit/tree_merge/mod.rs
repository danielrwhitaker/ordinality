use pqvcs_cli_core::error::CliError;
use pqvcs_cli_wc::wc::state::Entry;
use pqvcs_cli_wc::wc::tree::{build_tree, flatten, EmptyDirs, TreeCache};
use pqvcs_cli_wc::wc::tree_merge::conflicts::{conflict_paths, first_conflict_path_with_cache};
use pqvcs_cli_wc::wc::tree_merge::{compose_exprs, resolve_expr, ConflictExpr, MergedPath};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree, TreeEntry,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

mod conflict_memo_tests;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use pqvcs_kernel::history::Conflict;
use pqvcs_kernel::store::MemoryStore;

use pqvcs_cli_wc::wc::tree_merge::{merge_trees, merge_trees_with_cache, TreeMergeResult};

fn flatten_tree(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let tree = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

fn store_tree(store: &dyn ObjectStore, entries: &[(&[u8], EntryKind, &[u8])]) -> ObjectId {
    let mut flat = BTreeMap::new();
    for &(path, kind, content) in entries {
        let target = if kind == EntryKind::Directory {
            store.put(&Tree::empty().encode().unwrap()).unwrap()
        } else {
            store_file(
                store,
                HashAlgorithm::Sha384,
                content,
                &ChunkerParams::default(),
            )
            .unwrap()
        };
        flat.insert(path.to_vec(), Entry { kind, target });
    }
    build_tree(store, &flat).unwrap()
}

/// Reference flat 3-way merger matching the prior implementation, used for
/// differential testing against the structural recursive merger.
mod reference_flat {
    use super::*;
    use pqvcs_cli_wc::wc::tree_merge::TreeMergeResult;

    fn flat_entry_to_expr(
        store: &dyn ObjectStore,
        entry: Option<&Entry>,
    ) -> Result<ConflictExpr, CliError> {
        match entry {
            None => Ok(ConflictExpr {
                bases: Vec::new(),
                adds: vec![ConflictSide::absent()],
            }),
            Some(entry) if entry.kind == EntryKind::Conflict => {
                let mc = MultiConflict::decode_any(&store.get(&entry.target)?)
                    .map_err(KernelError::from)?;
                Ok(ConflictExpr {
                    bases: mc.bases,
                    adds: mc.adds,
                })
            }
            Some(entry) => Ok(ConflictExpr {
                bases: Vec::new(),
                adds: vec![ConflictSide::entry(entry.kind, entry.target.clone())],
            }),
        }
    }

    fn flat_compose_with_guard(
        store: &dyn ObjectStore,
        base: Option<&Entry>,
        ours: Option<&Entry>,
        theirs: Option<&Entry>,
    ) -> Result<ConflictExpr, CliError> {
        let base_expr = flat_entry_to_expr(store, base)?;
        let ours_expr = flat_entry_to_expr(store, ours)?;
        let theirs_expr = flat_entry_to_expr(store, theirs)?;
        let mut composed = compose_exprs(base_expr, ours_expr.clone(), theirs_expr.clone());
        if base.is_some_and(|e| e.kind == EntryKind::Conflict)
            && composed.bases.is_empty()
            && composed.adds.len() == 1
            && let (Some(only), Some(o_side), Some(t_side)) = (
                composed.adds.first(),
                (ours_expr.bases.is_empty())
                    .then(|| ours_expr.adds.first())
                    .flatten(),
                (theirs_expr.bases.is_empty())
                    .then(|| theirs_expr.adds.first())
                    .flatten(),
            )
            && only != o_side
            && only != t_side
        {
            composed = ConflictExpr {
                bases: vec![only.clone()],
                adds: vec![o_side.clone(), t_side.clone()],
            };
        }
        Ok(composed)
    }

    fn descendant_prefix(path: &[u8]) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
        prefix.extend_from_slice(path);
        prefix.push(b'/');
        prefix
    }

    fn has_descendant(flat: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
        let prefix = descendant_prefix(path);
        flat.range((
            std::ops::Bound::Included(prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|(other, _)| other.starts_with(&prefix))
    }

    fn is_descendant(candidate: &[u8], ancestor: &[u8]) -> bool {
        candidate
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with(b"/"))
    }

    fn entry_at(
        store: &dyn ObjectStore,
        root: &ObjectId,
        path: &[u8],
    ) -> Result<Option<Entry>, CliError> {
        let mut tree = Tree::decode(&store.get(root)?).map_err(KernelError::from)?;
        let mut rest = path;
        loop {
            let cut = rest.iter().position(|&b| b == b'/');
            let name = match cut {
                Some(cut) => rest.get(..cut).unwrap_or_default(),
                None => rest,
            };
            let Some(entry) = tree.get(name) else {
                return Ok(None);
            };
            let Some(cut) = cut else {
                return Ok(Some(Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                }));
            };
            if entry.kind != EntryKind::Directory {
                return Ok(None);
            }
            tree = Tree::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
            rest = rest.get(cut.saturating_add(1)..).unwrap_or_default();
        }
    }

    pub(super) fn merge_trees_flat(
        store: &dyn ObjectStore,
        hash_alg: HashAlgorithm,
        base_tree: &ObjectId,
        ours_tree: &ObjectId,
        theirs_tree: &ObjectId,
        origin: ConflictOrigin,
    ) -> Result<TreeMergeResult, CliError> {
        if ours_tree == theirs_tree {
            return Ok(TreeMergeResult {
                tree: ours_tree.clone(),
                conflicts: conflict_paths(store, ours_tree)?,
            });
        }
        if ours_tree == base_tree {
            return Ok(TreeMergeResult {
                tree: theirs_tree.clone(),
                conflicts: conflict_paths(store, theirs_tree)?,
            });
        }
        if theirs_tree == base_tree {
            return Ok(TreeMergeResult {
                tree: ours_tree.clone(),
                conflicts: conflict_paths(store, ours_tree)?,
            });
        }

        let base_flat = flatten_tree(store, base_tree)?;
        let ours_flat = flatten_tree(store, ours_tree)?;
        let theirs_flat = flatten_tree(store, theirs_tree)?;

        let all_paths: BTreeSet<&[u8]> = base_flat
            .keys()
            .chain(ours_flat.keys())
            .chain(theirs_flat.keys())
            .map(Vec::as_slice)
            .collect();

        let mut result_flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
        let mut conflicts: BTreeSet<Vec<u8>> = BTreeSet::new();

        for path in all_paths {
            let b = base_flat.get(path);
            let o = ours_flat.get(path);
            let t = theirs_flat.get(path);

            if o == t {
                if let Some(entry) = o {
                    if entry.kind == EntryKind::Conflict {
                        conflicts.insert(path.to_vec());
                    }
                    result_flat.insert(path.to_vec(), entry.clone());
                }
                continue;
            }
            if o == b {
                if let Some(entry) = t {
                    if entry.kind == EntryKind::Conflict {
                        conflicts.insert(path.to_vec());
                    }
                    result_flat.insert(path.to_vec(), entry.clone());
                }
                continue;
            }
            if t == b {
                if let Some(entry) = o {
                    if entry.kind == EntryKind::Conflict {
                        conflicts.insert(path.to_vec());
                    }
                    result_flat.insert(path.to_vec(), entry.clone());
                }
                continue;
            }

            let composed = flat_compose_with_guard(store, b, o, t)?;
            match resolve_expr(store, hash_alg, composed, origin, true)? {
                MergedPath::Absent => {}
                MergedPath::Clean(entry) => {
                    result_flat.insert(path.to_vec(), entry);
                }
                MergedPath::Conflict(entry) => {
                    result_flat.insert(path.to_vec(), entry);
                    conflicts.insert(path.to_vec());
                }
            }
        }

        loop {
            let collision = result_flat
                .keys()
                .filter(|path| has_descendant(&result_flat, path))
                .min()
                .cloned();
            let Some(path) = collision else {
                break;
            };
            result_flat
                .retain(|candidate, _| candidate != &path && !is_descendant(candidate, &path));
            conflicts.retain(|candidate| candidate != &path && !is_descendant(candidate, &path));

            let b = entry_at(store, base_tree, &path)?;
            let o = entry_at(store, ours_tree, &path)?;
            let t = entry_at(store, theirs_tree, &path)?;

            let composed = flat_compose_with_guard(store, b.as_ref(), o.as_ref(), t.as_ref())?;
            match resolve_expr(store, hash_alg, composed, origin, false)? {
                MergedPath::Absent => {}
                MergedPath::Clean(entry) => {
                    result_flat.insert(path, entry);
                }
                MergedPath::Conflict(entry) => {
                    result_flat.insert(path.clone(), entry);
                    conflicts.insert(path);
                }
            }
        }

        let tree = build_tree(store, &result_flat)?;
        Ok(TreeMergeResult {
            tree,
            conflicts: conflicts.into_iter().collect(),
        })
    }
}

pub(super) struct CountingStore {
    pub(super) inner: MemoryStore,
    pub(super) gets: RefCell<Vec<ObjectId>>,
}

impl CountingStore {
    pub(super) fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            gets: RefCell::new(Vec::new()),
        }
    }

    pub(super) fn clear_gets(&self) {
        self.gets.borrow_mut().clear();
    }

    pub(super) fn get_count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().iter().filter(|x| *x == id).count()
    }
}

impl ObjectStore for CountingStore {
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

fn assert_differential_eq(
    store: &MemoryStore,
    base: &ObjectId,
    ours: &ObjectId,
    theirs: &ObjectId,
    origin: ConflictOrigin,
) -> TreeMergeResult {
    let expected =
        reference_flat::merge_trees_flat(store, HashAlgorithm::Sha384, base, ours, theirs, origin)
            .unwrap();
    let actual = merge_trees(store, HashAlgorithm::Sha384, base, ours, theirs, origin).unwrap();
    assert_eq!(actual.tree, expected.tree, "root tree ObjectId mismatch");
    assert_eq!(
        actual.conflicts, expected.conflicts,
        "sorted conflict paths mismatch"
    );
    actual
}

#[test]
fn merges_non_overlapping_text_cleanly() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"1\n2\n3\n4\n")]);
    let ours = store_tree(&store, &[(b"a.txt", EntryKind::File, b"1-ours\n2\n3\n4\n")]);
    let theirs = store_tree(
        &store,
        &[(b"a.txt", EntryKind::File, b"1\n2\n3\n4-theirs\n")],
    );

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert!(res.conflicts.is_empty());
    let flat = flatten_tree(&store, &res.tree).unwrap();
    let bytes = read_file(&store, &flat[b"a.txt".as_slice()].target).unwrap();
    assert_eq!(bytes, b"1-ours\n2\n3\n4-theirs\n");
}

#[test]
fn nul_past_git_window_merges_as_text_and_inside_window_conflicts() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let pad = "x\n".repeat(4001);
    let late = |first: &str, last: &str| format!("{first}\n{pad}b\0\n{last}\n").into_bytes();
    let early = |first: &str, last: &str| format!("{first}\nb\0\n{last}\n").into_bytes();
    for (make, clean) in [
        (&late as &dyn Fn(&str, &str) -> Vec<u8>, true),
        (&early as &dyn Fn(&str, &str) -> Vec<u8>, false),
    ] {
        let base = make("a", "c");
        let ours = make("A", "c");
        let theirs = make("a", "C");
        let t = |b: &[u8]| store_tree(&store, &[(b"f.rs", EntryKind::File, b)]);
        let res = assert_differential_eq(
            &store,
            &t(&base),
            &t(&ours),
            &t(&theirs),
            ConflictOrigin::Merge,
        );
        assert_eq!(res.conflicts.is_empty(), clean);
        if clean {
            let flat = flatten_tree(&store, &res.tree).unwrap();
            let bytes = read_file(&store, &flat[b"f.rs".as_slice()].target).unwrap();
            assert_eq!(bytes, make("A", "C"));
        }
    }
}

#[test]
fn records_text_binary_and_mode_conflicts() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(
        &store,
        &[
            (b"text.txt", EntryKind::File, b"a\nb\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x01"),
            (b"script.sh", EntryKind::File, b"echo hi\n"),
            (b"link_or_file", EntryKind::File, b"target\n"),
        ],
    );
    let ours = store_tree(
        &store,
        &[
            (b"text.txt", EntryKind::File, b"a\nours\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x02"),
            (b"script.sh", EntryKind::Executable, b"echo hi\n"),
            (b"link_or_file", EntryKind::Symlink, b"target\n"),
        ],
    );
    let theirs = store_tree(
        &store,
        &[
            (b"text.txt", EntryKind::File, b"a\ntheirs\n"),
            (b"bin.dat", EntryKind::File, b"\x00\x03"),
            (b"script.sh", EntryKind::File, b"echo bye\n"),
            (b"link_or_file", EntryKind::File, b"other\n"),
        ],
    );

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Rebase);
    assert_eq!(
        res.conflicts,
        vec![
            b"bin.dat".to_vec(),
            b"link_or_file".to_vec(),
            b"text.txt".to_vec(),
        ]
    );
    let flat = flatten_tree(&store, &res.tree).unwrap();
    // Non-conflicting mode + text change on script.sh merges cleanly.
    assert_eq!(flat[b"script.sh".as_slice()].kind, EntryKind::Executable);
    assert_eq!(
        read_file(&store, &flat[b"script.sh".as_slice()].target).unwrap(),
        b"echo bye\n"
    );
    for path in &res.conflicts {
        let entry = &flat[path];
        assert_eq!(entry.kind, EntryKind::Conflict);
        let c = Conflict::decode(&store.get(&entry.target).unwrap()).unwrap();
        assert_eq!(c.origin, ConflictOrigin::Rebase);
    }
}

#[test]
fn collapses_file_directory_collision_into_single_conflict() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(&store, &[]);
    let ours = store_tree(&store, &[(b"foo", EntryKind::File, b"file\n")]);
    let theirs = store_tree(&store, &[(b"foo/bar", EntryKind::File, b"nested\n")]);

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert_eq!(res.conflicts, vec![b"foo".to_vec()]);
    let flat = flatten_tree(&store, &res.tree).unwrap();
    assert_eq!(flat.len(), 1);
    assert_eq!(flat[b"foo".as_slice()].kind, EntryKind::Conflict);
}

#[test]
fn differential_empty_dirs_deletions_collisions_and_virtual_bases() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. Empty directory (EmptyDirs::Keep) preserved alongside edits, and
    //    empty directory vs non-empty directory collision.
    let base = store_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, b""),
            (b"dir_to_prune/a.txt", EntryKind::File, b"a\n"),
            (b"dir_to_prune/b.txt", EntryKind::File, b"b\n"),
            (b"replace_clean/x.txt", EntryKind::File, b"x\n"),
            (b"replace_clean/y.txt", EntryKind::File, b"y\n"),
            (b"replace_conflict/x.txt", EntryKind::File, b"x\n"),
            (b"replace_conflict/y.txt", EntryKind::File, b"y\n"),
            (b"dir_vs_empty/a.txt", EntryKind::File, b"a\n"),
            (b"dir_to_files/f.txt", EntryKind::File, b"f\n"),
            (b"leaf_to_dir", EntryKind::File, b"leaf\n"),
            (b"foo-bar", EntryKind::File, b"dash\n"),
            (b"foo/z.txt", EntryKind::File, b"z\n"),
        ],
    );
    let ours = store_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, b""),
            // Delete a.txt in dir_to_prune (theirs deletes b.txt -> dir pruned).
            (b"dir_to_prune/b.txt", EntryKind::File, b"b\n"),
            // Replace replace_clean/ with a file while theirs only deletes y.txt -> clean file!
            (b"replace_clean", EntryKind::File, b"now a file\n"),
            // Replace replace_conflict/ with a file while theirs edits x.txt -> collision!
            (b"replace_conflict", EntryKind::File, b"now a file\n"),
            // Empty dir vs modified dir -> collision!
            (b"dir_vs_empty", EntryKind::Directory, b""),
            // Delete dir_to_files while theirs replaces with file -> clean file!
            // Replace leaf_to_dir with a directory while theirs deletes leaf_to_dir -> clean dir!
            (b"leaf_to_dir/nested.txt", EntryKind::File, b"nested\n"),
            // Both sides conflict on foo-bar and foo/z.txt (tests byte-lex sort order).
            (b"foo-bar", EntryKind::File, b"dash-ours\n"),
            (b"foo/z.txt", EntryKind::File, b"z-ours\n"),
        ],
    );
    let theirs = store_tree(
        &store,
        &[
            (b"empty", EntryKind::Directory, b""),
            (b"dir_to_prune/a.txt", EntryKind::File, b"a\n"),
            (b"replace_clean/x.txt", EntryKind::File, b"x\n"),
            (b"replace_conflict/x.txt", EntryKind::File, b"x-theirs\n"),
            (b"replace_conflict/y.txt", EntryKind::File, b"y\n"),
            (b"dir_vs_empty/a.txt", EntryKind::File, b"a-theirs\n"),
            (b"dir_to_files", EntryKind::File, b"file-theirs\n"),
            (b"foo-bar", EntryKind::File, b"dash-theirs\n"),
            (b"foo/z.txt", EntryKind::File, b"z-theirs\n"),
        ],
    );

    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert_eq!(
        res.conflicts,
        vec![
            b"dir_vs_empty".to_vec(),
            b"foo-bar".to_vec(),
            b"foo/z.txt".to_vec(),
            b"replace_conflict".to_vec(),
        ]
    );
    let flat = flatten_tree(&store, &res.tree).unwrap();
    assert!(!flat.contains_key(b"dir_to_prune".as_slice()));
    assert_eq!(flat[b"empty".as_slice()].kind, EntryKind::Directory);
    assert_eq!(flat[b"replace_clean".as_slice()].kind, EntryKind::File);
    assert_eq!(flat[b"dir_to_files".as_slice()].kind, EntryKind::File);
    assert_eq!(
        flat[b"leaf_to_dir/nested.txt".as_slice()].kind,
        EntryKind::File
    );

    // 2. Criss-cross virtual base: merge with a base tree that already
    //    contains EntryKind::Conflict entries (both leaf and colliding dir).
    let virtual_base = res.tree;
    let ours2 = store_tree(
        &store,
        &[
            (b"foo-bar", EntryKind::File, b"dash-ours-2\n"),
            (b"foo/z.txt", EntryKind::File, b"z-ours-2\n"),
            (b"replace_conflict/a.txt", EntryKind::File, b"sub\n"),
        ],
    );
    let theirs2 = store_tree(
        &store,
        &[
            (b"foo-bar", EntryKind::File, b"dash-theirs-2\n"),
            (b"foo/z.txt", EntryKind::File, b"z-theirs-2\n"),
            (b"replace_conflict", EntryKind::File, b"leaf-2\n"),
        ],
    );
    assert_differential_eq(
        &store,
        &virtual_base,
        &ours2,
        &theirs2,
        ConflictOrigin::Merge,
    );
}

#[test]
fn skips_untouched_subtrees_without_reading_child_trees() {
    let store = CountingStore::new();
    let base = store_tree(
        &store,
        &[
            (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
            (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
            (b"changed/target.txt", EntryKind::File, b"1\n2\n3\n"),
        ],
    );
    let ours = store_tree(
        &store,
        &[
            (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
            (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
            (b"changed/target.txt", EntryKind::File, b"1-ours\n2\n3\n"),
        ],
    );
    let theirs = store_tree(
        &store,
        &[
            (b"untouched_a/deep/f1.txt", EntryKind::File, b"one\n"),
            (b"untouched_b/deep/f2.txt", EntryKind::File, b"two\n"),
            (b"changed/target.txt", EntryKind::File, b"1\n2\n3-theirs\n"),
        ],
    );

    let root_tree = Tree::decode(&store.get(&base).unwrap()).unwrap();
    let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
    let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

    store.clear_gets();
    let mut cache = TreeCache::new(&store);
    let res = merge_trees_with_cache(
        &mut cache,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Rebase,
    )
    .unwrap();

    assert!(res.conflicts.is_empty());
    assert_eq!(
        store.get_count(&untouched_a_id),
        0,
        "untouched_a child tree should never be read"
    );
    assert_eq!(
        store.get_count(&untouched_b_id),
        0,
        "untouched_b child tree should never be read"
    );
}

#[test]
fn first_conflict_path_stops_lexicographically_and_memoizes_clean_subtrees() {
    let store = CountingStore::new();
    let clean_file = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"clean\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::absent(),
        current: ConflictSide::entry(EntryKind::File, clean_file.clone()),
        other: ConflictSide::entry(EntryKind::File, clean_file.clone()),
    };
    let conflict_id = store.put(&conflict_obj.encode().unwrap()).unwrap();

    // Build clean subtree `aaa/` and conflicted subtrees `foo/z` and `foo-bar`
    // (note: `b"foo-bar" < b"foo/z"` in byte-lexicographical order).
    let aaa_tree = Tree::new(vec![TreeEntry {
        name: b"ok.txt".to_vec(),
        kind: EntryKind::File,
        target: clean_file.clone(),
    }])
    .unwrap();
    let aaa_id = store.put(&aaa_tree.encode().unwrap()).unwrap();

    let foo_tree = Tree::new(vec![TreeEntry {
        name: b"z.txt".to_vec(),
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    }])
    .unwrap();
    let foo_id = store.put(&foo_tree.encode().unwrap()).unwrap();

    let zzz_tree = Tree::new(vec![TreeEntry {
        name: b"later.txt".to_vec(),
        kind: EntryKind::Conflict,
        target: conflict_id.clone(),
    }])
    .unwrap();
    let zzz_id = store.put(&zzz_tree.encode().unwrap()).unwrap();

    let root_with_conflicts = Tree::new(vec![
        TreeEntry {
            name: b"aaa".to_vec(),
            kind: EntryKind::Directory,
            target: aaa_id.clone(),
        },
        TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Directory,
            target: foo_id.clone(),
        },
        TreeEntry {
            name: b"foo-bar".to_vec(),
            kind: EntryKind::Conflict,
            target: conflict_id,
        },
        TreeEntry {
            name: b"zzz".to_vec(),
            kind: EntryKind::Directory,
            target: zzz_id.clone(),
        },
    ])
    .unwrap();
    let root_conflict_id = store.put(&root_with_conflicts.encode().unwrap()).unwrap();

    let root_clean = Tree::new(vec![TreeEntry {
        name: b"aaa".to_vec(),
        kind: EntryKind::Directory,
        target: aaa_id.clone(),
    }])
    .unwrap();
    let root_clean_id = store.put(&root_clean.encode().unwrap()).unwrap();

    store.clear_gets();
    let mut cache = TreeCache::new(&store);
    let mut clean_trees = HashSet::new();

    // First call: scans `aaa` (marks clean), hits `foo-bar` BEFORE `foo/z.txt`,
    // and never reads `foo` or `zzz`.
    let first =
        first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_conflict_id).unwrap();
    assert_eq!(first, Some(b"foo-bar".to_vec()));
    assert_eq!(store.get_count(&aaa_id), 1);
    assert_eq!(store.get_count(&foo_id), 0);
    assert_eq!(store.get_count(&zzz_id), 0);
    assert!(clean_trees.contains(&aaa_id));
    assert!(!clean_trees.contains(&root_conflict_id));

    // Second call on a clean root sharing `aaa`: `aaa` is skipped in O(1)
    // without another store read.
    let second =
        first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_clean_id).unwrap();
    assert_eq!(second, None);
    assert_eq!(store.get_count(&aaa_id), 1);
    assert!(clean_trees.contains(&root_clean_id));

    // Third call on the same clean root: even root_clean_id is skipped.
    store.clear_gets();
    let third =
        first_conflict_path_with_cache(&mut cache, &mut clean_trees, &root_clean_id).unwrap();
    assert_eq!(third, None);
    assert_eq!(store.get_count(&root_clean_id), 0);
}

#[test]
fn enforces_tree_budget_depth_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob_a = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"a\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let blob_b = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"b\n",
        &ChunkerParams::default(),
    )
    .unwrap();
    let blob_c = store_file(
        &store,
        HashAlgorithm::Sha384,
        b"c\n",
        &ChunkerParams::default(),
    )
    .unwrap();

    let make_deep = |leaf_blob: &ObjectId| -> ObjectId {
        let mut cur = store
            .put(
                &Tree::new(vec![TreeEntry {
                    name: b"leaf".to_vec(),
                    kind: EntryKind::File,
                    target: leaf_blob.clone(),
                }])
                .unwrap()
                .encode()
                .unwrap(),
            )
            .unwrap();
        for _ in 0..260 {
            cur = store
                .put(
                    &Tree::new(vec![TreeEntry {
                        name: b"d".to_vec(),
                        kind: EntryKind::Directory,
                        target: cur,
                    }])
                    .unwrap()
                    .encode()
                    .unwrap(),
                )
                .unwrap();
        }
        cur
    };

    let base = make_deep(&blob_a);
    let ours = make_deep(&blob_b);
    let theirs = make_deep(&blob_c);

    let err = merge_trees(
        &store,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("depth limit"),
        "expected tree depth limit error, got: {err}"
    );
}

#[test]
fn large_binary_merge_rejects_via_prefix_without_loading_all_chunks() {
    let store = CountingStore::new();
    let mut base_bytes = vec![0x00u8; 3 << 20];
    let mut ours_bytes = vec![0x00u8; 3 << 20];
    let mut theirs_bytes = vec![0x00u8; 3 << 20];
    base_bytes[0] = 1;
    ours_bytes[0] = 2;
    theirs_bytes[0] = 3;

    let base = store_tree(
        &store.inner,
        &[(b"asset.bin", EntryKind::File, &base_bytes)],
    );
    let ours = store_tree(
        &store.inner,
        &[(b"asset.bin", EntryKind::File, &ours_bytes)],
    );
    let theirs = store_tree(
        &store.inner,
        &[(b"asset.bin", EntryKind::File, &theirs_bytes)],
    );

    store.clear_gets();
    let res = merge_trees(
        &store,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert_eq!(res.conflicts, vec![b"asset.bin".to_vec()]);
    // 3 tree gets + 1 manifest get + 1 first-chunk get = 5 gets total
    // (short-circuits on base prefix without loading remaining chunks or ours/theirs).
    let total_gets = store.gets.borrow().len();
    assert!(
        total_gets <= 6,
        "expected prefix short-circuit, got {total_gets} store.get calls"
    );
}

#[test]
fn composes_three_way_conflict_into_multi_conflict_v2() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"base\n")]);
    let branch_a = store_tree(&store, &[(b"a.txt", EntryKind::File, b"branch-a\n")]);
    let branch_b = store_tree(&store, &[(b"a.txt", EntryKind::File, b"branch-b\n")]);
    let branch_c = store_tree(&store, &[(b"a.txt", EntryKind::File, b"branch-c\n")]);

    let ab = assert_differential_eq(&store, &base, &branch_a, &branch_b, ConflictOrigin::Merge);
    assert_eq!(ab.conflicts, vec![b"a.txt".to_vec()]);

    let abc = assert_differential_eq(&store, &base, &ab.tree, &branch_c, ConflictOrigin::Merge);
    assert_eq!(abc.conflicts, vec![b"a.txt".to_vec()]);
    let flat = flatten_tree(&store, &abc.tree).unwrap();
    let raw = store.get(&flat[b"a.txt".as_slice()].target).unwrap();
    assert!(raw.starts_with(b"pqvcs/conflict/v2\0"));
    let mc = MultiConflict::decode_any(&raw).unwrap();
    assert_eq!(mc.bases.len(), 2);
    assert_eq!(mc.adds.len(), 3);
}

#[test]
fn cancels_matching_terms_and_collapses_when_resolved() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = store_tree(&store, &[(b"a.txt", EntryKind::File, b"base\n")]);
    let main_t = store_tree(&store, &[(b"a.txt", EntryKind::File, b"main\n")]);
    let c1 = store_tree(&store, &[(b"a.txt", EntryKind::File, b"c1\n")]);
    let c2 = store_tree(&store, &[(b"a.txt", EntryKind::File, b"c2\n")]);

    // Rebase c1 onto main -> conflict (main + c1 - base).
    let c1_rebased = assert_differential_eq(&store, &base, &main_t, &c1, ConflictOrigin::Rebase);
    assert_eq!(c1_rebased.conflicts, vec![b"a.txt".to_vec()]);

    // Rebase c2 onto c1_rebased -> (main + c1 - base) + c2 - c1 = main + c2 - base.
    let c2_rebased =
        assert_differential_eq(&store, &c1, &c1_rebased.tree, &c2, ConflictOrigin::Rebase);
    assert_eq!(c2_rebased.conflicts, vec![b"a.txt".to_vec()]);
    let flat = flatten_tree(&store, &c2_rebased.tree).unwrap();
    let mc =
        MultiConflict::decode_any(&store.get(&flat[b"a.txt".as_slice()].target).unwrap()).unwrap();
    assert_eq!(mc.bases.len(), 1);
    assert_eq!(mc.adds.len(), 2);

    // Now resolve c1_rebased to a clean tree `resolved` and replay a child that
    // inherited c1_rebased's conflict unchanged -> collapses to `resolved` cleanly!
    let resolved = store_tree(&store, &[(b"a.txt", EntryKind::File, b"resolved\n")]);
    let replayed = assert_differential_eq(
        &store,
        &c1_rebased.tree,
        &resolved,
        &c1_rebased.tree,
        ConflictOrigin::Rebase,
    );
    assert!(replayed.conflicts.is_empty());
    assert_eq!(replayed.tree, resolved);
}

#[test]
fn merges_non_conflicting_mode_and_text_changes_cleanly() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    // 1. Ours edits text, theirs adds +x (and edits a disjoint line).
    let base = store_tree(
        &store,
        &[(b"run.sh", EntryKind::File, b"#!/bin/sh\na\nb\nc\nd\n")],
    );
    let ours = store_tree(
        &store,
        &[(b"run.sh", EntryKind::File, b"#!/bin/sh\na-ours\nb\nc\nd\n")],
    );
    let theirs = store_tree(
        &store,
        &[(
            b"run.sh",
            EntryKind::Executable,
            b"#!/bin/sh\na\nb\nc\nd-theirs\n",
        )],
    );
    let res = assert_differential_eq(&store, &base, &ours, &theirs, ConflictOrigin::Merge);
    assert!(res.conflicts.is_empty());
    let flat = flatten_tree(&store, &res.tree).unwrap();
    assert_eq!(flat[b"run.sh".as_slice()].kind, EntryKind::Executable);
    assert_eq!(
        read_file(&store, &flat[b"run.sh".as_slice()].target).unwrap(),
        b"#!/bin/sh\na-ours\nb\nc\nd-theirs\n"
    );

    // 2. Ours removes +x, theirs edits text -> resolves to File with theirs's text.
    let base2 = store_tree(&store, &[(b"tool.sh", EntryKind::Executable, b"v1\n")]);
    let ours2 = store_tree(&store, &[(b"tool.sh", EntryKind::File, b"v1\n")]);
    let theirs2 = store_tree(&store, &[(b"tool.sh", EntryKind::Executable, b"v2\n")]);
    let res2 = assert_differential_eq(&store, &base2, &ours2, &theirs2, ConflictOrigin::Merge);
    assert!(res2.conflicts.is_empty());
    let flat2 = flatten_tree(&store, &res2.tree).unwrap();
    assert_eq!(flat2[b"tool.sh".as_slice()].kind, EntryKind::File);
    assert_eq!(
        read_file(&store, &flat2[b"tool.sh".as_slice()].target).unwrap(),
        b"v2\n"
    );

    // 3. Both sides add +x with disjoint text edits -> resolves to Executable.
    let base3 = store_tree(&store, &[(b"both.sh", EntryKind::File, b"1\n2\n3\n")]);
    let ours3 = store_tree(
        &store,
        &[(b"both.sh", EntryKind::Executable, b"1-o\n2\n3\n")],
    );
    let theirs3 = store_tree(
        &store,
        &[(b"both.sh", EntryKind::Executable, b"1\n2\n3-t\n")],
    );
    let res3 = assert_differential_eq(&store, &base3, &ours3, &theirs3, ConflictOrigin::Merge);
    assert!(res3.conflicts.is_empty());
    let flat3 = flatten_tree(&store, &res3.tree).unwrap();
    assert_eq!(flat3[b"both.sh".as_slice()].kind, EntryKind::Executable);
    assert_eq!(
        read_file(&store, &flat3[b"both.sh".as_slice()].target).unwrap(),
        b"1-o\n2\n3-t\n"
    );

    // 4. Conflicting text with a mode change still records a conflict.
    let base4 = store_tree(&store, &[(b"c.sh", EntryKind::File, b"line\n")]);
    let ours4 = store_tree(&store, &[(b"c.sh", EntryKind::Executable, b"ours\n")]);
    let theirs4 = store_tree(&store, &[(b"c.sh", EntryKind::File, b"theirs\n")]);
    let res4 = assert_differential_eq(&store, &base4, &ours4, &theirs4, ConflictOrigin::Merge);
    assert_eq!(res4.conflicts, vec![b"c.sh".to_vec()]);
}
