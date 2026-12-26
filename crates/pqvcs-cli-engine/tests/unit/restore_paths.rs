use pqvcs_cli_core::error::CliError;
use pqvcs_cli_engine::commands::restore_paths::apply_restore_paths;
use pqvcs_cli_engine::commands::restore_paths::resolve_restore_path;
use pqvcs_cli_engine::commands::restore_paths::resolve_restore_paths;
use pqvcs_cli_engine::commands::restore_paths::RestoreResolver;
use pqvcs_cli_engine::wc::portable::NameFolding;
use pqvcs_cli_engine::wc::tree::EmptyDirs;
use pqvcs_cli_engine::wc::tree::TreeCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use std::cell::RefCell;
use std::collections::BTreeMap;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::MemoryStore;

use pqvcs_cli_engine::wc::portable::Normalization;
use pqvcs_cli_engine::wc::state::Entry;
use pqvcs_cli_engine::wc::tree::{build_tree, flatten};

fn entry(tag: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
    }
}

fn tree(store: &dyn ObjectStore, paths: &[&[u8]]) -> ObjectId {
    let map: BTreeMap<Vec<u8>, Entry> = paths.iter().map(|p| (p.to_vec(), entry(p))).collect();
    build_tree(store, &map).unwrap()
}

fn flatten_tree(store: &dyn ObjectStore, root: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
    let root_tree = Tree::decode(&store.get(root).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(store, &root_tree, &mut flat, None, EmptyDirs::Omit).unwrap();
    flat
}

const EXACT: NameFolding = NameFolding {
    case: false,
    normalization: Normalization::None,
};
const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};
const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};
const HFSX: NameFolding = NameFolding {
    case: false,
    normalization: Normalization::Hfs,
};

#[test]
fn case_sensitive_keeps_exact_bytes() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let current = tree(&store, &[b"Notes.txt", b"Dir/File.txt"]);
    let source = current.clone();
    let mut cache = TreeCache::new(&store);
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"Notes.txt", EXACT).unwrap(),
        b"Notes.txt"
    );
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"Dir", EXACT).unwrap(),
        b"Dir"
    );
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"", EXACT).unwrap(),
        b""
    );
    assert!(matches!(
        resolve_restore_path(&mut cache, &current, &source, b"notes.txt", EXACT),
        Err(CliError::PathNotFound(ref p)) if p == b"notes.txt"
    ));
    assert!(matches!(
        resolve_restore_path(&mut cache, &current, &source, b"dir", EXACT),
        Err(CliError::PathNotFound(ref p)) if p == b"dir"
    ));
    assert!(matches!(
        resolve_restore_path(&mut cache, &current, &source, b"missing.txt", EXACT),
        Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
    ));
}

#[test]
fn case_insensitive_resolves_unambiguous_file_dir_deleted_and_added() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Notes.txt", b"Deleted.txt", b"Dir/Sub/Item.txt"]);
    let current = tree(&store, &[b"Notes.txt", b"Added.txt", b"Dir/Sub/Item.txt"]);
    let mut cache = TreeCache::new(&store);

    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"notes.txt", NTFS).unwrap(),
        b"Notes.txt"
    );
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"deleted.txt", NTFS).unwrap(),
        b"Deleted.txt"
    );
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"added.txt", NTFS).unwrap(),
        b"Added.txt"
    );
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"dir/sub", NTFS).unwrap(),
        b"Dir/Sub"
    );
    assert!(matches!(
        resolve_restore_path(&mut cache, &current, &source, b"missing.txt", NTFS),
        Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
    ));
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"", NTFS).unwrap(),
        b""
    );
}

#[test]
fn case_insensitive_prefers_exact_and_rejects_ambiguous_alias() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Notes.txt", b"notes.txt"]);
    let current = tree(&store, &[b"Notes.txt"]);
    let mut cache = TreeCache::new(&store);

    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"Notes.txt", NTFS).unwrap(),
        b"Notes.txt"
    );
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"notes.txt", NTFS).unwrap(),
        b"notes.txt"
    );
    let err = resolve_restore_path(&mut cache, &current, &source, b"NOTES.TXT", NTFS).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn case_insensitive_rejects_deleted_child_under_case_renamed_directory() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Dir/a.txt", b"Dir/b.txt"]);
    let current = tree(&store, &[b"dir/b.txt"]);
    let mut cache = TreeCache::new(&store);

    let err = resolve_restore_path(&mut cache, &current, &source, b"dir/a.txt", NTFS).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn case_insensitive_allows_removal_only_alias_under_case_renamed_directory() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Dir/b.txt"]);
    let current = tree(&store, &[b"dir/b.txt", b"dir/New.txt"]);
    let mut cache = TreeCache::new(&store);

    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"dir/new.txt", NTFS).unwrap(),
        b"dir/New.txt"
    );
}

#[test]
fn case_insensitive_keeps_exact_parent_among_case_distinct_siblings() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Docs/keep.txt"]);
    let current = tree(&store, &[b"Docs/keep.txt", b"docs/New.txt"]);
    let mut cache = TreeCache::new(&store);

    let err =
        resolve_restore_path(&mut cache, &current, &source, b"Docs/new.txt", NTFS).unwrap_err();
    assert!(
        matches!(err, CliError::PathNotFound(ref p) if p == b"Docs/new.txt"),
        "unexpected error: {err:?}"
    );

    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, b"docs/new.txt", NTFS).unwrap(),
        b"docs/New.txt"
    );
}

#[test]
fn case_insensitive_tracks_siblings_per_exact_parent() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
    let current = tree(
        &store,
        &[
            b"Docs/sub/Old.txt",
            b"Docs/sub/New.txt",
            b"docs/Sub/keep.txt",
        ],
    );
    let mut cache = TreeCache::new(&store);

    let resolved =
        resolve_restore_path(&mut cache, &current, &source, b"DOCS/Sub/new.txt", NTFS).unwrap();
    assert_eq!(resolved, b"Docs/sub/New.txt");

    let target_id = apply_restore_paths(&mut cache, &current, &source, &[resolved]).unwrap();
    let target = flatten_tree(&store, &target_id);
    assert!(!target.contains_key(b"Docs/sub/New.txt".as_slice()));
    assert!(target.contains_key(b"docs/Sub/keep.txt".as_slice()));
}

#[test]
fn case_insensitive_rejects_ambiguous_match_across_parents() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
    let current = tree(
        &store,
        &[
            b"Docs/sub/Old.txt",
            b"Docs/sub/New.txt",
            b"docs/Sub/keep.txt",
            b"docs/Sub/New.txt",
        ],
    );
    let mut cache = TreeCache::new(&store);

    let err =
        resolve_restore_path(&mut cache, &current, &source, b"DOCS/Sub/new.txt", NTFS).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn normalization_folding_resolves_nfc_and_nfd_across_ntfs_apfs_and_hfsx() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let nfc = "Caf\u{00e9}/R\u{00e9}sum\u{00e9}.txt".as_bytes();
    let nfd_lower = "cafe\u{0301}/re\u{0301}sume\u{0301}.txt".as_bytes();
    let nfd_same_case = "Cafe\u{0301}/Re\u{0301}sume\u{0301}.txt".as_bytes();
    let source = tree(&store, &[nfc]);
    let current = source.clone();
    let mut cache = TreeCache::new(&store);

    // NTFS folds case only, never Unicode normalization.
    assert!(matches!(
        resolve_restore_path(&mut cache, &current, &source, nfd_same_case, NTFS),
        Err(CliError::PathNotFound(_))
    ));

    // APFS folds both case and canonical Unicode normalization.
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, nfd_lower, APFS).unwrap(),
        nfc
    );

    // HFSX folds HFS+ normalization while remaining case-sensitive.
    assert_eq!(
        resolve_restore_path(&mut cache, &current, &source, nfd_same_case, HFSX).unwrap(),
        nfc
    );
    assert!(matches!(
        resolve_restore_path(&mut cache, &current, &source, nfd_lower, HFSX),
        Err(CliError::PathNotFound(_))
    ));
}

#[test]
fn apfs_and_hfsx_detect_ancestor_normalization_clash() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let nfc_a = "Caf\u{00e9}/a.txt".as_bytes();
    let nfc_b = "Caf\u{00e9}/b.txt".as_bytes();
    let nfd_b = "Cafe\u{0301}/b.txt".as_bytes();
    let nfd_a = "Cafe\u{0301}/a.txt".as_bytes();
    let source = tree(&store, &[nfc_a, nfc_b]);
    let current = tree(&store, &[nfd_b]);
    let mut cache = TreeCache::new(&store);

    for folding in [APFS, HFSX] {
        let err = resolve_restore_path(&mut cache, &current, &source, nfd_a, folding).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error for {folding:?}: {err:?}"
        );
    }
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<Vec<ObjectId>>,
    puts: RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(Vec::new()),
            puts: RefCell::new(Vec::new()),
        }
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

#[test]
fn single_file_restore_reads_only_ancestors_and_writes_only_modified_ancestors() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut source_map = BTreeMap::new();
    for dir in 0..20 {
        for f in 0..10 {
            let p = format!("pkg_{dir:02}/sub/file_{f:02}.txt").into_bytes();
            source_map.insert(p.clone(), entry(&p));
        }
    }
    let source_root = build_tree(&store, &source_map).unwrap();

    let mut current_map = source_map.clone();
    current_map.insert(b"pkg_00/sub/file_00.txt".to_vec(), entry(b"edited"));
    let current_root = build_tree(&store, &current_map).unwrap();

    let counting = CountingStore::new(&store);
    let mut cache = TreeCache::new(&counting);
    let resolved = resolve_restore_path(
        &mut cache,
        &current_root,
        &source_root,
        b"pkg_00/sub/file_00.txt",
        EXACT,
    )
    .unwrap();
    let target_root =
        apply_restore_paths(&mut cache, &current_root, &source_root, &[resolved]).unwrap();

    assert_eq!(target_root, source_root);
    // Only root, pkg_00, and pkg_00/sub from current and source (6 tree reads total),
    // never any of the 19 untouched sibling packages.
    assert!(
        counting.gets.borrow().len() <= 6,
        "unexpected full-tree reads: {}",
        counting.gets.borrow().len()
    );
    // Only pkg_00/sub, pkg_00, and root are written (3 tree puts).
    assert_eq!(counting.puts.borrow().len(), 3);
}

fn build_deep_wide_fixture(
    store: &dyn ObjectStore,
    depth: usize,
    entries_per_dir: usize,
    restore_count: usize,
) -> (ObjectId, ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut source_map = BTreeMap::new();
    let mut prefix = String::new();
    for d in 0..depth {
        for i in 0..entries_per_dir.saturating_sub(1) {
            let p = format!("{prefix}Pad_{d:02}_{i:04}.txt").into_bytes();
            source_map.insert(p.clone(), entry(&p));
        }
        prefix.push_str(&format!("Lvl{d:02}/"));
    }
    let mut requested = Vec::with_capacity(restore_count);
    let mut expected = Vec::with_capacity(restore_count);
    for i in 0..entries_per_dir {
        let p = format!("{prefix}Target_{i:04}.txt").into_bytes();
        source_map.insert(p.clone(), entry(&p));
        if i < restore_count {
            expected.push(p.clone());
            requested.push(p.to_ascii_lowercase());
        }
    }
    let source_root = build_tree(store, &source_map).unwrap();

    let mut current_map = source_map;
    for p in &expected {
        current_map.insert(p.clone(), entry(b"modified"));
    }
    let current_root = build_tree(store, &current_map).unwrap();
    (current_root, source_root, requested, expected)
}

#[test]
fn benchmark_restore_500_folded_paths_deep_wide_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let (current_root, source_root, requested, expected) =
        build_deep_wide_fixture(&store, 10, 1_000, 500);

    let start = std::time::Instant::now();
    let mut cache = TreeCache::new(&store);
    let mut resolver = RestoreResolver::new();
    let resolved = resolve_restore_paths(
        &mut resolver,
        &mut cache,
        &current_root,
        &source_root,
        &requested,
        APFS,
    )
    .unwrap();
    let target_root =
        apply_restore_paths(&mut cache, &current_root, &source_root, &resolved).unwrap();
    let elapsed = start.elapsed();

    assert_eq!(resolved, expected);
    assert_eq!(target_root, source_root);
    // 11 directory levels in current_root + 11 in source_root = 22 distinct trees;
    // each visited tree must be scanned and folded at most once per NameFolding mode.
    assert_eq!(resolver.folded_builds, 22);
    eprintln!(
        "benchmark_restore_500_folded_paths_deep_wide_tree (APFS, 500 paths): {:?} (folded_builds={})",
        elapsed, resolver.folded_builds
    );
}

#[test]
fn deduplicates_identical_requested_paths_before_resolution() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let source = tree(&store, &[b"Dir/Alpha.txt", b"Dir/Beta.txt"]);
    let current = tree(&store, &[b"Dir/Alpha.txt", b"Dir/Beta.txt"]);
    let mut cache = TreeCache::new(&store);
    let mut resolver = RestoreResolver::new();
    let paths = vec![
        b"dir/alpha.txt".to_vec(),
        b"dir/beta.txt".to_vec(),
        b"dir/alpha.txt".to_vec(),
        b"dir/beta.txt".to_vec(),
        b"dir/alpha.txt".to_vec(),
    ];

    let resolved =
        resolve_restore_paths(&mut resolver, &mut cache, &current, &source, &paths, NTFS).unwrap();
    assert_eq!(
        resolved,
        vec![b"Dir/Alpha.txt".to_vec(), b"Dir/Beta.txt".to_vec()]
    );
    // Only 2 distinct paths were resolved (not 5), and each of the 2 shared trees
    // (root and Dir) was folded once.
    assert_eq!(resolver.folded_builds, 2);
}

#[test]
fn deep_path_resolution_is_linear_in_depth_without_root_restarts() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let depth = 20usize;
    let mut prefix = String::new();
    for d in 0..depth {
        prefix.push_str(&format!("Dir{d:02}/"));
    }
    let target_path = format!("{prefix}Leaf.txt").into_bytes();
    let sibling_path = format!("{prefix}Keep.txt").into_bytes();
    let source = tree(&store, &[&target_path, &sibling_path]);
    let current = tree(&store, &[&sibling_path]);

    let requested = target_path.to_ascii_lowercase();
    let mut cache = TreeCache::new(&store);
    let mut resolver = RestoreResolver::new();
    let resolved = resolver
        .resolve_restore_path(&mut cache, &current, &source, &requested, NTFS)
        .unwrap();
    assert_eq!(resolved, target_path);

    // With D = 20 ancestor dirs + 1 leaf = 21 components:
    // - Incremental frontier checks at most 1 dir per tree per component = 2 * 21 = 42.
    //   An O(D^2) root-restarting implementation would perform ~2 * D*(D+1)/2 = 420+ checks.
    assert!(
        resolver.sibling_dir_checks <= 2 * (depth + 1),
        "expected linear sibling checks <= {}, got {}",
        2 * (depth + 1),
        resolver.sibling_dir_checks
    );
    // - Single top-down ancestor clash walk checks at most D = 20 dirs.
    //   An O(D^2) root-restarting implementation would perform D*(D+1)/2 = 210 checks.
    assert!(
        resolver.ancestor_dir_checks <= depth,
        "expected linear ancestor checks <= {}, got {}",
        depth,
        resolver.ancestor_dir_checks
    );
}
