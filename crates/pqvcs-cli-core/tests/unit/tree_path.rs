use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::tree_path::{
    lookup_cached, lookup_in_store, path_matches_prefix, path_matches_prefix_components,
    repo_names, resolve_path_filter,
};
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry as KernelTreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

fn names(root: &str, cwd: &str, path: &str) -> Result<Vec<String>, CliError> {
    repo_names(Path::new(root), Path::new(cwd), Path::new(path), false).map(|v| {
        v.into_iter()
            .map(|n| String::from_utf8(n).unwrap())
            .collect()
    })
}

#[test]
fn paths_are_read_from_the_current_directory() {
    let root = std::env::temp_dir().join("ord-who-root");
    let sub = root.join("sub");
    let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
    assert_eq!(names(root, sub, "a/b").unwrap(), ["sub", "a", "b"]);
    assert_eq!(names(root, sub, "../a").unwrap(), ["a"]);
    assert_eq!(names(root, sub, "./a/../b").unwrap(), ["sub", "b"]);
    assert_eq!(names(root, root, ".").unwrap(), Vec::<String>::new());
    assert_eq!(names(root, sub, "..").unwrap(), Vec::<String>::new());
    assert_eq!(names(root, root, "x/").unwrap(), ["x"]);
}

#[test]
fn paths_outside_the_root_are_errors() {
    let root = std::env::temp_dir().join("ord-who-root");
    let sub = root.join("sub");
    let (root, sub) = (root.to_str().unwrap(), sub.to_str().unwrap());
    assert!(names(root, sub, "../..").is_err());
    assert!(names(root, root, "../x").is_err());
    let sibling = format!("{root}-other");
    assert!(names(root, root, &sibling).is_err());
}

#[test]
fn repo_names_respects_case_insensitive_and_rejects_escape() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("TreeRoot");
    std::fs::create_dir(&repo_root).unwrap();

    let other_case_root = base.join("treeroot");
    let other_case_file = other_case_root.join("dir").join("file.rs");
    let same_dir = std::fs::canonicalize(&other_case_root)
        .ok()
        .zip(std::fs::canonicalize(&repo_root).ok())
        .is_some_and(|(a, b)| a == b);

    if same_dir {
        let got = repo_names(&repo_root, &repo_root, &other_case_file, true).unwrap();
        assert_eq!(got, vec![b"dir".to_vec(), b"file.rs".to_vec()]);
        assert!(repo_names(&repo_root, &repo_root, &other_case_file, false).is_err());
        let escaped = other_case_root.join("..").join("outside.rs");
        assert!(repo_names(&repo_root, &repo_root, &escaped, true).is_err());
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert!(repo_names(&repo_root, &repo_root, &other_case_file, true).is_err());
    }

    let sibling = base.join("TreeRoot-other").join("file.rs");
    assert!(repo_names(&repo_root, &repo_root, &sibling, true).is_err());
}

#[test]
fn lookup_cached_reuses_trees_and_preserves_error_rules() {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry as KernelTreeEntry;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    struct CountingStore {
        inner: MemoryStore,
        raw: RefCell<HashMap<ObjectId, Vec<u8>>>,
        gets: RefCell<HashMap<ObjectId, usize>>,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                raw: RefCell::new(HashMap::new()),
                gets: RefCell::new(HashMap::new()),
            }
        }

        fn put_raw(&self, bytes: Vec<u8>) -> ObjectId {
            let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &bytes);
            self.raw.borrow_mut().insert(id.clone(), bytes);
            id
        }

        fn count(&self, id: &ObjectId) -> usize {
            self.gets.borrow().get(id).copied().unwrap_or(0)
        }
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
            if let Some(bytes) = self.raw.borrow().get(id) {
                return Ok(bytes.clone());
            }
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            Ok(self.raw.borrow().contains_key(id) || self.inner.contains(id)?)
        }
    }

    let store = CountingStore::new();
    let blob = store
        .put(
            &Blob {
                content: b"hi".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let leaf_tree = Tree::new(vec![KernelTreeEntry {
        name: b"target.txt".to_vec(),
        kind: EntryKind::File,
        target: blob.clone(),
    }])
    .unwrap();
    let leaf_id = store.put(&leaf_tree.encode().unwrap()).unwrap();
    let mid_tree = Tree::new(vec![KernelTreeEntry {
        name: b"sub".to_vec(),
        kind: EntryKind::Directory,
        target: leaf_id.clone(),
    }])
    .unwrap();
    let mid_id = store.put(&mid_tree.encode().unwrap()).unwrap();
    let root1 = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: mid_id.clone(),
    }])
    .unwrap();
    let root1_id = store.put(&root1.encode().unwrap()).unwrap();
    let other_blob = store
        .put(
            &Blob {
                content: b"x".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root2 = Tree::new(vec![
        KernelTreeEntry {
            name: b"dir".to_vec(),
            kind: EntryKind::Directory,
            target: mid_id.clone(),
        },
        KernelTreeEntry {
            name: b"other.txt".to_vec(),
            kind: EntryKind::File,
            target: other_blob.clone(),
        },
    ])
    .unwrap();
    let root2_id = store.put(&root2.encode().unwrap()).unwrap();

    let names = vec![b"dir".to_vec(), b"sub".to_vec(), b"target.txt".to_vec()];
    let mut cache = TreeCache::new(&store);

    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &names, false).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &root2_id, &names, false).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &names, false).unwrap(),
        Some((EntryKind::File, blob.clone()))
    );
    // Empty path returns root without reading store.
    assert_eq!(
        lookup_cached(&mut cache, &root1_id, &[], false).unwrap(),
        Some((EntryKind::Directory, root1_id.clone()))
    );
    // Shared intermediate trees and roots are each read at most once.
    assert_eq!(store.count(&root1_id), 1);
    assert_eq!(store.count(&root2_id), 1);
    assert_eq!(store.count(&mid_id), 1);
    assert_eq!(store.count(&leaf_id), 1);

    // Non-tree root returns decode error (matching lookup_in_store).
    assert!(lookup_in_store(&store, &blob, &names, false).is_err());
    assert!(lookup_cached(&mut cache, &blob, &names, false).is_err());

    // Non-tree non-root target returns Ok(None) (matching lookup_in_store).
    let mismatch_root = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: blob.clone(),
    }])
    .unwrap();
    let mismatch_root_id = store.put(&mismatch_root.encode().unwrap()).unwrap();
    assert_eq!(
        lookup_in_store(&store, &mismatch_root_id, &names, false).unwrap(),
        None
    );
    assert_eq!(
        lookup_cached(&mut cache, &mismatch_root_id, &names, false).unwrap(),
        None
    );

    // Damaged tree-tagged non-root target returns decode error (matching lookup_in_store).
    let mut damaged_tree = Tree::TAG.name().as_bytes().to_vec();
    damaged_tree.push(0);
    damaged_tree.extend_from_slice(b"not-a-valid-tree");
    let damaged_id = store.put_raw(damaged_tree);
    let damaged_root = Tree::new(vec![KernelTreeEntry {
        name: b"dir".to_vec(),
        kind: EntryKind::Directory,
        target: damaged_id,
    }])
    .unwrap();
    let damaged_root_id = store.put(&damaged_root.encode().unwrap()).unwrap();
    assert!(lookup_in_store(&store, &damaged_root_id, &names, false).is_err());
    assert!(lookup_cached(&mut cache, &damaged_root_id, &names, false).is_err());
}

#[test]
fn lookup_case_aware_exact_folded_ambiguous_and_strict() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_blob = |bytes: &[u8]| {
        store
            .put(
                &Blob {
                    content: bytes.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let put_tree = |entries: Vec<KernelTreeEntry>| {
        let tree = Tree::new(entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    };

    let upper_blob = put_blob(b"UPPER");
    let mixed_blob = put_blob(b"Mixed");
    let nested_blob = put_blob(b"nested");
    let unicode_blob = put_blob(b"cafe");

    // Single-entry tree for unambiguous case-folded lookup (nested + Unicode).
    let sub_id = put_tree(vec![
        KernelTreeEntry {
            name: b"README.md".to_vec(),
            kind: EntryKind::File,
            target: nested_blob.clone(),
        },
        KernelTreeEntry {
            name: "Caf\u{00e9}.txt".as_bytes().to_vec(),
            kind: EntryKind::File,
            target: unicode_blob.clone(),
        },
    ]);
    let single_root = put_tree(vec![KernelTreeEntry {
        name: b"Docs".to_vec(),
        kind: EntryKind::Directory,
        target: sub_id,
    }]);

    let mut cache = TreeCache::new(&store);
    let folded_path = vec![b"docs".to_vec(), b"readme.md".to_vec()];
    // Strict mode misses case variants.
    assert_eq!(
        lookup_in_store(&store, &single_root, &folded_path, false).unwrap(),
        None
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &folded_path, false).unwrap(),
        None
    );
    // Case-insensitive mode resolves unambiguous folded components.
    assert_eq!(
        lookup_in_store(&store, &single_root, &folded_path, true).unwrap(),
        Some((EntryKind::File, nested_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &folded_path, true).unwrap(),
        Some((EntryKind::File, nested_blob))
    );
    // Unicode simple-uppercase folding via fold_key.
    let unicode_query = vec![b"DOCS".to_vec(), "CAF\u{00c9}.TXT".as_bytes().to_vec()];
    assert_eq!(
        lookup_in_store(&store, &single_root, &unicode_query, true).unwrap(),
        Some((EntryKind::File, unicode_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &single_root, &unicode_query, true).unwrap(),
        Some((EntryKind::File, unicode_blob))
    );
    // Missing path still returns Ok(None).
    assert_eq!(
        lookup_in_store(&store, &single_root, &[b"missing.txt".to_vec()], true).unwrap(),
        None
    );

    // Colliding siblings: README.md and Readme.md in the same directory.
    let colliding_root = put_tree(vec![
        KernelTreeEntry {
            name: b"README.md".to_vec(),
            kind: EntryKind::File,
            target: upper_blob.clone(),
        },
        KernelTreeEntry {
            name: b"Readme.md".to_vec(),
            kind: EntryKind::File,
            target: mixed_blob.clone(),
        },
    ]);

    // Exact byte match is preferred even when case_insensitive is true.
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"README.md".to_vec()], true).unwrap(),
        Some((EntryKind::File, upper_blob.clone()))
    );
    assert_eq!(
        lookup_cached(&mut cache, &colliding_root, &[b"Readme.md".to_vec()], true).unwrap(),
        Some((EntryKind::File, mixed_blob))
    );

    // Non-exact query colliding with two siblings returns InvalidParams.
    let err = lookup_in_store(&store, &colliding_root, &[b"readme.md".to_vec()], true).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );
    let err =
        lookup_cached(&mut cache, &colliding_root, &[b"readme.md".to_vec()], true).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );

    // Strict mode returns Ok(None) for non-exact query and exact match for exact spelling.
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"readme.md".to_vec()], false).unwrap(),
        None
    );
    assert_eq!(
        lookup_in_store(&store, &colliding_root, &[b"README.md".to_vec()], false).unwrap(),
        Some((EntryKind::File, upper_blob))
    );
}

#[test]
fn path_prefix_and_resolve_filter_respect_case_mode_and_ambiguity() {
    assert!(path_matches_prefix(b"Src/Lib.rs", b"src", true));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"src/lib.rs", true));
    assert!(!path_matches_prefix(b"Src_other/Lib.rs", b"src", true));
    assert!(!path_matches_prefix(b"Src/Lib.rs", b"src", false));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"Src", false));
    assert!(path_matches_prefix(b"Src/Lib.rs", b"", false));

    let filter = vec![b"src".to_vec(), b"lib.rs".to_vec()];
    assert!(path_matches_prefix_components(b"Src/Lib.rs", &filter, true));
    assert!(!path_matches_prefix_components(
        b"Src/Lib.rs",
        &filter,
        false
    ));
    assert!(path_matches_prefix_components(
        b"src/lib.rs",
        &filter,
        false
    ));
    assert!(!path_matches_prefix_components(
        b"Src/Lib.rs.bak",
        &filter,
        true
    ));

    let paths: Vec<&[u8]> = vec![b"Docs/README.md", b"Docs/Readme.md", b"Src/Main.rs"];
    // Exact match wins over folded sibling.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"Docs/README.md", true).unwrap(),
        Some(b"Docs/README.md".to_vec())
    );
    // Unambiguous folded match resolves to canonical spelling.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"src/main.rs", true).unwrap(),
        Some(b"Src/Main.rs".to_vec())
    );
    // Ambiguous folded match returns InvalidParams.
    let err = resolve_path_filter(paths.iter().copied(), b"docs/readme.md", true).unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "expected InvalidParams, got {err:?}"
    );
    // Strict mode misses case variants.
    assert_eq!(
        resolve_path_filter(paths.iter().copied(), b"src/main.rs", false).unwrap(),
        None
    );
}

#[cfg(windows)]
#[test]
fn repo_names_accepts_windows_verbatim_and_flipped_drive_prefixes() {
    let f = pqvcs_cli_core::ops::test_support::fixture();
    let canon = std::fs::canonicalize(f.repo.root()).unwrap();
    let canon_str = canon.to_str().unwrap();
    let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
    let plain_root = PathBuf::from(plain_str);
    let verbatim_root = PathBuf::from(format!(r"\\?\{plain_str}"));

    let target = verbatim_root.join("src").join("lib.rs");
    let got = repo_names(&plain_root, &plain_root, &target, false).unwrap();
    assert_eq!(got, vec![b"src".to_vec(), b"lib.rs".to_vec()]);

    let mut chars = plain_str.chars();
    if let Some(drive) = chars.next() {
        let flipped = if drive.is_ascii_uppercase() {
            drive.to_ascii_lowercase()
        } else {
            drive.to_ascii_uppercase()
        };
        let rest: String = chars.collect();
        let flipped_target = PathBuf::from(format!("{flipped}{rest}"))
            .join("src")
            .join("lib.rs");
        let got = repo_names(&plain_root, &plain_root, &flipped_target, false).unwrap();
        assert_eq!(got, vec![b"src".to_vec(), b"lib.rs".to_vec()]);

        let escaped = PathBuf::from(format!(r"\\?\{flipped}{rest}"))
            .join("..")
            .join("escape.rs");
        assert!(repo_names(&plain_root, &plain_root, &escaped, true).is_err());
    }
}
