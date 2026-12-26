use pqvcs_cli_engine::diff_search::path_matches_filter;
use pqvcs_cli_engine::diff_search::DiffFilter;
use pqvcs_cli_engine::diff_search::MAX_DIFF_SEARCH_BLOB_BYTES;
use pqvcs_cli_engine::wc::tree::TreeCache;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use std::collections::HashMap;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{ChangeId, Tree, TreeEntry};
use pqvcs_kernel::store::MemoryStore;

fn store_tree(store: &MemoryStore, files: &[(&[u8], &[u8])]) -> ObjectId {
    let mut entries = Vec::with_capacity(files.len());
    let params = ChunkerParams::default();
    for (name, content) in files {
        let blob_id = store_file(store, HashAlgorithm::Sha384, content, &params).unwrap();
        entries.push(TreeEntry {
            name: (*name).to_vec(),
            kind: EntryKind::File,
            target: blob_id,
        });
    }
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn store_change(store: &MemoryStore, parents: Vec<ObjectId>, tree: ObjectId) -> (ObjectId, Change) {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: vec![],
        tree,
        description: b"test".to_vec(),
        time: 1_000,
    };
    let id = store.put(&change.encode().unwrap()).unwrap();
    (id, change)
}

#[test]
fn pickaxe_detects_added_deleted_and_changed_counts_but_skips_unchanged() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let t_root = store_tree(&store, &[(b"a.rs", b"fn verify_legacy_token() {}\n")]);
    let (r0_id, r0) = store_change(&store, vec![], t_root);

    // Unchanged occurrence count (moved/edited surrounding text, still 1 occurrence).
    let t_same = store_tree(
        &store,
        &[(b"a.rs", b"// moved\nfn verify_legacy_token() { return; }\n")],
    );
    let (r1_id, r1) = store_change(&store, vec![r0_id.clone()], t_same);

    // Deleted file removes the occurrence.
    let t_del = store_tree(&store, &[]);
    let (_, r2) = store_change(&store, vec![r1_id.clone()], t_del);

    let filter = DiffFilter::compile(Some("verify_legacy_token"), None)
        .unwrap()
        .unwrap();
    let mut changes = HashMap::new();
    changes.insert(r0_id, r0.clone());
    changes.insert(r1_id, r1.clone());
    let mut tree_cache = TreeCache::new(&store);

    assert!(filter
        .matches_revision(&store, &r0, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(!filter
        .matches_revision(&store, &r1, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(filter
        .matches_revision(&store, &r2, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
}

#[test]
fn regex_matches_inserted_or_deleted_lines_only() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let t0 = store_tree(&store, &[(b"lib.rs", b"keep_line\nold_unsafe {\n}\n")]);
    let (r0_id, r0) = store_change(&store, vec![], t0);

    // Only edits an unrelated line; `old_unsafe {` is unchanged context.
    let t1 = store_tree(&store, &[(b"lib.rs", b"keep_line_v2\nold_unsafe {\n}\n")]);
    let (r1_id, r1) = store_change(&store, vec![r0_id.clone()], t1);

    // Deletes `old_unsafe {`.
    let t2 = store_tree(&store, &[(b"lib.rs", b"keep_line_v2\n}\n")]);
    let (_, r2) = store_change(&store, vec![r1_id.clone()], t2);

    let filter = DiffFilter::from_regex(r"unsafe\s*\{").unwrap();
    let mut changes = HashMap::new();
    changes.insert(r0_id, r0.clone());
    changes.insert(r1_id, r1.clone());
    let mut tree_cache = TreeCache::new(&store);

    assert!(filter
        .matches_revision(&store, &r0, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(!filter
        .matches_revision(&store, &r1, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(filter
        .matches_revision(&store, &r2, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
}

#[test]
fn skips_binary_and_oversized_blobs_without_false_matches() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let binary_payload = b"\x89PNG\r\n\x1a\n\x00needle_in_binary\n";
    let mut oversized = vec![b'a'; MAX_DIFF_SEARCH_BLOB_BYTES + 64];
    oversized.extend_from_slice(b"\nneedle_in_oversized\n");

    let t_bin = store_tree(&store, &[(b"img.png", binary_payload)]);
    let (_, r_bin) = store_change(&store, vec![], t_bin);

    let t_big = store_tree(&store, &[(b"big.txt", &oversized)]);
    let (_, r_big) = store_change(&store, vec![], t_big);

    let pickaxe = DiffFilter::compile(Some("needle_in_"), None)
        .unwrap()
        .unwrap();
    let regex = DiffFilter::from_regex("needle_in_").unwrap();
    let mut changes = HashMap::new();
    let mut tree_cache = TreeCache::new(&store);

    assert!(!pickaxe
        .matches_revision(&store, &r_bin, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(!regex
        .matches_revision(&store, &r_bin, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(!pickaxe
        .matches_revision(&store, &r_big, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
    assert!(!regex
        .matches_revision(&store, &r_big, &mut changes, &mut tree_cache, &[], false)
        .unwrap());
}

#[test]
fn path_filter_matches_exact_file_and_directory_prefix_only() {
    let filter = vec![b"src".to_vec()];
    assert!(path_matches_filter(b"src", &filter, false));
    assert!(path_matches_filter(b"src/lib.rs", &filter, false));
    assert!(path_matches_filter(b"src/a/b.rs", &filter, false));
    assert!(!path_matches_filter(b"src_other/lib.rs", &filter, false));
    assert!(path_matches_filter(b"any/path.rs", &[], false));
}

#[test]
fn path_filter_respects_case_insensitive_flag() {
    let filter = vec![b"docs".to_vec(), b"readme.md".to_vec()];
    assert!(!path_matches_filter(b"Docs/README.md", &filter, false));
    assert!(path_matches_filter(b"Docs/README.md", &filter, true));
    assert!(path_matches_filter(b"DOCS/readme.md", &filter, true));
    assert!(!path_matches_filter(b"Docs/README.md.bak", &filter, true));

    let dir_filter = vec![b"src".to_vec()];
    assert!(!path_matches_filter(b"SRC/Lib.rs", &dir_filter, false));
    assert!(path_matches_filter(b"SRC/Lib.rs", &dir_filter, true));
    assert!(!path_matches_filter(b"SRC_OTHER/Lib.rs", &dir_filter, true));

    // Verify DiffFilter::matches_revision honors case_insensitive on path filters.
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let t0 = store_tree(&store, &[(b"README.md", b"needle_token\n")]);
    let (_, r0) = store_change(&store, vec![], t0);
    let pickaxe = DiffFilter::compile(Some("needle_token"), None)
        .unwrap()
        .unwrap();
    let mut changes = HashMap::new();
    let mut tree_cache = TreeCache::new(&store);
    let query = vec![vec![b"readme.md".to_vec()]];
    assert!(!pickaxe
        .matches_revision(&store, &r0, &mut changes, &mut tree_cache, &query, false)
        .unwrap());
    assert!(pickaxe
        .matches_revision(&store, &r0, &mut changes, &mut tree_cache, &query, true)
        .unwrap());
}

#[test]
fn invalid_regex_returns_invalid_pattern() {
    let err = DiffFilter::from_regex("[unclosed").unwrap_err();
    assert_eq!(err.stable_kind(), "invalid_pattern");
    let err = DiffFilter::compile(None, Some("(unclosed")).unwrap_err();
    assert_eq!(err.stable_kind(), "invalid_pattern");
}
