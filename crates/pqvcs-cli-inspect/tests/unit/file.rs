use pqvcs_cli_engine::commands::file_search::PatternMatcher;
use pqvcs_cli_engine::wc::tree::TreeCache;
use pqvcs_cli_inspect::commands::file::blame::{self, blame_dag};
use pqvcs_cli_inspect::commands::file::blob_cache::{BlobCache, BLAME_BLOB_CACHE_BUDGET_BYTES};
use pqvcs_cli_inspect::commands::file::{
    matches_any_filter, parse_line_range, search_file_streaming, split_lines,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::HashMap;

#[test]
fn split_lines_handles_empty_lf_crlf_and_no_trailing_newline() {
    assert!(split_lines(b"").is_empty());
    assert_eq!(split_lines(b"\n"), vec![&b""[..]]);
    assert_eq!(split_lines(b"a\nb\n"), vec![&b"a"[..], &b"b"[..]]);
    assert_eq!(split_lines(b"a\r\nb\r\n"), vec![&b"a"[..], &b"b"[..]]);
    assert_eq!(split_lines(b"a\nb"), vec![&b"a"[..], &b"b"[..]]);
}

#[test]
fn parse_line_range_validates_bounds() {
    assert_eq!(parse_line_range("1,5").unwrap(), (1, 5));
    assert_eq!(parse_line_range("3,3").unwrap(), (3, 3));
    assert!(parse_line_range("0,5").is_err());
    assert!(parse_line_range("5,3").is_err());
    assert!(parse_line_range("1").is_err());
    assert!(parse_line_range("a,b").is_err());
}

#[test]
fn path_filter_matches_exact_file_and_directory_prefix() {
    let filters = vec![b"src".to_vec()];
    assert!(matches_any_filter(b"src", &filters));
    assert!(matches_any_filter(b"src/lib.rs", &filters));
    assert!(!matches_any_filter(b"src2/lib.rs", &filters));
    assert!(matches_any_filter(b"anything", &[]));
    assert!(matches_any_filter(b"anything", &[Vec::new()]));
}

#[test]
fn search_file_streaming_skips_chunked_binary_and_matches_across_chunks() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use std::cell::Cell;

    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();

    // 2 MiB binary file with a NUL byte in the leading 8,192 bytes.
    let mut bin = vec![b'a'; 2 << 20];
    bin[100] = 0;
    let bin_id = store_file(&store, HashAlgorithm::Sha384, &bin, &params).unwrap();
    let matcher = PatternMatcher::compile("a", true, false).unwrap();
    let mut matches = Vec::new();
    search_file_streaming(&store, &bin_id, &matcher, |line_no, line| {
        matches.push((line_no, line.to_vec()));
    })
    .unwrap();
    assert!(matches.is_empty());
    assert_eq!(
        store.gets.get(),
        2,
        "binary search should fetch only manifest + first chunk"
    );

    // >1 MiB text file with CRLF lines spanning chunk boundaries.
    let mut text = Vec::new();
    for i in 0..100_000usize {
        let line = format!("line-{i:06}-payload\r\n");
        text.extend_from_slice(line.as_bytes());
    }
    assert!(text.len() > (1 << 20));
    let text_id = store_file(&store, HashAlgorithm::Sha384, &text, &params).unwrap();
    let needle = PatternMatcher::compile("line-050000", true, false).unwrap();
    let mut text_matches = Vec::new();
    search_file_streaming(&store, &text_id, &needle, |line_no, line| {
        text_matches.push((line_no, line.to_vec()));
    })
    .unwrap();
    assert_eq!(text_matches.len(), 1);
    assert_eq!(text_matches[0].0, 50_001);
    assert_eq!(text_matches[0].1, b"line-050000-payload");
}

#[test]
fn blob_cache_evicts_lru_within_byte_budget_and_supports_two_active_handles() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use std::cell::Cell;

    struct CountingStore {
        inner: MemoryStore,
        gets: Cell<usize>,
    }

    impl ObjectStore for CountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.set(self.gets.get() + 1);
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = CountingStore {
        inner: MemoryStore::new(HashAlgorithm::Sha384),
        gets: Cell::new(0),
    };
    let params = ChunkerParams::default();
    let a_id = store_file(&store, HashAlgorithm::Sha384, &[b'a'; 64], &params).unwrap();
    let b_id = store_file(&store, HashAlgorithm::Sha384, &[b'b'; 64], &params).unwrap();
    let c_id = store_file(&store, HashAlgorithm::Sha384, &[b'c'; 64], &params).unwrap();

    // Budget fits two 64-byte blobs (128 bytes total).
    let mut cache = BlobCache::new(128);
    let a = cache.get_or_load(&store, &a_id).unwrap();
    let b = cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(a.len(), 64);
    assert_eq!(b.len(), 64);
    assert_eq!(cache.total_bytes, 128);
    assert_eq!(store.gets.get(), 2);

    // Refresh `a` so `b` is least recently used.
    let _ = cache.get_or_load(&store, &a_id).unwrap();
    assert_eq!(store.gets.get(), 2);

    // Loading `c` evicts `b` while keeping `a` cached; caller still holds `b`.
    let c = cache.get_or_load(&store, &c_id).unwrap();
    assert_eq!(c.len(), 64);
    assert_eq!(b[0], b'b');
    assert_eq!(cache.total_bytes, 128);
    assert_eq!(store.gets.get(), 3);

    // `a` is a hit; `b` was evicted so reloading it hits the store.
    let _ = cache.get_or_load(&store, &a_id).unwrap();
    assert_eq!(store.gets.get(), 3);
    let _ = cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(store.gets.get(), 4);

    // Even when two blobs each exceed the budget, the caller can hold both Rc handles simultaneously.
    let mut tiny_cache = BlobCache::new(32);
    let h1 = tiny_cache.get_or_load(&store, &a_id).unwrap();
    let h2 = tiny_cache.get_or_load(&store, &b_id).unwrap();
    assert_eq!(h1[0], b'a');
    assert_eq!(h2[0], b'b');
    assert_eq!(tiny_cache.entries.len(), 1);
    assert_eq!(tiny_cache.total_bytes, 64);
}

mod dag_tests {
    use super::*;
    use std::cell::RefCell;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::{ChangeId, TreeEntry as KernelTreeEntry};
    use pqvcs_kernel::store::MemoryStore;

    struct PerObjectCountingStore {
        inner: MemoryStore,
        gets: RefCell<HashMap<ObjectId, usize>>,
    }

    impl PerObjectCountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(HashAlgorithm::Sha384),
                gets: RefCell::new(HashMap::new()),
            }
        }

        fn count(&self, id: &ObjectId) -> usize {
            self.gets.borrow().get(id).copied().unwrap_or(0)
        }
    }

    impl ObjectStore for PerObjectCountingStore {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    fn put_blob(store: &PerObjectCountingStore, content: &[u8]) -> ObjectId {
        store_file(
            store,
            HashAlgorithm::Sha384,
            content,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn put_tree(
        store: &PerObjectCountingStore,
        entries: &[(&[u8], EntryKind, &ObjectId)],
    ) -> ObjectId {
        let mut tree_entries: Vec<KernelTreeEntry> = entries
            .iter()
            .map(|(name, kind, target)| KernelTreeEntry {
                name: name.to_vec(),
                kind: *kind,
                target: (*target).clone(),
            })
            .collect();
        tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Tree::new(tree_entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    }

    fn put_change(
        store: &PerObjectCountingStore,
        id_byte: u8,
        parents: &[&ObjectId],
        tree: &ObjectId,
        time: u64,
    ) -> ObjectId {
        let change = Change {
            id: ChangeId([id_byte; 16]),
            parents: parents.iter().map(|p| (*p).clone()).collect(),
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: format!("rev-{id_byte}").into_bytes(),
            time,
        };
        store.put(&change.encode().unwrap()).unwrap()
    }

    #[test]
    fn blame_dag_early_exit_does_not_load_ancestors_beyond_attributing_commit() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"a".to_vec(), b"b".to_vec(), b"target.txt".to_vec()];

        let mut revs = Vec::new();
        let mut prev_rev: Option<ObjectId> = None;
        for i in 0u8..12 {
            let content = if i == 11 {
                b"tip rewritten line 1\nline 2\n".to_vec()
            } else {
                format!("old line 1 at {i}\nline 2\n").into_bytes()
            };
            let blob = put_blob(&store, &content);
            let leaf = put_tree(&store, &[(b"target.txt", EntryKind::File, &blob)]);
            let mid = put_tree(&store, &[(b"b", EntryKind::Directory, &leaf)]);
            let root = put_tree(&store, &[(b"a", EntryKind::Directory, &mid)]);
            let parents: Vec<&ObjectId> = prev_rev.iter().collect();
            let rev = put_change(&store, i + 1, &parents, &root, 1_000 + u64::from(i) * 10);
            prev_rev = Some(rev.clone());
            revs.push(rev);
        }

        let tip = revs.last().unwrap();
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            tip,
            blame::BlamePath {
                names: &names,
                case_insensitive: false,
            },
            0..1,
        )
        .unwrap();

        assert_eq!(blamed, vec![Some(tip.clone())]);
        // Only tip (rev 11) and its direct parent (rev 10) should be loaded.
        assert_eq!(store.count(&revs[11]), 1);
        assert_eq!(store.count(&revs[10]), 1);
        for older in &revs[..10] {
            assert_eq!(
                store.count(older),
                0,
                "ancestor before attributing commit's parent must not be read"
            );
        }
    }

    #[test]
    fn blame_dag_reads_each_visited_change_and_unchanged_tree_at_most_once() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"dir".to_vec(), b"sub".to_vec(), b"target.txt".to_vec()];

        // Commit 1 introduces target.txt under dir/sub/target.txt.
        let b1 = put_blob(&store, b"line one\nline two\n");
        let shared_sub = put_tree(&store, &[(b"target.txt", EntryKind::File, &b1)]);
        let shared_dir = put_tree(&store, &[(b"sub", EntryKind::Directory, &shared_sub)]);
        let root1 = put_tree(&store, &[(b"dir", EntryKind::Directory, &shared_dir)]);
        let r1 = put_change(&store, 1, &[], &root1, 1_000);

        // Commits 2..=6 touch an unrelated root file while reusing `shared_dir` and `shared_sub`.
        let mut revs = vec![r1.clone()];
        let mut roots = vec![root1.clone()];
        for i in 2u8..=6 {
            let other_blob = put_blob(&store, format!("other {i}\n").as_bytes());
            let root = put_tree(
                &store,
                &[
                    (b"dir", EntryKind::Directory, &shared_dir),
                    (b"other.txt", EntryKind::File, &other_blob),
                ],
            );
            let parent = revs.last().unwrap();
            let rev = put_change(&store, i, &[parent], &root, 1_000 + u64::from(i) * 10);
            revs.push(rev);
            roots.push(root);
        }

        let tip = revs.last().unwrap();
        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            tip,
            blame::BlamePath {
                names: &names,
                case_insensitive: false,
            },
            0..2,
        )
        .unwrap();

        assert_eq!(blamed, vec![Some(r1.clone()), Some(r1.clone())]);

        // Every visited Change and root Tree is read at most once.
        for rev in &revs {
            assert_eq!(store.count(rev), 1, "visited Change read more than once");
        }
        for root in &roots {
            assert_eq!(store.count(root), 1, "root Tree read more than once");
        }
        // Unchanged intermediate trees shared across all 6 commits are each read exactly once.
        assert_eq!(store.count(&shared_dir), 1);
        assert_eq!(store.count(&shared_sub), 1);
    }

    #[test]
    fn blame_dag_handles_diamond_merge_with_reversed_timestamps() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"merged.txt".to_vec()];

        // Skewed/reversed timestamps:
        //   r_root (t=900) -> r_base (t=800)
        //   r_base -> r_a (t=100), r_b (t=400)
        //   r_merge (t=500) has parents [r_a, r_b]
        //
        // Because r_b (400) > r_a (100), r_b pops first and forwards to r_base (800).
        // Because r_base (800) > r_a (100), r_base pops BEFORE r_a!
        // Later r_a pops and forwards new lines to r_base, which must be re-enqueued
        // and process only those newly arrived lines.
        let root_blob = put_blob(&store, b"from root A\nfrom root B\n");
        let root_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &root_blob)]);
        let r_root = put_change(&store, 1, &[], &root_tree, 900);

        let base_blob = put_blob(&store, b"from root A\nfrom base\nfrom root B\n");
        let base_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &base_blob)]);
        let r_base = put_change(&store, 2, &[&r_root], &base_tree, 800);

        let a_blob = put_blob(&store, b"from root A\nfrom branch A\nfrom base\n");
        let a_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &a_blob)]);
        let r_a = put_change(&store, 3, &[&r_base], &a_tree, 100);

        let b_blob = put_blob(&store, b"from base\nfrom branch B\nfrom root B\n");
        let b_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &b_blob)]);
        let r_b = put_change(&store, 4, &[&r_base], &b_tree, 400);

        let m_blob = put_blob(
            &store,
            b"from root A\nfrom branch A\nfrom base\nfrom branch B\nfrom root B\nfrom merge\n",
        );
        let m_tree = put_tree(&store, &[(b"merged.txt", EntryKind::File, &m_blob)]);
        let r_merge = put_change(&store, 5, &[&r_a, &r_b], &m_tree, 500);

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r_merge,
            blame::BlamePath {
                names: &names,
                case_insensitive: false,
            },
            0..6,
        )
        .unwrap();

        assert_eq!(
            blamed,
            vec![
                Some(r_root.clone()),
                Some(r_a.clone()),
                Some(r_base.clone()),
                Some(r_b.clone()),
                Some(r_root.clone()),
                Some(r_merge.clone()),
            ]
        );
        // Even though r_base was popped twice, its Change and Tree were read only once.
        assert_eq!(store.count(&r_base), 1);
        assert_eq!(store.count(&base_tree), 1);
        assert_eq!(store.count(&r_root), 1);
    }

    #[test]
    fn blame_dag_terminates_on_revision_cycle_and_falls_back_to_target_rev() {
        let store = PerObjectCountingStore::new();
        let names = vec![b"cycle.txt".to_vec()];

        let blob = put_blob(&store, b"cyclic line\n");
        let tree = put_tree(&store, &[(b"cycle.txt", EntryKind::File, &blob)]);

        // Construct a synthetic 2-cycle via a custom store overlay where r1 -> r2 -> r1.
        let r1_placeholder = put_change(&store, 1, &[], &tree, 100);
        let r2 = put_change(&store, 2, &[&r1_placeholder], &tree, 200);
        let r1_cyclic = Change {
            id: ChangeId([1; 16]),
            parents: vec![r2.clone()],
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: b"cyclic".to_vec(),
            time: 100,
        };
        let r1_cyclic_bytes = r1_cyclic.encode().unwrap();

        struct CyclicStore<'a> {
            inner: &'a PerObjectCountingStore,
            override_id: ObjectId,
            override_bytes: Vec<u8>,
        }

        impl ObjectStore for CyclicStore<'_> {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }
            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                if id == &self.override_id {
                    Ok(self.override_bytes.clone())
                } else {
                    self.inner.get(id)
                }
            }
            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let cyclic_store = CyclicStore {
            inner: &store,
            override_id: r1_placeholder.clone(),
            override_bytes: r1_cyclic_bytes,
        };

        let mut change_cache = HashMap::new();
        let mut tree_cache = TreeCache::new(&cyclic_store);
        let mut blob_cache = BlobCache::new(BLAME_BLOB_CACHE_BUDGET_BYTES);

        let blamed = blame_dag(
            &cyclic_store,
            &mut change_cache,
            &mut tree_cache,
            &mut blob_cache,
            &r2,
            blame::BlamePath {
                names: &names,
                case_insensitive: false,
            },
            0..1,
        )
        .unwrap();

        assert_eq!(blamed, vec![Some(r2)]);
    }
}
