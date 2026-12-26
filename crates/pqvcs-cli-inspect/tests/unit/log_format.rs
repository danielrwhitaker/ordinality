use std::collections::HashMap;
use std::time::Instant;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};

use pqvcs_cli_inspect::commands::log::format::collect_conflicts;

/// Synthetic benchmark for `collect_conflicts` across 100 revisions over
/// a hierarchical repository with 1,000 leaf directories (10 × 10 × 10)
/// and 10,000 files (1 changed file per revision).
///
/// Run with:
/// `CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test -p pqvcs-cli --lib commands::log::format::tests::bench_collect_conflicts_100_revs_1000_dirs_10000_files -- --ignored --nocapture`
#[test]
#[ignore]
fn bench_collect_conflicts_100_revs_1000_dirs_10000_files() {
    const TOP_DIRS: usize = 10;
    const MID_DIRS: usize = 10;
    const LEAF_DIRS: usize = 10;
    const FILES_PER_DIR: usize = 10;
    const NUM_REVS: usize = 100;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_tree = |entries: Vec<TreeEntry>| -> ObjectId {
        let tree = Tree::new(entries).unwrap();
        store.put(&tree.encode().unwrap()).unwrap()
    };

    let mut leaf_entries: Vec<Vec<Vec<Vec<TreeEntry>>>> = Vec::with_capacity(TOP_DIRS);
    let mut mid_entries: Vec<Vec<Vec<TreeEntry>>> = Vec::with_capacity(TOP_DIRS);
    let mut top_entries: Vec<Vec<TreeEntry>> = Vec::with_capacity(TOP_DIRS);
    let mut root_entries: Vec<TreeEntry> = Vec::with_capacity(TOP_DIRS);

    for t in 0..TOP_DIRS {
        let mut t_leaves = Vec::with_capacity(MID_DIRS);
        let mut t_mids = Vec::with_capacity(MID_DIRS);
        let mut t_entries = Vec::with_capacity(MID_DIRS);
        for m in 0..MID_DIRS {
            let mut m_leaves = Vec::with_capacity(LEAF_DIRS);
            let mut m_entries = Vec::with_capacity(LEAF_DIRS);
            for l in 0..LEAF_DIRS {
                let mut files = Vec::with_capacity(FILES_PER_DIR);
                for f in 0..FILES_PER_DIR {
                    let target = ObjectId::of_encoded(
                        HashAlgorithm::Sha384,
                        format!("blob-{t:02}-{m:02}-{l:02}-{f:02}").as_bytes(),
                    );
                    files.push(TreeEntry {
                        name: format!("file_{f:02}.txt").into_bytes(),
                        kind: EntryKind::File,
                        target,
                    });
                }
                let leaf_id = put_tree(files.clone());
                m_leaves.push(files);
                m_entries.push(TreeEntry {
                    name: format!("leaf_{l:02}").into_bytes(),
                    kind: EntryKind::Directory,
                    target: leaf_id,
                });
            }
            let mid_id = put_tree(m_entries.clone());
            t_leaves.push(m_leaves);
            t_mids.push(m_entries);
            t_entries.push(TreeEntry {
                name: format!("mid_{m:02}").into_bytes(),
                kind: EntryKind::Directory,
                target: mid_id,
            });
        }
        let top_id = put_tree(t_entries.clone());
        leaf_entries.push(t_leaves);
        mid_entries.push(t_mids);
        top_entries.push(t_entries);
        root_entries.push(TreeEntry {
            name: format!("top_{t:02}").into_bytes(),
            kind: EntryKind::Directory,
            target: top_id,
        });
    }

    let mut ordered = Vec::with_capacity(NUM_REVS);
    let mut changes = HashMap::with_capacity(NUM_REVS);

    for rev_idx in 0..NUM_REVS {
        let t = rev_idx % TOP_DIRS;
        let m = (rev_idx / TOP_DIRS) % MID_DIRS;
        let l = (rev_idx / (TOP_DIRS * MID_DIRS)) % LEAF_DIRS;
        let f = rev_idx % FILES_PER_DIR;
        leaf_entries[t][m][l][f].target = ObjectId::of_encoded(
            HashAlgorithm::Sha384,
            format!("blob-rev-{rev_idx:04}").as_bytes(),
        );
        let updated_leaf = put_tree(leaf_entries[t][m][l].clone());
        mid_entries[t][m][l].target = updated_leaf;
        let updated_mid = put_tree(mid_entries[t][m].clone());
        top_entries[t][m].target = updated_mid;
        let updated_top = put_tree(top_entries[t].clone());
        root_entries[t].target = updated_top;
        let root_tree = put_tree(root_entries.clone());

        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: root_tree,
            description: format!("rev {rev_idx}").into_bytes(),
            time: rev_idx as u64,
        };
        let rev_id = store.put(&change.encode().unwrap()).unwrap();
        ordered.push(rev_id.clone());
        changes.insert(rev_id, change);
    }

    let mut samples_ms = Vec::with_capacity(5);
    for _ in 0..5 {
        let mut tree_cache = pqvcs_cli_engine::wc::tree::TreeCache::new(&store);
        let start = Instant::now();
        let result = collect_conflicts(&mut tree_cache, &ordered, &changes);
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(result.len(), NUM_REVS);
        assert!(result.values().all(|&c| !c));
        samples_ms.push(elapsed_ms);
    }
    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let median_ms = samples_ms[samples_ms.len() / 2];
    println!(
        "collect_conflicts (100 revs, 1000 dirs, 10000 files): median={median_ms:.3} ms, samples={samples_ms:.3?}"
    );
}
