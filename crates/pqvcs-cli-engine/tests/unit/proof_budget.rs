use pqvcs_cli_engine::proof::DiffContext;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::proof::{put_blob, put_tree};
#[test]
fn diff_context_rejects_shallow_dag_bombs_on_entries_and_path_bytes() {
    let store = pqvcs_kernel::store::MemoryStore::new(HashAlgorithm::Sha384);
    let b1 = put_blob(&store, b"v1");
    let b2 = put_blob(&store, b"v2");

    // Build a shallow binary DAG where every level has unchanged sibling files
    // plus 2 differing subdirectories, so diff_trees traverses the DAG and hits
    // TreeBudget before reaching PCC_MAX_PATHS (4,096 changed leaves).
    let make_budget_bomb_before_pcc_cap =
        |levels: usize, siblings_per_level: usize, name_prefix: &[u8]| -> (Tree, Tree) {
            let mut old_cur = put_tree(
                &store,
                vec![TreeEntry {
                    name: b"z_leaf".to_vec(),
                    kind: EntryKind::File,
                    target: b1.clone(),
                }],
            );
            let mut new_cur = put_tree(
                &store,
                vec![TreeEntry {
                    name: b"z_leaf".to_vec(),
                    kind: EntryKind::File,
                    target: b2.clone(),
                }],
            );
            for _ in 0..levels {
                let mut old_entries = Vec::with_capacity(siblings_per_level + 2);
                let mut new_entries = Vec::with_capacity(siblings_per_level + 2);
                for i in 0..siblings_per_level {
                    let mut name = name_prefix.to_vec();
                    name.extend_from_slice(format!("s{i:04}").as_bytes());
                    let entry = TreeEntry {
                        name,
                        kind: EntryKind::File,
                        target: b1.clone(),
                    };
                    old_entries.push(entry.clone());
                    new_entries.push(entry);
                }
                let mut dir_a = name_prefix.to_vec();
                dir_a.extend_from_slice(b"za");
                let mut dir_b = name_prefix.to_vec();
                dir_b.extend_from_slice(b"zb");
                old_entries.push(TreeEntry {
                    name: dir_a.clone(),
                    kind: EntryKind::Directory,
                    target: old_cur.clone(),
                });
                old_entries.push(TreeEntry {
                    name: dir_b.clone(),
                    kind: EntryKind::Directory,
                    target: old_cur,
                });
                new_entries.push(TreeEntry {
                    name: dir_a,
                    kind: EntryKind::Directory,
                    target: new_cur.clone(),
                });
                new_entries.push(TreeEntry {
                    name: dir_b,
                    kind: EntryKind::Directory,
                    target: new_cur,
                });
                old_cur = put_tree(&store, old_entries);
                new_cur = put_tree(&store, new_entries);
            }
            (
                Tree::decode(&store.get(&old_cur).unwrap()).unwrap(),
                Tree::decode(&store.get(&new_cur).unwrap()).unwrap(),
            )
        };

    // 1. Entry limit: 11 levels * 2^11 leaves = 2,048 leaves (< PCC_MAX_PATHS 4,096),
    //    with 1,000 unchanged siblings per node -> > 2,000,000 entries visited!
    let (old_entry_bomb, new_entry_bomb) = make_budget_bomb_before_pcc_cap(11, 1000, b"");
    let mut ctx = DiffContext::new(&store);
    let err = ctx
        .diff_trees(&old_entry_bomb, &new_entry_bomb, b"", 0)
        .unwrap_err();
    assert!(
        err.to_string().contains("working-copy tree entry limit"),
        "expected entry limit error, got: {err}"
    );

    // 2. Path byte limit: 10 levels (1,024 leaves < PCC_MAX_PATHS), 200 siblings per node
    //    (~400,000 entries < MAX_ENTRIES), 200-byte name prefix -> > 128 MiB path bytes!
    let long_prefix = vec![b'x'; 200];
    let (old_bytes_bomb, new_bytes_bomb) = make_budget_bomb_before_pcc_cap(10, 200, &long_prefix);
    let mut ctx = DiffContext::new(&store);
    let err = ctx
        .diff_trees(&old_bytes_bomb, &new_bytes_bomb, b"", 0)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("working-copy tree path byte limit"),
        "expected path byte limit error, got: {err}"
    );
}
