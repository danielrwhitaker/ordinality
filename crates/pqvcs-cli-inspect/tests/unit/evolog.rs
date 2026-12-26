use pqvcs_cli_inspect::commands::evolog::topo_sort_predecessors;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use std::collections::HashMap;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{ChangeId, Tree};
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_core::ops::test_support::{fixture, init};

#[test]
fn topo_sort_handles_predecessor_cycle_deterministically() {
    let mut f = fixture();
    let _ = init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let cid = ChangeId::random().unwrap();

    let id_a = ObjectId::of_encoded(f.repo.config().hash, b"cycle-a");
    let id_b = ObjectId::of_encoded(f.repo.config().hash, b"cycle-b");

    let mut changes = HashMap::new();
    changes.insert(
        id_a.clone(),
        Change {
            id: cid,
            parents: vec![],
            predecessors: vec![id_b.clone()],
            tree: tree.clone(),
            description: b"a".to_vec(),
            time: 200,
        },
    );
    changes.insert(
        id_b.clone(),
        Change {
            id: cid,
            parents: vec![],
            predecessors: vec![id_a.clone()],
            tree,
            description: b"b".to_vec(),
            time: 100,
        },
    );

    let ordered = topo_sort_predecessors(&id_a, &changes, &f.idx);
    assert_eq!(ordered, vec![id_a, id_b]);
}
