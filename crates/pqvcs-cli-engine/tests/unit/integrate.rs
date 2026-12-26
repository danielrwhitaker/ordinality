use pqvcs_cli_engine::commands::integrate::topo_sort_with;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use std::collections::{HashMap, HashSet};

fn oid(n: u32) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &n.to_le_bytes())
}

#[test]
fn topo_sort_matches_deterministic_digest_order_on_large_dag() {
    // Build a 1,200-node layered DAG with fan-out and diamond merges.
    let layers = 40u32;
    let width = 30u32;
    let mut parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    let mut ids: Vec<Vec<ObjectId>> = Vec::new();

    for layer in 0..layers {
        let mut row = Vec::new();
        for col in 0..width {
            let id = oid(layer * width + col);
            let mut p = Vec::new();
            if layer > 0 {
                let prev = &ids[(layer - 1) as usize];
                p.push(prev[col as usize].clone());
                p.push(prev[((col + 1) % width) as usize].clone());
            }
            parents.insert(id.clone(), p);
            row.push(id);
        }
        ids.push(row);
    }

    let revs: HashSet<ObjectId> = parents.keys().cloned().collect();
    let actual = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap();
    assert_eq!(actual.len(), revs.len());

    // Verify every parent precedes its children and tie-breaking picks the
    // smallest available digest at every step.
    let pos: HashMap<&ObjectId, usize> = actual.iter().enumerate().map(|(i, id)| (id, i)).collect();
    for (node, ps) in &parents {
        for p in ps {
            assert!(
                pos[p] < pos[node],
                "parent must appear before child in topo_sort"
            );
        }
    }

    // Compare against reference Vec-sorted Kahn's algorithm.
    let mut indeg: HashMap<ObjectId, usize> = revs.iter().map(|id| (id.clone(), 0)).collect();
    let mut fwd: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for (node, ps) in &parents {
        for p in ps {
            fwd.entry(p.clone()).or_default().push(node.clone());
            *indeg.get_mut(node).unwrap() += 1;
        }
    }
    let mut ready: Vec<ObjectId> = indeg
        .iter()
        .filter(|&(_, &d)| d == 0)
        .map(|(id, _)| id.clone())
        .collect();
    ready.sort_by(|a, b| a.digest().cmp(b.digest()));
    let mut expected = Vec::with_capacity(revs.len());
    while !ready.is_empty() {
        let next = ready.remove(0);
        expected.push(next.clone());
        if let Some(kids) = fwd.get(&next) {
            for kid in kids {
                let d = indeg.get_mut(kid).unwrap();
                *d -= 1;
                if *d == 0 {
                    ready.push(kid.clone());
                }
            }
            ready.sort_by(|a, b| a.digest().cmp(b.digest()));
        }
    }
    assert_eq!(actual, expected);
}

#[test]
fn topo_sort_detects_cycles() {
    let a = oid(1);
    let b = oid(2);
    let c = oid(3);
    let mut parents = HashMap::new();
    parents.insert(a.clone(), vec![c.clone()]);
    parents.insert(b.clone(), vec![a.clone()]);
    parents.insert(c.clone(), vec![b.clone()]);
    let revs: HashSet<ObjectId> = [a, b, c].into_iter().collect();

    let err = topo_sort_with(&revs, |id| Ok(parents[id].clone())).unwrap_err();
    assert!(err.to_string().contains("cycle"));
}
