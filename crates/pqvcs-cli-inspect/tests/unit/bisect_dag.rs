use pqvcs_cli_inspect::commands::bisect::dag::{compute_plan, PlanOutcome};
use pqvcs_kernel::hash::ObjectId;
use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, Tree};
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::store::ObjectStore;

fn put_change(store: &MemoryStore, parents: Vec<ObjectId>, desc: &str) -> ObjectId {
    let empty_tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let mut raw_id = [0u8; 16];
    let bytes = desc.as_bytes();
    for (i, b) in bytes.iter().take(16).enumerate() {
        raw_id[i] = *b;
    }
    let change = Change {
        id: ChangeId(raw_id),
        parents,
        predecessors: Vec::new(),
        tree: empty_tree,
        description: desc.as_bytes().to_vec(),
        time: 1,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

#[test]
fn linear_chain_isolates_culprit_in_logarithmic_steps() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut revs = Vec::new();
    let mut prev = None;
    for i in 0..16 {
        let parents = prev.into_iter().collect();
        let rev = put_change(&store, parents, &format!("rev-{i}"));
        revs.push(rev.clone());
        prev = Some(rev);
    }

    // Suppose rev 11 is the first bad revision.
    let culprit_idx = 11;
    let mut bad = revs[15].clone();
    let mut good = HashSet::from([revs[0].clone()]);
    let skipped = HashSet::new();
    let mut steps = 0usize;

    let found = loop {
        let plan = compute_plan(&store, &bad, &good, &skipped).unwrap();
        match plan.outcome {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                steps += 1;
                let idx = revs.iter().position(|r| r == &cand).unwrap();
                if idx >= culprit_idx {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous outcome"),
        }
    };

    assert_eq!(found, revs[culprit_idx]);
    assert!(steps <= 4, "expected O(log 16) <= 4 steps, got {steps}");
}

#[test]
fn merge_dag_isolates_branch_and_merge_culprits() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let base = put_change(&store, vec![], "base");
    let a1 = put_change(&store, vec![base.clone()], "a1");
    let a2 = put_change(&store, vec![a1.clone()], "a2");
    let b1 = put_change(&store, vec![base.clone()], "b1");
    let b2 = put_change(&store, vec![b1.clone()], "b2");
    let merge = put_change(&store, vec![a2.clone(), b2.clone()], "merge");

    // Case 1: b1 introduced the regression (b1, b2, merge are bad).
    let bad_set: HashSet<ObjectId> = [b1.clone(), b2.clone(), merge.clone()].into();
    let mut bad = merge.clone();
    let mut good = HashSet::from([base.clone()]);
    let skipped = HashSet::new();
    let found = loop {
        match compute_plan(&store, &bad, &good, &skipped).unwrap().outcome {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                if bad_set.contains(&cand) {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous"),
        }
    };
    assert_eq!(found, b1);

    // Case 2: only the merge commit itself is bad.
    let mut bad = merge.clone();
    let mut good = HashSet::from([base]);
    let found = loop {
        match compute_plan(&store, &bad, &good, &skipped).unwrap().outcome {
            PlanOutcome::Culprit(c) => break c,
            PlanOutcome::NextCandidate(cand) => {
                if cand == merge {
                    bad = cand;
                } else {
                    good.insert(cand);
                }
            }
            PlanOutcome::Ambiguous(_) => panic!("unexpected ambiguous"),
        }
    };
    assert_eq!(found, merge);
}

#[test]
fn skipped_candidates_advance_and_report_ambiguous_when_exhausted() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let g = put_change(&store, vec![], "good");
    let c1 = put_change(&store, vec![g.clone()], "c1");
    let c2 = put_change(&store, vec![c1.clone()], "c2");
    let b = put_change(&store, vec![c2.clone()], "bad");

    let good = HashSet::from([g]);
    let mut skipped = HashSet::new();

    let p1 = compute_plan(&store, &b, &good, &skipped).unwrap();
    let PlanOutcome::NextCandidate(first) = p1.outcome else {
        panic!("expected candidate");
    };
    skipped.insert(first.clone());

    let p2 = compute_plan(&store, &b, &good, &skipped).unwrap();
    let PlanOutcome::NextCandidate(second) = p2.outcome else {
        panic!("expected second candidate");
    };
    assert_ne!(first, second);
    skipped.insert(second);

    let p3 = compute_plan(&store, &b, &good, &skipped).unwrap();
    match p3.outcome {
        PlanOutcome::Ambiguous(rem) => {
            assert_eq!(rem.len(), 3);
            assert!(rem.contains(&b));
            assert!(rem.contains(&c1));
            assert!(rem.contains(&c2));
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
}

#[test]
fn rejects_bad_ancestor_of_good() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let c1 = put_change(&store, vec![], "c1");
    let c2 = put_change(&store, vec![c1.clone()], "c2");
    let err = compute_plan(&store, &c1, &HashSet::from([c2]), &HashSet::new()).unwrap_err();
    assert!(err.to_string().contains("ancestor of a good revision"));
}
