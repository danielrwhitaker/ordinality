//! Property tests for the Merkle tree (design.md Properties 19 to 21).
use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::strategies;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::merkle::{leaf_hash, verify_consistency, verify_inclusion, MerkleTree};
use proptest::prelude::*;
use strategies::hash_algorithm;

/// Between 0 and 300 distinct leaves. Each starts with its own position, so
/// no two leaves are equal and a proof for one position can't be valid for
/// another.
fn leaves(min: usize) -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 0..24), min..=300).prop_map(|v| {
        v.into_iter()
            .enumerate()
            .map(|(i, mut data)| {
                let mut leaf = (i as u64).to_be_bytes().to_vec();
                leaf.append(&mut data);
                leaf
            })
            .collect()
    })
}

fn build(alg: HashAlgorithm, leaves: &[Vec<u8>]) -> MerkleTree {
    let mut tree = MerkleTree::new(alg);
    for leaf in leaves {
        tree.push(leaf);
    }
    tree
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256)))]

    // Feature: m1-trust-kernel, Property 19: Merkle roots match the RFC 9162 reference
    #[test]
    fn prop_19_merkle_roots_match_the_rfc_9162_reference(
        alg in hash_algorithm(),
        leaves in leaves(0),
        pick in any::<prop::sample::Index>(),
    ) {
        let tree = build(alg, &leaves);
        prop_assert_eq!(tree.len(), leaves.len() as u64);
        // Check every prefix on small trees; on larger trees check the empty
        // tree, the full tree and a sampled prefix so this stays O(N) instead
        // of recomputing the naive O(N) reference O(N) times.
        if leaves.len() <= 16 {
            for size in 0..=leaves.len() {
                let want = reference::merkle::mth(alg.name(), &leaves[..size]);
                prop_assert_eq!(tree.root(size as u64).unwrap(), want, "size {}", size);
            }
        } else {
            let prefix = pick.index(leaves.len() + 1);
            for size in [0, prefix, leaves.len()] {
                let want = reference::merkle::mth(alg.name(), &leaves[..size]);
                prop_assert_eq!(tree.root(size as u64).unwrap(), want, "size {}", size);
            }
        }
        // A size beyond the tree is an error, not a root.
        prop_assert!(tree.root(leaves.len() as u64 + 1).is_err());
    }

    // Feature: m1-trust-kernel, Property 20: Inclusion proofs verify exactly for the right leaf
    #[test]
    fn prop_20_inclusion_proofs_verify_exactly_for_the_right_leaf(
        alg in hash_algorithm(),
        leaves in leaves(1),
        pick in any::<prop::sample::Index>(),
        other in any::<prop::sample::Index>(),
        bit in any::<prop::sample::Index>(),
    ) {
        let tree = build(alg, &leaves);
        let n = leaves.len();
        let i = pick.index(n);
        let (size, index) = (n as u64, i as u64);
        let root = tree.root(size).unwrap();
        let leaf = leaf_hash(alg, &leaves[i]);
        let proof = tree.inclusion_proof(index, size).unwrap();

        // The proof is the reference audit path and verifies.
        prop_assert_eq!(&proof, &reference::merkle::path(alg.name(), i, &leaves));
        prop_assert!(verify_inclusion(alg, &leaf, index, size, &proof, &root).is_ok());

        // Proofs for smaller trees verify against that tree's root.
        let m = other.index(n) + 1;
        let j = i % m;
        let small = tree.inclusion_proof(j as u64, m as u64).unwrap();
        let small_root = tree.root(m as u64).unwrap();
        let small_leaf = leaf_hash(alg, &leaves[j]);
        prop_assert!(verify_inclusion(alg, &small_leaf, j as u64, m as u64, &small, &small_root).is_ok());

        // A different leaf fails.
        let mut changed = leaves[i].clone();
        changed.push(0);
        let bad_leaf = leaf_hash(alg, &changed);
        prop_assert!(verify_inclusion(alg, &bad_leaf, index, size, &proof, &root).is_err());

        // A different index fails, whether it is another leaf of the tree or out of range.
        if n > 1 {
            let wrong = (i + 1 + other.index(n - 1)) % n;
            prop_assert_ne!(wrong, i);
            prop_assert!(verify_inclusion(alg, &leaf, wrong as u64, size, &proof, &root).is_err());
        }
        prop_assert!(verify_inclusion(alg, &leaf, size, size, &proof, &root).is_err());

        // A different root fails.
        let mut bad_root = root.clone();
        let at = bit.index(bad_root.len());
        bad_root[at] ^= 1 << (at % 8);
        prop_assert!(verify_inclusion(alg, &leaf, index, size, &proof, &bad_root).is_err());

        // A damaged or resized proof fails.
        if let Some(first) = proof.first() {
            let mut bad = proof.clone();
            bad[0] = first.iter().map(|b| !b).collect();
            prop_assert!(verify_inclusion(alg, &leaf, index, size, &bad, &root).is_err());
            prop_assert!(verify_inclusion(alg, &leaf, index, size, &proof[1..], &root).is_err());
        }
        let mut longer = proof.clone();
        longer.push(vec![0; alg.len()]);
        prop_assert!(verify_inclusion(alg, &leaf, index, size, &longer, &root).is_err());
    }

    // Feature: m1-trust-kernel, Property 21: Consistency proofs verify exactly for prefixes
    #[test]
    fn prop_21_consistency_proofs_verify_exactly_for_prefixes(
        alg in hash_algorithm(),
        leaves in leaves(1),
        pick in any::<prop::sample::Index>(),
        which in any::<prop::sample::Index>(),
        bit in any::<prop::sample::Index>(),
    ) {
        let tree = build(alg, &leaves);
        let n = leaves.len();
        let m = pick.index(n) + 1;
        let (old, new) = (m as u64, n as u64);
        let old_root = tree.root(old).unwrap();
        let new_root = tree.root(new).unwrap();
        let proof = tree.consistency_proof(old, new).unwrap();

        // The proof is the reference proof and verifies against the true roots.
        prop_assert_eq!(&proof, &reference::merkle::proof(alg.name(), m, &leaves));
        prop_assert!(verify_consistency(alg, old, new, &old_root, &new_root, &proof).is_ok());

        // An old root from a tree that is not a prefix fails: one leaf of the
        // first m changed, and a tree of the same size with different leaves.
        let mut forked = leaves[..m].to_vec();
        forked[which.index(m)].push(0);
        let forked_root = build(alg, &forked).root(old).unwrap();
        prop_assert_ne!(&forked_root, &old_root);
        prop_assert!(verify_consistency(alg, old, new, &forked_root, &new_root, &proof).is_err());
        let unrelated: Vec<Vec<u8>> = (0..m).map(|i| vec![0xff, i as u8, (i >> 8) as u8]).collect();
        let unrelated_root = build(alg, &unrelated).root(old).unwrap();
        prop_assert!(verify_consistency(alg, old, new, &unrelated_root, &new_root, &proof).is_err());

        // A different new root, or a flipped bit in the old root, fails.
        let mut bad_new = new_root.clone();
        let at = bit.index(bad_new.len());
        bad_new[at] ^= 1 << (at % 8);
        prop_assert!(verify_consistency(alg, old, new, &old_root, &bad_new, &proof).is_err());
        let mut bad_old = old_root.clone();
        bad_old[at] ^= 1 << (at % 8);
        prop_assert!(verify_consistency(alg, old, new, &bad_old, &new_root, &proof).is_err());

        // A damaged or resized proof fails.
        if let Some(first) = proof.first() {
            let mut bad = proof.clone();
            bad[0] = first.iter().map(|b| !b).collect();
            prop_assert!(verify_consistency(alg, old, new, &old_root, &new_root, &bad).is_err());
            prop_assert!(verify_consistency(alg, old, new, &old_root, &new_root, &proof[1..]).is_err());
        }
        let mut longer = proof.clone();
        longer.push(vec![0; alg.len()]);
        prop_assert!(verify_consistency(alg, old, new, &old_root, &new_root, &longer).is_err());

        // Sizes outside 1 <= old <= new are errors.
        prop_assert!(verify_consistency(alg, 0, new, &old_root, &new_root, &proof).is_err());
        prop_assert!(verify_consistency(alg, new.saturating_add(1), new, &old_root, &new_root, &proof).is_err());
    }
}
