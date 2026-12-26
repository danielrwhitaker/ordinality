use pqvcs_kernel_primitives::hash::HashAlgorithm;
use pqvcs_kernel_primitives::{PrimitiveError, ProofError};

use aws_lc_rs::digest;
use pqvcs_kernel_primitives::merkle::{
    leaf_hash, leaf_hash_with, node_hash_with, verify_consistency, verify_consistency_with,
    verify_inclusion, verify_inclusion_with, Levels, MerkleHash, MerkleTree,
};

/// Test-only SHA-256, to run the RFC 6962 / RFC 9162 vectors through the
/// generic tree code. It is not a [`HashAlgorithm`] and cannot reach production code.
struct Sha256;

impl MerkleHash for Sha256 {
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        digest::digest(&digest::SHA256, data).as_ref().to_vec()
    }

    fn output_len(&self) -> usize {
        32
    }
}

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// Leaf inputs of the RFC 6962 reference test vectors.
fn leaf_inputs() -> Vec<Vec<u8>> {
    [
        "",
        "00",
        "10",
        "2021",
        "3031",
        "40414243",
        "5051525354555657",
        "606162636465666768696a6b6c6d6e6f",
    ]
    .map(hx)
    .to_vec()
}

fn leaf_hashes() -> Vec<Vec<u8>> {
    leaf_inputs()
        .iter()
        .map(|d| leaf_hash_with(&Sha256, d))
        .collect()
}

/// Roots for tree sizes 0 to 8 over `leaf_inputs`.
const ROOTS: [&str; 9] = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

/// Hashes of the complete subtrees, `N[level][position]`.
fn node(level: usize, pos: usize) -> Vec<u8> {
    let table: [&[&str]; 3] = [
        &[
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7",
            "07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            "4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658",
            "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
            "46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1",
        ],
        &[
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
        ],
        &[
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ],
    ];
    hx(table[level][pos])
}

#[test]
fn rfc_roots_for_every_prefix() {
    let hashes = leaf_hashes();
    for (n, want) in ROOTS.iter().enumerate() {
        assert_eq!(
            levels(&hashes[..n]).mth(&Sha256, 0, n),
            hx(want),
            "size {n}"
        );
    }
}

#[test]
fn rfc_leaf_hashes_match_the_complete_subtree_table() {
    for (i, h) in leaf_hashes().iter().enumerate() {
        assert_eq!(*h, node(0, i), "leaf {i}");
    }
}

fn levels(hashes: &[Vec<u8>]) -> Levels {
    let mut l = Levels::default();
    for h in hashes {
        l.push(&Sha256, h.clone());
    }
    l
}

fn path(index: usize, size: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    levels(&leaf_hashes()[..size]).inclusion_path(&Sha256, index, 0, size, &mut out);
    out
}

fn consistency(old: usize, new: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    levels(&leaf_hashes()[..new]).consistency_subproof(&Sha256, old, 0, new, true, &mut out);
    out
}

#[test]
fn rfc_inclusion_paths_are_complete_subtree_hashes() {
    assert!(path(0, 1).is_empty());
    assert_eq!(path(0, 8), [node(0, 1), node(1, 1), node(2, 1)]);
    assert_eq!(path(5, 8), [node(0, 4), node(1, 3), node(2, 0)]);
    assert_eq!(path(2, 3), [node(1, 0)]);
    assert_eq!(path(0, 3), [node(0, 1), node(0, 2)]);
    assert_eq!(path(4, 5), [node(2, 0)]);
    assert_eq!(path(6, 7), [node(1, 2), node(2, 0)]);
}

#[test]
fn rfc_consistency_proofs_are_complete_subtree_hashes() {
    assert_eq!(consistency(1, 8), [node(0, 1), node(1, 1), node(2, 1)]);
    assert_eq!(consistency(2, 5), [node(1, 1), node(0, 4)]);
    assert_eq!(consistency(4, 8), [node(2, 1)]);
    assert_eq!(consistency(6, 8), [node(1, 2), node(1, 3), node(2, 0)]);
    let tail = node_hash_with(&Sha256, &node(1, 2), &node(0, 6));
    assert_eq!(
        consistency(3, 7),
        [node(0, 2), node(0, 3), node(1, 0), tail]
    );
}

#[test]
fn rfc_vectors_verify_and_reject_for_every_index_and_size() {
    let hashes = leaf_hashes();
    let roots: Vec<Vec<u8>> = ROOTS.iter().map(|r| hx(r)).collect();
    for n in 1..=8usize {
        for i in 0..n {
            let proof = path(i, n);
            verify_inclusion_with(&Sha256, &hashes[i], i as u64, n as u64, &proof, &roots[n])
                .unwrap();
            let wrong_leaf = &hashes[(i + 1) % 8];
            if *wrong_leaf != hashes[i] {
                assert_eq!(
                    verify_inclusion_with(
                        &Sha256, wrong_leaf, i as u64, n as u64, &proof, &roots[n]
                    ),
                    Err(ProofError::RootMismatch)
                );
            }
        }
        for m in 1..=n {
            let proof = consistency(m, n);
            verify_consistency_with(&Sha256, m as u64, n as u64, &roots[m], &roots[n], &proof)
                .unwrap();
        }
    }
}

fn tree(alg: HashAlgorithm, n: usize) -> MerkleTree {
    let mut t = MerkleTree::new(alg);
    for i in 0..n {
        t.push(&i.to_be_bytes());
    }
    t
}

#[test]
fn empty_tree_root_is_the_hash_of_nothing() {
    for alg in HashAlgorithm::ALL {
        let t = MerkleTree::new(alg);
        assert!(t.is_empty());
        assert_eq!(t.root(0).unwrap(), alg.digest(b""));
    }
}

#[test]
fn single_leaf_root_is_its_leaf_hash() {
    for alg in HashAlgorithm::ALL {
        let mut t = MerkleTree::new(alg);
        t.push(b"hello");
        assert_eq!(t.root(1).unwrap(), alg.digest(b"\x00hello"));
        assert_eq!(leaf_hash(alg, b"hello"), alg.digest(b"\x00hello"));
    }
}

#[test]
fn two_leaf_root_is_a_node_hash() {
    for alg in HashAlgorithm::ALL {
        let mut t = MerkleTree::new(alg);
        t.push(b"a");
        t.push(b"b");
        let mut data = vec![1u8];
        data.extend(alg.digest(b"\x00a"));
        data.extend(alg.digest(b"\x00b"));
        assert_eq!(t.root(2).unwrap(), alg.digest(&data));
    }
}

#[test]
fn production_tree_proofs_round_trip() {
    for alg in HashAlgorithm::ALL {
        let t = tree(alg, 20);
        for n in 1..=20u64 {
            let root = t.root(n).unwrap();
            for i in 0..n {
                let proof = t.inclusion_proof(i, n).unwrap();
                let leaf = leaf_hash(alg, &usize::try_from(i).unwrap().to_be_bytes());
                verify_inclusion(alg, &leaf, i, n, &proof, &root).unwrap();
            }
            for m in 1..=n {
                let proof = t.consistency_proof(m, n).unwrap();
                verify_consistency(alg, m, n, &t.root(m).unwrap(), &root, &proof).unwrap();
            }
        }
    }
}

#[test]
fn generation_rejects_bad_arguments() {
    let t = tree(HashAlgorithm::Sha384, 5);
    assert!(matches!(
        t.root(6),
        Err(ProofError::InvalidSizes { old: 5, new: 6 })
    ));
    for (i, n) in [(5, 5), (0, 0), (u64::MAX, 5)] {
        assert!(matches!(
            t.inclusion_proof(i, n),
            Err(PrimitiveError::Proof(ProofError::IndexOutOfRange { .. }))
        ));
    }
    assert!(matches!(
        t.inclusion_proof(0, 6),
        Err(PrimitiveError::Proof(ProofError::InvalidSizes { .. }))
    ));
    for (o, n) in [(0, 5), (0, 0), (3, 2), (1, 6), (2, u64::MAX)] {
        assert!(
            matches!(
                t.consistency_proof(o, n),
                Err(PrimitiveError::Proof(ProofError::InvalidSizes { .. }))
            ),
            "{o} {n}"
        );
    }
    assert!(t.consistency_proof(5, 5).unwrap().is_empty());
}

#[test]
fn verification_rejects_malformed_inputs() {
    let alg = HashAlgorithm::Sha384;
    let t = tree(alg, 7);
    let root = t.root(7).unwrap();
    let leaf = leaf_hash(alg, &3usize.to_be_bytes());
    let proof = t.inclusion_proof(3, 7).unwrap();
    verify_inclusion(alg, &leaf, 3, 7, &proof, &root).unwrap();

    let err = |i: u64, n: u64, p: &[Vec<u8>], r: &[u8]| {
        verify_inclusion(alg, &leaf, i, n, p, r).unwrap_err()
    };
    assert!(matches!(
        err(7, 7, &proof, &root),
        ProofError::IndexOutOfRange { .. }
    ));
    assert!(matches!(
        err(0, 0, &[], &root),
        ProofError::IndexOutOfRange { .. }
    ));
    assert!(matches!(
        err(u64::MAX, u64::MAX, &proof, &root),
        ProofError::IndexOutOfRange { .. } | ProofError::WrongLength
    ));
    assert_eq!(err(3, 7, &proof[1..], &root), ProofError::WrongLength);
    let mut long = proof.clone();
    long.push(vec![0; 48]);
    assert_eq!(err(3, 7, &long, &root), ProofError::WrongLength);
    assert_eq!(err(3, 7, &[], &root), ProofError::WrongLength);
    // Size 8 shares leaf 3's audit path shape with size 7, so only a size that
    // changes the path length is detectable from the proof alone.
    assert_eq!(err(3, 16, &proof, &root), ProofError::WrongLength);
    let mut short_hash = proof.clone();
    short_hash[0].pop();
    assert_eq!(err(3, 7, &short_hash, &root), ProofError::HashLength);
    assert_eq!(err(3, 7, &proof, &root[1..]), ProofError::HashLength);
    assert_eq!(
        verify_inclusion(alg, &leaf[1..], 3, 7, &proof, &root),
        Err(ProofError::HashLength)
    );
    assert_eq!(err(2, 7, &proof, &root), ProofError::RootMismatch);

    let old = t.root(3).unwrap();
    let cp = t.consistency_proof(3, 7).unwrap();
    verify_consistency(alg, 3, 7, &old, &root, &cp).unwrap();
    let cerr = |o: u64, n: u64, p: &[Vec<u8>], or: &[u8], nr: &[u8]| {
        verify_consistency(alg, o, n, or, nr, p).unwrap_err()
    };
    assert!(matches!(
        cerr(0, 7, &cp, &old, &root),
        ProofError::InvalidSizes { .. }
    ));
    assert!(matches!(
        cerr(8, 7, &cp, &old, &root),
        ProofError::InvalidSizes { .. }
    ));
    assert_eq!(cerr(3, 7, &cp[1..], &old, &root), ProofError::WrongLength);
    let mut flipped = cp.clone();
    flipped[1][0] ^= 1;
    assert_eq!(cerr(3, 7, &flipped, &old, &root), ProofError::RootMismatch);
    assert_eq!(cerr(3, 7, &[], &old, &root), ProofError::WrongLength);
    let mut long = cp.clone();
    long.push(vec![0; 48]);
    assert_eq!(cerr(3, 7, &long, &old, &root), ProofError::WrongLength);
    assert_eq!(cerr(3, 7, &cp, &old[1..], &root), ProofError::HashLength);
    assert_eq!(cerr(3, 7, &cp, &root, &old), ProofError::RootMismatch);
    assert_eq!(cerr(4, 4, &cp, &old, &old), ProofError::WrongLength);
    assert_eq!(cerr(4, 4, &[], &old, &root), ProofError::RootMismatch);
    assert!(verify_consistency(alg, 4, 4, &old, &old, &[]).is_ok());
    assert_eq!(cerr(3, u64::MAX, &cp, &old, &root), ProofError::WrongLength);
}

/// SHA-256 that counts every call, to check the O(log n) cost claims.
struct Counting(std::cell::Cell<usize>);

impl MerkleHash for Counting {
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        self.0.set(self.0.get() + 1);
        Sha256.hash(data)
    }

    fn output_len(&self) -> usize {
        32
    }
}

#[test]
fn roots_and_proofs_cost_logarithmic_hashes() {
    for n in [1_000_000usize, (1 << 20) - 1] {
        let h = Counting(std::cell::Cell::new(0));
        let mut cache = Levels::default();
        for i in 0..n {
            // Stand-in leaf hashes: the cost of leaf hashing is not under test.
            let mut leaf = vec![0u8; 32];
            leaf[..8].copy_from_slice(&(i as u64).to_be_bytes());
            cache.push(&h, leaf);
        }
        assert_eq!(cache.len(), n);
        // Amortized O(1): fewer than one node hash per leaf.
        assert!(h.0.get() < n, "push used {} hashes", h.0.get());
        let used = |f: &dyn Fn()| {
            h.0.set(0);
            f();
            h.0.get()
        };
        assert!(used(&|| drop(cache.mth(&h, 0, n))) < 200, "root {n}");
        for m in [0, 1, n / 3, n / 2, n - 2, n - 1] {
            let cost = used(&|| {
                let mut out = Vec::new();
                cache.inclusion_path(&h, m, 0, n, &mut out);
                assert!(out.len() <= 21);
            });
            assert!(cost < 200, "inclusion {m} of {n} used {cost} hashes");
        }
        for old in [1, 3, n / 3, n / 2 + 1, n - 1] {
            let cost = used(&|| {
                let mut out = Vec::new();
                cache.consistency_subproof(&h, old, 0, n, true, &mut out);
            });
            assert!(cost < 200, "consistency {old} to {n} used {cost} hashes");
        }
    }
}
