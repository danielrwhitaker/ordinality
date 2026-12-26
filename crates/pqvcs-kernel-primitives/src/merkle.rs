//! Merkle tree, inclusion proofs and consistency proofs (Requirement 10).
//!
//! The algorithms are RFC 9162 section 2.1: the Merkle Tree Hash (MTH) splits
//! `n > 1` leaves at `k`, the largest power of two less than `n`; inclusion
//! proofs are audit paths (section 2.1.3) and consistency proofs follow
//! section 2.1.4. Leaves hash as `H(0x00 || data)`, nodes as
//! `H(0x01 || left || right)`, and the empty tree's root is `H("")`.
//!
//! The tree code is generic over a private hash trait. Production code
//! instantiates it with [`HashAlgorithm`] (SHA-384 and SHA-512 only); the unit
//! tests instantiate it with a test-only SHA-256 to check the published
//! RFC 6962 / RFC 9162 vectors.
use crate::error::{PrimitiveError, ProofError};
use crate::hash::HashAlgorithm;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// The hash function the tree code is generic over.
#[doc(hidden)]
pub trait MerkleHash {
    fn hash(&self, data: &[u8]) -> Vec<u8>;
    fn output_len(&self) -> usize;
}

impl MerkleHash for HashAlgorithm {
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        self.digest(data)
    }

    fn output_len(&self) -> usize {
        self.len()
    }
}

/// The leaf hash `H(0x00 || data)` (Requirement 10.1).
pub fn leaf_hash(alg: HashAlgorithm, data: &[u8]) -> Vec<u8> {
    leaf_hash_with(&alg, data)
}

#[doc(hidden)]
pub fn leaf_hash_with<H: MerkleHash>(h: &H, data: &[u8]) -> Vec<u8> {
    h.hash(&[&[LEAF_PREFIX][..], data].concat())
}

#[doc(hidden)]
pub fn node_hash_with<H: MerkleHash>(h: &H, left: &[u8], right: &[u8]) -> Vec<u8> {
    h.hash(&[&[NODE_PREFIX][..], left, right].concat())
}

/// The largest power of two strictly less than `n`. Only meaningful for `n >= 2`.
fn split_point(n: usize) -> usize {
    let mut k: usize = 1;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

/// Hashes of every complete, aligned subtree, `levels[k][j]` covering leaves
/// `j * 2^k .. (j + 1) * 2^k`. Level 0 holds the leaf hashes.
///
/// In RFC 9162's split the left part of any range is a complete subtree
/// that starts at a multiple of its size, so it is always in this cache.
/// `push` is amortized O(1) and every MTH, audit path or consistency proof
/// then costs O(log n) hashes.
#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct Levels {
    levels: Vec<Vec<Vec<u8>>>,
}

impl Levels {
    /// The number of leaves.
    #[doc(hidden)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    /// Appends a leaf hash and completes every subtree it finishes.
    #[doc(hidden)]
    pub fn push<H: MerkleHash>(&mut self, h: &H, leaf_hash: Vec<u8>) {
        let mut hash = leaf_hash;
        let mut k: usize = 0;
        loop {
            if self.levels.len() <= k {
                self.levels.push(Vec::new());
            }
            let Some(level) = self.levels.get_mut(k) else {
                return;
            };
            level.push(hash);
            let Some([left, right]) = level.last_chunk::<2>() else {
                return;
            };
            if !level.len().is_multiple_of(2) {
                return;
            }
            hash = node_hash_with(h, left, right);
            k = k.saturating_add(1);
        }
    }

    /// The hash of the complete subtree of `n` leaves starting at `start`, if
    /// `n` is a power of two, `start` is a multiple of `n`, and the subtree is stored.
    fn complete(&self, start: usize, n: usize) -> Option<&Vec<u8>> {
        if !n.is_power_of_two() || !start.is_multiple_of(n) {
            return None;
        }
        let level = usize::try_from(n.trailing_zeros()).ok()?;
        self.levels.get(level)?.get(start.checked_div(n)?)
    }

    /// `MTH` of the `n` leaves starting at `start` (RFC 9162 section 2.1.1).
    /// The range must lie inside the stored leaves.
    #[doc(hidden)]
    pub fn mth<H: MerkleHash>(&self, h: &H, start: usize, n: usize) -> Vec<u8> {
        if n == 0 {
            return h.hash(&[]);
        }
        if let Some(cached) = self.complete(start, n) {
            return cached.clone();
        }
        if n == 1 {
            // Unreachable for ranges inside the tree; avoids unbounded recursion.
            return h.hash(&[]);
        }
        let k = split_point(n);
        node_hash_with(
            h,
            &self.mth(h, start, k),
            &self.mth(h, start.saturating_add(k), n.saturating_sub(k)),
        )
    }

    /// `PATH(m, D[n])` for the range `start..start + n` (RFC 9162 section
    /// 2.1.3.1). `m`, relative to `start`, must be less than `n`.
    #[doc(hidden)]
    pub fn inclusion_path<H: MerkleHash>(
        &self,
        h: &H,
        m: usize,
        start: usize,
        n: usize,
        out: &mut Vec<Vec<u8>>,
    ) {
        if n <= 1 {
            return;
        }
        let k = split_point(n);
        let right_start = start.saturating_add(k);
        let right_len = n.saturating_sub(k);
        if m < k {
            self.inclusion_path(h, m, start, k, out);
            out.push(self.mth(h, right_start, right_len));
        } else {
            self.inclusion_path(h, m.saturating_sub(k), right_start, right_len, out);
            out.push(self.mth(h, start, k));
        }
    }

    /// `SUBPROOF(m, D[n], complete)` for the range `start..start + n` (RFC
    /// 9162 section 2.1.4.1). `m` must be in `1..=n`.
    #[doc(hidden)]
    pub fn consistency_subproof<H: MerkleHash>(
        &self,
        h: &H,
        m: usize,
        start: usize,
        n: usize,
        complete: bool,
        out: &mut Vec<Vec<u8>>,
    ) {
        if m == n {
            if !complete {
                out.push(self.mth(h, start, n));
            }
            return;
        }
        if m == 0 || m > n {
            return;
        }
        let k = split_point(n);
        let right_start = start.saturating_add(k);
        let right_len = n.saturating_sub(k);
        if m <= k {
            self.consistency_subproof(h, m, start, k, complete, out);
            out.push(self.mth(h, right_start, right_len));
        } else {
            self.consistency_subproof(h, m.saturating_sub(k), right_start, right_len, false, out);
            out.push(self.mth(h, start, k));
        }
    }
}
fn check_len<H: MerkleHash>(h: &H, hash: &[u8]) -> Result<(), ProofError> {
    if hash.len() == h.output_len() {
        Ok(())
    } else {
        Err(ProofError::HashLength)
    }
}

/// RFC 9162 section 2.1.3.2.
#[doc(hidden)]
pub fn verify_inclusion_with<H: MerkleHash>(
    h: &H,
    leaf_hash: &[u8],
    index: u64,
    size: u64,
    proof: &[Vec<u8>],
    root: &[u8],
) -> Result<(), ProofError> {
    if index >= size {
        return Err(ProofError::IndexOutOfRange { index, size });
    }
    check_len(h, leaf_hash)?;
    check_len(h, root)?;
    for p in proof {
        check_len(h, p)?;
    }
    let mut f = index;
    let mut s = size.saturating_sub(1);
    let mut r = leaf_hash.to_vec();
    for p in proof {
        if s == 0 {
            return Err(ProofError::WrongLength);
        }
        if !f.is_multiple_of(2) || f == s {
            r = node_hash_with(h, p, &r);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            r = node_hash_with(h, &r, p);
        }
        f /= 2;
        s /= 2;
    }
    if s != 0 {
        return Err(ProofError::WrongLength);
    }
    if r == root {
        Ok(())
    } else {
        Err(ProofError::RootMismatch)
    }
}

/// RFC 9162 section 2.1.4.2.
#[doc(hidden)]
pub fn verify_consistency_with<H: MerkleHash>(
    h: &H,
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), ProofError> {
    if old_size == 0 || old_size > new_size {
        return Err(ProofError::InvalidSizes {
            old: old_size,
            new: new_size,
        });
    }
    check_len(h, old_root)?;
    check_len(h, new_root)?;
    for p in proof {
        check_len(h, p)?;
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(ProofError::WrongLength);
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(ProofError::RootMismatch)
        };
    }
    let mut path: Vec<&[u8]> = Vec::with_capacity(proof.len().saturating_add(1));
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter().map(Vec::as_slice));
    let mut f = old_size.saturating_sub(1);
    let mut s = new_size.saturating_sub(1);
    while !f.is_multiple_of(2) {
        f /= 2;
        s /= 2;
    }
    let Some((seed, rest)) = path.split_first() else {
        return Err(ProofError::WrongLength);
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for c in rest {
        if s == 0 {
            return Err(ProofError::WrongLength);
        }
        if !f.is_multiple_of(2) || f == s {
            fr = node_hash_with(h, c, &fr);
            sr = node_hash_with(h, c, &sr);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            sr = node_hash_with(h, &sr, c);
        }
        f /= 2;
        s /= 2;
    }
    if s != 0 {
        return Err(ProofError::WrongLength);
    }
    if fr == old_root && sr == new_root {
        Ok(())
    } else {
        Err(ProofError::RootMismatch)
    }
}

/// Checks an Inclusion_Proof (Requirements 10.4, 10.5).
///
/// `leaf_hash` is the leaf hash, as returned by [`leaf_hash`]. Errors:
/// [`ProofError::IndexOutOfRange`] if `index >= size` (which includes an empty
/// tree), [`ProofError::HashLength`] if the leaf hash, root or any proof hash
/// has the wrong length, [`ProofError::WrongLength`] if the proof has too many
/// or too few hashes for `index` and `size`, and [`ProofError::RootMismatch`]
/// if the recomputed root differs from `root`.
pub fn verify_inclusion(
    alg: HashAlgorithm,
    leaf_hash: &[u8],
    index: u64,
    size: u64,
    proof: &[Vec<u8>],
    root: &[u8],
) -> Result<(), ProofError> {
    verify_inclusion_with(&alg, leaf_hash, index, size, proof, root)
}

/// Checks a Consistency_Proof from `old_size` to `new_size` (Requirements 10.7, 10.8).
///
/// Sizes must satisfy `1 <= old_size <= new_size`, otherwise
/// [`ProofError::InvalidSizes`]. Equal sizes need an empty proof and equal
/// roots. Other errors are as for [`verify_inclusion`].
pub fn verify_consistency(
    alg: HashAlgorithm,
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), ProofError> {
    verify_consistency_with(&alg, old_size, new_size, old_root, new_root, proof)
}

/// An append-only Merkle tree that keeps every leaf hash, and the hash of
/// every complete subtree, in memory.
///
/// `push` is amortized O(1). `root`, `inclusion_proof` and `consistency_proof`
/// cost O(log n) hash operations. A tiled, on-disk tree is M4 work (design.md).
#[derive(Debug, Clone)]
pub struct MerkleTree {
    alg: HashAlgorithm,
    levels: Levels,
}

impl MerkleTree {
    /// An empty tree using `alg`.
    pub fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            levels: Levels::default(),
        }
    }

    /// The tree's hash algorithm.
    pub fn alg(&self) -> HashAlgorithm {
        self.alg
    }

    /// The number of leaves.
    pub fn len(&self) -> u64 {
        u64::try_from(self.levels.len()).unwrap_or(u64::MAX)
    }

    /// Whether the tree has no leaves.
    pub fn is_empty(&self) -> bool {
        self.levels.len() == 0
    }

    /// Appends a leaf, storing `H(0x00 || leaf_data)` (Requirement 10.1).
    pub fn push(&mut self, leaf_data: &[u8]) {
        let hash = leaf_hash_with(&self.alg, leaf_data);
        self.levels.push(&self.alg, hash);
    }

    /// `size` as a leaf count, or [`ProofError::InvalidSizes`] if the tree
    /// has fewer leaves.
    fn prefix(&self, size: u64) -> Result<usize, ProofError> {
        usize::try_from(size)
            .ok()
            .filter(|n| *n <= self.levels.len())
            .ok_or(ProofError::InvalidSizes {
                old: self.len(),
                new: size,
            })
    }

    /// The root over the first `size` leaves (Requirement 10.2). The root of
    /// size 0 is `H("")`. [`ProofError::InvalidSizes`] if `size > len()`.
    pub fn root(&self, size: u64) -> Result<Vec<u8>, ProofError> {
        Ok(self.levels.mth(&self.alg, 0, self.prefix(size)?))
    }

    /// The audit path for leaf `index` in the tree of the first `size` leaves
    /// (Requirement 10.3).
    ///
    /// [`ProofError::IndexOutOfRange`] if `index >= size`,
    /// [`ProofError::InvalidSizes`] if `size > len()`.
    pub fn inclusion_proof(&self, index: u64, size: u64) -> Result<Vec<Vec<u8>>, PrimitiveError> {
        let n = self.prefix(size)?;
        let m = usize::try_from(index)
            .ok()
            .filter(|m| *m < n)
            .ok_or(ProofError::IndexOutOfRange { index, size })?;
        let mut out = Vec::new();
        self.levels.inclusion_path(&self.alg, m, 0, n, &mut out);
        Ok(out)
    }

    /// The consistency proof between the trees of the first `old` and `new`
    /// leaves (Requirement 10.6). Equal sizes give an empty proof.
    ///
    /// [`ProofError::InvalidSizes`] unless `1 <= old <= new <= len()`.
    pub fn consistency_proof(&self, old: u64, new: u64) -> Result<Vec<Vec<u8>>, PrimitiveError> {
        let invalid = ProofError::InvalidSizes { old, new };
        if old == 0 || old > new {
            return Err(invalid.into());
        }
        let n = self.prefix(new)?;
        let m = usize::try_from(old).map_err(|_| invalid)?;
        let mut out = Vec::new();
        if m < n {
            self.levels
                .consistency_subproof(&self.alg, m, 0, n, true, &mut out);
        }
        Ok(out)
    }
}
