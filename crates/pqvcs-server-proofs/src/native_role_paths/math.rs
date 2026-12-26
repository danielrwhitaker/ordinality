use crate::proof_preimage::NativeHasher;
use pqvcs_server_foundation::rec_codec::HashAlg;

use super::{err, native_digest, RolePathError, RolePathErrorKind, LEAF_PREFIX, NODE_PREFIX};

pub(super) fn leaf_digest(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaf: &[u8],
) -> Result<Vec<u8>, RolePathError> {
    let mut input = Vec::with_capacity(leaf.len().saturating_add(1));
    input.push(LEAF_PREFIX);
    input.extend_from_slice(leaf);
    native_digest(hasher, alg, &input, "leaf")
}

fn node_digest(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, RolePathError> {
    let mut input = Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
    input.push(NODE_PREFIX);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    native_digest(hasher, alg, &input, "node")
}

fn check_widths(alg: HashAlg, root: &[u8], proof: &[Vec<u8>]) -> Result<(), RolePathError> {
    if root.len() != alg.width() || proof.iter().any(|digest| digest.len() != alg.width()) {
        Err(err(RolePathErrorKind::Malformed, "digest"))
    } else {
        Ok(())
    }
}

/// RFC 9162 section 2.1.3.2 over already width-checked digests.
pub(super) fn verify_inclusion_math(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    leaf_hash: &[u8],
    index: u64,
    size: u64,
    proof: &[Vec<u8>],
    root: &[u8],
) -> Result<(), RolePathError> {
    if index >= size {
        return Err(err(RolePathErrorKind::InvalidValue, "index"));
    }
    check_widths(alg, root, proof)?;
    if leaf_hash.len() != alg.width() {
        return Err(err(RolePathErrorKind::Malformed, "leaf"));
    }
    let mut f = index;
    let mut s = size.saturating_sub(1);
    let mut r = leaf_hash.to_vec();
    for p in proof {
        if s == 0 {
            return Err(err(RolePathErrorKind::InvalidValue, "path.length"));
        }
        if !f.is_multiple_of(2) || f == s {
            r = node_digest(hasher, alg, p, &r)?;
            while f.is_multiple_of(2) && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_digest(hasher, alg, &r, p)?;
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(err(RolePathErrorKind::InvalidValue, "path.length"));
    }
    if r == root {
        Ok(())
    } else {
        Err(err(RolePathErrorKind::ScopeMismatch, "root"))
    }
}

/// RFC 9162 section 2.1.4.2 over already width-checked digests.
pub(super) fn verify_consistency_math(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), RolePathError> {
    if old_size == 0 {
        return Err(err(RolePathErrorKind::InvalidValue, "oldSize"));
    }
    if old_size > new_size {
        return Err(err(RolePathErrorKind::MonotonicityViolation, "size"));
    }
    check_widths(alg, old_root, proof)?;
    if new_root.len() != alg.width() {
        return Err(err(RolePathErrorKind::Malformed, "root"));
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(err(RolePathErrorKind::InvalidValue, "path.length"));
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(err(RolePathErrorKind::ScopeMismatch, "root"))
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
        f >>= 1;
        s >>= 1;
    }
    let Some((seed, rest)) = path.split_first() else {
        return Err(err(RolePathErrorKind::InvalidValue, "path.length"));
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for c in rest {
        if s == 0 {
            return Err(err(RolePathErrorKind::InvalidValue, "path.length"));
        }
        if !f.is_multiple_of(2) || f == s {
            fr = node_digest(hasher, alg, c, &fr)?;
            sr = node_digest(hasher, alg, c, &sr)?;
            while f.is_multiple_of(2) && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_digest(hasher, alg, &sr, c)?;
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        return Err(err(RolePathErrorKind::InvalidValue, "path.length"));
    }
    if fr == old_root && sr == new_root {
        Ok(())
    } else {
        Err(err(RolePathErrorKind::ScopeMismatch, "root"))
    }
}
