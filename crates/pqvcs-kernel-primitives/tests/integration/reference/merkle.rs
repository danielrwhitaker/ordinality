//! Reference Merkle tree, written directly from RFC 9162 section 2.1.
//!
//! It works on raw leaf data and hashes every leaf and node itself, with the
//! digest taken from `aws_lc_rs` through [`super::hash::digest_by_name`]. It
//! is deliberately naive: plain recursion over slices, no caching, no
//! iterative shortcuts. Nothing here calls `pqvcs_kernel`.
use super::hash::digest_by_name;

/// The largest power of two strictly less than `n` (`n >= 2`), as RFC 9162
/// section 2.1.1 defines `k`.
fn largest_power_of_two_below(n: usize) -> usize {
    assert!(n >= 2);
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// `MTH(D[n])` with leaf prefix `0x00` and node prefix `0x01`.
pub fn mth(alg: &str, d: &[Vec<u8>]) -> Vec<u8> {
    match d.len() {
        0 => digest_by_name(alg, b""),
        1 => digest_by_name(alg, &[&[0x00][..], &d[0]].concat()),
        n => {
            let k = largest_power_of_two_below(n);
            let left = mth(alg, &d[..k]);
            let right = mth(alg, &d[k..]);
            digest_by_name(alg, &[&[0x01][..], &left, &right].concat())
        }
    }
}

/// `PATH(m, D[n])`, the audit path of leaf `m` (0-based) in `d`.
pub fn path(alg: &str, m: usize, d: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let n = d.len();
    assert!(m < n);
    if n == 1 {
        return Vec::new();
    }
    let k = largest_power_of_two_below(n);
    if m < k {
        let mut p = path(alg, m, &d[..k]);
        p.push(mth(alg, &d[k..]));
        p
    } else {
        let mut p = path(alg, m - k, &d[k..]);
        p.push(mth(alg, &d[..k]));
        p
    }
}

/// `PROOF(m, D[n])` for `0 < m <= n`. For `m == n` the RFC's `SUBPROOF` base
/// case with `b = true` gives the empty proof.
pub fn proof(alg: &str, m: usize, d: &[Vec<u8>]) -> Vec<Vec<u8>> {
    assert!(0 < m && m <= d.len());
    subproof(alg, m, d, true)
}

/// `SUBPROOF(m, D[n], b)`.
fn subproof(alg: &str, m: usize, d: &[Vec<u8>], b: bool) -> Vec<Vec<u8>> {
    let n = d.len();
    if m == n {
        return if b { Vec::new() } else { vec![mth(alg, d)] };
    }
    let k = largest_power_of_two_below(n);
    if m <= k {
        let mut p = subproof(alg, m, &d[..k], b);
        p.push(mth(alg, &d[k..]));
        p
    } else {
        let mut p = subproof(alg, m - k, &d[k..], false);
        p.push(mth(alg, &d[..k]));
        p
    }
}
