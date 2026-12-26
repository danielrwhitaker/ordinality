//! Minimal DER and ECDSA-half helpers for the malleability examples, written
//! from X.690 so the tests don't trust the kernel. Shared by
//! `integration/backend_malleability.rs` and the on-ramp Statement_ID property
//! through `integration/support/mod.rs`.

#![allow(dead_code)]

use pqvcs_kernel_primitives::crypto::{Signature, MLDSA87_SIGNATURE_LEN};

/// The P-384 group order n (FIPS 186-5 / SEC 2), big-endian.
pub const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                      c7634d81f4372ddf581a0db248b0a77aecec196accc52973";

/// Parses `30 L 02 Lr r 02 Ls s` with short-form lengths; returns (r, s) as
/// unsigned big-endian integers without padding.
pub fn parse_der(sig: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(sig[0], 0x30);
    assert_eq!(
        usize::from(sig[1]),
        sig.len() - 2,
        "short-form sequence length"
    );
    let mut rest = &sig[2..];
    let mut ints = Vec::new();
    for _ in 0..2 {
        assert_eq!(rest[0], 0x02);
        let len = usize::from(rest[1]);
        assert!(len < 0x80);
        let v = &rest[2..2 + len];
        ints.push(strip(v).to_vec());
        rest = &rest[2 + len..];
    }
    assert!(rest.is_empty());
    (ints.remove(0), ints.remove(0))
}

pub fn strip(v: &[u8]) -> &[u8] {
    let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    &v[i..]
}

/// Minimal DER INTEGER contents for an unsigned value.
pub fn der_int(v: &[u8]) -> Vec<u8> {
    let v = strip(v);
    let mut out = Vec::new();
    if v.first().is_none_or(|b| b & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(v);
    out
}

pub fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    assert!(contents.len() < 0x80);
    [&[tag, contents.len() as u8][..], contents].concat()
}

pub fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[tlv(0x02, &der_int(r)), tlv(0x02, &der_int(s))].concat(),
    )
}

/// `a − b` for big-endian unsigned integers with `a > b`.
pub fn sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    let mut borrow = 0i16;
    for i in 0..out.len() {
        let ai = out.len() - 1 - i;
        let bi = (b.len() as isize) - 1 - (i as isize);
        let bv = if bi >= 0 {
            i16::from(b[bi as usize])
        } else {
            0
        };
        let mut d = i16::from(out[ai]) - bv - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[ai] = d as u8;
    }
    assert_eq!(borrow, 0);
    out
}

pub fn with_ecdsa(sig: &Signature, ecdsa: &[u8]) -> Signature {
    let mldsa = &sig.bytes()[..MLDSA87_SIGNATURE_LEN];
    Signature::new(sig.alg(), [mldsa, ecdsa].concat())
}

pub fn ecdsa_half(sig: &Signature) -> &[u8] {
    &sig.bytes()[MLDSA87_SIGNATURE_LEN..]
}

/// `sig` with its ECDSA half replaced by `(r, n − s)`.
pub fn high_s(sig: &Signature) -> Signature {
    let (r, s) = parse_der(ecdsa_half(sig));
    let n = hex::decode(P384_N).unwrap();
    with_ecdsa(sig, &der_sig(&r, &sub(&n, &s)))
}
