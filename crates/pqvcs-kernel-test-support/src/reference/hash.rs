//! Reference Object_ID computation, from Requirements 2.3 and 2.4.
//!
//! The ID is the algorithm name, a colon and the lowercase hex digest of the
//! object's full encoding (which starts with its domain tag). The digest comes
//! straight from `aws_lc_rs`, not from the kernel's hash module.

use aws_lc_rs::digest;

/// SHA-384 or SHA-512 by spec name.
pub fn digest_by_name(alg_name: &str, data: &[u8]) -> Vec<u8> {
    let alg = match alg_name {
        "sha384" => &digest::SHA384,
        "sha512" => &digest::SHA512,
        other => panic!("reference: no hash algorithm {other}"),
    };
    digest::digest(alg, data).as_ref().to_vec()
}

/// Lowercase hex, written out by hand.
pub fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    s
}

/// The rendered Object_ID of an encoded object.
pub fn object_id_text(alg_name: &str, encoded: &[u8]) -> String {
    format!(
        "{alg_name}:{}",
        lower_hex(&digest_by_name(alg_name, encoded))
    )
}
