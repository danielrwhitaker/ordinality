//! Re-exports of `pqvcs_wire::wire` plus crate-internal test encoding helpers.

pub use pqvcs_wire::wire::*;

#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod testenc {
    pub fn u(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }
    pub fn b(x: &[u8]) -> Vec<u8> {
        let mut out = (x.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(x);
        out
    }
    pub fn d(fill: u8) -> Vec<u8> {
        b(&[fill; 16])
    }
    pub fn k(fill: u8) -> Vec<u8> {
        b(&[fill; 48])
    }
    pub fn id384(fill: u8) -> Vec<u8> {
        let mut out = b(b"sha384");
        out.extend(b(&[fill; 48]));
        out
    }
    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = (items.len() as u32).to_be_bytes().to_vec();
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
    /// Strict signed header with one Key_ID filled with `fill`.
    pub fn sh_strict(fill: u8) -> Vec<u8> {
        let mut out = b(super::PROFILE_STRICT_ID);
        out.extend(b(super::ALG_STRICT));
        out.extend(list(&[k(fill)]));
        out
    }
    /// Composite signed header with two Key_IDs.
    pub fn sh_composite(fill: u8) -> Vec<u8> {
        let mut out = b(super::PROFILE_DEFAULT_ID);
        out.extend(b(super::ALG_COMPOSITE_RFC));
        out.extend(list(&[k(fill), k(fill.wrapping_add(1))]));
        out
    }
}
