//! Small deterministic encoders for signing inputs and stored effect results.
//!
//! These bytes are boundary artifacts for simulation and adapter tests. They
//! are not a wire-format freeze and intentionally use no general serialization
//! framework.

use crate::error::{DomainError, RefusalReason};

pub(crate) fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), DomainError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| DomainError::refused(RefusalReason::BoundExceeded))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn push_len_prefixed_saturating(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn canonical_bytes(
    tag: &'static [u8],
    fields: &[&[u8]],
) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    out.push(0);
    for field in fields {
        push_len_prefixed(&mut out, field)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_len_prefixed_saturating_encodes_big_endian_length_and_payload() {
        let mut out = Vec::new();
        push_len_prefixed_saturating(&mut out, b"");
        push_len_prefixed_saturating(&mut out, b"abc");
        assert_eq!(out, vec![0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c']);
    }

    #[test]
    fn push_len_prefixed_matches_saturating_for_in_range_slices() {
        let mut fallible = Vec::new();
        let mut saturating = Vec::new();
        push_len_prefixed(&mut fallible, b"payload").expect("in-range slice succeeds");
        push_len_prefixed_saturating(&mut saturating, b"payload");
        assert_eq!(fallible, saturating);
    }

    #[test]
    fn push_u64_encodes_big_endian_bytes() {
        let mut out = Vec::new();
        push_u64(&mut out, 0x0102_0304_0506_0708);
        assert_eq!(out, vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    }
}
