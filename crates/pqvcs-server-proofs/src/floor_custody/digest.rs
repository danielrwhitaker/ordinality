//! Deny-entry canonical digest helpers for floor custody.

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_identity::identity_replay::NativeDigest;

use crate::floor_custody::FloorCustodyError;
use crate::intake_fence::{DenyEntry, VerifyError};

/// Maximum native digest width supported by `HashAlg` (`Sha384` = 48, `Sha512` = 64).
pub(super) const MAX_NATIVE_DIGEST_WIDTH: usize = 64;

/// Encodes `entry` into `encode_buf` and computes its native digest into a stack buffer.
pub(super) fn deny_entry_digest_stack<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    entry: &DenyEntry,
    encode_buf: &mut Vec<u8>,
) -> Result<([u8; MAX_NATIVE_DIGEST_WIDTH], usize), FloorCustodyError> {
    entry.encode_into(encode_buf)?;
    let mut digest_buf = [0u8; MAX_NATIVE_DIGEST_WIDTH];
    let written = digester
        .digest_into(algorithm.name(), encode_buf, &mut digest_buf)
        .ok_or(VerifyError::HasherUnavailable)?;
    if written == algorithm.width() {
        Ok((digest_buf, written))
    } else {
        Err(VerifyError::HasherUnavailable.into())
    }
}

/// Native digest of the exact canonical deny-entry bytes, reusing `buf` for encoding.
pub fn deny_entry_digest_into<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    entry: &DenyEntry,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, FloorCustodyError> {
    entry.encode_into(buf)?;
    let digest = digester
        .digest(algorithm.name(), buf)
        .ok_or(VerifyError::HasherUnavailable)?;
    if digest.len() == algorithm.width() {
        Ok(digest)
    } else {
        Err(VerifyError::HasherUnavailable.into())
    }
}

/// Native digest of the exact canonical deny-entry bytes.
pub fn deny_entry_digest<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    entry: &DenyEntry,
) -> Result<Vec<u8>, FloorCustodyError> {
    let mut buf = Vec::new();
    deny_entry_digest_into(digester, algorithm, entry, &mut buf)
}
