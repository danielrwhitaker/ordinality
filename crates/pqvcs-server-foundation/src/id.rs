//! Fixed-width typed identifiers used across the server-core boundary.
//!
//! The identifiers are opaque here. The core deliberately has no cryptographic
//! hash implementation: derivation and verification of cryptographic digests
//! belong outside this sans-I/O crate. What the core does enforce is width,
//! ordering, copying without secrets, and distinct types for distinct roles.

use std::fmt;

use pqvcs_server_error::error::{DomainError, RefusalReason};

/// Length of an authority-domain identifier in bytes.
pub const AUTHORITY_DOMAIN_ID_LEN: usize = 16;
/// Length of a log identifier in bytes.
pub const LOG_ID_LEN: usize = 16;
/// Length of a repository-log identifier in bytes.
pub const REPO_LOG_ID_LEN: usize = 16;
/// Length of a genesis pin in bytes.
pub const GENESIS_PIN_LEN: usize = 48;
/// Length of the domain-separated digest accepted by root signing in bytes.
pub const DIGEST48_LEN: usize = 48;
/// Length of an idempotent signing-request identifier in bytes.
pub const SIGN_REQUEST_ID_LEN: usize = 16;

fn hex_digit(nibble: u8) -> u8 {
    match nibble {
        0 => b'0',
        1 => b'1',
        2 => b'2',
        3 => b'3',
        4 => b'4',
        5 => b'5',
        6 => b'6',
        7 => b'7',
        8 => b'8',
        9 => b'9',
        10 => b'a',
        11 => b'b',
        12 => b'c',
        13 => b'd',
        14 => b'e',
        15 => b'f',
        _ => b'?',
    }
}

#[doc(hidden)]
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from(hex_digit(byte >> 4)));
        out.push(char::from(hex_digit(byte & 0x0f)));
    }
    out
}

fn slice_to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], DomainError> {
    if bytes.len() != N {
        return Err(DomainError::refused(RefusalReason::MalformedInput));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

macro_rules! impl_fixed_id_fmt {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.hex())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.hex())
            }
        }
    };
}

/// The 16-byte identifier of one authority domain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorityDomainId([u8; AUTHORITY_DOMAIN_ID_LEN]);

impl AuthorityDomainId {
    /// Length in bytes.
    pub const LEN: usize = AUTHORITY_DOMAIN_ID_LEN;

    /// Wraps exactly the fixed-width byte array.
    pub const fn from_array(bytes: [u8; AUTHORITY_DOMAIN_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        slice_to_array(bytes).map(Self)
    }

    /// Borrows the bytes.
    pub const fn as_bytes(&self) -> &[u8; AUTHORITY_DOMAIN_ID_LEN] {
        &self.0
    }

    /// Copies the bytes into a fixed-width array.
    pub const fn to_array(self) -> [u8; AUTHORITY_DOMAIN_ID_LEN] {
        self.0
    }

    /// Lowercase hexadecimal form, for deterministic paths and diagnostics.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }

    /// Whether every byte is zero. This is an inspection helper, not a
    /// validity rule: collision-resistant zero-valued digests are not
    /// special-cased by the type system.
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

impl_fixed_id_fmt!(AuthorityDomainId);

/// The opaque 16-byte identifier of one concrete log instance.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LogId([u8; LOG_ID_LEN]);

impl LogId {
    /// Length in bytes.
    pub const LEN: usize = LOG_ID_LEN;

    /// Wraps exactly the fixed-width byte array.
    pub const fn from_array(bytes: [u8; LOG_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        slice_to_array(bytes).map(Self)
    }

    /// Borrows the bytes.
    pub const fn as_bytes(&self) -> &[u8; LOG_ID_LEN] {
        &self.0
    }

    /// Copies the bytes into a fixed-width array.
    pub const fn to_array(self) -> [u8; LOG_ID_LEN] {
        self.0
    }

    /// Lowercase hexadecimal form, for deterministic paths and diagnostics.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }

    /// Whether every byte is zero. This is an inspection helper, not a
    /// validity rule: collision-resistant zero-valued digests are not
    /// special-cased by the type system.
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

impl_fixed_id_fmt!(LogId);

/// The opaque 16-byte identifier of a repository log within an authority domain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepoLogId([u8; REPO_LOG_ID_LEN]);

impl RepoLogId {
    /// Length in bytes.
    pub const LEN: usize = REPO_LOG_ID_LEN;

    /// Wraps exactly the fixed-width byte array.
    pub const fn from_array(bytes: [u8; REPO_LOG_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        slice_to_array(bytes).map(Self)
    }

    /// Borrows the bytes.
    pub const fn as_bytes(&self) -> &[u8; REPO_LOG_ID_LEN] {
        &self.0
    }

    /// Copies the bytes into a fixed-width array.
    pub const fn to_array(self) -> [u8; REPO_LOG_ID_LEN] {
        self.0
    }

    /// Lowercase hexadecimal form, for deterministic paths and diagnostics.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }

    /// Whether every byte is zero. This is an inspection helper, not a
    /// validity rule: collision-resistant zero-valued digests are not
    /// special-cased by the type system.
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

impl_fixed_id_fmt!(RepoLogId);

/// The opaque 48-byte pin of the genesis configuration that starts a log lineage.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GenesisPin([u8; GENESIS_PIN_LEN]);

impl GenesisPin {
    /// Length in bytes.
    pub const LEN: usize = GENESIS_PIN_LEN;

    /// Wraps exactly the fixed-width byte array.
    pub const fn from_array(bytes: [u8; GENESIS_PIN_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        slice_to_array(bytes).map(Self)
    }

    /// Borrows the bytes.
    pub const fn as_bytes(&self) -> &[u8; GENESIS_PIN_LEN] {
        &self.0
    }

    /// Copies the bytes into a fixed-width array.
    pub const fn to_array(self) -> [u8; GENESIS_PIN_LEN] {
        self.0
    }

    /// Lowercase hexadecimal form, for deterministic paths and diagnostics.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }

    /// Whether every byte is zero. This is an inspection helper, not a
    /// validity rule: collision-resistant zero-valued digests are not
    /// special-cased by the type system.
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

impl_fixed_id_fmt!(GenesisPin);

/// A 48-byte domain-separated digest accepted for signing or carried in a receipt.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest48([u8; DIGEST48_LEN]);

impl Digest48 {
    /// Length in bytes.
    pub const LEN: usize = DIGEST48_LEN;

    /// Wraps exactly the fixed-width byte array.
    pub const fn from_array(bytes: [u8; DIGEST48_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        slice_to_array(bytes).map(Self)
    }

    /// Borrows the bytes.
    pub const fn as_bytes(&self) -> &[u8; DIGEST48_LEN] {
        &self.0
    }

    /// Copies the bytes into a fixed-width array.
    pub const fn to_array(self) -> [u8; DIGEST48_LEN] {
        self.0
    }

    /// Lowercase hexadecimal form, for deterministic paths and diagnostics.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }

    /// Whether every byte is zero. This is an inspection helper, not a
    /// validity rule: collision-resistant zero-valued digests are not
    /// special-cased by the type system.
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

impl_fixed_id_fmt!(Digest48);

/// A 16-byte idempotency key for one signing request.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignRequestId([u8; SIGN_REQUEST_ID_LEN]);

impl SignRequestId {
    /// Length in bytes.
    pub const LEN: usize = SIGN_REQUEST_ID_LEN;

    /// Wraps exactly the fixed-width byte array.
    pub const fn from_array(bytes: [u8; SIGN_REQUEST_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        slice_to_array(bytes).map(Self)
    }

    /// Borrows the bytes.
    pub const fn as_bytes(&self) -> &[u8; SIGN_REQUEST_ID_LEN] {
        &self.0
    }

    /// Copies the bytes into a fixed-width array.
    pub const fn to_array(self) -> [u8; SIGN_REQUEST_ID_LEN] {
        self.0
    }

    /// Lowercase hexadecimal form, for deterministic paths and diagnostics.
    pub fn hex(self) -> String {
        hex_lower(&self.0)
    }

    /// Whether every byte is zero. This is an inspection helper, not a
    /// validity rule: collision-resistant zero-valued digests are not
    /// special-cased by the type system.
    pub fn is_zero(&self) -> bool {
        is_all_zero(&self.0)
    }
}

impl_fixed_id_fmt!(SignRequestId);

#[doc(hidden)]
pub const fn u64_to_be_bytes16(value: u64) -> [u8; 16] {
    (value as u128).to_be_bytes()
}

impl SignRequestId {
    /// Deterministically constructs a request ID from a small integer. This is
    /// primarily useful for tests and simulations; production callers choose
    /// globally unique request IDs.
    pub const fn from_u64(value: u64) -> Self {
        Self(u64_to_be_bytes16(value))
    }
}

/// A caller-selected identifier for one core operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OperationId(u64);

impl OperationId {
    /// Wraps a nonzero operation number.
    pub fn new(value: u64) -> Result<Self, DomainError> {
        if value == 0 {
            Err(DomainError::refused(RefusalReason::MalformedInput))
        } else {
            Ok(Self(value))
        }
    }

    /// The raw operation number.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u64_to_be_bytes16_matches_zero_padded_big_endian_layout() {
        assert_eq!(u64_to_be_bytes16(0), [0; 16]);
        assert_eq!(
            u64_to_be_bytes16(1),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            u64_to_be_bytes16(u64::MAX),
            [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
        assert_eq!(
            u64_to_be_bytes16(0x0102_0304_0506_0708),
            [0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }
}
