//! Strict reader primitives for the approved M4 wire table (docs/m4).
//!
//! Primitives: `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is
//! `N(len) || x`, `D` is a 16-byte `B`, `K` is a 48-byte `B`, `ID` is
//! `B(alg) || B(digest)`. Every length and count is checked against the
//! remaining input before anything is allocated (rule G3).
//!
//! Positions follow rule 3.1/3.1a: the byte offset from the start of the
//! record. A truncated fixed-width field reports the input length. A bad `U`
//! reports its last byte. A bad `B`, `D` or `K` reports its first content
//! byte, except that a length that overruns the input reports the first byte
//! of its `N` prefix. This module computes no hashes and holds no state.

use crate::config::{Profile, ProfileSet};

/// Largest list count any wire list may declare (rule W4).
pub const MAX_LIST_ITEMS: usize = 65_536;
/// Profile ID of the composite default profile.
pub const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
/// Profile ID of the strict ML-DSA-87 profile.
pub const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
/// Strict algorithm ID.
pub const ALG_STRICT: &[u8] = b"ML-DSA-87";
/// Composite algorithm ID (RFC ID).
pub const ALG_COMPOSITE_RFC: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";
/// Composite algorithm ID (interim ID).
pub const ALG_COMPOSITE_INTERIM: &[u8] = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512";

/// Refusal label from rule 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WireErrorKind {
    /// The tag is not the expected one.
    UnknownRecord,
    /// The record is registered but its profile, era or capability is off.
    NotEnabled,
    /// Input ends inside a fixed-width field.
    Truncated,
    /// Bytes remain after the last field.
    TrailingBytes,
    /// A count or length exceeds the remaining input or a bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound identifier differs from the expected pin.
    ScopeMismatch,
    /// A counter, size or cut moves backward or repeats.
    MonotonicityViolation,
    /// IssuanceSealed does not sit right after its land event.
    NonAdjacentSeal,
}

impl WireErrorKind {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_WIRE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_WIRE_NOT_ENABLED",
            Self::Truncated => "ERR_WIRE_TRUNCATED",
            Self::TrailingBytes => "ERR_WIRE_TRAILING_BYTES",
            Self::Malformed => "ERR_WIRE_MALFORMED",
            Self::InvalidValue => "ERR_WIRE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_WIRE_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_WIRE_MONOTONICITY_VIOLATION",
            Self::NonAdjacentSeal => "ERR_WIRE_NON_ADJACENT_SEAL",
        }
    }
}

/// A wire refusal: what failed, in which field, at which byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireError {
    /// Refusal label.
    pub kind: WireErrorKind,
    /// Zero-based byte offset from the start of the record.
    pub offset: usize,
    /// Field name from the wire table.
    pub field: &'static str,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.kind.code(),
            self.field,
            self.offset
        )
    }
}

impl std::error::Error for WireError {}

/// A parsed signed header (`SH`): profile, algorithm and component Key_IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// The profile named by the header.
    pub profile: Profile,
    /// The algorithm ID bytes.
    pub algorithm: Vec<u8>,
    /// One Key_ID (strict) or two (composite, ML-DSA-87 first).
    pub key_ids: Vec<[u8; 48]>,
}

/// Maps a profile to its canonical wire ID.
pub const fn profile_id(profile: Profile) -> &'static [u8] {
    match profile {
        Profile::Default => PROFILE_DEFAULT_ID,
        Profile::Strict => PROFILE_STRICT_ID,
    }
}

/// Maps a profile ID to its [`Profile`].
pub fn profile_from_id(id: &[u8]) -> Option<Profile> {
    if id == PROFILE_DEFAULT_ID {
        Some(Profile::Default)
    } else if id == PROFILE_STRICT_ID {
        Some(Profile::Strict)
    } else {
        None
    }
}

/// A forward-only reader over one record.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    prefix: usize,
    content: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    /// Starts reading at offset 0.
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            prefix: 0,
            content: 0,
            base: 0,
        }
    }

    /// A reader over `bytes`, a field whose first content byte sits at
    /// absolute offset `base`, so errors report offsets in the whole record.
    pub fn nested(bytes: &'a [u8], base: usize) -> Self {
        let mut r = Self::new(bytes);
        r.base = base;
        r.prefix = base;
        r.content = base;
        r
    }

    /// Absolute offset of the first content byte of the field read last.
    pub fn last_content(&self) -> usize {
        self.content
    }

    /// Current offset.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// An error of `kind` at an explicit offset.
    pub fn err_at(kind: WireErrorKind, field: &'static str, offset: usize) -> WireError {
        WireError {
            kind,
            offset,
            field,
        }
    }

    /// An error of `kind` at the decisive byte of the field read last: the
    /// last byte of a `U`, the first content byte of a `B`, `D` or `K`, or the
    /// first byte of an `N`.
    pub fn bad(&self, kind: WireErrorKind, field: &'static str) -> WireError {
        Self::err_at(kind, field, self.content)
    }

    /// An error of `kind` at the first byte of the field read last, including
    /// its `N` prefix.
    pub fn bad_start(&self, kind: WireErrorKind, field: &'static str) -> WireError {
        Self::err_at(kind, field, self.prefix)
    }

    fn take(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.buf.len())
            .ok_or(WireError {
                kind: WireErrorKind::Truncated,
                offset: self.base.saturating_add(self.buf.len()),
                field,
            })?;
        let slice = self.buf.get(self.pos..end).ok_or(WireError {
            kind: WireErrorKind::Truncated,
            offset: self.base.saturating_add(self.buf.len()),
            field,
        })?;
        self.prefix = self.base.saturating_add(self.pos);
        self.pos = end;
        Ok(slice)
    }

    /// Reads `len` raw bytes with no length prefix.
    pub fn fixed_raw(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], WireError> {
        let bytes = self.take(len, field)?;
        self.content = self.prefix;
        Ok(bytes)
    }

    /// The bytes read since relative position `start` (from [`Reader::pos`]).
    pub fn slice_from(&self, start: usize) -> &'a [u8] {
        self.buf.get(start..self.pos).unwrap_or_default()
    }

    /// Reads the exact tag bytes (including the trailing NUL).
    pub fn tag(&mut self, tag: &[u8]) -> Result<(), WireError> {
        let found = self.buf.get(..tag.len());
        match found {
            Some(bytes) if bytes == tag => {
                self.pos = tag.len();
                Ok(())
            }
            None if tag.starts_with(self.buf) && !self.buf.is_empty() => Err(WireError {
                kind: WireErrorKind::Truncated,
                offset: self.base.saturating_add(self.buf.len()),
                field: "tag",
            }),
            _ => Err(WireError {
                kind: WireErrorKind::UnknownRecord,
                offset: self.base,
                field: "tag",
            }),
        }
    }

    /// Reads a `U`.
    pub fn u(&mut self, field: &'static str) -> Result<u64, WireError> {
        let bytes = self.take(8, field)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        self.content = self.base.saturating_add(self.pos.saturating_sub(1));
        Ok(u64::from_be_bytes(raw))
    }

    /// Reads an `N`.
    pub fn n(&mut self, field: &'static str) -> Result<u32, WireError> {
        let bytes = self.take(4, field)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        self.content = self.prefix;
        Ok(u32::from_be_bytes(raw))
    }

    /// Reads a `B`.
    pub fn b(&mut self, field: &'static str) -> Result<&'a [u8], WireError> {
        let len = self.n(field)?;
        let start = self.prefix;
        let len = usize::try_from(len)
            .map_err(|_| Self::err_at(WireErrorKind::Malformed, field, start))?;
        if len > self.remaining() {
            return Err(Self::err_at(WireErrorKind::Malformed, field, start));
        }
        let content = self.base.saturating_add(self.pos);
        let bytes = self.take(len, field)?;
        self.prefix = start;
        self.content = content;
        Ok(bytes)
    }

    /// Reads a `B` of exactly `width` bytes.
    pub fn fixed(&mut self, width: usize, field: &'static str) -> Result<&'a [u8], WireError> {
        let bytes = self.b(field)?;
        if bytes.len() == width {
            Ok(bytes)
        } else {
            Err(self.bad_start(WireErrorKind::Malformed, field))
        }
    }

    /// Reads a `D` (16 bytes).
    pub fn d(&mut self, field: &'static str) -> Result<[u8; 16], WireError> {
        let mut out = [0u8; 16];
        out.copy_from_slice(self.fixed(16, field)?);
        Ok(out)
    }

    /// Reads a `K` (48 bytes).
    pub fn k(&mut self, field: &'static str) -> Result<[u8; 48], WireError> {
        let mut out = [0u8; 48];
        out.copy_from_slice(self.fixed(48, field)?);
        Ok(out)
    }

    /// Reads a raw native digest `B`: 48 (SHA-384) or 64 (SHA-512) bytes.
    /// Any other width is `InvalidValue` at the first content byte.
    pub fn digest(&mut self, field: &'static str) -> Result<&'a [u8], WireError> {
        let bytes = self.b(field)?;
        if bytes.len() == 48 || bytes.len() == 64 {
            Ok(bytes)
        } else {
            Err(self.bad(WireErrorKind::InvalidValue, field))
        }
    }

    /// Reads an `ID`: `B(sha384|sha512) || B(digest of that width)`.
    pub fn id(&mut self, field: &'static str) -> Result<(Vec<u8>, Vec<u8>), WireError> {
        let alg = self.b(field)?;
        let width = match alg {
            b"sha384" => 48,
            b"sha512" => 64,
            _ => return Err(self.bad(WireErrorKind::InvalidValue, field)),
        };
        let digest = self.fixed(width, field)?;
        Ok((alg.to_vec(), digest.to_vec()))
    }

    /// Reads a list count `N` and checks `count * min_item` against the
    /// remaining input before the caller allocates.
    pub fn count(&mut self, min_item: usize, field: &'static str) -> Result<usize, WireError> {
        let raw = self.n(field)?;
        let start = self.prefix;
        let count = usize::try_from(raw)
            .map_err(|_| Self::err_at(WireErrorKind::Malformed, field, start))?;
        let fits = count
            .checked_mul(min_item.max(1))
            .is_some_and(|need| need <= self.remaining());
        if count > MAX_LIST_ITEMS || !fits {
            return Err(Self::err_at(WireErrorKind::Malformed, field, start));
        }
        Ok(count)
    }

    /// Reads a signed header. The profile must be known (`InvalidValue` at the
    /// profile's first content byte), enabled in `enabled` (`NotEnabled` at the
    /// same byte), carry an algorithm of that profile and the right number of
    /// 48-byte component Key_IDs.
    pub fn signed_header(&mut self, enabled: &ProfileSet) -> Result<SignedHeader, WireError> {
        let profile_id = self.b("sh.profile")?;
        let profile = profile_from_id(profile_id)
            .ok_or_else(|| self.bad(WireErrorKind::InvalidValue, "sh.profile"))?;
        if !enabled.contains(profile) {
            return Err(self.bad(WireErrorKind::NotEnabled, "sh.profile"));
        }
        let algorithm = self.b("sh.algorithm")?;
        let (allowed, expected_ids): (&[&[u8]], usize) = match profile {
            Profile::Default => (&[ALG_COMPOSITE_RFC, ALG_COMPOSITE_INTERIM], 2),
            Profile::Strict => (&[ALG_STRICT], 1),
        };
        if !allowed.contains(&algorithm) {
            return Err(self.bad(WireErrorKind::InvalidValue, "sh.algorithm"));
        }
        let algorithm = algorithm.to_vec();
        let count = self.count(52, "sh.keyIds")?;
        if count != expected_ids {
            return Err(self.bad_start(WireErrorKind::InvalidValue, "sh.keyIds"));
        }
        let mut key_ids = Vec::with_capacity(count);
        for _ in 0..count {
            key_ids.push(self.k("sh.keyId")?);
        }
        Ok(SignedHeader {
            profile,
            algorithm,
            key_ids,
        })
    }

    /// Succeeds only when every byte has been consumed.
    pub fn finish(self) -> Result<(), WireError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(WireError {
                kind: WireErrorKind::TrailingBytes,
                offset: self.base.saturating_add(self.pos),
                field: "trailing",
            })
        }
    }
}

/// Independent test-side encoder for the primitives. It shares no code with
/// [`Reader`], so a codec bug cannot hide behind a matching encoder bug.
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

#[cfg(test)]
mod tests {
    use super::testenc as e;
    use super::*;

    #[test]
    fn strict_header_is_96_bytes_and_parses() {
        let bytes = e::sh_strict(7);
        assert_eq!(bytes.len(), 96);
        let mut r = Reader::new(&bytes);
        let sh = r.signed_header(&ProfileSet::all()).unwrap();
        assert_eq!(sh.profile, Profile::Strict);
        assert_eq!(sh.key_ids, vec![[7u8; 48]]);
        r.finish().unwrap();
    }

    #[test]
    fn inactive_profile_is_not_enabled_at_profile_byte() {
        let bytes = e::sh_strict(7);
        let only_default = ProfileSet::singleton(Profile::Default);
        let err = Reader::new(&bytes)
            .signed_header(&only_default)
            .unwrap_err();
        assert_eq!((err.kind, err.offset), (WireErrorKind::NotEnabled, 4));
    }

    #[test]
    fn count_overrun_is_malformed_at_n_prefix() {
        let bytes = [0xff, 0xff, 0xff, 0xff];
        let err = Reader::new(&bytes).count(1, "x").unwrap_err();
        assert_eq!((err.kind, err.offset), (WireErrorKind::Malformed, 0));
    }

    #[test]
    fn truncated_u_reports_input_length() {
        let err = Reader::new(&[0u8; 5]).u("x").unwrap_err();
        assert_eq!((err.kind, err.offset), (WireErrorKind::Truncated, 5));
    }
}
