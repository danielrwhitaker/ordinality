//! Shared reader, writer and error type for the M4 record codecs.
//!
//! Implements the primitives of the approved wire table (`docs/m4/approved-wire-table.md`,
//! section 2) with the refusal labels and positions of its section 3.1:
//! `U` is 8-byte big-endian, `N` is 4-byte big-endian, `B(x)=N(len)||x`,
//! `D` is `B` of exactly 16 bytes, `K` is `B` of exactly 48 bytes,
//! `ID=B("sha384"|"sha512")||B(digest)`, and `SH` is the signed header
//! `B(profile)||B(algorithm)||L(B(48-byte Key_ID))`.
//!
//! Positions are zero-based offsets from the start of the record. A fixed-width
//! `B` with the wrong length is `Malformed` at its `N` prefix (assumption: the
//! table names no other label for it).

use std::fmt;

use crate::config::{Profile, ProfileSet};
use crate::error::RefusalReason;

/// Largest record payload accepted by these codecs (table bound W2).
pub const MAX_RECORD_BYTES: usize = 262_144;
/// Largest list count (table bound W4).
pub const MAX_LIST_ITEMS: usize = 65_536;

/// Why a record was refused (table section 3.1 labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordErrorKind {
    /// The tag is not the expected registered tag.
    UnknownRecord,
    /// The tag is registered but its profile, capability or carrier is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-size field.
    Truncated,
    /// Bytes remain after the last field.
    TrailingBytes,
    /// A count or length exceeds the remaining input or a stated bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound identifier differs from the expected pin or nested evidence.
    ScopeMismatch,
    /// A counter or epoch moves backward or repeats.
    MonotonicityViolation,
    /// A required preimage or section is missing; this is a proof state.
    Incomplete,
}

impl RecordErrorKind {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_RECORD_UNKNOWN",
            Self::NotEnabled => "ERR_RECORD_NOT_ENABLED",
            Self::Truncated => "ERR_RECORD_TRUNCATED",
            Self::TrailingBytes => "ERR_RECORD_TRAILING_BYTES",
            Self::Malformed => "ERR_RECORD_MALFORMED",
            Self::InvalidValue => "ERR_RECORD_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_RECORD_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_RECORD_MONOTONICITY",
            Self::Incomplete => "ERR_RECORD_INCOMPLETE",
        }
    }
}

/// A refusal with the byte offset of the decisive byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordError {
    /// What failed.
    pub kind: RecordErrorKind,
    /// Zero-based offset of the decisive byte (0 for state errors).
    pub offset: usize,
}

impl RecordError {
    /// Builds a refusal.
    pub const fn new(kind: RecordErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }

    /// The canonical refusal reason at the core boundary.
    pub const fn reason(&self) -> RefusalReason {
        match self.kind {
            RecordErrorKind::NotEnabled => RefusalReason::CapabilityUnavailable,
            _ => RefusalReason::MalformedInput,
        }
    }

    /// Refusal for a companion-gated format: admission is off until a signed
    /// capability manifest enables it. shortcut: no manifest exists in the core
    /// yet, so this always refuses; replace when the manifest task lands.
    pub const fn companion_gated() -> Self {
        Self::new(RecordErrorKind::NotEnabled, 0)
    }

    /// Refusal for bytes supplied by a client where only the server may generate them.
    pub const fn client_supplied() -> Self {
        Self::new(RecordErrorKind::NotEnabled, 0)
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at offset {}", self.kind.code(), self.offset)
    }
}

impl std::error::Error for RecordError {}

fn err(kind: RecordErrorKind, offset: usize) -> RecordError {
    RecordError::new(kind, offset)
}

fn add(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

/// Hash algorithm named by an `ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HashAlg {
    /// SHA-384, 48-byte digest.
    Sha384,
    /// SHA-512, 64-byte digest.
    Sha512,
}

impl HashAlg {
    /// ASCII name on the wire.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Sha384 => b"sha384",
            Self::Sha512 => b"sha512",
        }
    }

    /// Digest width in bytes.
    pub const fn width(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Exact digest width in bytes.
    pub const fn digest_len(self) -> usize {
        self.width()
    }

    /// Parses the wire ASCII algorithm identifier.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        if name == b"sha384" {
            Some(Self::Sha384)
        } else if name == b"sha512" {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

/// A typed digest: `B(alg)||B(digest)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TypedId {
    /// Hash algorithm.
    pub alg: HashAlg,
    /// Digest bytes, exactly `alg.width()` long.
    pub digest: Vec<u8>,
}

/// Wire profile named by a signed header.
pub const PROFILE_DEFAULT: &[u8] = b"pqvcs-profile-default-v1";
/// Strict profile name.
pub const PROFILE_STRICT: &[u8] = b"pqvcs-profile-strict-v1";
const ALG_STRICT: &[u8] = b"ML-DSA-87";
const ALG_COMPOSITE_RFC: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";
const ALG_COMPOSITE_INTERIM: &[u8] = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512";

/// A validated signed header (`SH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// Profile named by H2.
    pub profile: Profile,
    /// Algorithm identifier bytes (H3).
    pub algorithm: Vec<u8>,
    /// Component Key_IDs (H4): 1 for strict, 2 for composite.
    pub key_ids: Vec<[u8; 48]>,
    /// Offset of the first profile byte, the decisive byte for admission.
    pub profile_offset: usize,
}

impl SignedHeader {
    /// Admission against the profiles the log accepts. An inactive profile is
    /// refused here and never admitted.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        if active.contains(self.profile) {
            Ok(())
        } else {
            Err(err(RecordErrorKind::NotEnabled, self.profile_offset))
        }
    }

    /// Appends the canonical SH bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        let profile = match self.profile {
            Profile::Default => PROFILE_DEFAULT,
            Profile::Strict => PROFILE_STRICT,
        };
        put_b(out, profile)?;
        put_b(out, &self.algorithm)?;
        put_n(out, self.key_ids.len())?;
        for id in &self.key_ids {
            put_b(out, id)?;
        }
        Ok(())
    }
}

/// Scope fields shared by many records (`CTX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ctx {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Journal.
    pub journal: [u8; 16],
    /// Repository, empty for a domain operation.
    pub repo: Option<[u8; 16]>,
    /// Target log.
    pub target_log: [u8; 16],
    /// Policy epoch.
    pub policy_epoch: u64,
}

impl Ctx {
    /// Appends the canonical CTX bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.domain)?;
        put_b(out, &self.journal)?;
        put_b(out, self.repo.as_ref().map_or(&[][..], |r| &r[..]))?;
        put_b(out, &self.target_log)?;
        put_u64(out, self.policy_epoch);
        Ok(())
    }
}

/// A length-prefixed field: its bytes and the offset of the first content byte.
#[derive(Debug, Clone, Copy)]
pub struct Span<'a> {
    /// Field content.
    pub bytes: &'a [u8],
    /// Offset of the first content byte (the `N` prefix is at `start - 4`).
    pub start: usize,
}

impl Span<'_> {
    /// Offset of the `N` prefix.
    pub const fn prefix(&self) -> usize {
        self.start.saturating_sub(4)
    }
}

/// Cursor over one record.
#[derive(Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    /// Starts at offset 0.
    pub fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            base: 0,
        }
    }

    /// Reads inside a field's bytes; reported offsets stay absolute.
    pub fn within(span: Span<'a>) -> Self {
        Self {
            input: span.bytes,
            pos: 0,
            base: span.start,
        }
    }

    /// Absolute offset of the next unread byte.
    pub fn pos(&self) -> usize {
        add(self.base, self.pos)
    }

    fn end(&self) -> usize {
        add(self.base, self.input.len())
    }

    /// Error at the current position.
    pub fn error_here(&self, kind: RecordErrorKind) -> RecordError {
        err(kind, self.pos())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], RecordError> {
        let end = self.pos.checked_add(len).filter(|e| *e <= self.input.len());
        let bytes = end
            .and_then(|e| self.input.get(self.pos..e))
            .ok_or_else(|| err(RecordErrorKind::Truncated, self.end()))?;
        self.pos = add(self.pos, len);
        Ok(bytes)
    }

    /// Reads and matches the exact tag bytes (including the NUL).
    pub fn tag(&mut self, tag: &[u8]) -> Result<(), RecordError> {
        for (i, want) in tag.iter().enumerate() {
            match self.input.get(i) {
                Some(b) if b == want => {}
                Some(_) => return Err(err(RecordErrorKind::UnknownRecord, 0)),
                None => return Err(err(RecordErrorKind::Truncated, self.end())),
            }
        }
        self.pos = tag.len();
        Ok(())
    }

    /// `U`.
    pub fn u64(&mut self) -> Result<u64, RecordError> {
        let bytes = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(a))
    }

    /// `U` that must be one of `allowed`; otherwise `InvalidValue` at its last byte.
    pub fn u64_in(&mut self, allowed: &[u64]) -> Result<u64, RecordError> {
        let start = self.pos();
        let v = self.u64()?;
        if allowed.contains(&v) {
            Ok(v)
        } else {
            Err(err(RecordErrorKind::InvalidValue, add(start, 7)))
        }
    }

    /// `U` in an inclusive range; otherwise `InvalidValue` at its last byte.
    pub fn u64_range(&mut self, min: u64, max: u64) -> Result<u64, RecordError> {
        let start = self.pos();
        let v = self.u64()?;
        if (min..=max).contains(&v) {
            Ok(v)
        } else {
            Err(err(RecordErrorKind::InvalidValue, add(start, 7)))
        }
    }

    /// `N`.
    pub fn n(&mut self) -> Result<u32, RecordError> {
        let bytes = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(a))
    }

    /// `B`: a length beyond the remaining input is `Malformed` at the `N` prefix.
    pub fn b(&mut self) -> Result<Span<'a>, RecordError> {
        let prefix = self.pos();
        let len =
            usize::try_from(self.n()?).map_err(|_| err(RecordErrorKind::Malformed, prefix))?;
        let end = self.pos.checked_add(len).filter(|e| *e <= self.input.len());
        let Some(bytes) = end.and_then(|e| self.input.get(self.pos..e)) else {
            return Err(err(RecordErrorKind::Malformed, prefix));
        };
        let start = self.pos();
        self.pos = add(self.pos, len);
        Ok(Span { bytes, start })
    }

    /// `B` of exactly `width` bytes, else `Malformed` at the `N` prefix.
    pub fn b_exact(&mut self, width: usize) -> Result<Span<'a>, RecordError> {
        let span = self.b()?;
        if span.bytes.len() == width {
            Ok(span)
        } else {
            Err(err(RecordErrorKind::Malformed, span.prefix()))
        }
    }

    /// `B` bounded by `max` bytes, else `Malformed` at the `N` prefix.
    pub fn b_max(&mut self, max: usize) -> Result<Span<'a>, RecordError> {
        let span = self.b()?;
        if span.bytes.len() <= max {
            Ok(span)
        } else {
            Err(err(RecordErrorKind::Malformed, span.prefix()))
        }
    }

    /// `D`.
    pub fn d(&mut self) -> Result<[u8; 16], RecordError> {
        let span = self.b_exact(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(span.bytes);
        Ok(a)
    }

    /// `K`.
    pub fn k(&mut self) -> Result<[u8; 48], RecordError> {
        let span = self.b_exact(48)?;
        let mut a = [0u8; 48];
        a.copy_from_slice(span.bytes);
        Ok(a)
    }

    /// `ID`: an unknown algorithm name is `InvalidValue` at its first byte; a
    /// digest of the wrong width is `Malformed` at its `N` prefix.
    pub fn id(&mut self) -> Result<TypedId, RecordError> {
        let alg_span = self.b()?;
        let alg = [HashAlg::Sha384, HashAlg::Sha512]
            .into_iter()
            .find(|a| a.name() == alg_span.bytes)
            .ok_or_else(|| err(RecordErrorKind::InvalidValue, alg_span.start))?;
        let digest = self.b_exact(alg.width())?;
        Ok(TypedId {
            alg,
            digest: digest.bytes.to_vec(),
        })
    }

    /// `CTX`.
    pub fn ctx(&mut self) -> Result<Ctx, RecordError> {
        let domain = self.d()?;
        let journal = self.d()?;
        let repo_span = self.b()?;
        let repo = match repo_span.bytes.len() {
            0 => None,
            16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(repo_span.bytes);
                Some(a)
            }
            _ => return Err(err(RecordErrorKind::Malformed, repo_span.prefix())),
        };
        let target_log = self.d()?;
        let policy_epoch = self.u64()?;
        Ok(Ctx {
            domain,
            journal,
            repo,
            target_log,
            policy_epoch,
        })
    }

    /// `SH`. Unknown profile or algorithm, an algorithm of the other profile and
    /// a wrong Key_ID count are `InvalidValue`.
    pub fn signed_header(&mut self) -> Result<SignedHeader, RecordError> {
        let profile_span = self.b()?;
        let profile = if profile_span.bytes == PROFILE_STRICT {
            Profile::Strict
        } else if profile_span.bytes == PROFILE_DEFAULT {
            Profile::Default
        } else {
            return Err(err(RecordErrorKind::InvalidValue, profile_span.start));
        };
        let alg_span = self.b()?;
        let (known, want_ids): (bool, usize) = match profile {
            Profile::Strict => (alg_span.bytes == ALG_STRICT, 1),
            Profile::Default => (
                alg_span.bytes == ALG_COMPOSITE_RFC || alg_span.bytes == ALG_COMPOSITE_INTERIM,
                2,
            ),
        };
        if !known {
            return Err(err(RecordErrorKind::InvalidValue, alg_span.start));
        }
        let count_at = self.pos();
        let count =
            usize::try_from(self.n()?).map_err(|_| err(RecordErrorKind::Malformed, count_at))?;
        if count != want_ids {
            return Err(err(RecordErrorKind::InvalidValue, count_at));
        }
        let mut key_ids = Vec::new();
        for _ in 0..count {
            let span = self.b()?;
            let mut a = [0u8; 48];
            if span.bytes.len() != 48 {
                return Err(err(RecordErrorKind::InvalidValue, span.start));
            }
            a.copy_from_slice(span.bytes);
            key_ids.push(a);
        }
        Ok(SignedHeader {
            profile,
            algorithm: alg_span.bytes.to_vec(),
            key_ids,
            profile_offset: profile_span.start,
        })
    }

    /// Reads an `N` list count for items of at least `min_item` bytes. A count
    /// that cannot fit in the remaining input (checked before any allocation)
    /// or exceeds [`MAX_LIST_ITEMS`] is `Malformed` at the `N` prefix.
    pub fn count(&mut self, min_item: usize) -> Result<usize, RecordError> {
        let at = self.pos();
        let n = usize::try_from(self.n()?).map_err(|_| err(RecordErrorKind::Malformed, at))?;
        let remaining = self.input.len().saturating_sub(self.pos);
        let fits = n
            .checked_mul(min_item)
            .is_some_and(|need| need <= remaining);
        if n > MAX_LIST_ITEMS || !fits {
            return Err(err(RecordErrorKind::Malformed, at));
        }
        Ok(n)
    }

    /// `L(ID)`: sorted-by-encoded-bytes, unique when `ordered` is false.
    pub fn id_list(&mut self, ordered: bool) -> Result<Vec<TypedId>, RecordError> {
        let n = self.count(62)?;
        let mut out: Vec<TypedId> = Vec::new();
        let mut prev: Option<Vec<u8>> = None;
        for _ in 0..n {
            let at = self.pos();
            let id = self.id()?;
            let mut enc = Vec::new();
            put_id(&mut enc, &id)?;
            if let (false, Some(p)) = (ordered, prev.as_ref()) {
                if *p >= enc {
                    return Err(err(RecordErrorKind::InvalidValue, at));
                }
            }
            prev = Some(enc);
            out.push(id);
        }
        Ok(out)
    }

    /// The bytes consumed since the absolute offset `start`.
    pub fn since(&self, start: usize) -> &'a [u8] {
        let from = start.saturating_sub(self.base);
        self.input.get(from..self.pos).unwrap_or(&[])
    }

    /// `B(typedPK)` where `typedPK=B(algorithm)||B(publicBytes)`. An unknown
    /// algorithm is `InvalidValue` at its first byte; a public key of the wrong
    /// width is `Malformed` at its `N` prefix. Returns the profile the algorithm
    /// belongs to and the exact `typedPK` bytes.
    pub fn typed_pk(&mut self) -> Result<(Profile, &'a [u8]), RecordError> {
        let span = self.b()?;
        let mut inner = Reader::within(span);
        let alg = inner.b()?;
        let (profile, width) = if alg.bytes == ALG_STRICT {
            (Profile::Strict, 2592)
        } else if alg.bytes == ALG_COMPOSITE_RFC || alg.bytes == ALG_COMPOSITE_INTERIM {
            (Profile::Default, 2689)
        } else {
            return Err(err(RecordErrorKind::InvalidValue, alg.start));
        };
        inner.b_exact(width)?;
        inner.finish()?;
        Ok((profile, span.bytes))
    }

    /// Fails with `TrailingBytes` at the first unconsumed byte.
    pub fn finish(&self) -> Result<(), RecordError> {
        if self.pos < self.input.len() {
            Err(self.error_here(RecordErrorKind::TrailingBytes))
        } else {
            Ok(())
        }
    }
}

/// Rejects an oversized record before parsing.
pub fn check_record_size(input: &[u8]) -> Result<(), RecordError> {
    if input.len() > MAX_RECORD_BYTES {
        Err(err(RecordErrorKind::Malformed, 0))
    } else {
        Ok(())
    }
}

/// Appends `U`.
pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Appends `N`.
pub fn put_n(out: &mut Vec<u8>, v: usize) -> Result<(), RecordError> {
    let n = u32::try_from(v).map_err(|_| err(RecordErrorKind::Malformed, 0))?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

/// Appends `B`.
pub fn put_b(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), RecordError> {
    put_n(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// Appends `ID`.
pub fn put_id(out: &mut Vec<u8>, id: &TypedId) -> Result<(), RecordError> {
    put_b(out, id.alg.name())?;
    put_b(out, &id.digest)
}

/// Appends `L(ID)`.
pub fn put_id_list(out: &mut Vec<u8>, ids: &[TypedId]) -> Result<(), RecordError> {
    put_n(out, ids.len())?;
    for id in ids {
        put_id(out, id)?;
    }
    Ok(())
}

/// Independent byte-level encoders for tests. They share no code with the
/// production writers above.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod testenc {
    pub fn u(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }
    pub fn b(x: &[u8]) -> Vec<u8> {
        [(x.len() as u32).to_be_bytes().to_vec(), x.to_vec()].concat()
    }
    pub fn d(fill: u8) -> Vec<u8> {
        b(&[fill; 16])
    }
    pub fn k(fill: u8) -> Vec<u8> {
        b(&[fill; 48])
    }
    pub fn id384(fill: u8) -> Vec<u8> {
        [b(b"sha384"), b(&[fill; 48])].concat()
    }
    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        [(items.len() as u32).to_be_bytes().to_vec(), items.concat()].concat()
    }
    pub fn sh_strict() -> Vec<u8> {
        [
            b(b"pqvcs-profile-strict-v1"),
            b(b"ML-DSA-87"),
            list(&[k(0x4e)]),
        ]
        .concat()
    }
    pub fn sh_default() -> Vec<u8> {
        [
            b(b"pqvcs-profile-default-v1"),
            b(b"id-MLDSA87-ECDSA-P384-SHA512"),
            list(&[k(0xf5), k(0xae)]),
        ]
        .concat()
    }
    pub fn ctx(epoch: u64) -> Vec<u8> {
        [d(1), d(2), b(&[3; 16]), d(4), u(epoch)].concat()
    }

    /// A record laid out as named fields so a test can change one field and
    /// ask where it starts.
    #[derive(Clone)]
    pub struct Parts(pub Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        pub fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        pub fn at(&self, name: &str) -> usize {
            let mut at = 0;
            for (part, bytes) in &self.0 {
                if *part == name {
                    return at;
                }
                at += bytes.len();
            }
            panic!("unknown test part {name}");
        }
        pub fn with(&self, name: &str, v: Vec<u8>) -> Parts {
            let mut p = self.clone();
            let mut found = false;
            for (part, bytes) in &mut p.0 {
                if *part == name {
                    *bytes = v.clone();
                    found = true;
                }
            }
            assert!(found, "unknown test part {name}");
            p
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use testenc as e;

    // Feature: m4-server-core, Property AT-13/AT-C11: shared record primitives refuse exactly

    #[test]
    fn strict_header_is_96_bytes_and_admits_only_active_profiles() {
        let bytes = e::sh_strict();
        assert_eq!(bytes.len(), 96);
        let mut r = Reader::new(&bytes);
        let sh = r.signed_header().unwrap();
        assert_eq!(sh.profile, Profile::Strict);
        assert_eq!(sh.admit(&ProfileSet::singleton(Profile::Strict)), Ok(()));
        assert_eq!(
            sh.admit(&ProfileSet::singleton(Profile::Default)),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 4))
        );
        let mut out = Vec::new();
        sh.encode(&mut out).unwrap();
        assert_eq!(out, bytes);
    }

    #[test]
    fn header_mutants_fail_with_exact_positions() {
        // unknown profile
        let mut m = e::sh_strict();
        m[4] ^= 1;
        assert_eq!(
            Reader::new(&m).signed_header(),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 4))
        );
        // composite algorithm under the strict profile
        let m = [
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"id-MLDSA87-ECDSA-P384-SHA512"),
            e::list(&[e::k(1)]),
        ]
        .concat();
        assert_eq!(
            Reader::new(&m).signed_header(),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 31))
        );
        // strict with two Key_IDs
        let m = [
            e::b(b"pqvcs-profile-strict-v1"),
            e::b(b"ML-DSA-87"),
            e::list(&[e::k(1), e::k(2)]),
        ]
        .concat();
        assert_eq!(
            Reader::new(&m).signed_header(),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 40))
        );
        // composite with one Key_ID
        let m = [
            e::b(b"pqvcs-profile-default-v1"),
            e::b(b"id-MLDSA87-ECDSA-P384-SHA512"),
            e::list(&[e::k(1)]),
        ]
        .concat();
        assert_eq!(
            Reader::new(&m).signed_header(),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 60))
        );
    }

    #[test]
    fn lengths_are_checked_before_allocating() {
        // a count of 2^32-1 with no items
        let mut m = vec![0xff; 4];
        m.extend_from_slice(&[0; 8]);
        assert_eq!(
            Reader::new(&m).count(4),
            Err(RecordError::new(RecordErrorKind::Malformed, 0))
        );
        // a B length beyond the input
        assert_eq!(
            Reader::new(&[0, 0, 0, 9, 1, 2]).b().map(|s| s.start),
            Err(RecordError::new(RecordErrorKind::Malformed, 0))
        );
        // N cut short
        assert_eq!(
            Reader::new(&[0, 0]).n(),
            Err(RecordError::new(RecordErrorKind::Truncated, 2))
        );
    }

    #[test]
    fn id_rejects_unknown_algorithm_and_wrong_width() {
        let bad_alg = [e::b(b"sha385"), e::b(&[0; 48])].concat();
        assert_eq!(
            Reader::new(&bad_alg).id(),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 4))
        );
        let bad_width = [e::b(b"sha512"), e::b(&[0; 48])].concat();
        assert_eq!(
            Reader::new(&bad_width).id(),
            Err(RecordError::new(RecordErrorKind::Malformed, 10))
        );
    }

    #[test]
    fn id_list_must_be_sorted_and_unique() {
        let a = e::id384(1);
        let b = e::id384(2);
        let sorted = e::list(&[a.clone(), b.clone()]);
        assert_eq!(Reader::new(&sorted).id_list(false).map(|v| v.len()), Ok(2));
        let reversed = e::list(&[b.clone(), a.clone()]);
        assert_eq!(
            Reader::new(&reversed).id_list(false),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 4 + a.len()))
        );
        let dup = e::list(&[a.clone(), a.clone()]);
        assert_eq!(
            Reader::new(&dup).id_list(false),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 4 + a.len()))
        );
        assert_eq!(Reader::new(&dup).id_list(true).map(|v| v.len()), Ok(2));
    }

    #[test]
    fn ctx_roundtrips_and_checks_repo_width() {
        let bytes = e::ctx(7);
        assert_eq!(bytes.len(), 88);
        let ctx = Reader::new(&bytes).ctx().unwrap();
        let mut out = Vec::new();
        ctx.encode(&mut out).unwrap();
        assert_eq!(out, bytes);
        let bad = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(0)].concat();
        assert_eq!(
            Reader::new(&bad).ctx(),
            Err(RecordError::new(RecordErrorKind::Malformed, 40))
        );
    }

    #[test]
    fn tag_mismatch_is_unknown_record_at_zero() {
        assert_eq!(
            Reader::new(b"pqvcs/x/v1\0").tag(b"pqvcs/y/v1\0"),
            Err(RecordError::new(RecordErrorKind::UnknownRecord, 0))
        );
        assert_eq!(
            Reader::new(b"pqvcs/y").tag(b"pqvcs/y/v1\0"),
            Err(RecordError::new(RecordErrorKind::Truncated, 7))
        );
    }

    #[test]
    fn reasons_map_to_the_canonical_refusals() {
        assert_eq!(
            RecordError::new(RecordErrorKind::NotEnabled, 0).reason(),
            RefusalReason::CapabilityUnavailable
        );
        assert_eq!(
            RecordError::new(RecordErrorKind::Truncated, 3).reason(),
            RefusalReason::MalformedInput
        );
    }
}
