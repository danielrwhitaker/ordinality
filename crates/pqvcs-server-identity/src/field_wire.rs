#![allow(missing_docs)]
//! Shared field-tagged wire codec primitives for `pqvcs-server-core` protocol
//! formats (`delegation_revocation`, `delegation_v2`, `http_request`,
//! `merge_record`, `merge_resolution`, and `repo_binding`).

use std::fmt;

use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{MAX_LIST_ITEMS, MAX_RECORD_BYTES};

const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
const CTX_ID_LEN: usize = 16;
const KEY_ID_LEN: usize = 48;
pub const MIN_KEY_ID_ITEM_LEN: usize = 52;

/// Machine-readable refusal code for a protocol-specific wire error label.
pub trait ErrorLabelCode: Copy {
    /// Stable machine-readable refusal code.
    fn code(self) -> &'static str;
}

/// Core refusal labels emitted by shared wire readers and writers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreWireLabel {
    UnknownRecord,
    Truncated,
    TrailingBytes,
    Malformed,
    InvalidValue,
}

/// Maps shared [`CoreWireLabel`] values onto a protocol module's `ErrorLabel`.
pub trait FromCoreWireLabel: ErrorLabelCode {
    fn from_core(label: CoreWireLabel) -> Self;
}

/// Refusal labels shared by field-tagged wire formats, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BaseErrorLabel {
    /// The record tag does not match this format.
    UnknownRecord,
    /// The record's capability, era, carrier, purpose, transport, or profile is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length or count exceeds the remaining input or a stated bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound context or pinned field differs from its pin.
    ScopeMismatch,
}

impl BaseErrorLabel {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_WIRE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_WIRE_NOT_ENABLED",
            Self::Truncated => "ERR_WIRE_TRUNCATED",
            Self::TrailingBytes => "ERR_WIRE_TRAILING_BYTES",
            Self::Malformed => "ERR_WIRE_MALFORMED",
            Self::InvalidValue => "ERR_WIRE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_WIRE_SCOPE_MISMATCH",
        }
    }
}

impl ErrorLabelCode for BaseErrorLabel {
    fn code(self) -> &'static str {
        BaseErrorLabel::code(self)
    }
}

impl FromCoreWireLabel for BaseErrorLabel {
    fn from_core(label: CoreWireLabel) -> Self {
        match label {
            CoreWireLabel::UnknownRecord => Self::UnknownRecord,
            CoreWireLabel::Truncated => Self::Truncated,
            CoreWireLabel::TrailingBytes => Self::TrailingBytes,
            CoreWireLabel::Malformed => Self::Malformed,
            CoreWireLabel::InvalidValue => Self::InvalidValue,
        }
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! impl_extended_error_label {
    ($name:ident) => {
        impl $crate::field_wire::ErrorLabelCode for $name {
            fn code(self) -> &'static str {
                $name::code(self)
            }
        }

        impl $crate::field_wire::FromCoreWireLabel for $name {
            fn from_core(label: $crate::field_wire::CoreWireLabel) -> Self {
                match label {
                    $crate::field_wire::CoreWireLabel::UnknownRecord => Self::UnknownRecord,
                    $crate::field_wire::CoreWireLabel::Truncated => Self::Truncated,
                    $crate::field_wire::CoreWireLabel::TrailingBytes => Self::TrailingBytes,
                    $crate::field_wire::CoreWireLabel::Malformed => Self::Malformed,
                    $crate::field_wire::CoreWireLabel::InvalidValue => Self::InvalidValue,
                }
            }
        }
    };
}
pub use crate::impl_extended_error_label;

/// A wire refusal with the table field name and decisive byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldWireError<L> {
    /// Refusal label.
    pub label: L,
    /// Field path using the names in the wire table.
    pub field: &'static str,
    /// Zero-based byte offset prescribed by table section 3.1/3.1a.
    pub offset: usize,
}

impl<L> FieldWireError<L> {
    pub const fn new(label: L, field: &'static str, offset: usize) -> Self {
        Self {
            label,
            field,
            offset,
        }
    }

    pub fn core(label: CoreWireLabel, field: &'static str, offset: usize) -> Self
    where
        L: FromCoreWireLabel,
    {
        Self::new(L::from_core(label), field, offset)
    }
}

impl<L: ErrorLabelCode> fmt::Display for FieldWireError<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.label.code(),
            self.field,
            self.offset
        )
    }
}

impl<L: ErrorLabelCode + fmt::Debug> std::error::Error for FieldWireError<L> {}

impl From<FieldWireError<BaseErrorLabel>> for DomainError {
    fn from(error: FieldWireError<BaseErrorLabel>) -> Self {
        let reason = match error.label {
            BaseErrorLabel::NotEnabled => RefusalReason::CapabilityUnavailable,
            BaseErrorLabel::ScopeMismatch => match error.field {
                "ctx.domain" | "home" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" | "scope.repoID" | "grant" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                "template" | "region" => RefusalReason::GenesisPinMismatch,
                _ => RefusalReason::MalformedInput,
            },
            BaseErrorLabel::UnknownRecord
            | BaseErrorLabel::Truncated
            | BaseErrorLabel::TrailingBytes
            | BaseErrorLabel::Malformed
            | BaseErrorLabel::InvalidValue => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Signature algorithms that may be named in a signed header or agent key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureAlgorithm {
    /// Pure ML-DSA-87, the strict-profile algorithm (`ML-DSA-87`).
    MlDsa87,
    /// RFC 10073 composite ML-DSA-87 + ECDSA P-384 algorithm.
    CompositeMlDsa87EcdsaP384,
    /// Interim empty-context composite ML-DSA-87 + ECDSA P-384 algorithm.
    InterimMlDsa87EcdsaP384,
}

impl SignatureAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn id(self) -> &'static [u8] {
        match self {
            Self::MlDsa87 => b"ML-DSA-87",
            Self::CompositeMlDsa87EcdsaP384 => b"id-MLDSA87-ECDSA-P384-SHA512",
            Self::InterimMlDsa87EcdsaP384 => b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// Profile this algorithm belongs to.
    pub const fn profile(self) -> Profile {
        match self {
            Self::MlDsa87 => Profile::Strict,
            Self::CompositeMlDsa87EcdsaP384 | Self::InterimMlDsa87EcdsaP384 => Profile::Default,
        }
    }

    pub fn from_id(id: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|algorithm| algorithm.id() == id)
    }

    const ALL: [Self; 3] = [
        Self::MlDsa87,
        Self::CompositeMlDsa87EcdsaP384,
        Self::InterimMlDsa87EcdsaP384,
    ];
}

/// A validated signed header (`SH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// Profile named by H2.
    pub profile: Profile,
    /// Signature algorithm named by H3.
    pub algorithm: SignatureAlgorithm,
    /// Component Key_IDs: one for strict ML-DSA-87, exactly two for composite.
    pub key_ids: Vec<[u8; KEY_ID_LEN]>,
}

/// The record context (`CTX`) pinned to a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepoCtx {
    /// Authority domain identifier.
    pub domain: [u8; CTX_ID_LEN],
    /// Domain journal identifier.
    pub journal: [u8; CTX_ID_LEN],
    /// Raw 16-byte repository identifier.
    pub repo: [u8; CTX_ID_LEN],
    /// Target log identifier.
    pub target_log: [u8; CTX_ID_LEN],
    /// Policy epoch.
    pub policy_epoch: u64,
}

/// Policy flags for decoding and encoding a signed header (`SH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedHeaderPolicy {
    /// Enforce `MAX_RECORD_BYTES` / `MAX_LIST_ITEMS` bounds during read/write.
    pub bounded: bool,
    /// Reject adjacent duplicate component Key_IDs in `sh.keyIDs`.
    pub reject_adjacent_duplicate_key_ids: bool,
}

fn signed_header_profile_from_id(id: &[u8]) -> Option<Profile> {
    if id == PROFILE_DEFAULT_ID {
        Some(Profile::Default)
    } else if id == PROFILE_STRICT_ID {
        Some(Profile::Strict)
    } else {
        None
    }
}

fn expected_key_count(profile: Profile) -> usize {
    match profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    }
}

fn array48(bytes: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut out = [0u8; KEY_ID_LEN];
    out.copy_from_slice(bytes);
    out
}

pub fn decode_signed_header<L: FromCoreWireLabel>(
    reader: &mut Reader<'_>,
    policy: SignedHeaderPolicy,
) -> Result<SignedHeader, FieldWireError<L>> {
    let profile_span = reader.b("sh.profile")?;
    let profile = signed_header_profile_from_id(profile_span.bytes).ok_or_else(|| {
        FieldWireError::core(
            CoreWireLabel::InvalidValue,
            "sh.profile",
            profile_span.content,
        )
    })?;

    let algorithm_span = reader.b("sh.algorithm")?;
    let algorithm = SignatureAlgorithm::from_id(algorithm_span.bytes).ok_or_else(|| {
        FieldWireError::core(
            CoreWireLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        )
    })?;
    if algorithm.profile() != profile {
        return Err(FieldWireError::core(
            CoreWireLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        ));
    }

    let (count, count_at) = if policy.bounded {
        reader.count_bounded(MIN_KEY_ID_ITEM_LEN, "sh.keyIDs")?
    } else {
        reader.count(MIN_KEY_ID_ITEM_LEN, "sh.keyIDs")?
    };
    if count != expected_key_count(profile) {
        return Err(FieldWireError::core(
            CoreWireLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }

    let mut key_ids = Vec::with_capacity(count);
    let mut previous: Option<[u8; KEY_ID_LEN]> = None;
    for _ in 0..count {
        let key_span = reader.fixed_b(KEY_ID_LEN, "sh.keyID")?;
        let key_id = array48(key_span.bytes);
        if policy.reject_adjacent_duplicate_key_ids && previous == Some(key_id) {
            return Err(FieldWireError::core(
                CoreWireLabel::InvalidValue,
                "sh.keyID",
                key_span.content,
            ));
        }
        previous = Some(key_id);
        key_ids.push(key_id);
    }
    Ok(SignedHeader {
        profile,
        algorithm,
        key_ids,
    })
}

pub fn encode_signed_header<L: FromCoreWireLabel>(
    header: &SignedHeader,
    out: &mut Vec<u8>,
    policy: SignedHeaderPolicy,
) -> Result<(), FieldWireError<L>> {
    let profile_id = match header.profile {
        Profile::Default => PROFILE_DEFAULT_ID,
        Profile::Strict => PROFILE_STRICT_ID,
    };
    if policy.bounded {
        put_b_bounded(out, profile_id, "sh.profile")?;
    } else {
        put_b(out, profile_id, "sh.profile")?;
    }
    let algorithm_at = if policy.bounded {
        put_b_bounded(out, header.algorithm.id(), "sh.algorithm")?
    } else {
        put_b(out, header.algorithm.id(), "sh.algorithm")?
    };
    if header.algorithm.profile() != header.profile {
        return Err(FieldWireError::core(
            CoreWireLabel::InvalidValue,
            "sh.algorithm",
            algorithm_at,
        ));
    }
    let count_at = out.len();
    if header.key_ids.len() != expected_key_count(header.profile) {
        return Err(FieldWireError::core(
            CoreWireLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    if policy.bounded {
        put_list_count(out, header.key_ids.len(), "sh.keyIDs")?;
    } else {
        put_n(out, header.key_ids.len(), "sh.keyIDs")?;
    }
    let mut previous: Option<[u8; KEY_ID_LEN]> = None;
    for key_id in &header.key_ids {
        let content_at = if policy.bounded {
            put_b_bounded(out, key_id, "sh.keyID")?
        } else {
            put_b(out, key_id, "sh.keyID")?
        };
        if policy.reject_adjacent_duplicate_key_ids && previous == Some(*key_id) {
            return Err(FieldWireError::core(
                CoreWireLabel::InvalidValue,
                "sh.keyID",
                content_at,
            ));
        }
        previous = Some(*key_id);
    }
    Ok(())
}

pub fn encode_repo_ctx<L: FromCoreWireLabel>(
    ctx: &RepoCtx,
    out: &mut Vec<u8>,
    bounded: bool,
) -> Result<(), FieldWireError<L>> {
    if bounded {
        put_b_bounded(out, &ctx.domain, "ctx.domain")?;
        put_b_bounded(out, &ctx.journal, "ctx.journal")?;
        put_b_bounded(out, &ctx.repo, "ctx.repo")?;
        put_b_bounded(out, &ctx.target_log, "ctx.targetLog")?;
        put_u_bounded(out, ctx.policy_epoch)?;
    } else {
        put_b(out, &ctx.domain, "ctx.domain")?;
        put_b(out, &ctx.journal, "ctx.journal")?;
        put_b(out, &ctx.repo, "ctx.repo")?;
        put_b(out, &ctx.target_log, "ctx.targetLog")?;
        put_u(out, ctx.policy_epoch);
    }
    Ok(())
}

pub fn put_u(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn put_n<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    len: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    let at = out.len();
    let len = u32::try_from(len)
        .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

pub fn put_b<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    bytes: &[u8],
    field: &'static str,
) -> Result<usize, FieldWireError<L>> {
    put_n(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

fn ensure_record_room<L: FromCoreWireLabel>(
    out: &[u8],
    additional: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    out.len()
        .checked_add(additional)
        .filter(|end| *end <= MAX_RECORD_BYTES)
        .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, out.len()))?;
    Ok(())
}

pub fn put_u_bounded<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    value: u64,
) -> Result<(), FieldWireError<L>> {
    ensure_record_room(out, 8, "record")?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

pub fn put_list_count<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    count: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    if count > MAX_LIST_ITEMS {
        return Err(FieldWireError::core(
            CoreWireLabel::Malformed,
            field,
            out.len(),
        ));
    }
    put_n_bounded(out, count, field)
}

pub fn put_n_bounded<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    len: usize,
    field: &'static str,
) -> Result<(), FieldWireError<L>> {
    let at = out.len();
    ensure_record_room(out, 4, field)?;
    let len = u32::try_from(len)
        .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

pub fn put_b_bounded<L: FromCoreWireLabel>(
    out: &mut Vec<u8>,
    bytes: &[u8],
    field: &'static str,
) -> Result<usize, FieldWireError<L>> {
    ensure_record_room(out, 4, field)?;
    let end = out
        .len()
        .checked_add(4)
        .and_then(|end| end.checked_add(bytes.len()))
        .filter(|end| *end <= MAX_RECORD_BYTES)
        .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, out.len()))?;
    let _ = end;
    put_n_bounded(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

/// A byte-string span and the positions needed by table section 3.1a.
#[derive(Debug, Clone, Copy)]
pub struct Span<'a> {
    pub bytes: &'a [u8],
    pub prefix: usize,
    pub content: usize,
}

/// Forward-only input cursor. All multi-byte arithmetic is checked before use.
#[derive(Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    pub fn take<L: FromCoreWireLabel>(
        &mut self,
        len: usize,
        field: &'static str,
    ) -> Result<&'a [u8], FieldWireError<L>> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.input.len());
        let Some(end) = end else {
            return Err(FieldWireError::core(
                CoreWireLabel::Truncated,
                field,
                self.input.len(),
            ));
        };
        let bytes = self.input.get(self.pos..end).ok_or_else(|| {
            FieldWireError::core(CoreWireLabel::Truncated, field, self.input.len())
        })?;
        self.pos = end;
        Ok(bytes)
    }

    pub fn tag<L: FromCoreWireLabel>(&mut self, tag: &[u8]) -> Result<(), FieldWireError<L>> {
        if self.input.len() < tag.len() {
            if tag.starts_with(self.input) {
                return Err(FieldWireError::core(
                    CoreWireLabel::Truncated,
                    "tag",
                    self.input.len(),
                ));
            }
            return Err(FieldWireError::core(CoreWireLabel::UnknownRecord, "tag", 0));
        }
        if self.input.get(..tag.len()) == Some(tag) {
            self.pos = tag.len();
            Ok(())
        } else {
            Err(FieldWireError::core(CoreWireLabel::UnknownRecord, "tag", 0))
        }
    }

    pub fn u<L: FromCoreWireLabel>(
        &mut self,
        field: &'static str,
    ) -> Result<(u64, usize), FieldWireError<L>> {
        let start = self.pos;
        let bytes = self.take(8, field)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok((u64::from_be_bytes(raw), start.saturating_add(7)))
    }

    pub fn n<L: FromCoreWireLabel>(
        &mut self,
        field: &'static str,
    ) -> Result<(u32, usize), FieldWireError<L>> {
        let prefix = self.pos;
        let bytes = self.take(4, field)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        Ok((u32::from_be_bytes(raw), prefix))
    }

    pub fn b<L: FromCoreWireLabel>(
        &mut self,
        field: &'static str,
    ) -> Result<Span<'a>, FieldWireError<L>> {
        let (len32, prefix) = self.n(field)?;
        let len = usize::try_from(len32)
            .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, prefix))?;
        if len > self.remaining() {
            return Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                prefix,
            ));
        }
        let content = self.pos;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, prefix))?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, prefix))?;
        self.pos = end;
        Ok(Span {
            bytes,
            prefix,
            content,
        })
    }

    pub fn b_max<L: FromCoreWireLabel>(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<Span<'a>, FieldWireError<L>> {
        let span = self.b(field)?;
        if span.bytes.len() <= max {
            Ok(span)
        } else {
            Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                span.prefix,
            ))
        }
    }

    pub fn fixed_b<L: FromCoreWireLabel>(
        &mut self,
        width: usize,
        field: &'static str,
    ) -> Result<Span<'a>, FieldWireError<L>> {
        let span = self.b(field)?;
        if span.bytes.len() == width {
            Ok(span)
        } else {
            Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                span.prefix,
            ))
        }
    }

    pub fn count<L: FromCoreWireLabel>(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), FieldWireError<L>> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        if needed > self.remaining() {
            return Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                count_at,
            ));
        }
        Ok((count, count_at))
    }

    pub fn count_bounded<L: FromCoreWireLabel>(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), FieldWireError<L>> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| FieldWireError::core(CoreWireLabel::Malformed, field, count_at))?;
        if count > MAX_LIST_ITEMS || needed > self.remaining() {
            return Err(FieldWireError::core(
                CoreWireLabel::Malformed,
                field,
                count_at,
            ));
        }
        Ok((count, count_at))
    }

    pub fn finish<L: FromCoreWireLabel>(&self) -> Result<(), FieldWireError<L>> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(FieldWireError::core(
                CoreWireLabel::TrailingBytes,
                "trailing",
                self.pos,
            ))
        }
    }
}

#[doc(hidden)]
pub fn test_b(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

#[doc(hidden)]
pub trait FieldWireDomainError: Sized {
    fn into_domain_error(error: FieldWireError<Self>) -> pqvcs_server_error::error::DomainError;
}

impl<L: FieldWireDomainError> From<FieldWireError<L>> for pqvcs_server_error::error::DomainError {
    fn from(error: FieldWireError<L>) -> Self {
        L::into_domain_error(error)
    }
}
