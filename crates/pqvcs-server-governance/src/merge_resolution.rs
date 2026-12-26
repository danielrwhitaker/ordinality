//! `merge-resolution/v1` wire records (approved wire table 1.24).
//!
//! A merge resolution is the signed object referenced by change/evidence form 3
//! for one conflicted path. Its complete payload is
//!
//! ```text
//! tag(pqvcs/merge-resolution/v1) || SH || CTX || ID(conflict) || B(path)
//! || U(mode) || B(objectDigest)
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, `ID` is `B("sha384"|"sha512")||B(digest)`, `SH` is
//! `B(profile)||B(algorithm)||L(B(48-byte component Key_ID))`, and `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. This record
//! always belongs to a repository merge, so `ctx.repo` is exactly the 16 raw
//! repository bytes and never the empty domain-operation encoding.
//!
//! Modes are the merge-conflict modes: 0 absent/empty, 1 blob, 2 executable,
//! 3 symlink, 4 gitlink and 5 directory. Because mode 0 names the absence of a
//! chosen object, its digest is empty; every other mode has a nonempty digest.
//! The digest width is not a separate wire degree of freedom: it is pinned by
//! the verifier's recomputation of the chosen object. `path` uses the
//! approved W3 wire form: at most 4,096 bytes, with nonempty `/`-separated
//! segments of 1 through 255 ASCII letters, digits, `.`, `_` or `-`, excluding
//! `.` and `..` segments.
//!
//! The pure codec does not recompute merges, load trees, resolve policy or
//! verify signatures. [`Expect`] therefore pins the complete context, the prior
//! conflict fingerprint, the conflicted path and the independently recomputed
//! chosen result. A conflict ID that does not match that recomputation is
//! `StaleResolution` at the first content byte of the conflict ID. A path,
//! mode or object digest that does not match the recomputed result is
//! `ScopeMismatch`. Whether that path is authorized for the signer, signer
//! eligibility at the pre-state and signature verification remain verifier
//! responsibilities outside this byte codec. A resolution is evidence only and
//! is never an approval.
//!
//! This module is self-contained. It is only the canonical byte boundary and
//! the profile/status admission gate; it computes no hashes and changes no
//! state. A payload larger than table bound W2 is `Malformed` at offset 0.
//! Lengths and counts are checked against the remaining input with checked
//! arithmetic before any allocation, so allocation is bounded by the input
//! already supplied.

#![warn(missing_docs)]

use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_identity::field_wire::{
    decode_signed_header, encode_repo_ctx, encode_signed_header, impl_extended_error_label, put_b,
    put_u, BaseErrorLabel, FieldWireError, Reader, SignedHeaderPolicy,
};

/// Exact record tag, including its terminal NUL (26 bytes).
pub const TAG: &[u8] = b"pqvcs/merge-resolution/v1\0";
/// Width of every `D` identifier and of the repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Width of a component Key_ID.
pub const KEY_ID_LEN: usize = 48;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;
/// Largest path in bytes.
pub const MAX_PATH_BYTES: usize = pqvcs_server_ops::path::MAX_PATH_BYTES;
/// Largest single non-authority-event record payload in bytes (table bound W2).
pub const MAX_RECORD_BYTES: usize = 262_144;

#[doc(hidden)]
pub const SH_PROFILE_CONTENT_OFFSET: usize = 30;
const SIGNED_HEADER_POLICY: SignedHeaderPolicy = SignedHeaderPolicy {
    bounded: false,
    reject_adjacent_duplicate_key_ids: true,
};

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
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
    /// The conflict ID does not match the verifier's recomputed conflict.
    StaleResolution,
}

impl ErrorLabel {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => BaseErrorLabel::UnknownRecord.code(),
            Self::NotEnabled => BaseErrorLabel::NotEnabled.code(),
            Self::Truncated => BaseErrorLabel::Truncated.code(),
            Self::TrailingBytes => BaseErrorLabel::TrailingBytes.code(),
            Self::Malformed => BaseErrorLabel::Malformed.code(),
            Self::InvalidValue => BaseErrorLabel::InvalidValue.code(),
            Self::ScopeMismatch => BaseErrorLabel::ScopeMismatch.code(),
            Self::StaleResolution => "ERR_WIRE_STALE_RESOLUTION",
        }
    }
}

impl_extended_error_label!(ErrorLabel);

/// A wire refusal with the table field name and decisive byte offset.
pub type WireError = FieldWireError<ErrorLabel>;

impl pqvcs_server_identity::field_wire::FieldWireDomainError for ErrorLabel {
    fn into_domain_error(error: WireError) -> DomainError {
        let reason = match error.label {
            ErrorLabel::NotEnabled => RefusalReason::CapabilityUnavailable,
            ErrorLabel::ScopeMismatch => match error.field {
                "ctx.domain" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue
            | ErrorLabel::StaleResolution => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Signature algorithm and validated signed header (`SH`) shared across v2 wire formats.
pub use pqvcs_server_identity::field_wire::{SignatureAlgorithm, SignedHeader};

/// Hash algorithm named by an object `ID`.
pub use pqvcs_server_foundation::rec_codec::HashAlg as HashAlgorithm;

/// A typed object ID.
///
/// The digest must be exactly [`HashAlgorithm::digest_len`] bytes. Public
/// fields mean callers can construct a bad width, so the encoder revalidates
/// that invariant instead of emitting non-canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectId {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Raw digest bytes.
    pub digest: Vec<u8>,
}

/// The record context (`CTX`) pinned to the repository merge.
pub use pqvcs_server_identity::field_wire::RepoCtx as Ctx;

/// Merge object mode discriminants, shared with `merge-conflict/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeMode {
    /// 0: the path is absent or empty in the chosen result.
    AbsentEmpty,
    /// 1: a regular blob.
    Blob,
    /// 2: an executable blob.
    Executable,
    /// 3: a symbolic link.
    Symlink,
    /// 4: a gitlink.
    Gitlink,
    /// 5: a directory.
    Directory,
}

impl MergeMode {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::AbsentEmpty => 0,
            Self::Blob => 1,
            Self::Executable => 2,
            Self::Symlink => 3,
            Self::Gitlink => 4,
            Self::Directory => 5,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(Self::AbsentEmpty),
            1 => Some(Self::Blob),
            2 => Some(Self::Executable),
            3 => Some(Self::Symlink),
            4 => Some(Self::Gitlink),
            5 => Some(Self::Directory),
            _ => None,
        }
    }
}

/// Verifier pins supplied to decoding.
///
/// `conflict` is the independently recomputed fingerprint of the prior
/// merge-conflict object. `path`, `chosen_mode` and `chosen_object_digest` are
/// the verifier's recomputed path and chosen result in the result tree. The
/// codec compares those pins byte for byte; it never trusts a caller-supplied
/// conflict, path or object as a substitute for recomputation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Expected context.
    pub ctx: Ctx,
    /// ID of the independently recomputed prior conflict.
    pub conflict: ObjectId,
    /// Conflicted path recomputed by the verifier.
    pub path: Vec<u8>,
    /// Object mode recomputed at `path` in the chosen result.
    pub chosen_mode: MergeMode,
    /// Object digest recomputed at `path` in the chosen result.
    pub chosen_object_digest: Vec<u8>,
}

/// A decoded `merge-resolution/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeResolution {
    /// Signed header of the resolver's key.
    pub signed_header: SignedHeader,
    /// Repository merge context.
    pub ctx: Ctx,
    /// ID of the prior conflict being resolved.
    pub conflict: ObjectId,
    /// Conflicted path in the approved W3 wire form.
    pub path: Vec<u8>,
    /// Mode of the chosen result object.
    pub mode: MergeMode,
    /// Raw digest of the chosen result object; empty exactly when `mode` is
    /// [`MergeMode::AbsentEmpty`].
    pub object_digest: Vec<u8>,
}

impl MergeResolution {
    /// Decodes exactly one canonical payload against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "record", 0));
        }
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        let signed_header = decode_signed_header(&mut reader, SIGNED_HEADER_POLICY)?;
        let ctx = decode_ctx(&mut reader, expect)?;

        let (conflict, conflict_at) = decode_object_id(&mut reader)?;
        if conflict != expect.conflict {
            return Err(WireError::new(
                ErrorLabel::StaleResolution,
                "conflict",
                conflict_at,
            ));
        }

        let path_span = reader.b_max(MAX_PATH_BYTES, "path")?;
        if !canonical_path(path_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "path",
                path_span.content,
            ));
        }
        if path_span.bytes != expect.path {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "path",
                path_span.content,
            ));
        }
        let path = path_span.bytes.to_vec();

        let (mode_code, mode_at) = reader.u("mode")?;
        let mode = MergeMode::from_code(mode_code)
            .ok_or_else(|| WireError::new(ErrorLabel::InvalidValue, "mode", mode_at))?;

        let digest_span = reader.b("objectDigest")?;
        if !digest_shape_ok(mode, digest_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "objectDigest",
                digest_span.content,
            ));
        }
        if mode != expect.chosen_mode {
            return Err(WireError::new(ErrorLabel::ScopeMismatch, "mode", mode_at));
        }
        if digest_span.bytes != expect.chosen_object_digest {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "objectDigest",
                digest_span.content,
            ));
        }
        let object_digest = digest_span.bytes.to_vec();
        reader.finish()?;

        Ok(Self {
            signed_header,
            ctx,
            conflict,
            path,
            mode,
            object_digest,
        })
    }

    /// Encodes this payload in canonical byte form.
    ///
    /// Public fields make a wrong digest width, a non-canonical path, a bad
    /// signed-header shape or a mode/digest inconsistency constructible; those
    /// are refused rather than emitted. The verifier pins in [`Expect`] are not
    /// part of encoding and are enforced by [`Self::decode`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_signed_header(&self.signed_header, &mut out, SIGNED_HEADER_POLICY)?;
        encode_repo_ctx(&self.ctx, &mut out, false)?;
        encode_object_id(&self.conflict, &mut out)?;

        let path_prefix = out.len();
        if self.path.len() > MAX_PATH_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "path", path_prefix));
        }
        if !canonical_path(&self.path) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "path",
                path_prefix.saturating_add(4),
            ));
        }
        put_b(&mut out, &self.path, "path")?;
        put_u(&mut out, self.mode.code());

        let digest_prefix = out.len();
        if !digest_shape_ok(self.mode, &self.object_digest) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "objectDigest",
                digest_prefix.saturating_add(4),
            ));
        }
        put_b(&mut out, &self.object_digest, "objectDigest")?;
        if out.len() > MAX_RECORD_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "record", 0));
        }
        Ok(out)
    }

    /// Authoritative core admission gate.
    ///
    /// This format has status `core`, so a canonically encodable payload under
    /// an active signed-header profile passes this gate. Conflict freshness,
    /// result binding, signer role/eligibility, authorized changed paths and
    /// signature verification are enforced by the verifier around this codec.
    /// An inactive profile is never admitted. A refusal allocates no state and
    /// a repeated call is deterministic.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), WireError> {
        if !active.contains(self.signed_header.profile) {
            return Err(WireError::new(
                ErrorLabel::NotEnabled,
                "sh.profile",
                SH_PROFILE_CONTENT_OFFSET,
            ));
        }
        self.encode().map(|_| ())
    }
}

fn decode_ctx(reader: &mut Reader<'_>, expect: &Expect) -> Result<Ctx, WireError> {
    let domain = pinned_d(reader, "ctx.domain", &expect.ctx.domain)?;
    let journal = pinned_d(reader, "ctx.journal", &expect.ctx.journal)?;
    let repo = pinned_d(reader, "ctx.repo", &expect.ctx.repo)?;
    let target_log = pinned_d(reader, "ctx.targetLog", &expect.ctx.target_log)?;
    let (policy_epoch, epoch_at) = reader.u("ctx.policyEpoch")?;
    if policy_epoch != expect.ctx.policy_epoch {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            epoch_at,
        ));
    }
    Ok(Ctx {
        domain,
        journal,
        repo,
        target_log,
        policy_epoch,
    })
}

fn pinned_d(
    reader: &mut Reader<'_>,
    field: &'static str,
    expected: &[u8; CTX_ID_LEN],
) -> Result<[u8; CTX_ID_LEN], WireError> {
    let span = reader.fixed_b(CTX_ID_LEN, field)?;
    let value = array16(span.bytes);
    if value == *expected {
        Ok(value)
    } else {
        Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            field,
            span.content,
        ))
    }
}

fn decode_object_id(reader: &mut Reader<'_>) -> Result<(ObjectId, usize), WireError> {
    let algorithm_span = reader.b("conflict.alg")?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "conflict.alg",
            algorithm_span.content,
        )
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), "conflict.digest")?;
    Ok((
        ObjectId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        algorithm_span.content,
    ))
}

fn encode_object_id(id: &ObjectId, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, id.algorithm.name(), "conflict.alg")?;
    let digest_prefix = out.len();
    if id.digest.len() != id.algorithm.digest_len() {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            "conflict.digest",
            digest_prefix,
        ));
    }
    put_b(out, &id.digest, "conflict.digest")?;
    Ok(())
}

fn canonical_path(path: &[u8]) -> bool {
    pqvcs_server_ops::path::valid_wire_path(path)
}

fn digest_shape_ok(mode: MergeMode, digest: &[u8]) -> bool {
    if mode == MergeMode::AbsentEmpty {
        digest.is_empty()
    } else {
        !digest.is_empty()
    }
}

fn array16(bytes: &[u8]) -> [u8; CTX_ID_LEN] {
    let mut out = [0u8; CTX_ID_LEN];
    out.copy_from_slice(bytes);
    out
}
