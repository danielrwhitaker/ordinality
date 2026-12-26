//! `merge-record/v1` wire records (approved wire table 1.22).
//!
//! A merge record is the inline content of an `envelope/v2` `mergeRecord`
//! field after a successful merge. Its complete payload is
//!
//! ```text
//! tag(pqvcs/merge-record/v1) || B(engineID) || N(engineVersion) || repo
//! || B(actualHead) || B(source) || L(B(Entry_ID))
//! || B(policyID) || L(ID(merge-resolution)) || ID(resultTree)
//! ```
//!
//! `N` is a big-endian `u32`, `B(x)` is `N(len)||x`, `repo` is exactly 16 raw
//! bytes with no length prefix, and `ID` is
//! `B("sha384"|"sha512")||B(digest)` with a 48-byte digest for SHA-384 or a
//! 64-byte digest for SHA-512. Lists are sorted by their encoded bytes and
//! contain no duplicates.
//!
//! The pure codec does not scan log state, recompute merges, load policy or
//! resolve merge-resolution objects. [`Expect`] therefore pins the repository,
//! the actual prior head and the verifier's independently recomputed canonical
//! base list. A wrong repository is `ScopeMismatch`; a wrong head or base list
//! is `BaseOrdering`. The base comparison is semantic, so canonical list
//! ordering is validated before a deferred recomputation mismatch is reported.
//! An empty base list is structurally admissible here; whether the named
//! policy permits that genesis-merge shape is a verifier/policy check. The
//! FD-08 content-reference alternative is a different version, not another
//! encoding accepted by this decoder.
//!
//! This module is self-contained. It is only the canonical byte boundary and
//! the profile/status admission gate; merge execution, object availability and
//! resolution freshness are verified outside this codec.

#![warn(missing_docs)]

use std::cmp::Ordering;

use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_identity::field_wire::{
    impl_extended_error_label, put_b, put_n, BaseErrorLabel, FieldWireError, Reader,
};

/// Exact record tag, including its terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/merge-record/v1\0";
/// Width of the raw repository identifier.
pub const REPO_ID_LEN: usize = 16;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

const MIN_B_ITEM_LEN: usize = 4;
const MIN_ID_ITEM_LEN: usize = 62;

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
    /// The actual head or base list does not match the recomputed predecessor shape.
    BaseOrdering,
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
            Self::BaseOrdering => "ERR_WIRE_BASE_ORDERING",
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
                "repo" => RefusalReason::RepoLogMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue
            | ErrorLabel::BaseOrdering => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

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

/// Verifier pins supplied to decoding.
///
/// `recomputed_bases` must be the verifier's independently recomputed maximal
/// base list in canonical encoded-byte order. The record never supplies a base
/// that the verifier merely trusts: every element is compared with this pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Repository in which the merge landed.
    pub repo: [u8; REPO_ID_LEN],
    /// Actual repository head immediately before the merge.
    pub actual_head: Vec<u8>,
    /// Independently recomputed sorted maximal bases.
    pub recomputed_bases: Vec<Vec<u8>>,
}

/// A decoded `merge-record/v1` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeRecord {
    /// Opaque merge-engine identifier.
    pub engine_id: Vec<u8>,
    /// Merge-engine version as a `u32` `N` scalar.
    pub engine_version: u32,
    /// Raw 16-byte repository identifier.
    pub repo: [u8; REPO_ID_LEN],
    /// Entry_ID of the actual head before the merge.
    pub actual_head: Vec<u8>,
    /// Entry_ID of the source merged into the head.
    pub source: Vec<u8>,
    /// Recomputed sorted maximal base Entry_IDs.
    pub bases: Vec<Vec<u8>>,
    /// Opaque policy identifier bytes.
    pub policy_id: Vec<u8>,
    /// IDs of merge-resolution objects, sorted by encoded ID bytes and unique.
    pub resolutions: Vec<ObjectId>,
    /// Object ID of the merged result tree.
    pub result_tree: ObjectId,
}

impl MergeRecord {
    /// Decodes exactly one canonical record against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        Self::decode_impl(bytes, Some(expect))
    }

    /// Decodes exactly one canonical record without repository, head or base-set pins.
    ///
    /// This is the input boundary for Tier 2 replay: the replay verifier must
    /// first obtain the untrusted record fields, then independently recompute and
    /// compare those pins. Calling [`Self::decode`] directly requires the answer
    /// before parsing and is therefore reserved for callers that already have an
    /// independently recomputed pin set.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode_impl(bytes, None)
    }

    fn decode_impl(bytes: &[u8], expect: Option<&Expect>) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;

        let engine_id = reader.b("engineID")?.bytes.to_vec();
        let (engine_version, _) = reader.n("engineVersion")?;

        let repo_at = reader.pos();
        let repo = array16(reader.take(REPO_ID_LEN, "repo")?);
        if expect.is_some_and(|expect| repo != expect.repo) {
            return Err(WireError::new(ErrorLabel::ScopeMismatch, "repo", repo_at));
        }

        let actual_head_span = reader.b("actualHead")?;
        if expect.is_some_and(|expect| actual_head_span.bytes != expect.actual_head) {
            return Err(WireError::new(
                ErrorLabel::BaseOrdering,
                "actualHead",
                actual_head_span.content,
            ));
        }
        let actual_head = actual_head_span.bytes.to_vec();
        let source = reader.b("source")?.bytes.to_vec();

        let (base_count, base_count_at) = reader.count(MIN_B_ITEM_LEN, "bases")?;
        if expect.is_some_and(|expect| base_count != expect.recomputed_bases.len()) {
            return Err(WireError::new(
                ErrorLabel::BaseOrdering,
                "bases",
                base_count_at,
            ));
        }
        let mut bases = Vec::with_capacity(base_count);
        let mut previous_base: Option<&[u8]> = None;
        let mut expected_bases = expect.map(|expect| expect.recomputed_bases.iter());
        let mut first_base_mismatch = None;
        for _ in 0..base_count {
            let base_span = reader.b("bases.item")?;
            if let Some(previous) = previous_base
                && compare_encoded_b(previous, base_span.bytes) != Ordering::Less
            {
                return Err(WireError::new(
                    ErrorLabel::InvalidValue,
                    "bases.item",
                    base_span.content,
                ));
            }
            if let Some(expected) = expected_bases.as_mut().and_then(Iterator::next)
                && expected.as_slice() != base_span.bytes
                && first_base_mismatch.is_none()
            {
                first_base_mismatch = Some(base_span.content);
            }
            previous_base = Some(base_span.bytes);
            bases.push(base_span.bytes.to_vec());
        }
        if let Some(content) = first_base_mismatch {
            return Err(WireError::new(
                ErrorLabel::BaseOrdering,
                "bases.item",
                content,
            ));
        }

        let policy_id = reader.b("policyID")?.bytes.to_vec();

        let (resolution_count, _) = reader.count(MIN_ID_ITEM_LEN, "resolutions")?;
        let mut resolutions = Vec::with_capacity(resolution_count);
        let mut previous_resolution = None;
        for _ in 0..resolution_count {
            let decoded = decode_object_id(
                &mut reader,
                "resolutions.item.alg",
                "resolutions.item.digest",
            )?;
            if let Some(previous) = previous_resolution
                && compare_encoded_id_parts(previous, decoded.ordering) != Ordering::Less
            {
                return Err(WireError::new(
                    ErrorLabel::InvalidValue,
                    "resolutions.item.alg",
                    decoded.content,
                ));
            }
            previous_resolution = Some(decoded.ordering);
            resolutions.push(decoded.id);
        }

        let result_tree = decode_object_id(&mut reader, "resultTree.alg", "resultTree.digest")?.id;
        reader.finish()?;

        Ok(Self {
            engine_id,
            engine_version,
            repo,
            actual_head,
            source,
            bases,
            policy_id,
            resolutions,
            result_tree,
        })
    }

    /// Encodes this record in canonical byte form.
    ///
    /// Public fields make wrong digest widths and unsorted or duplicate list
    /// entries constructible; those are refused rather than emitted. The pins
    /// in [`Expect`] are not part of encoding and are enforced by [`Self::decode`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        put_b(&mut out, &self.engine_id, "engineID")?;
        out.extend_from_slice(&self.engine_version.to_be_bytes());
        out.extend_from_slice(&self.repo);
        put_b(&mut out, &self.actual_head, "actualHead")?;
        put_b(&mut out, &self.source, "source")?;

        put_n(&mut out, self.bases.len(), "bases")?;
        let mut previous_base: Option<&[u8]> = None;
        for base in &self.bases {
            let content_at = put_b(&mut out, base, "bases.item")?;
            if let Some(previous) = previous_base
                && compare_encoded_b(previous, base) != Ordering::Less
            {
                return Err(WireError::new(
                    ErrorLabel::InvalidValue,
                    "bases.item",
                    content_at,
                ));
            }
            previous_base = Some(base);
        }

        put_b(&mut out, &self.policy_id, "policyID")?;

        put_n(&mut out, self.resolutions.len(), "resolutions")?;
        let mut previous_resolution: Option<&ObjectId> = None;
        for resolution in &self.resolutions {
            let content_at = encode_object_id(
                resolution,
                &mut out,
                "resolutions.item.alg",
                "resolutions.item.digest",
            )?;
            if let Some(previous) = previous_resolution
                && compare_object_ids(previous, resolution) != Ordering::Less
            {
                return Err(WireError::new(
                    ErrorLabel::InvalidValue,
                    "resolutions.item.alg",
                    content_at,
                ));
            }
            previous_resolution = Some(resolution);
        }

        encode_object_id(
            &self.result_tree,
            &mut out,
            "resultTree.alg",
            "resultTree.digest",
        )?;
        Ok(out)
    }

    /// Authoritative core profile/status admission gate.
    ///
    /// This format has no signed header, so there is no signer profile to
    /// compare with `active`. Because table row 1.22 has status `core`, a
    /// canonically encodable record passes this gate independent of which
    /// otherwise valid profile set is active. Repository, head and base pins
    /// are enforced when bytes are decoded against [`Expect`]. A refusal
    /// allocates no state and a repeated call is deterministic.
    pub fn admit(&self, _active: &ProfileSet) -> Result<(), WireError> {
        self.encode().map(|_| ())
    }
}

struct DecodedObjectId<'a> {
    id: ObjectId,
    ordering: (HashAlgorithm, &'a [u8]),
    content: usize,
}

fn decode_object_id<'a>(
    reader: &mut Reader<'a>,
    algorithm_field: &'static str,
    digest_field: &'static str,
) -> Result<DecodedObjectId<'a>, WireError> {
    let algorithm_span = reader.b(algorithm_field)?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            algorithm_field,
            algorithm_span.content,
        )
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), digest_field)?;
    Ok(DecodedObjectId {
        id: ObjectId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        ordering: (algorithm, digest_span.bytes),
        content: algorithm_span.content,
    })
}

fn encode_object_id(
    id: &ObjectId,
    out: &mut Vec<u8>,
    algorithm_field: &'static str,
    digest_field: &'static str,
) -> Result<usize, WireError> {
    let algorithm_content = put_b(out, id.algorithm.name(), algorithm_field)?;
    let digest_prefix = out.len();
    if id.digest.len() != id.algorithm.digest_len() {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            digest_field,
            digest_prefix,
        ));
    }
    put_b(out, &id.digest, digest_field)?;
    Ok(algorithm_content)
}

fn compare_encoded_b(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn compare_encoded_id_parts(
    left: (HashAlgorithm, &[u8]),
    right: (HashAlgorithm, &[u8]),
) -> Ordering {
    (left.0.name(), left.1).cmp(&(right.0.name(), right.1))
}

fn compare_object_ids(left: &ObjectId, right: &ObjectId) -> Ordering {
    compare_encoded_id_parts(
        (left.algorithm, &left.digest),
        (right.algorithm, &right.digest),
    )
}

fn array16(bytes: &[u8]) -> [u8; REPO_ID_LEN] {
    let mut out = [0u8; REPO_ID_LEN];
    out.copy_from_slice(bytes);
    out
}
