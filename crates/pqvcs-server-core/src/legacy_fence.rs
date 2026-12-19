//! Legacy v1 verifier fence (task 2.4, requirements 2.4, 5.1 and 11.1).
//!
//! This module is the sans-I/O boundary between immutable M1 verification and
//! post-cutover authority. It preserves the original v1 byte contracts: exact
//! tags, frame/CRC order, envelope hash chain, 48-byte Key_IDs, position-based
//! undated key validity and inclusive delegation endpoints. Those rules are
//! read-only history. Once genesis installs a v2 write floor, a v1 action or
//! delegation is never new authority: replaying one inside the signed cut is
//! [`RefusalReason::LegacyAuthorityWrite`], and inventing one beyond the cut
//! is [`RefusalReason::LegacyGracePeriodWrite`]. A migration must separately
//! prove a fresh v2 PoP, current-policy approval and a dated v2 grant whose
//! half-open window covers the whole acceptance interval.
//!
//! Cryptographic signature verification remains outside this pure boundary;
//! the structural verifier here never treats a valid-looking legacy signature
//! as authority after cutover.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::authority_event::LegacyCut;
use crate::bound_time::{Window, WindowRule};
use crate::config::Profile;
use crate::error::{DomainError, RefusalReason, StorageFailure};
use crate::identity_replay::{NativeDigest, ReplayFailure};
use crate::rec_codec::{HashAlg, Reader, RecordError, RecordErrorKind, SignedHeader, TypedId};
use crate::time::TimeIntervalMs;
use crate::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierFlag, VerifierStatus,
    WitnessQuorumStatus,
};

/// Exact v1 action tag.
pub const ACTION_V1_TAG: &[u8] = b"pqvcs/action/v1\0";
/// Exact v1 delegation tag.
pub const DELEGATION_V1_TAG: &[u8] = b"pqvcs/delegation/v1\0";
/// Exact v1 identity tag.
pub const IDENTITY_V1_TAG: &[u8] = b"pqvcs/identity/v1\0";
/// Exact v1 approval tag.
pub const APPROVAL_V1_TAG: &[u8] = b"pqvcs/approval/v1\0";
/// Exact v1 envelope tag.
pub const ENVELOPE_V1_TAG: &[u8] = b"pqvcs/envelope/v1\0";
/// Exact v1 stored-entry tag.
pub const STORED_ENTRY_V1_TAG: &[u8] = b"pqvcs/storedentry/v1\0";
/// Exact v1 local-operation tag.
pub const LOCAL_OP_V1_TAG: &[u8] = b"pqvcs/localop/v1\0";
/// Exact v1 checkpoint tag.
pub const CHECKPOINT_V1_TAG: &[u8] = b"pqvcs/checkpoint/v1\0";
/// Exact v1 log-key certificate tag.
pub const LOGKEYCERT_V1_TAG: &[u8] = b"pqvcs/logkeycert/v1\0";
/// Exact v1 root-digest tag.
pub const ROOTDIGEST_V1_TAG: &[u8] = b"pqvcs/rootdigest/v1\0";
/// Exact unchanged v1 artifact-signature tag.
pub const ARTIFACTSIG_V1_TAG: &[u8] = b"pqvcs/artifactsig/v1\0";
/// Exact v1 artifact-signature-file tag.
pub const ARTIFACTSIGFILE_V1_TAG: &[u8] = b"pqvcs/artifactsigfile/v1\0";
/// Prefix used by M2 local-only workload labels.
pub const LOCAL_WORKLOAD_PREFIX: &[u8] = b"local:";
/// Historical v1 maximum delegation window: seven days.
pub const LEGACY_MAX_DELEGATION_MS: u64 = 604_800_000;

/// Why the fence or legacy structural verifier failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LegacyFailureKind {
    /// Tag dispatch failed.
    UnknownRecord,
    /// Input ended inside a field or frame.
    Truncated,
    /// A length, count or fixed width was malformed.
    Malformed,
    /// A value was outside the v1 closed set or canonical form.
    InvalidValue,
    /// A hash chain, duplicate, scope or nested evidence value mismatched.
    ScopeMismatch,
    /// A required historical preimage was absent.
    Incomplete,
    /// A frame had bad CRC or a nonzero corrupt tail.
    CorruptFrame,
    /// A v1 record inside the signed cut was replayed as new authority.
    LegacyWriteAfterCutover,
    /// A v1 record outside the signed cut was offered as a grace write.
    LegacyGracePeriodWrite,
    /// A fresh v2 proof of possession was not verified.
    MissingV2ProofOfPossession,
    /// Current-policy migration approval was not verified.
    MissingMigrationApproval,
    /// A dated scoped delegation/v2 was absent.
    MissingV2Grant,
    /// An undated v1 key was used as post-cutover authority.
    UndatedLegacyKey,
    /// A local grant or raw workload label was promoted to authority.
    LegacyLocalGrant,
    /// The migration window is invalid, overflowing or not wholly covering use.
    InvalidMigrationWindow,
    /// A v1 delegation does not cover the action under original rules.
    DelegationNotCovered,
}

/// Exact failure with the canonical broad error and logical position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFenceError {
    /// Canonical typed core error.
    pub domain: DomainError,
    /// Exact fence/verifier failure.
    pub kind: LegacyFailureKind,
    /// Byte offset when byte-backed, zero for state errors.
    pub offset: usize,
    /// Entry/frame/logical position.
    pub position: u64,
    /// Stable field or predicate name; never input bytes.
    pub field: &'static str,
}

impl LegacyFailureKind {
    fn domain(self) -> DomainError {
        match self {
            Self::LegacyWriteAfterCutover => {
                DomainError::refused(RefusalReason::LegacyAuthorityWrite)
            }
            Self::LegacyGracePeriodWrite => {
                DomainError::refused(RefusalReason::LegacyGracePeriodWrite)
            }
            Self::MissingV2ProofOfPossession => {
                DomainError::refused(RefusalReason::MissingV2ProofOfPossession)
            }
            Self::MissingMigrationApproval => {
                DomainError::refused(RefusalReason::MissingMigrationApproval)
            }
            Self::MissingV2Grant => DomainError::refused(RefusalReason::MissingV2Grant),
            Self::UndatedLegacyKey => DomainError::refused(RefusalReason::UndatedLegacyKey),
            Self::LegacyLocalGrant => DomainError::refused(RefusalReason::LegacyLocalGrant),
            Self::Incomplete => DomainError::Storage(StorageFailure::NotFound),
            _ => DomainError::refused(RefusalReason::MalformedInput),
        }
    }
}

impl LegacyFenceError {
    /// Builds an exact failure at a logical position.
    pub fn new(kind: LegacyFailureKind, offset: usize, position: u64, field: &'static str) -> Self {
        Self {
            domain: kind.domain(),
            kind,
            offset,
            position,
            field,
        }
    }

    fn record(error: RecordError, position: u64) -> Self {
        let kind = match error.kind {
            RecordErrorKind::UnknownRecord => LegacyFailureKind::UnknownRecord,
            RecordErrorKind::Truncated => LegacyFailureKind::Truncated,
            RecordErrorKind::Malformed => LegacyFailureKind::Malformed,
            RecordErrorKind::ScopeMismatch => LegacyFailureKind::ScopeMismatch,
            RecordErrorKind::Incomplete => LegacyFailureKind::Incomplete,
            RecordErrorKind::NotEnabled
            | RecordErrorKind::TrailingBytes
            | RecordErrorKind::InvalidValue
            | RecordErrorKind::MonotonicityViolation => LegacyFailureKind::InvalidValue,
        };
        Self::new(kind, error.offset, position, "record")
    }
}

impl From<ReplayFailure> for LegacyFenceError {
    fn from(error: ReplayFailure) -> Self {
        Self {
            domain: error.domain,
            kind: LegacyFailureKind::ScopeMismatch,
            offset: error.detail.offset,
            position: error.position,
            field: "identityPrestate",
        }
    }
}

impl fmt::Display for LegacyFenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at position {} byte {}",
            self.domain.code(),
            self.field,
            self.position,
            self.offset
        )
    }
}

impl std::error::Error for LegacyFenceError {}

fn fail<T>(
    kind: LegacyFailureKind,
    position: u64,
    field: &'static str,
) -> Result<T, LegacyFenceError> {
    Err(LegacyFenceError::new(kind, 0, position, field))
}

/// CRC32C (Castagnoli) of a frame body, implemented here so the crate gains no dependency.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78u32 & mask);
        }
    }
    !crc
}

/// One good v1 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyFrame<'a> {
    /// Frame index.
    pub index: u64,
    /// Byte offset of the length prefix.
    pub offset: u64,
    /// Stored-entry body bytes, excluding length and CRC.
    pub body: &'a [u8],
}

/// What follows the last good frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyTail {
    /// Input ends exactly on a frame boundary.
    Clean,
    /// Incomplete, final-bad-CRC or all-zero unacknowledged tail; never authority.
    Unacknowledged {
        /// Tail start.
        offset: u64,
        /// Tail length.
        len: u64,
    },
    /// Nonzero corruption after or inside a frame.
    Corrupt {
        /// Frame index where corruption starts.
        index: u64,
        /// Byte offset.
        offset: u64,
    },
}

/// A raw scan of a v1 frame stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFrameScan<'a> {
    /// Good frames in order.
    pub frames: Vec<LegacyFrame<'a>>,
    /// Tail classification.
    pub tail: LegacyTail,
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| *b == 0)
}

/// Scans v1 `N(len)||body||N(CRC32C(body))` frames without allocating from an announced length.
pub fn scan_frames(input: &[u8]) -> LegacyFrameScan<'_> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    loop {
        let index = u64::try_from(frames.len()).unwrap_or(u64::MAX);
        let remaining = input.len().saturating_sub(pos);
        if remaining == 0 {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Clean,
            };
        }
        let Some(tail_bytes) = input.get(pos..) else {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Clean,
            };
        };
        if all_zero(tail_bytes) {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Unacknowledged {
                    offset: pos as u64,
                    len: remaining as u64,
                },
            };
        }
        if remaining < 8 {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Unacknowledged {
                    offset: pos as u64,
                    len: remaining as u64,
                },
            };
        }
        let Some(prefix) = input.get(pos..pos.saturating_add(4)) else {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Unacknowledged {
                    offset: pos as u64,
                    len: remaining as u64,
                },
            };
        };
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(prefix);
        let len = usize::try_from(u32::from_be_bytes(len_bytes)).unwrap_or(usize::MAX);
        let Some(size) = len.checked_add(8) else {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Corrupt {
                    index,
                    offset: pos as u64,
                },
            };
        };
        if size > remaining {
            return LegacyFrameScan {
                frames,
                tail: LegacyTail::Unacknowledged {
                    offset: pos as u64,
                    len: remaining as u64,
                },
            };
        }
        let end = pos.saturating_add(size);
        let body_end = pos.saturating_add(4).saturating_add(len);
        let (body, crc_bytes) = match (
            input.get(pos.saturating_add(4)..body_end),
            input.get(body_end..end),
        ) {
            (Some(body), Some(crc)) => (body, crc),
            _ => {
                return LegacyFrameScan {
                    frames,
                    tail: LegacyTail::Unacknowledged {
                        offset: pos as u64,
                        len: remaining as u64,
                    },
                }
            }
        };
        let mut crc_array = [0u8; 4];
        crc_array.copy_from_slice(crc_bytes);
        if crc32c(body) != u32::from_be_bytes(crc_array) {
            let corrupt = end < input.len();
            return LegacyFrameScan {
                frames,
                tail: if corrupt {
                    LegacyTail::Corrupt {
                        index,
                        offset: pos as u64,
                    }
                } else {
                    LegacyTail::Unacknowledged {
                        offset: pos as u64,
                        len: remaining as u64,
                    }
                },
            };
        }
        frames.push(LegacyFrame {
            index,
            offset: pos as u64,
            body,
        });
        pos = end;
    }
}

/// A decoded v1 server envelope. Hash fields stay byte-exact; widths are checked against the log hash later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyEnvelope {
    /// Log index.
    pub index: u64,
    /// Previous encoded-envelope hash.
    pub prev_entry_hash: Vec<u8>,
    /// `H(payload)`.
    pub entry_id: Vec<u8>,
    /// `H(raw signature bytes)`.
    pub sig_hash: Vec<u8>,
    /// Claimed server acceptance time.
    pub server_time_ms: u64,
    /// Historical v1 identity position.
    pub identity_position: u64,
}

/// Decodes `pqvcs/envelope/v1`; any merge-record bytes remain invalid in v1.
pub fn decode_envelope(bytes: &[u8], position: u64) -> Result<LegacyEnvelope, LegacyFenceError> {
    let mut r = Reader::new(bytes);
    r.tag(ENVELOPE_V1_TAG)
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let index = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let prev_entry_hash = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let entry_id = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let sig_hash = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let server_time_ms = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let identity_position = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let merge = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    if !merge.bytes.is_empty() {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::InvalidValue,
            merge.start,
            position,
            "envelope.mergeRecord",
        ));
    }
    r.finish()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    Ok(LegacyEnvelope {
        index,
        prev_entry_hash,
        entry_id,
        sig_hash,
        server_time_ms,
        identity_position,
    })
}

/// A decoded v1 stored entry container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyStoredEntry {
    /// Canonical envelope bytes.
    pub envelope: Vec<u8>,
    /// Canonical signed payload bytes.
    pub payload: Vec<u8>,
    /// Signature algorithm identifier.
    pub signature_algorithm: Vec<u8>,
    /// Raw signature bytes.
    pub signature: Vec<u8>,
}

/// Decodes `pqvcs/storedentry/v1` byte-for-byte as a container.
pub fn decode_stored_entry(
    bytes: &[u8],
    position: u64,
) -> Result<LegacyStoredEntry, LegacyFenceError> {
    let mut r = Reader::new(bytes);
    r.tag(STORED_ENTRY_V1_TAG)
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let envelope = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let payload = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let signature_algorithm = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let signature = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    r.finish()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    Ok(LegacyStoredEntry {
        envelope,
        payload,
        signature_algorithm,
        signature,
    })
}

/// Repository or identity v1 log kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyLogKind {
    /// Accepts action/v1 and delegation/v1.
    Repository,
    /// Accepts identity/v1 and approval/v1; identity position equals the entry index.
    Identity,
}

/// Summary of a structurally verified historical chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyChainReport {
    /// Entries checked.
    pub entries_checked: u64,
    /// Recomputed RFC 9162 root over canonical envelopes.
    pub root: Vec<u8>,
}

fn digest<D: NativeDigest + ?Sized>(
    digester: &D,
    alg: &[u8],
    bytes: &[u8],
    position: u64,
) -> Result<Vec<u8>, LegacyFenceError> {
    digester
        .digest(alg, bytes)
        .ok_or_else(|| LegacyFenceError::new(LegacyFailureKind::Incomplete, 0, position, "hash"))
}

fn split_point(len: usize) -> Option<usize> {
    let mut split = 1usize;
    while split < len {
        let next = split.checked_mul(2)?;
        if next >= len {
            return Some(split);
        }
        split = next;
    }
    None
}

fn merkle<D: NativeDigest + ?Sized>(
    digester: &D,
    alg: &[u8],
    leaves: &[&[u8]],
    position: u64,
) -> Result<Vec<u8>, LegacyFenceError> {
    match leaves.len() {
        0 => digest(digester, alg, b"", position),
        1 => {
            let leaf = leaves.first().copied().ok_or_else(|| {
                LegacyFenceError::new(LegacyFailureKind::Malformed, 0, position, "merkle")
            })?;
            let mut input = Vec::with_capacity(leaf.len().saturating_add(1));
            input.push(0);
            input.extend_from_slice(leaf);
            digest(digester, alg, &input, position)
        }
        len => {
            let split = split_point(len).ok_or_else(|| {
                LegacyFenceError::new(LegacyFailureKind::Malformed, 0, position, "merkle")
            })?;
            let (left, right) = leaves.split_at(split);
            let left = merkle(digester, alg, left, position)?;
            let right = merkle(digester, alg, right, position)?;
            let mut input =
                Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
            input.push(1);
            input.extend_from_slice(&left);
            input.extend_from_slice(&right);
            digest(digester, alg, &input, position)
        }
    }
}

fn hash_width(alg: &[u8]) -> Option<usize> {
    if alg == HashAlg::Sha384.name() {
        Some(48)
    } else if alg == HashAlg::Sha512.name() {
        Some(64)
    } else {
        None
    }
}

/// Verifies original v1 envelope/hash-chain/tag-dispatch structure over parsed stored entries.
///
/// This deliberately does not infer a date or mutate authority. Signature and
/// cryptographic key validation are separate inputs to the legacy verifier.
pub fn verify_historical_chain<D: NativeDigest + ?Sized>(
    entries: &[LegacyStoredEntry],
    kind: LegacyLogKind,
    hash_algorithm: &[u8],
    digester: &D,
) -> Result<LegacyChainReport, LegacyFenceError> {
    let width = hash_width(hash_algorithm).ok_or_else(|| {
        LegacyFenceError::new(LegacyFailureKind::InvalidValue, 0, 0, "hashAlgorithm")
    })?;
    let zero = vec![0u8; width];
    let mut previous = zero;
    let mut seen: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
    let mut leaves: Vec<&[u8]> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let position = u64::try_from(index)
            .map_err(|_| LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "index"))?;
        let envelope = decode_envelope(&entry.envelope, position)?;
        if envelope.index != position
            || envelope.prev_entry_hash != previous
            || envelope.entry_id != digest(digester, hash_algorithm, &entry.payload, position)?
            || envelope.sig_hash != digest(digester, hash_algorithm, &entry.signature, position)?
            || envelope.prev_entry_hash.len() != width
            || envelope.entry_id.len() != width
            || envelope.sig_hash.len() != width
        {
            return fail(LegacyFailureKind::ScopeMismatch, position, "envelope.chain");
        }
        if kind == LegacyLogKind::Identity && envelope.identity_position != position {
            return fail(
                LegacyFailureKind::ScopeMismatch,
                position,
                "envelope.identityPosition",
            );
        }
        if seen.insert(envelope.entry_id.clone(), position).is_some() {
            return fail(
                LegacyFailureKind::ScopeMismatch,
                position,
                "entry.duplicate",
            );
        }
        let signed_algorithm = if kind == LegacyLogKind::Identity {
            if entry.payload.starts_with(IDENTITY_V1_TAG) {
                let identity = decode_identity(&entry.payload, position)?;
                if let Some(public_key) = &identity.public_key {
                    if legacy_key_id(public_key, digester)? != identity.subject {
                        return fail(LegacyFailureKind::ScopeMismatch, position, "identity.keyID");
                    }
                    if identity.kind == LegacyIdentityKind::FirstDeviceEnrollment
                        && legacy_component_key_ids(public_key, digester)?
                            != identity.header.key_ids
                    {
                        return fail(
                            LegacyFailureKind::ScopeMismatch,
                            position,
                            "identity.signedHeader",
                        );
                    }
                }
                identity.header.algorithm
            } else if entry.payload.starts_with(APPROVAL_V1_TAG) {
                decode_approval(&entry.payload, position)?.header.algorithm
            } else {
                return fail(LegacyFailureKind::UnknownRecord, position, "payload.tag");
            }
        } else if entry.payload.starts_with(ACTION_V1_TAG) {
            decode_action(&entry.payload, position)?.header.algorithm
        } else if entry.payload.starts_with(DELEGATION_V1_TAG) {
            decode_delegation(&entry.payload, position)?
                .header
                .algorithm
        } else {
            return fail(LegacyFailureKind::UnknownRecord, position, "payload.tag");
        };
        if signed_algorithm != entry.signature_algorithm {
            return fail(
                LegacyFailureKind::ScopeMismatch,
                position,
                "signature.algorithm",
            );
        }
        previous = digest(digester, hash_algorithm, &entry.envelope, position)?;
        leaves.push(&entry.envelope);
    }
    let count = u64::try_from(entries.len())
        .map_err(|_| LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "entries"))?;
    Ok(LegacyChainReport {
        entries_checked: count,
        root: merkle(digester, hash_algorithm, &leaves, count)?,
    })
}

/// v1 key state at an identity position, using only positions and never an invented date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyKeyState {
    /// Added before the position and neither expired/retired nor revoked before it.
    Valid,
    /// Never added, or added no earlier than the position.
    NotYetAdded,
    /// Expired or retired before the position.
    Expired,
    /// Revoked before the position.
    Revoked,
}

/// Original v1 position semantics: addition at `i` first valid at `i+1`; a
/// revocation/expiry at `i` first excludes the key at positions after `i`.
pub fn legacy_key_state(
    added: Option<u64>,
    ended: Option<(u64, bool)>,
    position: u64,
) -> LegacyKeyState {
    let Some(added_at) = added else {
        return LegacyKeyState::NotYetAdded;
    };
    if added_at >= position {
        return LegacyKeyState::NotYetAdded;
    }
    if let Some((ended_at, revoked)) = ended {
        if ended_at < position {
            return if revoked {
                LegacyKeyState::Revoked
            } else {
                LegacyKeyState::Expired
            };
        }
    }
    LegacyKeyState::Valid
}

/// Exact original precedence when both terminal facts exist: revocation wins.
/// Addition at `i` is valid only at positions after `i`; expiry/revocation at
/// `i` first excludes the key only at positions after `i`.
pub fn legacy_key_state_at(
    added: Option<u64>,
    expired: Option<u64>,
    revoked: Option<u64>,
    position: u64,
) -> LegacyKeyState {
    let Some(added_at) = added else {
        return LegacyKeyState::NotYetAdded;
    };
    if added_at >= position {
        return LegacyKeyState::NotYetAdded;
    }
    if revoked.is_some_and(|at| at < position) {
        LegacyKeyState::Revoked
    } else if expired.is_some_and(|at| at < position) {
        LegacyKeyState::Expired
    } else {
        LegacyKeyState::Valid
    }
}

/// A v1 identity lifecycle kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyIdentityKind {
    /// 1: first-device enrollment.
    FirstDeviceEnrollment,
    /// 2: device addition.
    DeviceAddition,
    /// 3: rotation.
    Rotation,
    /// 4: expiry.
    Expiry,
    /// 5: revocation.
    Revocation,
}

impl LegacyIdentityKind {
    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::FirstDeviceEnrollment),
            2 => Some(Self::DeviceAddition),
            3 => Some(Self::Rotation),
            4 => Some(Self::Expiry),
            5 => Some(Self::Revocation),
            _ => None,
        }
    }

    /// Whether this kind introduces a key that has no dated expiry in v1.
    pub const fn introduces_undated_key(self) -> bool {
        matches!(
            self,
            Self::FirstDeviceEnrollment | Self::DeviceAddition | Self::Rotation
        )
    }
}

/// A decoded v1 identity record. Key IDs remain exactly 48 bytes and no
/// enrollment date is invented; v1 key lifetime is position-based only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyIdentityV1 {
    /// Signed header.
    pub header: SignedHeader,
    /// Lifecycle kind.
    pub kind: LegacyIdentityKind,
    /// Opaque v1 account ID bytes.
    pub account: Vec<u8>,
    /// Subject 48-byte Key_ID.
    pub subject: [u8; 48],
    /// Typed key for enrollment/addition/rotation.
    pub public_key: Option<LegacyTypedKey>,
    /// Retired key for rotation.
    pub retired: Option<[u8; 48]>,
    /// Suspected-compromise claimed time for revocation.
    pub suspected_compromise_ms: Option<u64>,
    /// Informational unauthenticated client time.
    pub client_time_ms: u64,
}

impl LegacyIdentityV1 {
    /// Whether the record introduces a v1 key with no intrinsic date.
    pub const fn introduces_undated_key(&self) -> bool {
        self.kind.introduces_undated_key()
    }
}

/// Decodes a v1 identity record in its original canonical field order.
pub fn decode_identity(bytes: &[u8], position: u64) -> Result<LegacyIdentityV1, LegacyFenceError> {
    let (header, mut r) = header_and_reader(bytes, IDENTITY_V1_TAG, position)?;
    let code = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let kind = LegacyIdentityKind::from_code(code).ok_or_else(|| {
        LegacyFenceError::new(
            LegacyFailureKind::InvalidValue,
            r.pos().saturating_sub(8),
            position,
            "identity.kind",
        )
    })?;
    let account = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let subject = r.k().map_err(|e| LegacyFenceError::record(e, position))?;
    let alg = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    let key = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    let public_key = if alg.bytes.is_empty() && key.bytes.is_empty() {
        None
    } else {
        let (profile, typed) = validate_typed_key(alg.start, alg.bytes, key.bytes, position)?;
        if profile != header.profile {
            return Err(LegacyFenceError::new(
                LegacyFailureKind::InvalidValue,
                alg.start,
                position,
                "publicKeyProfile",
            ));
        }
        Some(typed)
    };
    let retired_span = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    let retired = if retired_span.bytes.is_empty() {
        None
    } else if retired_span.bytes.len() == 48 {
        let mut out = [0u8; 48];
        out.copy_from_slice(retired_span.bytes);
        Some(out)
    } else {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::Malformed,
            retired_span.prefix(),
            position,
            "identity.retired",
        ));
    };
    let flag = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let time = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let suspected_compromise_ms = match (flag, time) {
        (0, 0) => None,
        (1, t) => Some(t),
        _ => {
            return fail(
                LegacyFailureKind::InvalidValue,
                position,
                "identity.compromise",
            )
        }
    };
    let client_time_ms = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    r.finish()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let shape_ok = match kind {
        LegacyIdentityKind::FirstDeviceEnrollment | LegacyIdentityKind::DeviceAddition => {
            public_key.is_some() && retired.is_none() && suspected_compromise_ms.is_none()
        }
        LegacyIdentityKind::Rotation => {
            public_key.is_some() && retired.is_some() && suspected_compromise_ms.is_none()
        }
        LegacyIdentityKind::Expiry => {
            public_key.is_none() && retired.is_none() && suspected_compromise_ms.is_none()
        }
        LegacyIdentityKind::Revocation => public_key.is_none() && retired.is_none(),
    };
    if !shape_ok {
        return fail(LegacyFailureKind::InvalidValue, position, "identity.fields");
    }
    Ok(LegacyIdentityV1 {
        header,
        kind,
        account,
        subject,
        public_key,
        retired,
        suspected_compromise_ms,
        client_time_ms,
    })
}

/// A decoded v1 approval record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyApprovalV1 {
    /// Signed header.
    pub header: SignedHeader,
    /// Approved Entry_ID bytes.
    pub approved: Vec<u8>,
    /// 1 account device or 2 org admin.
    pub role: u64,
    /// Informational unauthenticated client time.
    pub client_time_ms: u64,
}

/// Decodes a v1 approval in its original field order.
pub fn decode_approval(bytes: &[u8], position: u64) -> Result<LegacyApprovalV1, LegacyFenceError> {
    let (header, mut r) = header_and_reader(bytes, APPROVAL_V1_TAG, position)?;
    let approved = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let role = r
        .u64_range(1, 2)
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let client_time_ms = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    r.finish()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    Ok(LegacyApprovalV1 {
        header,
        approved,
        role,
        client_time_ms,
    })
}

/// A v1 typed public key as carried in records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyTypedKey {
    /// Algorithm ID.
    pub algorithm: Vec<u8>,
    /// Public bytes.
    pub public: Vec<u8>,
}

fn validate_typed_key(
    alg_start: usize,
    algorithm: &[u8],
    public: &[u8],
    position: u64,
) -> Result<(Profile, LegacyTypedKey), LegacyFenceError> {
    let strict = algorithm == b"ML-DSA-87";
    let composite = algorithm == b"id-MLDSA87-ECDSA-P384-SHA512"
        || algorithm == b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512";
    let valid = (strict && public.len() == 2_592)
        || (composite && public.len() == 2_689 && public.get(2_592) == Some(&4));
    if !valid {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::InvalidValue,
            alg_start,
            position,
            "typedPublicKey",
        ));
    }
    let profile = if strict {
        Profile::Strict
    } else {
        Profile::Default
    };
    Ok((
        profile,
        LegacyTypedKey {
            algorithm: algorithm.to_vec(),
            public: public.to_vec(),
        },
    ))
}

fn typed_key(r: &mut Reader<'_>, position: u64) -> Result<LegacyTypedKey, LegacyFenceError> {
    let alg = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    let public = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    validate_typed_key(alg.start, alg.bytes, public.bytes, position).map(|(_, key)| key)
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), LegacyFenceError> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "keyID.input"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn sha384_array<D: NativeDigest + ?Sized>(
    digester: &D,
    input: &[u8],
) -> Result<[u8; 48], LegacyFenceError> {
    let digest = digester
        .digest(b"sha384", input)
        .ok_or_else(|| LegacyFenceError::new(LegacyFailureKind::Incomplete, 0, 0, "sha384"))?;
    if digest.len() != 48 {
        return fail(LegacyFailureKind::ScopeMismatch, 0, "sha384.width");
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn key_id_input(algorithm: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, LegacyFenceError> {
    let mut input = Vec::new();
    put_len_prefixed(&mut input, algorithm)?;
    for part in parts {
        put_len_prefixed(&mut input, part)?;
    }
    Ok(input)
}

/// Original v1 Key_ID derivation. It is always SHA-384, independent of the
/// repository hash; the caller supplies the hash implementation as with all
/// other sans-I/O verification evidence.
pub fn legacy_key_id<D: NativeDigest + ?Sized>(
    key: &LegacyTypedKey,
    digester: &D,
) -> Result<[u8; 48], LegacyFenceError> {
    validate_typed_key(0, &key.algorithm, &key.public, 0)?;
    if key.algorithm == b"ML-DSA-87" {
        let input = key_id_input(b"ML-DSA-87", &[&key.public])?;
        return sha384_array(digester, &input);
    }
    let ml = key.public.get(..2_592).ok_or_else(|| {
        LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "typedPublicKey")
    })?;
    let ecdsa = key.public.get(2_592..).ok_or_else(|| {
        LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "typedPublicKey")
    })?;
    let input = key_id_input(&key.algorithm, &[ml, ecdsa])?;
    sha384_array(digester, &input)
}

/// Original v1 component Key_IDs in signed-header order: ML-DSA first, then ECDSA for composite keys.
pub fn legacy_component_key_ids<D: NativeDigest + ?Sized>(
    key: &LegacyTypedKey,
    digester: &D,
) -> Result<Vec<[u8; 48]>, LegacyFenceError> {
    validate_typed_key(0, &key.algorithm, &key.public, 0)?;
    if key.algorithm == b"ML-DSA-87" {
        return Ok(vec![legacy_key_id(key, digester)?]);
    }
    let ml = key.public.get(..2_592).ok_or_else(|| {
        LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "typedPublicKey")
    })?;
    let ecdsa = key.public.get(2_592..).ok_or_else(|| {
        LegacyFenceError::new(LegacyFailureKind::Malformed, 0, 0, "typedPublicKey")
    })?;
    let ml_input = key_id_input(b"ML-DSA-87", &[ml])?;
    let ec_input = key_id_input(b"ECDSA-P384", &[ecdsa])?;
    Ok(vec![
        sha384_array(digester, &ml_input)?,
        sha384_array(digester, &ec_input)?,
    ])
}

/// One v1 delegation scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyDelegationScope {
    /// Repository ID bytes (opaque in v1).
    pub repository: Vec<u8>,
    /// Path patterns.
    pub patterns: Vec<Vec<u8>>,
    /// Permitted action type codes.
    pub actions: Vec<u64>,
}

/// A decoded v1 delegation, preserving inclusive endpoints and opaque IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyDelegationV1 {
    /// Signed header.
    pub header: SignedHeader,
    /// Delegator Key_ID.
    pub delegator: [u8; 48],
    /// Agent typed public key.
    pub agent_key: LegacyTypedKey,
    /// Workload bytes.
    pub workload: Vec<u8>,
    /// Agent run bytes.
    pub run: Vec<u8>,
    /// Scopes.
    pub scopes: Vec<LegacyDelegationScope>,
    /// Inclusive not-before.
    pub not_before_ms: u64,
    /// Inclusive expiry.
    pub expiry_ms: u64,
}

impl LegacyDelegationV1 {
    /// Whether this is an M2 local-only grant.
    pub fn is_local(&self) -> bool {
        is_legacy_local_workload(&self.workload)
    }

    /// Original v1 window rule: duration saturates at zero for reversed endpoints;
    /// use coverage is inclusive at both ends.
    pub fn window_valid_for_time(&self, time_ms: u64) -> bool {
        self.expiry_ms.saturating_sub(self.not_before_ms) <= LEGACY_MAX_DELEGATION_MS
            && self.not_before_ms <= time_ms
            && time_ms <= self.expiry_ms
    }
}

/// Reads a v1 list count with the original input-fit rule. Unlike the M4
/// admission reader this has no 65,536-item policy cap: archival verification
/// may be larger, bounded by the input the caller deliberately supplied.
fn count_v1(
    r: &mut Reader<'_>,
    input_len: usize,
    min_item: usize,
    position: u64,
) -> Result<usize, LegacyFenceError> {
    let prefix = r.pos();
    let raw = r.n().map_err(|e| LegacyFenceError::record(e, position))?;
    let count = usize::try_from(raw).map_err(|_| {
        LegacyFenceError::new(LegacyFailureKind::Malformed, prefix, position, "list.count")
    })?;
    let remaining = input_len.saturating_sub(r.pos());
    let fits = count
        .checked_mul(min_item.max(1))
        .is_some_and(|needed| needed <= remaining);
    if !fits {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::Malformed,
            prefix,
            position,
            "list.count",
        ));
    }
    Ok(count)
}

fn header_and_reader<'a>(
    bytes: &'a [u8],
    tag: &[u8],
    position: u64,
) -> Result<(SignedHeader, Reader<'a>), LegacyFenceError> {
    let mut r = Reader::new(bytes);
    r.tag(tag)
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let header = r
        .signed_header()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    Ok((header, r))
}

/// Decodes a v1 delegation using the original grammar.
pub fn decode_delegation(
    bytes: &[u8],
    position: u64,
) -> Result<LegacyDelegationV1, LegacyFenceError> {
    let (header, mut r) = header_and_reader(bytes, DELEGATION_V1_TAG, position)?;
    let delegator = r.k().map_err(|e| LegacyFenceError::record(e, position))?;
    let agent_key = typed_key(&mut r, position)?;
    let workload = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let run = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let count = count_v1(&mut r, bytes.len(), 12, position)?;
    let mut scopes = Vec::with_capacity(count);
    for _ in 0..count {
        let repository = r
            .b()
            .map_err(|e| LegacyFenceError::record(e, position))?
            .bytes
            .to_vec();
        let pc = count_v1(&mut r, bytes.len(), 4, position)?;
        let mut patterns = Vec::with_capacity(pc);
        for _ in 0..pc {
            patterns.push(
                r.b()
                    .map_err(|e| LegacyFenceError::record(e, position))?
                    .bytes
                    .to_vec(),
            );
        }
        let ac = count_v1(&mut r, bytes.len(), 8, position)?;
        let mut actions = Vec::with_capacity(ac);
        for _ in 0..ac {
            let start = r.pos();
            let action = r
                .u64_range(1, 10)
                .map_err(|e| LegacyFenceError::record(e, position))?;
            if action == 0 || action > 10 {
                return Err(LegacyFenceError::new(
                    LegacyFailureKind::InvalidValue,
                    start,
                    position,
                    "scope.actionType",
                ));
            }
            actions.push(action);
        }
        scopes.push(LegacyDelegationScope {
            repository,
            patterns,
            actions,
        });
    }
    let not_before_ms = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let expiry_ms = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    r.finish()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let agent_profile = validate_typed_key(0, &agent_key.algorithm, &agent_key.public, position)
        .map(|(profile, _)| profile)?;
    if agent_profile != header.profile {
        return fail(
            LegacyFailureKind::InvalidValue,
            position,
            "publicKeyProfile",
        );
    }
    Ok(LegacyDelegationV1 {
        header,
        delegator,
        agent_key,
        workload,
        run,
        scopes,
        not_before_ms,
        expiry_ms,
    })
}

/// A decoded v1 action sufficient for original delegation coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyActionV1 {
    /// Signed header.
    pub header: SignedHeader,
    /// Action type 1..10.
    pub action_type: u64,
    /// Actor Key_ID.
    pub actor: [u8; 48],
    /// Device or workload ID.
    pub workload: Vec<u8>,
    /// Delegation Entry_ID, when present.
    pub delegation: Option<Vec<u8>>,
    /// Agent run ID, when present.
    pub run: Option<Vec<u8>>,
    /// Scope repository.
    pub repository: Vec<u8>,
    /// Scope paths.
    pub paths: Vec<Vec<u8>>,
    /// Base index.
    pub base_index: u64,
    /// Base Entry_ID.
    pub base_entry: Vec<u8>,
    /// Inputs.
    pub inputs: Vec<TypedId>,
    /// Outputs.
    pub outputs: Vec<TypedId>,
    /// Optional intent.
    pub intent: Option<TypedId>,
    /// Informational client time.
    pub client_time_ms: u64,
}

fn id_list_v1(
    r: &mut Reader<'_>,
    input_len: usize,
    position: u64,
) -> Result<Vec<TypedId>, LegacyFenceError> {
    let count = count_v1(r, input_len, 62, position)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(r.id().map_err(|e| LegacyFenceError::record(e, position))?);
    }
    Ok(out)
}

fn optional_id_v1(r: &mut Reader<'_>, position: u64) -> Result<Option<TypedId>, LegacyFenceError> {
    let alg = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    if alg.bytes.is_empty() {
        return Ok(None);
    }
    let hash = [HashAlg::Sha384, HashAlg::Sha512]
        .into_iter()
        .find(|h| h.name() == alg.bytes)
        .ok_or_else(|| {
            LegacyFenceError::new(
                LegacyFailureKind::InvalidValue,
                alg.start,
                position,
                "intent.algorithm",
            )
        })?;
    let digest = r
        .b_exact(hash.width())
        .map_err(|e| LegacyFenceError::record(e, position))?;
    Ok(Some(TypedId {
        alg: hash,
        digest: digest.bytes.to_vec(),
    }))
}

/// Decodes a v1 action using its original field order.
pub fn decode_action(bytes: &[u8], position: u64) -> Result<LegacyActionV1, LegacyFenceError> {
    let (header, mut r) = header_and_reader(bytes, ACTION_V1_TAG, position)?;
    let action_type = r
        .u64_range(1, 10)
        .map_err(|e| LegacyFenceError::record(e, position))?;
    let actor = r.k().map_err(|e| LegacyFenceError::record(e, position))?;
    let workload = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let delegation_raw = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let run_raw = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    if delegation_raw.is_empty() != run_raw.is_empty() {
        return fail(LegacyFailureKind::InvalidValue, position, "action.agentRun");
    }
    let repository = r
        .b()
        .map_err(|e| LegacyFenceError::record(e, position))?
        .bytes
        .to_vec();
    let path_count = count_v1(&mut r, bytes.len(), 4, position)?;
    let mut paths = Vec::with_capacity(path_count);
    for _ in 0..path_count {
        paths.push(
            r.b()
                .map_err(|e| LegacyFenceError::record(e, position))?
                .bytes
                .to_vec(),
        );
    }
    let base_index = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    let base_entry_span = r.b().map_err(|e| LegacyFenceError::record(e, position))?;
    if base_entry_span.bytes.is_empty() && base_index != 0 {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::InvalidValue,
            base_entry_span.start,
            position,
            "action.baseEntry",
        ));
    }
    let inputs = id_list_v1(&mut r, bytes.len(), position)?;
    let outputs = id_list_v1(&mut r, bytes.len(), position)?;
    let intent = optional_id_v1(&mut r, position)?;
    let client_time_ms = r.u64().map_err(|e| LegacyFenceError::record(e, position))?;
    r.finish()
        .map_err(|e| LegacyFenceError::record(e, position))?;
    Ok(LegacyActionV1 {
        header,
        action_type,
        actor,
        workload,
        delegation: (!delegation_raw.is_empty()).then_some(delegation_raw),
        run: (!run_raw.is_empty()).then_some(run_raw),
        repository,
        paths,
        base_index,
        base_entry: base_entry_span.bytes.to_vec(),
        inputs,
        outputs,
        intent,
        client_time_ms,
    })
}

fn glob_segment(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_t = 0usize;
    while t < text.len() {
        if p < pattern.len() && pattern.get(p) == text.get(t) {
            p = p.saturating_add(1);
            t = t.saturating_add(1);
        } else if pattern.get(p) == Some(&b'*') {
            star = Some(p);
            star_t = t;
            p = p.saturating_add(1);
        } else if let Some(sp) = star {
            p = sp.saturating_add(1);
            star_t = star_t.saturating_add(1);
            t = star_t;
        } else {
            return false;
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p = p.saturating_add(1);
    }
    p == pattern.len()
}

fn split_path(path: &[u8]) -> Vec<&[u8]> {
    path.split(|b| *b == b'/').collect()
}

/// Exact v1 path-pattern matcher: `**` whole segments, `*` within a segment.
pub fn legacy_pattern_matches(pattern: &[u8], path: &[u8]) -> bool {
    let pattern_segments = split_path(pattern);
    let path_segments = split_path(path);
    // ok[j]: the pattern prefix matches the first j path segments. The `**`
    // row is the original v1 dynamic rule and uses no recursion or date.
    let mut ok = vec![false; path_segments.len().saturating_add(1)];
    if let Some(first) = ok.first_mut() {
        *first = true;
    }
    for pattern_segment in &pattern_segments {
        let mut next = vec![false; ok.len()];
        if *pattern_segment == b"**" {
            let mut reached = false;
            for (n, o) in next.iter_mut().zip(&ok) {
                reached |= *o;
                *n = reached;
            }
        } else {
            for (j, segment) in path_segments.iter().enumerate() {
                if ok.get(j).copied().unwrap_or(false) && glob_segment(pattern_segment, segment) {
                    if let Some(n) = next.get_mut(j.saturating_add(1)) {
                        *n = true;
                    }
                }
            }
        }
        ok = next;
    }
    ok.last().copied().unwrap_or(false)
}

/// Original v1 delegation coverage, including inclusive endpoints and exact opaque IDs.
pub fn delegation_covers(
    delegation: &LegacyDelegationV1,
    action: &LegacyActionV1,
    server_time_ms: u64,
) -> Result<(), LegacyFenceError> {
    if delegation
        .expiry_ms
        .saturating_sub(delegation.not_before_ms)
        > LEGACY_MAX_DELEGATION_MS
        || !delegation.window_valid_for_time(server_time_ms)
    {
        return fail(
            LegacyFailureKind::DelegationNotCovered,
            0,
            "delegation.window",
        );
    }
    if action.run.as_deref() != Some(delegation.run.as_slice()) {
        return fail(LegacyFailureKind::DelegationNotCovered, 0, "delegation.run");
    }
    if action.workload != delegation.workload {
        return fail(
            LegacyFailureKind::DelegationNotCovered,
            0,
            "delegation.workload",
        );
    }
    let matching = delegation.scopes.iter().filter(|scope| {
        scope.repository == action.repository && scope.actions.contains(&action.action_type)
    });
    for scope in matching {
        if action.paths.iter().all(|path| {
            scope
                .patterns
                .iter()
                .any(|pattern| legacy_pattern_matches(pattern, path))
        }) {
            return Ok(());
        }
    }
    fail(
        LegacyFailureKind::DelegationNotCovered,
        0,
        "delegation.scope",
    )
}

/// Whether a workload byte string is an M2 local-only label. Any such label
/// is historical or unbound-local evidence, never shared server authority.
pub fn is_legacy_local_workload(workload: &[u8]) -> bool {
    workload.starts_with(LOCAL_WORKLOAD_PREFIX)
}

/// Explicit members of the historical v1 corpus. This is deliberately not a
/// `/v1` suffix test: several current M4 formats are versioned `/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyV1Format {
    /// `action/v1`.
    Action,
    /// `delegation/v1`.
    Delegation,
    /// `identity/v1`.
    Identity,
    /// `approval/v1`.
    Approval,
    /// `localop/v1`, local-only and never direct server authority.
    LocalOperation,
    /// `envelope/v1`.
    Envelope,
    /// `storedentry/v1`.
    StoredEntry,
    /// `checkpoint/v1`.
    Checkpoint,
    /// `logkeycert/v1`.
    LogKeyCertificate,
    /// `rootdigest/v1`.
    RootDigest,
    /// Unchanged `artifactsig/v1` companion evidence, separately gated.
    ArtifactSignature,
    /// `artifactsigfile/v1` companion container, separately gated.
    ArtifactSignatureFile,
}

/// Classifies the exact historical v1 corpus. Current M4 `/v1` formats return `None`.
pub fn classify_legacy_v1_format(bytes: &[u8]) -> Option<LegacyV1Format> {
    [
        (ACTION_V1_TAG, LegacyV1Format::Action),
        (DELEGATION_V1_TAG, LegacyV1Format::Delegation),
        (IDENTITY_V1_TAG, LegacyV1Format::Identity),
        (APPROVAL_V1_TAG, LegacyV1Format::Approval),
        (LOCAL_OP_V1_TAG, LegacyV1Format::LocalOperation),
        (ENVELOPE_V1_TAG, LegacyV1Format::Envelope),
        (STORED_ENTRY_V1_TAG, LegacyV1Format::StoredEntry),
        (CHECKPOINT_V1_TAG, LegacyV1Format::Checkpoint),
        (LOGKEYCERT_V1_TAG, LegacyV1Format::LogKeyCertificate),
        (ROOTDIGEST_V1_TAG, LegacyV1Format::RootDigest),
        (
            ARTIFACTSIGFILE_V1_TAG,
            LegacyV1Format::ArtifactSignatureFile,
        ),
        (ARTIFACTSIG_V1_TAG, LegacyV1Format::ArtifactSignature),
    ]
    .into_iter()
    .find(|(tag, _)| bytes.starts_with(tag))
    .map(|(_, format)| format)
}

/// Whether bytes carry one of the four legacy authority-bearing record tags.
pub fn is_legacy_v1_authority_payload(bytes: &[u8]) -> bool {
    bytes.starts_with(ACTION_V1_TAG)
        || bytes.starts_with(DELEGATION_V1_TAG)
        || bytes.starts_with(IDENTITY_V1_TAG)
        || bytes.starts_with(APPROVAL_V1_TAG)
}

/// Installed v2 authority fence. `write_floor` is genesis `minAuthWriteVersion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyFence {
    write_floor: u64,
    cuts: Vec<LegacyCut>,
}

impl LegacyFence {
    /// Builds a fence. Cuts must already be sorted/unique as genesis requires.
    pub fn new(write_floor: u64, cuts: Vec<LegacyCut>) -> Result<Self, LegacyFenceError> {
        if write_floor < 2 {
            return fail(LegacyFailureKind::InvalidValue, 0, "minAuthWriteVersion");
        }
        if cuts.windows(2).any(|pair| {
            pair.first()
                .zip(pair.get(1))
                .is_some_and(|(a, b)| (a.kind, a.log) >= (b.kind, b.log))
        }) {
            return fail(LegacyFailureKind::InvalidValue, 0, "legacyCuts");
        }
        Ok(Self { write_floor, cuts })
    }

    /// The installed write floor.
    pub const fn write_floor(&self) -> u64 {
        self.write_floor
    }

    /// Finds the signed cut for `(kind, log)`.
    pub fn cut(&self, kind: u64, log: &[u8; 16]) -> Option<&LegacyCut> {
        self.cuts
            .iter()
            .find(|cut| cut.kind == kind && &cut.log == log)
    }

    /// Classifies historical read-only use of a legacy entry. The entry must be
    /// strictly inside its signed cut; otherwise it is unauthenticated grace material.
    pub fn check_historical(
        &self,
        kind: u64,
        log: &[u8; 16],
        position: u64,
    ) -> Result<(), LegacyFenceError> {
        match self.cut(kind, log) {
            Some(cut) if position < cut.size => Ok(()),
            _ => fail(
                LegacyFailureKind::LegacyGracePeriodWrite,
                position,
                "legacyCut",
            ),
        }
    }

    /// Refuses a legacy v1 payload offered as new post-cutover authority.
    ///
    /// Inside the signed cut the error is `LegacyAuthorityWrite` (a replay of
    /// historical authority). Outside or without a cut it is
    /// `LegacyGracePeriodWrite` (an attempted grace/continuation write).
    pub fn refuse_legacy_write(
        &self,
        kind: u64,
        log: &[u8; 16],
        position: u64,
        payload: &[u8],
    ) -> Result<(), LegacyFenceError> {
        if !is_legacy_v1_authority_payload(payload) {
            return fail(LegacyFailureKind::UnknownRecord, position, "payload.tag");
        }
        self.refuse_legacy_write_unchecked(kind, log, position)
    }

    /// The same fence for a tag already authenticated by the caller.
    pub fn refuse_legacy_write_unchecked(
        &self,
        kind: u64,
        log: &[u8; 16],
        position: u64,
    ) -> Result<(), LegacyFenceError> {
        match self.cut(kind, log) {
            Some(cut) if position < cut.size => fail(
                LegacyFailureKind::LegacyWriteAfterCutover,
                position,
                "legacyCut",
            ),
            _ => fail(
                LegacyFailureKind::LegacyGracePeriodWrite,
                position,
                "legacyCut",
            ),
        }
    }
}

/// Validates the opaque workload ID required for a new shared run. Any
/// `local:` label is `LegacyLocalGrant`; the only shared form is `attempt:`
/// plus 32 lowercase hexadecimal digits.
pub fn validate_shared_workload_id(workload: &[u8], position: u64) -> Result<(), LegacyFenceError> {
    if is_legacy_local_workload(workload) {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::LegacyLocalGrant,
            0,
            position,
            "workloadID",
        ));
    }
    let Some(hex) = workload.strip_prefix(b"attempt:") else {
        return Err(LegacyFenceError::new(
            LegacyFailureKind::InvalidValue,
            0,
            position,
            "workloadID",
        ));
    };
    let valid = hex.len() == 32
        && hex
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b));
    if valid {
        Ok(())
    } else {
        Err(LegacyFenceError::new(
            LegacyFailureKind::InvalidValue,
            0,
            position,
            "workloadID",
        ))
    }
}

/// Builds the output-only status for a legacy object whose structural chain
/// verification has succeeded. This helper takes no clock: freshness is not
/// evaluated, the only time evidence is the historical claim, and the legacy
/// binding dimension is exactly the externally verified cut/new-log binding.
pub fn successful_legacy_status(
    bound_to_new_log: bool,
    authorization: AuthorizationStatus,
) -> VerifierStatus {
    let legacy_unbound = if bound_to_new_log {
        LegacyUnbound::Bound
    } else {
        LegacyUnbound::Unbound
    };
    let mut flags = BTreeSet::new();
    flags.insert(VerifierFlag::LegacyClaimedTime);
    if legacy_unbound == LegacyUnbound::Unbound {
        flags.insert(VerifierFlag::LegacyUnbound);
    }
    VerifierStatus {
        integrity: IntegrityStatus::Passed,
        order: OrderStatus::Ordered,
        authorization,
        witness_quorum: WitnessQuorumStatus::NotRequired,
        strict_witness: StrictWitnessStatus::NotRequired,
        freshness: FreshnessStatus::NotEvaluated,
        time_interval_ms: None,
        time_tier: TimeTier::LegacyClaimedTime,
        approval_assurance: ApprovalAssurance::NotRequired,
        legacy_unbound,
        redaction_status: RedactionStatus::NotRedacted,
        flags,
    }
}

/// Facts the caller has already proved about a post-cutover migration and v2 grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationFacts {
    /// Fresh detached new-key PoP verified over the complete subject.
    pub fresh_pop_verified: bool,
    /// Migration approved under current signed policy at the replayed pre-state.
    pub migration_approved: bool,
    /// A dated scoped delegation/v2 is present and ordered before the action.
    pub v2_grant_present: bool,
    /// The signer derives power from an undated v1 enrollment rather than a migrated dated key.
    pub undated_legacy_key: bool,
    /// Workload ID carried by the fresh delegation/v2. It is ephemeral input
    /// to admission, not immutable copied metadata.
    pub workload_id: Vec<u8>,
    /// Grant not-before in milliseconds.
    pub grant_not_before_ms: u64,
    /// Grant not-after in milliseconds.
    pub grant_not_after_ms: u64,
    /// Signed policy lifetime cap in milliseconds.
    pub policy_lifetime_cap_ms: u64,
}

/// Validates migration facts without mutating state.
///
/// The grant is v2 half-open `[notBefore,notAfter)` and must wholly cover the
/// acceptance interval. Its end is the prospectively derived value
/// `acceptance.lower + policyLifetimeCap`, computed with checked arithmetic;
/// copying any other legacy or requester-chosen date is refused.
pub fn validate_migration(
    facts: &MigrationFacts,
    acceptance: TimeIntervalMs,
) -> Result<(), LegacyFenceError> {
    if !facts.fresh_pop_verified {
        return fail(
            LegacyFailureKind::MissingV2ProofOfPossession,
            acceptance.end_ms(),
            "migration.pop",
        );
    }
    if !facts.migration_approved {
        return fail(
            LegacyFailureKind::MissingMigrationApproval,
            acceptance.end_ms(),
            "migration.approval",
        );
    }
    if !facts.v2_grant_present {
        return fail(
            LegacyFailureKind::MissingV2Grant,
            acceptance.end_ms(),
            "migration.grant",
        );
    }
    if facts.undated_legacy_key {
        return fail(
            LegacyFailureKind::UndatedLegacyKey,
            acceptance.end_ms(),
            "migration.key",
        );
    }
    validate_shared_workload_id(&facts.workload_id, acceptance.end_ms())?;
    let window = Window::new(
        Some(facts.grant_not_before_ms),
        Some(facts.grant_not_after_ms),
        WindowRule::HalfOpenV2,
    )
    .map_err(|_| {
        LegacyFenceError::new(
            LegacyFailureKind::InvalidMigrationWindow,
            0,
            acceptance.end_ms(),
            "grant.window",
        )
    })?;
    window.require(acceptance).map_err(|_| {
        LegacyFenceError::new(
            LegacyFailureKind::InvalidMigrationWindow,
            0,
            acceptance.end_ms(),
            "grant.window",
        )
    })?;
    let ceiling = acceptance
        .start_ms()
        .checked_add(facts.policy_lifetime_cap_ms)
        .ok_or_else(|| {
            LegacyFenceError::new(
                LegacyFailureKind::InvalidMigrationWindow,
                0,
                acceptance.end_ms(),
                "policy.lifetimeCap",
            )
        })?;
    if facts.grant_not_after_ms != ceiling {
        return fail(
            LegacyFailureKind::InvalidMigrationWindow,
            acceptance.end_ms(),
            "grant.notAfter",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rec_codec::testenc as e;
    use crate::time::TimeIntervalMs;
    use crate::verify::{AuthorizationStatus, LegacyUnbound, TimeTier, VerifierFlag};

    // Feature: m4-server-core, Property AT-04/AT-15: legacy v1 verification is historical-only

    fn xor_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        let width = hash_width(algorithm)?;
        let mut out = vec![0u8; width];
        for (i, byte) in bytes.iter().enumerate() {
            let slot = i % width;
            out[slot] ^= byte.wrapping_add(i as u8);
        }
        out[width - 1] ^= bytes.len() as u8;
        Some(out)
    }

    fn object_list(items: &[Vec<u8>]) -> Vec<u8> {
        e::list(items)
    }

    fn action_payload(workload: &[u8], run: &[u8], delegation: &[u8], paths: &[&[u8]]) -> Vec<u8> {
        let path_items: Vec<Vec<u8>> = paths.iter().map(|p| e::b(p)).collect();
        let input = e::id384(0x33);
        [
            ACTION_V1_TAG.to_vec(),
            e::sh_strict(),
            e::u(1),
            e::k(0xaa),
            e::b(workload),
            e::b(delegation),
            e::b(run),
            e::b(b"repo-a"),
            object_list(&path_items),
            e::u(0),
            e::b(&[]),
            object_list(&[input]),
            object_list(&[]),
            e::b(&[]),
            e::u(777),
        ]
        .concat()
    }

    fn strict_key(fill: u8) -> Vec<u8> {
        vec![fill; 2_592]
    }

    fn scope(repository: &[u8], patterns: &[&[u8]], actions: &[u64]) -> Vec<u8> {
        let pattern_items: Vec<Vec<u8>> = patterns.iter().map(|p| e::b(p)).collect();
        let action_items: Vec<Vec<u8>> = actions.iter().map(|a| e::u(*a)).collect();
        [
            e::b(repository),
            object_list(&pattern_items),
            object_list(&action_items),
        ]
        .concat()
    }

    fn delegation_payload(workload: &[u8], run: &[u8], not_before: u64, expiry: u64) -> Vec<u8> {
        let scope = scope(b"repo-a", &[b"src/**"], &[1]);
        [
            DELEGATION_V1_TAG.to_vec(),
            e::sh_strict(),
            e::k(0xbb),
            e::b(b"ML-DSA-87"),
            e::b(&strict_key(0xcc)),
            e::b(workload),
            e::b(run),
            object_list(&[scope]),
            e::u(not_before),
            e::u(expiry),
        ]
        .concat()
    }

    fn identity_payload(kind: u64) -> Vec<u8> {
        let (algorithm, key, retired, compromise_flag, compromise_time) = if kind <= 3 {
            (
                e::b(b"ML-DSA-87"),
                e::b(&strict_key(0xdd)),
                e::b(&[]),
                e::u(0),
                e::u(0),
            )
        } else if kind == 4 {
            (e::b(&[]), e::b(&[]), e::b(&[]), e::u(0), e::u(0))
        } else {
            (e::b(&[]), e::b(&[]), e::b(&[]), e::u(1), e::u(900))
        };
        [
            IDENTITY_V1_TAG.to_vec(),
            e::sh_strict(),
            e::u(kind),
            e::b(b"account-a"),
            e::k(0xdd),
            algorithm,
            key,
            retired,
            compromise_flag,
            compromise_time,
            e::u(777),
        ]
        .concat()
    }

    fn envelope_bytes(
        index: u64,
        previous: &[u8],
        payload: &[u8],
        signature: &[u8],
        identity_position: u64,
    ) -> Vec<u8> {
        let entry_id = xor_digest(b"sha384", payload).unwrap();
        let sig_hash = xor_digest(b"sha384", signature).unwrap();
        [
            ENVELOPE_V1_TAG.to_vec(),
            e::u(index),
            e::b(previous),
            e::b(&entry_id),
            e::b(&sig_hash),
            e::u(1_700_000_000_000 + index),
            e::u(identity_position),
            e::b(&[]),
        ]
        .concat()
    }

    fn stored_parts(
        index: u64,
        previous: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> (LegacyStoredEntry, Vec<u8>, Vec<u8>) {
        let envelope = envelope_bytes(index, previous, payload, signature, index);
        let canonical = [
            STORED_ENTRY_V1_TAG.to_vec(),
            e::b(&envelope),
            e::b(payload),
            e::b(b"ML-DSA-87"),
            e::b(signature),
        ]
        .concat();
        let next = xor_digest(b"sha384", &envelope).unwrap();
        (
            LegacyStoredEntry {
                envelope,
                payload: payload.to_vec(),
                signature_algorithm: b"ML-DSA-87".to_vec(),
                signature: signature.to_vec(),
            },
            canonical,
            next,
        )
    }

    fn chain(payloads: &[Vec<u8>]) -> (Vec<LegacyStoredEntry>, Vec<Vec<u8>>) {
        let mut previous = vec![0u8; 48];
        let mut entries = Vec::new();
        let mut canonical = Vec::new();
        for (i, payload) in payloads.iter().enumerate() {
            let signature = vec![0x40 + i as u8; 8];
            let (entry, bytes, next) = stored_parts(i as u64, &previous, payload, &signature);
            entries.push(entry);
            canonical.push(bytes);
            previous = next;
        }
        (entries, canonical)
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        [
            (body.len() as u32).to_be_bytes().to_vec(),
            body.to_vec(),
            crc32c(body).to_be_bytes().to_vec(),
        ]
        .concat()
    }

    fn cut(size: u64) -> LegacyCut {
        LegacyCut {
            kind: 1,
            log: [0x42; 16],
            size,
            root: (b"sha384".to_vec(), vec![0x33; 48]),
            policy_digest: [0x44; 48],
            checkpoint_digest: [0x55; 48],
            cert_payload_id: [0x66; 48],
        }
    }

    fn exact_refusal(error: &LegacyFenceError, reason: RefusalReason) {
        assert_eq!(error.domain, DomainError::refused(reason));
    }

    #[test]
    fn positive_historical_v1_frames_chain_key_and_inclusive_grant_verify() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        let delegation_bytes = delegation_payload(b"local:test", b"run-1", 100, 200);
        let action_bytes =
            action_payload(b"local:test", b"run-1", b"delegation-entry", &[b"src/a.rs"]);
        let payloads = vec![delegation_bytes.clone(), action_bytes.clone()];
        let (entries, canonical) = chain(&payloads);
        let report =
            verify_historical_chain(&entries, LegacyLogKind::Repository, b"sha384", &xor_digest)
                .unwrap();
        assert_eq!(report.entries_checked, 2);
        assert_eq!(report.root.len(), 48);

        let stream: Vec<u8> = canonical
            .iter()
            .map(|body| frame(body))
            .collect::<Vec<_>>()
            .concat();
        let scan = scan_frames(&stream);
        assert_eq!(scan.tail, LegacyTail::Clean);
        assert_eq!(scan.frames.len(), 2);
        assert_eq!(scan.frames[0].body, canonical[0].as_slice());
        assert_eq!(
            decode_stored_entry(scan.frames[1].body, 1).unwrap(),
            entries[1]
        );

        let delegation = decode_delegation(&delegation_bytes, 0).unwrap();
        let action = decode_action(&action_bytes, 1).unwrap();
        assert!(delegation.is_local());
        assert_eq!(delegation.agent_key.public.len(), 2_592);
        assert_eq!(action.actor, [0xaa; 48]);
        assert!(delegation.window_valid_for_time(100));
        assert!(delegation.window_valid_for_time(200));
        assert!(!delegation.window_valid_for_time(201));
        assert_eq!(delegation_covers(&delegation, &action, 200), Ok(()));
        assert!(matches!(
            delegation_covers(&delegation, &action, 201),
            Err(LegacyFenceError {
                kind: LegacyFailureKind::DelegationNotCovered,
                ..
            })
        ));

        let identity = decode_identity(&identity_payload(1), 0).unwrap();
        assert!(identity.introduces_undated_key());
        assert_eq!(identity.subject, [0xdd; 48]);
        assert_eq!(identity.public_key.as_ref().unwrap().public.len(), 2_592);
        assert_eq!(
            legacy_key_state(Some(2), None, 2),
            LegacyKeyState::NotYetAdded
        );
        assert_eq!(legacy_key_state(Some(2), None, 3), LegacyKeyState::Valid);
        assert_eq!(
            legacy_key_state(Some(2), Some((5, false)), 5),
            LegacyKeyState::Valid
        );
        assert_eq!(
            legacy_key_state(Some(2), Some((5, false)), 6),
            LegacyKeyState::Expired
        );

        let unbound = successful_legacy_status(false, AuthorizationStatus::Authorized);
        assert_eq!(unbound.time_tier, TimeTier::LegacyClaimedTime);
        assert_eq!(unbound.legacy_unbound, LegacyUnbound::Unbound);
        assert!(unbound.flags.contains(&VerifierFlag::LegacyClaimedTime));
        assert!(unbound.flags.contains(&VerifierFlag::LegacyUnbound));
        let bound = successful_legacy_status(true, AuthorizationStatus::Authorized);
        assert_eq!(bound.legacy_unbound, LegacyUnbound::Bound);
        assert!(!bound.flags.contains(&VerifierFlag::LegacyUnbound));
    }

    #[test]
    fn negative_replayed_duplicate_and_tampered_historical_chains_fail() {
        let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
        let (entries, _) = chain(&[payload.clone(), payload]);
        let error =
            verify_historical_chain(&entries, LegacyLogKind::Repository, b"sha384", &xor_digest)
                .unwrap_err();
        assert_eq!(error.kind, LegacyFailureKind::ScopeMismatch);
        assert_eq!(error.position, 1);

        // A correctly chained envelope over bytes that merely start with a v1
        // tag still is not verification: the payload itself must decode.
        let malformed_payload = ACTION_V1_TAG.to_vec();
        let (malformed_entries, _) = chain(&[malformed_payload]);
        let malformed = verify_historical_chain(
            &malformed_entries,
            LegacyLogKind::Repository,
            b"sha384",
            &xor_digest,
        )
        .unwrap_err();
        assert!(matches!(
            malformed.kind,
            LegacyFailureKind::Truncated
                | LegacyFailureKind::Malformed
                | LegacyFailureKind::InvalidValue
        ));
        assert_eq!(malformed.position, 0);

        let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
        let (mut entries, _) = chain(&[payload]);
        entries[0].envelope[20] ^= 1;
        let error =
            verify_historical_chain(&entries, LegacyLogKind::Repository, b"sha384", &xor_digest)
                .unwrap_err();
        assert!(matches!(
            error.kind,
            LegacyFailureKind::Malformed
                | LegacyFailureKind::InvalidValue
                | LegacyFailureKind::UnknownRecord
                | LegacyFailureKind::Truncated
                | LegacyFailureKind::ScopeMismatch
        ));
    }

    #[test]
    fn negative_cutover_replay_inside_cut_and_grace_write_outside_cut_are_exact() {
        let fence = LegacyFence::new(2, vec![cut(2)]).unwrap();
        let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
        let log = [0x42; 16];

        assert_eq!(fence.check_historical(1, &log, 1), Ok(()));
        let replay = fence.refuse_legacy_write(1, &log, 1, &payload).unwrap_err();
        assert_eq!(replay.kind, LegacyFailureKind::LegacyWriteAfterCutover);
        exact_refusal(&replay, RefusalReason::LegacyAuthorityWrite);
        assert_eq!(replay.domain.code(), "ERR_LEGACY_AUTHORITY_WRITE");

        for use_position in [2, 9] {
            let grace = fence
                .refuse_legacy_write(1, &log, use_position, &payload)
                .unwrap_err();
            assert_eq!(grace.kind, LegacyFailureKind::LegacyGracePeriodWrite);
            exact_refusal(&grace, RefusalReason::LegacyGracePeriodWrite);
            assert_eq!(grace.domain.code(), "ERR_LEGACY_GRACE_PERIOD_WRITE");
            let historical = fence.check_historical(1, &log, use_position).unwrap_err();
            assert_eq!(historical.kind, LegacyFailureKind::LegacyGracePeriodWrite);
        }

        let wrong_log = [0x99; 16];
        let no_cut = fence
            .refuse_legacy_write(1, &wrong_log, 0, &payload)
            .unwrap_err();
        assert_eq!(no_cut.kind, LegacyFailureKind::LegacyGracePeriodWrite);
    }

    fn migration_facts() -> MigrationFacts {
        MigrationFacts {
            fresh_pop_verified: true,
            migration_approved: true,
            v2_grant_present: true,
            undated_legacy_key: false,
            workload_id: b"attempt:00000000000000000000000000000001".to_vec(),
            grant_not_before_ms: 900,
            grant_not_after_ms: 2_000,
            policy_lifetime_cap_ms: 1_000,
        }
    }

    #[test]
    fn positive_v2_migration_requires_pop_grant_and_half_open_covering_window() {
        let acceptance = TimeIntervalMs::new(1_000, 1_010).unwrap();
        assert_eq!(validate_migration(&migration_facts(), acceptance), Ok(()));
    }

    #[test]
    fn negative_migration_missing_evidence_local_label_undated_key_and_edge_window_fail() {
        let acceptance = TimeIntervalMs::new(1_000, 1_010).unwrap();
        for (change, kind, reason) in [
            (
                0,
                LegacyFailureKind::MissingV2ProofOfPossession,
                RefusalReason::MissingV2ProofOfPossession,
            ),
            (
                1,
                LegacyFailureKind::MissingMigrationApproval,
                RefusalReason::MissingMigrationApproval,
            ),
            (
                2,
                LegacyFailureKind::MissingV2Grant,
                RefusalReason::MissingV2Grant,
            ),
            (
                3,
                LegacyFailureKind::UndatedLegacyKey,
                RefusalReason::UndatedLegacyKey,
            ),
        ] {
            let mut facts = migration_facts();
            match change {
                0 => facts.fresh_pop_verified = false,
                1 => facts.migration_approved = false,
                2 => facts.v2_grant_present = false,
                3 => facts.undated_legacy_key = true,
                _ => unreachable!(),
            }
            let error = validate_migration(&facts, acceptance).unwrap_err();
            assert_eq!(error.kind, kind);
            exact_refusal(&error, reason);
        }

        let mut facts = migration_facts();
        facts.workload_id = b"local:test".to_vec();
        let local = validate_migration(&facts, acceptance).unwrap_err();
        assert_eq!(local.kind, LegacyFailureKind::LegacyLocalGrant);
        exact_refusal(&local, RefusalReason::LegacyLocalGrant);
        assert_eq!(
            validate_shared_workload_id(b"attempt:00000000000000000000000000000001", 0),
            Ok(())
        );
        assert_eq!(
            validate_shared_workload_id(b"attempt:00000000000000000000000000000000", 0),
            Ok(())
        );
        assert!(
            validate_shared_workload_id(b"attempt:ABCDEF0123456789ABCDEF0123456789", 0).is_err()
        );

        // v2 is half-open: an interval ending exactly at notAfter is not covered.
        let mut facts = migration_facts();
        facts.grant_not_before_ms = 900;
        facts.grant_not_after_ms = 1_010;
        let edge = validate_migration(&facts, acceptance).unwrap_err();
        assert_eq!(edge.kind, LegacyFailureKind::InvalidMigrationWindow);

        // notAfter is derived exactly from the acceptance lower bound plus cap.
        let mut facts = migration_facts();
        facts.grant_not_after_ms = 1_999;
        assert_eq!(
            validate_migration(&facts, acceptance).unwrap_err().kind,
            LegacyFailureKind::InvalidMigrationWindow
        );
        let mut facts = migration_facts();
        facts.grant_not_after_ms = 2_001;
        assert_eq!(
            validate_migration(&facts, acceptance).unwrap_err().kind,
            LegacyFailureKind::InvalidMigrationWindow
        );

        // The prospective derivation uses checked arithmetic.
        let far = TimeIntervalMs::new(u64::MAX - 5, u64::MAX - 1).unwrap();
        let mut facts = migration_facts();
        facts.grant_not_before_ms = 0;
        facts.grant_not_after_ms = u64::MAX;
        assert_eq!(
            validate_migration(&facts, far).unwrap_err().kind,
            LegacyFailureKind::InvalidMigrationWindow
        );
    }

    #[test]
    fn legacy_path_matching_and_frame_tail_rules_are_original() {
        assert!(legacy_pattern_matches(b"src/**", b"src/a/b.rs"));
        assert!(legacy_pattern_matches(b"src/**", b"src"));
        assert!(legacy_pattern_matches(b"src/*.rs", b"src/a.rs"));
        assert!(!legacy_pattern_matches(b"src/*.rs", b"src/a/b.rs"));
        assert!(legacy_pattern_matches(b"**/README.md", b"a/b/README.md"));
        assert!(!legacy_pattern_matches(b"**/*.md", b"a/README.rst"));
        assert!(is_legacy_local_workload(b"local:ci"));
        assert_eq!(
            classify_legacy_v1_format(LOCAL_OP_V1_TAG),
            Some(LegacyV1Format::LocalOperation)
        );
        assert_eq!(
            classify_legacy_v1_format(b"pqvcs/repo-binding/v1\0rest"),
            None
        );
        assert_eq!(
            legacy_key_state_at(Some(2), Some(4), Some(5), 6),
            LegacyKeyState::Revoked
        );

        let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
        let (_, canonical) = chain(&[payload]);
        let mut incomplete = frame(&canonical[0]);
        incomplete.extend_from_slice(&[0, 0, 0]);
        assert!(matches!(
            scan_frames(&incomplete).tail,
            LegacyTail::Unacknowledged { .. }
        ));

        let mut corrupt = frame(&canonical[0]);
        corrupt.extend_from_slice(&frame(b"good"));
        let corrupt_at = corrupt.len() - 1;
        corrupt[corrupt_at] ^= 1;
        corrupt.extend_from_slice(b"nonzero trailing bytes");
        assert!(matches!(
            scan_frames(&corrupt).tail,
            LegacyTail::Corrupt { index: 1, .. }
        ));
    }
}
