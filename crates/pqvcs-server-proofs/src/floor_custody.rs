//! Independent floor custody (task 3.21).
//!
//! Custodians advance one immutable deny-floor chain per domain by
//! compare-and-publish. An extension is made durable in two deliberately
//! separate stages: first the exact entry and the unsigned local head are
//! created, published and synchronized; only then may the caller sign the
//! returned [`FloorStatement`] and complete the immutable signed statement.
//! Restart therefore never has to choose between acknowledging and keeping the
//! bytes: a partly advanced head can be resumed and completed for the exact
//! same statement.
//!
//! Recovery consumes nonce-fresh signed reads plus any locally retained signed
//! statements. It verifies exact hash-chain continuity, requires every signed
//! floor to be retrievable as an exact entry prefix, refuses reused nonces,
//! never regresses to a lower floor when a valid greater partly advanced
//! prefix exists, and returns fork halt for conflicting signed statements at
//! the same generation. Signature cryptography remains outside this crate:
//! callers inject verification of the canonical payload bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::intake_fence::{
    check_floor_entry, verify_floor_read_response, DenyEntry, FloorChallenge, FloorPins,
    FloorReadResponse, FloorStatement, Signed, FLOOR_CONTEXT, FLOOR_READ_CONTEXT,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, HashAlg, Reader, RecordError, RecordErrorKind, SignedHeader,
    MAX_LIST_ITEMS, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StoragePath,
};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{StorageRole, Tuple};

/// Maximum entries in one recovery chain. This is the wire-list bound W4.
pub const MAX_FLOOR_CHAIN_ENTRIES: usize = MAX_LIST_ITEMS;
const HEAD_TAG: &[u8] = b"pqvcs/floor-custody/head/v1\0";
const MAX_HEAD_BYTES: usize = 256;
const MAX_SIGNED_FLOOR_BYTES: usize = MAX_RECORD_BYTES;

/// Storage metadata needed by the custodian's compare-and-publish head.
///
/// `StorageFs` publish preconditions require the current generation and fence.
/// This extension exposes exactly those facts without weakening the storage
/// boundary; implementations must report the currently committed object.
pub use pqvcs_server_foundation::storage::FloorStorageFs;

/// One independently pinned floor-custody operator and its floor key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorOperatorPin {
    /// Custodian/operator ID.
    pub operator: [u8; 16],
    /// Signature profile used by this operator.
    pub profile: Profile,
    /// Exact algorithm bytes.
    pub algorithm: Vec<u8>,
    /// Component key IDs in signed-header order.
    pub key_ids: Vec<[u8; 48]>,
}

impl FloorOperatorPin {
    fn header(&self) -> SignedHeader {
        SignedHeader {
            profile: self.profile,
            algorithm: self.algorithm.clone(),
            key_ids: self.key_ids.clone(),
            profile_offset: FLOOR_CONTEXT.len().saturating_add(4),
        }
    }
}

/// Quorum policy and pins shared by independent floor custodians.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorQuorum {
    /// Authority domain whose floor is custodied.
    pub domain: [u8; 16],
    /// Native hash algorithm.
    pub native_hash: HashAlg,
    /// Native journal storage role used to validate HWM tuple shape.
    pub storage_role: StorageRole,
    /// Tolerated faulty custodians.
    pub f: u64,
    /// Quorum size.
    pub q: u64,
    /// Operators sorted by operator ID.
    pub operators: Vec<FloorOperatorPin>,
    /// Active signature profiles.
    pub profiles: ProfileSet,
}

impl FloorQuorum {
    /// Validates pins and quorum shape.
    ///
    /// The shape is the same intersecting-quorum rule as the witness roster:
    /// `1 <= q <= n`, `f < q` and `2q > n + f`.
    pub fn check(&self) -> Result<(), FloorCustodyError> {
        if self.operators.is_empty() || self.operators.len() > MAX_LIST_ITEMS {
            return Err(FloorCustodyError::MalformedInput("operator count"));
        }
        let n = u64::try_from(self.operators.len()).map_err(|_| FloorCustodyError::Internal)?;
        if self.q == 0 || self.q > n || self.f >= self.q {
            return Err(FloorCustodyError::MalformedInput("quorum shape"));
        }
        let intersects = self
            .q
            .checked_mul(2)
            .zip(n.checked_add(self.f))
            .is_some_and(|(two_q, n_plus_f)| two_q > n_plus_f);
        if !intersects {
            return Err(FloorCustodyError::MalformedInput("non-intersecting quorum"));
        }
        let mut previous = None;
        let mut used_key_ids = BTreeSet::new();
        for operator in &self.operators {
            if previous.is_some_and(|prior| prior >= operator.operator) {
                return Err(FloorCustodyError::MalformedInput("operator order"));
            }
            previous = Some(operator.operator);
            if !self.profiles.contains(operator.profile)
                || operator.algorithm.is_empty()
                || operator.key_ids.is_empty()
                || operator.key_ids.len() > 2
            {
                return Err(FloorCustodyError::MalformedInput("operator floor key"));
            }
            let expected_components = match operator.profile {
                Profile::Strict => 1,
                Profile::Default => 2,
            };
            if operator.key_ids.len() != expected_components {
                return Err(FloorCustodyError::MalformedInput("operator key components"));
            }
            let mut header_bytes = Vec::new();
            operator.header().encode(&mut header_bytes)?;
            if Reader::new(&header_bytes).signed_header().is_err() {
                return Err(FloorCustodyError::MalformedInput(
                    "operator signature algorithm",
                ));
            }
            for key_id in &operator.key_ids {
                if !used_key_ids.insert(*key_id) {
                    return Err(FloorCustodyError::MalformedInput("floor key reuse"));
                }
            }
        }
        Ok(())
    }

    /// Returns the pin for `operator`, if enrolled.
    pub fn operator(&self, operator: &[u8; 16]) -> Option<&FloorOperatorPin> {
        self.operators.iter().find(|pin| pin.operator == *operator)
    }

    /// Borrowed pins in the form expected by the task-1.72 floor codec checks.
    pub fn pins_for<'a>(
        &'a self,
        pin: &'a FloorOperatorPin,
    ) -> Result<FloorPins<'a>, FloorCustodyError> {
        self.check()?;
        Ok(FloorPins {
            operator: pin.operator,
            domain: self.domain,
            signer_profile: pin.profile,
            signer_algorithm: &pin.algorithm,
            signer_key_ids: &pin.key_ids,
            native_hash: self.native_hash,
            profiles: &self.profiles,
        })
    }
}

/// Cryptographic verification seam for canonical signed packages.
///
/// Implementations verify `signature` over the exact canonical `payload` bytes
/// using `algorithm` and the independently pinned key resolved by the caller.
pub trait FloorSignatureVerifier {
    /// Verifies one canonical payload/signature pair.
    fn verify(&self, payload: &[u8], algorithm: &[u8], signature: &[u8]) -> bool;
}

impl<F> FloorSignatureVerifier for F
where
    F: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    fn verify(&self, payload: &[u8], algorithm: &[u8], signature: &[u8]) -> bool {
        self(payload, algorithm, signature)
    }
}

/// Errors of custody, freshness and replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorCustodyError {
    /// Structurally valid types were semantically inconsistent.
    MalformedInput(&'static str),
    /// Canonical record codec failure.
    Codec(RecordError),
    /// Task-1.72 floor verification failure.
    Verify(crate::intake_fence::VerifyError),
    /// Storage failed.
    Storage(StorageFailure),
    /// The package signature did not verify.
    InvalidSignature,
    /// The offered extension conflicts with the retained chain at a generation.
    ChainConflict {
        /// Conflicting fence generation.
        fence: u64,
    },
    /// The exact same entry is already installed at that generation.
    AlreadyInstalled {
        /// Installed fence generation.
        fence: u64,
    },
    /// A required exact entry is not retrievable.
    MissingEntry {
        /// Missing fence generation.
        fence: u64,
    },
    /// A chain has a gap or fails hash continuity.
    IncompleteChain {
        /// First incomplete or mismatched generation.
        fence: u64,
    },
    /// A quorum or a quorum-capable completion set is unavailable.
    QuorumUnavailable,
    /// Recovery evidence or completion predates a floor already advanced by this planner.
    StaleFloor {
        /// Stale fence generation.
        fence: u64,
        /// Lowest fence still accepted by this planner.
        minimum: u64,
    },
    /// The recovery nonce had already been consumed.
    NonceReuse,
    /// Conflicting signed floor statements exist at one generation.
    ForkHalt {
        /// Forked fence generation.
        fence: u64,
        /// First operator in deterministic order.
        first_operator: [u8; 16],
        /// Second operator in deterministic order.
        second_operator: [u8; 16],
    },
    /// A core invariant failed.
    Internal,
}

impl FloorCustodyError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_FLOOR_MALFORMED_INPUT",
            Self::Codec(error) => error.kind.code(),
            Self::Verify(_) => "ERR_FLOOR_VERIFY",
            Self::Storage(error) => error.code(),
            Self::InvalidSignature => "ERR_FLOOR_SIGNATURE",
            Self::ChainConflict { .. } => "ERR_FLOOR_CHAIN_CONFLICT",
            Self::AlreadyInstalled { .. } => "ERR_FLOOR_ALREADY_INSTALLED",
            Self::MissingEntry { .. } => "ERR_FLOOR_MISSING_ENTRY",
            Self::IncompleteChain { .. } => "ERR_FLOOR_INCOMPLETE_CHAIN",
            Self::QuorumUnavailable => "ERR_FLOOR_QUORUM_UNAVAILABLE",
            Self::StaleFloor { .. } => "ERR_FLOOR_STALE",
            Self::NonceReuse => "ERR_FLOOR_NONCE_REUSE",
            Self::ForkHalt { .. } => "ERR_FLOOR_FORK_HALT",
            Self::Internal => "ERR_INTERNAL",
        }
    }
}

impl fmt::Display for FloorCustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(what) => write!(f, "{}: {what}", self.code()),
            Self::StaleFloor { fence, minimum } => {
                write!(f, "{} at fence {fence}, minimum {minimum}", self.code())
            }
            Self::ForkHalt { fence, .. } => write!(f, "{} at fence {fence}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl Error for FloorCustodyError {}

impl From<RecordError> for FloorCustodyError {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}

impl From<crate::intake_fence::VerifyError> for FloorCustodyError {
    fn from(value: crate::intake_fence::VerifyError) -> Self {
        Self::Verify(value)
    }
}

impl From<StorageFailure> for FloorCustodyError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

fn native(hash: HashAlg) -> NativeHash {
    match hash {
        HashAlg::Sha384 => NativeHash::Sha384,
        HashAlg::Sha512 => NativeHash::Sha512,
    }
}

mod digest;

use self::digest::deny_entry_digest_stack;
pub use self::digest::{deny_entry_digest, deny_entry_digest_into};

fn tuple_shape(entry: &DenyEntry, quorum: &FloorQuorum) -> bool {
    Tuple::validate_shape_parts(
        entry.old_count,
        entry.old_end,
        &entry.old_root,
        quorum.storage_role,
        native(quorum.native_hash),
    )
    .is_ok()
}

/// Validates `entries` as the exact zero-based floor prefix.
///
/// Besides hash continuity, every entry must belong to the pinned domain and
/// its old-HWM tuple must have the exact storage-role/hash shape of task 1.65.
pub fn validate_exact_prefix<D: NativeDigest + ?Sized>(
    entries: &[DenyEntry],
    quorum: &FloorQuorum,
    digester: &D,
) -> Result<(), FloorCustodyError> {
    quorum.check()?;
    if entries.is_empty() {
        return Err(FloorCustodyError::IncompleteChain { fence: 0 });
    }
    let mut previous: Option<&DenyEntry> = None;
    let mut encode_buf = Vec::with_capacity(256);
    for (index, entry) in entries.iter().enumerate() {
        let expected = u64::try_from(index).map_err(|_| FloorCustodyError::Internal)?;
        if entry.fence != expected || entry.domain != quorum.domain || !tuple_shape(entry, quorum) {
            return Err(FloorCustodyError::IncompleteChain { fence: expected });
        }
        if expected == 0 {
            if !entry.prev_hash.is_empty() {
                return Err(FloorCustodyError::IncompleteChain { fence: 0 });
            }
        } else {
            let previous = previous.ok_or(FloorCustodyError::Internal)?;
            let (digest_buf, width) =
                deny_entry_digest_stack(digester, quorum.native_hash, previous, &mut encode_buf)?;
            let expected_hash = digest_buf
                .get(..width)
                .ok_or(crate::intake_fence::VerifyError::HasherUnavailable)?;
            if entry.prev_hash.as_slice() != expected_hash {
                return Err(FloorCustodyError::IncompleteChain { fence: expected });
            }
        }
        previous = Some(entry);
    }
    Ok(())
}

fn validate_next_entry<D: NativeDigest + ?Sized>(
    chain: &[DenyEntry],
    entry: &DenyEntry,
    quorum: &FloorQuorum,
    digester: &D,
) -> Result<(), FloorCustodyError> {
    let expected = chain.len();
    let expected_fence = u64::try_from(expected).map_err(|_| FloorCustodyError::Internal)?;
    if entry.fence != expected_fence || entry.domain != quorum.domain || !tuple_shape(entry, quorum)
    {
        return Err(FloorCustodyError::IncompleteChain {
            fence: expected_fence,
        });
    }
    match chain.last() {
        None => {
            if entry.prev_hash.is_empty() {
                Ok(())
            } else {
                Err(FloorCustodyError::IncompleteChain { fence: 0 })
            }
        }
        Some(previous) => {
            if entry.prev_hash == deny_entry_digest(digester, quorum.native_hash, previous)? {
                Ok(())
            } else {
                Err(FloorCustodyError::IncompleteChain {
                    fence: expected_fence,
                })
            }
        }
    }
}

fn entry_at(entries: &[DenyEntry], fence: u64) -> Option<&DenyEntry> {
    entries.iter().find(|entry| entry.fence == fence)
}

fn previous_at(entries: &[DenyEntry], fence: u64) -> Option<&DenyEntry> {
    fence
        .checked_sub(1)
        .and_then(|previous| entry_at(entries, previous))
}

trait CanonicalPayload {
    fn canonical_bytes(&self) -> Result<Vec<u8>, RecordError>;
}

impl CanonicalPayload for FloorStatement {
    fn canonical_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.encode()
    }
}

impl CanonicalPayload for FloorReadResponse {
    fn canonical_bytes(&self) -> Result<Vec<u8>, RecordError> {
        self.encode()
    }
}

fn verify_package_signature<V, T>(signed: &Signed<T>, verifier: &V) -> Result<(), FloorCustodyError>
where
    V: FloorSignatureVerifier + ?Sized,
    T: CanonicalPayload,
{
    if signed.payload.canonical_bytes()? != signed.payload_bytes {
        return Err(FloorCustodyError::MalformedInput("signed payload bytes"));
    }
    if verifier.verify(&signed.payload_bytes, &signed.algorithm, &signed.signature) {
        Ok(())
    } else {
        Err(FloorCustodyError::InvalidSignature)
    }
}

/// Verifies a signed floor statement, including pin binding, chain binding and
/// the injected cryptographic signature.
pub fn verify_signed_floor<D, V>(
    signed: &Signed<FloorStatement>,
    entries: &[DenyEntry],
    quorum: &FloorQuorum,
    digester: &D,
    verifier: &V,
) -> Result<(), FloorCustodyError>
where
    D: NativeDigest + ?Sized,
    V: FloorSignatureVerifier + ?Sized,
{
    validate_exact_prefix(entries, quorum, digester)?;
    let pin =
        quorum
            .operator(&signed.payload.operator)
            .ok_or(FloorCustodyError::MalformedInput(
                "unenrolled floor operator",
            ))?;
    if signed.algorithm != signed.payload.header.algorithm {
        return Err(FloorCustodyError::MalformedInput("signature algorithm"));
    }
    let entry = entry_at(entries, signed.payload.fence).ok_or(FloorCustodyError::MissingEntry {
        fence: signed.payload.fence,
    })?;
    check_floor_entry(
        &signed.payload,
        entry,
        previous_at(entries, signed.payload.fence),
        &quorum.pins_for(pin)?,
        digester,
    )?;
    verify_package_signature(signed, verifier)
}

/// Verifies a nonce-fresh signed floor-read and its exact chain binding.
pub fn verify_signed_floor_read<D, V>(
    signed: &Signed<FloorReadResponse>,
    entries: &[DenyEntry],
    quorum: &FloorQuorum,
    challenge: &FloorChallenge,
    now_ms: u64,
    digester: &D,
    verifier: &V,
) -> Result<(), FloorCustodyError>
where
    D: NativeDigest + ?Sized,
    V: FloorSignatureVerifier + ?Sized,
{
    validate_exact_prefix(entries, quorum, digester)?;
    let pin = quorum.operator(&signed.payload.floor.operator).ok_or(
        FloorCustodyError::MalformedInput("unenrolled floor operator"),
    )?;
    if signed.algorithm != signed.payload.floor.header.algorithm {
        return Err(FloorCustodyError::MalformedInput("signature algorithm"));
    }
    verify_floor_read_response(&signed.payload, &quorum.pins_for(pin)?, challenge, now_ms)?;
    let fence = signed.payload.floor.fence;
    let entry = entry_at(entries, fence).ok_or(FloorCustodyError::MissingEntry { fence })?;
    check_floor_entry(
        &signed.payload.floor,
        entry,
        previous_at(entries, fence),
        &quorum.pins_for(pin)?,
        digester,
    )?;
    verify_package_signature(signed, verifier)
}

/// Verifies one nonce-fresh, authenticated empty-floor response.
#[doc(hidden)]
pub fn verify_empty_floor_read<V>(
    signed: &Signed<FloorReadResponse>,
    quorum: &FloorQuorum,
    challenge: &FloorChallenge,
    now_ms: u64,
    verifier: &V,
) -> Result<(), FloorCustodyError>
where
    V: FloorSignatureVerifier + ?Sized,
{
    let pin = quorum.operator(&signed.payload.floor.operator).ok_or(
        FloorCustodyError::MalformedInput("unenrolled floor operator"),
    )?;
    if signed.algorithm != signed.payload.floor.header.algorithm {
        return Err(FloorCustodyError::MalformedInput("signature algorithm"));
    }
    verify_floor_read_response(&signed.payload, &quorum.pins_for(pin)?, challenge, now_ms)?;
    if !signed.payload.empty {
        return Err(FloorCustodyError::MalformedInput("nonempty floor response"));
    }
    verify_package_signature(signed, verifier)
}

fn check_statement_scope(
    statement: &FloorStatement,
    pins: &FloorPins<'_>,
) -> Result<(), FloorCustodyError> {
    crate::intake_fence::check_floor_statement(statement, pins)?;
    Ok(())
}

fn pin_for_statement<'a>(
    quorum: &'a FloorQuorum,
    operator: &[u8; 16],
) -> Result<&'a FloorOperatorPin, FloorCustodyError> {
    quorum
        .operator(operator)
        .ok_or(FloorCustodyError::MalformedInput(
            "unenrolled floor operator",
        ))
}

fn bind_statement_to_chain<D: NativeDigest + ?Sized>(
    statement: &FloorStatement,
    entries: &[DenyEntry],
    quorum: &FloorQuorum,
    digester: &D,
) -> Result<(), FloorCustodyError> {
    let pin = pin_for_statement(quorum, &statement.operator)?;
    let entry = entry_at(entries, statement.fence).ok_or(FloorCustodyError::MissingEntry {
        fence: statement.fence,
    })?;
    check_floor_entry(
        statement,
        entry,
        previous_at(entries, statement.fence),
        &quorum.pins_for(pin)?,
        digester,
    )
    .map_err(|_| FloorCustodyError::IncompleteChain {
        fence: statement.fence,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FloorHead {
    operator: [u8; 16],
    domain: [u8; 16],
    fence: u64,
    deny_hash: Vec<u8>,
    old_count: u64,
    old_end: u64,
    old_root: Vec<u8>,
}

impl FloorHead {
    fn from_statement(statement: &FloorStatement) -> Self {
        Self {
            operator: statement.operator,
            domain: statement.domain,
            fence: statement.fence,
            deny_hash: statement.deny_hash.clone(),
            old_count: statement.old_count,
            old_end: statement.old_end,
            old_root: statement.old_root.clone(),
        }
    }

    fn encode(&self) -> Result<Vec<u8>, FloorCustodyError> {
        let mut out = HEAD_TAG.to_vec();
        put_b(&mut out, &self.operator)?;
        put_b(&mut out, &self.domain)?;
        put_u64(&mut out, self.fence);
        put_b(&mut out, &self.deny_hash)?;
        put_u64(&mut out, self.old_count);
        put_u64(&mut out, self.old_end);
        put_b(&mut out, &self.old_root)?;
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, FloorCustodyError> {
        check_record_size(bytes)?;
        if !bytes.starts_with(HEAD_TAG) {
            return Err(RecordError::new(RecordErrorKind::UnknownRecord, 0).into());
        }
        let mut reader = Reader::new(
            bytes
                .get(HEAD_TAG.len()..)
                .ok_or(FloorCustodyError::Internal)?,
        );
        let operator: [u8; 16] = reader
            .b_max(16)?
            .bytes
            .try_into()
            .map_err(|_| RecordError::new(RecordErrorKind::Malformed, 0))?;
        let domain: [u8; 16] = reader
            .b_max(16)?
            .bytes
            .try_into()
            .map_err(|_| RecordError::new(RecordErrorKind::Malformed, 0))?;
        let fence = reader.u64()?;
        let deny_hash = reader.b_max(64)?.bytes.to_vec();
        let old_count = reader.u64()?;
        let old_end = reader.u64()?;
        let old_root = reader.b_max(64)?.bytes.to_vec();
        reader.finish()?;
        Ok(Self {
            operator,
            domain,
            fence,
            deny_hash,
            old_count,
            old_end,
            old_root,
        })
    }
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn custody_path(parts: &[String]) -> Result<StoragePath, FloorCustodyError> {
    StoragePath::parse(parts.join("/").as_bytes())
        .map_err(|_| FloorCustodyError::MalformedInput("custody path"))
}

fn paths(operator: &[u8; 16], domain: &[u8; 16]) -> (String, String, String) {
    let base = format!("floor-custody/{}/{}", hex16(operator), hex16(domain));
    let entries = format!("{base}/entries");
    let statements = format!("{base}/statements");
    (base, entries, statements)
}

fn object_path(directory: &str, fence: u64) -> Result<StoragePath, FloorCustodyError> {
    custody_path(&[directory.to_owned(), format!("{fence:016x}")])
}

fn directory_path(directory: &str) -> Result<StoragePath, FloorCustodyError> {
    StoragePath::parse(directory.as_bytes())
        .map_err(|_| FloorCustodyError::MalformedInput("custody path"))
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    maximum: usize,
) -> Result<Vec<u8>, FloorCustodyError> {
    use pqvcs_server_foundation::storage::{
        read_bounded_object, BoundedReadError, BoundedReadOptions,
    };
    let chunk_len = 8192.min(maximum.saturating_add(1)).max(1);
    let mut options = BoundedReadOptions::new(chunk_len, Some(maximum));
    options.halve_on_bounds_exceeded = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(BoundedReadError::SizeLimitExceeded { .. }) => {
            Err(FloorCustodyError::MalformedInput("oversized stored object"))
        }
        Err(BoundedReadError::OffsetOverflow { .. }) => {
            Err(FloorCustodyError::MalformedInput("stored object offset"))
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::ProtocolCountViolation { .. }) => {
            Err(FloorCustodyError::Internal)
        }
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

fn object_metadata_if_exists<S: FloorStorageFs>(
    storage: &S,
    path: &StoragePath,
) -> Result<Option<(u64, FenceToken)>, FloorCustodyError> {
    match storage.object_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(StorageFailure::NotFound) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_object_if_exists<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    maximum: usize,
) -> Result<Option<Vec<u8>>, FloorCustodyError> {
    match read_object(storage, path, maximum) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(FloorCustodyError::Storage(StorageFailure::NotFound)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_object_versioned<S: FloorStorageFs>(
    storage: &mut S,
    path: &StoragePath,
    maximum: usize,
) -> Result<Option<(Vec<u8>, u64, FenceToken)>, FloorCustodyError> {
    for _ in 0..8 {
        let before = object_metadata_if_exists(storage, path)?;
        let bytes = read_object_if_exists(storage, path, maximum)?;
        let after = object_metadata_if_exists(storage, path)?;
        match (before, bytes, after) {
            (None, None, None) => return Ok(None),
            (Some((generation, fence)), Some(bytes), Some((after_generation, after_fence)))
                if generation == after_generation && fence == after_fence =>
            {
                return Ok(Some((bytes, generation, fence)));
            }
            _ => {}
        }
    }
    Err(StorageFailure::Busy.into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HeadState {
    head: FloorHead,
    generation: u64,
    fence: FenceToken,
}

/// A durable, unsigned prepared floor extension.
///
/// Construction by [`FloorCustodian::prepare_extension`] means the exact entry
/// and compare-advanced local head have already been synchronized. The caller
/// may sign `statement` out of the custody lock and then call
/// [`FloorCustodian::complete_extension`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedFloorExtension {
    /// Exact immutable deny entry.
    pub entry: DenyEntry,
    /// Exact unsigned floor statement to sign.
    pub statement: FloorStatement,
}

impl PreparedFloorExtension {
    /// Encodes the floor statement as the canonical signed package.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, FloorCustodyError> {
        Ok(self.statement.encode_signed(signature)?)
    }
}

/// A verified completed signed floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFloor {
    /// The prepared exact extension.
    pub prepared: PreparedFloorExtension,
    /// The canonical signed floor package.
    pub signed: Signed<FloorStatement>,
}

/// One storage-backed independent floor custodian.
#[derive(Debug)]
pub struct FloorCustodian<S> {
    storage: S,
    quorum: FloorQuorum,
    pin: FloorOperatorPin,
    chain: Vec<DenyEntry>,
    head: Option<HeadState>,
    signed_through: u64,
}

impl<S: FloorStorageFs> FloorCustodian<S> {
    /// Opens a custodian and replays the exact durable prefix named by its head.
    ///
    /// If no head exists the custodian is at the empty pre-floor state. A head
    /// without its complete signed statement is valid: it is the store-before-
    /// sign crash state and [`Self::resume_extension`] returns the same exact
    /// statement for completion.
    pub fn open<D, V>(
        mut storage: S,
        quorum: FloorQuorum,
        operator: [u8; 16],
        digester: &D,
        verifier: &V,
    ) -> Result<Self, FloorCustodyError>
    where
        D: NativeDigest + ?Sized,
        V: FloorSignatureVerifier + ?Sized,
    {
        quorum.check()?;
        let pin = quorum
            .operator(&operator)
            .cloned()
            .ok_or(FloorCustodyError::MalformedInput(
                "unenrolled floor operator",
            ))?;
        let (base, entries_dir, statements_dir) = paths(&operator, &quorum.domain);
        let head_path = custody_path(&[base.clone(), "head.bin".to_owned()])?;
        let versioned_head = read_object_versioned(&mut storage, &head_path, MAX_HEAD_BYTES)?;
        let mut chain = Vec::new();
        let mut head = None;
        let mut signed_through = 0u64;
        let mut unsigned_seen = false;
        if let Some((bytes, generation, fence_token)) = versioned_head {
            let decoded = FloorHead::decode(&bytes)?;
            if decoded.operator != operator || decoded.domain != quorum.domain {
                return Err(FloorCustodyError::MalformedInput("custodian head scope"));
            }
            for fence in 0..=decoded.fence {
                let path = object_path(&entries_dir, fence)?;
                let bytes =
                    read_object(&mut storage, &path, MAX_RECORD_BYTES).map_err(|error| {
                        if matches!(error, FloorCustodyError::Storage(StorageFailure::NotFound)) {
                            FloorCustodyError::MissingEntry { fence }
                        } else {
                            error
                        }
                    })?;
                chain.push(DenyEntry::decode(&bytes)?);
            }
            validate_exact_prefix(&chain, &quorum, digester)?;
            let tip = chain.last().ok_or(FloorCustodyError::Internal)?;
            let tip_hash = deny_entry_digest(digester, quorum.native_hash, tip)?;
            if decoded.deny_hash != tip_hash
                || decoded.old_count != tip.old_count
                || decoded.old_end != tip.old_end
                || decoded.old_root != tip.old_root
            {
                return Err(FloorCustodyError::ChainConflict {
                    fence: decoded.fence,
                });
            }
            storage.sync_dir(&directory_path(&entries_dir)?)?;
            let mut has_signed_statement = false;
            for entry in &chain {
                let statement_path = object_path(&statements_dir, entry.fence)?;
                match read_object(&mut storage, &statement_path, MAX_SIGNED_FLOOR_BYTES) {
                    Ok(bytes) => {
                        if unsigned_seen || entry.fence != signed_through {
                            return Err(FloorCustodyError::IncompleteChain { fence: entry.fence });
                        }
                        has_signed_statement = true;
                        let signed = FloorStatement::decode_signed(&bytes)?;
                        if signed.algorithm != signed.payload.header.algorithm {
                            return Err(FloorCustodyError::MalformedInput("signature algorithm"));
                        }
                        bind_statement_to_chain(&signed.payload, &chain, &quorum, digester)?;
                        verify_package_signature(&signed, verifier)?;
                        if signed.payload.fence != entry.fence
                            || signed.payload.operator != operator
                            || signed.payload.domain != quorum.domain
                        {
                            return Err(FloorCustodyError::ChainConflict { fence: entry.fence });
                        }
                        signed_through = signed_through
                            .checked_add(1)
                            .ok_or(FloorCustodyError::Internal)?;
                    }
                    Err(FloorCustodyError::Storage(StorageFailure::NotFound)) => {
                        unsigned_seen = true;
                    }
                    Err(error) => return Err(error),
                }
            }
            if has_signed_statement {
                storage.sync_dir(&directory_path(&statements_dir)?)?;
            }
            storage.sync_dir(&head_path.parent())?;
            let replayed = read_object_versioned(&mut storage, &head_path, MAX_HEAD_BYTES)?
                .ok_or(FloorCustodyError::Storage(StorageFailure::NotFound))?;
            if replayed != (bytes, generation, fence_token) {
                return Err(StorageFailure::Busy.into());
            }
            head = Some(HeadState {
                head: decoded,
                generation,
                fence: fence_token,
            });
        }
        Ok(Self {
            storage,
            quorum,
            pin,
            chain,
            head,
            signed_through,
        })
    }

    /// Consumes the custodian and returns its storage adapter.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// The exact chain replayed by this custodian.
    pub fn chain(&self) -> &[DenyEntry] {
        &self.chain
    }

    /// The current fence, if any deny floor exists.
    pub fn current_fence(&self) -> Option<u64> {
        self.head.as_ref().map(|state| state.head.fence)
    }

    fn next_fence(&self) -> u64 {
        self.current_fence()
            .map_or(0, |fence| fence.saturating_add(1))
    }

    fn make_statement(&self, entry: &DenyEntry, deny_hash: Vec<u8>) -> FloorStatement {
        FloorStatement {
            header: self.pin.header(),
            operator: self.pin.operator,
            domain: self.quorum.domain,
            fence: entry.fence,
            deny_hash,
            old_count: entry.old_count,
            old_end: entry.old_end,
            old_root: entry.old_root.clone(),
        }
    }

    /// Persists the exact next entry and compare-advances the local head before
    /// any signature is produced.
    ///
    /// Exact retry of an already advanced tip is not rolled back or rewritten;
    /// it is reported as [`FloorCustodyError::AlreadyInstalled`] so the caller
    /// can use [`Self::resume_extension`] and complete the same bytes.
    pub fn prepare_extension<D: NativeDigest + ?Sized>(
        &mut self,
        entry: DenyEntry,
        digester: &D,
    ) -> Result<PreparedFloorExtension, FloorCustodyError> {
        let next = self.next_fence();
        if entry.fence < next {
            if entry_at(&self.chain, entry.fence) == Some(&entry) {
                return Err(FloorCustodyError::AlreadyInstalled { fence: entry.fence });
            }
            return Err(FloorCustodyError::ChainConflict { fence: entry.fence });
        }
        if entry.fence != next {
            return Err(FloorCustodyError::IncompleteChain { fence: next });
        }
        validate_next_entry(&self.chain, &entry, &self.quorum, digester)?;

        let (base, entries_dir, _) = paths(&self.pin.operator, &self.quorum.domain);
        let entry_path = object_path(&entries_dir, entry.fence)?;
        let entry_bytes = entry.encode()?;
        match self.storage.create_exclusive(&entry_path, &entry_bytes) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {
                let stored = read_object(&mut self.storage, &entry_path, MAX_RECORD_BYTES)?;
                if stored != entry_bytes {
                    return Err(FloorCustodyError::ChainConflict { fence: entry.fence });
                }
            }
            Err(error) => return Err(error.into()),
        }
        self.storage.sync_dir(&entry_path.parent())?;

        let deny_hash = deny_entry_digest(digester, self.quorum.native_hash, &entry)?;
        let statement = self.make_statement(&entry, deny_hash);
        let head = FloorHead::from_statement(&statement);
        let head_bytes = head.encode()?;
        let head_path = custody_path(&[base, "head.bin".to_owned()])?;
        let mode = self.head.as_ref().map_or(PublishMode::NoReplace, |state| {
            PublishMode::ReplaceExpected {
                generation: state.generation,
                fence: state.fence,
            }
        });
        let receipt = match self.storage.publish(&head_path, &head_bytes, mode) {
            Ok(receipt) => receipt,
            Err(StorageFailure::AlreadyExists)
            | Err(StorageFailure::GenerationMismatch { .. })
            | Err(StorageFailure::FenceMismatch { .. }) => {
                let (stored, generation, fence) =
                    read_object_versioned(&mut self.storage, &head_path, MAX_HEAD_BYTES)?
                        .ok_or(FloorCustodyError::Storage(StorageFailure::NotFound))?;
                if stored != head_bytes {
                    return Err(FloorCustodyError::ChainConflict { fence: entry.fence });
                }
                PublishReceipt { generation, fence }
            }
            Err(error) => return Err(error.into()),
        };
        self.storage.sync_dir(&head_path.parent())?;
        self.chain.push(entry.clone());
        self.head = Some(HeadState {
            head,
            generation: receipt.generation,
            fence: receipt.fence,
        });
        Ok(PreparedFloorExtension { entry, statement })
    }

    /// Returns the oldest unsigned prepared extension in the exact chain.
    ///
    /// Every earlier immutable entry has a signed floor before the returned
    /// one is signed, so completion cannot leave a hidden hole in the prefix.
    pub fn resume_extension<D: NativeDigest + ?Sized>(
        &mut self,
        digester: &D,
    ) -> Result<Option<PreparedFloorExtension>, FloorCustodyError> {
        let (_, _, statements_dir) = paths(&self.pin.operator, &self.quorum.domain);
        let fences = self
            .chain
            .iter()
            .map(|entry| entry.fence)
            .collect::<Vec<_>>();
        for fence in fences {
            let statement_path = object_path(&statements_dir, fence)?;
            match read_object(&mut self.storage, &statement_path, MAX_SIGNED_FLOOR_BYTES) {
                Ok(_) => {}
                Err(FloorCustodyError::Storage(StorageFailure::NotFound)) => {
                    let entry = entry_at(&self.chain, fence)
                        .cloned()
                        .ok_or(FloorCustodyError::Internal)?;
                    let hash = deny_entry_digest(digester, self.quorum.native_hash, &entry)?;
                    return Ok(Some(PreparedFloorExtension {
                        statement: self.make_statement(&entry, hash),
                        entry,
                    }));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Verifies and immutably stores the signed package for a prepared exact
    /// extension. A valid independently produced signature over the exact same
    /// payload is accepted as the same completion when an uncertain first
    /// completion is retried; a conflicting stored payload is fork evidence.
    pub fn complete_extension<D, V>(
        &mut self,
        prepared: &PreparedFloorExtension,
        signature: &[u8],
        digester: &D,
        verifier: &V,
    ) -> Result<SignedFloor, FloorCustodyError>
    where
        D: NativeDigest + ?Sized,
        V: FloorSignatureVerifier + ?Sized,
    {
        let retained =
            entry_at(&self.chain, prepared.entry.fence).ok_or(FloorCustodyError::MissingEntry {
                fence: prepared.entry.fence,
            })?;
        if *retained != prepared.entry {
            return Err(FloorCustodyError::ChainConflict {
                fence: prepared.entry.fence,
            });
        }
        let hash = deny_entry_digest(digester, self.quorum.native_hash, &prepared.entry)?;
        if prepared.statement != self.make_statement(&prepared.entry, hash) {
            return Err(FloorCustodyError::ChainConflict {
                fence: prepared.entry.fence,
            });
        }
        if prepared.entry.fence > self.signed_through {
            return Err(FloorCustodyError::IncompleteChain {
                fence: self.signed_through,
            });
        }
        let (_, _, statements_dir) = paths(&self.pin.operator, &self.quorum.domain);
        let bytes = prepared.encode_signed(signature)?;
        let signed = FloorStatement::decode_signed(&bytes)?;
        verify_signed_floor(&signed, &self.chain, &self.quorum, digester, verifier)?;

        let path = object_path(&statements_dir, prepared.entry.fence)?;
        let completed = match self.storage.create_exclusive(&path, &bytes) {
            Ok(()) => signed,
            Err(StorageFailure::AlreadyExists) => {
                let stored = read_object(&mut self.storage, &path, MAX_SIGNED_FLOOR_BYTES)?;
                let existing = FloorStatement::decode_signed(&stored)?;
                verify_signed_floor(&existing, &self.chain, &self.quorum, digester, verifier)?;
                if existing.payload != signed.payload {
                    return Err(conflicting_floor_error(
                        prepared.entry.fence,
                        existing.payload.operator,
                        signed.payload.operator,
                    ));
                }
                existing
            }
            Err(error) => return Err(error.into()),
        };
        self.storage.sync_dir(&path.parent())?;
        if prepared.entry.fence == self.signed_through {
            self.signed_through = self
                .signed_through
                .checked_add(1)
                .ok_or(FloorCustodyError::Internal)?;
        }
        Ok(SignedFloor {
            prepared: prepared.clone(),
            signed: completed,
        })
    }

    /// Builds the exact fresh-read payload for the current head. The caller
    /// signs it under `ord/floor-read/1\0`; nonce use is enforced by recovery.
    pub fn prepare_read(&self, nonce: [u8; 16]) -> Result<FloorReadResponse, FloorCustodyError> {
        let Some(head) = self.head.as_ref() else {
            let mut header = self.pin.header();
            header.profile_offset = FLOOR_READ_CONTEXT.len().saturating_add(4);
            return Ok(FloorReadResponse {
                floor: FloorStatement {
                    header,
                    operator: self.pin.operator,
                    domain: self.quorum.domain,
                    fence: 0,
                    deny_hash: vec![0; self.quorum.native_hash.width()],
                    old_count: 0,
                    old_end: 0,
                    old_root: vec![0; self.quorum.native_hash.width()],
                },
                empty: true,
                nonce,
            });
        };
        let (base, _, _) = paths(&self.pin.operator, &self.quorum.domain);
        let head_path = custody_path(&[base, "head.bin".to_owned()])?;
        let (generation, fence) = self.storage.object_metadata(&head_path)?;
        if generation != head.generation || fence != head.fence {
            return Err(FloorCustodyError::ChainConflict {
                fence: head.head.fence,
            });
        }
        let entry =
            entry_at(&self.chain, head.head.fence).ok_or(FloorCustodyError::MissingEntry {
                fence: head.head.fence,
            })?;
        let mut header = self.pin.header();
        header.profile_offset = FLOOR_READ_CONTEXT.len().saturating_add(4);
        Ok(FloorReadResponse {
            floor: FloorStatement {
                header,
                operator: self.pin.operator,
                domain: self.quorum.domain,
                fence: entry.fence,
                deny_hash: head.head.deny_hash.clone(),
                old_count: entry.old_count,
                old_end: entry.old_end,
                old_root: entry.old_root.clone(),
            },
            empty: false,
            nonce,
        })
    }
}

/// Recovery input for one nonce-bound poll.
#[derive(Debug, Clone)]
pub struct FloorRecoveryInput {
    /// Fresh one-use challenge.
    pub challenge: FloorChallenge,
    /// Current time in milliseconds.
    pub now_ms: u64,
    /// Signed fresh reads, at most one per operator.
    pub reads: Vec<Signed<FloorReadResponse>>,
    /// Locally retained signed floor extension statements.
    pub local_statements: Vec<Signed<FloorStatement>>,
    /// Independently retrieved exact entries, zero-based and contiguous.
    ///
    /// The intake layer must already have validated each stop payload,
    /// credential package and authority generation. Custody verifies floor
    /// shape, chain continuity, pins and floor signatures; it does not re-judge
    /// stop authorization semantics owned by task 3.14.
    pub entries: Vec<DenyEntry>,
}

/// A floor established by quorum evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredFloor {
    /// Greatest recovered fence.
    pub fence: u64,
    /// Exact zero-based entries through `fence`.
    pub entries: Vec<DenyEntry>,
    /// Operators whose exact signed evidence establishes the floor.
    pub operators: BTreeSet<[u8; 16]>,
}

/// Plan to complete a greater partly advanced exact prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorCompletionPlan {
    /// Candidate fence to complete.
    pub fence: u64,
    /// Exact zero-based entries through `fence`.
    pub entries: Vec<DenyEntry>,
    /// Operators already having exact signed evidence at `fence`.
    pub signed_operators: BTreeSet<[u8; 16]>,
    /// Freshly reachable operators on a lower exact prefix that can be asked
    /// to compare-and-advance to `fence`.
    pub completion_operators: BTreeSet<[u8; 16]>,
    signed_receipts: Vec<Signed<FloorStatement>>,
    plan_id: u64,
}

/// Result of recovery replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FloorRecoveryOutcome {
    /// Service may reopen at this floor.
    Open(RecoveredFloor),
    /// The greatest partly advanced prefix must be completed before service.
    Complete(FloorCompletionPlan),
}

fn conflicting_floor_error(
    fence: u64,
    first_operator: [u8; 16],
    second_operator: [u8; 16],
) -> FloorCustodyError {
    if first_operator == second_operator {
        return FloorCustodyError::MalformedInput("same-operator floor conflict");
    }
    let mut first = first_operator;
    let mut second = second_operator;
    if second < first {
        std::mem::swap(&mut first, &mut second);
    }
    FloorCustodyError::ForkHalt {
        fence,
        first_operator: first,
        second_operator: second,
    }
}

type ForkKey = (Vec<u8>, u64, u64, Vec<u8>, [u8; 16]);

#[derive(Clone, PartialEq, Eq)]
struct Evidence {
    operator: [u8; 16],
    statement: FloorStatement,
}

/// Restart/recovery planner with single-use nonce consumption.
#[derive(Debug)]
pub struct FloorRecovery {
    quorum: FloorQuorum,
    used_nonces: BTreeSet<[u8; 16]>,
    floor_watermark: Option<u64>,
    next_plan_id: u64,
    pending_plans: BTreeMap<u64, FloorCompletionPlan>,
    session_evidence: BTreeMap<u64, Vec<ForkKey>>,
}

impl FloorRecovery {
    /// Constructs a recovery planner.
    pub fn new(quorum: FloorQuorum) -> Result<Self, FloorCustodyError> {
        quorum.check()?;
        Ok(Self {
            quorum,
            used_nonces: BTreeSet::new(),
            floor_watermark: None,
            next_plan_id: 0,
            pending_plans: BTreeMap::new(),
            session_evidence: BTreeMap::new(),
        })
    }

    fn evidence_statement(evidence: &Evidence) -> (u64, Vec<u8>, u64, u64, Vec<u8>) {
        (
            evidence.statement.fence,
            evidence.statement.deny_hash.clone(),
            evidence.statement.old_count,
            evidence.statement.old_end,
            evidence.statement.old_root.clone(),
        )
    }

    fn detect_fork(evidence: &[Evidence]) -> Result<(), FloorCustodyError> {
        let mut by_fence: BTreeMap<u64, Vec<ForkKey>> = BTreeMap::new();
        let mut same_operator_conflict = false;
        for item in evidence {
            let (_, deny_hash, old_count, old_end, old_root) = Self::evidence_statement(item);
            let key = (deny_hash, old_count, old_end, old_root);
            let variants = by_fence.entry(item.statement.fence).or_default();
            for (prior_hash, prior_count, prior_end, prior_root, prior_operator) in variants.iter()
            {
                let conflict = *prior_hash != key.0
                    || *prior_count != key.1
                    || *prior_end != key.2
                    || *prior_root != key.3;
                if conflict && *prior_operator != item.operator {
                    return Err(conflicting_floor_error(
                        item.statement.fence,
                        *prior_operator,
                        item.operator,
                    ));
                }
                if conflict {
                    same_operator_conflict = true;
                }
            }
            variants.push((key.0, key.1, key.2, key.3, item.operator));
        }
        if same_operator_conflict {
            Err(FloorCustodyError::MalformedInput(
                "same-operator floor conflict",
            ))
        } else {
            Ok(())
        }
    }

    fn retain_session_evidence(&mut self, evidence: &[Evidence]) -> Result<(), FloorCustodyError> {
        for item in evidence {
            let (_, hash, count, end, root) = Self::evidence_statement(item);
            let variants = self
                .session_evidence
                .entry(item.statement.fence)
                .or_default();
            for (prior_hash, prior_count, prior_end, prior_root, prior_operator) in variants.iter()
            {
                let conflict = *prior_hash != hash
                    || *prior_count != count
                    || *prior_end != end
                    || *prior_root != root;
                if conflict && *prior_operator != item.operator {
                    return Err(conflicting_floor_error(
                        item.statement.fence,
                        *prior_operator,
                        item.operator,
                    ));
                }
                if conflict {
                    return Err(FloorCustodyError::MalformedInput(
                        "same-operator floor conflict",
                    ));
                }
            }
            variants.push((hash, count, end, root, item.operator));
        }
        Ok(())
    }

    fn read_is_intrinsically_valid<V>(
        read: &Signed<FloorReadResponse>,
        quorum: &FloorQuorum,
        challenge: &FloorChallenge,
        now_ms: u64,
        verifier: &V,
    ) -> bool
    where
        V: FloorSignatureVerifier + ?Sized,
    {
        let operator = read.payload.floor.operator;
        let Ok(pin) = pin_for_statement(quorum, &operator) else {
            return false;
        };
        if read.algorithm != read.payload.floor.header.algorithm {
            return false;
        }
        let Ok(pins) = quorum.pins_for(pin) else {
            return false;
        };
        if verify_floor_read_response(&read.payload, &pins, challenge, now_ms).is_err() {
            return false;
        }
        verify_package_signature(read, verifier).is_ok()
    }

    /// Replays fresh reads and local signed receipts.
    ///
    /// The poll nonce is consumed before evidence is evaluated. Reuse is
    /// refused even if an earlier poll failed, because a nonce is a one-use
    /// freshness proof rather than a retry identifier.
    pub fn recover<D, V>(
        &mut self,
        input: FloorRecoveryInput,
        digester: &D,
        verifier: &V,
    ) -> Result<FloorRecoveryOutcome, FloorCustodyError>
    where
        D: NativeDigest + ?Sized,
        V: FloorSignatureVerifier + ?Sized,
    {
        if !self.used_nonces.insert(input.challenge.nonce) {
            return Err(FloorCustodyError::NonceReuse);
        }
        if input.entries.is_empty() {
            return Err(FloorCustodyError::QuorumUnavailable);
        }
        validate_exact_prefix(&input.entries, &self.quorum, digester)?;
        let tip_entry = input.entries.last().ok_or(FloorCustodyError::Internal)?;
        let tip = tip_entry.fence;
        let mut reads: BTreeMap<[u8; 16], Signed<FloorReadResponse>> = BTreeMap::new();
        // Keep every intrinsically verified response for fork detection, even
        // when its operator equivocates and therefore cannot vote in quorum.
        let mut verified_reads = Vec::new();
        let mut equivocated = BTreeSet::new();
        for read in &input.reads {
            let operator = read.payload.floor.operator;
            if !Self::read_is_intrinsically_valid(
                read,
                &self.quorum,
                &input.challenge,
                input.now_ms,
                verifier,
            ) || equivocated.contains(&operator)
            {
                continue;
            }
            verified_reads.push(read.clone());
            match reads
                .get(&operator)
                .map(|prior| prior.payload == read.payload)
            {
                Some(true) => {}
                Some(false) => {
                    reads.remove(&operator);
                    equivocated.insert(operator);
                }
                None => {
                    reads.insert(operator, read.clone());
                }
            }
        }
        for statement in &input.local_statements {
            let pin = pin_for_statement(&self.quorum, &statement.payload.operator)?;
            if statement.algorithm != statement.payload.header.algorithm {
                return Err(FloorCustodyError::MalformedInput("signature algorithm"));
            }
            check_statement_scope(&statement.payload, &self.quorum.pins_for(pin)?)?;
            verify_package_signature(statement, verifier)?;
        }

        let mut evidence = Vec::new();
        for read in &verified_reads {
            if read.payload.empty {
                continue;
            }
            evidence.push(Evidence {
                operator: read.payload.floor.operator,
                statement: read.payload.floor.clone(),
            });
        }
        for statement in &input.local_statements {
            evidence.push(Evidence {
                operator: statement.payload.operator,
                statement: statement.payload.clone(),
            });
        }
        Self::detect_fork(&evidence)?;
        for item in &evidence {
            bind_statement_to_chain(&item.statement, &input.entries, &self.quorum, digester)?;
        }
        self.retain_session_evidence(&evidence)?;
        // Authenticated, chain-bound observations raise the watermark even if
        // this poll cannot form a read quorum or a completion quorum.
        let observed_floor = evidence.iter().map(|item| item.statement.fence).max();
        if let Some(observed) = observed_floor {
            self.floor_watermark = Some(
                self.floor_watermark
                    .map_or(observed, |minimum| minimum.max(observed)),
            );
        }
        if u64::try_from(reads.len()).unwrap_or(u64::MAX) < self.quorum.q {
            return Err(FloorCustodyError::QuorumUnavailable);
        }

        // Only `ord/floor/1` extension statements are write receipts. Fresh
        // reads prove reachability and non-regression, but their distinct
        // context deliberately does not substitute for an extension signature.
        let mut exact: BTreeMap<u64, BTreeSet<[u8; 16]>> = BTreeMap::new();
        for statement in &input.local_statements {
            exact
                .entry(statement.payload.fence)
                .or_default()
                .insert(statement.payload.operator);
        }
        let quorum_floor = exact
            .iter()
            .filter(|(_, operators)| {
                u64::try_from(operators.len()).unwrap_or(u64::MAX) >= self.quorum.q
            })
            .map(|(fence, _)| *fence)
            .max();
        let candidate = observed_floor
            .into_iter()
            .chain(quorum_floor)
            .max()
            .ok_or(FloorCustodyError::QuorumUnavailable)?;
        if let Some(minimum) = self.floor_watermark
            && candidate < minimum
        {
            return Err(FloorCustodyError::StaleFloor {
                fence: candidate,
                minimum,
            });
        }
        if candidate > tip {
            return Err(FloorCustodyError::MissingEntry { fence: tip });
        }

        if let Some(floor) = quorum_floor {
            let intersects_prior_floor = reads
                .values()
                .any(|read| !read.payload.empty && read.payload.floor.fence >= floor);
            if !intersects_prior_floor {
                return Err(FloorCustodyError::QuorumUnavailable);
            }
        }

        let exact_operators =
            |fence: u64| -> BTreeSet<[u8; 16]> { exact.get(&fence).cloned().unwrap_or_default() };
        let candidate_end = usize::try_from(candidate)
            .ok()
            .and_then(|index| index.checked_add(1))
            .ok_or(FloorCustodyError::Internal)?;
        let candidate_entries = input
            .entries
            .get(..candidate_end)
            .ok_or(FloorCustodyError::MissingEntry { fence: candidate })?
            .to_vec();
        let tip_receipts = input
            .local_statements
            .iter()
            .filter(|statement| statement.payload.fence == candidate)
            .cloned()
            .collect::<Vec<_>>();
        let outcome = if quorum_floor == Some(candidate) {
            FloorRecoveryOutcome::Open(RecoveredFloor {
                fence: candidate,
                entries: candidate_entries.clone(),
                operators: exact_operators(candidate),
            })
        } else {
            let plan_id = self.next_plan_id;
            self.next_plan_id = self.next_plan_id.saturating_add(1);
            let signed_at_tip = exact_operators(candidate);
            let mut completion = BTreeSet::new();
            for (operator, read) in &reads {
                let read_fence = read.payload.floor.fence;
                if read_fence <= candidate
                    && (!read.payload.empty || candidate == 0)
                    && !signed_at_tip.contains(operator)
                    && entry_at(&candidate_entries, read_fence).is_some()
                    && self.quorum.operator(operator).is_some()
                {
                    completion.insert(*operator);
                }
            }
            let possible = signed_at_tip.len().saturating_add(completion.len());
            if u64::try_from(possible).unwrap_or(u64::MAX) < self.quorum.q {
                return Err(FloorCustodyError::QuorumUnavailable);
            }
            FloorRecoveryOutcome::Complete(FloorCompletionPlan {
                fence: candidate,
                entries: candidate_entries,
                signed_operators: signed_at_tip,
                completion_operators: completion,
                signed_receipts: tip_receipts,
                plan_id,
            })
        };
        if let FloorRecoveryOutcome::Complete(plan) = &outcome {
            self.pending_plans.insert(plan.plan_id, plan.clone());
        }
        Ok(outcome)
    }

    /// Verifies signed extensions collected to complete a partial plan.
    ///
    /// Operators already present in `plan.signed_operators` are credited only
    /// after their receipts retained inside the plan are verified again.
    /// `statements` therefore needs only newly collected extension signatures,
    /// though retained exact signatures may be included and de-duplicate
    /// harmlessly. Conflicting signed bytes are fork evidence, and fewer than
    /// `q` distinct operators leaves service closed.
    pub fn finish_completion<D, V>(
        &self,
        plan: &FloorCompletionPlan,
        statements: &[Signed<FloorStatement>],
        digester: &D,
        verifier: &V,
    ) -> Result<RecoveredFloor, FloorCustodyError>
    where
        D: NativeDigest + ?Sized,
        V: FloorSignatureVerifier + ?Sized,
    {
        if self.pending_plans.get(&plan.plan_id) != Some(plan) {
            return Err(FloorCustodyError::MalformedInput(
                "completion plan not issued by this recovery session",
            ));
        }
        if let Some(minimum) = self.floor_watermark
            && plan.fence < minimum
        {
            return Err(FloorCustodyError::StaleFloor {
                fence: plan.fence,
                minimum,
            });
        }
        validate_exact_prefix(&plan.entries, &self.quorum, digester)?;
        let tip = entry_at(&plan.entries, plan.fence)
            .ok_or(FloorCustodyError::MissingEntry { fence: plan.fence })?;
        let tip_hash = deny_entry_digest(digester, self.quorum.native_hash, tip)?;
        let mut evidence = Vec::new();
        let mut plan_receipt_operators = BTreeSet::new();
        for (from_plan, signed) in plan
            .signed_receipts
            .iter()
            .map(|signed| (true, signed))
            .chain(statements.iter().map(|signed| (false, signed)))
        {
            if signed.payload.fence != plan.fence {
                return Err(FloorCustodyError::MalformedInput("completion fence"));
            }
            let pin = pin_for_statement(&self.quorum, &signed.payload.operator)?;
            if signed.algorithm != signed.payload.header.algorithm {
                return Err(FloorCustodyError::MalformedInput("signature algorithm"));
            }
            check_statement_scope(&signed.payload, &self.quorum.pins_for(pin)?)?;
            verify_package_signature(signed, verifier)?;
            if from_plan {
                plan_receipt_operators.insert(signed.payload.operator);
            }
            evidence.push(Evidence {
                operator: signed.payload.operator,
                statement: signed.payload.clone(),
            });
        }
        Self::detect_fork(&evidence)?;
        if plan_receipt_operators != plan.signed_operators {
            return Err(FloorCustodyError::MalformedInput(
                "completion receipt operators",
            ));
        }
        let mut operators = BTreeSet::new();
        for item in &evidence {
            let exact = item.statement.deny_hash == tip_hash
                && item.statement.old_count == tip.old_count
                && item.statement.old_end == tip.old_end
                && item.statement.old_root == tip.old_root;
            if !exact {
                if let Some(first_operator) = plan_receipt_operators.iter().next().copied() {
                    return Err(conflicting_floor_error(
                        plan.fence,
                        first_operator,
                        item.operator,
                    ));
                }
                return Err(FloorCustodyError::IncompleteChain { fence: plan.fence });
            }
            bind_statement_to_chain(&item.statement, &plan.entries, &self.quorum, digester)?;
            operators.insert(item.operator);
        }
        if u64::try_from(operators.len()).unwrap_or(u64::MAX) < self.quorum.q {
            return Err(FloorCustodyError::QuorumUnavailable);
        }
        Ok(RecoveredFloor {
            fence: plan.fence,
            entries: plan.entries.clone(),
            operators,
        })
    }
}
