//! Idempotent internal status outcomes (M4 task 3.7).
//!
//! This module joins the immutable request index (task 3.19) with a verified
//! installed sealed group (tasks 3.17/3.20). It records the exact internal
//! response bytes selected for the first request intent, then serves those
//! same bytes to a retry whose network reply was lost. A valid signature
//! variant still selects the first intent, while the outcome is bound to the
//! digest of the original signed intent preserved by the request index.
//!
//! The public delivery predicate is deliberately a separate consumer of these
//! opaque internal bytes. This module performs no signing, mints no receipt,
//! applies no public media-type or privacy mapping, and never reconstructs a
//! replacement response when a stored outcome exists.
//!
//! Durability follows the request-index rule: an immutable CAS record is
//! linked by a no-replace scoped-token object, the winner is re-read, and the
//! link parent is synchronized before success escapes. A crash before that
//! synchronization is converged by an exact retry without replacing bytes.

use std::error::Error;
use std::fmt;

use crate::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstaller, GroupStorageFs, JournalRootVerifier,
};
use pqvcs_server_error::error::{
    BackendError, BackendErrorKind, ConflictKind, DomainError, RefusalReason, StorageFailure,
};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{Reader, RecordError, MAX_LIST_ITEMS, MAX_RECORD_BYTES};
use pqvcs_server_foundation::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, StorageFs, StoragePath,
};
use pqvcs_server_governance::request_index::{
    RequestIndex, RequestIntent, RequestScope, RequestToken, StoredRequest,
    TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
use pqvcs_server_identity::encoding::{push_len_prefixed, push_u64};
use pqvcs_server_ops::cas::{CasError, CasNonce, ObjectHasher};
use pqvcs_server_ops::group_boundary::Tuple;

/// Default maximum exact internal response bytes preserved in one outcome.
pub const DEFAULT_IDEMPOTENT_STATUS_MAX_RESPONSE_BYTES: usize = MAX_RECORD_BYTES;
/// HTTP status an adapter returns when the scoped token is reused for a different request.
pub const IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS: u16 =
    TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS;

const KEY_TAG: &[u8] = b"pqvcs/idempotent-status/key/v1\0";
const SIGNATURE_TAG: &[u8] = b"pqvcs/idempotent-status/signature/v1\0";
const RECORD_TAG: &[u8] = b"pqvcs/idempotent-status/record/v1\0";
const LINK_TAG: &[u8] = b"pqvcs/idempotent-status/link/v1\0";
const GROUP_PIN_TAG: &[u8] = b"pqvcs/idempotent-status/group-pin/v1\0";
const LINK_READ_CHUNK_BYTES: usize = 128;
const MAX_LINK_BYTES: usize = 512;
const NO_INSTALL_BINDING: &[u8] = b"";

/// Byte limits enforced before status storage is touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotentStatusLimits {
    max_response_bytes: usize,
}

impl IdempotentStatusLimits {
    /// Constructs a nonzero response byte limit.
    pub fn new(max_response_bytes: usize) -> Result<Self, DomainError> {
        if max_response_bytes == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self { max_response_bytes })
        }
    }

    /// Conservative interface default. Deployments still owe an operation-specific sizing decision.
    pub const fn interface_default() -> Self {
        Self {
            max_response_bytes: DEFAULT_IDEMPOTENT_STATUS_MAX_RESPONSE_BYTES,
        }
    }

    /// Maximum exact internal response bytes.
    pub const fn max_response_bytes(self) -> usize {
        self.max_response_bytes
    }
}

impl Default for IdempotentStatusLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Compact pin for the complete sealed group whose installation authorizes an outcome.
///
/// The pin is stored in the immutable outcome record. Frame bytes are not
/// duplicated: verification reads the committed journal range named by the
/// descriptor and uses the normal complete-group validation. Checkpoints and
/// the install binding are retained because they are part of exact group
/// validation but are not derivable from the frame bytes alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledGroupPin {
    #[doc(hidden)]
    pub descriptor: pqvcs_server_ops::group_boundary::Descriptor,
    #[doc(hidden)]
    pub additional_checkpoints: Vec<Tuple>,
    #[doc(hidden)]
    pub install_binding: Option<Vec<u8>>,
}

impl InstalledGroupPin {
    /// Captures the exact validation-relevant parts of complete group input.
    pub fn from_group_input(input: &GroupInstallInput) -> Self {
        Self {
            descriptor: input.descriptor().clone(),
            additional_checkpoints: input.additional_checkpoints().to_vec(),
            install_binding: input.install_binding().map(<[u8]>::to_vec),
        }
    }

    /// Descriptor committing the sealed group transition.
    pub const fn descriptor(&self) -> &pqvcs_server_ops::group_boundary::Descriptor {
        &self.descriptor
    }

    /// Caller-authenticated checkpoints inside the transition.
    pub fn additional_checkpoints(&self) -> &[Tuple] {
        &self.additional_checkpoints
    }

    /// Opaque install-binding evidence, when one was required at install.
    pub fn install_binding(&self) -> Option<&[u8]> {
        self.install_binding.as_deref()
    }
}

/// Verification boundary for a pinned installed group.
///
/// Implementations must validate the durable complete group byte-for-byte
/// under the pin: descriptor, journal prefix and frames, intermediate
/// checkpoints, install binding and committed coverage. Returning `Ok(true)`
/// means the exact pinned group is installed in committed storage. Returning
/// `Ok(false)` means it is absent; corruption or a torn committed chain is an
/// error, never `false`.
pub trait InstalledGroupPinVerifier {
    /// Verifies whether the exact pinned group is installed.
    fn verify_installed_group_pin(
        &mut self,
        pin: &InstalledGroupPin,
    ) -> Result<bool, GroupInstallError>;
}

impl<S, V> InstalledGroupPinVerifier for GroupInstaller<S, V>
where
    S: GroupStorageFs,
    V: JournalRootVerifier,
{
    fn verify_installed_group_pin(
        &mut self,
        pin: &InstalledGroupPin,
    ) -> Result<bool, GroupInstallError> {
        let descriptor = pin.descriptor();
        let current = self.read_valid_hwm()?.tuple;
        let covers_new = current != descriptor.new
            && current.count >= descriptor.new.count
            && current.end >= descriptor.new.end;
        if current != descriptor.new && !covers_new {
            return Ok(false);
        }
        let frame_bytes = self.read_group_range(descriptor)?;
        let mut input =
            GroupInstallInput::new(descriptor.clone(), frame_bytes, descriptor.deny_generation);
        for checkpoint in pin.additional_checkpoints() {
            input = input.with_additional_checkpoint(checkpoint.clone());
        }
        if let Some(binding) = pin.install_binding() {
            input = input.with_install_binding(binding.to_vec());
        }
        self.exact_group_is_installed(&input)
    }
}

/// An immutable internal outcome selected for one scoped request token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredStatusOutcome {
    #[doc(hidden)]
    pub scope: RequestScope,
    #[doc(hidden)]
    pub token: RequestToken,
    payload_digest: Digest48,
    #[doc(hidden)]
    pub signed_intent_digest: Digest48,
    #[doc(hidden)]
    pub group: InstalledGroupPin,
    #[doc(hidden)]
    pub response_bytes: Vec<u8>,
    #[doc(hidden)]
    pub record_digest: Digest48,
}

impl StoredStatusOutcome {
    /// Stable token scope.
    pub const fn scope(&self) -> RequestScope {
        self.scope
    }

    /// Stable idempotency token.
    pub const fn token(&self) -> RequestToken {
        self.token
    }

    /// Digest of the canonical unsigned request payload.
    pub const fn payload_digest(&self) -> Digest48 {
        self.payload_digest
    }

    /// Digest of the original signed intent preserved by the request index.
    pub const fn signed_intent_digest(&self) -> Digest48 {
        self.signed_intent_digest
    }

    /// Pin of the verified installed group authorizing this outcome.
    pub const fn group(&self) -> &InstalledGroupPin {
        &self.group
    }

    /// Exact internal response bytes. They are not signed or publicly filtered here.
    pub fn response_bytes(&self) -> &[u8] {
        &self.response_bytes
    }

    /// Digest of the immutable CAS record preserving this outcome.
    pub const fn record_digest(&self) -> Digest48 {
        self.record_digest
    }
}

/// Result of completing an idempotent operation outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentStatusOutcome {
    /// This call won the no-replace outcome insertion.
    Recorded(StoredStatusOutcome),
    /// The first outcome already existed and was returned byte-for-byte.
    Existing(StoredStatusOutcome),
}

impl IdempotentStatusOutcome {
    /// The selected immutable first outcome.
    pub const fn stored(&self) -> &StoredStatusOutcome {
        match self {
            Self::Recorded(stored) | Self::Existing(stored) => stored,
        }
    }

    /// Whether this was an idempotent replay rather than the insertion winner.
    pub const fn is_replay(&self) -> bool {
        matches!(self, Self::Existing(_))
    }
}

/// Exact idempotent-status failure.
#[derive(Debug)]
pub enum IdempotentStatusError {
    /// Structurally valid types were inconsistent before storage mutation.
    MalformedInput(&'static str),
    /// Request-index, CAS or durable storage failure. Token/payload mismatch is
    /// preserved as [`DomainError::Conflict`] with [`ConflictKind::TokenPayloadMismatch`].
    Index(DomainError),
    /// Complete-group validation failed.
    Group(GroupInstallError),
    /// No verified installed group exists for the outcome being completed or read.
    InstalledGroupMissing,
    /// Durable outcome bytes do not match the link, request or original signature binding.
    OutcomeBindingMismatch(&'static str),
}

impl IdempotentStatusError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_IDEMPOTENT_STATUS_MALFORMED_INPUT",
            Self::Index(error) => error.code(),
            Self::Group(error) => error.code(),
            Self::InstalledGroupMissing => "ERR_IDEMPOTENT_STATUS_GROUP_MISSING",
            Self::OutcomeBindingMismatch(_) => "ERR_IDEMPOTENT_STATUS_BINDING_MISMATCH",
        }
    }

    /// Whether this is the reused-token/different-payload conflict mapped to HTTP 422.
    pub fn is_token_payload_mismatch(&self) -> bool {
        matches!(
            self,
            Self::Index(DomainError::Conflict(ConflictKind::TokenPayloadMismatch))
        )
    }

    /// HTTP status for the token/payload conflict when this error is one.
    pub fn token_payload_mismatch_http_status(&self) -> Option<u16> {
        if self.is_token_payload_mismatch() {
            Some(IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS)
        } else {
            None
        }
    }

    /// Whether this failure is integrity evidence that must stop writes rather than be hidden.
    pub fn is_fail_stop(&self) -> bool {
        match self {
            Self::Index(DomainError::Storage(StorageFailure::Corrupted)) => true,
            Self::MalformedInput(_) | Self::Index(_) | Self::InstalledGroupMissing => false,
            Self::Group(error) => error.is_fail_stop(),
            Self::OutcomeBindingMismatch(_) => true,
        }
    }
}

impl fmt::Display for IdempotentStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) => write!(f, "{}:{field}", self.code()),
            Self::Index(error) => write!(f, "{error}"),
            Self::Group(error) => write!(f, "{error}"),
            Self::InstalledGroupMissing => f.write_str(self.code()),
            Self::OutcomeBindingMismatch(field) => write!(f, "{}:{field}", self.code()),
        }
    }
}
impl Error for IdempotentStatusError {}

impl From<DomainError> for IdempotentStatusError {
    fn from(value: DomainError) -> Self {
        Self::Index(value)
    }
}
impl From<GroupInstallError> for IdempotentStatusError {
    fn from(value: GroupInstallError) -> Self {
        Self::Group(value)
    }
}

impl From<StorageFailure> for IdempotentStatusError {
    fn from(value: StorageFailure) -> Self {
        Self::Index(DomainError::Storage(value))
    }
}

fn malformed(field: &'static str) -> IdempotentStatusError {
    IdempotentStatusError::MalformedInput(field)
}

fn binding_mismatch(field: &'static str) -> IdempotentStatusError {
    IdempotentStatusError::OutcomeBindingMismatch(field)
}

fn corrupted() -> DomainError {
    DomainError::Storage(StorageFailure::Corrupted)
}

fn record_corrupted(_: RecordError) -> DomainError {
    corrupted()
}

fn storage_protocol_violation() -> DomainError {
    DomainError::Storage(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )))
}

fn cas_domain_error(error: CasError) -> DomainError {
    match error {
        CasError::Storage(failure) => DomainError::Storage(failure),
        CasError::BoundsExceeded => DomainError::refused(RefusalReason::BoundExceeded),
        CasError::StagingConflict | CasError::CorruptWinner | CasError::Internal => corrupted(),
    }
}

fn tagged_bytes(tag: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    for field in fields {
        push_len_prefixed(&mut out, field)?;
    }
    Ok(out)
}

fn fixed_array16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    out
}

fn fixed_digest48(bytes: &[u8]) -> Digest48 {
    let mut out = [0u8; 48];
    out.copy_from_slice(bytes);
    Digest48::from_array(out)
}

fn put_tuple(out: &mut Vec<u8>, tuple: &Tuple) -> Result<(), DomainError> {
    push_u64(out, tuple.count);
    push_u64(out, tuple.end);
    push_len_prefixed(out, &tuple.root)
}

#[doc(hidden)]
pub fn encode_group_pin(pin: &InstalledGroupPin) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    out.extend_from_slice(GROUP_PIN_TAG);
    put_tuple(&mut out, &pin.descriptor.old)?;
    put_tuple(&mut out, &pin.descriptor.new)?;
    push_u64(&mut out, pin.descriptor.deny_generation);
    let checkpoint_count = u64::try_from(pin.additional_checkpoints.len())
        .map_err(|_| DomainError::refused(RefusalReason::BoundExceeded))?;
    if checkpoint_count > MAX_LIST_ITEMS as u64 {
        return Err(DomainError::refused(RefusalReason::BoundExceeded));
    }
    push_u64(&mut out, checkpoint_count);
    for checkpoint in &pin.additional_checkpoints {
        put_tuple(&mut out, checkpoint)?;
    }
    push_len_prefixed(
        &mut out,
        pin.install_binding().unwrap_or(NO_INSTALL_BINDING),
    )?;
    Ok(out)
}

fn read_tuple(reader: &mut Reader<'_>, max_root_bytes: usize) -> Result<Tuple, DomainError> {
    let count = reader.u64().map_err(record_corrupted)?;
    let end = reader.u64().map_err(record_corrupted)?;
    let root = reader.b_max(max_root_bytes).map_err(record_corrupted)?;
    if root.bytes.is_empty() {
        return Err(corrupted());
    }
    Ok(Tuple {
        count,
        end,
        root: root.bytes.to_vec(),
    })
}

#[doc(hidden)]
pub fn decode_group_pin(bytes: &[u8]) -> Result<InstalledGroupPin, DomainError> {
    let mut reader = Reader::new(bytes);
    reader.tag(GROUP_PIN_TAG).map_err(record_corrupted)?;
    let old = read_tuple(&mut reader, 64)?;
    let new = read_tuple(&mut reader, 64)?;
    let deny_generation = reader.u64().map_err(record_corrupted)?;
    let checkpoint_count_raw = reader.u64().map_err(record_corrupted)?;
    let checkpoint_count = usize::try_from(checkpoint_count_raw).map_err(|_| corrupted())?;
    if checkpoint_count > MAX_LIST_ITEMS {
        return Err(corrupted());
    }
    let mut additional_checkpoints = Vec::new();
    for _ in 0..checkpoint_count {
        additional_checkpoints.push(read_tuple(&mut reader, 64)?);
    }
    let install_binding = reader.b_max(512).map_err(record_corrupted)?;
    reader.finish().map_err(record_corrupted)?;
    Ok(InstalledGroupPin {
        descriptor: pqvcs_server_ops::group_boundary::Descriptor {
            old,
            new,
            deny_generation,
        },
        additional_checkpoints,
        install_binding: if install_binding.bytes.is_empty() {
            None
        } else {
            Some(install_binding.bytes.to_vec())
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct StoredOutcomeFields {
    #[doc(hidden)]
    pub scope: RequestScope,
    #[doc(hidden)]
    pub token: RequestToken,
    #[doc(hidden)]
    pub payload_digest: Digest48,
    #[doc(hidden)]
    pub signed_intent_digest: Digest48,
    #[doc(hidden)]
    pub group: InstalledGroupPin,
    #[doc(hidden)]
    pub response_bytes: Vec<u8>,
}

#[doc(hidden)]
pub fn encode_outcome_record(fields: &StoredOutcomeFields) -> Result<Vec<u8>, DomainError> {
    let group = encode_group_pin(&fields.group)?;
    tagged_bytes(
        RECORD_TAG,
        &[
            fields.scope.domain(),
            fields.scope.repo_log(),
            fields.scope.repo_id(),
            fields.token.as_bytes(),
            fields.payload_digest.as_bytes(),
            fields.signed_intent_digest.as_bytes(),
            &group,
            &fields.response_bytes,
        ],
    )
}

#[doc(hidden)]
pub fn decode_outcome_record(
    bytes: &[u8],
    max_response_bytes: usize,
) -> Result<StoredOutcomeFields, DomainError> {
    let mut reader = Reader::new(bytes);
    reader.tag(RECORD_TAG).map_err(record_corrupted)?;
    let domain = reader.d().map_err(record_corrupted)?;
    let repo_log = reader.d().map_err(record_corrupted)?;
    let repo_id = reader.d().map_err(record_corrupted)?;
    let token = reader
        .b_exact(RequestToken::LEN)
        .map_err(record_corrupted)?;
    let payload_digest = reader.b_exact(48).map_err(record_corrupted)?;
    let signed_intent_digest = reader.b_exact(48).map_err(record_corrupted)?;
    let group = reader.b_max(MAX_RECORD_BYTES).map_err(record_corrupted)?;
    let response_bytes = reader.b_max(max_response_bytes).map_err(record_corrupted)?;
    reader.finish().map_err(record_corrupted)?;
    if response_bytes.bytes.is_empty() {
        return Err(corrupted());
    }
    Ok(StoredOutcomeFields {
        scope: RequestScope::new(domain, repo_log, repo_id),
        token: RequestToken::from_array(fixed_array16(token.bytes)),
        payload_digest: fixed_digest48(payload_digest.bytes),
        signed_intent_digest: fixed_digest48(signed_intent_digest.bytes),
        group: decode_group_pin(group.bytes)?,
        response_bytes: response_bytes.bytes.to_vec(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct StoredStatusLink {
    #[doc(hidden)]
    pub scope: RequestScope,
    #[doc(hidden)]
    pub token: RequestToken,
    #[doc(hidden)]
    pub payload_digest: Digest48,
    #[doc(hidden)]
    pub record_digest: Digest48,
}

#[doc(hidden)]
pub fn encode_status_link(link: StoredStatusLink) -> Result<Vec<u8>, DomainError> {
    tagged_bytes(
        LINK_TAG,
        &[
            link.scope.domain(),
            link.scope.repo_log(),
            link.scope.repo_id(),
            link.token.as_bytes(),
            link.payload_digest.as_bytes(),
            link.record_digest.as_bytes(),
        ],
    )
}

#[doc(hidden)]
pub fn decode_status_link(bytes: &[u8]) -> Result<StoredStatusLink, DomainError> {
    let mut reader = Reader::new(bytes);
    reader.tag(LINK_TAG).map_err(record_corrupted)?;
    let domain = reader.d().map_err(record_corrupted)?;
    let repo_log = reader.d().map_err(record_corrupted)?;
    let repo_id = reader.d().map_err(record_corrupted)?;
    let token = reader
        .b_exact(RequestToken::LEN)
        .map_err(record_corrupted)?;
    let payload_digest = reader.b_exact(48).map_err(record_corrupted)?;
    let record_digest = reader.b_exact(48).map_err(record_corrupted)?;
    reader.finish().map_err(record_corrupted)?;
    Ok(StoredStatusLink {
        scope: RequestScope::new(domain, repo_log, repo_id),
        token: RequestToken::from_array(fixed_array16(token.bytes)),
        payload_digest: fixed_digest48(payload_digest.bytes),
        record_digest: fixed_digest48(record_digest.bytes),
    })
}

fn record_nonce(record_digest: Digest48) -> CasNonce {
    let mut nonce = [0u8; CasNonce::LEN];
    let (first, _) = record_digest.as_bytes().split_at(CasNonce::LEN);
    nonce.copy_from_slice(first);
    CasNonce::from_array(nonce)
}

/// Durable idempotent internal-status index.
///
/// The type owns no public delivery state. It uses the same request index and
/// immutable CAS storage for the first intent and the first outcome, while the
/// network/public adapter remains responsible for converting internal bytes
/// into its public DTO.
#[derive(Debug, Clone)]
pub struct IdempotentStatusIndex<S, H> {
    requests: RequestIndex<S, H>,
    limits: IdempotentStatusLimits,
}

impl<S, H> IdempotentStatusIndex<S, H> {
    /// Creates an outcome index around one immutable request index.
    pub fn new(requests: RequestIndex<S, H>) -> Self {
        Self::with_limits(requests, IdempotentStatusLimits::interface_default())
    }

    /// Creates an outcome index with explicit validated response byte limits.
    pub const fn with_limits(requests: RequestIndex<S, H>, limits: IdempotentStatusLimits) -> Self {
        Self { requests, limits }
    }

    /// Configured limits.
    pub const fn limits(&self) -> IdempotentStatusLimits {
        self.limits
    }

    /// Borrows the immutable request index.
    pub const fn request_index(&self) -> &RequestIndex<S, H> {
        &self.requests
    }
}

impl<S, H> IdempotentStatusIndex<S, H>
where
    S: StorageFs,
    H: ObjectHasher,
{
    fn validate_response(&self, response_bytes: &[u8]) -> Result<(), IdempotentStatusError> {
        if response_bytes.is_empty() {
            Err(malformed("responseBytes.empty"))
        } else if response_bytes.len() > self.limits.max_response_bytes() {
            Err(malformed("responseBytes.tooLarge"))
        } else {
            Ok(())
        }
    }

    fn digest_fields(&self, tag: &[u8], fields: &[&[u8]]) -> Result<Digest48, DomainError> {
        let preimage = tagged_bytes(tag, fields)?;
        Ok(self.requests.cas().hasher().digest(&preimage))
    }

    fn signed_intent_digest(&self, signed_intent: &[u8]) -> Result<Digest48, DomainError> {
        self.digest_fields(SIGNATURE_TAG, &[signed_intent])
    }

    fn key_digest(
        &self,
        scope: RequestScope,
        token: RequestToken,
    ) -> Result<Digest48, DomainError> {
        self.digest_fields(
            KEY_TAG,
            &[
                scope.domain(),
                scope.repo_log(),
                scope.repo_id(),
                token.as_bytes(),
            ],
        )
    }

    fn key_path(
        &self,
        scope: RequestScope,
        token: RequestToken,
    ) -> Result<StoragePath, DomainError> {
        let digest = self.key_digest(scope, token)?;
        let mut encoded = String::from("idempotent-status/");
        encoded.push_str(&digest.hex());
        StoragePath::parse(encoded.as_bytes())
    }

    fn read_bounded_link(&mut self, path: &StoragePath) -> Result<Vec<u8>, DomainError> {
        let mut options = BoundedReadOptions::new(LINK_READ_CHUNK_BYTES, Some(MAX_LINK_BYTES));
        options.stop_on_short_read = true;
        match read_bounded_object(self.requests.cas_mut().storage_mut(), path, options) {
            Ok(output) => Ok(output.bytes),
            Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
                Err(DomainError::from(StorageFailure::NotFound))
            }
            Err(BoundedReadError::SizeLimitExceeded { .. }) => Err(corrupted()),
            Err(
                BoundedReadError::ZeroReadBound
                | BoundedReadError::OffsetOverflow { .. }
                | BoundedReadError::ProtocolCountViolation { .. },
            ) => Err(storage_protocol_violation()),
            Err(BoundedReadError::Storage(error)) => Err(DomainError::from(error)),
        }
    }

    fn read_link(&mut self, path: &StoragePath) -> Result<Option<StoredStatusLink>, DomainError> {
        let bytes = match self.read_bounded_link(path) {
            Ok(bytes) => bytes,
            Err(DomainError::Storage(StorageFailure::NotFound)) => return Ok(None),
            Err(error) => return Err(error),
        };
        decode_status_link(&bytes).map(Some)
    }

    fn load_stored(&mut self, link: StoredStatusLink) -> Result<StoredStatusOutcome, DomainError> {
        let bytes = self
            .requests
            .cas_mut()
            .get(link.record_digest)
            .map_err(cas_domain_error)?;
        let fields = decode_outcome_record(&bytes, self.limits.max_response_bytes())?;
        if fields.scope != link.scope
            || fields.token != link.token
            || fields.payload_digest != link.payload_digest
        {
            return Err(corrupted());
        }
        Ok(StoredStatusOutcome {
            scope: fields.scope,
            token: fields.token,
            payload_digest: fields.payload_digest,
            signed_intent_digest: fields.signed_intent_digest,
            group: fields.group,
            response_bytes: fields.response_bytes,
            record_digest: link.record_digest,
        })
    }

    fn existing_for_request(
        &mut self,
        request: &StoredRequest,
    ) -> Result<Option<StoredStatusOutcome>, IdempotentStatusError> {
        let path = self.key_path(request.scope(), request.token())?;
        let Some(link) = self.read_link(&path)? else {
            return Ok(None);
        };
        if link.scope != request.scope()
            || link.token != request.token()
            || link.payload_digest != request.payload_digest()
        {
            return Err(binding_mismatch("link"));
        }
        let stored = self.load_stored(link)?;
        let signed_intent_digest = self.signed_intent_digest(request.signed_intent())?;
        if stored.signed_intent_digest() != signed_intent_digest {
            return Err(binding_mismatch("originalSignature"));
        }
        // Confirm the visible link parent before a stored outcome can escape.
        // This converges a prior crash after create but before directory sync.
        self.requests
            .cas_mut()
            .storage_mut()
            .sync_dir(&path.parent())?;
        Ok(Some(stored))
    }

    fn verify_group<G: InstalledGroupPinVerifier>(
        verifier: &mut G,
        pin: &InstalledGroupPin,
    ) -> Result<(), IdempotentStatusError> {
        if verifier.verify_installed_group_pin(pin)? {
            Ok(())
        } else {
            Err(IdempotentStatusError::InstalledGroupMissing)
        }
    }

    fn validate_and_verify<G: InstalledGroupPinVerifier>(
        &mut self,
        verifier: &mut G,
        stored: &StoredStatusOutcome,
    ) -> Result<(), IdempotentStatusError> {
        if verifier.verify_installed_group_pin(stored.group())? {
            Ok(())
        } else {
            // A durable outcome has already named this group. Absence is therefore
            // not a pending status; it is contradictory durable evidence.
            Err(binding_mismatch("installedGroup"))
        }
    }

    /// Looks up an existing outcome without recording a request intent.
    ///
    /// `Ok(None)` means either no first intent or no durable outcome exists.
    /// If an outcome exists, its pinned group is validated again before exact
    /// internal bytes are returned; missing or corrupt installation evidence is
    /// never converted into a fresh response.
    pub fn lookup_outcome<G: InstalledGroupPinVerifier>(
        &mut self,
        verifier: &mut G,
        scope: RequestScope,
        token: RequestToken,
        canonical_payload: &[u8],
    ) -> Result<Option<StoredStatusOutcome>, IdempotentStatusError> {
        let Some(request) = self.requests.lookup(scope, token, canonical_payload)? else {
            return Ok(None);
        };
        let Some(stored) = self.existing_for_request(&request)? else {
            return Ok(None);
        };
        self.validate_and_verify(verifier, &stored)?;
        Ok(Some(stored))
    }

    /// Completes or replays the outcome for one authenticated request intent.
    ///
    /// `group` and `response_bytes` are completion candidates used only when
    /// no outcome is already linked. When a first outcome exists it wins
    /// verbatim; a signature-variant retry does not replace it and freshly
    /// computed candidate bytes are never substituted. The pinned group must
    /// verify as installed before either a new or existing outcome escapes.
    pub fn finish_outcome<G: InstalledGroupPinVerifier>(
        &mut self,
        verifier: &mut G,
        intent: &RequestIntent,
        group: &GroupInstallInput,
        response_bytes: &[u8],
    ) -> Result<IdempotentStatusOutcome, IdempotentStatusError> {
        self.validate_response(response_bytes)?;
        let request_outcome = self.requests.lookup_or_record(intent)?;
        let request = request_outcome.stored().clone();
        if let Some(existing) = self.existing_for_request(&request)? {
            self.validate_and_verify(verifier, &existing)?;
            return Ok(IdempotentStatusOutcome::Existing(existing));
        }

        let pin = InstalledGroupPin::from_group_input(group);
        Self::verify_group(verifier, &pin)?;
        let signed_intent_digest = self.signed_intent_digest(request.signed_intent())?;
        let fields = StoredOutcomeFields {
            scope: request.scope(),
            token: request.token(),
            payload_digest: request.payload_digest(),
            signed_intent_digest,
            group: pin,
            response_bytes: response_bytes.to_vec(),
        };
        let record_bytes = encode_outcome_record(&fields)?;
        let expected_record_digest = self.requests.cas().hasher().digest(&record_bytes);
        let reference = self
            .requests
            .cas_mut()
            .put(&record_bytes, record_nonce(expected_record_digest))
            .map_err(cas_domain_error)?;
        let link = StoredStatusLink {
            scope: request.scope(),
            token: request.token(),
            payload_digest: request.payload_digest(),
            record_digest: reference.digest(),
        };
        let link_bytes = encode_status_link(link)?;
        let path = self.key_path(request.scope(), request.token())?;
        let parent = path.parent();
        match self
            .requests
            .cas_mut()
            .storage_mut()
            .create_exclusive(&path, &link_bytes)
        {
            Ok(()) => {
                let winner_bytes = self.read_bounded_link(&path)?;
                if winner_bytes != link_bytes {
                    return Err(corrupted().into());
                }
                self.requests.cas_mut().storage_mut().sync_dir(&parent)?;
                Ok(IdempotentStatusOutcome::Recorded(StoredStatusOutcome {
                    scope: fields.scope,
                    token: fields.token,
                    payload_digest: fields.payload_digest,
                    signed_intent_digest: fields.signed_intent_digest,
                    group: fields.group,
                    response_bytes: fields.response_bytes,
                    record_digest: reference.digest(),
                }))
            }
            Err(StorageFailure::AlreadyExists) => {
                let Some(winner) = self.read_link(&path)? else {
                    return Err(corrupted().into());
                };
                if winner.scope != request.scope()
                    || winner.token != request.token()
                    || winner.payload_digest != request.payload_digest()
                {
                    return Err(binding_mismatch("link"));
                }
                let stored = self.load_stored(winner)?;
                if stored.signed_intent_digest() != signed_intent_digest {
                    return Err(binding_mismatch("originalSignature"));
                }
                self.requests.cas_mut().storage_mut().sync_dir(&parent)?;
                self.validate_and_verify(verifier, &stored)?;
                Ok(IdempotentStatusOutcome::Existing(stored))
            }
            Err(failure) => Err(DomainError::Storage(failure).into()),
        }
    }
}
