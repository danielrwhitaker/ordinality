//! Client-side land/sync state transitions (M4 task 4.13).
//!
//! This module is the sans-I/O owner of the client durability contract in
//! requirement 14.4. It never performs network, filesystem, wall-clock or Git
//! I/O. Its caller supplies authenticated server facts and uses the returned
//! exact bytes for transport. The durable ordering is deliberate:
//!
//! * a land intent is compare-and-published and parent-synced before the exact
//!   signed intent may be sent;
//! * the exact signed receipt bytes and the verified remote cursor are one
//!   canonical object, so success cannot be reported from a durable cursor
//!   without its receipt or from a receipt without its cursor;
//! * the outbox is retired only after that cursor object is durable, so a
//!   crash in between resumes by exact intent/entry/proof rather than by a
//!   synthetic local operation;
//! * fetch writes verified content-addressed objects and then switches only
//!   the per-remote tracking cursor. Fetch has no localop effect and never
//!   moves local `main`; and
//! * an explicit restore is represented only as the existing M2 type-5
//!   transaction. This module does not grow `localop/v1` and does not implement
//!   the M5 shared-head import.
//!
//! Cryptographic signature/proof verification remains an adapter duty, as in
//! the rest of the core. Types named `Verified*` are caller attestations that
//! the corresponding signatures, object closure, monitor proofs and authority
//! facts were verified before the reducer is invoked. The reducer still
//! byte-checks every local binding it relies on and enforces monotone durable
//! transitions.

use std::collections::BTreeSet;
use std::fmt;

use aws_lc_rs::digest::{digest, SHA384, SHA512};

use crate::enrollment_pins::{EnrollmentPinError, EnrollmentPins};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, TypedId, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, OutOfRangePolicy, PublishMode,
    PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_foundation::wire::WireError;
use pqvcs_server_ops::envelope_v2::EnvelopeV2;
use pqvcs_server_ops::land_receipt::{self, LandReceiptV1, ReceiptPin};

/// Exact outbox record tag, including its terminal NUL.
pub const LAND_OUTBOX_TAG: &[u8] = b"pqvcs/client-land-outbox/v1\0";
/// Exact remote cursor record tag, including its terminal NUL.
pub const REMOTE_CURSOR_TAG: &[u8] = b"pqvcs/client-remote-cursor/v1\0";
/// Canonical preimage tag for the local transport-closure digest.
pub const FETCH_CLOSURE_TAG: &[u8] = b"pqvcs/client-fetch-closure/v1\0";
/// The existing M2 restore operation code. This is a use of localop/v1, not a new op_type.
pub const M2_RESTORE_OPERATION_TYPE: u64 = 5;
/// Maximum number of objects accepted in one fetch reducer call.
pub const MAX_FETCH_OBJECTS: usize = 1024;
/// Maximum bytes read back for one fetched object by the reducer.
pub const MAX_FETCH_OBJECT_BYTES: usize = MAX_RECORD_BYTES;

const VERSION: u64 = 1;
const OUTBOX_PENDING: u64 = 1;
const OUTBOX_COMPLETED: u64 = 2;
const ZERO16: [u8; 16] = [0; 16];

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn inc_u64(value: u64) -> Result<u64, ClientLandSyncError> {
    value
        .checked_add(1)
        .ok_or(ClientLandSyncError::InvalidInput("sequenceOverflow"))
}

fn valid_id(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

fn digest_bytes(alg: HashAlg, bytes: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha384 => digest(&SHA384, bytes).as_ref().to_vec(),
        HashAlg::Sha512 => digest(&SHA512, bytes).as_ref().to_vec(),
    }
}

#[doc(hidden)]
pub fn object_id(alg: HashAlg, bytes: &[u8]) -> TypedId {
    TypedId {
        alg,
        digest: digest_bytes(alg, bytes),
    }
}

fn hex_lower(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'));
        out.push(HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'));
    }
    out
}

/// Exact reducer failure with stable machine-readable reason codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientLandSyncError {
    /// Canonical local record decoding failed.
    Record(RecordError),
    /// Wire-format receipt decoding or binding failed.
    Wire(WireError),
    /// Durable storage failed.
    Storage(StorageFailure),
    /// Enrollment pin state refused the write.
    Enrollment(EnrollmentPinError),
    /// Durable pin bytes do not match the caller-presented complete pin state.
    PinMismatch,
    /// An established remote has no complete pin/cursor object.
    MissingState(&'static str),
    /// Caller supplied malformed or internally inconsistent input.
    InvalidInput(&'static str),
    /// A stored or supplied object was internally inconsistent.
    Corrupt(&'static str),
    /// The idempotency token was reused for different payload bytes; HTTP status 422.
    TokenPayloadMismatch,
    /// A different land intent is still pending for this remote.
    PendingIntentConflict,
    /// A stored intent differs from the exact resumed intent.
    IntentMismatch {
        /// Mismatching field.
        field: &'static str,
    },
    /// Receipt/cursor binding differs from the land or pinned scope.
    ReceiptMismatch {
        /// Mismatching field.
        field: &'static str,
    },
    /// A cursor rolls back or changes an equal-position fact.
    CursorRollback {
        /// Rewound or changed field.
        field: &'static str,
    },
    /// A fetched object digest or existing bytes do not match its typed ID.
    ObjectIntegrity {
        /// Failing object or storage field.
        field: &'static str,
    },
    /// A storage publication was lost to a concurrent writer.
    PublicationConflict(StorageFailure),
    /// Retry budget was exhausted.
    RetryExhausted,
    /// Authority needed for the land was lost.
    AuthorityLost,
    /// Strict If-Match semantics require HTTP 412 rather than silent re-prepare.
    StrictIfMatchRequired,
}

impl ClientLandSyncError {
    /// Stable machine-readable reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Record(error) => error.kind.code(),
            Self::Wire(error) => error.kind.code(),
            Self::Storage(error) | Self::PublicationConflict(error) => error.code(),
            Self::Enrollment(_) => "ERR_CLIENT_REMOTE_PIN",
            Self::PinMismatch => "ERR_CLIENT_REMOTE_PIN_MISMATCH",
            Self::MissingState(_) => "ERR_CLIENT_REMOTE_STATE_MISSING",
            Self::InvalidInput(_) => "ERR_CLIENT_REMOTE_INPUT",
            Self::Corrupt(_) => "ERR_CLIENT_REMOTE_CORRUPT",
            Self::TokenPayloadMismatch => "ERR_CLIENT_TOKEN_PAYLOAD_MISMATCH",
            Self::PendingIntentConflict => "ERR_CLIENT_PENDING_INTENT_CONFLICT",
            Self::IntentMismatch { .. } => "ERR_CLIENT_INTENT_MISMATCH",
            Self::ReceiptMismatch { .. } => "ERR_CLIENT_RECEIPT_MISMATCH",
            Self::CursorRollback { .. } => "ERR_CLIENT_CURSOR_ROLLBACK",
            Self::ObjectIntegrity { .. } => "ERR_CLIENT_OBJECT_INTEGRITY",
            Self::RetryExhausted => "ERR_CLIENT_RETRY_EXHAUSTED",
            Self::AuthorityLost => "ERR_CLIENT_AUTHORITY_LOST",
            Self::StrictIfMatchRequired => "ERR_CLIENT_STRICT_IF_MATCH_REQUIRED",
        }
    }
}

impl fmt::Display for ClientLandSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{error}"),
            Self::Wire(error) => write!(f, "{error}"),
            Self::Storage(error) | Self::PublicationConflict(error) => write!(f, "{error}"),
            Self::Enrollment(error) => write!(f, "{error}"),
            Self::PinMismatch => write!(f, "{}", self.code()),
            Self::MissingState(field)
            | Self::InvalidInput(field)
            | Self::Corrupt(field)
            | Self::IntentMismatch { field }
            | Self::ReceiptMismatch { field }
            | Self::CursorRollback { field }
            | Self::ObjectIntegrity { field } => write!(f, "{} in {field}", self.code()),
            Self::TokenPayloadMismatch
            | Self::PendingIntentConflict
            | Self::RetryExhausted
            | Self::AuthorityLost
            | Self::StrictIfMatchRequired => write!(f, "{}", self.code()),
        }
    }
}

impl std::error::Error for ClientLandSyncError {}

impl From<RecordError> for ClientLandSyncError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<WireError> for ClientLandSyncError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<StorageFailure> for ClientLandSyncError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

impl From<EnrollmentPinError> for ClientLandSyncError {
    fn from(error: EnrollmentPinError) -> Self {
        Self::Enrollment(error)
    }
}

/// Per-remote storage layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRemotePaths {
    pins: StoragePath,
    outbox: StoragePath,
    cursor: StoragePath,
    objects: StoragePath,
}

impl ClientRemotePaths {
    /// Constructs a layout with distinct mutable records and an object prefix.
    pub fn new(
        pins: StoragePath,
        outbox: StoragePath,
        cursor: StoragePath,
        objects: StoragePath,
    ) -> Result<Self, ClientLandSyncError> {
        if pins.is_root() || outbox.is_root() || cursor.is_root() || objects.is_root() {
            return Err(ClientLandSyncError::InvalidInput("paths.root"));
        }
        let files = [&pins, &outbox, &cursor];
        if pins == outbox || pins == cursor || outbox == cursor {
            return Err(ClientLandSyncError::InvalidInput("paths.overlap"));
        }
        for file in files {
            if file.starts_with(&objects) || objects.starts_with(file) {
                return Err(ClientLandSyncError::InvalidInput("paths.overlap"));
            }
        }
        Ok(Self {
            pins,
            outbox,
            cursor,
            objects,
        })
    }

    /// Durable enrollment-pin object for this remote.
    pub const fn pins(&self) -> &StoragePath {
        &self.pins
    }

    /// Mutable land outbox object.
    pub const fn outbox(&self) -> &StoragePath {
        &self.outbox
    }

    /// Mutable remote tracking/receipt cursor object.
    pub const fn cursor(&self) -> &StoragePath {
        &self.cursor
    }

    /// Prefix below which fetched content-addressed objects are stored.
    pub const fn objects(&self) -> &StoragePath {
        &self.objects
    }

    fn object_path(&self, id: &TypedId) -> Result<StoragePath, ClientLandSyncError> {
        let mut bytes = self.objects.as_bytes();
        bytes.push(b'/');
        bytes.extend_from_slice(id.alg.name());
        bytes.push(b'/');
        bytes.extend_from_slice(&hex_lower(&id.digest));
        StoragePath::parse(&bytes).map_err(|_| ClientLandSyncError::InvalidInput("object.path"))
    }
}

/// Distinct verified remote-main cursor and monitor/trust positions.
///
/// `main` is never local M2 `main`. It is the verified head of the remote repo
/// log targeted by M4 land. `receipt_bytes` is empty for a pure fetch cursor;
/// a successful land publishes the exact signed receipt bytes in the same
/// canonical object as the advanced cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteCursor {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository identity.
    pub repo: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Remote repository log.
    pub repo_log: [u8; 16],
    /// Verified remote repo-log size.
    pub main_size: u64,
    /// Verified remote-main entry ID at `main_size`.
    pub main: TypedId,
    /// Verified journal size.
    pub journal_size: u64,
    /// Verified journal root at `journal_size`.
    pub journal_root: TypedId,
    /// Verified monitor/publication serial.
    pub publication_serial: u64,
    /// Verified publication head at that serial.
    pub publication_head: TypedId,
    /// Exact signed `land-receipt/v1` bytes, empty for a pure sync.
    pub receipt_bytes: Vec<u8>,
}

impl RemoteCursor {
    /// Canonical cursor bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(REMOTE_CURSOR_TAG);
        put_u64(&mut out, VERSION);
        put_b(&mut out, &self.domain)?;
        put_b(&mut out, &self.repo)?;
        put_b(&mut out, &self.journal_log)?;
        put_b(&mut out, &self.repo_log)?;
        put_u64(&mut out, self.main_size);
        put_id(&mut out, &self.main)?;
        put_u64(&mut out, self.journal_size);
        put_id(&mut out, &self.journal_root)?;
        put_u64(&mut out, self.publication_serial);
        put_id(&mut out, &self.publication_head)?;
        put_b(&mut out, &self.receipt_bytes)?;
        check_record_size(&out)?;
        Ok(out)
    }

    /// Strictly decodes one canonical cursor.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        check_record_size(bytes)?;
        let mut r = Reader::new(bytes);
        r.tag(REMOTE_CURSOR_TAG)?;
        r.u64_in(&[VERSION])?;
        let domain = r.d()?;
        let repo = r.d()?;
        let journal_log = r.d()?;
        let repo_log = r.d()?;
        let main_size = r.u64()?;
        let main = r.id()?;
        let journal_size = r.u64()?;
        let journal_root = r.id()?;
        let publication_serial = r.u64()?;
        let publication_head = r.id()?;
        let receipt_span = r.b()?;
        r.finish()?;
        let cursor = Self {
            domain,
            repo,
            journal_log,
            repo_log,
            main_size,
            main,
            journal_size,
            journal_root,
            publication_serial,
            publication_head,
            receipt_bytes: receipt_span.bytes.to_vec(),
        };
        cursor.validate_shape().map_err(|error| match error {
            ClientLandSyncError::Record(error) => error,
            _ => invalid(0),
        })?;
        Ok(cursor)
    }

    /// Validates widths and the zero-size/zero-head invariant.
    pub fn validate_shape(&self) -> Result<(), ClientLandSyncError> {
        if !valid_id(&self.main)
            || !valid_id(&self.journal_root)
            || !valid_id(&self.publication_head)
        {
            return Err(ClientLandSyncError::InvalidInput("cursor.id"));
        }
        if self.main_size == 0 && self.main.digest.iter().any(|byte| *byte != 0) {
            return Err(ClientLandSyncError::InvalidInput("cursor.main"));
        }
        Ok(())
    }

    /// The external receipt pin represented by this cursor scope.
    pub const fn receipt_pin(&self) -> ReceiptPin {
        ReceiptPin {
            domain: self.domain,
            repo: self.repo,
            journal_log: self.journal_log,
            repo_log: self.repo_log,
        }
    }

    /// Returns a copy carrying exact signed receipt bytes.
    pub fn with_receipt(&self, receipt_bytes: Vec<u8>) -> Self {
        let mut out = self.clone();
        out.receipt_bytes = receipt_bytes;
        out
    }

    /// Validates a complete monotone successor before any storage mutation.
    pub fn check_successor(&self, candidate: &Self) -> Result<(), ClientLandSyncError> {
        if self.domain != candidate.domain
            || self.repo != candidate.repo
            || self.journal_log != candidate.journal_log
            || self.repo_log != candidate.repo_log
        {
            return Err(ClientLandSyncError::ReceiptMismatch { field: "scope" });
        }
        monotone_pair(
            self.main_size,
            &self.main,
            candidate.main_size,
            &candidate.main,
            "main",
        )?;
        monotone_pair(
            self.journal_size,
            &self.journal_root,
            candidate.journal_size,
            &candidate.journal_root,
            "journal",
        )?;
        if candidate.publication_serial < self.publication_serial {
            return Err(ClientLandSyncError::CursorRollback {
                field: "publication.serial",
            });
        }
        if candidate.publication_serial == self.publication_serial
            && candidate.publication_head != self.publication_head
        {
            return Err(ClientLandSyncError::CursorRollback {
                field: "publication.head",
            });
        }
        Ok(())
    }
}

fn monotone_pair(
    old_size: u64,
    old_id: &TypedId,
    new_size: u64,
    new_id: &TypedId,
    field: &'static str,
) -> Result<(), ClientLandSyncError> {
    if new_size < old_size {
        return Err(ClientLandSyncError::CursorRollback { field });
    }
    if new_size == old_size && new_id != old_id {
        return Err(ClientLandSyncError::CursorRollback { field });
    }
    Ok(())
}

/// Durable state of one per-remote land outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LandOutboxState {
    /// Intent is durable and no exact receipt/cursor completion is retired yet.
    Pending,
    /// Completion proof was durable before the outbox was retired.
    Completed,
}

impl LandOutboxState {
    const fn wire(self) -> u64 {
        match self {
            Self::Pending => OUTBOX_PENDING,
            Self::Completed => OUTBOX_COMPLETED,
        }
    }
}

/// Complete durable land intent and its completion pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandOutbox {
    /// Stable client-selected idempotency token.
    pub token: [u8; 16],
    /// Exact canonical unsigned payload bytes.
    pub canonical_payload: Vec<u8>,
    /// Exact signed intent bytes first offered for the payload.
    pub signed_intent: Vec<u8>,
    /// Entry ID expected for this land.
    pub entry: TypedId,
    /// Remote-main size used as the base when the intent was prepared.
    pub base_main_size: u64,
    /// Remote-main head used as the base when the intent was prepared.
    pub base_main: TypedId,
    state: LandOutboxState,
    completion: Option<(u64, TypedId)>,
}

impl LandOutbox {
    /// Constructs a pending intent.
    pub fn pending(input: LandIntentInput) -> Result<Self, ClientLandSyncError> {
        if input.token == ZERO16
            || input.canonical_payload.is_empty()
            || input.signed_intent.is_empty()
            || !valid_id(&input.entry)
            || !valid_id(&input.base_main)
        {
            return Err(ClientLandSyncError::InvalidInput("intent"));
        }
        Ok(Self {
            token: input.token,
            canonical_payload: input.canonical_payload,
            signed_intent: input.signed_intent,
            entry: input.entry,
            base_main_size: input.base_main_size,
            base_main: input.base_main,
            state: LandOutboxState::Pending,
            completion: None,
        })
    }

    /// Durable state.
    pub const fn state(&self) -> LandOutboxState {
        self.state
    }

    /// Completion `(remote main size, head)` when completed.
    pub const fn completion(&self) -> Option<(u64, &TypedId)> {
        match &self.completion {
            Some((size, head)) => Some((*size, head)),
            None => None,
        }
    }

    /// Whether all immutable intent fields are byte-for-byte identical.
    pub fn same_intent(&self, other: &Self) -> bool {
        self.token == other.token
            && self.canonical_payload == other.canonical_payload
            && self.signed_intent == other.signed_intent
            && self.entry == other.entry
            && self.base_main_size == other.base_main_size
            && self.base_main == other.base_main
    }

    /// Marks completion after the receipt/cursor object is already durable.
    pub fn completed(&self, main_size: u64, main: TypedId) -> Result<Self, ClientLandSyncError> {
        if !valid_id(&main) {
            return Err(ClientLandSyncError::InvalidInput("completion.main"));
        }
        match self.state {
            LandOutboxState::Pending => {
                let mut out = self.clone();
                out.state = LandOutboxState::Completed;
                out.completion = Some((main_size, main));
                Ok(out)
            }
            LandOutboxState::Completed => {
                if self.completion == Some((main_size, main.clone())) {
                    Ok(self.clone())
                } else {
                    Err(ClientLandSyncError::IntentMismatch {
                        field: "completion",
                    })
                }
            }
        }
    }

    /// Canonical outbox bytes.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(LAND_OUTBOX_TAG);
        put_u64(&mut out, VERSION);
        put_b(&mut out, &self.token)?;
        put_u64(&mut out, self.state.wire());
        put_b(&mut out, &self.canonical_payload)?;
        put_b(&mut out, &self.signed_intent)?;
        put_id(&mut out, &self.entry)?;
        put_u64(&mut out, self.base_main_size);
        put_id(&mut out, &self.base_main)?;
        match (self.state, &self.completion) {
            (LandOutboxState::Pending, None) => {}
            (LandOutboxState::Completed, Some((size, head))) => {
                put_u64(&mut out, *size);
                put_id(&mut out, head)?;
            }
            _ => return Err(invalid(0)),
        }
        check_record_size(&out)?;
        Ok(out)
    }

    /// Strictly decodes one canonical outbox record.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        check_record_size(bytes)?;
        let mut r = Reader::new(bytes);
        r.tag(LAND_OUTBOX_TAG)?;
        r.u64_in(&[VERSION])?;
        let token = r.d()?;
        let state_pos = r.pos();
        let state = match r.u64()? {
            OUTBOX_PENDING => LandOutboxState::Pending,
            OUTBOX_COMPLETED => LandOutboxState::Completed,
            _ => return Err(invalid(state_pos.saturating_add(7))),
        };
        let payload = r.b()?;
        if payload.bytes.is_empty() {
            return Err(invalid(payload.prefix()));
        }
        let signed = r.b()?;
        if signed.bytes.is_empty() {
            return Err(invalid(signed.prefix()));
        }
        let entry = r.id()?;
        let base_main_size = r.u64()?;
        let base_main = r.id()?;
        let completion = match state {
            LandOutboxState::Pending => None,
            LandOutboxState::Completed => Some((r.u64()?, r.id()?)),
        };
        r.finish()?;
        if token == ZERO16 {
            return Err(invalid(0));
        }
        Ok(Self {
            token,
            canonical_payload: payload.bytes.to_vec(),
            signed_intent: signed.bytes.to_vec(),
            entry,
            base_main_size,
            base_main,
            state,
            completion,
        })
    }
}

/// Caller-constructed exact land intent to persist before send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandIntentInput {
    /// Stable client-selected idempotency token.
    pub token: [u8; 16],
    /// Exact canonical unsigned payload bytes.
    pub canonical_payload: Vec<u8>,
    /// Exact signed intent bytes.
    pub signed_intent: Vec<u8>,
    /// Expected land entry ID.
    pub entry: TypedId,
    /// Remote-main size used as preparation base.
    pub base_main_size: u64,
    /// Remote-main head used as preparation base.
    pub base_main: TypedId,
}

/// Exact transport bytes and identity of an intent safe to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandSendPlan {
    /// Stable idempotency token.
    pub token: [u8; 16],
    /// Canonical payload bytes.
    pub canonical_payload: Vec<u8>,
    /// Exact signed intent bytes. Retries reuse these bytes unchanged.
    pub signed_intent: Vec<u8>,
    /// Entry ID used for status/proof retrieval after a disconnect.
    pub entry: TypedId,
    /// Whether this plan resumed an already durable intent.
    pub resumed: bool,
}

/// Outcome of beginning or resuming a land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LandBeginOutcome {
    /// The intent is durable before send; exact bytes may now be sent or status-queried.
    Send(LandSendPlan),
    /// The same intent already completed; no second receipt is manufactured.
    AlreadyCompleted {
        /// Remote-main size stored with completion.
        main_size: u64,
        /// Remote-main head stored with completion.
        main: TypedId,
    },
}

fn read_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    max_bytes: usize,
) -> Result<Vec<u8>, ClientLandSyncError> {
    let chunk = max_bytes.clamp(1, 8192);
    let mut options = BoundedReadOptions::new(chunk, Some(max_bytes));
    options.clamp_to_adapter_max = true;
    options.out_of_range = OutOfRangePolicy::EofAfterStart;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(BoundedReadError::SizeLimitExceeded { .. }) => {
            Err(ClientLandSyncError::Corrupt("object.tooLarge"))
        }
        Err(BoundedReadError::ZeroReadBound) => Err(StorageFailure::BoundsExceeded.into()),
        Err(
            BoundedReadError::OffsetOverflow { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(ClientLandSyncError::Corrupt("object.read")),
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

fn read_optional<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    max_bytes: usize,
) -> Result<Option<(Vec<u8>, StorageObjectMetadata)>, ClientLandSyncError> {
    let metadata = match storage.stat(path) {
        Ok(metadata) => metadata,
        Err(StorageFailure::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let bytes = read_object(storage, path, max_bytes)?;
    let after = storage.stat(path)?;
    if after != metadata {
        return Err(ClientLandSyncError::PublicationConflict(
            StorageFailure::Corrupted,
        ));
    }
    Ok(Some((bytes, metadata)))
}

fn publication_error(error: StorageFailure) -> ClientLandSyncError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => ClientLandSyncError::PublicationConflict(error),
        other => ClientLandSyncError::Storage(other),
    }
}

fn publish_record<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    bytes: &[u8],
    current: Option<&StorageObjectMetadata>,
) -> Result<PublishReceipt, ClientLandSyncError> {
    let mode = match current {
        Some(metadata) => PublishMode::ReplaceExpected {
            generation: metadata.generation,
            fence: metadata.fence,
        },
        None => PublishMode::NoReplace,
    };
    storage
        .publish(path, bytes, mode)
        .map_err(publication_error)
}

/// Persists a land intent before any send, or resumes the byte-exact pending intent.
///
/// The per-remote pin must already authorize writes. A pending different intent
/// closes the outbox instead of letting two network sends race under one remote.
/// A completed outbox can be replaced by a new intent. A reused token naming
/// different canonical payload bytes is always the 422 token/payload mismatch.
pub fn begin_land<S: StorageFs + ?Sized>(
    storage: &mut S,
    paths: &ClientRemotePaths,
    pins: &EnrollmentPins,
    input: LandIntentInput,
) -> Result<LandBeginOutcome, ClientLandSyncError> {
    pins.write_allowed()?;
    let Some((pin_bytes, _)) = read_optional(storage, paths.pins(), MAX_RECORD_BYTES)? else {
        return Err(ClientLandSyncError::MissingState("pin"));
    };
    if EnrollmentPins::decode(&pin_bytes)? != *pins {
        return Err(ClientLandSyncError::PinMismatch);
    }
    let pending = LandOutbox::pending(input)?;
    let bytes = pending.encode()?;
    let existing = read_optional(storage, paths.outbox(), MAX_RECORD_BYTES)?;
    match existing {
        None => {
            publish_record(storage, paths.outbox(), &bytes, None)?;
        }
        Some((stored_bytes, metadata)) => {
            let stored = LandOutbox::decode(&stored_bytes)?;
            if stored.token == pending.token
                && stored.canonical_payload != pending.canonical_payload
            {
                return Err(ClientLandSyncError::TokenPayloadMismatch);
            }
            if stored.same_intent(&pending) {
                match stored.state() {
                    LandOutboxState::Pending => {
                        return Ok(LandBeginOutcome::Send(LandSendPlan {
                            token: pending.token,
                            canonical_payload: pending.canonical_payload,
                            signed_intent: pending.signed_intent,
                            entry: pending.entry,
                            resumed: true,
                        }));
                    }
                    LandOutboxState::Completed => {
                        let Some((main_size, main)) = stored.completion() else {
                            return Err(ClientLandSyncError::Corrupt("completion"));
                        };
                        return Ok(LandBeginOutcome::AlreadyCompleted {
                            main_size,
                            main: main.clone(),
                        });
                    }
                }
            }
            match stored.state() {
                LandOutboxState::Pending => return Err(ClientLandSyncError::PendingIntentConflict),
                LandOutboxState::Completed => {
                    publish_record(storage, paths.outbox(), &bytes, Some(&metadata))?;
                }
            }
        }
    }
    storage.sync_dir(&paths.outbox().parent())?;
    Ok(LandBeginOutcome::Send(LandSendPlan {
        token: pending.token,
        canonical_payload: pending.canonical_payload,
        signed_intent: pending.signed_intent,
        entry: pending.entry,
        resumed: false,
    }))
}

/// Verified land response facts supplied after transport and proof verification.
///
/// Constructing this type is the caller's attestation that the signature on
/// `receipt_bytes`, the repo/journal suffix, monitor proof and authority epoch
/// have already been verified. The reducer still decodes the exact receipt and
/// binds it to the supplied land envelope and cursor before any durable success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLandResponse {
    /// Exact signed `land-receipt/v1` bytes returned by the server.
    pub receipt_bytes: Vec<u8>,
    /// Exact decoded land envelope covered by the receipt.
    pub land: EnvelopeV2,
    /// Native hash of the exact encoded land envelope.
    pub land_hash: Vec<u8>,
    /// Candidate verified remote cursor, excluding receipt bytes or carrying the same bytes.
    pub cursor: RemoteCursor,
}

/// Reported durable land completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandCompletionReport {
    /// Decoded exact receipt bound before success.
    pub receipt: LandReceiptV1,
    /// Cursor publication receipt.
    pub cursor_receipt: PublishReceipt,
    /// Remote-main size exposed as the verified remote head.
    pub main_size: u64,
    /// Remote-main head exposed as the verified remote head.
    pub main: TypedId,
    /// Whether completion was recovered after a crash rather than newly retired.
    pub recovered: bool,
}

fn check_completion_binding(
    outbox: &LandOutbox,
    response: &VerifiedLandResponse,
    enabled: &ProfileSet,
) -> Result<LandReceiptV1, ClientLandSyncError> {
    if response.receipt_bytes.is_empty() {
        return Err(ClientLandSyncError::ReceiptMismatch { field: "receipt" });
    }
    let pin = response.cursor.receipt_pin();
    let receipt = land_receipt::decode(&response.receipt_bytes, enabled, &pin)?;
    land_receipt::check_land(&receipt, &response.land, &response.land_hash)?;
    if receipt.entry.0 != outbox.entry.alg.name() || receipt.entry.1 != outbox.entry.digest {
        return Err(ClientLandSyncError::ReceiptMismatch { field: "entry" });
    }
    let expected_size = inc_u64(receipt.index)?;
    if response.cursor.main_size != expected_size {
        return Err(ClientLandSyncError::ReceiptMismatch {
            field: "cursor.mainSize",
        });
    }
    if response.cursor.main != outbox.entry {
        return Err(ClientLandSyncError::ReceiptMismatch {
            field: "cursor.main",
        });
    }
    if !response.cursor.receipt_bytes.is_empty()
        && response.cursor.receipt_bytes != response.receipt_bytes
    {
        return Err(ClientLandSyncError::ReceiptMismatch {
            field: "cursor.receipt",
        });
    }
    Ok(receipt)
}

/// Persists exact receipt+cursor before retiring the land outbox.
///
/// If a crash happens after cursor publication but before outbox retirement,
/// calling this again with the same verified proof is an exact recovery path.
/// No save, undo, synthetic localop or second receipt is involved.
pub fn complete_land<S: StorageFs + ?Sized>(
    storage: &mut S,
    paths: &ClientRemotePaths,
    enabled: &ProfileSet,
    response: VerifiedLandResponse,
) -> Result<LandCompletionReport, ClientLandSyncError> {
    response.cursor.validate_shape()?;
    let Some((outbox_bytes, outbox_meta)) =
        read_optional(storage, paths.outbox(), MAX_RECORD_BYTES)?
    else {
        return Err(ClientLandSyncError::MissingState("outbox"));
    };
    let outbox = LandOutbox::decode(&outbox_bytes)?;
    let receipt = check_completion_binding(&outbox, &response, enabled)?;
    let mut cursor = response.cursor.clone();
    cursor.receipt_bytes = response.receipt_bytes.clone();
    let cursor_bytes = cursor.encode()?;
    let existing_cursor = read_optional(storage, paths.cursor(), MAX_RECORD_BYTES)?;
    let cursor_receipt = match existing_cursor {
        None => {
            let receipt = publish_record(storage, paths.cursor(), &cursor_bytes, None)?;
            storage.sync_dir(&paths.cursor().parent())?;
            receipt
        }
        Some((stored_bytes, metadata)) if stored_bytes == cursor_bytes => {
            storage.sync_dir(&paths.cursor().parent())?;
            metadata_into_receipt(metadata)
        }
        Some((stored_bytes, metadata)) => {
            let prior = RemoteCursor::decode(&stored_bytes)?;
            prior.check_successor(&cursor)?;
            let receipt = publish_record(storage, paths.cursor(), &cursor_bytes, Some(&metadata))?;
            storage.sync_dir(&paths.cursor().parent())?;
            receipt
        }
    };

    let completed = outbox.completed(cursor.main_size, cursor.main.clone())?;
    let completed_bytes = completed.encode()?;
    let outbox_recovered = outbox.state() == LandOutboxState::Completed;
    if !outbox_recovered || completed_bytes != outbox_bytes {
        publish_record(
            storage,
            paths.outbox(),
            &completed_bytes,
            Some(&outbox_meta),
        )?;
        storage.sync_dir(&paths.outbox().parent())?;
    }
    Ok(LandCompletionReport {
        receipt,
        cursor_receipt,
        main_size: cursor.main_size,
        main: cursor.main,
        recovered: outbox_recovered,
    })
}

fn metadata_into_receipt(metadata: StorageObjectMetadata) -> PublishReceipt {
    PublishReceipt {
        generation: metadata.generation,
        fence: metadata.fence,
    }
}

/// One content-addressed object in a verified fetch.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FetchedObject {
    id: TypedId,
    bytes: Vec<u8>,
}

impl FetchedObject {
    /// Constructs an object only when its bytes exactly match its typed ID.
    pub fn new(id: TypedId, bytes: Vec<u8>) -> Result<Self, ClientLandSyncError> {
        if !valid_id(&id) || bytes.is_empty() || bytes.len() > MAX_FETCH_OBJECT_BYTES {
            return Err(ClientLandSyncError::InvalidInput("fetch.object"));
        }
        if object_id(id.alg, &bytes).digest != id.digest {
            return Err(ClientLandSyncError::ObjectIntegrity { field: "object" });
        }
        Ok(Self { id, bytes })
    }

    /// Typed object ID.
    pub const fn id(&self) -> &TypedId {
        &self.id
    }

    /// Exact object bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Canonical local digest over the sorted fetched object-ID closure.
///
/// This digest is a transport-cache consistency digest. It does not replace the
/// caller's independent server object-closure and monitor proof verification.
pub fn fetch_closure_digest(
    alg: HashAlg,
    objects: &[FetchedObject],
) -> Result<TypedId, RecordError> {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(FETCH_CLOSURE_TAG);
    put_b(&mut preimage, alg.name())?;
    put_n(&mut preimage, objects.len())?;
    for object in objects {
        put_id(&mut preimage, object.id())?;
    }
    Ok(object_id(alg, &preimage))
}

/// Caller-attested verified fetch input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFetch {
    /// Fetched objects sorted by typed ID, with no duplicates.
    pub objects: Vec<FetchedObject>,
    /// Digest of the sorted object closure.
    pub closure: TypedId,
    /// Candidate remote cursor. Its receipt bytes must exactly preserve any prior receipt.
    pub cursor: RemoteCursor,
}

impl VerifiedFetch {
    /// Validates closure shape, ordering, duplicates and digest binding.
    pub fn new(
        objects: Vec<FetchedObject>,
        closure: TypedId,
        cursor: RemoteCursor,
    ) -> Result<Self, ClientLandSyncError> {
        if objects.len() > MAX_FETCH_OBJECTS {
            return Err(ClientLandSyncError::InvalidInput("fetch.count"));
        }
        if !objects.windows(2).all(|pair| {
            pair.first()
                .is_some_and(|left| pair.last().is_some_and(|right| left.id() < right.id()))
        }) {
            return Err(ClientLandSyncError::InvalidInput("fetch.order"));
        }
        cursor.validate_shape()?;
        let expected = fetch_closure_digest(closure.alg, &objects)?;
        if expected != closure {
            return Err(ClientLandSyncError::ObjectIntegrity { field: "closure" });
        }
        Ok(Self {
            objects,
            closure,
            cursor,
        })
    }
}

/// Result of a verified fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchReport {
    /// Number of objects newly written.
    pub objects_written: usize,
    /// Number of objects already present byte-for-byte.
    pub objects_existing: usize,
    /// Cursor publication receipt.
    pub cursor_receipt: PublishReceipt,
    /// Always false: fetch writes no local operation.
    pub writes_localop: bool,
    /// Always false: fetch never moves local M2 `main`.
    pub moves_local_main: bool,
}

/// Applies a verified fetch as object flush, independent reread, then cursor switch.
///
/// Existing objects are accepted only when independent rereading returns exactly
/// the content-addressed bytes. A digest or byte mismatch leaves the old cursor
/// in place. The cursor is compare-and-published and parent-synced only after
/// every object in the verified closure is durable and reread.
pub fn apply_verified_fetch<S: StorageFs + ?Sized>(
    storage: &mut S,
    paths: &ClientRemotePaths,
    fetch: &VerifiedFetch,
) -> Result<FetchReport, ClientLandSyncError> {
    let existing_cursor = read_optional(storage, paths.cursor(), MAX_RECORD_BYTES)?;
    if let Some((bytes, _)) = &existing_cursor {
        let prior = RemoteCursor::decode(bytes)?;
        prior.check_successor(&fetch.cursor)?;
        if fetch.cursor.receipt_bytes != prior.receipt_bytes {
            return Err(ClientLandSyncError::CursorRollback { field: "receipt" });
        }
    } else if !fetch.cursor.receipt_bytes.is_empty() {
        return Err(ClientLandSyncError::ReceiptMismatch { field: "receipt" });
    }

    let mut written = 0usize;
    let mut existing = 0usize;
    let mut object_parents = BTreeSet::new();
    for object in &fetch.objects {
        let path = paths.object_path(object.id())?;
        object_parents.insert(path.parent());
        match storage.create_exclusive(&path, object.bytes()) {
            Ok(()) => {
                written = written.saturating_add(1);
            }
            Err(StorageFailure::AlreadyExists) => {
                let bytes = read_object(storage, &path, MAX_FETCH_OBJECT_BYTES)?;
                if bytes != object.bytes() {
                    return Err(ClientLandSyncError::ObjectIntegrity {
                        field: "object.existing",
                    });
                }
                existing = existing.saturating_add(1);
            }
            Err(error) => return Err(error.into()),
        }
    }
    for parent in object_parents {
        storage.sync_dir(&parent)?;
    }
    storage.sync_dir(paths.objects())?;

    for object in &fetch.objects {
        let path = paths.object_path(object.id())?;
        let bytes = read_object(storage, &path, MAX_FETCH_OBJECT_BYTES)?;
        if bytes != object.bytes() {
            return Err(ClientLandSyncError::ObjectIntegrity {
                field: "object.reread",
            });
        }
    }

    let cursor_bytes = fetch.cursor.encode()?;
    let cursor_receipt = match existing_cursor {
        None => publish_record(storage, paths.cursor(), &cursor_bytes, None)?,
        Some((bytes, metadata)) if bytes == cursor_bytes => metadata_into_receipt(metadata),
        Some((_, metadata)) => {
            publish_record(storage, paths.cursor(), &cursor_bytes, Some(&metadata))?
        }
    };
    storage.sync_dir(&paths.cursor().parent())?;
    Ok(FetchReport {
        objects_written: written,
        objects_existing: existing,
        cursor_receipt,
        writes_localop: false,
        moves_local_main: false,
    })
}

/// Caller-attested reference to a fetched revision inside the verified closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedRevisionRef {
    /// Revision/head ID requested for restore.
    pub revision: TypedId,
    /// Caller attestation that this exact revision is inside the verified fetched closure.
    pub in_verified_closure: bool,
}

/// Plan facts for the only permitted explicit restore lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitRestorePlan {
    /// Always the existing M2 type-5 restore operation.
    pub operation_type: u64,
    /// Revision supplied to that real M2 transaction.
    pub revision: TypedId,
    /// Whether rescue of unrecorded working-copy content is required before checkout.
    pub rescue_required: bool,
    /// Always true: the execution hook is the real M2 restore transaction, not a new op_type.
    pub uses_real_m2_transaction: bool,
}

/// Plans an explicit restore of a fetched revision without executing checkout.
///
/// Fetch itself has no localop effect. Only this explicit caller-selected lane
/// may produce an M2 operation, and its operation type is exactly 5. Rescue is
/// carried as a required input fact rather than being inferred from network state.
pub fn plan_explicit_restore(
    cursor: &RemoteCursor,
    revision: &FetchedRevisionRef,
    unrecorded_working_copy_content: bool,
) -> Result<ExplicitRestorePlan, ClientLandSyncError> {
    if !revision.in_verified_closure || !valid_id(&revision.revision) {
        return Err(ClientLandSyncError::InvalidInput("restore.revision"));
    }
    if cursor.main_size == 0 {
        return Err(ClientLandSyncError::MissingState("remoteCursor"));
    }
    Ok(ExplicitRestorePlan {
        operation_type: M2_RESTORE_OPERATION_TYPE,
        revision: revision.revision.clone(),
        rescue_required: unrecorded_working_copy_content,
        uses_real_m2_transaction: true,
    })
}

/// Transport/server outcome classification input for requirement 9.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandTransportOutcome {
    /// Server returned the exact final receipt path.
    Accepted,
    /// The actual head moved; the server can re-prepare on that actual head.
    HeadMoved,
    /// Token reuse named different payload bytes.
    TokenPayloadMismatch,
    /// The caller no longer has landing authority.
    AuthorityLost,
    /// A transient transport or availability failure occurred.
    TransientFailure,
}

/// Client retry policy for a land attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandRetryPolicy {
    /// Total attempts permitted, including the first send.
    pub max_attempts: u32,
    /// Attempts already used, including the send whose outcome is classified.
    pub attempts_used: u32,
    /// Whether the request used strict If-Match semantics.
    pub strict_if_match: bool,
}

pub use pqvcs_server_hosted_types::LandNextAction;

/// Classifies requirement-9.5 retry behavior without performing transport.
pub fn classify_land_outcome(
    outcome: LandTransportOutcome,
    policy: LandRetryPolicy,
) -> LandNextAction {
    match outcome {
        LandTransportOutcome::Accepted => LandNextAction::Complete,
        LandTransportOutcome::TokenPayloadMismatch => LandNextAction::StopTokenPayloadMismatch,
        LandTransportOutcome::AuthorityLost => LandNextAction::StopAuthorityLost,
        LandTransportOutcome::HeadMoved => {
            if policy.strict_if_match {
                LandNextAction::StopPreconditionFailed
            } else if policy.attempts_used >= policy.max_attempts {
                LandNextAction::StopRetryExhausted
            } else {
                LandNextAction::ReprepareOnActualHead {
                    without_new_client_signature: true,
                }
            }
        }
        LandTransportOutcome::TransientFailure => {
            if policy.attempts_used >= policy.max_attempts {
                LandNextAction::StopRetryExhausted
            } else {
                LandNextAction::RetryExactIntent
            }
        }
    }
}
