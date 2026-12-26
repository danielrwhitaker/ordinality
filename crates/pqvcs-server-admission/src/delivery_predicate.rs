//! Uniform public delivery predicate (M4 task 4.37).
//!
//! The predicate is the single projection point used by status, idempotent
//! dedup, proof and head reads. It consumes a caller-verified finality cursor
//! and one attempt whose stored promise and HWM have already been established
//! by the task-3.7 idempotent-status lane. It does not authenticate a caller,
//! verify witness cryptography, mint a receipt, or replace the stored promise.
//!
//! Native-A visibility requires only the durable stored promise and its
//! verified HWM, so a retry returns those bytes verbatim. Native-B additionally
//! requires witnessed publication finality covering that HWM. There is no
//! cached visibility bit: after a crash the same predicate input is evaluated
//! again, and a native-B attempt whose finality evidence is absent or behind
//! yields a held DTO with no promise bytes. A same-cut root conflict is
//! contradictory durable evidence and fails closed rather than becoming a
//! pending status.

use std::error::Error;
use std::fmt;

use crate::idempotent_status::StoredStatusOutcome;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_governance::request_index::{RequestScope, RequestToken};
use pqvcs_server_ops::group_boundary::{StorageRole, Tuple, MIN_FRAME_BYTES};
use pqvcs_server_proofs::publication_pair::PublicationHead;
use pqvcs_server_proofs::publication_roles::PUBLICATION_DIGEST_BYTES;

/// The read lane projecting an attempt.
///
/// All variants intentionally use the same predicate and DTO. The variant is
/// part of the input so callers cannot accidentally maintain parallel read
/// implementations, but it never selects different visibility rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryReadKind {
    /// Authenticated operation-status read.
    Status,
    /// Idempotent lookup/deduplication read.
    Dedup,
    /// Publication-proof read.
    Proof,
    /// Public or authenticated head read.
    Head,
}

/// Public visibility selected by the predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeliveryVisibility {
    /// The first request intent exists but no durable stored outcome exists.
    PendingCompletion,
    /// A stored outcome exists, but native-B finality does not cover its HWM.
    HeldForFinality,
    /// The exact stored promise may be exposed.
    Final,
}

/// Stable deduplicating identity of one client attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeliveryAttemptKey {
    scope: RequestScope,
    token: RequestToken,
    payload_digest: Digest48,
}

impl DeliveryAttemptKey {
    /// Constructs an attempt key already selected by the authenticated request
    /// and idempotency lanes.
    pub const fn new(scope: RequestScope, token: RequestToken, payload_digest: Digest48) -> Self {
        Self {
            scope,
            token,
            payload_digest,
        }
    }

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
}

/// Exact promise bytes pinned by the verified installed HWM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDeliveryPromise {
    hwm: Tuple,
    bytes: Vec<u8>,
}

impl StoredDeliveryPromise {
    /// Constructs a nonempty exact stored promise at its verified HWM.
    pub fn new(hwm: Tuple, bytes: Vec<u8>) -> Result<Self, DeliveryPredicateError> {
        if bytes.is_empty() {
            return Err(DeliveryPredicateError::InvalidAttempt("promiseBytes"));
        }
        Ok(Self { hwm, bytes })
    }

    /// Verified high-water mark authorizing this promise.
    pub const fn hwm(&self) -> &Tuple {
        &self.hwm
    }

    /// Exact bytes stored by the first completed attempt.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Completion state of an attempt known to the delivery lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryCompletion {
    /// No durable stored outcome has completed for the first intent.
    Pending,
    /// The first outcome is durable and immutable.
    Stored(StoredDeliveryPromise),
}

/// One authenticated request attempt presented to the uniform predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAttempt {
    key: DeliveryAttemptKey,
    completion: DeliveryCompletion,
}

impl DeliveryAttempt {
    /// Constructs an attempt whose first intent has no durable outcome yet.
    pub const fn pending(key: DeliveryAttemptKey) -> Self {
        Self {
            key,
            completion: DeliveryCompletion::Pending,
        }
    }

    /// Constructs an attempt with its exact first stored promise and verified HWM.
    pub fn stored(
        key: DeliveryAttemptKey,
        hwm: Tuple,
        promise_bytes: Vec<u8>,
    ) -> Result<Self, DeliveryPredicateError> {
        Ok(Self {
            key,
            completion: DeliveryCompletion::Stored(StoredDeliveryPromise::new(hwm, promise_bytes)?),
        })
    }

    /// Stable deduplicating attempt identity.
    pub const fn key(&self) -> DeliveryAttemptKey {
        self.key
    }

    /// Completion state available to the public predicate.
    pub const fn completion(&self) -> &DeliveryCompletion {
        &self.completion
    }
}

impl From<&StoredStatusOutcome> for DeliveryAttempt {
    /// Consumes the verified task-3.7 outcome as opaque bytes. The conversion
    /// copies exactly once and performs no reserialization, signing or
    /// candidate substitution.
    fn from(stored: &StoredStatusOutcome) -> Self {
        let key = DeliveryAttemptKey::new(stored.scope(), stored.token(), stored.payload_digest());
        let promise = StoredDeliveryPromise {
            hwm: stored.group().descriptor().new.clone(),
            bytes: stored.response_bytes().to_vec(),
        };
        Self {
            key,
            completion: DeliveryCompletion::Stored(promise),
        }
    }
}

/// Caller-verified witnessed publication finality.
///
/// The witness-quorum and publication-proof lanes must already have verified
/// the signed note, roster quorum, strict evidence required by policy, chain
/// consistency, and publication-head bindings. This compact cursor is only the
/// durability/visibility fact extracted from that verification: the witnessed
/// publication head, the exact note digest, and the journal cut covered by the
/// dependent checkpoint. This module deliberately does not re-verify signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFinalityCursor {
    /// Authority domain in the request scope width.
    pub domain: [u8; 16],
    /// Repository log whose authority-journal cut is covered.
    pub repo_log: [u8; 16],
    /// Witnessed publication tree size.
    pub publication_size: u64,
    /// Witnessed RFC 9162 publication root at `publication_size`.
    pub publication_root: [u8; PUBLICATION_DIGEST_BYTES],
    /// SHA-256 digest of the exact witnessed unsigned note text.
    pub note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    /// Authority journal tree size covered by the dependent checkpoint.
    pub cut_size: u64,
    /// Authority journal root at `cut_size`.
    pub cut_root: TypedId,
}

impl VerifiedFinalityCursor {
    /// Extracts the finality facts from a witnessed publication head. `domain`
    /// must be the pinned authority domain under which the head and note were
    /// verified; it is carried here so a cursor cannot be replayed across a
    /// same-shaped authority domain.
    pub fn from_publication_head(
        domain: [u8; 16],
        repo_log: [u8; 16],
        head: &PublicationHead,
        note_digest: [u8; PUBLICATION_DIGEST_BYTES],
    ) -> Result<Self, DeliveryPredicateError> {
        let publication_root: [u8; PUBLICATION_DIGEST_BYTES] = head
            .tree_root
            .as_slice()
            .try_into()
            .map_err(|_| DeliveryPredicateError::InvalidCursor("publicationRoot"))?;
        Ok(Self {
            domain,
            repo_log,
            publication_size: head.tree_size,
            publication_root,
            note_digest,
            cut_size: head.cut_size,
            cut_root: head.cut_root.clone(),
        })
    }
}

/// Input to one uniform delivery projection.
#[derive(Debug, Clone, Copy)]
pub struct DeliveryInput<'a> {
    /// Native storage role whose visibility rule applies.
    pub role: StorageRole,
    /// Read lane requesting the projection. Every lane uses the same result.
    pub read: DeliveryReadKind,
    /// Authenticated attempt selected by the request/idempotency lanes.
    pub attempt: &'a DeliveryAttempt,
    /// Witnessed finality, when it is currently available and durable.
    pub finality: Option<&'a VerifiedFinalityCursor>,
}

/// One public DTO returned identically by status, dedup, proof and head reads.
///
/// `promise` is present only when `visibility` is
/// [`DeliveryVisibility::Final`]. In every held or pending state it is absent;
/// in particular native-B never exposes tentative stored bytes before covering
/// finality. This is a typed DTO, not a media-type serialization. JSON/CBOR or
/// other public encodings belong to the endpoint adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicDeliveryDto {
    visibility: DeliveryVisibility,
    attempt: DeliveryAttemptKey,
    hwm: Option<Tuple>,
    finality: Option<VerifiedFinalityCursor>,
    promise: Option<Vec<u8>>,
}

impl PublicDeliveryDto {
    /// Visibility selected by the uniform predicate.
    pub const fn visibility(&self) -> DeliveryVisibility {
        self.visibility
    }

    /// Stable attempt identity.
    pub const fn attempt(&self) -> DeliveryAttemptKey {
        self.attempt
    }

    /// Verified HWM of the stored promise, when completion is durable.
    pub fn hwm(&self) -> Option<&Tuple> {
        self.hwm.as_ref()
    }

    /// Verified finality cursor supplied to this projection, when available.
    pub fn finality(&self) -> Option<&VerifiedFinalityCursor> {
        self.finality.as_ref()
    }

    /// Exact first stored promise bytes when visible.
    pub fn promise_bytes(&self) -> Option<&[u8]> {
        self.promise.as_deref()
    }

    /// Whether this DTO carries no promise bytes.
    pub fn conceals_promise(&self) -> bool {
        self.promise.is_none()
    }
}

/// Exact delivery-predicate refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryPredicateError {
    /// The attempt facts are malformed before projection.
    InvalidAttempt(&'static str),
    /// The compact finality cursor is malformed before projection.
    InvalidCursor(&'static str),
    /// A finality cursor verified for one authority domain or repository log was offered for another.
    CursorScopeMismatch(&'static str),
    /// The HWM root and finality cut root use incompatible digest widths.
    HwmAlgorithmMismatch,
    /// Finality evidence contradicts durable HWM evidence at the same cut.
    FinalityConflict(&'static str),
}

impl DeliveryPredicateError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAttempt(_) => "ERR_DELIVERY_ATTEMPT_INVALID",
            Self::InvalidCursor(_) => "ERR_DELIVERY_FINALITY_INVALID",
            Self::CursorScopeMismatch(_) => "ERR_DELIVERY_FINALITY_SCOPE",
            Self::HwmAlgorithmMismatch => "ERR_DELIVERY_FINALITY_ALGORITHM",
            Self::FinalityConflict(_) => "ERR_DELIVERY_FINALITY_CONFLICT",
        }
    }
}

impl fmt::Display for DeliveryPredicateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAttempt(field) => write!(f, "{}:{field}", self.code()),
            Self::InvalidCursor(field) => write!(f, "{}:{field}", self.code()),
            Self::CursorScopeMismatch(field) => write!(f, "{}:{field}", self.code()),
            Self::HwmAlgorithmMismatch => f.write_str(self.code()),
            Self::FinalityConflict(field) => write!(f, "{}:{field}", self.code()),
        }
    }
}
impl Error for DeliveryPredicateError {}

fn valid_hwm(tuple: &Tuple, role: StorageRole) -> bool {
    if tuple.root.len() != 48 && tuple.root.len() != 64 {
        return false;
    }
    let Some(frame_bytes) = tuple.count.checked_mul(MIN_FRAME_BYTES) else {
        return false;
    };
    let Some(minimum_end) = role.header_len().checked_add(frame_bytes) else {
        return false;
    };
    if tuple.count == 0 {
        tuple.end == role.header_len() && tuple.root.iter().all(|byte| *byte == 0)
    } else {
        tuple.end >= minimum_end && tuple.root.iter().any(|byte| *byte != 0)
    }
}

fn validate_cursor(cursor: &VerifiedFinalityCursor) -> Result<(), DeliveryPredicateError> {
    if cursor.publication_size == 0 || cursor.publication_size.checked_rem(2) != Some(0) {
        return Err(DeliveryPredicateError::InvalidCursor("publicationSize"));
    }
    if cursor.cut_root.digest.len() != cursor.cut_root.alg.width() {
        return Err(DeliveryPredicateError::InvalidCursor("cutRoot"));
    }
    Ok(())
}

fn cursor_covers(
    cursor: &VerifiedFinalityCursor,
    hwm: &Tuple,
) -> Result<bool, DeliveryPredicateError> {
    if cursor.cut_root.digest.len() != hwm.root.len() {
        return Err(DeliveryPredicateError::HwmAlgorithmMismatch);
    }
    if cursor.cut_size == hwm.count {
        if cursor.cut_root.digest == hwm.root {
            Ok(true)
        } else {
            Err(DeliveryPredicateError::FinalityConflict("cutRoot"))
        }
    } else {
        Ok(cursor.cut_size > hwm.count)
    }
}

/// The single stateless public delivery predicate.
///
/// The type has no cache or mutable visibility state by design. A restarted
/// process evaluates exactly the same durable inputs and cannot confuse a
/// pre-crash tentative projection with durable finality.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryPredicate;

impl DeliveryPredicate {
    /// Projects one attempt through the single A/B delivery predicate.
    pub fn project(input: DeliveryInput<'_>) -> Result<PublicDeliveryDto, DeliveryPredicateError> {
        let _uniform_read_lane = input.read;
        if let Some(cursor) = input.finality {
            validate_cursor(cursor)?;
            if cursor.domain != *input.attempt.key().scope().domain() {
                return Err(DeliveryPredicateError::CursorScopeMismatch("domain"));
            }
            if cursor.repo_log != *input.attempt.key().scope().repo_log() {
                return Err(DeliveryPredicateError::CursorScopeMismatch("repoLog"));
            }
        }

        let (completion_hwm, stored_promise) = match input.attempt.completion() {
            DeliveryCompletion::Pending => (None, None),
            DeliveryCompletion::Stored(promise) => {
                if promise.bytes().is_empty() {
                    return Err(DeliveryPredicateError::InvalidAttempt("promiseBytes"));
                }
                if !valid_hwm(promise.hwm(), input.role) {
                    return Err(DeliveryPredicateError::InvalidAttempt("hwm"));
                }
                (Some(promise.hwm().clone()), Some(promise.bytes().to_vec()))
            }
        };

        // Contradictory finality is evaluated even for native-A when a cursor
        // is supplied. A never waits for finality, but verified durable evidence
        // that conflicts at the same cut is a halt, not an ignorable fact.
        let finality_coverage = match (input.finality, hwm_for_check(input.attempt)) {
            (Some(cursor), Some(promise_hwm)) => Some(cursor_covers(cursor, promise_hwm)?),
            _ => None,
        };
        let visible = match (input.role, input.attempt.completion()) {
            (StorageRole::A, DeliveryCompletion::Stored(_)) => true,
            (StorageRole::B, DeliveryCompletion::Stored(_)) => finality_coverage == Some(true),
            (_, DeliveryCompletion::Pending) => false,
        };

        let visibility = match (input.attempt.completion(), visible) {
            (DeliveryCompletion::Pending, _) => DeliveryVisibility::PendingCompletion,
            (DeliveryCompletion::Stored(_), true) => DeliveryVisibility::Final,
            (DeliveryCompletion::Stored(_), false) => DeliveryVisibility::HeldForFinality,
        };

        Ok(PublicDeliveryDto {
            visibility,
            attempt: input.attempt.key(),
            hwm: completion_hwm,
            finality: input.finality.cloned(),
            promise: if visible { stored_promise } else { None },
        })
    }
}

fn hwm_for_check(attempt: &DeliveryAttempt) -> Option<&Tuple> {
    match attempt.completion() {
        DeliveryCompletion::Pending => None,
        DeliveryCompletion::Stored(promise) => Some(promise.hwm()),
    }
}

/// Free-function form of [`DeliveryPredicate::project`] for adapters that do
/// not need to name the zero-sized predicate value.
pub fn project_delivery(
    input: DeliveryInput<'_>,
) -> Result<PublicDeliveryDto, DeliveryPredicateError> {
    DeliveryPredicate::project(input)
}
impl DeliveryAttempt {
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn completion_mut_for_test(&mut self) -> &mut DeliveryCompletion {
        &mut self.completion
    }
}

impl StoredDeliveryPromise {
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn hwm_for_test(&mut self) -> &mut Tuple {
        &mut self.hwm
    }
}
