//! Portable hosted witness wire types, request/receipt codecs, and work budgets.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::error::StorageFailure;
use crate::rec_codec::{
    put_b, put_n, put_u64, HashAlg, Reader, RecordError, RecordErrorKind, TypedId,
};

/// Maximum client-selected witness request ID bytes.
pub const MAX_WITNESS_REQUEST_ID_BYTES: usize = 128;
/// Maximum incomplete witness requests per scoped service reducer.
pub const MAX_OUTSTANDING_WITNESS_REQUESTS: usize = 8;
/// Maximum tracked witness publication heads inherited from reconciliation.
pub const MAX_TRACKED_WITNESS_HEADS: usize = 32;
/// Maximum strict heads carried by one receipt.
pub const MAX_WITNESS_STRICT_HEADS: usize = 32;
/// Maximum chain-link evidence objects carried by one receipt.
pub const MAX_WITNESS_CHAIN_LINKS: usize = 32;
/// Maximum bytes of one chain-link evidence object.
pub const MAX_WITNESS_CHAIN_LINK_BYTES: usize = 1_048_576;
/// Maximum exact evidence bytes copied into one receipt.
pub const MAX_WITNESS_EVIDENCE_BYTES: usize = 262_144;
/// Maximum submit attempts allowed by the hosted witness adapter policy.
pub const MAX_WITNESS_SUBMISSION_ATTEMPTS: u8 = 4;
/// Maximum polls allowed while waiting for a witness response.
pub const MAX_WITNESS_POLL_ATTEMPTS: u8 = 12;
/// Maximum exponential retry delay.
pub const MAX_WITNESS_BACKOFF_MS: u64 = 500;
/// Maximum accepted tree-size lag between the observed head and request.
pub const MAX_WITNESS_TREE_LAG: u64 = 8;

#[doc(hidden)]
pub const REQUEST_TAG: &[u8] = b"pqvcs/hosted-witness/request/v1\0";
#[doc(hidden)]
pub const RECEIPT_TAG: &[u8] = b"pqvcs/hosted-witness/receipt/v1\0";
#[doc(hidden)]
pub const MAX_REQUEST_BYTES: usize = 16_384;
#[doc(hidden)]
pub const MAX_RECEIPT_BYTES: usize = 1_048_576;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn put_typed_id(out: &mut Vec<u8>, id: &TypedId) -> Result<(), RecordError> {
    put_b(out, id.alg.name())?;
    put_b(out, &id.digest)
}

fn read_typed_id(reader: &mut Reader<'_>) -> Result<TypedId, RecordError> {
    let at = reader.pos();
    let alg_span = reader.b()?;
    let alg = HashAlg::from_name(alg_span.bytes)
        .ok_or_else(|| RecordError::new(RecordErrorKind::InvalidValue, at))?;
    let digest = reader.b()?.bytes.to_vec();
    if digest.len() != alg.width() {
        return Err(RecordError::new(RecordErrorKind::Malformed, at));
    }
    Ok(TypedId { alg, digest })
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}

/// Exact policy pin under which witness evidence is admitted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessPolicyPin {
    /// Policy identifier.
    pub policy_id: [u8; 48],
    /// Canonical policy digest.
    pub digest: [u8; 48],
    /// Monotonic policy epoch.
    pub epoch: u64,
    /// Policy format/version selected by the release.
    pub version: u64,
}

impl WitnessPolicyPin {
    #[doc(hidden)]
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.policy_id)?;
        put_b(out, &self.digest)?;
        put_u64(out, self.epoch);
        put_u64(out, self.version);
        Ok(())
    }

    #[doc(hidden)]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let policy_id: [u8; 48] = reader.k()?;
        let digest: [u8; 48] = reader.k()?;
        Ok(Self {
            policy_id,
            digest,
            epoch: reader.u64()?,
            version: reader.u64()?,
        })
    }
}

/// Exact roster pin under which witness evidence is admitted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessRosterPin {
    /// Canonical roster digest.
    pub digest: [u8; 48],
    /// Authorized roster epoch. Epoch zero is genesis; non-zero epochs are
    /// admitted only because the caller separately verified an authorized
    /// policy transition.
    pub epoch: u64,
    /// Required distinct operators.
    pub q: u64,
    /// Maximum Byzantine operators used by the chain-intersection rule.
    pub f: u64,
    /// Sorted distinct operator IDs.
    pub operators: BTreeSet<[u8; 16]>,
}

impl WitnessRosterPin {
    #[doc(hidden)]
    pub fn valid(&self) -> bool {
        let n = u64::try_from(self.operators.len()).unwrap_or(u64::MAX);
        self.q >= 1
            && self.q <= n
            && self.f < self.q
            && self.q.saturating_mul(2) > n.saturating_add(self.f)
    }

    #[doc(hidden)]
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.digest)?;
        put_u64(out, self.epoch);
        put_u64(out, self.q);
        put_u64(out, self.f);
        put_n(out, self.operators.len())?;
        for operator in &self.operators {
            put_b(out, operator)?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let digest: [u8; 48] = reader.k()?;
        let epoch = reader.u64()?;
        let q = reader.u64()?;
        let f = reader.u64()?;
        let count = reader.count(20)?;
        if count > 64 {
            return Err(malformed(reader.pos()));
        }
        let mut operators = BTreeSet::new();
        let mut previous = None;
        for _ in 0..count {
            let at = reader.pos();
            let operator: [u8; 16] = reader.d()?;
            if previous.is_some_and(|old| operator <= old) || !operators.insert(operator) {
                return Err(invalid(at));
            }
            previous = Some(operator);
        }
        let pin = Self {
            digest,
            epoch,
            q,
            f,
            operators,
        };
        if pin.valid() {
            Ok(pin)
        } else {
            Err(invalid(reader.pos()))
        }
    }
}

/// Exact publication subject for which a receipt may be issued.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessPublicationPin {
    /// Publication origin bytes.
    pub origin: Vec<u8>,
    /// Publication tree size bound by the note.
    pub tree_size: u64,
    /// Publication tree root bound by the note.
    pub tree_root: Vec<u8>,
    /// Strict per-head payload IDs required by policy, sorted and unique.
    pub strict_heads: Vec<TypedId>,
}

impl WitnessPublicationPin {
    #[doc(hidden)]
    pub fn valid(&self) -> bool {
        !self.origin.is_empty()
            && self.tree_size != 0
            && self.tree_root.len() == 32
            && self.strict_heads.len() <= MAX_WITNESS_STRICT_HEADS
            && self
                .strict_heads
                .windows(2)
                .all(|pair| pair.first() < pair.get(1))
    }

    #[doc(hidden)]
    pub fn subject_digest(&self) -> Result<[u8; 48], RecordError> {
        let mut bytes = Vec::new();
        self.encode(&mut bytes)?;
        Ok(sha384(&bytes))
    }

    #[doc(hidden)]
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.origin)?;
        put_u64(out, self.tree_size);
        put_b(out, &self.tree_root)?;
        put_n(out, self.strict_heads.len())?;
        for head in &self.strict_heads {
            put_typed_id(out, head)?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let origin = reader.b()?.bytes.to_vec();
        let tree_size = reader.u64()?;
        let tree_root = reader.b()?.bytes.to_vec();
        let count = reader.count(4)?;
        if count > MAX_WITNESS_STRICT_HEADS {
            return Err(malformed(reader.pos()));
        }
        let mut strict_heads = Vec::new();
        for _ in 0..count {
            strict_heads.push(read_typed_id(reader)?);
        }
        let pin = Self {
            origin,
            tree_size,
            tree_root,
            strict_heads,
        };
        if pin.valid() {
            Ok(pin)
        } else {
            Err(invalid(reader.pos()))
        }
    }
}

/// Canonical scoped witness request input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedWitnessRequest {
    /// Nonempty bounded idempotency identifier.
    pub request_id: Vec<u8>,
    /// Exact policy pin.
    pub policy: WitnessPolicyPin,
    /// Exact roster pin.
    pub roster: WitnessRosterPin,
    /// Exact publication subject.
    pub publication: WitnessPublicationPin,
}

impl HostedWitnessRequest {
    /// Validates and canonicalizes a request.
    pub fn validate(&self) -> Result<(), HostedWitnessError> {
        if self.request_id.is_empty() || self.request_id.len() > MAX_WITNESS_REQUEST_ID_BYTES {
            return Err(HostedWitnessError::MalformedInput("requestId"));
        }
        if !self.roster.valid() {
            return Err(HostedWitnessError::MalformedInput("roster"));
        }
        if !self.publication.valid() {
            return Err(HostedWitnessError::MalformedInput("publication"));
        }
        Ok(())
    }

    /// Canonical immutable request bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(REQUEST_TAG);
        put_u64(&mut out, 1);
        put_b(&mut out, &self.request_id)?;
        self.policy.encode(&mut out)?;
        self.roster.encode(&mut out)?;
        self.publication.encode(&mut out)?;
        Ok(out)
    }

    /// Canonical digest used by idempotency and conflict detection.
    pub fn digest(&self) -> Result<[u8; 48], HostedWitnessError> {
        Ok(sha384(
            &self
                .encode_vec()
                .map_err(HostedWitnessError::RequestCodec)?,
        ))
    }

    /// Decodes exact canonical immutable request bytes.
    pub fn decode_vec(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut reader = Reader::new(bytes);
        reader.tag(REQUEST_TAG)?;
        if reader.u64()? != 1 {
            return Err(invalid(0));
        }
        let request_id = reader.b()?.bytes.to_vec();
        let policy = WitnessPolicyPin::decode(&mut reader)?;
        let roster = WitnessRosterPin::decode(&mut reader)?;
        let publication = WitnessPublicationPin::decode(&mut reader)?;
        reader.finish()?;
        let request = Self {
            request_id,
            policy,
            roster,
            publication,
        };
        if request.validate().is_ok() {
            Ok(request)
        } else {
            Err(invalid(0))
        }
    }
}

/// Typed evidence that the current quorum links to one prior quorum.
///
/// The bytes must equal the exact previously stored receipt bytes. The typed
/// operator set is checked against that receipt's verified quorum; caller
/// supplied operator IDs and evidence bytes are never accepted on assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessChainLink {
    /// Previous publication tree size.
    pub previous_tree_size: u64,
    /// Previous publication tree root.
    pub previous_tree_root: Vec<u8>,
    /// Distinct operators in the previous quorum.
    pub previous_operators: BTreeSet<[u8; 16]>,
    /// Exact canonical bytes of the prior stored receipt.
    pub evidence: Vec<u8>,
}

/// Explicit bounded work policy for adapters driving witness submission and polling.
/// The reducer remains sans-I/O; callers must consume a budget before each attempt
/// or poll and honor the returned delay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessWorkBudget {
    deadline_ms: u64,
    last_now_ms: u64,
    submissions: u8,
    polls: u8,
}

impl WitnessWorkBudget {
    /// Starts one bounded work interval with an absolute deadline.
    pub fn new(now_ms: u64, deadline_ms: u64) -> Result<Self, HostedWitnessError> {
        if deadline_ms <= now_ms {
            return Err(HostedWitnessError::WorkBudgetExceeded("deadline"));
        }
        Ok(Self {
            deadline_ms,
            last_now_ms: now_ms,
            submissions: 0,
            polls: 0,
        })
    }

    /// Consumes one submit attempt and returns its capped exponential backoff.
    pub fn submission_attempt(&mut self, now_ms: u64) -> Result<u64, HostedWitnessError> {
        self.check_clock(now_ms)?;
        if self.submissions >= MAX_WITNESS_SUBMISSION_ATTEMPTS {
            return Err(HostedWitnessError::WorkBudgetExceeded("submissionAttempts"));
        }
        self.submissions = self.submissions.saturating_add(1);
        Ok(backoff_ms(self.submissions).min(self.deadline_ms.saturating_sub(now_ms)))
    }

    /// Consumes one response poll after checking the absolute deadline.
    pub fn poll(
        &mut self,
        now_ms: u64,
        observed_tree_size: u64,
        requested_tree_size: u64,
    ) -> Result<u64, HostedWitnessError> {
        self.check_clock(now_ms)?;
        if requested_tree_size.saturating_sub(observed_tree_size) > MAX_WITNESS_TREE_LAG {
            return Err(HostedWitnessError::WorkBudgetExceeded("treeLag"));
        }
        if self.polls >= MAX_WITNESS_POLL_ATTEMPTS {
            return Err(HostedWitnessError::WorkBudgetExceeded("pollAttempts"));
        }
        self.polls = self.polls.saturating_add(1);
        Ok(backoff_ms(self.polls).min(self.deadline_ms.saturating_sub(now_ms)))
    }

    fn check_clock(&mut self, now_ms: u64) -> Result<(), HostedWitnessError> {
        if now_ms < self.last_now_ms {
            return Err(HostedWitnessError::WorkBudgetExceeded(
                "clockMovedBackwards",
            ));
        }
        if now_ms >= self.deadline_ms {
            return Err(HostedWitnessError::WorkBudgetExceeded("deadline"));
        }
        self.last_now_ms = now_ms;
        Ok(())
    }
}

fn backoff_ms(attempt: u8) -> u64 {
    25u64
        .saturating_mul(
            1u64.checked_shl(u32::from(attempt.saturating_sub(1)))
                .unwrap_or(u64::MAX),
        )
        .min(MAX_WITNESS_BACKOFF_MS)
}

/// Exact replayable hosted witness receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedWitnessReceipt {
    /// Canonical request digest.
    pub request_digest: [u8; 48],
    /// Exact policy pin.
    pub policy: WitnessPolicyPin,
    /// Exact roster pin.
    pub roster: WitnessRosterPin,
    /// Exact publication pin.
    pub publication: WitnessPublicationPin,
    /// Distinct counted operators.
    pub operators: BTreeSet<[u8; 16]>,
    /// Exact signed publication note bytes.
    pub signed_note: Vec<u8>,
    /// Exact strict evidence items.
    pub strict_items: Vec<Vec<u8>>,
    /// Exact chain-link evidence bytes.
    pub chain_link_evidence: Vec<Vec<u8>>,
    /// Digest of the canonical receipt bytes.
    pub receipt_digest: [u8; 48],
}

impl HostedWitnessReceipt {
    #[doc(hidden)]
    pub fn encode_content(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.extend_from_slice(RECEIPT_TAG);
        put_u64(out, 1);
        put_b(out, &self.request_digest)?;
        self.policy.encode(out)?;
        self.roster.encode(out)?;
        self.publication.encode(out)?;
        put_n(out, self.operators.len())?;
        for operator in &self.operators {
            put_b(out, operator)?;
        }
        put_b(out, &self.signed_note)?;
        put_n(out, self.strict_items.len())?;
        for item in &self.strict_items {
            put_b(out, item)?;
        }
        put_n(out, self.chain_link_evidence.len())?;
        for item in &self.chain_link_evidence {
            put_b(out, item)?;
        }
        Ok(())
    }

    /// Canonical immutable receipt bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode_content(&mut out)?;
        Ok(out)
    }

    /// Builds a receipt whose digest field is derived from canonical content.
    pub fn seal(mut self) -> Result<Self, RecordError> {
        self.receipt_digest = [0u8; 48];
        self.receipt_digest = sha384(&self.encode_vec()?);
        Ok(self)
    }

    /// Decodes exact canonical immutable receipt bytes.
    pub fn decode_vec(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut reader = Reader::new(bytes);
        reader.tag(RECEIPT_TAG)?;
        if reader.u64()? != 1 {
            return Err(invalid(0));
        }
        let request_digest: [u8; 48] = reader.k()?;
        let policy = WitnessPolicyPin::decode(&mut reader)?;
        let roster = WitnessRosterPin::decode(&mut reader)?;
        let publication = WitnessPublicationPin::decode(&mut reader)?;
        let operator_count = reader.count(20)?;
        if operator_count > 64 {
            return Err(malformed(reader.pos()));
        }
        let mut operators = BTreeSet::new();
        let mut previous_operator = None;
        for _ in 0..operator_count {
            let at = reader.pos();
            let operator: [u8; 16] = reader.d()?;
            if previous_operator.is_some_and(|previous| operator <= previous)
                || !operators.insert(operator)
            {
                return Err(invalid(at));
            }
            previous_operator = Some(operator);
        }
        let signed_note = reader.b()?.bytes.to_vec();
        let strict_count = reader.count(4)?;
        if strict_count > 1024 {
            return Err(malformed(reader.pos()));
        }
        let mut strict_items = Vec::new();
        for _ in 0..strict_count {
            strict_items.push(reader.b()?.bytes.to_vec());
        }
        let chain_count = reader.count(4)?;
        if chain_count > MAX_WITNESS_CHAIN_LINKS {
            return Err(malformed(reader.pos()));
        }
        let mut chain_link_evidence = Vec::new();
        for _ in 0..chain_count {
            chain_link_evidence.push(reader.b()?.bytes.to_vec());
        }
        reader.finish()?;
        let mut receipt = Self {
            request_digest,
            policy,
            roster,
            publication,
            operators,
            signed_note,
            strict_items,
            chain_link_evidence,
            receipt_digest: [0u8; 48],
        };
        receipt = receipt.seal()?;
        Ok(receipt)
    }
}

/// Witness mutation outcome using hosted outcome vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedWitnessOutcome {
    /// A new bounded pending request was accepted and made durable.
    AcceptedPending {
        /// Canonical request digest.
        request_digest: [u8; 48],
        /// Number of incomplete requests including this one.
        outstanding: usize,
    },
    /// A receipt was newly issued after durable evidence and state.
    AcceptedReceipt(Box<HostedWitnessReceipt>),
    /// Exact retry of a still incomplete request; no mutation occurred.
    InertPending {
        /// Canonical request digest.
        request_digest: [u8; 48],
    },
    /// Exact retry of a completed request; the first receipt bytes are returned.
    InertRetry(Box<HostedWitnessReceipt>),
    /// Same request ID or same publication subject with different bytes.
    Conflict(&'static str),
    /// Bounded work cannot be accepted now; includes the required next action.
    Incomplete {
        /// Missing condition or exhausted budget.
        condition: &'static str,
        /// Bounded next action.
        next_action: &'static str,
    },
}

/// Scoped reconciliation result used after a lost response or restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedWitnessReconciliation {
    /// No durable request exists for this scoped request ID.
    Absent,
    /// Request is pending. `receipt_present` says whether a durable immutable
    /// receipt already exists and may be recovered by exact retry.
    Pending {
        /// Whether immutable receipt bytes are present and exact.
        receipt_present: bool,
    },
    /// Completed state and exact receipt bytes are durable.
    Complete(Box<HostedWitnessReceipt>),
    /// Durable bytes conflict with their scoped pins or canonical digest.
    Conflicting(&'static str),
}

/// Why hosted witness coordination failed or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedWitnessError {
    /// Caller input is malformed before allocation.
    MalformedInput(&'static str),
    /// Request bytes are not canonical.
    RequestCodec(RecordError),
    /// State bytes are not canonical.
    StateCodec(RecordError),
    /// Receipt bytes are not canonical.
    ReceiptCodec(RecordError),
    /// The typed quorum report does not bind the exact request.
    ReportMismatch(&'static str),
    /// Distinct-operator quorum is insufficient.
    QuorumInsufficient {
        /// Required distinct operators.
        required: u64,
        /// Seen distinct operators.
        seen: u64,
    },
    /// Required strict-head evidence is absent or mismatched.
    StrictHeadMissing,
    /// Chain evidence is absent, discontinuous or has insufficient intersection.
    ChainInsufficient(&'static str),
    /// Immutable evidence occupied by different bytes.
    ForkHaltEvidence,
    /// Stored state violates a semantic invariant.
    InvalidState(&'static str),
    /// A bounded adapter attempt, poll, deadline, or lag allowance was exhausted.
    WorkBudgetExceeded(&'static str),
    /// Compare-and-publish precondition was lost.
    PublishConflict(StorageFailure),
    /// Storage failed; the mutation result is indeterminate until reconciliation.
    Storage(StorageFailure),
}

impl HostedWitnessError {
    /// Stable machine-readable refusal or failure code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_HOSTED_WITNESS_INPUT",
            Self::RequestCodec(error) | Self::StateCodec(error) | Self::ReceiptCodec(error) => {
                error.kind.code()
            }
            Self::ReportMismatch(field) => match field {
                &"strictHeads" => "ERR_PCC_WITNESS_MISMATCH",
                _ => "ERR_HOSTED_WITNESS_MISMATCH",
            },
            Self::QuorumInsufficient { .. } => "ERR_PCC_WITNESS_QUORUM_INSUFFICIENT",
            Self::StrictHeadMissing => "ERR_PCC_WITNESS_MISMATCH",
            Self::ChainInsufficient(_) => "ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT",
            Self::ForkHaltEvidence => "ERR_HOSTED_WITNESS_FORK_HALT_EVIDENCE",
            Self::InvalidState(_) => "ERR_HOSTED_WITNESS_STATE",
            Self::WorkBudgetExceeded(_) => "ERR_HOSTED_WITNESS_BUDGET",
            Self::PublishConflict(error) | Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for HostedWitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl Error for HostedWitnessError {}
