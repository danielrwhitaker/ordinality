//! Bounded nonauthoritative prepare and conditional CAS inputs (task 3.6).
//!
//! The prepare lane runs only after the shared verifier, hard authorization,
//! quota reservation, unpublished-work reservation, stop-priority and immutable
//! request-index lanes have accepted their own inputs. It never treats a client
//! base claim, a signature, or a quota/usage identifier as proof by itself. The
//! caller supplies the server-replayed base and the exact durable reservation
//! objects produced by those lanes.
//!
//! This module performs one bounded durable operation: it stores the exact
//! server-replayed candidate bytes as a verified immutable CAS object. It does
//! not install a group, advance an HWM, acknowledge a client request, or record
//! durable success. Its output is instead the complete conditional input set a
//! later fenced install must use: the actual prior head and its compare-and-
//! publish token, the old HWM and deny generation, the policy generation, the
//! exact quota reservation generation and the exact unpublished-work usage
//! generation. Losing any of those comparisons is a fresh precondition failure,
//! never a silent rebase.
//!
//! `IfMatch` is the typed, already-decoded strong precondition represented by
//! the HTTP adapter. This sans-I/O core does not parse header bytes. An exact
//! stale precondition is [`PrepareError::PreconditionFailed`], whose stable
//! adapter mapping is HTTP 412.

use std::error::Error;
use std::fmt;

use crate::stop_priority::OrdinaryInstallFence;
use pqvcs_server_foundation::storage::{PublishMode, StorageFs, StorageObjectMetadata};
use pqvcs_server_ops::cas::{CasError, CasNonce, CasReference, CasStore, ObjectHasher};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_server_ops::group_boundary::{Hwm, StorageRole, Tuple};
use pqvcs_server_ops::quota::{QuotaGenerations, QuotaScope, Reservation, ReservationId};
use pqvcs_server_ops::unpublished_work::{
    ObligationId, ObligationInput, ObligationKind, WorkReservation,
};

/// HTTP status an adapter must return for a stale exact precondition.
pub const PRECONDITION_FAILED_HTTP_STATUS: u16 = 412;
/// Maximum native head-entry ID width accepted by this seam.
pub const MAX_HEAD_ENTRY_BYTES: usize = 64;
/// Default maximum canonical candidate bytes stored in CAS.
pub const DEFAULT_PREPARE_MAX_CANDIDATE_BYTES: usize = 16_777_216;
/// Default maximum dependent lineages carried into the ordinary install fence.
pub const DEFAULT_PREPARE_MAX_DEPENDENT_LINEAGES: usize = 256;

fn malformed(field: &'static str) -> PrepareError {
    PrepareError::MalformedInput(field)
}

fn native_hash_bytes(native: NativeHash, bytes: &[u8]) -> Vec<u8> {
    match native {
        NativeHash::Sha384 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, bytes),
        NativeHash::Sha512 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, bytes),
    }
    .as_ref()
    .to_vec()
}

/// Byte and count bounds enforced before storage is dispatched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrepareLimits {
    max_candidate_bytes: usize,
    max_dependent_lineages: usize,
}

impl PrepareLimits {
    /// Constructs nonzero limits.
    pub fn new(
        max_candidate_bytes: usize,
        max_dependent_lineages: usize,
    ) -> Result<Self, PrepareError> {
        if max_candidate_bytes == 0 || max_dependent_lineages == 0 {
            Err(PrepareError::BoundsExceeded)
        } else {
            Ok(Self {
                max_candidate_bytes,
                max_dependent_lineages,
            })
        }
    }

    /// Conservative interface defaults; deployments still need their own sizing.
    pub const fn interface_default() -> Self {
        Self {
            max_candidate_bytes: DEFAULT_PREPARE_MAX_CANDIDATE_BYTES,
            max_dependent_lineages: DEFAULT_PREPARE_MAX_DEPENDENT_LINEAGES,
        }
    }

    /// Maximum candidate bytes.
    pub const fn max_candidate_bytes(self) -> usize {
        self.max_candidate_bytes
    }

    /// Maximum dependent lineage count.
    pub const fn max_dependent_lineages(self) -> usize {
        self.max_dependent_lineages
    }
}

impl Default for PrepareLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Repository head position used by the replayed candidate.
///
/// Index zero with an empty entry ID is the genesis position. Index zero with a
/// native-width entry ID is the first real entry, matching the action base
/// encoding. Every non-genesis position carries a native-width entry ID. The
/// width is validated against
/// the request's native hash algorithm; the type itself stores only the exact
/// position bytes so equality cannot be width-ambiguous inside one request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HeadPosition {
    /// Zero-based repository entry index.
    pub index: u64,
    /// Entry ID at `index`, empty exactly at genesis.
    pub entry_id: Vec<u8>,
}

impl HeadPosition {
    /// Constructs a syntactically valid head position for `native`.
    pub fn new(index: u64, entry_id: Vec<u8>, native: NativeHash) -> Result<Self, PrepareError> {
        let position = Self { index, entry_id };
        if valid_position(&position, native) {
            Ok(position)
        } else {
            Err(malformed("headPosition"))
        }
    }

    /// Genesis position for `native` is independent of hash width.
    pub const fn genesis() -> Self {
        Self {
            index: 0,
            entry_id: Vec::new(),
        }
    }
}

fn valid_position(position: &HeadPosition, native: NativeHash) -> bool {
    if position.entry_id.is_empty() {
        position.index == 0
    } else {
        position.entry_id.len() == native.width() && position.entry_id.len() <= MAX_HEAD_ENTRY_BYTES
    }
}

fn valid_hwm(tuple: &Tuple, role: StorageRole, native: NativeHash) -> bool {
    Hwm {
        tuple: tuple.clone(),
    }
    .encode(role, native)
    .is_ok()
}

/// Typed exact strong precondition decoded from HTTP `If-Match` equivalents.
///
/// There is deliberately no wildcard or weak-comparison representation. The
/// head, deny generation and policy generation are all required so an adapter
/// cannot accidentally widen the comparison while translating the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfMatch {
    /// Repository head the client means to update.
    pub expected_head: HeadPosition,
    /// Deny generation the client observed.
    pub deny_generation: u64,
    /// Policy generation the client observed.
    pub policy_generation: u64,
}

/// Fresh pre-state sampled by the scheduler under its serialization point.
///
/// `head_metadata` is the generation/fence token of the single compare-and-
/// published head or lease object whose replacement serializes installation.
/// It is not derived from the semantic head bytes and is therefore carried in
/// addition to `head` and `hwm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparePrestate {
    /// Actual current repository head, not a client-supplied base claim.
    pub head: HeadPosition,
    /// Current ordinary journal/HWM tuple.
    pub hwm: Tuple,
    /// Current CAS metadata of the serialized head/lease object.
    pub head_metadata: StorageObjectMetadata,
    /// Installed deny-entry count (next zero-based fence).
    pub deny_generation: u64,
    /// Current signed-policy generation.
    pub policy_generation: u64,
    /// Current distinct account/tenant budget generations under the same serialization point.
    pub quota_generations: QuotaGenerations,
}

/// Exact prepare input. Every fact is server-derived at the same logical
/// pre-state; none of it is a client assertion of authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareInput {
    /// Admission scope shared with quota accounting.
    pub scope: QuotaScope,
    /// Exact canonical candidate bytes after server-side replay and admission.
    pub candidate_bytes: Vec<u8>,
    /// Base position actually recomputed by the server replay.
    pub replayed_base: HeadPosition,
    /// Exact client precondition in typed form.
    pub if_match: IfMatch,
    /// Fresh scheduler pre-state.
    pub prestate: PreparePrestate,
    /// CAS staging nonce unique to this prepare attempt or exact retry.
    pub nonce: CasNonce,
    /// Durable quota reservation returned by task 3.13.
    pub quota_reservation: Reservation,
    /// Complete unpublished-work input accepted by task 3.18.
    pub usage_input: ObligationInput,
    /// Durable unpublished-work reservation returned for `usage_input`.
    pub usage_reservation: WorkReservation,
    /// Sorted unique lineages whose live stop state this land depends on.
    pub dependent_lineages: Vec<[u8; 16]>,
    /// Native hash algorithm of the repository log.
    pub native: NativeHash,
    /// Native storage role/header generation of the repository journal.
    pub storage_role: StorageRole,
}

/// Which exact precondition dimension was stale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreconditionDimension {
    /// Semantic repository head position.
    ExpectedHead,
    /// Compare-and-publish generation/fence of the serialized head object.
    HeadObject,
    /// Installed deny generation.
    DenyGeneration,
    /// Signed-policy generation.
    PolicyGeneration,
    /// Joint ordinary HWM/deny fence.
    Hwm,
    /// Delegating-account quota generation.
    AccountQuotaGeneration,
    /// Tenant/organization quota generation.
    TenantQuotaGeneration,
}

impl PreconditionDimension {
    /// Stable machine-readable dimension name.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ExpectedHead => "expectedHead",
            Self::HeadObject => "headObject",
            Self::DenyGeneration => "denyGeneration",
            Self::PolicyGeneration => "policyGeneration",
            Self::Hwm => "hwm",
            Self::AccountQuotaGeneration => "accountQuotaGeneration",
            Self::TenantQuotaGeneration => "tenantQuotaGeneration",
        }
    }
}

/// Exact errors produced by prepare. A pre-storage validation error mutates no
/// durable state; a CAS error returns no prepared candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareError {
    /// Input shape or ordering is invalid before storage dispatch.
    MalformedInput(&'static str),
    /// A configured byte/count bound would be exceeded.
    BoundsExceeded,
    /// Server replay did not recompute the actual current prior head.
    NotOnActualHead,
    /// Exact conditional input is stale; adapters map this to HTTP 412.
    PreconditionFailed(PreconditionDimension),
    /// Quota reservation evidence does not belong to this prepare scope.
    QuotaEvidenceMismatch(&'static str),
    /// Unpublished-work input and reservation evidence do not correspond.
    UsageEvidenceMismatch(&'static str),
    /// Immutable candidate staging/publication/verification failed.
    Cas(CasError),
}

impl PrepareError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_PREPARE_MALFORMED_INPUT",
            Self::BoundsExceeded => "ERR_PREPARE_BOUND_EXCEEDED",
            Self::NotOnActualHead => "ERR_PREPARE_NOT_ON_ACTUAL_HEAD",
            Self::PreconditionFailed(_) => "ERR_PRECONDITION_FAILED",
            Self::QuotaEvidenceMismatch(_) => "ERR_PREPARE_QUOTA_EVIDENCE_MISMATCH",
            Self::UsageEvidenceMismatch(_) => "ERR_PREPARE_USAGE_EVIDENCE_MISMATCH",
            Self::Cas(error) => error.code(),
        }
    }

    /// HTTP status for the adapter mapping, when one is fixed by this seam.
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::PreconditionFailed(_) => Some(PRECONDITION_FAILED_HTTP_STATUS),
            _ => None,
        }
    }
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(field) => write!(f, "{}:{field}", self.code()),
            Self::PreconditionFailed(dimension) => {
                write!(f, "{}:{}", self.code(), dimension.code())
            }
            Self::QuotaEvidenceMismatch(field) => write!(f, "{}:{field}", self.code()),
            Self::UsageEvidenceMismatch(field) => write!(f, "{}:{field}", self.code()),
            Self::Cas(error) => write!(f, "{error}"),
            _ => f.write_str(self.code()),
        }
    }
}

impl Error for PrepareError {}

impl From<CasError> for PrepareError {
    fn from(value: CasError) -> Self {
        Self::Cas(value)
    }
}

/// Exact quota condition carried into fenced install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct QuotaCondition {
    /// Durable reservation identifier.
    pub reservation: ReservationId,
    /// Generation supplied when that reservation was fenced.
    pub generation: u64,
    /// Distinct account/tenant budget generations captured for final CAS recheck.
    pub generations: QuotaGenerations,
}

/// Exact unpublished-work usage condition carried into fenced install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UsageCondition {
    /// Durable obligation identifier.
    pub obligation: ObligationId,
    /// Caller-controlled generation in the reserve record.
    pub generation: u64,
    /// Append-only reserve-ledger sequence proving reservation order.
    pub sequence: u64,
}

/// Conditional inputs produced by prepare for the later fenced install owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalCasInputs {
    #[doc(hidden)]
    pub expected_head: HeadPosition,
    #[doc(hidden)]
    pub old_hwm: Tuple,
    #[doc(hidden)]
    pub head_object: StorageObjectMetadata,
    #[doc(hidden)]
    pub deny_generation: u64,
    #[doc(hidden)]
    pub policy_generation: u64,
    #[doc(hidden)]
    pub quota: QuotaCondition,
    #[doc(hidden)]
    pub usage: UsageCondition,
    #[doc(hidden)]
    pub dependent_lineages: Vec<[u8; 16]>,
}

impl ConditionalCasInputs {
    /// Actual prior head the candidate was replayed against.
    pub const fn expected_head(&self) -> &HeadPosition {
        &self.expected_head
    }

    /// HWM tuple at prepare time.
    pub const fn old_hwm(&self) -> &Tuple {
        &self.old_hwm
    }

    /// Generation/fence token of the serialized head object at prepare time.
    pub const fn head_object(&self) -> StorageObjectMetadata {
        self.head_object
    }

    /// Deny generation at prepare time.
    pub const fn deny_generation(&self) -> u64 {
        self.deny_generation
    }

    /// Policy generation at prepare time.
    pub const fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    /// Exact quota reservation condition.
    pub const fn quota(&self) -> QuotaCondition {
        self.quota
    }

    /// Exact unpublished-work usage condition.
    pub const fn usage(&self) -> UsageCondition {
        self.usage
    }

    /// Sorted unique dependent lineages carried into stop-priority checking.
    pub fn dependent_lineages(&self) -> &[[u8; 16]] {
        &self.dependent_lineages
    }

    /// Mandatory compare mode for replacing the serialized head object.
    ///
    /// The returned mode is always `ReplaceExpected`; prepare offers no
    /// unconditioned or no-replace installation mode for an existing head.
    pub const fn head_publish_mode(&self) -> PublishMode {
        PublishMode::ReplaceExpected {
            generation: self.head_object.generation,
            fence: self.head_object.fence,
        }
    }

    /// Stop-priority fence facts captured at prepare time.
    pub fn ordinary_install_fence(&self) -> OrdinaryInstallFence {
        OrdinaryInstallFence {
            old_hwm: self.old_hwm.clone(),
            deny_generation: self.deny_generation,
            dependent_lineages: self.dependent_lineages.clone(),
        }
    }

    /// Revalidates the semantic and CAS pre-state immediately before install.
    ///
    /// This comparison is intentionally exact and includes the head object's
    /// generation/fence pair. A mismatch is a precondition failure and must
    /// abort installation rather than rebase the prepared candidate.
    pub fn validate_install_prestate(&self, current: &PreparePrestate) -> Result<(), PrepareError> {
        if current.head != self.expected_head {
            return Err(PrepareError::PreconditionFailed(
                PreconditionDimension::ExpectedHead,
            ));
        }
        if current.hwm != self.old_hwm {
            return Err(PrepareError::PreconditionFailed(PreconditionDimension::Hwm));
        }
        if current.head_metadata != self.head_object {
            return Err(PrepareError::PreconditionFailed(
                PreconditionDimension::HeadObject,
            ));
        }
        if current.deny_generation != self.deny_generation {
            return Err(PrepareError::PreconditionFailed(
                PreconditionDimension::DenyGeneration,
            ));
        }
        if current.policy_generation != self.policy_generation {
            return Err(PrepareError::PreconditionFailed(
                PreconditionDimension::PolicyGeneration,
            ));
        }
        if current.quota_generations.account != self.quota.generations.account {
            return Err(PrepareError::PreconditionFailed(
                PreconditionDimension::AccountQuotaGeneration,
            ));
        }
        if current.quota_generations.tenant != self.quota.generations.tenant {
            return Err(PrepareError::PreconditionFailed(
                PreconditionDimension::TenantQuotaGeneration,
            ));
        }
        Ok(())
    }
}

/// Immutable candidate plus its conditional install inputs.
///
/// This value is evidence only. It is not a durable success state and must not
/// be exposed as one; success exists only after the independent fenced install
/// and finalization lanes complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedCandidate {
    candidate: CasReference,
    candidate_native_digest: Vec<u8>,
    conditional: ConditionalCasInputs,
}

impl PreparedCandidate {
    /// Verified immutable candidate object reference.
    pub const fn candidate(&self) -> &CasReference {
        &self.candidate
    }

    /// Native journal hash of the exact canonical candidate bytes.
    pub fn candidate_native_digest(&self) -> &[u8] {
        &self.candidate_native_digest
    }

    /// Complete conditional install inputs.
    pub const fn conditional_inputs(&self) -> &ConditionalCasInputs {
        &self.conditional
    }

    /// Actual prior head the immutable candidate was prepared on.
    pub const fn expected_head(&self) -> &HeadPosition {
        self.conditional.expected_head()
    }

    /// Whether this object is durable success evidence. It never is.
    pub const fn is_durable_success(&self) -> bool {
        false
    }
}

/// Bounded scheduler prepare lane over a durable CAS.
#[derive(Debug, Clone)]
pub struct PrepareScheduler<S, H> {
    cas: CasStore<S, H>,
    limits: PrepareLimits,
}

impl<S, H> PrepareScheduler<S, H> {
    /// Creates a prepare lane with conservative interface limits.
    pub fn new(storage: S, hasher: H) -> Self {
        Self::with_limits(storage, hasher, PrepareLimits::interface_default())
    }

    /// Creates a prepare lane with explicit limits.
    pub fn with_limits(storage: S, hasher: H, limits: PrepareLimits) -> Self {
        Self {
            cas: CasStore::new(storage, hasher),
            limits,
        }
    }

    /// Configured limits.
    pub const fn limits(&self) -> PrepareLimits {
        self.limits
    }

    /// Borrows the underlying CAS store.
    pub const fn cas(&self) -> &CasStore<S, H> {
        &self.cas
    }

    /// Mutably borrows the underlying CAS store.
    pub fn cas_mut(&mut self) -> &mut CasStore<S, H> {
        &mut self.cas
    }
}

impl<S: StorageFs, H: ObjectHasher> PrepareScheduler<S, H> {
    /// Validates exact preconditions and stores the canonical candidate as an
    /// immutable CAS object. No success state is written here.
    pub fn prepare(&mut self, input: &PrepareInput) -> Result<PreparedCandidate, PrepareError> {
        validate_prepare_input(input, self.limits)?;
        let candidate = self.cas.put(&input.candidate_bytes, input.nonce)?;
        let candidate_native_digest = native_hash_bytes(input.native, &input.candidate_bytes);
        let conditional = ConditionalCasInputs {
            expected_head: input.prestate.head.clone(),
            old_hwm: input.prestate.hwm.clone(),
            head_object: input.prestate.head_metadata,
            deny_generation: input.prestate.deny_generation,
            policy_generation: input.prestate.policy_generation,
            quota: QuotaCondition {
                reservation: input.quota_reservation.id(),
                generation: input.quota_reservation.generation(),
                generations: input.prestate.quota_generations,
            },
            usage: UsageCondition {
                obligation: input.usage_input.id,
                generation: input.usage_input.generation,
                sequence: input.usage_reservation.sequence,
            },
            dependent_lineages: input.dependent_lineages.clone(),
        };
        Ok(PreparedCandidate {
            candidate,
            candidate_native_digest,
            conditional,
        })
    }
}

fn validate_prepare_input(input: &PrepareInput, limits: PrepareLimits) -> Result<(), PrepareError> {
    if input.candidate_bytes.is_empty() {
        return Err(malformed("candidateBytes"));
    }
    if input.candidate_bytes.len() > limits.max_candidate_bytes()
        || input.dependent_lineages.len() > limits.max_dependent_lineages()
    {
        return Err(PrepareError::BoundsExceeded);
    }
    for (field, position) in [
        ("replayedBase", &input.replayed_base),
        ("prestate.head", &input.prestate.head),
        ("ifMatch.expectedHead", &input.if_match.expected_head),
    ] {
        if !valid_position(position, input.native) {
            return Err(malformed(field));
        }
    }
    if input.replayed_base != input.prestate.head {
        return Err(PrepareError::NotOnActualHead);
    }
    if input.if_match.expected_head != input.prestate.head {
        return Err(PrepareError::PreconditionFailed(
            PreconditionDimension::ExpectedHead,
        ));
    }
    if input.if_match.deny_generation != input.prestate.deny_generation {
        return Err(PrepareError::PreconditionFailed(
            PreconditionDimension::DenyGeneration,
        ));
    }
    if input.if_match.policy_generation != input.prestate.policy_generation {
        return Err(PrepareError::PreconditionFailed(
            PreconditionDimension::PolicyGeneration,
        ));
    }
    if !valid_hwm(&input.prestate.hwm, input.storage_role, input.native) {
        return Err(malformed("prestate.hwm"));
    }
    validate_sorted_lineages(&input.dependent_lineages)?;
    validate_quota_evidence(input)?;
    validate_usage_evidence(input)?;
    Ok(())
}

#[doc(hidden)]
pub fn validate_sorted_lineages(lineages: &[[u8; 16]]) -> Result<(), PrepareError> {
    let mut previous = None;
    for lineage in lineages {
        if previous.is_some_and(|prior| prior >= *lineage) {
            return Err(malformed("dependentLineages"));
        }
        previous = Some(*lineage);
    }
    Ok(())
}

fn validate_quota_evidence(input: &PrepareInput) -> Result<(), PrepareError> {
    let reservation = &input.quota_reservation;
    if reservation.scope() != &input.scope {
        return Err(PrepareError::QuotaEvidenceMismatch("scope"));
    }
    if reservation.generations() != input.prestate.quota_generations {
        return Err(PrepareError::QuotaEvidenceMismatch("generations"));
    }
    Ok(())
}

fn validate_usage_evidence(input: &PrepareInput) -> Result<(), PrepareError> {
    let usage = &input.usage_input;
    if usage.id != input.usage_reservation.id {
        return Err(PrepareError::UsageEvidenceMismatch("obligation"));
    }
    if usage.kind != ObligationKind::OrdinaryGroup
        || input.usage_reservation.kind != ObligationKind::OrdinaryGroup
    {
        return Err(PrepareError::UsageEvidenceMismatch("kind"));
    }
    if usage.domain != input.scope.domain() || usage.account != input.scope.account() {
        return Err(PrepareError::UsageEvidenceMismatch("scope"));
    }
    if input.usage_reservation.domain != input.scope.domain()
        || input.usage_reservation.account != input.scope.account()
    {
        return Err(PrepareError::UsageEvidenceMismatch("durableScope"));
    }
    if input.usage_reservation.direct != usage.direct
        || input.usage_reservation.headroom != usage.headroom
    {
        return Err(PrepareError::UsageEvidenceMismatch("charge"));
    }
    Ok(())
}
