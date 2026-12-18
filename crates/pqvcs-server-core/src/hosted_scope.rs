//! Scoped hosted enrollment, authorization and retry isolation (M6 task 1.1).
//!
//! This module is the sans-I/O control-plane reducer for the M6 pilot. Its
//! caller supplies an already authenticated principal, an exact hosted scope
//! and explicit operation input. Authorization is evaluated before object
//! lookup or mutation on every call, including exact idempotent retries and
//! export downloads. Cross-team, wrong-repository and revoked-role requests all
//! return the same metadata-free [`HostOutcome::DenyScope`].
//!
//! Mutation results are keyed by `(scope, operation, request ID)` and by the
//! digest of the exact canonical mutation input. An exact retry selects the
//! stored first outcome and performs no additional mutation; the same request
//! ID with different bytes is a conflict. Enrollment request IDs additionally
//! cannot be rebound to altered enrollment scope bytes for the same team and
//! repository.
//!
//! The reducer keeps deterministic state in memory so simulation can test the
//! complete ordering contract without network or filesystem dependencies. A
//! hosted adapter remains responsible for durable storage, transport
//! authentication, quotas and service availability. It must not use the state
//! inspection helpers as unauthenticated responses.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;

use crate::change_proof::canonical_policy_digest;
use crate::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedPolicyPin, HostedScope, RetentionTerms,
    TransferKind,
};
use crate::rec_codec::{put_b, put_n, put_u64, RecordError};

/// Maximum bytes in one client-selected idempotency request identifier.
pub const MAX_HOSTED_REQUEST_ID_BYTES: usize = 128;
/// Maximum bytes in one evidence or proof label.
pub const MAX_HOSTED_LABEL_BYTES: usize = 1024;
/// Maximum bytes in a control-plane mutation body.
pub const MAX_HOSTED_CONTROL_BYTES: usize = 1_048_576;
/// Maximum bytes in one retained evidence object.
pub const MAX_HOSTED_EVIDENCE_BYTES: usize = 16_777_216;
/// Maximum bytes in one immutable export artifact.
pub const MAX_HOSTED_EXPORT_BYTES: usize = 67_108_864;
/// Maximum labels in one export selection.
pub const MAX_EXPORT_LABELS: usize = 1024;

const MUTATION_TAG: &[u8] = b"pqvcs/hosted-scope/mutation/v1\0";
const EXPORT_TAG: &[u8] = b"pqvcs/hosted-scope/export/v1\0";

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn sha384_parts(parts: &[&[u8]]) -> [u8; 48] {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(part);
    }
    sha384(&bytes)
}

/// A bounded client-selected mutation request identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedRequestId(Vec<u8>);

impl HostedRequestId {
    /// Constructs a nonempty request identifier within the fixture bound.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, HostedScopeError> {
        let bytes = bytes.into();
        if bytes.is_empty() || bytes.len() > MAX_HOSTED_REQUEST_ID_BYTES {
            Err(HostedScopeError::MalformedInput("request identifier"))
        } else {
            Ok(Self(bytes))
        }
    }

    /// Borrows the identifier bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// An authenticated caller identity supplied by the transport adapter.
///
/// `team_id` is derived from authenticated enrollment credentials, never from
/// the object identifier being read or written. An unenrolled verifier has no
/// team and therefore no hosted grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedCaller {
    /// Authenticated team membership, if any.
    pub team_id: Option<[u8; 16]>,
    /// Opaque authenticated principal identifier.
    pub principal_id: [u8; 16],
}

impl HostedCaller {
    /// Constructs a caller enrolled in `team_id`.
    pub const fn enrolled(team_id: [u8; 16], principal_id: [u8; 16]) -> Self {
        Self {
            team_id: Some(team_id),
            principal_id,
        }
    }

    /// Constructs a caller with no hosted enrollment.
    pub const fn unenrolled(principal_id: [u8; 16]) -> Self {
        Self {
            team_id: None,
            principal_id,
        }
    }
}

/// Hosted operation classes whose grants are independently checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedOperation {
    /// Initial repository enrollment.
    Enroll,
    /// Read active policy evidence.
    ReadPolicy,
    /// Publish a policy release.
    PublishPolicy,
    /// Submit a witness-operation request.
    SubmitWitness,
    /// Write selected evidence.
    WriteEvidence,
    /// Read retained evidence.
    ReadEvidence,
    /// Create, retry or download an evidence export.
    ExportEvidence,
    /// Read or update review projection state.
    Review,
    /// Change retention terms.
    ChangeRetention,
    /// Read scoped audit metadata.
    ReadAudit,
    /// Revoke one grant from a principal.
    RevokeGrant,
}

impl HostedOperation {
    const fn code(self) -> u64 {
        match self {
            Self::Enroll => 1,
            Self::ReadPolicy => 2,
            Self::PublishPolicy => 3,
            Self::SubmitWitness => 4,
            Self::WriteEvidence => 5,
            Self::ReadEvidence => 6,
            Self::ExportEvidence => 7,
            Self::Review => 8,
            Self::ChangeRetention => 9,
            Self::ReadAudit => 10,
            Self::RevokeGrant => 11,
        }
    }

    const fn required_grant(self) -> Option<HostedGrant> {
        match self {
            Self::Enroll => None,
            Self::ReadPolicy => Some(HostedGrant::EnrolledReader),
            Self::PublishPolicy => Some(HostedGrant::PolicyPublisher),
            Self::SubmitWitness => Some(HostedGrant::WitnessSubmitter),
            Self::WriteEvidence => Some(HostedGrant::EvidenceWriter),
            Self::ReadEvidence => Some(HostedGrant::EvidenceReader),
            Self::ExportEvidence => Some(HostedGrant::Exporter),
            Self::Review => Some(HostedGrant::Reviewer),
            Self::ChangeRetention => Some(HostedGrant::RetentionAdministrator),
            Self::ReadAudit => Some(HostedGrant::AuditReader),
            Self::RevokeGrant => Some(HostedGrant::RetentionAdministrator),
        }
    }

    /// Stable diagnostic name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::ReadPolicy => "read-policy",
            Self::PublishPolicy => "publish-policy",
            Self::SubmitWitness => "submit-witness",
            Self::WriteEvidence => "write-evidence",
            Self::ReadEvidence => "read-evidence",
            Self::ExportEvidence => "export-evidence",
            Self::Review => "review",
            Self::ChangeRetention => "change-retention",
            Self::ReadAudit => "read-audit",
            Self::RevokeGrant => "revoke-grant",
        }
    }
}

/// Exact outcome tokens used by the hosted fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostOutcome<T> {
    /// The operation completed or the object was read.
    Accepted(T),
    /// An exact retry recovered the first outcome without duplicating effects.
    InertRetry(T),
    /// The idempotency key or scoped subject was rebound to different bytes.
    Conflict,
    /// Authorization failed before lookup. This variant intentionally carries no metadata.
    DenyScope,
    /// Required proof or object state is missing inside an authorized scope.
    Incomplete,
    /// The requested result cannot yet be classified.
    Indeterminate,
    /// The service dependency needed for the operation is unavailable.
    Unavailable,
    /// The requested object is outside its retention or export window.
    RetentionExpired,
}

impl<T> HostOutcome<T> {
    /// Stable fixture token.
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Accepted(_) => "host-accepted",
            Self::InertRetry(_) => "host-inert-retry",
            Self::Conflict => "host-conflict",
            Self::DenyScope => "host-deny-scope",
            Self::Incomplete => "host-incomplete",
            Self::Indeterminate => "host-indeterminate",
            Self::Unavailable => "host-unavailable",
            Self::RetentionExpired => "host-retention-expired",
        }
    }

    /// Whether this is the uniform scope denial.
    pub const fn is_deny_scope(&self) -> bool {
        matches!(self, Self::DenyScope)
    }
}

/// Receipt for one accepted mutation. It carries digests and revisions, not raw payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationReceipt {
    /// Mutation operation.
    pub operation: HostedOperation,
    /// Digest of the scoped object or enrollment mutation.
    pub object_digest: [u8; 48],
    /// Durable scoped revision selected by the mutation.
    pub revision: u64,
    /// Fixed-width scoped object identifier when the operation creates one.
    pub object_id: Option<[u8; 16]>,
}

/// Receipt for an accepted enrollment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentReceipt {
    /// Digest of the exact approved enrollment preview.
    pub preview_digest: [u8; 48],
    /// Enrollment revision. Initial enrollment is revision 1.
    pub revision: u64,
}

/// Typed facts of one signed policy release scoped by exact repository identity.
///
/// The transport adapter supplies these fields only after authenticating the
/// caller and verifying the signature over `bytes`. This reducer does not treat
/// hosted possession of the bytes as evidence: it binds the authenticated signer
/// to the enrollment-pinned publisher, recomputes the canonical policy digest,
/// stores immutable release bytes and advances the active pin only when the
/// predecessor-chain comparison wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPolicyRelease {
    /// Exact scope to which these bytes belong.
    pub scope: HostedScope,
    /// Team ID carried by the signed release preimage.
    pub team_id: [u8; 16],
    /// Repository ID carried by the signed release.
    pub repository: [u8; 16],
    /// Canonical branch or target-log name bytes carried by the signed release.
    pub branch_or_target: Vec<u8>,
    /// Stable policy identity digest.
    pub policy_id: [u8; 48],
    /// Policy epoch.
    pub epoch: u64,
    /// Monotonic policy version within the epoch.
    pub version: u64,
    /// Canonical policy digest.
    pub digest: [u8; 48],
    /// Empty for epoch zero, otherwise the exact predecessor policy digest.
    pub predecessor_policy_digest: Option<[u8; 48]>,
    /// Complete inline canonical policy bytes.
    pub policy_bytes: Vec<u8>,
    /// Key_ID authenticated by the adapter for the exact signed release bytes.
    pub signer_key_id: [u8; 48],
    /// Exact signed release bytes.
    pub bytes: Vec<u8>,
}

/// Explicitly selected retained evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedEvidence {
    /// Exact scope embedded in the evidence metadata.
    pub scope: HostedScope,
    /// Pilot evidence class explicitly selected at enrollment.
    pub class: EvidenceClass,
    /// Client-selected scoped label.
    pub label: Vec<u8>,
    /// Digest of the exact evidence bytes.
    pub digest: [u8; 48],
    /// Exact retained bytes.
    pub bytes: Vec<u8>,
}

/// A review subject visible only inside its exact hosted scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedReviewSubject {
    /// Exact scope containing the subject.
    pub scope: HostedScope,
    /// Scoped subject identifier.
    pub subject_id: [u8; 16],
    /// Digest of the review projection bytes.
    pub digest: [u8; 48],
    /// Exact review projection bytes.
    pub bytes: Vec<u8>,
}

/// Export selection, frozen when the job is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSelection {
    /// Exact scope being exported.
    pub scope: HostedScope,
    /// Sorted unique evidence labels.
    pub labels: BTreeSet<Vec<u8>>,
}

/// Immutable export job state. Retrying and downloading re-check authorization first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedExportJob {
    /// Exact job scope.
    pub scope: HostedScope,
    /// Scoped job identifier.
    pub job_id: [u8; 16],
    /// Immutable job revision.
    pub revision: u64,
    /// Digest of the frozen selection and evidence inventory.
    pub inventory_digest: [u8; 48],
    /// Frozen export artifact bytes.
    pub artifact: Vec<u8>,
}

/// Scoped audit metadata. It intentionally excludes raw payloads, bearer data,
/// credentials and client error strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedAuditEvent {
    /// Exact event scope.
    pub scope: HostedScope,
    /// Authenticated principal identifier.
    pub actor: [u8; 16],
    /// Operation class.
    pub operation: HostedOperation,
    /// Digest of the scoped mutation object or enrollment input.
    pub object_digest: [u8; 48],
    /// Scoped mutation revision.
    pub revision: u64,
    /// Stable outcome token.
    pub result: &'static str,
}

/// Exact malformed-input or encoding failure for the hosted scope reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedScopeError {
    /// A semantic bound or exact scope requirement failed.
    MalformedInput(&'static str),
    /// Canonical encoding failed.
    Record(RecordError),
}

impl HostedScopeError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_HOSTED_SCOPE_MALFORMED",
            Self::Record(error) => error.kind.code(),
        }
    }
}

impl fmt::Display for HostedScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput(what) => write!(f, "{} in {what}", self.code()),
            Self::Record(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for HostedScopeError {}

impl From<RecordError> for HostedScopeError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdempotencyRecord {
    input_digest: [u8; 48],
    receipt: MutationReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MutationKey {
    scope: HostedScope,
    operation: HostedOperation,
    request_id: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EnrollmentKey {
    team_id: [u8; 16],
    repository_id: [u8; 16],
    request_id: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MutationObject {
    digest: [u8; 48],
    id: Option<[u8; 16]>,
}

impl MutationObject {
    const fn new(digest: [u8; 48], id: Option<[u8; 16]>) -> Self {
        Self { digest, id }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Replay {
    Fresh,
    Exact(MutationReceipt),
    Conflict,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PolicyDistributionState {
    releases: BTreeMap<(u64, [u8; 48]), ScopedPolicyRelease>,
    active: Option<HostedPolicyPin>,
    activation_count: u64,
}

/// Stable diagnostic next action returned with a policy publication conflict.
///
/// The current pin is authoritative; the action tells the stale writer to
/// fetch that pin and sign any replacement as a higher-epoch successor rather
/// than overwrite the winner.
pub const POLICY_CONFLICT_NEXT_ACTION: &str = "fetch-current-pin-and-publish-successor";

/// Current-pin and next-action information returned to a conflicting policy writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyConflictAdvice {
    /// Current active policy pin observed after compare-and-publish rejected the release.
    pub current_pin: Option<HostedPolicyPin>,
    /// Stable bounded diagnostic action for the stale writer.
    pub next_action: &'static str,
}

/// Policy publication outcome plus conflict diagnostics for the transport adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPublishReport {
    /// Underlying hosted operation outcome.
    pub outcome: HostOutcome<MutationReceipt>,
    /// Present only when the outcome is `host-conflict`.
    pub conflict: Option<PolicyConflictAdvice>,
}

/// Deterministic sans-I/O hosted control-plane state.
#[derive(Debug, Default)]
pub struct HostedScopeService {
    enrollments: BTreeMap<HostedScope, EnrollmentPreview>,
    grants: BTreeMap<(HostedScope, [u8; 16]), BTreeSet<HostedGrant>>,
    mutations: BTreeMap<MutationKey, IdempotencyRecord>,
    enrollment_mutations: BTreeMap<EnrollmentKey, IdempotencyRecord>,
    policies: BTreeMap<HostedScope, PolicyDistributionState>,
    evidence: BTreeMap<(HostedScope, Vec<u8>), ScopedEvidence>,
    reviews: BTreeMap<(HostedScope, [u8; 16]), ScopedReviewSubject>,
    exports: BTreeMap<(HostedScope, [u8; 16]), HostedExportJob>,
    retention: BTreeMap<HostedScope, (u64, RetentionTerms)>,
    audit: BTreeMap<HostedScope, Vec<HostedAuditEvent>>,
    mutation_counts: BTreeMap<HostedScope, u64>,
    transfer_events: u64,
}

impl HostedScopeService {
    /// Constructs empty service state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and returns the exact enrollment preview without mutating service
    /// state or recording a transfer. This is the pre-approval display boundary.
    pub fn preview_enrollment(preview: &EnrollmentPreview) -> Result<[u8; 48], HostedScopeError> {
        Ok(preview.digest()?)
    }

    /// Approves enrollment and initial grants idempotently.
    ///
    /// `initial_grants` is trusted bootstrap input derived from the locally approved
    /// enrollment, not a network-supplied privilege escalation. Every grant must be
    /// one of the preview's requested grants.
    pub fn enroll(
        &mut self,
        request_id: &HostedRequestId,
        preview: EnrollmentPreview,
        initial_grants: Vec<([u8; 16], BTreeSet<HostedGrant>)>,
    ) -> Result<HostOutcome<EnrollmentReceipt>, HostedScopeError> {
        if initial_grants.is_empty() {
            return Err(HostedScopeError::MalformedInput("initial grants"));
        }
        let mut grants = BTreeMap::new();
        for (principal, grant_set) in initial_grants {
            if grant_set.is_empty()
                || !grant_set.is_subset(&preview.requested_grants)
                || grants.insert(principal, grant_set).is_some()
            {
                return Err(HostedScopeError::MalformedInput("initial grants"));
            }
        }
        let input = enrollment_input_digest(&preview, &grants)?;
        let key = EnrollmentKey {
            team_id: preview.scope.team_id,
            repository_id: preview.scope.repository.repository_id,
            request_id: request_id.as_bytes().to_vec(),
        };
        if let Some(existing) = self.enrollment_mutations.get(&key) {
            return if existing.input_digest == input {
                Ok(HostOutcome::InertRetry(EnrollmentReceipt {
                    preview_digest: existing.receipt.object_digest,
                    revision: existing.receipt.revision,
                }))
            } else {
                Ok(HostOutcome::Conflict)
            };
        }
        let repository_already_enrolled = self.enrollments.keys().any(|scope| {
            scope.team_id == preview.scope.team_id
                && scope.repository.repository_id == preview.scope.repository.repository_id
        });
        if repository_already_enrolled {
            return Ok(HostOutcome::Conflict);
        }

        let digest = preview.digest()?;
        let scope = preview.scope.clone();
        self.enrollments.insert(scope.clone(), preview.clone());
        for (principal, grant_set) in grants {
            self.grants.insert((scope.clone(), principal), grant_set);
        }
        self.retention
            .insert(scope.clone(), (1, preview.retention_terms));
        let receipt = MutationReceipt {
            operation: HostedOperation::Enroll,
            object_digest: digest,
            revision: 1,
            object_id: None,
        };
        self.enrollment_mutations.insert(
            key,
            IdempotencyRecord {
                input_digest: input,
                receipt: receipt.clone(),
            },
        );
        self.record_transfer(&scope);
        Ok(HostOutcome::Accepted(EnrollmentReceipt {
            preview_digest: digest,
            revision: receipt.revision,
        }))
    }

    /// Reads the active policy only after enrolled-reader authorization.
    pub fn read_policy(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
    ) -> HostOutcome<ScopedPolicyRelease> {
        if !self.authorized(caller, scope, HostedOperation::ReadPolicy) {
            return HostOutcome::DenyScope;
        }
        self.policies
            .get(scope)
            .and_then(|state| {
                state
                    .active
                    .and_then(|active| state.releases.get(&(active.epoch, active.digest)))
            })
            .cloned()
            .map_or(HostOutcome::Incomplete, HostOutcome::Accepted)
    }

    /// Publishes a verified policy release and advances the active pin by chain comparison.
    ///
    /// A release is immutable once stored. The active pointer advances only from
    /// no active pin to epoch zero, or to the immediate next epoch whose signed
    /// predecessor digest is exactly the active policy digest. Exact request
    /// retries are inert through the generic idempotency reducer; rollback,
    /// same-epoch divergence, predecessor mismatch and chain gaps are conflicts
    /// and mutate neither the release set nor the active pin.
    pub fn publish_policy(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        release: ScopedPolicyRelease,
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::PublishPolicy) {
            return Ok(HostOutcome::DenyScope);
        }
        let Some(preview) = self.enrollments.get(scope) else {
            return Ok(HostOutcome::DenyScope);
        };
        if release.scope != *scope
            || release.team_id != scope.team_id
            || release.repository != scope.repository.repository_id
            || release.branch_or_target != scope.target
        {
            return Ok(HostOutcome::DenyScope);
        }
        if release.signer_key_id != preview.trusted_policy_publisher {
            return Ok(HostOutcome::DenyScope);
        }
        validate_policy_release(&release)?;
        let payload = encode_policy_payload(&release)?;
        self.mutate(
            scope,
            HostedOperation::PublishPolicy,
            request_id,
            &payload,
            MutationObject::new(release.digest, None),
            |service, receipt| {
                let state = service.policies.entry(scope.clone()).or_default();
                let chain_wins = match state.active {
                    None => release.epoch == 0 && release.predecessor_policy_digest.is_none(),
                    Some(active) => {
                        release.policy_id == active.policy_id
                            && active.epoch.checked_add(1) == Some(release.epoch)
                            && release.predecessor_policy_digest == Some(active.digest)
                    }
                };
                if !chain_wins {
                    return false;
                }
                state
                    .releases
                    .insert((release.epoch, release.digest), release.clone());
                state.active = Some(HostedPolicyPin {
                    policy_id: release.policy_id,
                    epoch: release.epoch,
                    digest: release.digest,
                });
                state.activation_count = state.activation_count.saturating_add(1);
                service.audit(caller, scope, HostedOperation::PublishPolicy, receipt);
                true
            },
        )
    }

    /// Submits a bounded witness request. Witness execution is implemented by
    /// `hosted_witness`; this operation enforces its independent grant and
    /// control-plane retry isolation before an adapter drives that executor.
    pub fn submit_witness_request(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        request_bytes: &[u8],
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::SubmitWitness) {
            return Ok(HostOutcome::DenyScope);
        }
        if request_bytes.is_empty() || request_bytes.len() > MAX_HOSTED_CONTROL_BYTES {
            return Err(HostedScopeError::MalformedInput("witness request"));
        }
        self.mutate(
            scope,
            HostedOperation::SubmitWitness,
            request_id,
            request_bytes,
            MutationObject::new(sha384_parts(&[MUTATION_TAG, request_bytes]), None),
            |service, receipt| {
                service.audit(caller, scope, HostedOperation::SubmitWitness, receipt);
                true
            },
        )
    }

    /// Writes evidence whose embedded team/repository metadata must match the operation scope.
    pub fn write_evidence(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        item: ScopedEvidence,
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::WriteEvidence) {
            return Ok(HostOutcome::DenyScope);
        }
        if item.scope != *scope {
            return Ok(HostOutcome::DenyScope);
        }
        validate_label(&item.label)?;
        if item.bytes.len() > MAX_HOSTED_EVIDENCE_BYTES {
            return Err(HostedScopeError::MalformedInput("evidence bytes"));
        }
        if !self.evidence_class_permitted(scope, item.class) {
            return Ok(HostOutcome::DenyScope);
        }
        let key = (scope.clone(), item.label.clone());
        if let Some(existing) = self.evidence.get(&key) {
            let receipt = MutationReceipt {
                operation: HostedOperation::WriteEvidence,
                object_digest: existing.digest,
                revision: 1,
                object_id: None,
            };
            return Ok(
                if existing.digest == item.digest && existing.bytes == item.bytes {
                    HostOutcome::InertRetry(receipt)
                } else {
                    HostOutcome::Conflict
                },
            );
        }
        let payload = encode_evidence_payload(&item)?;
        self.mutate(
            scope,
            HostedOperation::WriteEvidence,
            request_id,
            &payload,
            MutationObject::new(item.digest, None),
            |service, receipt| {
                service.evidence.insert(key, item.clone());
                service.audit(caller, scope, HostedOperation::WriteEvidence, receipt);
                true
            },
        )
    }

    /// Reads evidence only in an authorized exact scope.
    pub fn read_evidence(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        label: &[u8],
    ) -> Result<HostOutcome<ScopedEvidence>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::ReadEvidence) {
            return Ok(HostOutcome::DenyScope);
        }
        validate_label(label)?;
        Ok(self
            .evidence
            .get(&(scope.clone(), label.to_vec()))
            .cloned()
            .map_or(HostOutcome::Incomplete, HostOutcome::Accepted))
    }

    /// Creates an immutable export job after exporter authorization. The artifact
    /// inventory is frozen at acceptance time.
    pub fn create_export(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        selection: ExportSelection,
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::ExportEvidence) {
            return Ok(HostOutcome::DenyScope);
        }
        if selection.scope != *scope {
            return Ok(HostOutcome::DenyScope);
        }
        validate_selection(&selection)?;
        let mut items = Vec::new();
        for label in &selection.labels {
            let Some(item) = self.evidence.get(&(scope.clone(), label.clone())) else {
                return Ok(HostOutcome::Incomplete);
            };
            items.push(item.clone());
        }
        let artifact = encode_export(&items)?;
        if artifact.len() > MAX_HOSTED_EXPORT_BYTES {
            return Err(HostedScopeError::MalformedInput("export artifact"));
        }
        let payload = encode_selection_payload(&selection)?;
        let input_digest =
            mutation_digest(HostedOperation::ExportEvidence, scope, request_id, &payload)?;
        let mut job_id = [0u8; 16];
        job_id.copy_from_slice(&input_digest[..16]);
        let inventory_digest = sha384_parts(&[EXPORT_TAG, &artifact]);
        self.mutate(
            scope,
            HostedOperation::ExportEvidence,
            request_id,
            &payload,
            MutationObject::new(inventory_digest, Some(job_id)),
            |service, receipt| {
                let job = HostedExportJob {
                    scope: scope.clone(),
                    job_id,
                    revision: 1,
                    inventory_digest,
                    artifact,
                };
                service.exports.insert((scope.clone(), job_id), job);
                service.audit(caller, scope, HostedOperation::ExportEvidence, receipt);
                true
            },
        )
    }

    /// Retries export execution after re-checking the current exporter grant.
    pub fn retry_export(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        job_id: [u8; 16],
    ) -> HostOutcome<HostedExportJob> {
        if !self.authorized(caller, scope, HostedOperation::ExportEvidence) {
            return HostOutcome::DenyScope;
        }
        self.exports
            .get(&(scope.clone(), job_id))
            .cloned()
            .map_or(HostOutcome::Incomplete, HostOutcome::InertRetry)
    }

    /// Downloads immutable export bytes after re-checking the current exporter grant.
    pub fn download_export(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        job_id: [u8; 16],
    ) -> HostOutcome<Vec<u8>> {
        if !self.authorized(caller, scope, HostedOperation::ExportEvidence) {
            return HostOutcome::DenyScope;
        }
        self.exports
            .get(&(scope.clone(), job_id))
            .map(|job| job.artifact.clone())
            .map_or(HostOutcome::Incomplete, HostOutcome::Accepted)
    }

    /// Reads a review subject only after reviewer authorization.
    pub fn read_review_subject(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        subject_id: [u8; 16],
    ) -> HostOutcome<ScopedReviewSubject> {
        if !self.authorized(caller, scope, HostedOperation::Review) {
            return HostOutcome::DenyScope;
        }
        self.reviews
            .get(&(scope.clone(), subject_id))
            .cloned()
            .map_or(HostOutcome::Incomplete, HostOutcome::Accepted)
    }

    /// Installs a review subject as trusted adapter/bootstrap state. This is not a
    /// client operation and performs no grant widening.
    pub fn install_review_subject(
        &mut self,
        subject: ScopedReviewSubject,
    ) -> Result<(), HostedScopeError> {
        let enrolled_for_review = self.enrollments.get(&subject.scope).is_some_and(|preview| {
            preview
                .transfer_choices
                .permits(TransferKind::ReviewSharing)
                && preview
                    .selected_evidence
                    .contains(&EvidenceClass::ReviewEvents)
        });
        if !enrolled_for_review || subject.bytes.len() > MAX_HOSTED_CONTROL_BYTES {
            return Err(HostedScopeError::MalformedInput("review subject"));
        }
        self.reviews
            .insert((subject.scope.clone(), subject.subject_id), subject);
        Ok(())
    }

    /// Changes retention terms with an expected scoped revision.
    pub fn change_retention(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        expected_revision: u64,
        terms: RetentionTerms,
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::ChangeRetention) {
            return Ok(HostOutcome::DenyScope);
        }
        let mut payload = Vec::new();
        put_u64(&mut payload, expected_revision);
        put_u64(&mut payload, terms.retention_ms);
        put_u64(&mut payload, terms.cancellation_export_ms);
        let current = self.retention.get(scope).copied();
        self.mutate(
            scope,
            HostedOperation::ChangeRetention,
            request_id,
            &payload,
            MutationObject::new(sha384_parts(&[MUTATION_TAG, &payload]), None),
            |service, receipt| {
                let Some((revision, _)) = current else {
                    return false;
                };
                if revision != expected_revision {
                    return false;
                }
                let Some(next) = revision.checked_add(1) else {
                    return false;
                };
                service.retention.insert(scope.clone(), (next, terms));
                service.audit(caller, scope, HostedOperation::ChangeRetention, receipt);
                true
            },
        )
    }

    /// Revokes one grant. Authorization is evaluated before lookup, and the removal is
    /// effective before any later retry, queued job or download is authorized.
    pub fn revoke_grant(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        principal: [u8; 16],
        grant: HostedGrant,
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        if !self.authorized(caller, scope, HostedOperation::RevokeGrant) {
            return Ok(HostOutcome::DenyScope);
        }
        let mut payload = Vec::new();
        put_b(&mut payload, &principal)?;
        put_b(&mut payload, grant.name().as_bytes())?;
        self.mutate(
            scope,
            HostedOperation::RevokeGrant,
            request_id,
            &payload,
            MutationObject::new(sha384_parts(&[MUTATION_TAG, &payload]), None),
            |service, receipt| {
                if let Some(grants) = service.grants.get_mut(&(scope.clone(), principal)) {
                    grants.remove(&grant);
                }
                service.audit(caller, scope, HostedOperation::RevokeGrant, receipt);
                true
            },
        )
    }

    /// Reads audit metadata for one exact scope after audit-reader authorization.
    pub fn read_audit(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
    ) -> HostOutcome<Vec<HostedAuditEvent>> {
        if !self.authorized(caller, scope, HostedOperation::ReadAudit) {
            return HostOutcome::DenyScope;
        }
        HostOutcome::Accepted(self.audit.get(scope).cloned().unwrap_or_default())
    }

    /// Number of first-effect mutations in a scope. Exact retries do not increase it.
    pub fn mutation_count(&self, scope: &HostedScope) -> u64 {
        self.mutation_counts.get(scope).copied().unwrap_or(0)
    }

    /// Active policy pin in an exact scope. Adapter-internal inspection only.
    pub fn active_policy_pin(&self, scope: &HostedScope) -> Option<HostedPolicyPin> {
        self.policies.get(scope).and_then(|state| state.active)
    }

    /// Number of immutable policy releases stored in an exact scope. Adapter-internal inspection only.
    pub fn policy_release_count(&self, scope: &HostedScope) -> usize {
        self.policies
            .get(scope)
            .map_or(0, |state| state.releases.len())
    }

    /// Number of active policy-pointer advancements. Adapter-internal inspection only.
    pub fn policy_activation_count(&self, scope: &HostedScope) -> u64 {
        self.policies
            .get(scope)
            .map_or(0, |state| state.activation_count)
    }

    /// Publishes policy and returns current-pin/next-action diagnostics when the
    /// compare-and-publish or idempotency comparison conflicts. This is the
    /// adapter-facing form of `publish_policy`; it performs exactly one publish attempt.
    pub fn publish_policy_with_report(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        request_id: &HostedRequestId,
        release: ScopedPolicyRelease,
    ) -> Result<PolicyPublishReport, HostedScopeError> {
        let outcome = self.publish_policy(caller, scope, request_id, release)?;
        let conflict = matches!(outcome, HostOutcome::Conflict).then(|| PolicyConflictAdvice {
            current_pin: self.active_policy_pin(scope),
            next_action: POLICY_CONFLICT_NEXT_ACTION,
        });
        Ok(PolicyPublishReport { outcome, conflict })
    }

    /// Number of first-effect hosted transfer events represented by this reducer.
    pub fn transfer_events(&self) -> u64 {
        self.transfer_events
    }

    /// Whether the exact scope has been enrolled. Adapter-internal inspection only.
    pub fn is_enrolled(&self, scope: &HostedScope) -> bool {
        self.enrollments.contains_key(scope)
    }

    /// Whether a principal currently has a grant. Adapter-internal inspection only.
    pub fn has_grant(&self, scope: &HostedScope, principal: [u8; 16], grant: HostedGrant) -> bool {
        self.grants
            .get(&(scope.clone(), principal))
            .is_some_and(|grants| grants.contains(&grant))
    }

    pub(crate) fn authorized(
        &self,
        caller: HostedCaller,
        scope: &HostedScope,
        operation: HostedOperation,
    ) -> bool {
        let Some(required) = operation.required_grant() else {
            return false;
        };
        let Some(preview) = self.enrollments.get(scope) else {
            return false;
        };
        if operation_transfer(operation).is_some_and(|kind| !preview.transfer_choices.permits(kind))
        {
            return false;
        }
        if operation_evidence_class(operation)
            .is_some_and(|class| !preview.selected_evidence.contains(&class))
        {
            return false;
        }
        caller.team_id == Some(scope.team_id)
            && self
                .grants
                .get(&(scope.clone(), caller.principal_id))
                .is_some_and(|grants| grants.contains(&required))
    }

    pub(crate) fn evidence_class_permitted(
        &self,
        scope: &HostedScope,
        class: EvidenceClass,
    ) -> bool {
        self.enrollments
            .get(scope)
            .is_some_and(|preview| preview.selected_evidence.contains(&class))
    }

    /// Current pinned retention terms for an enrolled scope, when present.
    pub(crate) fn retention_terms(&self, scope: &HostedScope) -> Option<RetentionTerms> {
        self.retention.get(scope).map(|(_, terms)| *terms)
    }

    fn mutate(
        &mut self,
        scope: &HostedScope,
        operation: HostedOperation,
        request_id: &HostedRequestId,
        payload: &[u8],
        object: MutationObject,
        apply: impl FnOnce(&mut Self, &MutationReceipt) -> bool,
    ) -> Result<HostOutcome<MutationReceipt>, HostedScopeError> {
        let input_digest = mutation_digest(operation, scope, request_id, payload)?;
        let key = MutationKey {
            scope: scope.clone(),
            operation,
            request_id: request_id.as_bytes().to_vec(),
        };
        match self.replay(&key, input_digest) {
            Replay::Exact(receipt) => return Ok(HostOutcome::InertRetry(receipt)),
            Replay::Conflict => return Ok(HostOutcome::Conflict),
            Replay::Fresh => {}
        }
        let receipt = MutationReceipt {
            operation,
            object_digest: object.digest,
            revision: 1,
            object_id: object.id,
        };
        if !apply(self, &receipt) {
            return Ok(HostOutcome::Conflict);
        }
        self.mutations.insert(
            key,
            IdempotencyRecord {
                input_digest,
                receipt: receipt.clone(),
            },
        );
        self.record_transfer(scope);
        Ok(HostOutcome::Accepted(receipt))
    }

    fn replay(&self, key: &MutationKey, input_digest: [u8; 48]) -> Replay {
        self.mutations.get(key).map_or(Replay::Fresh, |record| {
            if record.input_digest == input_digest {
                Replay::Exact(record.receipt.clone())
            } else {
                Replay::Conflict
            }
        })
    }

    fn audit(
        &mut self,
        caller: HostedCaller,
        scope: &HostedScope,
        operation: HostedOperation,
        receipt: &MutationReceipt,
    ) {
        self.audit
            .entry(scope.clone())
            .or_default()
            .push(HostedAuditEvent {
                scope: scope.clone(),
                actor: caller.principal_id,
                operation,
                object_digest: receipt.object_digest,
                revision: receipt.revision,
                result: "host-accepted",
            });
    }

    fn record_transfer(&mut self, scope: &HostedScope) {
        self.transfer_events = self.transfer_events.saturating_add(1);
        self.mutation_counts
            .entry(scope.clone())
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
    }
}

fn operation_transfer(operation: HostedOperation) -> Option<TransferKind> {
    match operation {
        HostedOperation::ReadPolicy | HostedOperation::PublishPolicy => {
            Some(TransferKind::PolicyDistribution)
        }
        HostedOperation::SubmitWitness => Some(TransferKind::WitnessOperations),
        HostedOperation::WriteEvidence
        | HostedOperation::ReadEvidence
        | HostedOperation::ExportEvidence => Some(TransferKind::EvidenceRetention),
        HostedOperation::Review => Some(TransferKind::ReviewSharing),
        HostedOperation::Enroll
        | HostedOperation::ChangeRetention
        | HostedOperation::ReadAudit
        | HostedOperation::RevokeGrant => None,
    }
}

fn operation_evidence_class(operation: HostedOperation) -> Option<EvidenceClass> {
    match operation {
        HostedOperation::ReadPolicy | HostedOperation::PublishPolicy => {
            Some(EvidenceClass::PolicyReleases)
        }
        HostedOperation::SubmitWitness => Some(EvidenceClass::WitnessEvidence),
        HostedOperation::Review => Some(EvidenceClass::ReviewEvents),
        HostedOperation::Enroll
        | HostedOperation::WriteEvidence
        | HostedOperation::ReadEvidence
        | HostedOperation::ExportEvidence
        | HostedOperation::ChangeRetention
        | HostedOperation::ReadAudit
        | HostedOperation::RevokeGrant => None,
    }
}

fn validate_label(label: &[u8]) -> Result<(), HostedScopeError> {
    if label.is_empty() || label.len() > MAX_HOSTED_LABEL_BYTES {
        Err(HostedScopeError::MalformedInput("evidence label"))
    } else {
        Ok(())
    }
}

fn validate_selection(selection: &ExportSelection) -> Result<(), HostedScopeError> {
    if selection.labels.is_empty() || selection.labels.len() > MAX_EXPORT_LABELS {
        return Err(HostedScopeError::MalformedInput("export selection"));
    }
    for label in &selection.labels {
        validate_label(label)?;
    }
    Ok(())
}

fn enrollment_input_digest(
    preview: &EnrollmentPreview,
    grants: &BTreeMap<[u8; 16], BTreeSet<HostedGrant>>,
) -> Result<[u8; 48], HostedScopeError> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"pqvcs/hosted-scope/enrollment-input/v1\0");
    put_b(&mut bytes, &preview.encode_vec()?)?;
    put_n(&mut bytes, grants.len())?;
    for (principal, grant_set) in grants {
        put_b(&mut bytes, principal)?;
        put_n(&mut bytes, grant_set.len())?;
        for grant in grant_set {
            put_b(&mut bytes, grant.name().as_bytes())?;
        }
    }
    Ok(sha384(&bytes))
}

fn mutation_digest(
    operation: HostedOperation,
    scope: &HostedScope,
    request_id: &HostedRequestId,
    payload: &[u8],
) -> Result<[u8; 48], HostedScopeError> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MUTATION_TAG);
    put_u64(&mut bytes, operation.code());
    put_b(&mut bytes, &scope.encode_vec()?)?;
    put_b(&mut bytes, request_id.as_bytes())?;
    put_b(&mut bytes, payload)?;
    Ok(sha384(&bytes))
}

fn validate_policy_release(release: &ScopedPolicyRelease) -> Result<(), HostedScopeError> {
    if release.branch_or_target.is_empty()
        || release.branch_or_target.len() > 4_096
        || release.policy_bytes.is_empty()
        || release.policy_bytes.len() > 262_144
        || release.bytes.is_empty()
        || release.bytes.len() > MAX_HOSTED_CONTROL_BYTES
    {
        return Err(HostedScopeError::MalformedInput("policy release"));
    }
    if canonical_policy_digest(&release.policy_bytes) != release.digest {
        return Err(HostedScopeError::MalformedInput("policy digest"));
    }
    let predecessor_valid = if release.epoch == 0 {
        release.predecessor_policy_digest.is_none()
    } else {
        release.predecessor_policy_digest.is_some()
    };
    if !predecessor_valid {
        return Err(HostedScopeError::MalformedInput(
            "predecessor policy digest",
        ));
    }
    Ok(())
}

fn encode_policy_payload(release: &ScopedPolicyRelease) -> Result<Vec<u8>, HostedScopeError> {
    let mut out = Vec::new();
    put_b(&mut out, &release.team_id)?;
    put_b(&mut out, &release.repository)?;
    put_b(&mut out, &release.branch_or_target)?;
    put_b(&mut out, &release.policy_id)?;
    put_u64(&mut out, release.epoch);
    put_u64(&mut out, release.version);
    put_b(&mut out, &release.digest)?;
    put_u64(
        &mut out,
        u64::from(release.predecessor_policy_digest.is_some()),
    );
    if let Some(predecessor) = release.predecessor_policy_digest {
        put_b(&mut out, &predecessor)?;
    }
    put_b(&mut out, &release.policy_bytes)?;
    put_b(&mut out, &release.signer_key_id)?;
    put_b(&mut out, &release.bytes)?;
    Ok(out)
}

fn encode_evidence_payload(item: &ScopedEvidence) -> Result<Vec<u8>, HostedScopeError> {
    let mut out = Vec::new();
    put_u64(&mut out, item.class.code());
    put_b(&mut out, &item.label)?;
    put_b(&mut out, &item.digest)?;
    put_b(&mut out, &item.bytes)?;
    Ok(out)
}

fn encode_selection_payload(selection: &ExportSelection) -> Result<Vec<u8>, HostedScopeError> {
    let mut out = Vec::new();
    put_n(&mut out, selection.labels.len())?;
    for label in &selection.labels {
        put_b(&mut out, label)?;
    }
    Ok(out)
}

fn encode_export(items: &[ScopedEvidence]) -> Result<Vec<u8>, HostedScopeError> {
    let mut out = Vec::new();
    out.extend_from_slice(EXPORT_TAG);
    put_n(&mut out, items.len())?;
    for item in items {
        put_b(&mut out, &item.scope.encode_vec()?)?;
        put_u64(&mut out, item.class.code());
        put_b(&mut out, &item.label)?;
        put_b(&mut out, &item.digest)?;
        put_b(&mut out, &item.bytes)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosted_enrollment::{
        EvidenceClass, HostedRepositoryIdentity, RetentionTerms, TransferChoices, TransferKind,
    };

    fn scope(team: u8, repo: u8) -> HostedScope {
        HostedScope::new(
            [team; 16],
            HostedRepositoryIdentity::new(
                [repo; 16],
                1,
                b"sha384".to_vec(),
                b"pqvcs-profile-strict-v1".to_vec(),
            )
            .unwrap(),
            [team.wrapping_add(8); 16],
            [repo.wrapping_add(8); 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap()
    }

    fn preview(scope: &HostedScope) -> EnrollmentPreview {
        EnrollmentPreview::new(
            scope.clone(),
            [7; 48],
            BTreeSet::from([
                HostedGrant::EnrolledReader,
                HostedGrant::PolicyPublisher,
                HostedGrant::WitnessSubmitter,
                HostedGrant::EvidenceWriter,
                HostedGrant::EvidenceReader,
                HostedGrant::Exporter,
                HostedGrant::Reviewer,
                HostedGrant::RetentionAdministrator,
                HostedGrant::AuditReader,
            ]),
            TransferChoices::none()
                .with(TransferKind::PolicyDistribution)
                .with(TransferKind::WitnessOperations)
                .with(TransferKind::EvidenceRetention),
            BTreeSet::from([
                EvidenceClass::EnrollmentMetadata,
                EvidenceClass::PolicyReleases,
                EvidenceClass::AcceptedProofBytes,
                EvidenceClass::WitnessEvidence,
            ]),
            RetentionTerms {
                retention_ms: 100,
                cancellation_export_ms: 20,
            },
            [8; 48],
        )
        .unwrap()
    }

    fn enroll_alpha() -> (HostedScopeService, HostedScope, HostedCaller, HostedCaller) {
        let scope = scope(1, 2);
        let all = preview(&scope).requested_grants.clone();
        let admin = HostedCaller::enrolled(scope.team_id, [10; 16]);
        let client = HostedCaller::enrolled(scope.team_id, [11; 16]);
        let mut service = HostedScopeService::new();
        assert!(matches!(
            service
                .enroll(
                    &HostedRequestId::new(b"enroll".to_vec()).unwrap(),
                    preview(&scope),
                    vec![
                        (admin.principal_id, all.clone()),
                        (client.principal_id, all)
                    ],
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        (service, scope, admin, client)
    }

    #[test]
    fn hosted_scope_cross_team_denial_is_uniform() {
        let (service, alpha, _admin, client) = enroll_alpha();
        let beta_caller = HostedCaller::enrolled([2; 16], [20; 16]);
        assert_eq!(
            service.read_policy(beta_caller, &alpha),
            HostOutcome::DenyScope
        );
        assert!(matches!(
            service.read_evidence(client, &alpha, b"missing").unwrap(),
            HostOutcome::Incomplete
        ));
    }

    #[test]
    fn hosted_scope_retry_revocation_rechecks_export_grant() {
        let (mut service, alpha, _admin, client) = enroll_alpha();
        let item = ScopedEvidence {
            scope: alpha.clone(),
            class: EvidenceClass::AcceptedProofBytes,
            label: b"proof".to_vec(),
            digest: sha384(b"proof bytes"),
            bytes: b"proof bytes".to_vec(),
        };
        assert!(matches!(
            service
                .write_evidence(
                    client,
                    &alpha,
                    &HostedRequestId::new(b"write".to_vec()).unwrap(),
                    item,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        let selection = ExportSelection {
            scope: alpha.clone(),
            labels: BTreeSet::from([b"proof".to_vec()]),
        };
        let created = service
            .create_export(
                client,
                &alpha,
                &HostedRequestId::new(b"export".to_vec()).unwrap(),
                selection,
            )
            .unwrap();
        let HostOutcome::Accepted(receipt) = created else {
            panic!("export must be accepted");
        };
        let mut job_id = [0u8; 16];
        job_id.copy_from_slice(
            &mutation_digest(
                HostedOperation::ExportEvidence,
                &alpha,
                &HostedRequestId::new(b"export".to_vec()).unwrap(),
                &encode_selection_payload(&ExportSelection {
                    scope: alpha.clone(),
                    labels: BTreeSet::from([b"proof".to_vec()]),
                })
                .unwrap(),
            )
            .unwrap()[..16],
        );
        assert!(matches!(
            service.retry_export(client, &alpha, job_id),
            HostOutcome::InertRetry(_)
        ));
        let admin = HostedCaller::enrolled(alpha.team_id, [10; 16]);
        assert!(matches!(
            service
                .revoke_grant(
                    admin,
                    &alpha,
                    &HostedRequestId::new(b"revoke".to_vec()).unwrap(),
                    client.principal_id,
                    HostedGrant::Exporter,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        assert_eq!(
            service.retry_export(client, &alpha, job_id),
            HostOutcome::DenyScope
        );
        assert_eq!(
            service.download_export(client, &alpha, job_id),
            HostOutcome::DenyScope
        );
        assert_eq!(receipt.operation, HostedOperation::ExportEvidence);
    }

    #[test]
    fn publish_policy_refuses_different_release_at_u64_max_epoch() {
        let (mut service, alpha, _admin, client) = enroll_alpha();
        let active_bytes = b"policy-max-a".to_vec();
        let active_digest = crate::change_proof::canonical_policy_digest(&active_bytes);
        let active_pin = HostedPolicyPin {
            policy_id: [40; 48],
            epoch: u64::MAX,
            digest: active_digest,
        };
        service.policies.entry(alpha.clone()).or_default().active = Some(active_pin);

        let next_bytes = b"policy-max-b".to_vec();
        let next = ScopedPolicyRelease {
            scope: alpha.clone(),
            team_id: alpha.team_id,
            repository: alpha.repository.repository_id,
            branch_or_target: alpha.target.clone(),
            policy_id: [40; 48],
            epoch: u64::MAX,
            version: u64::MAX,
            digest: crate::change_proof::canonical_policy_digest(&next_bytes),
            predecessor_policy_digest: Some(active_digest),
            policy_bytes: next_bytes,
            signer_key_id: [7; 48],
            bytes: b"signed-max-b".to_vec(),
        };
        let outcome = service
            .publish_policy(
                client,
                &alpha,
                &HostedRequestId::new(b"publish-max-b".to_vec()).unwrap(),
                next,
            )
            .unwrap();
        assert_eq!(outcome, HostOutcome::Conflict);
        assert_eq!(service.active_policy_pin(&alpha), Some(active_pin));
        assert_eq!(service.policy_activation_count(&alpha), 0);
    }

    #[test]
    fn hosted_scope_read_audit_empty_for_enrolled_scope() {
        let (service, alpha, admin, _client) = enroll_alpha();
        assert_eq!(
            service.read_audit(admin, &alpha),
            HostOutcome::Accepted(Vec::new())
        );
    }

    #[test]
    fn hosted_scope_read_audit_isolates_tenants_and_preserves_order() {
        let (mut service, alpha, admin_a, client_a) = enroll_alpha();
        let alpha_repo2 = scope(1, 3);
        let beta = scope(2, 2);

        let alpha_repo2_grants = preview(&alpha_repo2).requested_grants.clone();
        assert!(matches!(
            service
                .enroll(
                    &HostedRequestId::new(b"enroll-alpha-repo2".to_vec()).unwrap(),
                    preview(&alpha_repo2),
                    vec![
                        (admin_a.principal_id, alpha_repo2_grants.clone()),
                        (client_a.principal_id, alpha_repo2_grants),
                    ],
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));

        let admin_b = HostedCaller::enrolled(beta.team_id, [20; 16]);
        let client_b = HostedCaller::enrolled(beta.team_id, [21; 16]);
        let beta_grants = preview(&beta).requested_grants.clone();
        assert!(matches!(
            service
                .enroll(
                    &HostedRequestId::new(b"enroll-beta".to_vec()).unwrap(),
                    preview(&beta),
                    vec![
                        (admin_b.principal_id, beta_grants.clone()),
                        (client_b.principal_id, beta_grants),
                    ],
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));

        let write = |svc: &mut HostedScopeService,
                     caller: HostedCaller,
                     sc: &HostedScope,
                     req: &[u8],
                     label: &[u8],
                     body: &[u8]| {
            let outcome = svc
                .write_evidence(
                    caller,
                    sc,
                    &HostedRequestId::new(req.to_vec()).unwrap(),
                    ScopedEvidence {
                        scope: sc.clone(),
                        class: EvidenceClass::AcceptedProofBytes,
                        label: label.to_vec(),
                        digest: sha384(body),
                        bytes: body.to_vec(),
                    },
                )
                .unwrap();
            let HostOutcome::Accepted(receipt) = outcome else {
                panic!("expected accepted write");
            };
            receipt
        };

        let a1 = write(&mut service, client_a, &alpha, b"a-w1", b"p1", b"alpha-1");
        let b1 = write(&mut service, client_b, &beta, b"b-w1", b"p1", b"beta-1");
        let a2_repo2 = write(
            &mut service,
            client_a,
            &alpha_repo2,
            b"a2-w1",
            b"p1",
            b"alpha-repo2-1",
        );
        let HostOutcome::Accepted(a_export) = service
            .create_export(
                client_a,
                &alpha,
                &HostedRequestId::new(b"a-exp1".to_vec()).unwrap(),
                ExportSelection {
                    scope: alpha.clone(),
                    labels: BTreeSet::from([b"p1".to_vec()]),
                },
            )
            .unwrap()
        else {
            panic!("expected accepted export");
        };
        let b2 = write(&mut service, client_b, &beta, b"b-w2", b"p2", b"beta-2");
        let HostOutcome::Accepted(a_retention) = service
            .change_retention(
                admin_a,
                &alpha,
                &HostedRequestId::new(b"a-ret1".to_vec()).unwrap(),
                1,
                RetentionTerms {
                    retention_ms: 200,
                    cancellation_export_ms: 40,
                },
            )
            .unwrap()
        else {
            panic!("expected accepted retention change");
        };

        let HostOutcome::Accepted(alpha_events) = service.read_audit(admin_a, &alpha) else {
            panic!("alpha admin must read alpha audit");
        };
        assert_eq!(
            alpha_events,
            vec![
                HostedAuditEvent {
                    scope: alpha.clone(),
                    actor: client_a.principal_id,
                    operation: HostedOperation::WriteEvidence,
                    object_digest: a1.object_digest,
                    revision: a1.revision,
                    result: "host-accepted",
                },
                HostedAuditEvent {
                    scope: alpha.clone(),
                    actor: client_a.principal_id,
                    operation: HostedOperation::ExportEvidence,
                    object_digest: a_export.object_digest,
                    revision: a_export.revision,
                    result: "host-accepted",
                },
                HostedAuditEvent {
                    scope: alpha.clone(),
                    actor: admin_a.principal_id,
                    operation: HostedOperation::ChangeRetention,
                    object_digest: a_retention.object_digest,
                    revision: a_retention.revision,
                    result: "host-accepted",
                },
            ]
        );

        let HostOutcome::Accepted(alpha_repo2_events) = service.read_audit(admin_a, &alpha_repo2)
        else {
            panic!("alpha admin must read alpha_repo2 audit");
        };
        assert_eq!(
            alpha_repo2_events,
            vec![HostedAuditEvent {
                scope: alpha_repo2.clone(),
                actor: client_a.principal_id,
                operation: HostedOperation::WriteEvidence,
                object_digest: a2_repo2.object_digest,
                revision: a2_repo2.revision,
                result: "host-accepted",
            }]
        );

        let HostOutcome::Accepted(beta_events) = service.read_audit(admin_b, &beta) else {
            panic!("beta admin must read beta audit");
        };
        assert_eq!(
            beta_events,
            vec![
                HostedAuditEvent {
                    scope: beta.clone(),
                    actor: client_b.principal_id,
                    operation: HostedOperation::WriteEvidence,
                    object_digest: b1.object_digest,
                    revision: b1.revision,
                    result: "host-accepted",
                },
                HostedAuditEvent {
                    scope: beta.clone(),
                    actor: client_b.principal_id,
                    operation: HostedOperation::WriteEvidence,
                    object_digest: b2.object_digest,
                    revision: b2.revision,
                    result: "host-accepted",
                },
            ]
        );
    }

    #[test]
    fn hosted_scope_read_audit_denies_cross_team_unauthorized_and_unenrolled() {
        let (mut service, alpha, admin, client) = enroll_alpha();
        let beta_caller = HostedCaller::enrolled([2; 16], [20; 16]);
        let unenrolled_scope = scope(9, 9);

        assert_eq!(
            service.read_audit(beta_caller, &alpha),
            HostOutcome::DenyScope
        );
        assert_eq!(
            service.read_audit(admin, &unenrolled_scope),
            HostOutcome::DenyScope
        );

        assert!(matches!(
            service
                .revoke_grant(
                    admin,
                    &alpha,
                    &HostedRequestId::new(b"revoke-audit-reader".to_vec()).unwrap(),
                    client.principal_id,
                    HostedGrant::AuditReader,
                )
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        assert_eq!(service.read_audit(client, &alpha), HostOutcome::DenyScope);
    }

    #[test]
    fn hosted_scope_audit_ignores_retry_conflict_and_denied_calls() {
        let (mut service, alpha, admin, client) = enroll_alpha();
        let beta_caller = HostedCaller::enrolled([2; 16], [20; 16]);
        let req = HostedRequestId::new(b"write-1".to_vec()).unwrap();
        let item = ScopedEvidence {
            scope: alpha.clone(),
            class: EvidenceClass::AcceptedProofBytes,
            label: b"proof".to_vec(),
            digest: sha384(b"proof-v1"),
            bytes: b"proof-v1".to_vec(),
        };

        assert!(matches!(
            service
                .write_evidence(client, &alpha, &req, item.clone())
                .unwrap(),
            HostOutcome::Accepted(_)
        ));
        assert!(matches!(
            service.write_evidence(client, &alpha, &req, item).unwrap(),
            HostOutcome::InertRetry(_)
        ));
        let conflicting_item = ScopedEvidence {
            scope: alpha.clone(),
            class: EvidenceClass::AcceptedProofBytes,
            label: b"proof".to_vec(),
            digest: sha384(b"proof-v2"),
            bytes: b"proof-v2".to_vec(),
        };
        assert_eq!(
            service
                .write_evidence(client, &alpha, &req, conflicting_item.clone())
                .unwrap(),
            HostOutcome::Conflict
        );
        assert_eq!(
            service
                .write_evidence(
                    beta_caller,
                    &alpha,
                    &HostedRequestId::new(b"denied-write".to_vec()).unwrap(),
                    conflicting_item,
                )
                .unwrap(),
            HostOutcome::DenyScope
        );

        let HostOutcome::Accepted(events) = service.read_audit(admin, &alpha) else {
            panic!("admin must read alpha audit");
        };
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].operation, HostedOperation::WriteEvidence);
    }
}
