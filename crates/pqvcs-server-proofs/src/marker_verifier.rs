//! Marker evidence verification for `redacted/v1` (task 5.15).
//!
//! A section-12 marker is proof of a redaction-state commitment only when it is
//! both a natively signed `redacted/v1` payload and accompanied by witnessed
//! evidence for the original object and the redaction journal entries it names.
//! A marker by itself, or a marker with missing evidence, is never promoted to
//! redacted proof: verification stops with [`MarkerVerifierErrorKind::Incomplete`].
//!
//! This verifier is sans-I/O and owns only the semantic evidence binding. Hashing
//! and marker signature verification are injected. Native Merkle inclusion and
//! consistency proofs are verified by `native_role_paths`; certificate lifecycle,
//! human authorization, policy, legal-hold/purge replay and purpose/ACL facts are
//! supplied by their replay owners. Success emits a [`MarkerProofFacts`] value
//! suitable for object role closure. It never claims raw-content assurance and
//! never claims global erasure.
//!
//! The original-object evidence is a type-2 repository acceptance event whose
//! projected payload is an `action/v2` record listing the marker's original ID
//! as an output. The redaction evidence items are type-5 events whose projected
//! payloads are `redaction/v1` records for the same object, generation, scope,
//! region and sequence. The exact original-header preimage is also required so
//! `originalHeader` is a witnessed commitment rather than an unbound identifier.
//! Phase-to-status ordering and replacement semantics are deliberately left to
//! the later phase-binding verifier; this task establishes the native signature
//! and witnessed-input boundary.

use std::fmt;

use crate::object_role_closure::{MarkerProofFacts, MarkerSignatureVerifier};
use crate::proof_preimage::NativeHasher;
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_identity::action_v2::{ActionV2, Expect as ActionExpect};
use pqvcs_server_identity::authority_event::{self, Body, EventType, ProjectionBody};
use pqvcs_server_ops::redacted::Redacted;
use pqvcs_server_ops::redaction::Redaction;

/// Why marker evidence verification was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MarkerVerifierErrorKind {
    /// The bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// A hash, signature algorithm, profile or required capability is not enabled.
    NotEnabled,
    /// Input ends inside a field.
    Truncated,
    /// Bytes remain after a complete value.
    TrailingBytes,
    /// A length, count or width is malformed or exceeds a bound.
    Malformed,
    /// A discriminant, ordering, duplicate, shape or canonical value is invalid.
    InvalidValue,
    /// A commitment, scope pin, signature or replay fact does not match.
    ScopeMismatch,
    /// A journal sequence moves backward or repeats where precedence is required.
    MonotonicityViolation,
    /// A required witness, payload or preimage is absent or outside the cut.
    Incomplete,
}

impl MarkerVerifierErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_MARKER_VERIFIER_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_MARKER_VERIFIER_NOT_ENABLED",
            Self::Truncated => "ERR_MARKER_VERIFIER_TRUNCATED",
            Self::TrailingBytes => "ERR_MARKER_VERIFIER_TRAILING_BYTES",
            Self::Malformed => "ERR_MARKER_VERIFIER_MALFORMED",
            Self::InvalidValue => "ERR_MARKER_VERIFIER_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_MARKER_VERIFIER_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_MARKER_VERIFIER_MONOTONICITY",
            Self::Incomplete => "ERR_MARKER_VERIFIER_INCOMPLETE",
        }
    }
}

/// A marker-verification refusal. Byte offsets are preserved for codec failures;
/// semantic failures use offset zero and a stable field name, never payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerVerifierError {
    /// Refusal label.
    pub kind: MarkerVerifierErrorKind,
    /// Byte offset for byte-backed failures, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name.
    pub field: &'static str,
}

impl_positioned_error!(MarkerVerifierError, offset, "{} in {} at byte {}");

impl MarkerVerifierError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    fn new(kind: MarkerVerifierErrorKind, field: &'static str) -> Self {
        Self {
            kind,
            offset: 0,
            field,
        }
    }

    fn at(kind: MarkerVerifierErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }
}

fn err(kind: MarkerVerifierErrorKind, field: &'static str) -> MarkerVerifierError {
    MarkerVerifierError::new(kind, field)
}

fn lift_record(error: RecordError, field: &'static str) -> MarkerVerifierError {
    let kind = match error.kind {
        RecordErrorKind::UnknownRecord => MarkerVerifierErrorKind::UnknownRecord,
        RecordErrorKind::NotEnabled => MarkerVerifierErrorKind::NotEnabled,
        RecordErrorKind::Truncated => MarkerVerifierErrorKind::Truncated,
        RecordErrorKind::TrailingBytes => MarkerVerifierErrorKind::TrailingBytes,
        RecordErrorKind::Malformed => MarkerVerifierErrorKind::Malformed,
        RecordErrorKind::InvalidValue => MarkerVerifierErrorKind::InvalidValue,
        RecordErrorKind::ScopeMismatch => MarkerVerifierErrorKind::ScopeMismatch,
        RecordErrorKind::MonotonicityViolation => MarkerVerifierErrorKind::MonotonicityViolation,
        RecordErrorKind::Incomplete => MarkerVerifierErrorKind::Incomplete,
    };
    MarkerVerifierError::at(kind, field, error.offset)
}

fn lift_wire(error: WireError, field: &'static str) -> MarkerVerifierError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => MarkerVerifierErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => MarkerVerifierErrorKind::NotEnabled,
        WireErrorKind::Truncated => MarkerVerifierErrorKind::Truncated,
        WireErrorKind::TrailingBytes => MarkerVerifierErrorKind::TrailingBytes,
        WireErrorKind::Malformed => MarkerVerifierErrorKind::Malformed,
        WireErrorKind::InvalidValue | WireErrorKind::NonAdjacentSeal => {
            MarkerVerifierErrorKind::InvalidValue
        }
        WireErrorKind::ScopeMismatch => MarkerVerifierErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation => MarkerVerifierErrorKind::MonotonicityViolation,
    };
    MarkerVerifierError::at(kind, field, error.offset)
}

/// External replay facts whose owners are outside this verifier.
///
/// Every fact must be established exactly for the evidenced use position. A
/// caller must not set these from the mere presence of a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MarkerExternalFacts {
    /// Signer certificate was valid at the evidenced use position.
    pub signer_certificate_valid: bool,
    /// Signer certificate has the redacted-marker usage bit.
    pub marker_usage_enrolled: bool,
    /// Authorization was performed by a distinct human as required by policy.
    pub distinct_human_authorization: bool,
    /// Policy permits this redaction at the marker policy epoch.
    pub policy_permits_redaction: bool,
    /// Legal-hold and purge replay permit the exact marker status through the covering cut.
    pub legalhold_permits_status: bool,
    /// Every relevant legal-hold/purge event through the covering cut was replayed.
    pub purge_events_replayed: bool,
    /// Region, purpose and ACL permit this export/import use.
    pub purpose_acl_permitted: bool,
}

impl MarkerExternalFacts {
    /// All external replay predicates hold.
    pub const PERMITTED: Self = Self {
        signer_certificate_valid: true,
        marker_usage_enrolled: true,
        distinct_human_authorization: true,
        policy_permits_redaction: true,
        legalhold_permits_status: true,
        purge_events_replayed: true,
        purpose_acl_permitted: true,
    };
}

/// Scope and cut pins for marker evidence verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerVerifierPins<'a> {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal log.
    pub journal_log: [u8; 16],
    /// Repository whose acceptance event committed the original object.
    pub repo: [u8; 16],
    /// Target repository/artifact log named in the marker scope.
    pub target_log: [u8; 16],
    /// Native hash of the pinned journal and target log.
    pub native_hash: HashAlg,
    /// Exact regional tag.
    pub region: &'a [u8],
    /// Verified authority-journal cut size; all named positions must be below it.
    pub journal_cut_size: u64,
}

/// Exact journal leaf and projected subject payload for one witnessed event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessedPayload<'a> {
    /// Exact authority-event payload that is the journal Merkle leaf.
    pub journal_event: &'a [u8],
    /// Exact projected subject payload committed by the event.
    pub subject_payload: &'a [u8],
}

/// Witnessed original-object evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginalCommitmentEvidence<'a> {
    /// Type-2 repository acceptance event and its `action/v2` subject payload.
    pub witnessed: WitnessedPayload<'a>,
    /// Exact preimage of the marker's `originalHeader` typed ID, when supplied.
    pub original_header_preimage: Option<&'a [u8]>,
}

/// Evidence bundle required for redacted-marker proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MarkerEvidence<'a> {
    /// Original immutable commitment evidence at the outer `originalJSeq`.
    pub original: Option<OriginalCommitmentEvidence<'a>>,
    /// Redaction authorization evidence at the outer `authJSeq`.
    pub authorization: Option<WitnessedPayload<'a>>,
    /// Latest redaction status evidence at the outer `lastStatusJSeq`.
    pub latest_status: Option<WitnessedPayload<'a>>,
}

/// Input to marker evidence verification.
pub struct MarkerVerifierInput<'a> {
    /// Exact `redacted/v1` payload bytes.
    pub marker: &'a [u8],
    /// Detached signature algorithm bytes; must equal the marker signed header.
    pub signature_algorithm: &'a [u8],
    /// Detached signature bytes over the exact marker payload.
    pub signature: &'a [u8],
    /// Outer sequence of the original immutable commitment.
    pub original_jseq: u64,
    /// Outer sequence of the redaction authorization evidence.
    pub auth_jseq: u64,
    /// Outer sequence of the latest status transition evidence.
    pub last_status_jseq: u64,
    /// Profiles active for signed payload headers.
    pub profiles: &'a ProfileSet,
    /// External scope and cut pins.
    pub pins: MarkerVerifierPins<'a>,
    /// Native hash implementation boundary.
    pub hasher: &'a dyn NativeHasher,
    /// Detached marker signature verification boundary.
    pub marker_signatures: &'a dyn MarkerSignatureVerifier,
    /// External replay and authorization facts.
    pub external_facts: MarkerExternalFacts,
    /// Witnessed evidence bundle.
    pub evidence: MarkerEvidence<'a>,
}

impl fmt::Debug for MarkerVerifierInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarkerVerifierInput")
            .field("marker_len", &self.marker.len())
            .field("signature_algorithm", &self.signature_algorithm)
            .field("signature_len", &self.signature.len())
            .field("original_jseq", &self.original_jseq)
            .field("auth_jseq", &self.auth_jseq)
            .field("last_status_jseq", &self.last_status_jseq)
            .field("profiles", &self.profiles)
            .field("pins", &self.pins)
            .field("external_facts", &self.external_facts)
            .field("evidence_present", &self.evidence_present())
            .finish_non_exhaustive()
    }
}

impl MarkerVerifierInput<'_> {
    fn evidence_present(&self) -> (bool, bool, bool) {
        (
            self.evidence.original.is_some(),
            self.evidence.authorization.is_some(),
            self.evidence.latest_status.is_some(),
        )
    }
}

/// A verified marker and the exact facts object role closure may consume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMarkerEvidence {
    /// Decoded marker payload.
    pub marker: Redacted,
    /// Facts proven by this verifier plus the explicitly injected owner facts.
    pub proof_facts: MarkerProofFacts,
    /// Typed payload ID of the original `action/v2` subject.
    pub original_action_payload: TypedId,
    /// Typed payload ID of the authorization `redaction/v1` subject.
    pub authorization_payload: TypedId,
    /// Typed payload ID of the latest-status `redaction/v1` subject.
    pub latest_status_payload: TypedId,
}

fn require(condition: bool, field: &'static str) -> Result<(), MarkerVerifierError> {
    if condition {
        Ok(())
    } else {
        Err(err(MarkerVerifierErrorKind::ScopeMismatch, field))
    }
}

fn require_id(
    actual: &TypedId,
    expected: &TypedId,
    field: &'static str,
) -> Result<(), MarkerVerifierError> {
    require(actual == expected, field)
}

fn typed_payload_id(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<TypedId, MarkerVerifierError> {
    let digest = hasher
        .hash(alg, bytes)
        .filter(|digest| digest.len() == alg.width())
        .ok_or_else(|| err(MarkerVerifierErrorKind::NotEnabled, field))?;
    Ok(TypedId { alg, digest })
}

fn check_native_id(
    id: &TypedId,
    native: HashAlg,
    field: &'static str,
) -> Result<(), MarkerVerifierError> {
    if id.alg != native || id.digest.len() != native.width() {
        return Err(err(MarkerVerifierErrorKind::ScopeMismatch, field));
    }
    Ok(())
}

fn projection_event(
    bytes: &[u8],
    profiles: &ProfileSet,
    expected_type: EventType,
    expected_seq: u64,
    pins: &MarkerVerifierPins<'_>,
    field: &'static str,
) -> Result<ProjectionBody, MarkerVerifierError> {
    let event =
        authority_event::decode(bytes, profiles).map_err(|error| lift_wire(error, field))?;
    if event.event_type != expected_type {
        return Err(err(MarkerVerifierErrorKind::InvalidValue, field));
    }
    require(event.domain == pins.domain, "event.domain")?;
    require(event.seq == expected_seq, "event.seq")?;
    match event.body {
        Body::Projection(projection) => {
            require(
                projection.journal_log == pins.journal_log,
                "event.journalLog",
            )?;
            require(projection.repo == pins.repo, "event.repo")?;
            require(
                projection.candidate.len() == pins.native_hash.width(),
                "event.candidate",
            )?;
            Ok(*projection)
        }
        _ => Err(err(MarkerVerifierErrorKind::InvalidValue, field)),
    }
}

fn projected_payload_id(
    input: &MarkerVerifierInput<'_>,
    projection: &ProjectionBody,
    payload: &[u8],
    field: &'static str,
) -> Result<TypedId, MarkerVerifierError> {
    let id = typed_payload_id(input.hasher, input.pins.native_hash, payload, field)?;
    require(id.digest == projection.candidate, "event.candidate")?;
    Ok(id)
}

fn bind_redaction_scope(
    redaction: &Redaction,
    marker: &Redacted,
    pins: &MarkerVerifierPins<'_>,
    prefix: &'static str,
) -> Result<(), MarkerVerifierError> {
    require(redaction.ctx.domain == pins.domain, "redaction.domain")?;
    require(
        redaction.ctx.journal == pins.journal_log,
        "redaction.journal",
    )?;
    require(redaction.ctx.repo == Some(pins.repo), "redaction.repo")?;
    require(
        redaction.ctx.target_log == pins.target_log,
        "redaction.targetLog",
    )?;
    require(
        redaction.ctx.policy_epoch == marker.ctx.policy_epoch,
        "redaction.policyEpoch",
    )?;
    require_id(&redaction.original, &marker.original, "redaction.original")?;
    require(
        redaction.original_seq == marker.original_jseq,
        "redaction.originalSeq",
    )?;
    require(
        redaction.generation == marker.tombstone_generation,
        "redaction.generation",
    )?;
    require(redaction.region == marker.region, "redaction.region")?;
    require(redaction.region.as_slice() == pins.region, prefix)?;
    Ok(())
}

fn verify_original(
    input: &MarkerVerifierInput<'_>,
    marker: &Redacted,
    evidence: OriginalCommitmentEvidence<'_>,
) -> Result<TypedId, MarkerVerifierError> {
    let projection = projection_event(
        evidence.witnessed.journal_event,
        input.profiles,
        EventType::RepoAccepted,
        input.original_jseq,
        &input.pins,
        "originalEvidence.event",
    )?;
    let payload_id = projected_payload_id(
        input,
        &projection,
        evidence.witnessed.subject_payload,
        "originalEvidence.payload",
    )?;
    let expect = ActionExpect {
        domain: input.pins.domain,
        repo_log: input.pins.target_log,
        repo_id: input.pins.repo,
        native: input.pins.native_hash,
    };
    let action = ActionV2::decode(evidence.witnessed.subject_payload, &expect)
        .map_err(|error| lift_record(error, "originalEvidence.action"))?;
    action
        .admit(input.profiles)
        .map_err(|error| lift_record(error, "originalEvidence.action.profile"))?;
    require(
        action.outputs.iter().any(|id| id == &marker.original),
        "originalCommitment",
    )?;
    let header_preimage = evidence
        .original_header_preimage
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "originalHeader"))?;
    if header_preimage.is_empty() {
        return Err(err(MarkerVerifierErrorKind::InvalidValue, "originalHeader"));
    }
    let header_id = typed_payload_id(
        input.hasher,
        marker.original_header.alg,
        header_preimage,
        "originalHeader",
    )?;
    require_id(&header_id, &marker.original_header, "originalHeader")?;
    Ok(payload_id)
}

fn verify_redaction_payload(
    input: &MarkerVerifierInput<'_>,
    marker: &Redacted,
    evidence: WitnessedPayload<'_>,
    expected_seq: u64,
    event_field: &'static str,
    payload_field: &'static str,
) -> Result<(Redaction, TypedId), MarkerVerifierError> {
    let projection = projection_event(
        evidence.journal_event,
        input.profiles,
        EventType::RedactionCommitted,
        expected_seq,
        &input.pins,
        event_field,
    )?;
    let payload_id =
        projected_payload_id(input, &projection, evidence.subject_payload, payload_field)?;
    let redaction = Redaction::decode(evidence.subject_payload)
        .map_err(|error| lift_record(error, payload_field))?;
    redaction
        .header
        .admit(input.profiles)
        .map_err(|error| lift_record(error, payload_field))?;
    bind_redaction_scope(&redaction, marker, &input.pins, payload_field)?;
    Ok((redaction, payload_id))
}

fn require_external(facts: MarkerExternalFacts) -> Result<(), MarkerVerifierError> {
    require(facts.signer_certificate_valid, "signerCertificate")?;
    require(facts.marker_usage_enrolled, "markerUsage")?;
    require(
        facts.distinct_human_authorization,
        "distinctHumanAuthorization",
    )?;
    require(facts.policy_permits_redaction, "policy")?;
    require(facts.legalhold_permits_status, "legalhold")?;
    require(facts.purge_events_replayed, "purgeReplay")?;
    require(facts.purpose_acl_permitted, "purposeAcl")?;
    Ok(())
}

/// Verifies a native signed `redacted/v1` marker and its witnessed evidence.
///
/// Missing evidence is [`MarkerVerifierErrorKind::Incomplete`], not a partially
/// verified proof. On success, `original_commitment_witnessed` is set because
/// the original acceptance evidence was decoded, hashed and bound here. The
/// remaining booleans in [`MarkerProofFacts`] reflect the explicitly injected
/// owner facts and are checked before success.
pub fn verify_marker_evidence(
    input: &MarkerVerifierInput<'_>,
) -> Result<VerifiedMarkerEvidence, MarkerVerifierError> {
    if input.original_jseq >= input.auth_jseq || input.auth_jseq > input.last_status_jseq {
        return Err(err(
            MarkerVerifierErrorKind::MonotonicityViolation,
            "evidenceOrder",
        ));
    }
    if input.last_status_jseq >= input.pins.journal_cut_size {
        return Err(err(MarkerVerifierErrorKind::Incomplete, "journalCut"));
    }

    let marker = Redacted::decode(input.marker).map_err(|error| lift_record(error, "marker"))?;
    marker
        .header
        .admit(input.profiles)
        .map_err(|error| lift_record(error, "marker.profile"))?;
    require(marker.ctx.domain == input.pins.domain, "marker.domain")?;
    require(
        marker.ctx.journal == input.pins.journal_log,
        "marker.journal",
    )?;
    require(marker.ctx.repo == Some(input.pins.repo), "marker.repo")?;
    require(
        marker.ctx.target_log == input.pins.target_log,
        "marker.targetLog",
    )?;
    require(marker.region.as_slice() == input.pins.region, "region")?;
    require(
        input.signature_algorithm == marker.header.algorithm.as_slice(),
        "sigAlg",
    )?;
    require(
        marker.original_jseq == input.original_jseq,
        "marker.originalJseq",
    )?;
    check_native_id(&marker.original, input.pins.native_hash, "marker.original")?;
    check_native_id(
        &marker.original_header,
        input.pins.native_hash,
        "marker.originalHeader",
    )?;
    check_native_id(
        &marker.redaction_authorization,
        input.pins.native_hash,
        "marker.redactionAuthorization",
    )?;

    let original_evidence = input
        .evidence
        .original
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "originalEvidence"))?;
    let authorization_evidence = input
        .evidence
        .authorization
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "redactionEvidence"))?;
    let status_evidence = input
        .evidence
        .latest_status
        .ok_or_else(|| err(MarkerVerifierErrorKind::Incomplete, "statusEvidence"))?;

    let original_action_payload = verify_original(input, &marker, original_evidence)?;
    let (authorization, authorization_payload) = verify_redaction_payload(
        input,
        &marker,
        authorization_evidence,
        input.auth_jseq,
        "redactionEvidence.event",
        "redactionEvidence.payload",
    )?;
    require_id(
        &authorization_payload,
        &marker.redaction_authorization,
        "redactionAuthorization",
    )?;
    if authorization.phase != 1 {
        return Err(err(
            MarkerVerifierErrorKind::InvalidValue,
            "authorization.phase",
        ));
    }
    if authorization.generation == 1 {
        require(
            authorization.prev_status_digest.is_empty(),
            "authorization.prev",
        )?;
    } else {
        require(
            !authorization.prev_status_digest.is_empty(),
            "authorization.prev",
        )?;
    }
    require(
        authorization.auth_digest_ref.is_empty(),
        "authorization.authRef",
    )?;

    let (latest_status, latest_status_payload) = verify_redaction_payload(
        input,
        &marker,
        status_evidence,
        input.last_status_jseq,
        "statusEvidence.event",
        "statusEvidence.payload",
    )?;
    require(
        latest_status.reason == marker.reason_code,
        "statusEvidence.reason",
    )?;
    if input.auth_jseq == input.last_status_jseq {
        require(
            latest_status_payload == authorization_payload,
            "statusEvidence.payload",
        )?;
    } else if latest_status.phase == 1 {
        return Err(err(
            MarkerVerifierErrorKind::InvalidValue,
            "statusEvidence.phase",
        ));
    }

    require_external(input.external_facts)?;

    match input.marker_signatures.verify_marker_signature(
        &marker,
        input.marker,
        input.signature_algorithm,
        input.signature,
    ) {
        None => return Err(err(MarkerVerifierErrorKind::NotEnabled, "sigAlg")),
        Some(false) => return Err(err(MarkerVerifierErrorKind::ScopeMismatch, "sig")),
        Some(true) => {}
    }

    let proof_facts = MarkerProofFacts {
        original: marker.original.clone(),
        original_jseq: input.original_jseq,
        original_header: marker.original_header.clone(),
        redaction_authorization: marker.redaction_authorization.clone(),
        tombstone_generation: marker.tombstone_generation,
        status: marker.status,
        reason_code: marker.reason_code,
        policy_epoch: marker.ctx.policy_epoch,
        signer_key_ids: marker.header.key_ids.clone(),
        auth_jseq: input.auth_jseq,
        last_status_jseq: input.last_status_jseq,
        signer_certificate_valid: input.external_facts.signer_certificate_valid,
        marker_usage_enrolled: input.external_facts.marker_usage_enrolled,
        original_commitment_witnessed: true,
        distinct_human_authorization: input.external_facts.distinct_human_authorization,
        policy_permits_redaction: input.external_facts.policy_permits_redaction,
        legalhold_permits_status: input.external_facts.legalhold_permits_status,
        purge_events_replayed: input.external_facts.purge_events_replayed,
        purpose_acl_permitted: input.external_facts.purpose_acl_permitted,
    };

    Ok(VerifiedMarkerEvidence {
        marker,
        proof_facts,
        original_action_payload,
        authorization_payload,
        latest_status_payload,
    })
}
