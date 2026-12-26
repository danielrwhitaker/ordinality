//! Object role closure for kind-2 proof capsules (task 2.27).
//!
//! Section 12 is the sole CAS raw-or-marker carrier. This verifier closes the
//! capsule manifest's object-ID set exactly against section 12 and classifies
//! each object as either verified raw content or a verified redaction-state
//! commitment. Raw content must hash exactly to its manifest object ID. A
//! marker never verifies raw content and never verifies global erasure: it is
//! accepted only as an authenticated `redacted/v1` commitment bound to the
//! manifest scope, the pinned region, exact sequence links, witness evidence
//! and caller-established redaction replay facts.
//!
//! The verifier is sans-I/O. Hashing, marker signature verification,
//! certificate use, authorization, policy, legal-hold and purge replay are
//! caller-supplied boundaries. `historical_paths` must be the exact inclusion
//! needs already accepted by `verify_native_role_paths`; this module checks
//! that the journal positions named by a marker are covered by those exact
//! needs and never treats the presence of a marker signer as blind trust.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::native_role_paths::HistoricalPathNeed;
use crate::proof_preimage::{
    capsule_typed_id, decode_capsule_section12_borrowed, validate_manifest_ids, InputRef,
    NativeHasher, PreimageError, PreimageErrorKind,
};
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind, TypedId};
use pqvcs_server_ops::redacted::{CapsuleVariant, CapsuleVariantRef, Redacted};
use pqvcs_wire::capsule::Capsule;

/// Capsule section carrying raw CAS bytes or redacted-object markers.
pub const OBJECT_SECTION: u64 = 12;

/// Why object role closure was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObjectClosureErrorKind {
    /// The bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// A hash, signature algorithm, profile or regional-marker capability is not enabled.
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
    /// A counter or journal sequence moves backward or repeats where precedence is required.
    MonotonicityViolation,
    /// A required section, object, witness or fact is absent.
    Incomplete,
    /// A supplied object fact is not consumed by the closed manifest set.
    UnusedInput,
}

impl ObjectClosureErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_OBJECT_CLOSURE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_OBJECT_CLOSURE_NOT_ENABLED",
            Self::Truncated => "ERR_OBJECT_CLOSURE_TRUNCATED",
            Self::TrailingBytes => "ERR_OBJECT_CLOSURE_TRAILING_BYTES",
            Self::Malformed => "ERR_OBJECT_CLOSURE_MALFORMED",
            Self::InvalidValue => "ERR_OBJECT_CLOSURE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_OBJECT_CLOSURE_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_OBJECT_CLOSURE_MONOTONICITY",
            Self::Incomplete => "ERR_OBJECT_CLOSURE_INCOMPLETE",
            Self::UnusedInput => "ERR_OBJECT_CLOSURE_UNUSED_INPUT",
        }
    }
}

/// A closure refusal. Byte offsets are preserved for codec failures; semantic
/// failures use offset zero and a stable field name rather than payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectClosureError {
    /// Refusal label.
    pub kind: ObjectClosureErrorKind,
    /// Byte offset for byte-backed failures, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name; never proof payload bytes.
    pub field: &'static str,
}

impl_positioned_error!(ObjectClosureError, offset, "{} in {} at byte {}");

impl ObjectClosureError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    fn new(kind: ObjectClosureErrorKind, field: &'static str) -> Self {
        Self {
            kind,
            offset: 0,
            field,
        }
    }

    fn at(kind: ObjectClosureErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }
}

fn err(kind: ObjectClosureErrorKind, field: &'static str) -> ObjectClosureError {
    ObjectClosureError::new(kind, field)
}

fn lift_record(error: RecordError, field: &'static str) -> ObjectClosureError {
    let kind = match error.kind {
        RecordErrorKind::UnknownRecord => ObjectClosureErrorKind::UnknownRecord,
        RecordErrorKind::NotEnabled => ObjectClosureErrorKind::NotEnabled,
        RecordErrorKind::Truncated => ObjectClosureErrorKind::Truncated,
        RecordErrorKind::TrailingBytes => ObjectClosureErrorKind::TrailingBytes,
        RecordErrorKind::Malformed => ObjectClosureErrorKind::Malformed,
        RecordErrorKind::InvalidValue => ObjectClosureErrorKind::InvalidValue,
        RecordErrorKind::ScopeMismatch => ObjectClosureErrorKind::ScopeMismatch,
        RecordErrorKind::MonotonicityViolation => ObjectClosureErrorKind::MonotonicityViolation,
        RecordErrorKind::Incomplete => ObjectClosureErrorKind::Incomplete,
    };
    ObjectClosureError::at(kind, field, error.offset)
}

fn lift_preimage(error: PreimageError) -> ObjectClosureError {
    let kind = match error.kind {
        PreimageErrorKind::UnknownRecord => ObjectClosureErrorKind::UnknownRecord,
        PreimageErrorKind::NotEnabled => ObjectClosureErrorKind::NotEnabled,
        PreimageErrorKind::Truncated => ObjectClosureErrorKind::Truncated,
        PreimageErrorKind::TrailingBytes => ObjectClosureErrorKind::TrailingBytes,
        PreimageErrorKind::Malformed => ObjectClosureErrorKind::Malformed,
        PreimageErrorKind::InvalidValue => ObjectClosureErrorKind::InvalidValue,
        PreimageErrorKind::ScopeMismatch => ObjectClosureErrorKind::ScopeMismatch,
        PreimageErrorKind::Incomplete | PreimageErrorKind::RegistryIncomplete => {
            ObjectClosureErrorKind::Incomplete
        }
        PreimageErrorKind::UnusedInput => ObjectClosureErrorKind::UnusedInput,
    };
    let field = match error.reference {
        Some(InputRef::Section(OBJECT_SECTION)) | None => "section12",
        Some(InputRef::Section(_)) => "section",
        Some(InputRef::Object(_)) => "object",
        Some(InputRef::Statement(_)) => "statement",
        Some(InputRef::Preimage(_)) => "preimage",
    };
    ObjectClosureError::at(kind, field, error.offset)
}

/// External pins and capabilities for object closure verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectClosurePins<'a> {
    /// Native hash algorithm pinned for the target log family.
    pub native_hash: HashAlg,
    /// Authority journal log carrying original, authorization and status evidence.
    pub journal_log: [u8; 16],
    /// Target repository or artifact log whose object references are being proved.
    pub target_log: [u8; 16],
    /// Immutable region tag pinned from genesis. Markers in any other region refuse.
    pub region: &'a [u8],
    /// Whether redacted-marker proof verification is enabled by local policy.
    pub regional_markers_enabled: bool,
    /// Covering authority-journal cut size (`lastStatusJSeq` must be below it).
    pub journal_cut_size: u64,
    /// Payload ID of the verified journal checkpoint that defines the cut.
    pub journal_checkpoint: TypedId,
}

/// Exact caller-established replay and authorization facts for one marker.
///
/// The exact identifier and sequence fields must equal the decoded marker and
/// its outer section-12 sequence links. The boolean facts are deliberately
/// separate: they are outcomes of certificate lifecycle, authorization,
/// policy, legal-hold and purge replay owners, not facts this section verifier
/// can infer from the marker alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerProofFacts {
    /// Original object ID named by the marker.
    pub original: TypedId,
    /// Journal sequence of the original immutable commitment.
    pub original_jseq: u64,
    /// Original object header committed before redaction.
    pub original_header: TypedId,
    /// Redaction authorization payload ID named by the marker.
    pub redaction_authorization: TypedId,
    /// Tombstone generation named by the marker.
    pub tombstone_generation: u64,
    /// Status discriminant named by the marker.
    pub status: u64,
    /// Reason discriminant named by the marker.
    pub reason_code: u64,
    /// Policy epoch in the marker scope.
    pub policy_epoch: u64,
    /// Exact signer component Key_IDs in the marker signed header.
    pub signer_key_ids: Vec<[u8; 48]>,
    /// Journal sequence of the authorization evidence.
    pub auth_jseq: u64,
    /// Journal sequence of the latest status transition evidence.
    pub last_status_jseq: u64,
    /// Signer certificate was valid at the evidenced use position.
    pub signer_certificate_valid: bool,
    /// Signer certificate has the redacted-marker usage bit.
    pub marker_usage_enrolled: bool,
    /// The leaf at `original_jseq` was replayed as a commitment to `original`.
    pub original_commitment_witnessed: bool,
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

/// Pure detached `redacted/v1` signature verification boundary.
///
/// Return `Some(true)` for a valid signature, `Some(false)` for a malformed or
/// invalid signature, and `None` when the signature algorithm is not enabled.
/// The decoded marker is supplied so implementations can resolve the exact
/// signer certificate and component keys outside the sans-I/O core.
pub trait MarkerSignatureVerifier: fmt::Debug {
    /// Verifies `signature` over the exact `redacted/v1` payload bytes.
    fn verify_marker_signature(
        &self,
        marker: &Redacted,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool>;
}

impl<F> MarkerSignatureVerifier for F
where
    F: Fn(&Redacted, &[u8], &[u8], &[u8]) -> Option<bool> + fmt::Debug,
{
    fn verify_marker_signature(
        &self,
        marker: &Redacted,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        self(marker, payload, algorithm, signature)
    }
}

/// Input to object role closure verification.
pub struct ObjectClosureInput<'a> {
    /// Decoded kind-2 proof capsule.
    pub capsule: &'a Capsule<'a>,
    /// Profiles active for signed marker headers.
    pub profiles: &'a ProfileSet,
    /// External pins and capabilities.
    pub pins: ObjectClosurePins<'a>,
    /// Whether export/import purpose and ACL checks permit both raw and marker roles.
    pub export_permitted: bool,
    /// Native hash implementation boundary.
    pub hasher: &'a dyn NativeHasher,
    /// Detached marker signature verification boundary.
    pub marker_signatures: &'a dyn MarkerSignatureVerifier,
    /// Exact replay facts for marker-carried objects.
    pub marker_facts: &'a [MarkerProofFacts],
    /// Exact role-7 historical needs already accepted by native role path verification.
    pub historical_paths: &'a [HistoricalPathNeed<'a>],
}

impl fmt::Debug for ObjectClosureInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectClosureInput")
            .field("section_count", &self.capsule.sections.len())
            .field("profiles", &self.profiles)
            .field("pins", &self.pins)
            .field("export_permitted", &self.export_permitted)
            .field("marker_facts", &self.marker_facts)
            .field("historical_path_count", &self.historical_paths.len())
            .finish_non_exhaustive()
    }
}

/// Assurance produced for one object. `RedactedCommitment` is explicitly not
/// raw-content assurance and not global-erasure assurance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerifiedObjectRole {
    /// Exact raw bytes hashed to the manifest object ID.
    RawContent,
    /// Authenticated marker committing to redaction state for the original ID.
    RedactedCommitment,
}

/// One verified section-12 object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedObject {
    /// Manifest object ID closed by this item.
    pub original: TypedId,
    /// Which role was verified.
    pub role: VerifiedObjectRole,
    /// Marker status when the role is a redacted commitment.
    pub redaction_status: Option<u64>,
    /// Tombstone generation when the role is a redacted commitment.
    pub tombstone_generation: Option<u64>,
}

/// The closed object registry. Iteration order is section-12 canonical order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedObjectClosure {
    /// Every manifest object exactly once.
    pub objects: Vec<VerifiedObject>,
    /// Number of raw-content objects.
    pub raw_count: usize,
    /// Number of redacted-commitment objects.
    pub redacted_count: usize,
}

fn require_fact(valid: bool, field: &'static str) -> Result<(), ObjectClosureError> {
    if valid {
        Ok(())
    } else {
        Err(err(ObjectClosureErrorKind::ScopeMismatch, field))
    }
}

fn manifest_object_ids(capsule: &Capsule<'_>) -> Result<BTreeSet<TypedId>, ObjectClosureError> {
    validate_manifest_ids(&capsule.manifest).map_err(lift_preimage)?;
    let mut out = BTreeSet::new();
    for id in &capsule.manifest.objects {
        let typed = capsule_typed_id(id).map_err(lift_preimage)?;
        if !out.insert(typed) {
            return Err(err(ObjectClosureErrorKind::InvalidValue, "manifest.object"));
        }
    }
    Ok(out)
}

fn fact_map(
    facts: &[MarkerProofFacts],
) -> Result<BTreeMap<TypedId, &MarkerProofFacts>, ObjectClosureError> {
    let mut out = BTreeMap::new();
    for fact in facts {
        if fact.original.digest.len() != fact.original.alg.width() {
            return Err(err(
                ObjectClosureErrorKind::Malformed,
                "markerFacts.original",
            ));
        }
        if out.insert(fact.original.clone(), fact).is_some() {
            return Err(err(
                ObjectClosureErrorKind::InvalidValue,
                "markerFacts.duplicate",
            ));
        }
    }
    Ok(out)
}

fn compare_typed_id(
    actual: &TypedId,
    expected: &TypedId,
    field: &'static str,
) -> Result<(), ObjectClosureError> {
    if actual == expected {
        Ok(())
    } else {
        Err(err(ObjectClosureErrorKind::ScopeMismatch, field))
    }
}

fn compare_u64(actual: u64, expected: u64, field: &'static str) -> Result<(), ObjectClosureError> {
    if actual == expected {
        Ok(())
    } else {
        Err(err(ObjectClosureErrorKind::ScopeMismatch, field))
    }
}

fn inclusion_index(
    paths: &[HistoricalPathNeed<'_>],
    journal_log: [u8; 16],
    journal_cut_size: u64,
    checkpoint: &TypedId,
) -> BTreeSet<u64> {
    paths
        .iter()
        .filter_map(|need| match need {
            HistoricalPathNeed::Inclusion(inclusion) => (inclusion.log == journal_log
                && inclusion.head_payload == *checkpoint
                && inclusion.index < inclusion.size
                && inclusion.size <= journal_cut_size
                && !inclusion.leaf.is_empty())
            .then_some(inclusion.index),
            HistoricalPathNeed::Extension(_) => None,
        })
        .collect()
}

fn require_inclusion(inclusions: &BTreeSet<u64>, index: u64) -> Result<(), ObjectClosureError> {
    if inclusions.contains(&index) {
        Ok(())
    } else {
        Err(err(ObjectClosureErrorKind::Incomplete, "witness"))
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_marker(
    input: &ObjectClosureInput<'_>,
    original: &TypedId,
    marker: &[u8],
    sig_alg: &[u8],
    sig: &[u8],
    original_jseq: u64,
    auth_jseq: u64,
    last_status_jseq: u64,
    facts: &BTreeMap<TypedId, &MarkerProofFacts>,
    inclusions: &BTreeSet<u64>,
    consumed_facts: &mut BTreeSet<TypedId>,
) -> Result<VerifiedObject, ObjectClosureError> {
    if !input.pins.regional_markers_enabled {
        return Err(err(ObjectClosureErrorKind::NotEnabled, "regionalMarker"));
    }
    if last_status_jseq >= input.pins.journal_cut_size {
        return Err(err(ObjectClosureErrorKind::Incomplete, "journalCut"));
    }

    let decoded = Redacted::decode(marker).map_err(|e| lift_record(e, "marker"))?;
    decoded
        .header
        .admit(input.profiles)
        .map_err(|e| lift_record(e, "marker.profile"))?;

    let manifest = &input.capsule.manifest;
    require_fact(decoded.ctx.domain == manifest.domain, "marker.domain")?;
    require_fact(decoded.ctx.repo == Some(manifest.repo), "marker.repo")?;
    require_fact(
        decoded.ctx.journal == input.pins.journal_log,
        "marker.journal",
    )?;
    require_fact(
        decoded.ctx.target_log == input.pins.target_log,
        "marker.targetLog",
    )?;
    require_fact(decoded.region.as_slice() == input.pins.region, "region")?;
    require_fact(sig_alg == decoded.header.algorithm.as_slice(), "sigAlg")?;

    let fact = facts
        .get(original)
        .copied()
        .ok_or_else(|| err(ObjectClosureErrorKind::Incomplete, "markerFacts"))?;
    compare_typed_id(&fact.original, original, "markerFacts.original")?;
    compare_u64(
        fact.original_jseq,
        original_jseq,
        "markerFacts.originalJseq",
    )?;
    compare_typed_id(
        &fact.original_header,
        &decoded.original_header,
        "markerFacts.originalHeader",
    )?;
    compare_typed_id(
        &fact.redaction_authorization,
        &decoded.redaction_authorization,
        "markerFacts.redactionAuthorization",
    )?;
    compare_u64(
        fact.tombstone_generation,
        decoded.tombstone_generation,
        "markerFacts.tombstoneGeneration",
    )?;
    compare_u64(fact.status, decoded.status, "markerFacts.status")?;
    compare_u64(
        fact.reason_code,
        decoded.reason_code,
        "markerFacts.reasonCode",
    )?;
    compare_u64(
        fact.policy_epoch,
        decoded.ctx.policy_epoch,
        "markerFacts.policyEpoch",
    )?;
    require_fact(
        fact.signer_key_ids == decoded.header.key_ids,
        "markerFacts.signerKeyIds",
    )?;
    compare_u64(fact.auth_jseq, auth_jseq, "markerFacts.authJseq")?;
    compare_u64(
        fact.last_status_jseq,
        last_status_jseq,
        "markerFacts.lastStatusJseq",
    )?;

    require_fact(fact.signer_certificate_valid, "signerCertificate")?;
    require_fact(fact.marker_usage_enrolled, "markerUsage")?;
    require_fact(fact.original_commitment_witnessed, "originalCommitment")?;
    require_fact(
        fact.distinct_human_authorization,
        "distinctHumanAuthorization",
    )?;
    require_fact(fact.policy_permits_redaction, "policy")?;
    require_fact(fact.legalhold_permits_status, "legalhold")?;
    require_fact(fact.purge_events_replayed, "purgeReplay")?;
    require_fact(fact.purpose_acl_permitted, "purposeAcl")?;

    require_inclusion(inclusions, original_jseq)?;
    require_inclusion(inclusions, auth_jseq)?;
    require_inclusion(inclusions, last_status_jseq)?;

    match input
        .marker_signatures
        .verify_marker_signature(&decoded, marker, sig_alg, sig)
    {
        None => Err(err(ObjectClosureErrorKind::NotEnabled, "sigAlg")),
        Some(false) => Err(err(ObjectClosureErrorKind::ScopeMismatch, "sig")),
        Some(true) => {
            consumed_facts.insert(original.clone());
            Ok(VerifiedObject {
                original: original.clone(),
                role: VerifiedObjectRole::RedactedCommitment,
                redaction_status: Some(decoded.status),
                tombstone_generation: Some(decoded.tombstone_generation),
            })
        }
    }
}

fn verify_raw(
    hasher: &dyn NativeHasher,
    original: &TypedId,
    bytes: &[u8],
) -> Result<VerifiedObject, ObjectClosureError> {
    let digest = hasher
        .hash(original.alg, bytes)
        .filter(|digest| digest.len() == original.alg.width())
        .ok_or_else(|| err(ObjectClosureErrorKind::NotEnabled, "hash"))?;
    require_fact(digest == original.digest, "object")?;
    Ok(VerifiedObject {
        original: original.clone(),
        role: VerifiedObjectRole::RawContent,
        redaction_status: None,
        tombstone_generation: None,
    })
}

/// Verifies the exact object role closure carried in capsule section 12.
///
/// The manifest object-ID set is closed exactly: a missing object is
/// incomplete and an extra section-12 object or unused marker-fact input is
/// refused. Success never claims global erasure; redacted entries are reported
/// only as [`VerifiedObjectRole::RedactedCommitment`].
pub fn verify_object_role_closure(
    input: &ObjectClosureInput<'_>,
) -> Result<VerifiedObjectClosure, ObjectClosureError> {
    require_fact(input.export_permitted, "export")?;
    let manifest_ids = manifest_object_ids(input.capsule)?;
    require_fact(
        manifest_ids
            .iter()
            .all(|id| id.alg == input.pins.native_hash),
        "nativeHash",
    )?;

    let items = decode_capsule_section12_borrowed(input.capsule.section(OBJECT_SECTION))
        .map_err(lift_preimage)?;
    let inclusions = inclusion_index(
        input.historical_paths,
        input.pins.journal_log,
        input.pins.journal_cut_size,
        &input.pins.journal_checkpoint,
    );
    let mut actual_ids = BTreeSet::new();
    for item in &items {
        if item.original.digest.len() != item.original.alg.width() {
            return Err(err(ObjectClosureErrorKind::Malformed, "object"));
        }
        if item.original.alg != input.pins.native_hash {
            return Err(err(ObjectClosureErrorKind::ScopeMismatch, "nativeHash"));
        }
        if !actual_ids.insert(item.original.clone()) {
            return Err(err(ObjectClosureErrorKind::InvalidValue, "object"));
        }
    }

    if manifest_ids.iter().any(|id| !actual_ids.contains(id)) {
        return Err(err(ObjectClosureErrorKind::Incomplete, "manifest.object"));
    }
    if actual_ids.iter().any(|id| !manifest_ids.contains(id)) {
        return Err(err(ObjectClosureErrorKind::UnusedInput, "section12.object"));
    }

    let facts = fact_map(input.marker_facts)?;
    let mut consumed_facts = BTreeSet::new();
    let mut objects = Vec::with_capacity(items.len());
    let mut raw_count = 0usize;
    let mut redacted_count = 0usize;

    for item in &items {
        let verified = match &item.variant {
            CapsuleVariantRef::CasBytes(bytes) => {
                raw_count = raw_count.saturating_add(1);
                verify_raw(input.hasher, &item.original, bytes)?
            }
            CapsuleVariantRef::Marker(pqvcs_server_ops::redacted::CapsuleVariant::Marker {
                marker,
                sig_alg,
                sig,
                original_jseq,
                auth_jseq,
                last_status_jseq,
            }) => {
                redacted_count = redacted_count.saturating_add(1);
                verify_marker(
                    input,
                    &item.original,
                    marker,
                    sig_alg,
                    sig,
                    *original_jseq,
                    *auth_jseq,
                    *last_status_jseq,
                    &facts,
                    &inclusions,
                    &mut consumed_facts,
                )?
            }
            CapsuleVariantRef::Marker(CapsuleVariant::CasBytes(_)) => {
                unreachable!("borrowed decoder only wraps valid marker content as a marker variant")
            }
        };
        objects.push(verified);
    }

    if input
        .marker_facts
        .iter()
        .any(|fact| !consumed_facts.contains(&fact.original))
    {
        return Err(err(ObjectClosureErrorKind::UnusedInput, "markerFacts"));
    }

    Ok(VerifiedObjectClosure {
        objects,
        raw_count,
        redacted_count,
    })
}
