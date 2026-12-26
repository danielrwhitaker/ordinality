//! Manifest subject replay for proof capsules (task 2.20).
//!
//! This module is the sans-I/O proof-reader binding for capsule sections 1
//! and 2. Section 2 carries exactly one `B(storedProjectedRecord)||B(Jheader)`
//! pair. The stored record is the same `B(envelope/v2)||B(subjectPayload)||
//! L(package)` container used by projection storage; it is decoded, hashed by
//! caller-injected implementations, bound to the manifest and PB, and compared
//! byte-for-byte with the selected form-1 section-6 occurrence.
//!
//! A land subject (manifest kind 1) must be a type-2 `RepoAccepted`
//! projection and must have exactly one section-1 `S(receipt)`. The receipt is
//! decoded under the caller's scope pin and joined to the adjacent type-10
//! issuance seal through [`issuance_seal::check_seal`]. The receipt's entry,
//! tree, sequence and index are then bound exactly to the manifest.
//!
//! An artifact subject (manifest kind 2) must be a type-3 `ArtifactAccepted`
//! projection of an unchanged `artifactsig/v1` statement. It is never parsed
//! as a repo land, has no section-1 receipt and no issuance seal. Besides the
//! portable role-1 signature it must carry the separate scoped role-9
//! promotion package. Structurally the role-9 package must be present once,
//! use the same signer key and signature algorithm as role 1, and match the
//! statement header's first component Key_ID. Cryptographic verification,
//! release-purpose enrolment, exact destination scope and validity at the new
//! acceptance are caller-supplied facts in [`ArtifactPromotionFacts`].
//!
//! The core intentionally has no hash or signature implementation. Every hash
//! is computed through [`NativeHasher`]; a wrong-width or unavailable digest
//! is `NotEnabled`. No proof bytes are copied into an error.

use std::fmt;

use crate::issuance_seal::{self, SealCheck};
use crate::projected_carrier::{self, CarrierKind};
use crate::proof_preimage::{NativeHasher, PreimageError, PreimageForm, PreimageItem};
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, HashAlg, RecordError, TypedId};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};
use pqvcs_server_identity::authority_event::{self, AuthorityEvent, Body, EventType};
use pqvcs_server_identity::endorsement::{Package, Role, MAX_PACKAGES, MAX_SIG_ALG_BYTES};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_ops::envelope_v2::{self, EnvelopeV2, NativeHash};
use pqvcs_server_ops::land_receipt::{self, LandReceiptV1, ReceiptPin};
use pqvcs_wire::capsule::{Capsule, Id as CapsuleId, SubjectKind};

/// Exact unchanged artifact-statement tag, including NUL.
pub const ARTIFACTSUBJECT_TAG: &[u8] = b"pqvcs/artifactsig/v1\0";
/// Longest artifactsig/v1 claim byte string.
const MAX_ARTIFACT_CLAIM_BYTES: usize = 4_096;

/// Why manifest subject replay was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SubjectReplayErrorKind {
    /// Bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// A required hash capability or profile is not enabled.
    NotEnabled,
    /// Input ended inside a field.
    Truncated,
    /// Bytes remained after a complete value.
    TrailingBytes,
    /// A count, length or width was malformed or over a bound.
    Malformed,
    /// A discriminant, arity, canonical order or structural shape was invalid.
    InvalidValue,
    /// A hash, scope, identity or exact byte binding mismatched.
    ScopeMismatch,
    /// The type-10 seal is absent or not adjacent to the land.
    NonAdjacentSeal,
    /// A required section, occurrence or signature package is absent.
    Incomplete,
    /// An artifact subject was placed on the repo-land path.
    ArtifactTreatedAsLand,
    /// The artifact lacks a structurally valid scoped role-9 promotion.
    MissingScopedPromotion,
}

impl SubjectReplayErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_SUBJECT_REPLAY_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_SUBJECT_REPLAY_NOT_ENABLED",
            Self::Truncated => "ERR_SUBJECT_REPLAY_TRUNCATED",
            Self::TrailingBytes => "ERR_SUBJECT_REPLAY_TRAILING_BYTES",
            Self::Malformed => "ERR_SUBJECT_REPLAY_MALFORMED",
            Self::InvalidValue => "ERR_SUBJECT_REPLAY_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_SUBJECT_REPLAY_SCOPE_MISMATCH",
            Self::NonAdjacentSeal => "ERR_SUBJECT_REPLAY_NON_ADJACENT_SEAL",
            Self::Incomplete => "ERR_SUBJECT_REPLAY_INCOMPLETE",
            Self::ArtifactTreatedAsLand => "ERR_SUBJECT_REPLAY_ARTIFACT_AS_LAND",
            Self::MissingScopedPromotion => "ERR_SUBJECT_REPLAY_MISSING_ROLE9",
        }
    }
}

/// A subject-replay refusal. Offsets are relative to the nested value being
/// decoded when one exists, and zero for state or cross-record bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectReplayError {
    /// Refusal label.
    pub kind: SubjectReplayErrorKind,
    /// Byte offset for byte-backed failures, zero for state errors.
    pub offset: usize,
    /// Stable field or predicate name; never proof payload bytes.
    pub field: &'static str,
}

impl_positioned_error!(SubjectReplayError, offset, "{} in {} at byte {}");

impl SubjectReplayError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    fn new(kind: SubjectReplayErrorKind, field: &'static str) -> Self {
        Self {
            kind,
            offset: 0,
            field,
        }
    }

    fn at(kind: SubjectReplayErrorKind, field: &'static str, offset: usize) -> Self {
        Self {
            kind,
            offset,
            field,
        }
    }
}

fn lift_wire(error: WireError) -> SubjectReplayError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => SubjectReplayErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => SubjectReplayErrorKind::NotEnabled,
        WireErrorKind::Truncated => SubjectReplayErrorKind::Truncated,
        WireErrorKind::TrailingBytes => SubjectReplayErrorKind::TrailingBytes,
        WireErrorKind::Malformed => SubjectReplayErrorKind::Malformed,
        WireErrorKind::InvalidValue => SubjectReplayErrorKind::InvalidValue,
        WireErrorKind::ScopeMismatch => SubjectReplayErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation => SubjectReplayErrorKind::InvalidValue,
        WireErrorKind::NonAdjacentSeal => SubjectReplayErrorKind::NonAdjacentSeal,
    };
    SubjectReplayError::at(kind, error.field, error.offset)
}

fn lift_record(error: RecordError) -> SubjectReplayError {
    use pqvcs_server_foundation::rec_codec::RecordErrorKind as K;
    let kind = match error.kind {
        K::UnknownRecord => SubjectReplayErrorKind::UnknownRecord,
        K::NotEnabled => SubjectReplayErrorKind::NotEnabled,
        K::Truncated => SubjectReplayErrorKind::Truncated,
        K::TrailingBytes => SubjectReplayErrorKind::TrailingBytes,
        K::Malformed => SubjectReplayErrorKind::Malformed,
        K::InvalidValue => SubjectReplayErrorKind::InvalidValue,
        K::ScopeMismatch => SubjectReplayErrorKind::ScopeMismatch,
        K::MonotonicityViolation | K::Incomplete => SubjectReplayErrorKind::InvalidValue,
    };
    SubjectReplayError::at(kind, "encoding", error.offset)
}

fn lift_preimage(error: PreimageError) -> SubjectReplayError {
    use crate::proof_preimage::PreimageErrorKind as K;
    let kind = match error.kind {
        K::UnknownRecord => SubjectReplayErrorKind::UnknownRecord,
        K::NotEnabled => SubjectReplayErrorKind::NotEnabled,
        K::Truncated => SubjectReplayErrorKind::Truncated,
        K::TrailingBytes => SubjectReplayErrorKind::TrailingBytes,
        K::Malformed => SubjectReplayErrorKind::Malformed,
        K::InvalidValue => SubjectReplayErrorKind::InvalidValue,
        K::ScopeMismatch => SubjectReplayErrorKind::ScopeMismatch,
        K::Incomplete | K::RegistryIncomplete => SubjectReplayErrorKind::Incomplete,
        K::UnusedInput => SubjectReplayErrorKind::InvalidValue,
    };
    SubjectReplayError::at(kind, "section6", error.offset)
}

/// Caller-verified detached signature facts for the projected subject.
///
/// The proof reader checks package shape, role, signer equality and hash
/// commitments itself. Cryptographic verification remains outside the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubjectSignatureFacts {
    /// The role-1 portable/primary signature verifies for a signed subject.
    /// For a generated policy output this fact is ignored.
    pub primary_valid: bool,
    /// Every additional endorsement package verifies under its declared role,
    /// scope and signing input. Use `true` when there are no endorsements.
    pub endorsements_valid: bool,
}

/// Caller-verified authorization facts for the scoped role-9 promotion.
///
/// These facts are deliberately separate from the unchanged portable
/// artifact signature. They must be established at the destination repo and
/// artifact-log segment, at the new acceptance time, under the then-current
/// policy. Merely reusing uploader, broker or legacy artifact authority is not
/// a scoped promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactPromotionFacts {
    /// The role-9 signature verifies over the exact scoped signing input.
    pub promotion_signature_valid: bool,
    /// The signer is enrolled for release purpose in the destination.
    pub release_key_enrolled: bool,
    /// The scope is exactly the destination domain, owner repository, journal,
    /// artifact-log segment, purpose and policy epoch.
    pub exact_destination_scope: bool,
    /// The same release-purpose key is authorized at the new acceptance time.
    pub authorized_at_acceptance: bool,
}

impl ArtifactPromotionFacts {
    fn complete(self) -> bool {
        self.promotion_signature_valid
            && self.release_key_enrolled
            && self.exact_destination_scope
            && self.authorized_at_acceptance
    }
}

/// Land-only replay inputs.
#[derive(Debug, Clone, Copy)]
pub struct LandReplay<'a> {
    /// Externally pinned receipt scope.
    pub receipt_pin: &'a ReceiptPin,
    /// Event decoded from the journal position immediately after the land, or
    /// `None` if the supplied journal replay ends at the land.
    pub adjacent_seal: Option<&'a AuthorityEvent>,
    /// Caller-computed journal prefix root through the land, excluding the
    /// receipt and seal.
    pub prefix_root: &'a [u8],
    /// The receipt signature and signing-certificate chain verify at the land.
    pub receipt_signature_valid: bool,
}

/// Inputs needed to replay the manifest subject.
#[derive(Clone, Copy)]
pub struct SubjectReplayInput<'a> {
    /// Decoded capsule. Section bodies still borrow the original bundle.
    pub capsule: &'a Capsule<'a>,
    /// Profiles active in the authority domain.
    pub profiles: &'a ProfileSet,
    /// Native hash of the relevant logs.
    pub native: NativeHash,
    /// Injected native hash implementation.
    pub hasher: &'a dyn NativeHasher,
    /// Cryptographic facts for the subject's detached packages.
    pub signatures: SubjectSignatureFacts,
    /// Land-only receipt and adjacent-seal input. Ignored for artifacts.
    pub land: Option<LandReplay<'a>>,
    /// Artifact-only caller-verified scoped promotion facts.
    pub artifact_promotion: Option<ArtifactPromotionFacts>,
}

impl fmt::Debug for SubjectReplayInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubjectReplayInput")
            .field("capsule", &self.capsule)
            .field("profiles", &self.profiles)
            .field("native", &self.native)
            .field("hasher", &"dyn NativeHasher")
            .field("signatures", &self.signatures)
            .field("land", &self.land)
            .field("artifact_promotion", &self.artifact_promotion)
            .finish()
    }
}

/// Successful subject replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedSubject {
    /// Manifest subject kind.
    pub kind: SubjectKind,
    /// Exact decoded journal header for the subject event.
    pub journal_event: AuthorityEvent,
    /// Stored envelope/v2 for the projected subject.
    pub envelope: EnvelopeV2,
    /// Projection carrier required by the exact row.
    pub carrier: CarrierKind,
    /// For an artifact, the typed raw artifact-content digest extracted from
    /// the unchanged statement and bound to `manifest.result`.
    pub artifact_object: Option<TypedId>,
    /// For a land, the typed result-tree identifier validated from the receipt
    /// and bound to `manifest.result`.
    pub land_result: Option<TypedId>,
    /// For a land, the decoded receipt envelope carried by the adjacent seal.
    pub receipt_envelope: Option<EnvelopeV2>,
}

fn err(kind: SubjectReplayErrorKind, field: &'static str) -> SubjectReplayError {
    SubjectReplayError::new(kind, field)
}

fn hash_alg(id: &CapsuleId) -> Result<HashAlg, SubjectReplayError> {
    match id.0.as_slice() {
        b"sha384" => Ok(HashAlg::Sha384),
        b"sha512" => Ok(HashAlg::Sha512),
        _ => Err(err(SubjectReplayErrorKind::InvalidValue, "manifest.id")),
    }
}

fn typed_capsule_id(id: &CapsuleId) -> Result<TypedId, SubjectReplayError> {
    let alg = hash_alg(id)?;
    if id.1.len() != alg.width() {
        return Err(err(SubjectReplayErrorKind::Malformed, "manifest.id"));
    }
    Ok(TypedId {
        alg,
        digest: id.1.clone(),
    })
}

fn native_digest(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<Vec<u8>, SubjectReplayError> {
    let digest = hasher
        .hash(alg, bytes)
        .filter(|digest| digest.len() == alg.width())
        .ok_or_else(|| err(SubjectReplayErrorKind::NotEnabled, field))?;
    Ok(digest)
}

fn one_item<'a>(capsule: &'a Capsule<'a>, section: u64) -> Result<&'a [u8], SubjectReplayError> {
    let section = capsule
        .section(section)
        .ok_or_else(|| err(SubjectReplayErrorKind::Incomplete, "section"))?;
    if section.items.len() != 1 {
        return Err(err(
            if section.items.is_empty() {
                SubjectReplayErrorKind::Incomplete
            } else {
                SubjectReplayErrorKind::InvalidValue
            },
            "section.items",
        ));
    }
    section
        .items
        .first()
        .copied()
        .ok_or_else(|| err(SubjectReplayErrorKind::Incomplete, "section.items"))
}

fn subject_tag(payload: &[u8]) -> Result<&[u8], SubjectReplayError> {
    let nul = payload
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| err(SubjectReplayErrorKind::UnknownRecord, "subjectTag"))?;
    payload
        .get(..=nul)
        .ok_or_else(|| err(SubjectReplayErrorKind::UnknownRecord, "subjectTag"))
}

#[doc(hidden)]
pub fn encode_stored_record(
    envelope: &[u8],
    payload: &[u8],
    packages: &[Package],
) -> Result<Vec<u8>, SubjectReplayError> {
    let mut out = Vec::new();
    put_b(&mut out, envelope).map_err(lift_record)?;
    put_b(&mut out, payload).map_err(lift_record)?;
    let package_bytes = encode_package_list(packages)?;
    out.extend_from_slice(&package_bytes);
    Ok(out)
}

fn validate_package_shape(packages: &[Package]) -> Result<(), SubjectReplayError> {
    if packages.len() > MAX_PACKAGES {
        return Err(err(SubjectReplayErrorKind::Malformed, "packages"));
    }
    let mut previous: Option<(u64, [u8; 48])> = None;
    for package in packages {
        if package.sig_alg.is_empty() || package.sig.is_empty() {
            return Err(err(SubjectReplayErrorKind::InvalidValue, "packages"));
        }
        if package.sig_alg.len() > MAX_SIG_ALG_BYTES || package.sig.len() > MAX_SIGNATURE_BYTES {
            return Err(err(SubjectReplayErrorKind::Malformed, "packages"));
        }
        let key = (package.role.code(), package.signer.to_array());
        if previous.is_some_and(|prior| prior >= key) {
            return Err(err(SubjectReplayErrorKind::InvalidValue, "packages"));
        }
        previous = Some(key);
    }
    Ok(())
}

/// Canonical `L(package)` using the approved wire-table `K(signer)` form.
fn encode_package_list(packages: &[Package]) -> Result<Vec<u8>, SubjectReplayError> {
    validate_package_shape(packages)?;
    let mut out = Vec::new();
    put_n(&mut out, packages.len()).map_err(lift_record)?;
    for package in packages {
        put_u64(&mut out, package.role.code());
        put_b(&mut out, package.signer.as_bytes()).map_err(lift_record)?;
        put_b(&mut out, &package.sig_alg).map_err(lift_record)?;
        put_b(&mut out, &package.sig).map_err(lift_record)?;
    }
    Ok(out)
}

#[doc(hidden)]
pub fn decode_package_list(bytes: &[u8]) -> Result<Vec<Package>, SubjectReplayError> {
    let mut r = Reader::new(bytes);
    let count = r.count(68, "packages").map_err(lift_wire)?;
    if count > MAX_PACKAGES {
        return Err(err(SubjectReplayErrorKind::Malformed, "packages"));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let role_code = r.u("package.role").map_err(lift_wire)?;
        let role = Role::from_code(role_code)
            .ok_or_else(|| err(SubjectReplayErrorKind::InvalidValue, "package.role"))?;
        let signer = pqvcs_server_foundation::id::Digest48::from_array(
            r.k("package.signer").map_err(lift_wire)?,
        );
        let sig_alg = r.b("package.sigAlg").map_err(lift_wire)?.to_vec();
        let sig = r.b("package.sig").map_err(lift_wire)?.to_vec();
        out.push(Package {
            role,
            signer,
            sig_alg,
            sig,
        });
    }
    r.finish().map_err(lift_wire)?;
    validate_package_shape(&out)?;
    Ok(out)
}

fn same_signer(package: &Package, signer: [u8; 48]) -> bool {
    package.signer.to_array() == signer
}

fn first_key_id(key_ids: &[[u8; 48]]) -> Result<[u8; 48], SubjectReplayError> {
    key_ids
        .first()
        .copied()
        .ok_or_else(|| err(SubjectReplayErrorKind::InvalidValue, "artifactsig.keyId"))
}

/// Structural artifact-statement facts needed by this proof reader.
struct ArtifactStatement {
    object: TypedId,
    signer_key: [u8; 48],
    algorithm: Vec<u8>,
}

impl fmt::Debug for ArtifactStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactStatement")
            .field("object", &self.object)
            .field("signer_key", &self.signer_key)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

fn decode_artifact_statement(
    payload: &[u8],
    profiles: &ProfileSet,
) -> Result<ArtifactStatement, SubjectReplayError> {
    let mut r = Reader::new(payload);
    r.tag(ARTIFACTSUBJECT_TAG).map_err(lift_wire)?;
    let header = r.signed_header(profiles).map_err(lift_wire)?;
    let key_algorithm = r.b("signerPublicKey.alg").map_err(lift_wire)?;
    if key_algorithm != header.algorithm {
        return Err(err(
            SubjectReplayErrorKind::ScopeMismatch,
            "signerPublicKey.alg",
        ));
    }
    let public_key = r.b("signerPublicKey").map_err(lift_wire)?;
    if public_key.is_empty() {
        return Err(err(SubjectReplayErrorKind::InvalidValue, "signerPublicKey"));
    }
    let object_raw = r.id("artifactDigest").map_err(lift_wire)?;
    let object = typed_capsule_id(&object_raw)?;
    let _artifact_len = r.u("artifactLength").map_err(lift_wire)?;
    for field in [
        "artifactName",
        "sourceRepository",
        "sourceRevision",
        "releaseTag",
        "ciRun",
    ] {
        let claim = r.b(field).map_err(lift_wire)?;
        if claim.len() > MAX_ARTIFACT_CLAIM_BYTES {
            return Err(err(SubjectReplayErrorKind::Malformed, field));
        }
    }
    let _signing_time = r.u("signingTime").map_err(lift_wire)?;
    r.finish().map_err(lift_wire)?;
    Ok(ArtifactStatement {
        object,
        signer_key: first_key_id(&header.key_ids)?,
        algorithm: header.algorithm,
    })
}

fn compare_id(
    actual: &CapsuleId,
    expected: &CapsuleId,
    field: &'static str,
) -> Result<(), SubjectReplayError> {
    if actual == expected {
        Ok(())
    } else {
        Err(err(SubjectReplayErrorKind::ScopeMismatch, field))
    }
}

fn compare_raw_id(
    actual: &TypedId,
    expected: &CapsuleId,
    field: &'static str,
) -> Result<(), SubjectReplayError> {
    let expected = typed_capsule_id(expected)?;
    if actual.alg == expected.alg && actual.digest == expected.digest {
        Ok(())
    } else {
        Err(err(SubjectReplayErrorKind::ScopeMismatch, field))
    }
}

fn require_fact(valid: bool, field: &'static str) -> Result<(), SubjectReplayError> {
    if valid {
        Ok(())
    } else {
        Err(err(SubjectReplayErrorKind::ScopeMismatch, field))
    }
}

/// Replays and binds the manifest subject carried in capsule sections 1 and 2.
pub fn replay_subject(
    input: &SubjectReplayInput<'_>,
) -> Result<ReplayedSubject, SubjectReplayError> {
    let manifest = &input.capsule.manifest;
    let subject_alg = hash_alg(&manifest.subject)?;
    if subject_alg != input.native.hash_alg() {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "nativeHash"));
    }
    if typed_capsule_id(&manifest.subject)?.alg != subject_alg
        || typed_capsule_id(&manifest.result)?.alg != subject_alg
    {
        return Err(err(SubjectReplayErrorKind::Malformed, "manifest.id"));
    }

    let item = one_item(input.capsule, 2)?;
    let mut outer = Reader::new(item);
    let stored_bytes = outer.b("storedProjectedRecord").map_err(lift_wire)?;
    let header_bytes = outer.b("journalHeader").map_err(lift_wire)?;
    outer.finish().map_err(lift_wire)?;

    let journal_event = authority_event::decode(header_bytes, input.profiles).map_err(lift_wire)?;
    match (manifest.subject_kind, journal_event.event_type) {
        (SubjectKind::Artifact, EventType::RepoAccepted) => {
            return Err(err(
                SubjectReplayErrorKind::ArtifactTreatedAsLand,
                "journalHeader.type",
            ));
        }
        (SubjectKind::Artifact, EventType::ArtifactAccepted)
        | (SubjectKind::Land, EventType::RepoAccepted) => {}
        (SubjectKind::Artifact, _) | (SubjectKind::Land, _) => {
            return Err(err(
                SubjectReplayErrorKind::InvalidValue,
                "journalHeader.type",
            ));
        }
    }
    if journal_event.domain != manifest.domain || journal_event.seq != manifest.seq {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "journalHeader"));
    }
    let Body::Projection(pb) = &journal_event.body else {
        return Err(err(
            SubjectReplayErrorKind::InvalidValue,
            "journalHeader.body",
        ));
    };

    let mut stored = Reader::new(stored_bytes);
    let envelope_bytes = stored.b("envelope").map_err(lift_wire)?;
    let payload = stored.b("subjectPayload").map_err(lift_wire)?;
    let package_bytes = stored_bytes
        .get(stored.pos()..)
        .ok_or_else(|| err(SubjectReplayErrorKind::Truncated, "packages"))?;
    let packages = decode_package_list(package_bytes)?;
    if encode_package_list(&packages)? != package_bytes {
        return Err(err(SubjectReplayErrorKind::InvalidValue, "packages"));
    }
    let envelope = envelope_v2::decode(envelope_bytes, input.native).map_err(lift_wire)?;

    let tag = subject_tag(payload)?;
    let row = projected_carrier::dispatch(journal_event.event_type, tag).map_err(|error| {
        if manifest.subject_kind == SubjectKind::Artifact
            && journal_event.event_type == EventType::RepoAccepted
        {
            err(
                SubjectReplayErrorKind::ArtifactTreatedAsLand,
                "storedProjectedRecord",
            )
        } else {
            match error {
                projected_carrier::CarrierError::UnknownSubject => {
                    err(SubjectReplayErrorKind::UnknownRecord, "subjectTag")
                }
                projected_carrier::CarrierError::NotProjected { .. } => {
                    err(SubjectReplayErrorKind::InvalidValue, "journalHeader.type")
                }
                _ => err(SubjectReplayErrorKind::InvalidValue, "subjectTag"),
            }
        }
    })?;
    let expected_carrier = match manifest.subject_kind {
        SubjectKind::Land => CarrierKind::Repo,
        SubjectKind::Artifact => CarrierKind::Flog,
    };
    if row.carrier != expected_carrier {
        return Err(err(
            if manifest.subject_kind == SubjectKind::Artifact {
                SubjectReplayErrorKind::ArtifactTreatedAsLand
            } else {
                SubjectReplayErrorKind::ScopeMismatch
            },
            "carrier",
        ));
    }

    let payload_hash = native_digest(input.hasher, subject_alg, payload, "subjectPayload")?;
    if payload_hash != manifest.subject.1
        || payload_hash != envelope.entry_id
        || payload_hash != pb.candidate
    {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "subjectPayload"));
    }
    let envelope_hash = native_digest(input.hasher, subject_alg, envelope_bytes, "envelope")?;
    if envelope_hash != pb.envelope_digest {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "envelopeDigest"));
    }
    if envelope.domain != manifest.domain
        || envelope.repo != manifest.repo
        || envelope.seq != manifest.seq
        || envelope.index != manifest.index
        || envelope.journal != pb.journal_log
        || pb.repo != manifest.repo
        || pb.repo_index != manifest.index
    {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "projection"));
    }
    if envelope.identity_size != pb.identity_size || envelope.identity_root != pb.identity_root {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "identity"));
    }

    let mut role1 = packages
        .iter()
        .filter(|package| package.role == Role::OriginalSubject);
    let primary = role1.next();
    if role1.next().is_some() {
        return Err(err(SubjectReplayErrorKind::InvalidValue, "role1"));
    }
    match row.slot {
        projected_carrier::PrimarySlot::Generated => {
            if !packages.is_empty()
                || primary.is_some()
                || !envelope.signature_hash.is_empty()
                || pb.actor.iter().any(|byte| *byte != 0)
            {
                return Err(err(SubjectReplayErrorKind::InvalidValue, "generated"));
            }
        }
        projected_carrier::PrimarySlot::Role1Signer
        | projected_carrier::PrimarySlot::Role1PlusRole9 => {
            let Some(primary) = primary else {
                return Err(err(SubjectReplayErrorKind::Incomplete, "role1"));
            };
            if pb.actor.iter().all(|byte| *byte == 0) {
                return Err(err(SubjectReplayErrorKind::InvalidValue, "actor"));
            }
            if !same_signer(primary, pb.actor) {
                return Err(err(SubjectReplayErrorKind::ScopeMismatch, "role1.signer"));
            }
            require_fact(input.signatures.primary_valid, "primarySignature")?;
            let signature_hash =
                native_digest(input.hasher, subject_alg, &primary.sig, "signature")?;
            if signature_hash != envelope.signature_hash {
                return Err(err(SubjectReplayErrorKind::ScopeMismatch, "signatureHash"));
            }
        }
    }
    require_fact(input.signatures.endorsements_valid, "endorsements")?;

    // The form-1 occurrence selected by `(manifest.seq, manifest.subject)` must
    // reconstruct the exact stored container byte-for-byte.
    let subject_typed = typed_capsule_id(&manifest.subject)?;
    let section6 = input
        .capsule
        .section(6)
        .ok_or_else(|| err(SubjectReplayErrorKind::Incomplete, "section6"))?;
    let mut selected = 0usize;
    for raw in &section6.items {
        let preimage = PreimageItem::decode(raw).map_err(lift_preimage)?;
        if preimage.form == PreimageForm::ProjectedEntry
            && preimage.seq == manifest.seq
            && preimage.subject.alg == subject_typed.alg
            && preimage.subject.digest == subject_typed.digest
        {
            selected = selected.saturating_add(1);
            let reconstructed =
                encode_stored_record(&preimage.envelope, &preimage.payload, &preimage.packages)?;
            if reconstructed != stored_bytes {
                return Err(err(
                    SubjectReplayErrorKind::ScopeMismatch,
                    "storedProjectedRecord",
                ));
            }
        }
    }
    match selected {
        0 => {
            return Err(err(
                SubjectReplayErrorKind::Incomplete,
                "section6.projectedEntry",
            ))
        }
        1 => {}
        _ => {
            return Err(err(
                SubjectReplayErrorKind::InvalidValue,
                "section6.projectedEntry",
            ))
        }
    }

    match manifest.subject_kind {
        SubjectKind::Land => replay_land(
            input,
            &journal_event,
            &envelope,
            envelope_bytes,
            subject_alg,
        ),
        SubjectKind::Artifact => replay_artifact(
            input,
            &packages,
            payload,
            pb.actor,
            row.carrier,
            journal_event,
            envelope,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn replay_artifact(
    input: &SubjectReplayInput<'_>,
    packages: &[Package],
    payload: &[u8],
    actor: [u8; 48],
    carrier: CarrierKind,
    journal_event: AuthorityEvent,
    envelope: EnvelopeV2,
) -> Result<ReplayedSubject, SubjectReplayError> {
    let section1 = input
        .capsule
        .section(1)
        .ok_or_else(|| err(SubjectReplayErrorKind::Incomplete, "section1"))?;
    if !section1.items.is_empty() {
        return Err(err(
            SubjectReplayErrorKind::ArtifactTreatedAsLand,
            "section1",
        ));
    }
    let statement = decode_artifact_statement(payload, input.profiles)?;
    compare_raw_id(
        &statement.object,
        &input.capsule.manifest.result,
        "artifactObject",
    )?;
    if input
        .capsule
        .manifest
        .objects
        .iter()
        .any(|registered| registered == &input.capsule.manifest.result)
    {
        return Err(err(SubjectReplayErrorKind::InvalidValue, "artifactObject"));
    }

    let mut role1 = packages
        .iter()
        .filter(|package| package.role == Role::OriginalSubject);
    let Some(primary) = role1.next() else {
        return Err(err(SubjectReplayErrorKind::Incomplete, "role1"));
    };
    if !same_signer(primary, statement.signer_key) || primary.sig_alg != statement.algorithm {
        return Err(err(
            SubjectReplayErrorKind::ScopeMismatch,
            "artifactsig.signer",
        ));
    }
    let mut role9 = packages
        .iter()
        .filter(|package| package.role == Role::ScopedArtifactPromotion);
    let Some(promotion) = role9.next() else {
        return Err(err(SubjectReplayErrorKind::MissingScopedPromotion, "role9"));
    };
    if role9.next().is_some() {
        return Err(err(SubjectReplayErrorKind::MissingScopedPromotion, "role9"));
    }
    if promotion.signer != primary.signer || promotion.sig_alg != primary.sig_alg {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "role9.signer"));
    }
    if !same_signer(promotion, actor) {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "role9.signer"));
    }
    let facts = input.artifact_promotion.ok_or_else(|| {
        err(
            SubjectReplayErrorKind::MissingScopedPromotion,
            "artifactPromotion",
        )
    })?;
    if !facts.complete() {
        return Err(err(SubjectReplayErrorKind::ScopeMismatch, "role9.scope"));
    }
    Ok(ReplayedSubject {
        kind: SubjectKind::Artifact,
        journal_event,
        envelope,
        carrier,
        artifact_object: Some(statement.object),
        land_result: None,
        receipt_envelope: None,
    })
}

fn replay_land(
    input: &SubjectReplayInput<'_>,
    journal_event: &AuthorityEvent,
    envelope: &EnvelopeV2,
    envelope_bytes: &[u8],
    subject_alg: HashAlg,
) -> Result<ReplayedSubject, SubjectReplayError> {
    let land = input
        .land
        .ok_or_else(|| err(SubjectReplayErrorKind::Incomplete, "landReplay"))?;
    require_fact(land.receipt_signature_valid, "receiptSignature")?;
    let item = one_item(input.capsule, 1)?;
    let mut signed = Reader::new(item);
    let receipt_payload = signed.b("receiptPayload").map_err(lift_wire)?;
    let sig_alg = signed.b("signatureAlgorithm").map_err(lift_wire)?;
    let signature = signed.b("signature").map_err(lift_wire)?;
    signed.finish().map_err(lift_wire)?;
    if sig_alg.is_empty() || signature.is_empty() {
        return Err(err(
            SubjectReplayErrorKind::InvalidValue,
            "receiptSignature",
        ));
    }
    let receipt: LandReceiptV1 =
        land_receipt::decode(receipt_payload, input.profiles, land.receipt_pin)
            .map_err(lift_wire)?;
    if receipt.header.algorithm != sig_alg {
        return Err(err(
            SubjectReplayErrorKind::ScopeMismatch,
            "signatureAlgorithm",
        ));
    }
    compare_id(
        &receipt.entry,
        &input.capsule.manifest.subject,
        "receipt.entry",
    )?;
    compare_id(
        &receipt.tree,
        &input.capsule.manifest.result,
        "receipt.tree",
    )?;
    let land_result = typed_capsule_id(&receipt.tree)?;
    if receipt.seq != input.capsule.manifest.seq || receipt.index != input.capsule.manifest.index {
        return Err(err(
            SubjectReplayErrorKind::ScopeMismatch,
            "receipt.position",
        ));
    }
    let land_hash = native_digest(input.hasher, subject_alg, envelope_bytes, "envelope")?;
    let receipt_payload_hash =
        native_digest(input.hasher, subject_alg, receipt_payload, "receiptPayload")?;
    let receipt_signature_hash =
        native_digest(input.hasher, subject_alg, signature, "receiptSignature")?;
    let check = SealCheck {
        land_event: journal_event,
        land_envelope: envelope,
        land_hash: &land_hash,
        seal: land.adjacent_seal,
        receipt: &receipt,
        native: input.native,
        receipt_payload_hash: &receipt_payload_hash,
        receipt_signature_hash: &receipt_signature_hash,
        prefix_root: land.prefix_root,
    };
    let receipt_envelope = issuance_seal::check_seal(&check).map_err(lift_wire)?;
    Ok(ReplayedSubject {
        kind: SubjectKind::Land,
        journal_event: journal_event.clone(),
        envelope: envelope.clone(),
        carrier: CarrierKind::Repo,
        artifact_object: None,
        land_result: Some(land_result),
        receipt_envelope: Some(receipt_envelope),
    })
}
