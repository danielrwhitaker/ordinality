//! Artifact ingest admission (M4 task 4.30).
//!
//! An unchanged portable `artifactsig/v1` payload is evidence only until a
//! separate scoped role-9 promotion authorizes installation in the artifact
//! log (`Flog`). Hashing and signature verification are injected; decoding,
//! destination binding, enrollment, revocation, purpose, proof of possession
//! and the no-Flog outcome are deterministic sans-I/O decisions here.

use crate::enrollment_pins::EnrollmentRoster;
use pqvcs_server_error::impl_positioned_error;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, Ctx, HashAlg, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::lineage_stop::LineageStatus;

/// Exact unchanged portable artifact-statement tag, including its NUL.
pub const TAG: &[u8] = b"pqvcs/artifactsig/v1\0";
/// `identity/v2` artifact/release purpose bit.
pub const PURPOSE_ARTIFACT: u64 = 32;
/// Domain-separated artifact-ingest proof-of-possession context.
pub const POP_CONTEXT: &[u8] = b"ord/artifact-pop/1\0";
/// Detached-authorization input prefix used by the M4 authorization codecs.
pub const AUTH_INPUT_PREFIX: &[u8] = b"ord/auth/1\0";
/// ArtifactAccepted event type.
pub const ARTIFACT_ACCEPTED_EVENT: u64 = 3;
/// Maximum bytes for one bounded artifact claim.
pub const MAX_ARTIFACT_CLAIM_BYTES: usize = 512;

fn err(kind: IngestErrorKind, offset: usize, field: &'static str) -> IngestError {
    IngestError {
        kind,
        offset,
        field,
    }
}

fn rec(error: RecordError, field: &'static str) -> IngestError {
    let kind = match error.kind {
        RecordErrorKind::UnknownRecord => IngestErrorKind::UnknownRecord,
        RecordErrorKind::NotEnabled => IngestErrorKind::NotEnabled,
        RecordErrorKind::Truncated => IngestErrorKind::Truncated,
        RecordErrorKind::TrailingBytes => IngestErrorKind::TrailingBytes,
        RecordErrorKind::Malformed => IngestErrorKind::Malformed,
        RecordErrorKind::InvalidValue => IngestErrorKind::InvalidValue,
        RecordErrorKind::ScopeMismatch => IngestErrorKind::ScopeMismatch,
        RecordErrorKind::MonotonicityViolation => IngestErrorKind::InvalidValue,
        RecordErrorKind::Incomplete => IngestErrorKind::Incomplete,
    };
    err(kind, error.offset, field)
}

/// Hard ingest refusal kinds. Promotion-authority failure is evidence-only,
/// not a hard refusal, after the portable original verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IngestErrorKind {
    /// The tag is not `artifactsig/v1`.
    UnknownRecord,
    /// A profile or hash capability is disabled.
    NotEnabled,
    /// Input ends inside a field.
    Truncated,
    /// Bytes remain after the statement.
    TrailingBytes,
    /// A length, width or package shape is malformed.
    Malformed,
    /// A value is outside its closed set or canonical form.
    InvalidValue,
    /// Destination or immutable statement binding mismatches.
    ScopeMismatch,
    /// The portable original signature does not verify.
    InvalidSignature,
    /// A required destination or hash preimage is absent.
    Incomplete,
}

impl IngestErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_ARTIFACT_INGEST_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_ARTIFACT_INGEST_NOT_ENABLED",
            Self::Truncated => "ERR_ARTIFACT_INGEST_TRUNCATED",
            Self::TrailingBytes => "ERR_ARTIFACT_INGEST_TRAILING_BYTES",
            Self::Malformed => "ERR_ARTIFACT_INGEST_MALFORMED",
            Self::InvalidValue => "ERR_ARTIFACT_INGEST_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_ARTIFACT_INGEST_SCOPE_MISMATCH",
            Self::InvalidSignature => "ERR_ARTIFACT_INGEST_INVALID_SIGNATURE",
            Self::Incomplete => "ERR_ARTIFACT_INGEST_INCOMPLETE",
        }
    }
}

/// A hard ingest refusal with exact byte or logical position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestError {
    /// What failed.
    pub kind: IngestErrorKind,
    /// Byte offset in the statement when byte-backed, otherwise zero.
    pub offset: usize,
    /// Stable field or predicate name; never input bytes.
    pub field: &'static str,
}

impl IngestError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl_positioned_error!(IngestError, offset, "{} in {} at byte {}");

/// A decoded unchanged `artifactsig/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactStatement {
    /// Signed header naming the original signer.
    pub header: SignedHeader,
    /// Signature algorithm of the embedded typed key.
    pub algorithm: Vec<u8>,
    /// Public key bytes of the embedded typed key.
    pub public_key: Vec<u8>,
    /// Canonical `B(algorithm)||B(publicKey)` typed-key bytes used in PoP.
    pub typed_key: Vec<u8>,
    /// Whole typed Key_ID used by identity enrollment.
    pub typed_key_id: [u8; 48],
    /// First signed-header component Key_ID used by detached packages.
    pub signer_key: [u8; 48],
    /// Artifact object digest.
    pub artifact: TypedId,
    /// Exact artifact length.
    pub artifact_len: u64,
}

/// Decodes and binds one unchanged portable artifact statement.
pub fn decode_statement(
    payload: &[u8],
    profiles: &ProfileSet,
) -> Result<ArtifactStatement, IngestError> {
    check_record_size(payload).map_err(|e| rec(e, "artifactsig"))?;
    let mut r = Reader::new(payload);
    r.tag(TAG).map_err(|e| rec(e, "tag"))?;
    let header = r.signed_header().map_err(|e| rec(e, "signedHeader"))?;
    header
        .admit(profiles)
        .map_err(|e| rec(e, "signedHeader.profile"))?;
    let alg = r.b().map_err(|e| rec(e, "signerPublicKey.alg"))?;
    if alg.bytes.is_empty() || alg.bytes != header.algorithm {
        return Err(err(
            IngestErrorKind::InvalidValue,
            alg.start,
            "signerPublicKey.alg",
        ));
    }
    let public = r.b().map_err(|e| rec(e, "signerPublicKey.public"))?;
    if public.bytes.is_empty() {
        return Err(err(
            IngestErrorKind::InvalidValue,
            public.start,
            "signerPublicKey.public",
        ));
    }
    let mut typed_key = Vec::new();
    put_b(&mut typed_key, alg.bytes)
        .and_then(|()| put_b(&mut typed_key, public.bytes))
        .map_err(|e| rec(e, "signerPublicKey"))?;
    let (typed_key_id, components) = typed_key_ids(alg.bytes, public.bytes).map_err(|_| {
        err(
            IngestErrorKind::InvalidValue,
            public.start,
            "signerPublicKey",
        )
    })?;
    if components != header.key_ids {
        return Err(err(
            IngestErrorKind::ScopeMismatch,
            header.profile_offset,
            "signedHeader.keyIds",
        ));
    }
    let Some(signer_key) = header.key_ids.first().copied() else {
        return Err(err(
            IngestErrorKind::InvalidValue,
            header.profile_offset,
            "signedHeader.keyIds",
        ));
    };
    let artifact = r.id().map_err(|e| rec(e, "artifactDigest"))?;
    let artifact_len = r.u64().map_err(|e| rec(e, "artifactLen"))?;
    for field in [
        "artifactName",
        "sourceRepository",
        "sourceRevision",
        "releaseTag",
        "ciRun",
    ] {
        r.b_max(MAX_ARTIFACT_CLAIM_BYTES)
            .map_err(|e| rec(e, field))?;
    }
    r.u64().map_err(|e| rec(e, "signingTimeMs"))?;
    r.finish().map_err(|e| rec(e, "artifactsig"))?;
    Ok(ArtifactStatement {
        header,
        algorithm: alg.bytes.to_vec(),
        public_key: public.bytes.to_vec(),
        typed_key,
        typed_key_id,
        signer_key,
        artifact,
        artifact_len,
    })
}

/// Exact artifact-log destination and acceptance-time scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactDestination {
    /// Exact domain, repo, journal, artifact-log segment and policy epoch.
    pub ctx: Ctx,
    /// Exact artifact-log profile partition.
    pub profile: Profile,
    /// Exact artifact-log native hash partition.
    pub native_hash: HashAlg,
    /// Parent projected artifact-log entry hash.
    pub parent: [u8; 48],
    /// Prior policy digest.
    pub prior_policy: [u8; 48],
    /// Enrolled account expected for the artifact key.
    pub account: [u8; 16],
    /// Enrolled lineage expected for the artifact key.
    pub lineage: [u8; 16],
    /// Single-use admission nonce chosen by the caller.
    pub nonce: [u8; 16],
    /// Acceptance upper bound in milliseconds.
    pub acceptance_upper_ms: u64,
}

impl ArtifactDestination {
    fn validate(&self, statement: &ArtifactStatement) -> Result<(), IngestError> {
        if self.ctx.repo.is_none() {
            return Err(err(IngestErrorKind::Incomplete, 0, "destination.repo"));
        }
        if statement.header.profile != self.profile {
            return Err(err(
                IngestErrorKind::ScopeMismatch,
                statement.header.profile_offset,
                "destination.profile",
            ));
        }
        Ok(())
    }
}

/// Canonical role-9 signing input for an unchanged artifact statement.
pub fn role9_signing_input(
    destination: &ArtifactDestination,
    statement: &ArtifactStatement,
    subject_payload: &[u8],
) -> Result<Vec<u8>, IngestError> {
    let mut out = AUTH_INPUT_PREFIX.to_vec();
    statement
        .header
        .encode(&mut out)
        .map_err(|e| rec(e, "signedHeader"))?;
    destination
        .ctx
        .encode(&mut out)
        .map_err(|e| rec(e, "ctx"))?;
    put_u64(&mut out, ARTIFACT_ACCEPTED_EVENT);
    put_b(&mut out, TAG).map_err(|e| rec(e, "eventTag"))?;
    put_u64(&mut out, Role::ScopedArtifactPromotion.code());
    put_b(&mut out, &statement.signer_key).map_err(|e| rec(e, "signer"))?;
    put_b(&mut out, subject_payload).map_err(|e| rec(e, "subject"))?;
    put_b(&mut out, &destination.prior_policy).map_err(|e| rec(e, "priorPolicy"))?;
    put_b(&mut out, &destination.parent).map_err(|e| rec(e, "parent"))?;
    Ok(out)
}

/// Canonical artifact-ingest proof-of-possession input.
pub fn pop_input(
    destination: &ArtifactDestination,
    typed_key: &[u8],
) -> Result<Vec<u8>, IngestError> {
    let mut out = POP_CONTEXT.to_vec();
    put_b(&mut out, &destination.ctx.domain)
        .and_then(|()| {
            put_b(
                &mut out,
                destination
                    .ctx
                    .repo
                    .as_ref()
                    .map_or(&[][..], |repo| &repo[..]),
            )
        })
        .and_then(|()| put_b(&mut out, &destination.ctx.target_log))
        .and_then(|()| put_b(&mut out, &destination.ctx.journal))
        .and_then(|()| put_b(&mut out, &destination.account))
        .and_then(|()| put_b(&mut out, &destination.lineage))
        .and_then(|()| put_b(&mut out, &destination.nonce))
        .and_then(|()| put_b(&mut out, typed_key))
        .map_err(|e| rec(e, "pop.scope"))?;
    put_u64(&mut out, destination.ctx.policy_epoch);
    put_u64(&mut out, destination.acceptance_upper_ms);
    Ok(out)
}

/// Cryptographic verification boundary. Implementations return true only when
/// the algorithm-specific signature verifies over the exact supplied input.
pub trait ArtifactSignatureVerifier {
    /// Verifies one detached artifact signature or proof of possession.
    fn verify_artifact_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// Input offered for artifact ingest.
#[derive(Debug, Clone, Copy)]
pub struct ArtifactIngestInput<'a> {
    /// Unchanged complete `artifactsig/v1` bytes.
    pub statement: &'a [u8],
    /// Detached packages; exactly role 1 and optionally role 9, in that order.
    pub packages: &'a [Package],
    /// Exact destination and acceptance-time scope.
    pub destination: &'a ArtifactDestination,
    /// Fresh proof-of-possession signature by the embedded artifact key.
    pub pop_signature: &'a [u8],
}

/// Why a portable artifact remains evidence-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceOnlyReason {
    /// No separate role-9 package was supplied.
    MissingScopedPromotion,
    /// Role 9 signer or algorithm does not match the portable signer.
    PromotionSignerMismatch,
    /// The role-9 signature does not verify over the exact destination scope.
    PromotionSignatureInvalid,
    /// The embedded typed key is not enrolled in this destination domain.
    KeyNotEnrolled,
    /// Enrollment is pending, suspended or revoked at acceptance.
    KeyNotActive,
    /// Enrollment does not carry the artifact/release purpose bit.
    PurposeNotAuthorized,
    /// Enrollment expired before the acceptance upper bound.
    KeyExpired,
    /// Account or lineage does not match the exact enrolled key.
    EnrollmentScopeMismatch,
    /// The explicit proof of possession does not verify.
    ProofOfPossessionInvalid,
}

impl EvidenceOnlyReason {
    /// Stable machine-readable reason code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingScopedPromotion => "ARTIFACT_EVIDENCE_MISSING_ROLE9",
            Self::PromotionSignerMismatch => "ARTIFACT_EVIDENCE_PROMOTION_SIGNER_MISMATCH",
            Self::PromotionSignatureInvalid => "ARTIFACT_EVIDENCE_PROMOTION_SIGNATURE_INVALID",
            Self::KeyNotEnrolled => "ARTIFACT_EVIDENCE_KEY_NOT_ENROLLED",
            Self::KeyNotActive => "ARTIFACT_EVIDENCE_KEY_NOT_ACTIVE",
            Self::PurposeNotAuthorized => "ARTIFACT_EVIDENCE_PURPOSE_NOT_AUTHORIZED",
            Self::KeyExpired => "ARTIFACT_EVIDENCE_KEY_EXPIRED",
            Self::EnrollmentScopeMismatch => "ARTIFACT_EVIDENCE_ENROLLMENT_SCOPE_MISMATCH",
            Self::ProofOfPossessionInvalid => "ARTIFACT_EVIDENCE_POP_INVALID",
        }
    }
}

/// Portable historical evidence that must not install a Flog entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactEvidenceOnly {
    /// Exact reason promotion was unavailable.
    pub reason: EvidenceOnlyReason,
    /// Statement ID in the exact artifact-log hash partition.
    pub statement_id: TypedId,
    /// Artifact digest named by the statement.
    pub artifact: TypedId,
}

/// Authorized artifact-log admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactAcceptance {
    /// Statement ID in the exact artifact-log hash partition.
    pub statement_id: TypedId,
    /// Artifact-log entry ID, deliberately identical to `statement_id`.
    pub entry_id: TypedId,
    /// Artifact digest named by the statement.
    pub artifact: TypedId,
    /// Whole typed Key_ID enrolled for release purpose.
    pub enrolled_key: [u8; 48],
    /// First component Key_ID used by detached packages.
    pub signer_key: [u8; 48],
    /// Exact role-9 signing input verified for promotion.
    pub role9_signing_input: Vec<u8>,
    /// Exact proof-of-possession input verified for enrollment.
    pub pop_input: Vec<u8>,
}

/// Ingest verdict. Only `Promote` exposes installable Flog admission data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactIngestVerdict {
    /// Same-key enrollment, PoP and scoped role 9 authorize artifact-log ingest.
    Promote(ArtifactAcceptance),
    /// Portable original remains readable historical evidence; no Flog entry.
    EvidenceOnly(ArtifactEvidenceOnly),
}

impl ArtifactIngestVerdict {
    /// The authorized Flog install, or `None` for evidence-only material.
    pub const fn flog_install(&self) -> Option<&ArtifactAcceptance> {
        match self {
            Self::Promote(acceptance) => Some(acceptance),
            Self::EvidenceOnly(_) => None,
        }
    }
}

fn select_packages(packages: &[Package]) -> Result<(&Package, Option<&Package>), IngestError> {
    let Some((role1, rest)) = packages.split_first() else {
        return Err(err(IngestErrorKind::Malformed, 0, "package.order"));
    };
    if rest.len() > 1 || role1.role != Role::OriginalSubject {
        return Err(err(IngestErrorKind::Malformed, 0, "package.order"));
    }
    if packages
        .iter()
        .any(|p| p.sig_alg.is_empty() || p.sig.is_empty())
    {
        return Err(err(IngestErrorKind::Malformed, 0, "package"));
    }
    let role9 = match rest.first() {
        None => None,
        Some(package) if package.role == Role::ScopedArtifactPromotion => Some(package),
        Some(_) => return Err(err(IngestErrorKind::InvalidValue, 0, "package.role")),
    };
    Ok((role1, role9))
}

fn make_statement_id(
    hasher: &dyn NativeDigest,
    algorithm: HashAlg,
    payload: &[u8],
) -> Result<TypedId, IngestError> {
    let digest = hasher
        .digest(algorithm.name(), payload)
        .filter(|digest| digest.len() == algorithm.width())
        .ok_or_else(|| err(IngestErrorKind::NotEnabled, 0, "statementId.hash"))?;
    Ok(TypedId {
        alg: algorithm,
        digest,
    })
}

fn evidence(
    reason: EvidenceOnlyReason,
    statement_id: TypedId,
    artifact: TypedId,
) -> ArtifactIngestVerdict {
    ArtifactIngestVerdict::EvidenceOnly(ArtifactEvidenceOnly {
        reason,
        statement_id,
        artifact,
    })
}

/// Admits one unchanged portable artifact statement.
///
/// Role 1 signs the exact unchanged payload. Role 9 signs only the canonical
/// scoped input generated here. After a valid portable original, every failed
/// promotion predicate returns `EvidenceOnly` and exposes no Flog install data.
pub fn admit_artifact_ingest<R: EnrollmentRoster + ?Sized>(
    input: ArtifactIngestInput<'_>,
    profiles: &ProfileSet,
    roster: &R,
    verifier: &dyn ArtifactSignatureVerifier,
    hasher: &dyn NativeDigest,
) -> Result<ArtifactIngestVerdict, IngestError> {
    let payload = input.statement;
    let statement = decode_statement(payload, profiles)?;
    input.destination.validate(&statement)?;
    let (role1, role9) = select_packages(input.packages)?;
    if role1.signer.to_array() != statement.signer_key || role1.sig_alg != statement.algorithm {
        return Err(err(
            IngestErrorKind::ScopeMismatch,
            0,
            "package.role1.signer",
        ));
    }
    if !verifier.verify_artifact_signature(
        &statement.algorithm,
        &statement.public_key,
        payload,
        &role1.sig,
    ) {
        return Err(err(
            IngestErrorKind::InvalidSignature,
            0,
            "package.role1.sig",
        ));
    }
    let statement_id = make_statement_id(hasher, input.destination.native_hash, payload)?;
    let artifact = statement.artifact.clone();

    let Some(role9) = role9 else {
        return Ok(evidence(
            EvidenceOnlyReason::MissingScopedPromotion,
            statement_id,
            artifact,
        ));
    };
    if role9.signer != role1.signer || role9.sig_alg != role1.sig_alg {
        return Ok(evidence(
            EvidenceOnlyReason::PromotionSignerMismatch,
            statement_id,
            artifact,
        ));
    }
    let pop_input = pop_input(input.destination, &statement.typed_key)?;
    let role9_input = role9_signing_input(input.destination, &statement, payload)?;
    let Some(facts) = roster.enrollment_facts(&statement.typed_key_id) else {
        return Ok(evidence(
            EvidenceOnlyReason::KeyNotEnrolled,
            statement_id,
            artifact,
        ));
    };
    if facts.status != LineageStatus::Active {
        return Ok(evidence(
            EvidenceOnlyReason::KeyNotActive,
            statement_id,
            artifact,
        ));
    }
    if facts.purposes & PURPOSE_ARTIFACT == 0 {
        return Ok(evidence(
            EvidenceOnlyReason::PurposeNotAuthorized,
            statement_id,
            artifact,
        ));
    }
    if input.destination.acceptance_upper_ms >= facts.not_after_ms {
        return Ok(evidence(
            EvidenceOnlyReason::KeyExpired,
            statement_id,
            artifact,
        ));
    }
    if facts.account != input.destination.account || facts.lineage != input.destination.lineage {
        return Ok(evidence(
            EvidenceOnlyReason::EnrollmentScopeMismatch,
            statement_id,
            artifact,
        ));
    }
    if !verifier.verify_artifact_signature(
        &statement.algorithm,
        &statement.public_key,
        &pop_input,
        input.pop_signature,
    ) {
        return Ok(evidence(
            EvidenceOnlyReason::ProofOfPossessionInvalid,
            statement_id,
            artifact,
        ));
    }
    if !verifier.verify_artifact_signature(
        &statement.algorithm,
        &statement.public_key,
        &role9_input,
        &role9.sig,
    ) {
        return Ok(evidence(
            EvidenceOnlyReason::PromotionSignatureInvalid,
            statement_id,
            artifact,
        ));
    }
    let entry_id = statement_id.clone();
    Ok(ArtifactIngestVerdict::Promote(ArtifactAcceptance {
        statement_id,
        entry_id,
        artifact,
        enrolled_key: statement.typed_key_id,
        signer_key: statement.signer_key,
        role9_signing_input: role9_input,
        pop_input,
    }))
}
