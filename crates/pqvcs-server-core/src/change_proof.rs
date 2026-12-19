//! `pqvcs/change-proof/v1`: the sans-I/O Proof-Carrying Change envelope.
//!
//! This module fixes the Wave 1 envelope model before any transport or store
//! exists.  The canonical byte form is deliberately small and closed:
//!
//! ```text
//! envelope = tag || N(11) || record[1] || ... || record[11] || K(transportDigest)
//! record   = B( U(recordKind) || B(fieldSet) )
//! fieldSet = N(fieldCount) || field[1] || ... || field[n]
//! field    = U(fieldId) || U(valueType) || B(valuePayload)
//! ```
//!
//! Record kinds are exactly header, repository, proposal, policy, warrant,
//! authorization, integration, durability, publication, capsule and result, in
//! that order.  Field identifiers form a closed schema per record and are
//! strictly ascending.  Integers are fixed-width big-endian values, lists have
//! fixed-width counts, path lists use the W3 repository-relative grammar, and
//! byte-wise list ordering is strict.  Unknown fields, missing fields, field
//! reordering, truncation and trailing bytes are therefore structural refusals
//! that occur before any semantic predicate is evaluated.  The trailing
//! transport digest is SHA-384 over the canonical evidence-bearing prefix
//! (records 1 through 10).  The result record is a producer projection outside
//! that digest root so it can carry the envelope digest without a circular
//! definition, and it is never verification authority.
//!
//! The M5 diagnostic JSON fixtures are projections of this logical shape; they
//! are never accepted as canonical proof bytes.  Warrant semantics whose
//! enforcement belongs to M5-1.3 (cryptographic signature verification,
//! delegation replay, and one-use consumption) are represented here as typed
//! evidence fields and stable refusal codes, but are not implemented by this
//! module.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ParsedPublicKey, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1, ML_DSA_87};

use crate::certificate_lifecycle::typed_key_ids;
pub use crate::certificate_lifecycle::SignatureVerificationRefusal;
use crate::config::Profile;
use crate::default_root_signer::{
    verify_interim_composite_signature, COMPOSITE_MLDSA87_PUBLIC_KEY_LEN,
    COMPOSITE_MLDSA87_SIGNATURE_LEN,
};

use crate::hard_authorization::PolicyDecision;
use crate::m5_handoff::M5BuildEvidenceInput;
use crate::merge::{
    merge_base_set, MergeConflictSet, MergeError, MergeErrorKind, MergeInput, MergeOutcome,
    MergedTree, TreeSnapshot, MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use crate::merge_conflict::MergeConflict as MergeConflictObject;
use crate::path::valid_wire_path;
use crate::proof_composition::{
    compose_proof, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofDependency, ProofSubjectPin, ValidatedProofSection,
};
use crate::rec_codec::{
    put_b, put_n, put_u64, Ctx, HashAlg, Reader, RecordError, RecordErrorKind, SignedHeader,
    TypedId,
};
use crate::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus,
    WitnessQuorumStatus,
};
use crate::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT};
use crate::witness_intake_reconciliation::{
    ProtectedWriteEvaluation, ProtectedWriteRefusal, ReconciliationClockStatus,
};

/// Canonical v1 schema identifier, without the terminating NUL.
pub const CHANGE_PROOF_SCHEMA: &[u8] = b"pqvcs/change-proof/v1";
/// Canonical v2 protected schema identifier, without the terminating NUL.
pub const CHANGE_PROOF_SCHEMA_V2: &[u8] = b"pqvcs/change-proof/v2";
/// Canonical v1 wire tag, including the terminating NUL.
pub const CHANGE_PROOF_TAG: &[u8] = b"pqvcs/change-proof/v1\0";
/// Canonical v2 protected wire tag, including the terminating NUL.
pub const CHANGE_PROOF_TAG_V2: &[u8] = b"pqvcs/change-proof/v2\0";

/// Canonical proof envelope major version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProofVersion {
    /// Original M5/M6 portable proof.
    V1,
    /// M7 protected portable proof with one witness-evidence descriptor.
    V2,
}

impl ProofVersion {
    /// Exact schema string carried in the header record.
    pub const fn schema(self) -> &'static [u8] {
        match self {
            Self::V1 => CHANGE_PROOF_SCHEMA,
            Self::V2 => CHANGE_PROOF_SCHEMA_V2,
        }
    }

    /// Exact outer wire tag.
    pub const fn tag(self) -> &'static [u8] {
        match self {
            Self::V1 => CHANGE_PROOF_TAG,
            Self::V2 => CHANGE_PROOF_TAG_V2,
        }
    }
}
/// Agent-change warrant schema identifier carried by warrant evidence.
pub const AGENT_CHANGE_WARRANT_SCHEMA: &[u8] = b"pqvcs/agent-change-warrant/v1";
/// Strict profile required by the M5 positive fixture shape.
pub const STRICT_PROFILE: &[u8] = b"pqvcs-profile-strict-v1";
/// Largest canonical envelope accepted before parsing.
pub const PCC_MAX_BYTES: usize = 268_435_456;
/// Largest number of framed items in one count.
pub const PCC_MAX_FRAMED_ITEMS: usize = 65_536;
/// Largest number of proposal or warrant paths.
pub const PCC_MAX_PATHS: usize = 4_096;
/// Largest number of input/output object references in one record.
pub const PCC_MAX_OBJECTS: usize = 4_096;
/// Largest structural proof-decoding work units before allocation.
pub const PCC_MAX_PROOF_WORK: usize = 65_536;
/// Number of records in the canonical envelope.
pub const PCC_RECORD_COUNT: usize = 11;

const TYPE_UINT: u64 = 1;
const TYPE_BOOL: u64 = 2;
const TYPE_BYTES: u64 = 3;
const TYPE_BYTES_LIST: u64 = 4;

/// A stable PCC or ACW refusal code.
///
/// The spellings and next-action tokens are the Wave 1 contract.  More
/// specific evidence codes are distinct from generic structural codes so an
/// implementation can report the first failure without rewriting nested M4
/// causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RefusalCode {
    /// Outer or required record schema is unsupported.
    PccSchemaUnsupported,
    /// A strict PCC field is unknown or unexpected.
    PccUnknownField,
    /// A PCC canonical-form rule is violated.
    PccNoncanonical,
    /// Input ends inside the envelope or a length-delimited field.
    PccTruncated,
    /// Bytes remain after the exact envelope.
    PccTrailingBytes,
    /// A byte, count, path, object or work budget is exceeded.
    PccResourceLimit,
    /// A transport or digest-domain value mismatches with no more specific owner.
    PccDigestMismatch,
    /// A named content-addressed object was not supplied.
    PccMissingObject,
    /// The inner capsule cannot be canonically decoded.
    PccCapsuleMalformed,
    /// Required capsule evidence is absent.
    PccCapsuleIncomplete,
    /// Capsule bytes or pins contradict the envelope.
    PccCapsuleMismatch,
    /// Repository scope evidence belongs to another scope.
    PccRepositoryMismatch,
    /// Previous-state evidence is stale or contradictory.
    PccStalePrevious,
    /// Proposal evidence does not match the canonical proposal.
    PccProposalMismatch,
    /// Required policy evidence is absent.
    PccPolicyMissing,
    /// Policy bytes or policy pins are contradictory.
    PccPolicyMismatch,
    /// Correct policy replay denies the change.
    PccPolicyDenied,
    /// Required authorization evidence is absent.
    PccAuthorizationIncomplete,
    /// The signed action signature is invalid.
    PccActionSignatureInvalid,
    /// Authorization evidence contradicts the verified action or delegation.
    PccAuthorizationMismatch,
    /// Correct authorization semantics deny the action.
    PccAuthorizationDenied,
    /// Recorded merge engine identity is not the required engine.
    PccMergeEngineMismatch,
    /// Maximal merge bases are missing or ambiguous.
    PccMergeBaseAmbiguous,
    /// Deterministic integration reports a conflict.
    PccMergeConflict,
    /// Integration evidence does not reproduce or contradicts its pins.
    PccIntegrationMismatch,
    /// Required durability evidence is absent.
    PccDurabilityIncomplete,
    /// Durability evidence contradicts the durable operation.
    PccDurabilityMismatch,
    /// A writer lost the compare-and-publish generation race.
    PccStaleWriter,
    /// Required publication evidence is absent.
    PccPublicationMissing,
    /// Publication evidence contradicts the durable result.
    PccPublicationMismatch,
    /// Publication lost a no-replace race.
    PccPublicationRace,
    /// Publication completion is indeterminate pending reconciliation.
    PccPublicationIndeterminate,
    /// Required witness evidence is absent.
    PccWitnessRequired,
    /// Witness evidence does not establish quorum.
    PccWitnessQuorumInsufficient,
    /// Witness evidence is stale.
    PccWitnessStale,
    /// Witness evidence contradicts the bound publication.
    PccWitnessMismatch,
    /// Protected-write reconciliation found an insufficient quorum intersection.
    PccWitnessIntersectionInsufficient,
    /// Warrant schema is unsupported.
    AcwSchemaUnsupported,
    /// A strict warrant field is unknown or unexpected.
    AcwUnknownField,
    /// A warrant canonical-form rule is violated.
    AcwNoncanonical,
    /// Framed warrant bytes are malformed.
    AcwMalformed,
    /// The warrant device signature is invalid.
    AcwSignatureInvalid,
    /// The warrant uses the wrong signature profile.
    AcwProfileMismatch,
    /// The warrant repository differs from the PCC repository.
    AcwRepositoryMismatch,
    /// The warrant branch or target differs from the proof target.
    AcwBranchMismatch,
    /// The warrant run differs from the proposal or action run.
    AcwRunMismatch,
    /// The warrant delegation binding differs from the evidence.
    AcwDelegationMismatch,
    /// Delegation semantics reject the warranted action.
    AcwDelegationRejected,
    /// Warrant keys differ from the bound action or delegation keys.
    AcwKeyMismatch,
    /// The warrant action is not the exact allowed action.
    AcwActionMismatch,
    /// A proposed path is outside the warrant or delegation scope.
    AcwScope,
    /// The warrant path set is not exactly the proposed path set.
    AcwPathSetMismatch,
    /// The warrant previous-state binding differs from the prepared state.
    AcwPreviousMismatch,
    /// The warrant policy binding differs from policy evidence.
    AcwPolicyMismatch,
    /// The warrant proposed-result binding differs from the proposal.
    AcwResultMismatch,
    /// The warrant one-use key does not match its exact preimage.
    AcwUseKeyMismatch,
    /// The warrant validity window is internally invalid.
    AcwWindowInvalid,
    /// Evaluation is before the inclusive warrant not-before time.
    AcwNotYetValid,
    /// Evaluation is after the inclusive warrant expiry.
    AcwExpired,
    /// The warrant one-use key was already consumed.
    AcwAlreadyUsed,
    /// Policy requires a warrant and none is present.
    AcwRequired,
}

impl RefusalCode {
    /// Every stable Wave 1 refusal code.
    pub const ALL: [Self; 61] = [
        Self::PccSchemaUnsupported,
        Self::PccUnknownField,
        Self::PccNoncanonical,
        Self::PccTruncated,
        Self::PccTrailingBytes,
        Self::PccResourceLimit,
        Self::PccDigestMismatch,
        Self::PccMissingObject,
        Self::PccCapsuleMalformed,
        Self::PccCapsuleIncomplete,
        Self::PccCapsuleMismatch,
        Self::PccRepositoryMismatch,
        Self::PccStalePrevious,
        Self::PccProposalMismatch,
        Self::PccPolicyMissing,
        Self::PccPolicyMismatch,
        Self::PccPolicyDenied,
        Self::PccAuthorizationIncomplete,
        Self::PccActionSignatureInvalid,
        Self::PccAuthorizationMismatch,
        Self::PccAuthorizationDenied,
        Self::PccMergeEngineMismatch,
        Self::PccMergeBaseAmbiguous,
        Self::PccMergeConflict,
        Self::PccIntegrationMismatch,
        Self::PccDurabilityIncomplete,
        Self::PccDurabilityMismatch,
        Self::PccStaleWriter,
        Self::PccPublicationMissing,
        Self::PccPublicationMismatch,
        Self::PccPublicationRace,
        Self::PccPublicationIndeterminate,
        Self::PccWitnessRequired,
        Self::PccWitnessQuorumInsufficient,
        Self::PccWitnessStale,
        Self::PccWitnessMismatch,
        Self::PccWitnessIntersectionInsufficient,
        Self::AcwSchemaUnsupported,
        Self::AcwUnknownField,
        Self::AcwNoncanonical,
        Self::AcwMalformed,
        Self::AcwSignatureInvalid,
        Self::AcwProfileMismatch,
        Self::AcwRepositoryMismatch,
        Self::AcwBranchMismatch,
        Self::AcwRunMismatch,
        Self::AcwDelegationMismatch,
        Self::AcwDelegationRejected,
        Self::AcwKeyMismatch,
        Self::AcwActionMismatch,
        Self::AcwScope,
        Self::AcwPathSetMismatch,
        Self::AcwPreviousMismatch,
        Self::AcwPolicyMismatch,
        Self::AcwResultMismatch,
        Self::AcwUseKeyMismatch,
        Self::AcwWindowInvalid,
        Self::AcwNotYetValid,
        Self::AcwExpired,
        Self::AcwAlreadyUsed,
        Self::AcwRequired,
    ];

    /// Stable machine-readable spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PccSchemaUnsupported => "ERR_PCC_SCHEMA_UNSUPPORTED",
            Self::PccUnknownField => "ERR_PCC_UNKNOWN_FIELD",
            Self::PccNoncanonical => "ERR_PCC_NONCANONICAL",
            Self::PccTruncated => "ERR_PCC_TRUNCATED",
            Self::PccTrailingBytes => "ERR_PCC_TRAILING_BYTES",
            Self::PccResourceLimit => "ERR_PCC_RESOURCE_LIMIT",
            Self::PccDigestMismatch => "ERR_PCC_DIGEST_MISMATCH",
            Self::PccMissingObject => "ERR_PCC_MISSING_OBJECT",
            Self::PccCapsuleMalformed => "ERR_PCC_CAPSULE_MALFORMED",
            Self::PccCapsuleIncomplete => "ERR_PCC_CAPSULE_INCOMPLETE",
            Self::PccCapsuleMismatch => "ERR_PCC_CAPSULE_MISMATCH",
            Self::PccRepositoryMismatch => "ERR_PCC_REPOSITORY_MISMATCH",
            Self::PccStalePrevious => "ERR_PCC_STALE_PREVIOUS",
            Self::PccProposalMismatch => "ERR_PCC_PROPOSAL_MISMATCH",
            Self::PccPolicyMissing => "ERR_PCC_POLICY_MISSING",
            Self::PccPolicyMismatch => "ERR_PCC_POLICY_MISMATCH",
            Self::PccPolicyDenied => "ERR_PCC_POLICY_DENIED",
            Self::PccAuthorizationIncomplete => "ERR_PCC_AUTHORIZATION_INCOMPLETE",
            Self::PccActionSignatureInvalid => "ERR_PCC_ACTION_SIGNATURE_INVALID",
            Self::PccAuthorizationMismatch => "ERR_PCC_AUTHORIZATION_MISMATCH",
            Self::PccAuthorizationDenied => "ERR_PCC_AUTHORIZATION_DENIED",
            Self::PccMergeEngineMismatch => "ERR_PCC_MERGE_ENGINE_MISMATCH",
            Self::PccMergeBaseAmbiguous => "ERR_PCC_MERGE_BASE_AMBIGUOUS",
            Self::PccMergeConflict => "ERR_PCC_MERGE_CONFLICT",
            Self::PccIntegrationMismatch => "ERR_PCC_INTEGRATION_MISMATCH",
            Self::PccDurabilityIncomplete => "ERR_PCC_DURABILITY_INCOMPLETE",
            Self::PccDurabilityMismatch => "ERR_PCC_DURABILITY_MISMATCH",
            Self::PccStaleWriter => "ERR_PCC_STALE_WRITER",
            Self::PccPublicationMissing => "ERR_PCC_PUBLICATION_MISSING",
            Self::PccPublicationMismatch => "ERR_PCC_PUBLICATION_MISMATCH",
            Self::PccPublicationRace => "ERR_PCC_PUBLICATION_RACE",
            Self::PccPublicationIndeterminate => "ERR_PCC_PUBLICATION_INDETERMINATE",
            Self::PccWitnessRequired => "ERR_PCC_WITNESS_REQUIRED",
            Self::PccWitnessQuorumInsufficient => "ERR_PCC_WITNESS_QUORUM_INSUFFICIENT",
            Self::PccWitnessStale => "ERR_PCC_WITNESS_STALE",
            Self::PccWitnessMismatch => "ERR_PCC_WITNESS_MISMATCH",
            Self::PccWitnessIntersectionInsufficient => "ERR_PCC_WITNESS_INTERSECTION_INSUFFICIENT",
            Self::AcwSchemaUnsupported => "ERR_ACW_SCHEMA_UNSUPPORTED",
            Self::AcwUnknownField => "ERR_ACW_UNKNOWN_FIELD",
            Self::AcwNoncanonical => "ERR_ACW_NONCANONICAL",
            Self::AcwMalformed => "ERR_ACW_MALFORMED",
            Self::AcwSignatureInvalid => "ERR_ACW_SIGNATURE_INVALID",
            Self::AcwProfileMismatch => "ERR_ACW_PROFILE_MISMATCH",
            Self::AcwRepositoryMismatch => "ERR_ACW_REPOSITORY_MISMATCH",
            Self::AcwBranchMismatch => "ERR_ACW_BRANCH_MISMATCH",
            Self::AcwRunMismatch => "ERR_ACW_RUN_MISMATCH",
            Self::AcwDelegationMismatch => "ERR_ACW_DELEGATION_MISMATCH",
            Self::AcwDelegationRejected => "ERR_ACW_DELEGATION_REJECTED",
            Self::AcwKeyMismatch => "ERR_ACW_KEY_MISMATCH",
            Self::AcwActionMismatch => "ERR_ACW_ACTION_MISMATCH",
            Self::AcwScope => "ERR_ACW_SCOPE",
            Self::AcwPathSetMismatch => "ERR_ACW_PATH_SET_MISMATCH",
            Self::AcwPreviousMismatch => "ERR_ACW_PREVIOUS_MISMATCH",
            Self::AcwPolicyMismatch => "ERR_ACW_POLICY_MISMATCH",
            Self::AcwResultMismatch => "ERR_ACW_RESULT_MISMATCH",
            Self::AcwUseKeyMismatch => "ERR_ACW_USE_KEY_MISMATCH",
            Self::AcwWindowInvalid => "ERR_ACW_WINDOW_INVALID",
            Self::AcwNotYetValid => "ERR_ACW_NOT_YET_VALID",
            Self::AcwExpired => "ERR_ACW_EXPIRED",
            Self::AcwAlreadyUsed => "ERR_ACW_ALREADY_USED",
            Self::AcwRequired => "ERR_ACW_REQUIRED",
        }
    }

    /// Stable machine next-action token.  Prose may be added by callers, but
    /// this token is compared exactly by the schema tests.
    pub const fn next_action(self) -> &'static str {
        match self {
            Self::PccSchemaUnsupported => "use-canonical-schema",
            Self::PccUnknownField | Self::AcwUnknownField => "remove-unknown-field",
            Self::PccNoncanonical | Self::AcwNoncanonical => "reencode-canonical",
            Self::PccTruncated => "supply-complete-bytes",
            Self::PccTrailingBytes => "remove-trailing-bytes",
            Self::PccResourceLimit => "reduce-input-or-budget",
            Self::PccDigestMismatch => "supply-matching-bytes",
            Self::PccMissingObject => "supply-evidence-object",
            Self::PccCapsuleMalformed => "supply-valid-capsule",
            Self::PccCapsuleIncomplete => "supply-complete-capsule",
            Self::PccCapsuleMismatch => "rebind-capsule",
            Self::PccRepositoryMismatch => "verify-correct-repository",
            Self::PccStalePrevious => "refresh-previous-state",
            Self::PccProposalMismatch => "rebuild-proposal",
            Self::PccPolicyMissing => "supply-policy-evidence",
            Self::PccPolicyMismatch => "rebind-policy",
            Self::PccPolicyDenied => "change-policy-or-proposal",
            Self::PccAuthorizationIncomplete => "supply-authorization-evidence",
            Self::PccActionSignatureInvalid => "resign-action",
            Self::PccAuthorizationMismatch => "rebind-authorization",
            Self::PccAuthorizationDenied => "obtain-authorization",
            Self::PccMergeEngineMismatch => "use-recorded-engine",
            Self::PccMergeBaseAmbiguous => "recompute-merge-bases",
            Self::PccMergeConflict => "resolve-conflict",
            Self::PccIntegrationMismatch => "rebind-integration",
            Self::PccDurabilityIncomplete => "complete-durability-evidence",
            Self::PccDurabilityMismatch => "rebind-durability",
            Self::PccStaleWriter => "retry-from-current-state",
            Self::PccPublicationMissing => "complete-publication-evidence",
            Self::PccPublicationMismatch => "rebind-publication",
            Self::PccPublicationRace => "refresh-and-retry",
            Self::PccPublicationIndeterminate => "reconcile-publication",
            Self::PccWitnessRequired => "supply-required-witness",
            Self::PccWitnessQuorumInsufficient => "obtain-witness-quorum",
            Self::PccWitnessStale => "refresh-witness-evidence",
            Self::PccWitnessMismatch => "rebind-witness-evidence",
            Self::PccWitnessIntersectionInsufficient => "reconcile-witness-quorum-intersection",
            Self::AcwSchemaUnsupported => "use-supported-warrant",
            Self::AcwMalformed => "supply-complete-warrant",
            Self::AcwSignatureInvalid | Self::AcwUseKeyMismatch | Self::AcwExpired => {
                "reissue-warrant"
            }
            Self::AcwProfileMismatch => "use-device-profile",
            Self::AcwRepositoryMismatch => "issue-for-repository",
            Self::AcwBranchMismatch => "issue-for-target",
            Self::AcwRunMismatch => "issue-for-run",
            Self::AcwDelegationMismatch => "rebind-delegation",
            Self::AcwDelegationRejected => "repair-delegation",
            Self::AcwKeyMismatch => "use-bound-keys",
            Self::AcwActionMismatch => "issue-land-warrant",
            Self::AcwScope => "narrow-change-or-reissue",
            Self::AcwPathSetMismatch => "reissue-exact-warrant",
            Self::AcwPreviousMismatch => "reissue-for-previous",
            Self::AcwPolicyMismatch => "reissue-for-policy",
            Self::AcwResultMismatch => "reissue-for-result",
            Self::AcwWindowInvalid => "reissue-valid-window",
            Self::AcwNotYetValid => "wait-or-reissue",
            Self::AcwAlreadyUsed => "issue-new-warrant",
            Self::AcwRequired => "issue-warrant",
        }
    }
}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A typed refusal.  `field` is the exact stable logical field path owned by
/// the first failure; `path` is present for path-scope failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccRefusal {
    /// Stable primary refusal code.
    pub code: RefusalCode,
    /// Logical field path in the proof bundle.
    pub field: &'static str,
    /// First offending repository-relative path, when applicable.
    pub path: Option<Vec<u8>>,
    /// Canonical byte offset for structural failures, when known.
    pub offset: Option<usize>,
}

impl PccRefusal {
    /// Builds a refusal without a byte offset or repository path.
    pub const fn new(code: RefusalCode, field: &'static str) -> Self {
        Self {
            code,
            field,
            path: None,
            offset: None,
        }
    }

    /// Builds a refusal at a canonical byte offset.
    pub const fn at_offset(code: RefusalCode, field: &'static str, offset: usize) -> Self {
        Self {
            code,
            field,
            path: None,
            offset: Some(offset),
        }
    }

    /// Builds a path-scoped refusal.
    pub fn at_path(code: RefusalCode, field: &'static str, path: &[u8]) -> Self {
        Self {
            code,
            field,
            path: Some(path.to_vec()),
            offset: None,
        }
    }

    /// Stable machine-readable code spelling.
    pub const fn code_str(&self) -> &'static str {
        self.code.as_str()
    }

    /// Stable machine next-action token.
    pub const fn next_action(&self) -> &'static str {
        self.code.next_action()
    }
}

impl fmt::Display for PccRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.code.as_str(), self.field)
    }
}

impl std::error::Error for PccRefusal {}

/// One digest domain in the proof result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestDomain {
    /// Canonical outer-envelope transport digest.
    ChangeProofEnvelope,
    /// Canonical proposal evidence.
    Proposal,
    /// Canonical policy evidence.
    Policy,
    /// Canonical warrant evidence.
    Warrant,
    /// Canonical authorization evidence.
    Authorization,
    /// Canonical integration evidence.
    Integration,
    /// Canonical durability evidence.
    Durability,
    /// Canonical publication evidence.
    Publication,
    /// Inner capsule transport bytes.
    Capsule,
    /// Protected v2 envelope digest projection.
    ChangeProofEnvelopeV2,
    /// Protected v2 publication digest.
    PublicationV2,
}

impl DigestDomain {
    /// The nine non-envelope evidence domains in canonical order.
    pub const EVIDENCE: [Self; 8] = [
        Self::Proposal,
        Self::Policy,
        Self::Warrant,
        Self::Authorization,
        Self::Integration,
        Self::Durability,
        Self::Publication,
        Self::Capsule,
    ];

    /// Stable diagnostic-projection key.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChangeProofEnvelope => "changeProofEnvelopeDigest",
            Self::Proposal => "proposalDigest",
            Self::Policy => "policyDigest",
            Self::Warrant => "warrantDigest",
            Self::Authorization => "authorizationDigest",
            Self::Integration => "integrationDigest",
            Self::Durability => "durabilityDigest",
            Self::Publication => "publicationDigest",
            Self::Capsule => "capsuleDigest",
            Self::ChangeProofEnvelopeV2 => "changeProofEnvelopeDigest",
            Self::PublicationV2 => "publicationDigest",
        }
    }

    /// Domain-separation prefix used for canonical evidence digests.  The
    /// capsule transport digest intentionally remains the capsule byte digest
    /// inherited from M4 and does not use this prefix.
    pub const fn separation_prefix(self) -> &'static [u8] {
        match self {
            Self::ChangeProofEnvelope => b"pqvcs/change-proof/envelope-digest/v1\0",
            Self::Proposal => b"pqvcs/change-proof/proposal-digest/v1\0",
            Self::Policy => b"pqvcs/change-proof/policy-digest/v1\0",
            Self::Warrant => b"pqvcs/change-proof/warrant-digest/v1\0",
            Self::Authorization => b"pqvcs/change-proof/authorization-digest/v1\0",
            Self::Integration => b"pqvcs/change-proof/integration-digest/v1\0",
            Self::Durability => b"pqvcs/change-proof/durability-digest/v1\0",
            Self::Publication => b"pqvcs/change-proof/publication-digest/v1\0",
            Self::Capsule => b"pqvcs/change-proof/capsule-digest/v1\0",
            Self::ChangeProofEnvelopeV2 => b"pqvcs/change-proof/envelope-digest/v2\0",
            Self::PublicationV2 => b"pqvcs/change-proof/publication-digest/v2\0",
        }
    }
}

/// SHA-384 digest bytes used throughout the envelope.
pub type Digest384 = [u8; 48];

/// Computes a domain-separated SHA-384 evidence digest.
pub fn domain_digest(domain: DigestDomain, preimage: &[u8]) -> Digest384 {
    let mut input = Vec::with_capacity(
        domain
            .separation_prefix()
            .len()
            .saturating_add(preimage.len()),
    );
    input.extend_from_slice(domain.separation_prefix());
    input.extend_from_slice(preimage);
    sha384(&input)
}

/// Computes plain SHA-384.  This is used only where M5 inherits an existing
/// transport-digest definition, such as capsule bytes and the envelope trailer.
pub fn sha384(bytes: &[u8]) -> Digest384 {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

/// The nine digest values projected by the result record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofDigests {
    /// Canonical outer-envelope transport digest.
    pub change_proof_envelope: Digest384,
    /// Canonical proposal evidence digest.
    pub proposal: Digest384,
    /// Canonical policy evidence digest.
    pub policy: Digest384,
    /// Canonical warrant evidence digest.
    pub warrant: Digest384,
    /// Canonical authorization evidence digest.
    pub authorization: Digest384,
    /// Canonical integration evidence digest.
    pub integration: Digest384,
    /// Canonical durability evidence digest.
    pub durability: Digest384,
    /// Canonical publication evidence digest.
    pub publication: Digest384,
    /// Capsule transport-byte digest.
    pub capsule: Digest384,
}

/// A dependent piece of proof evidence that is absent.  A missing dependency
/// is a proof state, never an affirmative verification and never silently an
/// acceptance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MissingDependency {
    /// A required content-addressed object is absent.
    Object {
        /// Owning logical field.
        field: &'static str,
        /// Referenced object bytes.
        object_id: Vec<u8>,
    },
    /// A required capsule section is absent or empty.
    CapsuleSection(u64),
    /// Policy evidence bytes or an evidence object are absent.
    PolicyEvidence,
    /// Signed-action or delegation evidence is absent.
    AuthorizationEvidence,
    /// Durable-operation evidence is absent.
    DurabilityEvidence,
    /// Publication evidence is absent.
    PublicationEvidence,
    /// Deterministic integration evidence is absent.
    IntegrationEvidence,
    /// Warrant or explicit human-signer evidence is absent.
    WarrantEvidence,
    /// Required witness evidence is absent.
    WitnessEvidence,
    /// A dependent M4 proof-composition input is absent.
    ProofComposition(ProofDependency),
}

impl MissingDependency {
    /// Stable machine-readable dependency category.
    pub const fn category(&self) -> &'static str {
        match self {
            Self::Object { .. } => "object",
            Self::CapsuleSection(_) => "capsule-section",
            Self::PolicyEvidence => "policy-evidence",
            Self::AuthorizationEvidence => "authorization-evidence",
            Self::DurabilityEvidence => "durability-evidence",
            Self::PublicationEvidence => "publication-evidence",
            Self::IntegrationEvidence => "integration-evidence",
            Self::WarrantEvidence => "warrant-evidence",
            Self::WitnessEvidence => "witness-evidence",
            Self::ProofComposition(_) => "proof-composition",
        }
    }
}

/// A complete accepted proof evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedProof {
    /// Recomputed digest domains.  These are facts about the evidence, not a
    /// copy of the result record's claim.
    pub digests: ProofDigests,
}

/// An incomplete proof evaluation and the exact evidence required to finish it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompleteProof {
    /// Missing dependencies in deterministic order.
    pub missing: BTreeSet<MissingDependency>,
}

/// Typed result of evaluating a proof envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofVerdict {
    /// Every evaluated predicate passed and required dependencies are present.
    Accepted(Box<AcceptedProof>),
    /// The first failure is a stable refusal.
    Refused(PccRefusal),
    /// Verification cannot yet be affirmative because dependent evidence is absent.
    Incomplete(IncompleteProof),
}

/// One of the eight semantic PCC evidence decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PccEvidenceCategory {
    /// Repository and previous-state binding.
    Repository,
    /// Proposed-change binding.
    Proposal,
    /// Policy evidence and replayed policy outcome.
    Policy,
    /// Agent-change warrant or explicit human-signer evidence.
    Warrant,
    /// Signed action, delegation and authorization outcome.
    Authorization,
    /// Deterministic integration evidence.
    Integration,
    /// Durable-acceptance evidence.
    Durability,
    /// Publication-assurance evidence.
    Publication,
}

impl PccEvidenceCategory {
    /// The eight categories in schema-test-plan order.
    pub const ORDER: [Self; 8] = [
        Self::Repository,
        Self::Proposal,
        Self::Policy,
        Self::Warrant,
        Self::Authorization,
        Self::Integration,
        Self::Durability,
        Self::Publication,
    ];

    /// Stable machine-readable category name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Proposal => "proposal",
            Self::Policy => "policy",
            Self::Warrant => "warrant",
            Self::Authorization => "authorization",
            Self::Integration => "integration",
            Self::Durability => "durability",
            Self::Publication => "publication",
        }
    }

    fn evaluation_rank(self) -> u8 {
        match self {
            Self::Repository => 2,
            Self::Policy => 3,
            Self::Warrant => 4,
            Self::Proposal | Self::Integration => 5,
            Self::Authorization => 6,
            Self::Durability => 7,
            Self::Publication => 8,
        }
    }
}

/// Outcome of one semantic PCC evidence decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PccDecisionOutcome {
    /// The evidence evaluated affirmatively.
    Passed,
    /// The decision cannot be affirmative because dependent evidence is absent.
    Incomplete(BTreeSet<MissingDependency>),
    /// The decision has a hard contradiction.
    Refused(PccRefusal),
    /// Evaluation stopped at an earlier hard contradiction.
    NotEvaluated,
}

/// One of the eight composed decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccDecision {
    /// Evidence category.
    pub category: PccEvidenceCategory,
    /// Category outcome.
    pub outcome: PccDecisionOutcome,
}

/// Typed policy evidence and its replayed land decision.
#[derive(Debug, Clone, Copy)]
pub struct PccPolicyEvaluation<'a> {
    /// Exact decoded policy being replayed.
    pub policy: &'a crate::policy::Policy,
    /// Decision produced from that exact policy and proposed delta.
    pub decision: &'a PolicyDecision,
    /// Whether that policy requires an ACW for this actor and change.
    pub warrant_required: bool,
}

/// Typed signed-action authorization facts supplied by the authorization verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccAuthorizationFacts {
    /// Whether the canonical action signature and profile verified.
    pub action_signature_valid: bool,
    /// Whether the referenced delegation verified for an agent action. `None`
    /// means the evidence was not supplied and is therefore incomplete.
    pub delegation_valid: Option<bool>,
    /// Whether the replayed authorization decision allows this exact action.
    pub decision_allow: bool,
}

/// Typed warrant-enforcement decision supplied by the kernel boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PccWarrantDecision {
    /// The device-signed ACW admitted this exact new change.
    Admitted,
    /// The exact warrant/action pair was already accepted and this is its exact retry.
    ExactRetry {
        /// Original durable receipt returned by warrant enforcement.
        receipt: Vec<u8>,
    },
    /// Warrant enforcement rejected the change with a stable PCC/ACW refusal.
    Refused(PccRefusal),
    /// No ACW is present because a human/device signer explicitly authorized the change.
    HumanWithoutWarrant,
}

/// Canonical tree object hashing boundary used while capturing integration evidence.
///
/// Implementations must canonicalize the exact logical tree through the
/// repository's pinned object layer and return its raw SHA-384 object digest.
/// Input snapshots and merged output snapshots contain exact bytes already;
/// implementations must not normalize paths, line endings, Unicode, case,
/// modes, symlink targets or binary payloads while hashing. Merged-entry
/// provenance is merge evidence, not tree payload, and therefore is not part
/// of the logical result tree being hashed.
pub trait IntegrationTreeHash {
    /// Returns the raw object digest of an exact input tree snapshot.
    fn input_tree_digest(&self, tree: &TreeSnapshot) -> Vec<u8>;

    /// Returns the raw object digest of an exact merged result tree.
    fn merged_tree_digest(&self, tree: &MergedTree) -> Vec<u8>;
}

/// Repository and object context needed to canonicalize `merge-conflict/v1` evidence.
///
/// `main_entry` and `source_entry` are the revision/entry object digests whose
/// exact trees are the merge inputs. They are distinct from the root-tree
/// digests carried by the integration record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationConflictContext {
    /// Repository-scoped policy context for the conflict object.
    pub ctx: Ctx,
    /// Actual-main revision/entry object digest before integration.
    pub main_entry: Vec<u8>,
    /// Source revision/entry object digest being integrated.
    pub source_entry: Vec<u8>,
}

/// Inputs needed to capture one deterministic integration result.
///
/// `recomputed_bases` must come from an independent maximal-base calculation
/// over the authenticated DAG, not from the producer's proof bytes or from the
/// base snapshots selected by the producer. Capture compares that list with
/// the snapshots actually supplied to the merge before running the engine. In
/// the canonical M5-1.2 integration record, `baseTree` names one exact tree;
/// zero or multiple maximal bases are therefore ambiguous evidence and are
/// refused rather than silently collapsed into a virtual base.
#[derive(Clone)]
pub struct IntegrationCaptureInput<'a> {
    /// Exact deterministic merge input, including decoded signed policy and limits.
    pub merge: MergeInput<'a>,
    /// Independently recomputed maximal base entry identifiers in canonical order.
    pub recomputed_bases: &'a [Vec<u8>],
    /// Integrated change/result object digest assigned outside the merge engine.
    pub integrated_result_id: &'a [u8],
    /// Canonical object hashing implementation for input and result trees.
    pub tree_hash: &'a dyn IntegrationTreeHash,
    /// Context used to canonicalize conflict evidence when the merge conflicts.
    pub conflict_context: IntegrationConflictContext,
}

impl fmt::Debug for IntegrationCaptureInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntegrationCaptureInput")
            .field("merge", &self.merge)
            .field("recomputed_bases", &self.recomputed_bases)
            .field("integrated_result_id", &self.integrated_result_id)
            .field("tree_hash", &"dyn IntegrationTreeHash")
            .field("conflict_context", &self.conflict_context)
            .finish()
    }
}

/// Deterministic integration evidence captured by replaying the merge engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedIntegration {
    /// Canonical integration record with its domain-separated digest populated.
    pub record: ProofRecord,
    /// Exact merged outcome produced by the deterministic engine.
    pub outcome: MergeOutcome,
    /// Independently recomputed maximal base identifiers bound into the record.
    pub maximal_bases: Vec<Vec<u8>>,
    /// Recomputed object digest of the sole maximal-base tree.
    pub base_tree: Vec<u8>,
    /// Recomputed object digest of the main input tree.
    pub main_tree: Vec<u8>,
    /// Recomputed object digest of the source input tree.
    pub source_tree: Vec<u8>,
    /// Recomputed object digest of the complete integrated tree.
    pub integrated_tree: Vec<u8>,
    /// Integrated change/result object digest bound into the record.
    pub integrated_result_id: Vec<u8>,
}

impl CapturedIntegration {
    /// Projects the captured evidence into the typed facts consumed by PCC composition.
    pub fn evaluation(&self) -> PccIntegrationEvaluation<'_> {
        PccIntegrationEvaluation {
            engine_id: MERGE_ENGINE_ID.to_vec(),
            engine_version: u64::from(MERGE_ENGINE_VERSION),
            maximal_bases: self.maximal_bases.clone(),
            base_tree: self.base_tree.clone(),
            main_tree: self.main_tree.clone(),
            source_tree: self.source_tree.clone(),
            conflict_set: Vec::new(),
            integrated_tree: self.integrated_tree.clone(),
            integrated_result_id: self.integrated_result_id.clone(),
            outcome: &self.outcome,
        }
    }
}

fn integration_capture_refusal(error: MergeError) -> PccRefusal {
    let (code, field) = match error.kind() {
        MergeErrorKind::UnsupportedEngineVersion => (
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineVersion",
        ),
        MergeErrorKind::InvalidBaseOrdering => (
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        ),
        MergeErrorKind::PathBudgetExceeded
        | MergeErrorKind::ByteBudgetExceeded
        | MergeErrorKind::DiffBudgetExceeded
        | MergeErrorKind::WorkBudgetExceeded
        | MergeErrorKind::ConflictBudgetExceeded => {
            (RefusalCode::PccResourceLimit, "integration.baseTree")
        }
        MergeErrorKind::InvalidLimits
        | MergeErrorKind::InvalidPath
        | MergeErrorKind::InvalidEntry
        | MergeErrorKind::InvalidTreeShape
        | MergeErrorKind::MissingMergeMode
        | MergeErrorKind::AmbiguousMergeMode
        | MergeErrorKind::InvalidMergeMode
        | MergeErrorKind::Internal => (RefusalCode::PccIntegrationMismatch, "integration.baseTree"),
    };
    if let Some(path) = error.path() {
        PccRefusal::at_path(code, field, path)
    } else {
        refusal(code, field)
    }
}

fn captured_tree_digest(bytes: Vec<u8>, field: &'static str) -> Result<Vec<u8>, PccRefusal> {
    if bytes.len() != 48 {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, field));
    }
    Ok(bytes)
}

/// A deterministic-integration capture refusal.
///
/// `conflict_set` contains canonical `merge-conflict/v1` byte strings when the
/// deterministic outcome was a conflict. It is empty for every other refusal.
/// The presence of this evidence never makes the conflict an accepted result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationCaptureRefusal {
    /// Primary stable PCC refusal.
    pub refusal: PccRefusal,
    /// Canonical conflict evidence replayed from the structured merge outcome.
    pub conflict_set: Vec<Vec<u8>>,
}

impl fmt::Display for IntegrationCaptureRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal.fmt(f)
    }
}

impl std::error::Error for IntegrationCaptureRefusal {}

impl From<PccRefusal> for IntegrationCaptureRefusal {
    fn from(refusal: PccRefusal) -> Self {
        Self {
            refusal,
            conflict_set: Vec::new(),
        }
    }
}

fn conflict_typed_id(bytes: &[u8], field: &'static str) -> Result<TypedId, PccRefusal> {
    if bytes.len() != 48 {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, field));
    }
    Ok(TypedId {
        alg: HashAlg::Sha384,
        digest: bytes.to_vec(),
    })
}

fn encode_integration_conflicts(
    input: &IntegrationCaptureInput<'_>,
    conflicts: &MergeConflictSet,
) -> Result<Vec<Vec<u8>>, PccRefusal> {
    if input.conflict_context.ctx.domain != input.merge.policy.domain
        || input.conflict_context.ctx.repo != input.merge.policy.repo
        || input.conflict_context.ctx.policy_epoch != input.merge.policy.epoch
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        ));
    }
    let policy_bytes = input.merge.policy.encode().map_err(|_| {
        refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        )
    })?;
    let policy = TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(&policy_bytes).to_vec(),
    };
    let main = conflict_typed_id(&input.conflict_context.main_entry, "integration.mainTree")?;
    let source = conflict_typed_id(
        &input.conflict_context.source_entry,
        "integration.sourceTree",
    )?;
    let bases = input
        .recomputed_bases
        .iter()
        .map(|base| conflict_typed_id(base, "integration.maximalBases"))
        .collect::<Result<Vec<_>, _>>()?;

    let mut records = Vec::with_capacity(conflicts.len());
    for conflict in conflicts.conflicts() {
        let record = MergeConflictObject {
            ctx: input.conflict_context.ctx.clone(),
            main: main.clone(),
            source: source.clone(),
            bases: bases.clone(),
            path: conflict.path.clone(),
            terms: conflict.terms.clone(),
            policy: policy.clone(),
        };
        records.push(record.encode().map_err(|_| {
            refusal(
                RefusalCode::PccIntegrationMismatch,
                "integration.conflictSet",
            )
        })?);
    }
    records.sort();
    if records
        .iter()
        .zip(records.iter().skip(1))
        .any(|(left, right)| left == right)
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        ));
    }
    Ok(records)
}

/// Captures deterministic integration evidence by independently executing the merge.
///
/// A conflict, unsupported engine version, stale/non-maximal base selection,
/// malformed input, missing or ambiguous merge policy, or resource refusal is
/// returned before any accepted integration record exists. On success the
/// returned record binds the exact engine ID/version, maximal bases, before
/// trees, empty conflict set, integrated tree, integrated result identifier,
/// and integration digest in the canonical schema.
pub fn capture_integration(
    input: IntegrationCaptureInput<'_>,
) -> Result<CapturedIntegration, IntegrationCaptureRefusal> {
    if input.merge.engine_version != MERGE_ENGINE_VERSION {
        return Err(refusal(
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineVersion",
        )
        .into());
    }
    if input.recomputed_bases.len() != 1
        || input.recomputed_bases.iter().any(|base| base.len() != 48)
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    }
    let bases_match = input.merge.bases.len() == input.recomputed_bases.len()
        && input
            .merge
            .bases
            .iter()
            .zip(input.recomputed_bases)
            .all(|(snapshot, recomputed)| snapshot.entry_id == *recomputed);
    if !bases_match {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    }

    let Some(base_snapshot) = input.merge.bases.first() else {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    };
    let base_tree = captured_tree_digest(
        input.tree_hash.input_tree_digest(&base_snapshot.tree),
        "integration.baseTree",
    )?;
    let main_tree = captured_tree_digest(
        input.tree_hash.input_tree_digest(input.merge.main),
        "integration.mainTree",
    )?;
    let source_tree = captured_tree_digest(
        input.tree_hash.input_tree_digest(input.merge.source),
        "integration.sourceTree",
    )?;

    let outcome = merge_base_set(input.merge).map_err(integration_capture_refusal)?;
    let tree = match outcome {
        MergeOutcome::Merged(tree) => tree,
        MergeOutcome::Conflict(conflicts) => {
            let conflict_set = encode_integration_conflicts(&input, &conflicts)?;
            return Err(IntegrationCaptureRefusal {
                refusal: refusal(RefusalCode::PccMergeConflict, "integration.conflictSet"),
                conflict_set,
            });
        }
    };
    let integrated_tree = captured_tree_digest(
        input.tree_hash.merged_tree_digest(&tree),
        "integration.integratedTree",
    )?;
    if input.integrated_result_id.len() != 48 {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedResultId",
        )
        .into());
    }

    let maximal_bases = input.recomputed_bases.to_vec();
    let integrated_result_id = input.integrated_result_id.to_vec();
    let mut fields = IntegrationRecordFields {
        merge_engine_id: MERGE_ENGINE_ID.to_vec(),
        merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: maximal_bases.clone(),
        base_tree: base_tree.clone(),
        main_tree: main_tree.clone(),
        source_tree: source_tree.clone(),
        conflict_set: Vec::new(),
        integrated_tree: integrated_tree.clone(),
        integrated_result_id: integrated_result_id.clone(),
        integration_digest: vec![0; 48],
    };
    let unsigned = integration_record(fields.clone())?;
    let digest = integration_digest(&unsigned)?;
    fields.integration_digest = digest.to_vec();
    let record = integration_record(fields)?;

    Ok(CapturedIntegration {
        record,
        outcome: MergeOutcome::Merged(tree),
        maximal_bases,
        base_tree,
        main_tree,
        source_tree,
        integrated_tree,
        integrated_result_id,
    })
}

/// Typed deterministic-integration facts supplied by the merge owner.
#[derive(Debug, Clone)]
pub struct PccIntegrationEvaluation<'a> {
    /// Merge engine identifier.
    pub engine_id: Vec<u8>,
    /// Merge engine version.
    pub engine_version: u64,
    /// Exact maximal base identifiers used by the merge.
    pub maximal_bases: Vec<Vec<u8>>,
    /// Base tree used by deterministic integration.
    pub base_tree: Vec<u8>,
    /// Main input tree.
    pub main_tree: Vec<u8>,
    /// Source input tree.
    pub source_tree: Vec<u8>,
    /// Canonical conflict evidence replayed by the merge owner.
    pub conflict_set: Vec<Vec<u8>>,
    /// Object/tree identifier of the complete integrated tree when merged.
    pub integrated_tree: Vec<u8>,
    /// Change/result identifier of the integrated result when merged.
    pub integrated_result_id: Vec<u8>,
    /// Typed merge outcome replayed by the merge owner.
    pub outcome: &'a MergeOutcome,
}

/// Typed durable-acceptance outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PccDurabilityOutcome {
    /// The operation and objects became durable for the first time.
    Durable,
    /// The exact operation was retried and the original durable facts were reread.
    ExactRetry,
    /// The writer lost the compare-and-publish generation/fence race.
    StaleWriter,
    /// The storage owner cannot determine whether every write completed.
    Indeterminate,
}

/// Typed durable-acceptance facts supplied by the storage owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccDurabilityFacts {
    /// Owner outcome after replaying the durable acceptance seam.
    pub outcome: PccDurabilityOutcome,
    /// Accepted operation identifier.
    pub operation_id: Vec<u8>,
    /// Accepted operation/log position.
    pub operation_position: u64,
    /// Objects written for the operation.
    pub object_ids: Vec<Vec<u8>>,
    /// Operation identifier independently reread from the append receipt.
    pub append_operation_id: Vec<u8>,
    /// Journal sequence in the append receipt.
    pub append_journal_sequence: u64,
    /// Reread append-receipt digest or bytes digest.
    pub append_reread: Vec<u8>,
    /// Stable append status token.
    pub append_status: Vec<u8>,
    /// Generation/fence writer identifier.
    pub generation_writer: Vec<u8>,
    /// Compare-and-publish generation.
    pub generation: u64,
    /// Compare-and-publish fence.
    pub fence: u64,
    /// Whether the generation/fence comparison was performed and won.
    pub compared: bool,
    /// Whether data synchronization completed.
    pub data_sync: bool,
    /// Whether parent/directory synchronization completed.
    pub directory_sync: bool,
    /// Staged-object reread digest.
    pub staged_reread: Vec<u8>,
    /// Published-object reread digest.
    pub published_reread: Vec<u8>,
}

/// Typed publication outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PccPublicationOutcome {
    /// The publication was written, synchronized and independently reread.
    Published,
    /// The no-replace target or observed head changed underneath the writer.
    Race,
    /// Publication may have completed, but final synchronization or reread failed.
    Indeterminate,
}

/// Typed publication-assurance facts supplied by the publication owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccPublicationFacts {
    /// Owner outcome after replaying publication.
    pub outcome: PccPublicationOutcome,
    /// Publication kind.
    pub kind: Vec<u8>,
    /// Target reference or local-head path.
    pub target_ref: Vec<u8>,
    /// Observed pre-publication Git head, empty when not applicable.
    pub before_git_head: Vec<u8>,
    /// Published Git commit, empty when not applicable.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree, empty when not applicable.
    pub git_tree: Vec<u8>,
    /// Accepted Ordinality head/result.
    pub ordinal_head: Vec<u8>,
    /// Ordinality-to-Git mapping record identifier or bytes digest.
    pub mapping_record: Vec<u8>,
    /// Exact publication receipt evidence.
    pub publication_receipt: Vec<u8>,
    /// Whether the publication was independently reread.
    pub publication_reread: bool,
    /// Stable publication status token.
    pub publication_status: Vec<u8>,
    /// Whether policy requires witness evidence.
    pub witness_required: bool,
    /// Whether policy requires strict-witness evidence.
    pub strict_witness_required: bool,
    /// Portable witness evidence results.
    pub witness_results: Vec<Vec<u8>>,
    /// Exact canonical witness-intake reconciliation state/evidence bytes.
    pub witness_intake_reconciliation_evidence: Vec<u8>,
    /// Typed protected-write reconciliation result from the M4 owner.
    pub witness_intake_reconciliation: Option<ProtectedWriteEvaluation>,
}

/// Complete sans-I/O input to the M5 PCC decision composer.
///
/// Every typed fact must already have been produced by its owning M4/M5
/// verifier.  This composer never performs I/O, reads a clock, mints evidence,
/// or treats a producer projection as authority.
pub struct PccEvaluationInput<'a> {
    /// Decoded canonical PCC envelope.
    pub envelope: &'a ProofEnvelope,
    /// Caller-supplied logical evaluation time.
    pub evaluation_time: Option<u64>,
    /// Object identifiers available through explicit read-only inputs.
    pub available_objects: &'a BTreeSet<Vec<u8>>,
    /// Independently validated typed M4 proof-section outputs.
    pub proof_sections: &'a [&'a dyn ValidatedProofSection],
    /// Caller-required M4 assurance dimensions.
    pub composition_requirements: ProofCompositionRequirements,
    /// Orthogonal facts observed outside the capsule sections.
    pub composition_observations: ProofCompositionObservations,
    /// Optional validated M4 handoff build/evidence input for producer-build
    /// provenance. When supplied it must match `header.producerBuildId`; when
    /// absent the proof is still evaluated solely on its per-change evidence.
    /// This input never authorizes a change and its performance qualification
    /// is not an authorization predicate.
    pub build_evidence: Option<&'a M5BuildEvidenceInput>,
    /// Typed policy evidence and replayed result.
    pub policy: Option<PccPolicyEvaluation<'a>>,
    /// Typed signed-action authorization facts.
    pub authorization: Option<PccAuthorizationFacts>,
    /// Typed deterministic integration result.
    pub integration: Option<PccIntegrationEvaluation<'a>>,
    /// Typed warrant-enforcement decision.
    pub warrant: Option<&'a PccWarrantDecision>,
    /// Typed durable-acceptance facts.
    pub durability: Option<PccDurabilityFacts>,
    /// Typed publication facts.
    pub publication: Option<PccPublicationFacts>,
}

impl fmt::Debug for PccEvaluationInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PccEvaluationInput")
            .field("envelope", self.envelope)
            .field("evaluation_time", &self.evaluation_time)
            .field("available_object_count", &self.available_objects.len())
            .field("proof_section_count", &self.proof_sections.len())
            .field("composition_requirements", &self.composition_requirements)
            .field("composition_observations", &self.composition_observations)
            .field("build_evidence_present", &self.build_evidence.is_some())
            .field("policy_present", &self.policy.is_some())
            .field("authorization_present", &self.authorization.is_some())
            .field("integration_present", &self.integration.is_some())
            .field("warrant_present", &self.warrant.is_some())
            .field("durability_present", &self.durability.is_some())
            .field("publication_present", &self.publication.is_some())
            .finish()
    }
}

/// Complete M5 decision-composition output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccEvaluation {
    /// First hard refusal, acceptance, or incomplete verdict.
    pub verdict: ProofVerdict,
    /// Orthogonal M4 verifier status composed from independently validated sections.
    pub verifier_status: VerifierStatus,
    /// The eight semantic PCC decisions in [`PccEvidenceCategory::ORDER`].
    pub decisions: Vec<PccDecision>,
}

impl PccEvaluation {
    /// Whether the complete proof is affirmatively accepted.
    pub fn accepted(&self) -> bool {
        matches!(self.verdict, ProofVerdict::Accepted(_))
    }
}

/// The canonical record kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    /// Record 1: envelope header.
    Header,
    /// Record 2: repository and previous-state binding.
    Repository,
    /// Record 3: proposed change.
    Proposal,
    /// Record 4: policy evidence.
    Policy,
    /// Record 5: agent-change warrant evidence.
    Warrant,
    /// Record 6: signed action and authorization evidence.
    Authorization,
    /// Record 7: deterministic integration evidence.
    Integration,
    /// Record 8: durable-acceptance evidence.
    Durability,
    /// Record 9: publication evidence.
    Publication,
    /// Record 10: inner proof capsule evidence.
    Capsule,
    /// Record 11: producer result projection.
    Result,
}

impl RecordKind {
    /// Canonical records in wire order.
    pub const ORDER: [Self; PCC_RECORD_COUNT] = [
        Self::Header,
        Self::Repository,
        Self::Proposal,
        Self::Policy,
        Self::Warrant,
        Self::Authorization,
        Self::Integration,
        Self::Durability,
        Self::Publication,
        Self::Capsule,
        Self::Result,
    ];

    /// Stable record name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Repository => "repository",
            Self::Proposal => "proposal",
            Self::Policy => "policy",
            Self::Warrant => "warrant",
            Self::Authorization => "authorization",
            Self::Integration => "integration",
            Self::Durability => "durability",
            Self::Publication => "publication",
            Self::Capsule => "capsule",
            Self::Result => "result",
        }
    }

    /// Canonical numeric record kind.
    pub const fn number(self) -> u64 {
        match self {
            Self::Header => 1,
            Self::Repository => 2,
            Self::Proposal => 3,
            Self::Policy => 4,
            Self::Warrant => 5,
            Self::Authorization => 6,
            Self::Integration => 7,
            Self::Durability => 8,
            Self::Publication => 9,
            Self::Capsule => 10,
            Self::Result => 11,
        }
    }

    fn from_number(value: u64) -> Option<Self> {
        Self::ORDER.into_iter().find(|kind| kind.number() == value)
    }
}

/// Type of a canonical field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueKind {
    /// Unsigned fixed-width big-endian integer.
    Uint,
    /// Boolean encoded as integer zero or one.
    Bool,
    /// Opaque bytes.
    Bytes,
    /// Strictly ascending byte-wise unique list of byte strings.
    BytesList,
}

impl ValueKind {
    fn wire(self) -> u64 {
        match self {
            Self::Uint => TYPE_UINT,
            Self::Bool => TYPE_BOOL,
            Self::Bytes => TYPE_BYTES,
            Self::BytesList => TYPE_BYTES_LIST,
        }
    }

    fn from_wire(value: u64) -> Option<Self> {
        match value {
            TYPE_UINT => Some(Self::Uint),
            TYPE_BOOL => Some(Self::Bool),
            TYPE_BYTES => Some(Self::Bytes),
            TYPE_BYTES_LIST => Some(Self::BytesList),
            _ => None,
        }
    }
}

/// A canonical field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PccValue {
    /// Unsigned integer.
    Uint(u64),
    /// Boolean.
    Bool(bool),
    /// Byte string.
    Bytes(Vec<u8>),
    /// Canonical byte-string list.
    BytesList(Vec<Vec<u8>>),
}

impl PccValue {
    /// Value kind.
    pub const fn kind(&self) -> ValueKind {
        match self {
            Self::Uint(_) => ValueKind::Uint,
            Self::Bool(_) => ValueKind::Bool,
            Self::Bytes(_) => ValueKind::Bytes,
            Self::BytesList(_) => ValueKind::BytesList,
        }
    }
}

/// One canonical field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccField {
    /// Closed-schema numeric field identifier.
    pub id: u64,
    /// Field value.
    pub value: PccValue,
}

/// One canonical record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRecord {
    /// Record kind.
    pub kind: RecordKind,
    /// Fields in strictly ascending numeric order.
    pub fields: Vec<PccField>,
}

impl ProofRecord {
    /// Finds one field by numeric identifier.
    pub fn field(&self, id: u64) -> Option<&PccField> {
        self.fields.iter().find(|field| field.id == id)
    }

    /// Returns a byte field, if present and correctly typed.
    pub fn bytes(&self, id: u64) -> Option<&[u8]> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::Bytes(bytes)) => Some(bytes),
            _ => None,
        }
    }

    /// Returns a list field, if present and correctly typed.
    pub fn bytes_list(&self, id: u64) -> Option<&[Vec<u8>]> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::BytesList(items)) => Some(items),
            _ => None,
        }
    }

    /// Returns an integer field, if present and correctly typed.
    pub fn uint(&self, id: u64) -> Option<u64> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::Uint(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns a boolean field, if present and correctly typed.
    pub fn bool(&self, id: u64) -> Option<bool> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::Bool(value)) => Some(*value),
            _ => None,
        }
    }
}

/// The decoded canonical proof envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofEnvelope {
    /// Envelope major version.
    pub version: ProofVersion,
    /// Records in canonical order.
    pub records: Vec<ProofRecord>,
    /// Verified trailing transport digest.
    pub transport_digest: Digest384,
}

impl ProofEnvelope {
    /// Finds one canonical record.
    pub fn record(&self, kind: RecordKind) -> Option<&ProofRecord> {
        self.records.iter().find(|record| record.kind == kind)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Any,
    Exact(usize),
    Range(usize, usize),
}

#[derive(Debug, Clone, Copy)]
struct FieldSpec {
    id: u64,
    kind: ValueKind,
    width: Width,
    path_list: bool,
    max_items: usize,
    name: &'static str,
}

const fn spec(
    id: u64,
    kind: ValueKind,
    width: Width,
    path_list: bool,
    max_items: usize,
    name: &'static str,
) -> FieldSpec {
    FieldSpec {
        id,
        kind,
        width,
        path_list,
        max_items,
        name,
    }
}

const fn bytes_spec(id: u64, width: Width, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::Bytes, width, false, 0, name)
}

const fn uint_spec(id: u64, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::Uint, Width::Any, false, 0, name)
}

const fn bool_spec(id: u64, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::Bool, Width::Any, false, 0, name)
}

const fn list_spec(id: u64, max_items: usize, name: &'static str) -> FieldSpec {
    spec(id, ValueKind::BytesList, Width::Any, false, max_items, name)
}

const fn path_list_spec(id: u64, name: &'static str) -> FieldSpec {
    spec(
        id,
        ValueKind::BytesList,
        Width::Any,
        true,
        PCC_MAX_PATHS,
        name,
    )
}

const H_SCHEMA: u64 = 1;
const H_REPOSITORY_ID: u64 = 3;
const H_FORMAT: u64 = 4;
const H_HASH_ALGORITHM: u64 = 5;
const H_PROFILE: u64 = 6;

const HEADER_FIELDS: &[FieldSpec] = &[
    bytes_spec(H_SCHEMA, Width::Any, "header.schema"),
    bytes_spec(2, Width::Exact(48), "header.bundleId"),
    bytes_spec(H_REPOSITORY_ID, Width::Exact(16), "header.repositoryId"),
    uint_spec(H_FORMAT, "header.format"),
    bytes_spec(H_HASH_ALGORITHM, Width::Any, "header.hashAlgorithm"),
    bytes_spec(H_PROFILE, Width::Any, "header.profile"),
    uint_spec(7, "header.createdAtClaim"),
    bytes_spec(8, Width::Any, "header.producerBuildId"),
];

const R_REPOSITORY_ID: u64 = 2;
const R_PREVIOUS_REVISION: u64 = 5;
const R_PREVIOUS_TREE: u64 = 7;
const R_GIT_PRESENT: u64 = 9;
const R_GIT_MAPPING: u64 = 13;
const R_GIT_ORDINAL_REVISION: u64 = 14;

const REPOSITORY_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Exact(16), "repository.authorityDomain"),
    bytes_spec(R_REPOSITORY_ID, Width::Exact(16), "repository.repositoryId"),
    bytes_spec(3, Width::Exact(16), "repository.authorityJournalId"),
    bytes_spec(4, Width::Exact(16), "repository.targetLogId"),
    bytes_spec(
        R_PREVIOUS_REVISION,
        Width::Exact(48),
        "repository.previous.revision",
    ),
    bytes_spec(6, Width::Exact(48), "repository.previous.view"),
    bytes_spec(
        R_PREVIOUS_TREE,
        Width::Exact(48),
        "repository.previous.tree",
    ),
    uint_spec(8, "repository.previous.logPosition"),
    bool_spec(R_GIT_PRESENT, "repository.gitObservation.present"),
    bytes_spec(10, Width::Any, "repository.gitObservation.objectFormat"),
    bytes_spec(11, Width::Any, "repository.gitObservation.branch"),
    bytes_spec(12, Width::Any, "repository.gitObservation.head"),
    bytes_spec(
        R_GIT_MAPPING,
        Width::Any,
        "repository.gitObservation.mappingRecord",
    ),
    bytes_spec(
        R_GIT_ORDINAL_REVISION,
        Width::Any,
        "repository.gitObservation.ordinalRevision",
    ),
    bytes_spec(15, Width::Any, "repository.gitObservation.conversion"),
];

const P_CHANGE_ID: u64 = 1;
const P_PATHS: u64 = 3;
const P_INPUT_OBJECTS: u64 = 4;
const P_OUTPUT_OBJECTS: u64 = 5;
const P_AGENT_RUN_ID: u64 = 7;
const P_DELEGATION_ID: u64 = 8;
const P_DIGEST: u64 = 9;

const PROPOSAL_FIELDS: &[FieldSpec] = &[
    bytes_spec(P_CHANGE_ID, Width::Exact(48), "proposal.changeId"),
    list_spec(2, PCC_MAX_OBJECTS, "proposal.parentIds"),
    path_list_spec(P_PATHS, "proposal.paths"),
    list_spec(P_INPUT_OBJECTS, PCC_MAX_OBJECTS, "proposal.inputObjectIds"),
    list_spec(
        P_OUTPUT_OBJECTS,
        PCC_MAX_OBJECTS,
        "proposal.outputObjectIds",
    ),
    bytes_spec(6, Width::Exact(48), "proposal.intentDigest"),
    bytes_spec(P_AGENT_RUN_ID, Width::Any, "proposal.agentRunId"),
    bytes_spec(P_DELEGATION_ID, Width::Exact(48), "proposal.delegationId"),
    bytes_spec(P_DIGEST, Width::Exact(48), "proposal.proposalDigest"),
];

/// Logical repository-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryRecordFields {
    /// Authority domain identifier.
    pub authority_domain: Vec<u8>,
    /// Repository identifier.
    pub repository_id: Vec<u8>,
    /// Authority journal identifier.
    pub authority_journal_id: Vec<u8>,
    /// Target log identifier.
    pub target_log_id: Vec<u8>,
    /// Previous authoritative revision object digest.
    pub previous_revision: Vec<u8>,
    /// Previous authoritative view object digest.
    pub previous_view: Vec<u8>,
    /// Previous authoritative root tree object digest.
    pub previous_tree: Vec<u8>,
    /// Zero-based position of the previous authoritative operation.
    pub previous_log_position: u64,
    /// Whether a colocated Git observation is present.
    pub git_present: bool,
    /// Observed Git object-format name, or empty when absent.
    pub git_object_format: Vec<u8>,
    /// Observed full Git branch ref, or empty for detached or absent Git.
    pub git_branch: Vec<u8>,
    /// Observed Git head object bytes, or empty for unborn or absent Git.
    pub git_head: Vec<u8>,
    /// Latest Git mapping record object digest, or empty when absent.
    pub git_mapping_record: Vec<u8>,
    /// Ordinality revision mapped to the observed Git head, or empty when unmapped or absent.
    pub git_ordinal_revision: Vec<u8>,
    /// Git conversion settings identifier, or empty when absent.
    pub git_conversion: Vec<u8>,
}

/// Logical proposal-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecordFields {
    /// Proposed change object digest.
    pub change_id: Vec<u8>,
    /// Proposed change parent object digests.
    pub parent_ids: Vec<Vec<u8>>,
    /// Byte-wise sorted unique repository-relative paths.
    pub paths: Vec<Vec<u8>>,
    /// Input object digests in byte-wise canonical order.
    pub input_object_ids: Vec<Vec<u8>>,
    /// Output object digests in byte-wise canonical order.
    pub output_object_ids: Vec<Vec<u8>>,
    /// SHA-384 digest of the supplied intent bytes.
    pub intent_digest: Vec<u8>,
    /// Agent run identifier, empty for a person.
    pub agent_run_id: Vec<u8>,
    /// Delegation entry digest, or the 48-byte zero digest for a person.
    pub delegation_id: Vec<u8>,
    /// Canonical proposal digest. Supply zero bytes to compute it, then rebuild.
    pub proposal_digest: Vec<u8>,
}

fn bytes_field_value(id: u64, bytes: Vec<u8>) -> PccField {
    PccField {
        id,
        value: PccValue::Bytes(bytes),
    }
}

fn list_field_value(id: u64, items: Vec<Vec<u8>>) -> PccField {
    PccField {
        id,
        value: PccValue::BytesList(items),
    }
}

fn validate_constructed(record: ProofRecord) -> Result<ProofRecord, PccRefusal> {
    validate_record(&record, ProofVersion::V1)?;
    Ok(record)
}

/// Builds and validates the canonical repository record from logical fields.
pub fn repository_record(fields: RepositoryRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Repository,
        fields: vec![
            bytes_field_value(1, fields.authority_domain),
            bytes_field_value(R_REPOSITORY_ID, fields.repository_id),
            bytes_field_value(3, fields.authority_journal_id),
            bytes_field_value(4, fields.target_log_id),
            bytes_field_value(R_PREVIOUS_REVISION, fields.previous_revision),
            bytes_field_value(6, fields.previous_view),
            bytes_field_value(R_PREVIOUS_TREE, fields.previous_tree),
            PccField {
                id: 8,
                value: PccValue::Uint(fields.previous_log_position),
            },
            PccField {
                id: R_GIT_PRESENT,
                value: PccValue::Bool(fields.git_present),
            },
            bytes_field_value(10, fields.git_object_format),
            bytes_field_value(11, fields.git_branch),
            bytes_field_value(12, fields.git_head),
            bytes_field_value(R_GIT_MAPPING, fields.git_mapping_record),
            bytes_field_value(R_GIT_ORDINAL_REVISION, fields.git_ordinal_revision),
            bytes_field_value(15, fields.git_conversion),
        ],
    })
}

/// Builds and validates the canonical proposal record from logical fields.
pub fn proposal_record(fields: ProposalRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Proposal,
        fields: vec![
            bytes_field_value(P_CHANGE_ID, fields.change_id),
            list_field_value(2, fields.parent_ids),
            list_field_value(P_PATHS, fields.paths),
            list_field_value(P_INPUT_OBJECTS, fields.input_object_ids),
            list_field_value(P_OUTPUT_OBJECTS, fields.output_object_ids),
            bytes_field_value(6, fields.intent_digest),
            bytes_field_value(P_AGENT_RUN_ID, fields.agent_run_id),
            bytes_field_value(P_DELEGATION_ID, fields.delegation_id),
            bytes_field_value(P_DIGEST, fields.proposal_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of a proposal record.
pub fn proposal_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Proposal {
        return Err(refusal(RefusalCode::PccNoncanonical, "proposal"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, P_DIGEST)?;
    Ok(domain_digest(DigestDomain::Proposal, &preimage))
}

/// Computes the canonical domain-separated digest of exact canonical policy bytes.
pub fn canonical_policy_digest(policy_bytes: &[u8]) -> Digest384 {
    domain_digest(DigestDomain::Policy, policy_bytes)
}

/// Logical policy-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRecordFields {
    /// Policy identifier.
    pub policy_id: Vec<u8>,
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version within its epoch.
    pub version: u64,
    /// Exact canonical policy bytes, or empty when evidence is object-backed.
    pub bytes: Vec<u8>,
    /// Content-addressed retained policy evidence object, or empty when inline.
    pub evidence_object_id: Vec<u8>,
    /// Canonical machine-readable per-rule decision frames.
    pub rule_decisions: Vec<Vec<u8>>,
    /// Canonical domain-separated policy digest. Supply zero bytes to compute it, then rebuild.
    pub policy_digest: Vec<u8>,
}

/// Builds and validates the canonical policy record from logical fields.
pub fn policy_record(fields: PolicyRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Policy,
        fields: vec![
            bytes_field_value(1, fields.policy_id),
            PccField {
                id: POLICY_EPOCH,
                value: PccValue::Uint(fields.epoch),
            },
            PccField {
                id: 3,
                value: PccValue::Uint(fields.version),
            },
            bytes_field_value(POLICY_BYTES, fields.bytes),
            bytes_field_value(5, fields.evidence_object_id),
            list_field_value(6, fields.rule_decisions),
            bytes_field_value(POLICY_DIGEST, fields.policy_digest),
        ],
    })
}

/// Logical warrant-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantRecordFields {
    /// Whether an agent-change warrant is present.
    pub present: bool,
    /// Warrant schema identifier, empty when absent.
    pub schema: Vec<u8>,
    /// Raw warrant identifier digest.
    pub warrant_id: Vec<u8>,
    /// Warrant nonce.
    pub nonce: Vec<u8>,
    /// Repository identifier.
    pub repository_id: Vec<u8>,
    /// Branch or target bytes.
    pub branch_or_target: Vec<u8>,
    /// Agent run identifier.
    pub run_id: Vec<u8>,
    /// Raw delegation entry digest.
    pub delegation_id: Vec<u8>,
    /// Agent key identifier.
    pub agent_key_id: Vec<u8>,
    /// Delegator device key identifier.
    pub delegator_key_id: Vec<u8>,
    /// Action type name bytes.
    pub action: Vec<u8>,
    /// Stable action code.
    pub action_code: u64,
    /// Exact warranted paths.
    pub paths: Vec<Vec<u8>>,
    /// Previous authoritative revision digest.
    pub previous_revision: Vec<u8>,
    /// Previous authoritative tree digest.
    pub previous_tree: Vec<u8>,
    /// Canonical proposal digest.
    pub proposal_digest: Vec<u8>,
    /// Canonical policy digest.
    pub policy_digest: Vec<u8>,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Inclusive warrant not-before time.
    pub not_before: u64,
    /// Inclusive warrant expiry time.
    pub expiry: u64,
    /// Maximum one-use window.
    pub maximum_one_use_window: u64,
    /// One-use key digest.
    pub use_key_id: Vec<u8>,
    /// Canonical signed ACW payload bytes. Excluded from the warrant digest.
    pub signed_acw_bytes: Vec<u8>,
    /// Device signature bytes. Excluded from the warrant digest.
    pub device_signature_bytes: Vec<u8>,
    /// Canonical domain-separated warrant digest. Supply zero bytes to compute it, then rebuild.
    pub warrant_digest: Vec<u8>,
}

/// Builds and validates the canonical warrant record from logical fields.
pub fn warrant_record(fields: WarrantRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Warrant,
        fields: vec![
            PccField {
                id: W_PRESENT,
                value: PccValue::Bool(fields.present),
            },
            bytes_field_value(W_SCHEMA, fields.schema),
            bytes_field_value(W_ID, fields.warrant_id),
            bytes_field_value(4, fields.nonce),
            bytes_field_value(W_REPOSITORY_ID, fields.repository_id),
            bytes_field_value(6, fields.branch_or_target),
            bytes_field_value(W_RUN_ID, fields.run_id),
            bytes_field_value(W_DELEGATION_ID, fields.delegation_id),
            bytes_field_value(9, fields.agent_key_id),
            bytes_field_value(10, fields.delegator_key_id),
            bytes_field_value(W_ACTION, fields.action),
            PccField {
                id: 12,
                value: PccValue::Uint(fields.action_code),
            },
            list_field_value(W_PATHS, fields.paths),
            bytes_field_value(W_PREVIOUS_REVISION, fields.previous_revision),
            bytes_field_value(W_PREVIOUS_TREE, fields.previous_tree),
            bytes_field_value(W_PROPOSAL_DIGEST, fields.proposal_digest),
            bytes_field_value(W_POLICY_DIGEST, fields.policy_digest),
            PccField {
                id: W_POLICY_EPOCH,
                value: PccValue::Uint(fields.policy_epoch),
            },
            PccField {
                id: W_NOT_BEFORE,
                value: PccValue::Uint(fields.not_before),
            },
            PccField {
                id: W_EXPIRY,
                value: PccValue::Uint(fields.expiry),
            },
            PccField {
                id: 21,
                value: PccValue::Uint(fields.maximum_one_use_window),
            },
            bytes_field_value(W_USE_KEY, fields.use_key_id),
            bytes_field_value(23, fields.signed_acw_bytes),
            bytes_field_value(24, fields.device_signature_bytes),
            bytes_field_value(W_DIGEST, fields.warrant_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of a warrant record.
pub fn warrant_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Warrant {
        return Err(refusal(RefusalCode::PccNoncanonical, "warrant"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage_filtered(record, &[23, 24, W_DIGEST])?;
    Ok(domain_digest(DigestDomain::Warrant, &preimage))
}

/// Logical authorization-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRecordFields {
    /// Canonical signed `ActionRecord` payload bytes.
    pub signed_action_bytes: Vec<u8>,
    /// Action type name bytes.
    pub action_type: Vec<u8>,
    /// Stable action code.
    pub action_code: u64,
    /// Actor key identifier.
    pub actor_key_id: Vec<u8>,
    /// Agent run identifier, empty for a person.
    pub agent_run_id: Vec<u8>,
    /// Raw delegation entry digest, zero-filled for a person.
    pub delegation_id: Vec<u8>,
    /// Exact action paths.
    pub paths: Vec<Vec<u8>>,
    /// Exact action input object digests.
    pub input_object_ids: Vec<Vec<u8>>,
    /// Exact action output object digests.
    pub output_object_ids: Vec<Vec<u8>>,
    /// Key identifier of the action signer.
    pub signer_key_id: Vec<u8>,
    /// Signature algorithm identifier.
    pub signature_algorithm: Vec<u8>,
    /// Signature bytes.
    pub signature_bytes: Vec<u8>,
    /// Exact stored delegation bytes, empty for a person.
    pub delegation_bytes: Vec<u8>,
    /// Machine-readable authorization decision bytes.
    pub decision: Vec<u8>,
    /// Canonical machine-readable reason frames.
    pub reason_set: Vec<Vec<u8>>,
    /// Canonical domain-separated authorization digest. Supply zero bytes to compute it, then rebuild.
    pub authorization_digest: Vec<u8>,
}

/// Builds and validates the canonical authorization record from logical fields.
pub fn authorization_record(fields: AuthorizationRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Authorization,
        fields: vec![
            bytes_field_value(1, fields.signed_action_bytes),
            bytes_field_value(A_ACTION_TYPE, fields.action_type),
            PccField {
                id: 3,
                value: PccValue::Uint(fields.action_code),
            },
            bytes_field_value(4, fields.actor_key_id),
            bytes_field_value(A_AGENT_RUN_ID, fields.agent_run_id),
            bytes_field_value(A_DELEGATION_ID, fields.delegation_id),
            list_field_value(7, fields.paths),
            list_field_value(8, fields.input_object_ids),
            list_field_value(9, fields.output_object_ids),
            bytes_field_value(10, fields.signer_key_id),
            bytes_field_value(11, fields.signature_algorithm),
            bytes_field_value(12, fields.signature_bytes),
            bytes_field_value(A_DELEGATION_BYTES, fields.delegation_bytes),
            bytes_field_value(A_DECISION, fields.decision),
            list_field_value(15, fields.reason_set),
            bytes_field_value(A_DIGEST, fields.authorization_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of an authorization record.
pub fn authorization_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Authorization {
        return Err(refusal(RefusalCode::PccNoncanonical, "authorization"));
    }
    validate_record(record, ProofVersion::V1)?;
    let mut preimage = Vec::new();
    for (id, field) in [
        (1, "authorization.signedActionBytes"),
        (A_DELEGATION_ID, "authorization.delegationId"),
        (A_DELEGATION_BYTES, "authorization.delegationBytes"),
    ] {
        let bytes = record
            .bytes(id)
            .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))?;
        put_b(&mut preimage, bytes).map_err(|_| refusal(RefusalCode::PccResourceLimit, field))?;
    }
    Ok(domain_digest(DigestDomain::Authorization, &preimage))
}

/// Logical integration-record fields in the canonical M5-1.2 schema.
///
/// Tree and entry identifiers are raw SHA-384 object digest bytes.  The
/// conflict set carries canonical conflict-evidence byte strings; accepted
/// proof-carrying changes must have an empty set because a conflict is a hard
/// refusal rather than an accepted result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationRecordFields {
    /// Exact deterministic merge engine identifier.
    pub merge_engine_id: Vec<u8>,
    /// Exact deterministic merge engine version.
    pub merge_engine_version: u64,
    /// Byte-wise sorted unique maximal base entry identifiers used by the merge.
    pub maximal_bases: Vec<Vec<u8>>,
    /// Root tree object digest at the sole accepted maximal base.
    pub base_tree: Vec<u8>,
    /// Root tree object digest at actual main before integration.
    pub main_tree: Vec<u8>,
    /// Root tree object digest of the source input before integration.
    pub source_tree: Vec<u8>,
    /// Canonical conflict evidence. Accepted integration requires an empty list.
    pub conflict_set: Vec<Vec<u8>>,
    /// Root tree object digest of the complete integrated result.
    pub integrated_tree: Vec<u8>,
    /// Integrated change/result object digest.
    pub integrated_result_id: Vec<u8>,
    /// Canonical integration digest. Supply zero bytes to compute it, then rebuild.
    pub integration_digest: Vec<u8>,
}

/// Builds and validates the canonical integration record from logical fields.
pub fn integration_record(fields: IntegrationRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Integration,
        fields: vec![
            bytes_field_value(1, fields.merge_engine_id),
            PccField {
                id: 2,
                value: PccValue::Uint(fields.merge_engine_version),
            },
            list_field_value(3, fields.maximal_bases),
            bytes_field_value(I_BASE_TREE, fields.base_tree),
            bytes_field_value(5, fields.main_tree),
            bytes_field_value(6, fields.source_tree),
            list_field_value(7, fields.conflict_set),
            bytes_field_value(I_INTEGRATED_TREE, fields.integrated_tree),
            bytes_field_value(I_INTEGRATED_RESULT_ID, fields.integrated_result_id),
            bytes_field_value(I_DIGEST, fields.integration_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of an integration record.
pub fn integration_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Integration {
        return Err(refusal(RefusalCode::PccNoncanonical, "integration"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, I_DIGEST)?;
    Ok(domain_digest(DigestDomain::Integration, &preimage))
}

const POLICY_EPOCH: u64 = 2;
const POLICY_BYTES: u64 = 4;
const POLICY_DIGEST: u64 = 7;

const POLICY_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Exact(48), "policy.policyId"),
    uint_spec(POLICY_EPOCH, "policy.epoch"),
    uint_spec(3, "policy.version"),
    bytes_spec(POLICY_BYTES, Width::Any, "policy.bytes"),
    bytes_spec(5, Width::Any, "policy.evidenceObjectId"),
    list_spec(6, PCC_MAX_FRAMED_ITEMS, "policy.ruleDecisions"),
    bytes_spec(POLICY_DIGEST, Width::Exact(48), "policy.policyDigest"),
];

const W_PRESENT: u64 = 1;
const W_SCHEMA: u64 = 2;
const W_ID: u64 = 3;
const W_REPOSITORY_ID: u64 = 5;
const W_RUN_ID: u64 = 7;
const W_DELEGATION_ID: u64 = 8;
const W_ACTION: u64 = 11;
const W_PATHS: u64 = 13;
const W_PREVIOUS_REVISION: u64 = 14;
const W_PREVIOUS_TREE: u64 = 15;
const W_PROPOSAL_DIGEST: u64 = 16;
const W_POLICY_DIGEST: u64 = 17;
const W_POLICY_EPOCH: u64 = 18;
const W_NOT_BEFORE: u64 = 19;
const W_EXPIRY: u64 = 20;
const W_USE_KEY: u64 = 22;
const W_DIGEST: u64 = 25;

const WARRANT_FIELDS: &[FieldSpec] = &[
    bool_spec(W_PRESENT, "warrant.present"),
    bytes_spec(W_SCHEMA, Width::Any, "warrant.schema"),
    bytes_spec(W_ID, Width::Exact(48), "warrant.warrantId"),
    bytes_spec(4, Width::Range(16, 64), "warrant.nonce"),
    bytes_spec(W_REPOSITORY_ID, Width::Exact(16), "warrant.repositoryId"),
    bytes_spec(6, Width::Any, "warrant.branchOrTarget"),
    bytes_spec(W_RUN_ID, Width::Any, "warrant.runId"),
    bytes_spec(W_DELEGATION_ID, Width::Exact(48), "warrant.delegationId"),
    bytes_spec(9, Width::Exact(48), "warrant.agentKeyId"),
    bytes_spec(10, Width::Exact(48), "warrant.delegatorKeyId"),
    bytes_spec(W_ACTION, Width::Any, "warrant.action"),
    uint_spec(12, "warrant.actionCode"),
    path_list_spec(W_PATHS, "warrant.paths"),
    bytes_spec(
        W_PREVIOUS_REVISION,
        Width::Exact(48),
        "warrant.previousRevision",
    ),
    bytes_spec(W_PREVIOUS_TREE, Width::Exact(48), "warrant.previousTree"),
    bytes_spec(
        W_PROPOSAL_DIGEST,
        Width::Exact(48),
        "warrant.proposalDigest",
    ),
    bytes_spec(W_POLICY_DIGEST, Width::Exact(48), "warrant.policyDigest"),
    uint_spec(W_POLICY_EPOCH, "warrant.policyEpoch"),
    uint_spec(W_NOT_BEFORE, "warrant.notBefore"),
    uint_spec(W_EXPIRY, "warrant.expiry"),
    uint_spec(21, "warrant.maximumOneUseWindow"),
    bytes_spec(W_USE_KEY, Width::Exact(48), "warrant.useKeyId"),
    bytes_spec(23, Width::Any, "warrant.signedAcwBytes"),
    bytes_spec(24, Width::Any, "warrant.deviceSignatureBytes"),
    bytes_spec(W_DIGEST, Width::Exact(48), "warrant.warrantDigest"),
];

const A_ACTION_TYPE: u64 = 2;
const A_AGENT_RUN_ID: u64 = 5;
const A_DELEGATION_ID: u64 = 6;
const A_DELEGATION_BYTES: u64 = 13;
const A_DECISION: u64 = 14;
const A_DIGEST: u64 = 16;

const AUTHORIZATION_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "authorization.signedActionBytes"),
    bytes_spec(A_ACTION_TYPE, Width::Any, "authorization.action.actionType"),
    uint_spec(3, "authorization.action.actionCode"),
    bytes_spec(4, Width::Exact(48), "authorization.action.actorKeyId"),
    bytes_spec(
        A_AGENT_RUN_ID,
        Width::Any,
        "authorization.action.agentRunId",
    ),
    bytes_spec(
        A_DELEGATION_ID,
        Width::Exact(48),
        "authorization.delegationId",
    ),
    path_list_spec(7, "authorization.action.paths"),
    list_spec(8, PCC_MAX_OBJECTS, "authorization.action.inputObjectIds"),
    list_spec(9, PCC_MAX_OBJECTS, "authorization.action.outputObjectIds"),
    bytes_spec(10, Width::Exact(48), "authorization.signerKeyId"),
    bytes_spec(11, Width::Any, "authorization.signature.algorithm"),
    bytes_spec(12, Width::Any, "authorization.signature.bytes"),
    bytes_spec(
        A_DELEGATION_BYTES,
        Width::Any,
        "authorization.delegationBytes",
    ),
    bytes_spec(A_DECISION, Width::Any, "authorization.decision"),
    list_spec(15, PCC_MAX_FRAMED_ITEMS, "authorization.reasonSet"),
    bytes_spec(
        A_DIGEST,
        Width::Exact(48),
        "authorization.authorizationDigest",
    ),
];

const I_BASE_TREE: u64 = 4;
const I_INTEGRATED_TREE: u64 = 8;
const I_INTEGRATED_RESULT_ID: u64 = 9;
const I_DIGEST: u64 = 10;

const INTEGRATION_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "integration.mergeEngineId"),
    uint_spec(2, "integration.mergeEngineVersion"),
    list_spec(3, PCC_MAX_OBJECTS, "integration.maximalBases"),
    bytes_spec(I_BASE_TREE, Width::Exact(48), "integration.baseTree"),
    bytes_spec(5, Width::Exact(48), "integration.mainTree"),
    bytes_spec(6, Width::Exact(48), "integration.sourceTree"),
    list_spec(7, PCC_MAX_FRAMED_ITEMS, "integration.conflictSet"),
    bytes_spec(
        I_INTEGRATED_TREE,
        Width::Exact(48),
        "integration.integratedTree",
    ),
    bytes_spec(
        I_INTEGRATED_RESULT_ID,
        Width::Exact(48),
        "integration.integratedResultId",
    ),
    bytes_spec(I_DIGEST, Width::Exact(48), "integration.integrationDigest"),
];

const D_OPERATION_ID: u64 = 1;
const D_APPEND_OPERATION_ID: u64 = 4;
const D_DIGEST: u64 = 16;

const DURABILITY_FIELDS: &[FieldSpec] = &[
    bytes_spec(D_OPERATION_ID, Width::Exact(48), "durability.operationId"),
    uint_spec(2, "durability.operationPosition"),
    list_spec(3, PCC_MAX_OBJECTS, "durability.objectIds"),
    bytes_spec(
        D_APPEND_OPERATION_ID,
        Width::Exact(48),
        "durability.appendReceipt.operationId",
    ),
    uint_spec(5, "durability.appendReceipt.journalSequence"),
    bytes_spec(6, Width::Exact(48), "durability.appendReceipt.reread"),
    bytes_spec(7, Width::Any, "durability.appendReceipt.status"),
    bytes_spec(8, Width::Exact(48), "durability.generationReceipt.writer"),
    uint_spec(9, "durability.generationReceipt.generation"),
    uint_spec(10, "durability.generationReceipt.fence"),
    bool_spec(11, "durability.generationReceipt.compared"),
    bool_spec(12, "durability.dataSync"),
    bool_spec(13, "durability.directorySync"),
    bytes_spec(14, Width::Exact(48), "durability.stagedReread"),
    bytes_spec(15, Width::Exact(48), "durability.publishedReread"),
    bytes_spec(D_DIGEST, Width::Exact(48), "durability.durabilityDigest"),
];

/// Logical durability-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurabilityRecordFields {
    /// Accepted operation identifier.
    pub operation_id: Vec<u8>,
    /// Operation position in the owning journal.
    pub operation_position: u64,
    /// Immutable object identifiers written for the operation, in canonical order.
    pub object_ids: Vec<Vec<u8>>,
    /// Operation identifier reread from the durable append receipt.
    pub append_operation_id: Vec<u8>,
    /// Journal sequence reread from the durable append receipt.
    pub append_journal_sequence: u64,
    /// Digest of the independently reread append bytes.
    pub append_reread: Vec<u8>,
    /// Owning storage adapter's append status bytes.
    pub append_status: Vec<u8>,
    /// Fixed-width writer identity captured with the generation/fence receipt.
    pub generation_writer: Vec<u8>,
    /// Compare-and-publish generation returned by storage.
    pub generation: u64,
    /// Compare-and-publish fence returned by storage.
    pub fence: u64,
    /// Whether generation and fence comparisons were performed before publication.
    pub compared: bool,
    /// Whether all pre-publication data writes completed and were reread.
    pub data_sync: bool,
    /// Whether required directory synchronization completed.
    pub directory_sync: bool,
    /// Digest of the independently reread staged acceptance bytes.
    pub staged_reread: Vec<u8>,
    /// Digest of the independently reread published acceptance bytes.
    pub published_reread: Vec<u8>,
    /// Canonical durability digest. Supply zero bytes to compute it, then rebuild.
    pub durability_digest: Vec<u8>,
}

impl DurabilityRecordFields {
    /// Copies typed durability facts into canonical record fields, dropping the
    /// local outcome because the outcome is evaluator input rather than wire data.
    pub fn from_facts(facts: &PccDurabilityFacts, durability_digest: Vec<u8>) -> Self {
        Self {
            operation_id: facts.operation_id.clone(),
            operation_position: facts.operation_position,
            object_ids: facts.object_ids.clone(),
            append_operation_id: facts.append_operation_id.clone(),
            append_journal_sequence: facts.append_journal_sequence,
            append_reread: facts.append_reread.clone(),
            append_status: facts.append_status.clone(),
            generation_writer: facts.generation_writer.clone(),
            generation: facts.generation,
            fence: facts.fence,
            compared: facts.compared,
            data_sync: facts.data_sync,
            directory_sync: facts.directory_sync,
            staged_reread: facts.staged_reread.clone(),
            published_reread: facts.published_reread.clone(),
            durability_digest,
        }
    }
}

/// Builds and validates the canonical durability record from logical fields.
pub fn durability_record(fields: DurabilityRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Durability,
        fields: vec![
            bytes_field_value(D_OPERATION_ID, fields.operation_id),
            PccField {
                id: 2,
                value: PccValue::Uint(fields.operation_position),
            },
            list_field_value(3, fields.object_ids),
            bytes_field_value(D_APPEND_OPERATION_ID, fields.append_operation_id),
            PccField {
                id: 5,
                value: PccValue::Uint(fields.append_journal_sequence),
            },
            bytes_field_value(6, fields.append_reread),
            bytes_field_value(7, fields.append_status),
            bytes_field_value(8, fields.generation_writer),
            PccField {
                id: 9,
                value: PccValue::Uint(fields.generation),
            },
            PccField {
                id: 10,
                value: PccValue::Uint(fields.fence),
            },
            PccField {
                id: 11,
                value: PccValue::Bool(fields.compared),
            },
            PccField {
                id: 12,
                value: PccValue::Bool(fields.data_sync),
            },
            PccField {
                id: 13,
                value: PccValue::Bool(fields.directory_sync),
            },
            bytes_field_value(14, fields.staged_reread),
            bytes_field_value(15, fields.published_reread),
            bytes_field_value(D_DIGEST, fields.durability_digest),
        ],
    })
}

/// Computes the canonical domain-separated digest of a durability record.
pub fn durability_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Durability {
        return Err(refusal(RefusalCode::PccNoncanonical, "durability"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, D_DIGEST)?;
    Ok(domain_digest(DigestDomain::Durability, &preimage))
}

/// Logical publication-record fields in the canonical M5-1.2 schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationRecordFields {
    /// Publication kind.
    pub kind: Vec<u8>,
    /// Target reference or local-head path.
    pub target_ref: Vec<u8>,
    /// Observed pre-publication Git head, empty when not applicable.
    pub before_git_head: Vec<u8>,
    /// Published Git commit, empty when not applicable.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree, empty when not applicable.
    pub git_tree: Vec<u8>,
    /// Accepted Ordinality head/result.
    pub ordinal_head: Vec<u8>,
    /// Ordinality-to-Git mapping record identifier.
    pub mapping_record: Vec<u8>,
    /// Exact publication receipt evidence.
    pub publication_receipt: Vec<u8>,
    /// Whether the publication was independently reread.
    pub publication_reread: bool,
    /// Stable publication status token.
    pub publication_status: Vec<u8>,
    /// Whether policy requires witness evidence.
    pub witness_required: bool,
    /// Whether policy requires strict-witness evidence.
    pub strict_witness_required: bool,
    /// Portable witness evidence results.
    pub witness_results: Vec<Vec<u8>>,
    /// Canonical publication digest. Supply zero bytes to compute it, then rebuild.
    pub publication_digest: Vec<u8>,
    /// Exact canonical witness-intake reconciliation state/evidence bytes.
    pub witness_intake_reconciliation: Vec<u8>,
}

impl PublicationRecordFields {
    /// Copies typed publication facts into canonical record fields, dropping the
    /// local outcome because the outcome is evaluator input rather than wire data.
    pub fn from_facts(facts: &PccPublicationFacts, publication_digest: Vec<u8>) -> Self {
        Self {
            kind: facts.kind.clone(),
            target_ref: facts.target_ref.clone(),
            before_git_head: facts.before_git_head.clone(),
            after_git_commit: facts.after_git_commit.clone(),
            git_tree: facts.git_tree.clone(),
            ordinal_head: facts.ordinal_head.clone(),
            mapping_record: facts.mapping_record.clone(),
            publication_receipt: facts.publication_receipt.clone(),
            publication_reread: facts.publication_reread,
            publication_status: facts.publication_status.clone(),
            witness_required: facts.witness_required,
            strict_witness_required: facts.strict_witness_required,
            witness_results: facts.witness_results.clone(),
            publication_digest,
            witness_intake_reconciliation: facts.witness_intake_reconciliation_evidence.clone(),
        }
    }
}

/// Builds and validates the canonical publication record from logical fields.
pub fn publication_record(fields: PublicationRecordFields) -> Result<ProofRecord, PccRefusal> {
    validate_constructed(ProofRecord {
        kind: RecordKind::Publication,
        fields: vec![
            bytes_field_value(1, fields.kind),
            bytes_field_value(2, fields.target_ref),
            bytes_field_value(3, fields.before_git_head),
            bytes_field_value(4, fields.after_git_commit),
            bytes_field_value(5, fields.git_tree),
            bytes_field_value(PUB_ORDINAL_HEAD, fields.ordinal_head),
            bytes_field_value(PUB_MAPPING_RECORD, fields.mapping_record),
            bytes_field_value(8, fields.publication_receipt),
            PccField {
                id: 9,
                value: PccValue::Bool(fields.publication_reread),
            },
            bytes_field_value(10, fields.publication_status),
            PccField {
                id: 11,
                value: PccValue::Bool(fields.witness_required),
            },
            PccField {
                id: 12,
                value: PccValue::Bool(fields.strict_witness_required),
            },
            list_field_value(13, fields.witness_results),
            bytes_field_value(PUB_DIGEST, fields.publication_digest),
            bytes_field_value(15, fields.witness_intake_reconciliation),
        ],
    })
}

/// Computes the canonical domain-separated digest of a publication record.
pub fn publication_digest(record: &ProofRecord) -> Result<Digest384, PccRefusal> {
    if record.kind != RecordKind::Publication {
        return Err(refusal(RefusalCode::PccNoncanonical, "publication"));
    }
    validate_record(record, ProofVersion::V1)?;
    let preimage = digest_preimage(record, PUB_DIGEST)?;
    Ok(domain_digest(DigestDomain::Publication, &preimage))
}

const PUB_MAPPING_RECORD: u64 = 7;
const PUB_ORDINAL_HEAD: u64 = 6;
const PUB_DIGEST: u64 = 14;

const PUBLICATION_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "publication.kind"),
    bytes_spec(2, Width::Any, "publication.targetRef"),
    bytes_spec(3, Width::Any, "publication.beforeGitHead"),
    bytes_spec(4, Width::Any, "publication.afterGitCommit"),
    bytes_spec(5, Width::Any, "publication.gitTree"),
    bytes_spec(
        PUB_ORDINAL_HEAD,
        Width::Exact(48),
        "publication.ordinalHead",
    ),
    bytes_spec(
        PUB_MAPPING_RECORD,
        Width::Exact(48),
        "publication.mappingRecord",
    ),
    bytes_spec(8, Width::Any, "publication.publicationReceipt"),
    bool_spec(9, "publication.publicationReread"),
    bytes_spec(10, Width::Any, "publication.publicationStatus"),
    bool_spec(11, "publication.witnessRequirement.required"),
    bool_spec(12, "publication.witnessRequirement.strictRequired"),
    list_spec(13, PCC_MAX_FRAMED_ITEMS, "publication.witnessResults"),
    bytes_spec(
        PUB_DIGEST,
        Width::Exact(48),
        "publication.publicationDigest",
    ),
    bytes_spec(15, Width::Any, "publication.witnessIntakeReconciliation"),
];

const PUBLICATION_FIELDS_V2: &[FieldSpec] = &[
    bytes_spec(1, Width::Any, "publication.kind"),
    bytes_spec(2, Width::Any, "publication.targetRef"),
    bytes_spec(3, Width::Any, "publication.beforeGitHead"),
    bytes_spec(4, Width::Any, "publication.afterGitCommit"),
    bytes_spec(5, Width::Any, "publication.gitTree"),
    bytes_spec(
        PUB_ORDINAL_HEAD,
        Width::Exact(48),
        "publication.ordinalHead",
    ),
    bytes_spec(
        PUB_MAPPING_RECORD,
        Width::Exact(48),
        "publication.mappingRecord",
    ),
    bytes_spec(8, Width::Any, "publication.publicationReceipt"),
    bool_spec(9, "publication.publicationReread"),
    bytes_spec(10, Width::Any, "publication.publicationStatus"),
    bool_spec(11, "publication.witnessRequirement.required"),
    bool_spec(12, "publication.witnessRequirement.strictRequired"),
    bytes_spec(13, Width::Any, "publication.evidenceDescriptor"),
    bytes_spec(
        PUB_DIGEST,
        Width::Exact(48),
        "publication.publicationDigest",
    ),
    bytes_spec(15, Width::Any, "publication.witnessIntakeReconciliation"),
];

const C_KIND: u64 = 1;
const C_BYTES: u64 = 4;
const C_CAPSULE_DIGEST: u64 = 5;
const C_REQUESTED_PROFILE: u64 = 6;

const CAPSULE_FIELDS: &[FieldSpec] = &[
    uint_spec(C_KIND, "capsule.kind"),
    bytes_spec(2, Width::Any, "capsule.manifestBytes"),
    bytes_spec(3, Width::Exact(48), "capsule.manifestHash"),
    bytes_spec(C_BYTES, Width::Any, "capsule.bytes"),
    bytes_spec(C_CAPSULE_DIGEST, Width::Exact(48), "capsule.capsuleDigest"),
    bytes_spec(C_REQUESTED_PROFILE, Width::Any, "capsule.requestedProfile"),
];

const RESULT_FIELDS: &[FieldSpec] = &[
    bool_spec(1, "result.accepted"),
    bytes_spec(2, Width::Any, "result.code"),
    bytes_spec(3, Width::Any, "result.firstFailedField"),
    list_spec(4, PCC_MAX_FRAMED_ITEMS, "result.missingDependencies"),
    bytes_spec(5, Width::Any, "result.orthogonalVerifierStatus"),
    bytes_spec(
        6,
        Width::Exact(48),
        "result.digests.changeProofEnvelopeDigest",
    ),
    bytes_spec(7, Width::Exact(48), "result.digests.proposalDigest"),
    bytes_spec(8, Width::Exact(48), "result.digests.policyDigest"),
    bytes_spec(9, Width::Exact(48), "result.digests.warrantDigest"),
    bytes_spec(10, Width::Exact(48), "result.digests.authorizationDigest"),
    bytes_spec(11, Width::Exact(48), "result.digests.integrationDigest"),
    bytes_spec(12, Width::Exact(48), "result.digests.durabilityDigest"),
    bytes_spec(13, Width::Exact(48), "result.digests.publicationDigest"),
    bytes_spec(14, Width::Exact(48), "result.digests.capsuleDigest"),
];

fn schema(kind: RecordKind, version: ProofVersion) -> &'static [FieldSpec] {
    match kind {
        RecordKind::Header => HEADER_FIELDS,
        RecordKind::Repository => REPOSITORY_FIELDS,
        RecordKind::Proposal => PROPOSAL_FIELDS,
        RecordKind::Policy => POLICY_FIELDS,
        RecordKind::Warrant => WARRANT_FIELDS,
        RecordKind::Authorization => AUTHORIZATION_FIELDS,
        RecordKind::Integration => INTEGRATION_FIELDS,
        RecordKind::Durability => DURABILITY_FIELDS,
        RecordKind::Publication => match version {
            ProofVersion::V1 => PUBLICATION_FIELDS,
            ProofVersion::V2 => PUBLICATION_FIELDS_V2,
        },
        RecordKind::Capsule => CAPSULE_FIELDS,
        RecordKind::Result => RESULT_FIELDS,
    }
}

fn field_spec(kind: RecordKind, version: ProofVersion, id: u64) -> Option<&'static FieldSpec> {
    schema(kind, version).iter().find(|spec| spec.id == id)
}

fn structural_code(kind: RecordKind, unknown: bool) -> RefusalCode {
    match (kind, unknown) {
        (RecordKind::Warrant, true) => RefusalCode::AcwUnknownField,
        (RecordKind::Warrant, false) => RefusalCode::AcwNoncanonical,
        (_, true) => RefusalCode::PccUnknownField,
        (_, false) => RefusalCode::PccNoncanonical,
    }
}

fn refusal(code: RefusalCode, field: &'static str) -> PccRefusal {
    PccRefusal::new(code, field)
}

fn structural_refusal(kind: RecordKind, field: &'static str, unknown: bool) -> PccRefusal {
    refusal(structural_code(kind, unknown), field)
}

fn map_length_error(error: RecordError, kind: RecordKind, field: &'static str) -> PccRefusal {
    if error.kind == RecordErrorKind::Malformed {
        PccRefusal::at_offset(RefusalCode::PccTruncated, field, error.offset)
    } else {
        map_record_error(error, kind, field)
    }
}

fn map_record_error(error: RecordError, kind: RecordKind, field: &'static str) -> PccRefusal {
    let code = match error.kind {
        RecordErrorKind::UnknownRecord => RefusalCode::PccSchemaUnsupported,
        RecordErrorKind::Truncated => RefusalCode::PccTruncated,
        RecordErrorKind::TrailingBytes => RefusalCode::PccTrailingBytes,
        RecordErrorKind::Malformed | RecordErrorKind::InvalidValue => structural_code(kind, false),
        _ => structural_code(kind, false),
    };
    PccRefusal::at_offset(code, field, error.offset)
}

fn encode_payload(value: &PccValue) -> Result<Vec<u8>, PccRefusal> {
    let mut out = Vec::new();
    match value {
        PccValue::Uint(v) => put_u64(&mut out, *v),
        PccValue::Bool(v) => put_u64(&mut out, u64::from(*v)),
        PccValue::Bytes(bytes) => out.extend_from_slice(bytes),
        PccValue::BytesList(items) => {
            put_n(&mut out, items.len())
                .map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.listCount"))?;
            for item in items {
                put_b(&mut out, item)
                    .map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.listItem"))?;
            }
        }
    }
    Ok(out)
}

fn encode_field(field: &PccField, out: &mut Vec<u8>) -> Result<(), PccRefusal> {
    put_u64(out, field.id);
    put_u64(out, field.value.kind().wire());
    let payload = encode_payload(&field.value)?;
    put_b(out, &payload).map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.value"))?;
    Ok(())
}

fn encode_field_set(fields: &[PccField]) -> Result<Vec<u8>, PccRefusal> {
    let mut out = Vec::new();
    put_n(&mut out, fields.len())
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "field.count"))?;
    for field in fields {
        encode_field(field, &mut out)?;
    }
    Ok(out)
}

fn encode_record_body(record: &ProofRecord) -> Result<Vec<u8>, PccRefusal> {
    let mut out = Vec::new();
    put_u64(&mut out, record.kind.number());
    let field_set = encode_field_set(&record.fields)?;
    put_b(&mut out, &field_set)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, record.kind.as_str()))?;
    Ok(out)
}

fn width_valid(width: Width, len: usize) -> bool {
    match width {
        Width::Any => true,
        Width::Exact(want) => len == want,
        Width::Range(min, max) => len >= min && len <= max,
    }
}

fn validate_value(kind: RecordKind, spec: &FieldSpec, value: &PccValue) -> Result<(), PccRefusal> {
    if value.kind() != spec.kind {
        return Err(structural_refusal(kind, spec.name, false));
    }
    match value {
        PccValue::Bytes(bytes) if !width_valid(spec.width, bytes.len()) => {
            Err(structural_refusal(kind, spec.name, false))
        }
        PccValue::BytesList(items) => {
            if items.len() > spec.max_items {
                return Err(refusal(RefusalCode::PccResourceLimit, spec.name));
            }
            let mut previous: Option<&[u8]> = None;
            for item in items {
                if previous.is_some_and(|prior| prior >= item.as_slice()) {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                if spec.path_list && !valid_wire_path(item) {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                previous = Some(item);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_record(record: &ProofRecord, version: ProofVersion) -> Result<(), PccRefusal> {
    let specs = schema(record.kind, version);
    let mut previous = 0u64;
    for (index, field) in record.fields.iter().enumerate() {
        if index != 0 && field.id <= previous {
            return Err(structural_refusal(record.kind, record.kind.as_str(), false));
        }
        previous = field.id;
        let Some(spec) = field_spec(record.kind, version, field.id) else {
            return Err(structural_refusal(record.kind, record.kind.as_str(), true));
        };
        validate_value(record.kind, spec, &field.value)?;
    }
    if record.fields.len() != specs.len() {
        return Err(structural_refusal(record.kind, record.kind.as_str(), false));
    }
    for spec in specs {
        if record.field(spec.id).is_none() {
            return Err(structural_refusal(record.kind, spec.name, false));
        }
    }
    Ok(())
}

fn validate_envelope(envelope: &ProofEnvelope) -> Result<(), PccRefusal> {
    if envelope.records.len() != PCC_RECORD_COUNT {
        return Err(refusal(RefusalCode::PccNoncanonical, "envelope.records"));
    }
    for (record, expected) in envelope.records.iter().zip(RecordKind::ORDER) {
        if record.kind != expected {
            return Err(refusal(
                RefusalCode::PccNoncanonical,
                "envelope.recordOrder",
            ));
        }
        validate_record(record, envelope.version)?;
    }
    Ok(())
}

/// Encodes a validated envelope and appends its transport digest.
pub fn encode(envelope: &ProofEnvelope) -> Result<Vec<u8>, PccRefusal> {
    validate_envelope(envelope)?;
    let mut out = Vec::new();
    out.extend_from_slice(envelope.version.tag());
    put_n(&mut out, PCC_RECORD_COUNT)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "envelope.recordCount"))?;
    let mut digest = [0u8; 48];
    for record in &envelope.records {
        let body = encode_record_body(record)?;
        put_b(&mut out, &body)
            .map_err(|_| refusal(RefusalCode::PccResourceLimit, record.kind.as_str()))?;
        if record.kind == RecordKind::Capsule {
            digest = sha384(&out);
        }
    }
    put_b(&mut out, &digest)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "envelope.transportDigest"))?;
    if out.len() > PCC_MAX_BYTES {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.bytes"));
    }
    Ok(out)
}

fn decode_uint_payload(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 8 {
        return None;
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    Some(u64::from_be_bytes(raw))
}

fn decode_payload(
    kind: RecordKind,
    spec: &FieldSpec,
    declared: u64,
    payload: &[u8],
    work: &mut usize,
    work_limit: usize,
) -> Result<PccValue, PccRefusal> {
    *work = work.saturating_add(1);
    if *work > work_limit {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
    }
    let Some(declared_kind) = ValueKind::from_wire(declared) else {
        return Err(structural_refusal(kind, spec.name, false));
    };
    if declared_kind != spec.kind {
        return Err(structural_refusal(kind, spec.name, false));
    }
    match spec.kind {
        ValueKind::Uint => decode_uint_payload(payload)
            .map(PccValue::Uint)
            .ok_or_else(|| structural_refusal(kind, spec.name, false)),
        ValueKind::Bool => match decode_uint_payload(payload) {
            Some(0) => Ok(PccValue::Bool(false)),
            Some(1) => Ok(PccValue::Bool(true)),
            _ => Err(structural_refusal(kind, spec.name, false)),
        },
        ValueKind::Bytes => {
            if !width_valid(spec.width, payload.len()) {
                return Err(structural_refusal(kind, spec.name, false));
            }
            Ok(PccValue::Bytes(payload.to_vec()))
        }
        ValueKind::BytesList => {
            let mut reader = Reader::new(payload);
            let count = reader
                .count(4)
                .map_err(|error| map_record_error(error, kind, spec.name))?;
            if count > spec.max_items {
                return Err(refusal(RefusalCode::PccResourceLimit, spec.name));
            }
            // Charge the entire framed list before allocating its slots or
            // copying any payload. Many individually valid lists must not
            // evade the aggregate proof-work budget.
            *work = work.saturating_add(count);
            if *work > work_limit {
                return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
            }
            let mut items = Vec::with_capacity(count);
            let mut previous: Option<&[u8]> = None;
            for _ in 0..count {
                let item = reader
                    .b()
                    .map_err(|error| map_length_error(error, kind, spec.name))?;
                if previous.is_some_and(|prior| prior >= item.bytes)
                    || (spec.path_list && !valid_wire_path(item.bytes))
                {
                    return Err(structural_refusal(kind, spec.name, false));
                }
                previous = Some(item.bytes);
                items.push(item.bytes.to_vec());
            }
            reader
                .finish()
                .map_err(|error| map_record_error(error, kind, spec.name))?;
            Ok(PccValue::BytesList(items))
        }
    }
}

fn decode_field_set(
    kind: RecordKind,
    version: ProofVersion,
    bytes: &[u8],
    work: &mut usize,
    work_limit: usize,
) -> Result<Vec<PccField>, PccRefusal> {
    let mut reader = Reader::new(bytes);
    let count = reader
        .count(20)
        .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
    if count > PCC_MAX_FRAMED_ITEMS {
        return Err(refusal(RefusalCode::PccResourceLimit, kind.as_str()));
    }
    if count > work_limit.saturating_sub(*work) {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
    }
    let specs = schema(kind, version);
    // A record can contain only the closed schema's fields. Unknown or
    // duplicate identifiers refuse before a push can exceed this capacity.
    let mut fields = Vec::with_capacity(count.min(specs.len()));
    let mut previous = 0u64;
    for index in 0..count {
        let id = reader
            .u64()
            .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
        let declared = reader
            .u64()
            .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
        let payload = reader
            .b()
            .map_err(|error| map_length_error(error, kind, kind.as_str()))?;
        if index != 0 && id <= previous {
            return Err(structural_refusal(kind, kind.as_str(), false));
        }
        previous = id;
        let Some(spec) = field_spec(kind, version, id) else {
            return Err(structural_refusal(kind, kind.as_str(), true));
        };
        let value = decode_payload(kind, spec, declared, payload.bytes, work, work_limit)?;
        fields.push(PccField { id, value });
    }
    reader
        .finish()
        .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
    if fields.len() != specs.len() {
        return Err(structural_refusal(kind, kind.as_str(), false));
    }
    for spec in specs {
        if fields.iter().all(|field| field.id != spec.id) {
            return Err(structural_refusal(kind, spec.name, false));
        }
    }
    Ok(fields)
}

/// Decodes the canonical envelope.  All structural failures are fail-closed
/// and are returned before any semantic evaluation can observe the evidence.
pub fn decode(bytes: &[u8]) -> Result<ProofEnvelope, PccRefusal> {
    decode_with_work_limit(bytes, PCC_MAX_PROOF_WORK)
}

/// Decodes the canonical envelope while applying a caller-selected cap to
/// structural field and list-item work. A lower limit never changes wire
/// semantics; it only refuses inputs before allocating their decoded values.
pub fn decode_with_work_limit(
    bytes: &[u8],
    work_limit: usize,
) -> Result<ProofEnvelope, PccRefusal> {
    if bytes.len() > PCC_MAX_BYTES {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.bytes"));
    }
    if work_limit == 0 || work_limit > PCC_MAX_PROOF_WORK {
        return Err(refusal(RefusalCode::PccResourceLimit, "envelope.proofWork"));
    }
    let version = if bytes.starts_with(CHANGE_PROOF_TAG) {
        ProofVersion::V1
    } else if bytes.starts_with(CHANGE_PROOF_TAG_V2) {
        ProofVersion::V2
    } else {
        return Err(refusal(RefusalCode::PccSchemaUnsupported, "header.schema"));
    };
    let mut reader = Reader::new(bytes);
    reader
        .tag(version.tag())
        .map_err(|error| map_record_error(error, RecordKind::Header, "header.schema"))?;
    let count = reader
        .count(1)
        .map_err(|error| map_record_error(error, RecordKind::Header, "envelope.recordCount"))?;
    if count != PCC_RECORD_COUNT {
        return Err(refusal(
            RefusalCode::PccSchemaUnsupported,
            "envelope.recordCount",
        ));
    }
    let mut records = Vec::with_capacity(PCC_RECORD_COUNT);
    let mut work = 0usize;
    let mut evidence_digest_end = 0usize;
    for expected in RecordKind::ORDER {
        let span = reader
            .b()
            .map_err(|error| map_length_error(error, expected, expected.as_str()))?;
        let mut record_reader = Reader::within(span);
        let number = record_reader
            .u64()
            .map_err(|error| map_record_error(error, expected, expected.as_str()))?;
        let Some(kind) = RecordKind::from_number(number) else {
            return Err(refusal(
                RefusalCode::PccSchemaUnsupported,
                "envelope.recordKind",
            ));
        };
        if kind != expected {
            return Err(refusal(
                RefusalCode::PccNoncanonical,
                "envelope.recordOrder",
            ));
        }
        let field_span = record_reader
            .b()
            .map_err(|error| map_length_error(error, kind, kind.as_str()))?;
        record_reader
            .finish()
            .map_err(|error| map_record_error(error, kind, kind.as_str()))?;
        let fields = decode_field_set(kind, version, field_span.bytes, &mut work, work_limit)?;
        records.push(ProofRecord { kind, fields });
        if kind == RecordKind::Capsule {
            evidence_digest_end = reader.pos();
        }
    }
    let digest_span = reader
        .b()
        .map_err(|error| map_length_error(error, RecordKind::Header, "header.transportDigest"))?;
    if digest_span.bytes.len() != 48 {
        return Err(PccRefusal::at_offset(
            RefusalCode::PccNoncanonical,
            "header.transportDigest",
            digest_span.prefix(),
        ));
    }
    let digest_prefix = digest_span.prefix();
    reader
        .finish()
        .map_err(|error| map_record_error(error, RecordKind::Header, "envelope.trailingBytes"))?;
    let covered = bytes
        .get(..evidence_digest_end)
        .ok_or_else(|| refusal(RefusalCode::PccTruncated, "header.transportDigest"))?;
    let expected_digest = sha384(covered);
    let mut transport_digest = [0u8; 48];
    transport_digest.copy_from_slice(digest_span.bytes);
    if transport_digest != expected_digest {
        return Err(PccRefusal::at_offset(
            RefusalCode::PccDigestMismatch,
            "header.transportDigest",
            digest_prefix,
        ));
    }
    Ok(ProofEnvelope {
        version,
        records,
        transport_digest,
    })
}

fn record_field(envelope: &ProofEnvelope, kind: RecordKind) -> Result<&ProofRecord, PccRefusal> {
    envelope
        .record(kind)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, kind.as_str()))
}

fn bytes_field<'a>(
    envelope: &'a ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<&'a [u8], PccRefusal> {
    record_field(envelope, kind)?
        .bytes(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

fn uint_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<u64, PccRefusal> {
    record_field(envelope, kind)?
        .uint(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

fn bool_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<bool, PccRefusal> {
    record_field(envelope, kind)?
        .bool(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

fn list_field<'a>(
    envelope: &'a ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<&'a [Vec<u8>], PccRefusal> {
    record_field(envelope, kind)?
        .bytes_list(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

fn digest_preimage_filtered(
    record: &ProofRecord,
    excluded_fields: &[u64],
) -> Result<Vec<u8>, PccRefusal> {
    let fields = record
        .fields
        .iter()
        .filter(|field| !excluded_fields.contains(&field.id))
        .cloned()
        .collect::<Vec<_>>();
    let reduced = ProofRecord {
        kind: record.kind,
        fields,
    };
    encode_record_body(&reduced)
}

fn digest_preimage(record: &ProofRecord, digest_field: u64) -> Result<Vec<u8>, PccRefusal> {
    digest_preimage_filtered(record, &[digest_field])
}

fn stored_digest(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    digest_field: u64,
    logical_field: &'static str,
) -> Result<Digest384, PccRefusal> {
    let bytes = bytes_field(envelope, kind, digest_field, logical_field)?;
    let mut out = [0u8; 48];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Computes the domain preimage specified by the M5 design rather than a
/// generic hash of the whole record projection.  In particular, policy hashes
/// the canonical policy bytes, warrant hashes the warrant body but neither
/// signature byte string, and authorization hashes the signed action plus the
/// referenced delegation evidence.
fn compute_evidence_digest(
    envelope: &ProofEnvelope,
    kind: RecordKind,
) -> Result<Digest384, PccRefusal> {
    compute_evidence_digest_with_policy(envelope, kind, None)
}

fn compute_evidence_digest_with_policy(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    policy_bytes_override: Option<&[u8]>,
) -> Result<Digest384, PccRefusal> {
    match kind {
        RecordKind::Policy => {
            let inline = bytes_field(envelope, kind, POLICY_BYTES, "policy.bytes")?;
            let bytes = if inline.is_empty() {
                policy_bytes_override
                    .ok_or_else(|| refusal(RefusalCode::PccPolicyMissing, "policy.bytes"))?
            } else {
                inline
            };
            Ok(domain_digest(DigestDomain::Policy, bytes))
        }
        RecordKind::Warrant => {
            let record = record_field(envelope, kind)?;
            let preimage = digest_preimage_filtered(record, &[23, 24, W_DIGEST])?;
            Ok(domain_digest(DigestDomain::Warrant, &preimage))
        }
        RecordKind::Authorization => {
            let mut preimage = Vec::new();
            put_b(
                &mut preimage,
                bytes_field(envelope, kind, 1, "authorization.signedActionBytes")?,
            )
            .map_err(|_| {
                refusal(
                    RefusalCode::PccResourceLimit,
                    "authorization.signedActionBytes",
                )
            })?;
            put_b(
                &mut preimage,
                bytes_field(
                    envelope,
                    kind,
                    A_DELEGATION_ID,
                    "authorization.delegationId",
                )?,
            )
            .map_err(|_| refusal(RefusalCode::PccResourceLimit, "authorization.delegationId"))?;
            put_b(
                &mut preimage,
                bytes_field(
                    envelope,
                    kind,
                    A_DELEGATION_BYTES,
                    "authorization.delegationBytes",
                )?,
            )
            .map_err(|_| {
                refusal(
                    RefusalCode::PccResourceLimit,
                    "authorization.delegationBytes",
                )
            })?;
            Ok(domain_digest(DigestDomain::Authorization, &preimage))
        }
        RecordKind::Proposal
        | RecordKind::Integration
        | RecordKind::Durability
        | RecordKind::Publication => {
            let (domain, digest_field) = match kind {
                RecordKind::Proposal => (DigestDomain::Proposal, P_DIGEST),
                RecordKind::Integration => (DigestDomain::Integration, I_DIGEST),
                RecordKind::Durability => (DigestDomain::Durability, D_DIGEST),
                RecordKind::Publication => (
                    if envelope.version == ProofVersion::V2 {
                        DigestDomain::PublicationV2
                    } else {
                        DigestDomain::Publication
                    },
                    PUB_DIGEST,
                ),
                _ => return Err(refusal(RefusalCode::PccNoncanonical, kind.as_str())),
            };
            let record = record_field(envelope, kind)?;
            let preimage = digest_preimage(record, digest_field)?;
            Ok(domain_digest(domain, &preimage))
        }
        RecordKind::Capsule => {
            let bytes = bytes_field(envelope, kind, C_BYTES, "capsule.bytes")?;
            Ok(sha384(bytes))
        }
        _ => Err(refusal(RefusalCode::PccNoncanonical, kind.as_str())),
    }
}

fn check_evidence_digest(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    domain: DigestDomain,
    digest_field: u64,
    logical_field: &'static str,
    mismatch_code: RefusalCode,
) -> Result<Digest384, PccRefusal> {
    check_evidence_digest_with_policy(
        envelope,
        kind,
        domain,
        digest_field,
        logical_field,
        mismatch_code,
        None,
    )
}

fn check_evidence_digest_with_policy(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    domain: DigestDomain,
    digest_field: u64,
    logical_field: &'static str,
    mismatch_code: RefusalCode,
    policy_bytes_override: Option<&[u8]>,
) -> Result<Digest384, PccRefusal> {
    let actual = compute_evidence_digest_with_policy(envelope, kind, policy_bytes_override)?;
    let stored = stored_digest(envelope, kind, digest_field, logical_field)?;
    let expected_domain = match kind {
        RecordKind::Proposal => DigestDomain::Proposal,
        RecordKind::Policy => DigestDomain::Policy,
        RecordKind::Warrant => DigestDomain::Warrant,
        RecordKind::Authorization => DigestDomain::Authorization,
        RecordKind::Integration => DigestDomain::Integration,
        RecordKind::Durability => DigestDomain::Durability,
        RecordKind::Publication => {
            if envelope.version == ProofVersion::V2 {
                DigestDomain::PublicationV2
            } else {
                DigestDomain::Publication
            }
        }
        RecordKind::Capsule => DigestDomain::Capsule,
        _ => domain,
    };
    if domain != expected_domain {
        return Err(refusal(RefusalCode::PccNoncanonical, logical_field));
    }
    if actual == stored {
        Ok(actual)
    } else {
        Err(refusal(mismatch_code, logical_field))
    }
}

fn use_key(repository: &[u8], warrant_id: &[u8], proposal_digest: &[u8]) -> Digest384 {
    let mut preimage = Vec::with_capacity(
        repository
            .len()
            .saturating_add(warrant_id.len())
            .saturating_add(proposal_digest.len()),
    );
    preimage.extend_from_slice(repository);
    preimage.extend_from_slice(warrant_id);
    preimage.extend_from_slice(proposal_digest);
    sha384(&preimage)
}

fn capsule_section_dependencies(
    envelope: &ProofEnvelope,
    missing: &mut BTreeSet<MissingDependency>,
) {
    let Some(bytes) = record_field(envelope, RecordKind::Capsule)
        .ok()
        .and_then(|record| record.bytes(C_BYTES))
    else {
        return;
    };
    let Ok(capsule) = crate::capsule::decode(bytes) else {
        return;
    };
    for section in 1..=crate::capsule::SECTION_COUNT {
        let Ok(kind) = u64::try_from(section) else {
            continue;
        };
        if capsule
            .section(kind)
            .is_none_or(|section| section.items.is_empty())
        {
            missing.insert(MissingDependency::CapsuleSection(kind));
        }
    }
}

fn intrinsic_missing_dependencies(envelope: &ProofEnvelope) -> BTreeSet<MissingDependency> {
    let mut missing = BTreeSet::new();
    let policy = record_field(envelope, RecordKind::Policy).ok();
    let policy_bytes_empty = policy
        .and_then(|record| record.bytes(POLICY_BYTES))
        .is_none_or(|bytes| bytes.is_empty());
    let policy_object_empty = policy
        .and_then(|record| record.bytes(5))
        .is_none_or(|bytes| bytes.is_empty());
    if policy_bytes_empty && policy_object_empty {
        missing.insert(MissingDependency::PolicyEvidence);
    }
    if let Ok(authorization) = record_field(envelope, RecordKind::Authorization) {
        if authorization.bytes(1).is_none_or(|bytes| bytes.is_empty())
            || (!explicit_human_warrant_absence(envelope)
                && authorization
                    .bytes(A_DELEGATION_BYTES)
                    .is_none_or(|bytes| bytes.is_empty()))
        {
            missing.insert(MissingDependency::AuthorizationEvidence);
        }
    }
    if let Ok(durability) = record_field(envelope, RecordKind::Durability) {
        if durability.bytes(7).is_none_or(|bytes| bytes.is_empty())
            || durability.bool(12) != Some(true)
            || durability.bool(13) != Some(true)
        {
            missing.insert(MissingDependency::DurabilityEvidence);
        }
    }
    if let Ok(publication) = record_field(envelope, RecordKind::Publication) {
        if publication.bytes(8).is_none_or(|bytes| bytes.is_empty())
            || publication.bool(9) != Some(true)
        {
            missing.insert(MissingDependency::PublicationEvidence);
        }
        let witness_absent = if envelope.version == ProofVersion::V2 {
            publication.bytes(13).is_none_or(|bytes| bytes.is_empty())
        } else {
            publication
                .bytes_list(13)
                .is_none_or(|items| items.is_empty())
        };
        if publication.bool(11) == Some(true) && witness_absent {
            missing.insert(MissingDependency::WitnessEvidence);
        }
    }
    capsule_section_dependencies(envelope, &mut missing);
    missing
}

fn insert_missing_object_list(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    field_id: u64,
    field: &'static str,
    available_objects: &BTreeSet<Vec<u8>>,
    missing: &mut BTreeSet<MissingDependency>,
) {
    if let Some(items) = record_field(envelope, kind)
        .ok()
        .and_then(|record| record.bytes_list(field_id))
    {
        for object_id in items {
            if !available_objects.contains(object_id.as_slice()) {
                missing.insert(MissingDependency::Object {
                    field,
                    object_id: object_id.clone(),
                });
            }
        }
    }
}

/// Returns the SHA-384 object closure roots declared by a decoded proof envelope.
///
/// The set combines proposal input/output object IDs, an externally referenced
/// policy-evidence object, the SHA-384 CAS objects declared by the embedded
/// provenance capsule, and external evidence objects declared by a v2
/// witness-evidence descriptor. These are content-addressed object roots only:
/// callers that retain a portable proof set must supply the corresponding bytes
/// explicitly and must not treat diagnostic JSON or object-root names as proof
/// input. Malformed capsule or object-ID widths are ignored here because
/// semantic verification reports them through the authoritative refusal path.
/// Callers enforcing closure completeness outside `evaluate_at` should use
/// `checked_object_closure_roots` so non-SHA-384 capsule object IDs fail closed
/// instead of being omitted.
pub fn object_closure_roots(envelope: &ProofEnvelope) -> BTreeSet<[u8; 48]> {
    collect_object_closure_roots(envelope, false).unwrap_or_default()
}

/// Returns the SHA-384 object closure roots declared by a decoded proof
/// envelope, refusing any decodable capsule whose manifest declares a
/// non-SHA-384 object ID instead of omitting it from the closure set.
pub(crate) fn checked_object_closure_roots(
    envelope: &ProofEnvelope,
) -> Result<BTreeSet<[u8; 48]>, PccRefusal> {
    collect_object_closure_roots(envelope, true)
}

fn collect_object_closure_roots(
    envelope: &ProofEnvelope,
    reject_non_sha384_capsule_objects: bool,
) -> Result<BTreeSet<[u8; 48]>, PccRefusal> {
    let mut roots = BTreeSet::new();
    if let Some(proposal) = envelope.record(RecordKind::Proposal) {
        for field_id in [P_INPUT_OBJECTS, P_OUTPUT_OBJECTS] {
            if let Some(items) = proposal.bytes_list(field_id) {
                for item in items {
                    if let Ok(object_id) = <[u8; 48]>::try_from(item.as_slice()) {
                        roots.insert(object_id);
                    }
                }
            }
        }
    }
    if let Some(policy) = envelope.record(RecordKind::Policy) {
        if let Some(object_id) = policy.bytes(5) {
            if let Ok(object_id) = <[u8; 48]>::try_from(object_id) {
                roots.insert(object_id);
            }
        }
    }
    if let Some(capsule_bytes) = envelope
        .record(RecordKind::Capsule)
        .and_then(|record| record.bytes(C_BYTES))
    {
        if let Ok(capsule) = crate::capsule::decode(capsule_bytes) {
            for (algorithm, digest) in &capsule.manifest.objects {
                if algorithm != b"sha384" {
                    if reject_non_sha384_capsule_objects {
                        return Err(refusal(
                            RefusalCode::PccCapsuleMismatch,
                            "capsule.manifest.objects",
                        ));
                    }
                    continue;
                }
                if let Ok(object_id) = <[u8; 48]>::try_from(digest.as_slice()) {
                    roots.insert(object_id);
                } else if reject_non_sha384_capsule_objects {
                    return Err(refusal(
                        RefusalCode::PccCapsuleMalformed,
                        "capsule.manifest.objects",
                    ));
                }
            }
        }
    }
    if envelope.version == ProofVersion::V2 {
        if let Some(descriptor_bytes) = envelope
            .record(RecordKind::Publication)
            .and_then(|record| record.bytes(13))
        {
            if let Ok(descriptor) =
                crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
            {
                for object_id in descriptor.required_external_objects() {
                    if let Ok(object_id) = <[u8; 48]>::try_from(object_id.as_slice()) {
                        roots.insert(object_id);
                    }
                }
            }
        }
    }
    Ok(roots)
}

/// Computes the typed missing-dependency state for a decoded envelope and a
/// caller-supplied set of locally available object identifiers.
///
/// The core performs no object-store I/O.  Callers provide the exact object
/// IDs their read-only object root can supply; every named but unavailable
/// proposal input/output becomes an [`MissingDependency::Object`].  Intrinsic
/// absent evidence (for example an empty capsule section or missing policy
/// bytes) is included independently of that external registry.
pub fn missing_dependencies(
    envelope: &ProofEnvelope,
    available_objects: &BTreeSet<Vec<u8>>,
) -> BTreeSet<MissingDependency> {
    let mut missing = intrinsic_missing_dependencies(envelope);
    insert_missing_object_list(
        envelope,
        RecordKind::Proposal,
        P_INPUT_OBJECTS,
        "proposal.inputObjectIds",
        available_objects,
        &mut missing,
    );
    insert_missing_object_list(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
        available_objects,
        &mut missing,
    );
    let policy_needs_object = record_field(envelope, RecordKind::Policy)
        .ok()
        .and_then(|record| record.bytes(POLICY_BYTES))
        .is_none_or(|bytes| bytes.is_empty());
    if policy_needs_object {
        if let Some(object_id) = record_field(envelope, RecordKind::Policy)
            .ok()
            .and_then(|record| record.bytes(5))
            .filter(|object_id| !object_id.is_empty())
        {
            if !available_objects.contains(object_id) {
                missing.insert(MissingDependency::Object {
                    field: "policy.evidenceObjectId",
                    object_id: object_id.to_vec(),
                });
            }
        }
    }
    if envelope.version == ProofVersion::V2 {
        if let Some(descriptor_bytes) = record_field(envelope, RecordKind::Publication)
            .ok()
            .and_then(|record| record.bytes(13))
        {
            if let Ok(descriptor) =
                crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
            {
                for object_id in descriptor.required_external_objects() {
                    if !available_objects.contains(object_id.as_slice()) {
                        missing.insert(MissingDependency::Object {
                            field: "publication.evidenceDescriptor",
                            object_id,
                        });
                    }
                }
            }
        }
    }
    missing
}

fn check_protected_v2_evidence(
    envelope: &ProofEnvelope,
    objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> Result<(), EvalFailure> {
    if envelope.version != ProofVersion::V2 {
        return Ok(());
    }
    if !bool_field(
        envelope,
        RecordKind::Publication,
        11,
        "publication.witnessRequirement.required",
    )? {
        return Err(refusal(
            RefusalCode::PccWitnessMismatch,
            "publication.witnessRequirement.required",
        )
        .into());
    }
    let descriptor_bytes = bytes_field(
        envelope,
        RecordKind::Publication,
        13,
        "publication.evidenceDescriptor",
    )?;
    let strict_required = bool_field(
        envelope,
        RecordKind::Publication,
        12,
        "publication.witnessRequirement.strictRequired",
    )?;
    let descriptor = crate::protected_proof::WitnessEvidenceDescriptor::decode(descriptor_bytes)
        .map_err(|_| {
            refusal(
                RefusalCode::PccNoncanonical,
                "publication.evidenceDescriptor",
            )
        })?;
    let required = descriptor.required_external_objects();
    let empty = BTreeMap::new();
    let objects = objects.unwrap_or(&empty);
    let missing: BTreeSet<MissingDependency> = required
        .into_iter()
        .filter(|object_id| !objects.contains_key(object_id))
        .map(|object_id| MissingDependency::Object {
            field: "publication.evidenceDescriptor",
            object_id,
        })
        .collect();
    if !missing.is_empty() {
        return Err(EvalFailure::Incomplete(missing));
    }
    crate::protected_proof::replay_witness_evidence(&descriptor, objects, strict_required)
        .map_err(|error| match error {
            crate::protected_proof::ProtectedEvidenceError::MalformedDescriptor
            | crate::protected_proof::ProtectedEvidenceError::MalformedEvidence => {
                EvalFailure::Refusal(refusal(RefusalCode::PccNoncanonical, error.field()))
            }
            crate::protected_proof::ProtectedEvidenceError::MissingObject => {
                EvalFailure::Incomplete(BTreeSet::from([MissingDependency::WitnessEvidence]))
            }
            _ => EvalFailure::Refusal(refusal(RefusalCode::PccWitnessMismatch, error.field())),
        })?;
    Ok(())
}

fn evaluate_decoded(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> ProofVerdict {
    match evaluate_inner(envelope, evaluation_time, objects) {
        Ok(accepted) => ProofVerdict::Accepted(Box::new(accepted)),
        Err(EvalFailure::Refusal(error)) => ProofVerdict::Refused(error),
        Err(EvalFailure::Incomplete(missing)) => {
            ProofVerdict::Incomplete(IncompleteProof { missing })
        }
    }
}

enum EvalFailure {
    Refusal(PccRefusal),
    Incomplete(BTreeSet<MissingDependency>),
}

impl From<PccRefusal> for EvalFailure {
    fn from(value: PccRefusal) -> Self {
        Self::Refusal(value)
    }
}

fn evaluate_inner(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> Result<AcceptedProof, EvalFailure> {
    evaluate_inner_impl(
        envelope,
        evaluation_time,
        explicit_human_warrant_absence(envelope),
        None,
        false,
        objects,
    )
}

/// Returns whether the envelope carries the closed human/device shape: no
/// ACW, no agent run or delegation, and no delegation payload. This marker is
/// structural evidence only; typed PCC evaluation still requires the explicit
/// HumanWithoutWarrant decision.
fn explicit_human_warrant_absence(envelope: &ProofEnvelope) -> bool {
    let Ok(present) = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")
    else {
        return false;
    };
    if present {
        return false;
    }
    let Ok(run) = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_AGENT_RUN_ID,
        "proposal.agentRunId",
    ) else {
        return false;
    };
    let Ok(delegation) = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_DELEGATION_ID,
        "proposal.delegationId",
    ) else {
        return false;
    };
    let Ok(delegation_bytes) = bytes_field(
        envelope,
        RecordKind::Authorization,
        A_DELEGATION_BYTES,
        "authorization.delegationBytes",
    ) else {
        return false;
    };
    run.is_empty() && delegation == [0; 48] && delegation_bytes.is_empty()
}

fn evaluate_inner_impl(
    envelope: &ProofEnvelope,
    evaluation_time: Option<u64>,
    permit_explicit_human_warrant_absence: bool,
    policy_bytes_override: Option<&[u8]>,
    defer_integration_conflict: bool,
    evidence_objects: Option<&BTreeMap<Vec<u8>, Vec<u8>>>,
) -> Result<AcceptedProof, EvalFailure> {
    // Header and repository scope precede all evidence predicates.
    let header_schema = bytes_field(envelope, RecordKind::Header, H_SCHEMA, "header.schema")?;
    if header_schema != envelope.version.schema() {
        return Err(refusal(RefusalCode::PccSchemaUnsupported, "header.schema").into());
    }
    if uint_field(envelope, RecordKind::Header, H_FORMAT, "header.format")? != 1
        || bytes_field(
            envelope,
            RecordKind::Header,
            H_HASH_ALGORITHM,
            "header.hashAlgorithm",
        )? != b"sha384"
        || bytes_field(envelope, RecordKind::Header, H_PROFILE, "header.profile")? != STRICT_PROFILE
    {
        return Err(refusal(RefusalCode::PccSchemaUnsupported, "header.schema").into());
    }
    let header_repo = bytes_field(
        envelope,
        RecordKind::Header,
        H_REPOSITORY_ID,
        "header.repositoryId",
    )?;
    let repository_id = bytes_field(
        envelope,
        RecordKind::Repository,
        R_REPOSITORY_ID,
        "repository.repositoryId",
    )?;
    if repository_id != header_repo {
        return Err(refusal(
            RefusalCode::PccRepositoryMismatch,
            "repository.repositoryId",
        )
        .into());
    }
    let previous_revision = bytes_field(
        envelope,
        RecordKind::Repository,
        R_PREVIOUS_REVISION,
        "repository.previous.revision",
    )?;
    let git_present = bool_field(
        envelope,
        RecordKind::Repository,
        R_GIT_PRESENT,
        "repository.gitObservation.present",
    )?;
    let git_ordinal = bytes_field(
        envelope,
        RecordKind::Repository,
        R_GIT_ORDINAL_REVISION,
        "repository.gitObservation.ordinalRevision",
    )?;
    if git_present && previous_revision != git_ordinal {
        return Err(refusal(
            RefusalCode::PccStalePrevious,
            "repository.previous.revision",
        )
        .into());
    }

    // Policy bytes and policy digest are verified before warrant and
    // integration semantics, matching the required first-failure order.
    let policy_digest = check_evidence_digest_with_policy(
        envelope,
        RecordKind::Policy,
        DigestDomain::Policy,
        POLICY_DIGEST,
        "policy.bytes",
        RefusalCode::PccPolicyMismatch,
        policy_bytes_override,
    )?;

    // Canonical proposal evidence is domain-separated from all other evidence.
    // Its independent input/output object evaluation belongs to M5-1.4; the
    // digest is needed here because the warrant exactly pins it.
    let proposal_digest = check_evidence_digest(
        envelope,
        RecordKind::Proposal,
        DigestDomain::Proposal,
        P_DIGEST,
        "proposal.proposalDigest",
        RefusalCode::PccProposalMismatch,
    )?;

    // Warrant structure is already closed.  These comparisons are the M5-1.2
    // bindings; cryptographic signature and delegation enforcement belongs to
    // M5-1.3 and is deliberately not faked here.
    let warrant_present = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")?;
    if !warrant_present && !permit_explicit_human_warrant_absence {
        return Err(refusal(RefusalCode::AcwRequired, "warrant").into());
    }
    let proposal_run = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_AGENT_RUN_ID,
        "proposal.agentRunId",
    )?;
    let proposal_delegation = bytes_field(
        envelope,
        RecordKind::Proposal,
        P_DELEGATION_ID,
        "proposal.delegationId",
    )?;
    let proposal_paths = list_field(envelope, RecordKind::Proposal, P_PATHS, "proposal.paths")?;
    let authorization_action = bytes_field(
        envelope,
        RecordKind::Authorization,
        A_ACTION_TYPE,
        "authorization.action.actionType",
    )?;
    if authorization_action != b"Land" {
        return Err(refusal(
            RefusalCode::AcwActionMismatch,
            "authorization.action.actionType",
        )
        .into());
    }
    if warrant_present {
        if bytes_field(envelope, RecordKind::Warrant, W_SCHEMA, "warrant.schema")?
            != AGENT_CHANGE_WARRANT_SCHEMA
        {
            return Err(refusal(RefusalCode::AcwSchemaUnsupported, "warrant.schema").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_REPOSITORY_ID,
            "warrant.repositoryId",
        )? != header_repo
        {
            return Err(refusal(RefusalCode::AcwRepositoryMismatch, "warrant.repositoryId").into());
        }
        if bytes_field(envelope, RecordKind::Warrant, W_RUN_ID, "warrant.runId")? != proposal_run {
            return Err(refusal(RefusalCode::AcwRunMismatch, "warrant.runId").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_DELEGATION_ID,
            "warrant.delegationId",
        )? != proposal_delegation
        {
            return Err(refusal(RefusalCode::AcwDelegationMismatch, "warrant.delegationId").into());
        }
        let warrant_action =
            bytes_field(envelope, RecordKind::Warrant, W_ACTION, "warrant.action")?;
        if warrant_action != authorization_action {
            return Err(refusal(
                RefusalCode::AcwActionMismatch,
                "authorization.action.actionType",
            )
            .into());
        }
        let warrant_paths = list_field(envelope, RecordKind::Warrant, W_PATHS, "warrant.paths")?;
        let mut uncovered = proposal_paths
            .iter()
            .filter(|path| !warrant_paths.iter().any(|covered| covered == *path))
            .collect::<Vec<_>>();
        uncovered.sort();
        if let Some(path) = uncovered.first() {
            return Err(PccRefusal::at_path(RefusalCode::AcwScope, "warrant.paths", path).into());
        }
        if warrant_paths.len() != proposal_paths.len() {
            return Err(refusal(RefusalCode::AcwPathSetMismatch, "warrant.paths").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_PREVIOUS_REVISION,
            "warrant.previousRevision",
        )? != previous_revision
            || bytes_field(
                envelope,
                RecordKind::Warrant,
                W_PREVIOUS_TREE,
                "warrant.previousTree",
            )? != bytes_field(
                envelope,
                RecordKind::Repository,
                R_PREVIOUS_TREE,
                "repository.previous.tree",
            )?
        {
            return Err(refusal(RefusalCode::AcwPreviousMismatch, "warrant.previous").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_POLICY_DIGEST,
            "warrant.policyDigest",
        )? != policy_digest.as_slice()
            || uint_field(
                envelope,
                RecordKind::Warrant,
                W_POLICY_EPOCH,
                "warrant.policyEpoch",
            )? != uint_field(envelope, RecordKind::Policy, POLICY_EPOCH, "policy.epoch")?
        {
            return Err(refusal(RefusalCode::AcwPolicyMismatch, "warrant.policy").into());
        }
        if bytes_field(
            envelope,
            RecordKind::Warrant,
            W_PROPOSAL_DIGEST,
            "warrant.proposalDigest",
        )? != proposal_digest.as_slice()
        {
            return Err(refusal(RefusalCode::AcwResultMismatch, "warrant.proposal").into());
        }
        let warrant_id = bytes_field(envelope, RecordKind::Warrant, W_ID, "warrant.warrantId")?;
        if bytes_field(envelope, RecordKind::Warrant, W_USE_KEY, "warrant.useKeyId")?
            != use_key(header_repo, warrant_id, &proposal_digest).as_slice()
        {
            return Err(refusal(RefusalCode::AcwUseKeyMismatch, "warrant.useKey").into());
        }
        let not_before = uint_field(
            envelope,
            RecordKind::Warrant,
            W_NOT_BEFORE,
            "warrant.notBefore",
        )?;
        let expiry = uint_field(envelope, RecordKind::Warrant, W_EXPIRY, "warrant.expiry")?;
        let maximum_window = uint_field(
            envelope,
            RecordKind::Warrant,
            21,
            "warrant.maximumOneUseWindow",
        )?;
        if not_before > expiry
            || maximum_window == 0
            || expiry.saturating_sub(not_before) > maximum_window
        {
            return Err(refusal(RefusalCode::AcwWindowInvalid, "warrant.notBefore").into());
        }
        if let Some(time) = evaluation_time {
            if time < not_before {
                return Err(refusal(RefusalCode::AcwNotYetValid, "warrant.notBefore").into());
            }
            if time > expiry {
                return Err(refusal(RefusalCode::AcwExpired, "warrant.expiry").into());
            }
        }
    }
    let warrant_digest = check_evidence_digest(
        envelope,
        RecordKind::Warrant,
        DigestDomain::Warrant,
        W_DIGEST,
        "warrant.warrantDigest",
        RefusalCode::PccDigestMismatch,
    )?;

    // Signed-action evidence.  Cryptographic verification is M5-1.3; the
    // envelope still fixes completeness and exact binding predicates.  A
    // device-signed human action has no delegation record, so its empty
    // delegation bytes are valid only when the caller explicitly opted into
    // the human-without-warrant path.
    if !permit_explicit_human_warrant_absence
        && bytes_field(
            envelope,
            RecordKind::Authorization,
            A_DELEGATION_BYTES,
            "authorization.delegationBytes",
        )?
        .is_empty()
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.delegationBytes",
        )
        .into());
    }
    if !warrant_present && permit_explicit_human_warrant_absence {
        let zero_delegation = [0; 48];
        if !proposal_run.is_empty() || proposal_delegation != zero_delegation {
            return Err(refusal(
                RefusalCode::PccAuthorizationMismatch,
                "authorization.delegation",
            )
            .into());
        }
    }
    if bytes_field(
        envelope,
        RecordKind::Authorization,
        A_DELEGATION_ID,
        "authorization.delegationId",
    )? != proposal_delegation
        || bytes_field(
            envelope,
            RecordKind::Authorization,
            A_AGENT_RUN_ID,
            "authorization.action.agentRunId",
        )? != proposal_run
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.delegation",
        )
        .into());
    }
    if warrant_present
        && bytes_field(
            envelope,
            RecordKind::Authorization,
            4,
            "authorization.action.actorKeyId",
        )? != bytes_field(envelope, RecordKind::Warrant, 9, "warrant.agentKeyId")?
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.actorKeyId",
        )
        .into());
    }
    if warrant_present
        && bytes_field(
            envelope,
            RecordKind::Authorization,
            10,
            "authorization.signerKeyId",
        )? != bytes_field(envelope, RecordKind::Warrant, 9, "warrant.agentKeyId")?
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signerKeyId",
        )
        .into());
    }
    if list_field(
        envelope,
        RecordKind::Authorization,
        7,
        "authorization.action.paths",
    )? != proposal_paths
        || list_field(
            envelope,
            RecordKind::Authorization,
            8,
            "authorization.action.inputObjectIds",
        )? != list_field(
            envelope,
            RecordKind::Proposal,
            P_INPUT_OBJECTS,
            "proposal.inputObjectIds",
        )?
        || list_field(
            envelope,
            RecordKind::Authorization,
            9,
            "authorization.action.outputObjectIds",
        )? != list_field(
            envelope,
            RecordKind::Proposal,
            P_OUTPUT_OBJECTS,
            "proposal.outputObjectIds",
        )?
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.paths",
        )
        .into());
    }
    if bytes_field(
        envelope,
        RecordKind::Authorization,
        A_DECISION,
        "authorization.decision",
    )? != b"allow"
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationDenied,
            "authorization.decision",
        )
        .into());
    }
    let authorization_digest = check_evidence_digest(
        envelope,
        RecordKind::Authorization,
        DigestDomain::Authorization,
        A_DIGEST,
        "authorization.authorizationDigest",
        RefusalCode::PccAuthorizationMismatch,
    )?;

    // Decode the capsule once so integration can compare the recorded result
    // tree with the subject pin.  A decode error is reported only at the
    // capsule stage, preserving the required first-failure order.
    let capsule_bytes = bytes_field(envelope, RecordKind::Capsule, C_BYTES, "capsule.bytes")?;
    let decoded_capsule = crate::capsule::decode(capsule_bytes).ok();

    if bytes_field(
        envelope,
        RecordKind::Integration,
        1,
        "integration.mergeEngineId",
    )? != MERGE_ENGINE_ID
        || uint_field(
            envelope,
            RecordKind::Integration,
            2,
            "integration.mergeEngineVersion",
        )? != u64::from(MERGE_ENGINE_VERSION)
    {
        return Err(refusal(
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineId",
        )
        .into());
    }
    if bytes_field(
        envelope,
        RecordKind::Integration,
        I_BASE_TREE,
        "integration.baseTree",
    )? != bytes_field(
        envelope,
        RecordKind::Repository,
        R_PREVIOUS_TREE,
        "repository.previous.tree",
    )? {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, "integration.baseTree").into());
    }
    if bytes_field(envelope, RecordKind::Integration, 5, "integration.mainTree")?
        != bytes_field(
            envelope,
            RecordKind::Repository,
            R_PREVIOUS_TREE,
            "repository.previous.tree",
        )?
    {
        return Err(refusal(RefusalCode::PccIntegrationMismatch, "integration.mainTree").into());
    }
    if list_field(
        envelope,
        RecordKind::Integration,
        3,
        "integration.maximalBases",
    )?
    .len()
        != 1
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        )
        .into());
    }
    if !defer_integration_conflict
        && !list_field(
            envelope,
            RecordKind::Integration,
            7,
            "integration.conflictSet",
        )?
        .is_empty()
    {
        return Err(refusal(RefusalCode::PccMergeConflict, "integration.conflictSet").into());
    }
    if bytes_field(
        envelope,
        RecordKind::Integration,
        I_INTEGRATED_RESULT_ID,
        "integration.integratedResultId",
    )? != bytes_field(
        envelope,
        RecordKind::Proposal,
        P_CHANGE_ID,
        "proposal.changeId",
    )? {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedResultId",
        )
        .into());
    }
    let integrated_tree = bytes_field(
        envelope,
        RecordKind::Integration,
        I_INTEGRATED_TREE,
        "integration.integratedTree",
    )?;
    if !list_field(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
    )?
    .iter()
    .any(|object| object.as_slice() == integrated_tree)
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.integratedTree",
        )
        .into());
    }
    if let Some(capsule) = decoded_capsule.as_ref() {
        if capsule.manifest.result.1 != integrated_tree {
            return Err(refusal(
                RefusalCode::PccIntegrationMismatch,
                "integration.integratedTree",
            )
            .into());
        }
    }
    let integration_digest = check_evidence_digest(
        envelope,
        RecordKind::Integration,
        DigestDomain::Integration,
        I_DIGEST,
        "integration.integrationDigest",
        RefusalCode::PccIntegrationMismatch,
    )?;

    let durable_objects = list_field(envelope, RecordKind::Durability, 3, "durability.objectIds")?;
    if list_field(
        envelope,
        RecordKind::Proposal,
        P_OUTPUT_OBJECTS,
        "proposal.outputObjectIds",
    )?
    .iter()
    .any(|object| !durable_objects.iter().any(|durable| durable == object))
    {
        return Err(refusal(RefusalCode::PccDurabilityMismatch, "durability.objectIds").into());
    }
    if bytes_field(
        envelope,
        RecordKind::Durability,
        D_APPEND_OPERATION_ID,
        "durability.appendReceipt.operationId",
    )? != bytes_field(
        envelope,
        RecordKind::Durability,
        D_OPERATION_ID,
        "durability.operationId",
    )? {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.appendReceipt.operationId",
        )
        .into());
    }
    if !bool_field(envelope, RecordKind::Durability, 12, "durability.dataSync")?
        || !bool_field(
            envelope,
            RecordKind::Durability,
            13,
            "durability.directorySync",
        )?
    {
        return Err(refusal(RefusalCode::PccDurabilityIncomplete, "durability.sync").into());
    }
    let durability_digest = check_evidence_digest(
        envelope,
        RecordKind::Durability,
        DigestDomain::Durability,
        D_DIGEST,
        "durability.durabilityDigest",
        RefusalCode::PccDurabilityMismatch,
    )?;

    if git_present
        && (bytes_field(
            envelope,
            RecordKind::Publication,
            2,
            "publication.targetRef",
        )? != bytes_field(
            envelope,
            RecordKind::Repository,
            11,
            "repository.gitObservation.ref",
        )? || bytes_field(
            envelope,
            RecordKind::Publication,
            3,
            "publication.beforeGitHead",
        )? != bytes_field(
            envelope,
            RecordKind::Repository,
            12,
            "repository.gitObservation.head",
        )?)
    {
        return Err(refusal(RefusalCode::PccPublicationMismatch, "publication.targetRef").into());
    }
    if bytes_field(
        envelope,
        RecordKind::Publication,
        PUB_ORDINAL_HEAD,
        "publication.ordinalHead",
    )? != bytes_field(
        envelope,
        RecordKind::Integration,
        I_INTEGRATED_RESULT_ID,
        "integration.integratedResultId",
    )? {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.ordinalHead",
        )
        .into());
    }
    let publication_mapping = bytes_field(
        envelope,
        RecordKind::Publication,
        PUB_MAPPING_RECORD,
        "publication.mappingRecord",
    )?;
    let publication_receipt = bytes_field(
        envelope,
        RecordKind::Publication,
        8,
        "publication.publicationReceipt",
    )?;
    if publication_mapping
        != bytes_field(
            envelope,
            RecordKind::Repository,
            R_GIT_MAPPING,
            "repository.gitObservation.mappingRecord",
        )?
        && sha384(publication_receipt).as_slice() != publication_mapping
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.mappingRecord",
        )
        .into());
    }
    let publication_digest = check_evidence_digest(
        envelope,
        RecordKind::Publication,
        if envelope.version == ProofVersion::V2 {
            DigestDomain::PublicationV2
        } else {
            DigestDomain::Publication
        },
        PUB_DIGEST,
        "publication.publicationDigest",
        RefusalCode::PccPublicationMismatch,
    )?;
    check_protected_v2_evidence(envelope, evidence_objects)?;

    if uint_field(envelope, RecordKind::Capsule, C_KIND, "capsule.kind")?
        != crate::capsule::KIND_PROVENANCE_RECEIPT
        || bytes_field(
            envelope,
            RecordKind::Capsule,
            C_REQUESTED_PROFILE,
            "capsule.requestedProfile",
        )? != STRICT_PROFILE
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.kind").into());
    }
    let Some(capsule) = decoded_capsule else {
        return Err(refusal(RefusalCode::PccCapsuleMalformed, "capsule.bytes").into());
    };
    if capsule.manifest_bytes
        != bytes_field(envelope, RecordKind::Capsule, 2, "capsule.manifestBytes")?
        || capsule.manifest_hash.as_slice()
            != bytes_field(envelope, RecordKind::Capsule, 3, "capsule.manifestHash")?
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifestBytes").into());
    }
    if capsule.manifest.domain.as_slice()
        != bytes_field(
            envelope,
            RecordKind::Repository,
            1,
            "repository.authorityDomain",
        )?
        || capsule.manifest.repo.as_slice() != repository_id
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest").into());
    }
    if capsule.manifest.subject.1
        != bytes_field(
            envelope,
            RecordKind::Proposal,
            P_CHANGE_ID,
            "proposal.changeId",
        )?
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest.subject").into());
    }
    if sha384(capsule_bytes)
        != stored_digest(
            envelope,
            RecordKind::Capsule,
            C_CAPSULE_DIGEST,
            "capsule.bytes",
        )?
    {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.bytes").into());
    }
    if sha384(capsule.manifest_bytes) != capsule.manifest_hash {
        return Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifestHash").into());
    }
    let missing = intrinsic_missing_dependencies(envelope);
    if !missing.is_empty() {
        return Err(EvalFailure::Incomplete(missing));
    }
    let capsule_digest = sha384(capsule_bytes);

    Ok(AcceptedProof {
        digests: ProofDigests {
            change_proof_envelope: envelope.transport_digest,
            proposal: proposal_digest,
            policy: policy_digest,
            warrant: warrant_digest,
            authorization: authorization_digest,
            integration: integration_digest,
            durability: durability_digest,
            publication: publication_digest,
            capsule: capsule_digest,
        },
    })
}

/// Evaluates a canonical envelope without a supplied evaluation time.  The
/// producer result record is deliberately ignored as authority: it cannot
/// upgrade a refusal or incomplete proof into acceptance.
pub fn evaluate(bytes: &[u8]) -> ProofVerdict {
    evaluate_at(bytes, None)
}

/// Evaluates a canonical envelope at a caller-supplied logical evaluation
/// time.  Time is an input, never read from a clock by this sans-I/O core.
pub fn evaluate_at(bytes: &[u8], evaluation_time: Option<u64>) -> ProofVerdict {
    evaluate_at_with_objects(bytes, evaluation_time, &BTreeMap::new())
}

/// Evaluates a canonical envelope with an exact content-addressed object closure.
/// The map key is the SHA-384 object ID and the value is the exact object bytes.
pub fn evaluate_at_with_objects(
    bytes: &[u8],
    evaluation_time: Option<u64>,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> ProofVerdict {
    match decode(bytes) {
        Ok(envelope) => evaluate_decoded(&envelope, evaluation_time, Some(objects)),
        Err(error) => ProofVerdict::Refused(error),
    }
}

/// A trusted signer public key enrolled as a proof verification trust anchor.
///
/// The canonical 48-byte `key_id` and component Key_IDs are always derived from
/// `algorithm` and `public_key` rather than accepted from caller metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustedProofKey {
    /// Derived canonical 48-byte Key_ID.
    pub key_id: Digest384,
    /// Derived signed-header component Key_IDs (ML-DSA-87 first, then ECDSA-P384 for composite).
    pub component_key_ids: Vec<Digest384>,
    /// Signature algorithm identifier (`ML-DSA-87`, interim composite, or RFC composite).
    pub algorithm: Vec<u8>,
    /// Encoded public key bytes.
    pub public_key: Vec<u8>,
}

impl TrustedProofKey {
    /// Constructs a validated trusted key, deriving its canonical Key_ID and
    /// verifying key shape and ECDSA curve point validity when composite.
    pub fn new(algorithm: Vec<u8>, public_key: Vec<u8>) -> Result<Self, PccRefusal> {
        let (key_id, component_key_ids) = typed_key_ids(&algorithm, &public_key)
            .map_err(|_| refusal(RefusalCode::PccNoncanonical, "trustAnchors.publicKey"))?;
        if algorithm == ALG_COMPOSITE_INTERIM || algorithm == ALG_COMPOSITE_RFC {
            let Some((_, ecdsa)) = public_key.split_at_checked(COMPOSITE_MLDSA87_PUBLIC_KEY_LEN)
            else {
                return Err(refusal(
                    RefusalCode::PccNoncanonical,
                    "trustAnchors.publicKey",
                ));
            };
            ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa)
                .map_err(|_| refusal(RefusalCode::PccNoncanonical, "trustAnchors.publicKey"))?;
        }
        Ok(Self {
            key_id,
            component_key_ids,
            algorithm,
            public_key,
        })
    }

    /// Signature profile required by this key's algorithm.
    pub fn profile(&self) -> Profile {
        if self.algorithm == ALG_STRICT {
            Profile::Strict
        } else {
            Profile::Default
        }
    }
}

/// Pure sans-I/O signature verifier used during cryptographic proof verification.
pub trait ProofSignatureVerifier: fmt::Debug + Send + Sync {
    /// Verifies `signature` over `payload` using the typed `algorithm` and `public_key`.
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal>;
}

/// Built-in `aws-lc-rs` verifier supporting strict `ML-DSA-87` and interim composite
/// (`pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`) signatures. Unsupported algorithms fail closed.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultProofSignatureVerifier;

impl ProofSignatureVerifier for DefaultProofSignatureVerifier {
    fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        if algorithm == ALG_STRICT {
            if public_key.len() != COMPOSITE_MLDSA87_PUBLIC_KEY_LEN
                || signature.len() != COMPOSITE_MLDSA87_SIGNATURE_LEN
            {
                return Err(SignatureVerificationRefusal::Malformed);
            }
            UnparsedPublicKey::new(&ML_DSA_87, public_key)
                .verify(payload, signature)
                .map_err(|_| SignatureVerificationRefusal::Invalid)
        } else if algorithm == ALG_COMPOSITE_INTERIM {
            verify_interim_composite_signature(public_key, payload, signature).map_err(|err| {
                match err {
                    crate::default_root_signer::CompositeVerifyError::Malformed => {
                        SignatureVerificationRefusal::Malformed
                    }
                    crate::default_root_signer::CompositeVerifyError::MlDsaFailed
                    | crate::default_root_signer::CompositeVerifyError::EcdsaFailed => {
                        SignatureVerificationRefusal::Invalid
                    }
                }
            })
        } else {
            Err(SignatureVerificationRefusal::UnsupportedAlgorithm)
        }
    }
}

/// Enrolled scope trust anchors for cryptographic change-proof verification.
///
/// An empty anchor set always fails closed.
#[derive(Debug, Clone, Default)]
pub struct ProofTrustAnchors {
    device_keys: BTreeMap<Digest384, TrustedProofKey>,
    verifier: Option<Arc<dyn ProofSignatureVerifier>>,
}

impl ProofTrustAnchors {
    /// Creates an empty trust-anchor set (fails closed until trusted keys are added).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Creates a trust-anchor set from one or more trusted device keys.
    pub fn new(keys: impl IntoIterator<Item = TrustedProofKey>) -> Result<Self, PccRefusal> {
        let mut device_keys = BTreeMap::new();
        for key in keys {
            device_keys.insert(key.key_id, key);
        }
        if device_keys.is_empty() {
            return Err(refusal(RefusalCode::PccNoncanonical, "trustAnchors"));
        }
        Ok(Self {
            device_keys,
            verifier: None,
        })
    }

    /// Attaches a custom pure signature verifier (for example, an adapter with
    /// RFC 10073 ML-DSA context-string support).
    pub fn with_verifier(mut self, verifier: Arc<dyn ProofSignatureVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Returns whether no trusted device keys are enrolled.
    pub fn is_empty(&self) -> bool {
        self.device_keys.is_empty()
    }

    /// Looks up a trusted device key by its canonical 48-byte Key_ID.
    pub fn get(&self, key_id: &Digest384) -> Option<&TrustedProofKey> {
        self.device_keys.get(key_id)
    }

    /// Verifies `signature` over `payload` using either the configured verifier
    /// or the built-in [`DefaultProofSignatureVerifier`].
    pub fn verify_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        payload: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal> {
        match &self.verifier {
            Some(verifier) => verifier.verify_signature(algorithm, public_key, payload, signature),
            None => DefaultProofSignatureVerifier
                .verify_signature(algorithm, public_key, payload, signature),
        }
    }
}

const STORED_RECORD_TAG: &[u8] = b"pqvcs/storedrecord/v1\0";
const DELEGATION_V1_TAG: &[u8] = b"pqvcs/delegation/v1\0";
const ACTION_V1_TAG: &[u8] = b"pqvcs/action/v1\0";
const AGENT_CHANGE_WARRANT_TAG: &[u8] = b"pqvcs/agent-change-warrant/v1\0";
const MAX_CRYPTO_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

fn signed_header_matches_key(header: &SignedHeader, key: &TrustedProofKey) -> bool {
    header.profile == key.profile()
        && header.algorithm == key.algorithm
        && header.key_ids == key.component_key_ids
}

fn read_optional_bytes<'a>(
    reader: &mut Reader<'a>,
    max: usize,
) -> Result<Option<&'a [u8]>, RecordError> {
    let bytes = reader.b_max(max)?.bytes;
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

fn read_optional_typed_id(reader: &mut Reader<'_>) -> Result<Option<TypedId>, RecordError> {
    let name_span = reader.b_max(32)?;
    if name_span.bytes.is_empty() {
        return Ok(None);
    }
    let alg = HashAlg::from_name(name_span.bytes)
        .ok_or_else(|| RecordError::new(RecordErrorKind::InvalidValue, name_span.start))?;
    let digest = reader.b_exact(alg.width())?.bytes.to_vec();
    Ok(Some(TypedId { alg, digest }))
}

struct DecodedWarrantPayload {
    header: SignedHeader,
    warrant_id: Vec<u8>,
    nonce: Vec<u8>,
    repository: Vec<u8>,
    branch_or_target: Vec<u8>,
    run: Vec<u8>,
    delegation: Vec<u8>,
    agent_key: [u8; 48],
    delegator_key: [u8; 48],
    action_code: u64,
    paths: Vec<Vec<u8>>,
    previous_revision: TypedId,
    previous_tree: TypedId,
    proposal: TypedId,
    policy_digest: TypedId,
    policy_epoch: u64,
    not_before: u64,
    expiry: u64,
    maximum_one_use_window: u64,
    use_key: TypedId,
}

fn decode_warrant_payload(bytes: &[u8]) -> Result<DecodedWarrantPayload, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(AGENT_CHANGE_WARRANT_TAG)?;
    let header = reader.signed_header()?;
    let warrant_id = reader.b_max(64)?.bytes.to_vec();
    let nonce = reader.b_max(64)?.bytes.to_vec();
    let repository = reader.b_exact(16)?.bytes.to_vec();
    let branch_or_target = reader.b_max(4_096)?.bytes.to_vec();
    let run = reader.b_max(64)?.bytes.to_vec();
    let delegation = reader.b_max(64)?.bytes.to_vec();
    let agent_key = reader.k()?;
    let delegator_key = reader.k()?;
    let action_code = reader.u64()?;
    let path_count = reader.count(4)?;
    if path_count > PCC_MAX_PATHS {
        return Err(reader.error_here(RecordErrorKind::Malformed));
    }
    let mut paths = Vec::with_capacity(path_count);
    for _ in 0..path_count {
        paths.push(reader.b_max(4_096)?.bytes.to_vec());
    }
    let previous_revision = reader.id()?;
    let previous_tree = reader.id()?;
    let proposal = reader.id()?;
    let policy_digest = reader.id()?;
    let policy_epoch = reader.u64()?;
    let not_before = reader.u64()?;
    let expiry = reader.u64()?;
    let maximum_one_use_window = reader.u64()?;
    let use_key = reader.id()?;
    reader.finish()?;
    Ok(DecodedWarrantPayload {
        header,
        warrant_id,
        nonce,
        repository,
        branch_or_target,
        run,
        delegation,
        agent_key,
        delegator_key,
        action_code,
        paths,
        previous_revision,
        previous_tree,
        proposal,
        policy_digest,
        policy_epoch,
        not_before,
        expiry,
        maximum_one_use_window,
        use_key,
    })
}

struct DecodedStoredRecord<'a> {
    payload: &'a [u8],
    sig_alg: &'a [u8],
    sig_bytes: &'a [u8],
}

fn decode_stored_record(bytes: &[u8]) -> Result<DecodedStoredRecord<'_>, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(STORED_RECORD_TAG)?;
    let payload = reader.b_max(MAX_CRYPTO_PAYLOAD_BYTES)?.bytes;
    let sig_alg = reader.b_max(128)?.bytes;
    let sig_bytes = reader.b_max(65_536)?.bytes;
    reader.finish()?;
    Ok(DecodedStoredRecord {
        payload,
        sig_alg,
        sig_bytes,
    })
}

struct DecodedDelegationScope {
    repository: Vec<u8>,
    actions: Vec<u64>,
}

struct DecodedDelegationPayload {
    header: SignedHeader,
    delegator: [u8; 48],
    agent_alg: Vec<u8>,
    agent_public_key: Vec<u8>,
    agent_run: Vec<u8>,
    scopes: Vec<DecodedDelegationScope>,
    not_before: u64,
    expiry: u64,
}

fn decode_delegation_v1_payload(bytes: &[u8]) -> Result<DecodedDelegationPayload, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(DELEGATION_V1_TAG)?;
    let header = reader.signed_header()?;
    let delegator = reader.k()?;
    let agent_alg = reader.b_max(128)?.bytes.to_vec();
    let agent_public_key = reader.b_max(65_536)?.bytes.to_vec();
    let _workload = reader.b_max(4_096)?.bytes;
    let agent_run = reader.b_max(4_096)?.bytes.to_vec();
    let scope_count = reader.count(12)?;
    if scope_count > PCC_MAX_FRAMED_ITEMS {
        return Err(reader.error_here(RecordErrorKind::Malformed));
    }
    let mut scopes = Vec::with_capacity(scope_count);
    for _ in 0..scope_count {
        let repository = reader.b_max(64)?.bytes.to_vec();
        let pattern_count = reader.count(4)?;
        if pattern_count > PCC_MAX_PATHS {
            return Err(reader.error_here(RecordErrorKind::Malformed));
        }
        for _ in 0..pattern_count {
            let _ = reader.b_max(4_096)?;
        }
        let action_count = reader.count(8)?;
        if action_count > 64 {
            return Err(reader.error_here(RecordErrorKind::Malformed));
        }
        let mut actions = Vec::with_capacity(action_count);
        for _ in 0..action_count {
            actions.push(reader.u64()?);
        }
        scopes.push(DecodedDelegationScope {
            repository,
            actions,
        });
    }
    let not_before = reader.u64()?;
    let expiry = reader.u64()?;
    reader.finish()?;
    Ok(DecodedDelegationPayload {
        header,
        delegator,
        agent_alg,
        agent_public_key,
        agent_run,
        scopes,
        not_before,
        expiry,
    })
}

struct DecodedActionPayload {
    header: SignedHeader,
    action_type: u64,
    actor: [u8; 48],
    delegation: Option<Vec<u8>>,
    agent_run: Option<Vec<u8>>,
    repository: Vec<u8>,
    paths: Vec<Vec<u8>>,
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
}

fn decode_action_v1_payload(bytes: &[u8]) -> Result<DecodedActionPayload, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(ACTION_V1_TAG)?;
    let header = reader.signed_header()?;
    let action_type = reader.u64()?;
    let actor = reader.k()?;
    let _device = reader.b_max(4_096)?.bytes;
    let delegation = read_optional_bytes(&mut reader, 64)?.map(<[u8]>::to_vec);
    let agent_run = read_optional_bytes(&mut reader, 4_096)?.map(<[u8]>::to_vec);
    if delegation.is_some() != agent_run.is_some() {
        return Err(reader.error_here(RecordErrorKind::InvalidValue));
    }
    let repository = reader.b_max(64)?.bytes.to_vec();
    let path_count = reader.count(4)?;
    if path_count > PCC_MAX_PATHS {
        return Err(reader.error_here(RecordErrorKind::Malformed));
    }
    let mut paths = Vec::with_capacity(path_count);
    for _ in 0..path_count {
        paths.push(reader.b_max(4_096)?.bytes.to_vec());
    }
    let _base_index = reader.u64()?;
    let _base_entry = read_optional_bytes(&mut reader, 64)?;
    let inputs = reader
        .id_list(false)?
        .into_iter()
        .map(|id| id.digest)
        .collect();
    let outputs = reader
        .id_list(false)?
        .into_iter()
        .map(|id| id.digest)
        .collect();
    let _intent = read_optional_typed_id(&mut reader)?;
    let _client_time = reader.u64()?;
    reader.finish()?;
    Ok(DecodedActionPayload {
        header,
        action_type,
        actor,
        delegation,
        agent_run,
        repository,
        paths,
        inputs,
        outputs,
    })
}

fn copy_key_id48(
    bytes: &[u8],
    code: RefusalCode,
    field: &'static str,
) -> Result<[u8; 48], PccRefusal> {
    let mut out = [0u8; 48];
    if bytes.len() != 48 {
        return Err(refusal(code, field));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

fn verify_action_signature_and_bindings(
    envelope: &ProofEnvelope,
    header_repo: &[u8],
    signer_key: &TrustedProofKey,
    expected_delegation: Option<&[u8]>,
    expected_run: Option<&[u8]>,
    trust_anchors: &ProofTrustAnchors,
) -> Result<(), PccRefusal> {
    let signed_action_bytes = bytes_field(
        envelope,
        RecordKind::Authorization,
        1,
        "authorization.signedActionBytes",
    )?;
    let sig_alg = bytes_field(
        envelope,
        RecordKind::Authorization,
        11,
        "authorization.signature.algorithm",
    )?;
    let sig_bytes = bytes_field(
        envelope,
        RecordKind::Authorization,
        12,
        "authorization.signature.bytes",
    )?;
    if signed_action_bytes.is_empty() || sig_bytes.is_empty() {
        return Err(refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        ));
    }
    let action = decode_action_v1_payload(signed_action_bytes).map_err(|_| {
        refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signedActionBytes",
        )
    })?;
    if !signed_header_matches_key(&action.header, signer_key) || sig_alg != signer_key.algorithm {
        return Err(refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        ));
    }
    trust_anchors
        .verify_signature(
            &signer_key.algorithm,
            &signer_key.public_key,
            signed_action_bytes,
            sig_bytes,
        )
        .map_err(|_| {
            refusal(
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signature",
            )
        })?;

    let action_code = uint_field(
        envelope,
        RecordKind::Authorization,
        3,
        "authorization.action.actionCode",
    )?;
    let actor_key_id = bytes_field(
        envelope,
        RecordKind::Authorization,
        4,
        "authorization.action.actorKeyId",
    )?;
    let auth_paths = list_field(
        envelope,
        RecordKind::Authorization,
        7,
        "authorization.action.paths",
    )?;
    let auth_inputs = list_field(
        envelope,
        RecordKind::Authorization,
        8,
        "authorization.action.inputObjectIds",
    )?;
    let auth_outputs = list_field(
        envelope,
        RecordKind::Authorization,
        9,
        "authorization.action.outputObjectIds",
    )?;
    let signer_key_id = bytes_field(
        envelope,
        RecordKind::Authorization,
        10,
        "authorization.signerKeyId",
    )?;
    if action.action_type != action_code
        || action.actor.as_slice() != actor_key_id
        || action.actor != signer_key.key_id
        || signer_key_id != signer_key.key_id.as_slice()
        || action.delegation.as_deref() != expected_delegation
        || action.agent_run.as_deref() != expected_run
        || action.repository.as_slice() != header_repo
        || action.paths != auth_paths
        || action.inputs != auth_inputs
        || action.outputs != auth_outputs
    {
        return Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signedActionBytes",
        ));
    }
    Ok(())
}

/// Cryptographically verifies the warrant, delegation, and signed-action
/// signatures in `envelope` against `trust_anchors` at `evaluation_time`.
///
/// Always fails closed when `trust_anchors` is empty, when any signer key is
/// untrusted, when any signature is missing or invalid, or when signed payload
/// fields contradict the envelope records.
pub fn verify_envelope_cryptography(
    envelope: &ProofEnvelope,
    evaluation_time: u64,
    trust_anchors: &ProofTrustAnchors,
) -> Result<(), PccRefusal> {
    let header_repo = bytes_field(
        envelope,
        RecordKind::Header,
        H_REPOSITORY_ID,
        "header.repositoryId",
    )?;
    let warrant_present = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")?;

    if trust_anchors.is_empty() {
        return Err(if warrant_present {
            refusal(RefusalCode::AcwSignatureInvalid, "warrant.delegatorKeyId")
        } else {
            refusal(
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signerKeyId",
            )
        });
    }

    if warrant_present {
        let delegator_key_id = copy_key_id48(
            bytes_field(envelope, RecordKind::Warrant, 10, "warrant.delegatorKeyId")?,
            RefusalCode::AcwSignatureInvalid,
            "warrant.delegatorKeyId",
        )?;
        let Some(delegator_key) = trust_anchors.get(&delegator_key_id) else {
            return Err(refusal(
                RefusalCode::AcwSignatureInvalid,
                "warrant.delegatorKeyId",
            ));
        };

        // 1. Verify warrant payload decoding, exact field bindings, and device signature.
        let signed_acw_bytes =
            bytes_field(envelope, RecordKind::Warrant, 23, "warrant.signedAcwBytes")?;
        let device_signature_bytes = bytes_field(
            envelope,
            RecordKind::Warrant,
            24,
            "warrant.deviceSignatureBytes",
        )?;
        if signed_acw_bytes.is_empty() || device_signature_bytes.is_empty() {
            return Err(refusal(
                RefusalCode::AcwSignatureInvalid,
                "warrant.deviceSignatureBytes",
            ));
        }
        let decoded_warrant = decode_warrant_payload(signed_acw_bytes)
            .map_err(|_| refusal(RefusalCode::AcwMalformed, "warrant.signedAcwBytes"))?;
        if !signed_header_matches_key(&decoded_warrant.header, delegator_key) {
            return Err(refusal(
                RefusalCode::AcwSignatureInvalid,
                "warrant.deviceSignatureBytes",
            ));
        }
        trust_anchors
            .verify_signature(
                &delegator_key.algorithm,
                &delegator_key.public_key,
                signed_acw_bytes,
                device_signature_bytes,
            )
            .map_err(|_| {
                refusal(
                    RefusalCode::AcwSignatureInvalid,
                    "warrant.deviceSignatureBytes",
                )
            })?;

        let warrant_agent_key_id = copy_key_id48(
            bytes_field(envelope, RecordKind::Warrant, 9, "warrant.agentKeyId")?,
            RefusalCode::AcwKeyMismatch,
            "warrant.agentKeyId",
        )?;
        if decoded_warrant.warrant_id
            != bytes_field(envelope, RecordKind::Warrant, W_ID, "warrant.warrantId")?
            || decoded_warrant.nonce
                != bytes_field(envelope, RecordKind::Warrant, 4, "warrant.nonce")?
            || decoded_warrant.repository
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_REPOSITORY_ID,
                    "warrant.repositoryId",
                )?
            || decoded_warrant.branch_or_target
                != bytes_field(envelope, RecordKind::Warrant, 6, "warrant.branchOrTarget")?
            || decoded_warrant.run
                != bytes_field(envelope, RecordKind::Warrant, W_RUN_ID, "warrant.runId")?
            || decoded_warrant.delegation
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_DELEGATION_ID,
                    "warrant.delegationId",
                )?
            || decoded_warrant.agent_key != warrant_agent_key_id
            || decoded_warrant.delegator_key != delegator_key_id
            || decoded_warrant.action_code
                != uint_field(envelope, RecordKind::Warrant, 12, "warrant.actionCode")?
            || decoded_warrant.paths
                != list_field(envelope, RecordKind::Warrant, W_PATHS, "warrant.paths")?
            || decoded_warrant.previous_revision.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_PREVIOUS_REVISION,
                    "warrant.previousRevision",
                )?
            || decoded_warrant.previous_tree.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_PREVIOUS_TREE,
                    "warrant.previousTree",
                )?
            || decoded_warrant.proposal.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_PROPOSAL_DIGEST,
                    "warrant.proposalDigest",
                )?
            || decoded_warrant.policy_digest.digest
                != bytes_field(
                    envelope,
                    RecordKind::Warrant,
                    W_POLICY_DIGEST,
                    "warrant.policyDigest",
                )?
            || decoded_warrant.policy_epoch
                != uint_field(
                    envelope,
                    RecordKind::Warrant,
                    W_POLICY_EPOCH,
                    "warrant.policyEpoch",
                )?
            || decoded_warrant.not_before
                != uint_field(
                    envelope,
                    RecordKind::Warrant,
                    W_NOT_BEFORE,
                    "warrant.notBefore",
                )?
            || decoded_warrant.expiry
                != uint_field(envelope, RecordKind::Warrant, W_EXPIRY, "warrant.expiry")?
            || decoded_warrant.maximum_one_use_window
                != uint_field(
                    envelope,
                    RecordKind::Warrant,
                    21,
                    "warrant.maximumOneUseWindow",
                )?
            || decoded_warrant.use_key.digest
                != bytes_field(envelope, RecordKind::Warrant, W_USE_KEY, "warrant.useKeyId")?
        {
            return Err(refusal(RefusalCode::AcwMalformed, "warrant.signedAcwBytes"));
        }

        // 2. Verify delegation StoredRecord, delegator signature, window, and agent key binding.
        let delegation_bytes = bytes_field(
            envelope,
            RecordKind::Authorization,
            A_DELEGATION_BYTES,
            "authorization.delegationBytes",
        )?;
        let delegation_id = bytes_field(
            envelope,
            RecordKind::Authorization,
            A_DELEGATION_ID,
            "authorization.delegationId",
        )?;
        let proposal_run = bytes_field(
            envelope,
            RecordKind::Proposal,
            P_AGENT_RUN_ID,
            "proposal.agentRunId",
        )?;
        if delegation_bytes.is_empty() {
            return Err(refusal(
                RefusalCode::PccAuthorizationIncomplete,
                "authorization.delegationBytes",
            ));
        }
        let stored = decode_stored_record(delegation_bytes).map_err(|_| {
            refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            )
        })?;
        if sha384(stored.payload).as_slice() != delegation_id {
            return Err(refusal(
                RefusalCode::AcwDelegationMismatch,
                "authorization.delegationBytes",
            ));
        }
        let delegation = decode_delegation_v1_payload(stored.payload).map_err(|_| {
            refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            )
        })?;
        if !signed_header_matches_key(&delegation.header, delegator_key)
            || stored.sig_alg != delegator_key.algorithm
        {
            return Err(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
        trust_anchors
            .verify_signature(
                &delegator_key.algorithm,
                &delegator_key.public_key,
                stored.payload,
                stored.sig_bytes,
            )
            .map_err(|_| {
                refusal(
                    RefusalCode::AcwDelegationRejected,
                    "authorization.delegationBytes",
                )
            })?;
        if delegation.delegator != delegator_key_id || delegation.agent_run != proposal_run {
            return Err(refusal(
                RefusalCode::AcwDelegationMismatch,
                "authorization.delegationBytes",
            ));
        }
        if delegation.not_before > delegation.expiry
            || evaluation_time < delegation.not_before
            || evaluation_time > delegation.expiry
        {
            return Err(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
        let scope_permits_land = delegation
            .scopes
            .iter()
            .any(|scope| scope.repository == header_repo && scope.actions.contains(&1));
        if !scope_permits_land {
            return Err(refusal(
                RefusalCode::AcwDelegationRejected,
                "authorization.delegationBytes",
            ));
        }
        let agent_key = TrustedProofKey::new(delegation.agent_alg, delegation.agent_public_key)
            .map_err(|_| {
                refusal(
                    RefusalCode::AcwDelegationRejected,
                    "authorization.delegationBytes",
                )
            })?;
        if agent_key.key_id != warrant_agent_key_id {
            return Err(refusal(RefusalCode::AcwKeyMismatch, "warrant.agentKeyId"));
        }

        // 3. Verify signed action using the delegated agent public key.
        verify_action_signature_and_bindings(
            envelope,
            header_repo,
            &agent_key,
            Some(delegation_id),
            Some(proposal_run),
            trust_anchors,
        )?;
        Ok(())
    } else {
        if !explicit_human_warrant_absence(envelope) {
            return Err(refusal(RefusalCode::AcwRequired, "warrant"));
        }
        let signer_key_id = copy_key_id48(
            bytes_field(
                envelope,
                RecordKind::Authorization,
                10,
                "authorization.signerKeyId",
            )?,
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signerKeyId",
        )?;
        let Some(device_key) = trust_anchors.get(&signer_key_id) else {
            return Err(refusal(
                RefusalCode::PccActionSignatureInvalid,
                "authorization.signerKeyId",
            ));
        };
        verify_action_signature_and_bindings(
            envelope,
            header_repo,
            device_key,
            None,
            None,
            trust_anchors,
        )
    }
}

/// Evaluates a canonical envelope with mandatory server evaluation time and
/// trust-anchored cryptographic signature verification.
///
/// Cryptographic verification failures, untrusted signers, and expired warrants
/// always return [`ProofVerdict::Refused`] and are never downgraded to
/// [`ProofVerdict::Incomplete`].
pub fn evaluate_verified(
    bytes: &[u8],
    evaluation_time: u64,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    evaluate_verified_with_objects(bytes, evaluation_time, &BTreeMap::new(), trust_anchors)
}

/// Evaluates a canonical envelope with mandatory server evaluation time,
/// exact content-addressed object closure, and trust-anchored cryptographic
/// signature verification.
///
/// Cryptographic verification failures, untrusted signers, and expired warrants
/// always return [`ProofVerdict::Refused`] and are never downgraded to
/// [`ProofVerdict::Incomplete`].
pub fn evaluate_verified_with_objects(
    bytes: &[u8],
    evaluation_time: u64,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    trust_anchors: &ProofTrustAnchors,
) -> ProofVerdict {
    let envelope = match decode(bytes) {
        Ok(envelope) => envelope,
        Err(error) => return ProofVerdict::Refused(error),
    };
    let eval_result = evaluate_inner(&envelope, Some(evaluation_time), Some(objects));
    match eval_result {
        Err(EvalFailure::Refusal(error)) => ProofVerdict::Refused(error),
        Ok(accepted) => {
            if let Err(error) =
                verify_envelope_cryptography(&envelope, evaluation_time, trust_anchors)
            {
                return ProofVerdict::Refused(error);
            }
            ProofVerdict::Accepted(Box::new(accepted))
        }
        Err(EvalFailure::Incomplete(missing)) => {
            if let Err(error) =
                verify_envelope_cryptography(&envelope, evaluation_time, trust_anchors)
            {
                return ProofVerdict::Refused(error);
            }
            ProofVerdict::Incomplete(IncompleteProof { missing })
        }
    }
}

fn conservative_verifier_status() -> VerifierStatus {
    VerifierStatus {
        integrity: IntegrityStatus::NotChecked,
        order: OrderStatus::NotChecked,
        authorization: AuthorizationStatus::NotChecked,
        witness_quorum: WitnessQuorumStatus::Unknown,
        strict_witness: StrictWitnessStatus::Missing,
        freshness: FreshnessStatus::Unknown,
        time_interval_ms: None,
        time_tier: TimeTier::Unknown,
        approval_assurance: ApprovalAssurance::Unknown,
        legacy_unbound: LegacyUnbound::NotLegacy,
        redaction_status: RedactionStatus::Unknown,
        flags: BTreeSet::new(),
    }
}

fn fixed16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (target, source) in out.iter_mut().zip(bytes.iter().copied()) {
        *target = source;
    }
    out
}

struct ComposedM4 {
    status: VerifierStatus,
    missing: BTreeSet<MissingDependency>,
    failure: Option<PccRefusal>,
}

fn compose_m4_sections(envelope: &ProofEnvelope, input: &PccEvaluationInput<'_>) -> ComposedM4 {
    let mut missing = BTreeSet::new();
    let mut failure = None;
    let mut status = conservative_verifier_status();

    let capsule_bytes = match bytes_field(envelope, RecordKind::Capsule, C_BYTES, "capsule.bytes") {
        Ok(bytes) => bytes,
        Err(error) => {
            return ComposedM4 {
                status,
                missing,
                failure: Some(error),
            };
        }
    };
    match crate::capsule::decode(capsule_bytes) {
        Ok(capsule) => {
            let repository_domain = bytes_field(
                envelope,
                RecordKind::Repository,
                1,
                "repository.authorityDomain",
            );
            let repository_id = bytes_field(
                envelope,
                RecordKind::Repository,
                R_REPOSITORY_ID,
                "repository.repositoryId",
            );
            let journal_log = bytes_field(
                envelope,
                RecordKind::Repository,
                3,
                "repository.authorityJournalId",
            );
            let target_log = bytes_field(
                envelope,
                RecordKind::Repository,
                4,
                "repository.targetLogId",
            );
            let proposal_change = bytes_field(
                envelope,
                RecordKind::Proposal,
                P_CHANGE_ID,
                "proposal.changeId",
            );
            let integrated_tree = bytes_field(
                envelope,
                RecordKind::Integration,
                I_INTEGRATED_TREE,
                "integration.integratedTree",
            );
            let manifest_bound = match (
                repository_domain,
                repository_id,
                journal_log,
                target_log,
                proposal_change,
                integrated_tree,
            ) {
                (Ok(domain), Ok(repo), Ok(journal), Ok(target), Ok(change), Ok(result_tree)) => {
                    if capsule.manifest.domain.as_slice() != domain
                        || capsule.manifest.repo.as_slice() != repo
                    {
                        Err(refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest"))
                    } else if capsule.manifest.subject.1 != change {
                        Err(refusal(
                            RefusalCode::PccCapsuleMismatch,
                            "capsule.manifest.subject",
                        ))
                    } else if capsule.manifest.result.1 != result_tree {
                        Err(refusal(
                            RefusalCode::PccCapsuleMismatch,
                            "capsule.manifest.result",
                        ))
                    } else {
                        ProofSubjectPin::from_manifest(
                            &capsule.manifest,
                            fixed16(journal),
                            fixed16(target),
                        )
                        .map_err(|_| refusal(RefusalCode::PccCapsuleMismatch, "capsule.manifest"))
                    }
                }
                (Err(error), _, _, _, _, _)
                | (_, Err(error), _, _, _, _)
                | (_, _, Err(error), _, _, _)
                | (_, _, _, Err(error), _, _)
                | (_, _, _, _, Err(error), _)
                | (_, _, _, _, _, Err(error)) => Err(error),
            };

            match manifest_bound {
                Ok(pin) => {
                    let composition_input = ProofCompositionInput {
                        subject: &pin,
                        sections: input.proof_sections,
                        requirements: input.composition_requirements,
                        observations: input.composition_observations.clone(),
                    };
                    match compose_proof(&composition_input) {
                        Ok(composition) => {
                            status = composition.status.clone();
                            for dependency in composition.missing_dependencies {
                                missing.insert(MissingDependency::ProofComposition(dependency));
                            }
                        }
                        Err(_) => {
                            failure = Some(refusal(
                                RefusalCode::PccCapsuleMismatch,
                                "capsule.proofSections",
                            ));
                        }
                    }
                }
                Err(error) => failure = Some(error),
            }
        }
        Err(_) => {
            failure = Some(refusal(RefusalCode::PccCapsuleMalformed, "capsule.bytes"));
        }
    }

    ComposedM4 {
        status,
        missing,
        failure,
    }
}

/// Computes the versioned envelope digest projected by the result record.
///
/// v1 preserves its original transport-digest bytes exactly. v2 uses the
/// protected envelope-digest domain over the framed prefix through Capsule;
/// the trailing transport checksum remains plain SHA-384 in both versions.
pub fn projected_envelope_digest(envelope: &ProofEnvelope) -> Result<Digest384, PccRefusal> {
    if envelope.version == ProofVersion::V1 {
        return Ok(envelope.transport_digest);
    }
    let mut prefix = Vec::new();
    prefix.extend_from_slice(envelope.version.tag());
    put_n(&mut prefix, PCC_RECORD_COUNT)
        .map_err(|_| refusal(RefusalCode::PccResourceLimit, "envelope.recordCount"))?;
    for record in &envelope.records {
        let body = encode_record_body(record)?;
        put_b(&mut prefix, &body)
            .map_err(|_| refusal(RefusalCode::PccResourceLimit, record.kind.as_str()))?;
        if record.kind == RecordKind::Capsule {
            break;
        }
    }
    Ok(domain_digest(DigestDomain::ChangeProofEnvelopeV2, &prefix))
}

fn recompute_proof_digests(
    envelope: &ProofEnvelope,
    policy_bytes_override: Option<&[u8]>,
) -> Result<ProofDigests, PccRefusal> {
    let envelope_digest = projected_envelope_digest(envelope)?;
    Ok(ProofDigests {
        change_proof_envelope: envelope_digest,
        proposal: compute_evidence_digest(envelope, RecordKind::Proposal)?,
        policy: compute_evidence_digest_with_policy(
            envelope,
            RecordKind::Policy,
            policy_bytes_override,
        )?,
        warrant: compute_evidence_digest(envelope, RecordKind::Warrant)?,
        authorization: compute_evidence_digest(envelope, RecordKind::Authorization)?,
        integration: compute_evidence_digest(envelope, RecordKind::Integration)?,
        durability: compute_evidence_digest(envelope, RecordKind::Durability)?,
        publication: compute_evidence_digest(envelope, RecordKind::Publication)?,
        capsule: sha384(bytes_field(
            envelope,
            RecordKind::Capsule,
            C_BYTES,
            "capsule.bytes",
        )?),
    })
}

fn refusal_rank(refusal: &PccRefusal) -> u8 {
    let code = refusal.code.as_str();
    if matches!(
        refusal.code,
        RefusalCode::PccSchemaUnsupported
            | RefusalCode::PccUnknownField
            | RefusalCode::PccNoncanonical
            | RefusalCode::PccTruncated
            | RefusalCode::PccTrailingBytes
            | RefusalCode::PccResourceLimit
    ) {
        1
    } else if refusal.code == RefusalCode::PccActionSignatureInvalid
        || refusal.field.starts_with("authorization.action.")
        || refusal.field.starts_with("authorization.signature")
        || refusal.field.starts_with("authorization.delegation")
        || code.starts_with("ERR_ACW_")
    {
        4
    } else if code.starts_with("ERR_PCC_CAPSULE_") {
        9
    } else if code.starts_with("ERR_PCC_WITNESS_") || code.starts_with("ERR_PCC_PUBLICATION_") {
        8
    } else if code.starts_with("ERR_PCC_DURABILITY_") || refusal.code == RefusalCode::PccStaleWriter
    {
        7
    } else if code.starts_with("ERR_PCC_AUTHORIZATION_")
        || refusal.code == RefusalCode::PccActionSignatureInvalid
    {
        6
    } else if code.starts_with("ERR_PCC_MERGE_")
        || code.starts_with("ERR_PCC_INTEGRATION_")
        || refusal.code == RefusalCode::PccProposalMismatch
    {
        5
    } else if code.starts_with("ERR_PCC_POLICY_") {
        3
    } else if code.starts_with("ERR_PCC_REPOSITORY_")
        || refusal.code == RefusalCode::PccStalePrevious
    {
        2
    } else if refusal.field.starts_with("capsule.") {
        9
    } else if refusal.field.starts_with("publication.") {
        8
    } else if refusal.field.starts_with("durability.") {
        7
    } else if refusal.field.starts_with("authorization.") {
        6
    } else if refusal.field.starts_with("integration.") || refusal.field.starts_with("proposal.") {
        5
    } else if refusal.field.starts_with("warrant.") {
        4
    } else if refusal.field.starts_with("policy.") {
        3
    } else if refusal.field.starts_with("repository.") {
        2
    } else {
        1
    }
}

fn refusal_category(refusal: &PccRefusal) -> PccEvidenceCategory {
    let field = refusal.field;
    let code = refusal.code.as_str();
    if code.starts_with("ERR_ACW_") || field.starts_with("warrant.") {
        PccEvidenceCategory::Warrant
    } else if field.starts_with("policy.") || code.starts_with("ERR_PCC_POLICY_") {
        PccEvidenceCategory::Policy
    } else if field.starts_with("integration.")
        || code.starts_with("ERR_PCC_MERGE_")
        || code.starts_with("ERR_PCC_INTEGRATION_")
    {
        PccEvidenceCategory::Integration
    } else if field.starts_with("proposal.") {
        PccEvidenceCategory::Proposal
    } else if field.starts_with("authorization.")
        || code.starts_with("ERR_PCC_AUTHORIZATION_")
        || refusal.code == RefusalCode::PccActionSignatureInvalid
    {
        PccEvidenceCategory::Authorization
    } else if field.starts_with("durability.")
        || code.starts_with("ERR_PCC_DURABILITY_")
        || refusal.code == RefusalCode::PccStaleWriter
    {
        PccEvidenceCategory::Durability
    } else if field.starts_with("publication.")
        || code.starts_with("ERR_PCC_PUBLICATION_")
        || code.starts_with("ERR_PCC_WITNESS_")
    {
        PccEvidenceCategory::Publication
    } else {
        PccEvidenceCategory::Repository
    }
}

fn missing_for_incomplete_refusal(code: RefusalCode) -> Option<MissingDependency> {
    match code {
        RefusalCode::PccPolicyMissing => Some(MissingDependency::PolicyEvidence),
        RefusalCode::PccAuthorizationIncomplete => Some(MissingDependency::AuthorizationEvidence),
        RefusalCode::PccDurabilityIncomplete => Some(MissingDependency::DurabilityEvidence),
        RefusalCode::PccPublicationMissing => Some(MissingDependency::PublicationEvidence),
        RefusalCode::PccWitnessRequired => Some(MissingDependency::WitnessEvidence),
        RefusalCode::PccCapsuleIncomplete => Some(MissingDependency::CapsuleSection(0)),
        _ => None,
    }
}

fn check_build_evidence(
    envelope: &ProofEnvelope,
    capability: &M5BuildEvidenceInput,
) -> Result<(), PccRefusal> {
    let recorded = bytes_field(envelope, RecordKind::Header, 8, "header.producerBuildId")?;
    if recorded != capability.producer_build_id().as_bytes() {
        return Err(refusal(
            RefusalCode::PccDigestMismatch,
            "header.producerBuildId",
        ));
    }
    Ok(())
}

fn check_policy_facts(
    envelope: &ProofEnvelope,
    facts: PccPolicyEvaluation<'_>,
) -> Result<(), PccRefusal> {
    let canonical = facts
        .policy
        .encode()
        .map_err(|_| refusal(RefusalCode::PccPolicyMismatch, "policy.bytes"))?;
    let domain = bytes_field(
        envelope,
        RecordKind::Repository,
        1,
        "repository.authorityDomain",
    )?;
    let repository = bytes_field(
        envelope,
        RecordKind::Repository,
        R_REPOSITORY_ID,
        "repository.repositoryId",
    )?;
    if facts.policy.domain != fixed16(domain) || facts.policy.repo != Some(fixed16(repository)) {
        return Err(refusal(RefusalCode::PccPolicyMismatch, "policy.policyId"));
    }
    if facts.policy.epoch != uint_field(envelope, RecordKind::Policy, POLICY_EPOCH, "policy.epoch")?
    {
        return Err(refusal(RefusalCode::PccPolicyMismatch, "policy.epoch"));
    }
    let envelope_bytes = bytes_field(envelope, RecordKind::Policy, POLICY_BYTES, "policy.bytes")?;
    if envelope_bytes.is_empty() {
        let evidence_object =
            bytes_field(envelope, RecordKind::Policy, 5, "policy.evidenceObjectId")?;
        if evidence_object != sha384(&canonical).as_slice() {
            return Err(refusal(
                RefusalCode::PccPolicyMismatch,
                "policy.evidenceObjectId",
            ));
        }
    } else if envelope_bytes != canonical.as_slice() {
        return Err(refusal(RefusalCode::PccPolicyMismatch, "policy.bytes"));
    }
    if domain_digest(DigestDomain::Policy, &canonical)
        != stored_digest(
            envelope,
            RecordKind::Policy,
            POLICY_DIGEST,
            "policy.policyDigest",
        )?
    {
        return Err(refusal(
            RefusalCode::PccPolicyMismatch,
            "policy.policyDigest",
        ));
    }
    if !matches!(facts.decision, PolicyDecision::Allowed { .. }) {
        return Err(refusal(
            RefusalCode::PccPolicyDenied,
            "policy.ruleDecisions",
        ));
    }
    Ok(())
}

fn check_warrant_decision(
    envelope: &ProofEnvelope,
    decision: &PccWarrantDecision,
    warrant_required: Option<bool>,
) -> Result<(), PccRefusal> {
    if let PccWarrantDecision::Refused(error) = decision {
        return Err(error.clone());
    }
    let present = bool_field(envelope, RecordKind::Warrant, W_PRESENT, "warrant.present")?;
    match (present, decision) {
        (true, PccWarrantDecision::Admitted | PccWarrantDecision::ExactRetry { .. }) => Ok(()),
        (false, PccWarrantDecision::HumanWithoutWarrant) => {
            if warrant_required == Some(true) {
                Err(refusal(RefusalCode::AcwRequired, "warrant.present"))
            } else {
                Ok(())
            }
        }
        (true, PccWarrantDecision::HumanWithoutWarrant) => Err(refusal(
            RefusalCode::PccAuthorizationMismatch,
            "warrant.present",
        )),
        (false, PccWarrantDecision::Admitted | PccWarrantDecision::ExactRetry { .. }) => {
            Err(refusal(RefusalCode::AcwRequired, "warrant.present"))
        }
        (_, PccWarrantDecision::Refused(_)) => unreachable!(),
    }
}

fn check_authorization_facts(facts: &PccAuthorizationFacts) -> Result<(), PccRefusal> {
    if !facts.action_signature_valid {
        return Err(refusal(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        ));
    }
    if facts.delegation_valid == Some(false) {
        return Err(refusal(
            RefusalCode::PccAuthorizationDenied,
            "authorization.delegation",
        ));
    }
    if !facts.decision_allow {
        return Err(refusal(
            RefusalCode::PccAuthorizationDenied,
            "authorization.decision",
        ));
    }
    Ok(())
}

fn check_integration_facts(
    envelope: &ProofEnvelope,
    facts: &PccIntegrationEvaluation<'_>,
) -> Result<(), PccRefusal> {
    if facts.engine_id != MERGE_ENGINE_ID
        || facts.engine_version != u64::from(MERGE_ENGINE_VERSION)
        || facts.engine_id
            != bytes_field(
                envelope,
                RecordKind::Integration,
                1,
                "integration.mergeEngineId",
            )?
        || facts.engine_version
            != uint_field(
                envelope,
                RecordKind::Integration,
                2,
                "integration.mergeEngineVersion",
            )?
    {
        return Err(refusal(
            RefusalCode::PccMergeEngineMismatch,
            "integration.mergeEngineId",
        ));
    }
    if facts.maximal_bases
        != list_field(
            envelope,
            RecordKind::Integration,
            3,
            "integration.maximalBases",
        )?
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        ));
    }
    if facts.base_tree
        != bytes_field(
            envelope,
            RecordKind::Integration,
            I_BASE_TREE,
            "integration.baseTree",
        )?
        || facts.main_tree
            != bytes_field(envelope, RecordKind::Integration, 5, "integration.mainTree")?
        || facts.source_tree
            != bytes_field(
                envelope,
                RecordKind::Integration,
                6,
                "integration.sourceTree",
            )?
    {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.baseTree",
        ));
    }
    if list_field(
        envelope,
        RecordKind::Integration,
        3,
        "integration.maximalBases",
    )?
    .len()
        != 1
    {
        return Err(refusal(
            RefusalCode::PccMergeBaseAmbiguous,
            "integration.maximalBases",
        ));
    }
    let envelope_conflict_set = list_field(
        envelope,
        RecordKind::Integration,
        7,
        "integration.conflictSet",
    )?;
    if facts.conflict_set.as_slice() != envelope_conflict_set {
        return Err(refusal(
            RefusalCode::PccIntegrationMismatch,
            "integration.conflictSet",
        ));
    }
    match facts.outcome {
        MergeOutcome::Conflict(_) => {
            if facts.conflict_set.is_empty() {
                return Err(refusal(
                    RefusalCode::PccIntegrationMismatch,
                    "integration.conflictSet",
                ));
            }
            Err(refusal(
                RefusalCode::PccMergeConflict,
                "integration.conflictSet",
            ))
        }
        MergeOutcome::Merged(_) => {
            if !facts.conflict_set.is_empty() {
                return Err(refusal(
                    RefusalCode::PccIntegrationMismatch,
                    "integration.conflictSet",
                ));
            }
            if facts.integrated_tree
                != bytes_field(
                    envelope,
                    RecordKind::Integration,
                    I_INTEGRATED_TREE,
                    "integration.integratedTree",
                )?
                || facts.integrated_result_id
                    != bytes_field(
                        envelope,
                        RecordKind::Integration,
                        I_INTEGRATED_RESULT_ID,
                        "integration.integratedResultId",
                    )?
            {
                return Err(refusal(
                    RefusalCode::PccIntegrationMismatch,
                    "integration.integratedTree",
                ));
            }
            Ok(())
        }
    }
}

fn check_durability_facts(
    envelope: &ProofEnvelope,
    facts: &PccDurabilityFacts,
) -> Result<(), PccRefusal> {
    match facts.outcome {
        PccDurabilityOutcome::Durable | PccDurabilityOutcome::ExactRetry => {}
        PccDurabilityOutcome::StaleWriter => {
            return Err(refusal(
                RefusalCode::PccStaleWriter,
                "durability.generationReceipt",
            ));
        }
        PccDurabilityOutcome::Indeterminate => {
            return Err(refusal(
                RefusalCode::PccDurabilityIncomplete,
                "durability.appendReceipt",
            ));
        }
    }
    if facts.operation_id
        != bytes_field(
            envelope,
            RecordKind::Durability,
            D_OPERATION_ID,
            "durability.operationId",
        )?
        || facts.operation_position
            != uint_field(
                envelope,
                RecordKind::Durability,
                2,
                "durability.operationPosition",
            )?
        || facts.object_ids.as_slice()
            != list_field(envelope, RecordKind::Durability, 3, "durability.objectIds")?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.operationId",
        ));
    }
    if facts.append_operation_id
        != bytes_field(
            envelope,
            RecordKind::Durability,
            D_APPEND_OPERATION_ID,
            "durability.appendReceipt.operationId",
        )?
        || facts.append_journal_sequence
            != uint_field(
                envelope,
                RecordKind::Durability,
                5,
                "durability.appendReceipt.journalSequence",
            )?
        || facts.append_reread
            != bytes_field(
                envelope,
                RecordKind::Durability,
                6,
                "durability.appendReceipt.reread",
            )?
        || facts.append_status
            != bytes_field(
                envelope,
                RecordKind::Durability,
                7,
                "durability.appendReceipt.status",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.appendReceipt",
        ));
    }
    if facts.generation_writer
        != bytes_field(
            envelope,
            RecordKind::Durability,
            8,
            "durability.generationReceipt.writer",
        )?
        || facts.generation
            != uint_field(
                envelope,
                RecordKind::Durability,
                9,
                "durability.generationReceipt.generation",
            )?
        || facts.fence
            != uint_field(
                envelope,
                RecordKind::Durability,
                10,
                "durability.generationReceipt.fence",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.generationReceipt",
        ));
    }
    if facts.compared
        != bool_field(
            envelope,
            RecordKind::Durability,
            11,
            "durability.generationReceipt.compared",
        )?
        || facts.data_sync
            != bool_field(envelope, RecordKind::Durability, 12, "durability.dataSync")?
        || facts.directory_sync
            != bool_field(
                envelope,
                RecordKind::Durability,
                13,
                "durability.directorySync",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.generationReceipt",
        ));
    }
    if !facts.compared {
        return Err(refusal(
            RefusalCode::PccStaleWriter,
            "durability.generationReceipt.compared",
        ));
    }
    if !facts.data_sync || !facts.directory_sync {
        return Err(refusal(
            RefusalCode::PccDurabilityIncomplete,
            "durability.sync",
        ));
    }
    if facts.staged_reread
        != bytes_field(
            envelope,
            RecordKind::Durability,
            14,
            "durability.stagedReread",
        )?
        || facts.published_reread
            != bytes_field(
                envelope,
                RecordKind::Durability,
                15,
                "durability.publishedReread",
            )?
    {
        return Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.publishedReread",
        ));
    }
    Ok(())
}

fn check_publication_facts(
    envelope: &ProofEnvelope,
    facts: &PccPublicationFacts,
) -> Result<(), PccRefusal> {
    match facts.outcome {
        PccPublicationOutcome::Published => {}
        PccPublicationOutcome::Race => {
            return Err(refusal(
                RefusalCode::PccPublicationRace,
                "publication.targetRef",
            ));
        }
        PccPublicationOutcome::Indeterminate => {
            return Err(refusal(
                RefusalCode::PccPublicationIndeterminate,
                "publication.publicationReceipt",
            ));
        }
    }
    if facts.kind != bytes_field(envelope, RecordKind::Publication, 1, "publication.kind")?
        || facts.target_ref
            != bytes_field(
                envelope,
                RecordKind::Publication,
                2,
                "publication.targetRef",
            )?
        || facts.before_git_head
            != bytes_field(
                envelope,
                RecordKind::Publication,
                3,
                "publication.beforeGitHead",
            )?
        || facts.after_git_commit
            != bytes_field(
                envelope,
                RecordKind::Publication,
                4,
                "publication.afterGitCommit",
            )?
        || facts.git_tree
            != bytes_field(envelope, RecordKind::Publication, 5, "publication.gitTree")?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.kind",
        ));
    }
    if facts.ordinal_head
        != bytes_field(
            envelope,
            RecordKind::Publication,
            PUB_ORDINAL_HEAD,
            "publication.ordinalHead",
        )?
        || facts.mapping_record
            != bytes_field(
                envelope,
                RecordKind::Publication,
                PUB_MAPPING_RECORD,
                "publication.mappingRecord",
            )?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.ordinalHead",
        ));
    }
    if facts.publication_receipt
        != bytes_field(
            envelope,
            RecordKind::Publication,
            8,
            "publication.publicationReceipt",
        )?
        || facts.publication_status
            != bytes_field(
                envelope,
                RecordKind::Publication,
                10,
                "publication.publicationStatus",
            )?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.publicationReceipt",
        ));
    }
    if facts.publication_reread
        != bool_field(
            envelope,
            RecordKind::Publication,
            9,
            "publication.publicationReread",
        )?
    {
        return Err(refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.publicationReread",
        ));
    }
    if !facts.publication_reread {
        return Err(refusal(
            RefusalCode::PccPublicationMissing,
            "publication.publicationReread",
        ));
    }
    if facts.witness_required
        != bool_field(
            envelope,
            RecordKind::Publication,
            11,
            "publication.witnessRequirement.required",
        )?
        || facts.strict_witness_required
            != bool_field(
                envelope,
                RecordKind::Publication,
                12,
                "publication.witnessRequirement.strictRequired",
            )?
        || facts.witness_results.as_slice()
            != list_field(
                envelope,
                RecordKind::Publication,
                13,
                "publication.witnessResults",
            )?
        || facts.witness_intake_reconciliation_evidence.as_slice()
            != bytes_field(
                envelope,
                RecordKind::Publication,
                15,
                "publication.witnessIntakeReconciliation",
            )?
    {
        return Err(refusal(
            RefusalCode::PccWitnessMismatch,
            "publication.witnessResults",
        ));
    }
    Ok(())
}

fn check_warrant_durability_binding(
    warrant: &PccWarrantDecision,
    durability: &PccDurabilityFacts,
) -> Result<(), PccRefusal> {
    let coherent = match (warrant, durability.outcome) {
        (PccWarrantDecision::Admitted, PccDurabilityOutcome::Durable)
        | (PccWarrantDecision::ExactRetry { .. }, PccDurabilityOutcome::ExactRetry)
        | (PccWarrantDecision::HumanWithoutWarrant, _) => true,
        (PccWarrantDecision::Admitted, PccDurabilityOutcome::ExactRetry)
        | (PccWarrantDecision::ExactRetry { .. }, PccDurabilityOutcome::Durable) => false,
        (PccWarrantDecision::Refused(_), _)
        | (
            PccWarrantDecision::Admitted | PccWarrantDecision::ExactRetry { .. },
            PccDurabilityOutcome::StaleWriter | PccDurabilityOutcome::Indeterminate,
        ) => true,
    };
    if coherent {
        Ok(())
    } else {
        Err(refusal(
            RefusalCode::PccDurabilityMismatch,
            "durability.operationId",
        ))
    }
}

fn check_witness_intake_reconciliation(
    evidence: &[u8],
    evaluation: Option<&ProtectedWriteEvaluation>,
) -> Result<(), PccRefusal> {
    if evidence.is_empty() {
        return Err(refusal(
            RefusalCode::PccWitnessRequired,
            "publication.witnessIntakeReconciliation",
        ));
    }
    let Some(evaluation) = evaluation else {
        return Err(refusal(
            RefusalCode::PccWitnessRequired,
            "publication.witnessIntakeReconciliation",
        ));
    };
    if evaluation.write_allowed() {
        return Ok(());
    }
    if evaluation.pair_clock == ReconciliationClockStatus::Stale
        || evaluation.check_clock == ReconciliationClockStatus::Stale
    {
        return Err(refusal(
            RefusalCode::PccWitnessStale,
            "publication.witnessIntakeReconciliation",
        ));
    }
    if evaluation
        .refusals
        .contains(&ProtectedWriteRefusal::QuorumIntersectionUnknown)
    {
        return Err(refusal(
            RefusalCode::PccWitnessIntersectionInsufficient,
            "publication.witnessIntakeReconciliation",
        ));
    }
    Err(refusal(
        RefusalCode::PccWitnessMismatch,
        "publication.witnessIntakeReconciliation",
    ))
}

fn push_hard_or_missing(
    hard: &mut Vec<(u8, PccEvidenceCategory, PccRefusal)>,
    missing: &mut BTreeSet<MissingDependency>,
    category: PccEvidenceCategory,
    error: PccRefusal,
) {
    if let Some(dependency) = missing_for_incomplete_refusal(error.code) {
        missing.insert(dependency);
    } else {
        hard.push((refusal_rank(&error), category, error));
    }
}

fn dependency_owner(dependency: &MissingDependency) -> Option<PccEvidenceCategory> {
    match dependency {
        MissingDependency::Object { field, .. } => {
            if field.starts_with("proposal.") {
                Some(PccEvidenceCategory::Proposal)
            } else if field.starts_with("policy.") {
                Some(PccEvidenceCategory::Policy)
            } else {
                None
            }
        }
        MissingDependency::PolicyEvidence => Some(PccEvidenceCategory::Policy),
        MissingDependency::AuthorizationEvidence => Some(PccEvidenceCategory::Authorization),
        MissingDependency::DurabilityEvidence => Some(PccEvidenceCategory::Durability),
        MissingDependency::PublicationEvidence | MissingDependency::WitnessEvidence => {
            Some(PccEvidenceCategory::Publication)
        }
        MissingDependency::IntegrationEvidence => Some(PccEvidenceCategory::Integration),
        MissingDependency::WarrantEvidence => Some(PccEvidenceCategory::Warrant),
        MissingDependency::CapsuleSection(_) | MissingDependency::ProofComposition(_) => None,
    }
}

/// Evaluates the eight PCC decisions against independently typed evidence.
///
/// This is the M5 core composition boundary.  The envelope supplies the exact
/// canonical claims; the caller supplies validated M4 proof sections and typed
/// policy, warrant, integration, durability, publication, and authorization
/// facts from their owning verifiers.  The result preserves the first hard
/// mismatch in the design-order and keeps the orthogonal M4 verifier status
/// independent of acceptance.  Absent evidence yields [`ProofVerdict::Incomplete`]
/// and can never become an affirmative acceptance.
pub fn evaluate_pcc(input: &PccEvaluationInput<'_>) -> PccEvaluation {
    let envelope = input.envelope;
    let typed_policy_bytes = input
        .policy
        .and_then(|evaluation| evaluation.policy.encode().ok());
    let composed = compose_m4_sections(envelope, input);
    let mut missing = missing_dependencies(envelope, input.available_objects);
    missing.extend(composed.missing.iter().cloned());
    if let Some(canonical) = typed_policy_bytes.as_deref() {
        let inline = bytes_field(envelope, RecordKind::Policy, POLICY_BYTES, "policy.bytes");
        let evidence_object =
            bytes_field(envelope, RecordKind::Policy, 5, "policy.evidenceObjectId");
        if let (Ok(inline), Ok(object_id)) = (inline, evidence_object) {
            if inline.is_empty() && object_id == sha384(canonical).as_slice() {
                missing.remove(&MissingDependency::Object {
                    field: "policy.evidenceObjectId",
                    object_id: object_id.to_vec(),
                });
            }
        }
    }

    if input.policy.is_none() {
        missing.insert(MissingDependency::PolicyEvidence);
    }
    let permit_explicit_human_warrant_absence = input
        .warrant
        .is_some_and(|decision| matches!(decision, PccWarrantDecision::HumanWithoutWarrant));
    if input.authorization.is_none()
        || (!permit_explicit_human_warrant_absence
            && input
                .authorization
                .as_ref()
                .is_some_and(|facts| facts.delegation_valid.is_none()))
    {
        missing.insert(MissingDependency::AuthorizationEvidence);
    }
    if input.integration.is_none() {
        missing.insert(MissingDependency::IntegrationEvidence);
    }
    if input.warrant.is_none() {
        missing.insert(MissingDependency::WarrantEvidence);
    }
    if input.durability.is_none() {
        missing.insert(MissingDependency::DurabilityEvidence);
    }
    if input.publication.is_none() {
        missing.insert(MissingDependency::PublicationEvidence);
    }

    let mut hard: Vec<(u8, PccEvidenceCategory, PccRefusal)> = Vec::new();
    match evaluate_inner_impl(
        envelope,
        input.evaluation_time,
        permit_explicit_human_warrant_absence,
        typed_policy_bytes.as_deref(),
        true,
        None,
    ) {
        Ok(_) => {}
        Err(EvalFailure::Incomplete(dependencies)) => {
            missing.extend(dependencies);
        }
        Err(EvalFailure::Refusal(error)) => {
            let category = refusal_category(&error);
            push_hard_or_missing(&mut hard, &mut missing, category, error);
        }
    }
    if let Some(error) = composed.failure {
        let category = refusal_category(&error);
        push_hard_or_missing(&mut hard, &mut missing, category, error);
    }

    if let Some(capability) = input.build_evidence {
        if let Err(error) = check_build_evidence(envelope, capability) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Repository,
                error,
            );
        }
    }

    if let Some(policy) = input.policy {
        if let Err(error) = check_policy_facts(envelope, policy) {
            push_hard_or_missing(&mut hard, &mut missing, PccEvidenceCategory::Policy, error);
        }
    }
    if let Some(warrant) = input.warrant {
        let warrant_required = input.policy.map(|policy| policy.warrant_required);
        if let Err(error) = check_warrant_decision(envelope, warrant, warrant_required) {
            push_hard_or_missing(&mut hard, &mut missing, PccEvidenceCategory::Warrant, error);
        }
    }
    if let Some(ref authorization) = input.authorization {
        if let Err(error) = check_authorization_facts(authorization) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Authorization,
                error,
            );
        }
    }
    if let Some(ref integration) = input.integration {
        if let Err(error) = check_integration_facts(envelope, integration) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Integration,
                error,
            );
        }
    } else if record_field(envelope, RecordKind::Integration)
        .ok()
        .and_then(|record| record.bytes_list(7))
        .is_some_and(|conflict_set| !conflict_set.is_empty())
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Integration,
            refusal(RefusalCode::PccMergeConflict, "integration.conflictSet"),
        );
    }
    if let Some(ref durability) = input.durability {
        if let Err(error) = check_durability_facts(envelope, durability) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Durability,
                error,
            );
        }
    }
    if let Some(ref publication) = input.publication {
        if let Err(error) = check_publication_facts(envelope, publication) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Publication,
                error,
            );
        }
    }
    if let (Some(warrant), Some(durability)) = (input.warrant, input.durability.as_ref()) {
        if let Err(error) = check_warrant_durability_binding(warrant, durability) {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Durability,
                error,
            );
        }
    }

    let witness_required = bool_field(
        envelope,
        RecordKind::Publication,
        11,
        "publication.witnessRequirement.required",
    )
    .ok()
        == Some(true);
    let strict_required = bool_field(
        envelope,
        RecordKind::Publication,
        12,
        "publication.witnessRequirement.strictRequired",
    )
    .ok()
        == Some(true);
    let witness_evidence_required = witness_required || strict_required;
    if witness_evidence_required {
        if list_field(
            envelope,
            RecordKind::Publication,
            13,
            "publication.witnessResults",
        )
        .is_ok_and(|results| results.is_empty())
        {
            missing.insert(MissingDependency::WitnessEvidence);
        }
        match composed.status.witness_quorum {
            WitnessQuorumStatus::NotMet { .. } => hard.push((
                8,
                PccEvidenceCategory::Publication,
                refusal(
                    RefusalCode::PccWitnessQuorumInsufficient,
                    "publication.witnessResults",
                ),
            )),
            WitnessQuorumStatus::Unknown | WitnessQuorumStatus::NotRequired => {
                missing.insert(MissingDependency::WitnessEvidence);
            }
            WitnessQuorumStatus::Met { .. } => {}
        }
    }
    if witness_evidence_required {
        let result = input.publication.as_ref().map_or_else(
            || check_witness_intake_reconciliation(&[], None),
            |facts| {
                check_witness_intake_reconciliation(
                    &facts.witness_intake_reconciliation_evidence,
                    facts.witness_intake_reconciliation.as_ref(),
                )
            },
        );
        if let Err(error) = result {
            push_hard_or_missing(
                &mut hard,
                &mut missing,
                PccEvidenceCategory::Publication,
                error,
            );
        }
    }
    if strict_required {
        match composed.status.strict_witness {
            StrictWitnessStatus::Failed => hard.push((
                8,
                PccEvidenceCategory::Publication,
                refusal(
                    RefusalCode::PccWitnessMismatch,
                    "publication.witnessResults",
                ),
            )),
            StrictWitnessStatus::Missing | StrictWitnessStatus::NotRequired => {
                missing.insert(MissingDependency::WitnessEvidence);
            }
            StrictWitnessStatus::Verified => {}
        }
    }
    if witness_required && composed.status.freshness == FreshnessStatus::Stale {
        hard.push((
            8,
            PccEvidenceCategory::Publication,
            refusal(RefusalCode::PccWitnessStale, "publication.witnessResults"),
        ));
    }

    hard.sort_by_key(|(rank, category, _)| (*rank, *category));
    let first = hard.into_iter().next();
    let verdict = if let Some((_, _, error)) = first.as_ref() {
        ProofVerdict::Refused(error.clone())
    } else if !missing.is_empty() {
        ProofVerdict::Incomplete(IncompleteProof {
            missing: missing.clone(),
        })
    } else {
        match recompute_proof_digests(envelope, typed_policy_bytes.as_deref()) {
            Ok(digests) => ProofVerdict::Accepted(Box::new(AcceptedProof { digests })),
            Err(error) => ProofVerdict::Refused(error),
        }
    };

    let first_rank = first.as_ref().map(|(rank, _, _)| *rank);
    let first_category = first.as_ref().map(|(_, category, _)| *category);
    let decisions = PccEvidenceCategory::ORDER
        .into_iter()
        .map(|category| {
            let category_missing = missing
                .iter()
                .filter(|dependency| dependency_owner(dependency) == Some(category))
                .cloned()
                .collect::<BTreeSet<_>>();
            let outcome = if Some(category) == first_category {
                match first.as_ref() {
                    Some((_, _, error)) => PccDecisionOutcome::Refused(error.clone()),
                    None => PccDecisionOutcome::NotEvaluated,
                }
            } else if first_rank.is_some_and(|rank| category.evaluation_rank() >= rank) {
                PccDecisionOutcome::NotEvaluated
            } else if category_missing.is_empty() {
                PccDecisionOutcome::Passed
            } else {
                PccDecisionOutcome::Incomplete(category_missing)
            };
            PccDecision { category, outcome }
        })
        .collect();

    PccEvaluation {
        verdict,
        verifier_status: composed.status,
        decisions,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::merge::{BaseSnapshot, MergeLimits, TreeEntry, TreeObjectMode};
    use crate::rec_codec::{put_id, HashAlg, TypedId};

    fn patterned(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| {
                let mixer = (index as u8).wrapping_mul(31).wrapping_add(7);
                seed ^ mixer
            })
            .collect()
    }

    fn id48(seed: u8) -> Vec<u8> {
        patterned(seed, 48)
    }

    fn uint(id: u64, value: u64) -> PccField {
        PccField {
            id,
            value: PccValue::Uint(value),
        }
    }

    fn boolean(id: u64, value: bool) -> PccField {
        PccField {
            id,
            value: PccValue::Bool(value),
        }
    }

    fn bytes(id: u64, value: impl Into<Vec<u8>>) -> PccField {
        PccField {
            id,
            value: PccValue::Bytes(value.into()),
        }
    }

    fn list(id: u64, value: Vec<Vec<u8>>) -> PccField {
        PccField {
            id,
            value: PccValue::BytesList(value),
        }
    }

    #[test]
    fn required_witness_reconciliation_missing_and_stale_mutants_fail_closed() {
        assert_eq!(
            check_witness_intake_reconciliation(&[], None)
                .unwrap_err()
                .code,
            RefusalCode::PccWitnessRequired
        );

        let stale = ProtectedWriteEvaluation {
            decision: crate::witness_intake_reconciliation::ProtectedWriteDecision::Refused,
            pair_clock: ReconciliationClockStatus::Stale,
            obligation_clock: ReconciliationClockStatus::Affirmative,
            check_clock: ReconciliationClockStatus::Affirmative,
            witness_check_intersection_size: Some(2),
            refusals: vec![ProtectedWriteRefusal::PairClockStale],
        };
        assert_eq!(
            check_witness_intake_reconciliation(b"exact-state", Some(&stale))
                .unwrap_err()
                .code,
            RefusalCode::PccWitnessStale
        );

        let insufficient = ProtectedWriteEvaluation {
            pair_clock: ReconciliationClockStatus::Affirmative,
            check_clock: ReconciliationClockStatus::Affirmative,
            refusals: vec![ProtectedWriteRefusal::QuorumIntersectionUnknown],
            ..stale
        };
        assert_eq!(
            check_witness_intake_reconciliation(b"exact-state", Some(&insufficient))
                .unwrap_err()
                .code,
            RefusalCode::PccWitnessIntersectionInsufficient
        );
    }

    fn typed_id(digest: Vec<u8>) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest,
        }
    }

    #[test]
    fn constructed_proposal_digest_is_canonical_and_excludes_the_digest_field() {
        let fields = ProposalRecordFields {
            change_id: id48(0x11),
            parent_ids: vec![id48(0x21)],
            paths: vec![b"docs/proof.txt".to_vec()],
            input_object_ids: vec![id48(0x31)],
            output_object_ids: vec![id48(0x41)],
            intent_digest: id48(0x51),
            agent_run_id: vec![7; 16],
            delegation_id: id48(0x61),
            proposal_digest: vec![0; 48],
        };
        let unsigned = proposal_record(fields.clone()).unwrap();
        let digest = proposal_digest(&unsigned).unwrap();
        assert_ne!(digest, [0; 48]);
        let mut signed_fields = fields;
        signed_fields.proposal_digest = digest.to_vec();
        let signed = proposal_record(signed_fields).unwrap();
        assert_eq!(proposal_digest(&signed).unwrap(), digest);

        let mut reordered = signed.clone();
        reordered.fields.reverse();
        assert!(proposal_digest(&reordered).is_err());
    }

    #[test]
    fn constructed_repository_record_uses_the_closed_field_schema() {
        let record = repository_record(RepositoryRecordFields {
            authority_domain: vec![1; 16],
            repository_id: vec![2; 16],
            authority_journal_id: vec![3; 16],
            target_log_id: vec![4; 16],
            previous_revision: id48(0x11),
            previous_view: id48(0x12),
            previous_tree: id48(0x13),
            previous_log_position: 41,
            git_present: false,
            git_object_format: Vec::new(),
            git_branch: Vec::new(),
            git_head: Vec::new(),
            git_mapping_record: Vec::new(),
            git_ordinal_revision: Vec::new(),
            git_conversion: Vec::new(),
        })
        .unwrap();
        assert_eq!(record.kind, RecordKind::Repository);
        assert_eq!(record.fields.len(), REPOSITORY_FIELDS.len());
    }

    #[test]
    fn constructed_integration_digest_is_canonical_and_excludes_the_digest_field() {
        let fields = IntegrationRecordFields {
            merge_engine_id: MERGE_ENGINE_ID.to_vec(),
            merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
            maximal_bases: vec![id48(0x21)],
            base_tree: id48(0x31),
            main_tree: id48(0x32),
            source_tree: id48(0x33),
            conflict_set: Vec::new(),
            integrated_tree: id48(0x34),
            integrated_result_id: id48(0x35),
            integration_digest: vec![0; 48],
        };
        let unsigned = integration_record(fields.clone()).unwrap();
        let digest = integration_digest(&unsigned).unwrap();
        assert_ne!(digest, [0; 48]);
        let mut signed_fields = fields;
        signed_fields.integration_digest = digest.to_vec();
        let signed = integration_record(signed_fields).unwrap();
        assert_eq!(integration_digest(&signed).unwrap(), digest);

        let mut reordered = signed.clone();
        reordered.fields.reverse();
        assert!(integration_digest(&reordered).is_err());
    }

    fn integration_mode_tag(mode: TreeObjectMode) -> u8 {
        match mode {
            TreeObjectMode::Blob => 1,
            TreeObjectMode::Executable => 2,
            TreeObjectMode::Symlink => 3,
            TreeObjectMode::GitLink => 4,
            TreeObjectMode::Directory => 5,
        }
    }

    fn push_test_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    fn canonical_test_input_tree(tree: &TreeSnapshot) -> Vec<u8> {
        let mut out = b"integration-test-input-tree".to_vec();
        for (path, entry) in tree.entries() {
            push_test_bytes(&mut out, path);
            out.push(integration_mode_tag(entry.mode));
            push_test_bytes(&mut out, &entry.object_digest);
            push_test_bytes(&mut out, &entry.bytes);
        }
        out
    }

    fn canonical_test_merged_tree(tree: &MergedTree) -> Vec<u8> {
        let mut out = b"integration-test-merged-tree".to_vec();
        for (path, entry) in tree.entries() {
            push_test_bytes(&mut out, path);
            out.push(integration_mode_tag(entry.mode));
            push_test_bytes(&mut out, &entry.bytes);
        }
        out
    }

    struct TestIntegrationTreeHash;

    impl IntegrationTreeHash for TestIntegrationTreeHash {
        fn input_tree_digest(&self, tree: &TreeSnapshot) -> Vec<u8> {
            sha384(&canonical_test_input_tree(tree)).to_vec()
        }

        fn merged_tree_digest(&self, tree: &MergedTree) -> Vec<u8> {
            sha384(&canonical_test_merged_tree(tree)).to_vec()
        }
    }

    fn integration_blob(seed: u8, bytes: &[u8]) -> TreeEntry {
        TreeEntry::new(TreeObjectMode::Blob, vec![seed; 48], bytes.to_vec()).unwrap()
    }

    fn integration_snapshot(entries: Vec<(&[u8], TreeEntry)>) -> TreeSnapshot {
        TreeSnapshot::new(
            entries
                .into_iter()
                .map(|(path, entry)| (path.to_vec(), entry))
                .collect(),
        )
        .unwrap()
    }

    fn integration_policy() -> crate::policy::Policy {
        crate::policy::Policy {
            domain: [9; 16],
            repo: Some([8; 16]),
            epoch: 1,
            previous: vec![0; 48],
            proposer_account: [1; 16],
            proposer_key: [2; 48],
            update_threshold: 1,
            voters: Vec::new(),
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1,
            rules: vec![crate::policy::Rule::Merge {
                pattern: b"**".to_vec(),
                mode: 1,
            }],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn integration_capture_input<'a>(
        bases: &'a [BaseSnapshot],
        main: &'a TreeSnapshot,
        source: &'a TreeSnapshot,
        policy: &'a crate::policy::Policy,
        recomputed_bases: &'a [Vec<u8>],
        integrated_result_id: &'a [u8],
        tree_hash: &'a TestIntegrationTreeHash,
        engine_version: u32,
    ) -> IntegrationCaptureInput<'a> {
        IntegrationCaptureInput {
            merge: MergeInput {
                bases,
                main,
                source,
                policy,
                engine_version,
                limits: MergeLimits::interface_default(),
            },
            recomputed_bases,
            integrated_result_id,
            tree_hash,
            conflict_context: IntegrationConflictContext {
                ctx: Ctx {
                    domain: [9; 16],
                    journal: [10; 16],
                    repo: Some([8; 16]),
                    target_log: [11; 16],
                    policy_epoch: policy.epoch,
                },
                main_entry: id48(0x71),
                source_entry: id48(0x72),
            },
        }
    }

    #[test]
    fn capture_integration_replays_merge_and_binds_exact_evidence() {
        let policy = integration_policy();
        let base_tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
        let main_tree = base_tree.clone();
        let source_tree =
            integration_snapshot(vec![(b"a.txt", integration_blob(2, b"base\nsource\n"))]);
        let base_id = id48(0x61);
        let bases = vec![BaseSnapshot {
            entry_id: base_id.clone(),
            tree: base_tree,
        }];
        let recomputed = vec![base_id.clone()];
        let result_id = id48(0x62);
        let hasher = TestIntegrationTreeHash;

        let captured = capture_integration(integration_capture_input(
            &bases,
            &main_tree,
            &source_tree,
            &policy,
            &recomputed,
            &result_id,
            &hasher,
            MERGE_ENGINE_VERSION,
        ))
        .unwrap();

        assert_eq!(captured.record.kind, RecordKind::Integration);
        assert_eq!(captured.record.bytes(1), Some(MERGE_ENGINE_ID));
        assert_eq!(
            captured.record.uint(2),
            Some(u64::from(MERGE_ENGINE_VERSION))
        );
        assert_eq!(captured.record.bytes_list(3), Some(recomputed.as_slice()));
        assert_eq!(captured.record.bytes_list(7), Some(&[][..]));
        assert_eq!(captured.maximal_bases, recomputed);
        assert_eq!(captured.base_tree, captured.main_tree);
        assert_ne!(captured.source_tree, captured.integrated_tree);
        assert_eq!(captured.integrated_result_id, result_id);
        assert_eq!(
            &integration_digest(&captured.record).unwrap()[..],
            captured.record.bytes(I_DIGEST).unwrap()
        );
        let MergeOutcome::Merged(tree) = &captured.outcome else {
            panic!("expected merged outcome");
        };
        assert_eq!(
            tree.get(b"a.txt").unwrap().bytes,
            b"base\nsource\n".to_vec()
        );

        let evaluation = captured.evaluation();
        assert_eq!(evaluation.maximal_bases, captured.maximal_bases);
        assert_eq!(evaluation.integrated_tree, captured.integrated_tree);
        assert!(matches!(evaluation.outcome, MergeOutcome::Merged(_)));
    }

    #[test]
    fn capture_integration_refuses_conflict_before_any_accepted_record() {
        let policy = integration_policy();
        let base_tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
        let main_tree = integration_snapshot(vec![(b"a.txt", integration_blob(2, b"main\n"))]);
        let source_tree = integration_snapshot(vec![(b"a.txt", integration_blob(3, b"source\n"))]);
        let base_id = id48(0x63);
        let bases = vec![BaseSnapshot {
            entry_id: base_id.clone(),
            tree: base_tree,
        }];
        let recomputed = vec![base_id];
        let result_id = id48(0x64);
        let hasher = TestIntegrationTreeHash;

        let error = capture_integration(integration_capture_input(
            &bases,
            &main_tree,
            &source_tree,
            &policy,
            &recomputed,
            &result_id,
            &hasher,
            MERGE_ENGINE_VERSION,
        ))
        .unwrap_err();
        assert_eq!(error.refusal.code, RefusalCode::PccMergeConflict);
        assert_eq!(error.refusal.field, "integration.conflictSet");
        assert_eq!(error.conflict_set.len(), 1);
        let conflict = MergeConflictObject::decode(&error.conflict_set[0]).unwrap();
        assert_eq!(conflict.path, b"a.txt".to_vec());
        assert_eq!(conflict.bases.len(), 1);
        assert_eq!(conflict.terms.len(), 3);
    }

    #[test]
    fn integration_facts_distinguish_true_and_mutated_conflict_evidence() {
        let policy = integration_policy();
        let base_tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
        let main_tree = integration_snapshot(vec![(b"a.txt", integration_blob(2, b"main\n"))]);
        let source_tree = integration_snapshot(vec![(b"a.txt", integration_blob(3, b"source\n"))]);
        let base_id = id48(0x73);
        let bases = vec![BaseSnapshot {
            entry_id: base_id.clone(),
            tree: base_tree,
        }];
        let recomputed = vec![base_id];
        let result_id = id48(0x74);
        let hasher = TestIntegrationTreeHash;
        let capture_input = integration_capture_input(
            &bases,
            &main_tree,
            &source_tree,
            &policy,
            &recomputed,
            &result_id,
            &hasher,
            MERGE_ENGINE_VERSION,
        );
        let capture_error = capture_integration(capture_input.clone()).unwrap_err();
        let outcome = merge_base_set(capture_input.merge).unwrap();
        assert!(matches!(outcome, MergeOutcome::Conflict(_)));

        let mut envelope = positive_envelope();
        let facts =
            |envelope: &ProofEnvelope, conflict_set: Vec<Vec<u8>>| PccIntegrationEvaluation {
                engine_id: MERGE_ENGINE_ID.to_vec(),
                engine_version: u64::from(MERGE_ENGINE_VERSION),
                maximal_bases: record_field(envelope, RecordKind::Integration)
                    .unwrap()
                    .bytes_list(3)
                    .unwrap()
                    .to_vec(),
                base_tree: record_bytes(envelope, RecordKind::Integration, I_BASE_TREE),
                main_tree: record_bytes(envelope, RecordKind::Integration, 5),
                source_tree: record_bytes(envelope, RecordKind::Integration, 6),
                conflict_set,
                integrated_tree: record_bytes(envelope, RecordKind::Integration, I_INTEGRATED_TREE),
                integrated_result_id: record_bytes(
                    envelope,
                    RecordKind::Integration,
                    I_INTEGRATED_RESULT_ID,
                ),
                outcome: &outcome,
            };

        replace_list(
            &mut envelope,
            RecordKind::Integration,
            7,
            vec![b"mutated-conflict".to_vec()],
        );
        let error = check_integration_facts(
            &envelope,
            &facts(&envelope, capture_error.conflict_set.clone()),
        )
        .unwrap_err();
        assert_eq!(error.code, RefusalCode::PccIntegrationMismatch);
        assert_eq!(error.field, "integration.conflictSet");

        replace_list(
            &mut envelope,
            RecordKind::Integration,
            7,
            capture_error.conflict_set.clone(),
        );
        let error =
            check_integration_facts(&envelope, &facts(&envelope, capture_error.conflict_set))
                .unwrap_err();
        assert_eq!(error.code, RefusalCode::PccMergeConflict);
        assert_eq!(error.field, "integration.conflictSet");
    }

    #[test]
    fn capture_integration_refuses_stale_or_ambiguous_base_evidence() {
        let policy = integration_policy();
        let tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
        let base_id = id48(0x65);
        let bases = vec![BaseSnapshot {
            entry_id: base_id,
            tree: tree.clone(),
        }];
        let stale = vec![id48(0x66)];
        let result_id = id48(0x67);
        let hasher = TestIntegrationTreeHash;

        let error = capture_integration(integration_capture_input(
            &bases,
            &tree,
            &tree,
            &policy,
            &stale,
            &result_id,
            &hasher,
            MERGE_ENGINE_VERSION,
        ))
        .unwrap_err();
        assert_eq!(error.refusal.code, RefusalCode::PccMergeBaseAmbiguous);

        let empty: Vec<Vec<u8>> = Vec::new();
        let error = capture_integration(integration_capture_input(
            &[],
            &tree,
            &tree,
            &policy,
            &empty,
            &result_id,
            &hasher,
            MERGE_ENGINE_VERSION,
        ))
        .unwrap_err();
        assert_eq!(error.refusal.code, RefusalCode::PccMergeBaseAmbiguous);
    }

    #[test]
    fn capture_integration_refuses_an_engine_version_mismatch() {
        let policy = integration_policy();
        let tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
        let base_id = id48(0x68);
        let bases = vec![BaseSnapshot {
            entry_id: base_id.clone(),
            tree: tree.clone(),
        }];
        let recomputed = vec![base_id];
        let result_id = id48(0x69);
        let hasher = TestIntegrationTreeHash;

        let error = capture_integration(integration_capture_input(
            &bases,
            &tree,
            &tree,
            &policy,
            &recomputed,
            &result_id,
            &hasher,
            MERGE_ENGINE_VERSION + 1,
        ))
        .unwrap_err();
        assert_eq!(error.refusal.code, RefusalCode::PccMergeEngineMismatch);
    }

    #[test]
    fn integration_facts_reject_a_colluding_wrong_engine_identity() {
        let mut envelope = positive_envelope();
        replace_bytes(
            &mut envelope,
            RecordKind::Integration,
            1,
            b"wrong-engine".to_vec(),
        );
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let facts = PccIntegrationEvaluation {
            engine_id: b"wrong-engine".to_vec(),
            engine_version: u64::from(MERGE_ENGINE_VERSION),
            maximal_bases: record_field(&envelope, RecordKind::Integration)
                .unwrap()
                .bytes_list(3)
                .unwrap()
                .to_vec(),
            base_tree: record_bytes(&envelope, RecordKind::Integration, I_BASE_TREE),
            main_tree: record_bytes(&envelope, RecordKind::Integration, 5),
            source_tree: record_bytes(&envelope, RecordKind::Integration, 6),
            conflict_set: Vec::new(),
            integrated_tree: record_bytes(&envelope, RecordKind::Integration, I_INTEGRATED_TREE),
            integrated_result_id: record_bytes(
                &envelope,
                RecordKind::Integration,
                I_INTEGRATED_RESULT_ID,
            ),
            outcome: &outcome,
        };
        let error = check_integration_facts(&envelope, &facts).unwrap_err();
        assert_eq!(error.code, RefusalCode::PccMergeEngineMismatch);
    }

    #[test]
    fn integration_facts_classify_stale_base_evidence_as_ambiguous() {
        let envelope = positive_envelope();
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let facts = PccIntegrationEvaluation {
            engine_id: MERGE_ENGINE_ID.to_vec(),
            engine_version: u64::from(MERGE_ENGINE_VERSION),
            maximal_bases: vec![id48(0x70)],
            base_tree: record_bytes(&envelope, RecordKind::Integration, I_BASE_TREE),
            main_tree: record_bytes(&envelope, RecordKind::Integration, 5),
            source_tree: record_bytes(&envelope, RecordKind::Integration, 6),
            conflict_set: Vec::new(),
            integrated_tree: record_bytes(&envelope, RecordKind::Integration, I_INTEGRATED_TREE),
            integrated_result_id: record_bytes(
                &envelope,
                RecordKind::Integration,
                I_INTEGRATED_RESULT_ID,
            ),
            outcome: &outcome,
        };
        let error = check_integration_facts(&envelope, &facts).unwrap_err();
        assert_eq!(error.code, RefusalCode::PccMergeBaseAmbiguous);
    }

    #[test]
    fn storage_durable_acceptance_record_digest_is_canonical() {
        let fields = DurabilityRecordFields {
            operation_id: id48(0x21),
            operation_position: 184,
            object_ids: vec![vec![0x31; 48], vec![0x32; 48]],
            append_operation_id: id48(0x21),
            append_journal_sequence: 184,
            append_reread: id48(0x41),
            append_status: b"durable".to_vec(),
            generation_writer: id48(0x51),
            generation: 9,
            fence: 9,
            compared: true,
            data_sync: true,
            directory_sync: true,
            staged_reread: id48(0x61),
            published_reread: id48(0x62),
            durability_digest: vec![0; 48],
        };
        let unsigned = durability_record(fields.clone()).unwrap();
        assert_eq!(unsigned.kind, RecordKind::Durability);
        assert_eq!(unsigned.fields.len(), DURABILITY_FIELDS.len());
        let digest = durability_digest(&unsigned).unwrap();
        assert_ne!(digest, [0; 48]);

        let mut signed_fields = fields;
        signed_fields.durability_digest = digest.to_vec();
        let signed = durability_record(signed_fields).unwrap();
        assert_eq!(durability_digest(&signed).unwrap(), digest);

        let facts = PccDurabilityFacts {
            outcome: PccDurabilityOutcome::Durable,
            operation_id: id48(0x21),
            operation_position: 184,
            object_ids: vec![vec![0x31; 48], vec![0x32; 48]],
            append_operation_id: id48(0x21),
            append_journal_sequence: 184,
            append_reread: id48(0x41),
            append_status: b"durable".to_vec(),
            generation_writer: id48(0x51),
            generation: 9,
            fence: 9,
            compared: true,
            data_sync: true,
            directory_sync: true,
            staged_reread: id48(0x61),
            published_reread: id48(0x62),
        };
        let from_facts =
            durability_record(DurabilityRecordFields::from_facts(&facts, digest.to_vec())).unwrap();
        assert_eq!(from_facts, signed);

        let mut reordered = signed.clone();
        reordered.fields.reverse();
        assert!(durability_digest(&reordered).is_err());
    }

    #[test]
    fn git_publication_record_digest_is_canonical() {
        let facts = PccPublicationFacts {
            outcome: PccPublicationOutcome::Published,
            kind: b"git-colocation".to_vec(),
            target_ref: b"refs/heads/main".to_vec(),
            before_git_head: patterned(0x21, 32),
            after_git_commit: patterned(0x22, 32),
            git_tree: patterned(0x23, 32),
            ordinal_head: id48(0x31),
            mapping_record: id48(0x32),
            publication_receipt: patterned(0x33, 96),
            publication_reread: true,
            publication_status: b"published".to_vec(),
            witness_required: false,
            strict_witness_required: false,
            witness_results: Vec::new(),
            witness_intake_reconciliation_evidence: Vec::new(),
            witness_intake_reconciliation: None,
        };
        let unsigned =
            publication_record(PublicationRecordFields::from_facts(&facts, vec![0; 48])).unwrap();
        assert_eq!(unsigned.kind, RecordKind::Publication);
        assert_eq!(unsigned.fields.len(), PUBLICATION_FIELDS.len());
        let digest = publication_digest(&unsigned).unwrap();
        assert_ne!(digest, [0; 48]);

        let signed =
            publication_record(PublicationRecordFields::from_facts(&facts, digest.to_vec()))
                .unwrap();
        assert_eq!(publication_digest(&signed).unwrap(), digest);
        assert_eq!(signed.bytes(2), Some(b"refs/heads/main".as_slice()));
        assert_eq!(
            signed.bytes(PUB_MAPPING_RECORD),
            Some(id48(0x32).as_slice())
        );
        assert_eq!(signed.bytes(8), Some(patterned(0x33, 96).as_slice()));

        let mut reordered = signed.clone();
        reordered.fields.reverse();
        assert!(publication_digest(&reordered).is_err());
    }

    fn capsule_parts(
        domain: &[u8],
        repo: &[u8],
        subject: &[u8],
        result: &[u8],
        empty_section: Option<u64>,
    ) -> (Vec<u8>, Vec<u8>, Digest384) {
        let mut manifest = Vec::new();
        put_u64(&mut manifest, 1);
        put_b(&mut manifest, domain).unwrap();
        put_b(&mut manifest, repo).unwrap();
        put_id(&mut manifest, &typed_id(subject.to_vec())).unwrap();
        put_id(&mut manifest, &typed_id(result.to_vec())).unwrap();
        put_u64(&mut manifest, 41);
        put_u64(&mut manifest, 6);
        put_n(&mut manifest, 1).unwrap();
        put_id(&mut manifest, &typed_id(id48(0x61))).unwrap();
        put_n(&mut manifest, 1).unwrap();
        put_id(&mut manifest, &typed_id(id48(0x62))).unwrap();
        let manifest_hash = sha384(&manifest);

        let mut capsule = Vec::new();
        capsule.extend_from_slice(crate::capsule::TAG);
        put_u64(&mut capsule, crate::capsule::KIND_PROVENANCE_RECEIPT);
        put_b(&mut capsule, &manifest).unwrap();
        put_b(&mut capsule, &manifest_hash).unwrap();
        put_n(&mut capsule, crate::capsule::SECTION_COUNT).unwrap();
        for section in 1..=crate::capsule::SECTION_COUNT {
            let kind = u64::try_from(section).unwrap();
            put_u64(&mut capsule, kind);
            let mut body = Vec::new();
            if empty_section != Some(kind) {
                put_n(&mut body, 1).unwrap();
                let item = patterned(kind as u8, 24);
                put_b(&mut body, &item).unwrap();
            } else {
                put_n(&mut body, 0).unwrap();
            }
            put_b(&mut capsule, &body).unwrap();
        }
        (capsule, manifest, manifest_hash)
    }

    fn replace_bytes(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: Vec<u8>) {
        let record = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == kind)
            .unwrap();
        let field = record
            .fields
            .iter_mut()
            .find(|field| field.id == id)
            .unwrap();
        field.value = PccValue::Bytes(value);
    }

    fn replace_bool(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: bool) {
        let record = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == kind)
            .unwrap();
        let field = record
            .fields
            .iter_mut()
            .find(|field| field.id == id)
            .unwrap();
        field.value = PccValue::Bool(value);
    }

    fn replace_list(envelope: &mut ProofEnvelope, kind: RecordKind, id: u64, value: Vec<Vec<u8>>) {
        let record = envelope
            .records
            .iter_mut()
            .find(|record| record.kind == kind)
            .unwrap();
        let field = record
            .fields
            .iter_mut()
            .find(|field| field.id == id)
            .unwrap();
        field.value = PccValue::BytesList(value);
    }

    fn record_bytes(envelope: &ProofEnvelope, kind: RecordKind, id: u64) -> Vec<u8> {
        record_field(envelope, kind)
            .unwrap()
            .bytes(id)
            .unwrap()
            .to_vec()
    }

    fn refresh_record_digest(
        envelope: &mut ProofEnvelope,
        kind: RecordKind,
        digest_field: u64,
        domain: DigestDomain,
    ) {
        let _ = domain;
        let digest = compute_evidence_digest(envelope, kind).unwrap();
        replace_bytes(envelope, kind, digest_field, digest.to_vec());
    }

    fn refresh_fixture_digests(envelope: &mut ProofEnvelope) {
        refresh_record_digest(
            envelope,
            RecordKind::Proposal,
            P_DIGEST,
            DigestDomain::Proposal,
        );
        refresh_record_digest(
            envelope,
            RecordKind::Policy,
            POLICY_DIGEST,
            DigestDomain::Policy,
        );

        let repository = record_bytes(envelope, RecordKind::Header, H_REPOSITORY_ID);
        let warrant_id = record_bytes(envelope, RecordKind::Warrant, W_ID);
        let proposal_digest = record_bytes(envelope, RecordKind::Proposal, P_DIGEST);
        let use_key = use_key(&repository, &warrant_id, &proposal_digest);
        replace_bytes(envelope, RecordKind::Warrant, W_USE_KEY, use_key.to_vec());
        let policy_digest = record_bytes(envelope, RecordKind::Policy, POLICY_DIGEST);
        replace_bytes(
            envelope,
            RecordKind::Warrant,
            W_POLICY_DIGEST,
            policy_digest.clone(),
        );
        replace_bytes(
            envelope,
            RecordKind::Warrant,
            W_PROPOSAL_DIGEST,
            proposal_digest,
        );

        refresh_record_digest(
            envelope,
            RecordKind::Warrant,
            W_DIGEST,
            DigestDomain::Warrant,
        );
        refresh_record_digest(
            envelope,
            RecordKind::Authorization,
            A_DIGEST,
            DigestDomain::Authorization,
        );
        refresh_record_digest(
            envelope,
            RecordKind::Integration,
            I_DIGEST,
            DigestDomain::Integration,
        );
        refresh_record_digest(
            envelope,
            RecordKind::Durability,
            D_DIGEST,
            DigestDomain::Durability,
        );
        refresh_record_digest(
            envelope,
            RecordKind::Publication,
            PUB_DIGEST,
            DigestDomain::Publication,
        );
        let capsule_bytes = record_bytes(envelope, RecordKind::Capsule, C_BYTES);
        let capsule_digest = sha384(&capsule_bytes);
        replace_bytes(
            envelope,
            RecordKind::Capsule,
            C_CAPSULE_DIGEST,
            capsule_digest.to_vec(),
        );

        let provisional = encode(envelope).unwrap();
        let envelope_digest = decode(&provisional).unwrap().transport_digest;
        let digests = [
            (6, envelope_digest.to_vec()),
            (7, record_bytes(envelope, RecordKind::Proposal, P_DIGEST)),
            (8, policy_digest),
            (9, record_bytes(envelope, RecordKind::Warrant, W_DIGEST)),
            (
                10,
                record_bytes(envelope, RecordKind::Authorization, A_DIGEST),
            ),
            (
                11,
                record_bytes(envelope, RecordKind::Integration, I_DIGEST),
            ),
            (12, record_bytes(envelope, RecordKind::Durability, D_DIGEST)),
            (
                13,
                record_bytes(envelope, RecordKind::Publication, PUB_DIGEST),
            ),
            (
                14,
                record_bytes(envelope, RecordKind::Capsule, C_CAPSULE_DIGEST),
            ),
        ];
        for (field, digest) in digests {
            replace_bytes(envelope, RecordKind::Result, field, digest);
        }
    }

    fn positive_envelope() -> ProofEnvelope {
        let domain = patterned(0x11, 16);
        let repository = patterned(0x12, 16);
        let journal = patterned(0x13, 16);
        let target_log = patterned(0x14, 16);
        let previous_revision = id48(0x21);
        let previous_view = id48(0x22);
        let previous_tree = id48(0x23);
        let git_head = patterned(0x24, 32);
        let mapping = id48(0x25);
        let change_id = id48(0x31);
        let integrated_tree = id48(0x32);
        let run_id = patterned(0x33, 16);
        let delegation = id48(0x34);
        let input_object = id48(0x35);
        let paths = vec![b"docs/agent-note.md".to_vec(), b"src/main.rs".to_vec()];
        let (capsule_bytes, manifest_bytes, manifest_hash) =
            capsule_parts(&domain, &repository, &change_id, &integrated_tree, None);

        let mut envelope = ProofEnvelope {
            version: ProofVersion::V1,
            transport_digest: [0; 48],
            records: vec![
                ProofRecord {
                    kind: RecordKind::Header,
                    fields: vec![
                        bytes(H_SCHEMA, CHANGE_PROOF_SCHEMA),
                        bytes(2, id48(0x40)),
                        bytes(H_REPOSITORY_ID, repository.clone()),
                        uint(H_FORMAT, 1),
                        bytes(H_HASH_ALGORITHM, b"sha384"),
                        bytes(H_PROFILE, STRICT_PROFILE),
                        uint(7, 150),
                        bytes(8, b"m5-test-producer"),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Repository,
                    fields: vec![
                        bytes(1, domain.clone()),
                        bytes(R_REPOSITORY_ID, repository.clone()),
                        bytes(3, journal),
                        bytes(4, target_log),
                        bytes(R_PREVIOUS_REVISION, previous_revision.clone()),
                        bytes(6, previous_view),
                        bytes(R_PREVIOUS_TREE, previous_tree.clone()),
                        uint(8, 184),
                        boolean(R_GIT_PRESENT, true),
                        bytes(10, b"sha256"),
                        bytes(11, b"refs/heads/main"),
                        bytes(12, git_head.clone()),
                        bytes(R_GIT_MAPPING, mapping.clone()),
                        bytes(R_GIT_ORDINAL_REVISION, previous_revision.clone()),
                        bytes(15, b"lossless"),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Proposal,
                    fields: vec![
                        bytes(P_CHANGE_ID, change_id.clone()),
                        list(2, vec![id48(0x41)]),
                        list(P_PATHS, paths.clone()),
                        list(P_INPUT_OBJECTS, vec![input_object.clone()]),
                        list(P_OUTPUT_OBJECTS, vec![integrated_tree.clone()]),
                        bytes(6, id48(0x42)),
                        bytes(P_AGENT_RUN_ID, run_id.clone()),
                        bytes(P_DELEGATION_ID, delegation.clone()),
                        bytes(P_DIGEST, vec![0; 48]),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Policy,
                    fields: vec![
                        bytes(1, id48(0x43)),
                        uint(POLICY_EPOCH, 7),
                        uint(3, 2),
                        bytes(POLICY_BYTES, b"policy:land-agent"),
                        bytes(5, Vec::new()),
                        list(6, vec![b"rule:allow".to_vec()]),
                        bytes(POLICY_DIGEST, vec![0; 48]),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Warrant,
                    fields: vec![
                        boolean(W_PRESENT, true),
                        bytes(W_SCHEMA, AGENT_CHANGE_WARRANT_SCHEMA),
                        bytes(W_ID, id48(0x44)),
                        bytes(4, patterned(0x45, 24)),
                        bytes(W_REPOSITORY_ID, repository.clone()),
                        bytes(6, b"refs/heads/main"),
                        bytes(W_RUN_ID, run_id.clone()),
                        bytes(W_DELEGATION_ID, delegation.clone()),
                        bytes(9, id48(0x46)),
                        bytes(10, id48(0x47)),
                        bytes(W_ACTION, b"Land"),
                        uint(12, 1),
                        list(W_PATHS, paths.clone()),
                        bytes(W_PREVIOUS_REVISION, previous_revision.clone()),
                        bytes(W_PREVIOUS_TREE, previous_tree.clone()),
                        bytes(W_PROPOSAL_DIGEST, vec![0; 48]),
                        bytes(W_POLICY_DIGEST, vec![0; 48]),
                        uint(W_POLICY_EPOCH, 7),
                        uint(W_NOT_BEFORE, 100),
                        uint(W_EXPIRY, 200),
                        uint(21, 300),
                        bytes(W_USE_KEY, vec![0; 48]),
                        bytes(23, patterned(0x48, 96)),
                        bytes(24, patterned(0x49, 96)),
                        bytes(W_DIGEST, vec![0; 48]),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Authorization,
                    fields: vec![
                        bytes(1, patterned(0x4a, 96)),
                        bytes(A_ACTION_TYPE, b"Land"),
                        uint(3, 1),
                        bytes(4, id48(0x46)),
                        bytes(A_AGENT_RUN_ID, run_id),
                        bytes(A_DELEGATION_ID, delegation.clone()),
                        list(7, paths.clone()),
                        list(8, vec![input_object.clone()]),
                        list(9, vec![integrated_tree.clone()]),
                        bytes(10, id48(0x46)),
                        bytes(11, b"ML-DSA-87"),
                        bytes(12, patterned(0x4c, 96)),
                        bytes(A_DELEGATION_BYTES, patterned(0x4d, 80)),
                        bytes(A_DECISION, b"allow"),
                        list(15, Vec::new()),
                        bytes(A_DIGEST, vec![0; 48]),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Integration,
                    fields: vec![
                        bytes(1, MERGE_ENGINE_ID),
                        uint(2, 1),
                        list(3, vec![id48(0x4e)]),
                        bytes(I_BASE_TREE, previous_tree.clone()),
                        bytes(5, previous_tree),
                        bytes(6, id48(0x50)),
                        list(7, Vec::new()),
                        bytes(I_INTEGRATED_TREE, integrated_tree.clone()),
                        bytes(I_INTEGRATED_RESULT_ID, change_id.clone()),
                        bytes(I_DIGEST, vec![0; 48]),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Durability,
                    fields: vec![
                        bytes(D_OPERATION_ID, id48(0x51)),
                        uint(2, 184),
                        list(3, vec![integrated_tree.clone()]),
                        bytes(D_APPEND_OPERATION_ID, id48(0x51)),
                        uint(5, 184),
                        bytes(6, id48(0x52)),
                        bytes(7, b"durable"),
                        bytes(8, id48(0x53)),
                        uint(9, 7),
                        uint(10, 7),
                        boolean(11, true),
                        boolean(12, true),
                        boolean(13, true),
                        bytes(14, id48(0x54)),
                        bytes(15, id48(0x54)),
                        bytes(D_DIGEST, vec![0; 48]),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Publication,
                    fields: vec![
                        bytes(1, b"git-colocation"),
                        bytes(2, b"refs/heads/main"),
                        bytes(3, git_head),
                        bytes(4, patterned(0x55, 32)),
                        bytes(5, patterned(0x56, 32)),
                        bytes(PUB_ORDINAL_HEAD, change_id),
                        bytes(PUB_MAPPING_RECORD, mapping),
                        bytes(8, patterned(0x57, 64)),
                        boolean(9, true),
                        bytes(10, b"published"),
                        boolean(11, false),
                        boolean(12, false),
                        list(13, vec![patterned(0x58, 32)]),
                        bytes(PUB_DIGEST, vec![0; 48]),
                        bytes(15, Vec::new()),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Capsule,
                    fields: vec![
                        uint(C_KIND, crate::capsule::KIND_PROVENANCE_RECEIPT),
                        bytes(2, manifest_bytes),
                        bytes(3, manifest_hash.to_vec()),
                        bytes(C_BYTES, capsule_bytes),
                        bytes(C_CAPSULE_DIGEST, vec![0; 48]),
                        bytes(C_REQUESTED_PROFILE, STRICT_PROFILE),
                    ],
                },
                ProofRecord {
                    kind: RecordKind::Result,
                    fields: vec![
                        boolean(1, true),
                        bytes(2, b"OK"),
                        bytes(3, Vec::new()),
                        list(4, Vec::new()),
                        bytes(5, b"orthogonal-status-projection"),
                        bytes(6, vec![0; 48]),
                        bytes(7, vec![0; 48]),
                        bytes(8, vec![0; 48]),
                        bytes(9, vec![0; 48]),
                        bytes(10, vec![0; 48]),
                        bytes(11, vec![0; 48]),
                        bytes(12, vec![0; 48]),
                        bytes(13, vec![0; 48]),
                        bytes(14, vec![0; 48]),
                    ],
                },
            ],
        };
        refresh_fixture_digests(&mut envelope);
        envelope
    }

    pub(crate) fn positive_bytes() -> Vec<u8> {
        encode(&positive_envelope()).unwrap()
    }

    pub(crate) fn positive_durable_acceptance(
    ) -> crate::durable_acceptance::CapturedDurableAcceptance {
        let envelope = positive_envelope();
        let record = envelope.record(RecordKind::Durability).unwrap().clone();
        let facts = PccDurabilityFacts {
            outcome: PccDurabilityOutcome::Durable,
            operation_id: record.bytes(1).unwrap().to_vec(),
            operation_position: record.uint(2).unwrap(),
            object_ids: record.bytes_list(3).unwrap().to_vec(),
            append_operation_id: record.bytes(4).unwrap().to_vec(),
            append_journal_sequence: record.uint(5).unwrap(),
            append_reread: record.bytes(6).unwrap().to_vec(),
            append_status: record.bytes(7).unwrap().to_vec(),
            generation_writer: record.bytes(8).unwrap().to_vec(),
            generation: record.uint(9).unwrap(),
            fence: record.uint(10).unwrap(),
            compared: record.bool(11).unwrap(),
            data_sync: record.bool(12).unwrap(),
            directory_sync: record.bool(13).unwrap(),
            staged_reread: record.bytes(14).unwrap().to_vec(),
            published_reread: record.bytes(15).unwrap().to_vec(),
        };
        crate::durable_acceptance::CapturedDurableAcceptance { record, facts }
    }

    fn encode_unvalidated(records: &[ProofRecord]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(CHANGE_PROOF_TAG);
        put_n(&mut out, records.len()).unwrap();
        let mut digest = [0; 48];
        for record in records {
            let body = encode_record_body(record).unwrap();
            put_b(&mut out, &body).unwrap();
            if record.kind == RecordKind::Capsule {
                digest = sha384(&out);
            }
        }
        put_b(&mut out, &digest).unwrap();
        out
    }

    fn mutated_bytes(kind: RecordKind, id: u64, value: Vec<u8>) -> Vec<u8> {
        let mut envelope = positive_envelope();
        replace_bytes(&mut envelope, kind, id, value);
        encode(&envelope).unwrap()
    }

    fn refusal(bytes: &[u8]) -> PccRefusal {
        match evaluate(bytes) {
            ProofVerdict::Refused(error) => error,
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[derive(Debug)]
    struct PositiveM4Section {
        section: crate::proof_composition::ProofSection,
    }

    impl ValidatedProofSection for PositiveM4Section {
        fn section(&self) -> crate::proof_composition::ProofSection {
            self.section
        }

        fn subject_occurrence_present(&self, _pin: &ProofSubjectPin) -> bool {
            self.section == crate::proof_composition::ProofSection::History
        }

        fn journal_coverage(&self) -> Option<(u64, u64)> {
            (self.section == crate::proof_composition::ProofSection::History).then_some((1, 100))
        }

        fn witness_quorum(&self) -> Option<WitnessQuorumStatus> {
            (self.section == crate::proof_composition::ProofSection::NoteTime)
                .then_some(WitnessQuorumStatus::NotRequired)
        }

        fn freshness(&self) -> Option<FreshnessStatus> {
            (self.section == crate::proof_composition::ProofSection::NoteTime)
                .then_some(FreshnessStatus::Fresh)
        }

        fn time_tier(&self) -> Option<TimeTier> {
            (self.section == crate::proof_composition::ProofSection::NoteTime)
                .then_some(TimeTier::OperatorBoundedTime)
        }

        fn strict_witness(&self) -> Option<StrictWitnessStatus> {
            (self.section == crate::proof_composition::ProofSection::StrictHeads)
                .then_some(StrictWitnessStatus::NotRequired)
        }
    }

    fn positive_typed_policy(envelope: &ProofEnvelope) -> crate::policy::Policy {
        crate::policy::Policy {
            domain: fixed16(&record_bytes(envelope, RecordKind::Repository, 1)),
            repo: Some(fixed16(&record_bytes(
                envelope,
                RecordKind::Repository,
                R_REPOSITORY_ID,
            ))),
            epoch: 7,
            previous: Vec::new(),
            proposer_account: fixed16(&patterned(0x81, 16)),
            proposer_key: id48(0x82).try_into().unwrap(),
            update_threshold: 1,
            voters: Vec::new(),
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: false,
            max_requests: 1,
            request_lifetime_ms: 1,
            rules: Vec::new(),
        }
    }

    fn positive_typed_envelope() -> (ProofEnvelope, crate::policy::Policy) {
        let mut envelope = positive_envelope();
        let policy = positive_typed_policy(&envelope);
        replace_bytes(
            &mut envelope,
            RecordKind::Policy,
            POLICY_BYTES,
            policy.encode().unwrap(),
        );
        refresh_fixture_digests(&mut envelope);
        let encoded = encode(&envelope).unwrap();
        (decode(&encoded).unwrap(), policy)
    }

    fn positive_m4_sections() -> Vec<PositiveM4Section> {
        [
            crate::proof_composition::ProofSection::SubjectReplay,
            crate::proof_composition::ProofSection::NativeRolePaths,
            crate::proof_composition::ProofSection::History,
            crate::proof_composition::ProofSection::ColdTrust,
            crate::proof_composition::ProofSection::NoteTime,
            crate::proof_composition::ProofSection::PublicationRoles,
            crate::proof_composition::ProofSection::StrictHeads,
            crate::proof_composition::ProofSection::ObjectClosure,
        ]
        .into_iter()
        .map(|section| PositiveM4Section { section })
        .collect()
    }

    fn available_fixture_objects(envelope: &ProofEnvelope) -> BTreeSet<Vec<u8>> {
        let mut available = BTreeSet::new();
        for field in [P_INPUT_OBJECTS, P_OUTPUT_OBJECTS] {
            if let Some(objects) = record_field(envelope, RecordKind::Proposal)
                .ok()
                .and_then(|record| record.bytes_list(field))
            {
                available.extend(objects.iter().cloned());
            }
        }
        available
    }

    fn positive_evaluation<'a>(
        envelope: &'a ProofEnvelope,
        policy: &'a crate::policy::Policy,
        policy_decision: &'a PolicyDecision,
        sections: &'a [&'a dyn ValidatedProofSection],
        available: &'a BTreeSet<Vec<u8>>,
        warrant: &'a PccWarrantDecision,
        integration_outcome: &'a MergeOutcome,
    ) -> PccEvaluationInput<'a> {
        let maximal_bases = record_field(envelope, RecordKind::Integration)
            .unwrap()
            .bytes_list(3)
            .unwrap()
            .to_vec();
        let object_ids = record_field(envelope, RecordKind::Durability)
            .unwrap()
            .bytes_list(3)
            .unwrap()
            .to_vec();
        let witness_results = record_field(envelope, RecordKind::Publication)
            .unwrap()
            .bytes_list(13)
            .unwrap()
            .to_vec();
        let integration = PccIntegrationEvaluation {
            engine_id: record_bytes(envelope, RecordKind::Integration, 1),
            engine_version: 1,
            maximal_bases,
            base_tree: record_bytes(envelope, RecordKind::Integration, I_BASE_TREE),
            main_tree: record_bytes(envelope, RecordKind::Integration, 5),
            source_tree: record_bytes(envelope, RecordKind::Integration, 6),
            conflict_set: record_field(envelope, RecordKind::Integration)
                .unwrap()
                .bytes_list(7)
                .unwrap()
                .to_vec(),
            integrated_tree: record_bytes(envelope, RecordKind::Integration, I_INTEGRATED_TREE),
            integrated_result_id: record_bytes(
                envelope,
                RecordKind::Integration,
                I_INTEGRATED_RESULT_ID,
            ),
            outcome: integration_outcome,
        };
        PccEvaluationInput {
            envelope,
            evaluation_time: Some(150),
            available_objects: available,
            proof_sections: sections,
            composition_requirements: ProofCompositionRequirements::structural(),
            composition_observations: ProofCompositionObservations::default(),
            build_evidence: None,
            policy: Some(PccPolicyEvaluation {
                policy,
                decision: policy_decision,
                warrant_required: true,
            }),
            authorization: Some(PccAuthorizationFacts {
                action_signature_valid: true,
                delegation_valid: Some(true),
                decision_allow: true,
            }),
            integration: Some(integration),
            warrant: Some(warrant),
            durability: Some(PccDurabilityFacts {
                operation_id: record_bytes(envelope, RecordKind::Durability, D_OPERATION_ID),
                operation_position: 184,
                object_ids,
                append_operation_id: record_bytes(
                    envelope,
                    RecordKind::Durability,
                    D_APPEND_OPERATION_ID,
                ),
                append_journal_sequence: 184,
                append_reread: record_bytes(envelope, RecordKind::Durability, 6),
                append_status: record_bytes(envelope, RecordKind::Durability, 7),
                generation_writer: record_bytes(envelope, RecordKind::Durability, 8),
                generation: 7,
                fence: 7,
                compared: true,
                data_sync: true,
                directory_sync: true,
                staged_reread: record_bytes(envelope, RecordKind::Durability, 14),
                published_reread: record_bytes(envelope, RecordKind::Durability, 15),
                outcome: PccDurabilityOutcome::Durable,
            }),
            publication: Some(PccPublicationFacts {
                kind: record_bytes(envelope, RecordKind::Publication, 1),
                target_ref: record_bytes(envelope, RecordKind::Publication, 2),
                before_git_head: record_bytes(envelope, RecordKind::Publication, 3),
                after_git_commit: record_bytes(envelope, RecordKind::Publication, 4),
                git_tree: record_bytes(envelope, RecordKind::Publication, 5),
                ordinal_head: record_bytes(envelope, RecordKind::Publication, PUB_ORDINAL_HEAD),
                mapping_record: record_bytes(envelope, RecordKind::Publication, PUB_MAPPING_RECORD),
                publication_receipt: record_bytes(envelope, RecordKind::Publication, 8),
                publication_reread: true,
                publication_status: record_bytes(envelope, RecordKind::Publication, 10),
                witness_required: false,
                strict_witness_required: false,
                witness_results,
                witness_intake_reconciliation_evidence: record_bytes(
                    envelope,
                    RecordKind::Publication,
                    15,
                ),
                witness_intake_reconciliation: None,
                outcome: PccPublicationOutcome::Published,
            }),
        }
    }

    fn handoff_build_evidence(median_land_ms: u64) -> M5BuildEvidenceInput {
        let pass_bar =
            crate::m4_experiment2::evaluate_pass_bar(crate::m4_experiment2::PassBarMeasurement {
                median_land_ms_1000_writers: median_land_ms,
                bytes_per_signed_action_cap: None,
                signing_time_published: true,
                verification_time_published: true,
                tier1_additional_fetch_basis_points: 999,
                tier2_audit_entries: 30_000,
                tier2_audit_elapsed_ms: 59_999,
            });
        let hot_main_qualification = if pass_bar.all_passed {
            crate::m5_handoff::HotMainQualification::Qualified
        } else {
            crate::m5_handoff::HotMainQualification::NotQualified
        };
        M5BuildEvidenceInput {
            report: crate::m5_handoff::M5HandoffReport {
                schema: crate::m5_handoff::M5_HANDOFF_PACKET_SCHEMA,
                df07_rows: 2,
                experiment1_rows: 48,
                pass_bar,
                hot_main_qualification,
                review_topics: 3,
            },
            freeze_commit: "a".repeat(40),
            freeze_tree: "b".repeat(40),
            evidence_manifest_sha256: "c".repeat(64),
        }
    }

    #[test]
    fn composed_pcc_accepts_matching_typed_evidence() {
        let (envelope, policy) = positive_typed_envelope();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        let evaluation = evaluate_pcc(&input);
        assert!(
            matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
            "{:?}",
            evaluation.verdict
        );
        assert_eq!(evaluation.decisions.len(), 8);
        assert!(evaluation
            .decisions
            .iter()
            .all(|decision| decision.outcome == PccDecisionOutcome::Passed));
        assert_eq!(
            evaluation.verifier_status.integrity,
            IntegrityStatus::Passed
        );
    }

    #[test]
    fn composed_pcc_binds_optional_handoff_capability_without_authorizing_change() {
        let capability = handoff_build_evidence(1_000);
        assert_eq!(
            capability.performance_qualification(),
            crate::m5_handoff::HotMainQualification::NotQualified
        );
        assert!(!capability.authorizes_per_change());
        let (mut envelope, policy) = positive_typed_envelope();
        replace_bytes(
            &mut envelope,
            RecordKind::Header,
            8,
            capability.producer_build_id().into_bytes(),
        );
        let envelope = decode(&encode(&envelope).unwrap()).unwrap();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        input.build_evidence = Some(&capability);
        let evaluation = evaluate_pcc(&input);
        assert!(
            matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
            "not-qualified performance evidence must not decide per-change authorization: {:?}",
            evaluation.verdict
        );
    }

    #[test]
    fn composed_pcc_refuses_contradictory_handoff_producer_build_binding() {
        let capability = handoff_build_evidence(800);
        let (envelope, policy) = positive_typed_envelope();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        input.build_evidence = Some(&capability);
        let evaluation = evaluate_pcc(&input);
        let ProofVerdict::Refused(error) = evaluation.verdict else {
            panic!("expected producer-build binding refusal");
        };
        assert_eq!(error.code, RefusalCode::PccDigestMismatch);
        assert_eq!(error.field, "header.producerBuildId");
    }

    #[test]
    fn composed_pcc_accepts_explicit_human_warrant_absence_when_policy_permits() {
        let (mut envelope, policy) = positive_typed_envelope();
        replace_bool(&mut envelope, RecordKind::Warrant, W_PRESENT, false);
        replace_bytes(
            &mut envelope,
            RecordKind::Proposal,
            P_AGENT_RUN_ID,
            Vec::new(),
        );
        replace_bytes(
            &mut envelope,
            RecordKind::Proposal,
            P_DELEGATION_ID,
            vec![0; 48],
        );
        replace_bytes(
            &mut envelope,
            RecordKind::Authorization,
            A_AGENT_RUN_ID,
            Vec::new(),
        );
        replace_bytes(
            &mut envelope,
            RecordKind::Authorization,
            A_DELEGATION_ID,
            vec![0; 48],
        );
        replace_bytes(
            &mut envelope,
            RecordKind::Authorization,
            A_DELEGATION_BYTES,
            Vec::new(),
        );
        refresh_fixture_digests(&mut envelope);
        let bytes = encode(&envelope).unwrap();
        let envelope = decode(&bytes).unwrap();
        assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let agent_warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &agent_warrant,
            &outcome,
        );
        let human_warrant = PccWarrantDecision::HumanWithoutWarrant;
        input.warrant = Some(&human_warrant);
        input.policy = Some(PccPolicyEvaluation {
            policy: &policy,
            decision: &policy_decision,
            warrant_required: false,
        });
        let evaluation = evaluate_pcc(&input);
        assert!(
            matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
            "{:?}",
            evaluation.verdict
        );
    }

    #[test]
    fn composed_pcc_refuses_an_agent_change_without_required_acw() {
        let (mut envelope, policy) = positive_typed_envelope();
        replace_bool(&mut envelope, RecordKind::Warrant, W_PRESENT, false);
        refresh_fixture_digests(&mut envelope);
        let envelope = decode(&encode(&envelope).unwrap()).unwrap();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let human_warrant = PccWarrantDecision::HumanWithoutWarrant;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &human_warrant,
            &outcome,
        );
        input.policy = Some(PccPolicyEvaluation {
            policy: &policy,
            decision: &policy_decision,
            warrant_required: true,
        });
        let evaluation = evaluate_pcc(&input);
        let ProofVerdict::Refused(error) = evaluation.verdict else {
            panic!("expected ACW-required refusal");
        };
        assert_eq!(error.code, RefusalCode::AcwRequired);
        assert_eq!(error.field, "warrant.present");
    }

    #[test]
    fn composed_pcc_resolves_policy_evidence_object_from_typed_bytes() {
        let (mut envelope, policy) = positive_typed_envelope();
        let canonical_policy = policy.encode().unwrap();
        let evidence_object = sha384(&canonical_policy);
        replace_bytes(&mut envelope, RecordKind::Policy, POLICY_BYTES, Vec::new());
        replace_bytes(
            &mut envelope,
            RecordKind::Policy,
            5,
            evidence_object.to_vec(),
        );
        replace_bytes(
            &mut envelope,
            RecordKind::Policy,
            POLICY_DIGEST,
            domain_digest(DigestDomain::Policy, &canonical_policy).to_vec(),
        );
        replace_bytes(
            &mut envelope,
            RecordKind::Warrant,
            W_POLICY_DIGEST,
            domain_digest(DigestDomain::Policy, &canonical_policy).to_vec(),
        );
        refresh_record_digest(
            &mut envelope,
            RecordKind::Warrant,
            W_DIGEST,
            DigestDomain::Warrant,
        );
        let envelope = decode(&encode(&envelope).unwrap()).unwrap();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        let evaluation = evaluate_pcc(&input);
        assert!(
            matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
            "{:?}",
            evaluation.verdict
        );
    }

    #[test]
    fn composed_pcc_missing_typed_evidence_is_incomplete_never_accepted() {
        let (envelope, policy) = positive_typed_envelope();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        input.policy = None;
        input.durability = None;
        let evaluation = evaluate_pcc(&input);
        let ProofVerdict::Incomplete(incomplete) = evaluation.verdict else {
            panic!("expected incomplete proof");
        };
        assert!(incomplete
            .missing
            .contains(&MissingDependency::PolicyEvidence));
        assert!(incomplete
            .missing
            .contains(&MissingDependency::DurabilityEvidence));
        assert!(evaluation
            .decisions
            .iter()
            .any(|decision| matches!(decision.outcome, PccDecisionOutcome::Incomplete(_))));
    }

    #[test]
    fn composed_pcc_reports_first_hard_mismatch_in_design_order() {
        let (envelope, policy) = positive_typed_envelope();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        input.authorization = Some(PccAuthorizationFacts {
            action_signature_valid: true,
            delegation_valid: Some(true),
            decision_allow: false,
        });
        if let Some(integration) = input.integration.as_mut() {
            integration.engine_id = b"wrong-engine".to_vec();
        }
        let evaluation = evaluate_pcc(&input);
        let ProofVerdict::Refused(error) = evaluation.verdict else {
            panic!("expected refusal");
        };
        assert_eq!(error.code, RefusalCode::PccMergeEngineMismatch);
    }

    #[test]
    fn composed_pcc_binds_exact_retry_warrant_to_exact_retry_durability() {
        let (envelope, policy) = positive_typed_envelope();
        let owned_sections = positive_m4_sections();
        let section_refs = owned_sections
            .iter()
            .map(|section| section as &dyn ValidatedProofSection)
            .collect::<Vec<_>>();
        let available = available_fixture_objects(&envelope);
        let policy_decision = PolicyDecision::Allowed {
            merge_modes: Vec::new(),
        };
        let warrant = PccWarrantDecision::Admitted;
        let outcome =
            MergeOutcome::Merged(crate::merge::MergedTree::new(Default::default()).unwrap());
        let mut input = positive_evaluation(
            &envelope,
            &policy,
            &policy_decision,
            &section_refs,
            &available,
            &warrant,
            &outcome,
        );
        if let Some(durability) = input.durability.as_mut() {
            durability.outcome = PccDurabilityOutcome::ExactRetry;
        }
        let evaluation = evaluate_pcc(&input);
        let ProofVerdict::Refused(error) = evaluation.verdict else {
            panic!("expected refusal");
        };
        assert_eq!(error.code, RefusalCode::PccDurabilityMismatch);

        let retry_warrant = PccWarrantDecision::ExactRetry {
            receipt: b"original-receipt".to_vec(),
        };
        input.warrant = Some(&retry_warrant);
        let evaluation = evaluate_pcc(&input);
        assert!(
            matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
            "{:?}",
            evaluation.verdict
        );
    }

    #[test]
    fn positive_fixture_shape_round_trips_byte_exactly_and_accepts() {
        let bytes = positive_bytes();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(encode(&decoded).unwrap(), bytes);
        match evaluate(&bytes) {
            ProofVerdict::Accepted(accepted) => {
                assert_eq!(
                    accepted.digests.change_proof_envelope,
                    decoded.transport_digest
                );
                assert_ne!(accepted.digests.proposal, [0; 48]);
                assert_ne!(accepted.digests.capsule, [0; 48]);
            }
            other => panic!("expected acceptance, got {other:?}"),
        }
    }

    #[test]
    fn wave0_one_field_mutants_map_to_stable_refusals() {
        let cases = [
            (
                mutated_bytes(RecordKind::Repository, R_REPOSITORY_ID, patterned(0x71, 16)),
                RefusalCode::PccRepositoryMismatch,
                "repository.repositoryId",
                None,
            ),
            (
                mutated_bytes(RecordKind::Repository, R_PREVIOUS_REVISION, id48(0x72)),
                RefusalCode::PccStalePrevious,
                "repository.previous.revision",
                None,
            ),
            (
                mutated_bytes(RecordKind::Policy, POLICY_BYTES, b"policy:mutated".to_vec()),
                RefusalCode::PccPolicyMismatch,
                "policy.bytes",
                None,
            ),
            (
                {
                    let mut envelope = positive_envelope();
                    replace_list(
                        &mut envelope,
                        RecordKind::Warrant,
                        W_PATHS,
                        vec![b"docs/agent-note.md".to_vec(), b"src/other.rs".to_vec()],
                    );
                    encode(&envelope).unwrap()
                },
                RefusalCode::AcwScope,
                "warrant.paths",
                Some(b"src/main.rs".to_vec()),
            ),
            (
                mutated_bytes(RecordKind::Authorization, A_ACTION_TYPE, b"Review".to_vec()),
                RefusalCode::AcwActionMismatch,
                "authorization.action.actionType",
                None,
            ),
            (
                mutated_bytes(RecordKind::Integration, I_INTEGRATED_TREE, id48(0x73)),
                RefusalCode::PccIntegrationMismatch,
                "integration.integratedTree",
                None,
            ),
            (
                mutated_bytes(RecordKind::Durability, D_APPEND_OPERATION_ID, id48(0x74)),
                RefusalCode::PccDurabilityMismatch,
                "durability.appendReceipt.operationId",
                None,
            ),
            (
                mutated_bytes(RecordKind::Publication, PUB_MAPPING_RECORD, id48(0x75)),
                RefusalCode::PccPublicationMismatch,
                "publication.mappingRecord",
                None,
            ),
            (
                {
                    let mut capsule =
                        record_bytes(&positive_envelope(), RecordKind::Capsule, C_BYTES);
                    let last = capsule.len() - 1;
                    capsule[last] ^= 1;
                    mutated_bytes(RecordKind::Capsule, C_BYTES, capsule)
                },
                RefusalCode::PccCapsuleMismatch,
                "capsule.bytes",
                None,
            ),
        ];
        for (bytes, code, field, path) in cases {
            let error = refusal(&bytes);
            assert_eq!(error.code, code, "{}", code.as_str());
            assert_eq!(error.field, field);
            assert_eq!(error.path, path);
            assert_eq!(error.next_action(), code.next_action());
        }
    }

    #[test]
    fn unknown_fields_refuse_before_semantics() {
        for (kind, expected) in [
            (RecordKind::Header, RefusalCode::PccUnknownField),
            (RecordKind::Proposal, RefusalCode::PccUnknownField),
            (RecordKind::Warrant, RefusalCode::AcwUnknownField),
        ] {
            let mut envelope = positive_envelope();
            let record = envelope
                .records
                .iter_mut()
                .find(|record| record.kind == kind)
                .unwrap();
            record.fields.push(bytes(99, b"unexpected"));
            let error = refusal(&encode_unvalidated(&envelope.records));
            assert_eq!(error.code, expected);
        }
    }

    #[test]
    fn noncanonical_field_and_path_order_refuse_before_semantics() {
        for (kind, expected) in [
            (RecordKind::Header, RefusalCode::PccNoncanonical),
            (RecordKind::Warrant, RefusalCode::AcwNoncanonical),
        ] {
            let mut envelope = positive_envelope();
            let record = envelope
                .records
                .iter_mut()
                .find(|record| record.kind == kind)
                .unwrap();
            record.fields.swap(0, 1);
            let error = refusal(&encode_unvalidated(&envelope.records));
            assert_eq!(error.code, expected);
        }

        let mut envelope = positive_envelope();
        replace_list(
            &mut envelope,
            RecordKind::Proposal,
            P_PATHS,
            vec![b"src/main.rs".to_vec(), b"docs/agent-note.md".to_vec()],
        );
        let error = refusal(&encode_unvalidated(&envelope.records));
        assert_eq!(error.code, RefusalCode::PccNoncanonical);
    }

    #[test]
    fn malformed_envelope_shapes_have_stable_structural_codes() {
        let positive = positive_bytes();

        let mut wrong_schema = positive.clone();
        wrong_schema[0] = b'{';
        assert_eq!(
            refusal(&wrong_schema).code,
            RefusalCode::PccSchemaUnsupported
        );

        let mut truncated = positive.clone();
        truncated.pop();
        assert_eq!(refusal(&truncated).code, RefusalCode::PccTruncated);

        let mut trailing = positive.clone();
        trailing.push(0);
        assert_eq!(refusal(&trailing).code, RefusalCode::PccTrailingBytes);

        let mut bad_digest = positive;
        let last = bad_digest.len() - 1;
        bad_digest[last] ^= 1;
        let error = refusal(&bad_digest);
        assert_eq!(error.code, RefusalCode::PccDigestMismatch);
        assert_eq!(error.field, "header.transportDigest");
    }

    #[test]
    fn offline_bundle_reader_preserves_canonical_refusal_corpus() {
        use crate::offline_bundle::{
            read_change_proof_bundle, OfflineBundleBudget, OfflineBundleError, SliceBundleBytes,
        };
        let mut cases = Vec::new();
        let mut reordered_records = positive_envelope();
        reordered_records.records.swap(1, 2);
        cases.push((
            reordered_records,
            RefusalCode::PccNoncanonical,
            "envelope.recordOrder",
        ));
        let mut duplicate_record = positive_envelope();
        duplicate_record.records[2] = duplicate_record.records[1].clone();
        cases.push((
            duplicate_record,
            RefusalCode::PccNoncanonical,
            "envelope.recordOrder",
        ));
        let mut unknown_field = positive_envelope();
        unknown_field.records[0].fields.push(bytes(99, b"unknown"));
        cases.push((unknown_field, RefusalCode::PccUnknownField, "header"));
        let mut reordered_fields = positive_envelope();
        reordered_fields.records[0].fields.swap(0, 1);
        cases.push((reordered_fields, RefusalCode::PccNoncanonical, "header"));
        let mut duplicate_field = positive_envelope();
        duplicate_field.records[0].fields[1] = duplicate_field.records[0].fields[0].clone();
        cases.push((duplicate_field, RefusalCode::PccNoncanonical, "header"));
        for paths in [
            vec![b"src/z.rs".to_vec(), b"src/a.rs".to_vec()],
            vec![b"src/a.rs".to_vec(), b"src/a.rs".to_vec()],
            vec![b"../escape".to_vec()],
            vec![br"src\host.rs".to_vec()],
        ] {
            let mut envelope = positive_envelope();
            replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, paths);
            cases.push((envelope, RefusalCode::PccNoncanonical, "proposal.paths"));
        }
        for (envelope, code, field) in cases {
            let encoded = encode_unvalidated(&envelope.records);
            let mut source = SliceBundleBytes::new(&encoded);
            let error = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
                .expect_err(field);
            assert!(matches!(error, OfflineBundleError::Proof(refusal)
                if refusal.code == code && refusal.field == field));
        }
    }

    #[test]
    fn offline_bundle_reader_does_not_trust_or_evaluate_producer_acceptance() {
        use crate::offline_bundle::{
            read_change_proof_bundle, OfflineBundleBudget, SliceBundleBytes,
        };
        let mut envelope = positive_envelope();
        replace_bool(&mut envelope, RecordKind::Result, 1, false);
        let bytes = encode(&envelope).unwrap();
        let mut source = SliceBundleBytes::new(&bytes);
        let index = read_change_proof_bundle(&mut source, &OfflineBundleBudget::default())
            .expect("canonical evidence remains readable without store or policy lookup");
        assert_eq!(index.envelope, decode(&bytes).unwrap());
        assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
    }

    #[test]
    fn resource_limits_are_enforced_before_allocation() {
        let mut envelope = positive_envelope();
        let exact_paths = (0..PCC_MAX_PATHS)
            .map(|index| format!("p/{index:04x}").into_bytes())
            .collect::<Vec<_>>();
        replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, exact_paths);
        assert!(encode(&envelope).is_ok());
        let paths = (0..=PCC_MAX_PATHS)
            .map(|index| format!("p/{index:04x}").into_bytes())
            .collect::<Vec<_>>();
        replace_list(&mut envelope, RecordKind::Proposal, P_PATHS, paths);
        assert_eq!(
            encode(&envelope).unwrap_err().code,
            RefusalCode::PccResourceLimit
        );

        let mut envelope = positive_envelope();
        let exact_objects = (0..PCC_MAX_OBJECTS)
            .map(|index| {
                let mut object = vec![0; 48];
                object[..8].copy_from_slice(&(index as u64).to_be_bytes());
                object
            })
            .collect::<Vec<_>>();
        replace_list(
            &mut envelope,
            RecordKind::Proposal,
            P_INPUT_OBJECTS,
            exact_objects,
        );
        assert!(encode(&envelope).is_ok());
        let objects = (0..=PCC_MAX_OBJECTS)
            .map(|index| {
                let mut object = vec![0; 48];
                object[..8].copy_from_slice(&(index as u64).to_be_bytes());
                object
            })
            .collect::<Vec<_>>();
        replace_list(
            &mut envelope,
            RecordKind::Proposal,
            P_INPUT_OBJECTS,
            objects,
        );
        assert_eq!(
            encode(&envelope).unwrap_err().code,
            RefusalCode::PccResourceLimit
        );
    }

    #[test]
    fn missing_capsule_evidence_is_incomplete_never_accepted() {
        let positive = positive_envelope();
        let domain = record_bytes(&positive, RecordKind::Repository, 1);
        let repository = record_bytes(&positive, RecordKind::Repository, R_REPOSITORY_ID);
        let change = record_bytes(&positive, RecordKind::Proposal, P_CHANGE_ID);
        let tree = record_bytes(&positive, RecordKind::Integration, I_INTEGRATED_TREE);
        let (capsule, _, _) = capsule_parts(&domain, &repository, &change, &tree, Some(8));
        let mut envelope = positive_envelope();
        replace_bytes(&mut envelope, RecordKind::Capsule, C_BYTES, capsule.clone());
        replace_bytes(
            &mut envelope,
            RecordKind::Capsule,
            C_CAPSULE_DIGEST,
            sha384(&capsule).to_vec(),
        );
        let encoded = encode(&envelope).unwrap();
        match evaluate(&encoded) {
            ProofVerdict::Incomplete(incomplete) => {
                assert!(incomplete
                    .missing
                    .contains(&MissingDependency::CapsuleSection(8)));
            }
            other => panic!("expected incomplete proof, got {other:?}"),
        }
    }

    #[test]
    fn result_record_cannot_upgrade_a_refusal() {
        let bytes = mutated_bytes(RecordKind::Integration, I_INTEGRATED_TREE, id48(0x76));
        let error = refusal(&bytes);
        assert_eq!(error.code, RefusalCode::PccIntegrationMismatch);
        let decoded = decode(&bytes).unwrap();
        assert_eq!(
            record_field(&decoded, RecordKind::Result).unwrap().bool(1),
            Some(true)
        );
        assert_eq!(
            record_field(&decoded, RecordKind::Result).unwrap().bytes(2),
            Some(b"OK".as_slice())
        );
    }

    #[test]
    fn warrant_time_window_uses_caller_supplied_time() {
        let bytes = positive_bytes();
        assert!(matches!(
            evaluate_at(&bytes, Some(100)),
            ProofVerdict::Accepted(_)
        ));
        assert!(matches!(
            evaluate_at(&bytes, Some(200)),
            ProofVerdict::Accepted(_)
        ));
        assert_eq!(
            match evaluate_at(&bytes, Some(99)) {
                ProofVerdict::Refused(error) => error.code,
                other => panic!("expected refusal, got {other:?}"),
            },
            RefusalCode::AcwNotYetValid
        );
        assert_eq!(
            match evaluate_at(&bytes, Some(201)) {
                ProofVerdict::Refused(error) => error.code,
                other => panic!("expected refusal, got {other:?}"),
            },
            RefusalCode::AcwExpired
        );
    }

    #[test]
    fn unavailable_objects_are_typed_missing_dependencies() {
        let envelope = positive_envelope();
        let input = record_field(&envelope, RecordKind::Proposal)
            .unwrap()
            .bytes_list(P_INPUT_OBJECTS)
            .unwrap()
            .to_vec();
        let output = record_field(&envelope, RecordKind::Proposal)
            .unwrap()
            .bytes_list(P_OUTPUT_OBJECTS)
            .unwrap()
            .to_vec();
        assert!(!input.is_empty() && !output.is_empty());
        assert!(input.iter().all(|object| object.len() == 48));
        let missing = missing_dependencies(&envelope, &BTreeSet::new());
        assert!(missing.iter().any(|dependency| matches!(
            dependency,
            MissingDependency::Object {
                field: "proposal.inputObjectIds",
                ..
            }
        )));
        assert!(missing.iter().any(|dependency| matches!(
            dependency,
            MissingDependency::Object {
                field: "proposal.outputObjectIds",
                ..
            }
        )));

        let available = input
            .iter()
            .chain(&output)
            .cloned()
            .collect::<BTreeSet<_>>();
        assert!(missing_dependencies(&envelope, &available).is_empty());
    }

    #[test]
    fn refusal_inventory_has_stable_spellings_and_actions() {
        assert_eq!(RefusalCode::ALL.len(), 61);
        let mut seen = BTreeSet::new();
        for code in RefusalCode::ALL {
            assert!(seen.insert(code.as_str()), "duplicate {}", code.as_str());
            assert!(code.as_str().starts_with("ERR_PCC_") || code.as_str().starts_with("ERR_ACW_"));
            assert!(!code.next_action().is_empty());
        }
        assert_eq!(
            RefusalCode::PccUnknownField.as_str(),
            "ERR_PCC_UNKNOWN_FIELD"
        );
        assert_eq!(
            RefusalCode::PccUnknownField.next_action(),
            "remove-unknown-field"
        );
        assert_eq!(RefusalCode::AcwScope.as_str(), "ERR_ACW_SCOPE");
        assert_eq!(
            RefusalCode::AcwScope.next_action(),
            "narrow-change-or-reissue"
        );
        assert_eq!(
            RefusalCode::PccCapsuleMismatch.next_action(),
            "rebind-capsule"
        );
    }

    #[test]
    fn sha512_capsule_objects_are_refused_by_verifier_and_archive_closure() {
        let mut envelope = positive_envelope();
        let domain = record_bytes(&envelope, RecordKind::Repository, 1);
        let repo = record_bytes(&envelope, RecordKind::Repository, R_REPOSITORY_ID);
        let sha512_id = |fill: u8| TypedId {
            alg: HashAlg::Sha512,
            digest: patterned(fill, 64),
        };

        // 1. Mixed sha384 subject/result with a sha512 manifest object fails capsule decoding.
        let mut mixed_manifest = Vec::new();
        put_u64(&mut mixed_manifest, 1);
        put_b(&mut mixed_manifest, &domain).unwrap();
        put_b(&mut mixed_manifest, &repo).unwrap();
        put_id(
            &mut mixed_manifest,
            &typed_id(record_bytes(&envelope, RecordKind::Proposal, P_CHANGE_ID)),
        )
        .unwrap();
        put_id(
            &mut mixed_manifest,
            &typed_id(record_bytes(
                &envelope,
                RecordKind::Integration,
                I_INTEGRATED_TREE,
            )),
        )
        .unwrap();
        put_u64(&mut mixed_manifest, 41);
        put_u64(&mut mixed_manifest, 6);
        put_n(&mut mixed_manifest, 1).unwrap();
        put_id(&mut mixed_manifest, &sha512_id(0x71)).unwrap();
        put_n(&mut mixed_manifest, 1).unwrap();
        put_id(&mut mixed_manifest, &typed_id(id48(0x62))).unwrap();
        let mixed_hash = sha384(&mixed_manifest);
        let mut mixed_capsule = Vec::new();
        mixed_capsule.extend_from_slice(crate::capsule::TAG);
        put_u64(&mut mixed_capsule, crate::capsule::KIND_PROVENANCE_RECEIPT);
        put_b(&mut mixed_capsule, &mixed_manifest).unwrap();
        put_b(&mut mixed_capsule, &mixed_hash).unwrap();
        put_n(&mut mixed_capsule, crate::capsule::SECTION_COUNT).unwrap();
        for section in 1..=crate::capsule::SECTION_COUNT {
            put_u64(&mut mixed_capsule, u64::try_from(section).unwrap());
            let mut body = Vec::new();
            put_n(&mut body, 1).unwrap();
            put_b(&mut body, &patterned(section as u8, 24)).unwrap();
            put_b(&mut mixed_capsule, &body).unwrap();
        }
        let mut mixed_env = positive_envelope();
        replace_bytes(&mut mixed_env, RecordKind::Capsule, 2, mixed_manifest);
        replace_bytes(&mut mixed_env, RecordKind::Capsule, 3, mixed_hash.to_vec());
        replace_bytes(&mut mixed_env, RecordKind::Capsule, C_BYTES, mixed_capsule);
        refresh_fixture_digests(&mut mixed_env);
        let mixed_bytes = encode(&mixed_env).unwrap();
        assert!(matches!(
            evaluate_at(&mixed_bytes, Some(150)),
            ProofVerdict::Refused(refusal)
                if refusal.code == RefusalCode::PccCapsuleMalformed
                    && refusal.field == "capsule.bytes"
        ));

        // 2. Valid pure sha512 capsule declaring a sha512 object is still refused by evaluate_at.
        let mut manifest = Vec::new();
        put_u64(&mut manifest, 1);
        put_b(&mut manifest, &domain).unwrap();
        put_b(&mut manifest, &repo).unwrap();
        put_id(&mut manifest, &sha512_id(0x31)).unwrap();
        put_id(&mut manifest, &sha512_id(0x32)).unwrap();
        put_u64(&mut manifest, 41);
        put_u64(&mut manifest, 6);
        put_n(&mut manifest, 1).unwrap();
        put_id(&mut manifest, &sha512_id(0x61)).unwrap();
        put_n(&mut manifest, 1).unwrap();
        put_id(&mut manifest, &sha512_id(0x62)).unwrap();
        let manifest_hash = sha384(&manifest);
        let mut capsule = Vec::new();
        capsule.extend_from_slice(crate::capsule::TAG);
        put_u64(&mut capsule, crate::capsule::KIND_PROVENANCE_RECEIPT);
        put_b(&mut capsule, &manifest).unwrap();
        put_b(&mut capsule, &manifest_hash).unwrap();
        put_n(&mut capsule, crate::capsule::SECTION_COUNT).unwrap();
        for section in 1..=crate::capsule::SECTION_COUNT {
            put_u64(&mut capsule, u64::try_from(section).unwrap());
            let mut body = Vec::new();
            put_n(&mut body, 1).unwrap();
            put_b(&mut body, &patterned(section as u8, 24)).unwrap();
            put_b(&mut capsule, &body).unwrap();
        }
        assert!(crate::capsule::decode(&capsule).is_ok());

        replace_bytes(&mut envelope, RecordKind::Capsule, 2, manifest);
        replace_bytes(
            &mut envelope,
            RecordKind::Capsule,
            3,
            manifest_hash.to_vec(),
        );
        replace_bytes(&mut envelope, RecordKind::Capsule, C_BYTES, capsule);
        refresh_fixture_digests(&mut envelope);
        let proof_bytes = encode(&envelope).unwrap();
        let proof_id = sha384(&proof_bytes);
        let proof_digest = decode(&proof_bytes).unwrap().transport_digest;

        assert!(matches!(
            evaluate_at(&proof_bytes, Some(150)),
            ProofVerdict::Refused(refusal)
                if refusal.code == RefusalCode::PccIntegrationMismatch
                    && refusal.field == "integration.integratedTree"
        ));

        // 3. Hosted archive preview and export-package decode must fail closed
        //    instead of silently dropping valid sha512 capsule object IDs.
        let scope = crate::hosted_enrollment::HostedScope::new(
            [1; 16],
            crate::hosted_enrollment::HostedRepositoryIdentity::new(
                [2; 16],
                1,
                b"sha384".to_vec(),
                STRICT_PROFILE.to_vec(),
            )
            .unwrap(),
            [3; 16],
            [4; 16],
            b"refs/heads/main".to_vec(),
        )
        .unwrap();
        let preview_input = crate::hosted_archive::ProofSetInput {
            scope: scope.clone(),
            target: b"refs/heads/main".to_vec(),
            proof_name: "proof.ocp".to_owned(),
            proof_bytes: proof_bytes.clone(),
            objects: Vec::new(),
            evaluation_time_ms: Some(150),
            object_roots: vec!["root".to_owned()],
        };
        assert_eq!(
            crate::hosted_archive::preview_proof_set(&preview_input),
            Err(crate::hosted_archive::HostedArchiveError::ProofRefused(
                "ERR_PCC_CAPSULE_MISMATCH"
            ))
        );

        let mut export = Vec::new();
        export.extend_from_slice(crate::hosted_archive::EXPORT_PACKAGE_TAG);
        put_u64(&mut export, 1);
        put_n(&mut export, 1).unwrap();
        scope.encode(&mut export).unwrap();
        put_b(&mut export, b"refs/heads/main").unwrap();
        put_b(&mut export, &proof_id).unwrap();
        put_b(&mut export, &proof_digest).unwrap();
        put_u64(&mut export, 0);
        put_u64(&mut export, 1);
        put_u64(&mut export, 150);
        put_n(&mut export, 1).unwrap();
        put_b(&mut export, b"root").unwrap();
        put_n(&mut export, 1).unwrap();
        put_u64(&mut export, 1); // ArchiveObjectKind::Proof
        put_u64(&mut export, 4); // EvidenceClass::AcceptedProofBytes
        put_b(&mut export, &proof_id).unwrap();
        put_b(&mut export, b"proof.ocp").unwrap();
        put_b(&mut export, &proof_bytes).unwrap();
        assert_eq!(
            crate::hosted_archive::decode_export_package(&export),
            Err(crate::hosted_archive::HostedArchiveError::ProofRefused(
                "ERR_PCC_CAPSULE_MISMATCH"
            ))
        );
    }

    #[test]
    fn digest_domains_have_fixture_names_and_distinct_preimages() {
        assert_eq!(
            DigestDomain::ChangeProofEnvelope.as_str(),
            "changeProofEnvelopeDigest"
        );
        assert_eq!(DigestDomain::Proposal.as_str(), "proposalDigest");
        assert_eq!(DigestDomain::Policy.as_str(), "policyDigest");
        assert_eq!(DigestDomain::Warrant.as_str(), "warrantDigest");
        assert_eq!(DigestDomain::Authorization.as_str(), "authorizationDigest");
        assert_eq!(DigestDomain::Integration.as_str(), "integrationDigest");
        assert_eq!(DigestDomain::Durability.as_str(), "durabilityDigest");
        assert_eq!(DigestDomain::Publication.as_str(), "publicationDigest");
        assert_eq!(DigestDomain::Capsule.as_str(), "capsuleDigest");
        let preimage = b"same-evidence";
        let digests = DigestDomain::EVIDENCE
            .into_iter()
            .filter(|domain| *domain != DigestDomain::Capsule)
            .map(|domain| domain_digest(domain, preimage))
            .collect::<BTreeSet<_>>();
        assert_eq!(digests.len(), DigestDomain::EVIDENCE.len() - 1);
    }

    fn set_record_field(rec: &mut ProofRecord, id: u64, value: PccValue) {
        if let Some(field) = rec.fields.iter_mut().find(|f| f.id == id) {
            field.value = value;
        } else {
            panic!("missing field {id} in {:?}", rec.kind);
        }
    }

    pub(crate) fn signed_agent_proof_fixture() -> (Vec<u8>, ProofTrustAnchors) {
        use pqvcs_kernel::crypto::{KeyPair, Profile};
        use pqvcs_kernel::encoding::Canonical;
        use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
        use pqvcs_kernel::record::action::{ActionRecord, ActionScope, ActionType};
        use pqvcs_kernel::record::agent_change_warrant::{
            compute_use_key, sign_warrant, AgentChangeWarrant,
        };
        use pqvcs_kernel::record::delegation::{DelegationRecord, DelegationScope};
        use pqvcs_kernel::record::{SignedRecord, StoredRecord};

        let device_kp = KeyPair::generate(Profile::Strict).expect("generate device keypair");
        let agent_kp = KeyPair::generate(Profile::Strict).expect("generate agent keypair");
        let device_pk = device_kp.public();
        let agent_pk = agent_kp.public();

        let mut env = positive_envelope();
        let repository = env
            .record(RecordKind::Repository)
            .unwrap()
            .bytes(R_REPOSITORY_ID)
            .unwrap()
            .to_vec();
        let previous_revision = env
            .record(RecordKind::Repository)
            .unwrap()
            .bytes(R_PREVIOUS_REVISION)
            .unwrap()
            .to_vec();
        let previous_tree = env
            .record(RecordKind::Repository)
            .unwrap()
            .bytes(R_PREVIOUS_TREE)
            .unwrap()
            .to_vec();
        let run_id = env
            .record(RecordKind::Proposal)
            .unwrap()
            .bytes(P_AGENT_RUN_ID)
            .unwrap()
            .to_vec();
        let paths = env
            .record(RecordKind::Proposal)
            .unwrap()
            .bytes_list(P_PATHS)
            .unwrap()
            .to_vec();
        let input_objects = env
            .record(RecordKind::Proposal)
            .unwrap()
            .bytes_list(P_INPUT_OBJECTS)
            .unwrap()
            .to_vec();
        let output_objects = env
            .record(RecordKind::Proposal)
            .unwrap()
            .bytes_list(P_OUTPUT_OBJECTS)
            .unwrap()
            .to_vec();
        let policy_digest = env
            .record(RecordKind::Policy)
            .unwrap()
            .bytes(POLICY_DIGEST)
            .unwrap()
            .to_vec();
        let policy_epoch = env
            .record(RecordKind::Policy)
            .unwrap()
            .uint(POLICY_EPOCH)
            .unwrap();

        let delegation_record = DelegationRecord {
            delegator: device_kp.key_id(),
            agent_public_key: agent_pk.clone(),
            workload: b"m5-test-workload".to_vec(),
            agent_run: run_id.clone(),
            scopes: vec![DelegationScope {
                repository: repository.clone(),
                patterns: paths.clone(),
                actions: vec![ActionType::Land],
            }],
            not_before: 100,
            expiry: 200,
        };
        let signed_delegation = SignedRecord::sign(&delegation_record, &device_kp, Profile::Strict)
            .expect("sign delegation");
        let delegation_id = signed_delegation.entry_id(HashAlgorithm::Sha384);
        let delegation_bytes = StoredRecord::from_signed(&signed_delegation)
            .encode()
            .expect("encode stored delegation");

        // Update Proposal's delegation_id and recompute its digest before binding into warrant.
        {
            let proposal = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Proposal)
                .unwrap();
            set_record_field(
                proposal,
                P_DELEGATION_ID,
                PccValue::Bytes(delegation_id.clone()),
            );
            let d = proposal_digest(proposal).unwrap().to_vec();
            set_record_field(proposal, P_DIGEST, PccValue::Bytes(d));
        }
        let proposal_digest_bytes = env
            .record(RecordKind::Proposal)
            .unwrap()
            .bytes(P_DIGEST)
            .unwrap()
            .to_vec();

        let warrant_id = id48(0x44);
        let nonce = patterned(0x45, 24);
        let proposal_oid =
            ObjectId::from_digest(HashAlgorithm::Sha384, &proposal_digest_bytes).unwrap();
        let use_key = compute_use_key(
            HashAlgorithm::Sha384,
            &repository,
            &warrant_id,
            &proposal_oid,
        )
        .unwrap();

        let warrant_record = AgentChangeWarrant {
            warrant_id: warrant_id.clone(),
            nonce: nonce.clone(),
            repository: repository.clone(),
            branch_or_target: b"refs/heads/main".to_vec(),
            run: run_id.clone(),
            delegation: delegation_id.clone(),
            agent_key: agent_kp.key_id(),
            delegator_key: device_kp.key_id(),
            action: ActionType::Land,
            paths: paths.clone(),
            previous_revision: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_revision)
                .unwrap(),
            previous_tree: ObjectId::from_digest(HashAlgorithm::Sha384, &previous_tree).unwrap(),
            proposal: proposal_oid,
            policy_digest: ObjectId::from_digest(HashAlgorithm::Sha384, &policy_digest).unwrap(),
            policy_epoch,
            not_before: 100,
            expiry: 200,
            maximum_one_use_window: 300,
            use_key: use_key.clone(),
        };
        let signed_warrant =
            sign_warrant(&warrant_record, &device_kp, Profile::Strict).expect("sign warrant");
        let signed_acw_bytes = signed_warrant.payload.clone();
        let warrant_sig_bytes = signed_warrant.signature.bytes().to_vec();

        let action_record = ActionRecord {
            action_type: ActionType::Land,
            actor: agent_kp.key_id(),
            device: b"m5-test-workload".to_vec(),
            delegation: Some(delegation_id.clone()),
            agent_run: Some(run_id.clone()),
            scope: ActionScope {
                repository: repository.clone(),
                paths: paths.clone(),
            },
            base: None,
            inputs: input_objects
                .iter()
                .map(|d| ObjectId::from_digest(HashAlgorithm::Sha384, d).unwrap())
                .collect(),
            outputs: output_objects
                .iter()
                .map(|d| ObjectId::from_digest(HashAlgorithm::Sha384, d).unwrap())
                .collect(),
            intent: None,
            client_time: 150,
        };
        let signed_action =
            SignedRecord::sign(&action_record, &agent_kp, Profile::Strict).expect("sign action");
        let signed_action_bytes = signed_action.payload.clone();
        let action_sig_bytes = signed_action.signature.bytes().to_vec();

        // Update Warrant, Authorization, Durability, and recompute digests.
        {
            let warrant = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Warrant)
                .unwrap();
            set_record_field(
                warrant,
                W_DELEGATION_ID,
                PccValue::Bytes(delegation_id.clone()),
            );
            set_record_field(
                warrant,
                9,
                PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
            );
            set_record_field(
                warrant,
                10,
                PccValue::Bytes(device_kp.key_id().as_bytes().to_vec()),
            );
            set_record_field(
                warrant,
                W_PROPOSAL_DIGEST,
                PccValue::Bytes(proposal_digest_bytes.clone()),
            );
            set_record_field(
                warrant,
                W_USE_KEY,
                PccValue::Bytes(use_key.digest().to_vec()),
            );
            set_record_field(warrant, 23, PccValue::Bytes(signed_acw_bytes));
            set_record_field(warrant, 24, PccValue::Bytes(warrant_sig_bytes));
            let d = warrant_digest(warrant).unwrap().to_vec();
            set_record_field(warrant, W_DIGEST, PccValue::Bytes(d));
        }
        {
            let auth = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Authorization)
                .unwrap();
            set_record_field(auth, 1, PccValue::Bytes(signed_action_bytes));
            set_record_field(
                auth,
                4,
                PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
            );
            set_record_field(auth, A_AGENT_RUN_ID, PccValue::Bytes(run_id));
            set_record_field(auth, A_DELEGATION_ID, PccValue::Bytes(delegation_id));
            set_record_field(
                auth,
                10,
                PccValue::Bytes(agent_kp.key_id().as_bytes().to_vec()),
            );
            set_record_field(auth, 11, PccValue::Bytes(b"ML-DSA-87".to_vec()));
            set_record_field(auth, 12, PccValue::Bytes(action_sig_bytes));
            set_record_field(auth, A_DELEGATION_BYTES, PccValue::Bytes(delegation_bytes));
            let d = authorization_digest(auth).unwrap().to_vec();
            set_record_field(auth, A_DIGEST, PccValue::Bytes(d));
        }
        {
            let durability = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Durability)
                .unwrap();
            set_record_field(durability, 14, PccValue::Bytes(use_key.digest().to_vec()));
            let d = durability_digest(durability).unwrap().to_vec();
            set_record_field(durability, D_DIGEST, PccValue::Bytes(d));
        }

        let provisional = encode(&env).expect("encode provisional signed agent proof");
        let envelope_digest = decode(&provisional)
            .expect("decode provisional signed agent proof")
            .transport_digest;
        if let Some(result) = env
            .records
            .iter_mut()
            .find(|record| record.kind == RecordKind::Result)
        {
            set_record_field(result, 6, PccValue::Bytes(envelope_digest.to_vec()));
        }

        let proof_bytes = encode(&env).expect("encode signed agent proof");
        let anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
            device_pk.alg().id().to_vec(),
            device_pk.encode(),
        )
        .expect("trusted proof key")])
        .expect("trust anchors");
        (proof_bytes, anchors)
    }

    #[test]
    fn evaluate_verified_accepts_valid_signed_agent_proof_and_rejects_mutants() {
        let (proof_bytes, anchors) = signed_agent_proof_fixture();
        assert!(
            matches!(
                evaluate_verified(&proof_bytes, 150, &anchors),
                ProofVerdict::Accepted(_)
            ),
            "valid ML-DSA-87 signed agent proof must be accepted, got {:?}",
            evaluate_verified(&proof_bytes, 150, &anchors)
        );

        // Expired evaluation time must refuse with AcwExpired.
        assert!(matches!(
            evaluate_verified(&proof_bytes, 250, &anchors),
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwExpired
        ));

        // Empty trust anchors must be refused at construction time.
        assert!(ProofTrustAnchors::new(Vec::new()).is_err());

        // Untrusted key (different device keypair) must refuse.
        let other_kp =
            pqvcs_kernel::crypto::KeyPair::generate(pqvcs_kernel::crypto::Profile::Strict)
                .expect("generate unrelated keypair");
        let other_anchors = ProofTrustAnchors::new(vec![TrustedProofKey::new(
            other_kp.public().alg().id().to_vec(),
            other_kp.public().encode(),
        )
        .expect("other trusted key")])
        .expect("other anchors");
        assert!(matches!(
            evaluate_verified(&proof_bytes, 150, &other_anchors),
            ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwSignatureInvalid
        ));

        // Tampering with warrant signature (field 24) must refuse.
        {
            let mut env = decode(&proof_bytes).unwrap();
            let w = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Warrant)
                .unwrap();
            set_record_field(w, 24, PccValue::Bytes(vec![0u8; 64]));
            let d = warrant_digest(w).unwrap().to_vec();
            set_record_field(w, W_DIGEST, PccValue::Bytes(d));
            let mutated = encode(&env).unwrap();
            assert!(matches!(
                evaluate_verified(&mutated, 150, &anchors),
                ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwSignatureInvalid
            ));
        }

        // Tampering with action signature (field 12) must refuse.
        {
            let mut env = decode(&proof_bytes).unwrap();
            let a = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Authorization)
                .unwrap();
            set_record_field(a, 12, PccValue::Bytes(vec![0u8; 64]));
            let d = authorization_digest(a).unwrap().to_vec();
            set_record_field(a, A_DIGEST, PccValue::Bytes(d));
            let mutated = encode(&env).unwrap();
            assert!(matches!(
                evaluate_verified(&mutated, 150, &anchors),
                ProofVerdict::Refused(ref r) if r.code == RefusalCode::PccActionSignatureInvalid
            ));
        }

        // Tampering with delegation bytes (field 13) must refuse.
        {
            let mut env = decode(&proof_bytes).unwrap();
            let a = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Authorization)
                .unwrap();
            set_record_field(a, A_DELEGATION_BYTES, PccValue::Bytes(vec![0u8; 64]));
            let d = authorization_digest(a).unwrap().to_vec();
            set_record_field(a, A_DIGEST, PccValue::Bytes(d));
            let mutated = encode(&env).unwrap();
            assert!(matches!(
                evaluate_verified(&mutated, 150, &anchors),
                ProofVerdict::Refused(ref r) if r.code == RefusalCode::AcwDelegationRejected
            ));
        }

        // Incomplete witness with invalid signature MUST refuse, NEVER downgrade to Incomplete.
        {
            let mut env = decode(&proof_bytes).unwrap();
            let pub_rec = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Publication)
                .unwrap();
            set_record_field(pub_rec, 11, PccValue::Bool(true));
            set_record_field(pub_rec, 13, PccValue::BytesList(Vec::new()));
            let pd = publication_digest(pub_rec).unwrap().to_vec();
            set_record_field(pub_rec, 14, PccValue::Bytes(pd));
            let a = env
                .records
                .iter_mut()
                .find(|r| r.kind == RecordKind::Authorization)
                .unwrap();
            set_record_field(a, 12, PccValue::Bytes(vec![0u8; 64]));
            let ad = authorization_digest(a).unwrap().to_vec();
            set_record_field(a, A_DIGEST, PccValue::Bytes(ad));
            let mutated = encode(&env).unwrap();
            assert!(
                matches!(
                    evaluate_verified(&mutated, 150, &anchors),
                    ProofVerdict::Refused(_)
                ),
                "invalid signature must never downgrade to Incomplete"
            );
        }
    }
}
