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

use aws_lc_rs::digest;

use crate::merge::{MERGE_ENGINE_ID, MERGE_ENGINE_VERSION};
use crate::path::valid_wire_path;
use crate::proof_composition::ProofDependency;
use crate::rec_codec::{put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind};
use crate::witness_intake_reconciliation::ProtectedWriteEvaluation;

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

    #[doc(hidden)]
    pub fn evaluation_rank(self) -> u8 {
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
    #[doc(hidden)]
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
#[doc(hidden)]
pub struct FieldSpec {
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

#[doc(hidden)]
pub const H_SCHEMA: u64 = 1;
#[doc(hidden)]
pub const H_REPOSITORY_ID: u64 = 3;
#[doc(hidden)]
pub const H_FORMAT: u64 = 4;
#[doc(hidden)]
pub const H_HASH_ALGORITHM: u64 = 5;
#[doc(hidden)]
pub const H_PROFILE: u64 = 6;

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

#[doc(hidden)]
pub const R_REPOSITORY_ID: u64 = 2;
#[doc(hidden)]
pub const R_PREVIOUS_REVISION: u64 = 5;
#[doc(hidden)]
pub const R_PREVIOUS_TREE: u64 = 7;
#[doc(hidden)]
pub const R_GIT_PRESENT: u64 = 9;
#[doc(hidden)]
pub const R_GIT_MAPPING: u64 = 13;
#[doc(hidden)]
pub const R_GIT_ORDINAL_REVISION: u64 = 14;

#[doc(hidden)]
pub const REPOSITORY_FIELDS: &[FieldSpec] = &[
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

#[doc(hidden)]
pub const P_CHANGE_ID: u64 = 1;
#[doc(hidden)]
pub const P_PATHS: u64 = 3;
#[doc(hidden)]
pub const P_INPUT_OBJECTS: u64 = 4;
#[doc(hidden)]
pub const P_OUTPUT_OBJECTS: u64 = 5;
#[doc(hidden)]
pub const P_AGENT_RUN_ID: u64 = 7;
#[doc(hidden)]
pub const P_DELEGATION_ID: u64 = 8;
#[doc(hidden)]
pub const P_DIGEST: u64 = 9;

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

#[doc(hidden)]
pub const POLICY_EPOCH: u64 = 2;
#[doc(hidden)]
pub const POLICY_BYTES: u64 = 4;
#[doc(hidden)]
pub const POLICY_DIGEST: u64 = 7;

const POLICY_FIELDS: &[FieldSpec] = &[
    bytes_spec(1, Width::Exact(48), "policy.policyId"),
    uint_spec(POLICY_EPOCH, "policy.epoch"),
    uint_spec(3, "policy.version"),
    bytes_spec(POLICY_BYTES, Width::Any, "policy.bytes"),
    bytes_spec(5, Width::Any, "policy.evidenceObjectId"),
    list_spec(6, PCC_MAX_FRAMED_ITEMS, "policy.ruleDecisions"),
    bytes_spec(POLICY_DIGEST, Width::Exact(48), "policy.policyDigest"),
];

#[doc(hidden)]
pub const W_PRESENT: u64 = 1;
#[doc(hidden)]
pub const W_SCHEMA: u64 = 2;
#[doc(hidden)]
pub const W_ID: u64 = 3;
#[doc(hidden)]
pub const W_REPOSITORY_ID: u64 = 5;
#[doc(hidden)]
pub const W_RUN_ID: u64 = 7;
#[doc(hidden)]
pub const W_DELEGATION_ID: u64 = 8;
#[doc(hidden)]
pub const W_ACTION: u64 = 11;
#[doc(hidden)]
pub const W_PATHS: u64 = 13;
#[doc(hidden)]
pub const W_PREVIOUS_REVISION: u64 = 14;
#[doc(hidden)]
pub const W_PREVIOUS_TREE: u64 = 15;
#[doc(hidden)]
pub const W_PROPOSAL_DIGEST: u64 = 16;
#[doc(hidden)]
pub const W_POLICY_DIGEST: u64 = 17;
#[doc(hidden)]
pub const W_POLICY_EPOCH: u64 = 18;
#[doc(hidden)]
pub const W_NOT_BEFORE: u64 = 19;
#[doc(hidden)]
pub const W_EXPIRY: u64 = 20;
#[doc(hidden)]
pub const W_USE_KEY: u64 = 22;
#[doc(hidden)]
pub const W_DIGEST: u64 = 25;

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

#[doc(hidden)]
pub const A_ACTION_TYPE: u64 = 2;
#[doc(hidden)]
pub const A_AGENT_RUN_ID: u64 = 5;
#[doc(hidden)]
pub const A_DELEGATION_ID: u64 = 6;
#[doc(hidden)]
pub const A_DELEGATION_BYTES: u64 = 13;
#[doc(hidden)]
pub const A_DECISION: u64 = 14;
#[doc(hidden)]
pub const A_DIGEST: u64 = 16;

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

#[doc(hidden)]
pub const I_BASE_TREE: u64 = 4;
#[doc(hidden)]
pub const I_INTEGRATED_TREE: u64 = 8;
#[doc(hidden)]
pub const I_INTEGRATED_RESULT_ID: u64 = 9;
#[doc(hidden)]
pub const I_DIGEST: u64 = 10;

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

#[doc(hidden)]
pub const D_OPERATION_ID: u64 = 1;
#[doc(hidden)]
pub const D_APPEND_OPERATION_ID: u64 = 4;
#[doc(hidden)]
pub const D_DIGEST: u64 = 16;

#[doc(hidden)]
pub const DURABILITY_FIELDS: &[FieldSpec] = &[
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

#[doc(hidden)]
pub const PUB_MAPPING_RECORD: u64 = 7;
#[doc(hidden)]
pub const PUB_ORDINAL_HEAD: u64 = 6;
#[doc(hidden)]
pub const PUB_DIGEST: u64 = 14;

#[doc(hidden)]
pub const PUBLICATION_FIELDS: &[FieldSpec] = &[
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

#[doc(hidden)]
pub const C_KIND: u64 = 1;
#[doc(hidden)]
pub const C_BYTES: u64 = 4;
#[doc(hidden)]
pub const C_CAPSULE_DIGEST: u64 = 5;
#[doc(hidden)]
pub const C_REQUESTED_PROFILE: u64 = 6;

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

#[doc(hidden)]
pub fn refusal(code: RefusalCode, field: &'static str) -> PccRefusal {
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

#[doc(hidden)]
pub fn encode_record_body(record: &ProofRecord) -> Result<Vec<u8>, PccRefusal> {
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

#[doc(hidden)]
pub fn record_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
) -> Result<&ProofRecord, PccRefusal> {
    envelope
        .record(kind)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, kind.as_str()))
}

#[doc(hidden)]
pub fn bytes_field<'a>(
    envelope: &'a ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<&'a [u8], PccRefusal> {
    record_field(envelope, kind)?
        .bytes(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

#[doc(hidden)]
pub fn uint_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<u64, PccRefusal> {
    record_field(envelope, kind)?
        .uint(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

#[doc(hidden)]
pub fn bool_field(
    envelope: &ProofEnvelope,
    kind: RecordKind,
    id: u64,
    field: &'static str,
) -> Result<bool, PccRefusal> {
    record_field(envelope, kind)?
        .bool(id)
        .ok_or_else(|| refusal(RefusalCode::PccNoncanonical, field))
}

#[doc(hidden)]
pub fn list_field<'a>(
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

#[doc(hidden)]
pub fn stored_digest(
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
#[doc(hidden)]
pub fn compute_evidence_digest(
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

#[doc(hidden)]
pub fn use_key(repository: &[u8], warrant_id: &[u8], proposal_digest: &[u8]) -> Digest384 {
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
#[doc(hidden)]
pub fn checked_object_closure_roots(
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

#[doc(hidden)]
#[derive(Debug)]
pub enum EvalFailure {
    #[doc(hidden)]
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

#[doc(hidden)]
pub fn evaluate_inner_impl(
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

#[doc(hidden)]
pub fn recompute_proof_digests(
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
