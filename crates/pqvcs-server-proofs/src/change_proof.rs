//! Server-side Proof-Carrying Change assembly, integration capture, and
//! composed M4/M5 decision evaluation.

use std::collections::BTreeSet;
use std::fmt;

use crate::proof_composition::{
    compose_proof, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofSubjectPin, ValidatedProofSection,
};
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_identity::hard_authorization::PolicyDecision;
use pqvcs_server_identity::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus,
    WitnessQuorumStatus,
};
use pqvcs_server_ops::merge::{
    merge_base_set, MergeConflictSet, MergeError, MergeErrorKind, MergeInput, MergeOutcome,
    MergedTree, TreeSnapshot, MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use pqvcs_server_ops::merge_conflict::MergeConflict as MergeConflictObject;

pub use pqvcs_wire_proofs::change_proof::{
    authorization_digest, authorization_record, bool_field, bytes_field, canonical_digest_preimage,
    canonical_envelope_prefix, canonical_policy_digest, check_witness_intake_reconciliation,
    checked_object_closure_roots, compute_evidence_digest, decode, decode_with_work_limit,
    domain_digest, durability_digest, durability_record, encode, encode_record_body, evaluate,
    evaluate_at, evaluate_at_with_objects, evaluate_at_with_objects_and_witness, evaluate_decoded,
    evaluate_decoded_with_witness, evaluate_inner_impl, evaluate_inner_impl_with_witness,
    evaluate_verified, evaluate_verified_with_objects, explicit_human_warrant_absence,
    first_uncovered_sorted, integration_digest, integration_record, is_strictly_ascending,
    list_field, missing_dependencies, object_closure_roots, policy_record,
    projected_envelope_digest, proposal_digest, proposal_record, publication_digest,
    publication_record, recompute_proof_digests, record_field, refusal, repository_record, sha384,
    stored_digest, uint_field, use_key, verify_envelope_cryptography, warrant_digest,
    warrant_record, AcceptedProof, AuthorizationRecordFields, DefaultProofSignatureVerifier,
    Digest384, DigestDomain, DurabilityRecordFields, EvalFailure, FieldSpec, IncompleteProof,
    IntegrationRecordFields, MissingDependency, PccAuthorizationFacts, PccDecision,
    PccDecisionOutcome, PccDurabilityFacts, PccDurabilityOutcome, PccEvidenceCategory, PccField,
    PccPublicationFacts, PccPublicationOutcome, PccRefusal, PccValue, PccWarrantDecision,
    PolicyRecordFields, ProofDigests, ProofEnvelope, ProofRecord, ProofSignatureVerifier,
    ProofTrustAnchors, ProofVerdict, ProofVersion, ProposalRecordFields, PublicationRecordFields,
    RecordKind, RefusalCode, RepositoryRecordFields, SignatureVerificationRefusal,
    SignatureVerificationRequest, TrustedProofKey, ValueKind, WarrantRecordFields,
    AGENT_CHANGE_WARRANT_SCHEMA, A_ACTION_TYPE, A_AGENT_RUN_ID, A_DECISION, A_DELEGATION_BYTES,
    A_DELEGATION_ID, A_DIGEST, CHANGE_PROOF_SCHEMA, CHANGE_PROOF_SCHEMA_V2, CHANGE_PROOF_TAG,
    CHANGE_PROOF_TAG_V2, C_BYTES, C_CAPSULE_DIGEST, C_KIND, C_REQUESTED_PROFILE, DURABILITY_FIELDS,
    D_APPEND_OPERATION_ID, D_DIGEST, D_OPERATION_ID, H_FORMAT, H_HASH_ALGORITHM, H_PROFILE,
    H_REPOSITORY_ID, H_SCHEMA, I_BASE_TREE, I_DIGEST, I_INTEGRATED_RESULT_ID, I_INTEGRATED_TREE,
    PCC_MAX_BYTES, PCC_MAX_FRAMED_ITEMS, PCC_MAX_OBJECTS, PCC_MAX_PATHS, PCC_MAX_PROOF_WORK,
    PCC_RECORD_COUNT, PCC_V2_MAX_BYTES, POLICY_BYTES, POLICY_DIGEST, POLICY_EPOCH,
    PUBLICATION_FIELDS, PUB_DIGEST, PUB_MAPPING_RECORD, PUB_ORDINAL_HEAD, P_AGENT_RUN_ID,
    P_CHANGE_ID, P_DELEGATION_ID, P_DIGEST, P_INPUT_OBJECTS, P_OUTPUT_OBJECTS, P_PATHS,
    REPOSITORY_FIELDS, R_GIT_MAPPING, R_GIT_ORDINAL_REVISION, R_GIT_PRESENT, R_PREVIOUS_REVISION,
    R_PREVIOUS_TREE, R_REPOSITORY_ID, STRICT_PROFILE, W_ACTION, W_DELEGATION_ID, W_DIGEST,
    W_EXPIRY, W_ID, W_NOT_BEFORE, W_PATHS, W_POLICY_DIGEST, W_POLICY_EPOCH, W_PRESENT,
    W_PREVIOUS_REVISION, W_PREVIOUS_TREE, W_PROPOSAL_DIGEST, W_REPOSITORY_ID, W_RUN_ID, W_SCHEMA,
    W_USE_KEY,
};

/// Typed policy evidence and its replayed land decision.
#[derive(Debug, Clone, Copy)]
pub struct PccPolicyEvaluation<'a> {
    /// Exact decoded policy being replayed.
    pub policy: &'a pqvcs_wire::policy::Policy,
    /// Decision produced from that exact policy and proposed delta.
    pub decision: &'a PolicyDecision,
    /// Whether that policy requires an ACW for this actor and change.
    pub warrant_required: bool,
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
    /// Optional validated M4 handoff producer-build identifier (for example
    /// `M5BuildEvidenceInput::producer_build_id()`) for producer-build
    /// provenance. When supplied it must match `header.producerBuildId`; when
    /// absent the proof is still evaluated solely on its per-change evidence.
    /// This input never authorizes a change and its performance qualification
    /// is not an authorization predicate.
    pub build_evidence: Option<&'a str>,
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

#[doc(hidden)]
pub fn fixed16(bytes: &[u8]) -> [u8; 16] {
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
    match pqvcs_wire::capsule::decode(capsule_bytes) {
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
    producer_build_id: &str,
) -> Result<(), PccRefusal> {
    let recorded = bytes_field(envelope, RecordKind::Header, 8, "header.producerBuildId")?;
    if recorded != producer_build_id.as_bytes() {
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

#[doc(hidden)]
pub fn check_integration_facts(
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
    if envelope.version == ProofVersion::V1
        && facts.witness_results.as_slice()
            != list_field(
                envelope,
                RecordKind::Publication,
                13,
                "publication.witnessResults",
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
        if let (Ok(b""), Ok(object_id)) = (inline, evidence_object)
            && object_id == sha384(canonical).as_slice()
        {
            missing.remove(&MissingDependency::Object {
                field: "policy.evidenceObjectId",
                object_id: object_id.to_vec(),
            });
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

    if let Some(producer_build_id) = input.build_evidence
        && let Err(error) = check_build_evidence(envelope, producer_build_id)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Repository,
            error,
        );
    }

    if let Some(policy) = input.policy
        && let Err(error) = check_policy_facts(envelope, policy)
    {
        push_hard_or_missing(&mut hard, &mut missing, PccEvidenceCategory::Policy, error);
    }
    if let Some(warrant) = input.warrant {
        let warrant_required = input.policy.map(|policy| policy.warrant_required);
        if let Err(error) = check_warrant_decision(envelope, warrant, warrant_required) {
            push_hard_or_missing(&mut hard, &mut missing, PccEvidenceCategory::Warrant, error);
        }
    }
    if let Some(ref authorization) = input.authorization
        && let Err(error) = check_authorization_facts(authorization)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Authorization,
            error,
        );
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
    if let Some(ref durability) = input.durability
        && let Err(error) = check_durability_facts(envelope, durability)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Durability,
            error,
        );
    }
    if let Some(ref publication) = input.publication
        && let Err(error) = check_publication_facts(envelope, publication)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Publication,
            error,
        );
    }
    if let (Some(warrant), Some(durability)) = (input.warrant, input.durability.as_ref())
        && let Err(error) = check_warrant_durability_binding(warrant, durability)
    {
        push_hard_or_missing(
            &mut hard,
            &mut missing,
            PccEvidenceCategory::Durability,
            error,
        );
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
