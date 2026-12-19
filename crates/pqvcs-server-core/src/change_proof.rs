//! Server-side Proof-Carrying Change assembly, integration capture, and
//! composed M4/M5 decision evaluation.

use std::collections::BTreeSet;
use std::fmt;

use crate::hard_authorization::PolicyDecision;
use crate::m5_handoff::M5BuildEvidenceInput;
use crate::merge::{
    merge_base_set, MergeConflictSet, MergeError, MergeErrorKind, MergeInput, MergeOutcome,
    MergedTree, TreeSnapshot, MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use crate::merge_conflict::MergeConflict as MergeConflictObject;
use crate::proof_composition::{
    compose_proof, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofSubjectPin, ValidatedProofSection,
};
use crate::rec_codec::{Ctx, HashAlg, TypedId};
use crate::verify::{
    ApprovalAssurance, AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound,
    OrderStatus, RedactionStatus, StrictWitnessStatus, TimeTier, VerifierStatus,
    WitnessQuorumStatus,
};
use crate::witness_intake_reconciliation::{
    ProtectedWriteEvaluation, ProtectedWriteRefusal, ReconciliationClockStatus,
};

pub use pqvcs_wire::change_proof::*;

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
    use crate::rec_codec::{put_b, put_id, put_n, put_u64, HashAlg, TypedId};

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
}
