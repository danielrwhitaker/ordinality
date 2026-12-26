//! M5 proof snapshot capture from the local repository state.
//!
//! The capture is pre-acceptance evidence only: it reads the exact operation-log
//! position and working-copy scan result, but never appends an operation, saves
//! WC_State or writes to Git. Callers must pass the same [`OpIndex`] they passed
//! to [`scan_revision`], before any mutation of either.
//!
//! Paths are the flattened tree entries whose presence, kind or target differs
//! between the previous root tree and the scan output. Input objects are the
//! previous view, revision and root tree plus every target or directory-tree
//! object at those paths; output objects are the same projection of the
//! proposed view, revision and tree. They are exact affected-object sets, not
//! full object closures.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{
    op_type, verify_warrant_device_signature, ActionRecord, AgentChangeWarrant, SignedRecord,
    StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{
    authorization_digest as canonical_authorization_digest,
    authorization_record as build_authorization_record, canonical_policy_digest,
    first_uncovered_sorted, is_strictly_ascending, policy_record as build_policy_record,
    proposal_digest as canonical_proposal_digest, proposal_record as build_proposal_record,
    publication_digest as canonical_publication_digest,
    publication_record as build_publication_record, repository_record as build_repository_record,
    warrant_digest as canonical_warrant_digest, warrant_record as build_warrant_record,
    AuthorizationRecordFields, PccAuthorizationFacts, PccPublicationFacts, PccPublicationOutcome,
    PccRefusal, PolicyRecordFields, ProofRecord, ProposalRecordFields, PublicationRecordFields,
    RefusalCode, RepositoryRecordFields, WarrantRecordFields, PCC_MAX_OBJECTS, PCC_MAX_PATHS,
};

use crate::git::{
    binary::Git,
    colocate, config, mapping, refs,
    validate::{self, BridgeViolation},
};
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;
use crate::wc::scan::{scan_revision, RevisionScan};
use crate::wc::tree::{join, TreeBudget};
use crate::CliError;

const DIGEST_LEN: usize = 48;
const ZERO_DELEGATION: [u8; DIGEST_LEN] = [0; DIGEST_LEN];
const GIT_CONVERSION: &[u8] = b"ord-git-sync/v1";

/// A proof snapshot capture failure.
#[derive(Debug, thiserror::Error)]
pub enum ProofSnapshotError {
    /// A repository, object or Git operation failed.
    #[error(transparent)]
    Cli(#[from] CliError),
    /// Canonical PCC record construction failed closed.
    #[error(transparent)]
    Pcc(#[from] PccRefusal),
    /// The scan contained no proposed change.
    #[error("proof snapshot requires a changed working-copy scan")]
    UnchangedScan,
    /// The operation log has no current view.
    #[error("proof snapshot requires an initialized operation log")]
    NoCurrentView,
    /// PCC evidence is fixed to SHA-384 object digests.
    #[error("proof snapshot requires SHA-384 repository object IDs")]
    UnsupportedHash,
    /// A canonical object list repeated an object.
    #[error("proof snapshot object list is not duplicate-free")]
    DuplicateObject,
    /// A canonical object list exceeds the PCC object bound.
    #[error("proof snapshot object list exceeds the PCC object bound")]
    TooManyObjects,
    /// The changed-path list exceeds the PCC path bound.
    #[error("proof snapshot path list exceeds the PCC path bound")]
    TooManyPaths,
    /// A changed path is not canonical repository-relative byte form.
    #[error("proof snapshot changed path is not canonical repository-relative bytes: {0}")]
    NonCanonicalChangedPath(&'static str),
    /// Two distinct changed paths name the same entry under repository name folding.
    #[error("proof snapshot changed paths collide under repository name normalization")]
    NormalizationCollision,
    /// The scan output does not decode to the expected tree.
    #[error("working-copy scan output is internally inconsistent")]
    InconsistentScan,
    /// A colocated Git repository could not be observed.
    #[error("colocated Git is unavailable: {0}")]
    GitUnavailable(&'static str),
    /// Live Git and the bridge disagree about the object format.
    #[error("colocated Git object format differs from the bridge configuration")]
    GitFormatMismatch,
    /// Required post-acceptance Git publication evidence is absent.
    #[error("colocated Git publication evidence is unavailable: {0}")]
    GitPublicationUnavailable(&'static str),
}

impl From<KernelError> for ProofSnapshotError {
    fn from(error: KernelError) -> Self {
        Self::Cli(CliError::from(error))
    }
}

/// Authority scope identifiers supplied by the caller.
///
/// A local M2 repository does not yet persist these M4/M5 identifiers, so the
/// proof orchestration layer must pin them explicitly instead of inventing them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityScope {
    /// Authority domain identifier.
    pub authority_domain: [u8; 16],
    /// Authority journal identifier.
    pub authority_journal_id: [u8; 16],
    /// Target log identifier.
    pub target_log_id: [u8; 16],
}

/// Exact previous Ordinality state used by the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySnapshot {
    /// Local repository identifier.
    pub repository_id: [u8; 16],
    /// Repository format number.
    pub repository_format: u64,
    /// Repository object hash algorithm name.
    pub hash_algorithm: Vec<u8>,
    /// Repository signature profile identifier.
    pub profile: Vec<u8>,
    /// Previous working-copy revision object digest.
    pub previous_revision: [u8; DIGEST_LEN],
    /// Previous view object digest.
    pub previous_view: [u8; DIGEST_LEN],
    /// Previous root tree object digest.
    pub previous_tree: [u8; DIGEST_LEN],
    /// Zero-based position of the previous operation.
    pub previous_log_position: u64,
    /// Point-in-time colocated Git observation.
    pub git: GitObservationSnapshot,
}

/// Canonical projection of the colocated Git observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObservationSnapshot {
    /// Whether the repository is colocated with Git.
    pub present: bool,
    /// `sha1` or `sha256` when present; empty otherwise.
    pub object_format: Vec<u8>,
    /// Full branch ref when attached or unborn; empty when detached or absent.
    pub branch: Vec<u8>,
    /// Raw Git head object ID bytes; empty when unborn or absent.
    pub head: Vec<u8>,
    /// Latest Git sync record object digest; empty when no sync exists.
    pub mapping_record: Vec<u8>,
    /// Ordinality revision mapped to the observed head; empty when unborn or absent.
    pub ordinal_revision: Vec<u8>,
    /// Conversion settings identifier.
    pub conversion: Vec<u8>,
}

impl GitObservationSnapshot {
    fn absent() -> Self {
        Self {
            present: false,
            object_format: Vec::new(),
            branch: Vec::new(),
            head: Vec::new(),
            mapping_record: Vec::new(),
            ordinal_revision: Vec::new(),
            conversion: Vec::new(),
        }
    }
}

/// Canonical proposal evidence captured from one working-copy scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalSnapshot {
    /// Proposed change object digest.
    pub change_id: [u8; DIGEST_LEN],
    /// Parent object digests in byte-wise canonical order.
    pub parent_ids: Vec<[u8; DIGEST_LEN]>,
    /// Byte-wise sorted unique changed repository-relative paths.
    pub paths: Vec<Vec<u8>>,
    /// Input object digests in byte-wise canonical order.
    pub input_object_ids: Vec<[u8; DIGEST_LEN]>,
    /// Output object digests in byte-wise canonical order.
    pub output_object_ids: Vec<[u8; DIGEST_LEN]>,
    /// Plain SHA-384 digest of the exact caller-supplied intent bytes.
    pub intent_digest: [u8; DIGEST_LEN],
    /// Agent run identifier, or `None` for a person.
    pub agent_run_id: Option<[u8; 16]>,
    /// Delegation entry digest, or `None` for a person.
    pub delegation_id: Option<[u8; DIGEST_LEN]>,
    /// Canonical domain-separated PCC proposal digest.
    pub proposal_digest: [u8; DIGEST_LEN],
}

impl ProposalSnapshot {
    fn record_fields(&self, digest: [u8; DIGEST_LEN]) -> ProposalRecordFields {
        ProposalRecordFields {
            change_id: self.change_id.to_vec(),
            parent_ids: self.parent_ids.iter().map(|id| id.to_vec()).collect(),
            paths: self.paths.clone(),
            input_object_ids: self.input_object_ids.iter().map(|id| id.to_vec()).collect(),
            output_object_ids: self
                .output_object_ids
                .iter()
                .map(|id| id.to_vec())
                .collect(),
            intent_digest: self.intent_digest.to_vec(),
            agent_run_id: self.agent_run_id.map_or_else(Vec::new, |run| run.to_vec()),
            delegation_id: self.delegation_id.unwrap_or(ZERO_DELEGATION).to_vec(),
            proposal_digest: digest.to_vec(),
        }
    }

    /// Builds the canonical PCC proposal record for this snapshot.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_proposal_record(
            self.record_fields(self.proposal_digest),
        )?)
    }
}

/// One exact pre-acceptance proof snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSnapshot {
    /// Explicit authority scope pinned by the caller.
    pub authority: AuthorityScope,
    /// Repository and previous-state evidence.
    pub repository: RepositorySnapshot,
    /// Proposal evidence.
    pub proposal: ProposalSnapshot,
}

impl ProofSnapshot {
    /// Builds the canonical PCC repository record for this snapshot.
    pub fn repository_record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        let git = &self.repository.git;
        Ok(build_repository_record(RepositoryRecordFields {
            authority_domain: self.authority.authority_domain.to_vec(),
            repository_id: self.repository.repository_id.to_vec(),
            authority_journal_id: self.authority.authority_journal_id.to_vec(),
            target_log_id: self.authority.target_log_id.to_vec(),
            previous_revision: self.repository.previous_revision.to_vec(),
            previous_view: self.repository.previous_view.to_vec(),
            previous_tree: self.repository.previous_tree.to_vec(),
            previous_log_position: self.repository.previous_log_position,
            git_present: git.present,
            git_object_format: git.object_format.clone(),
            git_branch: git.branch.clone(),
            git_head: git.head.clone(),
            git_mapping_record: git.mapping_record.clone(),
            git_ordinal_revision: git.ordinal_revision.clone(),
            git_conversion: git.conversion.clone(),
        })?)
    }

    /// Builds the canonical PCC proposal record for this snapshot.
    pub fn proposal_record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        self.proposal.record()
    }
}

/// One machine-readable policy rule outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRuleDecision {
    /// Stable rule identifier or canonical rule bytes.
    pub rule: Vec<u8>,
    /// Stable per-rule decision token.
    pub decision: Vec<u8>,
    /// Stable machine-readable reason.
    pub reason: Vec<u8>,
}

/// One machine-readable authorization reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationReason {
    /// Stable refusal or allowance code.
    pub code: Vec<u8>,
    /// Offending repository-relative path, when path-scoped.
    pub path: Option<Vec<u8>>,
    /// Stable rule identifier or canonical rule bytes.
    pub rule: Vec<u8>,
}

fn frame_fields(parts: &[&[u8]]) -> Result<Vec<u8>, ProofSnapshotError> {
    let mut out = Vec::new();
    let count = u32::try_from(parts.len())
        .map_err(|_| PccRefusal::new(RefusalCode::PccResourceLimit, "authorization.reasonSet"))?;
    out.extend_from_slice(&count.to_be_bytes());
    for part in parts {
        let len = u32::try_from(part.len()).map_err(|_| {
            PccRefusal::new(RefusalCode::PccResourceLimit, "authorization.reasonSet")
        })?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

impl PolicyRuleDecision {
    /// Canonical frame for the `(rule, decision, reason)` row.
    pub fn frame(&self) -> Result<Vec<u8>, ProofSnapshotError> {
        frame_fields(&[&self.rule, &self.decision, &self.reason])
    }
}

impl AuthorizationReason {
    /// Canonical frame for the `(code, path, rule)` row; an absent path is empty.
    pub fn frame(&self) -> Result<Vec<u8>, ProofSnapshotError> {
        frame_fields(&[&self.code, self.path.as_deref().unwrap_or(&[]), &self.rule])
    }
}

/// Exact policy evidence supplied before mutation.
#[derive(Debug, Clone)]
pub struct PolicyEvidenceInput<'a> {
    /// Policy identifier.
    pub policy_id: [u8; DIGEST_LEN],
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version.
    pub version: u64,
    /// Exact canonical policy bytes.
    pub bytes: &'a [u8],
    /// Retained evidence object digest when object-backed.
    pub evidence_object_id: Option<[u8; DIGEST_LEN]>,
    /// Exact per-rule decisions used for this change.
    pub rule_decisions: &'a [PolicyRuleDecision],
}

/// Canonical policy evidence captured before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Canonical policy record fields.
    pub fields: PolicyRecordFields,
}

impl PolicySnapshot {
    /// Builds the canonical PCC policy record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_policy_record(self.fields.clone())?)
    }
}

/// Captures exact policy bytes, digest and rule decisions without mutating repository state.
pub fn capture_policy(
    input: PolicyEvidenceInput<'_>,
) -> Result<PolicySnapshot, ProofSnapshotError> {
    if input.bytes.is_empty() {
        return Err(PccRefusal::new(RefusalCode::PccPolicyMissing, "policy.bytes").into());
    }
    let mut decisions = Vec::with_capacity(input.rule_decisions.len());
    for decision in input.rule_decisions {
        decisions.push(decision.frame()?);
    }
    let fields = PolicyRecordFields {
        policy_id: input.policy_id.to_vec(),
        epoch: input.epoch,
        version: input.version,
        bytes: input.bytes.to_vec(),
        evidence_object_id: input
            .evidence_object_id
            .map_or_else(Vec::new, |id| id.to_vec()),
        rule_decisions: decisions,
        policy_digest: canonical_policy_digest(input.bytes).to_vec(),
    };
    let snapshot = PolicySnapshot { fields };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Canonical warrant evidence extracted from a signed ACW before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarrantSnapshot {
    /// Canonical warrant record fields.
    pub fields: WarrantRecordFields,
}

impl WarrantSnapshot {
    /// Builds the canonical PCC warrant record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_warrant_record(self.fields.clone())?)
    }
}

fn action_name(code: u64) -> &'static [u8] {
    match code {
        1 => b"Land",
        2 => b"Review",
        3 => b"Approval",
        4 => b"PermissionChange",
        5 => b"AgentRunStart",
        6 => b"Redaction",
        7 => b"Undo",
        8 => b"QuarantineDecision",
        9 => b"Attestation",
        _ => b"KeyChange",
    }
}

/// Captures exact signed ACW bytes and every warrant binding before mutation.
pub fn capture_warrant(
    warrant: &SignedRecord<AgentChangeWarrant>,
) -> Result<WarrantSnapshot, ProofSnapshotError> {
    let decoded = warrant.decode_record().map_err(|_| {
        ProofSnapshotError::Pcc(PccRefusal::new(
            RefusalCode::AcwMalformed,
            "warrant.signedAcwBytes",
        ))
    })?;
    let mut fields = WarrantRecordFields {
        present: true,
        schema: pqvcs_wire_proofs::change_proof::AGENT_CHANGE_WARRANT_SCHEMA.to_vec(),
        warrant_id: decoded.warrant_id.clone(),
        nonce: decoded.nonce.clone(),
        repository_id: decoded.repository.clone(),
        branch_or_target: decoded.branch_or_target.clone(),
        run_id: decoded.run.clone(),
        delegation_id: decoded.delegation.clone(),
        agent_key_id: decoded.agent_key.as_bytes().to_vec(),
        delegator_key_id: decoded.delegator_key.as_bytes().to_vec(),
        action: action_name(decoded.action.code()).to_vec(),
        action_code: decoded.action.code(),
        paths: decoded.paths.clone(),
        previous_revision: decoded.previous_revision.digest().to_vec(),
        previous_tree: decoded.previous_tree.digest().to_vec(),
        proposal_digest: decoded.proposal.digest().to_vec(),
        policy_digest: decoded.policy_digest.digest().to_vec(),
        policy_epoch: decoded.policy_epoch,
        not_before: decoded.not_before,
        expiry: decoded.expiry,
        maximum_one_use_window: decoded.maximum_one_use_window,
        use_key_id: decoded.use_key.digest().to_vec(),
        signed_acw_bytes: warrant.payload.clone(),
        device_signature_bytes: warrant.signature.bytes().to_vec(),
        warrant_digest: vec![0; DIGEST_LEN],
    };
    fields.warrant_digest =
        canonical_warrant_digest(&build_warrant_record(fields.clone())?)?.to_vec();
    let snapshot = WarrantSnapshot { fields };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Captures the canonical absent-warrant evidence for a device-signed human
/// change. The warrant record remains present in the PCC envelope so the
/// eight evidence categories retain their fixed shape, but every ACW binding
/// is empty or zero-filled and no signed ACW bytes are claimed.
pub fn capture_human_warrant() -> Result<WarrantSnapshot, ProofSnapshotError> {
    let mut fields = WarrantRecordFields {
        present: false,
        schema: Vec::new(),
        warrant_id: vec![0; DIGEST_LEN],
        nonce: vec![0; 16],
        repository_id: vec![0; 16],
        branch_or_target: Vec::new(),
        run_id: Vec::new(),
        delegation_id: vec![0; DIGEST_LEN],
        agent_key_id: vec![0; DIGEST_LEN],
        delegator_key_id: vec![0; DIGEST_LEN],
        action: Vec::new(),
        action_code: 0,
        paths: Vec::new(),
        previous_revision: vec![0; DIGEST_LEN],
        previous_tree: vec![0; DIGEST_LEN],
        proposal_digest: vec![0; DIGEST_LEN],
        policy_digest: vec![0; DIGEST_LEN],
        policy_epoch: 0,
        not_before: 0,
        expiry: 0,
        maximum_one_use_window: 0,
        use_key_id: vec![0; DIGEST_LEN],
        signed_acw_bytes: Vec::new(),
        device_signature_bytes: Vec::new(),
        warrant_digest: vec![0; DIGEST_LEN],
    };
    fields.warrant_digest =
        canonical_warrant_digest(&build_warrant_record(fields.clone())?)?.to_vec();
    let snapshot = WarrantSnapshot { fields };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Verifies that `signed_warrant` matches the delegation's delegator and agent
/// keys and carries a valid cryptographic signature under `delegator_key` for
/// `profile`.
pub fn verify_warrant_authority(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    warrant: &WarrantSnapshot,
    delegator_key: &PublicKey,
    agent_key_id: &KeyId,
    profile: Profile,
) -> Result<(), PccRefusal> {
    if warrant.fields.delegator_key_id != delegator_key.key_id().as_bytes() {
        return Err(PccRefusal::new(
            RefusalCode::AcwKeyMismatch,
            "warrant.delegatorKeyId",
        ));
    }
    if warrant.fields.agent_key_id != agent_key_id.as_bytes() {
        return Err(PccRefusal::new(
            RefusalCode::AcwKeyMismatch,
            "warrant.agentKeyId",
        ));
    }
    verify_warrant_device_signature(signed_warrant, profile, delegator_key)
        .map_err(|_| PccRefusal::new(RefusalCode::AcwSignatureInvalid, "warrant.signature"))?;
    Ok(())
}

fn first_uncovered_path<'a>(required: &'a [Vec<u8>], allowed: &[Vec<u8>]) -> Option<&'a [u8]> {
    if is_strictly_ascending(required) && is_strictly_ascending(allowed) {
        first_uncovered_sorted(required, allowed)
    } else {
        let allowed_set: HashSet<&[u8]> = allowed.iter().map(Vec::as_slice).collect();
        required
            .iter()
            .map(Vec::as_slice)
            .find(|path| !allowed_set.contains(path))
    }
}

/// Checks exact pre-mutation warrant bindings and returns the first stable refusal.
pub fn validate_warrant_binding(
    warrant: &WarrantSnapshot,
    repository: &RepositorySnapshot,
    proposal: &ProposalSnapshot,
    policy: &PolicySnapshot,
) -> Result<(), PccRefusal> {
    let f = &warrant.fields;
    if f.repository_id != repository.repository_id {
        return Err(PccRefusal::new(
            RefusalCode::AcwRepositoryMismatch,
            "warrant.repositoryId",
        ));
    }
    if f.run_id
        != proposal
            .agent_run_id
            .map_or_else(Vec::new, |run| run.to_vec())
    {
        return Err(PccRefusal::new(
            RefusalCode::AcwRunMismatch,
            "warrant.runId",
        ));
    }
    if f.delegation_id != proposal.delegation_id.unwrap_or(ZERO_DELEGATION) {
        return Err(PccRefusal::new(
            RefusalCode::AcwDelegationMismatch,
            "warrant.delegationId",
        ));
    }
    if f.action != b"Land" || f.action_code != 1 {
        return Err(PccRefusal::new(
            RefusalCode::AcwActionMismatch,
            "warrant.action",
        ));
    }
    if let Some(path) = first_uncovered_path(&proposal.paths, &f.paths) {
        return Err(PccRefusal::at_path(
            RefusalCode::AcwScope,
            "warrant.paths",
            path,
        ));
    }
    if f.paths != proposal.paths {
        return Err(PccRefusal::new(
            RefusalCode::AcwPathSetMismatch,
            "warrant.paths",
        ));
    }
    if f.previous_revision != repository.previous_revision
        || f.previous_tree != repository.previous_tree
    {
        return Err(PccRefusal::new(
            RefusalCode::AcwPreviousMismatch,
            "warrant.previous",
        ));
    }
    if f.policy_digest != policy.fields.policy_digest || f.policy_epoch != policy.fields.epoch {
        return Err(PccRefusal::new(
            RefusalCode::AcwPolicyMismatch,
            "warrant.policy",
        ));
    }
    if f.proposal_digest != proposal.proposal_digest {
        return Err(PccRefusal::new(
            RefusalCode::AcwResultMismatch,
            "warrant.proposal",
        ));
    }
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&repository.repository_id);
    preimage.extend_from_slice(&f.warrant_id);
    preimage.extend_from_slice(&proposal.proposal_digest);
    if f.use_key_id != HashAlgorithm::Sha384.digest(&preimage) {
        return Err(PccRefusal::new(
            RefusalCode::AcwUseKeyMismatch,
            "warrant.useKey",
        ));
    }
    if f.maximum_one_use_window == 0
        || f.not_before > f.expiry
        || f.expiry.saturating_sub(f.not_before) > f.maximum_one_use_window
    {
        return Err(PccRefusal::new(
            RefusalCode::AcwWindowInvalid,
            if f.maximum_one_use_window == 0 {
                "warrant.maximumOneUseWindow"
            } else {
                "warrant.notBefore"
            },
        ));
    }
    Ok(())
}

/// Machine-readable authorization decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDecision {
    /// Authorization allows the exact action.
    Allow,
    /// Authorization denies the exact action.
    Deny,
}

/// Exact signed-action and delegation evidence supplied before mutation.
#[derive(Debug)]
pub struct AuthorizationEvidenceInput<'a> {
    /// Canonical signed action. Signing is evidence creation only; it mutates no repository state.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Signer selected through the existing CLI key/agent path.
    pub signer: &'a Signer,
    /// Repository signature profile.
    pub profile: Profile,
    /// Replayed authorization decision.
    pub decision: AuthorizationDecision,
    /// Exact machine-readable reason set, including exact refusal causes for a denial.
    pub reasons: &'a [AuthorizationReason],
}

/// Canonical authorization evidence captured before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationSnapshot {
    /// Canonical authorization record fields.
    pub fields: AuthorizationRecordFields,
    /// Typed signer/delegation/decision status retained for the M5-1.4 authorization decision.
    pub signer_status: PccAuthorizationFacts,
}

impl AuthorizationSnapshot {
    /// Builds the canonical PCC authorization record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_authorization_record(self.fields.clone())?)
    }
}

fn digests(ids: &[ObjectId]) -> Vec<&[u8]> {
    ids.iter().map(|id| id.digest()).collect()
}

/// Captures signed action, delegation, signer status, decision and exact reasons before mutation.
pub fn capture_authorization(
    proposal: &ProposalSnapshot,
    input: AuthorizationEvidenceInput<'_>,
) -> Result<AuthorizationSnapshot, ProofSnapshotError> {
    let action = input.action.decode_record().map_err(|_| {
        ProofSnapshotError::Pcc(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.signedActionBytes",
        ))
    })?;
    if input
        .action
        .verify(input.profile, input.signer.key().public())
        .is_err()
    {
        return Err(PccRefusal::new(
            RefusalCode::PccActionSignatureInvalid,
            "authorization.signature",
        )
        .into());
    }
    let signer_key = input.signer.key().key_id().as_bytes().to_vec();
    if action.actor.as_bytes() != signer_key.as_slice() {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action.actorKeyId",
        )
        .into());
    }
    let (run, delegation_id, delegation_bytes, delegation_valid) = match input.signer {
        Signer::Device(_) => (Vec::new(), ZERO_DELEGATION.to_vec(), Vec::new(), None),
        Signer::Agent {
            delegation,
            delegation_id,
            run,
            ..
        } => (
            run.to_vec(),
            delegation_id.clone(),
            StoredRecord::from_signed(delegation).encode()?,
            Some(true),
        ),
    };
    if run
        != proposal
            .agent_run_id
            .map_or_else(Vec::new, |id| id.to_vec())
        || delegation_id != proposal.delegation_id.unwrap_or(ZERO_DELEGATION)
        || action.agent_run.as_deref().unwrap_or(&[]) != run.as_slice()
        || action.delegation.as_deref().unwrap_or(&ZERO_DELEGATION) != delegation_id.as_slice()
    {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.delegation",
        )
        .into());
    }
    let inputs = proposal
        .input_object_ids
        .iter()
        .map(<[u8; DIGEST_LEN]>::as_slice)
        .collect::<Vec<_>>();
    let outputs = proposal
        .output_object_ids
        .iter()
        .map(<[u8; DIGEST_LEN]>::as_slice)
        .collect::<Vec<_>>();
    if action.scope.paths != proposal.paths
        || digests(&action.inputs) != inputs
        || digests(&action.outputs) != outputs
    {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationMismatch,
            "authorization.action",
        )
        .into());
    }
    let mut reasons = Vec::with_capacity(input.reasons.len());
    for reason in input.reasons {
        reasons.push(reason.frame()?);
    }
    if reasons.is_empty() {
        return Err(PccRefusal::new(
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.reasonSet",
        )
        .into());
    }
    let mut fields = AuthorizationRecordFields {
        signed_action_bytes: input.action.payload.clone(),
        action_type: action_name(action.action_type.code()).to_vec(),
        action_code: action.action_type.code(),
        actor_key_id: action.actor.as_bytes().to_vec(),
        agent_run_id: run,
        delegation_id,
        paths: action.scope.paths.clone(),
        input_object_ids: action
            .inputs
            .iter()
            .map(|id| id.digest().to_vec())
            .collect(),
        output_object_ids: action
            .outputs
            .iter()
            .map(|id| id.digest().to_vec())
            .collect(),
        signer_key_id: signer_key,
        signature_algorithm: input.action.signature.alg().id().to_vec(),
        signature_bytes: input.action.signature.bytes().to_vec(),
        delegation_bytes,
        decision: match input.decision {
            AuthorizationDecision::Allow => b"allow".to_vec(),
            AuthorizationDecision::Deny => b"deny".to_vec(),
        },
        reason_set: reasons,
        authorization_digest: vec![0; DIGEST_LEN],
    };
    fields.authorization_digest =
        canonical_authorization_digest(&build_authorization_record(fields.clone())?)?.to_vec();
    let snapshot = AuthorizationSnapshot {
        fields,
        signer_status: PccAuthorizationFacts {
            action_signature_valid: true,
            delegation_valid,
            decision_allow: input.decision == AuthorizationDecision::Allow,
        },
    };
    let _ = snapshot.record()?;
    Ok(snapshot)
}

/// Input binding the post-acceptance Git publication to the pre-publication
/// observation and the accepted Ordinality result.
#[derive(Debug, Clone, Copy)]
pub struct GitPublicationInput<'a> {
    /// Git observation captured before the accepted mutation.
    pub before: &'a GitObservationSnapshot,
    /// Accepted Ordinality change/result object digest.
    pub ordinal_head: [u8; DIGEST_LEN],
}

/// Canonical publication evidence captured after the Git export operation is
/// durable. The exact `GitSyncRecord` bytes are the publication receipt; the
/// record digest is the mapping-record binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationSnapshot {
    /// Canonical publication record fields.
    pub fields: PublicationRecordFields,
    /// Typed facts consumed by PCC composition.
    pub facts: PccPublicationFacts,
    /// Decoded sync record after durable acceptance.
    pub sync_record: GitSyncRecord,
    /// Object digest of `sync_record`.
    pub sync_record_id: [u8; DIGEST_LEN],
}

impl PublicationSnapshot {
    /// Builds the canonical PCC publication record.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_publication_record(self.fields.clone())?)
    }
}

fn sync_ref_map(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

fn publication_head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

fn sync_matches_state(sync: &GitSyncRecord, state: &refs::GitState) -> bool {
    sync.head == state.head && sync_ref_map(sync) == state.refs
}

fn publication_refusal(code: RefusalCode, field: &'static str) -> ProofSnapshotError {
    ProofSnapshotError::Pcc(PccRefusal::new(code, field))
}

/// Captures Git colocation publication assurance after the bridge's export
/// operation has been appended durably.
///
/// This function is observation-only: it never writes refs, objects, markers,
/// WC_State, or operations. It rereads the exact stored `GitSyncRecord`, the
/// live Git ref/HEAD state, the published commit object, and the bridge mapping.
/// A post-export drift is represented as a typed race outcome rather than as a
/// successful publication; the existing Git recovery owner remains unchanged.
pub fn capture_git_publication(
    repo: &Repo,
    idx: &OpIndex,
    input: GitPublicationInput<'_>,
) -> Result<PublicationSnapshot, ProofSnapshotError> {
    if !input.before.present {
        return Err(publication_refusal(
            RefusalCode::PccPublicationMissing,
            "publication.kind",
        ));
    }
    let Some(bridge) = colocate::read_config(repo)? else {
        return Err(ProofSnapshotError::GitPublicationUnavailable(
            "repository is not colocated",
        ));
    };
    let git = Git::find(repo.root()).map_err(|e| ProofSnapshotError::GitUnavailable(e.0))?;
    let git_config = config::read_uncached(&git)?;
    if git_config.object_format != bridge.object_format {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }

    let (reread_idx, _) = OpIndex::open_read_only(repo)?;
    if reread_idx.git_syncs() != idx.git_syncs() {
        return Err(ProofSnapshotError::InconsistentScan);
    }
    let Some(sync_id) = reread_idx.git_syncs().last().cloned() else {
        return Err(ProofSnapshotError::GitPublicationUnavailable(
            "no durable Git sync operation",
        ));
    };
    let sync_bytes = repo.store().get(&sync_id)?;
    if ObjectId::of_encoded(repo.config().hash, &sync_bytes) != sync_id {
        return Err(ProofSnapshotError::InconsistentScan);
    }
    let sync = GitSyncRecord::decode(&sync_bytes).map_err(KernelError::from)?;
    let mut expected_format = Some(git_config.object_format);
    if validate::check_object_format(
        &mut expected_format,
        sync.format,
        format!("git sync record {}", sync_id.render()),
    )
    .is_err()
    {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }
    let state = refs::read_state(git.git_dir(), &git_config, &git)?;
    let sync_refs = sync_ref_map(&sync);
    let state_matches = sync_matches_state(&sync, &state);
    let mut outcome = if state_matches {
        PccPublicationOutcome::Published
    } else {
        PccPublicationOutcome::Race
    };

    let target_ref = match &sync.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => name.clone(),
        HeadState::Detached(_) => Vec::new(),
    };
    let head_commit = publication_head_commit(&sync.head, &sync_refs);
    let mut after_git_commit = Vec::new();
    let mut git_tree = Vec::new();
    if target_ref != input.before.branch {
        return Err(publication_refusal(
            RefusalCode::PccPublicationMismatch,
            "publication.targetRef",
        ));
    }
    if let Some(commit) = &head_commit {
        if validate::check_object_format(
            &mut expected_format,
            commit.format(),
            "publication head commit",
        )
        .is_err()
        {
            return Err(ProofSnapshotError::GitFormatMismatch);
        }
        after_git_commit = commit.bytes().to_vec();
        let mut reader = crate::git::objects::CatFile::start(&git)?;
        let object = reader.read(commit)?;
        let Some((GitObjectType::Commit, body)) = object else {
            return Err(publication_refusal(
                RefusalCode::PccPublicationIndeterminate,
                "publication.afterGitCommit",
            ));
        };
        if let HeadState::Attached(name) = &sync.head
            && sync_refs.get(name) != Some(commit)
        {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.targetRef",
            ));
        }

        let ordinal_id = ObjectId::from_digest(HashAlgorithm::Sha384, &input.ordinal_head)?;
        let ordinal_change = decode_change(repo.store(), &ordinal_id)?;
        let before_commit = if input.before.head.is_empty() {
            None
        } else {
            Some(GitId::new(git_config.object_format, &input.before.head)?)
        };

        let mut decoded_records = Vec::with_capacity(sync.commits.len());
        let mut sync_git_ids = HashSet::with_capacity(sync.commits.len());
        for record_id in &sync.commits {
            let record_bytes = repo.store().get(record_id)?;
            if ObjectId::of_encoded(repo.config().hash, &record_bytes) != *record_id {
                return Err(ProofSnapshotError::InconsistentScan);
            }
            let record = GitCommitRecord::decode(&record_bytes).map_err(KernelError::from)?;
            sync_git_ids.insert(record.id.clone());
            decoded_records.push(record);
        }
        if validate::validate_sync_revisions(op_type::GIT_EXPORT, &sync, &decoded_records).is_err()
        {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.mappingRecord",
            ));
        }

        let prior_count = reread_idx.git_sync_entries().len().saturating_sub(1);
        let mut prior_mapping = mapping::load_prefix(repo, &reread_idx, prior_count)?;

        let mismatch = |field| publication_refusal(RefusalCode::PccPublicationMismatch, field);
        let mut batch_first_parents: HashMap<GitId, Option<GitId>> =
            HashMap::with_capacity(decoded_records.len());
        let mut matching_records = 0usize;
        for (record_id, record) in sync.commits.iter().zip(&decoded_records) {
            let record_change = decode_change(repo.store(), &record.revision)?;
            let validated = validate::validate_commit_record(
                record_id,
                record,
                &mut expected_format,
                Some(Origin::Exported),
                &record_change,
                &prior_mapping,
                None,
                Some(&sync_git_ids),
            )
            .map_err(|violation| match violation {
                BridgeViolation::FormatMismatch { .. } => ProofSnapshotError::GitFormatMismatch,
                BridgeViolation::BodyHashMismatch { .. } => mismatch("publication.afterGitCommit"),
                BridgeViolation::MissingChangeHeader { .. }
                | BridgeViolation::ChangeHeaderMismatch { .. } => {
                    mismatch("publication.ordinalHead")
                }
                _ => mismatch("publication.mappingRecord"),
            })?;
            validate::validate_parent_order(
                &validated.non_boundary_parents,
                &sync_git_ids,
                &prior_mapping,
            )
            .map_err(|_| mismatch("publication.mappingRecord"))?;
            if record.id == *commit {
                matching_records = matching_records.saturating_add(1);
                if record.body != body {
                    return Err(mismatch("publication.mappingRecord"));
                }
                if validated.change_header != Some(ordinal_change.id) {
                    return Err(mismatch("publication.ordinalHead"));
                }
                if record.revision != ordinal_id {
                    return Err(mismatch("publication.mappingRecord"));
                }
                git_tree = validated.tree.bytes().to_vec();
            }
            batch_first_parents.insert(record.id.clone(), validated.parents.first().cloned());
            prior_mapping.add_commit(record_id, record);
        }
        if matching_records != 1 {
            return Err(mismatch("publication.mappingRecord"));
        }
        let mut cursor = Some(commit);
        for _ in 0..decoded_records.len() {
            let Some(first_parent) = cursor.and_then(|id| batch_first_parents.get(id)) else {
                break;
            };
            cursor = first_parent.as_ref();
            if cursor == before_commit.as_ref() {
                break;
            }
        }
        if cursor != before_commit.as_ref() {
            return Err(mismatch("publication.beforeGitHead"));
        }
        let mapping = mapping::load(repo, &reread_idx)?;
        let mapped = mapping
            .revision_for_git(commit)
            .ok_or_else(|| mismatch("publication.ordinalHead"))?;
        if object48(mapped)? != input.ordinal_head
            || mapping.git_for_revision(&ordinal_id) != Some(commit)
        {
            return Err(mismatch("publication.ordinalHead"));
        }
    } else if !input.before.head.is_empty() {
        return Err(publication_refusal(
            RefusalCode::PccPublicationIndeterminate,
            "publication.afterGitCommit",
        ));
    }
    if outcome == PccPublicationOutcome::Race && head_commit.is_none() {
        outcome = PccPublicationOutcome::Indeterminate;
    }

    let mapping_record = object48(&sync_id)?.to_vec();
    let publication_reread = true;
    let publication_status = match outcome {
        PccPublicationOutcome::Published => b"published".to_vec(),
        PccPublicationOutcome::Race => b"race".to_vec(),
        PccPublicationOutcome::Indeterminate => b"indeterminate".to_vec(),
    };
    let facts = PccPublicationFacts {
        outcome,
        kind: b"git-colocation".to_vec(),
        target_ref,
        before_git_head: input.before.head.clone(),
        after_git_commit,
        git_tree,
        ordinal_head: input.ordinal_head.to_vec(),
        mapping_record,
        publication_receipt: sync_bytes,
        publication_reread,
        publication_status,
        witness_required: false,
        strict_witness_required: false,
        witness_results: Vec::new(),
        witness_intake_reconciliation_evidence: Vec::new(),
        witness_intake_reconciliation: None,
    };
    let mut fields = PublicationRecordFields::from_facts(&facts, vec![0; DIGEST_LEN]);
    let unsigned = build_publication_record(fields.clone())?;
    let digest = canonical_publication_digest(&unsigned)?;
    fields.publication_digest = digest.to_vec();
    let _ = build_publication_record(fields.clone())?;
    let sync_record_id = object48(&sync_id)?;
    Ok(PublicationSnapshot {
        fields,
        facts,
        sync_record: sync,
        sync_record_id,
    })
}

/// Inputs that cannot be derived from the repository alone.
#[derive(Debug, Clone, Copy)]
pub struct CaptureInput<'a> {
    /// Authority scope pinned by the proof orchestrator.
    pub authority: AuthorityScope,
    /// Signer selected through the existing CLI key/agent path.
    pub signer: &'a Signer,
    /// Exact canonical intent bytes to digest.
    pub intent: &'a [u8],
}

/// The scan and the proof snapshot captured from it.
#[derive(Debug)]
pub struct CapturedSnapshot {
    /// The working-copy scan. Its WC_State remains unsaved.
    pub scan: RevisionScan,
    /// Captured typed proof snapshot.
    pub snapshot: ProofSnapshot,
}

fn array48(bytes: &[u8]) -> Result<[u8; DIGEST_LEN], ProofSnapshotError> {
    if bytes.len() != DIGEST_LEN {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    let mut out = [0; DIGEST_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn object48(id: &ObjectId) -> Result<[u8; DIGEST_LEN], ProofSnapshotError> {
    if id.alg() != HashAlgorithm::Sha384 {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    array48(id.digest())
}

fn decode_tree(store: &dyn ObjectStore, id: &ObjectId) -> Result<Tree, ProofSnapshotError> {
    Ok(Tree::decode(&store.get(id)?).map_err(KernelError::from)?)
}

fn decode_change(store: &dyn ObjectStore, id: &ObjectId) -> Result<Change, ProofSnapshotError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

struct ChangedTargets {
    old: Option<ObjectId>,
    new: Option<ObjectId>,
}

enum EntryClass {
    ExpandedDir(Rc<Tree>),
    Leaf,
}

struct DiffContext<'a> {
    store: &'a dyn ObjectStore,
    budget: TreeBudget,
    tree_cache: HashMap<ObjectId, Rc<Tree>>,
    changed: BTreeMap<Vec<u8>, ChangedTargets>,
}

impl<'a> DiffContext<'a> {
    fn new(store: &'a dyn ObjectStore) -> Self {
        Self {
            store,
            budget: TreeBudget::default(),
            tree_cache: HashMap::new(),
            changed: BTreeMap::new(),
        }
    }

    fn try_decode_tree(&mut self, id: &ObjectId) -> Result<Option<Rc<Tree>>, ProofSnapshotError> {
        if let Some(tree) = self.tree_cache.get(id) {
            return Ok(Some(Rc::clone(tree)));
        }
        let bytes = self.store.get(id)?;
        match Tree::decode(&bytes) {
            Ok(tree) => {
                let tree = Rc::new(tree);
                self.tree_cache.insert(id.clone(), Rc::clone(&tree));
                Ok(Some(tree))
            }
            Err(_) => Ok(None),
        }
    }

    fn classify_entry(&mut self, entry: &TreeEntry) -> Result<EntryClass, ProofSnapshotError> {
        if entry.kind != EntryKind::Directory {
            return Ok(EntryClass::Leaf);
        }
        if let Some(sub) = self.try_decode_tree(&entry.target)?
            && !sub.entries().is_empty()
        {
            return Ok(EntryClass::ExpandedDir(sub));
        }
        Ok(EntryClass::Leaf)
    }

    fn record_change(
        &mut self,
        path: Vec<u8>,
        targets: ChangedTargets,
    ) -> Result<(), ProofSnapshotError> {
        if self.changed.len() >= PCC_MAX_PATHS && !self.changed.contains_key(&path) {
            return Err(ProofSnapshotError::TooManyPaths);
        }
        self.changed.insert(path, targets);
        Ok(())
    }

    fn collect_tree_leaves(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
    ) -> Result<(), ProofSnapshotError> {
        self.budget.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            match self.classify_entry(entry)? {
                EntryClass::ExpandedDir(sub) => {
                    self.collect_tree_leaves(&sub, &path, child_depth, is_new)?;
                }
                EntryClass::Leaf => {
                    let targets = if is_new {
                        ChangedTargets {
                            old: None,
                            new: Some(entry.target.clone()),
                        }
                    } else {
                        ChangedTargets {
                            old: Some(entry.target.clone()),
                            new: None,
                        }
                    };
                    self.record_change(path, targets)?;
                }
            }
        }
        Ok(())
    }

    fn collect_entry_leaves(
        &mut self,
        entry: &TreeEntry,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
    ) -> Result<(), ProofSnapshotError> {
        let path = join(prefix, &entry.name);
        match self.classify_entry(entry)? {
            EntryClass::ExpandedDir(sub) => {
                self.collect_tree_leaves(&sub, &path, depth.saturating_add(1), is_new)
            }
            EntryClass::Leaf => {
                let targets = if is_new {
                    ChangedTargets {
                        old: None,
                        new: Some(entry.target.clone()),
                    }
                } else {
                    ChangedTargets {
                        old: Some(entry.target.clone()),
                        new: None,
                    }
                };
                self.record_change(path, targets)
            }
        }
    }
}

mod diff;

fn insert_verified_object(
    set: &mut BTreeSet<[u8; DIGEST_LEN]>,
    id: &ObjectId,
) -> Result<(), ProofSnapshotError> {
    set.insert(object48(id)?);
    if set.len() > PCC_MAX_OBJECTS {
        return Err(ProofSnapshotError::TooManyObjects);
    }
    Ok(())
}

fn insert_object(
    store: &dyn ObjectStore,
    set: &mut BTreeSet<[u8; DIGEST_LEN]>,
    id: &ObjectId,
) -> Result<(), ProofSnapshotError> {
    let digest = object48(id)?;
    if set.contains(&digest) {
        return Ok(());
    }
    let _ = store.get(id)?;
    set.insert(digest);
    if set.len() > PCC_MAX_OBJECTS {
        return Err(ProofSnapshotError::TooManyObjects);
    }
    Ok(())
}

fn has_path_at_or_under(paths: &[Vec<u8>], prefix: &mut Vec<u8>) -> bool {
    if paths
        .binary_search_by(|path| path.as_slice().cmp(prefix.as_slice()))
        .is_ok()
    {
        return true;
    }
    prefix.push(b'/');
    let idx = paths.partition_point(|path| path.as_slice() < prefix.as_slice());
    let matched = paths
        .get(idx)
        .is_some_and(|path| path.starts_with(prefix.as_slice()));
    prefix.pop();
    matched
}

fn collect_tree_objects_at(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix: &[u8],
    paths: &[Vec<u8>],
    tree_cache: &HashMap<ObjectId, Rc<Tree>>,
    out: &mut BTreeSet<[u8; DIGEST_LEN]>,
) -> Result<(), ProofSnapshotError> {
    insert_verified_object(out, tree_id)?;
    if paths.is_empty() {
        return Ok(());
    }
    for entry in tree.entries() {
        if entry.kind != EntryKind::Directory {
            continue;
        }
        let mut child = join(prefix, &entry.name);
        if !has_path_at_or_under(paths, &mut child) {
            continue;
        }
        if let Some(sub) = tree_cache.get(&entry.target) {
            collect_tree_objects_at(store, &entry.target, sub, &child, paths, tree_cache, out)?;
        } else {
            let bytes = store.get(&entry.target)?;
            insert_verified_object(out, &entry.target)?;
            if let Ok(sub) = Tree::decode(&bytes) {
                collect_tree_objects_at(
                    store,
                    &entry.target,
                    &sub,
                    &child,
                    paths,
                    tree_cache,
                    out,
                )?;
            }
        }
    }
    Ok(())
}

fn object_set<'a>(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    root_tree: &Tree,
    targets: impl IntoIterator<Item = &'a ObjectId>,
    paths: &[Vec<u8>],
    fixed_verified: &[ObjectId],
    tree_cache: &HashMap<ObjectId, Rc<Tree>>,
) -> Result<Vec<[u8; DIGEST_LEN]>, ProofSnapshotError> {
    let mut set = BTreeSet::new();
    for id in fixed_verified {
        insert_verified_object(&mut set, id)?;
    }
    for target in targets {
        if tree_cache.contains_key(target) {
            insert_verified_object(&mut set, target)?;
        } else {
            insert_object(store, &mut set, target)?;
        }
    }
    collect_tree_objects_at(store, root_id, root_tree, b"", paths, tree_cache, &mut set)?;
    Ok(set.into_iter().collect())
}

fn changed_path_shape_error(path: &[u8]) -> Option<&'static str> {
    if path.is_empty() {
        return Some("empty path");
    }
    if path.first() == Some(&b'/') {
        return Some("rooted path");
    }
    if path.first().is_some_and(|byte| byte.is_ascii_alphabetic()) && path.get(1) == Some(&b':') {
        return Some("rooted path");
    }
    if path.contains(&0) {
        return Some("NUL byte");
    }
    if path
        .split(|byte| *byte == b'/')
        .any(|segment| segment.is_empty() || segment == b"." || segment == b"..")
    {
        return Some("empty or traversing segment");
    }
    None
}

fn folded_path_key(path: &[u8], folding: NameFolding) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for (index, segment) in path.split(|byte| *byte == b'/').enumerate() {
        if index != 0 {
            out.push(b'/');
        }
        out.extend_from_slice(&folding.key(segment));
    }
    out
}

/// Returns the exact byte-wise sorted changed paths after validating the
/// producer-side repository-relative shape. This deliberately does not rewrite
/// separators or other bytes: signed and POSIX byte names remain literal.
fn canonical_changed_paths(
    changed: &BTreeMap<Vec<u8>, ChangedTargets>,
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, ProofSnapshotError> {
    let mut paths = Vec::with_capacity(changed.len());
    let mut folded = BTreeMap::new();
    for (path, targets) in changed {
        if let Some(reason) = changed_path_shape_error(path) {
            return Err(ProofSnapshotError::NonCanonicalChangedPath(reason));
        }
        if folding.any() {
            let key = folded_path_key(path, folding);
            folded.entry(key).or_insert_with(Vec::new).push(targets);
        }
        paths.push(path.clone());
    }
    for group in folded.values() {
        if group.len() > 1 {
            let rename_pair = group.len() == 2
                && group
                    .iter()
                    .any(|targets| targets.old.is_some() && targets.new.is_none())
                && group
                    .iter()
                    .any(|targets| targets.old.is_none() && targets.new.is_some());
            if !rename_pair {
                return Err(ProofSnapshotError::NormalizationCollision);
            }
        }
    }
    Ok(paths)
}
fn canonical_object_list(ids: &[ObjectId]) -> Result<Vec<[u8; DIGEST_LEN]>, ProofSnapshotError> {
    let mut set = BTreeSet::new();
    for id in ids {
        if !set.insert(object48(id)?) {
            return Err(ProofSnapshotError::DuplicateObject);
        }
    }
    Ok(set.into_iter().collect())
}

fn object_format_name(format: ObjectFormat) -> &'static [u8] {
    match format {
        ObjectFormat::Sha1 => b"sha1",
        ObjectFormat::Sha256 => b"sha256",
    }
}

fn observe_git(repo: &Repo, idx: &OpIndex) -> Result<GitObservationSnapshot, ProofSnapshotError> {
    let Some(bridge) = colocate::read_config(repo)? else {
        return Ok(GitObservationSnapshot::absent());
    };
    let git = Git::find(repo.root()).map_err(|e| ProofSnapshotError::GitUnavailable(e.0))?;
    let git_config = config::read_uncached(&git)?;
    if git_config.object_format != bridge.object_format {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }
    let state = refs::read_state(git.git_dir(), &git_config, &git)?;
    let head_id = match &state.head {
        HeadState::Attached(name) => Some(
            state
                .refs
                .get(name)
                .cloned()
                .ok_or(CliError::GitData("Git HEAD ref is missing"))?,
        ),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    };
    let branch = match &state.head {
        HeadState::Attached(name) | HeadState::Unborn(name) => name.clone(),
        HeadState::Detached(_) => Vec::new(),
    };
    let mapping = mapping::load(repo, idx)?;
    if mapping
        .sync_point()
        .is_some_and(|sync| sync.format != git_config.object_format)
    {
        return Err(ProofSnapshotError::GitFormatMismatch);
    }
    let mapping_record = idx
        .git_syncs()
        .last()
        .map(object48)
        .transpose()?
        .map_or_else(Vec::new, |digest| digest.to_vec());
    let mut head = Vec::new();
    let mut ordinal_revision = Vec::new();
    if let Some(head_id) = head_id {
        if head_id.format() != git_config.object_format {
            return Err(ProofSnapshotError::GitFormatMismatch);
        }
        head = head_id.bytes().to_vec();
        ordinal_revision = mapping
            .revision_for_git(&head_id)
            .map(object48)
            .transpose()?
            .map_or_else(Vec::new, |digest| digest.to_vec());
    }
    Ok(GitObservationSnapshot {
        present: true,
        object_format: object_format_name(git_config.object_format).to_vec(),
        branch,
        head,
        mapping_record,
        ordinal_revision,
        conversion: GIT_CONVERSION.to_vec(),
    })
}

/// Captures a typed proof snapshot from an already computed scan.
///
/// `idx` must be the unmutated index passed to [`scan_revision`]. The scan's
/// WC_State is left unsaved and no operation is appended.
pub fn capture_scan(
    repo: &Repo,
    idx: &OpIndex,
    scan: &RevisionScan,
    input: CaptureInput<'_>,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    capture_scan_with_store(repo, idx, scan, input, repo.store())
}

/// [`capture_scan`] using the object store that holds scan output objects.
pub fn capture_scan_with_store(
    repo: &Repo,
    idx: &OpIndex,
    scan: &RevisionScan,
    input: CaptureInput<'_>,
    store: &dyn ObjectStore,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    let (agent_run_id, delegation_id) = match input.signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            run, delegation_id, ..
        } => (Some(*run), Some(array48(delegation_id)?)),
    };
    capture_scan_with_store_actor(
        repo,
        idx,
        scan,
        input.authority,
        input.intent,
        agent_run_id,
        delegation_id,
        store,
    )
}

#[allow(clippy::too_many_arguments)]
fn capture_scan_with_store_actor(
    repo: &Repo,
    idx: &OpIndex,
    scan: &RevisionScan,
    authority: AuthorityScope,
    intent_bytes: &[u8],
    agent_run_id: Option<[u8; 16]>,
    delegation_id: Option<[u8; DIGEST_LEN]>,
    store: &dyn ObjectStore,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    if repo.config().hash != HashAlgorithm::Sha384 {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(ProofSnapshotError::NoCurrentView)?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let previous_change = decode_change(store, &view.working_copy)?;
    let (previous_revision, previous_tree) = match previous_change.parents.first() {
        Some(parent) => (parent.clone(), decode_change(store, parent)?.tree),
        None => (view.working_copy.clone(), previous_change.tree),
    };
    let last = idx.ops().last().ok_or(ProofSnapshotError::NoCurrentView)?;
    let previous_log_position =
        u64::try_from(last.position).map_err(|_| ProofSnapshotError::InconsistentScan)?;

    let Some((new_view, new_revision_id)) = &scan.changed else {
        return Err(ProofSnapshotError::UnchangedScan);
    };
    let new_change = decode_change(store, new_revision_id)?;
    let new_view_bytes = new_view.encode()?;
    let new_view_id = ObjectId::of_encoded(repo.config().hash, &new_view_bytes);
    if store.get(&new_view_id)? != new_view_bytes {
        return Err(ProofSnapshotError::InconsistentScan);
    }
    let old_root = Rc::new(decode_tree(store, &previous_tree)?);
    let mut diff = DiffContext::new(store);
    diff.tree_cache
        .insert(previous_tree.clone(), Rc::clone(&old_root));
    let new_root = if new_change.tree == previous_tree {
        Rc::clone(&old_root)
    } else {
        let tree = Rc::new(decode_tree(store, &new_change.tree)?);
        diff.tree_cache
            .insert(new_change.tree.clone(), Rc::clone(&tree));
        diff.diff_trees(&old_root, &tree, b"", 0)?;
        tree
    };
    let paths = canonical_changed_paths(&diff.changed, repo.config().name_folding())?;
    let input_objects = object_set(
        store,
        &previous_tree,
        &old_root,
        diff.changed.values().filter_map(|t| t.old.as_ref()),
        &paths,
        &[
            view_id.clone(),
            previous_revision.clone(),
            previous_tree.clone(),
        ],
        &diff.tree_cache,
    )?;
    let output_objects = object_set(
        store,
        &new_change.tree,
        &new_root,
        diff.changed.values().filter_map(|t| t.new.as_ref()),
        &paths,
        &[
            new_view_id.clone(),
            new_revision_id.clone(),
            new_change.tree.clone(),
        ],
        &diff.tree_cache,
    )?;

    let intent = array48(&HashAlgorithm::Sha384.digest(intent_bytes))?;

    let mut proposal = ProposalSnapshot {
        change_id: object48(new_revision_id)?,
        parent_ids: canonical_object_list(&new_change.parents)?,
        paths,
        input_object_ids: input_objects,
        output_object_ids: output_objects,
        intent_digest: intent,
        agent_run_id,
        delegation_id,
        proposal_digest: [0; DIGEST_LEN],
    };
    let unsigned = build_proposal_record(proposal.record_fields([0; DIGEST_LEN]))?;
    proposal.proposal_digest = canonical_proposal_digest(&unsigned)?;
    // Rebuild once with the digest so the exact evidence record is validated too.
    let _ = build_proposal_record(proposal.record_fields(proposal.proposal_digest))?;

    let repository = RepositorySnapshot {
        repository_id: repo.config().repository,
        repository_format: repo.config().format,
        hash_algorithm: repo.config().hash.name().as_bytes().to_vec(),
        profile: repo.config().profile.id().to_vec(),
        previous_revision: object48(&previous_revision)?,
        previous_view: object48(&view_id)?,
        previous_tree: object48(&previous_tree)?,
        previous_log_position,
        git: observe_git(repo, idx)?,
    };
    let snapshot = ProofSnapshot {
        authority,
        repository,
        proposal,
    };
    // Validate the complete repository projection at capture time.
    let _ = snapshot.repository_record()?;
    Ok(snapshot)
}

/// Scans the working copy and captures the resulting proposal snapshot.
///
/// This is a proof-specific preparation primitive. It deliberately does not
/// perform the normal command prepare/finish lifecycle and never records the
/// scan operation.
pub fn capture_working_copy(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    input: CaptureInput<'_>,
) -> Result<CapturedSnapshot, ProofSnapshotError> {
    let scan = scan_revision(repo, idx, include)?;
    let snapshot = capture_scan(repo, idx, &scan, input)?;
    Ok(CapturedSnapshot { scan, snapshot })
}

pub use crate::wc::overlay::ScanOverlayStore;

/// Scans and captures proof evidence without publishing newly scanned objects,
/// with an optional deterministic revision timestamp.
///
/// The returned overlay owns the only copies of new scan objects. Drop it for a
/// refusal, or call [`ScanOverlayStore::persist`] after authorization admits the
/// exact proposal.
pub fn capture_working_copy_ephemeral_at<'a>(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    input: CaptureInput<'_>,
    backing: &'a dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<(CapturedSnapshot, ScanOverlayStore<'a>), ProofSnapshotError> {
    let overlay = ScanOverlayStore::new(backing, repo.config().hash);
    let scan =
        crate::wc::scan::scan_revision_with_store_at(repo, idx, include, &overlay, change_time)?;
    let snapshot = capture_scan_with_store(repo, idx, &scan, input, &overlay)?;
    Ok((CapturedSnapshot { scan, snapshot }, overlay))
}

/// Captures an ephemeral proof snapshot for an existing agent run without
/// requiring the agent's secret key (used by human-side warrant issuance).
#[allow(clippy::too_many_arguments)]
pub fn capture_working_copy_ephemeral_for_run(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    authority: AuthorityScope,
    intent: &[u8],
    run: [u8; 16],
    delegation_id: &[u8],
    backing: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    let overlay = ScanOverlayStore::new(backing, repo.config().hash);
    let scan =
        crate::wc::scan::scan_revision_with_store_at(repo, idx, include, &overlay, change_time)?;
    capture_scan_with_store_actor(
        repo,
        idx,
        &scan,
        authority,
        intent,
        Some(run),
        Some(array48(delegation_id)?),
        &overlay,
    )
}

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod tests;
