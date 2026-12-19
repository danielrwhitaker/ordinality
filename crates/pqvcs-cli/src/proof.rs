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

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;

use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, GitCommitRecord, GitId, GitObjectType, GitSyncRecord,
    HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::{ActionRecord, AgentChangeWarrant, SignedRecord, StoredRecord};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_server_core::change_proof::{
    authorization_digest as canonical_authorization_digest,
    authorization_record as build_authorization_record, canonical_policy_digest,
    policy_record as build_policy_record, proposal_digest as canonical_proposal_digest,
    proposal_record as build_proposal_record, publication_digest as canonical_publication_digest,
    publication_record as build_publication_record, repository_record as build_repository_record,
    warrant_digest as canonical_warrant_digest, warrant_record as build_warrant_record,
    AuthorizationRecordFields, PccAuthorizationFacts, PccPublicationFacts, PccPublicationOutcome,
    PccRefusal, PolicyRecordFields, ProofRecord, ProposalRecordFields, PublicationRecordFields,
    RefusalCode, RepositoryRecordFields, WarrantRecordFields, PCC_MAX_OBJECTS, PCC_MAX_PATHS,
};

use crate::git::{binary::Git, colocate, config, mapping, refs};
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;
use crate::wc::scan::{scan_revision, RevisionScan};
use crate::wc::state::Entry;
use crate::wc::tree::{flatten, EmptyDirs};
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
        schema: pqvcs_server_core::change_proof::AGENT_CHANGE_WARRANT_SCHEMA.to_vec(),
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

fn is_strictly_ascending(items: &[Vec<u8>]) -> bool {
    items
        .iter()
        .zip(items.iter().skip(1))
        .all(|(left, right)| left < right)
}

fn first_uncovered_sorted<'a>(required: &'a [Vec<u8>], allowed: &[Vec<u8>]) -> Option<&'a [u8]> {
    let mut allowed_iter = allowed.iter().peekable();
    for item in required {
        while allowed_iter
            .next_if(|candidate| *candidate < item)
            .is_some()
        {}
        if allowed_iter
            .next_if(|candidate| *candidate == item)
            .is_none()
        {
            return Some(item.as_slice());
        }
    }
    None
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
    if sync.format != git_config.object_format {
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
        if commit.format() != git_config.object_format {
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
        if git_object_id(git_config.object_format, GitObjectType::Commit, &body) != *commit {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.afterGitCommit",
            ));
        }
        let parsed =
            parse_commit_body(git_config.object_format, &body).map_err(KernelError::from)?;
        git_tree = parsed.tree.bytes().to_vec();
        if let HeadState::Attached(name) = &sync.head {
            if sync_refs.get(name) != Some(commit) {
                return Err(publication_refusal(
                    RefusalCode::PccPublicationMismatch,
                    "publication.targetRef",
                ));
            }
        }

        let ordinal_id = ObjectId::from_digest(HashAlgorithm::Sha384, &input.ordinal_head)?;
        let ordinal_change = decode_change(repo.store(), &ordinal_id)?;
        if parsed.sor_change != Some(ordinal_change.id) {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.ordinalHead",
            ));
        }
        let before_commit = if input.before.head.is_empty() {
            None
        } else {
            Some(GitId::new(git_config.object_format, &input.before.head)?)
        };
        if parsed.parents.first() != before_commit.as_ref() {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.beforeGitHead",
            ));
        }

        let mut matching_records = 0usize;
        for record_id in &sync.commits {
            let record_bytes = repo.store().get(record_id)?;
            if ObjectId::of_encoded(repo.config().hash, &record_bytes) != *record_id {
                return Err(ProofSnapshotError::InconsistentScan);
            }
            let record = GitCommitRecord::decode(&record_bytes).map_err(KernelError::from)?;
            if record.id == *commit {
                matching_records = matching_records.saturating_add(1);
                if record.body != body
                    || record.revision != ordinal_id
                    || record.origin != Origin::Exported
                {
                    return Err(publication_refusal(
                        RefusalCode::PccPublicationMismatch,
                        "publication.mappingRecord",
                    ));
                }
            }
        }
        if matching_records != 1 {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.mappingRecord",
            ));
        }
        let mapping = mapping::load(repo, &reread_idx)?;
        let mapped = mapping.revision_for_git(commit).ok_or_else(|| {
            publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.ordinalHead",
            )
        })?;
        if object48(mapped)? != input.ordinal_head
            || mapping.git_for_revision(&ordinal_id) != Some(commit)
        {
            return Err(publication_refusal(
                RefusalCode::PccPublicationMismatch,
                "publication.ordinalHead",
            ));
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

fn flatten_root(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<(Tree, BTreeMap<Vec<u8>, Entry>), ProofSnapshotError> {
    let tree = decode_tree(store, id)?;
    let mut flat = BTreeMap::new();
    flatten(store, &tree, &mut flat, None, EmptyDirs::Keep)?;
    Ok((tree, flat))
}

fn insert_object(
    store: &dyn ObjectStore,
    set: &mut BTreeSet<[u8; DIGEST_LEN]>,
    id: &ObjectId,
) -> Result<(), ProofSnapshotError> {
    let _ = store.get(id)?;
    set.insert(object48(id)?);
    if set.len() > PCC_MAX_OBJECTS {
        return Err(ProofSnapshotError::TooManyObjects);
    }
    Ok(())
}

fn at_or_under(path: &[u8], prefix: &[u8]) -> bool {
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
}

fn collect_tree_objects_at(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    prefix: &[u8],
    paths: &[Vec<u8>],
    out: &mut BTreeSet<[u8; DIGEST_LEN]>,
) -> Result<(), ProofSnapshotError> {
    insert_object(store, out, tree_id)?;
    let tree = decode_tree(store, tree_id)?;
    for entry in tree.entries() {
        if entry.kind != EntryKind::Directory {
            continue;
        }
        let mut child = prefix.to_vec();
        if !child.is_empty() {
            child.push(b'/');
        }
        child.extend_from_slice(&entry.name);
        if paths.iter().any(|path| at_or_under(path, &child)) {
            collect_tree_objects_at(store, &entry.target, &child, paths, out)?;
        }
    }
    Ok(())
}

fn object_set(
    store: &dyn ObjectStore,
    root: &ObjectId,
    flat: &BTreeMap<Vec<u8>, Entry>,
    paths: &[Vec<u8>],
    fixed: &[ObjectId],
) -> Result<Vec<[u8; DIGEST_LEN]>, ProofSnapshotError> {
    let mut set = BTreeSet::new();
    for id in fixed {
        insert_object(store, &mut set, id)?;
    }
    for path in paths {
        if let Some(entry) = flat.get(path) {
            insert_object(store, &mut set, &entry.target)?;
        }
    }
    collect_tree_objects_at(store, root, b"", paths, &mut set)?;
    Ok(set.into_iter().collect())
}

fn changed_paths(old: &BTreeMap<Vec<u8>, Entry>, new: &BTreeMap<Vec<u8>, Entry>) -> Vec<Vec<u8>> {
    old.keys()
        .chain(new.keys())
        .filter(|path| old.get(*path) != new.get(*path))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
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
    old: &BTreeMap<Vec<u8>, Entry>,
    new: &BTreeMap<Vec<u8>, Entry>,
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, ProofSnapshotError> {
    let paths = changed_paths(old, new);
    let mut folded = BTreeMap::new();
    for path in &paths {
        if let Some(reason) = changed_path_shape_error(path) {
            return Err(ProofSnapshotError::NonCanonicalChangedPath(reason));
        }
        if folding.any() {
            let key = folded_path_key(path, folding);
            folded.entry(key).or_insert_with(Vec::new).push(path);
        }
    }
    for group in folded.values() {
        if group.len() > 1 {
            let rename_pair = group.len() == 2
                && group
                    .iter()
                    .any(|path| old.contains_key(*path) && !new.contains_key(*path))
                && group
                    .iter()
                    .any(|path| !old.contains_key(*path) && new.contains_key(*path));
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
    if repo.config().hash != HashAlgorithm::Sha384 {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(ProofSnapshotError::NoCurrentView)?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let previous_change = decode_change(store, &view.working_copy)?;
    let previous_revision = previous_change
        .parents
        .first()
        .cloned()
        .unwrap_or_else(|| view.working_copy.clone());
    let previous_tree = decode_change(store, &previous_revision)?.tree;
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
    let (_old_tree, old_flat) = flatten_root(store, &previous_tree)?;
    let (_new_tree, new_flat) = flatten_root(store, &new_change.tree)?;
    let paths = canonical_changed_paths(&old_flat, &new_flat, repo.config().name_folding())?;
    if paths.len() > PCC_MAX_PATHS {
        return Err(ProofSnapshotError::TooManyPaths);
    }
    let input_objects = object_set(
        store,
        &previous_tree,
        &old_flat,
        &paths,
        &[
            view_id.clone(),
            previous_revision.clone(),
            previous_tree.clone(),
        ],
    )?;
    let output_objects = object_set(
        store,
        &new_change.tree,
        &new_flat,
        &paths,
        &[
            new_view_id.clone(),
            new_revision_id.clone(),
            new_change.tree.clone(),
        ],
    )?;

    let intent = array48(&HashAlgorithm::Sha384.digest(input.intent))?;
    let (agent_run_id, delegation_id) = match input.signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            run, delegation_id, ..
        } => (Some(*run), Some(array48(delegation_id)?)),
    };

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
        authority: input.authority,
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

/// In-memory overlay used for pre-mutation proof scans. New scan objects are
/// held only in memory until an authorized change is accepted; existing
/// repository objects are read through the backing store.
pub struct ScanOverlayStore<'a> {
    backing: &'a dyn ObjectStore,
    memory: MemoryStore,
    written: RefCell<HashMap<ObjectId, Vec<u8>>>,
}

impl<'a> ScanOverlayStore<'a> {
    /// Creates an empty overlay over the repository object store.
    pub fn new(backing: &'a dyn ObjectStore, alg: HashAlgorithm) -> Self {
        Self {
            backing,
            memory: MemoryStore::new(alg),
            written: RefCell::new(HashMap::new()),
        }
    }

    /// Writes every object captured in memory into the backing immutable store.
    pub fn persist(&self) -> Result<(), KernelError> {
        for bytes in self.written.borrow().values() {
            self.backing.put(bytes)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ScanOverlayStore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanOverlayStore")
            .field("memory", &self.memory)
            .field("written", &self.written.borrow().len())
            .finish_non_exhaustive()
    }
}

impl ObjectStore for ScanOverlayStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.memory.put(encoded)?;
        self.written
            .borrow_mut()
            .insert(id.clone(), encoded.to_vec());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        match self.memory.get(id) {
            Ok(bytes) => Ok(bytes),
            Err(KernelError::NotFound(_)) => self.backing.get(id),
            Err(error) => Err(error),
        }
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        Ok(self.memory.contains(id)? || self.backing.contains(id)?)
    }
}

/// Scans and captures proof evidence without publishing newly scanned objects.
///
/// The returned overlay owns the only copies of new scan objects. Drop it for a
/// refusal, or call [`ScanOverlayStore::persist`] after authorization admits the
/// exact proposal.
pub fn capture_working_copy_ephemeral<'a>(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    input: CaptureInput<'_>,
    backing: &'a dyn ObjectStore,
) -> Result<(CapturedSnapshot, ScanOverlayStore<'a>), ProofSnapshotError> {
    let overlay = ScanOverlayStore::new(backing, repo.config().hash);
    let scan = crate::wc::scan::scan_revision_with_store(repo, idx, include, &overlay)?;
    let snapshot = capture_scan_with_store(repo, idx, &scan, input, &overlay)?;
    Ok((CapturedSnapshot { scan, snapshot }, overlay))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::record::{
        compute_use_key, sign_warrant, ActionScope, ActionType, AgentChangeWarrant,
        DelegationRecord, DelegationScope, SignedRecord,
    };

    use super::*;
    use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
    use crate::ops::record;
    use crate::ops::test_support::{fixture, init, Fixture, TestDir};
    use pqvcs_kernel::record::op_type;

    fn scope() -> AuthorityScope {
        AuthorityScope {
            authority_domain: [1; 16],
            authority_journal_id: [2; 16],
            target_log_id: [3; 16],
        }
    }

    fn input<'a>(signer: &'a Signer) -> CaptureInput<'a> {
        CaptureInput {
            authority: scope(),
            signer,
            intent: b"land the proof snapshot",
        }
    }

    fn agent(f: &Fixture, run: [u8; 16]) -> Signer {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let record = DelegationRecord {
            delegator: f.device.key().key_id(),
            agent_public_key: key.public().clone(),
            workload: b"local:proof".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: f.repo.config().repository.to_vec(),
                patterns: vec![b"**".to_vec()],
                actions: vec![ActionType::Land],
            }],
            not_before: 0,
            expiry: u64::MAX,
        };
        let delegation = SignedRecord::sign(&record, f.device.key(), Profile::Default).unwrap();
        let delegation_id = delegation.entry_id(f.repo.config().hash);
        Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        }
    }

    fn path_entries(paths: &[&[u8]]) -> BTreeMap<Vec<u8>, Entry> {
        paths
            .iter()
            .enumerate()
            .map(|(index, path)| {
                (
                    path.to_vec(),
                    Entry {
                        kind: EntryKind::File,
                        target: ObjectId::of_encoded(HashAlgorithm::Sha384, &[index as u8]),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn m7_proposal_paths_nested_and_spaced_bytes_remain_canonical() {
        let old = BTreeMap::new();
        let new = path_entries(&[b"nested/child.txt", b"nested/spaced name.txt"]);
        let paths = canonical_changed_paths(&old, &new, NameFolding::default()).unwrap();
        assert_eq!(
            paths,
            vec![
                b"nested/child.txt".to_vec(),
                b"nested/spaced name.txt".to_vec()
            ]
        );
    }

    #[test]
    fn m7_proposal_paths_nested_file_in_spaced_worktree_root() {
        let dir = TestDir::new();
        let root = dir.0.join("spaced worktree root");
        fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
        let mut f = Fixture {
            _dir: dir,
            repo,
            idx,
            device,
        };
        init(&mut f);
        fs::create_dir(f.repo.root().join("nested")).unwrap();
        fs::write(f.repo.root().join("nested/child.txt"), b"nested\n").unwrap();

        let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
        assert_eq!(
            captured.snapshot.proposal.paths,
            vec![b"nested/child.txt".to_vec()]
        );
        assert!(!captured
            .snapshot
            .proposal
            .paths
            .iter()
            .any(|path| path.contains(&b'\\')));
    }

    #[test]
    fn m7_proposal_paths_reject_rooted_traversal_and_ambiguous_shapes() {
        for (path, reason) in [
            (b"".as_slice(), "empty path"),
            (b"/rooted".as_slice(), "rooted path"),
            (b"C:/rooted".as_slice(), "rooted path"),
            (b"C:drive-relative".as_slice(), "rooted path"),
            (b"nested//empty".as_slice(), "empty or traversing segment"),
            (b"nested/./dot".as_slice(), "empty or traversing segment"),
            (
                b"nested/../escape".as_slice(),
                "empty or traversing segment",
            ),
            (
                b"nested/trailing/".as_slice(),
                "empty or traversing segment",
            ),
            (b"nested/\0nul".as_slice(), "NUL byte"),
        ] {
            assert_eq!(changed_path_shape_error(path), Some(reason), "{path:?}");
        }
    }

    #[test]
    fn m7_proposal_paths_preserve_literal_posix_backslash_bytes() {
        let literal = b"literal\\posix-name.txt".as_slice();
        assert_eq!(changed_path_shape_error(literal), None);
        let old = BTreeMap::new();
        let new = path_entries(&[literal]);
        let paths = canonical_changed_paths(&old, &new, NameFolding::default()).unwrap();
        assert_eq!(paths, vec![literal.to_vec()]);
    }

    #[test]
    fn m7_proposal_paths_reject_name_normalization_collisions() {
        let folding = NameFolding {
            case: true,
            normalization: crate::wc::portable::Normalization::Canonical,
        };
        for pair in [
            (b"Src/File.txt".as_slice(), b"src/file.txt".as_slice()),
            ("caf\u{e9}.txt".as_bytes(), "cafe\u{301}.txt".as_bytes()),
        ] {
            let old = BTreeMap::new();
            let new = path_entries(&[pair.0, pair.1]);
            assert!(matches!(
                canonical_changed_paths(&old, &new, folding),
                Err(ProofSnapshotError::NormalizationCollision)
            ));
        }
    }

    #[test]
    fn m7_proposal_paths_permit_case_only_rename_pairs() {
        let folding = NameFolding {
            case: true,
            normalization: crate::wc::portable::Normalization::None,
        };
        let old = path_entries(&[b"README.txt"]);
        let new = path_entries(&[b"readme.txt"]);
        let paths = canonical_changed_paths(&old, &new, folding).unwrap();
        assert_eq!(paths, vec![b"README.txt".to_vec(), b"readme.txt".to_vec()]);
    }

    #[test]
    fn proof_snapshot_captures_exact_previous_state_and_proposal() {
        let mut f = fixture();
        let initial = init(&mut f);
        fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
        let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
        let snapshot = captured.snapshot;

        assert_eq!(snapshot.repository.previous_log_position, 0);
        assert_eq!(snapshot.repository.repository_format, 1);
        assert_eq!(snapshot.repository.hash_algorithm, b"sha384");
        assert_eq!(snapshot.repository.profile, Profile::Default.id().to_vec());
        assert_eq!(
            snapshot.repository.previous_revision,
            object48(&initial).unwrap()
        );
        assert_eq!(
            snapshot.repository.previous_view,
            object48(f.idx.current_view().unwrap()).unwrap()
        );
        let initial_change = Change::decode(&f.repo.store().get(&initial).unwrap()).unwrap();
        assert_eq!(
            snapshot.repository.previous_tree,
            object48(&initial_change.tree).unwrap()
        );
        assert!(!snapshot.repository.git.present);
        assert_eq!(snapshot.proposal.paths, vec![b"proof.txt".to_vec()]);
        assert_eq!(
            snapshot.proposal.intent_digest,
            array48(&HashAlgorithm::Sha384.digest(b"land the proof snapshot")).unwrap()
        );
        assert!(snapshot.proposal.parent_ids.is_empty());
        assert!(snapshot
            .proposal
            .input_object_ids
            .contains(&snapshot.repository.previous_revision));
        assert!(snapshot
            .proposal
            .input_object_ids
            .contains(&snapshot.repository.previous_tree));
        assert!(snapshot
            .proposal
            .output_object_ids
            .contains(&snapshot.proposal.change_id));
        assert!(snapshot
            .proposal
            .paths
            .windows(2)
            .all(|pair| pair.first() < pair.get(1)));
        assert!(snapshot
            .proposal
            .input_object_ids
            .windows(2)
            .all(|pair| pair.first() < pair.get(1)));
        assert!(snapshot
            .proposal
            .output_object_ids
            .windows(2)
            .all(|pair| pair.first() < pair.get(1)));

        let record = snapshot.proposal_record().unwrap();
        assert_eq!(
            canonical_proposal_digest(&record).unwrap(),
            snapshot.proposal.proposal_digest
        );
        snapshot.repository_record().unwrap();

        // The scan is not committed by capture.
        assert_eq!(f.idx.ops().len(), 1);
        let bytes = f.repo.store().get(f.idx.current_view().unwrap()).unwrap();
        let view = View::decode(&bytes).unwrap();
        assert_eq!(view.working_copy, initial);
        assert!(captured.scan.changed.is_some());
    }

    #[test]
    fn proof_snapshot_captures_agent_run_and_delegation_references() {
        let mut f = fixture();
        init(&mut f);
        let agent = agent(&f, [9; 16]);
        let expected_delegation = match &agent {
            Signer::Agent { delegation_id, .. } => array48(delegation_id).unwrap(),
            Signer::Device(_) => unreachable!(),
        };
        fs::write(f.repo.root().join("agent.txt"), b"agent change\n").unwrap();
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(&agent)).unwrap();

        assert_eq!(snapshot.proposal.agent_run_id, Some([9; 16]));
        assert_eq!(snapshot.proposal.delegation_id, Some(expected_delegation));
        let record = snapshot.proposal_record().unwrap();
        assert_eq!(record.bytes(7), Some([9; 16].as_slice()));
        assert_eq!(record.bytes(8), Some(expected_delegation.as_slice()));
    }

    #[test]
    fn proof_git_observation_captures_an_unborn_colocated_head() {
        let mut env = EnvGuard::new();
        let mut f = fixture();
        let home = f.repo.dir().join("proof-git-home");
        fs::create_dir(&home).unwrap();
        isolate_git_env(&mut env, &home);
        init(&mut f);
        let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
        assert!(out.status.success(), "git init: {out:?}");
        colocate::colocate(&f.repo).unwrap();
        fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
        let git = snapshot.repository.git.clone();
        assert!(git.present);
        assert_eq!(git.object_format, b"sha1");
        assert_eq!(git.branch, b"refs/heads/main");
        assert!(git.head.is_empty());
        assert!(git.mapping_record.is_empty());
        assert!(git.ordinal_revision.is_empty());
        assert_eq!(git.conversion, GIT_CONVERSION);
        snapshot.repository_record().unwrap();
    }

    #[test]
    fn proof_git_observation_captures_an_unmapped_attached_head() {
        let mut env = EnvGuard::new();
        let mut f = fixture();
        let home = f.repo.dir().join("proof-git-home");
        fs::create_dir(&home).unwrap();
        isolate_git_env(&mut env, &home);
        init(&mut f);
        let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
        assert!(out.status.success(), "git init: {out:?}");
        colocate::colocate(&f.repo).unwrap();
        fs::write(f.repo.root().join("side.txt"), b"git-side\n").unwrap();
        let out = real_git(f.repo.root(), &["add", "side.txt"]);
        assert!(out.status.success(), "git add: {out:?}");
        let out = real_git(
            f.repo.root(),
            &[
                "-c",
                "user.name=Proof",
                "-c",
                "user.email=proof@example.com",
                "commit",
                "-q",
                "-m",
                "git side",
            ],
        );
        assert!(out.status.success(), "git commit: {out:?}");
        fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
        let git = snapshot.repository.git.clone();
        assert!(git.present);
        assert_eq!(git.branch, b"refs/heads/main");
        assert_eq!(git.head.len(), 20);
        assert!(git.ordinal_revision.is_empty());
        snapshot.repository_record().unwrap();
    }

    struct FirstPublication {
        _env: EnvGuard,
        fixture: Fixture,
        before: GitObservationSnapshot,
        described: ObjectId,
        publication: PublicationSnapshot,
    }

    fn first_publication() -> FirstPublication {
        let mut env = EnvGuard::new();
        let mut f = fixture();
        let home = f.repo.dir().join("proof-git-home");
        fs::create_dir(&home).unwrap();
        isolate_git_env(&mut env, &home);
        init(&mut f);
        let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
        assert!(out.status.success(), "git init: {out:?}");
        colocate::colocate(&f.repo).unwrap();
        fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

        let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
        let before = captured.snapshot.repository.git.clone();
        assert!(before.present);
        assert!(before.head.is_empty());
        assert!(before.mapping_record.is_empty());
        let (view, revision) = captured.scan.changed.clone().unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&revision),
            None,
        )
        .unwrap();
        captured.scan.state.save(&f.repo).unwrap();

        // A snapshot records the mutable working-copy change; a save describes
        // it and starts the successor whose parent Git publishes. Mirror the
        // save operation without reopening the fixture's repository lock.
        let current: Change = Change::decode(&f.repo.store().get(&revision).unwrap()).unwrap();
        let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
            &pqvcs_kernel::clock::SystemClock,
        );
        let described_change = Change {
            id: current.id,
            parents: current.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: current.tree.clone(),
            description: b"proof publication".to_vec(),
            time: now,
        };
        let described = f
            .repo
            .store()
            .put(&described_change.encode().unwrap())
            .unwrap();
        let next_change = Change {
            id: pqvcs_kernel::history::ChangeId::random().unwrap(),
            parents: vec![described.clone()],
            predecessors: Vec::new(),
            tree: current.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let next = f.repo.store().put(&next_change.encode().unwrap()).unwrap();
        let next_view =
            View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &next_view,
            &[described.clone(), next],
            None,
        )
        .unwrap();
        crate::commands::finish(&f.repo, &mut f.idx, &f.device).unwrap();

        let publication = capture_git_publication(
            &f.repo,
            &f.idx,
            GitPublicationInput {
                before: &before,
                ordinal_head: object48(&described).unwrap(),
            },
        )
        .unwrap();
        FirstPublication {
            _env: env,
            fixture: f,
            before,
            described,
            publication,
        }
    }

    #[test]
    fn m7_git_publication_capture_binds_first_unborn_sync_record_after_durable_acceptance() {
        let first = first_publication();
        let f = &first.fixture;
        let publication = &first.publication;
        let sync_id = f.idx.git_syncs().last().cloned().unwrap();
        let operation_count = f.idx.ops().len();

        assert_eq!(publication.facts.outcome, PccPublicationOutcome::Published);
        assert_eq!(publication.fields.kind, b"git-colocation");
        assert_eq!(publication.fields.target_ref, b"refs/heads/main");
        assert_eq!(publication.fields.before_git_head, first.before.head);
        assert_eq!(publication.fields.after_git_commit.len(), 20);
        assert_eq!(publication.fields.git_tree.len(), 20);
        assert_eq!(
            publication.fields.ordinal_head,
            object48(&first.described).unwrap()
        );
        assert_eq!(
            publication.fields.mapping_record,
            object48(&sync_id).unwrap()
        );
        assert_eq!(
            publication.fields.publication_receipt,
            f.repo.store().get(&sync_id).unwrap()
        );
        assert!(publication.fields.publication_reread);
        assert_eq!(publication.fields.publication_status, b"published");
        assert_eq!(publication.sync_record_id, object48(&sync_id).unwrap());
        assert!(!publication.sync_record.commits.is_empty());
        assert!(publication
            .sync_record
            .refs()
            .iter()
            .any(|(name, id)| name == b"refs/heads/main"
                && id.bytes() == publication.fields.after_git_commit.as_slice()));
        let record = publication.record().unwrap();
        assert_eq!(
            canonical_publication_digest(&record).unwrap().as_slice(),
            publication.fields.publication_digest.as_slice()
        );

        // The capture is observation-only: neither the operation log nor the
        // bridge recovery state is advanced or rewritten.
        assert_eq!(f.idx.ops().len(), operation_count);
        assert!(!f.repo.dir().join("git/export-pending").exists());
    }

    #[test]
    fn m7_git_publication_rejects_a_stale_previous_head() {
        let first = first_publication();
        let mut stale = first.before.clone();
        stale.head = vec![0; 20];
        let error = capture_git_publication(
            &first.fixture.repo,
            &first.fixture.idx,
            GitPublicationInput {
                before: &stale,
                ordinal_head: object48(&first.described).unwrap(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ProofSnapshotError::Pcc(PccRefusal {
                code: RefusalCode::PccPublicationMismatch,
                field: "publication.beforeGitHead",
                ..
            })
        ));
    }

    #[test]
    fn m7_git_publication_rejects_an_unbound_ordinal_result() {
        let first = first_publication();
        let current =
            Change::decode(&first.fixture.repo.store().get(&first.described).unwrap()).unwrap();
        let wrong_change = Change {
            id: pqvcs_kernel::history::ChangeId::random().unwrap(),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: current.tree,
            description: b"wrong ordinal result".to_vec(),
            time: current.time,
        };
        let wrong = first
            .fixture
            .repo
            .store()
            .put(&wrong_change.encode().unwrap())
            .unwrap();
        let error = capture_git_publication(
            &first.fixture.repo,
            &first.fixture.idx,
            GitPublicationInput {
                before: &first.before,
                ordinal_head: object48(&wrong).unwrap(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ProofSnapshotError::Pcc(PccRefusal {
                code: RefusalCode::PccPublicationMismatch,
                field: "publication.ordinalHead",
                ..
            })
        ));
    }

    #[test]
    fn m7_git_publication_rejects_a_partial_mapping_receipt() {
        let mut first = first_publication();
        let sync = first.publication.sync_record.clone();
        let partial = GitSyncRecord::new(
            sync.format,
            sync.head.clone(),
            sync.refs().to_vec(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let partial_id = first
            .fixture
            .repo
            .store()
            .put(&partial.encode().unwrap())
            .unwrap();
        let view_id = first.fixture.idx.current_view().cloned().unwrap();
        let view = View::decode(&first.fixture.repo.store().get(&view_id).unwrap()).unwrap();
        record(
            &first.fixture.repo,
            &mut first.fixture.idx,
            &first.fixture.device,
            op_type::GIT_EXPORT,
            &view,
            std::slice::from_ref(&partial_id),
            None,
        )
        .unwrap();
        let error = capture_git_publication(
            &first.fixture.repo,
            &first.fixture.idx,
            GitPublicationInput {
                before: &first.before,
                ordinal_head: object48(&first.described).unwrap(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            ProofSnapshotError::Pcc(PccRefusal {
                code: RefusalCode::PccPublicationMismatch,
                field: "publication.mappingRecord",
                ..
            })
        ));
    }

    #[test]
    fn m7_git_publication_reports_a_raced_ref_without_accepting_it() {
        let first = first_publication();
        let out = real_git(
            first.fixture.repo.root(),
            &[
                "-c",
                "user.name=Proof",
                "-c",
                "user.email=proof@example.com",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "race",
            ],
        );
        assert!(out.status.success(), "git race commit: {out:?}");
        let raced = capture_git_publication(
            &first.fixture.repo,
            &first.fixture.idx,
            GitPublicationInput {
                before: &first.before,
                ordinal_head: object48(&first.described).unwrap(),
            },
        )
        .unwrap();
        assert_eq!(raced.facts.outcome, PccPublicationOutcome::Race);
        assert_eq!(raced.fields.publication_status, b"race");
    }

    #[test]
    fn proof_snapshot_refuses_an_unchanged_scan() {
        let mut f = fixture();
        init(&mut f);
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        assert!(scan.changed.is_none());
        assert!(matches!(
            capture_scan(&f.repo, &f.idx, &scan, input(&f.device)),
            Err(ProofSnapshotError::UnchangedScan)
        ));
    }

    #[test]
    fn proof_snapshot_digest_is_stable_for_identical_evidence() {
        let mut f = fixture();
        init(&mut f);
        fs::create_dir_all(f.repo.root().join("docs")).unwrap();
        fs::write(f.repo.root().join("docs/proof.txt"), b"proof\n").unwrap();
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let first = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
        let second = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
        assert_eq!(first.proposal.input_object_ids.len(), 3);
        assert_eq!(first.proposal.output_object_ids.len(), 5);
        assert_eq!(first, second);
    }
    fn object(digest: [u8; DIGEST_LEN]) -> ObjectId {
        ObjectId::from_digest(HashAlgorithm::Sha384, &digest).unwrap()
    }

    fn snapshot(f: &mut Fixture, signer: &Signer) -> ProofSnapshot {
        init(f);
        fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        capture_scan(&f.repo, &f.idx, &scan, input(signer)).unwrap()
    }

    fn action_for(snapshot: &ProofSnapshot, signer: &Signer) -> ActionRecord {
        let (delegation, run) = match signer {
            Signer::Device(_) => (None, None),
            Signer::Agent {
                delegation_id, run, ..
            } => (Some(delegation_id.clone()), Some(run.to_vec())),
        };
        ActionRecord {
            action_type: ActionType::Land,
            actor: signer.key().key_id(),
            device: b"local:proof".to_vec(),
            delegation,
            agent_run: run,
            scope: ActionScope {
                repository: snapshot.repository.repository_id.to_vec(),
                paths: snapshot.proposal.paths.clone(),
            },
            base: None,
            inputs: snapshot
                .proposal
                .input_object_ids
                .iter()
                .copied()
                .map(object)
                .collect(),
            outputs: snapshot
                .proposal
                .output_object_ids
                .iter()
                .copied()
                .map(object)
                .collect(),
            intent: None,
            client_time: 41,
        }
    }

    fn reasons() -> Vec<AuthorizationReason> {
        vec![AuthorizationReason {
            code: b"ALLOW_RULE_MATCH".to_vec(),
            path: None,
            rule: b"land-all".to_vec(),
        }]
    }

    fn policy() -> PolicySnapshot {
        capture_policy(PolicyEvidenceInput {
            policy_id: [4; DIGEST_LEN],
            epoch: 7,
            version: 1,
            bytes: b"canonical-policy",
            evidence_object_id: None,
            rule_decisions: &[PolicyRuleDecision {
                rule: b"land-all".to_vec(),
                decision: b"allow".to_vec(),
                reason: b"path covered".to_vec(),
            }],
        })
        .unwrap()
    }

    #[test]
    fn policy_evidence_records_bytes_digest_and_rule_decisions() {
        let policy = policy();
        assert_eq!(policy.fields.bytes, b"canonical-policy");
        assert_eq!(
            policy.fields.policy_digest,
            canonical_policy_digest(b"canonical-policy").to_vec()
        );
        assert_eq!(policy.fields.rule_decisions.len(), 1);
        let record = policy.record().unwrap();
        assert_eq!(record.bytes(4), Some(b"canonical-policy".as_slice()));
        assert_eq!(
            record.bytes(7),
            Some(policy.fields.policy_digest.as_slice())
        );
        assert!(matches!(
            capture_policy(PolicyEvidenceInput {
                policy_id: [4; DIGEST_LEN],
                epoch: 7,
                version: 1,
                bytes: b"",
                evidence_object_id: None,
                rule_decisions: &[],
            }),
            Err(ProofSnapshotError::Pcc(PccRefusal {
                code: RefusalCode::PccPolicyMissing,
                field: "policy.bytes",
                ..
            }))
        ));
    }

    #[test]
    fn authorization_evidence_is_exact_before_mutation_and_mutants_fail_closed() {
        let mut f = fixture();
        let agent = agent(&f, [9; 16]);
        let snap = snapshot(&mut f, &agent);
        let action_record = action_for(&snap, &agent);
        let signed = SignedRecord::sign(&action_record, agent.key(), Profile::Default).unwrap();
        let before_ops = f.idx.ops().len();
        let auth = capture_authorization(
            &snap.proposal,
            AuthorizationEvidenceInput {
                action: &signed,
                signer: &agent,
                profile: Profile::Default,
                decision: AuthorizationDecision::Allow,
                reasons: &reasons(),
            },
        )
        .unwrap();
        assert_eq!(f.idx.ops().len(), before_ops);
        assert_eq!(auth.fields.signed_action_bytes, signed.payload);
        assert_eq!(
            auth.fields.signer_key_id,
            agent.key().key_id().as_bytes().to_vec()
        );
        assert!(!auth.fields.delegation_bytes.is_empty());
        assert_eq!(auth.fields.decision, b"allow");
        assert!(auth.signer_status.action_signature_valid);
        assert_eq!(auth.signer_status.delegation_valid, Some(true));
        assert!(auth.signer_status.decision_allow);
        let record = auth.record().unwrap();
        assert_eq!(
            record.bytes(A_DIGEST_FOR_TEST),
            Some(auth.fields.authorization_digest.as_slice())
        );

        let other = KeyPair::generate(Profile::Default).unwrap();
        let bad_signature = SignedRecord::sign(&action_record, &other, Profile::Default).unwrap();
        let err = capture_authorization(
            &snap.proposal,
            AuthorizationEvidenceInput {
                action: &bad_signature,
                signer: &agent,
                profile: Profile::Default,
                decision: AuthorizationDecision::Allow,
                reasons: &reasons(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ProofSnapshotError::Pcc(PccRefusal {
                code: RefusalCode::PccActionSignatureInvalid,
                field: "authorization.signature",
                ..
            })
        ));

        let mut wrong = action_record.clone();
        wrong.scope.paths.push(b"extra.txt".to_vec());
        wrong.scope.paths.sort();
        let wrong = SignedRecord::sign(&wrong, agent.key(), Profile::Default).unwrap();
        let err = capture_authorization(
            &snap.proposal,
            AuthorizationEvidenceInput {
                action: &wrong,
                signer: &agent,
                profile: Profile::Default,
                decision: AuthorizationDecision::Allow,
                reasons: &reasons(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ProofSnapshotError::Pcc(PccRefusal {
                code: RefusalCode::PccAuthorizationMismatch,
                field: "authorization.action",
                ..
            })
        ));

        let denial = [AuthorizationReason {
            code: b"ERR_PCC_AUTHORIZATION_DENIED".to_vec(),
            path: Some(b"proof.txt".to_vec()),
            rule: b"land-all".to_vec(),
        }];
        let denied = capture_authorization(
            &snap.proposal,
            AuthorizationEvidenceInput {
                action: &signed,
                signer: &agent,
                profile: Profile::Default,
                decision: AuthorizationDecision::Deny,
                reasons: &denial,
            },
        )
        .unwrap();
        assert_eq!(denied.fields.decision, b"deny");
        assert!(!denied.signer_status.decision_allow);
        assert_eq!(denied.fields.reason_set.len(), 1);
    }

    #[test]
    fn device_signed_human_authorization_has_no_delegation_or_acw() {
        let mut f = fixture();
        init(&mut f);
        fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let snap = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
        let action_record = action_for(&snap, &f.device);
        let signed = SignedRecord::sign(&action_record, f.device.key(), Profile::Default).unwrap();
        let auth = capture_authorization(
            &snap.proposal,
            AuthorizationEvidenceInput {
                action: &signed,
                signer: &f.device,
                profile: Profile::Default,
                decision: AuthorizationDecision::Allow,
                reasons: &reasons(),
            },
        )
        .unwrap();
        assert!(auth.fields.agent_run_id.is_empty());
        assert_eq!(auth.fields.delegation_id, ZERO_DELEGATION);
        assert!(auth.fields.delegation_bytes.is_empty());
        assert_eq!(auth.signer_status.delegation_valid, None);

        let warrant = capture_human_warrant().unwrap();
        assert!(!warrant.fields.present);
        assert!(warrant.fields.signed_acw_bytes.is_empty());
        assert!(warrant.fields.device_signature_bytes.is_empty());
        warrant.record().unwrap();
    }

    const A_DIGEST_FOR_TEST: u64 = 16;

    fn warrant_for(
        snap: &ProofSnapshot,
        policy: &PolicySnapshot,
        f: &Fixture,
        agent: &Signer,
    ) -> AgentChangeWarrant {
        let (run, delegation, agent_key) = match agent {
            Signer::Agent {
                key,
                delegation_id,
                run,
                ..
            } => (run.to_vec(), delegation_id.clone(), key.key_id()),
            Signer::Device(_) => unreachable!(),
        };
        let proposal = object(snap.proposal.proposal_digest);
        let policy_digest = object(array48(&policy.fields.policy_digest).unwrap());
        let repository = snap.repository.repository_id.to_vec();
        let warrant_id = vec![8; DIGEST_LEN];
        let use_key =
            compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
        AgentChangeWarrant {
            warrant_id,
            nonce: vec![7; 16],
            repository,
            branch_or_target: b"main".to_vec(),
            run,
            delegation,
            agent_key,
            delegator_key: f.device.key().key_id(),
            action: ActionType::Land,
            paths: snap.proposal.paths.clone(),
            previous_revision: object(snap.repository.previous_revision),
            previous_tree: object(snap.repository.previous_tree),
            proposal,
            policy_digest,
            policy_epoch: policy.fields.epoch,
            not_before: 10,
            expiry: 100,
            maximum_one_use_window: 100,
            use_key,
        }
    }

    #[test]
    fn warrant_evidence_records_signed_bytes_and_reports_exact_scope_mutant() {
        let mut f = fixture();
        let agent = agent(&f, [9; 16]);
        let snap = snapshot(&mut f, &agent);
        let policy = policy();
        let record = warrant_for(&snap, &policy, &f, &agent);
        let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
        let warrant = capture_warrant(&signed).unwrap();
        assert_eq!(warrant.fields.signed_acw_bytes, signed.payload);
        assert_eq!(
            warrant.fields.device_signature_bytes,
            signed.signature.bytes().to_vec()
        );
        validate_warrant_binding(&warrant, &snap.repository, &snap.proposal, &policy).unwrap();
        warrant.record().unwrap();

        let mut out = record.clone();
        out.paths.clear();
        let out = sign_warrant(&out, f.device.key(), Profile::Default).unwrap();
        let mutant = capture_warrant(&out).unwrap();
        let err = validate_warrant_binding(&mutant, &snap.repository, &snap.proposal, &policy)
            .unwrap_err();
        assert_eq!(err.code, RefusalCode::AcwScope);
        assert_eq!(err.path, Some(b"proof.txt".to_vec()));
    }
    #[test]
    fn warrant_binding_rejects_policy_updated_after_proposal_signing() {
        let mut f = fixture();
        let agent = agent(&f, [9; 16]);
        let snap = snapshot(&mut f, &agent);
        let signed_policy = policy();
        let record = warrant_for(&snap, &signed_policy, &f, &agent);
        let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
        let warrant = capture_warrant(&signed).unwrap();
        validate_warrant_binding(&warrant, &snap.repository, &snap.proposal, &signed_policy)
            .unwrap();

        let updated_policy = capture_policy(PolicyEvidenceInput {
            policy_id: [4; DIGEST_LEN],
            epoch: signed_policy.fields.epoch.saturating_add(1),
            version: 1,
            bytes: b"canonical-policy-v2",
            evidence_object_id: None,
            rule_decisions: &[PolicyRuleDecision {
                rule: b"land-all".to_vec(),
                decision: b"allow".to_vec(),
                reason: b"path covered".to_vec(),
            }],
        })
        .unwrap();
        let err =
            validate_warrant_binding(&warrant, &snap.repository, &snap.proposal, &updated_policy)
                .unwrap_err();
        assert_eq!(err.code, RefusalCode::AcwPolicyMismatch);
        assert_eq!(err.field, "warrant.policy");
    }

    #[test]
    fn validate_warrant_binding_refusal_precedence_and_unsorted_public_structs() {
        let mut f = fixture();
        let agent = agent(&f, [9; 16]);
        let snap = snapshot(&mut f, &agent);
        let policy = policy();
        let record = warrant_for(&snap, &policy, &f, &agent);
        let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
        let base_warrant = capture_warrant(&signed).unwrap();

        // Extra warrant path when all proposal paths are covered -> AcwPathSetMismatch.
        let mut extra_warrant = base_warrant.clone();
        extra_warrant.fields.paths = vec![b"a.txt".to_vec(), b"proof.txt".to_vec()];
        let err =
            validate_warrant_binding(&extra_warrant, &snap.repository, &snap.proposal, &policy)
                .unwrap_err();
        assert_eq!(err.code, RefusalCode::AcwPathSetMismatch);
        assert_eq!(err.field, "warrant.paths");
        assert_eq!(err.path, None);

        // Missing path + extra warrant path -> AcwScope takes precedence over AcwPathSetMismatch.
        let mut missing_proposal = snap.proposal.clone();
        missing_proposal.paths = vec![b"proof.txt".to_vec(), b"z.txt".to_vec()];
        let err =
            validate_warrant_binding(&extra_warrant, &snap.repository, &missing_proposal, &policy)
                .unwrap_err();
        assert_eq!(err.code, RefusalCode::AcwScope);
        assert_eq!(err.field, "warrant.paths");
        assert_eq!(err.path, Some(b"z.txt".to_vec()));

        // Unsorted public ProposalSnapshot.paths with missing paths preserves first-in-order AcwScope.
        let mut unsorted_proposal = snap.proposal.clone();
        unsorted_proposal.paths = vec![b"z.txt".to_vec(), b"proof.txt".to_vec(), b"a.txt".to_vec()];
        let mut unsorted_warrant = base_warrant.clone();
        unsorted_warrant.fields.paths = vec![b"extra.txt".to_vec(), b"proof.txt".to_vec()];
        let err = validate_warrant_binding(
            &unsorted_warrant,
            &snap.repository,
            &unsorted_proposal,
            &policy,
        )
        .unwrap_err();
        assert_eq!(err.code, RefusalCode::AcwScope);
        assert_eq!(err.field, "warrant.paths");
        assert_eq!(err.path, Some(b"z.txt".to_vec()));

        // Unsorted public slices covering the same elements in different order -> AcwPathSetMismatch.
        let mut reordered_proposal = snap.proposal.clone();
        reordered_proposal.paths = vec![b"b.txt".to_vec(), b"a.txt".to_vec()];
        let mut sorted_warrant = base_warrant;
        sorted_warrant.fields.paths = vec![b"a.txt".to_vec(), b"b.txt".to_vec()];
        let err = validate_warrant_binding(
            &sorted_warrant,
            &snap.repository,
            &reordered_proposal,
            &policy,
        )
        .unwrap_err();
        assert_eq!(err.code, RefusalCode::AcwPathSetMismatch);
        assert_eq!(err.field, "warrant.paths");
    }

    #[test]
    fn validate_warrant_binding_linear_scaling_regression() {
        let mut f = fixture();
        let agent = agent(&f, [9; 16]);
        let snap = snapshot(&mut f, &agent);
        let policy = policy();
        let record = warrant_for(&snap, &policy, &f, &agent);
        let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
        let base_warrant = capture_warrant(&signed).unwrap();

        fn make_paths(n: usize) -> Vec<Vec<u8>> {
            (0..n)
                .map(|i| format!("src/mod_{:04}/file_{:06}.rs", i / 100, i).into_bytes())
                .collect()
        }

        fn min_validate_ns(
            warrant: &WarrantSnapshot,
            repository: &RepositorySnapshot,
            proposal: &ProposalSnapshot,
            policy: &PolicySnapshot,
            runs: usize,
        ) -> u128 {
            validate_warrant_binding(warrant, repository, proposal, policy).unwrap();
            (0..runs)
                .map(|_| {
                    let start = std::time::Instant::now();
                    validate_warrant_binding(warrant, repository, proposal, policy).unwrap();
                    start.elapsed().as_nanos()
                })
                .min()
                .unwrap()
        }

        let small_paths = make_paths(500);
        let mut small_warrant = base_warrant.clone();
        small_warrant.fields.paths = small_paths.clone();
        let mut small_proposal = snap.proposal.clone();
        small_proposal.paths = small_paths;

        let large_paths = make_paths(10_000);
        let mut large_warrant = base_warrant;
        large_warrant.fields.paths = large_paths.clone();
        let mut large_proposal = snap.proposal.clone();
        large_proposal.paths = large_paths;

        let small_ns = min_validate_ns(
            &small_warrant,
            &snap.repository,
            &small_proposal,
            &policy,
            5,
        )
        .max(10_000);
        let large_ns = min_validate_ns(
            &large_warrant,
            &snap.repository,
            &large_proposal,
            &policy,
            5,
        );
        // 20x input growth (500 -> 10,000): linear scales <= ~20x; quadratic scales ~400x.
        assert!(
            large_ns < small_ns.saturating_mul(100),
            "validate_warrant_binding scaling regression: 500 paths={small_ns}ns, 10000 paths={large_ns}ns (ratio={:.2}x)",
            large_ns as f64 / small_ns as f64
        );
    }
}
