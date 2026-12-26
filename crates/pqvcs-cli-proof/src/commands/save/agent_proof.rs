//! Device warrant and delegated action proof creation for agent saves.

use std::path::PathBuf;

use pqvcs_cli_core::keys::{device_signer_verified, VerifiedKeyStore};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::{
    sign_warrant, warrant_object_id, ActionRecord, ActionScope, ActionType, AgentChangeWarrant,
    SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::proof;
use crate::repo::Repo;

/// Creates the exact device warrant and delegated action attachment for one
/// agent save, then stages the signed warrant in `store`.
pub(super) fn create_agent_proof(
    repo: &Repo,
    store: &dyn ObjectStore,
    signer: &crate::keys::Signer,
    key_store: &VerifiedKeyStore<'_>,
    snapshot: &proof::ProofSnapshot,
    ctx: &crate::commands::RunContext,
) -> Result<(PathBuf, ObjectId), CliError> {
    let crate::keys::Signer::Agent {
        key: agent_key,
        delegation,
        delegation_id,
        run,
    } = signer
    else {
        return Err(KernelError::InvalidParams("agent proof requires an agent signer").into());
    };
    let mut notice = ctx.stderr_writer();
    let device = device_signer_verified(repo, key_store, &mut notice)?;
    let crate::keys::Signer::Device(device_key) = device else {
        return Err(KernelError::InvalidParams("device_signer returned an agent").into());
    };
    let delegation_record = delegation.decode_record().map_err(KernelError::from)?;
    let now = SystemClock.now();
    if now >= delegation_record.expiry {
        return Err(CliError::AgentWindow);
    }
    crate::commands::agent_scope::enforce_agent_scope(repo, signer, &snapshot.proposal.paths, now)?;
    let nonce = ChangeId::random()?.0.to_vec();
    let warrant_id = HashAlgorithm::Sha384.digest(&nonce);
    let id = |digest: &[u8]| ObjectId::from_digest(HashAlgorithm::Sha384, digest);
    let policy_bytes = b"pqvcs/local-agent-policy/v1\nallow=Land\n";
    let policy_digest = pqvcs_wire_proofs::change_proof::canonical_policy_digest(policy_bytes);
    let target = if snapshot.repository.git.branch.is_empty() {
        b"local".to_vec()
    } else {
        snapshot.repository.git.branch.clone()
    };
    let proposal_id = id(&snapshot.proposal.proposal_digest)?;
    let warrant_record = AgentChangeWarrant {
        warrant_id: warrant_id.clone(),
        nonce,
        repository: repo.config().repository.to_vec(),
        branch_or_target: target,
        run: run.to_vec(),
        delegation: delegation_id.clone(),
        agent_key: agent_key.key_id(),
        delegator_key: device_key.key_id(),
        action: ActionType::Land,
        paths: snapshot.proposal.paths.clone(),
        previous_revision: id(&snapshot.repository.previous_revision)?,
        previous_tree: id(&snapshot.repository.previous_tree)?,
        proposal: proposal_id.clone(),
        policy_digest: id(&policy_digest)?,
        policy_epoch: 0,
        not_before: now,
        expiry: delegation_record.expiry.min(now.saturating_add(300_000)),
        maximum_one_use_window: 300_000,
        use_key: pqvcs_kernel::record::compute_use_key(
            HashAlgorithm::Sha384,
            &repo.config().repository,
            &warrant_id,
            &proposal_id,
        )?,
    };
    let signed_warrant = sign_warrant(&warrant_record, &device_key, repo.config().profile)?;
    let warrant_object = warrant_object_id(&signed_warrant, HashAlgorithm::Sha384);
    let action = ActionRecord {
        action_type: ActionType::Land,
        actor: agent_key.key_id(),
        device: delegation_record.workload,
        delegation: Some(delegation_id.clone()),
        agent_run: Some(run.to_vec()),
        scope: ActionScope {
            repository: repo.config().repository.to_vec(),
            paths: snapshot.proposal.paths.clone(),
        },
        base: None,
        inputs: snapshot
            .proposal
            .input_object_ids
            .iter()
            .map(|digest| id(digest))
            .collect::<Result<Vec<_>, _>>()?,
        outputs: snapshot
            .proposal
            .output_object_ids
            .iter()
            .map(|digest| id(digest))
            .collect::<Result<Vec<_>, _>>()?,
        intent: Some(warrant_object.clone()),
        client_time: now,
    };
    let signed_action = SignedRecord::sign(&action, agent_key, repo.config().profile)?;
    let policy_id: [u8; 48] = repo
        .config()
        .hash
        .digest(&repo.config().repository)
        .try_into()
        .map_err(|_| KernelError::InvalidParams("proof policy ID must be SHA-384"))?;
    let policy = proof::capture_policy(proof::PolicyEvidenceInput {
        policy_id,
        epoch: 0,
        version: 1,
        bytes: policy_bytes,
        evidence_object_id: None,
        rule_decisions: &[],
    })
    .map_err(|error| CliError::Proof(error.to_string()))?;
    let warrant = proof::capture_warrant(&signed_warrant)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    proof::validate_warrant_binding(&warrant, &snapshot.repository, &snapshot.proposal, &policy)
        .map_err(|error| CliError::Proof(error.to_string()))?;
    let _authorization = proof::capture_authorization(
        &snapshot.proposal,
        proof::AuthorizationEvidenceInput {
            action: &signed_action,
            signer,
            profile: repo.config().profile,
            decision: proof::AuthorizationDecision::Allow,
            reasons: &[proof::AuthorizationReason {
                code: b"ACW_EXACT_MATCH".to_vec(),
                path: None,
                rule: b"local-agent-policy/v1".to_vec(),
            }],
        },
    )
    .map_err(|error| CliError::Proof(error.to_string()))?;
    // Stage the validated device-signed ACW in the caller's store/batch before
    // the save commits its reference in the agent authorization evidence.
    store.put(&signed_warrant.payload)?;
    Ok((repo.store().object_path(&warrant_object), warrant_object))
}
