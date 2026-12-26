//! Pure M5 Agent Change Warrant enforcement (requirements R19 and R20).
//!
//! This module has no clock, storage, or process-global state. Callers supply
//! the authoritative evaluation time and, when retrying, the prior durable
//! use record.

use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{Profile, PublicKey, Signature};
use crate::delegation::{delegation_covers, verify_decoded_delegation, VerifiedDelegation};
use crate::encoding::Decoder;
use crate::error::{DelegationError, PrimitiveError, SigError};
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::{
    ActionRecord, ActionType, AgentChangeWarrant, DelegationRecord, Signable, SignedHeader,
    SignedRecord,
};

/// The immutable bindings recorded by the owner after consuming a warrant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedWarrantUse {
    /// Repository that consumed the warrant.
    pub repository: Vec<u8>,
    /// Warrant identifier.
    pub warrant_id: Vec<u8>,
    /// Nonce consumed by this warrant.
    pub nonce: Vec<u8>,
    /// Exact proposal/result digest.
    pub proposal: ObjectId,
    /// Target branch or log.
    pub branch_or_target: Vec<u8>,
    /// Policy digest and epoch.
    pub policy_digest: ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Previous authoritative revision.
    pub previous_revision: ObjectId,
    /// Previous authoritative tree.
    pub previous_tree: ObjectId,
    /// Exact canonical path set.
    pub paths: Vec<Vec<u8>>,
    /// Exact signed warrant payload bytes.
    pub warrant_payload: Vec<u8>,
    /// Exact signed agent action payload bytes.
    pub action_payload: Vec<u8>,
    /// Opaque original durable receipt returned for an exact retry.
    pub receipt: Vec<u8>,
}

/// Existing durable one-use state, if this warrant has already been accepted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WarrantUseState {
    /// Previously accepted use, if any.
    pub accepted: Option<AcceptedWarrantUse>,
}

/// Bindings supplied by the caller for one prepared change.
#[derive(Debug)]
pub struct WarrantContext<'a> {
    /// Configured signature profile.
    pub profile: Profile,
    /// Delegator device public key.
    pub device_key: &'a PublicKey,
    /// Agent public key from the verified run/delegation.
    pub agent_key: &'a PublicKey,
    /// Signed delegation named by the action.
    pub delegation: &'a SignedRecord<DelegationRecord>,
    /// Agent-signed action that carries the warrant object ID in intent.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Current repository ID.
    pub repository: &'a [u8],
    /// Repository's configured object hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Current target branch or log.
    pub branch_or_target: &'a [u8],
    /// Current previous authoritative revision.
    pub previous_revision: &'a ObjectId,
    /// Current previous authoritative tree.
    pub previous_tree: &'a ObjectId,
    /// Prepared proposal/result digest.
    pub proposal: &'a ObjectId,
    /// Evaluated policy digest.
    pub policy_digest: &'a ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Authoritative evaluation time in milliseconds since Unix epoch.
    pub evaluation_time: u64,
    /// Existing durable one-use index entry.
    pub use_state: &'a WarrantUseState,
}

/// Bindings supplied by the caller for one prepared change using a
/// pre-verified [`VerifiedDelegation`].
#[derive(Debug)]
pub struct VerifiedWarrantContext<'a> {
    /// Configured signature profile.
    pub profile: Profile,
    /// Delegator device public key.
    pub device_key: &'a PublicKey,
    /// Agent public key from the verified run/delegation.
    pub agent_key: &'a PublicKey,
    /// Pre-verified delegation named by the action.
    pub delegation: &'a VerifiedDelegation,
    /// Agent-signed action that carries the warrant object ID in intent.
    pub action: &'a SignedRecord<ActionRecord>,
    /// Current repository ID.
    pub repository: &'a [u8],
    /// Repository's configured object hash algorithm.
    pub hash_algorithm: HashAlgorithm,
    /// Current target branch or log.
    pub branch_or_target: &'a [u8],
    /// Current previous authoritative revision.
    pub previous_revision: &'a ObjectId,
    /// Current previous authoritative tree.
    pub previous_tree: &'a ObjectId,
    /// Prepared proposal/result digest.
    pub proposal: &'a ObjectId,
    /// Evaluated policy digest.
    pub policy_digest: &'a ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Authoritative evaluation time in milliseconds since Unix epoch.
    pub evaluation_time: u64,
    /// Existing durable one-use index entry.
    pub use_state: &'a WarrantUseState,
}

/// Stable semantic refusals from pure warrant enforcement.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WarrantEnforcementError {
    /// Invalid device signature or profile.
    #[error("warrant device signature verification failed: {0}")]
    DeviceSignature(String),
    /// Invalid agent action signature or profile.
    #[error("agent action signature verification failed: {0}")]
    ActionSignature(String),
    /// Warrant belongs to another repository.
    #[error("warrant repository mismatch")]
    RepositoryMismatch,
    /// Warrant names another target.
    #[error("warrant branch or target mismatch")]
    BranchMismatch,
    /// Warrant does not name the signed action's run.
    #[error("warrant run mismatch")]
    RunMismatch,
    /// Warrant and action do not name the same delegation.
    #[error("warrant delegation mismatch")]
    DelegationMismatch,
    /// Warrant, delegation, action, or supplied key identities differ.
    #[error("warrant key binding mismatch")]
    KeyMismatch,
    /// M5 accepts Land warrants only.
    #[error("warrant action is not Land")]
    ActionMismatch,
    /// The first byte-wise proposed path missing from warrant scope.
    #[error("proposed path is outside warrant scope: {path:?}")]
    Scope {
        /// First uncovered path in byte-wise order.
        path: Vec<u8>,
    },
    /// Warrant contains extra paths beyond the exact proposal.
    #[error("warrant path set differs from the proposal")]
    PathSetMismatch,
    /// Previous authoritative state differs.
    #[error("warrant previous state mismatch")]
    PreviousMismatch,
    /// Policy digest or epoch differs.
    #[error("warrant policy mismatch")]
    PolicyMismatch,
    /// Proposal/result digest differs.
    #[error("warrant result mismatch")]
    ResultMismatch,
    /// The one-use key is not bound to this repository, warrant, and proposal.
    #[error("warrant one-use key mismatch")]
    UseKeyMismatch,
    /// Warrant or one-use window is invalid.
    #[error("warrant validity window is invalid")]
    WindowInvalid,
    /// Evaluation time precedes not-before.
    #[error("warrant is not yet valid")]
    NotYetValid,
    /// Evaluation time exceeds expiry.
    #[error("warrant has expired")]
    Expired,
    /// Delegation rejects the action or time.
    #[error("delegation rejected the action: {0}")]
    DelegationRejected(DelegationError),
    /// Warrant was consumed by a different payload.
    #[error("warrant was already used for a different payload")]
    AlreadyUsed,
}

/// Successful pure decision. Exact retries carry the original durable receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarrantEnforcementResult {
    /// All bindings pass and the caller may proceed to integration/acceptance.
    Admitted,
    /// All bindings pass and the existing exact-retry receipt is returned.
    ExactRetry {
        /// Original durable receipt.
        receipt: Vec<u8>,
    },
}

fn check<T>(result: Result<T, PrimitiveError>, action: bool) -> Result<T, WarrantEnforcementError> {
    result.map_err(|error| {
        if action {
            WarrantEnforcementError::ActionSignature(error.to_string())
        } else {
            WarrantEnforcementError::DeviceSignature(error.to_string())
        }
    })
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

enum DelegationInput<'a> {
    Signed(&'a SignedRecord<DelegationRecord>),
    Verified(&'a VerifiedDelegation),
}

#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EnforcementTestCounters {
    /// Number of full delegation payload signature verifications performed.
    #[doc(hidden)]
    pub delegation_verifications: usize,
    /// Number of agent public-key parses performed.
    #[doc(hidden)]
    pub agent_key_parses: usize,
    /// Number of delegation entry-ID hashes computed.
    #[doc(hidden)]
    pub delegation_entry_id_hashes: usize,
}

#[cfg(debug_assertions)]
std::thread_local! {
    static ENFORCEMENT_TEST_COUNTERS: std::cell::Cell<EnforcementTestCounters> =
        const {
            std::cell::Cell::new(EnforcementTestCounters {
                delegation_verifications: 0,
                agent_key_parses: 0,
                delegation_entry_id_hashes: 0,
            })
        };
}

/// Resets thread-local warrant enforcement test counters.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_enforcement_test_counters() {
    ENFORCEMENT_TEST_COUNTERS.with(|counters| counters.set(EnforcementTestCounters::default()));
}

/// Returns a snapshot of thread-local warrant enforcement test counters.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn enforcement_test_counters() -> EnforcementTestCounters {
    ENFORCEMENT_TEST_COUNTERS.with(std::cell::Cell::get)
}

#[cfg(debug_assertions)]
fn bump_enforcement_test_counter(update: impl FnOnce(&mut EnforcementTestCounters)) {
    ENFORCEMENT_TEST_COUNTERS.with(|counters| {
        let mut current = counters.get();
        update(&mut current);
        counters.set(current);
    });
}

struct CommonWarrantContext<'a> {
    profile: Profile,
    device_key: &'a PublicKey,
    agent_key: &'a PublicKey,
    delegation: DelegationInput<'a>,
    action: &'a SignedRecord<ActionRecord>,
    repository: &'a [u8],
    hash_algorithm: HashAlgorithm,
    branch_or_target: &'a [u8],
    previous_revision: &'a ObjectId,
    previous_tree: &'a ObjectId,
    proposal: &'a ObjectId,
    policy_digest: &'a ObjectId,
    policy_epoch: u64,
    evaluation_time: u64,
    use_state: &'a WarrantUseState,
}

fn verify_decoded_signed_record(
    header: &SignedHeader,
    profile: Profile,
    key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), PrimitiveError> {
    if header.profile != profile {
        return Err(PrimitiveError::ProfileMismatch {
            expected: profile,
            found: header.profile.id().to_vec(),
        });
    }
    if header.alg != sig.alg() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    if !key.matches_component_key_ids(&header.component_key_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    key.verify_signature(scratch, payload, sig)?;
    Ok(())
}

fn verify_and_decode_action(
    signed: &SignedRecord<ActionRecord>,
    profile: Profile,
    agent_key: &ParsedVerifyKey,
    scratch: &mut VerifyScratch,
) -> Result<ActionRecord, WarrantEnforcementError> {
    let mut d = check(
        Decoder::new(&signed.payload, ActionRecord::TAG).map_err(PrimitiveError::from),
        true,
    )?;
    let declared_profile = check(d.bytes().map_err(PrimitiveError::from), true)?;
    if declared_profile != profile.id() {
        return Err(WarrantEnforcementError::ActionSignature(
            PrimitiveError::ProfileMismatch {
                expected: profile,
                found: declared_profile.to_vec(),
            }
            .to_string(),
        ));
    }
    let declared_alg = check(d.bytes().map_err(PrimitiveError::from), true)?;
    if declared_alg != signed.signature.alg().id() || signed.signature.alg().profile() != profile {
        return Err(WarrantEnforcementError::ActionSignature(
            PrimitiveError::from(SigError::AlgorithmMismatch).to_string(),
        ));
    }
    let declared_ids = check(
        d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes())
            .map_err(PrimitiveError::from),
        true,
    )?;
    if !agent_key.matches_component_key_id_slices(&declared_ids) {
        return Err(WarrantEnforcementError::ActionSignature(
            PrimitiveError::from(SigError::KeyIdMismatch).to_string(),
        ));
    }
    check(
        agent_key
            .verify_signature(scratch, &signed.payload, &signed.signature)
            .map_err(PrimitiveError::from),
        true,
    )?;
    let action = ActionRecord::decode_fields(&mut d)
        .map_err(|error| WarrantEnforcementError::ActionSignature(error.to_string()))?;
    d.finish()
        .map_err(|error| WarrantEnforcementError::ActionSignature(error.to_string()))?;
    Ok(action)
}

fn enforce_warrant_inner(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &CommonWarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    let device_key = ParsedVerifyKey::from_public_key(context.device_key);
    let mut scratch = check(VerifyScratch::new().map_err(PrimitiveError::from), false)?;

    let warrant_payload = check(
        signed_warrant
            .decode_payload()
            .map_err(PrimitiveError::from),
        false,
    )?;
    if device_key.key_id() != warrant_payload.record.delegator_key {
        return Err(WarrantEnforcementError::DeviceSignature(
            PrimitiveError::from(SigError::KeyIdMismatch).to_string(),
        ));
    }
    check(
        verify_decoded_signed_record(
            &warrant_payload.header,
            context.profile,
            &device_key,
            &mut scratch,
            &signed_warrant.payload,
            &signed_warrant.signature,
        ),
        false,
    )?;
    let warrant = warrant_payload.record;

    let parsed_agent_key;
    let agent_key: &ParsedVerifyKey = match context.delegation {
        DelegationInput::Verified(verified)
            if context.agent_key == &verified.record().agent_public_key =>
        {
            verified.agent_verify_key()
        }
        _ => {
            #[cfg(debug_assertions)]
            bump_enforcement_test_counter(|c| {
                c.agent_key_parses = c.agent_key_parses.saturating_add(1);
            });
            parsed_agent_key = ParsedVerifyKey::from_public_key(context.agent_key);
            &parsed_agent_key
        }
    };
    let action =
        verify_and_decode_action(context.action, context.profile, agent_key, &mut scratch)?;

    if warrant.repository != context.repository {
        return Err(WarrantEnforcementError::RepositoryMismatch);
    }
    if warrant.branch_or_target != context.branch_or_target {
        return Err(WarrantEnforcementError::BranchMismatch);
    }
    if warrant.run.as_slice() != action.agent_run.as_deref().unwrap_or_default() {
        return Err(WarrantEnforcementError::RunMismatch);
    }
    let delegation_id_matches = match context.delegation {
        DelegationInput::Signed(signed_delegation) => {
            #[cfg(debug_assertions)]
            bump_enforcement_test_counter(|c| {
                c.delegation_entry_id_hashes = c.delegation_entry_id_hashes.saturating_add(1);
            });
            signed_delegation
                .entry_id(context.hash_algorithm)
                .as_slice()
                == warrant.delegation.as_slice()
        }
        DelegationInput::Verified(verified) => {
            verified.entry_id(context.hash_algorithm) == warrant.delegation.as_slice()
        }
    };
    if action.delegation.as_deref() != Some(warrant.delegation.as_slice()) || !delegation_id_matches
    {
        return Err(WarrantEnforcementError::DelegationMismatch);
    }
    if warrant.agent_key != agent_key.key_id()
        || action.actor != agent_key.key_id()
        || warrant.delegator_key != device_key.key_id()
    {
        return Err(WarrantEnforcementError::KeyMismatch);
    }
    if warrant.action != ActionType::Land || action.action_type != ActionType::Land {
        return Err(WarrantEnforcementError::ActionMismatch);
    }
    let expected_intent = ObjectId::of_encoded(context.hash_algorithm, &signed_warrant.payload);
    if action.intent.as_ref() != Some(&expected_intent) {
        return Err(WarrantEnforcementError::ResultMismatch);
    }
    if action.scope.repository != context.repository {
        return Err(WarrantEnforcementError::RepositoryMismatch);
    }
    if !action
        .scope
        .paths
        .iter()
        .zip(action.scope.paths.iter().skip(1))
        .all(|(left, right)| left < right)
    {
        return Err(WarrantEnforcementError::PathSetMismatch);
    }
    if let Some(path) = first_uncovered_sorted(&action.scope.paths, &warrant.paths) {
        return Err(WarrantEnforcementError::Scope {
            path: path.to_vec(),
        });
    }
    if warrant.paths.len() != action.scope.paths.len() {
        return Err(WarrantEnforcementError::PathSetMismatch);
    }
    if let Some(previous) = &context.use_state.accepted
        && previous.repository == warrant.repository
        && (previous.warrant_id == warrant.warrant_id || previous.nonce == warrant.nonce)
    {
        let same = previous.proposal == *context.proposal
            && previous.branch_or_target == context.branch_or_target
            && previous.policy_digest == *context.policy_digest
            && previous.policy_epoch == context.policy_epoch
            && previous.previous_revision == *context.previous_revision
            && previous.previous_tree == *context.previous_tree
            && previous.paths == action.scope.paths
            && previous.warrant_payload == signed_warrant.payload
            && previous.action_payload == context.action.payload;
        return if same {
            Ok(WarrantEnforcementResult::ExactRetry {
                receipt: previous.receipt.clone(),
            })
        } else {
            Err(WarrantEnforcementError::AlreadyUsed)
        };
    }
    if warrant.previous_revision != *context.previous_revision
        || warrant.previous_tree != *context.previous_tree
    {
        return Err(WarrantEnforcementError::PreviousMismatch);
    }
    if warrant.policy_digest != *context.policy_digest
        || warrant.policy_epoch != context.policy_epoch
    {
        return Err(WarrantEnforcementError::PolicyMismatch);
    }
    if warrant.proposal != *context.proposal {
        return Err(WarrantEnforcementError::ResultMismatch);
    }
    if crate::record::compute_use_key(
        context.hash_algorithm,
        &warrant.repository,
        &warrant.warrant_id,
        &warrant.proposal,
    )
    .map_err(|_| WarrantEnforcementError::UseKeyMismatch)?
        != warrant.use_key
    {
        return Err(WarrantEnforcementError::UseKeyMismatch);
    }
    if warrant.maximum_one_use_window == 0
        || warrant.not_before > warrant.expiry
        || warrant.expiry.saturating_sub(warrant.not_before) > warrant.maximum_one_use_window
    {
        return Err(WarrantEnforcementError::WindowInvalid);
    }
    if context.evaluation_time < warrant.not_before {
        return Err(WarrantEnforcementError::NotYetValid);
    }
    if context.evaluation_time > warrant.expiry {
        return Err(WarrantEnforcementError::Expired);
    }

    let decoded_delegation;
    let (delegation, delegation_agent_key_id): (&DelegationRecord, _) = match context.delegation {
        DelegationInput::Signed(signed_delegation) => {
            decoded_delegation = signed_delegation.decode_payload().map_err(|error| {
                WarrantEnforcementError::DeviceSignature(PrimitiveError::from(error).to_string())
            })?;
            #[cfg(debug_assertions)]
            bump_enforcement_test_counter(|c| {
                c.delegation_verifications = c.delegation_verifications.saturating_add(1);
            });
            verify_decoded_delegation(
                &decoded_delegation.header,
                &decoded_delegation.record,
                &signed_delegation.payload,
                &signed_delegation.signature,
                context.profile,
                &device_key,
                &mut scratch,
            )
            .map_err(|error| match error {
                PrimitiveError::Delegation(reason) => {
                    WarrantEnforcementError::DelegationRejected(reason)
                }
                other => WarrantEnforcementError::DeviceSignature(other.to_string()),
            })?;
            (
                &decoded_delegation.record,
                decoded_delegation.record.agent_public_key.key_id(),
            )
        }
        DelegationInput::Verified(verified) => {
            if verified.delegator() != device_key.key_id() {
                return Err(WarrantEnforcementError::DelegationRejected(
                    DelegationError::BadSignature,
                ));
            }
            if verified.profile() != context.profile {
                return Err(WarrantEnforcementError::DeviceSignature(
                    PrimitiveError::ProfileMismatch {
                        expected: context.profile,
                        found: verified.profile().id().to_vec(),
                    }
                    .to_string(),
                ));
            }
            (verified.record(), verified.agent_key_id())
        }
    };

    if delegation.agent_run != warrant.run
        || delegation.workload != action.device
        || delegation_agent_key_id != warrant.agent_key
    {
        return Err(WarrantEnforcementError::KeyMismatch);
    }
    delegation_covers(delegation, &action, context.evaluation_time)
        .map_err(WarrantEnforcementError::DelegationRejected)?;
    if warrant.not_before < delegation.not_before || warrant.expiry > delegation.expiry {
        return Err(WarrantEnforcementError::WindowInvalid);
    }

    Ok(WarrantEnforcementResult::Admitted)
}

/// Verify the warrant, signed action, delegation, and every prepared binding.
/// This function is deterministic for the same inputs and performs no writes.
pub fn enforce_warrant(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &WarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    enforce_warrant_inner(
        signed_warrant,
        &CommonWarrantContext {
            profile: context.profile,
            device_key: context.device_key,
            agent_key: context.agent_key,
            delegation: DelegationInput::Signed(context.delegation),
            action: context.action,
            repository: context.repository,
            hash_algorithm: context.hash_algorithm,
            branch_or_target: context.branch_or_target,
            previous_revision: context.previous_revision,
            previous_tree: context.previous_tree,
            proposal: context.proposal,
            policy_digest: context.policy_digest,
            policy_epoch: context.policy_epoch,
            evaluation_time: context.evaluation_time,
            use_state: context.use_state,
        },
    )
}

/// Verify the warrant, signed action, and every prepared binding using an
/// already-verified [`VerifiedDelegation`].
///
/// Bypasses delegation decoding, `Entry_ID` hashing, and delegation signature
/// re-verification, and reuses the cached parsed agent verification key when
/// `context.agent_key` matches the delegation's agent key. Still enforces
/// `Entry_ID` equality with `warrant.delegation`, delegator `KeyId` equality
/// with `context.device_key`, profile equality, `agent_key` equality,
/// [`delegation_covers`], and validity window bounds.
pub fn enforce_warrant_with_verified_delegation(
    signed_warrant: &SignedRecord<AgentChangeWarrant>,
    context: &VerifiedWarrantContext<'_>,
) -> Result<WarrantEnforcementResult, WarrantEnforcementError> {
    enforce_warrant_inner(
        signed_warrant,
        &CommonWarrantContext {
            profile: context.profile,
            device_key: context.device_key,
            agent_key: context.agent_key,
            delegation: DelegationInput::Verified(context.delegation),
            action: context.action,
            repository: context.repository,
            hash_algorithm: context.hash_algorithm,
            branch_or_target: context.branch_or_target,
            previous_revision: context.previous_revision,
            previous_tree: context.previous_tree,
            proposal: context.proposal,
            policy_digest: context.policy_digest,
            policy_epoch: context.policy_epoch,
            evaluation_time: context.evaluation_time,
            use_state: context.use_state,
        },
    )
}
