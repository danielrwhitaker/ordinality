// Feature: m2-local-daily-driver, Property 16: Agent operations verify only inside their delegation
//! Property 16: Agent operations verify only inside their delegation.
//!
//! Requirements 13.6, 13.7 and 16.3.
//!
//! `ord verify` is task 9.5 and is not merged on this base. This test therefore
//! composes the kernel verifier APIs that implementation calls: delegation
//! signature and duration verification, delegation scope coverage, and M1's
//! per-signer local-operation chain check. The scope check uses an ActionRecord
//! oracle because M2's Local_Operation_Record has no action-type or path field;
//! those two fields are carried beside the generated operation only for that
//! kernel oracle. The Operation itself is checked for its key, signature,
//! chain link, Delegation Entry_ID, Run_ID and client time.

use std::collections::HashMap;
use std::sync::LazyLock;

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, PublicKey, Signature};
use pqvcs_kernel::error::{DelegationError, KernelError};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::identity::{delegation_covers, verify_delegation, MAX_DELEGATION_MS};
use pqvcs_kernel::record::{
    op_type, previous_operation_hash, ActionRecord, ActionScope, ActionType, DelegationRecord,
    DelegationScope, LocalOperationRecord, SignedRecord,
};
use pqvcs_kernel::verify::Verifier;
use proptest::prelude::*;

use crate::common::Rng;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    BeforeStart,
    AfterExpiry,
    WrongRun,
    WrongKeyField,
    WrongSigningKey,
    WrongDelegationId,
    TooLong,
    DelegationWrongRun,
    DelegationWrongRepository,
    UntrustedDelegator,
    TamperedDelegation,
    OutsideActionType,
    OutsidePaths,
}

impl Fault {
    const ALL: [Self; 14] = [
        Self::None,
        Self::BeforeStart,
        Self::AfterExpiry,
        Self::WrongRun,
        Self::WrongKeyField,
        Self::WrongSigningKey,
        Self::WrongDelegationId,
        Self::TooLong,
        Self::DelegationWrongRun,
        Self::DelegationWrongRepository,
        Self::UntrustedDelegator,
        Self::TamperedDelegation,
        Self::OutsideActionType,
        Self::OutsidePaths,
    ];
}

#[derive(Debug, Clone)]
struct Case {
    seed: u64,
    profile: Profile,
    hash: HashAlgorithm,
    repository: Vec<u8>,
    other_repository: Vec<u8>,
    run: Vec<u8>,
    other_run: Vec<u8>,
    not_before: u64,
    window_len: u64,
    op_count: usize,
    fault_pos: usize,
    fault: Fault,
    pattern: Vec<u8>,
    inside_path: Vec<u8>,
    outside_path: Vec<u8>,
    allowed_actions: Vec<ActionType>,
    inside_action: ActionType,
    outside_action: ActionType,
    time_offsets: Vec<u64>,
    inner_types: Vec<u64>,
    salt: u64,
}

fn bytes16(rng: &mut Rng) -> Vec<u8> {
    let mut out = rng.next_u64().to_be_bytes().to_vec();
    out.extend_from_slice(&rng.next_u64().to_be_bytes());
    out
}

fn distinct(mut value: Vec<u8>, other: &[u8]) -> Vec<u8> {
    if value == other {
        if let Some(first) = value.first_mut() {
            *first ^= 1;
        }
    }
    value
}

fn choose_fault(rng: &mut Rng) -> Fault {
    // Valid operations are deliberately common: six parts in thirty-two.
    // Every fault class is two parts, so boundary and key classes are not
    // hidden in the tail of the distribution.
    let roll = rng.below(32);
    if roll < 6 {
        return Fault::None;
    }
    match (roll - 6) / 2 {
        0 => Fault::BeforeStart,
        1 => Fault::AfterExpiry,
        2 => Fault::WrongRun,
        3 => Fault::WrongKeyField,
        4 => Fault::WrongSigningKey,
        5 => Fault::WrongDelegationId,
        6 => Fault::TooLong,
        7 => Fault::DelegationWrongRun,
        8 => Fault::DelegationWrongRepository,
        9 => Fault::UntrustedDelegator,
        10 => Fault::TamperedDelegation,
        11 => Fault::OutsideActionType,
        _ => Fault::OutsidePaths,
    }
}

fn scope_pattern(rng: &mut Rng, fault: Fault) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut choice = rng.below(5);
    if fault == Fault::OutsidePaths && choice == 0 {
        choice = 1;
    }
    match choice {
        0 => (
            b"**".to_vec(),
            b"src/bin/main.rs".to_vec(),
            b"no-path-is-outside-star-star".to_vec(),
        ),
        1 => (
            b"src/**".to_vec(),
            b"src/main.rs".to_vec(),
            b"docs/main.rs".to_vec(),
        ),
        2 => (
            b"docs/*.md".to_vec(),
            b"docs/guide.md".to_vec(),
            b"docs/deep/guide.md".to_vec(),
        ),
        3 => (
            b"src/*.rs".to_vec(),
            b"src/lib.rs".to_vec(),
            b"src/deep/lib.rs".to_vec(),
        ),
        _ => (
            b"README".to_vec(),
            b"README".to_vec(),
            b"docs/README".to_vec(),
        ),
    }
}

impl Case {
    fn generate(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let profile = Profile::ALL[rng.below(Profile::ALL.len())];
        let hash = HashAlgorithm::ALL[rng.below(HashAlgorithm::ALL.len())];
        let fault = choose_fault(&mut rng);
        let repository = bytes16(&mut rng);
        let other_repository = distinct(bytes16(&mut rng), &repository);
        let run = bytes16(&mut rng);
        let other_run = distinct(bytes16(&mut rng), &run);
        let not_before = 1 + (rng.next_u64() % 1_000_000_000_000);
        let window_len = 1 + (rng.next_u64() % MAX_DELEGATION_MS);
        let op_count = 2 + rng.below(4);
        let fault_pos = rng.below(op_count);
        let (pattern, inside_path, outside_path) = scope_pattern(&mut rng, fault);

        // A non-empty subset of the ten action types. When the case needs an
        // outside action, force at least one type out of the subset.
        let mut mask = 1 + rng.below(1023);
        if fault == Fault::OutsideActionType && mask == 1023 {
            mask = 1022;
        }
        let allowed_actions: Vec<ActionType> = ActionType::ALL
            .into_iter()
            .enumerate()
            .filter(|(i, _)| mask & (1usize << i) != 0)
            .map(|(_, action)| action)
            .collect();
        let inside_action = allowed_actions[rng.below(allowed_actions.len())];
        let outside_actions: Vec<ActionType> = ActionType::ALL
            .into_iter()
            .filter(|action| !allowed_actions.contains(action))
            .collect();
        let outside_action = if outside_actions.is_empty() {
            ActionType::Land
        } else {
            outside_actions[rng.below(outside_actions.len())]
        };

        let time_offsets = (0..op_count).map(|_| rng.next_u64() % window_len).collect();
        let inner_types = (0..op_count.saturating_sub(2))
            .map(|_| [op_type::SNAPSHOT, op_type::SAVE, op_type::RESTORE][rng.below(3)])
            .collect();

        Self {
            seed,
            profile,
            hash,
            repository,
            other_repository,
            run,
            other_run,
            not_before,
            window_len,
            op_count,
            fault_pos,
            fault,
            pattern,
            inside_path,
            outside_path,
            allowed_actions,
            inside_action,
            outside_action,
            time_offsets,
            inner_types,
            salt: rng.next_u64(),
        }
    }

    fn expiry(&self) -> u64 {
        self.not_before.saturating_add(self.window_len)
    }

    fn inside_time(&self, position: usize) -> u64 {
        self.not_before
            .saturating_add(*self.time_offsets.get(position).unwrap_or(&0))
    }

    fn before_time(&self) -> u64 {
        if self.not_before == 1 {
            return 0;
        }
        let back = 1 + (self.salt % std::cmp::min(self.not_before - 1, 1000));
        self.not_before - back
    }

    fn after_time(&self) -> u64 {
        let expiry = self.expiry();
        if self.salt.is_multiple_of(2) {
            expiry
        } else {
            expiry.saturating_add(1 + (self.salt % 1000))
        }
    }
}

struct Keyring {
    device: KeyPair,
    agent: KeyPair,
    wrong: KeyPair,
    outsider: KeyPair,
}

impl Keyring {
    fn generate(profile: Profile) -> Self {
        Self {
            device: KeyPair::generate(profile).unwrap(),
            agent: KeyPair::generate(profile).unwrap(),
            wrong: KeyPair::generate(profile).unwrap(),
            outsider: KeyPair::generate(profile).unwrap(),
        }
    }
}

struct Keys {
    default: Keyring,
    strict: Keyring,
}

impl Keys {
    fn generate() -> Self {
        Self {
            default: Keyring::generate(Profile::Default),
            strict: Keyring::generate(Profile::Strict),
        }
    }

    fn for_profile(&self, profile: Profile) -> &Keyring {
        match profile {
            Profile::Default => &self.default,
            Profile::Strict => &self.strict,
        }
    }
}

fn shared_keys() -> &'static Keys {
    static KEYS: LazyLock<Keys> = LazyLock::new(Keys::generate);
    &KEYS
}

fn tamper_signature<T>(signed: &SignedRecord<T>, salt: u64) -> SignedRecord<T> {
    let mut bytes = signed.signature.bytes().to_vec();
    let at = (salt as usize) % bytes.len();
    if let Some(byte) = bytes.get_mut(at) {
        *byte ^= 1;
    }
    SignedRecord::from_parts(
        signed.payload.clone(),
        Signature::new(signed.signature.alg(), bytes),
    )
}

fn wrong_id(id: &[u8], salt: u64) -> Vec<u8> {
    let mut out = id.to_vec();
    let at = (salt as usize) % out.len();
    if let Some(byte) = out.get_mut(at) {
        *byte ^= 1;
    }
    out
}

fn op_type_at(case: &Case, position: usize) -> u64 {
    if position == 0 {
        op_type::RUN_START
    } else if position + 1 == case.op_count {
        op_type::RUN_END
    } else {
        case.inner_types
            .get(position.saturating_sub(1))
            .copied()
            .unwrap_or(op_type::SNAPSHOT)
    }
}

struct Scenario {
    delegation: SignedRecord<DelegationRecord>,
    trusted: HashMap<KeyId, PublicKey>,
    ops: Vec<SignedRecord<LocalOperationRecord>>,
    actions: Vec<ActionRecord>,
}

fn build_scenario(case: &Case, keys: &Keys) -> Scenario {
    let ring = keys.for_profile(case.profile);
    let mut record = DelegationRecord {
        delegator: ring.device.key_id(),
        agent_public_key: ring.agent.public().clone(),
        workload: b"local:property16".to_vec(),
        agent_run: case.run.clone(),
        scopes: vec![DelegationScope {
            repository: case.repository.clone(),
            patterns: vec![case.pattern.clone()],
            actions: case.allowed_actions.clone(),
        }],
        not_before: case.not_before,
        expiry: case.expiry(),
    };
    match case.fault {
        Fault::TooLong => {
            record.expiry = case
                .not_before
                .saturating_add(MAX_DELEGATION_MS)
                .saturating_add(1 + (case.salt % 1000));
        }
        Fault::DelegationWrongRun => record.agent_run = case.other_run.clone(),
        Fault::DelegationWrongRepository => {
            if let Some(scope) = record.scopes.first_mut() {
                scope.repository = case.other_repository.clone();
            }
        }
        Fault::UntrustedDelegator => record.delegator = ring.outsider.key_id(),
        _ => {}
    }

    let delegator_key = if case.fault == Fault::UntrustedDelegator {
        &ring.outsider
    } else {
        &ring.device
    };
    let signed = SignedRecord::sign(&record, delegator_key, case.profile).unwrap();
    let delegation = if case.fault == Fault::TamperedDelegation {
        tamper_signature(&signed, case.salt)
    } else {
        signed
    };
    let delegation_id = delegation.entry_id(case.hash);
    let workload = record.workload.clone();

    let mut trusted = HashMap::new();
    trusted.insert(ring.device.key_id(), ring.device.public().clone());

    let view_ids: Vec<ObjectId> = (0..=case.op_count)
        .map(|i| ObjectId::of_encoded(case.hash, format!("view-{:016x}-{i}", case.seed).as_bytes()))
        .collect();
    let mut heads: HashMap<KeyId, SignedRecord<LocalOperationRecord>> = HashMap::new();
    let mut ops = Vec::new();
    let mut actions = Vec::new();
    let mut current_view = 0;

    for position in 0..case.op_count {
        let fault_here = position == case.fault_pos;
        let mut time = case.inside_time(position);
        let mut run = case.run.clone();
        let mut delegation_ref = delegation_id.clone();
        let mut signing_key = &ring.agent;
        let mut claimed_signer = ring.agent.key_id();
        if fault_here {
            match case.fault {
                Fault::BeforeStart => time = case.before_time(),
                Fault::AfterExpiry => time = case.after_time(),
                Fault::WrongRun => run = case.other_run.clone(),
                Fault::WrongDelegationId => delegation_ref = wrong_id(&delegation_id, case.salt),
                Fault::WrongKeyField => {
                    signing_key = &ring.wrong;
                    claimed_signer = ring.wrong.key_id();
                }
                Fault::WrongSigningKey => signing_key = &ring.wrong,
                _ => {}
            }
        }

        let operation_type = op_type_at(case, position);
        let input_view = view_ids.get(current_view).cloned().unwrap();
        let output_view = if matches!(operation_type, op_type::RUN_START | op_type::RUN_END) {
            input_view.clone()
        } else {
            current_view = current_view.saturating_add(1);
            view_ids
                .get(current_view)
                .cloned()
                .unwrap_or_else(|| input_view.clone())
        };
        let mut outputs = vec![output_view];
        if matches!(operation_type, op_type::SNAPSHOT | op_type::RESTORE) {
            outputs.push(ObjectId::of_encoded(
                case.hash,
                format!("revision-{:016x}-{position}", case.seed).as_bytes(),
            ));
        } else if operation_type == op_type::SAVE {
            outputs.push(ObjectId::of_encoded(
                case.hash,
                format!("described-{:016x}-{position}", case.seed).as_bytes(),
            ));
            outputs.push(ObjectId::of_encoded(
                case.hash,
                format!("working-{:016x}-{position}", case.seed).as_bytes(),
            ));
        }

        let record_op = LocalOperationRecord {
            operation_type,
            repository: case.repository.clone(),
            signer: claimed_signer,
            delegation: Some(delegation_ref.clone()),
            agent_run: Some(run.clone()),
            previous: previous_operation_hash(heads.get(&claimed_signer), case.hash),
            inputs: vec![input_view],
            outputs,
            client_time: time,
        };
        let signed = SignedRecord::sign(&record_op, signing_key, case.profile).unwrap();
        heads.insert(claimed_signer, signed.clone());
        ops.push(signed);

        let (action_type, path) = if fault_here && case.fault == Fault::OutsideActionType {
            (case.outside_action, case.inside_path.clone())
        } else if fault_here && case.fault == Fault::OutsidePaths {
            (case.inside_action, case.outside_path.clone())
        } else {
            (case.inside_action, case.inside_path.clone())
        };
        actions.push(ActionRecord {
            action_type,
            actor: claimed_signer,
            device: workload.clone(),
            delegation: Some(delegation_ref),
            agent_run: Some(run),
            scope: ActionScope {
                repository: case.repository.clone(),
                paths: vec![path],
            },
            base: None,
            inputs: vec![],
            outputs: vec![],
            intent: None,
            client_time: time,
        });
    }

    Scenario {
        delegation,
        trusted,
        ops,
        actions,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    DelegationDecode,
    MissingDelegator,
    DelegationBadSignature,
    DelegationTooLong,
    DelegationKernel,
    WrongDelegationRun,
    WrongRepository,
    OperationDecode,
    WrongAgentKey,
    WrongDelegationId,
    WrongAgentRun,
    OutsideWindow,
    BrokenChain,
    BadOperationSignature,
    ChainFailure,
    OutsideActionType,
    OutsidePaths,
    CoverageWindow,
    CoverageRun,
    CoverageRepository,
    CoverageOther,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CheckFailure {
    position: usize,
    reason: Reason,
}

fn failure(position: usize, reason: Reason) -> CheckFailure {
    CheckFailure { position, reason }
}

fn delegation_failure(error: KernelError) -> Reason {
    match error {
        KernelError::Delegation(DelegationError::BadSignature) => Reason::DelegationBadSignature,
        KernelError::Delegation(DelegationError::TooLong) => Reason::DelegationTooLong,
        _ => Reason::DelegationKernel,
    }
}

fn coverage_reason(error: DelegationError) -> Reason {
    match error {
        DelegationError::NotCovered {
            reason: "action type",
        } => Reason::OutsideActionType,
        DelegationError::NotCovered { reason: "paths" } => Reason::OutsidePaths,
        DelegationError::NotCovered {
            reason: "agent run",
        } => Reason::CoverageRun,
        DelegationError::NotCovered {
            reason: "repository",
        } => Reason::CoverageRepository,
        DelegationError::OutsideWindow => Reason::CoverageWindow,
        DelegationError::TooLong => Reason::DelegationTooLong,
        DelegationError::BadSignature => Reason::DelegationBadSignature,
        _ => Reason::CoverageOther,
    }
}

fn earliest(failures: Vec<CheckFailure>) -> Option<CheckFailure> {
    let mut best = None;
    for failure in failures {
        if best.is_none_or(|b: CheckFailure| failure.position < b.position) {
            best = Some(failure);
        }
    }
    best
}

struct VerificationInput<'a> {
    profile: Profile,
    hash: HashAlgorithm,
    repository: &'a [u8],
    trusted: &'a HashMap<KeyId, PublicKey>,
    run: &'a [u8],
    delegation: &'a SignedRecord<DelegationRecord>,
    ops: &'a [SignedRecord<LocalOperationRecord>],
    actions: &'a [ActionRecord],
}

/// The M2 agent-signer verification step, composed from kernel calls as the
/// unmerged `ord verify` implementation specifies. Positions are positions in
/// the generated operation log.
fn verify_agent_operations(input: VerificationInput<'_>) -> Result<(), CheckFailure> {
    let VerificationInput {
        profile,
        hash,
        repository,
        trusted,
        run,
        delegation,
        ops,
        actions,
    } = input;
    let record = delegation
        .decode_record()
        .map_err(|_| failure(0, Reason::DelegationDecode))?;
    let Some(delegator) = trusted.get(&record.delegator) else {
        return Err(failure(0, Reason::MissingDelegator));
    };
    verify_delegation(delegation, profile, delegator)
        .map_err(|e| failure(0, delegation_failure(e)))?;
    if record.agent_run != run {
        return Err(failure(0, Reason::WrongDelegationRun));
    }
    if !record
        .scopes
        .iter()
        .any(|scope| scope.repository == repository)
    {
        return Err(failure(0, Reason::WrongRepository));
    }

    let delegation_id = delegation.entry_id(hash);
    let agent_key = record.agent_public_key.clone();
    let verifier = Verifier::new(profile, hash);
    let mut groups: HashMap<KeyId, Vec<(usize, SignedRecord<LocalOperationRecord>)>> =
        HashMap::new();
    for (position, op) in ops.iter().enumerate() {
        let decoded = op
            .decode_record()
            .map_err(|_| failure(position, Reason::OperationDecode))?;
        groups
            .entry(decoded.signer)
            .or_default()
            .push((position, op.clone()));
    }

    let mut failures = Vec::new();
    for group in groups.values() {
        for (position, signed) in group {
            let Ok(op) = signed.decode_record() else {
                failures.push(failure(*position, Reason::OperationDecode));
                continue;
            };
            let reason = if op.signer != agent_key.key_id() {
                Some(Reason::WrongAgentKey)
            } else if op.delegation.as_ref() != Some(&delegation_id) {
                Some(Reason::WrongDelegationId)
            } else if op.agent_run.as_deref() != Some(run) {
                Some(Reason::WrongAgentRun)
            } else if op.client_time < record.not_before || op.client_time >= record.expiry {
                Some(Reason::OutsideWindow)
            } else {
                None
            };
            if let Some(reason) = reason {
                failures.push(failure(*position, reason));
            }
        }

        let signed_ops: Vec<SignedRecord<LocalOperationRecord>> =
            group.iter().map(|(_, op)| op.clone()).collect();
        if let Err(error) = verifier.verify_local_ops(&signed_ops, &agent_key) {
            if let KernelError::BrokenChain { position } = error {
                let at = usize::try_from(position)
                    .ok()
                    .and_then(|i| group.get(i))
                    .map(|(position, _)| *position)
                    .unwrap_or(0);
                failures.push(failure(at, Reason::BrokenChain));
            } else {
                let mut placed = false;
                for (position, signed) in group {
                    let Ok(op) = signed.decode_record() else {
                        failures.push(failure(*position, Reason::OperationDecode));
                        placed = true;
                        break;
                    };
                    if op.signer != agent_key.key_id() {
                        failures.push(failure(*position, Reason::WrongAgentKey));
                        placed = true;
                        break;
                    }
                    if signed.verify(profile, &agent_key).is_err() {
                        failures.push(failure(*position, Reason::BadOperationSignature));
                        placed = true;
                        break;
                    }
                }
                if !placed {
                    if let Some((position, _)) = group.first() {
                        failures.push(failure(*position, Reason::ChainFailure));
                    }
                }
            }
        }
    }

    if let Some(first) = earliest(failures) {
        return Err(first);
    }

    // Local_Operation_Record deliberately has no action type or path. The
    // kernel's delegation-scope oracle is therefore checked with the matching
    // generated ActionRecord at the same logical operation position.
    for (position, (op, action)) in ops.iter().zip(actions).enumerate() {
        let op = op
            .decode_record()
            .map_err(|_| failure(position, Reason::OperationDecode))?;
        if op.client_time < record.not_before || op.client_time >= record.expiry {
            continue;
        }
        if let Err(error) = delegation_covers(&record, action, op.client_time) {
            return Err(failure(position, coverage_reason(error)));
        }
    }
    Ok(())
}

fn expected(case: &Case) -> Result<(), CheckFailure> {
    let position = case.fault_pos;
    match case.fault {
        Fault::None => Ok(()),
        Fault::BeforeStart | Fault::AfterExpiry => Err(failure(position, Reason::OutsideWindow)),
        Fault::WrongRun => Err(failure(position, Reason::WrongAgentRun)),
        Fault::WrongKeyField => Err(failure(position, Reason::WrongAgentKey)),
        Fault::WrongSigningKey => Err(failure(position, Reason::BadOperationSignature)),
        Fault::WrongDelegationId => Err(failure(position, Reason::WrongDelegationId)),
        Fault::TooLong => Err(failure(0, Reason::DelegationTooLong)),
        Fault::DelegationWrongRun => Err(failure(0, Reason::WrongDelegationRun)),
        Fault::DelegationWrongRepository => Err(failure(0, Reason::WrongRepository)),
        Fault::UntrustedDelegator => Err(failure(0, Reason::MissingDelegator)),
        Fault::TamperedDelegation => Err(failure(0, Reason::DelegationBadSignature)),
        Fault::OutsideActionType => Err(failure(position, Reason::OutsideActionType)),
        Fault::OutsidePaths => Err(failure(position, Reason::OutsidePaths)),
    }
}

fn verify_scenario(case: &Case, scenario: &Scenario) -> Result<(), CheckFailure> {
    verify_agent_operations(VerificationInput {
        profile: case.profile,
        hash: case.hash,
        repository: &case.repository,
        trusted: &scenario.trusted,
        run: &case.run,
        delegation: &scenario.delegation,
        ops: &scenario.ops,
        actions: &scenario.actions,
    })
}

fn check_case(case: &Case, keys: &Keys) -> Result<(), CheckFailure> {
    verify_scenario(case, &build_scenario(case, keys))
}

fn run_case(seed: u64, keys: &Keys) -> Result<(), TestCaseError> {
    let case = Case::generate(seed);
    let scenario = build_scenario(&case, keys);
    let actual = verify_scenario(&case, &scenario);
    prop_assert_eq!(
        actual,
        expected(&case),
        "seed {:016x}, fault {:?} at operation {} of {} (case {:?})",
        seed,
        case.fault,
        case.fault_pos,
        case.op_count,
        case
    );
    if case.fault == Fault::None {
        for (position, op) in scenario.ops.iter().enumerate() {
            let record = op.decode_record().unwrap();
            prop_assert_eq!(record.signer, keys.for_profile(case.profile).agent.key_id());
            prop_assert_eq!(record.delegation.is_some(), true, "operation {}", position);
            prop_assert_eq!(
                record.agent_run.as_deref(),
                Some(case.run.as_slice()),
                "operation {}",
                position
            );
            prop_assert!(
                case.not_before <= record.client_time && record.client_time < case.expiry(),
                "operation {} at {} outside {}..{}",
                position,
                record.client_time,
                case.not_before,
                case.expiry()
            );
        }
    }
    Ok(())
}

fn agent_config() -> ProptestConfig {
    // Signature-touching properties use 100 cases (design.md, "Testing
    // Strategy"). `source_file` preserves proptest's failing-seed replay
    // record even though the runner is explicit so keys can be reused.
    let mut config = ProptestConfig::with_cases(crate::common::cases(100));
    config.source_file = Some(file!());
    config
}

// Feature: m2-local-daily-driver, Property 16: Agent operations verify only inside their delegation
#[test]
fn agent_operations_verify_only_inside_their_delegation() {
    let keys = shared_keys();
    let mut runner = prop::test_runner::TestRunner::new(agent_config());
    runner
        .run(&any::<u64>(), |seed| run_case(seed, keys))
        .unwrap();
}

#[test]
fn every_fault_class_is_covered() {
    let keys = shared_keys();
    for fault in Fault::ALL {
        let mut case = Case::generate(0x9100_0016);
        case.fault = fault;
        // Keep the scope useful when this fixed seed selected `**` or every
        // action; the property's random cases cover their own generated scope.
        if fault == Fault::OutsidePaths && case.pattern == b"**" {
            case.pattern = b"src/**".to_vec();
            case.inside_path = b"src/main.rs".to_vec();
            case.outside_path = b"docs/main.rs".to_vec();
        }
        if fault == Fault::OutsideActionType && case.allowed_actions.len() == ActionType::ALL.len()
        {
            case.allowed_actions.retain(|a| *a != ActionType::KeyChange);
            case.outside_action = ActionType::KeyChange;
        }
        assert_eq!(check_case(&case, keys), expected(&case), "fault {fault:?}");
    }
}
