//! Property tests for the action log (design.md Properties 15, 16 and 17).
//! They sign, so they run 100 cases each, with at most 10 generated entries.
//!
//! Keys come from a fixed pool per profile, made once per thread: two device
//! keys enrolled in a key-state model at Identity_Log indexes 0 and 1 (so they
//! are `Valid` at Identity_Positions from 2), and two agent keys. Every
//! generated record has a distinct client time, so every payload, and so every
//! Entry_ID, is distinct unless a property repeats one on purpose.

use pqvcs_kernel_test_support::fixtures::{action, reference_checkpoint, with_keys};
use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::test_dir;

use std::sync::Arc;

use pqvcs_kernel::clock::{Clock, FixedClock};
use pqvcs_kernel::crypto::{KeyPair, Profile, Signature};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::{KeyStateModel, RecoveryPolicy};
use pqvcs_kernel::log::{
    ActionLog, FileLogStorage, LogConfig, LogKind, LogStorage, MemoryLogStorage, ServerEnvelope,
    StoredEntry,
};
use pqvcs_kernel::record::{
    ActionRecord, ActionType, DelegationRecord, DelegationScope, IdentityChange, IdentityRecord,
    Signable, SignedRecord,
};
use pqvcs_kernel::{DelegationError, KernelError};
use proptest::prelude::*;
use reference::encoding::{encode_record, envelope_fields};
use reference::hash::digest_by_name;
use reference::merkle;
use test_dir::TestDir;

fn signing() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100))
}

/// The first server time; generated times stay within a second of it.
const T0: u64 = 1_000_000;
/// Delegations cover `[T0 - 10, T0 + WINDOW]`.
const WINDOW: u64 = 2_000;
const REPO: &[u8] = b"acme/widgets";

// ---- Fixture ----------------------------------------------------------------

/// The key pool for one profile.
struct Keys {
    devices: [KeyPair; 2],
    agents: [KeyPair; 2],
    /// The Log_Key that signs checkpoints.
    log_key: KeyPair,
    /// The devices enrolled at Identity_Log indexes 0 and 1.
    model: KeyStateModel,
}

impl Keys {
    fn new(profile: Profile) -> Self {
        let gen_key = || KeyPair::generate(profile).unwrap();
        let devices = [gen_key(), gen_key()];
        let agents = [gen_key(), gen_key()];
        let log_key = gen_key();
        let policy = RecoveryPolicy::new(&[gen_key().public().clone()], 1, false).unwrap();
        let mut model = KeyStateModel::new();
        for (i, d) in devices.iter().enumerate() {
            let rec = IdentityRecord {
                account: vec![b'a', i as u8],
                subject: d.key_id(),
                change: IdentityChange::FirstDeviceEnrollment {
                    public_key: d.public().clone(),
                },
                client_time: 0,
            };
            model
                .apply(i as u64, b"enroll", &rec, &d.key_id(), &[], &policy)
                .unwrap();
        }
        Self {
            devices,
            agents,
            log_key,
            model,
        }
    }
}

thread_local! {
    static POOLS: [Keys; 2] = [Keys::new(Profile::Default), Keys::new(Profile::Strict)];
}

/// A payload and its signature, ready to append.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    payload: Vec<u8>,
    signature: Signature,
}

impl Entry {
    fn signed<T: Signable>(rec: &T, key: &KeyPair, profile: Profile) -> Self {
        let s = SignedRecord::sign(rec, key, profile).unwrap();
        Self {
            payload: s.payload,
            signature: s.signature,
        }
    }
}

/// One valid entry to generate.
#[derive(Debug, Clone)]
enum Step {
    /// An action by a device key.
    Action { device: usize },
    /// A delegation from a device key to an agent key.
    Delegation { device: usize, agent: usize },
    /// An action by an agent key under its latest delegation. With no
    /// delegation for that agent yet, it becomes a device action.
    AgentAction { agent: usize },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        2 => (0usize..2).prop_map(|device| Step::Action { device }),
        1 => (0usize..2, 0usize..2).prop_map(|(device, agent)| Step::Delegation { device, agent }),
        2 => (0usize..2).prop_map(|agent| Step::AgentAction { agent }),
    ]
}

/// An agent action under delegation `id`, for that delegation's agent run and
/// its workload (Requirement 11.18).
fn agent_action(actor: &KeyPair, (id, run): (Vec<u8>, Vec<u8>), client_time: u64) -> ActionRecord {
    ActionRecord {
        device: b"ci".to_vec(),
        agent_run: Some(run),
        ..action(actor, Some(id), client_time)
    }
}

fn delegation(delegator: &KeyPair, agent: &KeyPair, client_time: u64) -> DelegationRecord {
    DelegationRecord {
        delegator: delegator.key_id(),
        agent_public_key: agent.public().clone(),
        workload: b"ci".to_vec(),
        // The run ID makes each delegation's payload distinct.
        agent_run: format!("run {client_time}").into_bytes(),
        scopes: vec![DelegationScope {
            repository: REPO.to_vec(),
            patterns: vec![b"src/**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: T0 - 10,
        expiry: T0 + WINDOW,
    }
}

/// Builds the entries a log accepts for `steps`, in order. `delegations[a]`
/// is the Entry_ID of agent `a`'s latest delegation, computed with the
/// reference hash, and that delegation's agent run ID.
struct Builder<'k> {
    keys: &'k Keys,
    profile: Profile,
    alg: HashAlgorithm,
    delegations: [Option<(Vec<u8>, Vec<u8>)>; 2],
    client_time: u64,
}

impl<'k> Builder<'k> {
    fn new(keys: &'k Keys, profile: Profile, alg: HashAlgorithm) -> Self {
        Self {
            keys,
            profile,
            alg,
            delegations: [None, None],
            client_time: 0,
        }
    }

    fn next_time(&mut self) -> u64 {
        self.client_time += 1;
        self.client_time
    }

    fn build(&mut self, step: &Step) -> Entry {
        self.build_with_signer(step).0
    }

    /// The entry and the key that signed it.
    fn build_with_signer(&mut self, step: &Step) -> (Entry, &'k KeyPair) {
        let t = self.next_time();
        let k = self.keys;
        let p = self.profile;
        match *step {
            Step::Action { device } => {
                let key = &k.devices[device];
                (Entry::signed(&action(key, None, t), key, p), key)
            }
            Step::Delegation { device, agent } => {
                let key = &k.devices[device];
                let rec = delegation(key, &k.agents[agent], t);
                let e = Entry::signed(&rec, key, p);
                let id = digest_by_name(alg_name(self.alg), &e.payload);
                self.delegations[agent] = Some((id, rec.agent_run));
                (e, key)
            }
            Step::AgentAction { agent } => match self.delegations[agent].clone() {
                Some(d) => {
                    let key = &k.agents[agent];
                    (Entry::signed(&agent_action(key, d, t), key, p), key)
                }
                None => {
                    let key = &k.devices[agent];
                    (Entry::signed(&action(key, None, t), key, p), key)
                }
            },
        }
    }
}

fn config(profile: Profile, alg: HashAlgorithm) -> LogConfig {
    LogConfig {
        log_id: b"repo".to_vec(),
        kind: LogKind::Repo,
        profile,
        alg,
    }
}

fn memory_log(
    profile: Profile,
    alg: HashAlgorithm,
    clock: &Arc<FixedClock>,
) -> ActionLog<MemoryLogStorage> {
    ActionLog::open(
        MemoryLogStorage::new(),
        config(profile, alg),
        Box::new(clock.clone()),
    )
    .unwrap()
}

/// Every stored entry, the length and the root: everything Properties 16 and
/// 17 compare.
fn contents<S: LogStorage>(log: &ActionLog<S>) -> (u64, Vec<StoredEntry>, Vec<u8>) {
    let entries = (0..log.len()).map(|i| log.get(i).unwrap()).collect();
    (log.len(), entries, log.root().unwrap())
}

/// An Identity_Position at which both devices are valid.
fn valid_position() -> impl Strategy<Value = u64> {
    prop_oneof![4 => 2u64..1000, 1 => Just(u64::MAX)]
}

// ---- Property 15 --------------------------------------------------------------

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 15: Appends produce correct envelopes
    #[test]
    fn prop_15_appends_produce_correct_envelopes(
        profile in prop_oneof![Just(Profile::Default), Just(Profile::Strict)],
        alg in prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)],
        steps in prop::collection::vec((step(), 0u64..WINDOW, valid_position()), 1..=10),
    ) {
        with_keys(&POOLS, profile, |keys| -> Result<(), TestCaseError> {
            let name = alg_name(alg);
            let clock = Arc::new(FixedClock::new(T0));
            let mut log = memory_log(profile, alg, &clock);
            let mut b = Builder::new(keys, profile, alg);
            // The reference envelopes, encoded by the reference encoder.
            let mut expected: Vec<Vec<u8>> = Vec::new();
            for (i, (s, offset, position)) in steps.iter().enumerate() {
                let entry = b.build(s);
                let server_time = T0 + offset;
                clock.set(server_time);
                let env = log
                    .append(&entry.payload, &entry.signature, &keys.model, *position)
                    .map_err(|e| TestCaseError::fail(format!("step {i} {s:?}: {e:?}")))?;

                let prev = match expected.last() {
                    None => vec![0u8; digest_by_name(name, b"").len()],
                    Some(previous) => digest_by_name(name, previous),
                };
                let entry_id = digest_by_name(name, &entry.payload);
                let sig_hash = digest_by_name(name, entry.signature.bytes());
                prop_assert_eq!(env.index, i as u64);
                prop_assert_eq!(&env.prev_entry_hash, &prev);
                prop_assert_eq!(&env.entry_id, &entry_id);
                prop_assert_eq!(&env.sig_hash, &sig_hash);
                prop_assert_eq!(env.server_time, server_time);
                prop_assert_eq!(env.identity_position, *position);
                prop_assert_eq!(&env.merge_record, &None);

                let spec_env = encode_record(
                    "pqvcs/envelope/v1",
                    &envelope_fields(i as u64, &prev, &entry_id, &sig_hash, server_time, *position, None),
                );
                prop_assert_eq!(&log.get(i as u64).unwrap().envelope, &spec_env);
                expected.push(spec_env);
            }
            // The tree is the RFC 9162 tree over the encoded envelopes.
            prop_assert_eq!(log.root().unwrap(), merkle::mth(name, &expected));
            Ok(())
        })?;
    }
}

// ---- Property 16 --------------------------------------------------------------

/// An entry a log must reject, or (the last kind) a covered agent action it
/// must accept.
#[derive(Debug, Clone)]
enum Probe {
    /// The exact stored payload and signature of an earlier entry.
    Copy(prop::sample::Index),
    /// An earlier entry's record signed again: same payload, new signature.
    Resigned(prop::sample::Index),
    /// A fresh entry with one signature byte changed.
    BadSignature(Step, prop::sample::Index, u8),
    /// A device action signed under the other profile.
    OtherProfile(usize),
    /// An agent action naming an Entry_ID that isn't in the log.
    MissingDelegation([u8; 8]),
    /// An agent action its delegation doesn't cover.
    NotCovered(Uncovered),
    /// An agent action by the other agent key, naming this agent's delegation.
    OtherAgentKey,
    /// An agent action its earlier delegation covers.
    Covered,
}

#[derive(Debug, Clone, Copy)]
enum Uncovered {
    Repository,
    Path,
    ActionType,
    AfterWindow(u64),
    /// Another agent run than the delegation's (Requirement 11.18).
    OtherRun,
    /// Another device or workload ID than the delegation's workload.
    OtherWorkload,
}

fn probe() -> impl Strategy<Value = Probe> {
    let uncovered = prop_oneof![
        Just(Uncovered::Repository),
        Just(Uncovered::Path),
        Just(Uncovered::ActionType),
        (1u64..1000).prop_map(Uncovered::AfterWindow),
        Just(Uncovered::OtherRun),
        Just(Uncovered::OtherWorkload),
    ];
    prop_oneof![
        any::<prop::sample::Index>().prop_map(Probe::Copy),
        any::<prop::sample::Index>().prop_map(Probe::Resigned),
        (step(), any::<prop::sample::Index>(), 1u8..=255)
            .prop_map(|(s, at, x)| Probe::BadSignature(s, at, x)),
        (0usize..2).prop_map(Probe::OtherProfile),
        any::<[u8; 8]>().prop_map(Probe::MissingDelegation),
        uncovered.prop_map(Probe::NotCovered),
        Just(Probe::OtherAgentKey),
        Just(Probe::Covered),
    ]
}

/// What a probe's append must return.
type Check = Box<dyn Fn(&Result<ServerEnvelope, KernelError>) -> bool>;

fn other(p: Profile) -> Profile {
    match p {
        Profile::Default => Profile::Strict,
        Profile::Strict => Profile::Default,
    }
}

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 16: Invalid appends are rejected and change nothing
    #[test]
    fn prop_16_invalid_appends_are_rejected_and_change_nothing(
        profile in prop_oneof![Just(Profile::Default), Just(Profile::Strict)],
        alg in prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)],
        prefix in prop::collection::vec(step(), 0..6),
        position in valid_position(),
        probe in probe(),
    ) {
        with_keys(&POOLS, profile, |keys| -> Result<(), TestCaseError> {
            let clock = Arc::new(FixedClock::new(T0));
            let mut log = memory_log(profile, alg, &clock);
            let mut b = Builder::new(keys, profile, alg);
            // The prefix, then a delegation to agent 0 so agent probes have one.
            let mut steps = prefix.clone();
            steps.push(Step::Delegation { device: 0, agent: 0 });
            let mut appended: Vec<(&KeyPair, Entry, ServerEnvelope)> = Vec::new();
            for s in &steps {
                let (entry, signer) = b.build_with_signer(s);
                let env = log.append(&entry.payload, &entry.signature, &keys.model, position).unwrap();
                appended.push((signer, entry, env));
            }
            let named = b.delegations[0].clone().unwrap();
            let before = contents(&log);
            let t = b.next_time();
            let agent_action = |actor: &KeyPair| agent_action(actor, named.clone(), t);
            let sign = |rec: &ActionRecord, k: &KeyPair| Entry::signed(rec, k, profile);

            let (entry, check): (Entry, Check) = match &probe {
                Probe::Copy(ix) => {
                    let (_, e, env) = ix.get(&appended).clone();
                    (e, Box::new(move |r| matches!(r, Err(KernelError::DuplicateEntry { existing, .. }) if **existing == env)))
                }
                Probe::Resigned(ix) => {
                    let (signer, e, env) = ix.get(&appended).clone();
                    // The exact payload, signed again by the same key.
                    let resigned = Entry { payload: e.payload.clone(), signature: signer.sign(&e.payload).unwrap() };
                    (resigned, Box::new(move |r| matches!(r, Err(KernelError::DuplicateEntry { existing, .. }) if **existing == env)))
                }
                Probe::BadSignature(s, at, x) => {
                    let mut e = b.build(s);
                    let mut bytes = e.signature.bytes().to_vec();
                    let i = at.index(bytes.len());
                    bytes[i] ^= x;
                    e.signature = Signature::new(e.signature.alg(), bytes);
                    (e, Box::new(|r| matches!(r, Err(KernelError::Signature(_)))))
                }
                Probe::OtherProfile(device) => {
                    let e = with_keys(&POOLS, other(profile), |k| {
                        Entry::signed(&action(&k.devices[*device], None, t), &k.devices[*device], other(profile))
                    });
                    (e, Box::new(move |r| matches!(r, Err(KernelError::ProfileMismatch { expected, .. }) if *expected == profile)))
                }
                Probe::MissingDelegation(seed) => {
                    let missing = digest_by_name(alg_name(alg), seed);
                    let e = sign(&action(&keys.agents[0], Some(missing), t), &keys.agents[0]);
                    (e, Box::new(|r| matches!(r, Err(KernelError::Delegation(DelegationError::Missing)))))
                }
                Probe::NotCovered(how) => {
                    let mut rec = agent_action(&keys.agents[0]);
                    match how {
                        Uncovered::Repository => rec.scope.repository = b"acme/other".to_vec(),
                        Uncovered::Path => rec.scope.paths.push(b"docs/x.md".to_vec()),
                        Uncovered::ActionType => rec.action_type = ActionType::Undo,
                        Uncovered::AfterWindow(late) => clock.set(T0 + WINDOW + late),
                        Uncovered::OtherRun => rec.agent_run = Some(b"another run".to_vec()),
                        Uncovered::OtherWorkload => rec.device = b"device".to_vec(),
                    }
                    let e = sign(&rec, &keys.agents[0]);
                    (e, Box::new(|r| matches!(
                        r,
                        Err(KernelError::Delegation(DelegationError::NotCovered { .. } | DelegationError::OutsideWindow))
                    )))
                }
                Probe::OtherAgentKey => {
                    let e = sign(&agent_action(&keys.agents[1]), &keys.agents[1]);
                    (e, Box::new(|r| matches!(r, Err(KernelError::Delegation(DelegationError::NotCovered { .. })))))
                }
                Probe::Covered => {
                    let e = sign(&agent_action(&keys.agents[0]), &keys.agents[0]);
                    (e, Box::new(|r| r.is_ok()))
                }
            };
            let result = log.append(&entry.payload, &entry.signature, &keys.model, position);
            prop_assert!(check(&result), "{:?} gave {:?}", probe, result);
            if result.is_ok() {
                // The accepted entry was appended at the end and nothing else changed.
                let after = contents(&log);
                prop_assert_eq!(after.0, before.0 + 1);
                prop_assert_eq!(&after.1[..before.1.len()], &before.1[..]);
            } else {
                prop_assert_eq!(contents(&log), before);
            }
            Ok(())
        })?;
    }
}

// ---- Property 17 --------------------------------------------------------------

/// One operation on both logs.
#[derive(Debug, Clone)]
enum Op {
    /// Append a new valid entry.
    Append(Step, u64),
    /// Append an earlier entry again, as stored: a duplicate.
    Repeat(prop::sample::Index),
    /// Close and reopen both logs.
    Reopen,
    /// Close a batch on both logs.
    CloseBatch,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (step(), 0u64..WINDOW).prop_map(|(s, t)| Op::Append(s, t)),
        1 => any::<prop::sample::Index>().prop_map(Op::Repeat),
        2 => Just(Op::Reopen),
        2 => Just(Op::CloseBatch),
    ]
}

/// The same result from both backends: equal envelopes, or the same error kind.
fn same_result(
    a: &Result<ServerEnvelope, KernelError>,
    b: &Result<ServerEnvelope, KernelError>,
) -> bool {
    match (a, b) {
        (Ok(x), Ok(y)) => x == y,
        (
            Err(KernelError::DuplicateEntry { existing: x, .. }),
            Err(KernelError::DuplicateEntry { existing: y, .. }),
        ) => x == y,
        _ => false,
    }
}

fn reopen_memory(
    log: ActionLog<MemoryLogStorage>,
    profile: Profile,
    alg: HashAlgorithm,
    clock: &Arc<FixedClock>,
) -> ActionLog<MemoryLogStorage> {
    // The memory backend has no file: "reopening" replays its entries into a
    // fresh log, which is what the file backend does from disk.
    let mut storage = MemoryLogStorage::new();
    for i in 0..log.len() {
        storage.append(&log.get(i).unwrap()).unwrap();
    }
    ActionLog::open(storage, config(profile, alg), Box::new(clock.clone())).unwrap()
}

fn open_file(
    path: &std::path::Path,
    profile: Profile,
    alg: HashAlgorithm,
    clock: &Arc<FixedClock>,
) -> ActionLog<FileLogStorage> {
    let (storage, report) = FileLogStorage::open(path).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    ActionLog::open(storage, config(profile, alg), Box::new(clock.clone())).unwrap()
}

/// Closes a batch on both logs and checks that they agree with each other and
/// with the reference models: the checkpoint payload (signature bytes differ
/// between signings, so each signature is verified instead), the root, every
/// inclusion proof, and the consistency proof from the previous close.
fn check_batch_close(
    memory: &mut ActionLog<MemoryLogStorage>,
    file: &mut ActionLog<FileLogStorage>,
    keys: &Keys,
    now: u64,
    last_close: Option<u64>,
) -> Result<(), String> {
    let m = memory
        .close_batch(&keys.log_key)
        .map_err(|e| format!("{e:?}"))?;
    let f = file
        .close_batch(&keys.log_key)
        .map_err(|e| format!("{e:?}"))?;
    let envelopes: Vec<Vec<u8>> = (0..memory.len())
        .map(|i| memory.get(i).unwrap().envelope)
        .collect();
    let size = envelopes.len() as u64;
    let name = alg_name(memory.alg());
    let root = merkle::mth(name, &envelopes);
    let expected = reference_checkpoint(&keys.log_key, b"repo", size, &root, now);
    if m.payload != expected || f.payload != expected {
        return Err("checkpoint payload differs from the reference encoding".into());
    }
    let profile = keys.log_key.profile();
    for (which, cp) in [("memory", &m), ("file", &f)] {
        cp.verify(profile, keys.log_key.public())
            .map_err(|e| format!("{which} checkpoint signature: {e:?}"))?;
    }
    for index in 0..size {
        let want = merkle::path(name, index as usize, &envelopes);
        let (a, b) = (
            memory.inclusion_proof(index, size),
            file.inclusion_proof(index, size),
        );
        if a.as_ref().ok() != Some(&want) || b.as_ref().ok() != Some(&want) {
            return Err(format!("inclusion proof {index} of {size}: {a:?} / {b:?}"));
        }
    }
    if let Some(old) = last_close.filter(|&old| old > 0) {
        let want = merkle::proof(name, old as usize, &envelopes);
        let (a, b) = (
            memory.consistency_proof(old, size),
            file.consistency_proof(old, size),
        );
        if a.as_ref().ok() != Some(&want) || b.as_ref().ok() != Some(&want) {
            return Err(format!("consistency proof {old} to {size}: {a:?} / {b:?}"));
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 17: Log backends are equivalent and durable
    #[test]
    fn prop_17_log_backends_are_equivalent_and_durable(
        profile in prop_oneof![Just(Profile::Default), Just(Profile::Strict)],
        alg in prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)],
        ops in prop::collection::vec(op(), 1..=12),
        position in valid_position(),
    ) {
        with_keys(&POOLS, profile, |keys| -> Result<(), TestCaseError> {
            let dir = TestDir::new("prop17");
            let path = dir.path().join("repo.log");
            let clock = Arc::new(FixedClock::new(T0));
            let mut memory = memory_log(profile, alg, &clock);
            let mut file = open_file(&path, profile, alg, &clock);
            let mut b = Builder::new(keys, profile, alg);
            let mut appended: Vec<Entry> = Vec::new();
            let mut appends = 0;
            // The tree size of the previous batch close.
            let mut last_close: Option<u64> = None;
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Append(s, offset) => {
                        if appends == 10 {
                            continue;
                        }
                        appends += 1;
                        let e = b.build(s);
                        clock.set(T0 + offset);
                        let m = memory.append(&e.payload, &e.signature, &keys.model, position);
                        let f = file.append(&e.payload, &e.signature, &keys.model, position);
                        prop_assert!(m.is_ok(), "op {}: {:?}", i, m);
                        prop_assert!(same_result(&m, &f), "op {}: {:?} vs {:?}", i, m, f);
                        appended.push(e);
                    }
                    Op::Repeat(ix) => {
                        if appended.is_empty() {
                            continue;
                        }
                        let e = ix.get(&appended);
                        let m = memory.append(&e.payload, &e.signature, &keys.model, position);
                        let f = file.append(&e.payload, &e.signature, &keys.model, position);
                        prop_assert!(matches!(m, Err(KernelError::DuplicateEntry { .. })), "op {}: {:?}", i, m);
                        prop_assert!(same_result(&m, &f), "op {}: {:?} vs {:?}", i, m, f);
                    }
                    Op::Reopen => {
                        memory = reopen_memory(memory, profile, alg, &clock);
                        drop(file);
                        file = open_file(&path, profile, alg, &clock);
                        // Everything appended before the reopen is a duplicate now.
                        for e in &appended {
                            let m = memory.append(&e.payload, &e.signature, &keys.model, position);
                            let f = file.append(&e.payload, &e.signature, &keys.model, position);
                            prop_assert!(matches!(m, Err(KernelError::DuplicateEntry { .. })), "op {}: {:?}", i, m);
                            prop_assert!(same_result(&m, &f), "op {}: {:?} vs {:?}", i, m, f);
                        }
                    }
                    Op::CloseBatch => {
                        check_batch_close(&mut memory, &mut file, keys, clock.now(), last_close)
                            .map_err(|e| TestCaseError::fail(format!("op {i}: {e}")))?;
                        last_close = Some(memory.len());
                    }
                }
                prop_assert_eq!(contents(&memory), contents(&file), "after op {}", i);
            }
            Ok(())
        })?;
    }
}
