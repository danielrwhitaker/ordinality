//! Property tests for the offline verifier (design.md Properties 18 and 26).
//! They sign, so they run 100 cases each, with short logs.
//!
//! Keys come from a fixed pool per profile, made once per thread: four device
//! keys, two agent keys and two admin keys. Every generated record has a
//! distinct client time, so every payload, and so every Entry_ID, is distinct.
//!
//! Which corruptions are caught where is decided here, from the spec, not by
//! asking the kernel: [`Timeline`] holds the Identity_Log indexes the test
//! itself chose, and [`EnvelopeLayout`] the envelope byte layout of
//! design.md "Data Models".
use pqvcs_kernel_test_support::fixtures::{action, with_keys};
use pqvcs_kernel_test_support::reference;
use pqvcs_kernel_test_support::spec_records::alg_name;
use pqvcs_kernel_test_support::strategies;

use std::sync::Arc;

use pqvcs_kernel::clock::FixedClock;
use pqvcs_kernel::crypto::{KeyPair, Profile, SigAlgorithm, Signature};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::{KeyStateModel, RecoveryPolicy};
use pqvcs_kernel::log::{ActionLog, LogConfig, LogKind, LogStorage, MemoryLogStorage, StoredEntry};
use pqvcs_kernel::record::{
    ActionRecord, ActionType, ApprovalRecord, ApproverRole, DelegationRecord, DelegationScope,
    IdentityChange, IdentityRecord, LocalOperationRecord, Signable, SignedRecord,
};
use pqvcs_kernel::verify::{LogVerificationReport, Verifier, VerifyFailure};
use pqvcs_kernel::KernelError;
use proptest::prelude::*;
use proptest::sample::Index;
use reference::hash::digest_by_name;

fn signing() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(100))
}

const T0: u64 = 1_000_000;
const REPO: &[u8] = b"acme/widgets";
const DEVICES: usize = 4;

// ---- Fixture ----------------------------------------------------------------

/// The key pool for one profile.
struct Keys {
    devices: [KeyPair; DEVICES],
    agents: [KeyPair; 2],
    admins: [KeyPair; 2],
    /// Both admins, threshold 2.
    policy: RecoveryPolicy,
}

impl Keys {
    fn new(profile: Profile) -> Self {
        let gen_key = || KeyPair::generate(profile).unwrap();
        let admins = [gen_key(), gen_key()];
        let policy = RecoveryPolicy::new(
            &[admins[0].public().clone(), admins[1].public().clone()],
            2,
            false,
        )
        .unwrap();
        Self {
            devices: [gen_key(), gen_key(), gen_key(), gen_key()],
            agents: [gen_key(), gen_key()],
            admins,
            policy,
        }
    }
}

thread_local! {
    static POOLS: [Keys; 2] = [Keys::new(Profile::Default), Keys::new(Profile::Strict)];
}

fn config(kind: LogKind, profile: Profile, alg: HashAlgorithm) -> LogConfig {
    LogConfig {
        log_id: b"log".to_vec(),
        kind,
        profile,
        alg,
    }
}

fn entries<S: LogStorage>(log: &ActionLog<S>) -> Vec<StoredEntry> {
    (0..log.len()).map(|i| log.get(i).unwrap()).collect()
}

/// A signed payload ready to append.
struct Signed {
    payload: Vec<u8>,
    signature: Signature,
}

fn sign<T: Signable>(rec: &T, key: &KeyPair, profile: Profile) -> Signed {
    let s = SignedRecord::sign(rec, key, profile).unwrap();
    Signed {
        payload: s.payload,
        signature: s.signature,
    }
}

// ---- What the test knows about key state -------------------------------------

/// The Identity_Log indexes at which the test added and revoked each device key.
#[derive(Debug, Clone, Default)]
struct Timeline {
    account: [Option<u8>; DEVICES],
    added: [Option<u64>; DEVICES],
    revoked: [Option<u64>; DEVICES],
}

impl Timeline {
    /// Requirement 11.9: valid at Identity_Position `p` if added at an index
    /// `< p` and not revoked at an index `< p`.
    fn valid(&self, d: usize, p: u64) -> bool {
        self.added[d].is_some_and(|a| a < p) && self.revoked[d].is_none_or(|r| p <= r)
    }

    /// The devices of `account` valid at `p`.
    fn valid_in(&self, account: u8, p: u64) -> Vec<usize> {
        (0..DEVICES)
            .filter(|&d| self.account[d] == Some(account) && self.valid(d, p))
            .collect()
    }

    /// The Identity_Positions in `1..=len` at which device `d` is valid.
    fn valid_range(&self, d: usize, len: u64) -> Option<(u64, u64)> {
        let lo = self.added[d]? + 1;
        let hi = self.revoked[d].unwrap_or(len).min(len);
        (lo <= hi).then_some((lo, hi))
    }
}

// ---- Identity_Log generation -------------------------------------------------

/// One identity-log operation. Operations that don't fit the history so far
/// (no free device key, no valid signer) are skipped.
#[derive(Debug, Clone)]
enum IdOp {
    /// A device addition of the next free device key, signed by a valid device of the account.
    Add { account: u8 },
    /// A device addition self-signed by the next free key, approved by both admins.
    AdminAdd { account: u8 },
    /// An account-device approval of some Entry_ID by a valid device.
    DeviceApproval { device: usize },
    /// A self-signed revocation of a valid device.
    Revoke {
        device: usize,
        compromise: Option<u64>,
    },
}

fn id_op() -> impl Strategy<Value = IdOp> {
    prop_oneof![
        (0u8..2).prop_map(|account| IdOp::Add { account }),
        (0u8..2).prop_map(|account| IdOp::AdminAdd { account }),
        (0..DEVICES).prop_map(|device| IdOp::DeviceApproval { device }),
        (0..DEVICES, prop::option::of(0u64..500))
            .prop_map(|(device, compromise)| IdOp::Revoke { device, compromise }),
    ]
}

/// A built log: its entries, the key that signed each, and the root.
struct Built<'k> {
    entries: Vec<StoredEntry>,
    signers: Vec<&'k KeyPair>,
    root: Vec<u8>,
}

struct IdentityBuilt<'k> {
    built: Built<'k>,
    timeline: Timeline,
    /// The log's own key-state model.
    model: KeyStateModel,
}

/// Builds an Identity_Log: two first-device enrollments (accounts 0 and 1)
/// at indexes 0 and 1, then `ops`, each appended `step` ms after the last.
fn build_identity<'k>(
    keys: &'k Keys,
    profile: Profile,
    alg: HashAlgorithm,
    ops: &[(IdOp, u64)],
) -> Result<IdentityBuilt<'k>, TestCaseError> {
    let clock = Arc::new(FixedClock::new(T0));
    let mut log = ActionLog::open(
        MemoryLogStorage::new(),
        config(
            LogKind::Identity {
                policy: keys.policy.clone(),
            },
            profile,
            alg,
        ),
        Box::new(clock.clone()),
    )
    .unwrap();
    let mut tl = Timeline::default();
    let mut signers = Vec::new();
    let client_time = std::cell::Cell::new(0u64);
    let next_time = || {
        client_time.set(client_time.get() + 1);
        client_time.get()
    };
    let none = KeyStateModel::new();
    let mut append = |log: &mut ActionLog<MemoryLogStorage>,
                      s: &Signed,
                      signer: &'k KeyPair,
                      what: &str|
     -> Result<u64, TestCaseError> {
        let env = log
            .append(&s.payload, &s.signature, &none, 0)
            .map_err(|e| TestCaseError::fail(format!("identity append {what}: {e:?}")))?;
        signers.push(signer);
        Ok(env.index)
    };
    let record = |account: u8, subject: usize, change: IdentityChange| IdentityRecord {
        account: vec![b'a', account],
        subject: keys.devices[subject].key_id(),
        change,
        client_time: next_time(),
    };

    for d in 0..2 {
        let k = &keys.devices[d];
        let rec = record(
            d as u8,
            d,
            IdentityChange::FirstDeviceEnrollment {
                public_key: k.public().clone(),
            },
        );
        let i = append(&mut log, &sign(&rec, k, profile), k, "enrollment")?;
        tl.account[d] = Some(d as u8);
        tl.added[d] = Some(i);
    }
    let mut next_free = 2;
    for (op, step) in ops {
        clock.advance(*step);
        let at = log.len();
        match *op {
            IdOp::Add { account } => {
                let signers_valid = tl.valid_in(account, at);
                let (Some(&signer), true) = (signers_valid.first(), next_free < DEVICES) else {
                    continue;
                };
                let new = &keys.devices[next_free];
                let rec = record(
                    account,
                    next_free,
                    IdentityChange::DeviceAddition {
                        public_key: new.public().clone(),
                    },
                );
                let sk = &keys.devices[signer];
                let i = append(&mut log, &sign(&rec, sk, profile), sk, "addition")?;
                tl.account[next_free] = Some(account);
                tl.added[next_free] = Some(i);
                next_free += 1;
            }
            IdOp::AdminAdd { account } => {
                if next_free >= DEVICES {
                    continue;
                }
                let new = &keys.devices[next_free];
                let rec = record(
                    account,
                    next_free,
                    IdentityChange::DeviceAddition {
                        public_key: new.public().clone(),
                    },
                );
                let addition = sign(&rec, new, profile);
                let approved = digest_by_name(alg_name(alg), &addition.payload);
                for admin in &keys.admins {
                    let a = ApprovalRecord {
                        approved: approved.clone(),
                        role: ApproverRole::OrgAdmin,
                        client_time: next_time(),
                    };
                    append(&mut log, &sign(&a, admin, profile), admin, "admin approval")?;
                }
                let i = append(&mut log, &addition, new, "admin-approved addition")?;
                tl.account[next_free] = Some(account);
                tl.added[next_free] = Some(i);
                next_free += 1;
            }
            IdOp::DeviceApproval { device } => {
                if !tl.valid(device, at) {
                    continue;
                }
                let a = ApprovalRecord {
                    approved: vec![7; alg.len()],
                    role: ApproverRole::AccountDevice,
                    client_time: next_time(),
                };
                let k = &keys.devices[device];
                append(&mut log, &sign(&a, k, profile), k, "device approval")?;
            }
            IdOp::Revoke { device, compromise } => {
                if !tl.valid(device, at) {
                    continue;
                }
                let account = tl.account[device].unwrap();
                let rec = record(
                    account,
                    device,
                    IdentityChange::Revocation {
                        suspected_compromise: compromise.map(|c| T0 + c),
                    },
                );
                let k = &keys.devices[device];
                let i = append(&mut log, &sign(&rec, k, profile), k, "revocation")?;
                tl.revoked[device] = Some(i);
            }
        }
    }
    Ok(IdentityBuilt {
        built: Built {
            entries: entries(&log),
            signers,
            root: log.root().unwrap(),
        },
        timeline: tl,
        model: log.key_state_model().unwrap().clone(),
    })
}

// ---- Repo log generation -----------------------------------------------------

/// One repo-log operation.
#[derive(Debug, Clone)]
enum RepoOp {
    /// An action by a device key.
    Action { device: usize },
    /// A delegation from a device key to an agent key, for `[T0 + start, T0 + start + length]`.
    Delegation {
        device: usize,
        agent: usize,
        start: u64,
        length: u64,
    },
    /// An action by an agent key under its latest delegation, or the other
    /// agent's if it has none; with no delegation yet, a device action.
    AgentAction { agent: usize },
}

fn repo_op() -> impl Strategy<Value = RepoOp> {
    prop_oneof![
        1 => (0..DEVICES).prop_map(|device| RepoOp::Action { device }),
        2 => (0..DEVICES, 0usize..2, 0u64..1000, 0u64..300).prop_map(
            |(device, agent, start, length)| RepoOp::Delegation { device, agent, start, length }
        ),
        2 => (0usize..2).prop_map(|agent| RepoOp::AgentAction { agent }),
    ]
}

/// What entry `k`'s checks depend on beyond its own bytes.
#[derive(Debug, Clone)]
enum RepoCheck {
    /// Signed by a device key, which must be valid at the Identity_Position.
    Device(usize),
    /// An agent action: the delegator must be valid at the Identity_Position
    /// and the server time inside the delegation window.
    Agent {
        delegator: usize,
        not_before: u64,
        expiry: u64,
    },
}

impl RepoCheck {
    fn passes(&self, tl: &Timeline, server_time: u64, position: u64) -> bool {
        match *self {
            RepoCheck::Device(d) => tl.valid(d, position),
            RepoCheck::Agent {
                delegator,
                not_before,
                expiry,
            } => {
                tl.valid(delegator, position) && not_before <= server_time && server_time <= expiry
            }
        }
    }
}

/// An agent's latest delegation: its Entry_ID, delegator device, not-before,
/// expiry and agent run ID.
type LatestDelegation = (Vec<u8>, usize, u64, u64, Vec<u8>);

struct RepoBuilt<'k> {
    built: Built<'k>,
    checks: Vec<RepoCheck>,
}

/// Builds a repo log from `ops`, each with a time offset and an
/// Identity_Position choice, against the Identity_Log described by `tl`
/// (length `len`) and its model.
#[allow(clippy::too_many_arguments)]
fn build_repo<'k>(
    keys: &'k Keys,
    profile: Profile,
    alg: HashAlgorithm,
    tl: &Timeline,
    len: u64,
    model: &KeyStateModel,
    ops: &[(RepoOp, u64, Index)],
) -> Result<RepoBuilt<'k>, TestCaseError> {
    let clock = Arc::new(FixedClock::new(T0));
    let mut log = ActionLog::open(
        MemoryLogStorage::new(),
        config(LogKind::Repo, profile, alg),
        Box::new(clock.clone()),
    )
    .unwrap();
    let usable: Vec<usize> = (0..DEVICES)
        .filter(|&d| tl.valid_range(d, len).is_some())
        .collect();
    let position = |d: usize, idx: &Index| {
        let (lo, hi) = tl.valid_range(d, len).unwrap();
        lo + idx.index((hi - lo + 1) as usize) as u64
    };
    let mut delegations: [Option<LatestDelegation>; 2] = [None, None];
    let mut signers = Vec::new();
    let mut checks = Vec::new();
    for (i, (op, offset, idx)) in ops.iter().enumerate() {
        let t = i as u64 + 1;
        let device_entry = |device: usize| {
            let d = usable[device % usable.len()];
            let k = &keys.devices[d];
            (
                sign(&action(k, None, t), k, profile),
                k,
                RepoCheck::Device(d),
                T0 + offset,
                position(d, idx),
            )
        };
        let (s, signer, check, server_time, identity_position) = match *op {
            RepoOp::Action { device } => device_entry(device),
            RepoOp::Delegation {
                device,
                agent,
                start,
                length,
            } => {
                let d = usable[device % usable.len()];
                let k = &keys.devices[d];
                let (not_before, expiry) = (T0 + start, T0 + start + length);
                let rec = DelegationRecord {
                    delegator: k.key_id(),
                    agent_public_key: keys.agents[agent].public().clone(),
                    workload: b"ci".to_vec(),
                    agent_run: format!("run {t}").into_bytes(),
                    scopes: vec![DelegationScope {
                        repository: REPO.to_vec(),
                        patterns: vec![b"src/**".to_vec()],
                        actions: vec![ActionType::Land],
                    }],
                    not_before,
                    expiry,
                };
                let s = sign(&rec, k, profile);
                let id = digest_by_name(alg_name(alg), &s.payload);
                delegations[agent] = Some((id, d, not_before, expiry, rec.agent_run));
                (s, k, RepoCheck::Device(d), T0 + offset, position(d, idx))
            }
            RepoOp::AgentAction { agent } => match delegations[agent]
                .clone()
                .map(|d| (agent, d))
                .or_else(|| delegations[1 - agent].clone().map(|d| (1 - agent, d)))
            {
                Some((agent, (id, delegator, not_before, expiry, run))) => {
                    let k = &keys.agents[agent];
                    let time = not_before + offset % (expiry - not_before + 1);
                    // The agent acts for the delegation's run and workload (Requirement 11.18).
                    let rec = ActionRecord {
                        device: b"ci".to_vec(),
                        agent_run: Some(run),
                        ..action(k, Some(id), t)
                    };
                    (
                        sign(&rec, k, profile),
                        k,
                        RepoCheck::Agent {
                            delegator,
                            not_before,
                            expiry,
                        },
                        time,
                        position(delegator, idx),
                    )
                }
                None => device_entry(agent),
            },
        };
        clock.set(server_time);
        log.append(&s.payload, &s.signature, model, identity_position)
            .map_err(|e| TestCaseError::fail(format!("repo append {i} {op:?}: {e:?}")))?;
        signers.push(signer);
        checks.push(check);
    }
    Ok(RepoBuilt {
        built: Built {
            entries: entries(&log),
            signers,
            root: log.root().unwrap(),
        },
        checks,
    })
}

// ---- Corruption ---------------------------------------------------------------

/// One change to entry `k` of an honest log.
#[derive(Debug, Clone)]
enum Mutation {
    /// XOR one payload byte.
    Payload { at: Index, xor: u8 },
    /// XOR one signature byte.
    Signature { at: Index, xor: u8 },
    /// XOR one envelope byte.
    Envelope { at: Index, xor: u8 },
    /// XOR one byte of the envelope's server time (`time`) or Identity_Position.
    EnvelopeField { time: bool, byte: usize, xor: u8 },
    /// A fresh signature on the same payload by the same key.
    Resign,
    /// The same signature bytes labeled with another signature algorithm.
    SigAlgorithm { pick: Index },
}

fn mutation() -> impl Strategy<Value = Mutation> {
    let xor = 1u8..=255;
    prop_oneof![
        1 => (any::<Index>(), xor.clone()).prop_map(|(at, xor)| Mutation::Payload { at, xor }),
        1 => (any::<Index>(), xor.clone()).prop_map(|(at, xor)| Mutation::Signature { at, xor }),
        1 => (any::<Index>(), xor.clone()).prop_map(|(at, xor)| Mutation::Envelope { at, xor }),
        // The fields a change can slip past the checks at its own index.
        // Mostly the low byte, so a changed time or position often stays
        // inside a delegation window or a key's valid range.
        2 => (any::<bool>(), prop_oneof![2 => Just(7usize), 1 => 0usize..8], xor).prop_map(|(time, byte, xor)| {
            Mutation::EnvelopeField { time, byte, xor }
        }),
        1 => Just(Mutation::Resign),
        1 => any::<Index>().prop_map(|pick| Mutation::SigAlgorithm { pick }),
    ]
}

/// The envelope layout from design.md "Data Models": the tag, the index
/// (u64), three length-prefixed hashes, then server time and
/// Identity_Position (u64 each) and the merge record.
struct EnvelopeLayout {
    server_time: usize,
    identity_position: usize,
}

impl EnvelopeLayout {
    fn new(alg: HashAlgorithm) -> Self {
        let hash = digest_by_name(alg_name(alg), b"").len();
        let server_time = b"pqvcs/envelope/v1\0".len() + 8 + 3 * (4 + hash);
        Self {
            server_time,
            identity_position: server_time + 8,
        }
    }
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// What a mutation changed, as far as the checks at its own index can tell.
enum Touched {
    /// Bytes the checks at `k` always catch.
    Caught,
    /// The envelope's server time, now this value.
    ServerTime(u64),
    /// The envelope's Identity_Position, now this value.
    IdentityPosition(u64),
}

/// Applies `m` to entry `k`. `None` if it changed nothing (a fresh signature
/// that happens to equal the old one, or no other algorithm to pick).
fn apply(
    entries: &[StoredEntry],
    k: usize,
    m: &Mutation,
    signer: &KeyPair,
    layout: &EnvelopeLayout,
) -> Option<(Vec<StoredEntry>, Touched)> {
    let mut out = entries.to_vec();
    let e = &mut out[k];
    let flip = |bytes: &mut Vec<u8>, at: usize, xor: u8| bytes[at] ^= xor;
    let touched = match m {
        Mutation::Payload { at, xor } => {
            let i = at.index(e.payload.len());
            flip(&mut e.payload, i, *xor);
            Touched::Caught
        }
        Mutation::Signature { at, xor } => {
            let mut bytes = e.signature.bytes().to_vec();
            let i = at.index(bytes.len());
            flip(&mut bytes, i, *xor);
            e.signature = Signature::new(e.signature.alg(), bytes);
            Touched::Caught
        }
        Mutation::Envelope { at, xor } => {
            let i = at.index(e.envelope.len());
            flip_envelope(&mut e.envelope, i, *xor, layout)
        }
        Mutation::EnvelopeField { time, byte, xor } => {
            let base = if *time {
                layout.server_time
            } else {
                layout.identity_position
            };
            flip_envelope(&mut e.envelope, base + byte, *xor, layout)
        }
        Mutation::Resign => {
            let fresh = signer.sign(&e.payload).unwrap();
            if fresh == e.signature {
                return None;
            }
            e.signature = fresh;
            Touched::Caught
        }
        Mutation::SigAlgorithm { pick } => {
            let others: Vec<SigAlgorithm> = SigAlgorithm::ALL
                .into_iter()
                .filter(|a| *a != e.signature.alg())
                .collect();
            let alg = *others.get(pick.index(others.len()))?;
            e.signature = Signature::new(alg, e.signature.bytes().to_vec());
            Touched::Caught
        }
    };
    Some((out, touched))
}

fn flip_envelope(env: &mut [u8], at: usize, xor: u8, layout: &EnvelopeLayout) -> Touched {
    env[at] ^= xor;
    let st = layout.server_time;
    let ip = layout.identity_position;
    if (st..st + 8).contains(&at) {
        Touched::ServerTime(read_u64(env, st))
    } else if (ip..ip + 8).contains(&at) {
        Touched::IdentityPosition(read_u64(env, ip))
    } else {
        Touched::Caught
    }
}

/// Checks the report for a log of `n` entries whose entry `k` was changed:
/// the first failure is at `k`, unless every check at `k` still passes
/// (`passes_at_k`), in which case it is the next entry's previous hash or,
/// for the last entry, a root mismatch at `k`.
fn assert_caught(
    report: &LogVerificationReport,
    n: usize,
    k: usize,
    passes_at_k: bool,
    what: &str,
) -> Result<(), TestCaseError> {
    let Some((index, failure)) = &report.first_failure else {
        return Err(TestCaseError::fail(format!("{what}: not detected")));
    };
    let k = k as u64;
    match (passes_at_k, k + 1 < n as u64) {
        (false, _) => {
            prop_assert_eq!(*index, k, "{}: {:?}", what, failure);
            prop_assert!(
                !matches!(failure, VerifyFailure::RootMismatch),
                "{}: {:?}",
                what,
                failure
            );
            prop_assert_eq!(report.entries_checked, k, "{}", what);
        }
        (true, true) => {
            prop_assert_eq!(*index, k + 1, "{}: {:?}", what, failure);
            prop_assert!(
                matches!(failure, VerifyFailure::PrevEntryHash),
                "{}: {:?}",
                what,
                failure
            );
            prop_assert_eq!(report.entries_checked, k + 1, "{}", what);
        }
        (true, false) => {
            prop_assert_eq!(*index, k, "{}: {:?}", what, failure);
            prop_assert!(
                matches!(failure, VerifyFailure::RootMismatch),
                "{}: {:?}",
                what,
                failure
            );
        }
    }
    Ok(())
}

// ---- Property 18 --------------------------------------------------------------

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 18: Full-log verification passes honest logs and pinpoints corruption
    #[test]
    fn prop_18_full_log_verification_passes_honest_logs_and_pinpoints_corruption(
        profile in prop_oneof![Just(Profile::Default), Just(Profile::Strict)],
        alg in prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)],
        id_ops in prop::collection::vec((id_op(), 0u64..300), 0..=4),
        repo_ops in prop::collection::vec((repo_op(), 0u64..1000, any::<Index>()), 1..=6),
        id_mutations in prop::collection::vec((any::<Index>(), mutation()), 6),
        repo_mutations in prop::collection::vec((any::<Index>(), mutation()), 6),
    ) {
        with_keys(&POOLS, profile, |keys| -> Result<(), TestCaseError> {
            let v = Verifier::new(profile, alg);
            let layout = EnvelopeLayout::new(alg);

            // The Identity_Log: honest, then corrupted.
            let id = build_identity(keys, profile, alg, &id_ops)?;
            let idb = &id.built;
            let (report, model) =
                v.verify_identity_log(idb.entries.clone(), &keys.policy, Some(&idb.root));
            prop_assert!(report.passed(), "honest identity log: {:?}", report);
            prop_assert_eq!(report.entries_checked, idb.entries.len() as u64);
            prop_assert_eq!(&model, &id.model);

            let n = idb.entries.len();
            for (at, m) in &id_mutations {
                let k = at.index(n);
                let Some((changed, touched)) = apply(&idb.entries, k, m, idb.signers[k], &layout)
                else {
                    continue;
                };
                // Nothing in an Identity_Log checks the server time, and its
                // Identity_Position must be the entry's own index.
                let passes = matches!(touched, Touched::ServerTime(_));
                let (report, _) = v.verify_identity_log(changed, &keys.policy, Some(&idb.root));
                assert_caught(&report, n, k, passes, &format!("identity entry {k}, {m:?}"))?;
            }

            // A repo log checked against the model the Verifier rebuilt.
            let len = n as u64;
            let repo = build_repo(keys, profile, alg, &id.timeline, len, &model, &repo_ops)?;
            let rb = &repo.built;
            let report = v.verify_full_log(rb.entries.clone(), &model, &model, Some(&rb.root));
            prop_assert!(report.passed(), "honest repo log: {:?}", report);
            prop_assert_eq!(report.entries_checked, rb.entries.len() as u64);

            let n = rb.entries.len();
            for (at, m) in &repo_mutations {
                let k = at.index(n);
                let Some((changed, touched)) = apply(&rb.entries, k, m, rb.signers[k], &layout)
                else {
                    continue;
                };
                let honest = &rb.entries[k].envelope;
                let (time, position) = (
                    read_u64(honest, layout.server_time),
                    read_u64(honest, layout.identity_position),
                );
                let passes = match touched {
                    Touched::Caught => false,
                    Touched::ServerTime(t) => repo.checks[k].passes(&id.timeline, t, position),
                    Touched::IdentityPosition(p) => repo.checks[k].passes(&id.timeline, time, p),
                };
                let report = v.verify_full_log(changed, &model, &model, Some(&rb.root));
                assert_caught(&report, n, k, passes, &format!("repo entry {k}, {m:?}"))?;
            }
            Ok(())
        })?;
    }
}

// ---- Property 26 --------------------------------------------------------------

/// How record `k`'s previous-operation hash is altered.
#[derive(Debug, Clone)]
enum Alter {
    /// XOR one byte.
    Flip { at: Index, xor: u8 },
    /// The hash of some other bytes.
    OtherHash(Vec<u8>),
    /// One byte longer.
    Extend(u8),
    /// The zero hash (an alteration only after the first record).
    Zero,
}

fn alter() -> impl Strategy<Value = Alter> {
    prop_oneof![
        (any::<Index>(), 1u8..=255).prop_map(|(at, xor)| Alter::Flip { at, xor }),
        strategies::byte_string().prop_map(Alter::OtherHash),
        any::<u8>().prop_map(Alter::Extend),
        Just(Alter::Zero),
    ]
}

/// A chain of local operations by `key`: each record's previous-operation
/// hash is the reference hash of the previous signed payload, or the zero
/// hash for the first (Requirements 12.2, 12.5).
fn build_chain(
    key: &KeyPair,
    profile: Profile,
    alg: HashAlgorithm,
    bodies: &[LocalOperationRecord],
) -> Vec<(LocalOperationRecord, SignedRecord<LocalOperationRecord>)> {
    let name = alg_name(alg);
    let mut previous = vec![0u8; digest_by_name(name, b"").len()];
    let mut out = Vec::new();
    for body in bodies {
        let rec = LocalOperationRecord {
            signer: key.key_id(),
            previous: previous.clone(),
            ..body.clone()
        };
        let signed = SignedRecord::sign(&rec, key, profile).unwrap();
        previous = digest_by_name(name, &signed.payload);
        out.push((rec, signed));
    }
    out
}

proptest! {
    #![proptest_config(signing())]

    // Feature: m1-trust-kernel, Property 26: Local operation chains verify and pinpoint breaks
    #[test]
    fn prop_26_local_operation_chains_verify_and_pinpoint_breaks(
        profile in prop_oneof![Just(Profile::Default), Just(Profile::Strict)],
        alg in prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)],
        bodies in prop::collection::vec(strategies::local_operation_record(), 1..=6),
        resign in prop::collection::vec(any::<bool>(), 6),
        k in any::<Index>(),
        how in alter(),
        resign_altered in any::<bool>(),
    ) {
        with_keys(&POOLS, profile, |keys| -> Result<(), TestCaseError> {
            let key = &keys.devices[0];
            let v = Verifier::new(profile, alg);
            let chain = build_chain(key, profile, alg, &bodies);
            let ops: Vec<_> = chain.iter().map(|(_, s)| s.clone()).collect();
            v.verify_local_ops(&ops, key.public())
                .map_err(|e| TestCaseError::fail(format!("honest chain: {e:?}")))?;

            // Fresh signatures on the same payloads keep the chain (Requirement 12.6).
            let mut resigned = ops.clone();
            for (op, again) in resigned.iter_mut().zip(&resign) {
                if *again {
                    op.signature = key.sign(&op.payload).unwrap();
                }
            }
            v.verify_local_ops(&resigned, key.public())
                .map_err(|e| TestCaseError::fail(format!("re-signed chain: {e:?}")))?;

            // Record k's previous-operation hash altered: broken at k, whether
            // or not the altered record is signed again.
            let k = k.index(chain.len());
            let (rec, _) = &chain[k];
            let mut previous = rec.previous.clone();
            match &how {
                Alter::Flip { at, xor } => {
                    let i = at.index(previous.len());
                    previous[i] ^= xor;
                }
                Alter::OtherHash(bytes) => previous = digest_by_name(alg_name(alg), bytes),
                Alter::Extend(b) => previous.push(*b),
                Alter::Zero => previous.iter_mut().for_each(|b| *b = 0),
            }
            prop_assume!(previous != rec.previous);
            let altered = LocalOperationRecord { previous, ..rec.clone() };
            let mut broken = ops.clone();
            broken[k] = if resign_altered {
                SignedRecord::sign(&altered, key, profile).unwrap()
            } else {
                let payload = SignedRecord::sign(&altered, key, profile).unwrap().payload;
                SignedRecord::from_parts(payload, ops[k].signature.clone())
            };
            let result = v.verify_local_ops(&broken, key.public());
            prop_assert!(
                matches!(result, Err(KernelError::BrokenChain { position }) if position == k as u64),
                "altered {:?} at {}: {:?}",
                how,
                k,
                result
            );
            Ok(())
        })?;
    }
}
