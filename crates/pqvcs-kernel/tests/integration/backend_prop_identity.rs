//! Property tests for identity and delegation checks (design.md Properties
//! 23, 24 and 25). They run 256 cases. Only Property 23's Identity_Log clause
//! signs, with a fixed pool of Strict_Profile keys made once per thread.
//!
//! Generated histories use small pools of keys and accounts, so enrollments
//! collide, signers are often valid and approvals often reach the threshold.
//! Over 256 histories every record kind is both accepted and rejected many
//! times (checked while writing the generator).

use pqvcs_kernel_test_support::reference;

use pqvcs_kernel::clock::FixedClock;
use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, PublicKey};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::identity::{
    delegation_covers, path_matches, Approval, KeyState, KeyStateModel, RecoveryPolicy,
};
use pqvcs_kernel::log::{ActionLog, LogConfig, LogKind, MemoryLogStorage};
use pqvcs_kernel::record::SignedRecord;
use pqvcs_kernel::record::{
    ActionRecord, ActionScope, ActionType, ApprovalRecord, ApproverRole, DelegationRecord,
    DelegationScope, IdentityChange, IdentityRecord,
};
use proptest::prelude::*;
use reference::identity as spec;

fn cheap() -> ProptestConfig {
    ProptestConfig::with_cases(pqvcs_kernel_test_support::cases::cases(256))
}

/// Keys 0..8 are device keys; admins are drawn from 4..12 (see [`admin_key`]).
const KEYS: u8 = 12;

fn key(n: u8) -> KeyId {
    KeyId([n; 48])
}

fn spec_key(n: u8) -> Vec<u8> {
    vec![n; 48]
}

/// Admin `n`'s typed public key. The policy derives its Key_ID from it
/// (Requirement 11.15), so production approvals name [`admin_id`]`(n)`. The
/// reference model names the same admin `spec_key(n)`: approver IDs are only
/// ever compared with admin IDs, so the two namings agree one to one.
fn admin_key(n: u8) -> PublicKey {
    PublicKey::strict(&[n; 2592]).unwrap()
}

fn admin_id(n: u8) -> KeyId {
    admin_key(n).key_id()
}

fn account(n: u8) -> Vec<u8> {
    vec![b'a', n]
}

/// One generated identity record and its approvals.
#[derive(Debug, Clone)]
struct GenEvent {
    /// Added to the previous index; 0 repeats it (out of order).
    gap: u64,
    account: u8,
    /// The subject key for additions (often new).
    subject: u8,
    /// 0 enroll, 1 add, 2 rotate, 3 expire, 4 revoke.
    kind: u8,
    /// `None`: signed by the subject itself. Otherwise a key named by an earlier record.
    signer: Option<prop::sample::Index>,
    /// `None`: the signer is the retired key (the old key signs its rotation).
    /// Otherwise a key named by an earlier record.
    retired: Option<prop::sample::Index>,
    /// For expiry and revocation: a key named by an earlier record instead of `subject`.
    target: Option<prop::sample::Index>,
    compromise: Option<u64>,
    /// (approver, org-admin role, approves this record rather than another).
    approvals: Vec<(u8, bool, bool)>,
}

fn gen_event() -> impl Strategy<Value = GenEvent> {
    let pick = || prop::option::weighted(0.85, any::<prop::sample::Index>());
    (
        (
            prop_oneof![1 => Just(0u64), 8 => 1u64..4],
            0u8..2,
            0u8..8,
            prop_oneof![
                2 => Just(0u8),
                4 => Just(1u8),
                3 => Just(2u8),
                2 => Just(3u8),
                2 => Just(4u8)
            ],
        ),
        (pick(), pick(), pick()),
        prop::option::of(0u64..100),
        prop::collection::vec(
            (
                4u8..KEYS,
                prop::bool::weighted(0.8),
                prop::bool::weighted(0.8),
            ),
            0..5,
        ),
    )
        .prop_map(
            |((gap, account, subject, kind), (signer, retired, target), compromise, approvals)| {
                GenEvent {
                    gap,
                    account,
                    subject,
                    kind,
                    signer,
                    retired,
                    target,
                    compromise,
                    approvals,
                }
            },
        )
}
#[derive(Debug, Clone)]
struct GenPolicy {
    admins: Vec<u8>,
    threshold: u32,
    require_admin_for_enrollment: bool,
}

fn gen_policy() -> impl Strategy<Value = GenPolicy> {
    (
        prop::collection::vec(4u8..KEYS, 0..5),
        0u32..4,
        any::<bool>(),
    )
        .prop_map(
            |(admins, threshold, require_admin_for_enrollment)| GenPolicy {
                admins,
                threshold,
                require_admin_for_enrollment,
            },
        )
}

/// One record as the production model takes it: index, Entry_ID, record, signer, approvals.
type Applied = (u64, Vec<u8>, IdentityRecord, KeyId, Vec<Approval>);

/// A history: events with their Identity_Log indexes and Entry_IDs.
struct History {
    production: Vec<Applied>,
    reference: Vec<spec::Event>,
}

/// Builds a history. Picks of earlier keys prefer keys the reference model says are
/// valid in the record's account, so the authorized paths are exercised often. This only
/// steers generation: acceptance is still decided independently by both models.
fn build(policy: &spec::Policy, events: &[GenEvent]) -> History {
    let mut production = Vec::new();
    let mut reference = Vec::new();
    let mut index = 0u64;
    // Keys named by earlier records of each account, so signers and targets often exist.
    let mut named: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut accepted: Vec<spec::Event> = Vec::new();
    for (i, g) in events.iter().enumerate() {
        index += g.gap;
        let valid: Vec<u8> = (0..KEYS)
            .filter(|&k| {
                spec::state(&accepted, &spec_key(k), index) == spec::State::Valid
                    && spec::account_of(&accepted, &spec_key(k)) == Some(&account(g.account))
            })
            .collect();
        let same = if valid.is_empty() {
            &named[usize::from(g.account)]
        } else {
            &valid
        };
        let earlier = |pick: &Option<prop::sample::Index>| {
            pick.as_ref()
                .filter(|_| !same.is_empty())
                .map(|ix| *ix.get(same))
        };
        let signer = earlier(&g.signer).unwrap_or(g.subject);
        let retired = earlier(&g.retired).unwrap_or(signer);
        let subject = match g.kind {
            3 | 4 => earlier(&g.target).unwrap_or(g.subject),
            _ => g.subject,
        };
        named[usize::from(g.account)].push(subject);
        let entry_id = vec![b'e', i as u8];
        let other_id = vec![b'x', i as u8];
        let public_key = PublicKey::strict(&[subject; 2592]).unwrap();
        let (change, kind) = match g.kind {
            0 => (
                IdentityChange::FirstDeviceEnrollment { public_key },
                spec::Kind::Enroll,
            ),
            1 => (
                IdentityChange::DeviceAddition { public_key },
                spec::Kind::Add,
            ),
            2 => (
                IdentityChange::Rotation {
                    public_key,
                    retired: key(retired),
                },
                spec::Kind::Rotate {
                    retired: spec_key(retired),
                },
            ),
            3 => (IdentityChange::Expiry, spec::Kind::Expire),
            _ => (
                IdentityChange::Revocation {
                    suspected_compromise: g.compromise,
                },
                spec::Kind::Revoke {
                    compromise: g.compromise,
                },
            ),
        };
        let approvals = g
            .approvals
            .iter()
            .map(|&(who, admin, this)| Approval {
                approver: admin_id(who),
                record: ApprovalRecord {
                    approved: if this {
                        entry_id.clone()
                    } else {
                        other_id.clone()
                    },
                    role: if admin {
                        ApproverRole::OrgAdmin
                    } else {
                        ApproverRole::AccountDevice
                    },
                    client_time: 0,
                },
            })
            .collect();
        let spec_approvals = g
            .approvals
            .iter()
            .map(|&(who, admin, this)| spec::Approval {
                approver: spec_key(who),
                org_admin: admin,
                approved: if this {
                    entry_id.clone()
                } else {
                    other_id.clone()
                },
            })
            .collect();
        production.push((
            index,
            entry_id.clone(),
            IdentityRecord {
                account: account(g.account),
                subject: key(subject),
                change,
                client_time: 0,
            },
            key(signer),
            approvals,
        ));
        let event = spec::Event {
            index,
            entry_id,
            account: account(g.account),
            subject: spec_key(subject),
            kind,
            signer: spec_key(signer),
            approvals: spec_approvals,
        };
        if spec::authorized(&accepted, policy, &event) {
            accepted.push(event.clone());
        }
        reference.push(event);
    }
    History {
        production,
        reference,
    }
}
fn spec_policy(p: &GenPolicy) -> spec::Policy {
    spec::Policy {
        admins: p.admins.iter().map(|&n| spec_key(n)).collect(),
        threshold: p.threshold,
        require_admin_for_enrollment: p.require_admin_for_enrollment,
    }
}

fn production_policy(p: &GenPolicy) -> Result<RecoveryPolicy, pqvcs_kernel::KernelError> {
    let admins: Vec<PublicKey> = p.admins.iter().map(|&n| admin_key(n)).collect();
    RecoveryPolicy::new(&admins, p.threshold, p.require_admin_for_enrollment)
}

/// Replays the history through the production model; one accept flag per record.
fn replay(policy: &RecoveryPolicy, h: &History) -> (KeyStateModel, Vec<bool>) {
    let mut model = KeyStateModel::new();
    let flags = h
        .production
        .iter()
        .map(|(index, entry_id, rec, signer, approvals)| {
            model
                .apply(*index, entry_id, rec, signer, approvals, policy)
                .is_ok()
        })
        .collect();
    (model, flags)
}

// ---- Property 23, Identity_Log clause ------------------------------------

thread_local! {
    /// Real Strict_Profile key pairs for keys `0..KEYS`, made once per thread.
    /// Key `n` is both device key `n` and admin key `n`, as `spec_key(n)` is
    /// in the reference model.
    static POOL: Vec<KeyPair> = (0..KEYS)
        .map(|_| KeyPair::generate(Profile::Strict).unwrap())
        .collect();
}

/// Appends each generated record, after its approvals, to an Identity_Log
/// signed with real keys, and checks the log accepts exactly the records the
/// reference predicate accepts at the log's own indexes. A record whose signer
/// the log can't name is rejected whatever the predicate says, because its
/// signature can't be checked (`spec::signer_known`).
///
/// Indexes here are log positions: approvals take positions too, and a
/// rejected record takes none, so the generator's index gaps aren't used.
fn check_identity_log(gp: &GenPolicy, events: &[GenEvent]) -> Result<(), TestCaseError> {
    POOL.with(|pool| {
        let sp = spec_policy(gp);
        let admins: Vec<PublicKey> = gp
            .admins
            .iter()
            .map(|&n| pool[usize::from(n)].public().clone())
            .collect();
        let policy =
            RecoveryPolicy::new(&admins, gp.threshold, gp.require_admin_for_enrollment).unwrap();
        let config = LogConfig {
            log_id: b"identity".to_vec(),
            kind: LogKind::Identity { policy },
            profile: Profile::Strict,
            alg: HashAlgorithm::Sha384,
        };
        let mut log = ActionLog::open(
            MemoryLogStorage::new(),
            config,
            Box::new(FixedClock::new(0)),
        )
        .unwrap();
        // An identity log resolves keys itself; this resolver is never asked.
        let unused = KeyStateModel::new();
        let dev = |n: u8| &pool[usize::from(n)];
        let sign =
            |rec: &IdentityRecord, n: u8| SignedRecord::sign(rec, dev(n), Profile::Strict).unwrap();
        let mut accepted: Vec<spec::Event> = Vec::new();
        let mut named: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
        for (i, g) in events.iter().enumerate() {
            // Steer picks toward keys valid in the account, as `build` does.
            let hint = log.len();
            let valid: Vec<u8> = (0..KEYS)
                .filter(|&k| {
                    spec::state(&accepted, &spec_key(k), hint) == spec::State::Valid
                        && spec::account_of(&accepted, &spec_key(k)) == Some(&account(g.account))
                })
                .collect();
            let same = if valid.is_empty() {
                &named[usize::from(g.account)]
            } else {
                &valid
            };
            let earlier = |pick: &Option<prop::sample::Index>| {
                pick.as_ref()
                    .filter(|_| !same.is_empty())
                    .map(|ix| *ix.get(same))
            };
            let signer = earlier(&g.signer).unwrap_or(g.subject);
            let retired = earlier(&g.retired).unwrap_or(signer);
            let subject = match g.kind {
                3 | 4 => earlier(&g.target).unwrap_or(g.subject),
                _ => g.subject,
            };
            named[usize::from(g.account)].push(subject);
            let public_key = dev(subject).public().clone();
            let (change, kind) = match g.kind {
                0 => (
                    IdentityChange::FirstDeviceEnrollment { public_key },
                    spec::Kind::Enroll,
                ),
                1 => (
                    IdentityChange::DeviceAddition { public_key },
                    spec::Kind::Add,
                ),
                2 => (
                    IdentityChange::Rotation {
                        public_key,
                        retired: dev(retired).key_id(),
                    },
                    spec::Kind::Rotate {
                        retired: spec_key(retired),
                    },
                ),
                3 => (IdentityChange::Expiry, spec::Kind::Expire),
                _ => (
                    IdentityChange::Revocation {
                        suspected_compromise: g.compromise,
                    },
                    spec::Kind::Revoke {
                        compromise: g.compromise,
                    },
                ),
            };
            // A distinct client time makes every record's Entry_ID distinct.
            let rec = IdentityRecord {
                account: account(g.account),
                subject: dev(subject).key_id(),
                change,
                client_time: i as u64,
            };
            let signed = sign(&rec, signer);
            let entry_id = HashAlgorithm::Sha384.digest(&signed.payload);
            let other_id = HashAlgorithm::Sha384.digest(format!("other {i}").as_bytes());

            // Approvals go in first. The log applies its own approval rules;
            // the reference counts only distinct admin approvals of this Entry_ID.
            let mut spec_approvals = Vec::new();
            for &(who, admin, this) in &g.approvals {
                let approved = if this {
                    entry_id.clone()
                } else {
                    other_id.clone()
                };
                let a = ApprovalRecord {
                    approved: approved.clone(),
                    role: if admin {
                        ApproverRole::OrgAdmin
                    } else {
                        ApproverRole::AccountDevice
                    },
                    client_time: 0,
                };
                let s = SignedRecord::sign(&a, dev(who), Profile::Strict).unwrap();
                let _ = log.append(&s.payload, &s.signature, &unused, 0);
                spec_approvals.push(spec::Approval {
                    approver: spec_key(who),
                    org_admin: admin,
                    approved,
                });
            }

            let event = spec::Event {
                index: log.len(),
                entry_id,
                account: account(g.account),
                subject: spec_key(subject),
                kind,
                signer: spec_key(signer),
                approvals: spec_approvals,
            };
            let want = spec::signer_known(&accepted, &sp, &event)
                && spec::authorized(&accepted, &sp, &event);
            let got = log.append(&signed.payload, &signed.signature, &unused, 0);
            prop_assert_eq!(got.is_ok(), want, "record {}: {:?}: {:?}", i, event, got);
            if want {
                accepted.push(event);
            }
        }
        Ok(())
    })
}

proptest! {
    #![proptest_config(cheap())]

    // Feature: m1-trust-kernel, Property 23: Device-addition authorization matches the reference predicate
    #[test]
    fn prop_23_device_addition_authorization_matches_the_reference_predicate(
        policy in gen_policy(),
        events in prop::collection::vec(gen_event(), 0..40),
    ) {
        // Policy construction fails exactly for the policies the spec forbids.
        let admins: Vec<Vec<u8>> = policy.admins.iter().map(|&n| spec_key(n)).collect();
        let valid = spec::policy_valid(&admins, policy.threshold);
        let built = production_policy(&policy);
        prop_assert_eq!(built.is_ok(), valid, "{:?}", policy);
        let Ok(production) = built else { return Ok(()) };

        // Every record is accepted or rejected exactly as the reference predicate says.
        let h = build(&spec_policy(&policy), &events);
        let (_, accepted) = replay(&production, &h);
        let (_, expected) = spec::replay(&spec_policy(&policy), &h.reference);
        for (i, (got, want)) in accepted.iter().zip(&expected).enumerate() {
            prop_assert_eq!(got, want, "record {}: {:?}", i, h.reference[i]);
        }

        // Appending the same records to an Identity_Log accepts and rejects
        // exactly the same records, first-device enrollments signed by their
        // own new key included.
        check_identity_log(&policy, &events)?;
    }
}

// ---- Property 24 ----------------------------------------------------------

/// A pattern: one to three segments from a small alphabet with wildcards, so
/// matches and near misses are both common. Includes a non-UTF-8 segment.
fn pattern() -> impl Strategy<Value = Vec<u8>> {
    let seg = prop::sample::select(vec![
        b"**".to_vec(),
        b"*".to_vec(),
        b"a".to_vec(),
        b"b".to_vec(),
        b"a*".to_vec(),
        b"*b".to_vec(),
        b"*a*".to_vec(),
        b"A".to_vec(),
        b"\xff*".to_vec(),
        b"".to_vec(),
    ]);
    prop::collection::vec(seg, 1..4).prop_map(|s| s.join(&b'/'))
}

/// A path: zero to four segments over the same bytes, some non-UTF-8.
fn path() -> impl Strategy<Value = Vec<u8>> {
    let seg = prop::sample::select(vec![
        b"a".to_vec(),
        b"b".to_vec(),
        b"ab".to_vec(),
        b"ba".to_vec(),
        b"A".to_vec(),
        b"\xff\xfe".to_vec(),
        b"".to_vec(),
    ]);
    prop::collection::vec(seg, 0..5).prop_map(|s| s.join(&b'/'))
}

fn repo() -> impl Strategy<Value = Vec<u8>> {
    prop::sample::select(vec![b"r1".to_vec(), b"r2".to_vec()])
}

fn action_type() -> impl Strategy<Value = ActionType> {
    prop::sample::select(ActionType::ALL.to_vec())
}

fn scope() -> impl Strategy<Value = DelegationScope> {
    (
        repo(),
        prop::collection::vec(pattern(), 0..4),
        prop::collection::vec(action_type(), 0..4),
    )
        .prop_map(|(repository, patterns, actions)| DelegationScope {
            repository,
            patterns,
            actions,
        })
}

/// A window around the 7-day limit (one less, exact, one more), a short one,
/// or an inverted one.
fn window() -> impl Strategy<Value = (u64, u64)> {
    const DAYS7: u64 = 604_800_000;
    let length = prop_oneof![
        2 => Just(Some(DAYS7 - 1)),
        2 => Just(Some(DAYS7)),
        1 => Just(Some(DAYS7 + 1)),
        4 => (0u64..1000).prop_map(Some),
        1 => Just(None),
    ];
    (0u64..1_000_000, length, 0u64..1000).prop_map(|(nb, len, back)| match len {
        Some(len) => (nb, nb + len),
        None => (nb, nb.saturating_sub(back + 1)),
    })
}

/// A server time at or near the window's edges, or anywhere.
fn server_time(nb: u64, ex: u64) -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => Just(nb),
        1 => Just(nb.saturating_sub(1)),
        3 => Just(ex),
        1 => Just(ex.saturating_add(1)),
        4 => Just(nb + (ex.saturating_sub(nb)) / 2),
        1 => any::<u64>(),
    ]
}

/// Turns a pattern into a path it is likely to match: `**` becomes zero to two
/// segments and `*` becomes a few bytes, all taken from `fill`. Generation
/// only; whether it matches is decided by the two matchers.
fn instantiate(pattern: &[u8], fill: &[u8]) -> Vec<u8> {
    let mut fill = fill.iter().copied().cycle();
    let mut segs: Vec<Vec<u8>> = Vec::new();
    for seg in pattern.split(|&b| b == b'/') {
        if seg == b"**" {
            let n = fill.next().unwrap_or(0) % 3;
            for _ in 0..n {
                segs.push(vec![fill.next().unwrap_or(b'a')]);
            }
        } else {
            let mut out = Vec::new();
            for &b in seg {
                if b == b'*' {
                    let n = fill.next().unwrap_or(0) % 3;
                    out.extend(std::iter::repeat_n(fill.next().unwrap_or(b'a'), n.into()));
                } else {
                    out.push(b);
                }
            }
            segs.push(out);
        }
    }
    segs.join(&b'/')
}
/// The spec's action type codes (Requirement 8.5), written out here.
fn spec_code(t: ActionType) -> u64 {
    match t {
        ActionType::Land => 1,
        ActionType::Review => 2,
        ActionType::Approval => 3,
        ActionType::PermissionChange => 4,
        ActionType::AgentRunStart => 5,
        ActionType::Redaction => 6,
        ActionType::Undo => 7,
        ActionType::QuarantineDecision => 8,
        ActionType::Attestation => 9,
        ActionType::KeyChange => 10,
    }
}

#[derive(Debug, Clone)]
struct CoverageCase {
    delegation: DelegationRecord,
    action: ActionRecord,
    server_time: u64,
}

fn coverage_case() -> impl Strategy<Value = CoverageCase> {
    let fill = prop::collection::vec(prop::sample::select(vec![0u8, 1, 2, b'a', b'b']), 6);
    // Each path: derived from a pattern of the chosen scope, or random.
    let path_choice = prop_oneof![
        2 => (any::<prop::sample::Index>(), fill).prop_map(|(i, f)| (Some(i), f, Vec::new())),
        1 => path().prop_map(|p| (None, Vec::new(), p)),
    ];
    (
        prop::collection::vec(scope(), 0..4),
        window(),
        (
            repo(),
            action_type(),
            prop::collection::vec(path_choice, 0..4),
        ),
        (
            any::<prop::sample::Index>(),
            prop::bool::weighted(0.8),
            prop::bool::weighted(0.8),
        ),
        // The action's agent run: the delegation's, another run, or none;
        // and its device ID: the delegation's workload or another.
        (
            prop_oneof![
                8 => Just(Some(b"run".to_vec())),
                1 => Just(Some(b"run-2".to_vec())),
                1 => Just(None),
            ],
            prop_oneof![9 => Just(b"ci".to_vec()), 1 => Just(b"laptop".to_vec())],
        ),
    )
        .prop_flat_map(
            |(
                scopes,
                (nb, ex),
                (repo, typ, choices),
                (pick, same_repo, same_type),
                (agent_run, device),
            )| {
                // Usually take the repository and action type from one scope.
                let chosen = (!scopes.is_empty()).then(|| pick.get(&scopes).clone());
                let repository = match &chosen {
                    Some(s) if same_repo => s.repository.clone(),
                    _ => repo,
                };
                let action_type = match &chosen {
                    Some(s) if same_type && !s.actions.is_empty() => {
                        s.actions[pick.index(s.actions.len())]
                    }
                    _ => typ,
                };
                let paths: Vec<Vec<u8>> = choices
                    .iter()
                    .map(|(i, f, p)| match (i, &chosen) {
                        (Some(i), Some(s)) if !s.patterns.is_empty() => {
                            instantiate(i.get(&s.patterns), f)
                        }
                        _ => p.clone(),
                    })
                    .collect();
                server_time(nb, ex).prop_map(move |server_time| CoverageCase {
                    delegation: DelegationRecord {
                        delegator: key(1),
                        agent_public_key: PublicKey::strict(&[2; 2592]).unwrap(),
                        workload: b"ci".to_vec(),
                        agent_run: b"run".to_vec(),
                        scopes: scopes.clone(),
                        not_before: nb,
                        expiry: ex,
                    },
                    action: ActionRecord {
                        action_type,
                        actor: key(2),
                        device: device.clone(),
                        delegation: Some(vec![9; 48]),
                        agent_run: agent_run.clone(),
                        scope: ActionScope {
                            repository: repository.clone(),
                            paths: paths.clone(),
                        },
                        base: None,
                        inputs: vec![],
                        outputs: vec![],
                        intent: None,
                        client_time: 0,
                    },
                    server_time,
                })
            },
        )
}
proptest! {
    #![proptest_config(cheap())]

    // Feature: m1-trust-kernel, Property 24: Delegation coverage matches the reference predicate
    #[test]
    fn prop_24_delegation_coverage_matches_the_reference_predicate(c in coverage_case()) {
        let d = &c.delegation;
        let a = &c.action;
        let scopes: Vec<spec::Scope> = d
            .scopes
            .iter()
            .map(|s| spec::Scope {
                repository: s.repository.clone(),
                patterns: s.patterns.clone(),
                actions: s.actions.iter().map(|t| spec_code(*t)).collect(),
            })
            .collect();
        let run = spec::RunBinding {
            delegation_run: &d.agent_run,
            workload: &d.workload,
            action_run: a.agent_run.as_deref(),
            action_device: &a.device,
        };
        let expected = spec::delegation_covers(
            &scopes,
            d.not_before,
            d.expiry,
            &run,
            &a.scope.repository,
            spec_code(a.action_type),
            &a.scope.paths,
            c.server_time,
        );
        let got = delegation_covers(d, a, c.server_time);
        prop_assert_eq!(got.is_ok(), expected, "{:?}", got);
        // The matcher the predicate relies on agrees pair by pair.
        for s in &d.scopes {
            for pat in &s.patterns {
                for p in &a.scope.paths {
                    prop_assert_eq!(
                        path_matches(pat, p),
                        spec::path_matches(pat, p),
                        "pattern {:?} path {:?}", pat, p
                    );
                }
            }
        }
    }
}

// ---- Property 25 ----------------------------------------------------------

fn spec_state(s: KeyState) -> spec::State {
    match s {
        KeyState::Valid => spec::State::Valid,
        KeyState::NotYetAdded => spec::State::NotYetAdded,
        KeyState::Revoked => spec::State::Revoked,
        KeyState::Expired => spec::State::Expired,
    }
}

/// A policy the spec accepts (Property 25 is about histories, not policies).
fn valid_policy() -> impl Strategy<Value = GenPolicy> {
    gen_policy().prop_filter("policy the spec rejects", |p| {
        let admins: Vec<Vec<u8>> = p.admins.iter().map(|&n| spec_key(n)).collect();
        spec::policy_valid(&admins, p.threshold)
    })
}

proptest! {
    #![proptest_config(cheap())]

    // Feature: m1-trust-kernel, Property 25: Key state and compromise flags match the reference replay
    #[test]
    fn prop_25_key_state_and_compromise_flags_match_the_reference_replay(
        policy in valid_policy(),
        events in prop::collection::vec(gen_event(), 0..40),
        // Log entries to check for flags: (key, server time, Identity_Position).
        entries in prop::collection::vec((0u8..KEYS, 0u64..110, 0u64..130), 64),
    ) {
        let sp = spec_policy(&policy);
        let h = build(&sp, &events);
        let (model, _) = replay(&production_policy(&policy).unwrap(), &h);
        let (accepted, _) = spec::replay(&sp, &h.reference);
        let last = h.reference.last().map_or(0, |e| e.index);

        // Key state for every key at every Identity_Position.
        for k in 0..KEYS {
            for p in 0..=last + 1 {
                prop_assert_eq!(
                    spec_state(model.state(&key(k), p)),
                    spec::state(&accepted, &spec_key(k), p),
                    "key {} position {}", k, p
                );
            }
        }

        // Flagged entries: the generated ones plus each revocation's boundaries.
        let mut checks: Vec<(u8, u64, u64)> = entries;
        for e in &accepted {
            if let spec::Kind::Revoke { compromise: Some(since) } = e.kind {
                let k = e.subject[0];
                for t in [since, since + 1] {
                    for p in [e.index, e.index + 1, 0] {
                        checks.push((k, t, p));
                    }
                }
            }
        }
        let got: Vec<usize> = checks
            .iter()
            .enumerate()
            .filter(|(_, (k, t, p))| model.is_flagged(&key(*k), *t, *p))
            .map(|(i, _)| i)
            .collect();
        let want: Vec<usize> = checks
            .iter()
            .enumerate()
            .filter(|(_, (k, t, p))| spec::flagged(&accepted, &spec_key(*k), *t, *p))
            .map(|(i, _)| i)
            .collect();
        prop_assert_eq!(got, want, "checks {:?}", checks);
    }
}
