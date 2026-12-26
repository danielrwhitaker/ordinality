use pqvcs_kernel::crypto::{KeyId, Profile, PublicKey};

use pqvcs_kernel::encoding::Canonical;

use pqvcs_kernel::error::{DecodeError, KernelError, SigError};

use pqvcs_kernel::hash::HashAlgorithm;

use pqvcs_kernel::identity::{KeyState, KeyStateModel, RecoveryPolicy};
use pqvcs_kernel::log::{KeyResolver, ServerEnvelope, StoredEntry};

use pqvcs_kernel::merkle::MerkleTree;

use pqvcs_kernel::record::{DelegationRecord, LocalOperationRecord, SignedRecord};
use pqvcs_kernel::verify::{
    BorrowedLocalOp, FlagReason, LogVerificationReport, Verifier, VerifyFailure,
};
use std::sync::Arc;

use pqvcs_kernel::clock::{Clock, FixedClock};

use pqvcs_kernel::crypto::{KeyPair, Signature};

use pqvcs_kernel::error::DelegationError;

use pqvcs_kernel::identity::MAX_DELEGATION_MS;

use pqvcs_kernel::log::{ActionLog, LogConfig, LogKind, LogStorage, MemoryLogStorage};

use pqvcs_kernel::record::{
    ActionRecord, ActionScope, ActionType, ApproverRole, DelegationScope, IdentityChange, Signable,
};

const P: Profile = Profile::Default;

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

const T0: u64 = 1_000_000;

fn key() -> KeyPair {
    KeyPair::generate(P).unwrap()
}

fn signed<T: Signable>(rec: &T, k: &KeyPair) -> SignedRecord<T> {
    SignedRecord::sign(rec, k, P).unwrap()
}

fn verifier() -> Verifier {
    Verifier::new(P, ALG)
}

fn clock() -> (Arc<FixedClock>, Box<dyn Clock>) {
    let c = Arc::new(FixedClock::new(T0));
    (c.clone(), Box::new(c))
}

fn open(kind: LogKind) -> (ActionLog<MemoryLogStorage>, Arc<FixedClock>) {
    let (c, boxed) = clock();
    let config = LogConfig {
        log_id: b"log".to_vec(),
        kind,
        profile: P,
        alg: ALG,
    };
    (
        ActionLog::open(MemoryLogStorage::new(), config, boxed).unwrap(),
        c,
    )
}

use pqvcs_kernel_test_support::unit_test_helpers::{approval, identity_rec};

fn entries<S: LogStorage>(log: &ActionLog<S>) -> Vec<StoredEntry> {
    (0..log.len()).map(|i| log.get(i).unwrap()).collect()
}

fn action(actor: KeyId, delegation: Option<Vec<u8>>, path: &[u8], t: u64) -> ActionRecord {
    ActionRecord {
        action_type: ActionType::Land,
        actor,
        // An agent acts for the delegation's workload (Requirement 11.18).
        device: if delegation.is_some() {
            b"ci".to_vec()
        } else {
            b"laptop".to_vec()
        },
        agent_run: delegation.as_ref().map(|_| b"run".to_vec()),
        delegation,
        scope: ActionScope {
            repository: b"acme/widgets".to_vec(),
            paths: vec![path.to_vec()],
        },
        base: None,
        inputs: vec![],
        outputs: vec![],
        intent: None,
        client_time: t,
    }
}

fn delegation(delegator: &KeyPair, agent: &KeyPair, length: u64) -> DelegationRecord {
    DelegationRecord {
        delegator: delegator.key_id(),
        agent_public_key: agent.public().clone(),
        workload: b"ci".to_vec(),
        agent_run: b"run".to_vec(),
        scopes: vec![DelegationScope {
            repository: b"acme/widgets".to_vec(),
            patterns: vec![b"src/**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: T0,
        expiry: T0 + length,
    }
}

fn chained(items: &[(Vec<u8>, Signature, u64, u64)]) -> Vec<StoredEntry> {
    let mut prev = ALG.zero();
    let mut out = Vec::new();
    for (i, (payload, signature, server_time, identity_position)) in items.iter().enumerate() {
        let env = ServerEnvelope {
            index: i as u64,
            prev_entry_hash: prev,
            entry_id: ALG.digest(payload),
            sig_hash: ALG.digest(signature.bytes()),
            server_time: *server_time,
            identity_position: *identity_position,
            merge_record: None,
        }
        .encode()
        .unwrap();
        prev = ALG.digest(&env);
        out.push(StoredEntry {
            envelope: env,
            payload: payload.clone(),
            signature: signature.clone(),
        });
    }
    out
}

fn item<T>(s: &SignedRecord<T>, t: u64, position: u64) -> (Vec<u8>, Signature, u64, u64) {
    (s.payload.clone(), s.signature.clone(), t, position)
}

fn items(entries: &[StoredEntry]) -> Vec<(Vec<u8>, Signature, u64, u64)> {
    entries
        .iter()
        .map(|e| {
            let env = ServerEnvelope::decode(&e.envelope).unwrap();
            (
                e.payload.clone(),
                e.signature.clone(),
                env.server_time,
                env.identity_position,
            )
        })
        .collect()
}

struct World {
    identity: ActionLog<MemoryLogStorage>,
    policy: RecoveryPolicy,
    alice: KeyPair,
    admins: [KeyPair; 2],
    /// The identity log's clock.
    clock: Arc<FixedClock>,
}

fn world() -> World {
    let admins = [key(), key()];
    let policy = RecoveryPolicy::new(
        &[admins[0].public().clone(), admins[1].public().clone()],
        2,
        false,
    )
    .unwrap();
    let (mut identity, clock) = open(LogKind::Identity {
        policy: policy.clone(),
    });
    let alice = key();
    let enroll = identity_rec(
        b"alice",
        &alice,
        IdentityChange::FirstDeviceEnrollment {
            public_key: alice.public().clone(),
        },
    );
    let s = signed(&enroll, &alice);
    identity
        .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
        .unwrap();
    World {
        identity,
        policy,
        alice,
        admins,
        clock,
    }
}

impl World {
    fn append<T>(&mut self, s: &SignedRecord<T>) -> ServerEnvelope {
        self.identity
            .append(&s.payload, &s.signature, &KeyStateModel::new(), 0)
            .unwrap()
    }

    fn model(&self) -> &KeyStateModel {
        self.identity.key_state_model().unwrap()
    }
}

fn failure(report: &LogVerificationReport) -> (u64, &VerifyFailure) {
    let (i, f) = report.first_failure.as_ref().expect("a failure");
    (*i, f)
}

fn under_delegation(
    delegated_at: u64,
    agent_enrolled: bool,
) -> (LogVerificationReport, KeyId, KeyId) {
    let mut w = world();
    let agent = key();
    if agent_enrolled {
        let enroll = identity_rec(
            b"bob",
            &agent,
            IdentityChange::FirstDeviceEnrollment {
                public_key: agent.public().clone(),
            },
        );
        w.append(&signed(&enroll, &agent));
    }
    let pos = w.identity.len();
    let (mut repo, c) = open(LogKind::Repo);
    c.set(delegated_at);
    let d = signed(&delegation(&w.alice, &agent, 1_000), &w.alice);
    let did = repo
        .append(&d.payload, &d.signature, w.model(), pos)
        .unwrap()
        .entry_id;
    for (i, t) in [70, 80, 90].into_iter().enumerate() {
        c.set(T0 + t);
        let path = format!("src/{i}");
        let a = signed(
            &action(agent.key_id(), Some(did.clone()), path.as_bytes(), i as u64),
            &agent,
        );
        repo.append(&a.payload, &a.signature, w.model(), pos)
            .unwrap();
    }
    let revoke = |k: &KeyPair, account: &[u8]| {
        identity_rec(
            account,
            k,
            IdentityChange::Revocation {
                suspected_compromise: Some(T0 + 50),
            },
        )
    };
    w.append(&signed(&revoke(&w.alice, b"alice"), &w.alice));
    if agent_enrolled {
        w.append(&signed(&revoke(&agent, b"bob"), &agent));
    }
    let (id_report, model) = verifier().verify_identity_log(entries(&w.identity), &w.policy, None);
    assert!(id_report.passed(), "{id_report:?}");
    let report = verifier().verify_full_log(entries(&repo), &model, &model, None);
    assert!(report.passed(), "{report:?}");
    (report, w.alice.key_id(), agent.key_id())
}

fn corrupt_sig(sig: &Signature) -> Signature {
    let mut bytes = sig.bytes().to_vec();
    bytes[3] ^= 1;
    Signature::new(sig.alg(), bytes)
}

mod batch_tests;
mod parallel_tests;
mod part_1;
mod part_2;
