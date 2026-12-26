// Feature: m4-server-core, Property AT-09/AT-15: independent floor custody,
// exact-prefix replay, store-before-sign crash recovery and fork halt.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::rc::Rc;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, SignedHeader};
use pqvcs_server_foundation::storage::{
    BoundedStorageFs, FenceToken, StorageBounds, StorageFs, StoragePath,
};
use pqvcs_server_ops::group_boundary::StorageRole;
use pqvcs_server_proofs::floor_custody::{
    deny_entry_digest, deny_entry_digest_into, validate_exact_prefix, verify_signed_floor,
    verify_signed_floor_read, FloorCustodian, FloorCustodyError, FloorOperatorPin, FloorQuorum,
    FloorRecovery, FloorRecoveryInput, FloorRecoveryOutcome, FloorStorageFs,
    MAX_FLOOR_CHAIN_ENTRIES,
};
use pqvcs_server_proofs::intake_fence::{
    DenyEntry, DenyPackage, FloorChallenge, FloorReadResponse, FloorStatement, Signed,
};
use pqvcs_server_proofs::intake_fence::{FLOOR_CONTEXT, FLOOR_READ_CONTEXT};
use pqvcs_server_sim::{SimFs, SimStorageFs};

#[derive(Clone)]
struct SharedStorage {
    inner: Rc<RefCell<SimStorageFs>>,
    read_calls: Rc<Cell<usize>>,
    metadata_calls: Rc<Cell<usize>>,
    read_limit: Option<usize>,
}

impl SharedStorage {
    fn new() -> Self {
        Self {
            inner: Rc::new(RefCell::new(SimStorageFs::new())),
            read_calls: Rc::new(Cell::new(0)),
            metadata_calls: Rc::new(Cell::new(0)),
            read_limit: None,
        }
    }

    fn limited_reads(&self, limit: usize) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
            read_calls: Rc::clone(&self.read_calls),
            metadata_calls: Rc::clone(&self.metadata_calls),
            read_limit: Some(limit),
        }
    }
}

impl StorageFs for SharedStorage {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.read_calls.set(self.read_calls.get().saturating_add(1));
        let mut storage = self.inner.borrow_mut();
        if let Some(limit) = self.read_limit {
            let limit = buf.len().min(limit);
            storage.read_at(path, offset, &mut buf[..limit])
        } else {
            storage.read_at(path, offset, buf)
        }
    }

    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        self.inner.borrow_mut().stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().create_exclusive(path, bytes)
    }

    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(publish => self.inner.borrow_mut());

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.borrow_mut().sync_dir(path)
    }
}

impl FloorStorageFs for SharedStorage {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.metadata_calls
            .set(self.metadata_calls.get().saturating_add(1));
        self.inner
            .borrow()
            .metadata(path)
            .ok_or(StorageFailure::NotFound)
    }
}

struct FailOneSync {
    inner: SimFs,
    fail_on_sync: u64,
    syncs: u64,
}

impl FailOneSync {
    fn new(inner: SimFs, fail_on_sync: u64) -> Self {
        Self {
            inner,
            fail_on_sync,
            syncs: 0,
        }
    }
}

impl StorageFs for FailOneSync {
    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(read_at => self.inner);

    fn stat(
        &mut self,
        path: &StoragePath,
    ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(publish => self.inner);

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.syncs = self.syncs.saturating_add(1);
        if self.syncs == self.fail_on_sync {
            return Err(StorageFailure::Busy);
        }
        self.inner.sync_dir(path)
    }
}

impl FloorStorageFs for FailOneSync {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.inner.object_metadata(path)
    }
}

use pqvcs_server_sim_test_support::encoding::{native_digest, AwsLcNativeDigest};
use pqvcs_server_sim_test_support::operations::floor_operator as operator;

fn signature(payload: &[u8]) -> Vec<u8> {
    let digest = native_digest(b"sha384", payload).expect("sha384 test digest");
    [b"sim-floor-signature".as_slice(), digest.as_slice()].concat()
}

fn verify(payload: &[u8], _algorithm: &[u8], signature_bytes: &[u8]) -> bool {
    signature_bytes == signature(payload)
}

fn default_operator(number: u8) -> FloorOperatorPin {
    FloorOperatorPin {
        operator: [number; 16],
        profile: Profile::Default,
        algorithm: b"id-MLDSA87-ECDSA-P384-SHA512".to_vec(),
        key_ids: vec![[number; 48], [number.wrapping_add(16); 48]],
    }
}

fn operators() -> Vec<FloorOperatorPin> {
    vec![operator(1), operator(2), operator(3), operator(4)]
}

fn quorum() -> FloorQuorum {
    FloorQuorum {
        domain: [9; 16],
        native_hash: HashAlg::Sha384,
        storage_role: StorageRole::A,
        f: 1,
        q: 3,
        operators: operators(),
        profiles: ProfileSet::singleton(Profile::Strict),
    }
}

fn default_quorum() -> FloorQuorum {
    FloorQuorum {
        operators: vec![
            default_operator(1),
            default_operator(2),
            default_operator(3),
            default_operator(4),
        ],
        profiles: ProfileSet::singleton(Profile::Default),
        ..quorum()
    }
}

fn package(number: u8) -> DenyPackage {
    DenyPackage {
        role: 1,
        signer: [number; 48],
        algorithm: b"ML-DSA-87".to_vec(),
        signature: vec![0x50, number],
    }
}

fn base_entry(fence: u64, prev_hash: Vec<u8>, marker: u8) -> DenyEntry {
    let count = fence.saturating_add(1);
    DenyEntry {
        domain: [9; 16],
        fence,
        prev_hash,
        old_count: count,
        old_end: 16u64.saturating_add(count.saturating_mul(8)),
        old_root: vec![marker.saturating_add(1); 48],
        account: [0xa0u8.saturating_add(marker); 16],
        issuer: [0xc0u8.saturating_add(marker); 16],
        target: [0xb0u8.saturating_add(marker); 16],
        expected: 0,
        installed: 1,
        stop_payload: vec![0x53, marker],
        packages: vec![package(marker)],
    }
}

fn chain(len: usize) -> Vec<DenyEntry> {
    let mut entries = Vec::with_capacity(len);
    let mut encode_buf = Vec::with_capacity(256);
    for index in 0..len {
        let fence = index as u64;
        let prev_hash = entries
            .last()
            .map(|entry| {
                deny_entry_digest_into(&AwsLcNativeDigest, HashAlg::Sha384, entry, &mut encode_buf)
                    .expect("digest")
            })
            .unwrap_or_default();
        entries.push(base_entry(fence, prev_hash, index as u8));
    }
    entries
}

fn header(pin: &FloorOperatorPin, read: bool) -> SignedHeader {
    SignedHeader {
        profile: pin.profile,
        algorithm: pin.algorithm.clone(),
        key_ids: pin.key_ids.clone(),
        profile_offset: if read {
            FLOOR_READ_CONTEXT.len() + 4
        } else {
            FLOOR_CONTEXT.len() + 4
        },
    }
}

fn statement(
    pin: &FloorOperatorPin,
    quorum: &FloorQuorum,
    entry: &DenyEntry,
    read: bool,
) -> FloorStatement {
    FloorStatement {
        header: header(pin, read),
        operator: pin.operator,
        domain: quorum.domain,
        fence: entry.fence,
        deny_hash: deny_entry_digest(&native_digest, quorum.native_hash, entry).expect("digest"),
        old_count: entry.old_count,
        old_end: entry.old_end,
        old_root: entry.old_root.clone(),
    }
}

fn signed_statement(statement: &FloorStatement) -> Signed<FloorStatement> {
    let sig = signature(&statement.encode().expect("statement bytes"));
    FloorStatement::decode_signed(&statement.encode_signed(&sig).expect("signed statement"))
        .expect("decode signed statement")
}

fn signed_read(
    pin: &FloorOperatorPin,
    quorum: &FloorQuorum,
    entry: &DenyEntry,
    nonce: [u8; 16],
) -> Signed<FloorReadResponse> {
    let response = FloorReadResponse {
        floor: statement(pin, quorum, entry, true),
        empty: false,
        nonce,
    };
    let sig = signature(&response.encode().expect("read bytes"));
    FloorReadResponse::decode_signed(&response.encode_signed(&sig).expect("signed read"))
        .expect("decode signed read")
}

fn signed_read_response(response: &FloorReadResponse) -> Signed<FloorReadResponse> {
    let sig = signature(&response.encode().expect("read bytes"));
    FloorReadResponse::decode_signed(&response.encode_signed(&sig).expect("signed read"))
        .expect("decode signed read")
}

fn read_nonce(byte: u8) -> [u8; 16] {
    std::array::from_fn(|index| byte.wrapping_add(index as u8))
}

fn challenge(byte: u8) -> FloorChallenge {
    FloorChallenge {
        nonce: read_nonce(byte),
        expires_ms: 1_000,
    }
}

fn op_id(number: u8) -> [u8; 16] {
    [number; 16]
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("write hex");
    }
    out
}

fn statement_path(operator: &[u8; 16], domain: &[u8; 16], fence: u64) -> StoragePath {
    StoragePath::parse(
        format!(
            "floor-custody/{}/{}/statements/{fence:016x}",
            hex16(operator),
            hex16(domain)
        )
        .as_bytes(),
    )
    .expect("valid floor statement path")
}

fn head_path(operator: &[u8; 16], domain: &[u8; 16]) -> StoragePath {
    StoragePath::parse(
        format!(
            "floor-custody/{}/{}/head.bin",
            hex16(operator),
            hex16(domain)
        )
        .as_bytes(),
    )
    .expect("valid floor head path")
}

#[test]
fn at09_positive_custodian_stores_exact_extension_before_signature_and_reopens() {
    let q = quorum();
    let entries = chain(2);
    let mut custodian = FloorCustodian::open(
        SimStorageFs::new(),
        q.clone(),
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("open empty custodian");

    let prepared = custodian
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("prepare first extension");
    assert_eq!(custodian.current_fence(), Some(0));
    let pending = custodian
        .resume_extension(&native_digest)
        .expect("resume query")
        .expect("unsigned head is pending");
    assert_eq!(pending, prepared, "durable head must resume byte-exactly");

    let bad_completion = custodian.complete_extension(
        &prepared,
        b"not the deterministic signature",
        &native_digest,
        &verify,
    );
    assert_eq!(
        bad_completion.unwrap_err(),
        FloorCustodyError::InvalidSignature
    );
    assert!(
        custodian
            .resume_extension(&native_digest)
            .expect("resume after bad signature")
            .is_some(),
        "an invalid signature must not complete or rewrite the durable head"
    );

    let completed = custodian
        .complete_extension(
            &prepared,
            &signature(&prepared.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete exact extension");
    assert_eq!(completed.signed.payload, prepared.statement);
    assert!(custodian
        .resume_extension(&native_digest)
        .expect("completed resume")
        .is_none());
    assert_eq!(
        custodian
            .prepare_extension(entries[0].clone(), &native_digest)
            .unwrap_err(),
        FloorCustodyError::AlreadyInstalled { fence: 0 }
    );

    let mut conflicting = entries[0].clone();
    conflicting.account = [0xee; 16];
    assert!(matches!(
        custodian
            .prepare_extension(conflicting, &native_digest)
            .unwrap_err(),
        FloorCustodyError::ChainConflict { fence: 0 }
    ));

    let storage = custodian.into_storage();
    let mut reopened = FloorCustodian::open(storage, q.clone(), op_id(1), &native_digest, &verify)
        .expect("reopen exact durable prefix");
    assert_eq!(reopened.chain(), &entries[..1]);
    let second = reopened
        .prepare_extension(entries[1].clone(), &native_digest)
        .expect("prepare compare-and-advance successor");
    reopened
        .complete_extension(
            &second,
            &signature(&second.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete successor");
    assert_eq!(reopened.current_fence(), Some(1));
    assert_eq!(reopened.chain(), entries.as_slice());

    let nonce = read_nonce(4);
    let read = reopened.prepare_read(nonce).expect("fresh read payload");
    assert_eq!(read.floor.fence, 1);
    let read_signature = signature(&read.encode().expect("read bytes"));
    let signed = FloorReadResponse::decode_signed(
        &read.encode_signed(&read_signature).expect("signed read"),
    )
    .expect("decode custodian read");
    verify_signed_floor_read(
        &signed,
        reopened.chain(),
        &q,
        &challenge(4),
        10,
        &native_digest,
        &verify,
    )
    .expect("custodian read is fresh, signed and chain-bound");
}

#[test]
fn at09_positive_pipelined_extensions_complete_in_exact_prefix_order() {
    let q = quorum();
    let entries = chain(2);
    let mut custodian =
        FloorCustodian::open(SimStorageFs::new(), q, op_id(1), &native_digest, &verify)
            .expect("open empty custodian");
    let first = custodian
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("prepare first");
    let second = custodian
        .prepare_extension(entries[1].clone(), &native_digest)
        .expect("prepare exact successor before first signature");

    assert!(matches!(
        custodian
            .complete_extension(
                &second,
                &signature(&second.statement.encode().expect("statement bytes")),
                &native_digest,
                &verify,
            )
            .unwrap_err(),
        FloorCustodyError::IncompleteChain { fence: 0 }
    ));
    assert!(
        custodian
            .resume_extension(&native_digest)
            .expect("refusal leaves pending scan available")
            .is_some(),
        "out-of-order completion refusal must not alter durable state"
    );

    let pending = custodian
        .resume_extension(&native_digest)
        .expect("scan pending")
        .expect("first generation remains unsigned");
    assert_eq!(pending, first);
    custodian
        .complete_extension(
            &first,
            &signature(&first.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete first after successor was prepared");
    let pending = custodian
        .resume_extension(&native_digest)
        .expect("rescan pending")
        .expect("successor remains unsigned");
    assert_eq!(pending, second);
    custodian
        .complete_extension(
            &second,
            &signature(&second.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete successor");
    assert!(custodian
        .resume_extension(&native_digest)
        .expect("all complete")
        .is_none());
    assert_eq!(custodian.chain(), entries.as_slice());
}

#[test]
fn at09_mutant_every_prepare_crash_point_reopens_or_completes_exact_prefix() {
    let q = quorum();
    let entries = chain(1);
    let entry = entries[0].clone();
    let seed = SimFs::new();
    let runs = seed
        .enumerate_distinct_crashes(|fs| {
            let mut custodian =
                FloorCustodian::open(fs, q.clone(), op_id(1), &native_digest, &verify)
                    .expect("open in deterministic crash operation");
            custodian
                .prepare_extension(entry.clone(), &native_digest)
                .expect("prepare in deterministic crash operation");
        })
        .expect("enumerate custody crash points");
    assert!(
        runs.len() >= 2,
        "prepare must expose distinct pre-commit and post-commit durable states"
    );

    let mut saw_pre_commit = false;
    let mut saw_post_commit = false;
    for run in runs {
        let mut reopened = FloorCustodian::open(
            run.fs().clone(),
            q.clone(),
            op_id(1),
            &native_digest,
            &verify,
        )
        .unwrap_or_else(|error| panic!("reopen at {:?}: {error}", run.plan()));
        let prepared = if reopened.current_fence().is_none() {
            saw_pre_commit = true;
            reopened
                .prepare_extension(entries[0].clone(), &native_digest)
                .unwrap_or_else(|error| panic!("exact retry at {:?}: {error}", run.plan()))
        } else {
            saw_post_commit = true;
            assert_eq!(reopened.current_fence(), Some(0));
            reopened
                .resume_extension(&native_digest)
                .unwrap_or_else(|error| panic!("resume at {:?}: {error}", run.plan()))
                .expect("advanced head without signed statement is resumable")
        };
        assert_eq!(prepared.entry, entries[0]);
        reopened
            .complete_extension(
                &prepared,
                &signature(&prepared.statement.encode().expect("statement bytes")),
                &native_digest,
                &verify,
            )
            .unwrap_or_else(|error| panic!("complete at {:?}: {error}", run.plan()));
        assert_eq!(reopened.chain(), entries.as_slice());
    }
    assert!(
        saw_pre_commit && saw_post_commit,
        "distinct crash matrix must cover both pre-commit and post-commit states"
    );
}

#[test]
fn at15_positive_partial_quorum_replay_completes_greatest_exact_prefix() {
    let q = quorum();
    let entries = chain(3);
    let nonce = read_nonce(7);
    let local = signed_statement(&statement(&operator(1), &q, &entries[2], false));
    let reads = vec![
        signed_read(&operator(1), &q, &entries[2], nonce),
        signed_read(&operator(2), &q, &entries[1], nonce),
        signed_read(&operator(3), &q, &entries[1], nonce),
    ];
    let input = FloorRecoveryInput {
        challenge: challenge(7),
        now_ms: 10,
        reads,
        local_statements: vec![local],
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q.clone()).expect("recovery planner");
    let outcome = recovery
        .recover(input.clone(), &native_digest, &verify)
        .expect("partial quorum recovery");
    let FloorRecoveryOutcome::Complete(plan) = outcome else {
        panic!("partly advanced floor must require completion: {outcome:?}");
    };
    assert_eq!(plan.fence, 2);
    assert_eq!(plan.entries, entries);
    assert_eq!(plan.signed_operators, BTreeSet::from([op_id(1)]));
    assert_eq!(
        plan.completion_operators,
        BTreeSet::from([op_id(2), op_id(3)]),
        "fresh lower-head reads are exactly the operators that can advance"
    );

    // Operator 1 is already credited from the verified partial write; only
    // the two lower-head operators need fresh extension signatures.
    let completed_statements = [operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[2], false)))
        .collect::<Vec<_>>();
    let opened = recovery
        .finish_completion(&plan, &completed_statements, &native_digest, &verify)
        .expect("completed exact quorum floor");
    assert_eq!(opened.fence, 2);
    assert_eq!(opened.entries, entries);
    assert_eq!(
        opened.operators,
        BTreeSet::from([op_id(1), op_id(2), op_id(3)])
    );

    assert_eq!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::NonceReuse,
        "the restart read nonce is single-use even after a successful poll"
    );
}

#[test]
fn at15_positive_completed_quorum_opens_exact_tip_floor() {
    let q = quorum();
    let entries = chain(3);
    let nonce = read_nonce(8);
    let local_statements = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[2], false)))
        .collect();
    let reads = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_read(pin, &q, &entries[2], nonce))
        .collect();
    let input = FloorRecoveryInput {
        challenge: challenge(8),
        now_ms: 20,
        reads,
        local_statements,
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let outcome = recovery
        .recover(input, &native_digest, &verify)
        .expect("quorum recovery");
    let FloorRecoveryOutcome::Open(floor) = outcome else {
        panic!("quorum must open: {outcome:?}");
    };
    assert_eq!(floor.fence, 2);
    assert_eq!(floor.entries, entries);
    assert_eq!(
        floor.operators,
        BTreeSet::from([op_id(1), op_id(2), op_id(3)])
    );
}

#[test]
fn at15_positive_greater_partly_advanced_floor_wins_even_at_unchanged_hwm() {
    let q = quorum();
    let mut entries = chain(2);
    entries[1].old_count = entries[0].old_count;
    entries[1].old_end = entries[0].old_end;
    entries[1].old_root = entries[0].old_root.clone();
    let nonce = read_nonce(12);
    let mut local_statements = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[0], false)))
        .collect::<Vec<_>>();
    local_statements.push(signed_statement(&statement(
        &operator(1),
        &q,
        &entries[1],
        false,
    )));
    let reads = vec![
        signed_read(&operator(1), &q, &entries[1], nonce),
        signed_read(&operator(2), &q, &entries[0], nonce),
        signed_read(&operator(3), &q, &entries[0], nonce),
    ];
    let input = FloorRecoveryInput {
        challenge: challenge(12),
        now_ms: 10,
        reads,
        local_statements,
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let outcome = recovery
        .recover(input, &native_digest, &verify)
        .expect("recovery with equal-HWM partial floor");
    let FloorRecoveryOutcome::Complete(plan) = outcome else {
        panic!("must not reopen lesser fence at unchanged HWM: {outcome:?}");
    };
    assert_eq!(plan.fence, 1);
    assert_eq!(plan.entries, entries);
}

#[test]
fn at15_positive_fresh_reads_can_complete_previously_unsigned_exact_tip() {
    let q = quorum();
    let entries = chain(1);
    let nonce = read_nonce(14);
    let reads = vec![
        signed_read(&operator(1), &q, &entries[0], nonce),
        signed_read(&operator(2), &q, &entries[0], nonce),
        signed_read(&operator(3), &q, &entries[0], nonce),
    ];
    let input = FloorRecoveryInput {
        challenge: challenge(14),
        now_ms: 10,
        reads,
        local_statements: vec![],
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let outcome = recovery
        .recover(input, &native_digest, &verify)
        .expect("read-only partial recovery");
    let FloorRecoveryOutcome::Complete(plan) = outcome else {
        panic!("read evidence is not an extension receipt: {outcome:?}");
    };
    assert!(plan.signed_operators.is_empty());
    assert_eq!(
        plan.completion_operators,
        BTreeSet::from([op_id(1), op_id(2), op_id(3)])
    );
    let statements = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &quorum(), &entries[0], false)))
        .collect::<Vec<_>>();
    let opened = recovery
        .finish_completion(&plan, &statements, &native_digest, &verify)
        .expect("freshly signed extension quorum");
    assert_eq!(opened.fence, 0);
    assert_eq!(opened.entries, entries);
}

#[test]
fn at15_mutant_unavailable_read_quorum_closes_recovery() {
    let q = quorum();
    let entries = chain(1);
    let nonce = read_nonce(13);
    let input = FloorRecoveryInput {
        challenge: challenge(13),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &entries[0], nonce),
            signed_read(&operator(2), &q, &entries[0], nonce),
        ],
        local_statements: vec![],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    assert_eq!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::QuorumUnavailable
    );
}

#[test]
fn at15_mutant_floor_key_reuse_or_wrong_quorum_shape_is_refused() {
    let mut reused = quorum();
    reused.operators[1].key_ids = reused.operators[0].key_ids.clone();
    assert_eq!(
        reused.check().unwrap_err(),
        FloorCustodyError::MalformedInput("floor key reuse")
    );

    let mut non_intersecting = quorum();
    non_intersecting.q = 2;
    assert_eq!(
        non_intersecting.check().unwrap_err(),
        FloorCustodyError::MalformedInput("non-intersecting quorum")
    );
}

#[test]
fn at15_mutant_conflicting_signed_same_generation_floor_is_fork_halt() {
    let q = quorum();
    let entries = chain(2);
    let good = statement(&operator(1), &q, &entries[1], false);
    let mut conflict = statement(&operator(2), &q, &entries[1], false);
    conflict.old_count = conflict.old_count.saturating_add(1);
    let input = FloorRecoveryInput {
        challenge: challenge(9),
        now_ms: 10,
        reads: vec![],
        local_statements: vec![signed_statement(&good), signed_statement(&conflict)],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    assert!(matches!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::ForkHalt {
            fence: 1,
            first_operator,
            second_operator,
        } if first_operator == op_id(1) && second_operator == op_id(2)
    ));
}

#[test]
fn at15_mutant_all_lower_fresh_reads_do_not_confirm_extension_quorum() {
    let q = quorum();
    let entries = chain(2);
    let nonce = read_nonce(15);
    let local_statements = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[1], false)))
        .collect();
    let reads = vec![
        signed_read(&operator(1), &q, &entries[0], nonce),
        signed_read(&operator(2), &q, &entries[0], nonce),
        signed_read(&operator(3), &q, &entries[0], nonce),
    ];
    let input = FloorRecoveryInput {
        challenge: challenge(15),
        now_ms: 10,
        reads,
        local_statements,
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    assert_eq!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::QuorumUnavailable,
        "an intersecting fresh read at the recovered floor is mandatory"
    );
}

#[test]
fn at15_mutant_missing_exact_entry_or_stale_read_closes_recovery() {
    let q = quorum();
    let entries = chain(2);
    let nonce = read_nonce(10);
    let read_at_tip = signed_read(&operator(1), &q, &entries[1], nonce);
    let mut recovery = FloorRecovery::new(q.clone()).expect("planner");
    let missing = FloorRecoveryInput {
        challenge: challenge(10),
        now_ms: 10,
        reads: vec![
            read_at_tip,
            signed_read(&operator(2), &q, &entries[0], nonce),
            signed_read(&operator(3), &q, &entries[0], nonce),
        ],
        local_statements: vec![],
        entries: entries[..1].to_vec(),
    };
    assert!(matches!(
        recovery
            .recover(missing, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::MissingEntry { fence: 1 }
            | FloorCustodyError::IncompleteChain { fence: 1 }
    ));

    let mut recovery = FloorRecovery::new(q).expect("planner");
    let stale = FloorRecoveryInput {
        challenge: challenge(11),
        now_ms: 1_000,
        reads: vec![
            signed_read(&operator(1), &quorum(), &entries[0], read_nonce(11)),
            signed_read(&operator(2), &quorum(), &entries[0], read_nonce(11)),
            signed_read(&operator(3), &quorum(), &entries[0], read_nonce(11)),
        ],
        local_statements: vec![],
        entries,
    };
    assert!(
        recovery.recover(stale, &native_digest, &verify).is_err(),
        "a nonce is stale at its expiry, never silently fresh"
    );
}

#[test]
fn at09_mutant_partial_storage_reads_reopen_exact_durable_prefix() {
    let q = quorum();
    let entries = chain(1);
    let storage = SharedStorage::new();
    let mut custodian = FloorCustodian::open(
        storage.clone(),
        q.clone(),
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("open empty shared custodian");
    let prepared = custodian
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("prepare extension");
    custodian
        .complete_extension(
            &prepared,
            &signature(&prepared.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete extension");

    let reopened = FloorCustodian::open(
        storage.limited_reads(1),
        q,
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("partial reads must not truncate durable objects");
    assert_eq!(reopened.chain(), entries.as_slice());
}

#[test]
fn at09_mutant_stale_cached_head_cannot_answer_fresh_read() {
    let q = quorum();
    let entries = chain(2);
    let storage = SharedStorage::new();
    let mut advancing = FloorCustodian::open(
        storage.clone(),
        q.clone(),
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("open advancing custodian");
    let first = advancing
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("prepare first");
    advancing
        .complete_extension(
            &first,
            &signature(&first.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete first");
    let stale = FloorCustodian::open(storage, q.clone(), op_id(1), &native_digest, &verify)
        .expect("open second custodian before external advancement");
    assert!(stale.prepare_read(read_nonce(30)).is_ok());

    advancing
        .prepare_extension(entries[1].clone(), &native_digest)
        .expect("advance the shared head externally");
    assert!(matches!(
        stale.prepare_read(read_nonce(31)).unwrap_err(),
        FloorCustodyError::ChainConflict { fence: 0 }
    ));
}

#[test]
fn at09_mutant_conflicting_completion_reports_actual_fork_operators() {
    let q = quorum();
    let entries = chain(1);
    let mut storage = SharedStorage::new();
    let mut custodian = FloorCustodian::open(
        storage.clone(),
        q.clone(),
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("open custodian");
    let prepared = custodian
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("prepare extension");
    let conflict = statement(&operator(2), &q, &entries[0], false);
    let conflict_signature = signature(&conflict.encode().expect("conflict bytes"));
    storage
        .create_exclusive(
            &statement_path(&op_id(1), &q.domain, entries[0].fence),
            &conflict
                .encode_signed(&conflict_signature)
                .expect("signed conflict"),
        )
        .expect("plant conflicting signed completion");

    assert!(matches!(
        custodian
            .complete_extension(
                &prepared,
                &signature(&prepared.statement.encode().expect("statement bytes")),
                &native_digest,
                &verify,
            )
            .unwrap_err(),
        FloorCustodyError::ForkHalt {
            fence: 0,
            first_operator,
            second_operator,
        } if first_operator == op_id(1) && second_operator == op_id(2)
    ));
}

#[test]
fn at15_mutant_tampered_payload_is_excluded_before_quorum() {
    let q = quorum();
    let entries = chain(1);
    let nonce_value = read_nonce(20);
    let mut tampered = signed_read(&operator(1), &q, &entries[0], nonce_value);
    tampered.payload.nonce = read_nonce(21);
    let input = FloorRecoveryInput {
        challenge: challenge(20),
        now_ms: 10,
        reads: vec![
            tampered,
            signed_read(&operator(2), &q, &entries[0], nonce_value),
            signed_read(&operator(3), &q, &entries[0], nonce_value),
        ],
        local_statements: vec![],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    assert_eq!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::QuorumUnavailable,
        "the tampered response is excluded, leaving only two valid reads"
    );
}

#[test]
fn at15_mutant_unauthenticated_empty_poll_closes_recovery() {
    let input = FloorRecoveryInput {
        challenge: challenge(22),
        now_ms: 10,
        reads: vec![],
        local_statements: vec![],
        entries: vec![],
    };
    let mut recovery = FloorRecovery::new(quorum()).expect("planner");
    assert_eq!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::QuorumUnavailable
    );
}

#[test]
fn at15_mutant_duplicate_reads_verify_and_compare_payloads() {
    let q = quorum();
    let entries = chain(1);
    let nonce_value = read_nonce(23);
    let valid = signed_read(&operator(1), &q, &entries[0], nonce_value);
    let mut invalid_duplicate = valid.clone();
    invalid_duplicate.signature.push(0);
    let input = FloorRecoveryInput {
        challenge: challenge(23),
        now_ms: 10,
        reads: vec![
            valid.clone(),
            invalid_duplicate,
            signed_read(&operator(2), &q, &entries[0], nonce_value),
            signed_read(&operator(3), &q, &entries[0], nonce_value),
        ],
        local_statements: vec![],
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q.clone()).expect("planner");
    assert!(
        matches!(
            recovery
                .recover(input, &native_digest, &verify)
                .expect("an invalid duplicate is excluded before quorum evaluation"),
            FloorRecoveryOutcome::Complete(_)
        ),
        "the valid copy and the two other healthy reads still form a quorum"
    );

    let mut alternate = valid.clone();
    alternate.signature = b"alternate-valid".to_vec();
    let verify_alternate = |payload: &[u8], algorithm: &[u8], signature_bytes: &[u8]| {
        signature_bytes == &b"alternate-valid"[..] || verify(payload, algorithm, signature_bytes)
    };
    let input = FloorRecoveryInput {
        challenge: challenge(23),
        now_ms: 10,
        reads: vec![
            valid.clone(),
            alternate,
            signed_read(&operator(2), &q, &entries[0], nonce_value),
            signed_read(&operator(3), &q, &entries[0], nonce_value),
        ],
        local_statements: vec![],
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q.clone()).expect("planner");
    assert!(matches!(
        recovery
            .recover(input, &native_digest, &verify_alternate)
            .expect("same response with another valid signature is one read"),
        FloorRecoveryOutcome::Complete(_)
    ));

    let mut conflict_floor = statement(&operator(1), &q, &entries[0], true);
    conflict_floor.old_count = conflict_floor.old_count.saturating_add(1);
    let conflict_response = FloorReadResponse {
        floor: conflict_floor,
        empty: false,
        nonce: nonce_value,
    };
    let conflict_signature = signature(&conflict_response.encode().expect("conflict read bytes"));
    let conflicting = FloorReadResponse::decode_signed(
        &conflict_response
            .encode_signed(&conflict_signature)
            .expect("signed conflict read"),
    )
    .expect("decode conflicting read");
    let input = FloorRecoveryInput {
        challenge: challenge(23),
        now_ms: 10,
        reads: vec![
            valid,
            conflicting,
            signed_read(&operator(2), &q, &entries[0], nonce_value),
            signed_read(&operator(3), &q, &entries[0], nonce_value),
        ],
        local_statements: vec![],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    assert!(
        matches!(
            recovery.recover(input, &native_digest, &verify),
            Err(FloorCustodyError::ForkHalt { fence: 0, .. })
        ),
        "an equivocating operator's signed variant still exposes a cross-operator fork"
    );
}

#[test]
fn at15_mutant_unattested_entry_tail_does_not_become_recovery_target() {
    let q = quorum();
    let entries = chain(2);
    let nonce = read_nonce(61);
    let input = FloorRecoveryInput {
        challenge: challenge(61),
        now_ms: 10,
        reads: [operator(1), operator(2), operator(3)]
            .iter()
            .map(|pin| signed_read(pin, &q, &entries[0], nonce))
            .collect(),
        local_statements: vec![],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let FloorRecoveryOutcome::Complete(plan) = recovery
        .recover(input, &native_digest, &verify)
        .expect("recover the greatest attested prefix")
    else {
        panic!("expected completion plan");
    };
    assert_eq!(plan.fence, 0);
    assert_eq!(plan.entries.len(), 1);
}

#[test]
fn at15_positive_empty_custodian_reads_help_complete_evidenced_first_floor() {
    let q = quorum();
    let entries = chain(1);
    let mut advanced = FloorCustodian::open(
        SimStorageFs::new(),
        q.clone(),
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("open first custodian");
    let prepared = advanced
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("partially write fence zero");
    let receipt = advanced
        .complete_extension(
            &prepared,
            &signature(&prepared.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("retain first-floor receipt")
        .signed;
    let nonce = read_nonce(65);
    let mut reads = vec![signed_read_response(
        &advanced.prepare_read(nonce).expect("read first floor"),
    )];
    for number in [2, 3, 4] {
        let empty = FloorCustodian::open(
            SimStorageFs::new(),
            q.clone(),
            op_id(number),
            &native_digest,
            &verify,
        )
        .expect("open empty custodian");
        let empty_read = empty.prepare_read(nonce).expect("authenticated empty read");
        assert!(empty_read.empty);
        reads.push(signed_read_response(&empty_read));
    }
    let input = FloorRecoveryInput {
        challenge: challenge(65),
        now_ms: 10,
        reads,
        local_statements: vec![receipt],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let FloorRecoveryOutcome::Complete(plan) = recovery
        .recover(input, &native_digest, &verify)
        .expect("empty authenticated custodians contribute reachability")
    else {
        panic!("expected a completion plan");
    };
    assert_eq!(plan.fence, 0);
    assert_eq!(plan.signed_operators, BTreeSet::from([op_id(1)]));
    assert_eq!(
        plan.completion_operators,
        BTreeSet::from([op_id(2), op_id(3), op_id(4)])
    );
}

#[test]
fn at15_mutant_failed_higher_poll_invalidates_old_completion_plan() {
    let q = quorum();
    let entries = chain(2);
    let nonce = read_nonce(62);
    let first = FloorRecoveryInput {
        challenge: challenge(62),
        now_ms: 10,
        reads: [operator(1), operator(2), operator(3)]
            .iter()
            .map(|pin| signed_read(pin, &q, &entries[0], nonce))
            .collect(),
        local_statements: vec![],
        entries: entries[..1].to_vec(),
    };
    let mut recovery = FloorRecovery::new(q.clone()).expect("planner");
    let FloorRecoveryOutcome::Complete(old_plan) = recovery
        .recover(first, &native_digest, &verify)
        .expect("initial recovery")
    else {
        panic!("expected initial completion plan");
    };

    let nonce = read_nonce(63);
    let failed_poll = FloorRecoveryInput {
        challenge: challenge(63),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &entries[1], nonce),
            signed_read(&operator(2), &q, &entries[0], nonce),
        ],
        local_statements: vec![],
        entries: entries.clone(),
    };
    assert_eq!(
        recovery
            .recover(failed_poll, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::QuorumUnavailable
    );
    let old_receipts = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[0], false)))
        .collect::<Vec<_>>();
    assert_eq!(
        recovery
            .finish_completion(&old_plan, &old_receipts, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::StaleFloor {
            fence: 0,
            minimum: 1
        }
    );
}

#[test]
fn at15_mutant_new_recovery_session_rejects_transferred_completion_plan() {
    let q = quorum();
    let entries = chain(1);
    let nonce = read_nonce(64);
    let input = FloorRecoveryInput {
        challenge: challenge(64),
        now_ms: 10,
        reads: [operator(1), operator(2), operator(3)]
            .iter()
            .map(|pin| signed_read(pin, &q, &entries[0], nonce))
            .collect(),
        local_statements: vec![],
        entries: entries.clone(),
    };
    let mut issuing = FloorRecovery::new(q.clone()).expect("issuing planner");
    let FloorRecoveryOutcome::Complete(plan) = issuing
        .recover(input, &native_digest, &verify)
        .expect("completion plan")
    else {
        panic!("expected completion plan");
    };
    let receipts = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[0], false)))
        .collect::<Vec<_>>();
    let restarted = FloorRecovery::new(q).expect("new recovery session");
    assert_eq!(
        restarted
            .finish_completion(&plan, &receipts, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::MalformedInput("completion plan not issued by this recovery session")
    );
}

#[test]
fn at15_mutant_fork_identity_is_retained_across_fresh_polls() {
    let q = quorum();
    let branch_a = chain(2);
    let mut branch_b = branch_a.clone();
    branch_b[1] = base_entry(
        1,
        deny_entry_digest(&native_digest, q.native_hash, &branch_b[0]).expect("prefix hash"),
        77,
    );
    let mut recovery = FloorRecovery::new(q.clone()).expect("planner");
    let nonce = read_nonce(66);
    let first = FloorRecoveryInput {
        challenge: challenge(66),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &branch_a[1], nonce),
            signed_read(&operator(2), &q, &branch_a[0], nonce),
            signed_read(&operator(3), &q, &branch_a[0], nonce),
        ],
        local_statements: vec![],
        entries: branch_a,
    };
    assert!(matches!(
        recovery.recover(first, &native_digest, &verify),
        Ok(FloorRecoveryOutcome::Complete(_))
    ));

    let nonce = read_nonce(67);
    let second = FloorRecoveryInput {
        challenge: challenge(67),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &branch_b[0], nonce),
            signed_read(&operator(2), &q, &branch_b[1], nonce),
            signed_read(&operator(3), &q, &branch_b[0], nonce),
        ],
        local_statements: vec![],
        entries: branch_b,
    };
    assert!(matches!(
        recovery.recover(second, &native_digest, &verify),
        Err(FloorCustodyError::ForkHalt { fence: 1, .. })
    ));
}

#[test]
fn at15_mutant_same_operator_conflicting_evidence_is_not_fork() {
    let q = quorum();
    let entries = chain(1);
    let nonce_value = read_nonce(24);
    let mut conflict = statement(&operator(1), &q, &entries[0], false);
    conflict.old_count = conflict.old_count.saturating_add(1);
    let input = FloorRecoveryInput {
        challenge: challenge(24),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &entries[0], nonce_value),
            signed_read(&operator(2), &q, &entries[0], nonce_value),
            signed_read(&operator(3), &q, &entries[0], nonce_value),
        ],
        local_statements: vec![signed_statement(&conflict)],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    assert_eq!(
        recovery
            .recover(input, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::ForkHalt {
            fence: 0,
            first_operator: op_id(1),
            second_operator: op_id(2),
        }
    );
}

#[test]
fn at15_mutant_composite_algorithm_alias_is_not_the_pinned_operator_algorithm() {
    let q = default_quorum();
    let pin = default_operator(1);
    let entries = chain(1);
    let exact = statement(&pin, &q, &entries[0], false);
    let exact_signed = signed_statement(&exact);
    verify_signed_floor(&exact_signed, &entries, &q, &native_digest, &verify)
        .expect("exact pinned composite algorithm is accepted");

    let mut aliased = exact;
    aliased.header.algorithm = b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512".to_vec();
    let aliased_signed = signed_statement(&aliased);
    assert!(
        verify_signed_floor(&aliased_signed, &entries, &q, &native_digest, &verify).is_err(),
        "the other accepted composite algorithm name must not satisfy an exact operator pin"
    );
}

#[test]
fn at09_positive_bounded_storage_small_read_limit_reopens_exact_prefix() {
    let q = quorum();
    let entries = chain(1);
    let bounds = StorageBounds::new(4096, 1_000_000, 1024).expect("test storage bounds");
    let storage = BoundedStorageFs::new(SimStorageFs::new(), bounds);
    let mut custodian = FloorCustodian::open(storage, q.clone(), op_id(1), &native_digest, &verify)
        .expect("open bounded empty custodian");
    let prepared = custodian
        .prepare_extension(entries[0].clone(), &native_digest)
        .expect("prepare in bounded storage");
    custodian
        .complete_extension(
            &prepared,
            &signature(&prepared.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete in bounded storage");

    let reopened = FloorCustodian::open(
        custodian.into_storage(),
        q,
        op_id(1),
        &native_digest,
        &verify,
    )
    .expect("reads are sized down to the storage adapter bound");
    assert_eq!(reopened.chain(), entries.as_slice());
}

#[test]
fn at15_mutant_bounded_metadata_rejects_root_and_long_path_before_backend() {
    let backend = SharedStorage::new();
    let calls = Rc::clone(&backend.metadata_calls);
    let bounds = StorageBounds::new(8, 8, 8).expect("bounds");
    let bounded = BoundedStorageFs::new(backend, bounds);
    assert_eq!(
        bounded.object_metadata(&StoragePath::root()).unwrap_err(),
        StorageFailure::InvalidPath
    );
    let long = StoragePath::parse(b"123456789").expect("valid long path");
    assert_eq!(
        bounded.object_metadata(&long).unwrap_err(),
        StorageFailure::BoundsExceeded
    );
    assert_eq!(
        calls.get(),
        0,
        "rejected paths must not reach backend metadata"
    );
}

#[test]
fn at15_positive_floor_chain_can_advance_beyond_wire_list_limit() {
    let q = quorum();
    let entries = chain(MAX_FLOOR_CHAIN_ENTRIES + 1);
    assert_eq!(
        entries.last().expect("long chain").fence,
        MAX_FLOOR_CHAIN_ENTRIES as u64
    );
    validate_exact_prefix(&entries, &q, &AwsLcNativeDigest).expect("long-lived chain stays valid");
}

#[test]
fn at15_positive_completion_io_does_not_grow_with_prior_floor_history() {
    let q = quorum();
    let entries = chain(33);
    let storage = SharedStorage::new();
    let reads = Rc::clone(&storage.read_calls);
    let mut custodian = FloorCustodian::open(storage, q, op_id(1), &native_digest, &verify)
        .expect("open empty custodian");
    for entry in &entries[..32] {
        let prepared = custodian
            .prepare_extension(entry.clone(), &native_digest)
            .expect("prepare prefix entry");
        custodian
            .complete_extension(
                &prepared,
                &signature(&prepared.statement.encode().expect("statement bytes")),
                &native_digest,
                &verify,
            )
            .expect("complete prefix entry");
    }
    let prepared = custodian
        .prepare_extension(entries[32].clone(), &native_digest)
        .expect("prepare long-chain tip");
    let reads_before_completion = reads.get();
    custodian
        .complete_extension(
            &prepared,
            &signature(&prepared.statement.encode().expect("statement bytes")),
            &native_digest,
            &verify,
        )
        .expect("complete long-chain tip");
    assert_eq!(reads.get(), reads_before_completion);
}

#[test]
fn at15_positive_invalid_faulty_read_is_excluded_when_quorum_remains() {
    let q = quorum();
    let entries = chain(1);
    let nonce = read_nonce(32);
    let mut faulty = signed_read(&operator(4), &q, &entries[0], nonce);
    faulty.signature.push(0);
    let input = FloorRecoveryInput {
        challenge: challenge(32),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &entries[0], nonce),
            signed_read(&operator(2), &q, &entries[0], nonce),
            signed_read(&operator(3), &q, &entries[0], nonce),
            faulty,
        ],
        local_statements: vec![],
        entries,
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let outcome = recovery
        .recover(input, &native_digest, &verify)
        .expect("one bad signature must not block three healthy reads");
    let FloorRecoveryOutcome::Complete(plan) = outcome else {
        panic!("valid reads still require extension receipts: {outcome:?}");
    };
    assert_eq!(
        plan.completion_operators,
        BTreeSet::from([op_id(1), op_id(2), op_id(3)])
    );
}

#[test]
fn at15_mutant_later_floor_advance_invalidates_older_completion_plan() {
    let q = quorum();
    let entries = chain(2);
    let first_nonce = read_nonce(40);
    let first_input = FloorRecoveryInput {
        challenge: challenge(40),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &entries[0], first_nonce),
            signed_read(&operator(2), &q, &entries[0], first_nonce),
            signed_read(&operator(3), &q, &entries[0], first_nonce),
        ],
        local_statements: vec![],
        entries: entries[..1].to_vec(),
    };
    let mut recovery = FloorRecovery::new(q.clone()).expect("planner");
    let first = recovery
        .recover(first_input, &native_digest, &verify)
        .expect("first partial recovery");
    let FloorRecoveryOutcome::Complete(old_plan) = first else {
        panic!("first recovery must produce a completion plan: {first:?}");
    };
    assert_eq!(old_plan.fence, 0);

    let second_nonce = read_nonce(41);
    let local_statements = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[1], false)))
        .collect::<Vec<_>>();
    let second_input = FloorRecoveryInput {
        challenge: challenge(41),
        now_ms: 20,
        reads: vec![
            signed_read(&operator(1), &q, &entries[1], second_nonce),
            signed_read(&operator(2), &q, &entries[1], second_nonce),
            signed_read(&operator(3), &q, &entries[1], second_nonce),
        ],
        local_statements,
        entries: entries.clone(),
    };
    let second = recovery
        .recover(second_input, &native_digest, &verify)
        .expect("later greater floor recovery");
    assert!(matches!(
        second,
        FloorRecoveryOutcome::Open(ref floor) if floor.fence == 1
    ));

    let old_statements = [operator(1), operator(2), operator(3)]
        .iter()
        .map(|pin| signed_statement(&statement(pin, &q, &entries[0], false)))
        .collect::<Vec<_>>();
    assert_eq!(
        recovery
            .finish_completion(&old_plan, &old_statements, &native_digest, &verify)
            .unwrap_err(),
        FloorCustodyError::StaleFloor {
            fence: 0,
            minimum: 1,
        }
    );
}

#[test]
fn at15_mutant_completion_plan_cannot_credit_forged_operator_ids() {
    let q = quorum();
    let entries = chain(1);
    let nonce = read_nonce(42);
    let input = FloorRecoveryInput {
        challenge: challenge(42),
        now_ms: 10,
        reads: vec![
            signed_read(&operator(1), &q, &entries[0], nonce),
            signed_read(&operator(2), &q, &entries[0], nonce),
            signed_read(&operator(3), &q, &entries[0], nonce),
        ],
        local_statements: vec![],
        entries: entries.clone(),
    };
    let mut recovery = FloorRecovery::new(q).expect("planner");
    let outcome = recovery
        .recover(input, &native_digest, &verify)
        .expect("partial recovery");
    let FloorRecoveryOutcome::Complete(plan) = outcome else {
        panic!("expected completion plan: {outcome:?}");
    };
    let mut forged = plan;
    forged.signed_operators = BTreeSet::from([op_id(1), op_id(2), op_id(3)]);
    assert!(
        recovery
            .finish_completion(&forged, &[], &native_digest, &verify)
            .is_err(),
        "operator IDs without verified receipts must not count toward quorum"
    );
}

#[test]
fn at09_mutant_visible_unsynced_head_is_made_durable_before_replay() {
    let q = quorum();
    let entries = chain(1);
    let storage = FailOneSync::new(SimFs::new(), 2);
    let mut first = FloorCustodian::open(storage, q.clone(), op_id(1), &native_digest, &verify)
        .expect("open empty custodian");
    let error = first
        .prepare_extension(entries[0].clone(), &native_digest)
        .unwrap_err();
    assert_eq!(error, FloorCustodyError::Storage(StorageFailure::Busy));

    let storage = first.into_storage();
    let head = head_path(&op_id(1), &q.domain);
    assert!(storage.inner.volatile_metadata(&head).is_some());
    assert!(storage.inner.durable_metadata(&head).is_none());

    let reopened = FloorCustodian::open(storage, q.clone(), op_id(1), &native_digest, &verify)
        .expect("open may synchronize the exact visible head before accepting it");
    assert_eq!(reopened.current_fence(), Some(0));
    let storage = reopened.into_storage();
    assert!(
        storage.inner.durable_metadata(&head).is_some(),
        "the replayed head must be durable before it can be resumed or signed"
    );

    let mut crashed = storage.inner;
    crashed.crash();
    let mut after_crash = FloorCustodian::open(crashed, q, op_id(1), &native_digest, &verify)
        .expect("durable head survives crash");
    assert_eq!(after_crash.current_fence(), Some(0));
    assert!(after_crash
        .resume_extension(&native_digest)
        .expect("resume durable partial extension")
        .is_some());
}
