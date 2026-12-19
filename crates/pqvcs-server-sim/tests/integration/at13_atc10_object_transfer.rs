use crate::common::{fill_id as typed_id, FoldHasher};
// Feature: m4-server-core, Property AT-13: malformed/oversized object-transfer input fails exactly at its first budget position without allocation, staging or lookup side effects.
// Feature: m4-server-core, Property AT-C10: object transfer authorizes before lookup, conceals unauthorized/absent targets uniformly, applies tree/object/concurrency budgets, and never stages on an unsupported capability.

use pqvcs_server_core::hard_authorization::AcceptanceWindow;
use pqvcs_server_core::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_core::identity_replay::{ReplayedKey, PURPOSE_LAND};
use pqvcs_server_core::identity_v2::PRINCIPAL_HUMAN;
use pqvcs_server_core::policy::{Policy, Rule, Voter};
use pqvcs_server_core::{
    evaluate_concealment_acl, object_target_path, ConcealedScope, ConcealmentAclInput,
    ConcealmentKeyRoster, Digest48, ObjectHasher, ObjectTransfer, ObjectTransferError,
    ObjectTransferRequest, Profile, ScopePermit, SliceStream, StorageFs, StoragePath,
    TransferCapability, TransferId, TransferLimits, TransferResourceDimension, TreeClosureBudget,
    VecSink, TRANSFER_CAPABILITY_ALL, TRANSFER_CAPABILITY_DOWNLOAD, TRANSFER_CAPABILITY_UPLOAD,
};
use pqvcs_server_sim::{SimStorageCounts, SimStorageFs};

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TARGET_LOG: [u8; 16] = [4; 16];
const ACCOUNT: [u8; 16] = [0x11; 16];

fn typed_pk(seed: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(9u32).to_be_bytes());
    out.extend_from_slice(b"ML-DSA-87");
    out.extend_from_slice(&(2_592u32).to_be_bytes());
    out.extend_from_slice(&vec![seed; 2_592]);
    out
}

fn voter(seed: u8) -> Voter {
    Voter {
        account: [seed; 16],
        typed_pk: typed_pk(seed),
        role: 1,
    }
}

fn grant(account: [u8; 16], pattern: &[u8], effect: u64) -> Rule {
    Rule::Grant {
        purpose: PURPOSE_LAND,
        account,
        pattern: pattern.to_vec(),
        effect,
    }
}

fn policy_with(rules: Vec<Rule>) -> Policy {
    Policy {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 7,
        previous: vec![0x77; 48],
        proposer_account: [0x10; 16],
        proposer_key: [0x10; 48],
        update_threshold: 2,
        voters: vec![voter(0x21), voter(0x22)],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1_000,
        rules,
    }
}

fn base_policy() -> Policy {
    policy_with(vec![
        grant(ACCOUNT, b"sha384/**", 1),
        Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        },
    ])
}

fn scope() -> ConcealedScope {
    ConcealedScope {
        domain: DOMAIN,
        journal: JOURNAL,
        repo: Some(REPO),
        target_log: TARGET_LOG,
        policy_epoch: 7,
    }
}

fn request_key() -> [u8; 48] {
    let mut key = [0u8; 48];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = 0x30u8.wrapping_add(u8::try_from(index).unwrap_or(0));
    }
    key
}

fn make_request(key: [u8; 48], scope: ConcealedScope) -> HttpRequest {
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![key],
        },
        ctx: Ctx {
            domain: scope.domain,
            journal: scope.journal,
            repo: scope.repo,
            target_log: scope.target_log,
            policy_epoch: scope.policy_epoch,
        },
        method: Method::Post,
        route: b"/v1/objects/transfer".to_vec(),
        body: BodyId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![6; 48],
        },
        token: [7; 16],
        nonce: [8; 16],
        expires_ms: 2_000,
    }
}

fn facts(account: [u8; 16], key: [u8; 48]) -> ReplayedKey {
    ReplayedKey {
        account,
        key,
        generation: 1,
        principal_kind: PRINCIPAL_HUMAN,
        purposes: PURPOSE_LAND,
        not_after_ms: 9_000,
        active: true,
    }
}

fn make_roster(entries: Vec<ReplayedKey>) -> impl Fn(&[u8; 48]) -> Option<ReplayedKey> {
    move |key| entries.iter().find(|facts| facts.key == *key).copied()
}

fn permit_for<'a, R: ConcealmentKeyRoster + ?Sized>(
    request: &'a HttpRequest,
    roster: &'a R,
    policy: &'a Policy,
    target: &'a [u8],
) -> Result<ScopePermit<'a>, pqvcs_server_core::ConcealmentAclError> {
    let mut storage = b"objects/".to_vec();
    storage.extend_from_slice(target);
    evaluate_concealment_acl(ConcealmentAclInput {
        request,
        roster,
        policy,
        scope: scope(),
        target_path: target,
        storage_path: StoragePath::parse(&storage).expect("valid storage path"),
        purpose: PURPOSE_LAND,
        window: AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        },
    })
}

fn limits() -> TransferLimits {
    let mut limits = TransferLimits::interface_default();
    limits.max_object_bytes = 64;
    limits.max_control_bytes = 1_024;
    limits.read_chunk_bytes = 3;
    limits.max_tree_entries = 4;
    limits.max_tree_path_bytes = 64;
    limits.max_tree_components = 4;
    limits.max_concurrent_transfers = 2;
    limits.max_memory_bytes = 140;
    limits
}

fn manager(capabilities: u64) -> ObjectTransfer<SimStorageFs, FoldHasher> {
    ObjectTransfer::new(SimStorageFs::new(), FoldHasher, limits(), capabilities)
        .expect("valid test transfer manager")
}

fn transfer_request(seed: u64, target: &[u8], bytes: &[u8]) -> ObjectTransferRequest {
    ObjectTransferRequest {
        id: TransferId::from_u64(seed),
        target_path: target.to_vec(),
        announced_len: bytes.len() as u64,
        expected_digest: FoldHasher.digest(bytes),
    }
}

fn target_for(bytes: &[u8]) -> Vec<u8> {
    object_target_path(FoldHasher.digest(bytes))
}

fn storage_path_for_digest(digest: Digest48) -> StoragePath {
    let target = object_target_path(digest);
    let mut storage = b"objects/".to_vec();
    storage.extend_from_slice(&target);
    StoragePath::parse(&storage).expect("valid object storage path")
}

fn storage_path_for(bytes: &[u8]) -> StoragePath {
    storage_path_for_digest(FoldHasher.digest(bytes))
}

fn assert_no_dispatch(counts: SimStorageCounts) {
    assert_eq!(
        counts,
        SimStorageCounts::default(),
        "refusal happened after a storage existence, byte, staging or sync dispatch"
    );
}

fn resource_dimension(error: ObjectTransferError) -> TransferResourceDimension {
    resource_dimension_and_position(error).0
}

fn resource_dimension_and_position(
    error: ObjectTransferError,
) -> (TransferResourceDimension, usize) {
    match error {
        ObjectTransferError::ResourceLimit {
            dimension,
            position,
        } => (dimension, position),
        other => panic!("expected resource limit, got {other:?}"),
    }
}

#[test]
fn at13_positive_upload_stream_is_bounded_verified_published_synced_and_downloaded_after_reverification(
) {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let bytes = b"abcdef";
    let target = target_for(bytes);
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);

    let upload_permit = permit_for(&request, &roster, &policy, &target).expect("authorized upload");
    let upload_request = transfer_request(1, &target, bytes);
    let mut stream = SliceStream::new(bytes);
    let receipt = transfer
        .upload(upload_permit, upload_request.clone(), &mut stream)
        .expect("bounded upload publishes");
    assert_eq!(receipt.len, bytes.len() as u64);
    assert_eq!(receipt.digest, FoldHasher.digest(bytes));
    assert!(!receipt.deduplicated);
    assert_eq!(receipt.chunks, 2);
    assert_eq!(transfer.active_transfers(), 0);
    assert_eq!(transfer.active_memory_bytes(), 0);

    let object_path = storage_path_for(bytes);
    assert_eq!(
        transfer.storage().file_bytes(&object_path),
        Some(bytes.as_slice())
    );
    assert!(transfer.storage().dir_was_synced(&object_path.parent()));
    let upload_counts = transfer.storage().counts();
    assert_eq!(upload_counts.create_exclusive, 1);
    assert_eq!(upload_counts.publish, 1);
    assert_eq!(upload_counts.sync_dir, 1);
    assert_eq!(upload_counts.read_at, 3);

    let download_permit =
        permit_for(&request, &roster, &policy, &target).expect("authorized download");
    let mut sink = VecSink::default();
    let downloaded = transfer
        .download(download_permit, upload_request, &mut sink)
        .expect("verified download");
    assert_eq!(downloaded.len, bytes.len() as u64);
    assert_eq!(downloaded.chunks, 2);
    assert_eq!(sink.as_slice(), bytes.as_slice());
    assert_eq!(transfer.storage().counts().read_at, 6);
}

#[test]
fn at13_announced_len_above_object_budget_refuses_before_stream_memory_or_storage() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let target = target_for(b"1234");
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);
    let mut announced = transfer_request(2, &target, b"1234");
    announced.announced_len = 65;

    let permit = permit_for(&request, &roster, &policy, &target).expect("authorized");
    let mut stream = SliceStream::new(b"1234");
    let error = transfer
        .upload(permit, announced, &mut stream)
        .expect_err("announced length exceeds configured object budget");
    assert_eq!(error.code(), "ERR_RESOURCE_LIMIT");
    assert_eq!(
        resource_dimension_and_position(error),
        (TransferResourceDimension::ObjectBytes, 64)
    );
    assert_eq!(stream.offset(), 0);
    assert_eq!(transfer.active_transfers(), 0);
    assert_no_dispatch(transfer.storage().counts());
}

#[test]
fn at13_actual_stream_overflow_refuses_at_first_excess_byte_before_staging() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let bytes = b"12345";
    let target = target_for(bytes);
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);
    let mut upload = transfer_request(3, &target, bytes);
    upload.announced_len = 4;

    let permit = permit_for(&request, &roster, &policy, &target).expect("authorized");
    let mut stream = SliceStream::new(bytes);
    let error = transfer
        .upload(permit, upload, &mut stream)
        .expect_err("actual stream exceeds announcement");
    assert_eq!(error.code(), "ERR_RESOURCE_LIMIT");
    assert_eq!(
        resource_dimension_and_position(error),
        (TransferResourceDimension::ObjectBytes, 4),
        "first excess byte is the zero-based byte at the announced boundary"
    );
    assert_no_dispatch(transfer.storage().counts());
    assert_eq!(transfer.active_transfers(), 0);
}

#[test]
fn at13_short_stream_and_digest_mismatch_are_not_staged_or_reported_as_corruption() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let target = target_for(b"abc");
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);

    let mut short = transfer_request(4, &target, b"abc");
    short.announced_len = 4;
    let permit = permit_for(&request, &roster, &policy, &target).expect("authorized short");
    let mut stream = SliceStream::new(b"abc");
    assert_eq!(
        transfer.upload(permit, short, &mut stream),
        Err(ObjectTransferError::SizeMismatch {
            announced: 4,
            actual: 3,
        })
    );
    assert_no_dispatch(transfer.storage().counts());

    let wrong_target = target_for(b"abd");
    let wrong_digest = transfer_request(5, &wrong_target, b"abd");
    let permit = permit_for(&request, &roster, &policy, &wrong_target).expect("authorized digest");
    let mut stream = SliceStream::new(b"abc");
    assert_eq!(
        transfer.upload(permit, wrong_digest, &mut stream),
        Err(ObjectTransferError::DigestMismatch)
    );
    assert_no_dispatch(transfer.storage().counts());
    assert_eq!(transfer.active_transfers(), 0);
}

#[test]
fn atc10_upload_capability_disabled_refuses_before_stream_or_any_staging_dispatch() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let bytes = b"capability-gated";
    let target = target_for(bytes);
    let mut transfer = manager(TRANSFER_CAPABILITY_DOWNLOAD);
    let upload = transfer_request(6, &target, bytes);
    let permit = permit_for(&request, &roster, &policy, &target).expect("authorized");
    let mut stream = SliceStream::new(bytes);

    assert_eq!(
        transfer.upload(permit, upload, &mut stream),
        Err(ObjectTransferError::UnsupportedCapability {
            capability: TransferCapability::Upload,
        })
    );
    assert_eq!(stream.offset(), 0);
    assert_no_dispatch(transfer.storage().counts());
    assert_eq!(transfer.active_transfers(), 0);
}

#[test]
fn atc10_unauthorized_lookup_never_reaches_transfer_and_absence_is_indistinguishable() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);

    let forbidden = evaluate_concealment_acl(ConcealmentAclInput {
        request: &request,
        roster: &roster,
        policy: &policy,
        scope: scope(),
        target_path: b"other/secret.txt",
        storage_path: StoragePath::parse(b"objects/other/secret.txt").expect("path"),
        purpose: PURPOSE_LAND,
        window: AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        },
    })
    .expect_err("unauthorized lookup is refused in ACL evaluation");
    assert_no_dispatch(transfer.storage().counts());

    let absent_target = target_for(b"");
    let absent_permit = permit_for(&request, &roster, &policy, &absent_target)
        .expect("authorization itself is not an existence probe");
    let lookup = transfer_request(7, &absent_target, b"");
    let mut sink = VecSink::default();
    let absent = transfer
        .download(absent_permit, lookup, &mut sink)
        .expect_err("absent object is concealed");
    assert_eq!(absent, ObjectTransferError::Concealed);
    assert_eq!(absent.code(), forbidden.code());
    assert_eq!(absent.http_status(), forbidden.http_status());
    assert!(sink.as_slice().is_empty());
}

#[test]
fn atc10_permit_target_mismatch_is_concealed_before_lookup_or_staging() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);
    let authorized_target = target_for(b"a");
    let other_target = target_for(b"b");
    let permit = permit_for(&request, &roster, &policy, &authorized_target)
        .expect("authorized permit for another target");
    let lookup = transfer_request(8, &other_target, b"b");
    let mut sink = VecSink::default();

    assert_eq!(
        transfer.download(permit, lookup, &mut sink),
        Err(ObjectTransferError::Concealed)
    );
    assert_no_dispatch(transfer.storage().counts());
    assert!(sink.as_slice().is_empty());
}

#[test]
fn atc10_dedup_reverifies_winner_and_corrupt_winner_is_not_success_or_corruption_budget_refusal() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let bytes = b"shared bytes";
    let target = target_for(bytes);
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);

    for seed in [10u64, 11] {
        let permit = permit_for(&request, &roster, &policy, &target).expect("authorized");
        let mut stream = SliceStream::new(bytes);
        let receipt = transfer
            .upload(permit, transfer_request(seed, &target, bytes), &mut stream)
            .expect("exact duplicate publish");
        assert_eq!(receipt.deduplicated, seed == 11);
    }
    assert_eq!(transfer.storage().counts().sync_dir, 2);

    let mut candidate = [0u8; 49];
    candidate[0] = 1;
    let mut different_winner = [0u8; 49];
    different_winner[48] = 1;
    let collision_digest = FoldHasher.digest(&candidate);
    assert_eq!(collision_digest, FoldHasher.digest(&different_winner));
    let collision_target = target_for(&candidate);
    let collision_path = storage_path_for(&candidate);
    transfer
        .storage_mut()
        .create_exclusive(&collision_path, &different_winner)
        .expect("seed colliding winner");
    let before_sync = transfer.storage().counts().sync_dir;
    let permit = permit_for(&request, &roster, &policy, &collision_target).expect("authorized");
    let mut stream = SliceStream::new(&candidate);
    let collision_request = ObjectTransferRequest {
        id: TransferId::from_u64(12),
        target_path: collision_target.clone(),
        announced_len: candidate.len() as u64,
        expected_digest: collision_digest,
    };
    assert_eq!(
        transfer.upload(permit, collision_request, &mut stream),
        Err(ObjectTransferError::CorruptWinner)
    );
    assert_eq!(
        transfer.storage().file_bytes(&collision_path),
        Some(different_winner.as_slice())
    );
    assert_eq!(transfer.storage().counts().sync_dir, before_sync);
}

#[test]
fn at13_concurrency_and_memory_budgets_are_exact_and_released_deterministically() {
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);
    let first = transfer
        .reserve_transfer(TransferId::from_u64(20), 64)
        .expect("first reservation");
    let second = transfer
        .reserve_transfer(TransferId::from_u64(21), 64)
        .expect("second reservation");
    assert_eq!(transfer.active_transfers(), 2);
    assert_eq!(transfer.active_memory_bytes(), 128);

    let concurrency = transfer
        .reserve_transfer(TransferId::from_u64(22), 1)
        .expect_err("third transfer exceeds the concurrency slot budget");
    assert_eq!(
        resource_dimension(concurrency),
        TransferResourceDimension::Concurrency
    );
    transfer.release_transfer(first);
    assert_eq!(transfer.active_transfers(), 1);

    let mut memory_limits = limits();
    memory_limits.max_concurrent_transfers = 8;
    memory_limits.max_memory_bytes = 20;
    let mut memory_transfer = ObjectTransfer::new(
        SimStorageFs::new(),
        FoldHasher,
        memory_limits,
        TRANSFER_CAPABILITY_ALL,
    )
    .expect("memory manager");
    let held = memory_transfer
        .reserve_transfer(TransferId::from_u64(30), 15)
        .expect("memory reservation");
    let memory = memory_transfer
        .reserve_transfer(TransferId::from_u64(31), 6)
        .expect_err("next transfer exceeds global memory budget");
    assert_eq!(
        resource_dimension(memory),
        TransferResourceDimension::Memory
    );
    memory_transfer.release_transfer(held);
    assert_eq!(memory_transfer.active_memory_bytes(), 0);
    transfer.release_transfer(second);
}

#[test]
fn at13_tree_closure_counts_repeated_expansion_bounds_paths_and_detects_cycles() {
    let transfer = manager(TRANSFER_CAPABILITY_ALL);
    let mut budget = transfer.tree_closure_budget().expect("tree capability");
    let root = typed_id(1);

    budget.enter(root.clone(), b"src").expect("first expansion");
    budget.leave(&root).expect("leave first");
    budget
        .enter(root.clone(), b"src")
        .expect("repeated expansion is charged again");
    assert_eq!(budget.visited_entries(), 2);
    budget.leave(&root).expect("leave second");

    budget.enter(root.clone(), b"src").expect("outer expansion");
    assert_eq!(
        budget.enter(root.clone(), b"src/nested"),
        Err(ObjectTransferError::TreeCycle),
        "an object already active on the expansion stack is a cycle"
    );
    budget.leave(&root).expect("leave outer");
    budget
        .enter(root.clone(), b"")
        .expect("empty root directory prefix is a valid zero-component expansion");
    budget.leave(&root).expect("leave root prefix");

    let mut entries_budget = TreeClosureBudget::new(limits()).expect("valid tree limits");
    entries_budget.enter(typed_id(1), b"a").expect("one");
    entries_budget.leave(&typed_id(1)).expect("leave one");
    entries_budget.enter(typed_id(2), b"b").expect("two");
    entries_budget.leave(&typed_id(2)).expect("leave two");
    entries_budget.enter(typed_id(3), b"c").expect("three");
    entries_budget.leave(&typed_id(3)).expect("leave three");
    entries_budget.enter(typed_id(4), b"d").expect("four");
    entries_budget.leave(&typed_id(4)).expect("leave four");
    let entries = entries_budget
        .enter(typed_id(5), b"e")
        .expect_err("fifth expansion exceeds configured entry budget");
    assert_eq!(
        resource_dimension(entries),
        TransferResourceDimension::TreeEntries
    );

    let component_path = b"a/b/c/d";
    let mut component_budget = TreeClosureBudget::new(limits()).expect("valid component limits");
    let components = component_budget
        .enter(typed_id(9), component_path)
        .expect_err("deep path");
    assert_eq!(
        resource_dimension(components),
        TransferResourceDimension::TreeComponents
    );
}

#[test]
fn atc10_tree_closure_capability_disabled_refuses_before_expansion() {
    let transfer = manager(TRANSFER_CAPABILITY_UPLOAD | TRANSFER_CAPABILITY_DOWNLOAD);
    let error = transfer
        .tree_closure_budget()
        .expect_err("tree closure capability is disabled");
    assert_eq!(
        error,
        ObjectTransferError::UnsupportedCapability {
            capability: TransferCapability::TreeClosure,
        }
    );
}

#[test]
fn atc10_download_length_or_digest_mismatch_delivers_no_bytes() {
    let key = request_key();
    let policy = base_policy();
    let roster = make_roster(vec![facts(ACCOUNT, key)]);
    let request = make_request(key, scope());
    let stored = b"abc";
    let target = target_for(stored);
    let object_path = storage_path_for(stored);
    let mut transfer = manager(TRANSFER_CAPABILITY_ALL);
    transfer
        .storage_mut()
        .create_exclusive(&object_path, stored)
        .expect("seed object");

    let mut length_request = transfer_request(40, &target, stored);
    length_request.announced_len = 4;
    let permit = permit_for(&request, &roster, &policy, &target).expect("authorized length");
    let mut sink = VecSink::default();
    assert_eq!(
        transfer.download(permit, length_request, &mut sink),
        Err(ObjectTransferError::SizeMismatch {
            announced: 4,
            actual: 3,
        })
    );
    assert!(sink.as_slice().is_empty());

    let long_target = target_for(b"abd");
    let long_path = storage_path_for(b"abd");
    transfer
        .storage_mut()
        .create_exclusive(&long_path, b"abcd")
        .expect("seed long object");
    let long_request = transfer_request(42, &long_target, b"abd");
    let permit = permit_for(&request, &roster, &policy, &long_target).expect("authorized long");
    let mut sink = VecSink::default();
    let long_error = transfer
        .download(permit, long_request, &mut sink)
        .expect_err("stored object exceeds announced length at first excess byte");
    assert_eq!(long_error.code(), "ERR_RESOURCE_LIMIT");
    assert_eq!(
        resource_dimension(long_error),
        TransferResourceDimension::ObjectBytes
    );
    assert!(sink.as_slice().is_empty());

    let wrong_target = target_for(b"abe");
    let wrong_path = storage_path_for(b"abe");
    transfer
        .storage_mut()
        .create_exclusive(&wrong_path, stored)
        .expect("seed digest-mismatched object");
    let digest_request = transfer_request(41, &wrong_target, b"abe");
    let permit = permit_for(&request, &roster, &policy, &wrong_target).expect("authorized digest");
    let mut sink = VecSink::default();
    assert_eq!(
        transfer.download(permit, digest_request, &mut sink),
        Err(ObjectTransferError::CorruptWinner)
    );
    assert!(sink.as_slice().is_empty());
}
