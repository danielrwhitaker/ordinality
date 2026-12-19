// Feature: m4-server-core, Property AT-15/AT-C03: stop-priority intake,
// fenced land exclusion, exact retry and crash-recovery invariants.

use std::hash::{Hash, Hasher};

use pqvcs_server_core::group_boundary::{StorageRole, Tuple};
use pqvcs_server_core::rec_codec::{HashAlg, SignedHeader};
use pqvcs_server_core::{
    deny_entry_digest, DenyPackage, FloorChallenge, FloorCustodyError, FloorOperatorPin,
    FloorQuorum, FloorReadResponse, FloorRecoveryInput, FloorStatement, FloorStorageFs,
    LineageStatus, LineageStops, OrdinaryInstallFence, Profile, ProfileSet, Signed,
    StopIntakeStatus, StopLineage, StopPriorityError, StopPriorityIntake, StopPriorityRequest,
    StorageFailure, FLOOR_CONTEXT, FLOOR_READ_CONTEXT,
};
use pqvcs_server_sim::{SimFs, SimStorageFs, SimStorageOperation};

const DOMAIN: [u8; 16] = [9; 16];
const ACCOUNT: [u8; 16] = [0xa0; 16];
const ISSUER: [u8; 16] = [0x11; 16];
const TARGET: [u8; 16] = [0x22; 16];
const TARGET_TWO: [u8; 16] = [0x33; 16];
const ISSUER_KEY: [u8; 48] = [0x51; 48];
const TARGET_KEY: [u8; 48] = [0x52; 48];
const TARGET_TWO_KEY: [u8; 48] = [0x53; 48];

pub(crate) type SharedStorage = crate::common::SharedStorage<SimStorageFs>;

fn hash64(seed: u64, bytes: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    seed.hash(&mut hasher);
    bytes.hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn native_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let width = match algorithm {
        b"sha384" => 48,
        b"sha512" => 64,
        _ => return None,
    };
    let mut out = Vec::with_capacity(width);
    let mut round = 0u64;
    while out.len() < width {
        out.extend_from_slice(&hash64(round, bytes).to_be_bytes());
        round = round.wrapping_add(1);
    }
    out.truncate(width);
    Some(out)
}

fn signature(payload: &[u8]) -> Vec<u8> {
    let digest = native_digest(b"sha384", payload).expect("sha384 test digest");
    [b"sim-stop-floor".as_slice(), digest.as_slice()].concat()
}

pub(crate) fn verify(payload: &[u8], _algorithm: &[u8], signature_bytes: &[u8]) -> bool {
    signature_bytes == signature(payload)
}

fn operator(number: u8) -> FloorOperatorPin {
    FloorOperatorPin {
        operator: [number; 16],
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![[number; 48]],
    }
}

pub(crate) fn quorum() -> FloorQuorum {
    FloorQuorum {
        domain: DOMAIN,
        native_hash: HashAlg::Sha384,
        storage_role: StorageRole::A,
        f: 1,
        q: 3,
        operators: vec![operator(1), operator(2), operator(3), operator(4)],
        profiles: ProfileSet::singleton(Profile::Strict),
    }
}

pub(crate) fn empty_hwm() -> Tuple {
    Tuple {
        count: 0,
        end: StorageRole::A.header_len(),
        root: vec![0; 48],
    }
}

pub(crate) fn hwm(count: u64) -> Tuple {
    Tuple {
        count,
        end: StorageRole::A
            .header_len()
            .saturating_add(count.saturating_mul(8)),
        root: vec![count as u8 + 1; 48],
    }
}

fn lineage(
    lineage: [u8; 16],
    key: [u8; 48],
    generation: u64,
    status: LineageStatus,
) -> StopLineage {
    StopLineage {
        lineage,
        account: ACCOUNT,
        key,
        generation,
        status,
        not_after_ms: 1_000,
    }
}

fn issuer() -> StopLineage {
    lineage(ISSUER, ISSUER_KEY, 3, LineageStatus::Active)
}

pub(crate) fn target() -> StopLineage {
    lineage(TARGET, TARGET_KEY, 7, LineageStatus::Active)
}

fn target_two() -> StopLineage {
    lineage(TARGET_TWO, TARGET_TWO_KEY, 4, LineageStatus::Active)
}

fn payload(marker: u8) -> Vec<u8> {
    let mut out = b"stop-priority-test-payload".to_vec();
    out.push(marker);
    out
}

fn fresh_nonce() -> [u8; 16] {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).expect("generate unique floor challenge nonce");
    nonce
}

fn package(marker: u8) -> DenyPackage {
    DenyPackage {
        role: 1,
        signer: [0x80u8.wrapping_add(marker); 48],
        algorithm: b"ML-DSA-87".to_vec(),
        signature: vec![0x40, marker],
    }
}

pub(crate) fn request(marker: u8, target: StopLineage, expected: u64) -> StopPriorityRequest {
    StopPriorityRequest {
        issuer: issuer(),
        target,
        expected_generation: expected,
        validated_hwm: empty_hwm(),
        validated_deny_generation: 0,
        target_key: target.key,
        stop_payload: payload(marker),
        packages: vec![package(marker)],
        at_ms: 10,
        active_lineages: 3,
    }
}

pub(crate) fn bootstrap_sim() -> StopPriorityIntake<SimFs> {
    StopPriorityIntake::bootstrap(
        SimFs::new(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap intake")
}

pub(crate) fn reopen_sim(fs: SimFs) -> StopPriorityIntake<SimFs> {
    StopPriorityIntake::open(fs, quorum(), LineageStops::default(), &native_digest)
        .expect("reopen intake")
}

fn floor_statement(pin: &FloorOperatorPin, entry: &pqvcs_server_core::DenyEntry) -> FloorStatement {
    FloorStatement {
        header: SignedHeader {
            profile: pin.profile,
            algorithm: pin.algorithm.clone(),
            key_ids: pin.key_ids.clone(),
            profile_offset: FLOOR_CONTEXT.len() + 4,
        },
        operator: pin.operator,
        domain: DOMAIN,
        fence: entry.fence,
        deny_hash: deny_entry_digest(&native_digest, HashAlg::Sha384, entry).expect("deny digest"),
        old_count: entry.old_count,
        old_end: entry.old_end,
        old_root: entry.old_root.clone(),
    }
}

fn signed_floor(statement: &FloorStatement) -> Signed<FloorStatement> {
    let sig = signature(&statement.encode().expect("floor bytes"));
    FloorStatement::decode_signed(&statement.encode_signed(&sig).expect("signed floor"))
        .expect("decode signed floor")
}

fn signed_empty_read(pin: &FloorOperatorPin, nonce: [u8; 16]) -> Signed<FloorReadResponse> {
    let response = FloorReadResponse {
        floor: FloorStatement {
            header: SignedHeader {
                profile: pin.profile,
                algorithm: pin.algorithm.clone(),
                key_ids: pin.key_ids.clone(),
                profile_offset: FLOOR_READ_CONTEXT.len() + 4,
            },
            operator: pin.operator,
            domain: DOMAIN,
            fence: 0,
            deny_hash: vec![0; 48],
            old_count: 0,
            old_end: 0,
            old_root: vec![0; 48],
        },
        empty: true,
        nonce,
    };
    FloorReadResponse::decode_signed(
        &response
            .encode_signed(&signature(&response.encode().expect("empty read")))
            .expect("signed empty read"),
    )
    .expect("decode signed empty read")
}

pub(crate) fn empty_evidence<S: FloorStorageFs>(
    intake: &StopPriorityIntake<S>,
) -> pqvcs_server_core::VerifiedStopFloor {
    let nonce = fresh_nonce();
    intake
        .verify_empty_recovery(
            &FloorChallenge {
                nonce,
                expires_ms: 100,
            },
            10,
            &signed_reads(3, nonce),
            &verify,
        )
        .expect("fresh signed empty-floor quorum")
}

fn signed_floor_read(
    pin: &FloorOperatorPin,
    entry: &pqvcs_server_core::DenyEntry,
    nonce: [u8; 16],
) -> Signed<FloorReadResponse> {
    let mut floor = floor_statement(pin, entry);
    floor.header.profile_offset = FLOOR_READ_CONTEXT.len() + 4;
    let response = FloorReadResponse {
        floor,
        empty: false,
        nonce,
    };
    FloorReadResponse::decode_signed(
        &response
            .encode_signed(&signature(&response.encode().expect("floor read")))
            .expect("signed floor read"),
    )
    .expect("decode signed floor read")
}

pub(crate) fn recovered_evidence<S: FloorStorageFs>(
    intake: &StopPriorityIntake<S>,
    entry: &pqvcs_server_core::DenyEntry,
    signed_count: usize,
) -> Result<pqvcs_server_core::VerifiedStopFloor, StopPriorityError> {
    let nonce = fresh_nonce();
    let pins = quorum().operators;
    let reads = pins
        .iter()
        .take(3)
        .map(|pin| signed_floor_read(pin, entry, nonce))
        .collect();
    let local_statements = floor_quorum(entry, signed_count);
    intake.verify_floor_recovery(
        FloorRecoveryInput {
            challenge: FloorChallenge {
                nonce,
                expires_ms: 100,
            },
            now_ms: 10,
            reads,
            local_statements,
            entries: vec![entry.clone()],
        },
        &native_digest,
        &verify,
    )
}

fn signed_reads(count: usize, nonce: [u8; 16]) -> Vec<Signed<FloorReadResponse>> {
    quorum()
        .operators
        .iter()
        .take(count)
        .map(|pin| signed_empty_read(pin, nonce))
        .collect()
}

fn floor_quorum(entry: &pqvcs_server_core::DenyEntry, count: usize) -> Vec<Signed<FloorStatement>> {
    quorum()
        .operators
        .iter()
        .take(count)
        .map(|pin| signed_floor(&floor_statement(pin, entry)))
        .collect()
}

pub(crate) fn install_first(
    intake: &mut StopPriorityIntake<SimFs>,
) -> pqvcs_server_core::StopIntakeReceipt {
    intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("install first stop")
}

#[test]
fn at15_positive_stop_intake_is_pending_then_received_and_exact_retry_is_stable() {
    let mut intake = bootstrap_sim();
    assert!(!intake.ordinary_open());

    let first = install_first(&mut intake);
    assert_eq!(first.fence, 0);
    assert_eq!(first.expected_generation, 7);
    assert_eq!(first.installed_generation, 8);
    assert_eq!(first.status, StopIntakeStatus::Pending);
    assert_eq!(intake.deny_generation(), 1);
    assert_eq!(intake.floor_generation(), 0);
    assert!(!intake.ordinary_open());
    let entry = intake.entries().first().expect("entry").clone();
    assert_eq!(entry.old_count, empty_hwm().count);
    assert_eq!(entry.old_end, empty_hwm().end);
    assert_eq!(entry.old_root, empty_hwm().root);

    let retry = intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("exact retry");
    assert_eq!(retry, first);
    assert_eq!(intake.entries().len(), 1);

    let quorum = floor_quorum(&entry, 3);
    let received = intake
        .confirm_floor(&quorum, &native_digest, &verify)
        .expect("floor quorum");
    assert_eq!(received.status, StopIntakeStatus::Received);
    assert_eq!(received.fence, 0);
    assert_eq!(intake.floor_generation(), 1);
    assert!(!intake.ordinary_open());
    let received_retry = intake
        .confirm_floor(&quorum, &native_digest, &verify)
        .expect("exact floor completion retry");
    assert_eq!(received_retry, received);

    let retry = intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("exact retry after floor");
    assert_eq!(retry.status, StopIntakeStatus::Received);

    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("journal stop");
    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("exact journal completion retry");
    assert!(intake.ordinary_open());

    let stopped_fence = OrdinaryInstallFence {
        old_hwm: hwm(1),
        deny_generation: 1,
        dependent_lineages: vec![TARGET],
    };
    let err = intake
        .install_ordinary_land(&stopped_fence, hwm(2))
        .expect_err("dependent land inhibited");
    assert!(matches!(
        err,
        StopPriorityError::StoppedDependency {
            lineage: TARGET,
            ..
        }
    ));

    let independent_fence = OrdinaryInstallFence {
        old_hwm: hwm(1),
        deny_generation: 1,
        dependent_lineages: vec![[0x44; 16]],
    };
    intake
        .install_ordinary_land(&independent_fence, hwm(2))
        .expect("independent land");
    intake
        .install_ordinary_land(&independent_fence, hwm(2))
        .expect_err("result tuple alone cannot acknowledge a retry");
    assert_eq!(intake.hwm(), &hwm(2));
}

#[test]
fn at15_mutant_stale_second_pre_generation_never_advances_target_or_global_fence() {
    let mut intake = bootstrap_sim();
    let first = install_first(&mut intake);
    assert_eq!(first.installed_generation, 8);
    let durable_entry = intake.entries().first().expect("entry").clone();

    let mut stale_request = request(2, target(), 7);
    stale_request.stop_payload.push(0xee);
    let err = intake
        .submit_stop(&stale_request, &native_digest)
        .expect_err("distinct stale pre-generation");
    assert_eq!(err, StopPriorityError::FencedPrefixChanged);
    assert_eq!(intake.deny_generation(), 1);
    assert_eq!(intake.entries(), &[durable_entry]);

    let mut restarted = reopen_sim(intake.into_storage());
    assert_eq!(restarted.deny_generation(), 1);
    assert!(!restarted.ordinary_open());
    let mut replayed_validation = request(2, target(), 7);
    replayed_validation.validated_deny_generation = 1;
    let err = restarted
        .submit_stop(&replayed_validation, &native_digest)
        .expect_err("recovered undrained stop edge rejects a distinct old-generation request");
    assert!(matches!(
        err,
        StopPriorityError::Stop(pqvcs_server_core::StopError::AlreadyStopped { .. })
    ));
}

#[test]
fn at15_positive_two_distinct_targets_have_independent_lineage_generations_and_ordered_fences() {
    let mut intake = bootstrap_sim();
    let first = intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("first target");
    let mut second_request = request(2, target_two(), 4);
    second_request.validated_deny_generation = 1;
    let second = intake
        .submit_stop(&second_request, &native_digest)
        .expect("second target");
    assert_eq!((first.fence, first.installed_generation), (0, 8));
    assert_eq!((second.fence, second.installed_generation), (1, 5));
    assert_eq!(intake.deny_generation(), 2);

    let tip = intake.entries().last().expect("tip").clone();
    let received = intake
        .confirm_floor(&floor_quorum(&tip, 3), &native_digest, &verify)
        .expect("tip floor covers exact prefix");
    assert_eq!(received.fence, 1);
    assert_eq!(received.status, StopIntakeStatus::Received);
    assert_eq!(intake.floor_generation(), 2);
}

#[test]
fn at15_positive_concurrent_stop_and_land_linearize_on_one_fenced_prefix() {
    let shared = SharedStorage::new();
    let mut boot = StopPriorityIntake::bootstrap(
        shared.clone(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap");
    let empty = empty_evidence(&boot);
    boot.reopen_after_recovery(empty, empty_hwm())
        .expect("open empty floor");
    assert!(boot.ordinary_open());

    let mut stop_side = StopPriorityIntake::open(
        shared.clone(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("stop side");
    let prepared = OrdinaryInstallFence {
        old_hwm: empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };

    stop_side
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("stop wins fence");
    let err = boot
        .install_ordinary_land(&prepared, hwm(1))
        .expect_err("stale land loses fence");
    assert_eq!(err, StopPriorityError::FencedPrefixChanged);

    let reopened = StopPriorityIntake::open(
        stop_side.into_storage(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("reopen winner");
    assert_eq!(reopened.deny_generation(), 1);
    assert_eq!(reopened.hwm(), &empty_hwm());
}

#[test]
fn at15_mutant_stale_land_handle_cannot_claim_an_identical_result_written_by_another_handle() {
    let shared = SharedStorage::new();
    let boot = StopPriorityIntake::bootstrap(
        shared.clone(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap");
    let mut stale = StopPriorityIntake::open(
        shared.clone(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("stale handle");
    stale
        .reopen_after_recovery(empty_evidence(&stale), empty_hwm())
        .expect("fresh reconciliation");
    drop(boot);

    let mut winner =
        StopPriorityIntake::open(shared, quorum(), LineageStops::default(), &native_digest)
            .expect("winner handle");
    winner
        .reopen_after_recovery(empty_evidence(&winner), empty_hwm())
        .expect("fresh reconciliation");
    let prepared = OrdinaryInstallFence {
        old_hwm: empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };
    winner
        .install_ordinary_land(&prepared, hwm(1))
        .expect("winner installs land");
    assert_eq!(
        stale.install_ordinary_land(&prepared, hwm(1)),
        Err(StopPriorityError::FencedPrefixChanged),
        "identical resulting bytes do not prove this stale handle installed the land"
    );
}

#[test]
fn at15_positive_losing_stop_retry_uses_the_new_preceding_hwm() {
    let shared = SharedStorage::new();
    let mut land_side = StopPriorityIntake::bootstrap(
        shared.clone(),
        quorum(),
        empty_hwm(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("bootstrap");
    land_side
        .reopen_after_recovery(empty_evidence(&land_side), empty_hwm())
        .expect("open empty floor");
    let mut stale_stop_side = StopPriorityIntake::open(
        shared.clone(),
        quorum(),
        LineageStops::default(),
        &native_digest,
    )
    .expect("stale stop side");
    let land_fence = OrdinaryInstallFence {
        old_hwm: empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };
    land_side
        .install_ordinary_land(&land_fence, hwm(1))
        .expect("land wins fence");

    let err = stale_stop_side
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect_err("stale stop loses fence");
    assert_eq!(err, StopPriorityError::FencedPrefixChanged);

    let mut refreshed =
        StopPriorityIntake::open(shared, quorum(), LineageStops::default(), &native_digest)
            .expect("refresh after race");
    assert_eq!(
        refreshed.submit_stop(&request(2, target(), 7), &native_digest),
        Err(StopPriorityError::FencedPrefixChanged),
        "refreshing intake state does not refresh stale authority validation"
    );
    let mut refreshed_request = request(1, target(), 7);
    refreshed_request.validated_hwm = hwm(1);
    let installed = refreshed
        .submit_stop(&refreshed_request, &native_digest)
        .expect("same stop payload can be revalidated after losing unacknowledged race");
    assert_eq!(installed.fence, 0);
    let entry = refreshed.entries().first().expect("entry");
    assert_eq!(entry.old_count, hwm(1).count);
    assert_eq!(entry.old_end, hwm(1).end);
    assert_eq!(entry.old_root, hwm(1).root);
}

#[test]
fn at15_mutant_missing_or_short_floor_keeps_restart_closed() {
    let mut intake = bootstrap_sim();
    install_first(&mut intake);
    let entry = intake.entries().first().expect("entry").clone();
    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("journal stop");
    let storage = intake.into_storage();

    let mut restarted = reopen_sim(storage);
    assert!(!restarted.ordinary_open());
    let fence = OrdinaryInstallFence {
        old_hwm: hwm(1),
        deny_generation: 1,
        dependent_lineages: Vec::new(),
    };
    let err = restarted
        .install_ordinary_land(&fence, hwm(2))
        .expect_err("closed before floor recovery");
    assert_eq!(err, StopPriorityError::Closed);

    let err = recovered_evidence(&restarted, &entry, 2).expect_err("short signed floor quorum");
    assert_eq!(err, StopPriorityError::MissingFloor { fence: 0 });
    assert!(!restarted.ordinary_open());

    let recovered = recovered_evidence(&restarted, &entry, 3).expect("verified recovery floor");
    restarted
        .reopen_after_recovery(recovered, hwm(1))
        .expect("exact recovered floor");
    assert!(restarted.ordinary_open());
}

#[test]
fn at15_mutant_restart_completion_receipts_cannot_reopen_without_verified_recovery() {
    let mut intake = bootstrap_sim();
    install_first(&mut intake);
    let entry = intake.entries()[0].clone();
    let tip = floor_quorum(&entry, 3);
    intake
        .confirm_floor(&tip, &native_digest, &verify)
        .expect("floor before restart");
    intake
        .mark_stop_journalized(0, hwm(1))
        .expect("journal before restart");

    let mut restarted = reopen_sim(intake.into_storage());
    assert!(!restarted.ordinary_open());
    restarted
        .confirm_floor(&tip, &native_digest, &verify)
        .expect("stale floor receipt replay");
    assert!(!restarted.ordinary_open());
    restarted
        .mark_stop_journalized(0, hwm(1))
        .expect("idempotent drain receipt");
    assert!(!restarted.ordinary_open());

    let verified = recovered_evidence(&restarted, &entry, 3).expect("fresh recovery quorum");
    restarted
        .reopen_after_recovery(verified, hwm(1))
        .expect("reconcile after restart");
    assert!(restarted.ordinary_open());
}

#[test]
fn at15_mutant_recovery_cannot_roll_back_or_replace_the_fenced_hwm() {
    let mut intake = bootstrap_sim();
    let verified = empty_evidence(&intake);
    intake
        .reopen_after_recovery(verified, empty_hwm())
        .expect("open initial state");
    let fence = OrdinaryInstallFence {
        old_hwm: empty_hwm(),
        deny_generation: 0,
        dependent_lineages: Vec::new(),
    };
    intake
        .install_ordinary_land(&fence, hwm(1))
        .expect("advance authoritative HWM");
    let mut restarted = reopen_sim(intake.into_storage());
    assert_eq!(
        restarted.reopen_after_recovery(empty_evidence(&restarted), empty_hwm()),
        Err(StopPriorityError::FencedPrefixChanged)
    );
    assert_eq!(restarted.hwm(), &hwm(1));
    assert!(!restarted.ordinary_open());
}

#[test]
fn at15_mutant_recovery_rejects_unsigned_empty_operator_ids() {
    let intake = bootstrap_sim();
    let nonce = fresh_nonce();
    let mut forged = signed_reads(3, nonce);
    forged[0].signature.clear();
    assert_eq!(
        intake
            .verify_empty_recovery(
                &FloorChallenge {
                    nonce,
                    expires_ms: 100
                },
                10,
                &forged,
                &verify,
            )
            .unwrap_err(),
        StopPriorityError::Floor(FloorCustodyError::InvalidSignature)
    );
}

#[test]
fn at15_mutant_open_synchronizes_visible_head_before_exact_retry_receipt() {
    let mut intake = bootstrap_sim();
    install_first(&mut intake);
    let storage = intake.into_storage();
    let mut reopened =
        StopPriorityIntake::open(storage, quorum(), LineageStops::default(), &native_digest)
            .expect("open and sync snapshot");
    assert_eq!(
        reopened
            .submit_stop(&request(1, target(), 7), &native_digest)
            .unwrap()
            .fence,
        0
    );
}

#[test]
fn at15_mutant_open_refuses_head_when_directory_sync_fails() {
    let intake = bootstrap_sim();
    let mut storage = intake.into_storage();
    storage.inject_failure(SimStorageOperation::SyncDir, StorageFailure::Busy);
    let err = StopPriorityIntake::open(storage, quorum(), LineageStops::default(), &native_digest)
        .expect_err("an unsynchronized visible head cannot yield an intake handle");
    assert!(matches!(
        err,
        StopPriorityError::Storage(StorageFailure::Busy)
    ));
}

#[test]
fn at15_mutant_incomplete_floor_quorum_leaves_state_unchanged() {
    let mut intake = bootstrap_sim();
    install_first(&mut intake);
    let entry = intake.entries().first().expect("entry").clone();
    let err = intake
        .confirm_floor(&floor_quorum(&entry, 2), &native_digest, &verify)
        .expect_err("two operators are not quorum");
    assert_eq!(
        err,
        StopPriorityError::Floor(FloorCustodyError::QuorumUnavailable)
    );
    assert_eq!(intake.floor_generation(), 0);
    assert_eq!(intake.deny_generation(), 1);
    assert!(!intake.ordinary_open());
}

fn submit_one(fs: &mut SimFs) {
    let mut intake =
        StopPriorityIntake::open(&mut *fs, quorum(), LineageStops::default(), &native_digest)
            .expect("open in crash closure");
    intake
        .submit_stop(&request(1, target(), 7), &native_digest)
        .expect("submit in crash closure");
}

#[test]
fn at_c03_crash_before_after_every_submit_sync_preserves_exact_retry_and_chain() {
    let seed = bootstrap_sim().into_storage();
    let runs = SimFs::enumerate_crashes(&seed, submit_one).expect("enumerate crashes");
    assert!(!runs.is_empty());

    for run in runs {
        let crashed = run.into_fs();
        let mut reopened = reopen_sim(crashed);
        assert!(reopened.deny_generation() <= 1);
        match reopened.deny_generation() {
            0 => {
                let installed = reopened
                    .submit_stop(&request(1, target(), 7), &native_digest)
                    .expect("retry after rolled-back install");
                assert_eq!(installed.fence, 0);
                assert_eq!(reopened.entries().len(), 1);
            }
            1 => {
                let retry = reopened
                    .submit_stop(&request(1, target(), 7), &native_digest)
                    .expect("exact retry after durable install");
                assert_eq!(retry.fence, 0);
                assert_eq!(retry.expected_generation, 7);
                assert_eq!(retry.installed_generation, 8);
                assert_eq!(reopened.entries().len(), 1);
            }
            _ => unreachable!("bounded setup cannot advance further"),
        }
    }
}

#[test]
fn at_c03_crash_during_floor_confirmation_never_invents_received() {
    let mut installed = bootstrap_sim();
    install_first(&mut installed);
    let entry = installed.entries().first().expect("entry").clone();
    let statements = floor_quorum(&entry, 3);
    let seed = installed.into_storage();

    let confirm = |fs: &mut SimFs| {
        let mut intake =
            StopPriorityIntake::open(&mut *fs, quorum(), LineageStops::default(), &native_digest)
                .expect("open in floor crash closure");
        intake
            .confirm_floor(&statements, &native_digest, &verify)
            .expect("confirm in crash closure");
    };
    let runs = SimFs::enumerate_crashes(&seed, confirm).expect("enumerate floor crashes");
    assert!(!runs.is_empty());

    for run in runs {
        let crashed = run.into_fs();
        let mut reopened = reopen_sim(crashed);
        assert_eq!(reopened.deny_generation(), 1);
        assert!(reopened.floor_generation() <= 1);
        let retry = reopened
            .submit_stop(&request(1, target(), 7), &native_digest)
            .expect("exact retry after floor crash");
        if reopened.floor_generation() == 0 {
            assert_eq!(retry.status, StopIntakeStatus::Pending);
            let completed = reopened
                .confirm_floor(&floor_quorum(&entry, 3), &native_digest, &verify)
                .expect("idempotent completion after uncertain crash");
            assert_eq!(completed.status, StopIntakeStatus::Received);
        } else {
            assert_eq!(retry.status, StopIntakeStatus::Received);
        }
    }
}
