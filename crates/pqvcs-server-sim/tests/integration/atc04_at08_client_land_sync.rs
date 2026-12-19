use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_kernel::record::op_type;
use pqvcs_server_core::client_land_sync::{
    apply_verified_fetch, begin_land, complete_land, fetch_closure_digest, plan_explicit_restore,
    ClientLandSyncError, ClientRemotePaths, FetchedObject, FetchedRevisionRef, LandBeginOutcome,
    LandIntentInput, LandOutbox, LandOutboxState, RemoteCursor, VerifiedFetch,
    VerifiedLandResponse, M2_RESTORE_OPERATION_TYPE,
};
use pqvcs_server_core::config::ProfileSet;
use pqvcs_server_core::enrollment_pins::{publish_pins, EnrollmentPins, PinPublicationState};
use pqvcs_server_core::envelope_v2::EnvelopeV2;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::external_pin::PinFile;
use pqvcs_server_core::land_receipt::TAG as LAND_RECEIPT_TAG;
use pqvcs_server_core::rec_codec::{HashAlg, TypedId};
use pqvcs_server_core::storage::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_core::wire::ALG_COMPOSITE_RFC;
use pqvcs_server_sim::{SimFs, SimStorageOperation};

use crate::common::{b, fill_id as id};
fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn d(fill: u8) -> Vec<u8> {
    b(&[fill; 16])
}

fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}

fn id_bytes(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}

fn content_id(bytes: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: digest(&SHA384, bytes).as_ref().to_vec(),
    }
}

fn signed_header() -> Vec<u8> {
    [
        b(b"pqvcs-profile-default-v1"),
        b(ALG_COMPOSITE_RFC),
        [(2u32).to_be_bytes().to_vec(), [k(0x01), k(0x02)].concat()].concat(),
    ]
    .concat()
}

fn receipt_bytes(entry_fill: u8, envelope_fill: u8) -> Vec<u8> {
    [
        LAND_RECEIPT_TAG.to_vec(),
        signed_header(),
        d(0xd0),
        d(0xa0),
        d(0x10),
        d(0x11),
        u64be(41),
        u64be(6),
        id_bytes(entry_fill),
        id_bytes(0x21),
        id_bytes(envelope_fill),
        u64be(42),
        id_bytes(0x23),
        k(0x30),
        u64be(3),
        u64be(1_000),
        u64be(500),
        u64be(1),
        u64be(1),
    ]
    .concat()
}

fn land() -> EnvelopeV2 {
    EnvelopeV2 {
        index: 6,
        prev_entry_hash: vec![0; 48],
        entry_id: vec![0x20; 48],
        signature_hash: vec![0x40; 48],
        server_time_ms: 1_000,
        identity_position: 1,
        domain: [0xd0; 16],
        journal: [0x10; 16],
        seq: 41,
        repo: [0xa0; 16],
        merge_record: Vec::new(),
        evidence_ref: vec![1; 48],
        policy_ref: vec![2; 48],
        time_ref: vec![3; 48],
        identity_size: 2,
        identity_root: vec![4; 48],
    }
}

fn cursor(main_size: u64, main_fill: u8) -> RemoteCursor {
    RemoteCursor {
        domain: [0xd0; 16],
        repo: [0xa0; 16],
        journal_log: [0x10; 16],
        repo_log: [0x11; 16],
        main_size,
        main: id(main_fill),
        journal_size: 42,
        journal_root: id(0x23),
        publication_serial: 8,
        publication_head: id(0x24),
        receipt_bytes: Vec::new(),
    }
}

fn response() -> VerifiedLandResponse {
    let mut cursor = cursor(7, 0x20);
    cursor.receipt_bytes = Vec::new();
    VerifiedLandResponse {
        receipt_bytes: receipt_bytes(0x20, 0x22),
        land: land(),
        land_hash: vec![0x22; 48],
        cursor,
    }
}

fn intent(token: u8) -> LandIntentInput {
    LandIntentInput {
        token: [token; 16],
        canonical_payload: b"canonical land payload".to_vec(),
        signed_intent: b"exact signed intent".to_vec(),
        entry: id(0x20),
        base_main_size: 6,
        base_main: id(0x1f),
    }
}

fn pin(seed: u8) -> PinFile {
    PinFile {
        domain: [20; 16],
        genesis: id(seed),
        root_profile: b"pqvcs-profile-strict-v1".to_vec(),
        root_alg: b"ML-DSA-87".to_vec(),
        root_public: vec![seed; 64],
        root_id: [seed.wrapping_add(1); 48],
        native_hash: b"sha384".to_vec(),
        region: b"test-region".to_vec(),
        owner: [seed.wrapping_add(2); 16],
        owner_typed_pk: [b(b"ML-DSA-87"), b(&[seed; 2592])].concat(),
        recovery: [seed.wrapping_add(3); 48],
        policy: [seed.wrapping_add(4); 48],
        origin: b"https://server.example.invalid".to_vec(),
        roster: [seed.wrapping_add(5); 48],
        publisher_note_key: vec![seed; 32],
        write_floor: 2,
        storage_role: 1,
        legacy: vec![],
    }
}

fn heads() -> Vec<pqvcs_server_core::enrollment_pins::VerifiedHead> {
    vec![
        pqvcs_server_core::enrollment_pins::VerifiedHead {
            log: [1; 16],
            size: 4,
            root: id(0x31),
        },
        pqvcs_server_core::enrollment_pins::VerifiedHead {
            log: [2; 16],
            size: 6,
            root: id(0x32),
        },
    ]
}

fn pins() -> EnrollmentPins {
    EnrollmentPins::pinned(pin(40), heads()).expect("pinned")
}

fn install_pins(sim: &mut SimFs, paths: &ClientRemotePaths, pins: &EnrollmentPins) {
    publish_pins(sim, paths.pins(), PinPublicationState::InitialInstall, pins)
        .expect("install pins");
    sim.sync_dir(&paths.pins().parent()).expect("sync pins");
}

fn paths() -> ClientRemotePaths {
    ClientRemotePaths::new(
        StoragePath::parse(b".sor/remotes/origin/pins").expect("pins"),
        StoragePath::parse(b".sor/remotes/origin/land-outbox").expect("outbox"),
        StoragePath::parse(b".sor/remotes/origin/cursor").expect("cursor"),
        StoragePath::parse(b".sor/remotes/origin/objects").expect("objects"),
    )
    .expect("paths")
}

#[test]
fn atc04_at08_land_intent_survives_crash_before_send_and_completion_is_exact() {
    let paths = paths();
    let pins = pins();
    let mut sim = SimFs::new();
    install_pins(&mut sim, &paths, &pins);
    let first = begin_land(&mut sim, &paths, &pins, intent(7)).expect("begin");
    let LandBeginOutcome::Send(plan) = first else {
        panic!("first begin must produce a send plan");
    };
    assert!(!plan.resumed);
    assert!(sim.dir_was_synced(&paths.outbox().parent()));

    sim.crash();
    let second = begin_land(&mut sim, &paths, &pins, intent(7)).expect("resume");
    let LandBeginOutcome::Send(resumed) = second else {
        panic!("crash retry must resume the exact intent");
    };
    assert!(resumed.resumed);
    assert_eq!(resumed.signed_intent, b"exact signed intent");
    assert_eq!(resumed.entry, id(0x20));

    let report = complete_land(&mut sim, &paths, &ProfileSet::all(), response()).expect("complete");
    assert_eq!(report.main_size, 7);
    assert_eq!(report.main, id(0x20));
    assert!(!report.recovered);
    let cursor_bytes = sim
        .volatile_bytes(paths.cursor())
        .expect("cursor bytes")
        .to_vec();
    let stored_cursor = RemoteCursor::decode(&cursor_bytes).expect("stored cursor");
    assert_eq!(stored_cursor.receipt_bytes, receipt_bytes(0x20, 0x22));
    let outbox_bytes = sim
        .volatile_bytes(paths.outbox())
        .expect("outbox bytes")
        .to_vec();
    let stored_outbox = LandOutbox::decode(&outbox_bytes).expect("stored outbox");
    assert_eq!(stored_outbox.state(), LandOutboxState::Completed);
    assert!(sim.dir_was_synced(&paths.cursor().parent()));
    assert!(sim.dir_was_synced(&paths.outbox().parent()));

    let again = complete_land(&mut sim, &paths, &ProfileSet::all(), response()).expect("retry");
    assert!(again.recovered);
}

#[test]
fn atc04_crash_after_receipt_cursor_uses_pending_entry_and_exact_proof() {
    let paths = paths();
    let pins = pins();
    let mut sim = SimFs::new();
    install_pins(&mut sim, &paths, &pins);
    begin_land(&mut sim, &paths, &pins, intent(8)).expect("begin");
    let response = response();
    let partial_cursor = response
        .cursor
        .with_receipt(response.receipt_bytes.clone())
        .encode()
        .expect("cursor encode");
    sim.publish(paths.cursor(), &partial_cursor, PublishMode::NoReplace)
        .expect("simulate durable partial completion");
    sim.sync_dir(&paths.cursor().parent()).expect("sync cursor");

    let report = complete_land(&mut sim, &paths, &ProfileSet::all(), response).expect("recover");
    assert_eq!(report.receipt.entry.1, vec![0x20; 48]);
    let bytes = sim.volatile_bytes(paths.outbox()).expect("outbox").to_vec();
    assert_eq!(
        LandOutbox::decode(&bytes).expect("decode").state(),
        LandOutboxState::Completed
    );
}

#[test]
fn atc04_land_refuses_token_payload_mismatch_pending_conflict_and_wrong_receipt() {
    let paths = paths();
    let pins = pins();
    let mut sim = SimFs::new();
    install_pins(&mut sim, &paths, &pins);
    begin_land(&mut sim, &paths, &pins, intent(9)).expect("begin");
    let mut reused = intent(9);
    reused.canonical_payload = b"different payload".to_vec();
    assert_eq!(
        begin_land(&mut sim, &paths, &pins, reused),
        Err(ClientLandSyncError::TokenPayloadMismatch)
    );
    assert_eq!(
        begin_land(&mut sim, &paths, &pins, intent(10)),
        Err(ClientLandSyncError::PendingIntentConflict)
    );

    let mut wrong = response();
    wrong.receipt_bytes = receipt_bytes(0x99, 0x22);
    assert!(complete_land(&mut sim, &paths, &ProfileSet::all(), wrong).is_err());
    assert!(sim.volatile_bytes(paths.cursor()).is_none());
    let bytes = sim.volatile_bytes(paths.outbox()).expect("outbox").to_vec();
    assert_eq!(
        LandOutbox::decode(&bytes).expect("decode").state(),
        LandOutboxState::Pending
    );
}

#[test]
fn at08_fetch_flushes_and_rereads_objects_before_remote_cursor_without_localop() {
    let paths = paths();
    let mut sim = SimFs::new();
    let bytes = b"fetched object bytes".to_vec();
    let object = FetchedObject::new(content_id(&bytes), bytes.clone()).expect("object");
    let objects = vec![object];
    let closure = fetch_closure_digest(HashAlg::Sha384, &objects).expect("closure");
    let fetch = VerifiedFetch::new(objects, closure, cursor(7, 0x20)).expect("fetch");
    let report = apply_verified_fetch(&mut sim, &paths, &fetch).expect("apply");
    assert_eq!(report.objects_written, 1);
    assert_eq!(report.objects_existing, 0);
    assert!(!report.writes_localop);
    assert!(!report.moves_local_main);
    assert!(sim.dir_was_synced(paths.objects()));
    let object_parent =
        StoragePath::parse(b".sor/remotes/origin/objects/sha384").expect("object parent");
    assert!(sim.dir_was_synced(&object_parent));
    assert!(sim.dir_was_synced(&paths.cursor().parent()));

    let again = apply_verified_fetch(&mut sim, &paths, &fetch).expect("idempotent");
    assert_eq!(again.objects_written, 0);
    assert_eq!(again.objects_existing, 1);
}

#[test]
fn atc04_fetch_cursor_rollback_and_existing_object_mutation_fail_before_cursor_switch() {
    let paths = paths();
    let mut sim = SimFs::new();
    let bytes = b"object one".to_vec();
    let object = FetchedObject::new(content_id(&bytes), bytes.clone()).expect("object");
    let objects = vec![object.clone()];
    let closure = fetch_closure_digest(HashAlg::Sha384, &objects).expect("closure");
    let fetch = VerifiedFetch::new(objects, closure.clone(), cursor(7, 0x20)).expect("fetch");
    apply_verified_fetch(&mut sim, &paths, &fetch).expect("initial");

    let rollback = VerifiedFetch::new(vec![object], closure, cursor(6, 0x20)).expect("rollback");
    assert!(matches!(
        apply_verified_fetch(&mut sim, &paths, &rollback),
        Err(ClientLandSyncError::CursorRollback { field: "main" })
    ));
    let stored = RemoteCursor::decode(sim.volatile_bytes(paths.cursor()).expect("cursor"))
        .expect("decode cursor");
    assert_eq!(stored.main_size, 7);

    let object_path = StoragePath::parse(
        &[
            b".sor/remotes/origin/objects/sha384/".to_vec(),
            hex(&content_id(&bytes).digest),
        ]
        .concat(),
    )
    .expect("object path");
    let metadata = sim.stat(&object_path).expect("object metadata");
    sim.publish(
        &object_path,
        b"mutated bytes",
        PublishMode::ReplaceExpected {
            generation: metadata.generation,
            fence: metadata.fence,
        },
    )
    .expect("mutate object");
    assert_eq!(
        apply_verified_fetch(&mut sim, &paths, &fetch),
        Err(ClientLandSyncError::ObjectIntegrity {
            field: "object.existing"
        })
    );
}

fn hex(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::new();
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)]);
        out.push(HEX[usize::from(byte & 0x0f)]);
    }
    out
}

#[test]
fn atc04_explicit_restore_is_existing_type_five_with_rescue_not_fetch_localop() {
    let cursor = cursor(7, 0x20);
    let revision = FetchedRevisionRef {
        revision: id(0x20),
        in_verified_closure: true,
    };
    let plan = plan_explicit_restore(&cursor, &revision, true).expect("restore plan");
    assert_eq!(plan.operation_type, M2_RESTORE_OPERATION_TYPE);
    assert_eq!(plan.operation_type, op_type::RESTORE);
    assert!(plan.rescue_required);
    assert!(plan.uses_real_m2_transaction);

    let not_fetched = FetchedRevisionRef {
        revision: id(0x99),
        in_verified_closure: false,
    };
    assert!(plan_explicit_restore(&cursor, &not_fetched, false).is_err());
}

#[test]
fn at08_storage_fault_before_intent_send_is_exact_and_no_send_plan_is_returned() {
    let paths = paths();
    let pins = pins();
    let mut sim = SimFs::new();
    install_pins(&mut sim, &paths, &pins);
    sim.inject_failure(SimStorageOperation::Publish, StorageFailure::Busy);
    assert_eq!(
        begin_land(&mut sim, &paths, &pins, intent(11)),
        Err(ClientLandSyncError::Storage(StorageFailure::Busy))
    );
    assert!(sim.volatile_bytes(paths.outbox()).is_none());
}

#[test]
fn atc04_missing_established_pin_refuses_land_before_intent_publication() {
    let paths = paths();
    let pins = pins();
    let mut sim = SimFs::new();
    assert_eq!(
        begin_land(&mut sim, &paths, &pins, intent(12)),
        Err(ClientLandSyncError::MissingState("pin"))
    );
    assert!(sim.volatile_bytes(paths.outbox()).is_none());
}
