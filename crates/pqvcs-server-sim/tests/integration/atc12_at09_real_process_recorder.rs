use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::real_process_recorder::{
    InvocationCapture, InvocationOperation, PostRecoveryReadCapture, PostRecoveryReadKind,
    RealProcessCompletion, RealProcessIdentity, RealProcessRecorder, RealProcessRecorderErrorKind,
    RealProcessRecorderLimits, RealProcessRecorderPaths, RealProcessRequestId, RealProcessRole,
    ResponseCapture, ResponseObservation, RestartCapture, RestartCause, WitnessBoundDimension,
};
use pqvcs_server_core::request_index::RequestToken;
use pqvcs_server_core::storage::StoragePath;
use pqvcs_server_sim::SimFs;

use crate::common::fill_id as typed_id;
fn metadata() -> pqvcs_server_core::real_process_recorder::RealProcessRunMetadata {
    pqvcs_server_core::real_process_recorder::RealProcessRunMetadata {
        run_id: [0x61; 16],
        profile: b"AT-C12/AT-09-real-process".to_vec(),
        run_seed: b"real-process-seed-0001".to_vec(),
        server_version: b"pqvcs-server-test".to_vec(),
        client_version: b"pqvcs-client-test".to_vec(),
        recorder_version: b"real-process-recorder-v1".to_vec(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH).into_bytes(),
        fixture_digest: typed_id(0x62),
        native_hash: NativeHash::Sha384,
    }
}

fn paths() -> RealProcessRecorderPaths {
    RealProcessRecorderPaths::new(
        StoragePath::parse(b"real-process/history").expect("valid recorder path"),
    )
}

fn limits() -> RealProcessRecorderLimits {
    RealProcessRecorderLimits::interface_default()
}

fn client(instance: u8) -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [instance; 16])
}

fn authority() -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Authority, [0xa0; 16])
}

fn domain() -> [u8; 16] {
    [0xd0; 16]
}

fn pin(tag: u8) -> Vec<u8> {
    [b"pqvcs-test-pin/v1".as_slice(), &[tag]].concat()
}

fn invocation(id: u64, monotonic_ns: u64) -> InvocationCapture {
    InvocationCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: client(0xc1),
        domain: domain(),
        monotonic_ns,
        operation: InvocationOperation::land_submit(RequestToken::from_u64(500 + id), None),
        request_bytes: format!("canonical-land-request-{id}").into_bytes(),
        client_pin: Some(pin(id as u8)),
    }
}

fn response(id: u64, monotonic_ns: u64) -> ResponseCapture {
    ResponseCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: client(0xc1),
        domain: domain(),
        monotonic_ns,
        outcome: ResponseObservation::accepted(200),
        response_bytes: format!("canonical-land-response-{id}").into_bytes(),
        client_pin: Some(pin(id as u8)),
    }
}

fn restart(monotonic_ns: u64) -> RestartCapture {
    RestartCapture {
        actor: authority(),
        domain: domain(),
        monotonic_ns,
        cause: RestartCause::ProcessKill,
        boundary_label: b"after-directory-sync".to_vec(),
    }
}

fn post_read(id: u64, monotonic_ns: u64, after_restart: u64) -> PostRecoveryReadCapture {
    PostRecoveryReadCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: client(0xc2),
        domain: domain(),
        monotonic_ns,
        after_restart,
        kind: PostRecoveryReadKind::FinalState,
        outcome: ResponseObservation::accepted(200),
        read_bytes: format!("post-recovery-read-{id}").into_bytes(),
        client_pin: Some(pin(id as u8)),
    }
}

fn create(fs: &mut SimFs) -> RealProcessRecorder {
    RealProcessRecorder::create(fs, paths(), metadata(), limits()).expect("create recorder")
}

fn populate(recorder: &mut RealProcessRecorder, fs: &mut SimFs) {
    recorder
        .capture_invocation(fs, invocation(1, 10))
        .expect("capture invocation");
    recorder
        .capture_response(fs, response(1, 20))
        .expect("capture response");
    recorder
        .capture_restart(fs, restart(30))
        .expect("capture restart");
    recorder
        .capture_post_recovery_read(fs, post_read(2, 40, 1))
        .expect("capture post-recovery read");
}

#[test]
fn atc12_events_pins_restart_and_read_roundtrip_through_exact_reopen() {
    let mut fs = SimFs::new();
    let mut recorder = create(&mut fs);
    populate(&mut recorder, &mut fs);
    assert_eq!(recorder.len(), 4);
    assert!(recorder.unresolved_requests().is_empty());

    let first_seal = recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("seal complete witness");
    assert!(!first_seal.reused_existing_seal);
    assert_eq!(first_seal.witness.event_count, 4);
    assert_eq!(first_seal.witness.invocation_count, 1);
    assert_eq!(first_seal.witness.response_count, 1);
    assert_eq!(first_seal.witness.restart_count, 1);
    assert_eq!(first_seal.witness.post_recovery_read_count, 1);
    assert_eq!(first_seal.witness.client_pin_digests.len(), 2);
    assert!(first_seal.witness.unresolved_requests.is_empty());

    let second_seal = recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("exact seal retry");
    assert!(second_seal.reused_existing_seal);
    assert_eq!(second_seal.witness, first_seal.witness);

    let mut reopened = RealProcessRecorder::open(&mut fs, paths()).expect("reopen sealed history");
    assert_eq!(reopened.events(), recorder.events());
    assert_eq!(reopened.completion(), Some(RealProcessCompletion::Complete));
    assert_eq!(reopened.witness(), Some(first_seal.witness.clone()));
    assert_eq!(reopened.metadata().platform, metadata().platform);
    assert_eq!(
        reopened
            .seal(
                &mut fs,
                RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::Events,)
            )
            .expect_err("conflicting seal")
            .kind,
        RealProcessRecorderErrorKind::SealConflict
    );
}

#[test]
fn atc12_unique_ids_monotonicity_scope_restart_and_bounds_refusals_are_exact() {
    let mut fs = SimFs::new();
    let mut recorder = create(&mut fs);
    recorder
        .capture_invocation(&mut fs, invocation(1, 10))
        .expect("first invocation");
    let baseline_len = recorder.len();
    let baseline_bytes = fs
        .volatile_bytes(&paths().history)
        .expect("history bytes")
        .to_vec();

    let duplicate = recorder
        .capture_invocation(&mut fs, invocation(1, 11))
        .expect_err("duplicate request ID");
    assert_eq!(
        duplicate.kind,
        RealProcessRecorderErrorKind::DuplicateRequestId
    );
    assert_eq!(duplicate.field, "request_id");
    assert_eq!(duplicate.position, baseline_len);
    assert_eq!(
        fs.volatile_bytes(&paths().history)
            .expect("unchanged history"),
        baseline_bytes.as_slice(),
        "validation refusal happens before any storage mutation"
    );

    let mut unknown_response = response(9, 11);
    unknown_response.request_id = RealProcessRequestId::from_u64(9);
    assert_eq!(
        recorder
            .capture_response(&mut fs, unknown_response)
            .expect_err("unknown response")
            .kind,
        RealProcessRecorderErrorKind::UnknownRequestId
    );

    let mut regressed = response(1, 9);
    regressed.monotonic_ns = 9;
    assert_eq!(
        recorder
            .capture_response(&mut fs, regressed)
            .expect_err("regressed time")
            .kind,
        RealProcessRecorderErrorKind::NonMonotonic
    );

    recorder
        .capture_response(&mut fs, response(1, 11))
        .expect("valid response");
    assert_eq!(
        recorder
            .capture_response(&mut fs, response(1, 12))
            .expect_err("duplicate response")
            .kind,
        RealProcessRecorderErrorKind::DuplicateResponse
    );

    assert_eq!(
        recorder
            .capture_post_recovery_read(&mut fs, post_read(3, 13, 1))
            .expect_err("read before restart")
            .kind,
        RealProcessRecorderErrorKind::UnknownRestart
    );

    let mut wrong_actor = invocation(4, 13);
    wrong_actor.actor = client(0xc3);
    recorder
        .capture_invocation(&mut fs, wrong_actor)
        .expect("new process invocation");
    let mut mismatched = response(4, 14);
    mismatched.actor = client(0xc1);
    assert_eq!(
        recorder
            .capture_response(&mut fs, mismatched)
            .expect_err("actor mismatch")
            .kind,
        RealProcessRecorderErrorKind::ScopeMismatch
    );

    assert_eq!(recorder.events()[0].sequence, 1);
}

#[test]
fn atc12_capture_bounds_refuse_without_truncating_or_passing() {
    let mut fs = SimFs::new();
    let mut bounded = limits();
    bounded.max_payload_bytes = 8;
    let mut recorder = RealProcessRecorder::create(&mut fs, paths(), metadata(), bounded)
        .expect("create bounded recorder");
    let error = recorder
        .capture_invocation(&mut fs, invocation(1, 10))
        .expect_err("oversized payload");
    assert_eq!(error.kind, RealProcessRecorderErrorKind::BoundsExceeded);
    assert_eq!(error.field, "request_bytes");
    assert_eq!(recorder.len(), 0);

    recorder
        .seal(
            &mut fs,
            RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::PayloadBytes),
        )
        .expect("seal bounded witness");
    let witness = recorder.witness().expect("bounded witness");
    assert_eq!(
        witness.completion,
        RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::PayloadBytes)
    );
    assert_eq!(witness.event_count, 0);
}

#[test]
fn atc12_stale_writer_is_refused_and_recovered_writer_can_continue_exact_prefix() {
    let mut fs = SimFs::new();
    let mut first = create(&mut fs);
    let mut stale = RealProcessRecorder::open(&mut fs, paths()).expect("open empty writer");
    first
        .capture_invocation(&mut fs, invocation(1, 10))
        .expect("first writer advances history");

    let error = stale
        .capture_invocation(&mut fs, invocation(2, 20))
        .expect_err("stale writer must lose compare-and-publish");
    assert_eq!(error.kind, RealProcessRecorderErrorKind::Storage);
    assert!(matches!(
        error.storage,
        Some(StorageFailure::GenerationMismatch { .. })
    ));
    assert_eq!(stale.len(), 0);
    assert_eq!(
        stale
            .capture_invocation(&mut fs, invocation(3, 30))
            .expect_err("poisoned uncertain writer")
            .kind,
        RealProcessRecorderErrorKind::StorageUncertain
    );

    let mut recovered =
        RealProcessRecorder::open(&mut fs, paths()).expect("recover current writer");
    assert_eq!(recovered.len(), 1);
    recovered
        .capture_invocation(&mut fs, invocation(2, 20))
        .expect("fresh writer continues exact durable prefix");
    assert_eq!(recovered.len(), 2);
}

#[test]
fn atc12_event_capacity_uses_last_slot_and_refuses_the_next_event() {
    let mut fs = SimFs::new();
    let mut bounded = limits();
    bounded.max_events = 2;
    let mut recorder = RealProcessRecorder::create(&mut fs, paths(), metadata(), bounded)
        .expect("create capacity-bounded recorder");
    recorder
        .capture_invocation(&mut fs, invocation(1, 10))
        .expect("first slot");
    recorder
        .capture_response(&mut fs, response(1, 20))
        .expect("last slot");
    let error = recorder
        .capture_restart(&mut fs, restart(30))
        .expect_err("next event beyond capacity");
    assert_eq!(error.kind, RealProcessRecorderErrorKind::BoundsExceeded);
    assert_eq!(error.field, "events");
    assert_eq!(recorder.len(), 2);
    let outcome = recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("complete history at exact capacity");
    assert_eq!(outcome.witness.event_count, 2);
}

#[test]
fn at09_enumerated_crashes_reopen_only_valid_prefix_histories_and_can_continue() {
    let seed = SimFs::new();
    let operation = |fs: &mut SimFs| {
        let mut recorder = create(fs);
        populate(&mut recorder, fs);
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate recorder crashes");
    assert!(runs.len() > 1);

    let mut saw_missing = false;
    let mut saw_empty = false;
    let mut saw_partial = false;
    let mut saw_full = false;
    for run in runs {
        let mut fs = run.into_fs();
        let reopened = match RealProcessRecorder::open(&mut fs, paths()) {
            Ok(recorder) => recorder,
            Err(error) => {
                assert_eq!(error.kind, RealProcessRecorderErrorKind::NotFound);
                saw_missing = true;
                continue;
            }
        };
        if reopened.is_empty() {
            saw_empty = true;
        } else if reopened.len() == 4 {
            saw_full = true;
        } else {
            saw_partial = true;
        }
        assert!(reopened.len() <= 4);
        for (index, event) in reopened.events().iter().enumerate() {
            assert_eq!(event.sequence, index as u64 + 1);
            assert!(event.monotonic_ns <= 40);
        }
        let unresolved = reopened.unresolved_requests();
        assert!(unresolved.len() <= 1);
        let mut continued = reopened;
        continued
            .capture_invocation(&mut fs, invocation(90, 1_000))
            .expect("valid reopened prefix must accept a later unique observation");
        assert!(continued.len() <= 5);
    }
    assert!(
        saw_missing,
        "some crash point must precede durable creation"
    );
    assert!(
        saw_empty,
        "creation itself has a recoverable empty-history point"
    );
    assert!(
        saw_partial,
        "crash enumeration must observe a strict prefix"
    );
    assert!(
        saw_full,
        "the final durable point must contain all four events"
    );
}

#[test]
fn at09_enumerated_crash_during_seal_never_produces_conflicting_witness() {
    let seed = SimFs::new();
    let operation = |fs: &mut SimFs| {
        let mut recorder = create(fs);
        populate(&mut recorder, fs);
        recorder
            .seal(fs, RealProcessCompletion::Complete)
            .expect("seal in seed operation");
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate seal crashes");
    let mut saw_missing = false;
    let mut saw_open = false;
    let mut saw_sealed = false;
    for run in runs {
        let mut fs = run.into_fs();
        let Ok(mut reopened) = RealProcessRecorder::open(&mut fs, paths()) else {
            saw_missing = true;
            continue;
        };
        match reopened.completion() {
            None => {
                saw_open = true;
                let outcome = reopened
                    .seal(&mut fs, RealProcessCompletion::Complete)
                    .expect("complete an open recovered history");
                assert_eq!(outcome.witness.event_count, reopened.len() as u64);
            }
            Some(RealProcessCompletion::Complete) => {
                saw_sealed = true;
                let witness = reopened.witness().expect("sealed witness");
                assert_eq!(witness.event_count, 4);
                assert_eq!(witness.unresolved_requests, Vec::new());
                let retry = reopened
                    .seal(&mut fs, RealProcessCompletion::Complete)
                    .expect("exact retry after recovery");
                assert!(retry.reused_existing_seal);
                assert_eq!(retry.witness, witness);
            }
            Some(RealProcessCompletion::InconclusiveAtBound(_)) => {
                panic!("seed operation only seals complete")
            }
        }
    }
    assert!(saw_missing);
    assert!(saw_open);
    assert!(saw_sealed);
}
