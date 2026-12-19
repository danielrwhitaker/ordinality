use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::history_checker::{
    check_real_process_record, HistoryCheckOutcome, HistoryCheckerLimits, HistoryContradictionKind,
    HistoryInconclusiveDimension,
};
use pqvcs_server_core::prepare::{HeadPosition, IfMatch};
use pqvcs_server_core::real_process_recorder::{
    decode_real_process_history, InvocationCapture, InvocationOperation, PostRecoveryReadCapture,
    PostRecoveryReadKind, RealProcessCompletion, RealProcessIdentity, RealProcessRecorder,
    RealProcessRecorderLimits, RealProcessRecorderPaths, RealProcessRequestId, RealProcessRole,
    ResponseCapture, ResponseObservation, RestartCapture, RestartCause, WitnessBoundDimension,
};
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::request_index::RequestToken;
use pqvcs_server_core::storage::StoragePath;
use pqvcs_server_sim::SimFs;

use crate::common::fill_id as typed_id;
fn head(index: u64, fill: u8) -> HeadPosition {
    HeadPosition {
        index,
        entry_id: vec![fill; HashAlg::Sha384.width()],
    }
}

fn metadata() -> pqvcs_server_core::real_process_recorder::RealProcessRunMetadata {
    pqvcs_server_core::real_process_recorder::RealProcessRunMetadata {
        run_id: [0x71; 16],
        profile: b"AT-C12/AT-09-history-checker".to_vec(),
        run_seed: b"history-checker-seed-0001".to_vec(),
        server_version: b"pqvcs-server-test".to_vec(),
        client_version: b"pqvcs-client-test".to_vec(),
        recorder_version: b"real-process-recorder-v1".to_vec(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH).into_bytes(),
        fixture_digest: typed_id(0x72),
        native_hash: NativeHash::Sha384,
    }
}

fn paths() -> RealProcessRecorderPaths {
    RealProcessRecorderPaths::new(
        StoragePath::parse(b"real-process/history-checker").expect("valid recorder path"),
    )
}

fn actor(instance: u8) -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [instance; 16])
}

fn domain() -> [u8; 16] {
    [0xd2; 16]
}

fn conditional(expected_head: HeadPosition) -> IfMatch {
    IfMatch {
        expected_head,
        deny_generation: 0,
        policy_generation: 0,
    }
}

fn invocation(
    id: u64,
    monotonic_ns: u64,
    token: u64,
    payload_tag: u8,
    expected: Option<HeadPosition>,
) -> InvocationCapture {
    InvocationCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc1),
        domain: domain(),
        monotonic_ns,
        operation: InvocationOperation::land_submit(
            RequestToken::from_u64(token),
            expected.map(conditional),
        ),
        request_bytes: [b"history-checker-land/".as_slice(), &[payload_tag]].concat(),
        client_pin: None,
    }
}

fn success(head_position: HeadPosition, receipt_fill: u8) -> ResponseObservation {
    let mut outcome = ResponseObservation::accepted(200);
    outcome.head = Some(head_position);
    outcome.receipt = Some(typed_id(receipt_fill));
    outcome
}

fn response(
    id: u64,
    monotonic_ns: u64,
    head_position: HeadPosition,
    receipt_fill: u8,
) -> ResponseCapture {
    ResponseCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc1),
        domain: domain(),
        monotonic_ns,
        outcome: success(head_position, receipt_fill),
        response_bytes: [b"history-checker-response/".as_slice(), &[receipt_fill]].concat(),
        client_pin: None,
    }
}

fn restart(monotonic_ns: u64) -> RestartCapture {
    RestartCapture {
        actor: RealProcessIdentity::new(RealProcessRole::Authority, [0xa2; 16]),
        domain: domain(),
        monotonic_ns,
        cause: RestartCause::ProcessKill,
        boundary_label: b"history-checker-boundary".to_vec(),
    }
}

fn final_read(
    id: u64,
    monotonic_ns: u64,
    after_restart: u64,
    head_position: HeadPosition,
) -> PostRecoveryReadCapture {
    PostRecoveryReadCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc2),
        domain: domain(),
        monotonic_ns,
        after_restart,
        kind: PostRecoveryReadKind::FinalState,
        outcome: success(head_position.clone(), 0x90),
        read_bytes: [
            b"history-checker-final/".as_slice(),
            &[head_position.index as u8],
        ]
        .concat(),
        client_pin: None,
    }
}

fn create(fs: &mut SimFs) -> RealProcessRecorder {
    RealProcessRecorder::create(
        fs,
        paths(),
        metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .expect("create recorder")
}

fn finish(
    recorder: &RealProcessRecorder,
    fs: &SimFs,
    completion: RealProcessCompletion,
) -> HistoryCheckOutcome {
    assert_eq!(recorder.completion(), Some(completion));
    let bytes = fs
        .volatile_bytes(&paths().history)
        .expect("canonical history bytes")
        .to_vec();
    let record = decode_real_process_history(&bytes).expect("canonical record revalidates");
    assert_eq!(record.events, recorder.events().to_vec());
    check_real_process_record(&record, HistoryCheckerLimits::interface_default())
        .expect("checked record input")
}

#[allow(clippy::too_many_arguments)]
fn capture_pair(
    recorder: &mut RealProcessRecorder,
    fs: &mut SimFs,
    id: u64,
    token: u64,
    payload_tag: u8,
    expected: Option<HeadPosition>,
    result: HeadPosition,
    receipt: u8,
    start: u64,
) {
    recorder
        .capture_invocation(fs, invocation(id, start, token, payload_tag, expected))
        .expect("capture invocation");
    recorder
        .capture_response(fs, response(id, start + 10, result, receipt))
        .expect("capture response");
}

#[test]
fn atc12_at09_checker_finds_strict_conditional_linearization_from_canonical_bytes() {
    let mut fs = SimFs::new();
    let mut recorder = create(&mut fs);
    let first = head(1, 0x31);
    let second = head(2, 0x32);
    capture_pair(
        &mut recorder,
        &mut fs,
        1,
        8101,
        0x41,
        Some(HeadPosition::genesis()),
        first.clone(),
        0x51,
        10,
    );
    capture_pair(
        &mut recorder,
        &mut fs,
        2,
        8102,
        0x42,
        Some(first),
        second.clone(),
        0x52,
        30,
    );
    recorder
        .capture_restart(&mut fs, restart(50))
        .expect("capture restart");
    recorder
        .capture_post_recovery_read(&mut fs, final_read(3, 60, 1, second))
        .expect("capture final read");
    recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("seal complete");

    let outcome = finish(&recorder, &fs, RealProcessCompletion::Complete);
    let HistoryCheckOutcome::Legal(report) = outcome else {
        panic!("expected legal serialization: {outcome:?}");
    };
    assert_eq!(report.domains.len(), 1);
    assert_eq!(report.domains[0].ordered_requests.len(), 3);
    assert!(report.domains[0].pending_unknowns.is_empty());
}

#[test]
fn atc12_checker_fails_twin_commits_at_one_cas_position() {
    let mut fs = SimFs::new();
    let mut recorder = create(&mut fs);
    capture_pair(
        &mut recorder,
        &mut fs,
        1,
        8201,
        0x41,
        Some(HeadPosition::genesis()),
        head(1, 0x31),
        0x51,
        10,
    );
    capture_pair(
        &mut recorder,
        &mut fs,
        2,
        8202,
        0x42,
        Some(HeadPosition::genesis()),
        head(1, 0x32),
        0x52,
        30,
    );
    recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("seal complete");

    let outcome = finish(&recorder, &fs, RealProcessCompletion::Complete);
    let HistoryCheckOutcome::Contradiction(contradiction) = outcome else {
        panic!("expected twin-commit contradiction: {outcome:?}");
    };
    assert_eq!(contradiction.kind, HistoryContradictionKind::TwinCommit);
    assert_eq!(contradiction.operations.len(), 2);
}

#[test]
fn atc09_checker_fails_lost_acknowledged_prefix_after_restart() {
    let mut fs = SimFs::new();
    let mut recorder = create(&mut fs);
    capture_pair(
        &mut recorder,
        &mut fs,
        1,
        8301,
        0x41,
        Some(HeadPosition::genesis()),
        head(1, 0x31),
        0x51,
        10,
    );
    recorder
        .capture_restart(&mut fs, restart(40))
        .expect("capture restart");
    recorder
        .capture_post_recovery_read(&mut fs, final_read(2, 50, 1, HeadPosition::genesis()))
        .expect("capture rollback read");
    recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("seal complete");

    let outcome = finish(&recorder, &fs, RealProcessCompletion::Complete);
    let HistoryCheckOutcome::Contradiction(contradiction) = outcome else {
        panic!("expected final-state contradiction: {outcome:?}");
    };
    assert_eq!(
        contradiction.kind,
        HistoryContradictionKind::FinalStateMismatch
    );
}

#[test]
fn atc09_bounded_or_unsealed_canonical_capture_is_inconclusive_not_pass() {
    let mut fs = SimFs::new();
    let mut recorder = create(&mut fs);
    capture_pair(
        &mut recorder,
        &mut fs,
        1,
        8401,
        0x41,
        Some(HeadPosition::genesis()),
        head(1, 0x31),
        0x51,
        10,
    );
    recorder
        .seal(
            &mut fs,
            RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::Events),
        )
        .expect("seal bounded");

    let outcome = finish(
        &recorder,
        &fs,
        RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::Events),
    );
    let HistoryCheckOutcome::Inconclusive(inconclusive) = outcome else {
        panic!("bounded capture must be inconclusive: {outcome:?}");
    };
    assert_eq!(
        inconclusive.dimension,
        HistoryInconclusiveDimension::CaptureIncomplete
    );
}
