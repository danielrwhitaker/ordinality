use pqvcs_server_admission::history_checker::{
    check_real_process_history, HistoryCheckOutcome, HistoryCheckerErrorKind, HistoryCheckerLimits,
    HistoryContradiction, HistoryContradictionKind, HistoryInconclusive,
    HistoryInconclusiveDimension, HISTORY_CHECKER_SCHEMA,
};
use pqvcs_server_admission::real_process_recorder::{
    InvocationOperation, PostRecoveryReadKind, RealProcessEvent, RealProcessEventKind,
    RealProcessRequestId,
};
use pqvcs_server_admission::real_process_recorder::{
    RealProcessIdentity, RealProcessRole, ResponseObservation,
};
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted_types::prepare::HeadPosition;
use pqvcs_server_hosted_types::prepare::IfMatch;

fn token(value: u64) -> RequestToken {
    RequestToken::from_u64(value)
}

fn head(index: u64, fill: u8) -> HeadPosition {
    HeadPosition {
        index,
        entry_id: vec![fill; HashAlg::Sha384.width()],
    }
}

fn actor() -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [9; 16])
}

fn invocation_event(
    sequence: u64,
    request: u64,
    token_value: u64,
    payload_fill: u8,
    conditional: Option<HeadPosition>,
) -> RealProcessEvent {
    RealProcessEvent {
        sequence,
        monotonic_ns: sequence,
        actor: actor(),
        domain: [7; 16],
        kind: RealProcessEventKind::Invocation {
            request_id: RealProcessRequestId::from_u64(request),
            operation: InvocationOperation::land_submit(
                token(token_value),
                conditional.map(|expected_head| IfMatch {
                    expected_head,
                    deny_generation: 0,
                    policy_generation: 0,
                }),
            ),
            request_digest: TypedId::sha384_filled(payload_fill),
            request_bytes: vec![payload_fill, 1],
            client_pin: None,
        },
    }
}

fn response_event(
    sequence: u64,
    request: u64,
    head_position: HeadPosition,
    receipt_fill: u8,
) -> RealProcessEvent {
    let mut outcome = ResponseObservation::accepted(200);
    outcome.head = Some(head_position);
    outcome.receipt = Some(TypedId::sha384_filled(receipt_fill));
    RealProcessEvent {
        sequence,
        monotonic_ns: sequence,
        actor: actor(),
        domain: [7; 16],
        kind: RealProcessEventKind::Response {
            request_id: RealProcessRequestId::from_u64(request),
            outcome,
            response_digest: TypedId::sha384_filled(receipt_fill),
            response_bytes: vec![receipt_fill, 2],
            client_pin: None,
        },
    }
}

fn limits() -> HistoryCheckerLimits {
    HistoryCheckerLimits::interface_default()
}

#[test]
fn exact_retry_linearizes_as_one_effect() {
    let first_head = head(1, 0x31);
    let events = vec![
        invocation_event(1, 1, 50, 0x41, None),
        response_event(2, 1, first_head.clone(), 0x51),
        invocation_event(3, 2, 50, 0x41, None),
        response_event(4, 2, first_head, 0x51),
    ];
    let outcome = check_real_process_history(&events, limits()).expect("valid input");
    let HistoryCheckOutcome::Legal(report) = outcome else {
        panic!("expected legal serialization: {outcome:?}");
    };
    assert_eq!(report.schema, HISTORY_CHECKER_SCHEMA);
    assert_eq!(report.operations_checked, 2);
}

#[test]
fn divergent_exact_retry_is_twin_commit_or_retry_divergence() {
    let events = vec![
        invocation_event(1, 1, 50, 0x41, None),
        response_event(2, 1, head(1, 0x31), 0x51),
        invocation_event(3, 2, 50, 0x41, None),
        response_event(4, 2, head(2, 0x32), 0x52),
    ];
    let outcome = check_real_process_history(&events, limits()).expect("valid input");
    assert!(matches!(
        outcome,
        HistoryCheckOutcome::Contradiction(HistoryContradiction {
            kind: HistoryContradictionKind::RetryDivergence | HistoryContradictionKind::TwinCommit,
            ..
        })
    ));
}

#[test]
fn conflicting_payload_successes_under_one_token_are_twin_commit() {
    let events = vec![
        invocation_event(1, 1, 50, 0x41, None),
        response_event(2, 1, head(1, 0x31), 0x51),
        invocation_event(3, 2, 50, 0x42, None),
        response_event(4, 2, head(2, 0x32), 0x52),
    ];
    let outcome = check_real_process_history(&events, limits()).expect("valid input");
    let HistoryCheckOutcome::Contradiction(contradiction) = outcome else {
        panic!("expected conflicting-token twin commit: {outcome:?}");
    };
    assert_eq!(contradiction.kind, HistoryContradictionKind::TwinCommit);
    assert_eq!(contradiction.operations.len(), 2);
}

#[test]
fn operation_bound_is_inconclusive_not_pass() {
    let events = vec![
        invocation_event(1, 1, 50, 0x41, None),
        response_event(2, 1, head(1, 0x31), 0x51),
        invocation_event(3, 2, 51, 0x42, None),
        response_event(4, 2, head(2, 0x32), 0x52),
    ];
    let outcome = check_real_process_history(
        &events,
        HistoryCheckerLimits {
            max_operations: 0,
            max_search_nodes: 1,
        },
    );
    assert_eq!(
        outcome.expect_err("zero operation bound").kind,
        HistoryCheckerErrorKind::BoundExceeded
    );
    let outcome = check_real_process_history(
        &events,
        HistoryCheckerLimits {
            max_operations: 1,
            max_search_nodes: 16,
        },
    )
    .expect("valid input");
    assert!(matches!(
        outcome,
        HistoryCheckOutcome::Inconclusive(HistoryInconclusive {
            dimension: HistoryInconclusiveDimension::Operations,
            ..
        })
    ));
}

#[test]
fn rollback_after_acknowledgement_has_no_legal_serialization() {
    let mut final_outcome = ResponseObservation::accepted(200);
    final_outcome.head = Some(HeadPosition::genesis());
    let final_read = RealProcessEvent {
        sequence: 5,
        monotonic_ns: 5,
        actor: actor(),
        domain: [7; 16],
        kind: RealProcessEventKind::PostRecoveryRead {
            request_id: RealProcessRequestId::from_u64(9),
            after_restart: 1,
            kind: PostRecoveryReadKind::FinalState,
            outcome: final_outcome,
            read_digest: TypedId::sha384_filled(0x99),
            read_bytes: vec![0x99],
            client_pin: None,
        },
    };
    let restart = RealProcessEvent {
        sequence: 4,
        monotonic_ns: 4,
        actor: actor(),
        domain: [7; 16],
        kind: RealProcessEventKind::Restart {
            restart_ordinal: 1,
            cause: pqvcs_server_admission::real_process_recorder::RestartCause::ProcessKill,
            boundary_label: b"test".to_vec(),
        },
    };
    let events = vec![
        invocation_event(1, 1, 50, 0x41, None),
        response_event(2, 1, head(1, 0x31), 0x51),
        restart,
        final_read,
    ];
    let outcome = check_real_process_history(&events, limits()).expect("valid input");
    let HistoryCheckOutcome::Contradiction(contradiction) = outcome else {
        panic!("expected contradiction: {outcome:?}");
    };
    assert_eq!(
        contradiction.kind,
        HistoryContradictionKind::FinalStateMismatch
    );
    assert!(!contradiction.operations.is_empty());
}

#[test]
fn unresolved_pending_unknown_is_reported_not_failed() {
    let events = vec![invocation_event(1, 1, 50, 0x41, None)];
    let outcome = check_real_process_history(&events, limits()).expect("valid input");
    let HistoryCheckOutcome::Legal(report) = outcome else {
        panic!("pending unknown must not itself fail: {outcome:?}");
    };
    assert_eq!(report.domains[0].pending_unknowns.len(), 1);
}

#[test]
fn malformed_response_pairing_is_input_error() {
    let response = response_event(1, 99, head(1, 0x31), 0x51);
    let error = check_real_process_history(&[response], limits()).expect_err("unpaired response");
    assert_eq!(error.kind, HistoryCheckerErrorKind::MalformedInput);
    assert_eq!(error.field, "request_id");
}
