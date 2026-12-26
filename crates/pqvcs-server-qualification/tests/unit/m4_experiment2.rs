use pqvcs_server_qualification::m4_experiment2::{
    check_experiment2_row, classify_repository_path, evaluate_matrix, evaluate_pass_bar,
    required_matrix_expectations, AttemptKey, ClientOutcomeKind, ClientResult, EvidenceDigests,
    Experiment2Error, Experiment2Row, ExperimentPlatform, ExperimentProvenance, ExperimentTopology,
    IdeKind, LandAttemptRecord, LandFact, LocalOperationLane, LocalOperationObservation,
    MatrixRowStatus, MeasurementEvidence, PassBarMeasurement, PathAccess, PathActor,
    PathObservation, RepositoryArea, SpanMeasurement, M2_RESTORE_OPERATION_TYPE,
    M3_GIT_EXPORT_OPERATION_TYPE, M4_EXPERIMENT2_SCHEMA, NH13_SPAN_NAMES,
    TIER2_PASS_BAR_ELAPSED_MS, TIER2_PASS_BAR_ENTRIES,
};
use std::collections::BTreeSet;

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn measurement() -> MeasurementEvidence {
    let spans = NH13_SPAN_NAMES
        .iter()
        .map(|name| SpanMeasurement::new(*name, 4, 1, 5).expect("span"))
        .collect();
    MeasurementEvidence {
        spans,
        overlapping_span_accounting: true,
        queueing_samples: Some(4),
        contention_samples: Some(4),
        object_wait_samples: Some(4),
        receipt_persistence_samples: Some(4),
        unavailable_pre_final_replies: Some(0),
        cache_state_label: "warm".to_string(),
        hardware_label: "test-hardware".to_string(),
        filesystem_label: "test-filesystem".to_string(),
        latency_summary_digest: digest(40),
        command_trace_digest: digest(41),
    }
}

fn fact(fill: u8, serial: u64) -> LandFact {
    LandFact {
        receipt_digest: digest(fill),
        remote_head_digest: digest(fill.wrapping_add(1)),
        serial,
    }
}

fn attempt(writer: u32, path: &'static [u8], fact_fill: u8) -> LandAttemptRecord {
    let finality = fact(fact_fill, 3);
    LandAttemptRecord {
        key: AttemptKey {
            writer,
            repo: [0x42; 16],
            token: [writer as u8; 16],
        },
        payload_digest: digest(fact_fill.wrapping_add(20)),
        touched_paths: BTreeSet::from([path.to_vec()]),
        durable: Some(fact(fact_fill, 2)),
        finality: Some(finality),
        results: vec![ClientResult {
            kind: ClientOutcomeKind::Success,
            exposed: Some(finality),
            visible_serial: 3,
        }],
    }
}

/// Builds a positive row; integration tests reuse this shape through the public API.
pub(crate) fn row(
    platform: ExperimentPlatform,
    ide: IdeKind,
    topology: ExperimentTopology,
) -> Experiment2Row {
    let paths: [&'static [u8]; 2] = match topology {
        ExperimentTopology::SingleMainConflictingPaths => [b"same.txt", b"same.txt"],
        _ => [b"a.txt", b"b.txt"],
    };
    let mut attempts = vec![attempt(0, paths[0], 7), attempt(1, paths[1], 9)];
    if topology == ExperimentTopology::DistinctRepositories {
        attempts[1].key.repo = [0x43; 16];
    }
    Experiment2Row {
        provenance: ExperimentProvenance::M4ConcurrentServerLand,
        platform,
        ide,
        topology,
        writers: 2,
        max_in_flight: 2,
        seed: 42,
        digests: EvidenceDigests {
            input: digest(1),
            environment: digest(2),
            executable: digest(3),
            dependencies: digest(4),
        },
        attempts,
        path_observations: vec![PathObservation {
            actor: PathActor::IdeGitCommand,
            access: PathAccess::Metadata,
            path: b".ord".to_vec(),
        }],
        local_operations: vec![LocalOperationObservation {
            lane: LocalOperationLane::GitBridge,
            op_type: M3_GIT_EXPORT_OPERATION_TYPE,
            real_transaction: true,
        }],
        local_main_before: digest(20),
        local_main_after: digest(20),
        local_view_before: digest(21),
        local_view_after: digest(21),
        ide_open_verified: true,
        colocated_git_verified: true,
        measurements: measurement(),
    }
}

#[test]
fn positive_linux_and_windows_rows_pass() {
    for platform in [ExperimentPlatform::Linux, ExperimentPlatform::Windows] {
        let report = check_experiment2_row(&row(
            platform,
            IdeKind::VsCode,
            ExperimentTopology::SingleMainDisjointPaths,
        ))
        .expect("positive row");
        assert_eq!(report.schema, M4_EXPERIMENT2_SCHEMA);
        assert_eq!(report.successful_outcomes, 2);
    }
}

#[test]
fn windows_ord_case_and_separator_are_private_but_linux_is_exact() {
    assert_eq!(
        classify_repository_path(ExperimentPlatform::Windows, br"dir\.ORD\oplog"),
        RepositoryArea::OrdOperationLog
    );
    assert_eq!(
        classify_repository_path(ExperimentPlatform::Linux, br"dir\.ORD\oplog"),
        RepositoryArea::WorkingTree
    );
    assert_eq!(
        classify_repository_path(ExperimentPlatform::Linux, b"dir/.ord/objects/x"),
        RepositoryArea::OrdObjects
    );
    assert_eq!(
        classify_repository_path(
            ExperimentPlatform::Windows,
            b"dir/.ord/remotes/origin/cursor"
        ),
        RepositoryArea::OrdRemoteSidecar
    );
}

#[test]
fn premature_success_and_success_mismatch_are_distinct() {
    let mut premature = row(
        ExperimentPlatform::Linux,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    premature.attempts[0].results[0].visible_serial = 2;
    assert_eq!(
        check_experiment2_row(&premature),
        Err(Experiment2Error::PrematureSuccess)
    );

    let mut mismatched = row(
        ExperimentPlatform::Linux,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    mismatched.attempts[0].results[0].exposed = Some(fact(99, 3));
    assert_eq!(
        check_experiment2_row(&mismatched),
        Err(Experiment2Error::SuccessFactMismatch)
    );
}

#[test]
fn wrong_provenance_never_satisfies_m4() {
    let mut wrong = row(
        ExperimentPlatform::Linux,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    wrong.provenance = ExperimentProvenance::M3LocalFidelityE9;
    assert_eq!(
        check_experiment2_row(&wrong),
        Err(Experiment2Error::WrongExperimentProvenance)
    );
}

#[test]
fn matrix_is_missing_not_pass_and_complete_when_all_rows_exist() {
    let empty = evaluate_matrix(&[]);
    assert!(!empty.complete);
    assert_eq!(empty.rows.len(), 12);
    assert!(empty
        .rows
        .iter()
        .all(|row| matches!(row.status, MatrixRowStatus::Missing)));

    let mut evidence = Vec::new();
    for expectation in required_matrix_expectations() {
        evidence.push(row(
            expectation.platform,
            expectation.ide,
            expectation.topology,
        ));
    }
    let complete = evaluate_matrix(&evidence);
    assert!(complete.complete);
    assert_eq!(complete.rows.len(), 12);

    let mut duplicated = evidence;
    let duplicate = duplicated[0].clone();
    duplicated.push(duplicate);
    let duplicate_report = evaluate_matrix(&duplicated);
    assert!(!duplicate_report.complete);
    assert!(duplicate_report.rows.iter().any(|row| matches!(
        row.status,
        MatrixRowStatus::Fail(Experiment2Error::InvalidConfiguration("duplicateMatrixRow"))
    )));
}

#[test]
fn forbidden_remote_localop_and_ide_write_are_refused() {
    let mut localop = row(
        ExperimentPlatform::Windows,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    localop.local_operations.push(LocalOperationObservation {
        lane: LocalOperationLane::RemoteFetch,
        op_type: M2_RESTORE_OPERATION_TYPE,
        real_transaction: true,
    });
    assert!(matches!(
        check_experiment2_row(&localop),
        Err(Experiment2Error::ForbiddenLocalOperation {
            lane: LocalOperationLane::RemoteFetch,
            ..
        })
    ));

    let mut ide_write = row(
        ExperimentPlatform::Windows,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    ide_write.path_observations.push(PathObservation {
        actor: PathActor::Ide,
        access: PathAccess::Write,
        path: br"subdir\.ORD\objects\x".to_vec(),
    });
    assert_eq!(
        check_experiment2_row(&ide_write),
        Err(Experiment2Error::IdeMutatedOrdinaryStore)
    );
}

#[test]
fn token_conflict_must_not_accept_second_payload() {
    let mut conflict = row(
        ExperimentPlatform::Linux,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    conflict.attempts[1].key.token = conflict.attempts[0].key.token;
    assert_eq!(
        check_experiment2_row(&conflict),
        Err(Experiment2Error::ConflictingTokenAccepted)
    );
}

#[test]
fn measurement_spans_are_exact_and_missing_rows_are_not_passes() {
    let mut missing = row(
        ExperimentPlatform::Linux,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    missing.measurements.spans.pop();
    assert_eq!(
        check_experiment2_row(&missing),
        Err(Experiment2Error::MissingMeasurementSpan(
            "independent_witnessed_coverage"
        ))
    );
    assert!(matches!(
        SpanMeasurement::new("journal_flush", 4, 2, 5),
        Err(Experiment2Error::InvalidConfiguration("span.censored"))
    ));
}

#[test]
fn exact_pass_bar_reports_each_target() {
    let pass = evaluate_pass_bar(PassBarMeasurement {
        median_land_ms_1000_writers: 999,
        bytes_per_signed_action_cap: None,
        signing_time_published: true,
        verification_time_published: true,
        tier1_additional_fetch_basis_points: 999,
        tier2_audit_entries: TIER2_PASS_BAR_ENTRIES,
        tier2_audit_elapsed_ms: TIER2_PASS_BAR_ELAPSED_MS - 1,
    });
    assert!(pass.all_passed);
    assert_eq!(pass.results.len(), 6);

    let fail = evaluate_pass_bar(PassBarMeasurement {
        median_land_ms_1000_writers: 1_000,
        bytes_per_signed_action_cap: Some(1024),
        signing_time_published: true,
        verification_time_published: false,
        tier1_additional_fetch_basis_points: 1_000,
        tier2_audit_entries: TIER2_PASS_BAR_ENTRIES,
        tier2_audit_elapsed_ms: TIER2_PASS_BAR_ELAPSED_MS,
    });
    assert!(!fail.all_passed);
    assert_eq!(
        fail.results.iter().filter(|result| result.passed).count(),
        1
    );
}
