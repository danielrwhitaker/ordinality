use pqvcs_server_admission::real_crash_matrix::{
    required_real_crash_rows, verify_real_crash_matrix, DurabilityProfileEnablement,
    RealCrashFilesystem, RealCrashLane, RealCrashLaneFacts, RealCrashMatrixErrorKind,
    RealCrashMatrixInput, RealCrashRunEvidence, RealCrashWriteClass, SimulationCrashFacts,
    REAL_CRASH_MATRIX_EVIDENCE_SCHEMA, REAL_CRASH_ROWS_PER_CONFIGURATION, REAL_CRASH_TOTAL_ROWS,
};
use pqvcs_server_admission::real_os_fault_runner::{
    RealOsCanonicalVersion, RealOsReadOnlyEvidence, RealOsWriteStage,
};
use std::collections::BTreeSet;

#[test]
fn required_rows_are_closed_unique_and_complete() {
    let rows = required_real_crash_rows();
    assert_eq!(rows.len(), REAL_CRASH_TOTAL_ROWS);
    assert_eq!(
        rows.iter()
            .map(|row| row.key())
            .collect::<BTreeSet<_>>()
            .len(),
        REAL_CRASH_TOTAL_ROWS
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row.lane == RealCrashLane::Simulation)
            .count(),
        REAL_CRASH_ROWS_PER_CONFIGURATION
    );
    for lane in [RealCrashLane::DmFlakey, RealCrashLane::PowerCut] {
        for filesystem in RealCrashFilesystem::all() {
            assert_eq!(
                rows.iter()
                    .filter(|row| row.lane == lane && row.filesystem == Some(filesystem))
                    .count(),
                REAL_CRASH_ROWS_PER_CONFIGURATION
            );
        }
    }
}

#[test]
fn write_class_targets_are_exact_and_distinct() {
    assert_eq!(RealCrashWriteClass::InitialCreate.target_index(3), Some(0));
    assert_eq!(
        RealCrashWriteClass::EventReplacement.target_index(3),
        Some(1)
    );
    assert_eq!(RealCrashWriteClass::CompletionSeal.target_index(3), Some(2));
    for class in RealCrashWriteClass::all() {
        assert_eq!(class.target_index(2), None);
    }
}

#[test]
fn labels_are_stable() {
    assert_eq!(
        RealCrashWriteClass::CompletionSeal.as_str(),
        "completion-seal"
    );
    assert_eq!(RealCrashLane::DmFlakey.as_str(), "dm-flakey");
    assert_eq!(RealCrashFilesystem::Btrfs.as_str(), "btrfs");
    assert_eq!(
        DurabilityProfileEnablement::NotGrantedByCrashEvidence.id(),
        "not-granted-by-crash-evidence"
    );
}

#[test]
fn lazy_oracle_preserves_error_precedence_with_malformed_canonical_versions() {
    use pqvcs_server_admission::real_os_fault_runner::{
        RealOsArtifactObservation, RealOsFaultErrorKind,
    };
    use pqvcs_server_error::error::StorageFailure;
    use pqvcs_server_foundation::storage::{FenceToken, StorageObjectMetadata};

    let malformed_versions = (0..3u64)
        .map(|i| RealOsCanonicalVersion {
            bytes: vec![0xff],
            metadata: StorageObjectMetadata {
                generation: i,
                fence: FenceToken::new(i),
            },
        })
        .collect::<Vec<_>>();
    let valid_sim_facts = || {
        RealCrashLaneFacts::Simulation(SimulationCrashFacts {
            deterministic_seed: 1,
            independent_repetitions: 2,
            explicit_volatile_durable_views: true,
            before_after_positions_enumerated: true,
            drop_unsynced_model_checked: true,
            torn_prefix_model_checked: true,
            fixture_digest: [1; 48],
        })
    };
    let empty_scan = RealOsArtifactObservation::default();
    let valid_row = || RealCrashRunEvidence {
        facts: valid_sim_facts(),
        write_class: RealCrashWriteClass::InitialCreate,
        stage: RealOsWriteStage::BeforeLock,
        target_version: 0,
        recovered: None,
        read_only: RealOsReadOnlyEvidence {
            before: empty_scan,
            after: empty_scan,
            mutation_probe_failure: Some(StorageFailure::PermissionDenied),
        },
        fence: None,
    };
    let make_input = |rows| RealCrashMatrixInput {
        schema_version: REAL_CRASH_MATRIX_EVIDENCE_SCHEMA.to_string(),
        canonical_versions: malformed_versions.clone(),
        rows,
    };

    let err = verify_real_crash_matrix(&make_input(Vec::new())).expect_err("empty rows");
    assert_eq!(err.kind, RealCrashMatrixErrorKind::MissingRow);
    assert_eq!(err.position, 0);

    let mut bad_target = valid_row();
    bad_target.target_version = 1;
    let err = verify_real_crash_matrix(&make_input(vec![bad_target])).expect_err("target");
    assert_eq!(err.kind, RealCrashMatrixErrorKind::TargetMismatch);

    let mut bad_facts = valid_row();
    if let RealCrashLaneFacts::Simulation(f) = &mut bad_facts.facts {
        f.torn_prefix_model_checked = false;
    }
    let err = verify_real_crash_matrix(&make_input(vec![bad_facts])).expect_err("facts");
    assert_eq!(err.kind, RealCrashMatrixErrorKind::AdapterEvidenceMissing);

    let mut bad_scan = valid_row();
    bad_scan.read_only.after.logical_objects = 1;
    let err = verify_real_crash_matrix(&make_input(vec![bad_scan])).expect_err("artifact");
    assert_eq!(err.kind, RealCrashMatrixErrorKind::MalformedInput);

    let err = verify_real_crash_matrix(&make_input(vec![valid_row()])).expect_err("oracle");
    assert_eq!(err.kind, RealCrashMatrixErrorKind::CrashOracleFailure);
    assert_eq!(err.position, 0);
    assert_eq!(
        err.oracle.expect("inner oracle error").kind,
        RealOsFaultErrorKind::MalformedInput
    );
}
