//! AT-C12/AT-09 real-crash matrix evidence qualification (task 7.3).

use pqvcs_server_admission::history_checker::HistoryCheckOutcome;
use pqvcs_server_admission::real_crash_matrix::{
    required_real_crash_rows, verify_real_crash_matrix, DmFlakeyFacts, DurabilityProfileEnablement,
    PowerCutFacts, RealCrashFilesystem, RealCrashHostFacts, RealCrashLane, RealCrashLaneFacts,
    RealCrashMatrixErrorKind, RealCrashMatrixInput, RealCrashRowRequirement, RealCrashRunEvidence,
    RealCrashWriteClass, SimulationCrashFacts, REAL_CRASH_MATRIX_EVIDENCE_SCHEMA,
    REAL_CRASH_ROWS_PER_CONFIGURATION, REAL_CRASH_TOTAL_ROWS,
};
use pqvcs_server_admission::real_os_fault_runner::{
    RealOsArtifactObservation, RealOsFaultErrorKind, RealOsReadOnlyEvidence, RealOsRecoveredObject,
    RealOsWriteStage,
};
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessRecorderLimits,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_sim::real_os_scenario::{
    canonical_versions, capture_scenario_step, scenario_metadata, scenario_paths,
};
use pqvcs_server_sim::SimFs;

fn digest(fill: u8, index: u8) -> [u8; 48] {
    let mut out = [fill; 48];
    out[0] = index;
    out
}

fn simulation_facts() -> RealCrashLaneFacts {
    RealCrashLaneFacts::Simulation(SimulationCrashFacts {
        deterministic_seed: 73,
        independent_repetitions: 2,
        explicit_volatile_durable_views: true,
        before_after_positions_enumerated: true,
        drop_unsynced_model_checked: true,
        torn_prefix_model_checked: true,
        fixture_digest: digest(11, 1),
    })
}

fn host_facts(filesystem: RealCrashFilesystem) -> RealCrashHostFacts {
    let salt = match filesystem {
        RealCrashFilesystem::Ext4 => 11,
        RealCrashFilesystem::Xfs => 12,
        RealCrashFilesystem::Btrfs => 13,
    };
    RealCrashHostFacts {
        filesystem,
        linux_host: true,
        real_block_storage: true,
        write_cache_or_barriers_controlled: true,
        crash_without_clean_unmount: true,
        hardware_manifest_digest: digest(21, salt),
        kernel_manifest_digest: digest(22, salt),
        filesystem_manifest_digest: digest(23, salt),
        mount_manifest_digest: digest(24, salt),
        command_trace_digest: digest(25, salt),
    }
}

fn lane_facts(lane: RealCrashLane, filesystem: Option<RealCrashFilesystem>) -> RealCrashLaneFacts {
    match lane {
        RealCrashLane::Simulation => simulation_facts(),
        RealCrashLane::DmFlakey => {
            let filesystem = filesystem.expect("dm-flakey row has a filesystem");
            RealCrashLaneFacts::DmFlakey(DmFlakeyFacts {
                host: host_facts(filesystem),
                device_mapper_flakey_target: true,
                write_loss_injected: true,
                fresh_activation_or_remount: true,
                volatile_cache_invalidated: true,
                device_mapper_table_digest: digest(26, 1),
            })
        }
        RealCrashLane::PowerCut => {
            let filesystem = filesystem.expect("power-cut row has a filesystem");
            RealCrashLaneFacts::PowerCut(PowerCutFacts {
                host: host_facts(filesystem),
                independent_power_controller: true,
                whole_host_power_cut: true,
                power_removed_before_clean_shutdown: true,
                boot_identity_changed: true,
                power_controller_log_digest: digest(27, 1),
            })
        }
    }
}

fn read_only(object_present: bool, stage: RealOsWriteStage) -> RealOsReadOnlyEvidence {
    let logical_objects = if object_present { 1 } else { 0 };
    let temporary_files = if matches!(
        stage,
        RealOsWriteStage::TempWritten | RealOsWriteStage::TempSynced | RealOsWriteStage::Renamed
    ) {
        1
    } else {
        0
    };
    let lock_directories = if matches!(
        stage,
        RealOsWriteStage::LockAcquired
            | RealOsWriteStage::TempWritten
            | RealOsWriteStage::TempSynced
            | RealOsWriteStage::Renamed
    ) {
        1
    } else {
        0
    };
    let scan = RealOsArtifactObservation {
        temporary_files,
        lock_directories,
        logical_objects,
        corrupt_objects: 0,
        unexpected_entries: 0,
    };
    RealOsReadOnlyEvidence {
        before: scan,
        after: scan,
        mutation_probe_failure: Some(StorageFailure::PermissionDenied),
    }
}

fn before_rename(stage: RealOsWriteStage) -> bool {
    matches!(
        stage,
        RealOsWriteStage::BeforeLock
            | RealOsWriteStage::LockAcquired
            | RealOsWriteStage::TempWritten
            | RealOsWriteStage::TempSynced
    )
}

fn recovered_for(
    versions: &[pqvcs_server_admission::real_os_fault_runner::RealOsCanonicalVersion],
    requirement: RealCrashRowRequirement,
) -> Option<RealOsRecoveredObject> {
    let target = requirement
        .write_class
        .target_index(versions.len())
        .expect("canonical matrix has enough versions");
    let index = if before_rename(requirement.stage) {
        if target == 0 {
            return None;
        }
        target - 1
    } else {
        match requirement.stage {
            RealOsWriteStage::DirectorySynced => target,
            RealOsWriteStage::Renamed => {
                if target == 0 {
                    return None;
                }
                target - 1
            }
            RealOsWriteStage::OperationReturned => target,
            other => panic!("unexpected write stage {other:?}"),
        }
    };
    let version = versions.get(index).expect("recovered version exists");
    Some(RealOsRecoveredObject {
        bytes: version.bytes.clone(),
        metadata: version.metadata,
    })
}

fn matrix_input() -> RealCrashMatrixInput {
    let versions = canonical_versions().expect("canonical real-process versions");
    let rows = required_real_crash_rows()
        .into_iter()
        .map(|requirement| {
            let recovered = recovered_for(&versions, requirement);
            RealCrashRunEvidence {
                facts: lane_facts(requirement.lane, requirement.filesystem),
                write_class: requirement.write_class,
                stage: requirement.stage,
                target_version: requirement
                    .write_class
                    .target_index(versions.len())
                    .expect("matrix target"),
                read_only: read_only(recovered.is_some(), requirement.stage),
                recovered,
                fence: None,
            }
        })
        .collect();
    RealCrashMatrixInput {
        schema_version: REAL_CRASH_MATRIX_EVIDENCE_SCHEMA.to_string(),
        canonical_versions: versions,
        rows,
    }
}

fn first_row_mut(
    input: &mut RealCrashMatrixInput,
    lane: RealCrashLane,
) -> &mut RealCrashRunEvidence {
    input
        .rows
        .iter_mut()
        .find(|row| row.facts.lane() == lane)
        .expect("matrix lane exists")
}

use pqvcs_server_sim_test_support::storage::read_all;

// Feature: m4-server-core, Task 7.3: complete simulation plus dm-flakey and power-cut ext4/xfs/btrfs matrices qualify every filesystem boundary through the recorder/checker oracle
#[test]
fn positive_real_crash_matrix_covers_every_boundary_and_mints_only_evidence_permit() {
    let input = matrix_input();
    let final_version = input.canonical_versions.len() - 1;
    let report = verify_real_crash_matrix(&input).expect("complete crash matrix verifies");

    assert_eq!(
        report.schema,
        pqvcs_server_admission::real_crash_matrix::REAL_CRASH_MATRIX_SCHEMA
    );
    assert_eq!(report.rows.len(), REAL_CRASH_TOTAL_ROWS);
    assert_eq!(report.permit.boundary_rows(), REAL_CRASH_TOTAL_ROWS);
    assert_eq!(
        report.permit.simulation_rows(),
        REAL_CRASH_ROWS_PER_CONFIGURATION
    );
    assert_eq!(
        report.permit.dm_flakey_rows(),
        REAL_CRASH_ROWS_PER_CONFIGURATION * 3
    );
    assert_eq!(
        report.permit.power_cut_rows(),
        REAL_CRASH_ROWS_PER_CONFIGURATION * 3
    );
    assert_eq!(report.permit.filesystem_configurations(), 3);
    assert_eq!(
        report.permit.production_profile_enablement(),
        DurabilityProfileEnablement::NotGrantedByCrashEvidence
    );

    let seal = report
        .rows
        .iter()
        .find(|row| {
            row.lane == RealCrashLane::PowerCut
                && row.filesystem == Some(RealCrashFilesystem::Btrfs)
                && row.write_class == RealCrashWriteClass::CompletionSeal
                && row.stage == RealOsWriteStage::DirectorySynced
        })
        .expect("canonical power-cut btrfs seal row");
    assert_eq!(seal.oracle.recovered_version, final_version);
    assert_eq!(
        seal.oracle.completion,
        Some(RealProcessCompletion::Complete)
    );
    assert!(matches!(
        seal.oracle.history_outcome,
        HistoryCheckOutcome::Legal(_)
    ));
    assert!(report.rows.iter().all(|row| !matches!(
        row.oracle.history_outcome,
        HistoryCheckOutcome::Contradiction(_)
    )));
}

// Feature: m4-server-core, Task 7.3: missing, duplicated and target-mismatched rows fail closed with exact matrix positions
#[test]
fn negative_missing_duplicate_and_target_mutants_fail_exactly() {
    let base = matrix_input();

    let mut missing = base.clone();
    missing.rows.retain(|row| {
        !(row.write_class == RealCrashWriteClass::InitialCreate
            && row.stage == RealOsWriteStage::BeforeLock
            && matches!(row.facts, RealCrashLaneFacts::Simulation(_)))
    });
    let error = verify_real_crash_matrix(&missing).expect_err("missing row refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::MissingRow);
    assert_eq!(error.position, 0);

    let mut duplicate = base.clone();
    duplicate.rows[1] = duplicate.rows[0].clone();
    let error = verify_real_crash_matrix(&duplicate).expect_err("duplicate row refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::DuplicateRow);
    assert_eq!(error.position, 1);

    let mut wrong_target = base.clone();
    wrong_target.rows[0].target_version = 1;
    let error = verify_real_crash_matrix(&wrong_target).expect_err("wrong target refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::TargetMismatch);
    assert_eq!(error.field, "target_version");
    assert_eq!(error.position, 0);

    let mut wrong_schema = base;
    wrong_schema.schema_version = "pqvcs/real-crash-matrix-evidence/v0".to_string();
    let error = verify_real_crash_matrix(&wrong_schema).expect_err("wrong schema refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::WrongSchemaVersion);
}

// Feature: m4-server-core, Task 7.3: simulated or underpowered host facts cannot substitute for dm-flakey or real power-cut evidence
#[test]
fn negative_adapter_and_environment_substitutions_never_mint_permit() {
    let base = matrix_input();

    let mut torn_missing = base.clone();
    if let RealCrashLaneFacts::Simulation(facts) =
        &mut first_row_mut(&mut torn_missing, RealCrashLane::Simulation).facts
    {
        facts.torn_prefix_model_checked = false;
    }
    let error = verify_real_crash_matrix(&torn_missing).expect_err("missing torn model refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::AdapterEvidenceMissing);
    assert_eq!(error.field, "simulation.crash_models");

    let mut dm_missing = base.clone();
    if let RealCrashLaneFacts::DmFlakey(facts) =
        &mut first_row_mut(&mut dm_missing, RealCrashLane::DmFlakey).facts
    {
        facts.device_mapper_flakey_target = false;
    }
    let error = verify_real_crash_matrix(&dm_missing).expect_err("missing flakey target refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::AdapterEvidenceMissing);
    assert_eq!(error.field, "dm_flakey.target");

    let mut dm_volatile = base.clone();
    if let RealCrashLaneFacts::DmFlakey(facts) =
        &mut first_row_mut(&mut dm_volatile, RealCrashLane::DmFlakey).facts
    {
        facts.volatile_cache_invalidated = false;
    }
    let error = verify_real_crash_matrix(&dm_volatile)
        .expect_err("volatile dm-flakey recovery view refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::AdapterEvidenceMissing);
    assert_eq!(error.field, "dm_flakey.durable_recovery_view");

    let mut power_missing = base.clone();
    if let RealCrashLaneFacts::PowerCut(facts) =
        &mut first_row_mut(&mut power_missing, RealCrashLane::PowerCut).facts
    {
        facts.independent_power_controller = false;
    }
    let error =
        verify_real_crash_matrix(&power_missing).expect_err("missing power control refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::AdapterEvidenceMissing);
    assert_eq!(error.field, "power_cut.controls");

    let mut power_same_boot = base.clone();
    if let RealCrashLaneFacts::PowerCut(facts) =
        &mut first_row_mut(&mut power_same_boot, RealCrashLane::PowerCut).facts
    {
        facts.boot_identity_changed = false;
    }
    let error = verify_real_crash_matrix(&power_same_boot)
        .expect_err("same-boot power-cut evidence refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::AdapterEvidenceMissing);
    assert_eq!(error.field, "power_cut.controls");

    let mut zero_digest = base.clone();
    if let RealCrashLaneFacts::PowerCut(facts) =
        &mut first_row_mut(&mut zero_digest, RealCrashLane::PowerCut).facts
    {
        facts.host.mount_manifest_digest = [0; 48];
    }
    let error = verify_real_crash_matrix(&zero_digest).expect_err("zero host pin refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::MalformedInput);
    assert_eq!(error.field, "host.digests");

    let mut mixed_simulation = base.clone();
    if let RealCrashLaneFacts::Simulation(facts) = &mut mixed_simulation.rows[1].facts {
        facts.fixture_digest = digest(11, 99);
    }
    let error =
        verify_real_crash_matrix(&mixed_simulation).expect_err("mixed simulation fixture refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::EnvironmentMismatch);
    assert_eq!(error.field, "simulation.identity");

    let mut copied_filesystem_pin = base.clone();
    for row in &mut copied_filesystem_pin.rows {
        if let RealCrashLaneFacts::DmFlakey(facts) = &mut row.facts
            && facts.host.filesystem == RealCrashFilesystem::Xfs
        {
            facts.host.filesystem_manifest_digest = digest(23, 11);
        }
    }
    let error = verify_real_crash_matrix(&copied_filesystem_pin)
        .expect_err("copied filesystem pin refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::EnvironmentMismatch);
    assert_eq!(error.field, "host.filesystem_manifest_digest");

    let mut inconsistent_scan = base;
    inconsistent_scan.rows[0].read_only.after.logical_objects = 1;
    let error = verify_real_crash_matrix(&inconsistent_scan)
        .expect_err("scan inconsistent with recovered object refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::MalformedInput);
    assert_eq!(error.field, "read_only.logical_objects");
}

// Feature: m4-server-core, Task 7.3: host identity manifests must be consistent inside each filesystem/configuration lane
#[test]
fn negative_inconsistent_real_host_identity_fails_exactly() {
    let mut input = matrix_input();
    let mut seen = 0usize;
    for row in &mut input.rows {
        if let RealCrashLaneFacts::DmFlakey(facts) = &mut row.facts
            && facts.host.filesystem == RealCrashFilesystem::Ext4
        {
            seen += 1;
            if seen == 2 {
                facts.host.hardware_manifest_digest = digest(99, 99);
                break;
            }
        }
    }
    assert_eq!(seen, 2);
    let error = verify_real_crash_matrix(&input).expect_err("mixed host identity refuses");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::EnvironmentMismatch);
    assert_eq!(error.field, "host.identity");
}

// Feature: m4-server-core, Task 7.3: torn, mixed or foreign recovered bytes are rejected by the task-6.3 oracle and leave evidence input unchanged
#[test]
fn negative_torn_or_foreign_recovered_bytes_fail_at_oracle_without_input_mutation() {
    let base = matrix_input();
    let mut input = base.clone();
    let before = input.clone();
    let row = input
        .rows
        .iter_mut()
        .find(|row| {
            row.write_class == RealCrashWriteClass::CompletionSeal
                && row.stage == RealOsWriteStage::DirectorySynced
                && matches!(row.facts, RealCrashLaneFacts::Simulation(_))
        })
        .expect("sealed simulation row");
    row.recovered
        .as_mut()
        .expect("sealed row has recovered object")
        .bytes
        .push(0xaa);

    let error = verify_real_crash_matrix(&input).expect_err("torn recovered bytes refuse");
    assert_eq!(error.kind, RealCrashMatrixErrorKind::CrashOracleFailure);
    assert_eq!(
        error.oracle.expect("oracle refusal captured").kind,
        RealOsFaultErrorKind::OracleVersionMismatch
    );
    assert_ne!(input, before);
    let unchanged = base;
    let before_unchanged = unchanged.clone();
    let _ = verify_real_crash_matrix(&unchanged).expect("positive matrix verifies");
    assert_eq!(unchanged, before_unchanged);
}

// Feature: m4-server-core, Task 7.3: deterministic simulation crashes around recorder publication expose only the exact old or new canonical version
#[test]
fn positive_simulated_crash_matrix_reopens_only_exact_canonical_versions() {
    let mut seed = SimFs::new();
    let mut recorder = RealProcessRecorder::create(
        &mut seed,
        scenario_paths(),
        scenario_metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .expect("create recorder seed");
    capture_scenario_step(&mut recorder, &mut seed, 1).expect("capture first seed event");

    let versions = canonical_versions().expect("canonical versions");
    let prior = versions
        .get(1)
        .expect("one-event canonical version")
        .clone();
    let candidate = versions
        .get(2)
        .expect("two-event canonical version")
        .clone();
    let runs = seed
        .enumerate_distinct_crashes(|fs| {
            let mut reopened = RealProcessRecorder::open(fs, scenario_paths())
                .expect("reopen deterministic recorder");
            capture_scenario_step(&mut reopened, fs, 2)
                .expect("capture deterministic second event");
        })
        .expect("enumerate recorder crash positions");
    assert!(!runs.is_empty());

    let mut saw_old = false;
    let mut saw_new = false;
    for run in runs {
        let mut crashed = run.into_fs();
        let bytes = read_all(&mut crashed, &scenario_paths().history)
            .expect("post-crash canonical object remains readable");
        let metadata = crashed
            .stat(&scenario_paths().history)
            .expect("post-crash metadata");
        if bytes == prior.bytes {
            assert_eq!(metadata, prior.metadata);
            saw_old = true;
        } else if bytes == candidate.bytes {
            assert_eq!(metadata, candidate.metadata);
            saw_new = true;
        } else {
            panic!("simulated crash exposed torn or foreign recorder bytes");
        }
    }
    assert!(saw_old, "simulation matrix includes the old durable side");
    assert!(saw_new, "simulation matrix includes the new durable side");
}
