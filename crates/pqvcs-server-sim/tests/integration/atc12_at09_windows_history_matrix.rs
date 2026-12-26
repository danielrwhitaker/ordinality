//! AT-C12/AT-09 Windows/Linux real-process history-matrix evidence (task 6.14).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pqvcs_server_admission::history_checker::{
    HistoryCheckOutcome, HistoryContradictionKind, HistoryInconclusiveDimension,
};
use pqvcs_server_admission::real_os_fault_runner::RealOsWriteStage;
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessWitness, WitnessBoundDimension,
};
use pqvcs_server_admission::windows_history_matrix::{
    verify_windows_history_matrix, windows_matrix_fixture_digest, MatrixHostPlatform,
    WindowsHistoryCaseEvidence, WindowsHistoryMatrixCase, WindowsHistoryMatrixErrorKind,
    WindowsHistoryMatrixInput, WindowsMatrixAdapterFacts,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_sim::real_process_matrix::{
    capture_matrix_case_complete, capture_restart_fault_recovery, capture_restart_fault_writer,
    capture_restart_fault_writer_prefix, matrix_limits, matrix_metadata, matrix_paths,
};
use pqvcs_server_sim::{RealFs, SimFs, SimStorageOperation};

use pqvcs_server_sim_test_support::RealOsTestDir;

fn history_matrix_dir(label: &str) -> RealOsTestDir {
    RealOsTestDir::new("pqvcs-history-matrix", label)
}

fn helper_binary() -> PathBuf {
    if let Some(path) = env::var_os("NEXTEST_BIN_EXE_real_os_sim_helper") {
        return PathBuf::from(path);
    }
    if let Some(path) = env::var_os("CARGO_BIN_EXE_real_os_sim_helper") {
        return PathBuf::from(path);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_real_os_sim_helper"))
}

fn run_helper(
    root: &Path,
    case: WindowsHistoryMatrixCase,
    phase: &str,
    fault: Option<(u64, RealOsWriteStage)>,
    resume_from_version: Option<u64>,
) -> Output {
    let mut command = Command::new(helper_binary());
    command
        .arg("matrix")
        .arg("--root")
        .arg(root)
        .arg("--case")
        .arg(case.as_str())
        .arg("--phase")
        .arg(phase);
    if let Some((version, stage)) = fault {
        command
            .arg("--fault-version")
            .arg(version.to_string())
            .arg("--fault-stage")
            .arg(stage.as_str());
    }
    if let Some(resume_version) = resume_from_version {
        command
            .arg("--resume-from-version")
            .arg(resume_version.to_string());
    }
    command.output().expect("spawn history matrix helper")
}

fn assert_clean_seed_scan(root: &Path) {
    let scan = RealFs::scan_readonly(root).expect("scan seeded matrix directory");
    assert_eq!(scan.logical_objects, 1, "seeded directory has one history");
    assert_eq!(
        scan.temporary_files, 0,
        "seeded directory has no temp files"
    );
    assert_eq!(
        scan.lock_directories, 0,
        "seeded directory has no lock directories"
    );
    assert_eq!(
        scan.corrupt_objects, 0,
        "seeded directory has no corrupt objects"
    );
    assert_eq!(
        scan.unexpected_entries, 0,
        "seeded directory has no unexpected entries"
    );
}

fn preseed_restart_fault_prefix(target_root: &Path) {
    let seed = history_matrix_dir("restart-seed");
    let mut storage = RealFs::new(seed.path().to_path_buf());
    let mut recorder = RealProcessRecorder::create(
        &mut storage,
        matrix_paths(),
        matrix_metadata(WindowsHistoryMatrixCase::RestartFault),
        matrix_limits(WindowsHistoryMatrixCase::RestartFault),
    )
    .expect("create restart seed recorder");
    capture_restart_fault_writer_prefix(&mut recorder, &mut storage)
        .expect("capture restart seed prefix");
    assert_clean_seed_scan(seed.path());

    let seed_file = seed.path().join("matrix").join("history");
    let dest_dir = target_root.join("matrix");
    fs::create_dir_all(&dest_dir).expect("create seeded matrix directory");
    fs::copy(&seed_file, dest_dir.join("history")).expect("copy seeded matrix history");
    assert_clean_seed_scan(target_root);
}

use pqvcs_server_sim_test_support::storage::read_all;

fn host_platform() -> MatrixHostPlatform {
    match std::env::consts::OS {
        "windows" => MatrixHostPlatform::Windows,
        "linux" => MatrixHostPlatform::Linux,
        other => panic!("unsupported matrix host {other}"),
    }
}

fn assert_success(output: &Output, label: &str) {
    assert!(
        output.status.success(),
        "{label} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn execute_case(case: WindowsHistoryMatrixCase) -> WindowsHistoryCaseEvidence {
    let temp = history_matrix_dir(case.as_str());
    let mut processes = 1u64;
    if case == WindowsHistoryMatrixCase::RestartFault {
        preseed_restart_fault_prefix(temp.path());
        let writer = run_helper(
            temp.path(),
            case,
            "writer",
            Some((3, RealOsWriteStage::OperationReturned)),
            Some(2),
        );
        assert_success(&writer, "restart writer");
        let recovery = run_helper(temp.path(), case, "recovery", None, None);
        assert_success(&recovery, "restart recovery");
        processes = 2;
    } else {
        let output = run_helper(temp.path(), case, "complete", None, None);
        assert_success(&output, "complete case");
    }

    let mut storage = RealFs::new(temp.path().to_path_buf());
    let canonical_history =
        read_all(&mut storage, &matrix_paths().history).expect("read canonical matrix history");
    let recorder = RealProcessRecorder::open(&mut storage, matrix_paths())
        .expect("open canonical matrix history");
    let witness: RealProcessWitness = recorder.witness().expect("matrix row is sealed");
    WindowsHistoryCaseEvidence {
        case,
        platform: host_platform(),
        canonical_history,
        witness,
        adapter: WindowsMatrixAdapterFacts {
            real_process: true,
            real_filesystem: true,
            client_facing_processes: processes,
            independent_restart: case == WindowsHistoryMatrixCase::RestartFault,
            fault_stage: (case == WindowsHistoryMatrixCase::RestartFault)
                .then_some(RealOsWriteStage::OperationReturned),
        },
    }
}

fn execute_rows() -> Vec<WindowsHistoryCaseEvidence> {
    let cases = WindowsHistoryMatrixCase::all();
    let next = AtomicUsize::new(0);
    let results: Vec<Mutex<Option<WindowsHistoryCaseEvidence>>> =
        (0..cases.len()).map(|_| Mutex::new(None)).collect();
    let worker_count = pqvcs_server_sim_test_support::workers()
        .min(cases.len())
        .max(1);
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&case) = cases.get(index) else {
                    break;
                };
                let evidence = execute_case(case);
                *results[index].lock().expect("matrix result slot lock") = Some(evidence);
            });
        }
    });
    results
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .expect("matrix slot")
                .expect("matrix row populated")
        })
        .collect()
}

fn build_sim_case(case: WindowsHistoryMatrixCase) -> WindowsHistoryCaseEvidence {
    let mut storage = SimFs::new();
    let mut processes = 1u64;
    if case == WindowsHistoryMatrixCase::RestartFault {
        let mut writer = RealProcessRecorder::create(
            &mut storage,
            matrix_paths(),
            matrix_metadata(case),
            matrix_limits(case),
        )
        .expect("create sim restart writer");
        // Fail the 4th publish (the late response after the uncertain invocation) so
        // SimFs lands on the exact pre-recovery version 3 that the armed RealFs fault leaves.
        storage.inject_failure_after(SimStorageOperation::Publish, 3, StorageFailure::Busy);
        let _ = capture_restart_fault_writer(&mut writer, &mut storage)
            .expect_err("simulated restart fault interrupts late response");
        storage.clear_failure(SimStorageOperation::Publish);
        let mut recovery = RealProcessRecorder::open(&mut storage, matrix_paths())
            .expect("open sim restart recovery");
        capture_restart_fault_recovery(&mut recovery, &mut storage)
            .expect("capture sim restart recovery");
        recovery
            .seal(&mut storage, RealProcessCompletion::Complete)
            .expect("seal sim restart recovery");
        processes = 2;
    } else {
        let mut recorder = RealProcessRecorder::create(
            &mut storage,
            matrix_paths(),
            matrix_metadata(case),
            matrix_limits(case),
        )
        .expect("create sim matrix recorder");
        capture_matrix_case_complete(&mut recorder, &mut storage, case)
            .expect("capture sim matrix case");
        let completion = if case == WindowsHistoryMatrixCase::BoundedWitness {
            RealProcessCompletion::InconclusiveAtBound(WitnessBoundDimension::Events)
        } else {
            RealProcessCompletion::Complete
        };
        recorder
            .seal(&mut storage, completion)
            .expect("seal sim matrix case");
    }

    let canonical_history =
        read_all(&mut storage, &matrix_paths().history).expect("read sim matrix history");
    let recorder =
        RealProcessRecorder::open(&mut storage, matrix_paths()).expect("open sim matrix history");
    let witness: RealProcessWitness = recorder.witness().expect("sim matrix row is sealed");
    WindowsHistoryCaseEvidence {
        case,
        platform: host_platform(),
        canonical_history,
        witness,
        adapter: WindowsMatrixAdapterFacts {
            real_process: true,
            real_filesystem: true,
            client_facing_processes: processes,
            independent_restart: case == WindowsHistoryMatrixCase::RestartFault,
            fault_stage: (case == WindowsHistoryMatrixCase::RestartFault)
                .then_some(RealOsWriteStage::OperationReturned),
        },
    }
}

fn sim_matrix_input() -> WindowsHistoryMatrixInput {
    WindowsHistoryMatrixInput {
        linux_fixture_digest: windows_matrix_fixture_digest(),
        rows: WindowsHistoryMatrixCase::all()
            .into_iter()
            .map(build_sim_case)
            .collect(),
    }
}

fn real_matrix_input() -> WindowsHistoryMatrixInput {
    WindowsHistoryMatrixInput {
        linux_fixture_digest: windows_matrix_fixture_digest(),
        rows: execute_rows(),
    }
}

// Feature: m4-server-core, Property AT-C12/AT-09: real client-facing processes execute the exact Linux history-matrix fixture and the M-LAND checker returns the required legal, minimal-contradiction, or inconclusive row outcomes
#[test]
fn positive_real_process_history_matrix_matches_mland_model_and_bounded_witnesses() {
    let input = real_matrix_input();
    let report = verify_windows_history_matrix(&input).expect("matrix evidence verifies");
    assert_eq!(report.platform, host_platform());
    assert_eq!(report.cases.len(), 9);
    assert_eq!(report.legal_rows, 7);
    assert_eq!(report.contradiction_rows, 1);
    assert_eq!(report.inconclusive_rows, 1);
    assert_eq!(report.linux_fixture_digest, windows_matrix_fixture_digest());

    let conflicting = report
        .cases
        .iter()
        .find(|row| row.case == WindowsHistoryMatrixCase::ConflictingIdempotencyKey)
        .expect("conflicting row");
    let HistoryCheckOutcome::Contradiction(contradiction) = &conflicting.outcome else {
        panic!("conflicting idempotency must contradict")
    };
    assert_eq!(contradiction.kind, HistoryContradictionKind::TwinCommit);
    assert_eq!(contradiction.operations.len(), 2);

    for case in [
        WindowsHistoryMatrixCase::UnresolvedInvocations,
        WindowsHistoryMatrixCase::RestartFault,
    ] {
        let row = report
            .cases
            .iter()
            .find(|candidate| candidate.case == case)
            .expect("pending row");
        let HistoryCheckOutcome::Legal(linearization) = &row.outcome else {
            panic!("pending-unknown row must serialize legally")
        };
        assert!(
            linearization
                .domains
                .iter()
                .any(|domain| !domain.pending_unknowns.is_empty()),
            "{case:?} lacks pending unknowns"
        );
    }

    let bounded = report
        .cases
        .iter()
        .find(|row| row.case == WindowsHistoryMatrixCase::BoundedWitness)
        .expect("bounded row");
    let HistoryCheckOutcome::Inconclusive(inconclusive) = &bounded.outcome else {
        panic!("bounded witness must be inconclusive")
    };
    assert_eq!(
        inconclusive.dimension,
        HistoryInconclusiveDimension::CaptureIncomplete
    );
}

// Feature: m4-server-core, Property AT-C12/AT-09: missing rows, duplicated rows, wrong platform labels, fabricated adapter claims and witness mutations fail with exact matrix refusal families
#[test]
fn negative_matrix_mutants_fail_exactly() {
    let baseline = sim_matrix_input();
    verify_windows_history_matrix(&baseline).expect("in-memory baseline verifies");

    let mut missing = baseline.clone();
    missing.rows.remove(0);
    let error = verify_windows_history_matrix(&missing).expect_err("missing row refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::MissingCase);
    assert_eq!(error.field, "rows");
    assert_eq!(error.position, 8);

    let mut duplicate = baseline.clone();
    duplicate.rows[1] = duplicate.rows[0].clone();
    let error = verify_windows_history_matrix(&duplicate).expect_err("duplicate row refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::DuplicateCase);
    assert_eq!(error.field, "rows.case");
    assert_eq!(error.position, 1);

    let mut wrong_platform = baseline.clone();
    wrong_platform.rows[0].platform = match host_platform() {
        MatrixHostPlatform::Linux => MatrixHostPlatform::Windows,
        MatrixHostPlatform::Windows => MatrixHostPlatform::Linux,
    };
    let error =
        verify_windows_history_matrix(&wrong_platform).expect_err("wrong platform label refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::PlatformMismatch);
    assert_eq!(error.field, "metadata.platform");
    assert_eq!(error.position, 0);

    let mut bad_witness = baseline.clone();
    bad_witness.rows[0].witness.event_count =
        bad_witness.rows[0].witness.event_count.saturating_add(1);
    let error = verify_windows_history_matrix(&bad_witness).expect_err("witness mutant refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::WitnessMismatch);
    assert_eq!(error.field, "witness");
    assert_eq!(error.position, 0);

    let mut bad_adapter = baseline.clone();
    let restart = bad_adapter
        .rows
        .iter_mut()
        .find(|row| row.case == WindowsHistoryMatrixCase::RestartFault)
        .expect("restart row");
    restart.adapter.independent_restart = false;
    let error = verify_windows_history_matrix(&bad_adapter).expect_err("adapter mutant refused");
    assert_eq!(
        error.kind,
        WindowsHistoryMatrixErrorKind::AdapterEvidenceMissing
    );
    assert_eq!(error.field, "adapter.restart_fault");
    assert_eq!(error.position, 6);

    let mut corrupt = baseline;
    let byte = corrupt.rows[0]
        .canonical_history
        .last_mut()
        .expect("nonempty history");
    *byte ^= 1;
    let error = verify_windows_history_matrix(&corrupt).expect_err("corrupt history refused");
    assert_eq!(error.kind, WindowsHistoryMatrixErrorKind::MalformedInput);
    assert_eq!(error.field, "canonical_history");
    assert_eq!(error.position, 0);
}
