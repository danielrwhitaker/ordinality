//! AT-C12/AT-09 real operating-system filesystem fault-runner evidence (task 6.3).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_server_admission::history_checker::HistoryCheckOutcome;
use pqvcs_server_admission::real_os_fault_runner::{
    evaluate_real_os_fault_run, RealOsArtifactObservation, RealOsCanonicalVersion,
    RealOsFaultRunInput, RealOsFenceEvidence, RealOsReadOnlyEvidence, RealOsRecoveredObject,
    RealOsRecoveryView, RealOsWriteStage,
};
use pqvcs_server_admission::real_process_recorder::{
    RealProcessCompletion, RealProcessRecorder, RealProcessRecorderErrorKind,
    RealProcessRecorderLimits,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_foundation::storage::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_ops::operations_automation::ReadOnlyStorage;
use pqvcs_server_sim::real_os_scenario::{
    canonical_versions, capture_scenario_step, scenario_first_invocation, scenario_metadata,
    scenario_paths, REAL_OS_SCENARIO_EVENTS,
};
use pqvcs_server_sim::{RealFs, RealFsArtifactScan};

use pqvcs_server_sim_test_support::RealOsTestDir;

fn real_os_dir(label: &str) -> RealOsTestDir {
    RealOsTestDir::new("pqvcs-real-os", label)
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
    fault: Option<(u64, RealOsWriteStage)>,
    resume_from_version: Option<u64>,
) -> Output {
    let mut command = Command::new(helper_binary());
    command.arg("fault").arg("--root").arg(root);
    if let Some((version, stage)) = fault {
        command
            .arg("--target-version")
            .arg(version.to_string())
            .arg("--stage")
            .arg(stage.as_str());
    }
    if let Some(resume_version) = resume_from_version {
        command
            .arg("--resume-from-version")
            .arg(resume_version.to_string());
    }
    command.output().expect("spawn real-OS fault helper")
}

fn assert_clean_seed_scan(root: &Path) {
    let scan = RealFs::scan_readonly(root).expect("scan seeded real-OS directory");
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

struct PreseededSnapshots {
    _root: RealOsTestDir,
    files: BTreeMap<usize, PathBuf>,
}

impl PreseededSnapshots {
    fn build(needed_versions: &[usize]) -> Self {
        let seed_work = real_os_dir("seed-work");
        let snapshot_root = real_os_dir("seed-snapshots");
        let mut files = BTreeMap::new();
        let source_file = seed_work.path().join("real-os").join("history");

        let mut capture_snapshot = |version: usize| {
            if !needed_versions.contains(&version) {
                return;
            }
            assert_clean_seed_scan(seed_work.path());
            let snapshot_dir = snapshot_root
                .path()
                .join(format!("v{version}"))
                .join("real-os");
            fs::create_dir_all(&snapshot_dir).expect("create snapshot directory");
            let snapshot_file = snapshot_dir.join("history");
            fs::copy(&source_file, &snapshot_file).expect("copy committed seed snapshot");
            files.insert(version, snapshot_file);
        };

        let mut storage = RealFs::new(seed_work.path().to_path_buf());
        let mut recorder = RealProcessRecorder::create(
            &mut storage,
            scenario_paths(),
            scenario_metadata(),
            RealProcessRecorderLimits::interface_default(),
        )
        .expect("create seed recorder");
        capture_snapshot(0);
        for step in 1..=REAL_OS_SCENARIO_EVENTS {
            capture_scenario_step(&mut recorder, &mut storage, step)
                .expect("advance seed recorder");
            capture_snapshot(step);
        }

        for &version in needed_versions {
            assert!(
                files.contains_key(&version),
                "missing pre-seeded snapshot for version {version}"
            );
        }
        Self {
            _root: snapshot_root,
            files,
        }
    }

    fn seed_into(&self, version: usize, target_root: &Path) {
        let seed_file = self
            .files
            .get(&version)
            .unwrap_or_else(|| panic!("missing seed snapshot for version {version}"));
        let dest_dir = target_root.join("real-os");
        fs::create_dir_all(&dest_dir).expect("create seeded real-os directory");
        fs::copy(seed_file, dest_dir.join("history")).expect("copy seeded real-os history");
        assert_clean_seed_scan(target_root);
    }
}

fn artifact_observation(scan: RealFsArtifactScan) -> RealOsArtifactObservation {
    RealOsArtifactObservation {
        temporary_files: scan.temporary_files,
        lock_directories: scan.lock_directories,
        logical_objects: scan.logical_objects,
        corrupt_objects: scan.corrupt_objects,
        unexpected_entries: scan.unexpected_entries,
    }
}

use pqvcs_server_sim_test_support::storage::read_all;

fn recovered_object(root: &Path) -> Option<RealOsRecoveredObject> {
    let mut storage = RealFs::new(root.to_path_buf());
    let path = scenario_paths().history;
    let metadata = match storage.stat(&path) {
        Ok(metadata) => metadata,
        Err(StorageFailure::NotFound) => return None,
        Err(error) => panic!("stat recovered object: {error}"),
    };
    let bytes = read_all(&mut storage, &path).expect("read recovered object");
    Some(RealOsRecoveredObject { bytes, metadata })
}

fn read_only_recovery(root: &Path) -> (RealOsReadOnlyEvidence, usize) {
    let before = artifact_observation(RealFs::scan_readonly(root).expect("scan before recovery"));
    let mut raw = RealFs::new(root.to_path_buf());
    let mut events = 0usize;
    let probe;
    {
        let mut read_only = ReadOnlyStorage::new(&mut raw);
        match RealProcessRecorder::open(&mut read_only, scenario_paths()) {
            Ok(recorder) => events = recorder.events().len(),
            Err(error) if error.kind == RealProcessRecorderErrorKind::NotFound => {}
            Err(error) => panic!("read-only recovery failed: {error}"),
        }
        let probe_path = StoragePath::parse(b"real-os/read-only-probe").expect("valid probe path");
        probe = Some(
            read_only
                .create_exclusive(&probe_path, b"must-not-write")
                .expect_err("read-only facade refuses mutation"),
        );
    }
    let after = artifact_observation(RealFs::scan_readonly(root).expect("scan after recovery"));
    (
        RealOsReadOnlyEvidence {
            before,
            after,
            mutation_probe_failure: probe,
        },
        events,
    )
}

fn evaluate_case(
    versions: &[RealOsCanonicalVersion],
    root: &Path,
    target_version: usize,
    stage: RealOsWriteStage,
    fence: Option<RealOsFenceEvidence>,
) -> pqvcs_server_admission::real_os_fault_runner::RealOsCrashOracleReport {
    let (read_only, recovered_events) = read_only_recovery(root);
    let input = RealOsFaultRunInput {
        versions: versions.to_vec(),
        target_version,
        stage,
        view: RealOsRecoveryView::ProcessVolatile,
        recovered: recovered_object(root),
        read_only,
        fence,
    };
    let report = evaluate_real_os_fault_run(&input).expect("real-OS crash oracle accepts run");
    if report.recovered_version != usize::MAX {
        assert_eq!(report.recovered_events, recovered_events);
    }
    report
}

// Feature: m4-server-core, Property AT-C12/AT-09: a fault-free real-OS process run produces the exact sealed canonical history and passes the independent checker
#[test]
fn positive_real_os_fault_free_run_seals_and_checks_legal() {
    let versions = canonical_versions().expect("canonical versions");
    let temp = real_os_dir("complete");
    let output = run_helper(temp.path(), None, None);
    assert!(
        output.status.success(),
        "helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "complete");

    let report = evaluate_case(
        &versions,
        temp.path(),
        REAL_OS_SCENARIO_EVENTS + 1,
        RealOsWriteStage::DirectorySynced,
        None,
    );
    assert_eq!(report.recovered_version, REAL_OS_SCENARIO_EVENTS + 1);
    assert_eq!(report.recovered_events, REAL_OS_SCENARIO_EVENTS);
    assert_eq!(report.completion, Some(RealProcessCompletion::Complete));
    assert!(matches!(
        report.history_outcome,
        HistoryCheckOutcome::Legal(_)
    ));
    let scan = RealFs::scan_readonly(temp.path()).expect("final artifact scan");
    assert_eq!(scan.temporary_files, 0);
    assert_eq!(scan.lock_directories, 0);
    assert_eq!(scan.logical_objects, 1);
    assert_eq!(scan.corrupt_objects, 0);
    assert_eq!(scan.unexpected_entries, 0);
}

// Feature: m4-server-core, Property AT-C12/AT-09: process kills at every instrumented write boundary expose only exact oracle versions, never torn or foreign recorder bytes
#[test]
fn positive_real_os_process_kill_matrix_matches_crash_oracle() {
    let versions = canonical_versions().expect("canonical versions");
    let targets = [
        0usize,
        1,
        2,
        REAL_OS_SCENARIO_EVENTS,
        REAL_OS_SCENARIO_EVENTS + 1,
    ];
    let needed_seeds: Vec<usize> = targets
        .iter()
        .copied()
        .filter_map(|target| target.checked_sub(1))
        .collect();
    let seeds = PreseededSnapshots::build(&needed_seeds);
    let stages = [
        RealOsWriteStage::BeforeLock,
        RealOsWriteStage::LockAcquired,
        RealOsWriteStage::TempWritten,
        RealOsWriteStage::TempSynced,
        RealOsWriteStage::Renamed,
        RealOsWriteStage::OperationReturned,
        RealOsWriteStage::DirectorySynced,
    ];
    let cases: Vec<(usize, RealOsWriteStage)> = targets
        .into_iter()
        .flat_map(|target| stages.into_iter().map(move |stage| (target, stage)))
        .collect();
    let next = AtomicUsize::new(0);
    let worker_count = pqvcs_server_sim_test_support::workers()
        .min(cases.len())
        .max(1);
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(target, stage)) = cases.get(index) else {
                    break;
                };
                let temp = real_os_dir("crash");
                let resume_from_version = if target > 0 {
                    let seed_version = target - 1;
                    seeds.seed_into(seed_version, temp.path());
                    Some(u64::try_from(seed_version).expect("small seed version"))
                } else {
                    None
                };
                let output = run_helper(
                    temp.path(),
                    Some((u64::try_from(target).expect("small target"), stage)),
                    resume_from_version,
                );
                assert!(
                    output.status.success(),
                    "fault helper failed at {target}/{:?}: {}",
                    stage,
                    String::from_utf8_lossy(&output.stderr)
                );
                let report = evaluate_case(&versions, temp.path(), target, stage, None);
                let expected = if matches!(
                    stage,
                    RealOsWriteStage::BeforeLock
                        | RealOsWriteStage::LockAcquired
                        | RealOsWriteStage::TempWritten
                        | RealOsWriteStage::TempSynced
                ) {
                    if target == 0 {
                        usize::MAX
                    } else {
                        target - 1
                    }
                } else {
                    target
                };
                assert_eq!(
                    report.recovered_version, expected,
                    "wrong exact volatile version at target {target} stage {:?}",
                    stage
                );
                assert!(!matches!(
                    report.history_outcome,
                    HistoryCheckOutcome::Contradiction(_)
                ));
            });
        }
    });
}

// Feature: m4-server-core, Property AT-C12/AT-09: generation/fence compare failures on the real filesystem are non-mutating and exactly classified
#[test]
fn positive_real_os_stale_writer_and_wrong_fence_are_non_mutating() {
    let temp = real_os_dir("fence");
    fs::create_dir_all(temp.path()).expect("create fence root");
    let mut storage = RealFs::new(temp.path().to_path_buf());
    let mut winner = RealProcessRecorder::create(
        &mut storage,
        scenario_paths(),
        scenario_metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .expect("create winner recorder");
    let mut stale =
        RealProcessRecorder::open(&mut storage, scenario_paths()).expect("open stale recorder");
    capture_scenario_step(&mut winner, &mut storage, 1).expect("winner advances");
    let winner_bytes = read_all(&mut storage, &scenario_paths().history).expect("winner bytes");

    let stale_error = stale
        .capture_invocation(&mut storage, scenario_first_invocation())
        .expect_err("stale writer loses compare race");
    assert_eq!(stale_error.kind, RealProcessRecorderErrorKind::Storage);
    let stale_failure = stale_error.storage;
    assert!(matches!(
        stale_failure,
        Some(StorageFailure::GenerationMismatch { .. })
    ));
    let after_stale = read_all(&mut storage, &scenario_paths().history).expect("bytes after stale");
    let stale_unchanged = after_stale == winner_bytes;

    let current = storage
        .stat(&scenario_paths().history)
        .expect("stat current object");
    let wrong_fence_failure = storage
        .publish(
            &scenario_paths().history,
            b"wrong fence must not publish",
            PublishMode::ReplaceExpected {
                generation: current.generation,
                fence: FenceToken::new(current.fence.get().saturating_add(1)),
            },
        )
        .expect_err("wrong fence refused");
    let after_wrong_fence =
        read_all(&mut storage, &scenario_paths().history).expect("bytes after wrong fence");
    let fence = RealOsFenceEvidence {
        stale_writer_failure: stale_failure,
        stale_writer_state_unchanged: stale_unchanged,
        wrong_fence_failure: Some(wrong_fence_failure),
        wrong_fence_state_unchanged: after_wrong_fence == winner_bytes,
    };

    let versions = canonical_versions().expect("canonical versions");
    let report = evaluate_case(
        &versions,
        temp.path(),
        1,
        RealOsWriteStage::DirectorySynced,
        Some(fence),
    );
    assert_eq!(report.recovered_version, 1);
    assert!(!stale_unchanged || after_stale == winner_bytes);
}

// Feature: m4-server-core, Property AT-C12/AT-09: interrupted write artifacts remain classified and read-only recovery never deletes, repairs, or publishes through them
#[test]
fn positive_interrupted_artifacts_are_visible_and_recovery_is_mutation_free() {
    let versions = canonical_versions().expect("canonical versions");
    let temp = real_os_dir("artifacts");
    let output = run_helper(temp.path(), Some((2, RealOsWriteStage::TempSynced)), None);
    assert!(output.status.success());
    let scan = RealFs::scan_readonly(temp.path()).expect("interrupted artifact scan");
    assert!(
        scan.temporary_files >= 1,
        "interrupted temp file is visible"
    );
    assert!(
        scan.lock_directories >= 1,
        "interrupted lock directory is visible"
    );
    assert_eq!(scan.corrupt_objects, 0);
    assert_eq!(scan.unexpected_entries, 0);

    let report = evaluate_case(
        &versions,
        temp.path(),
        2,
        RealOsWriteStage::TempSynced,
        None,
    );
    assert_eq!(report.recovered_version, 1);
    let scan_after = RealFs::scan_readonly(temp.path()).expect("post-recovery scan");
    assert_eq!(scan, scan_after, "read-only recovery changed artifacts");
}
