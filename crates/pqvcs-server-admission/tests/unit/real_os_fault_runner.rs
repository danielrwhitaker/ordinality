use pqvcs_server_admission::history_checker::HistoryCheckOutcome;
use pqvcs_server_admission::real_os_fault_runner::{
    evaluate_real_os_fault_run, RealOsArtifactObservation, RealOsCanonicalVersion,
    RealOsFaultErrorKind, RealOsFaultRunInput, RealOsFenceEvidence, RealOsReadOnlyEvidence,
    RealOsRecoveredObject, RealOsRecoveryView, RealOsWriteStage,
};
use pqvcs_server_admission::real_os_fault_runner::{RealOsCanonicalOracle, RealOsFaultObservation};
use pqvcs_server_admission::real_process_recorder::{
    InvocationCapture, InvocationOperation, PostRecoveryReadCapture, PostRecoveryReadKind,
    RealProcessCompletion, RealProcessIdentity, RealProcessRecorder, RealProcessRecorderLimits,
    RealProcessRecorderPaths, RealProcessRequestId, RealProcessRole, ResponseCapture,
    ResponseObservation, RestartCapture, RestartCause,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_governance::request_index::RequestToken;
use pqvcs_server_hosted_types::prepare::{HeadPosition, IfMatch};
use pqvcs_server_ops::envelope_v2::NativeHash;
use std::collections::BTreeMap;

#[derive(Debug, Default)]
struct MemoryFs {
    files: BTreeMap<StoragePath, (Vec<u8>, u64, u64)>,
}

impl MemoryFs {
    fn bytes(&self, path: &StoragePath) -> Vec<u8> {
        self.files
            .get(path)
            .map(|(bytes, _, _)| bytes.clone())
            .expect("object exists")
    }
}

impl StorageFs for MemoryFs {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let Some((bytes, _, _)) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if start > bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let count = (bytes.len() - start).min(buf.len());
        buf[..count].copy_from_slice(&bytes[start..start + count]);
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        let Some((_, generation, fence)) = self.files.get(path) else {
            return Err(StorageFailure::NotFound);
        };
        Ok(StorageObjectMetadata {
            generation: *generation,
            fence: FenceToken::new(*fence),
        })
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        if self.files.contains_key(path) {
            return Err(StorageFailure::AlreadyExists);
        }
        self.files.insert(path.clone(), (bytes.to_vec(), 0, 0));
        Ok(())
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        match mode {
            PublishMode::NoReplace => {
                if self.files.contains_key(path) {
                    return Err(StorageFailure::AlreadyExists);
                }
                self.files.insert(path.clone(), (bytes.to_vec(), 0, 0));
                Ok(PublishReceipt {
                    generation: 0,
                    fence: FenceToken::new(0),
                })
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let Some((current, current_generation, current_fence)) = self.files.get_mut(path)
                else {
                    return Err(StorageFailure::NotFound);
                };
                if *current_generation != generation {
                    return Err(StorageFailure::GenerationMismatch {
                        expected: generation,
                        actual: *current_generation,
                    });
                }
                if *current_fence != fence.get() {
                    return Err(StorageFailure::FenceMismatch {
                        expected: fence.get(),
                        actual: *current_fence,
                    });
                }
                *current_generation = current_generation.saturating_add(1);
                *current_fence = current_fence.saturating_add(1);
                *current = bytes.to_vec();
                Ok(PublishReceipt {
                    generation: *current_generation,
                    fence: FenceToken::new(*current_fence),
                })
            }
        }
    }

    fn sync_dir(&mut self, _path: &StoragePath) -> Result<(), StorageFailure> {
        Ok(())
    }
}

fn head(index: u64, fill: u8) -> HeadPosition {
    HeadPosition {
        index,
        entry_id: vec![fill; HashAlg::Sha384.width()],
    }
}

fn conditional(expected_head: HeadPosition) -> IfMatch {
    IfMatch {
        expected_head,
        deny_generation: 0,
        policy_generation: 0,
    }
}

fn paths() -> RealProcessRecorderPaths {
    RealProcessRecorderPaths::new(StoragePath::parse(b"real-os/history").expect("valid path"))
}

fn metadata() -> pqvcs_server_admission::real_process_recorder::RealProcessRunMetadata {
    pqvcs_server_admission::real_process_recorder::RealProcessRunMetadata {
        run_id: [0x63; 16],
        profile: b"real-os-fault-runner-test".to_vec(),
        run_seed: b"real-os-fault-seed".to_vec(),
        server_version: b"server-test".to_vec(),
        client_version: b"client-test".to_vec(),
        recorder_version: b"recorder-test".to_vec(),
        platform: b"test-platform".to_vec(),
        fixture_digest: TypedId::sha384_filled(0x64),
        native_hash: NativeHash::Sha384,
    }
}

fn actor(instance: u8) -> RealProcessIdentity {
    RealProcessIdentity::new(RealProcessRole::Client, [instance; 16])
}

fn domain() -> [u8; 16] {
    [0x63; 16]
}

fn success(head_position: HeadPosition) -> ResponseObservation {
    let mut outcome = ResponseObservation::accepted(200);
    outcome.head = Some(head_position);
    outcome.receipt = Some(TypedId::sha384_filled(0x75));
    outcome
}

fn invocation(id: u64, monotonic: u64, expected: Option<HeadPosition>) -> InvocationCapture {
    InvocationCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc1),
        domain: domain(),
        monotonic_ns: monotonic,
        operation: InvocationOperation::land_submit(
            RequestToken::from_u64(9_000 + id),
            expected.map(conditional),
        ),
        request_bytes: [b"real-os-request/".as_slice(), &[id as u8]].concat(),
        client_pin: None,
    }
}

fn response(id: u64, monotonic: u64, head_position: HeadPosition) -> ResponseCapture {
    ResponseCapture {
        request_id: RealProcessRequestId::from_u64(id),
        actor: actor(0xc1),
        domain: domain(),
        monotonic_ns: monotonic,
        outcome: success(head_position),
        response_bytes: [b"real-os-response/".as_slice(), &[id as u8]].concat(),
        client_pin: None,
    }
}

fn capture_six(recorder: &mut RealProcessRecorder, fs: &mut MemoryFs, step: usize) {
    let first = head(1, 0x31);
    let second = head(2, 0x32);
    match step {
        1 => recorder
            .capture_invocation(fs, invocation(1, 10, Some(HeadPosition::genesis())))
            .expect("invocation 1"),
        2 => recorder
            .capture_response(fs, response(1, 20, first))
            .expect("response 1"),
        3 => recorder
            .capture_invocation(fs, invocation(2, 30, Some(first)))
            .expect("invocation 2"),
        4 => recorder
            .capture_response(fs, response(2, 40, second))
            .expect("response 2"),
        5 => recorder
            .capture_restart(
                fs,
                RestartCapture {
                    actor: RealProcessIdentity::new(RealProcessRole::Authority, [0xa3; 16]),
                    domain: domain(),
                    monotonic_ns: 50,
                    cause: RestartCause::ProcessKill,
                    boundary_label: b"real-os-test".to_vec(),
                },
            )
            .expect("restart"),
        6 => recorder
            .capture_post_recovery_read(
                fs,
                PostRecoveryReadCapture {
                    request_id: RealProcessRequestId::from_u64(3),
                    actor: actor(0xc2),
                    domain: domain(),
                    monotonic_ns: 60,
                    after_restart: 1,
                    kind: PostRecoveryReadKind::FinalState,
                    outcome: success(second),
                    read_bytes: b"real-os-final".to_vec(),
                    client_pin: None,
                },
            )
            .expect("final read"),
        _ => panic!("invalid step"),
    };
}

fn canonical_versions() -> Vec<RealOsCanonicalVersion> {
    let mut fs = MemoryFs::default();
    let mut recorder = RealProcessRecorder::create(
        &mut fs,
        paths(),
        metadata(),
        RealProcessRecorderLimits::interface_default(),
    )
    .expect("create recorder");
    let mut versions = Vec::new();
    let mut push = |fs: &MemoryFs| {
        let metadata = StorageObjectMetadata {
            generation: versions.len() as u64,
            fence: FenceToken::new(versions.len() as u64),
        };
        versions.push(RealOsCanonicalVersion {
            bytes: fs.bytes(&paths().history),
            metadata,
        });
    };
    push(&fs);
    for step in 1..=6 {
        capture_six(&mut recorder, &mut fs, step);
        push(&fs);
    }
    recorder
        .seal(&mut fs, RealProcessCompletion::Complete)
        .expect("seal");
    push(&fs);
    versions
}

fn read_only() -> RealOsReadOnlyEvidence {
    let scan = RealOsArtifactObservation {
        temporary_files: 0,
        lock_directories: 0,
        logical_objects: 1,
        corrupt_objects: 0,
        unexpected_entries: 0,
    };
    RealOsReadOnlyEvidence {
        before: scan,
        after: scan,
        mutation_probe_failure: Some(StorageFailure::PermissionDenied),
    }
}

fn input_at(
    versions: &[RealOsCanonicalVersion],
    target_version: usize,
    stage: RealOsWriteStage,
    view: RealOsRecoveryView,
    recovered_version: Option<usize>,
) -> RealOsFaultRunInput {
    RealOsFaultRunInput {
        versions: versions.to_vec(),
        target_version,
        stage,
        view,
        recovered: recovered_version.map(|index| RealOsRecoveredObject {
            bytes: versions[index].bytes.clone(),
            metadata: versions[index].metadata,
        }),
        read_only: read_only(),
        fence: None,
    }
}

#[test]
fn positive_process_volatile_boundaries_select_exact_prior_or_candidate() {
    let versions = canonical_versions();
    let before = evaluate_real_os_fault_run(&input_at(
        &versions,
        3,
        RealOsWriteStage::TempSynced,
        RealOsRecoveryView::ProcessVolatile,
        Some(2),
    ))
    .expect("pre-rename prior version");
    assert_eq!(before.recovered_version, 2);
    assert_eq!(before.recovered_events, 2);
    assert_eq!(before.completion, None);

    let after = evaluate_real_os_fault_run(&input_at(
        &versions,
        3,
        RealOsWriteStage::Renamed,
        RealOsRecoveryView::ProcessVolatile,
        Some(3),
    ))
    .expect("post-rename candidate");
    assert_eq!(after.recovered_version, 3);
    assert_eq!(after.recovered_events, 3);

    let complete = evaluate_real_os_fault_run(&input_at(
        &versions,
        7,
        RealOsWriteStage::DirectorySynced,
        RealOsRecoveryView::ProcessVolatile,
        Some(7),
    ))
    .expect("complete sealed history");
    assert_eq!(complete.completion, Some(RealProcessCompletion::Complete));
    assert!(matches!(
        complete.history_outcome,
        HistoryCheckOutcome::Legal(_)
    ));
}

#[test]
fn positive_durable_rename_window_accepts_either_complete_version() {
    let versions = canonical_versions();
    for version in [1, 2] {
        let report = evaluate_real_os_fault_run(&input_at(
            &versions,
            2,
            RealOsWriteStage::Renamed,
            RealOsRecoveryView::DurableCrash,
            Some(version),
        ))
        .expect("either side of uncertain durable rename");
        assert_eq!(report.recovered_version, version);
    }
}

#[test]
fn positive_durable_initial_create_rename_window_accepts_absent_or_candidate() {
    let versions = canonical_versions();
    let absent = evaluate_real_os_fault_run(&input_at(
        &versions,
        0,
        RealOsWriteStage::Renamed,
        RealOsRecoveryView::DurableCrash,
        None,
    ))
    .expect("initial object may be absent before its durable publication");
    assert_eq!(absent.recovered_version, usize::MAX);

    let candidate = evaluate_real_os_fault_run(&input_at(
        &versions,
        0,
        RealOsWriteStage::Renamed,
        RealOsRecoveryView::DurableCrash,
        Some(0),
    ))
    .expect("initial object may be visible after its rename");
    assert_eq!(candidate.recovered_version, 0);
}

#[test]
fn mutant_mixed_or_foreign_bytes_are_not_crash_oracle_states() {
    let versions = canonical_versions();
    let mut mixed = versions[2].bytes.clone();
    let foreign = versions[3].bytes[0];
    let len = mixed.len();
    mixed[len - 1] = foreign;
    let mut input = input_at(
        &versions,
        3,
        RealOsWriteStage::Renamed,
        RealOsRecoveryView::ProcessVolatile,
        None,
    );
    input.recovered = Some(RealOsRecoveredObject {
        bytes: mixed,
        metadata: versions[3].metadata,
    });
    let error = evaluate_real_os_fault_run(&input).expect_err("mixed bytes refused");
    assert_eq!(error.kind, RealOsFaultErrorKind::OracleVersionMismatch);
    assert_eq!(error.field, "recovered.bytes");
}

#[test]
fn mutant_metadata_mismatch_read_only_mutation_and_fence_bypass_fail_closed() {
    let versions = canonical_versions();
    let mut input = input_at(
        &versions,
        1,
        RealOsWriteStage::OperationReturned,
        RealOsRecoveryView::ProcessVolatile,
        Some(1),
    );
    input.recovered.as_mut().expect("recovered").metadata.fence = FenceToken::new(99);
    assert_eq!(
        evaluate_real_os_fault_run(&input)
            .expect_err("fence mismatch")
            .kind,
        RealOsFaultErrorKind::MetadataMismatch
    );

    let mut input = input_at(
        &versions,
        1,
        RealOsWriteStage::OperationReturned,
        RealOsRecoveryView::ProcessVolatile,
        Some(1),
    );
    input.read_only.after.temporary_files = input.read_only.before.temporary_files + 1;
    assert_eq!(
        evaluate_real_os_fault_run(&input)
            .expect_err("read-only mutation")
            .kind,
        RealOsFaultErrorKind::ReadOnlyViolation
    );

    input = input_at(
        &versions,
        1,
        RealOsWriteStage::OperationReturned,
        RealOsRecoveryView::ProcessVolatile,
        Some(1),
    );
    input.fence = Some(RealOsFenceEvidence {
        stale_writer_failure: Some(StorageFailure::GenerationMismatch {
            expected: 0,
            actual: 1,
        }),
        stale_writer_state_unchanged: true,
        wrong_fence_failure: Some(StorageFailure::GenerationMismatch {
            expected: 0,
            actual: 1,
        }),
        wrong_fence_state_unchanged: true,
    });
    assert_eq!(
        evaluate_real_os_fault_run(&input)
            .expect_err("wrong fence classification")
            .kind,
        RealOsFaultErrorKind::FenceViolation
    );
}

#[test]
fn positive_fence_evidence_is_accepted() {
    let versions = canonical_versions();
    let mut input = input_at(
        &versions,
        1,
        RealOsWriteStage::OperationReturned,
        RealOsRecoveryView::ProcessVolatile,
        Some(1),
    );
    input.fence = Some(RealOsFenceEvidence {
        stale_writer_failure: Some(StorageFailure::GenerationMismatch {
            expected: 0,
            actual: 1,
        }),
        stale_writer_state_unchanged: true,
        wrong_fence_failure: Some(StorageFailure::FenceMismatch {
            expected: 1,
            actual: 2,
        }),
        wrong_fence_state_unchanged: true,
    });
    evaluate_real_os_fault_run(&input).expect("valid fence evidence");
}

#[test]
fn cached_oracle_matches_uncached_evaluation_and_caches_contradictions() {
    let versions = canonical_versions();
    let mut oracle = RealOsCanonicalOracle::new(&versions).expect("valid canonical versions");
    let view = RealOsRecoveryView::DurableCrash;
    for (target, stage, recovered) in [
        (0, RealOsWriteStage::BeforeLock, None),
        (0, RealOsWriteStage::DirectorySynced, Some(0)),
        (1, RealOsWriteStage::Renamed, Some(0)),
        (7, RealOsWriteStage::DirectorySynced, Some(7)),
        (7, RealOsWriteStage::OperationReturned, Some(7)),
    ] {
        let input = input_at(&versions, target, stage, view, recovered);
        let obs = RealOsFaultObservation::from_input(&input);
        assert_eq!(
            oracle.evaluate(&obs).expect("cached"),
            evaluate_real_os_fault_run(&input).expect("uncached")
        );
    }

    let mut fs = MemoryFs::default();
    let limits = RealProcessRecorderLimits::interface_default();
    let mut rec = RealProcessRecorder::create(&mut fs, paths(), metadata(), limits).expect("c");
    let mut bad = Vec::new();
    let snap = |bad: &mut Vec<RealOsCanonicalVersion>, fs: &MemoryFs| {
        let i = bad.len() as u64;
        let metadata = StorageObjectMetadata {
            generation: i,
            fence: FenceToken::new(i),
        };
        bad.push(RealOsCanonicalVersion {
            bytes: fs.bytes(&paths().history),
            metadata,
        });
    };
    snap(&mut bad, &fs);
    for (id, fill) in [(1, 0x31), (2, 0x32)] {
        let inv = invocation(id, id * 10, Some(HeadPosition::genesis()));
        rec.capture_invocation(&mut fs, inv).expect("inv");
        snap(&mut bad, &fs);
        rec.capture_response(&mut fs, response(id, id * 20, head(1, fill)))
            .expect("resp");
        snap(&mut bad, &fs);
    }
    rec.seal(&mut fs, RealProcessCompletion::Complete)
        .expect("seal");
    snap(&mut bad, &fs);
    let mut bad_oracle = RealOsCanonicalOracle::new(&bad).expect("valid sequence");
    let input = input_at(&bad, 5, RealOsWriteStage::DirectorySynced, view, Some(5));
    let obs = RealOsFaultObservation::from_input(&input);
    for _ in 0..2 {
        let err = bad_oracle
            .evaluate(&obs)
            .expect_err("contradiction refuses");
        assert_eq!(err.kind, RealOsFaultErrorKind::HistoryContradiction);
        assert_eq!(err.position, 5);
    }
}
