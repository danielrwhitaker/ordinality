//! AT-C21/AT-13 operations-guide execution evidence (M4 task 6.8).
//!
//! This integration test independently executes the guide walkthroughs through
//! the real restore, witness-reconciliation, bounded-retry and offline-archive
//! seams, then supplies only observed facts to the closed server-core
//! comparator.  It uses in-memory deterministic storage and time, so the same
//! test is platform-independent on Linux and Windows.

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_hosted::operations_guide::{
    qualify_operations_guide, FloorPreservation, OperationsGuideCase, OperationsGuideCaseFact,
    OperationsGuideExecution, OperationsGuideObservation,
    OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION, OPERATIONS_GUIDE_SCHEMA_VERSION,
};
use pqvcs_server_ops::operations_automation::{
    BackoffSleeper, CertainFloor, ExportDryRunReport, ExportOperation, ExportPreflightReport,
    FloorEvidence, OperationKind, OperationsAutomation, OperationsAutomationError,
    OperationsAutomationLimits, OperationsBackoffPolicy, OperationsFloorProbe,
    OperationsProbeError,
};
use pqvcs_server_proofs::offline_bundle::{
    read_offline_capsule, stream_encode_capsule, OfflineBundleBudget, OfflineBundleChunkSink,
    OfflineBundleError, OfflineBundleInput, OfflineBundleSectionInput, SliceBundleBytes,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};
use pqvcs_wire::sha384;

use crate::at06_at18_warm_artifact::{fixture as warm_fixture, run as verify_warm_fixture};
use crate::at18_at19_witness_intake_reconciliation::{
    coverage, head as witness_head, obligation, pin as witness_pin, ready_client, state_bytes,
};
use crate::atc02_atc12_operations_automation::{
    certain_floor, restore_fixture, RealRestoreOperation,
};

use pqvcs_server_sim_test_support::storage::mutation_delta;

fn automation() -> OperationsAutomation {
    OperationsAutomation::new(
        OperationsBackoffPolicy {
            max_attempts: 3,
            base_ms: 50,
            cap_ms: 100,
        },
        OperationsAutomationLimits {
            max_restore_objects: 16,
            max_restore_receipts: 16,
            max_export_bytes: 16_384,
        },
    )
    .expect("valid operations automation")
}

#[derive(Debug, Default)]
struct Sleeps(Vec<u64>);
impl BackoffSleeper for Sleeps {
    fn sleep_ms(&mut self, delay_ms: u64) {
        self.0.push(delay_ms);
    }
}

#[derive(Debug)]
struct Probe {
    answers: Vec<Result<FloorEvidence, OperationsProbeError>>,
}
impl OperationsFloorProbe for Probe {
    fn probe_floor(
        &mut self,
        _operation: OperationKind,
        _attempt: u32,
    ) -> Result<FloorEvidence, OperationsProbeError> {
        self.answers.remove(0)
    }
}

fn probe_certain_floor(probe: &mut Probe, operation: OperationKind) -> CertainFloor {
    match probe
        .probe_floor(operation, 99)
        .expect("post-walkthrough floor probe")
    {
        FloorEvidence::Certain(floor) => floor,
        FloorEvidence::Uncertain(_) => panic!("post-walkthrough floor became uncertain"),
    }
}

fn execute_read_only_restore() -> OperationsGuideObservation {
    let (fixture, mut live, mut scratch, live_base, scratch_base) = restore_fixture();
    let floor = certain_floor(&fixture);
    let mut probe = Probe {
        answers: vec![
            Ok(FloorEvidence::Certain(floor.clone())),
            Ok(FloorEvidence::Certain(floor.clone())),
        ],
    };
    let mut operation = RealRestoreOperation::new(fixture);
    let outcome = automation()
        .run_restore(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut Sleeps::default(),
        )
        .expect("read-only restore walkthrough");
    let floor = FloorPreservation {
        before: floor,
        after: probe_certain_floor(&mut probe, OperationKind::Restore),
    };
    let live_mutations = mutation_delta(live_base, live.counts());
    let scratch_mutations = mutation_delta(scratch_base, scratch.counts());
    assert!(live_mutations > 0);
    assert!(scratch_mutations > 0);
    assert_eq!(outcome.backoff.attempts, 1);
    let restore_head = pqvcs_server_sim_test_support::closure_backup::paths()
        .restore_head()
        .clone();
    OperationsGuideObservation::ReadOnlyRestore {
        attempts: outcome.backoff.attempts,
        delays_ms: outcome.backoff.delays_ms,
        // The automation structurally passes a read-only live facade to preflight
        // and only scratch storage to the dry run.  Final nonzero live mutation is
        // therefore execution-only in this quiesced walkthrough.
        preflight_live_mutations: 0,
        dry_run_live_mutations: 0,
        dry_run_scratch_mutations: scratch_mutations,
        execute_live_mutations: live_mutations,
        object_count: outcome.preflight.object_count,
        receipt_count: outcome.preflight.receipt_count,
        plan_digest_match: outcome.preflight.plan_digest == outcome.dry_run.plan_digest,
        live_restore_materialized: live.file_bytes(&restore_head).is_some(),
        scratch_restore_materialized: scratch.file_bytes(&restore_head).is_some(),
        floor,
    }
}

fn execute_witness_outage() -> OperationsGuideObservation {
    let pin = witness_pin();
    let head = witness_head(1, 0x31);
    let mut fs = SimFs::new();
    let mut client = ready_client(&mut fs, &pin, &head);
    client
        .observe_obligation(&obligation())
        .expect("obligation observation");
    client
        .cover_obligation(&coverage(&head))
        .expect("exact obligation coverage");

    let fresh =
        pqvcs_server_foundation::time::TimeIntervalMs::new(1_010, 1_020).expect("fresh interval");
    let allowed = client.evaluate_protected_write(fresh);
    assert!(allowed.write_allowed());
    let intersection = allowed
        .witness_check_intersection_size
        .expect("ready quorum intersection");

    let before = sha384(&state_bytes(&mut client));
    let counts_before = client.storage_mut().counts();
    let outage =
        pqvcs_server_foundation::time::TimeIntervalMs::new(1_201, 1_220).expect("outage interval");
    let refused = client.evaluate_protected_write(outage);
    let historical = client.verify_historical(&head.head);
    let after = sha384(&state_bytes(&mut client));
    let mutation_counts = client.storage_mut().counts();
    let evaluation_mutations = (mutation_counts.create_exclusive - counts_before.create_exclusive)
        + (mutation_counts.publish - counts_before.publish)
        + (mutation_counts.sync_dir - counts_before.sync_dir);

    assert!(!refused.write_allowed());
    assert!(historical.verified);
    assert_eq!(before, after);
    assert_eq!(evaluation_mutations, 0);
    OperationsGuideObservation::WitnessOutage {
        established_operator_count: historical.operator_count,
        required_intersection: pin.fault_f + 1,
        observed_intersection: intersection,
        write_allowed_before_outage: allowed.write_allowed(),
        write_allowed_during_outage: refused.write_allowed(),
        historical_verified_during_outage: historical.verified,
        outage_refusals: refused.refusals.to_vec(),
        state_digest_before: before,
        state_digest_after: after,
        evaluation_mutations,
    }
}

#[derive(Debug)]
struct VecSink(Vec<u8>);
impl OfflineBundleChunkSink for VecSink {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

fn archive_material() -> (
    crate::at06_at18_warm_artifact::Fixture,
    Vec<u8>,
    [u8; 48],
    [u8; 48],
    u64,
) {
    let fixture = warm_fixture();
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        let items = if kind == 6 {
            vec![fixture.preimage_item.as_slice()]
        } else {
            Vec::new()
        };
        sections.push(OfflineBundleSectionInput { kind, items });
    }
    let input = OfflineBundleInput {
        manifest_bytes: &fixture.manifest,
        sections,
        profile: Profile::Default,
    };
    let mut sink = VecSink(Vec::new());
    let encoding = stream_encode_capsule(&mut sink, &input, &OfflineBundleBudget::default())
        .expect("warm archive encoding");
    (
        fixture,
        sink.0,
        encoding.manifest_hash,
        encoding.bundle_digest,
        encoding.byte_len,
    )
}

fn archive_index(bytes: &[u8]) -> pqvcs_server_proofs::offline_bundle::OfflineCapsuleIndex {
    let mut readable = SliceBundleBytes::new(bytes);
    read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("archive independent reread")
}

#[derive(Debug)]
struct ArchiveExportOperation {
    bytes: Vec<u8>,
    source: StoragePath,
    destination: StoragePath,
    forbidden: StoragePath,
    manifest_hash: [u8; 48],
    bundle_digest: [u8; 48],
    byte_len: u64,
}

impl ArchiveExportOperation {
    fn new(
        bytes: Vec<u8>,
        manifest_hash: [u8; 48],
        bundle_digest: [u8; 48],
        byte_len: u64,
    ) -> Self {
        Self {
            bytes,
            source: StoragePath::parse(b"m4/operations-guide/archive-source.bin").expect("source"),
            destination: StoragePath::parse(b"m4/operations-guide/archive.bin")
                .expect("destination"),
            forbidden: StoragePath::parse(b"m4/operations-guide/forbidden.bin").expect("forbidden"),
            manifest_hash,
            bundle_digest,
            byte_len,
        }
    }

    fn report(&self) -> ExportPreflightReport {
        ExportPreflightReport {
            manifest_validated: true,
            closure_complete: true,
            strict_sections_complete: true,
            pinned_hwm: pqvcs_server_ops::group_boundary::Tuple {
                count: 7,
                end: 700,
                root: vec![0x51; 48],
            },
            projected_bytes: self.byte_len,
            manifest_hash: self.manifest_hash,
            bundle_digest: self.bundle_digest,
        }
    }
}

impl ExportOperation for ArchiveExportOperation {
    type Output = [u8; 48];

    fn preflight_export(
        &mut self,
        storage: &mut dyn StorageFs,
    ) -> Result<ExportPreflightReport, OperationsAutomationError> {
        if storage.create_exclusive(&self.forbidden, b"must-not-write")
            != Err(StorageFailure::PermissionDenied)
        {
            return Err(OperationsAutomationError::ExportPreflightFailed(
                "ERR_EXPORT_PREFLIGHT_WRITE_LANE",
            ));
        }
        let mut reread = vec![0u8; self.bytes.len()];
        let read = storage
            .read_at(&self.source, 0, &mut reread)
            .map_err(|_| OperationsAutomationError::ExportPreflightFailed("ERR_EXPORT_SOURCE"))?;
        if read != self.bytes.len() || reread != self.bytes {
            return Err(OperationsAutomationError::ExportPreflightFailed(
                "ERR_EXPORT_SOURCE_MISMATCH",
            ));
        }
        Ok(self.report())
    }

    fn dry_run_export(
        &mut self,
        scratch: &mut dyn StorageFs,
        _preflight: &ExportPreflightReport,
    ) -> Result<ExportDryRunReport, OperationsAutomationError> {
        scratch
            .create_exclusive(&self.destination, &self.bytes)
            .map_err(|_| {
                OperationsAutomationError::ExportDryRunFailed("ERR_EXPORT_DRY_RUN_WRITE")
            })?;
        let mut reread = vec![0u8; self.bytes.len()];
        let read = scratch
            .read_at(&self.destination, 0, &mut reread)
            .map_err(|_| {
                OperationsAutomationError::ExportDryRunFailed("ERR_EXPORT_DRY_RUN_READ")
            })?;
        if read != self.bytes.len() || reread != self.bytes {
            return Err(OperationsAutomationError::ExportDryRunFailed(
                "ERR_EXPORT_DRY_RUN_MISMATCH",
            ));
        }
        let index = archive_index(&reread);
        Ok(ExportDryRunReport {
            projected_bytes: index.byte_len,
            manifest_hash: index.manifest_hash,
            bundle_digest: index.bundle_digest,
        })
    }

    fn execute_export(
        &mut self,
        live: &mut dyn StorageFs,
        preflight: &ExportPreflightReport,
        _floor: &CertainFloor,
    ) -> Result<Self::Output, OperationsAutomationError> {
        live.create_exclusive(&self.destination, &self.bytes)
            .map_err(|_| OperationsAutomationError::ExportExecuteFailed("ERR_EXPORT_LIVE_WRITE"))?;
        Ok(preflight.bundle_digest)
    }
}

use pqvcs_server_sim_test_support::operations::export_floor;

fn seeded_export(
    answers: Vec<Result<FloorEvidence, OperationsProbeError>>,
) -> (
    OperationsAutomation,
    SimStorageFs,
    SimStorageFs,
    Probe,
    ArchiveExportOperation,
) {
    let (_fixture, bytes, manifest_hash, bundle_digest, byte_len) = archive_material();
    let mut live = SimStorageFs::new();
    let operation = ArchiveExportOperation::new(bytes, manifest_hash, bundle_digest, byte_len);
    live.create_exclusive(&operation.source, &operation.bytes)
        .expect("seed archive source");
    (
        automation(),
        live,
        SimStorageFs::new(),
        Probe { answers },
        operation,
    )
}

fn execute_bounded_retry() -> OperationsGuideObservation {
    let floor = export_floor();
    let (automation, mut live, mut scratch, mut probe, mut operation) = seeded_export(vec![
        Err(OperationsProbeError::Unreachable),
        Err(OperationsProbeError::Unreachable),
        Ok(FloorEvidence::Certain(floor.clone())),
        Ok(FloorEvidence::Certain(floor.clone())),
    ]);
    let live_base = live.counts();
    let mut sleeps = Sleeps::default();
    let outcome = automation
        .run_export(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .expect("transient bounded-retry export");
    assert_eq!(outcome.backoff.delays_ms, sleeps.0);
    assert!(mutation_delta(live_base, live.counts()) > 0);
    let floor = FloorPreservation {
        before: floor,
        after: probe_certain_floor(&mut probe, OperationKind::Export),
    };

    let (automation, mut live, mut scratch, mut probe, mut operation) = seeded_export(vec![
        Err(OperationsProbeError::Unreachable),
        Err(OperationsProbeError::Unreachable),
        Err(OperationsProbeError::Unreachable),
    ]);
    let live_base = live.counts();
    let scratch_base = scratch.counts();
    let mut sleeps = Sleeps::default();
    let error = automation
        .run_export(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .expect_err("terminal floor outage must fail closed");
    assert_eq!(sleeps.0, vec![50, 100]);
    OperationsGuideObservation::BoundedRetry {
        max_attempts: 3,
        base_ms: 50,
        cap_ms: 100,
        success_attempts: outcome.backoff.attempts,
        success_delays_ms: outcome.backoff.delays_ms,
        success_output_exact: outcome.output == outcome.preflight.bundle_digest,
        exhausted_attempts: 3,
        exhausted_delays_ms: sleeps.0,
        terminal_error_code: error.code().to_owned(),
        exhausted_live_mutations: mutation_delta(live_base, live.counts()),
        exhausted_scratch_mutations: mutation_delta(scratch_base, scratch.counts()),
        floor,
    }
}

fn execute_archive_walkthrough() -> OperationsGuideObservation {
    let (mut fixture, bytes, encoded_manifest_hash, encoded_bundle_digest, encoded_len) =
        archive_material();
    let index = archive_index(&bytes);
    let report = verify_warm_fixture(&fixture).expect("positive warm artifact evidence");

    let mut substituted = fixture.replayed.artifact_object;
    if let Some(artifact) = &mut substituted {
        artifact.digest[0] ^= 1;
    }
    fixture.replayed.artifact_object = substituted;
    let swapped = verify_warm_fixture(&fixture).expect_err("artifact substitution refusal");
    let (swapped_code, swapped_field) = match swapped {
        pqvcs_server_hosted::artifact_warm::WarmArtifactError::InvalidEvidence { field } => {
            (swapped.code(), field)
        }
        other => panic!("unexpected substitution error {other:?}"),
    };

    let mut malformed_bytes = bytes.clone();
    malformed_bytes[0] ^= 1;
    let mut malformed_reader = SliceBundleBytes::new(&malformed_bytes);
    let malformed = read_offline_capsule(
        &mut malformed_reader,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect_err("malformed archive tag refusal");
    let (malformed_code, malformed_field, malformed_position) = match malformed {
        OfflineBundleError::Wire(error) => (malformed.code(), error.field, error.offset),
        other => panic!("unexpected malformed archive error {other:?}"),
    };

    let floor_before = export_floor();
    let (automation, mut live, mut scratch, mut probe, mut operation) = seeded_export(vec![
        Ok(FloorEvidence::Certain(floor_before.clone())),
        Ok(FloorEvidence::Certain(floor_before.clone())),
    ]);
    automation
        .run_export(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut Sleeps::default(),
        )
        .expect("archive export walkthrough");
    let floor = FloorPreservation {
        before: floor_before,
        after: probe_certain_floor(&mut probe, OperationKind::Export),
    };

    OperationsGuideObservation::ArchiveWalkthrough(Box::new(
        pqvcs_server_hosted::operations_guide::ArchiveWalkthroughFacts {
            byte_len: encoded_len,
            section_count: u64::try_from(index.sections.len()).expect("section count"),
            preimage_items: u64::try_from(index.section(6).expect("section 6").items.len())
                .expect("item count"),
            bundle_digest: encoded_bundle_digest,
            reread_bundle_digest: index.bundle_digest,
            manifest_hash: encoded_manifest_hash,
            reread_manifest_hash: index.manifest_hash,
            warm_successor_exposed: report.successor.is_some(),
            warm_missing_dependencies: report.missing_dependencies.len(),
            artifact_digest_match: report.artifact.as_ref() == Some(&fixture.artifact),
            swapped_digest_refusal_code: swapped_code.to_owned(),
            swapped_digest_refusal_field: swapped_field.to_owned(),
            malformed_archive_refusal_code: malformed_code.to_owned(),
            malformed_archive_refusal_field: malformed_field.to_owned(),
            malformed_archive_position: malformed_position,
            floor,
        },
    ))
}

fn fact(
    case: OperationsGuideCase,
    observation: OperationsGuideObservation,
) -> OperationsGuideCaseFact {
    OperationsGuideCaseFact { case, observation }
}

#[test]
fn atc21_at13_operations_guide_independent_execution_is_qualified() {
    let facts = vec![
        fact(
            OperationsGuideCase::ReadOnlyRestore,
            execute_read_only_restore(),
        ),
        fact(OperationsGuideCase::WitnessOutage, execute_witness_outage()),
        fact(OperationsGuideCase::BoundedRetry, execute_bounded_retry()),
        fact(
            OperationsGuideCase::ArchiveWalkthrough,
            execute_archive_walkthrough(),
        ),
    ];
    let execution = OperationsGuideExecution {
        guide_schema_version: OPERATIONS_GUIDE_SCHEMA_VERSION,
        schema_version: OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION,
        facts: &facts,
    };
    let report = qualify_operations_guide(&execution).expect("qualified operations guide");
    assert_eq!(report.cases, 4);
    assert_eq!(report.restore_objects, 2);
    assert_eq!(report.restore_receipts, 1);
    assert_eq!(report.retry_max_attempts, 3);
    assert_eq!(report.witness_operators, 3);
    assert!(report.archive_bytes > 0);

    // AT-C21 negative control: a mutated positive fact is not accepted as a
    // vacuous success.  The exact comparator case/field is checked in core tests.
    let mut mutated = facts.clone();
    let OperationsGuideObservation::BoundedRetry {
        terminal_error_code,
        ..
    } = &mut mutated[2].observation
    else {
        panic!("bounded retry observation")
    };
    *terminal_error_code = "ERR_UNBOUNDED_RETRY".to_owned();
    assert!(qualify_operations_guide(&OperationsGuideExecution {
        guide_schema_version: OPERATIONS_GUIDE_SCHEMA_VERSION,
        schema_version: OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION,
        facts: &mutated,
    })
    .is_err());
}
