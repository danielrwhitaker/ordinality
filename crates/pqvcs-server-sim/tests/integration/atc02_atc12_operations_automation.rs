//! AT-C02/AT-C12 operations-automation coverage (M4 task 6.12).

use aws_lc_rs::digest;
use pqvcs_server_core::closure_backup::ClosureBackupStore;
use pqvcs_server_core::config::Profile;
use pqvcs_server_core::land_receipt::LandReceiptV1;
use pqvcs_server_core::offline_bundle::{
    read_offline_capsule, stream_encode_capsule, OfflineBundleBudget, OfflineBundleChunkSink,
    OfflineBundleInput, OfflineBundleSectionInput, SliceBundleBytes,
};
use pqvcs_server_core::operations_automation::{
    BackoffSleeper, CertainFloor, ExportDryRunReport, ExportOperation, ExportPreflightReport,
    FloorEvidence, OperationKind, OperationsAutomation, OperationsAutomationError,
    OperationsAutomationLimits, OperationsBackoffPolicy, OperationsFloorProbe,
    OperationsProbeError, RestoreDryRunReport, RestoreOperation, RestorePreflightReport,
    UncertainFloor,
};
use pqvcs_server_core::rec_codec::TypedId;
use pqvcs_server_core::{
    BackupInstallOutcome, ClosureBackupError, ReceiptSignatureVerifier, RestoreOutcome,
    StorageFailure, StorageFs, StoragePath,
};
use pqvcs_server_sim::SimStorageFs;

use crate::common::closure_backup::*;

use crate::common::AcceptMarkers;
static ACCEPT_MARKERS: AcceptMarkers = AcceptMarkers;

#[derive(Debug)]
struct FixtureReceipts {
    payload: Vec<u8>,
}

impl ReceiptSignatureVerifier for FixtureReceipts {
    fn verify_receipt_signature(
        &self,
        _receipt: &LandReceiptV1,
        payload: &[u8],
        algorithm: &[u8],
        signature: &[u8],
    ) -> Option<bool> {
        Some(algorithm == MARKER_SIG_ALG && signature == RECEIPT_SIG && payload == self.payload)
    }
}

fn receipt_verifier(fixture: &ClosureFixture) -> FixtureReceipts {
    FixtureReceipts {
        payload: fixture.receipt_item.payload.clone(),
    }
}

fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut context = digest::Context::new(&digest::SHA384);
    for part in parts {
        context.update(part);
    }
    context
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-384 is 48 bytes")
}

fn restore_plan_digest(
    preflight: &pqvcs_server_core::closure_backup::RestorePreflight,
) -> [u8; 48] {
    let generation = preflight.generation.to_be_bytes();
    let objects = (preflight.object_count as u64).to_be_bytes();
    let receipts = (preflight.receipt_count as u64).to_be_bytes();
    sha384(&[
        b"ord/operations-restore-plan/v1",
        &generation,
        preflight.bundle.alg.name(),
        &preflight.bundle.digest,
        &objects,
        &receipts,
        &preflight.object_closure,
    ])
}

fn automation(max_attempts: u32, base_ms: u64, cap_ms: u64) -> OperationsAutomation {
    OperationsAutomation::new(
        OperationsBackoffPolicy {
            max_attempts,
            base_ms,
            cap_ms,
        },
        OperationsAutomationLimits {
            max_restore_objects: 16,
            max_restore_receipts: 16,
            max_export_bytes: 4096,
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
    attempts: Vec<(OperationKind, u32)>,
}

impl OperationsFloorProbe for Probe {
    fn probe_floor(
        &mut self,
        operation: OperationKind,
        attempt: u32,
    ) -> Result<FloorEvidence, OperationsProbeError> {
        self.attempts.push((operation, attempt));
        self.answers.remove(0)
    }
}

pub(crate) fn certain_floor(fixture: &ClosureFixture) -> CertainFloor {
    CertainFloor {
        floor_fence: 9,
        pinned_hwm: fixture.pin.selected_tuple().clone(),
        quorum_operators: 3,
        intersection_operators: 2,
    }
}

pub(crate) struct RealRestoreOperation {
    fixture: ClosureFixture,
    receipts: FixtureReceipts,
    invalidate_closure_predicate: bool,
}

impl RealRestoreOperation {
    pub(crate) fn new(fixture: ClosureFixture) -> Self {
        let receipts = receipt_verifier(&fixture);
        Self {
            fixture,
            receipts,
            invalidate_closure_predicate: false,
        }
    }

    fn input(&self) -> pqvcs_server_core::ClosureVerificationInput<'_> {
        verification_input(&self.fixture, &ACCEPT_MARKERS, &self.receipts, &[])
    }

    fn owner_error(error: ClosureBackupError) -> OperationsAutomationError {
        OperationsAutomationError::RestorePreflightFailed(error.code())
    }

    fn report(
        &self,
        preflight: pqvcs_server_core::closure_backup::RestorePreflight,
    ) -> RestorePreflightReport {
        RestorePreflightReport {
            manifest_validated: true,
            pinned_hwm: self.fixture.pin.selected_tuple().clone(),
            tombstones_closed: true,
            closure_complete: !self.invalidate_closure_predicate,
            object_count: preflight.object_count as u64,
            receipt_count: preflight.receipt_count as u64,
            plan_digest: restore_plan_digest(&preflight),
        }
    }
}

impl RestoreOperation for RealRestoreOperation {
    type Output = RestoreOutcome;

    fn preflight_restore(
        &mut self,
        storage: &mut dyn StorageFs,
    ) -> Result<RestorePreflightReport, OperationsAutomationError> {
        let input = self.input();
        let mut store = ClosureBackupStore::new(&mut *storage, paths());
        let preflight = store.preflight_restore(&input).map_err(Self::owner_error)?;
        Ok(self.report(preflight))
    }

    fn dry_run_restore(
        &mut self,
        scratch: &mut dyn StorageFs,
        preflight: &RestorePreflightReport,
    ) -> Result<RestoreDryRunReport, OperationsAutomationError> {
        let input = self.input();
        let mut store = ClosureBackupStore::new(&mut *scratch, paths());
        let outcome = store
            .restore_backup(&input)
            .map_err(|error| OperationsAutomationError::RestoreDryRunFailed(error.code()))?;
        let report = match outcome {
            RestoreOutcome::Restored(report) | RestoreOutcome::AlreadyRestored(report) => report,
        };
        Ok(RestoreDryRunReport {
            object_count: report.object_count as u64,
            receipt_count: report.receipt_count as u64,
            plan_digest: preflight.plan_digest,
        })
    }

    fn execute_restore(
        &mut self,
        live: &mut dyn StorageFs,
        _preflight: &RestorePreflightReport,
        _floor: &CertainFloor,
    ) -> Result<Self::Output, OperationsAutomationError> {
        let input = self.input();
        let mut store = ClosureBackupStore::new(&mut *live, paths());
        store
            .restore_backup(&input)
            .map_err(|error| OperationsAutomationError::RestoreExecuteFailed(error.code()))
    }
}

fn install_fixture_backup(
    fixture: &ClosureFixture,
    receipts: &FixtureReceipts,
    live: &mut SimStorageFs,
) -> TypedId {
    let input = verification_input(fixture, &ACCEPT_MARKERS, receipts, &[]);
    let mut store = ClosureBackupStore::new(&mut *live, paths());
    match store
        .install_backup(&input, &fixture.capsule_bytes)
        .expect("install fixture backup")
    {
        BackupInstallOutcome::Installed(report) => report.bundle,
        BackupInstallOutcome::AlreadyInstalled => panic!("fresh install must not exact-retry"),
    }
}

fn copy_backup_to_scratch(live: &SimStorageFs, scratch: &mut SimStorageFs, bundle: &TypedId) {
    let head_path = paths().backup_head().clone();
    let bundle_path = paths().bundle_path(bundle).expect("bundle path");
    let head = live.file_bytes(&head_path).expect("backup head").to_vec();
    let bytes = live
        .file_bytes(&bundle_path)
        .expect("backup bundle")
        .to_vec();
    scratch
        .create_exclusive(&head_path, &head)
        .expect("scratch head");
    scratch
        .create_exclusive(&bundle_path, &bytes)
        .expect("scratch bundle");
}

pub(crate) fn restore_fixture() -> (
    ClosureFixture,
    SimStorageFs,
    SimStorageFs,
    pqvcs_server_sim::SimStorageCounts,
    pqvcs_server_sim::SimStorageCounts,
) {
    let fixture = fixture();
    let receipts = receipt_verifier(&fixture);
    let mut live = SimStorageFs::new();
    let bundle = install_fixture_backup(&fixture, &receipts, &mut live);
    let mut scratch = SimStorageFs::new();
    copy_backup_to_scratch(&live, &mut scratch, &bundle);
    let live_counts = live.counts();
    let scratch_counts = scratch.counts();
    (fixture, live, scratch, live_counts, scratch_counts)
}

fn mutation_delta(
    before: pqvcs_server_sim::SimStorageCounts,
    after: pqvcs_server_sim::SimStorageCounts,
) -> u64 {
    (after.create_exclusive - before.create_exclusive)
        + (after.publish - before.publish)
        + (after.sync_dir - before.sync_dir)
}

#[test]
fn atc02_restore_positive_real_closure_backup_runs_after_certain_floor() {
    let (fixture, mut live, mut scratch, live_base, scratch_base) = restore_fixture();
    let automation = automation(2, 100, 200);
    let mut probe = Probe {
        answers: vec![Ok(FloorEvidence::Certain(certain_floor(&fixture)))],
        attempts: Vec::new(),
    };
    let mut operation = RealRestoreOperation::new(fixture);
    let mut sleeps = Sleeps::default();

    let outcome = automation
        .run_restore(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .expect("positive restore automation");

    let report = match outcome.output {
        RestoreOutcome::Restored(report) => report,
        RestoreOutcome::AlreadyRestored(_) => panic!("first live restore must materialize"),
    };
    assert_eq!(report.object_count as u64, outcome.preflight.object_count);
    assert_eq!(report.receipt_count as u64, outcome.preflight.receipt_count);
    assert_eq!(outcome.backoff.attempts, 1);
    assert!(outcome.backoff.delays_ms.is_empty());
    assert!(live.file_bytes(paths().restore_head()).is_some());
    assert!(scratch.file_bytes(paths().restore_head()).is_some());
    assert!(mutation_delta(live_base, live.counts()) > 0);
    assert!(mutation_delta(scratch_base, scratch.counts()) > 0);
}

#[test]
fn atc02_injected_unreachable_quorum_retries_finitely_with_zero_writes() {
    let (fixture, mut live, mut scratch, live_base, scratch_base) = restore_fixture();
    let automation = automation(3, 100, 200);
    let mut probe = Probe {
        answers: vec![
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
        ],
        attempts: Vec::new(),
    };
    let mut operation = RealRestoreOperation::new(fixture);
    let mut sleeps = Sleeps::default();

    let error = automation
        .run_restore(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .unwrap_err();

    assert_eq!(
        error,
        OperationsAutomationError::QuorumUnreachable {
            attempts: 3,
            delays_ms: vec![100, 200]
        }
    );
    assert_eq!(probe.attempts.len(), 3);
    assert_eq!(sleeps.0, vec![100, 200]);
    assert_eq!(mutation_delta(live_base, live.counts()), 0);
    assert_eq!(mutation_delta(scratch_base, scratch.counts()), 0);
    assert!(live.file_bytes(paths().restore_head()).is_none());
    assert!(scratch.file_bytes(paths().restore_head()).is_none());
}

#[test]
fn atc02_uncertain_floor_is_fail_closed_and_durable_refusal_state_is_unchanged() {
    let (fixture, mut live, mut scratch, live_base, scratch_base) = restore_fixture();
    let durable_head_before = live
        .file_bytes(paths().backup_head())
        .expect("backup head")
        .to_vec();
    let automation = automation(4, 100, 200);
    let mut probe = Probe {
        answers: vec![Ok(FloorEvidence::Uncertain(
            UncertainFloor::RollbackSuspected,
        ))],
        attempts: Vec::new(),
    };
    let mut operation = RealRestoreOperation::new(fixture);
    let mut sleeps = Sleeps::default();

    let error = automation
        .run_restore(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .unwrap_err();

    assert_eq!(
        error,
        OperationsAutomationError::UncertainFloor {
            reason: UncertainFloor::RollbackSuspected,
            attempts: 1,
            delays_ms: Vec::new()
        }
    );
    assert_eq!(error.code(), "ERR_FLOOR_ROLLBACK_UNCERTAIN");
    assert_eq!(probe.attempts, vec![(OperationKind::Restore, 1)]);
    assert!(sleeps.0.is_empty());
    assert_eq!(mutation_delta(live_base, live.counts()), 0);
    assert_eq!(mutation_delta(scratch_base, scratch.counts()), 0);
    assert_eq!(
        live.file_bytes(paths().backup_head()).expect("backup head"),
        durable_head_before.as_slice()
    );
    assert!(live.file_bytes(paths().restore_head()).is_none());
    assert!(scratch.file_bytes(paths().restore_head()).is_none());
}

#[test]
fn atc02_preflight_predicate_mutant_fails_exactly_before_probe_or_writes() {
    let (fixture, mut live, mut scratch, live_base, scratch_base) = restore_fixture();
    let automation = automation(1, 100, 200);
    let mut probe = Probe {
        answers: Vec::new(),
        attempts: Vec::new(),
    };
    let mut operation = RealRestoreOperation::new(fixture);
    operation.invalidate_closure_predicate = true;
    let mut sleeps = Sleeps::default();

    let error = automation
        .run_restore(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .unwrap_err();

    assert_eq!(
        error,
        OperationsAutomationError::InvalidPreflight("closureComplete")
    );
    assert_eq!(error.code(), "ERR_OPERATIONS_PREFLIGHT_INVALID");
    assert!(probe.attempts.is_empty());
    assert_eq!(mutation_delta(live_base, live.counts()), 0);
    assert_eq!(mutation_delta(scratch_base, scratch.counts()), 0);
}

pub(crate) const EXPORT_SOURCE: &[u8] = b"operations-export-source/v1";

fn u64be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn bframe(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len())
        .expect("test length")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

fn id(fill: u8) -> Vec<u8> {
    let mut out = bframe(b"sha384");
    out.extend(bframe(&[fill; 48]));
    out
}

fn export_manifest() -> Vec<u8> {
    let mut out = u64be(1);
    out.extend(bframe(&[0xd0; 16]));
    out.extend(bframe(&[0xa0; 16]));
    out.extend(id(0x10));
    out.extend(id(0x11));
    out.extend(u64be(41));
    out.extend(u64be(6));
    out.extend(list(&[id(1), id(2)]));
    out.extend(list(&[id(3)]));
    out
}

fn export_input<'a>(manifest_bytes: &'a [u8]) -> OfflineBundleInput<'a> {
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        let items = match kind {
            1 => vec![&b"land-receipt"[..]],
            6 => vec![EXPORT_SOURCE, &b"closure-preimage"[..]],
            12 => vec![&b"raw-reference"[..]],
            _ => Vec::new(),
        };
        sections.push(OfflineBundleSectionInput { kind, items });
    }
    OfflineBundleInput {
        manifest_bytes,
        sections,
        profile: Profile::Default,
    }
}

fn export_bytes() -> Vec<u8> {
    #[derive(Debug)]
    struct VecSink(Vec<u8>);
    impl OfflineBundleChunkSink for VecSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    let manifest = export_manifest();
    let input = export_input(&manifest);
    let mut sink = VecSink(Vec::new());
    stream_encode_capsule(&mut sink, &input, &OfflineBundleBudget::default())
        .expect("valid offline export encoding");
    sink.0
}

fn read_export_index(bytes: &[u8]) -> pqvcs_server_core::offline_bundle::OfflineCapsuleIndex {
    let mut readable = SliceBundleBytes::new(bytes);
    read_offline_capsule(
        &mut readable,
        Profile::Default,
        &OfflineBundleBudget::default(),
    )
    .expect("offline export independently rereads")
}

pub(crate) fn export_digests() -> ([u8; 48], [u8; 48], u64) {
    let bytes = export_bytes();
    let index = read_export_index(&bytes);
    (index.manifest_hash, index.bundle_digest, index.byte_len)
}

#[derive(Debug)]
pub(crate) struct FileExportOperation {
    source: StoragePath,
    destination: StoragePath,
    forbidden_probe: StoragePath,
    preflight_write_refused: bool,
    stages: Vec<&'static str>,
}

impl FileExportOperation {
    pub(crate) fn new() -> Self {
        Self {
            source: StoragePath::parse(b"export/input.bin").expect("source"),
            destination: StoragePath::parse(b"export/output.bin").expect("destination"),
            forbidden_probe: StoragePath::parse(b"export/forbidden.bin").expect("forbidden"),
            preflight_write_refused: false,
            stages: Vec::new(),
        }
    }

    fn report(&self) -> ExportPreflightReport {
        let (manifest_hash, bundle_digest, projected_bytes) = export_digests();
        ExportPreflightReport {
            manifest_validated: true,
            closure_complete: true,
            strict_sections_complete: true,
            pinned_hwm: pqvcs_server_core::group_boundary::Tuple {
                count: 7,
                end: 700,
                root: vec![0x51; 48],
            },
            projected_bytes,
            manifest_hash,
            bundle_digest,
        }
    }
}

impl ExportOperation for FileExportOperation {
    type Output = [u8; 48];

    fn preflight_export(
        &mut self,
        storage: &mut dyn StorageFs,
    ) -> Result<ExportPreflightReport, OperationsAutomationError> {
        self.stages.push("preflight");
        if storage.create_exclusive(&self.forbidden_probe, b"must-not-write")
            != Err(StorageFailure::PermissionDenied)
        {
            return Err(OperationsAutomationError::ExportPreflightFailed(
                "ERR_EXPORT_PREFLIGHT_WRITE_LANE",
            ));
        }
        self.preflight_write_refused = true;
        let mut buf = vec![0; EXPORT_SOURCE.len()];
        let read = storage.read_at(&self.source, 0, &mut buf).map_err(|_| {
            OperationsAutomationError::ExportPreflightFailed("ERR_EXPORT_SOURCE_MISSING")
        })?;
        if read != EXPORT_SOURCE.len() || buf != EXPORT_SOURCE {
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
        self.stages.push("dry-run");
        let bytes = export_bytes();
        scratch
            .create_exclusive(&self.destination, &bytes)
            .map_err(|_| {
                OperationsAutomationError::ExportDryRunFailed("ERR_EXPORT_DRY_RUN_WRITE")
            })?;
        let mut reread = vec![0; bytes.len()];
        let read = scratch
            .read_at(&self.destination, 0, &mut reread)
            .map_err(|_| {
                OperationsAutomationError::ExportDryRunFailed("ERR_EXPORT_DRY_RUN_READ")
            })?;
        if read != bytes.len() || reread != bytes {
            return Err(OperationsAutomationError::ExportDryRunFailed(
                "ERR_EXPORT_DRY_RUN_MISMATCH",
            ));
        }
        let index = read_export_index(&reread);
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
        self.stages.push("execute");
        live.create_exclusive(&self.destination, &export_bytes())
            .map_err(|_| OperationsAutomationError::ExportExecuteFailed("ERR_EXPORT_LIVE_WRITE"))?;
        Ok(preflight.bundle_digest)
    }
}

pub(crate) fn export_floor() -> CertainFloor {
    CertainFloor {
        floor_fence: 9,
        pinned_hwm: pqvcs_server_core::group_boundary::Tuple {
            count: 7,
            end: 700,
            root: vec![0x51; 48],
        },
        quorum_operators: 3,
        intersection_operators: 2,
    }
}

#[test]
fn atc12_export_backoff_history_is_finite_and_dry_run_is_isolated() {
    let automation = automation(4, 50, 120);
    let mut live = SimStorageFs::new();
    let source = StoragePath::parse(b"export/input.bin").expect("source");
    live.create_exclusive(&source, EXPORT_SOURCE)
        .expect("seed export source");
    let live_base = live.counts();
    let mut scratch = SimStorageFs::new();
    let scratch_base = scratch.counts();
    let mut probe = Probe {
        answers: vec![
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
            Ok(FloorEvidence::Certain(export_floor())),
        ],
        attempts: Vec::new(),
    };
    let mut operation = FileExportOperation::new();
    let mut sleeps = Sleeps::default();

    let outcome = automation
        .run_export(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .expect("positive export automation");

    let (_, digest, len) = export_digests();
    assert_eq!(outcome.output, digest);
    assert_eq!(outcome.dry_run.projected_bytes, len);
    assert_eq!(outcome.backoff.attempts, 3);
    assert_eq!(outcome.backoff.delays_ms, vec![50, 100]);
    assert_eq!(sleeps.0, vec![50, 100]);
    assert!(operation.preflight_write_refused);
    assert_eq!(operation.stages, vec!["preflight", "dry-run", "execute"]);
    assert_eq!(
        live.file_bytes(&operation.destination)
            .expect("live export"),
        export_bytes().as_slice()
    );
    assert_eq!(
        scratch
            .file_bytes(&operation.destination)
            .expect("scratch export"),
        export_bytes().as_slice()
    );
    assert!(live.file_bytes(&operation.forbidden_probe).is_none());
    assert!(scratch.file_bytes(&operation.forbidden_probe).is_none());
    assert!(mutation_delta(live_base, live.counts()) > 0);
    assert!(mutation_delta(scratch_base, scratch.counts()) > 0);
}
