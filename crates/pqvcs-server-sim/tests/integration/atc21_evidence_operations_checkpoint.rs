//! AT-C21/RC-09 evidence and operations checkpoint composition (M4 task 6.100).

use pqvcs_server_foundation::storage::{StorageFs, StoragePath};
use pqvcs_server_governance::evidence_operations_checkpoint::{
    canonical_unresolved_items_sha256, evaluate_evidence_operations_checkpoint,
    EvidenceCoordinateKind, EvidenceOperationsCheckpointError, EvidenceOperationsCheckpointInput,
    HistoryHorizonCheckpointEvidence, HistoryMatrixCheckpointEvidence,
    IndependentCorpusCheckpointFacts, IndependentReaderCheckpointEvidence,
    MatrixLaneCheckpointEvidence, OperationsCheckpointEvidence, OperationsLaneCheckpointFacts,
    OperationsRetryCheckpointFacts, PythonReaderCheckpointFacts, PythonReplayCheckpointFacts,
    PythonTrustCheckpointFacts, UnresolvedItemCheckpointRow, UnresolvedItemsCheckpointRegister,
    EVIDENCE_OPERATIONS_CHECKPOINT_SCHEMA_VERSION, HISTORY_HORIZON_CHECKPOINT_SCHEMA_VERSION,
    HISTORY_MATRIX_CHECKPOINT_SCHEMA_VERSION, INDEPENDENT_READER_EVIDENCE_SCHEMA_VERSION,
    OPERATIONS_CHECKPOINT_EVIDENCE_SCHEMA_VERSION, REQUIRED_CHECKPOINT_TASKS,
    REQUIRED_HORIZON_CASES, REQUIRED_MATRIX_CASES, REQUIRED_MATRIX_CONTRADICTION_ROWS,
    REQUIRED_MATRIX_INCONCLUSIVE_ROWS, REQUIRED_MATRIX_LEGAL_ROWS, REQUIRED_TARGET_PROFILE,
    UNRESOLVED_ITEMS_REGISTER_SCHEMA_VERSION,
};
use pqvcs_server_hosted::closure_backup::RestoreOutcome;
use pqvcs_server_ops::history_horizon::HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION;
use pqvcs_server_ops::operations_automation::{
    BackoffSleeper, FloorEvidence, OperationsAutomation, OperationsAutomationError,
    OperationsAutomationLimits, OperationsBackoffPolicy, OperationsFloorProbe,
    OperationsProbeError, RestoreOperation,
};
use pqvcs_server_ops::profile_promotion::{
    CapabilityDagNode, CapabilityDagSignature, CapabilityOutcome, CapabilityProducer,
    EvidenceClaim, EvidenceKind, EvidenceReference, EvidenceResolution, ProfileExit,
    ProfilePromotionInput, SignedCapabilityDag, StartupTarget, TaskPin,
    CAPABILITY_DAG_SCHEMA_VERSION, PROFILE_PROMOTION_SCHEMA_VERSION,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    REQUIRED_CRYPTO_PROVIDER, REQUIRED_CRYPTO_PROVIDER_VERSION, REQUIRED_CRYPTO_SYS_VERSION,
    REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES,
};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;
use pqvcs_server_sim::SimStorageFs;

use crate::atc02_atc12_operations_automation::{
    certain_floor, export_digests, export_floor, restore_fixture, FileExportOperation,
    RealRestoreOperation, EXPORT_SOURCE,
};

const OTHER_PROFILE: &str = "test";
const TASKS: [&str; 16] = [
    "90.1", "90.2", "90.3", "90.4", "90.5", "90.6", "90.7", "90.8", "90.9", "6.4", "6.5", "6.6",
    "6.11", "6.12", "6.13", "6.14",
];

use pqvcs_server_sim_test_support::encoding::sha256_hex;

fn producer(index: usize) -> CapabilityProducer {
    if index < 9 {
        CapabilityProducer::all()[index]
    } else {
        CapabilityProducer::CapabilityVerification
    }
}

fn task_hash(task: &str) -> &'static str {
    let index = task_index(task);
    sha256_hex(format!("m4-6.100-task-pin\n{task}\n{}\n", producer(index).id()).as_bytes())
}

fn artifact_hash(task: &str, kind: EvidenceKind) -> &'static str {
    sha256_hex(
        format!(
            "m4-6.100-evidence-artifact\n{task}\n{REQUIRED_TARGET_PROFILE}\n{}\n{}\n",
            kind.id(),
            task_hash(task)
        )
        .as_bytes(),
    )
}

fn positive_artifact(task: &str) -> &'static str {
    artifact_hash(task, EvidenceKind::Positive)
}

fn state_hash(task: &str) -> &'static str {
    sha256_hex(format!("m4-6.100-refusal-state\n{task}\n").as_bytes())
}

fn task_index(task: &str) -> usize {
    pqvcs_server_sim_test_support::operations::task_index(&TASKS, task)
}

fn prerequisites(index: usize) -> &'static [&'static str] {
    if index == 0 {
        &[]
    } else {
        Box::leak(vec![TASKS[index - 1]].into_boxed_slice())
    }
}

fn pins() -> Vec<TaskPin<'static>> {
    TASKS
        .iter()
        .enumerate()
        .map(|(index, task)| TaskPin {
            task,
            task_sha256: task_hash(task),
            producer: producer(index),
            prerequisites: prerequisites(index),
        })
        .collect()
}

fn produced(task: &str) -> Vec<EvidenceClaim<'static>> {
    vec![
        EvidenceClaim {
            artifact_sha256: artifact_hash(task, EvidenceKind::Positive),
            kind: EvidenceKind::Positive,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(task, EvidenceKind::IntendedMutant),
            kind: EvidenceKind::IntendedMutant,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(task, EvidenceKind::OffProfileRefusal),
            kind: EvidenceKind::OffProfileRefusal,
        },
    ]
}

fn consumes(index: usize) -> Vec<EvidenceReference<'static>> {
    if index == 0 {
        Vec::new()
    } else {
        let predecessor = TASKS[index - 1];
        vec![EvidenceReference {
            task: predecessor,
            profile: REQUIRED_TARGET_PROFILE,
            artifact_sha256: positive_artifact(predecessor),
        }]
    }
}

fn dag_nodes() -> Vec<CapabilityDagNode<'static>> {
    TASKS
        .iter()
        .enumerate()
        .map(|(index, task)| CapabilityDagNode {
            task,
            task_sha256: task_hash(task),
            prerequisites: prerequisites(index),
            exits: vec![ProfileExit {
                profile: REQUIRED_TARGET_PROFILE,
                outcome: CapabilityOutcome::EvidenceQualified,
                produced: produced(task),
                consumes: consumes(index),
            }],
        })
        .collect()
}

fn resolution(task: &str, kind: EvidenceKind) -> EvidenceResolution<'static> {
    let index = task_index(task);
    let refusal = kind != EvidenceKind::Positive;
    let off_profile = kind == EvidenceKind::OffProfileRefusal;
    EvidenceResolution {
        task: TASKS[task_index(task)],
        profile: REQUIRED_TARGET_PROFILE,
        kind,
        artifact_sha256: artifact_hash(task, kind),
        recomputed_sha256: artifact_hash(task, kind),
        bound_task_sha256: task_hash(task),
        producer: producer(index),
        positive_cases: if refusal { 0 } else { 7 },
        refusal_detected: refusal,
        exact_error_code: refusal.then_some(if off_profile {
            "ERR_PROFILE_NOT_ENABLED"
        } else {
            "ERR_TEST_EXACT"
        }),
        exact_error_position: refusal.then_some(23),
        state_before_sha256: refusal.then_some(state_hash(task)),
        state_after_sha256: refusal.then_some(state_hash(task)),
        attempted_profile: off_profile.then_some(OTHER_PROFILE),
    }
}

fn resolutions() -> Vec<EvidenceResolution<'static>> {
    TASKS
        .iter()
        .flat_map(|task| {
            [
                resolution(task, EvidenceKind::Positive),
                resolution(task, EvidenceKind::IntendedMutant),
                resolution(task, EvidenceKind::OffProfileRefusal),
            ]
        })
        .collect()
}

fn capability_input() -> ProfilePromotionInput<'static> {
    let graph_hash = sha256_hex(b"m4-6.100-canonical-task-graph\n");
    let dag_hash = sha256_hex(b"m4-6.100-signed-capability-dag\n");
    ProfilePromotionInput {
        schema_version: PROFILE_PROMOTION_SCHEMA_VERSION,
        expected_task_graph_sha256: graph_hash,
        target: StartupTarget {
            capability: "evidence-operations",
            profile: REQUIRED_TARGET_PROFILE,
            root_tasks: &REQUIRED_CHECKPOINT_TASKS,
        },
        dag: SignedCapabilityDag {
            schema_version: CAPABILITY_DAG_SCHEMA_VERSION,
            dag_sha256: dag_hash,
            task_graph_sha256: graph_hash,
            signature: CapabilityDagSignature {
                signer_identity: "capability-dag-signer",
                signature_sha256: sha256_hex(b"m4-6.100-dag-signature\n"),
                signed_dag_sha256: dag_hash,
                verified: true,
                binds_dag: true,
                signer_authorized: true,
            },
            contains_unproduced: false,
            contains_off_outcome: false,
            nodes: dag_nodes(),
        },
        task_pins: Box::leak(pins().into_boxed_slice()),
        evidence_resolutions: Box::leak(resolutions().into_boxed_slice()),
    }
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
        _operation: pqvcs_server_ops::operations_automation::OperationKind,
        _attempt: u32,
    ) -> Result<FloorEvidence, OperationsProbeError> {
        self.answers.remove(0)
    }
}

fn automation(max_attempts: u32) -> OperationsAutomation {
    OperationsAutomation::new(
        OperationsBackoffPolicy {
            max_attempts,
            base_ms: 100,
            cap_ms: 200,
        },
        OperationsAutomationLimits {
            max_restore_objects: 16,
            max_restore_receipts: 16,
            max_export_bytes: 4096,
        },
    )
    .expect("valid operations automation")
}

use pqvcs_server_sim_test_support::storage::mutation_delta;

struct MismatchedRestoreOperation {
    inner: RealRestoreOperation,
    execute_called: bool,
}

impl RestoreOperation for MismatchedRestoreOperation {
    type Output = RestoreOutcome;

    fn preflight_restore(
        &mut self,
        storage: &mut dyn StorageFs,
    ) -> Result<
        pqvcs_server_ops::operations_automation::RestorePreflightReport,
        OperationsAutomationError,
    > {
        self.inner.preflight_restore(storage)
    }

    fn dry_run_restore(
        &mut self,
        scratch: &mut dyn StorageFs,
        preflight: &pqvcs_server_ops::operations_automation::RestorePreflightReport,
    ) -> Result<
        pqvcs_server_ops::operations_automation::RestoreDryRunReport,
        OperationsAutomationError,
    > {
        let mut report = self.inner.dry_run_restore(scratch, preflight)?;
        report.object_count = report.object_count.saturating_add(1);
        Ok(report)
    }

    fn execute_restore(
        &mut self,
        live: &mut dyn StorageFs,
        preflight: &pqvcs_server_ops::operations_automation::RestorePreflightReport,
        floor: &pqvcs_server_ops::operations_automation::CertainFloor,
    ) -> Result<Self::Output, OperationsAutomationError> {
        self.execute_called = true;
        self.inner.execute_restore(live, preflight, floor)
    }
}

struct RealOperationsObservations {
    restore_lane: OperationsLaneCheckpointFacts,
    export_lane: OperationsLaneCheckpointFacts,
    retry: OperationsRetryCheckpointFacts<'static>,
    uncertain_floor_error_code: &'static str,
    mismatch_error_code: &'static str,
    mismatch_blocked_execute: bool,
    mismatch_zero_live_writes: bool,
}

fn lane(scratch_mutations: u64) -> OperationsLaneCheckpointFacts {
    OperationsLaneCheckpointFacts {
        preflight_read_only: true,
        dry_run_isolated: true,
        dry_run_live_mutations: 0,
        dry_run_scratch_mutations: scratch_mutations,
        execute_after_certain_floor: true,
        exact_floor_binding: true,
        plan_digest_match: true,
        output_matches_dry_run: true,
    }
}

fn execute_real_operations() -> RealOperationsObservations {
    let (fixture, mut live, mut scratch, live_base, scratch_base) = restore_fixture();
    let floor = certain_floor(&fixture);
    let mut operation = RealRestoreOperation::new(fixture);
    let mut probe = Probe {
        answers: vec![Ok(FloorEvidence::Certain(floor))],
    };
    let mut sleeps = Sleeps::default();
    let outcome = automation(2)
        .run_restore(
            &mut probe,
            &mut operation,
            &mut live,
            &mut scratch,
            &mut sleeps,
        )
        .expect("real restore dry-run automation");
    let report = match &outcome.output {
        RestoreOutcome::Restored(report) | RestoreOutcome::AlreadyRestored(report) => report,
    };
    assert_eq!(report.object_count as u64, outcome.dry_run.object_count);
    assert_eq!(report.receipt_count as u64, outcome.dry_run.receipt_count);
    assert!(mutation_delta(live_base, live.counts()) > 0);
    let restore_scratch_mutations = mutation_delta(scratch_base, scratch.counts());
    assert!(restore_scratch_mutations > 0);

    let mut export_live = SimStorageFs::new();
    let source = StoragePath::parse(b"export/input.bin").expect("export source path");
    export_live
        .create_exclusive(&source, EXPORT_SOURCE)
        .expect("seed export source");
    let export_live_base = export_live.counts();
    let mut export_scratch = SimStorageFs::new();
    let export_scratch_base = export_scratch.counts();
    let mut export_operation = FileExportOperation::new();
    let mut export_probe = Probe {
        answers: vec![Ok(FloorEvidence::Certain(export_floor()))],
    };
    let mut export_sleeps = Sleeps::default();
    let export_outcome = automation(2)
        .run_export(
            &mut export_probe,
            &mut export_operation,
            &mut export_live,
            &mut export_scratch,
            &mut export_sleeps,
        )
        .expect("real export dry-run automation");
    let (_, export_digest, export_len) = export_digests();
    assert_eq!(export_outcome.output, export_digest);
    assert_eq!(export_outcome.dry_run.projected_bytes, export_len);
    assert!(mutation_delta(export_live_base, export_live.counts()) > 0);
    let export_scratch_mutations = mutation_delta(export_scratch_base, export_scratch.counts());
    assert!(export_scratch_mutations > 0);

    let (fixture, mut retry_live, mut retry_scratch, retry_live_base, retry_scratch_base) =
        restore_fixture();
    let mut retry_operation = RealRestoreOperation::new(fixture);
    let mut retry_probe = Probe {
        answers: vec![
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
            Err(OperationsProbeError::Unreachable),
        ],
    };
    let mut retry_sleeps = Sleeps::default();
    let retry_error = automation(3)
        .run_restore(
            &mut retry_probe,
            &mut retry_operation,
            &mut retry_live,
            &mut retry_scratch,
            &mut retry_sleeps,
        )
        .expect_err("injected unreachable quorum must exhaust finite retries");
    let retry_delays = match retry_error {
        OperationsAutomationError::QuorumUnreachable {
            attempts,
            delays_ms,
        } => {
            assert_eq!(attempts, 3);
            delays_ms
        }
        other => panic!("unexpected retry error: {other:?}"),
    };
    assert_eq!(retry_delays, vec![100, 200]);
    let retry_mutations = mutation_delta(retry_live_base, retry_live.counts())
        + mutation_delta(retry_scratch_base, retry_scratch.counts());
    assert_eq!(retry_mutations, 0);

    let (fixture, mut uncertain_live, mut uncertain_scratch, uncertain_live_base, _) =
        restore_fixture();
    let mut uncertain_operation = RealRestoreOperation::new(fixture);
    let mut uncertain_probe = Probe {
        answers: vec![Ok(FloorEvidence::Uncertain(
            pqvcs_server_ops::operations_automation::UncertainFloor::RollbackSuspected,
        ))],
    };
    let mut uncertain_sleeps = Sleeps::default();
    let uncertain_error = automation(4)
        .run_restore(
            &mut uncertain_probe,
            &mut uncertain_operation,
            &mut uncertain_live,
            &mut uncertain_scratch,
            &mut uncertain_sleeps,
        )
        .expect_err("uncertain floor must fail closed");
    let uncertain_code = uncertain_error.code();
    assert_eq!(uncertain_code, "ERR_FLOOR_ROLLBACK_UNCERTAIN");
    assert_eq!(
        mutation_delta(uncertain_live_base, uncertain_live.counts()),
        0
    );

    let (fixture, mut mismatch_live, mut mismatch_scratch, mismatch_live_base, _) =
        restore_fixture();
    let mismatch_floor = certain_floor(&fixture);
    let mut mismatch_operation = MismatchedRestoreOperation {
        inner: RealRestoreOperation::new(fixture),
        execute_called: false,
    };
    let mut mismatch_probe = Probe {
        answers: vec![Ok(FloorEvidence::Certain(mismatch_floor))],
    };
    let mut mismatch_sleeps = Sleeps::default();
    let mismatch_error = automation(2)
        .run_restore(
            &mut mismatch_probe,
            &mut mismatch_operation,
            &mut mismatch_live,
            &mut mismatch_scratch,
            &mut mismatch_sleeps,
        )
        .expect_err("mutated dry-run report must mismatch preflight");
    let mismatch_code = mismatch_error.code();
    assert_eq!(mismatch_code, "ERR_OPERATIONS_DRY_RUN_MISMATCH");
    let mismatch_zero_live_writes = mutation_delta(mismatch_live_base, mismatch_live.counts()) == 0;
    assert!(mismatch_zero_live_writes);
    assert!(!mismatch_operation.execute_called);

    RealOperationsObservations {
        restore_lane: lane(restore_scratch_mutations),
        export_lane: lane(export_scratch_mutations),
        retry: OperationsRetryCheckpointFacts {
            max_attempts: 3,
            observed_attempts: 3,
            observed_delays_ms: retry_delays,
            terminal_error_code: "ERR_OPERATIONS_QUORUM_UNREACHABLE",
            mutations_after_exhaustion: retry_mutations,
        },
        uncertain_floor_error_code: uncertain_code,
        mismatch_error_code: mismatch_code,
        mismatch_blocked_execute: !mismatch_operation.execute_called,
        mismatch_zero_live_writes,
    }
}

fn matrix_lane(
    label: &str,
    artifact_sha256: &'static str,
) -> MatrixLaneCheckpointEvidence<'static> {
    MatrixLaneCheckpointEvidence {
        artifact_sha256,
        report_sha256: sha256_hex(format!("{label}\nreport\n").as_bytes()),
        fixture_sha256: sha256_hex(b"m4-6.14-platform-neutral-linux-fixture\n"),
        cases: REQUIRED_MATRIX_CASES,
        legal_rows: REQUIRED_MATRIX_LEGAL_ROWS,
        contradiction_rows: REQUIRED_MATRIX_CONTRADICTION_ROWS,
        inconclusive_rows: REQUIRED_MATRIX_INCONCLUSIVE_ROWS,
        exact_linux_fixture: true,
        independent_checker: true,
        real_process: true,
        real_filesystem: true,
        bounded_witness_present: true,
        seed_versions_archived: true,
    }
}

fn unresolved_items() -> Vec<UnresolvedItemCheckpointRow<'static>> {
    [
        (
            "EV-FORMAL-RERUN",
            EvidenceCoordinateKind::RepositoryCommitPath,
        ),
        (
            "EV-FD15-CORPUS",
            EvidenceCoordinateKind::GeneratedReplacement,
        ),
        (
            "EV-WINDOWS-STORAGE-MATRIX",
            EvidenceCoordinateKind::ImmutableObject,
        ),
        (
            "EV-M3-FREEZE-RERUN",
            EvidenceCoordinateKind::UnavailableOriginal,
        ),
    ]
    .into_iter()
    .map(|(id, coordinate_kind)| UnresolvedItemCheckpointRow {
        id,
        owner: "evidence-operations-owner",
        gate: "final-evidence-gate",
        evidence_sha256: sha256_hex(format!("{id}\nregister-evidence\n").as_bytes()),
        founder_dependency: "none",
        closing_evidence: "named-independent-evidence-artifact",
        invalidation_rule: "any input, host, hash or procedure change invalidates the evidence",
        coordinate_kind,
        replacement_reproducible: true,
        explicit_status: true,
    })
    .collect()
}

fn checkpoint_input(
    observations: &RealOperationsObservations,
) -> EvidenceOperationsCheckpointInput<'static> {
    EvidenceOperationsCheckpointInput {
        schema_version: EVIDENCE_OPERATIONS_CHECKPOINT_SCHEMA_VERSION,
        capability_dag: capability_input(),
        independent_reader: IndependentReaderCheckpointEvidence {
            schema_version: INDEPENDENT_READER_EVIDENCE_SCHEMA_VERSION,
            standalone_format_sha256: sha256_hex(b"m4-standalone-format-fixture\n"),
            registry_sha256: sha256_hex(b"m4-approved-registry-inventory\n"),
            vector_manifest_sha256: sha256_hex(b"m4-independent-vector-manifest\n"),
            reader: PythonReaderCheckpointFacts {
                artifact_sha256: positive_artifact("6.4"),
                positive_decode_cases: 35,
                negative_position_cases: 7,
                covered_record_types: m4_decoder_corpus()
                    .expect("canonical decoder corpus")
                    .targets()
                    .count() as u64,
                byte_for_byte_reencode: true,
                production_parser_reuse_absent: true,
            },
            trust: PythonTrustCheckpointFacts {
                artifact_sha256: positive_artifact("6.5"),
                primitive_provider: REQUIRED_CRYPTO_PROVIDER,
                primitive_provider_version: REQUIRED_CRYPTO_PROVIDER_VERSION,
                primitive_sys_version: REQUIRED_CRYPTO_SYS_VERSION,
                provider_boundary_sha256: sha256_hex(b"python-trust-provider-boundary\n"),
                verified_positive_reports: 4,
                invalid_signature_mutants: 3,
                missing_agreement_unverified: true,
                byte_equality_rejected: true,
                refusal_mutation_free: true,
            },
            replay: PythonReplayCheckpointFacts {
                artifact_sha256: positive_artifact("6.6"),
                positive_prefix_cases: 4,
                negative_position_cases: 3,
                identity_role_cases: 2,
                merge_cases: 2,
                redaction_cases: 2,
            },
            corpus: IndependentCorpusCheckpointFacts {
                generator_script: REQUIRED_GENERATOR_SCRIPT,
                input_manifest_sha256: sha256_hex(b"fd15-generator-input-manifest\n"),
                output_corpus_sha256: sha256_hex(b"fd15-generator-output-corpus\n"),
                mutation_manifest_sha256: sha256_hex(b"fd15-mutation-manifest\n"),
                exact_command_sha256: sha256_hex(b"fd15-exact-command\n"),
                key_references_sha256: sha256_hex(b"fd15-key-references\n"),
                positive_cases: 48,
                negative_cases: 32,
                vector_families: REQUIRED_VECTOR_FAMILIES.len(),
                selected_header: "native-a",
                registry_manifest_validated: true,
                generator_independence_verified: true,
                mutation_manifest_complete: true,
                byte_lengths_complete: true,
                error_positions_complete: true,
                independent_polarity_check: true,
                local_equivalence_classes_complete: true,
                release_closure_equivalence_complete: true,
            },
        },
        operations: OperationsCheckpointEvidence {
            schema_version: OPERATIONS_CHECKPOINT_EVIDENCE_SCHEMA_VERSION,
            artifact_sha256: positive_artifact("6.12"),
            restore: observations.restore_lane.clone(),
            export: observations.export_lane.clone(),
            retry: observations.retry.clone(),
            uncertain_floor_error_code: observations.uncertain_floor_error_code,
            uncertain_floor_zero_writes: true,
            dry_run_mismatch_error_code: observations.mismatch_error_code,
            mismatch_blocked_execute: observations.mismatch_blocked_execute,
            mismatch_zero_live_writes: observations.mismatch_zero_live_writes,
        },
        history_matrix: HistoryMatrixCheckpointEvidence {
            schema_version: HISTORY_MATRIX_CHECKPOINT_SCHEMA_VERSION,
            linux: matrix_lane("linux", sha256_hex(b"linux-matrix-artifact\n")),
            windows: matrix_lane("windows", positive_artifact("6.14")),
            linux_fixture_parity_only: true,
            dm_flakey_substituted: false,
        },
        history_horizon: HistoryHorizonCheckpointEvidence {
            schema_version: HISTORY_HORIZON_CHECKPOINT_SCHEMA_VERSION,
            artifact_sha256: positive_artifact("6.13"),
            execution_schema_version: HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION,
            cases: REQUIRED_HORIZON_CASES,
            alarm_before_cap: true,
            reserve_settlement_exact: true,
            journal_refusal_code: "ERR_HISTORY_HORIZON_REACHED",
            cold_export_digest_match: true,
            monitor_overflow_mutation_free: true,
            intended_mutants_detected: true,
            refusal_state_unchanged: true,
        },
        unresolved_items: UnresolvedItemsCheckpointRegister {
            schema_version: UNRESOLVED_ITEMS_REGISTER_SCHEMA_VERSION,
            register_sha256: Box::leak(
                canonical_unresolved_items_sha256(&unresolved_items()).into_boxed_str(),
            ),
            review_artifact_sha256: sha256_hex(b"m4-unresolved-items-review\n"),
            independently_reviewed: true,
            items: Box::leak(unresolved_items().into_boxed_slice()),
        },
    }
}

fn incomplete(
    result: Result<
        pqvcs_server_governance::evidence_operations_checkpoint::EvidenceOperationsCheckpointReport,
        EvidenceOperationsCheckpointError,
    >,
) -> pqvcs_server_governance::evidence_operations_checkpoint::EvidenceOperationsCheckpointIncomplete
{
    match result {
        Err(EvidenceOperationsCheckpointError::Incomplete(report)) => *report,
        Ok(report) => panic!("unexpected checkpoint success: {report:?}"),
    }
}

// Feature: m4-server-core, Property AT-C21/RC-09: complete DAG, independent-reader, real operations, matrix, horizon and unresolved-register evidence composes without missing producers
#[test]
fn atc21_real_operations_and_complete_evidence_compose_checkpoint() {
    let observations = execute_real_operations();
    let input = checkpoint_input(&observations);
    let report = evaluate_evidence_operations_checkpoint(&input).expect("complete checkpoint");
    assert_eq!(report.verified_tasks, TASKS.len());
    assert_eq!(report.dag_evidence_artifacts, TASKS.len() * 3);
    assert_eq!(report.operations_lanes, 2);
    assert_eq!(report.matrix_cases_per_lane, REQUIRED_MATRIX_CASES);
    assert_eq!(report.history_horizon_cases, REQUIRED_HORIZON_CASES);
    assert_eq!(report.unresolved_items, 4);
}

// Feature: m4-server-core, Property AT-C21/RC-09: copied Linux evidence or dm-flakey substitution cannot satisfy the Windows real-process matrix
#[test]
fn atc21_windows_history_matrix_substitution_fails_closed() {
    let observations = execute_real_operations();
    let mut input = checkpoint_input(&observations);
    input.history_matrix.dm_flakey_substituted = true;
    let report = incomplete(evaluate_evidence_operations_checkpoint(&input));
    assert!(report
        .invalid_history_matrix
        .iter()
        .any(|failure| failure.contains("dm-flakey")));

    let mut input = checkpoint_input(&observations);
    input.history_matrix.windows.artifact_sha256 = input.history_matrix.linux.artifact_sha256;
    let report = incomplete(evaluate_evidence_operations_checkpoint(&input));
    assert!(report
        .invalid_history_matrix
        .iter()
        .any(|failure| failure.contains("copied artifacts")));
    assert!(report
        .cross_binding_failures
        .iter()
        .any(|failure| failure.contains("task=6.14")));
}

// Feature: m4-server-core, Property AT-C21/RC-09: unresolved register rows require immutable provenance, owner, gate, evidence hash, founder dependency and invalidation rule
#[test]
fn atc21_mutable_unresolved_evidence_coordinate_fails_closed() {
    let observations = execute_real_operations();
    let mut input = checkpoint_input(&observations);
    let mut rows = input.unresolved_items.items.to_vec();
    rows[0].coordinate_kind = EvidenceCoordinateKind::LiveMutableReference;
    rows[0].owner = "";
    input.unresolved_items.items = Box::leak(rows.into_boxed_slice());
    let report = incomplete(evaluate_evidence_operations_checkpoint(&input));
    assert!(report
        .invalid_unresolved_items
        .iter()
        .any(|failure| failure.contains("mutable")));
    assert!(report
        .invalid_unresolved_items
        .iter()
        .any(|failure| failure.contains("owner")));
}
