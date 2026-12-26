//! AT-C21/AT-C11 signed capability-DAG profile-promotion evidence (task 6.11).

use pqvcs_server_ops::profile_promotion::{
    evaluate_before_startup, evaluate_profile_promotion, CapabilityDagNode, CapabilityDagSignature,
    CapabilityOutcome, CapabilityProducer, EvidenceClaim, EvidenceKind, EvidenceReference,
    EvidenceResolution, ProfileExit, ProfilePromotionError, ProfilePromotionIncomplete,
    ProfilePromotionInput, ProfilePromotionPermit, SignedCapabilityDag, StartupTarget, TaskPin,
    CAPABILITY_DAG_SCHEMA_VERSION, ERR_PROFILE_PROMOTION_INCOMPLETE,
    PROFILE_PROMOTION_SCHEMA_VERSION,
};

const PROFILE: &str = "production";
const OTHER_PROFILE: &str = "test";
const CAPABILITY: &str = "server-startup";
const TASKS: [&str; 10] = [
    "90.1", "90.2", "90.3", "90.4", "90.5", "90.6", "90.7", "90.8", "90.9", "90.10",
];
const ROOTS: [&str; 1] = ["90.10"];

use pqvcs_server_sim_test_support::encoding::sha256_hex;

fn task_hash(task: &str, producer: CapabilityProducer) -> &'static str {
    sha256_hex(format!("m4-task-pin\n{task}\n{}\n", producer.id()).as_bytes())
}

fn artifact_hash(
    task: &str,
    profile: &str,
    kind: EvidenceKind,
    bound_task_sha256: &str,
) -> &'static str {
    let attempted = if kind == EvidenceKind::OffProfileRefusal {
        OTHER_PROFILE
    } else {
        "none"
    };
    sha256_hex(
        format!(
            "m4-evidence-artifact\n{task}\n{profile}\n{}\n{attempted}\n{bound_task_sha256}\n",
            kind.id()
        )
        .as_bytes(),
    )
}

fn state_hash(task: &str, profile: &str) -> &'static str {
    sha256_hex(format!("m4-durable-refusal-state\n{task}\n{profile}\n").as_bytes())
}

fn prerequisites(index: usize) -> &'static [&'static str] {
    match index {
        0 | 3 | 6 => &[],
        8 => &["90.3", "90.6", "90.8"],
        9 => &["90.9"],
        1 | 2 => Box::leak(vec![TASKS[index - 1]].into_boxed_slice()),
        4 | 5 => Box::leak(vec![TASKS[index - 1]].into_boxed_slice()),
        7 => Box::leak(vec![TASKS[index - 1]].into_boxed_slice()),
        _ => unreachable!("unexpected fixture task"),
    }
}

fn producer(index: usize) -> CapabilityProducer {
    match index {
        0 => CapabilityProducer::PresealSigning,
        1 => CapabilityProducer::GroupHwmInstall,
        2 => CapabilityProducer::StatusDispositionProgression,
        3 => CapabilityProducer::IntakeMonitor,
        4 => CapabilityProducer::IdentityRecoveryLifecycle,
        5 => CapabilityProducer::ProofRoles,
        6 => CapabilityProducer::StorageRecovery,
        7 => CapabilityProducer::UnpublishedWorkAccounting,
        8 => CapabilityProducer::ClosedRunConsumption,
        9 => CapabilityProducer::CapabilityVerification,
        _ => unreachable!("unexpected fixture producer"),
    }
}

fn pins() -> Vec<TaskPin<'static>> {
    TASKS
        .iter()
        .enumerate()
        .map(|(index, task)| TaskPin {
            task,
            task_sha256: task_hash(task, producer(index)),
            producer: producer(index),
            prerequisites: prerequisites(index),
        })
        .collect()
}

fn produced(index: usize) -> Vec<EvidenceClaim<'static>> {
    let task = TASKS[index];
    let bound = task_hash(task, producer(index));
    vec![
        EvidenceClaim {
            artifact_sha256: artifact_hash(task, PROFILE, EvidenceKind::Positive, bound),
            kind: EvidenceKind::Positive,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(task, PROFILE, EvidenceKind::IntendedMutant, bound),
            kind: EvidenceKind::IntendedMutant,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(task, PROFILE, EvidenceKind::OffProfileRefusal, bound),
            kind: EvidenceKind::OffProfileRefusal,
        },
    ]
}

fn consumes(index: usize) -> Vec<EvidenceReference<'static>> {
    prerequisites(index)
        .iter()
        .map(|prerequisite| {
            let predecessor_index = TASKS
                .iter()
                .position(|task| task == prerequisite)
                .expect("fixture predecessor exists");
            let predecessor = TASKS[predecessor_index];
            let bound = task_hash(predecessor, producer(predecessor_index));
            EvidenceReference {
                task: prerequisite,
                profile: PROFILE,
                artifact_sha256: artifact_hash(predecessor, PROFILE, EvidenceKind::Positive, bound),
            }
        })
        .collect()
}

fn node(index: usize) -> CapabilityDagNode<'static> {
    let task = TASKS[index];
    CapabilityDagNode {
        task,
        task_sha256: task_hash(task, producer(index)),
        prerequisites: prerequisites(index),
        exits: vec![ProfileExit {
            profile: PROFILE,
            outcome: CapabilityOutcome::EvidenceQualified,
            produced: produced(index),
            consumes: consumes(index),
        }],
    }
}

fn resolution(index: usize, kind: EvidenceKind) -> EvidenceResolution<'static> {
    let task = TASKS[index];
    let bound = task_hash(task, producer(index));
    let refusal = matches!(
        kind,
        EvidenceKind::IntendedMutant | EvidenceKind::OffProfileRefusal
    );
    let off_profile = kind == EvidenceKind::OffProfileRefusal;
    EvidenceResolution {
        task,
        profile: PROFILE,
        kind,
        artifact_sha256: artifact_hash(task, PROFILE, kind, bound),
        recomputed_sha256: artifact_hash(task, PROFILE, kind, bound),
        bound_task_sha256: bound,
        producer: producer(index),
        positive_cases: if refusal { 0 } else { 5 },
        refusal_detected: refusal,
        exact_error_code: refusal.then_some(if off_profile {
            "ERR_PROFILE_NOT_ENABLED"
        } else {
            ERR_PROFILE_PROMOTION_INCOMPLETE
        }),
        exact_error_position: refusal.then_some(23),
        state_before_sha256: refusal.then_some(state_hash(task, PROFILE)),
        state_after_sha256: refusal.then_some(state_hash(task, PROFILE)),
        attempted_profile: off_profile.then_some(OTHER_PROFILE),
    }
}

struct Fixture {
    pins: Vec<TaskPin<'static>>,
    dag: SignedCapabilityDag<'static>,
    resolutions: Vec<EvidenceResolution<'static>>,
}

impl Fixture {
    fn input(&self) -> ProfilePromotionInput<'_> {
        ProfilePromotionInput {
            schema_version: PROFILE_PROMOTION_SCHEMA_VERSION,
            expected_task_graph_sha256: sha256_hex(b"m4-canonical-task-graph\n"),
            target: StartupTarget {
                capability: CAPABILITY,
                profile: PROFILE,
                root_tasks: &ROOTS,
            },
            dag: self.dag.clone(),
            task_pins: &self.pins,
            evidence_resolutions: &self.resolutions,
        }
    }
}

fn valid_fixture() -> Fixture {
    let nodes = (0..TASKS.len()).map(node).collect();
    let resolutions = (0..TASKS.len())
        .flat_map(|index| {
            [
                resolution(index, EvidenceKind::Positive),
                resolution(index, EvidenceKind::IntendedMutant),
                resolution(index, EvidenceKind::OffProfileRefusal),
            ]
        })
        .collect();
    Fixture {
        pins: pins(),
        dag: SignedCapabilityDag {
            schema_version: CAPABILITY_DAG_SCHEMA_VERSION,
            dag_sha256: sha256_hex(b"m4-signed-capability-dag\n"),
            task_graph_sha256: sha256_hex(b"m4-canonical-task-graph\n"),
            signature: CapabilityDagSignature {
                signer_identity: "capability-dag-signer",
                signature_sha256: sha256_hex(b"m4-capability-dag-signature\n"),
                signed_dag_sha256: sha256_hex(b"m4-signed-capability-dag\n"),
                verified: true,
                binds_dag: true,
                signer_authorized: true,
            },
            contains_unproduced: false,
            contains_off_outcome: false,
            nodes,
        },
        resolutions,
    }
}

fn failure_report(
    result: Result<ProfilePromotionPermit<'_>, ProfilePromotionError>,
) -> ProfilePromotionIncomplete {
    match result {
        Err(ProfilePromotionError::Incomplete(report)) => *report,
        Ok(_) => panic!("profile-promotion mutant unexpectedly passed"),
    }
}

fn task_index(task: &str) -> usize {
    pqvcs_server_sim_test_support::operations::task_index(&TASKS, task)
}

// Feature: m4-server-core, Property AT-C11/AT-C21: a signed capability DAG with exact task/evidence hashes and artifact-consumption edges qualifies the production profile without enabling production by completion
#[test]
fn atc11_exact_signed_dag_artifact_closure_passes_before_startup() {
    let fixture = valid_fixture();
    let input = fixture.input();
    let mut startup_effects = Vec::new();
    let verified_tasks = evaluate_before_startup(&input, |permit| {
        assert_eq!(
            permit.production_enablement().id(),
            "not-granted-by-task-completion"
        );
        startup_effects.push("startup-after-permit");
        permit.verified_tasks()
    })
    .expect("exact signed capability DAG passes");
    assert_eq!(verified_tasks, TASKS.len());
    assert_eq!(startup_effects, vec!["startup-after-permit"]);
}

// Feature: m4-server-core, Property AT-C21: wrong-profile predecessor evidence is refused at an exact logical position before startup and leaves refusal state unchanged
#[test]
fn atc21_wrong_profile_predecessor_refuses_before_startup_and_never_enables_production() {
    let mut fixture = valid_fixture();
    let index = task_index("90.6");
    fixture.dag.nodes[index].exits[0].profile = OTHER_PROFILE;
    let input = fixture.input();
    let mut startup_state = vec!["production-disabled"];
    let mut startup_effects = Vec::new();
    let error = evaluate_before_startup(&input, |_| {
        startup_effects.push("production-startup");
        startup_state.push("production-enabled");
    })
    .expect_err("wrong-profile predecessor must refuse promotion");
    assert_eq!(error.code(), ERR_PROFILE_PROMOTION_INCOMPLETE);
    assert_eq!(startup_state, vec!["production-disabled"]);
    assert!(startup_effects.is_empty());
    let report = match error {
        ProfilePromotionError::Incomplete(report) => *report,
    };
    let issue = report
        .wrong_profile_predecessors
        .iter()
        .find(|issue| issue.detail.contains("task=90.6"))
        .expect("wrong-profile predecessor is classified");
    assert_eq!(issue.field, "dag.nodes.exits.profile");
    assert_eq!(issue.position, index);

    let mut fixture = valid_fixture();
    fixture.dag.nodes[task_index("90.2")].exits[0].consumes[0].profile = OTHER_PROFILE;
    let input = fixture.input();
    let mut startup_state = vec!["production-disabled"];
    let error = evaluate_before_startup(&input, |_| {
        startup_state.push("production-enabled");
    })
    .expect_err("wrong-profile consumed artifact must refuse promotion");
    assert_eq!(error.code(), ERR_PROFILE_PROMOTION_INCOMPLETE);
    assert_eq!(startup_state, vec!["production-disabled"]);
    let report = match error {
        ProfilePromotionError::Incomplete(report) => *report,
    };
    assert!(report.wrong_profile_predecessors.iter().any(|issue| {
        issue.field == "dag.nodes.exits.consumes.profile"
            && issue.position == 0
            && issue.detail.contains("predecessor=90.1")
    }));
}

// Feature: m4-server-core, Property AT-C21/AT-C11: missing predecessor artifacts and recomputed-hash mutants refuse exactly without startup effects
#[test]
fn atc21_missing_consumption_edge_and_hash_mutants_refuse_before_startup() {
    let mut fixture = valid_fixture();
    let consumer = task_index("90.9");
    fixture.dag.nodes[consumer].exits[0]
        .consumes
        .retain(|reference| reference.task != "90.3");
    let input = fixture.input();
    let mut startup_effects = Vec::new();
    let error = evaluate_before_startup(&input, |_| startup_effects.push("production-startup"))
        .expect_err("missing artifact-consumption edge must refuse promotion");
    assert!(startup_effects.is_empty());
    let report = match error {
        ProfilePromotionError::Incomplete(report) => *report,
    };
    let issue = report
        .missing_consumption_edges
        .iter()
        .find(|issue| issue.detail.contains("predecessor=90.3"))
        .expect("missing edge is classified");
    assert_eq!(issue.field, "dag.nodes.exits.consumes");
    assert_eq!(issue.position, 0);

    let mut fixture = valid_fixture();
    let positive_position = task_index("90.4") * 3;
    fixture.resolutions[positive_position].recomputed_sha256 = sha256_hex(b"mutated-artifact\n");
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report.evidence_hash_mismatches.iter().any(|issue| {
        issue.field == "evidence-resolutions.recomputed-sha256"
            && issue.position == positive_position
    }));
}

// Feature: m4-server-core, Property AT-C11/AT-C21: task completion and downstream consumer existence never substitute for positive plus mutant predecessor evidence
#[test]
fn atc11_completion_and_consumer_existence_do_not_complete_missing_predecessor_evidence() {
    let mut fixture = valid_fixture();
    let predecessor = task_index("90.3");
    fixture.dag.nodes[predecessor].exits[0]
        .produced
        .retain(|claim| claim.kind != EvidenceKind::Positive);
    fixture.dag.nodes[task_index("90.10")].exits[0].outcome = CapabilityOutcome::TaskComplete;
    let input = fixture.input();
    let report = failure_report(evaluate_profile_promotion(&input));
    assert!(report
        .missing_positive_exits
        .iter()
        .any(|issue| issue.detail.contains("task=90.3")));
    assert!(report.evidence_hash_mismatches.iter().any(|issue| {
        issue.detail.contains("task=90.9") && issue.detail.contains("predecessor=90.3")
    }));
    assert!(report
        .insufficient_task_outcomes
        .iter()
        .any(|issue| issue.detail.contains("outcome=task-complete")));
}
