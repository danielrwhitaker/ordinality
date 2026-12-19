//! Signed capability-DAG profile promotion verification.
//!
//! Task 6.11 is an evidence boundary, not a startup flag. The verifier in this
//! module consumes host-authenticated facts about a signed capability DAG, the
//! canonical task pins for the graph and independently resolved evidence
//! artifacts. It accepts a target profile only when every transitive
//! predecessor is present for exactly that profile, has positive, intended-mutant
//! and off-profile refusal evidence, and consumes an actual artifact produced by
//! each incoming predecessor edge.
//!
//! The verifier never treats task completion as production authorization. A
//! successful evaluation mints only an evidence-qualified startup permit whose
//! production enablement is explicitly absent; a separate future authorization
//! surface is required before production may be enabled.

use crate::checkpoint_validation::valid_sha256;
use crate::error::ErrorClass;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

/// Exact schema version required for a profile-promotion evaluation input.
pub const PROFILE_PROMOTION_SCHEMA_VERSION: &str = "m4-profile-promotion/v1";
/// Exact schema version required for the signed capability-DAG facts.
pub const CAPABILITY_DAG_SCHEMA_VERSION: &str = "m4-signed-capability-dag/v1";
/// Stable machine-readable refusal code for an incomplete promotion.
pub const ERR_PROFILE_PROMOTION_INCOMPLETE: &str = "ERR_PROFILE_PROMOTION_INCOMPLETE";

/// Maximum number of canonical task pins accepted in one graph.
pub const MAX_CAPABILITY_TASKS: usize = 1024;
/// Maximum number of prerequisites accepted for one task.
pub const MAX_PREREQUISITES_PER_TASK: usize = 128;
/// Maximum number of profile exits accepted for one DAG task node.
pub const MAX_PROFILE_EXITS_PER_TASK: usize = 32;
/// Maximum number of produced evidence claims accepted for one profile exit.
pub const MAX_EVIDENCE_CLAIMS_PER_EXIT: usize = 256;
/// Maximum number of consumed artifact references accepted for one profile exit.
pub const MAX_CONSUMED_ARTIFACTS_PER_EXIT: usize = 512;
/// Maximum number of independently resolved evidence artifacts accepted.
pub const MAX_EVIDENCE_RESOLUTIONS: usize = 4096;
/// Maximum number of startup root tasks accepted.
pub const MAX_TARGET_ROOTS: usize = 128;
/// Maximum byte length of a machine identity used by this boundary.
pub const MAX_MACHINE_IDENTITY_LEN: usize = 96;

/// The independent producer lanes required in a complete M4 capability graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CapabilityProducer {
    /// Preseal signing evidence producer.
    PresealSigning,
    /// Group install and hardware-monotonicity evidence producer.
    GroupHwmInstall,
    /// Status disposition and progression evidence producer.
    StatusDispositionProgression,
    /// Intake monitor evidence producer.
    IntakeMonitor,
    /// Identity and recovery lifecycle evidence producer.
    IdentityRecoveryLifecycle,
    /// Proof-role evidence producer.
    ProofRoles,
    /// Storage and recovery evidence producer.
    StorageRecovery,
    /// Unpublished-work accounting evidence producer.
    UnpublishedWorkAccounting,
    /// Closed-run consumption evidence producer.
    ClosedRunConsumption,
    /// Capability verification evidence producer.
    CapabilityVerification,
}

impl CapabilityProducer {
    /// All producer lanes in deterministic order.
    pub fn all() -> [Self; 10] {
        [
            Self::PresealSigning,
            Self::GroupHwmInstall,
            Self::StatusDispositionProgression,
            Self::IntakeMonitor,
            Self::IdentityRecoveryLifecycle,
            Self::ProofRoles,
            Self::StorageRecovery,
            Self::UnpublishedWorkAccounting,
            Self::ClosedRunConsumption,
            Self::CapabilityVerification,
        ]
    }

    /// Stable machine-readable producer identifier.
    pub fn id(self) -> &'static str {
        match self {
            Self::PresealSigning => "preseal-signing",
            Self::GroupHwmInstall => "group-hwm-install",
            Self::StatusDispositionProgression => "status-disposition-progression",
            Self::IntakeMonitor => "intake-monitor",
            Self::IdentityRecoveryLifecycle => "identity-recovery-lifecycle",
            Self::ProofRoles => "proof-roles",
            Self::StorageRecovery => "storage-recovery",
            Self::UnpublishedWorkAccounting => "unpublished-work-accounting",
            Self::ClosedRunConsumption => "closed-run-consumption",
            Self::CapabilityVerification => "capability-verification",
        }
    }
}

/// The signed outcome attached to one task/profile exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CapabilityOutcome {
    /// The capability is explicitly off or unproduced in the DAG.
    Off,
    /// The task was marked complete without qualified evidence.
    TaskComplete,
    /// Positive, intended-mutant and off-profile refusal evidence qualified the task/profile exit.
    EvidenceQualified,
}

impl CapabilityOutcome {
    /// Stable machine-readable outcome identifier.
    pub fn id(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::TaskComplete => "task-complete",
            Self::EvidenceQualified => "evidence-qualified",
        }
    }
}

/// The required polarity of one evidence artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    /// Positive conformance evidence that must have executed successfully.
    Positive,
    /// Intended-mutant evidence that must refuse with an exact error position
    /// and leave durable refusal state unchanged.
    IntendedMutant,
    /// Evidence that use of the capability under a different profile refuses
    /// deterministically with exact error position and unchanged durable state.
    OffProfileRefusal,
}

impl EvidenceKind {
    /// Stable machine-readable evidence-kind identifier.
    pub fn id(self) -> &'static str {
        match self {
            Self::Positive => "positive",
            Self::IntendedMutant => "intended-mutant",
            Self::OffProfileRefusal => "off-profile-refusal",
        }
    }
}

/// Canonical pin for one task in the dependency graph being promoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskPin<'a> {
    /// Dotted task identifier, for example `6.11`.
    pub task: &'a str,
    /// Lowercase SHA-256 hex digest of the canonical task definition.
    pub task_sha256: &'a str,
    /// Independent producer lane responsible for this task's evidence.
    pub producer: CapabilityProducer,
    /// Exact logical prerequisites of the task.
    pub prerequisites: &'a [&'a str],
}

/// One evidence artifact claim produced by a task/profile exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceClaim<'a> {
    /// Lowercase SHA-256 hex digest claimed for the evidence artifact.
    pub artifact_sha256: &'a str,
    /// Required positive, intended-mutant or off-profile refusal polarity of the artifact.
    pub kind: EvidenceKind,
}

/// One exact predecessor-artifact consumption edge declared in the DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceReference<'a> {
    /// Task claimed to have produced the consumed artifact.
    pub task: &'a str,
    /// Profile under which the consumed artifact was produced.
    pub profile: &'a str,
    /// Lowercase SHA-256 hex digest of the consumed artifact.
    pub artifact_sha256: &'a str,
}

/// A signed per-profile outcome and artifact closure for one task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileExit<'a> {
    /// Exact machine-readable profile for this exit.
    pub profile: &'a str,
    /// Signed outcome attached to this task/profile pair.
    pub outcome: CapabilityOutcome,
    /// Evidence artifacts produced by this task under this profile.
    pub produced: Vec<EvidenceClaim<'a>>,
    /// Exact predecessor artifacts consumed by this task under this profile.
    pub consumes: Vec<EvidenceReference<'a>>,
}

/// One node in the signed capability DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityDagNode<'a> {
    /// Dotted task identifier.
    pub task: &'a str,
    /// Task-definition hash recorded in the signed DAG.
    pub task_sha256: &'a str,
    /// Prerequisite edges recorded in the signed DAG.
    pub prerequisites: &'a [&'a str],
    /// Per-profile signed exits for this task.
    pub exits: Vec<ProfileExit<'a>>,
}

/// Host-authenticated facts about the signature over the capability DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityDagSignature<'a> {
    /// Machine-readable identity of the signer.
    pub signer_identity: &'a str,
    /// Lowercase SHA-256 hex digest of the canonical signature bytes.
    pub signature_sha256: &'a str,
    /// Lowercase SHA-256 hex digest of the DAG bytes covered by the signature.
    pub signed_dag_sha256: &'a str,
    /// Whether the host verified the signature cryptographically.
    pub verified: bool,
    /// Whether the verified signature is bound to this exact DAG digest.
    pub binds_dag: bool,
    /// Whether the signer is authorized for the capability-DAG namespace.
    pub signer_authorized: bool,
}

/// Signed capability-DAG facts after host parsing and signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCapabilityDag<'a> {
    /// Exact DAG schema version.
    pub schema_version: &'a str,
    /// Lowercase SHA-256 hex digest of the canonical signed DAG payload.
    pub dag_sha256: &'a str,
    /// Lowercase SHA-256 hex digest of the canonical task graph this DAG claims.
    pub task_graph_sha256: &'a str,
    /// Host-authenticated signature facts.
    pub signature: CapabilityDagSignature<'a>,
    /// Whether any node still contains an `UNGENERATED` or unproduced state.
    pub contains_unproduced: bool,
    /// Whether any node still contains an explicit off outcome.
    pub contains_off_outcome: bool,
    /// Signed task nodes.
    pub nodes: Vec<CapabilityDagNode<'a>>,
}

/// Independently resolved facts about one evidence artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceResolution<'a> {
    /// Dotted task identifier carried by the artifact manifest.
    pub task: &'a str,
    /// Profile carried by the artifact manifest.
    pub profile: &'a str,
    /// Positive or intended-mutant polarity carried by the artifact manifest.
    pub kind: EvidenceKind,
    /// Lowercase SHA-256 hex digest identifying the artifact.
    pub artifact_sha256: &'a str,
    /// Lowercase SHA-256 hex digest independently recomputed over artifact bytes.
    pub recomputed_sha256: &'a str,
    /// Task-definition hash carried by the evidence artifact.
    pub bound_task_sha256: &'a str,
    /// Producer lane recorded in the evidence artifact.
    pub producer: CapabilityProducer,
    /// Number of positive conformance cases that passed.
    pub positive_cases: u64,
    /// Whether the intended mutant or off-profile attempt was detected and refused.
    pub refusal_detected: bool,
    /// Exact stable error code observed for an intended mutant or off-profile refusal.
    pub exact_error_code: Option<&'a str>,
    /// Exact logical error position observed for an intended mutant or off-profile refusal.
    pub exact_error_position: Option<u64>,
    /// Durable-state digest immediately before the intended mutant or off-profile refusal.
    pub state_before_sha256: Option<&'a str>,
    /// Durable-state digest immediately after the intended mutant or off-profile refusal.
    pub state_after_sha256: Option<&'a str>,
    /// For off-profile refusal evidence, the different profile whose use was
    /// attempted. Other evidence polarities must leave this absent.
    pub attempted_profile: Option<&'a str>,
}

/// Startup target whose predecessor closure is being promoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupTarget<'a> {
    /// Machine-readable startup capability name.
    pub capability: &'a str,
    /// Exact machine-readable profile being promoted.
    pub profile: &'a str,
    /// Root task identifiers whose transitive closure is required at startup.
    pub root_tasks: &'a [&'a str],
}

/// Complete sans-I/O input to profile-promotion evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePromotionInput<'a> {
    /// Exact promotion input schema version.
    pub schema_version: &'a str,
    /// Lowercase SHA-256 hex digest recomputed over the canonical task graph.
    pub expected_task_graph_sha256: &'a str,
    /// Startup target being considered.
    pub target: StartupTarget<'a>,
    /// Signed capability-DAG facts after host signature verification.
    pub dag: SignedCapabilityDag<'a>,
    /// Canonical task pins for the graph.
    pub task_pins: &'a [TaskPin<'a>],
    /// Independently resolved evidence-artifact facts. This is the exact closed
    /// evidence set for the promoted closure: missing and orphan rows both refuse.
    pub evidence_resolutions: &'a [EvidenceResolution<'a>],
}

/// Exact logical position and field for one deterministic promotion refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionIssue {
    /// Logical field that failed verification.
    pub field: String,
    /// Zero-based logical position of the failing item within that field.
    pub position: usize,
    /// Stable deterministic detail without operating-system or wall-clock data.
    pub detail: String,
}

impl PromotionIssue {
    fn new(field: &str, position: usize, detail: impl Into<String>) -> Self {
        Self {
            field: field.to_owned(),
            position,
            detail: detail.into(),
        }
    }
}

/// Complete deterministic refusal report for a profile-promotion failure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfilePromotionIncomplete {
    /// Input or DAG schema version did not match exactly.
    pub wrong_schema_version: bool,
    /// Signature, signer or DAG-digest binding failures.
    pub signature_failures: Vec<PromotionIssue>,
    /// Canonical task pin, edge or graph-shape failures.
    pub invalid_task_graph: Vec<PromotionIssue>,
    /// Signed DAG node shape or exact-pin comparison failures.
    pub dag_shape_failures: Vec<PromotionIssue>,
    /// Task or task-graph hash mismatches.
    pub task_hash_mismatches: Vec<PromotionIssue>,
    /// Required predecessor exits or artifacts missing before startup.
    pub missing_predecessors: Vec<PromotionIssue>,
    /// Predecessor evidence that exists only under a different profile.
    pub wrong_profile_predecessors: Vec<PromotionIssue>,
    /// Outcomes that are off or task-complete rather than evidence-qualified.
    pub insufficient_task_outcomes: Vec<PromotionIssue>,
    /// Required positive evidence missing.
    pub missing_positive_exits: Vec<PromotionIssue>,
    /// Required intended-mutant evidence missing.
    pub missing_mutant_exits: Vec<PromotionIssue>,
    /// Required off-profile refusal evidence missing.
    pub missing_off_profile_refusals: Vec<PromotionIssue>,
    /// Produced evidence claims with no independent resolution.
    pub missing_evidence: Vec<PromotionIssue>,
    /// Evidence artifact hash or task-hash comparison failures.
    pub evidence_hash_mismatches: Vec<PromotionIssue>,
    /// Evidence polarity, exact-error or unchanged-state failures.
    pub invalid_evidence: Vec<PromotionIssue>,
    /// Resolved evidence not consumed by the promoted closure.
    pub unexpected_evidence: Vec<PromotionIssue>,
    /// Missing actual artifact-consumption edges.
    pub missing_consumption_edges: Vec<PromotionIssue>,
    /// Consumption edges that are not canonical prerequisites.
    pub unexpected_consumption_edges: Vec<PromotionIssue>,
    /// Required independent producer lanes absent from the task graph.
    pub producer_gaps: Vec<PromotionIssue>,
}

impl ProfilePromotionIncomplete {
    fn has_failures(&self) -> bool {
        self != &Self::default()
    }

    fn total_issues(&self) -> usize {
        self.signature_failures
            .len()
            .saturating_add(self.invalid_task_graph.len())
            .saturating_add(self.dag_shape_failures.len())
            .saturating_add(self.task_hash_mismatches.len())
            .saturating_add(self.missing_predecessors.len())
            .saturating_add(self.wrong_profile_predecessors.len())
            .saturating_add(self.insufficient_task_outcomes.len())
            .saturating_add(self.missing_positive_exits.len())
            .saturating_add(self.missing_mutant_exits.len())
            .saturating_add(self.missing_off_profile_refusals.len())
            .saturating_add(self.missing_evidence.len())
            .saturating_add(self.evidence_hash_mismatches.len())
            .saturating_add(self.invalid_evidence.len())
            .saturating_add(self.unexpected_evidence.len())
            .saturating_add(self.missing_consumption_edges.len())
            .saturating_add(self.unexpected_consumption_edges.len())
            .saturating_add(self.producer_gaps.len())
            .saturating_add(usize::from(self.wrong_schema_version))
    }
}

/// Error returned when profile promotion cannot be accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfilePromotionError {
    /// One or more exact closure, hash, evidence or signature checks failed.
    Incomplete(Box<ProfilePromotionIncomplete>),
}

impl ProfilePromotionError {
    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Incomplete(_) => ErrorClass::InvalidInput,
        }
    }

    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        ERR_PROFILE_PROMOTION_INCOMPLETE
    }
}

impl fmt::Display for ProfilePromotionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "{ERR_PROFILE_PROMOTION_INCOMPLETE}: {} issue(s)",
                report.total_issues()
            ),
        }
    }
}

impl Error for ProfilePromotionError {}

/// Whether task completion or DAG qualification enabled production.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProductionEnablement {
    /// Production is not enabled by this verifier or by task completion.
    NotGrantedByTaskCompletion,
}

impl ProductionEnablement {
    /// Stable machine-readable production-enablement state.
    pub fn id(self) -> &'static str {
        match self {
            Self::NotGrantedByTaskCompletion => "not-granted-by-task-completion",
        }
    }
}

/// Evidence-qualified startup permit minted only after full verification.
///
/// This is deliberately not a production authorization. Its only production
/// state is [`ProductionEnablement::NotGrantedByTaskCompletion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePromotionPermit<'a> {
    target_capability: &'a str,
    target_profile: &'a str,
    dag_sha256: &'a str,
    verified_tasks: usize,
    evidence_artifacts: usize,
    consumed_edges: usize,
}

impl<'a> ProfilePromotionPermit<'a> {
    /// Startup capability whose evidence closure was verified.
    pub fn target_capability(&self) -> &'a str {
        self.target_capability
    }

    /// Exact profile whose predecessor closure was verified.
    pub fn target_profile(&self) -> &'a str {
        self.target_profile
    }

    /// Exact signed DAG digest accepted by the verifier.
    pub fn dag_sha256(&self) -> &'a str {
        self.dag_sha256
    }

    /// Number of transitive predecessor tasks verified for the target.
    pub fn verified_tasks(&self) -> usize {
        self.verified_tasks
    }

    /// Number of distinct evidence artifacts consumed by the verified closure.
    pub fn evidence_artifacts(&self) -> usize {
        self.evidence_artifacts
    }

    /// Number of canonical predecessor edges backed by consumed artifacts.
    pub fn consumed_edges(&self) -> usize {
        self.consumed_edges
    }

    /// Production state represented by this permit.
    pub fn production_enablement(&self) -> ProductionEnablement {
        ProductionEnablement::NotGrantedByTaskCompletion
    }
}

fn valid_component(component: &str) -> bool {
    !component.is_empty()
        && component.bytes().all(|byte| byte.is_ascii_digit())
        && (component == "0" || !component.starts_with('0'))
}

fn valid_task_id(value: &str) -> bool {
    let mut parts = value.split('.');
    let major = parts.next();
    let minor = parts.next();
    if parts.next().is_some() {
        return false;
    }
    match (major, minor) {
        (Some(major), Some(minor)) => valid_component(major) && valid_component(minor),
        _ => false,
    }
}

fn valid_machine_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MACHINE_IDENTITY_LEN
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn valid_signer_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MACHINE_IDENTITY_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
}

fn valid_error_code(value: &str) -> bool {
    value.starts_with("ERR_")
        && value.len() > 4
        && value.len() <= MAX_MACHINE_IDENTITY_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn prerequisite_set<'a>(prerequisites: &[&'a str]) -> BTreeSet<&'a str> {
    prerequisites.iter().copied().collect()
}

fn validate_prerequisite_shape(
    report: &mut ProfilePromotionIncomplete,
    owner_field: &str,
    owner_position: usize,
    owner: &str,
    prerequisites: &[&str],
) {
    if prerequisites.len() > MAX_PREREQUISITES_PER_TASK {
        report.invalid_task_graph.push(PromotionIssue::new(
            owner_field,
            owner_position,
            format!(
                "task={owner} prerequisite-count={} exceeds bound",
                prerequisites.len()
            ),
        ));
    }
    let mut seen = BTreeSet::new();
    for (position, prerequisite) in prerequisites.iter().enumerate() {
        if !valid_task_id(prerequisite) {
            report.invalid_task_graph.push(PromotionIssue::new(
                owner_field,
                position,
                format!("task={owner} invalid-prerequisite={prerequisite}"),
            ));
        }
        if prerequisite == &owner {
            report.invalid_task_graph.push(PromotionIssue::new(
                owner_field,
                position,
                format!("task={owner} depends on itself"),
            ));
        }
        if !seen.insert(*prerequisite) {
            report.invalid_task_graph.push(PromotionIssue::new(
                owner_field,
                position,
                format!("task={owner} duplicate-prerequisite={prerequisite}"),
            ));
        }
    }
}

fn validate_task_graph<'a>(
    pins: &'a [TaskPin<'a>],
    report: &mut ProfilePromotionIncomplete,
) -> BTreeMap<&'a str, usize> {
    let mut indexes = BTreeMap::new();
    if pins.is_empty() {
        report.invalid_task_graph.push(PromotionIssue::new(
            "task-pins",
            0,
            "canonical task graph is empty",
        ));
        return indexes;
    }
    if pins.len() > MAX_CAPABILITY_TASKS {
        report.invalid_task_graph.push(PromotionIssue::new(
            "task-pins",
            0,
            format!("task-count={} exceeds bound", pins.len()),
        ));
    }
    let mut producers = BTreeSet::new();
    for (position, pin) in pins.iter().enumerate() {
        if !valid_task_id(pin.task) {
            report.invalid_task_graph.push(PromotionIssue::new(
                "task-pins",
                position,
                format!("invalid-task-id={}", pin.task),
            ));
        }
        if !valid_sha256(pin.task_sha256) {
            report.invalid_task_graph.push(PromotionIssue::new(
                "task-pins",
                position,
                format!("task={} invalid-task-sha256", pin.task),
            ));
        }
        if indexes.insert(pin.task, position).is_some() {
            report.invalid_task_graph.push(PromotionIssue::new(
                "task-pins",
                position,
                format!("duplicate-task={}", pin.task),
            ));
        }
        producers.insert(pin.producer);
        validate_prerequisite_shape(
            report,
            "task-pins.prerequisites",
            position,
            pin.task,
            pin.prerequisites,
        );
    }
    for producer in CapabilityProducer::all() {
        if !producers.contains(&producer) {
            report.producer_gaps.push(PromotionIssue::new(
                "task-pins.producer",
                0,
                format!("missing-producer={}", producer.id()),
            ));
        }
    }
    for (position, pin) in pins.iter().enumerate() {
        for prerequisite in pin.prerequisites {
            if !indexes.contains_key(prerequisite) {
                report.invalid_task_graph.push(PromotionIssue::new(
                    "task-pins.prerequisites",
                    position,
                    format!("task={} missing-prerequisite-pin={prerequisite}", pin.task),
                ));
            }
        }
    }

    let mut unresolved = BTreeMap::<&str, usize>::new();
    let mut dependents = BTreeMap::<&str, BTreeSet<&str>>::new();
    for pin in pins {
        let mut count = 0usize;
        for prerequisite in pin.prerequisites {
            if indexes.contains_key(prerequisite) && prerequisite != &pin.task {
                count = count.saturating_add(1);
                dependents.entry(prerequisite).or_default().insert(pin.task);
            }
        }
        unresolved.insert(pin.task, count);
    }
    let mut ready = unresolved
        .iter()
        .filter_map(|(task, count)| (*count == 0).then_some(*task))
        .collect::<BTreeSet<_>>();
    let mut processed = 0usize;
    while let Some(task) = ready.iter().next().copied() {
        ready.remove(task);
        processed = processed.saturating_add(1);
        if let Some(children) = dependents.get(task) {
            for child in children {
                if let Some(count) = unresolved.get_mut(child) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }
    if processed < pins.len() {
        report.invalid_task_graph.push(PromotionIssue::new(
            "task-pins.prerequisites",
            0,
            "canonical task graph is cyclic",
        ));
    }
    indexes
}

fn validate_exit_shape(
    report: &mut ProfilePromotionIncomplete,
    node_position: usize,
    node: &CapabilityDagNode<'_>,
) {
    if node.exits.len() > MAX_PROFILE_EXITS_PER_TASK {
        report.dag_shape_failures.push(PromotionIssue::new(
            "dag.nodes.exits",
            node_position,
            format!(
                "task={} profile-exit-count={} exceeds bound",
                node.task,
                node.exits.len()
            ),
        ));
    }
    let mut profiles = BTreeSet::new();
    for (exit_position, exit) in node.exits.iter().enumerate() {
        if !valid_machine_identity(exit.profile) {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.exits.profile",
                exit_position,
                format!("task={} invalid-profile={}", node.task, exit.profile),
            ));
        }
        if !profiles.insert(exit.profile) {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.exits.profile",
                exit_position,
                format!("task={} duplicate-profile={}", node.task, exit.profile),
            ));
        }
        if exit.produced.len() > MAX_EVIDENCE_CLAIMS_PER_EXIT {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.exits.produced",
                exit_position,
                format!(
                    "task={} evidence-count={} exceeds bound",
                    node.task,
                    exit.produced.len()
                ),
            ));
        }
        if exit.consumes.len() > MAX_CONSUMED_ARTIFACTS_PER_EXIT {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.exits.consumes",
                exit_position,
                format!(
                    "task={} consumed-count={} exceeds bound",
                    node.task,
                    exit.consumes.len()
                ),
            ));
        }
        let mut claims = BTreeSet::new();
        for (claim_position, claim) in exit.produced.iter().enumerate() {
            if !valid_sha256(claim.artifact_sha256) {
                report.dag_shape_failures.push(PromotionIssue::new(
                    "dag.nodes.exits.produced.artifact-sha256",
                    claim_position,
                    format!("task={} invalid-artifact-sha256", node.task),
                ));
            }
            if !claims.insert((claim.kind, claim.artifact_sha256)) {
                report.dag_shape_failures.push(PromotionIssue::new(
                    "dag.nodes.exits.produced",
                    claim_position,
                    format!(
                        "task={} duplicate-artifact={}",
                        node.task, claim.artifact_sha256
                    ),
                ));
            }
        }
        let mut consume_keys = BTreeSet::new();
        for (consume_position, reference) in exit.consumes.iter().enumerate() {
            if !consume_keys.insert((reference.task, reference.profile, reference.artifact_sha256))
            {
                report.dag_shape_failures.push(PromotionIssue::new(
                    "dag.nodes.exits.consumes",
                    consume_position,
                    format!("task={} duplicate-consumed-artifact", node.task),
                ));
            }
            if !valid_task_id(reference.task) || !valid_machine_identity(reference.profile) {
                report.dag_shape_failures.push(PromotionIssue::new(
                    "dag.nodes.exits.consumes",
                    consume_position,
                    format!("task={} invalid-consumed-identity", node.task),
                ));
            }
            if !valid_sha256(reference.artifact_sha256) {
                report.evidence_hash_mismatches.push(PromotionIssue::new(
                    "dag.nodes.exits.consumes.artifact-sha256",
                    consume_position,
                    format!("task={} invalid-consumed-artifact-sha256", node.task),
                ));
            }
        }
    }
}

fn validate_dag<'a>(
    input: &ProfilePromotionInput<'a>,
    pin_indexes: &BTreeMap<&'a str, usize>,
    report: &mut ProfilePromotionIncomplete,
) -> BTreeMap<&'a str, usize> {
    let dag = &input.dag;
    let mut node_indexes = BTreeMap::new();
    if dag.schema_version != CAPABILITY_DAG_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    if !valid_sha256(dag.dag_sha256) {
        report.signature_failures.push(PromotionIssue::new(
            "dag.dag-sha256",
            0,
            "dag digest is not lowercase sha256 hex",
        ));
    }
    if !valid_sha256(dag.task_graph_sha256) {
        report.task_hash_mismatches.push(PromotionIssue::new(
            "dag.task-graph-sha256",
            0,
            "task graph digest is not lowercase sha256 hex",
        ));
    }
    if dag.task_graph_sha256 != input.expected_task_graph_sha256 {
        report.task_hash_mismatches.push(PromotionIssue::new(
            "dag.task-graph-sha256",
            0,
            "signed DAG names a different canonical task graph",
        ));
    }
    if !valid_sha256(input.expected_task_graph_sha256) {
        report.task_hash_mismatches.push(PromotionIssue::new(
            "expected-task-graph-sha256",
            0,
            "expected task graph digest is not lowercase sha256 hex",
        ));
    }
    let signature = dag.signature;
    if !valid_signer_identity(signature.signer_identity)
        || !valid_sha256(signature.signature_sha256)
        || !valid_sha256(signature.signed_dag_sha256)
        || !signature.verified
        || !signature.binds_dag
        || !signature.signer_authorized
        || signature.signed_dag_sha256 != dag.dag_sha256
    {
        report.signature_failures.push(PromotionIssue::new(
            "dag.signature",
            0,
            format!(
                "signer={} verified={} binds-dag={} authorized={}",
                signature.signer_identity,
                signature.verified,
                signature.binds_dag,
                signature.signer_authorized
            ),
        ));
    }
    if dag.contains_unproduced {
        report.dag_shape_failures.push(PromotionIssue::new(
            "dag.nodes.outcome",
            0,
            "signed DAG still contains UNGENERATED/unproduced states",
        ));
    }
    if dag.contains_off_outcome {
        report.dag_shape_failures.push(PromotionIssue::new(
            "dag.nodes.outcome",
            0,
            "signed DAG still contains off outcomes",
        ));
    }
    if dag.nodes.is_empty() {
        report.dag_shape_failures.push(PromotionIssue::new(
            "dag.nodes",
            0,
            "signed capability DAG is empty",
        ));
    }
    if dag.nodes.len() > MAX_CAPABILITY_TASKS {
        report.dag_shape_failures.push(PromotionIssue::new(
            "dag.nodes",
            0,
            format!("dag-node-count={} exceeds bound", dag.nodes.len()),
        ));
    }
    for (position, node) in dag.nodes.iter().enumerate() {
        if !valid_task_id(node.task) {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.task",
                position,
                format!("invalid-task-id={}", node.task),
            ));
        }
        if !valid_sha256(node.task_sha256) {
            report.task_hash_mismatches.push(PromotionIssue::new(
                "dag.nodes.task-sha256",
                position,
                format!("task={} invalid-task-sha256", node.task),
            ));
        }
        if node_indexes.insert(node.task, position).is_some() {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.task",
                position,
                format!("duplicate-task={}", node.task),
            ));
        }
        validate_prerequisite_shape(
            report,
            "dag.nodes.prerequisites",
            position,
            node.task,
            node.prerequisites,
        );
        validate_exit_shape(report, position, node);
        for (exit_position, exit) in node.exits.iter().enumerate() {
            if exit.outcome == CapabilityOutcome::Off {
                report.dag_shape_failures.push(PromotionIssue::new(
                    "dag.nodes.exits.outcome",
                    exit_position,
                    format!(
                        "task={} profile={} still has an off outcome",
                        node.task, exit.profile
                    ),
                ));
            }
        }
        if let Some(pin_position) = pin_indexes
            .get(node.task)
            .and_then(|index| input.task_pins.get(*index))
        {
            if node.task_sha256 != pin_position.task_sha256 {
                report.task_hash_mismatches.push(PromotionIssue::new(
                    "dag.nodes.task-sha256",
                    position,
                    format!(
                        "task={} signed-task-hash differs from canonical pin",
                        node.task
                    ),
                ));
            }
            if prerequisite_set(node.prerequisites) != prerequisite_set(pin_position.prerequisites)
            {
                report.dag_shape_failures.push(PromotionIssue::new(
                    "dag.nodes.prerequisites",
                    position,
                    format!(
                        "task={} signed prerequisite set differs from canonical pin",
                        node.task
                    ),
                ));
            }
        } else {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.task",
                position,
                format!("unexpected-task={}", node.task),
            ));
        }
    }
    for pin in input.task_pins {
        if !node_indexes.contains_key(pin.task) {
            report.dag_shape_failures.push(PromotionIssue::new(
                "dag.nodes.task",
                0,
                format!("missing-dag-node={}", pin.task),
            ));
        }
    }
    node_indexes
}

fn validate_resolution<'a>(
    input: &ProfilePromotionInput<'a>,
    pin_indexes: &BTreeMap<&'a str, usize>,
    resolution: &EvidenceResolution<'a>,
    position: usize,
    report: &mut ProfilePromotionIncomplete,
) {
    if !valid_task_id(resolution.task) || !valid_machine_identity(resolution.profile) {
        report.invalid_evidence.push(PromotionIssue::new(
            "evidence-resolutions.identity",
            position,
            format!(
                "task={} profile={} invalid evidence identity",
                resolution.task, resolution.profile
            ),
        ));
    }
    if !valid_sha256(resolution.artifact_sha256)
        || !valid_sha256(resolution.recomputed_sha256)
        || !valid_sha256(resolution.bound_task_sha256)
    {
        report.evidence_hash_mismatches.push(PromotionIssue::new(
            "evidence-resolutions.hash",
            position,
            format!("task={} invalid sha256 field", resolution.task),
        ));
    }
    if resolution.artifact_sha256 != resolution.recomputed_sha256 {
        report.evidence_hash_mismatches.push(PromotionIssue::new(
            "evidence-resolutions.recomputed-sha256",
            position,
            format!(
                "task={} artifact hash differs from recomputed bytes",
                resolution.task
            ),
        ));
    }
    if let Some(pin_index) = pin_indexes.get(resolution.task) {
        if let Some(pin) = input.task_pins.get(*pin_index) {
            if resolution.bound_task_sha256 != pin.task_sha256 {
                report.evidence_hash_mismatches.push(PromotionIssue::new(
                    "evidence-resolutions.bound-task-sha256",
                    position,
                    format!(
                        "task={} evidence binds a different task hash",
                        resolution.task
                    ),
                ));
            }
            if resolution.producer != pin.producer {
                report.invalid_evidence.push(PromotionIssue::new(
                    "evidence-resolutions.producer",
                    position,
                    format!(
                        "task={} producer={} expected={}",
                        resolution.task,
                        resolution.producer.id(),
                        pin.producer.id()
                    ),
                ));
            }
        }
    } else {
        report.unexpected_evidence.push(PromotionIssue::new(
            "evidence-resolutions.task",
            position,
            format!("task={} is outside the canonical graph", resolution.task),
        ));
    }
    match resolution.kind {
        EvidenceKind::Positive => {
            if resolution.positive_cases == 0
                || resolution.refusal_detected
                || resolution.exact_error_code.is_some()
                || resolution.exact_error_position.is_some()
                || resolution.state_before_sha256.is_some()
                || resolution.state_after_sha256.is_some()
                || resolution.attempted_profile.is_some()
            {
                report.invalid_evidence.push(PromotionIssue::new(
                    "evidence-resolutions.positive",
                    position,
                    format!(
                        "task={} positive evidence is empty or carries mutant fields",
                        resolution.task
                    ),
                ));
            }
        }
        EvidenceKind::IntendedMutant | EvidenceKind::OffProfileRefusal => {
            let exact_code_valid = resolution.exact_error_code.is_some_and(valid_error_code);
            let exact_position_valid = resolution.exact_error_position.is_some();
            let states_valid = match (
                resolution.state_before_sha256,
                resolution.state_after_sha256,
            ) {
                (Some(before), Some(after)) => {
                    valid_sha256(before) && valid_sha256(after) && before == after
                }
                _ => false,
            };
            let attempted_valid = if resolution.kind == EvidenceKind::OffProfileRefusal {
                resolution.attempted_profile.is_some_and(|attempted| {
                    valid_machine_identity(attempted) && attempted != resolution.profile
                })
            } else {
                resolution.attempted_profile.is_none()
            };
            if !resolution.refusal_detected
                || resolution.positive_cases != 0
                || !exact_code_valid
                || !exact_position_valid
                || !states_valid
                || !attempted_valid
            {
                report.invalid_evidence.push(PromotionIssue::new(
                    if resolution.kind == EvidenceKind::OffProfileRefusal {
                        "evidence-resolutions.off-profile-refusal"
                    } else {
                        "evidence-resolutions.intended-mutant"
                    },
                    position,
                    format!(
                        "task={} refusal evidence must be exact and leave durable state unchanged",
                        resolution.task
                    ),
                ));
            }
        }
    }
}

type EvidenceKey<'a> = (&'a str, &'a str, EvidenceKind, &'a str);
type ProducedKey<'a> = (&'a str, &'a str, &'a str);

fn target_closure<'a>(
    target: &StartupTarget<'a>,
    pins: &'a [TaskPin<'a>],
    pin_indexes: &BTreeMap<&'a str, usize>,
    report: &mut ProfilePromotionIncomplete,
) -> BTreeSet<&'a str> {
    let mut closure = BTreeSet::new();
    if target.root_tasks.is_empty() || target.root_tasks.len() > MAX_TARGET_ROOTS {
        report.invalid_task_graph.push(PromotionIssue::new(
            "target.root-tasks",
            0,
            format!(
                "root-count={} violates required bounds",
                target.root_tasks.len()
            ),
        ));
    }
    let mut roots = BTreeSet::new();
    let mut pending = Vec::new();
    for (position, root) in target.root_tasks.iter().enumerate() {
        if !valid_task_id(root) {
            report.invalid_task_graph.push(PromotionIssue::new(
                "target.root-tasks",
                position,
                format!("invalid-root-task={root}"),
            ));
        }
        if !roots.insert(*root) {
            report.invalid_task_graph.push(PromotionIssue::new(
                "target.root-tasks",
                position,
                format!("duplicate-root-task={root}"),
            ));
        }
        if !pin_indexes.contains_key(root) {
            report.missing_predecessors.push(PromotionIssue::new(
                "target.root-tasks",
                position,
                format!("startup root task={root} has no canonical pin"),
            ));
        }
        pending.push(*root);
    }
    while let Some(task) = pending.pop() {
        if !closure.insert(task) {
            continue;
        }
        if let Some(pin) = pin_indexes.get(task).and_then(|index| pins.get(*index)) {
            pending.extend(pin.prerequisites.iter().copied());
        }
    }
    closure
}

fn evaluate_closure<'a>(
    input: &ProfilePromotionInput<'a>,
    pins: &'a [TaskPin<'a>],
    pin_indexes: &BTreeMap<&'a str, usize>,
    node_indexes: &BTreeMap<&'a str, usize>,
    resolutions: &BTreeMap<EvidenceKey<'a>, usize>,
    closure: &BTreeSet<&'a str>,
    report: &mut ProfilePromotionIncomplete,
) -> (usize, usize, BTreeSet<EvidenceKey<'a>>) {
    let mut evidence_used = BTreeSet::new();
    let mut consumed_edges = 0usize;
    let mut verified_tasks = 0usize;
    let mut produced_index = BTreeMap::<ProducedKey<'a>, EvidenceKind>::new();
    for node in &input.dag.nodes {
        for exit in &node.exits {
            for claim in &exit.produced {
                produced_index.insert((node.task, exit.profile, claim.artifact_sha256), claim.kind);
            }
        }
    }

    for task in closure {
        let Some(pin) = pin_indexes.get(task).and_then(|index| pins.get(*index)) else {
            report.missing_predecessors.push(PromotionIssue::new(
                "target.closure",
                0,
                format!("task={task} missing canonical pin"),
            ));
            continue;
        };
        let Some(node_position) = node_indexes.get(task).copied() else {
            report.missing_predecessors.push(PromotionIssue::new(
                "dag.nodes",
                0,
                format!("task={task} missing signed DAG node"),
            ));
            continue;
        };
        let Some(node) = input.dag.nodes.get(node_position) else {
            continue;
        };
        let exit_position = node
            .exits
            .iter()
            .position(|exit| exit.profile == input.target.profile);
        let Some(exit_position) = exit_position else {
            let issue = PromotionIssue::new(
                "dag.nodes.exits.profile",
                node_position,
                format!(
                    "task={task} target-profile={} is absent",
                    input.target.profile
                ),
            );
            if node.exits.is_empty() {
                report.missing_predecessors.push(issue);
            } else {
                report.wrong_profile_predecessors.push(issue);
            }
            continue;
        };
        let Some(exit) = node.exits.get(exit_position) else {
            continue;
        };
        if exit.outcome != CapabilityOutcome::EvidenceQualified {
            report.insufficient_task_outcomes.push(PromotionIssue::new(
                "dag.nodes.exits.outcome",
                exit_position,
                format!(
                    "task={task} outcome={} cannot promote startup",
                    exit.outcome.id()
                ),
            ));
        }
        let positive_count = exit
            .produced
            .iter()
            .filter(|claim| claim.kind == EvidenceKind::Positive)
            .count();
        let mutant_count = exit
            .produced
            .iter()
            .filter(|claim| claim.kind == EvidenceKind::IntendedMutant)
            .count();
        let off_profile_count = exit
            .produced
            .iter()
            .filter(|claim| claim.kind == EvidenceKind::OffProfileRefusal)
            .count();
        if positive_count == 0 {
            report.missing_positive_exits.push(PromotionIssue::new(
                "dag.nodes.exits.produced",
                exit_position,
                format!("task={task} has no positive evidence artifact"),
            ));
        }
        if mutant_count == 0 {
            report.missing_mutant_exits.push(PromotionIssue::new(
                "dag.nodes.exits.produced",
                exit_position,
                format!("task={task} has no intended-mutant evidence artifact"),
            ));
        }
        if off_profile_count == 0 {
            report
                .missing_off_profile_refusals
                .push(PromotionIssue::new(
                    "dag.nodes.exits.produced",
                    exit_position,
                    format!("task={task} has no off-profile refusal evidence artifact"),
                ));
        }
        let mut task_evidence_complete = true;
        for (claim_position, claim) in exit.produced.iter().enumerate() {
            let key = (
                *task,
                input.target.profile,
                claim.kind,
                claim.artifact_sha256,
            );
            if resolutions.contains_key(&key) {
                evidence_used.insert(key);
            } else {
                task_evidence_complete = false;
                report.missing_evidence.push(PromotionIssue::new(
                    "dag.nodes.exits.produced",
                    claim_position,
                    format!(
                        "task={task} profile={} kind={} artifact={} has no independent resolution",
                        input.target.profile,
                        claim.kind.id(),
                        claim.artifact_sha256
                    ),
                ));
            }
        }
        let prerequisites = prerequisite_set(pin.prerequisites);
        for prerequisite in pin.prerequisites {
            let matching = exit
                .consumes
                .iter()
                .filter(|reference| {
                    reference.task == *prerequisite && reference.profile == input.target.profile
                })
                .collect::<Vec<_>>();
            if matching.is_empty() {
                task_evidence_complete = false;
                report.missing_consumption_edges.push(PromotionIssue::new(
                    "dag.nodes.exits.consumes",
                    exit_position,
                    format!(
                        "task={task} consumes no exact artifact from predecessor={prerequisite}"
                    ),
                ));
                continue;
            }
            let mut exact_artifact = false;
            for reference in matching {
                if produced_index.contains_key(&(
                    *prerequisite,
                    input.target.profile,
                    reference.artifact_sha256,
                )) {
                    exact_artifact = true;
                } else {
                    task_evidence_complete = false;
                    report.evidence_hash_mismatches.push(PromotionIssue::new(
                        "dag.nodes.exits.consumes.artifact-sha256",
                        exit_position,
                        format!(
                            "task={task} consumed artifact={} is not produced by predecessor={prerequisite}",
                            reference.artifact_sha256
                        ),
                    ));
                }
            }
            if exact_artifact {
                consumed_edges = consumed_edges.saturating_add(1);
            } else {
                task_evidence_complete = false;
            }
        }
        for (consume_position, reference) in exit.consumes.iter().enumerate() {
            if !prerequisites.contains(reference.task) {
                task_evidence_complete = false;
                report
                    .unexpected_consumption_edges
                    .push(PromotionIssue::new(
                        "dag.nodes.exits.consumes.task",
                        consume_position,
                        format!("task={task} consumes non-prerequisite={}", reference.task),
                    ));
            }
            if reference.profile != input.target.profile {
                task_evidence_complete = false;
                report.wrong_profile_predecessors.push(PromotionIssue::new(
                    "dag.nodes.exits.consumes.profile",
                    consume_position,
                    format!(
                        "task={task} consumes predecessor={} under profile={} instead of {}",
                        reference.task, reference.profile, input.target.profile
                    ),
                ));
            }
        }
        if exit.outcome == CapabilityOutcome::EvidenceQualified && task_evidence_complete {
            verified_tasks = verified_tasks.saturating_add(1);
        }
    }
    (verified_tasks, consumed_edges, evidence_used)
}

/// Evaluate signed capability-DAG promotion evidence for a startup target.
///
/// No I/O, signature verification, artifact hashing or startup effect happens
/// here. The host must supply typed post-verification facts; this function
/// performs the exact closure and consistency comparisons that determine
/// whether a startup permit may exist.
pub fn evaluate_profile_promotion<'a>(
    input: &ProfilePromotionInput<'a>,
) -> Result<ProfilePromotionPermit<'a>, ProfilePromotionError> {
    let mut report = ProfilePromotionIncomplete::default();
    if input.schema_version != PROFILE_PROMOTION_SCHEMA_VERSION {
        report.wrong_schema_version = true;
    }
    if !valid_machine_identity(input.target.capability) {
        report.invalid_task_graph.push(PromotionIssue::new(
            "target.capability",
            0,
            format!("invalid-capability={}", input.target.capability),
        ));
    }
    if !valid_machine_identity(input.target.profile) {
        report.invalid_task_graph.push(PromotionIssue::new(
            "target.profile",
            0,
            format!("invalid-profile={}", input.target.profile),
        ));
    }
    let pin_indexes = validate_task_graph(input.task_pins, &mut report);
    let node_indexes = validate_dag(input, &pin_indexes, &mut report);
    if input.evidence_resolutions.len() > MAX_EVIDENCE_RESOLUTIONS {
        report.invalid_evidence.push(PromotionIssue::new(
            "evidence-resolutions",
            0,
            format!(
                "evidence-count={} exceeds bound",
                input.evidence_resolutions.len()
            ),
        ));
    }
    let mut resolution_indexes = BTreeMap::<EvidenceKey<'a>, usize>::new();
    for (position, resolution) in input.evidence_resolutions.iter().enumerate() {
        validate_resolution(input, &pin_indexes, resolution, position, &mut report);
        let key = (
            resolution.task,
            resolution.profile,
            resolution.kind,
            resolution.artifact_sha256,
        );
        if resolution_indexes.insert(key, position).is_some() {
            report.invalid_evidence.push(PromotionIssue::new(
                "evidence-resolutions",
                position,
                format!(
                    "duplicate-resolution task={} profile={} kind={} artifact={}",
                    resolution.task,
                    resolution.profile,
                    resolution.kind.id(),
                    resolution.artifact_sha256
                ),
            ));
        }
    }
    let closure = target_closure(&input.target, input.task_pins, &pin_indexes, &mut report);
    let (verified_tasks, consumed_edges, evidence_used) = evaluate_closure(
        input,
        input.task_pins,
        &pin_indexes,
        &node_indexes,
        &resolution_indexes,
        &closure,
        &mut report,
    );
    for (key, position) in &resolution_indexes {
        if !evidence_used.contains(key) {
            report.unexpected_evidence.push(PromotionIssue::new(
                "evidence-resolutions",
                *position,
                format!(
                    "orphan-resolution task={} profile={} kind={} artifact={}",
                    key.0,
                    key.1,
                    key.2.id(),
                    key.3
                ),
            ));
        }
    }
    if report.has_failures() {
        return Err(ProfilePromotionError::Incomplete(Box::new(report)));
    }
    Ok(ProfilePromotionPermit {
        target_capability: input.target.capability,
        target_profile: input.target.profile,
        dag_sha256: input.dag.dag_sha256,
        verified_tasks,
        evidence_artifacts: evidence_used.len(),
        consumed_edges,
    })
}

/// Verify profile promotion before invoking a startup effect.
///
/// The effect closure receives the evidence-qualified permit only after every
/// DAG, hash, predecessor, profile, polarity and consumption-edge check has
/// passed. On refusal the closure is not invoked, so no startup effect is
/// represented by this boundary.
pub fn evaluate_before_startup<'a, T>(
    input: &ProfilePromotionInput<'a>,
    startup_effect: impl FnOnce(&ProfilePromotionPermit<'a>) -> T,
) -> Result<T, ProfilePromotionError> {
    let permit = evaluate_profile_promotion(input)?;
    Ok(startup_effect(&permit))
}

#[cfg(test)]
mod tests {
    use super::*;
    // Feature: m4-server-core, Property AT-C11/AT-C21: signed capability-DAG exact closure and refusal mutants

    const PROFILE: &str = "production";
    const OTHER_PROFILE: &str = "test";
    const CAPABILITY: &str = "server-startup";
    const TASKS: [&str; 10] = [
        "90.1", "90.2", "90.3", "90.4", "90.5", "90.6", "90.7", "90.8", "90.9", "90.10",
    ];
    const ROOTS: [&str; 1] = ["90.10"];

    fn digest(byte: u8) -> &'static str {
        Box::leak(format!("{byte:02x}").repeat(32).into_boxed_str())
    }

    fn task_hash(index: usize) -> &'static str {
        digest(0x20_u8.saturating_add(index as u8))
    }

    fn artifact_hash(index: usize, kind: EvidenceKind) -> &'static str {
        let offset = match kind {
            EvidenceKind::Positive => 0_u8,
            EvidenceKind::IntendedMutant => 1_u8,
            EvidenceKind::OffProfileRefusal => 2_u8,
        };
        digest(
            0x40_u8
                .saturating_add((index as u8).saturating_mul(2))
                .saturating_add(offset),
        )
    }

    fn state_hash(index: usize) -> &'static str {
        digest(0x90_u8.saturating_add(index as u8))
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
                task_sha256: task_hash(index),
                producer: CapabilityProducer::all()[index],
                prerequisites: prerequisites(index),
            })
            .collect()
    }

    fn produced(index: usize) -> Vec<EvidenceClaim<'static>> {
        vec![
            EvidenceClaim {
                artifact_sha256: artifact_hash(index, EvidenceKind::Positive),
                kind: EvidenceKind::Positive,
            },
            EvidenceClaim {
                artifact_sha256: artifact_hash(index, EvidenceKind::IntendedMutant),
                kind: EvidenceKind::IntendedMutant,
            },
            EvidenceClaim {
                artifact_sha256: artifact_hash(index, EvidenceKind::OffProfileRefusal),
                kind: EvidenceKind::OffProfileRefusal,
            },
        ]
    }

    fn consumes(index: usize) -> Vec<EvidenceReference<'static>> {
        if index == 0 {
            Vec::new()
        } else {
            vec![EvidenceReference {
                task: TASKS[index - 1],
                profile: PROFILE,
                artifact_sha256: artifact_hash(index - 1, EvidenceKind::Positive),
            }]
        }
    }

    fn node(index: usize) -> CapabilityDagNode<'static> {
        CapabilityDagNode {
            task: TASKS[index],
            task_sha256: task_hash(index),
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
        let refusal = matches!(
            kind,
            EvidenceKind::IntendedMutant | EvidenceKind::OffProfileRefusal
        );
        let off_profile = kind == EvidenceKind::OffProfileRefusal;
        EvidenceResolution {
            task: TASKS[index],
            profile: PROFILE,
            kind,
            artifact_sha256: artifact_hash(index, kind),
            recomputed_sha256: artifact_hash(index, kind),
            bound_task_sha256: task_hash(index),
            producer: CapabilityProducer::all()[index],
            positive_cases: if refusal { 0 } else { 3 },
            refusal_detected: refusal,
            exact_error_code: refusal.then_some(if off_profile {
                "ERR_PROFILE_NOT_ENABLED"
            } else {
                "ERR_INTENDED_MUTANT_REFUSED"
            }),
            exact_error_position: refusal.then_some(17),
            state_before_sha256: refusal.then_some(state_hash(index)),
            state_after_sha256: refusal.then_some(state_hash(index)),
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
                expected_task_graph_sha256: digest(2),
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
                dag_sha256: digest(1),
                task_graph_sha256: digest(2),
                signature: CapabilityDagSignature {
                    signer_identity: "capability-dag-signer",
                    signature_sha256: digest(3),
                    signed_dag_sha256: digest(1),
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

    #[test]
    fn exact_signed_dag_promotes_evidence_but_never_production_by_completion() {
        let fixture = valid_fixture();
        let input = fixture.input();
        let permit = evaluate_profile_promotion(&input).unwrap();
        assert_eq!(permit.target_capability(), CAPABILITY);
        assert_eq!(permit.target_profile(), PROFILE);
        assert_eq!(permit.dag_sha256(), digest(1));
        assert_eq!(permit.verified_tasks(), TASKS.len());
        assert_eq!(permit.evidence_artifacts(), TASKS.len() * 3);
        assert_eq!(permit.consumed_edges(), TASKS.len() - 1);
        assert_eq!(
            permit.production_enablement(),
            ProductionEnablement::NotGrantedByTaskCompletion
        );
    }

    #[test]
    fn startup_effect_runs_only_after_exact_promotion_verification() {
        let fixture = valid_fixture();
        let input = fixture.input();
        let mut effects = Vec::new();
        let verified = evaluate_before_startup(&input, |permit| {
            effects.push("startup-effect");
            permit.verified_tasks()
        })
        .unwrap();
        assert_eq!(verified, TASKS.len());
        assert_eq!(effects, vec!["startup-effect"]);
    }

    #[test]
    fn wrong_profile_predecessor_is_refused_before_startup_effect() {
        let mut fixture = valid_fixture();
        fixture.dag.nodes[4].exits[0].profile = OTHER_PROFILE;
        let input = fixture.input();
        let mut effects = Vec::new();
        let error =
            evaluate_before_startup(&input, |_| effects.push("startup-effect")).unwrap_err();
        assert!(effects.is_empty(), "startup effect must not run");
        assert_eq!(error.code(), ERR_PROFILE_PROMOTION_INCOMPLETE);
        let report = match error {
            ProfilePromotionError::Incomplete(report) => *report,
        };
        assert!(report
            .wrong_profile_predecessors
            .iter()
            .any(|issue| issue.detail.contains("task=90.5")));

        let mut fixture = valid_fixture();
        fixture.dag.nodes[1].exits[0].consumes[0].profile = OTHER_PROFILE;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.wrong_profile_predecessors.iter().any(|issue| {
            issue.field == "dag.nodes.exits.consumes.profile"
                && issue.position == 0
                && issue.detail.contains("task=90.2")
                && issue.detail.contains("predecessor=90.1")
        }));
        assert!(report
            .missing_consumption_edges
            .iter()
            .any(|issue| issue.detail.contains("predecessor=90.1")));
    }

    #[test]
    fn missing_exit_and_missing_artifact_consumption_are_distinct_refusals() {
        let mut fixture = valid_fixture();
        fixture.dag.nodes[3].exits.clear();
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report
            .missing_predecessors
            .iter()
            .any(|issue| issue.detail.contains("task=90.4")));

        let mut fixture = valid_fixture();
        fixture.dag.nodes[6].exits[0].consumes.clear();
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert_eq!(report.missing_consumption_edges.len(), 1);
        assert_eq!(
            report.missing_consumption_edges[0].field,
            "dag.nodes.exits.consumes"
        );
        assert_eq!(report.missing_consumption_edges[0].position, 0);
        assert!(report.missing_consumption_edges[0]
            .detail
            .contains("predecessor=90.6"));
    }

    #[test]
    fn task_and_evidence_hash_mutants_fail_at_exact_positions() {
        let mut fixture = valid_fixture();
        fixture.dag.nodes[2].task_sha256 = digest(0xfe);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.task_hash_mismatches.iter().any(|issue| {
            issue.position == 2 && issue.detail.contains("signed-task-hash differs")
        }));

        let mut fixture = valid_fixture();
        fixture.resolutions[0].recomputed_sha256 = digest(0xfd);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.evidence_hash_mismatches.iter().any(|issue| {
            issue.field == "evidence-resolutions.recomputed-sha256" && issue.position == 0
        }));

        let mut fixture = valid_fixture();
        fixture.resolutions[2].bound_task_sha256 = digest(0xfc);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.evidence_hash_mismatches.iter().any(|issue| {
            issue.field == "evidence-resolutions.bound-task-sha256" && issue.position == 2
        }));

        let fixture = valid_fixture();
        let mut input = fixture.input();
        input.expected_task_graph_sha256 = digest(0xfe);
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.task_hash_mismatches.iter().any(|issue| {
            issue.field == "dag.task-graph-sha256"
                && issue.detail.contains("different canonical task graph")
        }));
    }

    #[test]
    fn task_completion_alone_is_not_an_acceptable_outcome_or_production_enablement() {
        let mut fixture = valid_fixture();
        fixture.dag.nodes[7].exits[0].outcome = CapabilityOutcome::TaskComplete;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert_eq!(report.insufficient_task_outcomes.len(), 1);
        assert_eq!(
            report.insufficient_task_outcomes[0].field,
            "dag.nodes.exits.outcome"
        );
        assert!(report.insufficient_task_outcomes[0]
            .detail
            .contains("outcome=task-complete"));
    }

    #[test]
    fn unsigned_unauthorized_draft_and_off_states_are_refused() {
        let mut fixture = valid_fixture();
        fixture.dag.signature.verified = false;
        fixture.dag.contains_unproduced = true;
        fixture.dag.contains_off_outcome = true;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert_eq!(report.signature_failures.len(), 1);
        assert!(report
            .dag_shape_failures
            .iter()
            .any(|issue| { issue.detail.contains("UNGENERATED/unproduced") }));
        assert!(report
            .dag_shape_failures
            .iter()
            .any(|issue| issue.detail.contains("off outcomes")));

        let mut fixture = valid_fixture();
        fixture.dag.signature.signer_authorized = false;
        fixture.dag.signature.signed_dag_sha256 = digest(4);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert_eq!(report.signature_failures.len(), 1);
    }

    #[test]
    fn positive_and_mutant_evidence_polarity_is_exact() {
        let mut fixture = valid_fixture();
        fixture.resolutions[0].positive_cases = 0;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.invalid_evidence.iter().any(|issue| {
            issue.field == "evidence-resolutions.positive" && issue.position == 0
        }));

        let mut fixture = valid_fixture();
        fixture.resolutions[1].exact_error_position = None;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.invalid_evidence.iter().any(|issue| {
            issue.field == "evidence-resolutions.intended-mutant" && issue.position == 1
        }));

        let mut fixture = valid_fixture();
        fixture.resolutions[1].state_after_sha256 = Some(digest(0xfb));
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.invalid_evidence.iter().any(|issue| {
            issue.field == "evidence-resolutions.intended-mutant" && issue.position == 1
        }));
    }

    #[test]
    fn missing_orphan_and_non_prerequisite_evidence_cannot_complete_the_dag() {
        let mut fixture = valid_fixture();
        fixture.resolutions.remove(0);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report
            .missing_evidence
            .iter()
            .any(|issue| issue.detail.contains("task=90.1")));
        let mut fixture = valid_fixture();
        fixture.resolutions.push(EvidenceResolution {
            profile: OTHER_PROFILE,
            artifact_sha256: digest(0xee),
            recomputed_sha256: digest(0xee),
            ..resolution(0, EvidenceKind::Positive)
        });
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.unexpected_evidence.iter().any(|issue| {
            issue.field == "evidence-resolutions" && issue.detail.contains("orphan-resolution")
        }));

        let mut fixture = valid_fixture();
        fixture.dag.nodes[1].exits[0]
            .consumes
            .push(EvidenceReference {
                task: TASKS[5],
                profile: PROFILE,
                artifact_sha256: artifact_hash(5, EvidenceKind::Positive),
            });
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report
            .unexpected_consumption_edges
            .iter()
            .any(|issue| issue.detail.contains("non-prerequisite=90.6")));
    }

    #[test]
    fn cyclic_or_incomplete_task_graph_and_missing_producer_fail_closed() {
        let mut fixture = valid_fixture();
        fixture.pins.remove(4);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report
            .producer_gaps
            .iter()
            .any(|issue| issue.detail.contains("identity-recovery-lifecycle")));
        assert!(report
            .invalid_task_graph
            .iter()
            .any(|issue| issue.detail.contains("missing-prerequisite-pin=90.5")));

        let mut fixture = valid_fixture();
        fixture.pins[0].prerequisites = Box::leak(vec![TASKS[1]].into_boxed_slice());
        fixture.dag.nodes[0].prerequisites = fixture.pins[0].prerequisites;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report
            .invalid_task_graph
            .iter()
            .any(|issue| issue.detail.contains("cyclic")));
    }

    #[test]
    fn off_profile_refusal_evidence_is_required_and_exact() {
        let mut fixture = valid_fixture();
        fixture.dag.nodes[0].exits[0]
            .produced
            .retain(|claim| claim.kind != EvidenceKind::OffProfileRefusal);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report
            .missing_off_profile_refusals
            .iter()
            .any(|issue| issue.detail.contains("task=90.1")));

        let mut fixture = valid_fixture();
        fixture.resolutions[2].attempted_profile = Some(PROFILE);
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.invalid_evidence.iter().any(|issue| {
            issue.field == "evidence-resolutions.off-profile-refusal" && issue.position == 2
        }));
    }

    #[test]
    fn off_outcomes_in_signed_dag_fail_even_when_the_summary_flag_is_omitted() {
        let mut fixture = valid_fixture();
        fixture.dag.nodes[1].exits[0].outcome = CapabilityOutcome::Off;
        fixture.dag.contains_off_outcome = false;
        let input = fixture.input();
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.dag_shape_failures.iter().any(|issue| {
            issue.field == "dag.nodes.exits.outcome"
                && issue.detail.contains("still has an off outcome")
        }));
        assert!(report
            .insufficient_task_outcomes
            .iter()
            .any(|issue| issue.detail.contains("outcome=off")));
    }

    #[test]
    fn wrong_schema_versions_are_refused() {
        let mut fixture = valid_fixture();
        fixture.dag.schema_version = "m4-signed-capability-dag/v0";
        let mut input = fixture.input();
        input.schema_version = "m4-profile-promotion/v0";
        let report = failure_report(evaluate_profile_promotion(&input));
        assert!(report.wrong_schema_version);
    }
}
