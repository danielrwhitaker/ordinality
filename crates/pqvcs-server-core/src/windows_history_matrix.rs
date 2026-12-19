//! Real-process history-matrix evidence verifier for Requirement 14.6 (task 6.14).
//!
//! Host adapters supply exact canonical task-6.1 history bytes produced by real
//! client-facing processes on a real filesystem. This sans-I/O verifier decodes those
//! bytes, recomputes the task-6.2 M-LAND sequential authority/CAS check, compares the
//! outcome with the intended case, and validates the archived seed, implementation
//! versions, exact platform lane, fixture digest and bounded witness. Linux rows prove
//! fixture parity only; neither Linux rows nor Linux dm-flakey evidence substitute for
//! honestly labeled Windows process evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest as aws_digest;

use crate::encoding::{push_len_prefixed_saturating, push_u64};
use crate::envelope_v2::NativeHash;
use crate::history_checker::{
    check_real_process_record, HistoryCheckOutcome, HistoryContradictionKind,
    HistoryInconclusiveDimension,
};
use crate::real_os_fault_runner::RealOsWriteStage;
use crate::real_process_recorder::{
    decode_real_process_history, OperationClass, PostRecoveryReadKind, RealProcessCompletion,
    RealProcessEventKind, RealProcessHistory, RealProcessRequestId, RealProcessWitness,
    ResponseOutcomeClass,
};
use crate::rec_codec::{HashAlg, TypedId};
use crate::request_index::RequestToken;

/// Stable schema label for verified matrix reports.
pub const WINDOWS_HISTORY_MATRIX_SCHEMA: &str = "pqvcs/windows-real-process-history-matrix/v1";
/// Required recorder profile label for matrix rows.
pub const WINDOWS_MATRIX_PROFILE: &[u8] = b"AT-C12/AT-09-windows-real-process-history-matrix";
/// Required deterministic run seed. The same bytes are the exact Linux fixture seed.
pub const WINDOWS_MATRIX_RUN_SEED: &[u8] = b"m4-6.14-linux-fixture-seed-v1";
/// Required authority implementation version label.
pub const WINDOWS_MATRIX_SERVER_VERSION: &[u8] = b"pqvcs-matrix-authority-v1";
/// Required client implementation version label.
pub const WINDOWS_MATRIX_CLIENT_VERSION: &[u8] = b"pqvcs-matrix-client-v1";
/// Required recorder implementation version label.
pub const WINDOWS_MATRIX_RECORDER_VERSION: &[u8] = b"real-process-recorder-v1";
/// Number of closed matrix cases.
pub const WINDOWS_MATRIX_CASE_COUNT: usize = 9;

fn sha384(bytes: &[u8]) -> Vec<u8> {
    aws_digest::digest(&aws_digest::SHA384, bytes)
        .as_ref()
        .to_vec()
}

fn sha512(bytes: &[u8]) -> Vec<u8> {
    aws_digest::digest(&aws_digest::SHA512, bytes)
        .as_ref()
        .to_vec()
}

fn native_typed_id(native: NativeHash, bytes: &[u8]) -> TypedId {
    match native {
        NativeHash::Sha384 => TypedId {
            alg: HashAlg::Sha384,
            digest: sha384(bytes),
        },
        NativeHash::Sha512 => TypedId {
            alg: HashAlg::Sha512,
            digest: sha512(bytes),
        },
    }
}

/// Host lane that produced one matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatrixHostPlatform {
    /// Linux real-process execution. This is fixture-parity evidence, never Windows substitution.
    Linux,
    /// Windows real-process execution.
    Windows,
}

impl MatrixHostPlatform {
    /// Stable machine-readable host label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }

    /// Parses a stable machine-readable host label.
    pub fn parse(label: &str) -> Option<Self> {
        match label {
            "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }
}

/// Closed Requirement 14.6 matrix case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowsHistoryMatrixCase {
    /// Strict and stale conditional-head landing submissions.
    ConditionalHeads,
    /// Identity, key and policy authority updates.
    IdentityKeyPolicyUpdates,
    /// Same idempotency key and same payload retry returning the same effect.
    DuplicateIdempotencyRetry,
    /// Intended mutant: one idempotency key with conflicting payloads committed twice.
    ConflictingIdempotencyKey,
    /// Hold mutations and post-recovery hold observation.
    HoldTransitions,
    /// A mutating invocation remains unresolved while recovered state stays consistent.
    UnresolvedInvocations,
    /// Real process restart/fault at a durable write boundary, then post-recovery reads.
    RestartFault,
    /// Complete post-recovery read family: status, head, policy, identity, hold and final state.
    PostRecoveryReads,
    /// A deliberately bounded capture seals `INCONCLUSIVE`, never a pass.
    BoundedWitness,
}

impl WindowsHistoryMatrixCase {
    /// Every required case in canonical fixture order.
    pub const fn all() -> [Self; WINDOWS_MATRIX_CASE_COUNT] {
        [
            Self::ConditionalHeads,
            Self::IdentityKeyPolicyUpdates,
            Self::DuplicateIdempotencyRetry,
            Self::ConflictingIdempotencyKey,
            Self::HoldTransitions,
            Self::UnresolvedInvocations,
            Self::RestartFault,
            Self::PostRecoveryReads,
            Self::BoundedWitness,
        ]
    }

    /// Stable machine-readable case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConditionalHeads => "conditional-heads",
            Self::IdentityKeyPolicyUpdates => "identity-key-policy-updates",
            Self::DuplicateIdempotencyRetry => "duplicate-idempotency-retry",
            Self::ConflictingIdempotencyKey => "conflicting-idempotency-key",
            Self::HoldTransitions => "hold-transitions",
            Self::UnresolvedInvocations => "unresolved-invocations",
            Self::RestartFault => "restart-fault",
            Self::PostRecoveryReads => "post-recovery-reads",
            Self::BoundedWitness => "bounded-witness",
        }
    }

    /// Parses a stable machine-readable case identifier.
    pub fn parse(label: &str) -> Option<Self> {
        Self::all().into_iter().find(|case| case.as_str() == label)
    }

    /// One-based canonical fixture ordinal.
    pub const fn ordinal(self) -> u8 {
        match self {
            Self::ConditionalHeads => 1,
            Self::IdentityKeyPolicyUpdates => 2,
            Self::DuplicateIdempotencyRetry => 3,
            Self::ConflictingIdempotencyKey => 4,
            Self::HoldTransitions => 5,
            Self::UnresolvedInvocations => 6,
            Self::RestartFault => 7,
            Self::PostRecoveryReads => 8,
            Self::BoundedWitness => 9,
        }
    }
}

/// Deterministic sixteen-byte run identifier for one fixture case.
pub const fn windows_matrix_run_id(case: WindowsHistoryMatrixCase) -> [u8; 16] {
    [
        b'M',
        b'4',
        b'-',
        b'6',
        b'.',
        b'1',
        b'4',
        b'-',
        b'w',
        b'i',
        b'n',
        b'-',
        b'h',
        b'i',
        b's',
        case.ordinal(),
    ]
}

/// Canonical platform-neutral fixture manifest bytes.
///
/// These bytes are the exact Linux fixture definition. A Windows adapter executes them
/// unchanged; only the honestly labeled host platform in recorder metadata may differ.
pub fn windows_matrix_fixture_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    push_len_prefixed_saturating(&mut out, b"pqvcs-m4-6.14-history-matrix-fixture/v1");
    push_len_prefixed_saturating(&mut out, WINDOWS_MATRIX_RUN_SEED);
    push_len_prefixed_saturating(&mut out, WINDOWS_MATRIX_SERVER_VERSION);
    push_len_prefixed_saturating(&mut out, WINDOWS_MATRIX_CLIENT_VERSION);
    push_len_prefixed_saturating(&mut out, WINDOWS_MATRIX_RECORDER_VERSION);
    push_len_prefixed_saturating(
        &mut out,
        crate::history_checker::HISTORY_CHECKER_SCHEMA.as_bytes(),
    );
    for case in WindowsHistoryMatrixCase::all() {
        push_u64(&mut out, u64::from(case.ordinal()));
        push_len_prefixed_saturating(&mut out, case.as_str().as_bytes());
        push_len_prefixed_saturating(&mut out, windows_matrix_run_id(case).as_slice());
    }
    out
}

/// SHA-384 typed digest of the exact Linux fixture manifest.
pub fn windows_matrix_fixture_digest() -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: sha384(&windows_matrix_fixture_bytes()),
    }
}

/// Required checker outcome shape for one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsMatrixExpectedOutcome {
    /// A legal serialization. `pending_unknowns` requires at least one bounded pending unknown.
    Legal {
        /// Whether pending unknown mutations must be present.
        pending_unknowns: bool,
    },
    /// A minimal contradiction of one exact kind.
    Contradiction(HistoryContradictionKind),
    /// An exact inconclusive dimension.
    Inconclusive(HistoryInconclusiveDimension),
}

/// Required outcome for one matrix case.
pub const fn windows_matrix_expected_outcome(
    case: WindowsHistoryMatrixCase,
) -> WindowsMatrixExpectedOutcome {
    match case {
        WindowsHistoryMatrixCase::ConflictingIdempotencyKey => {
            WindowsMatrixExpectedOutcome::Contradiction(HistoryContradictionKind::TwinCommit)
        }
        WindowsHistoryMatrixCase::BoundedWitness => WindowsMatrixExpectedOutcome::Inconclusive(
            HistoryInconclusiveDimension::CaptureIncomplete,
        ),
        WindowsHistoryMatrixCase::UnresolvedInvocations
        | WindowsHistoryMatrixCase::RestartFault => WindowsMatrixExpectedOutcome::Legal {
            pending_unknowns: true,
        },
        WindowsHistoryMatrixCase::ConditionalHeads
        | WindowsHistoryMatrixCase::IdentityKeyPolicyUpdates
        | WindowsHistoryMatrixCase::DuplicateIdempotencyRetry
        | WindowsHistoryMatrixCase::HoldTransitions
        | WindowsHistoryMatrixCase::PostRecoveryReads => WindowsMatrixExpectedOutcome::Legal {
            pending_unknowns: false,
        },
    }
}

/// Host-adapter facts needed to distinguish real evidence from an in-process fabrication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsMatrixAdapterFacts {
    /// The history was written through a real operating-system process boundary.
    pub real_process: bool,
    /// The canonical object was stored through a real filesystem adapter.
    pub real_filesystem: bool,
    /// Number of spawned client-facing helper processes used by this row.
    pub client_facing_processes: u64,
    /// Whether the row crossed an independent process restart boundary.
    pub independent_restart: bool,
    /// Instrumented durable fault stage for restart/fault rows.
    pub fault_stage: Option<RealOsWriteStage>,
}

/// Canonical evidence for one matrix case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsHistoryCaseEvidence {
    /// Closed matrix case identity.
    pub case: WindowsHistoryMatrixCase,
    /// Host lane honestly recorded by the runner.
    pub platform: MatrixHostPlatform,
    /// Exact sealed canonical task-6.1 history bytes read back from storage.
    pub canonical_history: Vec<u8>,
    /// Frozen bounded witness returned when the recorder sealed the history.
    pub witness: RealProcessWitness,
    /// Real-process/real-filesystem adapter facts.
    pub adapter: WindowsMatrixAdapterFacts,
}

/// Complete matrix input. `linux_fixture_digest` must equal [`windows_matrix_fixture_digest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsHistoryMatrixInput {
    /// Digest of the exact platform-neutral Linux fixture manifest.
    pub linux_fixture_digest: TypedId,
    /// One row for every closed case.
    pub rows: Vec<WindowsHistoryCaseEvidence>,
}

/// Per-case archived verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsHistoryCaseReport {
    /// Matrix case.
    pub case: WindowsHistoryMatrixCase,
    /// Host lane.
    pub platform: MatrixHostPlatform,
    /// Checker outcome recomputed from exact canonical bytes.
    pub outcome: HistoryCheckOutcome,
    /// Validated bounded witness.
    pub witness: RealProcessWitness,
    /// Native digest of exact canonical history bytes.
    pub history_digest: TypedId,
    /// Number of canonical events.
    pub events_checked: usize,
}

/// Verified matrix report suitable for archival by the host adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsHistoryMatrixReport {
    /// Stable schema label.
    pub schema: &'static str,
    /// Uniform host lane for this execution.
    pub platform: MatrixHostPlatform,
    /// Exact Linux fixture digest shared by every row.
    pub linux_fixture_digest: TypedId,
    /// Required run seed.
    pub run_seed: Vec<u8>,
    /// Required authority implementation version.
    pub server_version: Vec<u8>,
    /// Required client implementation version.
    pub client_version: Vec<u8>,
    /// Required recorder implementation version.
    pub recorder_version: Vec<u8>,
    /// Per-case rows in canonical fixture order.
    pub cases: Vec<WindowsHistoryCaseReport>,
    /// Number of legal rows.
    pub legal_rows: usize,
    /// Number of minimal-contradiction rows.
    pub contradiction_rows: usize,
    /// Number of inconclusive rows.
    pub inconclusive_rows: usize,
}

/// Exact matrix refusal family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowsHistoryMatrixErrorKind {
    /// Input is malformed, undecodable or internally inconsistent.
    MalformedInput,
    /// A required case is absent.
    MissingCase,
    /// A case appears more than once.
    DuplicateCase,
    /// The exact Linux fixture digest or fixture-pinned metadata differs.
    FixtureMismatch,
    /// Run seed or implementation version pins differ.
    VersionMismatch,
    /// Evidence host lane disagrees with the platform inside canonical bytes or rows are mixed.
    PlatformMismatch,
    /// Real-process/real-filesystem adapter facts are absent or insufficient.
    AdapterEvidenceMissing,
    /// Checker outcome differs from the intended case outcome.
    OutcomeMismatch,
    /// Required operation family, fault boundary, restart, read or pending unknown is absent.
    MissingRequiredBehavior,
    /// Archived witness does not match exact canonical bytes.
    WitnessMismatch,
    /// The checker rejected malformed canonical input.
    CheckerInputFailure,
}

/// Exact matrix refusal with stable field and row position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsHistoryMatrixError {
    /// Failure family.
    pub kind: WindowsHistoryMatrixErrorKind,
    /// Responsible field.
    pub field: &'static str,
    /// Row position or case ordinal, depending on `field`.
    pub position: usize,
}

impl WindowsHistoryMatrixError {
    const fn new(
        kind: WindowsHistoryMatrixErrorKind,
        field: &'static str,
        position: usize,
    ) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        match self.kind {
            WindowsHistoryMatrixErrorKind::MalformedInput => {
                "windows-history-matrix/malformed-input"
            }
            WindowsHistoryMatrixErrorKind::MissingCase => "windows-history-matrix/missing-case",
            WindowsHistoryMatrixErrorKind::DuplicateCase => "windows-history-matrix/duplicate-case",
            WindowsHistoryMatrixErrorKind::FixtureMismatch => {
                "windows-history-matrix/fixture-mismatch"
            }
            WindowsHistoryMatrixErrorKind::VersionMismatch => {
                "windows-history-matrix/version-mismatch"
            }
            WindowsHistoryMatrixErrorKind::PlatformMismatch => {
                "windows-history-matrix/platform-mismatch"
            }
            WindowsHistoryMatrixErrorKind::AdapterEvidenceMissing => {
                "windows-history-matrix/adapter-evidence-missing"
            }
            WindowsHistoryMatrixErrorKind::OutcomeMismatch => {
                "windows-history-matrix/outcome-mismatch"
            }
            WindowsHistoryMatrixErrorKind::MissingRequiredBehavior => {
                "windows-history-matrix/missing-required-behavior"
            }
            WindowsHistoryMatrixErrorKind::WitnessMismatch => {
                "windows-history-matrix/witness-mismatch"
            }
            WindowsHistoryMatrixErrorKind::CheckerInputFailure => {
                "windows-history-matrix/checker-input-failure"
            }
        }
    }
}

impl fmt::Display for WindowsHistoryMatrixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {} position {}",
            self.code(),
            self.field,
            self.position
        )
    }
}

impl Error for WindowsHistoryMatrixError {}

fn matrix_error(
    kind: WindowsHistoryMatrixErrorKind,
    field: &'static str,
    position: usize,
) -> WindowsHistoryMatrixError {
    WindowsHistoryMatrixError::new(kind, field, position)
}

fn platform_matches(encoded: &[u8], host: MatrixHostPlatform) -> bool {
    let prefix = host.as_str().as_bytes();
    encoded.len() > prefix.len()
        && encoded.starts_with(prefix)
        && encoded.get(prefix.len()) == Some(&b'-')
}

fn validate_adapter(
    case: WindowsHistoryMatrixCase,
    facts: WindowsMatrixAdapterFacts,
    position: usize,
) -> Result<(), WindowsHistoryMatrixError> {
    if !facts.real_process || !facts.real_filesystem || facts.client_facing_processes == 0 {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::AdapterEvidenceMissing,
            "adapter.real_process",
            position,
        ));
    }
    if case == WindowsHistoryMatrixCase::RestartFault
        && (!facts.independent_restart
            || facts.client_facing_processes < 2
            || facts.fault_stage.is_none())
    {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::AdapterEvidenceMissing,
            "adapter.restart_fault",
            position,
        ));
    }
    Ok(())
}

#[derive(Default)]
struct WitnessFacts {
    invocations: u64,
    responses: u64,
    restarts: u64,
    reads: u64,
    unresolved: Vec<RealProcessRequestId>,
    pins: BTreeSet<TypedId>,
}

fn witness_facts(record: &RealProcessHistory) -> WitnessFacts {
    let mut facts = WitnessFacts::default();
    let mut states = BTreeMap::<RealProcessRequestId, bool>::new();
    for event in &record.events {
        match &event.kind {
            RealProcessEventKind::Invocation {
                request_id,
                client_pin,
                ..
            } => {
                facts.invocations = facts.invocations.saturating_add(1);
                states.insert(*request_id, false);
                if let Some(pin) = client_pin {
                    facts.pins.insert(pin.pin_digest.clone());
                }
            }
            RealProcessEventKind::Response {
                request_id,
                client_pin,
                ..
            } => {
                facts.responses = facts.responses.saturating_add(1);
                states.insert(*request_id, true);
                if let Some(pin) = client_pin {
                    facts.pins.insert(pin.pin_digest.clone());
                }
            }
            RealProcessEventKind::Restart { .. } => {
                facts.restarts = facts.restarts.saturating_add(1);
            }
            RealProcessEventKind::PostRecoveryRead {
                request_id,
                client_pin,
                ..
            } => {
                facts.reads = facts.reads.saturating_add(1);
                states.insert(*request_id, true);
                if let Some(pin) = client_pin {
                    facts.pins.insert(pin.pin_digest.clone());
                }
            }
        }
    }
    facts.unresolved = states
        .iter()
        .filter_map(|(request, responded)| if *responded { None } else { Some(*request) })
        .collect();
    facts
}

fn validate_witness(
    record: &RealProcessHistory,
    bytes: &[u8],
    witness: &RealProcessWitness,
    position: usize,
) -> Result<TypedId, WindowsHistoryMatrixError> {
    let facts = witness_facts(record);
    let pins = facts.pins.into_iter().collect::<Vec<_>>();
    let digest = native_typed_id(record.metadata.native_hash, bytes);
    let valid = witness.run_id == record.metadata.run_id
        && Some(witness.completion) == record.completion
        && witness.event_count == u64::try_from(record.events.len()).unwrap_or(u64::MAX)
        && witness.invocation_count == facts.invocations
        && witness.response_count == facts.responses
        && witness.restart_count == facts.restarts
        && witness.post_recovery_read_count == facts.reads
        && witness.unresolved_requests == facts.unresolved
        && witness.client_pin_digests == pins
        && witness.history_digest == digest
        && witness.history_bytes == bytes.len();
    if !valid {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::WitnessMismatch,
            "witness",
            position,
        ));
    }
    Ok(digest)
}

fn invocation_rows(
    record: &RealProcessHistory,
) -> Vec<(&crate::real_process_recorder::InvocationOperation, TypedId)> {
    record
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            RealProcessEventKind::Invocation {
                operation,
                request_digest,
                ..
            } => Some((operation, request_digest.clone())),
            _ => None,
        })
        .collect()
}

fn post_recovery_kinds(record: &RealProcessHistory) -> BTreeSet<PostRecoveryReadKind> {
    record
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            RealProcessEventKind::PostRecoveryRead { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect()
}

#[derive(Clone)]
struct InvocationFact {
    class: OperationClass,
    token: Option<RequestToken>,
    payload: TypedId,
    conditional: bool,
}

#[derive(Default)]
struct EventFacts {
    invocations: BTreeMap<RealProcessRequestId, InvocationFact>,
    successful_classes: BTreeSet<OperationClass>,
    accepted_token_payloads: BTreeMap<RequestToken, Vec<TypedId>>,
    conditional_conflict: bool,
}

fn event_facts(record: &RealProcessHistory) -> EventFacts {
    let mut facts = EventFacts::default();
    for event in &record.events {
        match &event.kind {
            RealProcessEventKind::Invocation {
                request_id,
                operation,
                request_digest,
                ..
            } => {
                facts.invocations.insert(
                    *request_id,
                    InvocationFact {
                        class: operation.class,
                        token: operation.idempotency,
                        payload: request_digest.clone(),
                        conditional: operation.conditional_head.is_some(),
                    },
                );
            }
            RealProcessEventKind::Response {
                request_id,
                outcome,
                ..
            } => {
                let Some(fact) = facts.invocations.get(request_id).cloned() else {
                    continue;
                };
                if outcome.class == ResponseOutcomeClass::Accepted {
                    facts.successful_classes.insert(fact.class);
                    if let Some(token) = fact.token {
                        facts
                            .accepted_token_payloads
                            .entry(token)
                            .or_default()
                            .push(fact.payload);
                    }
                } else if outcome.class == ResponseOutcomeClass::Conflict
                    && fact.class == OperationClass::LandSubmit
                    && fact.conditional
                {
                    facts.conditional_conflict = true;
                }
            }
            RealProcessEventKind::Restart { .. }
            | RealProcessEventKind::PostRecoveryRead { .. } => {}
        }
    }
    facts
}

fn validate_case_shape(
    case: WindowsHistoryMatrixCase,
    record: &RealProcessHistory,
    witness: &RealProcessWitness,
    position: usize,
) -> Result<(), WindowsHistoryMatrixError> {
    let invocations = invocation_rows(record);
    let mut conditional_lands = 0usize;
    for (operation, _) in &invocations {
        if operation.class == OperationClass::LandSubmit && operation.conditional_head.is_some() {
            conditional_lands = conditional_lands.saturating_add(1);
        }
    }
    let post_read_kinds = post_recovery_kinds(record);
    let restarts = record
        .events
        .iter()
        .filter(|event| {
            matches!(
                event.kind,
                RealProcessEventKind::Restart {
                    cause: crate::real_process_recorder::RestartCause::ProcessKill
                        | crate::real_process_recorder::RestartCause::FaultInjected,
                    ..
                }
            )
        })
        .count();
    let facts = event_facts(record);
    let duplicate_retry = facts.accepted_token_payloads.values().any(|payloads| {
        payloads.len() > 1
            && payloads
                .first()
                .is_some_and(|first| payloads.iter().all(|payload| payload == first))
    });
    let conflicting_payloads = facts.accepted_token_payloads.values().any(|payloads| {
        let unique = payloads.iter().collect::<BTreeSet<_>>();
        unique.len() > 1
    });
    let required_post_reads = [
        PostRecoveryReadKind::Status,
        PostRecoveryReadKind::Head,
        PostRecoveryReadKind::Policy,
        PostRecoveryReadKind::Identity,
        PostRecoveryReadKind::Hold,
        PostRecoveryReadKind::FinalState,
    ];
    let ok = match case {
        WindowsHistoryMatrixCase::ConditionalHeads => {
            conditional_lands >= 3 && facts.conditional_conflict
        }
        WindowsHistoryMatrixCase::IdentityKeyPolicyUpdates => {
            facts
                .successful_classes
                .contains(&OperationClass::IdentityUpdate)
                && facts
                    .successful_classes
                    .contains(&OperationClass::KeyUpdate)
                && facts
                    .successful_classes
                    .contains(&OperationClass::PolicyUpdate)
        }
        WindowsHistoryMatrixCase::DuplicateIdempotencyRetry => duplicate_retry,
        WindowsHistoryMatrixCase::ConflictingIdempotencyKey => conflicting_payloads,
        WindowsHistoryMatrixCase::HoldTransitions => {
            facts
                .successful_classes
                .contains(&OperationClass::HoldTransition)
                && post_read_kinds.contains(&PostRecoveryReadKind::Hold)
        }
        WindowsHistoryMatrixCase::UnresolvedInvocations => !witness.unresolved_requests.is_empty(),
        WindowsHistoryMatrixCase::RestartFault => {
            restarts > 0
                && !witness.unresolved_requests.is_empty()
                && post_read_kinds.contains(&PostRecoveryReadKind::FinalState)
        }
        WindowsHistoryMatrixCase::PostRecoveryReads => required_post_reads
            .iter()
            .all(|kind| post_read_kinds.contains(kind)),
        WindowsHistoryMatrixCase::BoundedWitness => matches!(
            record.completion,
            Some(RealProcessCompletion::InconclusiveAtBound(_))
        ),
    };
    if !ok {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::MissingRequiredBehavior,
            "canonical_history.events",
            position,
        ));
    }
    Ok(())
}

fn validate_outcome(
    case: WindowsHistoryMatrixCase,
    record: &RealProcessHistory,
    position: usize,
) -> Result<HistoryCheckOutcome, WindowsHistoryMatrixError> {
    let outcome = check_real_process_record(
        record,
        crate::history_checker::HistoryCheckerLimits::interface_default(),
    )
    .map_err(|_| {
        matrix_error(
            WindowsHistoryMatrixErrorKind::CheckerInputFailure,
            "canonical_history.events",
            position,
        )
    })?;
    let expected = windows_matrix_expected_outcome(case);
    let valid = match (expected, &outcome) {
        (
            WindowsMatrixExpectedOutcome::Legal { pending_unknowns },
            HistoryCheckOutcome::Legal(report),
        ) => {
            let any_pending = report
                .domains
                .iter()
                .any(|domain| !domain.pending_unknowns.is_empty());
            any_pending == pending_unknowns
        }
        (
            WindowsMatrixExpectedOutcome::Contradiction(kind),
            HistoryCheckOutcome::Contradiction(contradiction),
        ) => contradiction.kind == kind && contradiction.operations.len() == 2,
        (
            WindowsMatrixExpectedOutcome::Inconclusive(dimension),
            HistoryCheckOutcome::Inconclusive(inconclusive),
        ) => inconclusive.dimension == dimension,
        _ => false,
    };
    if !valid {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::OutcomeMismatch,
            "history_outcome",
            position,
        ));
    }
    Ok(outcome)
}

fn validate_metadata(
    row: &WindowsHistoryCaseEvidence,
    record: &RealProcessHistory,
    position: usize,
) -> Result<(), WindowsHistoryMatrixError> {
    let metadata = &record.metadata;
    if metadata.profile != WINDOWS_MATRIX_PROFILE
        || metadata.fixture_digest != windows_matrix_fixture_digest()
        || metadata.native_hash != NativeHash::Sha384
        || metadata.run_id != windows_matrix_run_id(row.case)
    {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::FixtureMismatch,
            "metadata.fixture",
            position,
        ));
    }
    if metadata.run_seed != WINDOWS_MATRIX_RUN_SEED {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::VersionMismatch,
            "metadata.run_seed",
            position,
        ));
    }
    if metadata.server_version != WINDOWS_MATRIX_SERVER_VERSION
        || metadata.client_version != WINDOWS_MATRIX_CLIENT_VERSION
        || metadata.recorder_version != WINDOWS_MATRIX_RECORDER_VERSION
    {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::VersionMismatch,
            "metadata.versions",
            position,
        ));
    }
    if !platform_matches(&metadata.platform, row.platform) {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::PlatformMismatch,
            "metadata.platform",
            position,
        ));
    }
    Ok(())
}

/// Verifies a complete real-process history matrix.
///
/// The checker outcome is never trusted from the adapter. It is recomputed here from
/// canonical bytes after the task-6.1 record decoder has revalidated digest, sequence,
/// binding and completion structure.
pub fn verify_windows_history_matrix(
    input: &WindowsHistoryMatrixInput,
) -> Result<WindowsHistoryMatrixReport, WindowsHistoryMatrixError> {
    if input.linux_fixture_digest != windows_matrix_fixture_digest() {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::FixtureMismatch,
            "linux_fixture_digest",
            0,
        ));
    }
    if input.rows.len() != WINDOWS_MATRIX_CASE_COUNT {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::MissingCase,
            "rows",
            input.rows.len(),
        ));
    }
    let mut seen = BTreeSet::new();
    for (position, row) in input.rows.iter().enumerate() {
        if !seen.insert(row.case) {
            return Err(matrix_error(
                WindowsHistoryMatrixErrorKind::DuplicateCase,
                "rows.case",
                position,
            ));
        }
    }
    for case in WindowsHistoryMatrixCase::all() {
        if !seen.contains(&case) {
            return Err(matrix_error(
                WindowsHistoryMatrixErrorKind::MissingCase,
                "rows.case",
                usize::from(case.ordinal()),
            ));
        }
    }
    let Some(first_row) = input.rows.first() else {
        return Err(matrix_error(
            WindowsHistoryMatrixErrorKind::MissingCase,
            "rows",
            0,
        ));
    };
    let platform = first_row.platform;
    let mut reports = Vec::with_capacity(input.rows.len());
    for (position, row) in input.rows.iter().enumerate() {
        if row.platform != platform {
            return Err(matrix_error(
                WindowsHistoryMatrixErrorKind::PlatformMismatch,
                "rows.platform",
                position,
            ));
        }
        validate_adapter(row.case, row.adapter, position)?;
        let record = decode_real_process_history(&row.canonical_history).map_err(|_| {
            matrix_error(
                WindowsHistoryMatrixErrorKind::MalformedInput,
                "canonical_history",
                position,
            )
        })?;
        validate_metadata(row, &record, position)?;
        let history_digest =
            validate_witness(&record, &row.canonical_history, &row.witness, position)?;
        validate_case_shape(row.case, &record, &row.witness, position)?;
        let outcome = validate_outcome(row.case, &record, position)?;
        reports.push((row.case, row, outcome, history_digest, record.events.len()));
    }
    reports.sort_by_key(|(case, _, _, _, _)| case.ordinal());
    let mut legal_rows = 0usize;
    let mut contradiction_rows = 0usize;
    let mut inconclusive_rows = 0usize;
    let mut cases = Vec::with_capacity(reports.len());
    for (case, row, outcome, history_digest, events_checked) in reports {
        match outcome {
            HistoryCheckOutcome::Legal(_) => legal_rows = legal_rows.saturating_add(1),
            HistoryCheckOutcome::Contradiction(_) => {
                contradiction_rows = contradiction_rows.saturating_add(1)
            }
            HistoryCheckOutcome::Inconclusive(_) => {
                inconclusive_rows = inconclusive_rows.saturating_add(1)
            }
        }
        cases.push(WindowsHistoryCaseReport {
            case,
            platform: row.platform,
            outcome,
            witness: row.witness.clone(),
            history_digest,
            events_checked,
        });
    }
    Ok(WindowsHistoryMatrixReport {
        schema: WINDOWS_HISTORY_MATRIX_SCHEMA,
        platform,
        linux_fixture_digest: input.linux_fixture_digest.clone(),
        run_seed: WINDOWS_MATRIX_RUN_SEED.to_vec(),
        server_version: WINDOWS_MATRIX_SERVER_VERSION.to_vec(),
        client_version: WINDOWS_MATRIX_CLIENT_VERSION.to_vec(),
        recorder_version: WINDOWS_MATRIX_RECORDER_VERSION.to_vec(),
        cases,
        legal_rows,
        contradiction_rows,
        inconclusive_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_manifest_is_deterministic_and_closed() {
        assert_eq!(
            windows_matrix_fixture_bytes(),
            windows_matrix_fixture_bytes()
        );
        assert_eq!(
            windows_matrix_fixture_digest().digest.len(),
            HashAlg::Sha384.width()
        );
        let cases = WindowsHistoryMatrixCase::all();
        assert_eq!(cases.len(), WINDOWS_MATRIX_CASE_COUNT);
        for case in cases {
            assert_eq!(WindowsHistoryMatrixCase::parse(case.as_str()), Some(case));
        }
    }

    #[test]
    fn platform_labels_require_os_prefix() {
        assert!(platform_matches(
            b"windows-x86_64",
            MatrixHostPlatform::Windows
        ));
        assert!(platform_matches(b"linux-x86_64", MatrixHostPlatform::Linux));
        assert!(!platform_matches(
            b"linux-x86_64",
            MatrixHostPlatform::Windows
        ));
        assert!(!platform_matches(b"windows", MatrixHostPlatform::Windows));
    }
}
