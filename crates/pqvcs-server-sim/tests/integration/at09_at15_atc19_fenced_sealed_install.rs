use std::cell::RefCell;
use std::collections::BTreeMap;

use aws_lc_rs::digest;
use pqvcs_server_admission::group_install::{
    GroupInstallError, GroupInstallInput, GroupInstallOutcome, GroupInstallReport,
};
use pqvcs_server_admission::sealed_install::{
    install_fenced_sealed, GroupInstallLane, LandSealInput, QuotaCommitLane, SealedInstallError,
    SealedInstallInput, SealedInstallKind, SealedInstallLanes, StopFenceLane, UsageCommitLane,
};
use pqvcs_server_error::error::SignFailure;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::id::SignRequestId;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::rec_codec::{Ctx, SignedHeader as RecSignedHeader, TypedId};
use pqvcs_server_foundation::storage::{FenceToken, PublishReceipt, StorageObjectMetadata};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_foundation::wire::{SignedHeader, ALG_COMPOSITE_RFC};
use pqvcs_server_governance::closed_run_admission::ClosedRunAdmission;
use pqvcs_server_governance::closed_run_admission::{
    ClosedRunAdmissionInput, ClosedRunAgentFacts, ClosedRunConsumptionKey,
    ClosedRunConsumptionRecord, RunAttemptDisposition, RunTerminalScope,
};
use pqvcs_server_governance::preseal::{
    PresealBinding, PresealInput, PresealIssuer, PresealPayload, PresealRecheck, PresealSigner,
    StoredPreseal,
};
use pqvcs_server_hosted::prepare::{HeadPosition, IfMatch, PreparePrestate};
use pqvcs_server_hosted::prepare::{PrepareInput, PrepareScheduler};
use pqvcs_server_hosted::stop_priority::{OrdinaryInstallFence, StopPriorityError};
use pqvcs_server_identity::action_v2::{ActionV2, Scope};
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_END};
use pqvcs_server_identity::authority_event;
use pqvcs_server_identity::delegation_v2::{
    ActionType, AgentKey, Ctx as DelegationCtx, DelegationScope, DelegationV2, SignatureAlgorithm,
    SignedHeader as DelegationHeader,
};
use pqvcs_server_identity::run_delegation_guard::{DeviceKeyFacts, TerminalEvidence};
use pqvcs_server_identity::sign::{
    Remaining, RootKeyType, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_ops::cas::CasNonce;
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_ops::envelope_v2::{EnvelopeV2, NativeHash};
use pqvcs_server_ops::group_boundary::{Descriptor, StorageRole, Tuple};
use pqvcs_server_ops::land_receipt::ReceiptPin;
use pqvcs_server_ops::quota::{
    ByteLimits, GroupCharge, ProofIoCharge, QuotaLedger, QuotaLimits, QuotaScope, ReservationId,
    RetainedBytes,
};
use pqvcs_server_ops::quota::{QuotaCommit, QuotaError, Reservation};
use pqvcs_server_ops::unpublished_work::{HeadroomCharge, ResolutionOutcome, WorkResolution};
use pqvcs_server_ops::unpublished_work::{
    ObligationId, ObligationInput, ObligationKind, UnpublishedWorkError, WorkCharge, WorkLane,
    WorkReservation,
};
use pqvcs_server_sim::SimFs;

thread_local! {
    static LANE_ORDER: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

fn record_lane(step: &'static str) {
    LANE_ORDER.with(|order| order.borrow_mut().push(step));
}

pub(crate) fn lane_order() -> Vec<&'static str> {
    LANE_ORDER.with(|order| order.borrow().clone())
}

pub(crate) fn clear_lane_order() {
    LANE_ORDER.with(|order| order.borrow_mut().clear());
}

#[derive(Clone, Copy, Default)]
struct Sha384;
impl ObjectHasher for Sha384 {
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        let d = digest::digest(&digest::SHA384, bytes);
        let mut out = [0u8; 48];
        out.copy_from_slice(d.as_ref());
        Digest48::from_array(out)
    }
}

#[derive(Default)]
pub(crate) struct FakeGroup {
    pub(crate) calls: Vec<&'static str>,
    pub(crate) installed: bool,
    pub(crate) checkpoint_calls: Vec<Vec<Tuple>>,
    pub(crate) binding_calls: Vec<Option<Vec<u8>>>,
}
impl GroupInstallLane for FakeGroup {
    fn validate_sealed_group_installed(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<bool, GroupInstallError> {
        self.checkpoint_calls
            .push(input.additional_checkpoints().to_vec());
        self.binding_calls
            .push(input.install_binding().map(<[u8]>::to_vec));
        Ok(self.installed)
    }

    fn install_sealed_group(
        &mut self,
        input: &GroupInstallInput,
    ) -> Result<GroupInstallOutcome, GroupInstallError> {
        self.checkpoint_calls
            .push(input.additional_checkpoints().to_vec());
        self.binding_calls
            .push(input.install_binding().map(<[u8]>::to_vec));
        self.calls.push("group");
        record_lane("group");
        if self.installed {
            return Ok(GroupInstallOutcome::AlreadyInstalled);
        }
        self.installed = true;
        Ok(GroupInstallOutcome::Installed(GroupInstallReport {
            descriptor_created: true,
            tail_aborted: false,
            journal_receipt: PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            },
            hwm_receipt: PublishReceipt {
                generation: 1,
                fence: FenceToken::new(1),
            },
        }))
    }
}

pub(crate) struct FakeStop {
    pub(crate) calls: Vec<&'static str>,
    pub(crate) hwm: Tuple,
    pub(crate) deny: u64,
    pub(crate) conflict: bool,
    pub(crate) closed: bool,
}
impl StopFenceLane for FakeStop {
    fn current_hwm(&self) -> &Tuple {
        &self.hwm
    }
    fn current_deny_generation(&self) -> u64 {
        self.deny
    }
    fn check_ordinary_admission(
        &self,
        fence: &OrdinaryInstallFence,
        _new_hwm: &Tuple,
    ) -> Result<(), StopPriorityError> {
        record_lane("precheck");
        if self.closed {
            return Err(StopPriorityError::Closed);
        }
        if self.conflict || fence.old_hwm != self.hwm || fence.deny_generation != self.deny {
            return Err(StopPriorityError::FencedPrefixChanged);
        }
        Ok(())
    }

    fn commit_ordinary_fence(
        &mut self,
        fence: &OrdinaryInstallFence,
        new_hwm: Tuple,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.calls.push("stop");
        record_lane("stop");
        if self.conflict || fence.old_hwm != self.hwm || fence.deny_generation != self.deny {
            return Err(StopPriorityError::FencedPrefixChanged);
        }
        self.hwm = new_hwm;
        Ok(PublishReceipt {
            generation: 2,
            fence: FenceToken::new(2),
        })
    }

    fn complete_interrupted_ordinary_fence(
        &mut self,
        fence: &OrdinaryInstallFence,
        new_hwm: Tuple,
    ) -> Result<PublishReceipt, StopPriorityError> {
        self.calls.push("recovery-stop");
        record_lane("recovery-stop");
        if self.conflict || fence.old_hwm != self.hwm || fence.deny_generation != self.deny {
            return Err(StopPriorityError::FencedPrefixChanged);
        }
        self.hwm = new_hwm;
        Ok(PublishReceipt {
            generation: 3,
            fence: FenceToken::new(3),
        })
    }
}

pub(crate) struct FakeQuota {
    pub(crate) calls: Vec<&'static str>,
}
impl QuotaCommitLane for FakeQuota {
    fn is_exact_terminal_commit(
        &self,
        _reservation: &Reservation,
        _terminal_generation: u64,
    ) -> Result<bool, QuotaError> {
        Ok(self.calls.contains(&"quota"))
    }

    fn check_quota_before_group(
        &self,
        _reservation: &Reservation,
        _terminal_generation: u64,
        exact_retry: bool,
    ) -> Result<(), QuotaError> {
        record_lane(if exact_retry {
            "quota-precheck-retry"
        } else {
            "quota-precheck"
        });
        Ok(())
    }

    fn commit_quota_at_final_cas(
        &mut self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<QuotaCommit, QuotaError> {
        self.calls.push("quota");
        record_lane("quota");
        Ok(QuotaCommit {
            id: reservation.id(),
            generation: terminal_generation,
            committed_physical_bytes: 0,
            already_committed: false,
        })
    }

    fn check_installed_quota_recovery(
        &self,
        _reservation: &Reservation,
        _terminal_generation: u64,
    ) -> Result<(), QuotaError> {
        record_lane("quota-recovery-precheck");
        Ok(())
    }

    fn commit_installed_quota(
        &mut self,
        reservation: &Reservation,
        terminal_generation: u64,
    ) -> Result<QuotaCommit, QuotaError> {
        self.calls.push("quota");
        record_lane("quota-recovery");
        Ok(QuotaCommit {
            id: reservation.id(),
            generation: terminal_generation,
            committed_physical_bytes: 0,
            already_committed: false,
        })
    }
}

fn work_excess(consumed: &WorkCharge, limit: &WorkCharge) -> Option<&'static str> {
    if consumed.journal_frames > limit.journal_frames {
        Some("journalFrames")
    } else if consumed.event_bytes > limit.event_bytes {
        Some("eventBytes")
    } else if consumed.referenced_bytes > limit.referenced_bytes {
        Some("referencedBytes")
    } else if consumed.proof_replay_bytes > limit.proof_replay_bytes {
        Some("proofReplayBytes")
    } else if consumed.history_bytes > limit.history_bytes {
        Some("historyBytes")
    } else {
        None
    }
}

fn prefixed(prefix: &'static str, field: &'static str) -> &'static str {
    match (prefix, field) {
        ("safety", "journalFrames") => "safety.journalFrames",
        ("safety", "eventBytes") => "safety.eventBytes",
        ("safety", "referencedBytes") => "safety.referencedBytes",
        ("safety", "proofReplayBytes") => "safety.proofReplayBytes",
        ("safety", _) => "safety.historyBytes",
        ("settlement", "journalFrames") => "settlement.journalFrames",
        ("settlement", "eventBytes") => "settlement.eventBytes",
        ("settlement", "referencedBytes") => "settlement.referencedBytes",
        ("settlement", "proofReplayBytes") => "settlement.proofReplayBytes",
        ("settlement", _) => "settlement.historyBytes",
        ("idle", "journalFrames") => "idle.journalFrames",
        ("idle", "eventBytes") => "idle.eventBytes",
        ("idle", "referencedBytes") => "idle.referencedBytes",
        ("idle", "proofReplayBytes") => "idle.proofReplayBytes",
        ("idle", _) => "idle.historyBytes",
        (_, "journalFrames") => "monitor.journalFrames",
        (_, "eventBytes") => "monitor.eventBytes",
        (_, "referencedBytes") => "monitor.referencedBytes",
        (_, "proofReplayBytes") => "monitor.proofReplayBytes",
        (_, _) => "monitor.historyBytes",
    }
}

fn headroom_excess(consumed: &HeadroomCharge, limit: &HeadroomCharge) -> Option<&'static str> {
    for (prefix, consumed, limit) in [
        ("safety", &consumed.safety, &limit.safety),
        ("settlement", &consumed.settlement, &limit.settlement),
        ("idle", &consumed.idle, &limit.idle),
        ("monitor", &consumed.monitor, &limit.monitor),
    ] {
        if let Some(field) = work_excess(consumed, limit) {
            return Some(prefixed(prefix, field));
        }
    }
    None
}

pub(crate) struct FakeUsage {
    pub(crate) calls: Vec<&'static str>,
}
impl UsageCommitLane for FakeUsage {
    fn check_usage_before_group(
        &self,
        reservation: &WorkReservation,
        _generation: u64,
        consumed: HeadroomCharge,
        exact_retry: bool,
    ) -> Result<(), UnpublishedWorkError> {
        record_lane(if exact_retry {
            "usage-precheck-retry"
        } else {
            "usage-precheck"
        });
        if let Some(field) = headroom_excess(&consumed, &reservation.headroom) {
            return Err(UnpublishedWorkError::HeadroomExceeded {
                id: reservation.id,
                field,
            });
        }
        Ok(())
    }

    fn commit_usage_after_hwm(
        &mut self,
        obligation: ObligationId,
        generation: u64,
        consumed: HeadroomCharge,
    ) -> Result<WorkResolution, UnpublishedWorkError> {
        self.calls.push("usage");
        record_lane("usage");
        Ok(WorkResolution {
            id: obligation,
            generation,
            outcome: ResolutionOutcome::Committed,
            consumed,
            already_resolved: false,
        })
    }
}

pub(crate) use pqvcs_server_sim_test_support::prepare::tuple;

use pqvcs_server_sim_test_support::delivery::frame;

fn push_b(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn event_native(native: NativeHash, ty: u64, seq: u64) -> Vec<u8> {
    let mut out = b"pqvcs/authority-event/v1\0".to_vec();
    out.extend_from_slice(&ty.to_be_bytes());
    push_b(&mut out, &[0xd0; 16]);
    out.extend_from_slice(&seq.to_be_bytes());
    push_b(&mut out, &vec![0x30; native.width()]);
    out
}

fn event(ty: u64, seq: u64) -> Vec<u8> {
    event_native(NativeHash::Sha384, ty, seq)
}

fn native_for_width(width: usize) -> NativeHash {
    match width {
        48 => NativeHash::Sha384,
        64 => NativeHash::Sha512,
        _ => panic!("unsupported test digest width"),
    }
}

fn payload_prev_width(payload: &[u8]) -> usize {
    u32::from_be_bytes(payload[61..65].try_into().expect("prev width")) as usize
}

fn payload_header_digest(payload: &[u8]) -> Vec<u8> {
    let width = payload_prev_width(payload);
    let header = &payload[..65 + width];
    native_vec(native_for_width(width), header)
}

fn set_payload_prev(payload: &mut [u8], digest: &[u8]) {
    let width = payload_prev_width(payload);
    assert_eq!(digest.len(), width);
    payload[65..65 + width].copy_from_slice(digest);
}

fn link_payloads(old_count: u64, payloads: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut linked = payloads.to_vec();
    if old_count == 0 || linked.is_empty() {
        return linked;
    }
    let width = payload_prev_width(&linked[0]);
    let tip = event_native(native_for_width(width), 3, old_count - 1);
    let mut previous = payload_header_digest(&tip);
    for payload in &mut linked {
        set_payload_prev(payload, &previous);
        previous = payload_header_digest(payload);
    }
    linked
}

fn committed_tip_header(native: NativeHash, old_count: u64) -> Option<Vec<u8>> {
    (old_count != 0).then(|| event_native(native, 3, old_count - 1))
}

pub(crate) fn group_input(old: Tuple, payloads: &[Vec<u8>], deny: u64) -> GroupInstallInput {
    let linked = link_payloads(old.count, payloads);
    let mut bytes = Vec::new();
    for payload in &linked {
        bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: old.count + linked.len() as u64,
        end: old.end + bytes.len() as u64,
        root: vec![0x99; 48],
    };
    GroupInstallInput::new(
        Descriptor {
            old,
            new,
            deny_generation: deny,
        },
        bytes,
        deny,
    )
}

fn unchained_group_input(old: Tuple, payloads: &[Vec<u8>], deny: u64) -> GroupInstallInput {
    let mut bytes = Vec::new();
    for payload in payloads {
        bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: old.count + payloads.len() as u64,
        end: old.end + bytes.len() as u64,
        root: vec![0x99; 48],
    };
    GroupInstallInput::new(
        Descriptor {
            old,
            new,
            deny_generation: deny,
        },
        bytes,
        deny,
    )
}

fn blank_lanes() -> (
    FakeGroup,
    FakeStop,
    FakeQuota,
    FakeUsage,
    ClosedRunAdmission,
) {
    (
        FakeGroup::default(),
        FakeStop {
            calls: Vec::new(),
            hwm: tuple(41, 344, 1),
            deny: 3,
            conflict: false,
            closed: false,
        },
        FakeQuota { calls: Vec::new() },
        FakeUsage { calls: Vec::new() },
        ClosedRunAdmission::default(),
    )
}

fn test_retained_bytes() -> RetainedBytes {
    RetainedBytes {
        journal_frame_bytes: 2_000,
        descriptor_bytes: 1_024,
        ..RetainedBytes::default()
    }
}

fn charge_with_retained(retained: RetainedBytes) -> GroupCharge {
    let object = pqvcs_server_foundation::rec_codec::TypedId {
        alg: HashAlg::Sha384,
        digest: vec![4; 48],
    };
    GroupCharge {
        encoded_work_bytes: 100,
        operation_count: 1,
        proof_io: ProofIoCharge {
            decoded_bytes: 1,
            expansion_count: 1,
            expanded_bytes: 1,
            signature_checks: 1,
            path_checks: 1,
            outbound_bytes: 1,
        },
        staged_peak_bytes: 100,
        closure_objects: vec![object.clone()],
        object_measurements: vec![pqvcs_server_ops::quota::CasObjectMeasurement {
            object,
            encoded_len: 10,
        }],
        verified_retained: Vec::new(),
        retained,
    }
}

fn limits() -> QuotaLimits {
    let b = ByteLimits {
        max_encoded_work_bytes: 10000,
        max_operations: 10000,
        max_proof_decoded_bytes: 10000,
        max_proof_expansions: 10000,
        max_proof_expanded_bytes: 10000,
        max_proof_signature_checks: 10000,
        max_proof_path_checks: 10000,
        max_proof_outbound_bytes: 10000,
        max_active_reservations: 10000,
        max_staged_bytes: 10000,
        max_retained_bytes: 10000,
        max_backup_bytes: 10000,
        max_physical_bytes: 10000,
    };
    QuotaLimits {
        per_request: b,
        domain: b,
        org: b,
        account: b,
        region: b,
    }
}

pub(crate) struct Fixture {
    pub(crate) prepared: pqvcs_server_hosted::prepare::PreparedCandidate,
    pub(crate) prestate: PreparePrestate,
    pub(crate) quota: Reservation,
    pub(crate) usage: WorkReservation,
    pub(crate) group: GroupInstallInput,
}

fn fixture() -> Fixture {
    fixture_native(NativeHash::Sha384)
}

pub(crate) fn fixture_native(native: NativeHash) -> Fixture {
    fixture_native_with_retained(native, test_retained_bytes())
}

fn fixture_native_with_retained(native: NativeHash, retained: RetainedBytes) -> Fixture {
    let scope = QuotaScope::new([0xd0; 16], [0x06; 16], [0xa0; 16], b"test".to_vec()).unwrap();
    let (mut quota_ledger, _) = QuotaLedger::recover(SimFs::new(), limits()).unwrap();
    let quota = quota_ledger
        .reserve(
            ReservationId::from_u64(1),
            scope.clone(),
            9,
            charge_with_retained(retained),
        )
        .unwrap();
    let direct = WorkCharge {
        journal_frames: 1,
        event_bytes: 100_000,
        referenced_bytes: 0,
        proof_replay_bytes: 0,
        history_bytes: 100_000,
    };
    let usage_input = ObligationInput {
        id: ObligationId::from_u64(2),
        domain: scope.domain(),
        account: scope.account(),
        generation: 11,
        kind: ObligationKind::OrdinaryGroup,
        direct,
        headroom: HeadroomCharge::ZERO,
    };
    let usage = WorkReservation {
        id: usage_input.id,
        domain: usage_input.domain,
        account: usage_input.account,
        kind: ObligationKind::OrdinaryGroup,
        lane: WorkLane::Ordinary,
        sequence: 0,
        direct,
        headroom: HeadroomCharge::ZERO,
    };
    let old = Tuple {
        count: 41,
        end: 344,
        root: vec![1; native.width()],
    };
    let prestate = PreparePrestate {
        head: HeadPosition::genesis(),
        hwm: old.clone(),
        head_metadata: StorageObjectMetadata {
            generation: 0,
            fence: FenceToken::new(7),
        },
        deny_generation: 3,
        policy_generation: 4,
        quota_generations: quota.generations(),
    };
    let input = PrepareInput {
        scope,
        candidate_bytes: b"candidate".to_vec(),
        replayed_base: prestate.head.clone(),
        if_match: IfMatch {
            expected_head: prestate.head.clone(),
            deny_generation: 3,
            policy_generation: 4,
        },
        prestate: prestate.clone(),
        nonce: CasNonce::from_u64(1),
        quota_reservation: quota.clone(),
        usage_input,
        usage_reservation: usage.clone(),
        dependent_lineages: Vec::new(),
        native,
        storage_role: StorageRole::A,
    };
    let mut scheduler = PrepareScheduler::new(SimFs::new(), Sha384);
    let prepared = scheduler.prepare(&input).unwrap();
    let candidate_digest = prepared.candidate_native_digest().to_vec();
    let artifact = projection_event(3, 41, &[0x63; 48], &candidate_digest);
    let group = group_input(old, &[artifact], 3);
    Fixture {
        prepared,
        prestate,
        quota,
        usage,
        group,
    }
}

#[derive(Debug)]
struct RuntimeKeySigner {
    key: [u8; 32],
    packages: BTreeMap<(SignRequestId, Digest48), VerifiedPackage>,
}

impl RuntimeKeySigner {
    fn new() -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("generate runtime test key");
        Self {
            key,
            packages: BTreeMap::new(),
        }
    }
}

impl PresealSigner for RuntimeKeySigner {
    pqvcs_server_sim_test_support::delivery::delegate_recover_preseal!(self.packages);

    fn sign_preseal(
        &mut self,
        request_id: SignRequestId,
        payload: &PresealPayload,
    ) -> Result<VerifiedPackage, SignFailure> {
        if let Some(package) = self.packages.get(&(request_id, payload.digest())) {
            return Ok(package.clone());
        }
        let mut material = b"pqvcs-test-preseal-signer-v1".to_vec();
        material.extend_from_slice(&self.key);
        material.extend_from_slice(request_id.as_bytes());
        material.extend_from_slice(payload.bytes());
        let digest_bytes = digest::digest(&digest::SHA384, &material);
        let mut signature = digest_bytes.as_ref().to_vec();
        signature.extend_from_slice(digest_bytes.as_ref());
        signature.truncate(64);
        let package = VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose: SignPurpose::LandReceipt,
            digest48: payload.digest(),
            key_type: RootKeyType::Composite,
            signature,
            verification_key: payload.input().signer_public_key.clone(),
            one_time_index: None,
            remaining: Remaining::Count(4),
        })
        .expect("well-formed simulated package");
        self.packages
            .insert((request_id, payload.digest()), package.clone());
        Ok(package)
    }
}

fn native_vec(native: NativeHash, bytes: &[u8]) -> Vec<u8> {
    let algorithm = match native {
        NativeHash::Sha384 => &digest::SHA384,
        NativeHash::Sha512 => &digest::SHA512,
    };
    digest::digest(algorithm, bytes).as_ref().to_vec()
}

fn land_envelope_native(native: NativeHash) -> EnvelopeV2 {
    let width = native.width();
    EnvelopeV2 {
        index: 6,
        prev_entry_hash: vec![0x3f; width],
        entry_id: vec![0x20; width],
        signature_hash: vec![0x40; width],
        server_time_ms: 1_000,
        identity_position: 1,
        domain: [0xd0; 16],
        journal: [0x10; 16],
        seq: 41,
        repo: [0xa0; 16],
        merge_record: Vec::new(),
        evidence_ref: vec![1; width],
        policy_ref: vec![2; width],
        time_ref: vec![3; width],
        identity_size: 2,
        identity_root: vec![4; width],
    }
}

fn encode_envelope(envelope: &EnvelopeV2) -> Vec<u8> {
    let mut out = b"pqvcs/envelope/v2\0".to_vec();
    out.extend_from_slice(&envelope.index.to_be_bytes());
    push_b(&mut out, &envelope.prev_entry_hash);
    push_b(&mut out, &envelope.entry_id);
    push_b(&mut out, &envelope.signature_hash);
    out.extend_from_slice(&envelope.server_time_ms.to_be_bytes());
    out.extend_from_slice(&envelope.identity_position.to_be_bytes());
    push_b(&mut out, &[]);
    push_b(&mut out, &envelope.domain);
    push_b(&mut out, &envelope.journal);
    out.extend_from_slice(&envelope.seq.to_be_bytes());
    push_b(&mut out, &envelope.repo);
    push_b(&mut out, &envelope.merge_record);
    push_b(&mut out, &envelope.evidence_ref);
    push_b(&mut out, &envelope.policy_ref);
    push_b(&mut out, &envelope.time_ref);
    out.extend_from_slice(&envelope.identity_size.to_be_bytes());
    push_b(&mut out, &envelope.identity_root);
    out
}

fn projection_event_native(
    native: NativeHash,
    frame_type: u64,
    seq: u64,
    land_hash: &[u8],
    candidate: &[u8],
) -> Vec<u8> {
    let mut out = event_native(native, frame_type, seq);
    push_b(&mut out, &[0x10; 16]);
    push_b(&mut out, &[0x99; 16]);
    push_b(&mut out, &[0x07; 48]);
    push_b(&mut out, candidate);
    push_b(&mut out, &[0xa0; 16]);
    if frame_type == 2 {
        push_b(&mut out, &[0x31; 48]);
        push_b(&mut out, &[0x32; 48]);
    } else {
        push_b(&mut out, &[0; 48]);
        push_b(&mut out, &[0; 48]);
    }
    out.extend_from_slice(&6u64.to_be_bytes());
    push_b(&mut out, land_hash);
    out.extend_from_slice(&2u64.to_be_bytes());
    push_b(&mut out, &[4; 48]);
    push_b(&mut out, &[2; 48]);
    push_b(&mut out, &[0x60; 48]);
    push_b(&mut out, &[1; 48]);
    push_b(&mut out, &[0x61; 48]);
    push_b(&mut out, &[0x62; 48]);
    out.extend_from_slice(&1_000u64.to_be_bytes());
    authority_event::decode(&out, &ProfileSet::all()).unwrap();
    out
}

fn projection_event(frame_type: u64, seq: u64, land_hash: &[u8], candidate: &[u8]) -> Vec<u8> {
    projection_event_native(NativeHash::Sha384, frame_type, seq, land_hash, candidate)
}

fn projection_land_event_native(native: NativeHash, land_hash: &[u8], candidate: &[u8]) -> Vec<u8> {
    projection_event_native(native, 2, 41, land_hash, candidate)
}

fn preseal_input_native(native: NativeHash, land_hash: &[u8]) -> PresealInput {
    let mut signer_public_key = vec![0x51; 2_689];
    signer_public_key[2_592] = 4;
    let (_, key_ids) = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(
        ALG_COMPOSITE_RFC,
        &signer_public_key,
    )
    .expect("valid composite Repo key");
    let (algorithm, width) = match native {
        NativeHash::Sha384 => (b"sha384".to_vec(), 48),
        NativeHash::Sha512 => (b"sha512".to_vec(), 64),
    };
    PresealInput {
        pin: ReceiptPin {
            domain: [0xd0; 16],
            repo: [0xa0; 16],
            journal_log: [0x10; 16],
            repo_log: [0x11; 16],
        },
        seq: 41,
        index: 6,
        entry: (algorithm.clone(), vec![0x20; width]),
        tree: (algorithm.clone(), vec![0x21; width]),
        envelope: (algorithm.clone(), land_hash.to_vec()),
        prefix_root: (algorithm, vec![0x23; width]),
        cert: [0x30; 48],
        signer_public_key,
        epoch: 0x0102_0304_0506_0708,
        commit_ms: 1_000,
        max_delay_ms: 500,
        header: SignedHeader {
            profile: Profile::Default,
            algorithm: ALG_COMPOSITE_RFC.to_vec(),
            key_ids,
        },
    }
}

fn receipt_envelope_bytes(native: NativeHash, stored: &StoredPreseal, land_hash: &[u8]) -> Vec<u8> {
    let mut envelope = land_envelope_native(native);
    envelope.index = 7;
    envelope.prev_entry_hash = land_hash.to_vec();
    envelope.entry_id = native_vec(native, stored.payload());
    envelope.signature_hash = native_vec(native, stored.signature());
    envelope.seq = 42;
    encode_envelope(&envelope)
}

fn seal_event(native: NativeHash, stored: &StoredPreseal, land_hash: &[u8]) -> Vec<u8> {
    let mut out = event_native(native, 10, 42);
    out.extend_from_slice(&41u64.to_be_bytes());
    push_b(&mut out, &receipt_envelope_bytes(native, stored, land_hash));
    assert_eq!(
        authority_event::decode(&out, &ProfileSet::all())
            .unwrap()
            .seq,
        42
    );
    out
}

pub(crate) struct LandFixture {
    pub(crate) stored: StoredPreseal,
    pub(crate) frames: Vec<Vec<u8>>,
    pub(crate) envelope_bytes: Vec<u8>,
    pub(crate) prefix_root: Vec<u8>,
    pub(crate) repo_log: [u8; 16],
}

fn land_preseal_and_frames(candidate: &[u8]) -> LandFixture {
    land_preseal_and_frames_native(NativeHash::Sha384, candidate)
}

pub(crate) fn land_preseal_and_frames_native(native: NativeHash, candidate: &[u8]) -> LandFixture {
    let envelope = land_envelope_native(native);
    let envelope_bytes = encode_envelope(&envelope);
    let land_hash = native_vec(native, &envelope_bytes);
    let land = projection_land_event_native(native, &land_hash, candidate);
    let land_end = 344 + frame(&land).len() as u64;
    let input = preseal_input_native(native, &land_hash);
    let prefix_root = vec![0x23; native.width()];
    let binding = PresealBinding {
        reserved_prefix: Tuple {
            count: 42,
            end: land_end,
            root: prefix_root.clone(),
        },
        signer_epoch: input.epoch,
        fence: FenceToken::new(7),
        issued_at_ms: 1_200,
        not_after_ms: 2_000,
        remaining_before: Remaining::Count(5),
    };
    let mut issuer = PresealIssuer::new(SimFs::new(), Sha384, ProfileSet::all());
    let prepared = issuer.prepare(input, binding.clone()).unwrap();
    let mut signer = RuntimeKeySigner::new();
    let mut calls = 0;
    let outcome = issuer
        .issue(&mut signer, SignRequestId::from_u64(12), &prepared, || {
            calls += 1;
            PresealRecheck {
                reserved_prefix: binding.reserved_prefix.clone(),
                signer_epoch: binding.signer_epoch,
                fence: binding.fence,
                now_ms: 1_200,
                remaining: if calls == 1 {
                    Remaining::Count(5)
                } else {
                    Remaining::Count(4)
                },
            }
        })
        .unwrap();
    let stored = outcome.stored().clone();
    let seal = seal_event(native, &stored, &land_hash);
    LandFixture {
        stored,
        frames: vec![land, seal],
        envelope_bytes,
        prefix_root,
        repo_log: [0x11; 16],
    }
}

pub(crate) fn attach_land_seal<'a>(input: &mut SealedInstallInput<'a>, land: &'a LandFixture) {
    input.land_seal = Some(LandSealInput {
        preseal: &land.stored,
        land_envelope_bytes: &land.envelope_bytes,
        prefix_root: &land.prefix_root,
        repo_log: land.repo_log,
    });
}

fn install_input(f: &Fixture, kind: SealedInstallKind) -> SealedInstallInput<'_> {
    install_input_native(f, kind, NativeHash::Sha384)
}

pub(crate) fn install_input_native(
    f: &Fixture,
    kind: SealedInstallKind,
    native: NativeHash,
) -> SealedInstallInput<'_> {
    SealedInstallInput {
        prepared: &f.prepared,
        install_prestate: &f.prestate,
        group: f.group.clone(),
        kind,
        land_seal: None,
        quota_reservation: &f.quota,
        usage_reservation: &f.usage,
        consumed_headroom: HeadroomCharge::ZERO,
        terminal_generation: 21,
        closed_run: None,
        enabled_profiles: ProfileSet::all(),
        committed_tip_header: committed_tip_header(native, f.group.descriptor().old.count),
        native,
    }
}

pub(crate) fn lanes<'a>(
    group: &'a mut FakeGroup,
    stop: &'a mut FakeStop,
    quota: &'a mut FakeQuota,
    usage: &'a mut FakeUsage,
    run: &'a mut ClosedRunAdmission,
) -> SealedInstallLanes<'a, FakeGroup, FakeStop, FakeQuota, FakeUsage> {
    SealedInstallLanes {
        group,
        stop,
        quota,
        usage,
        run,
    }
}

const POLICY_EPOCH: u64 = 7;
const OUTCOME: u64 = 41;
const JSEQ: u64 = 41;

fn bytes(seed: u8, width: usize) -> Vec<u8> {
    (0..width)
        .map(|index| seed.wrapping_add(index as u8))
        .collect()
}

fn id16(seed: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add(index as u8);
    }
    out
}

fn key48(seed: u8) -> [u8; 48] {
    let mut out = [0u8; 48];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add(index as u8);
    }
    out
}

fn typed(seed: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: bytes(seed, HashAlg::Sha384.width()),
    }
}

fn record_header(key: [u8; 48]) -> RecSignedHeader {
    RecSignedHeader {
        profile: Profile::Strict,
        algorithm: b"ML-DSA-87".to_vec(),
        key_ids: vec![key],
        profile_offset: 0,
    }
}

fn delegation_header(key: [u8; 48]) -> DelegationHeader {
    DelegationHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![key],
    }
}

#[derive(Clone)]
struct RunFixture {
    delegation: DelegationV2,
    action: ActionV2,
    action_id: TypedId,
    boundary: AgentRun,
    grant_id: Vec<u8>,
    device_facts: DeviceKeyFacts,
    agent_facts: ClosedRunAgentFacts,
    terminal: TerminalEvidence,
    acceptance: TimeIntervalMs,
}

fn run_fixture() -> RunFixture {
    let domain = [0xd0; 16];
    let journal = [0x10; 16];
    let repo = [0xa0; 16];
    let target = [0x11; 16];
    let run = id16(5);
    let device = key48(6);
    let agent = key48(7);
    let grant_id = bytes(8, HashAlg::Sha384.width());
    let terminal_op = bytes(13, HashAlg::Sha384.width());
    let delegation = DelegationV2 {
        signed_header: delegation_header(device),
        ctx: DelegationCtx {
            domain,
            journal,
            repo,
            target_log: target,
            policy_epoch: POLICY_EPOCH,
        },
        delegator: device,
        agent_key: AgentKey {
            algorithm: SignatureAlgorithm::MlDsa87,
            public: bytes(9, 100),
        },
        workload_id: b"local:agent".to_vec(),
        run_id: run.to_vec(),
        scopes: vec![DelegationScope {
            repo_id: repo,
            path_patterns: vec![b"src/**".to_vec()],
            action_types: vec![ActionType::Land],
        }],
        not_before_ms: 100,
        expiry_ms: 1_000,
        max_files: 0,
        max_deletes: 0,
        max_bytes: 0,
        max_operations: 0,
        deny_patterns: Vec::new(),
    };
    let boundary = AgentRun {
        signed_header: record_header(device),
        ctx: Ctx {
            domain,
            journal,
            repo: Some(repo),
            target_log: target,
            policy_epoch: POLICY_EPOCH,
        },
        run,
        grant: grant_id.clone(),
        start_op: bytes(10, HashAlg::Sha384.width()),
        terminal_op,
        terminal_type: TERMINAL_RUN_END,
        observed_count: 4,
        order_digest: bytes(14, HashAlg::Sha384.width()),
        final_view: typed(30),
    };
    let action = ActionV2 {
        signed_header: record_header(device),
        domain,
        repo_log: target,
        action_type: 1,
        actor_key: device,
        device_or_workload: b"local:agent".to_vec(),
        delegation: Vec::new(),
        run: Vec::new(),
        scope: Scope {
            repo_id: repo,
            paths: vec![b"src/lib.rs".to_vec()],
        },
        base_index: 1,
        base_entry: bytes(40, HashAlg::Sha384.width()),
        inputs: vec![typed(50)],
        outputs: vec![typed(30)],
        intent: None,
        client_time: 500,
    };
    RunFixture {
        delegation,
        action,
        action_id: typed(80),
        boundary,
        grant_id,
        device_facts: DeviceKeyFacts {
            key_id: device,
            signed_header_key_ids: vec![device],
            enrolled_before_run: true,
            active_at_land: true,
            not_after_ms: 2_000,
            authorized_observer_for_run: false,
        },
        agent_facts: ClosedRunAgentFacts {
            key_id: agent,
            enrolled_before_run: true,
            active_at_acceptance: true,
        },
        terminal: TerminalEvidence {
            close_type: TERMINAL_RUN_END,
            signer: agent,
            post_terminal_agent_operations: 0,
        },
        acceptance: TimeIntervalMs::new(200, 500).unwrap(),
    }
}

impl RunFixture {
    fn input(&self, disposition: RunAttemptDisposition) -> ClosedRunAdmissionInput<'_> {
        ClosedRunAdmissionInput {
            action: &self.action,
            action_id: &self.action_id,
            delegation: &self.delegation,
            grant_id: &self.grant_id,
            boundary: &self.boundary,
            guard: None,
            submission_device: &self.device_facts,
            agent: self.agent_facts,
            delegation_revoked_at_acceptance: false,
            terminal: self.terminal,
            acceptance: self.acceptance,
            disposition,
            journal_seq: JSEQ,
            request_outcome: OUTCOME,
            native_hash: HashAlg::Sha384,
        }
    }
}

#[test]
fn at09_positive_non_land_uses_fence_and_commits_only_after_group_hwm() {
    clear_lane_order();
    let f = fixture();
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    let report = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap();
    assert_eq!(group.calls, ["group"]);
    assert_eq!(stop.calls, ["stop"]);
    assert_eq!(quota.calls, ["quota"]);
    assert_eq!(usage.calls, ["usage"]);
    assert_eq!(
        lane_order(),
        [
            "precheck",
            "usage-precheck",
            "quota-precheck",
            "group",
            "stop",
            "quota",
            "usage"
        ]
    );
    assert!(report.stop_receipt.is_some());
    assert!(!report.closed_run_consumed);
    assert_eq!(report.usage_commit.outcome, ResolutionOutcome::Committed);
    assert_eq!(report.usage_commit.generation, 21);
}

#[test]
fn at09_exact_retry_revalidates_group_and_does_not_republish_stop_fence() {
    let f = fixture();
    let input = install_input(&f, SealedInstallKind::NonLand);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let first = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();
    let second = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();

    assert!(matches!(
        first.group_outcome,
        GroupInstallOutcome::Installed(_)
    ));
    assert_eq!(second.group_outcome, GroupInstallOutcome::AlreadyInstalled);
    assert!(first.stop_receipt.is_some());
    assert_eq!(second.stop_receipt, None);
    assert_eq!(group.calls, ["group", "group"]);
    assert_eq!(stop.calls, ["stop"]);
}

fn positive_land_install(native: NativeHash) {
    let mut f = fixture_native(native);
    let candidate = f.prepared.candidate_native_digest().to_vec();
    assert_eq!(candidate.len(), native.width());
    let land = land_preseal_and_frames_native(native, &candidate);
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = install_input_native(&f, SealedInstallKind::Land, native);
    attach_land_seal(&mut input, &land);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: f.prestate.hwm.clone(),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    let report = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();
    assert_eq!(group.calls, ["group"]);
    assert_eq!(stop.calls, ["stop"]);
    assert!(report.stop_receipt.is_some());
    let expected = vec![land.stored.binding().reserved_prefix.clone()];
    assert_eq!(group.checkpoint_calls.len(), 2);
    assert!(group
        .checkpoint_calls
        .iter()
        .all(|checkpoints| checkpoints == &expected));
}

#[test]
fn at09_positive_land_installs_only_with_exact_adjacent_presealed_receipt() {
    positive_land_install(NativeHash::Sha384);
    positive_land_install(NativeHash::Sha512);
}

#[test]
fn at09_mutant_wrong_land_envelope_hash_is_refused_before_any_lane_mutation() {
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let mut land = land_preseal_and_frames(&candidate);
    let server_time = 1_000u64.to_be_bytes();
    let at = land
        .envelope_bytes
        .windows(server_time.len())
        .position(|window| window == server_time)
        .expect("fixture envelope carries server time");
    land.envelope_bytes[at + 7] ^= 1;
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut input, &land);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::Frame("land envelope binding")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at15_stale_stop_fence_refuses_before_group_and_terminal_accounting() {
    let f = fixture();
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: true,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::Stop(StopPriorityError::FencedPrefixChanged)
    ));
    assert!(group.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

fn seed_closed_run(run: &mut ClosedRunAdmission, fixture: &RunFixture) {
    let boundary = &fixture.boundary;
    let key = ClosedRunConsumptionKey {
        scope: RunTerminalScope {
            domain: boundary.ctx.domain,
            repo: boundary.ctx.repo.expect("repo-scoped boundary"),
            run: boundary.run,
            native: HashAlg::Sha384,
            grant: boundary.grant.clone(),
        },
        terminal_op: boundary.terminal_op.clone(),
    };
    run.insert_replayed(ClosedRunConsumptionRecord {
        key,
        action_id: typed(79),
        journal_seq: JSEQ,
        request_outcome: OUTCOME,
    })
    .unwrap();
}

#[test]
fn atc19_different_actions_on_one_closed_run_yield_exactly_one_durable_land() {
    let mut run_fixture = run_fixture();
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    run_fixture.action_id = TypedId {
        alg: HashAlg::Sha384,
        digest: candidate.clone(),
    };
    let land = land_preseal_and_frames(&candidate);
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut input, &land);
    input.closed_run = Some(run_fixture.input(RunAttemptDisposition::Land));
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    seed_closed_run(&mut run, &run_fixture);

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::ClosedRun(pqvcs_server_governance::closed_run_admission::ClosedRunAdmissionError {
            kind: pqvcs_server_governance::closed_run_admission::ClosedRunAdmissionErrorKind::RunAlreadyConsumed { .. },
            ..
        })
    ));
    assert_eq!(run.len(), 1);
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn atc19_non_land_with_issuance_seal_is_refused_before_any_lane_mutation() {
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let land = land_preseal_and_frames(&candidate);
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("nonLandSeal")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at15_fresh_prestate_retry_after_restart_completes_interrupted_lanes() {
    clear_lane_order();
    let f = fixture();
    let mut retry_prestate = f.prestate.clone();
    retry_prestate.hwm = f.group.descriptor().new.clone();
    let mut input = install_input(&f, SealedInstallKind::NonLand);
    input.install_prestate = &retry_prestate;
    let mut group = FakeGroup {
        calls: Vec::new(),
        installed: true,
        checkpoint_calls: Vec::new(),
        binding_calls: Vec::new(),
    };
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: true,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let report = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();

    assert_eq!(report.group_outcome, GroupInstallOutcome::AlreadyInstalled);
    assert!(report.stop_receipt.is_some());
    assert_eq!(group.calls, ["group"]);
    assert_eq!(stop.calls, ["recovery-stop"]);
    assert_eq!(quota.calls, ["quota"]);
    assert_eq!(usage.calls, ["usage"]);
    assert_eq!(
        lane_order(),
        [
            "usage-precheck-retry",
            "quota-recovery-precheck",
            "group",
            "recovery-stop",
            "quota-recovery",
            "usage"
        ]
    );
}

#[test]
fn at15_terminal_retry_survives_later_quota_generation_advances() {
    let f = fixture();
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap();

    let mut retry_prestate = f.prestate.clone();
    retry_prestate.hwm = f.group.descriptor().new.clone();
    retry_prestate.quota_generations.account = retry_prestate
        .quota_generations
        .account
        .checked_add(2)
        .unwrap();
    retry_prestate.quota_generations.tenant = retry_prestate
        .quota_generations
        .tenant
        .checked_add(2)
        .unwrap();
    let mut retry_input = install_input(&f, SealedInstallKind::NonLand);
    retry_input.install_prestate = &retry_prestate;
    let retry = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &retry_input,
    )
    .unwrap();

    assert_eq!(retry.group_outcome, GroupInstallOutcome::AlreadyInstalled);
    assert_eq!(retry.stop_receipt, None);
    assert_eq!(quota.calls, ["quota", "quota"]);
}

#[test]
fn at15_interrupted_active_reservation_is_settled_after_generation_advances() {
    let f = fixture();
    let mut retry_prestate = f.prestate.clone();
    retry_prestate.hwm = f.group.descriptor().new.clone();
    retry_prestate.quota_generations.account = retry_prestate
        .quota_generations
        .account
        .checked_add(1)
        .unwrap();
    retry_prestate.quota_generations.tenant = retry_prestate
        .quota_generations
        .tenant
        .checked_add(1)
        .unwrap();
    let mut input = install_input(&f, SealedInstallKind::NonLand);
    input.install_prestate = &retry_prestate;
    let mut group = FakeGroup {
        calls: Vec::new(),
        installed: true,
        checkpoint_calls: Vec::new(),
        binding_calls: Vec::new(),
    };
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: true,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let report = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();

    assert_eq!(report.group_outcome, GroupInstallOutcome::AlreadyInstalled);
    assert_eq!(report.quota_commit.generation, 21);
    assert_eq!(group.calls, ["group"]);
    assert_eq!(stop.calls, ["recovery-stop"]);
    assert_eq!(quota.calls, ["quota"]);
    assert_eq!(usage.calls, ["usage"]);
}

#[test]
fn at09_invalid_consumed_headroom_is_refused_before_group_publication() {
    clear_lane_order();
    let f = fixture();
    let mut input = install_input(&f, SealedInstallKind::NonLand);
    input.consumed_headroom.safety.journal_frames = 1;
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::Usage(UnpublishedWorkError::HeadroomExceeded {
            field: "safety.journalFrames",
            ..
        })
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
    assert_eq!(lane_order(), ["precheck", "usage-precheck"]);
}

#[test]
fn at09_stale_prestate_on_first_install_is_refused_before_lane_mutation() {
    let f = fixture();
    let mut stale = f.prestate.clone();
    stale.hwm = tuple(40, 300, 8);
    let mut input = install_input(&f, SealedInstallKind::NonLand);
    input.install_prestate = &stale;
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::Prepare(
            pqvcs_server_hosted::prepare::PrepareError::PreconditionFailed(
                pqvcs_server_hosted::prepare::PreconditionDimension::Hwm
            )
        )
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at09_projection_candidate_mismatch_is_refused_before_lane_mutation() {
    let f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let mut land = land_preseal_and_frames(&candidate);
    let land_frame = &mut land.frames[0];
    let at = land_frame
        .windows(candidate.len())
        .position(|window| window == candidate.as_slice())
        .expect("projection carries candidate digest");
    land_frame[at] ^= 1;
    let mut f = f;
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut input, &land);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("preparedCandidate")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn atc19_closed_run_journal_sequence_mismatch_is_refused_before_lane_mutation() {
    let mut run_fixture = run_fixture();
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    run_fixture.action_id = TypedId {
        alg: HashAlg::Sha384,
        digest: candidate.clone(),
    };
    let land = land_preseal_and_frames(&candidate);
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut input, &land);
    let mut run_input = run_fixture.input(RunAttemptDisposition::Land);
    run_input.journal_seq += 1;
    input.closed_run = Some(run_input);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("closedRunBinding")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn atc19_retry_winner_from_another_journal_position_is_refused() {
    let mut run_fixture = run_fixture();
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    run_fixture.action_id = TypedId {
        alg: HashAlg::Sha384,
        digest: candidate.clone(),
    };
    let land = land_preseal_and_frames(&candidate);
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;
    let mut input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut input, &land);
    input.closed_run = Some(run_fixture.input(RunAttemptDisposition::Land));
    let boundary = &run_fixture.boundary;
    let key = ClosedRunConsumptionKey {
        scope: RunTerminalScope {
            domain: boundary.ctx.domain,
            repo: boundary.ctx.repo.expect("repo-scoped boundary"),
            run: boundary.run,
            native: HashAlg::Sha384,
            grant: boundary.grant.clone(),
        },
        terminal_op: boundary.terminal_op.clone(),
    };
    let mut run = ClosedRunAdmission::default();
    run.insert_replayed(ClosedRunConsumptionRecord {
        key,
        action_id: run_fixture.action_id.clone(),
        journal_seq: JSEQ + 1,
        request_outcome: OUTCOME,
    })
    .unwrap();
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("closedRunBinding")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at09_malformed_extra_authority_event_is_refused_before_group_publication() {
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let artifact = projection_event(3, 41, &[0x63; 48], &candidate);
    f.group = group_input(f.prestate.hwm.clone(), &[artifact, event(10, 42)], 3);
    f.usage.direct.journal_frames = 2;
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap_err();

    assert!(matches!(err, SealedInstallError::Wire(_)));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at09_direct_usage_reservation_must_cover_verified_group_frame_count() {
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let artifact = projection_event(3, 41, &[0x63; 48], &candidate);
    let land = land_preseal_and_frames(&candidate);
    let supported_non_projection = land.frames[1].clone();
    f.group = group_input(
        f.prestate.hwm.clone(),
        &[artifact, supported_non_projection],
        3,
    );
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap_err();

    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("usageFrameReservation")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at09_authority_event_sequence_must_match_frame_position() {
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let wrong_position = projection_event(3, 1, &[0x63; 48], &candidate);
    f.group = group_input(f.prestate.hwm.clone(), &[wrong_position], 3);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &install_input(&f, SealedInstallKind::NonLand),
    )
    .unwrap_err();

    assert!(matches!(err, SealedInstallError::Frame("event sequence")));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at09_usage_reservation_must_cover_measured_group_bytes() {
    let mut f = fixture();
    f.usage.direct.event_bytes = f.group.frame_bytes().len() as u64 - 1;
    f.usage.direct.history_bytes = 100_000;
    let input = install_input(&f, SealedInstallKind::NonLand);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("usageEventByteReservation")
    ));

    let mut f = fixture();
    f.usage.direct.event_bytes = 100_000;
    f.usage.direct.history_bytes = f.group.frame_bytes().len() as u64 - 1;
    let input = install_input(&f, SealedInstallKind::NonLand);
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("usageHistoryByteReservation")
    ));
    assert!(group.calls.is_empty());
    assert!(stop.calls.is_empty());
    assert!(quota.calls.is_empty());
    assert!(usage.calls.is_empty());
}

#[test]
fn at09_group_input_carries_exact_accounting_install_binding() {
    let f = fixture();
    let input = install_input(&f, SealedInstallKind::NonLand);
    let mut group = FakeGroup::default();
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: tuple(41, 344, 1),
        deny: 3,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota { calls: Vec::new() };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();
    install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();

    assert!(group.binding_calls.len() >= 2);
    let binding = group.binding_calls[0]
        .as_ref()
        .expect("binding persisted by composer");
    assert!(group
        .binding_calls
        .iter()
        .all(|other| other.as_ref() == Some(binding)));
    assert!(binding
        .windows(16)
        .any(|window| window == f.quota.id().as_bytes()));
    assert!(binding
        .windows(16)
        .any(|window| window == f.usage.id.as_bytes()));
}

#[test]
fn at15_committed_prefix_retry_after_later_hwm_skips_completed_stop_fence() {
    let f = fixture();
    let mut retry_prestate = f.prestate.clone();
    retry_prestate.hwm = Tuple {
        count: f.group.descriptor().new.count + 1,
        end: f.group.descriptor().new.end + 10,
        root: vec![8; 48],
    };
    retry_prestate.head_metadata.generation += 1;
    retry_prestate.deny_generation += 1;
    retry_prestate.policy_generation += 1;
    let mut input = install_input(&f, SealedInstallKind::NonLand);
    input.install_prestate = &retry_prestate;
    let mut group = FakeGroup {
        calls: Vec::new(),
        installed: true,
        checkpoint_calls: Vec::new(),
        binding_calls: Vec::new(),
    };
    let mut stop = FakeStop {
        calls: Vec::new(),
        hwm: retry_prestate.hwm.clone(),
        deny: 4,
        conflict: false,
        closed: false,
    };
    let mut quota = FakeQuota {
        calls: vec!["quota"],
    };
    let mut usage = FakeUsage { calls: Vec::new() };
    let mut run = ClosedRunAdmission::default();

    let report = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap();

    assert_eq!(report.group_outcome, GroupInstallOutcome::AlreadyInstalled);
    assert_eq!(report.stop_receipt, None);
    assert!(stop.calls.is_empty());
    assert_eq!(quota.calls, ["quota", "quota"]);
    assert_eq!(usage.calls, ["usage"]);
}

#[test]
fn at09_event_predecessor_must_link_committed_tip_and_frames() {
    let f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    let artifact = projection_event(3, 41, &[0x63; 48], &candidate);
    let mut input = install_input(&f, SealedInstallKind::NonLand);
    input.group = unchained_group_input(f.prestate.hwm.clone(), &[artifact], 3);
    let (mut group, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::Frame("event predecessor")
    ));
    assert!(group.calls.is_empty());

    let mut missing_tip = install_input(&f, SealedInstallKind::NonLand);
    missing_tip.committed_tip_header = None;
    let (mut group, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &missing_tip,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("committedTipHeader")
    ));
}

#[test]
fn at09_usage_reservation_durable_domain_must_match_install_scope() {
    let mut f = fixture();
    f.usage.domain = [0xd1; 16];
    let input = install_input(&f, SealedInstallKind::NonLand);
    let (mut group, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("usageScope")
    ));
    assert!(group.calls.is_empty());
}

#[test]
fn at09_quota_reservation_must_cover_measured_journal_descriptor_and_binding_bytes() {
    let low_journal = RetainedBytes {
        journal_frame_bytes: 1,
        descriptor_bytes: 1_024,
        ..RetainedBytes::default()
    };
    let f = fixture_native_with_retained(NativeHash::Sha384, low_journal);
    let input = install_input(&f, SealedInstallKind::NonLand);
    let (mut group, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("quotaJournalFrameReservation")
    ));
    assert!(group.calls.is_empty());

    let low_descriptor = RetainedBytes {
        journal_frame_bytes: 2_000,
        descriptor_bytes: 1,
        ..RetainedBytes::default()
    };
    let f = fixture_native_with_retained(NativeHash::Sha384, low_descriptor);
    let input = install_input(&f, SealedInstallKind::NonLand);
    let (mut group, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let err = install_fenced_sealed(
        &mut lanes(&mut group, &mut stop, &mut quota, &mut usage, &mut run),
        &input,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        SealedInstallError::MalformedInput("quotaDescriptorReservation")
    ));
    assert!(group.calls.is_empty());
}

#[test]
fn atc19_closed_run_presence_and_identity_change_the_durable_install_binding() {
    let mut run_fixture = run_fixture();
    let mut f = fixture();
    let candidate = f.prepared.candidate_native_digest().to_vec();
    run_fixture.action_id = TypedId {
        alg: HashAlg::Sha384,
        digest: candidate.clone(),
    };
    let land = land_preseal_and_frames(&candidate);
    f.group = group_input(f.prestate.hwm.clone(), &land.frames, 3);
    f.usage.direct.journal_frames = 2;

    let mut none_input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut none_input, &land);
    let (mut group_none, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let _ = install_fenced_sealed(
        &mut lanes(&mut group_none, &mut stop, &mut quota, &mut usage, &mut run),
        &none_input,
    );
    let none_binding = group_none.binding_calls[0]
        .as_ref()
        .expect("binding without closed run")
        .clone();

    let mut some_input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut some_input, &land);
    some_input.closed_run = Some(run_fixture.input(RunAttemptDisposition::Land));
    let (mut group_some, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let _ = install_fenced_sealed(
        &mut lanes(&mut group_some, &mut stop, &mut quota, &mut usage, &mut run),
        &some_input,
    );
    let some_binding = group_some.binding_calls[0]
        .as_ref()
        .expect("binding with closed run")
        .clone();

    assert_ne!(none_binding, some_binding);
    assert_eq!(none_binding[272], 0);
    assert_eq!(some_binding[272], 1);
    assert_eq!(
        some_binding.len(),
        none_binding.len() + NativeHash::Sha384.width()
    );

    let mut altered = run_fixture.clone();
    altered.boundary.terminal_op[0] ^= 1;
    let mut altered_input = install_input(&f, SealedInstallKind::Land);
    attach_land_seal(&mut altered_input, &land);
    altered_input.closed_run = Some(altered.input(RunAttemptDisposition::Land));
    let (mut group_altered, mut stop, mut quota, mut usage, mut run) = blank_lanes();
    let _ = install_fenced_sealed(
        &mut lanes(
            &mut group_altered,
            &mut stop,
            &mut quota,
            &mut usage,
            &mut run,
        ),
        &altered_input,
    );
    let altered_binding = group_altered.binding_calls[0]
        .as_ref()
        .expect("binding with altered closed run")
        .clone();
    assert_ne!(some_binding, altered_binding);
}
