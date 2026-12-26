use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_RFC, ALG_STRICT};
use pqvcs_wire::roster_transition::{RosterEpochScope, RosterPolicyPin, MAX_TRANSITIONS_PER_PATH};
use pqvcs_wire::sha384;
use pqvcs_wire::signer_roster::Roster;
use pqvcs_wire::EvidenceKind;
use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{put_b, Ctx, SignedHeader, TypedId};
use pqvcs_server_ops::m8_cutover::{
    evaluate_restore, nonzero48, resolve_uncertain_commit, validate_unit_transition_package,
    AbortReason, CheckpointOverlapProof, CompatibilityCapability, CompatibilityUnitPin,
    CutoverDurableState, CutoverError, CutoverPhase, CutoverPlan, HistoryRetentionFloor,
    InventoryEntry, PeerCapabilityReport, PeerRole, PendingIntent, ProfilePin, ReadAdmission,
    ReadClass, RestoreDisposition, RestoreQuarantine, RollbackDecision, RolloutInventory,
    ShadowControlComparison, ShadowControlOutcome, ShadowReadiness, ShadowWindow,
    TransitionCheckpoint, TransitionLink, TransitionPathState, UncertainCommitResolution,
    WriteAdmission, WriteClass, WriteRequest, LEGACY_WRITER_VERSION, M8_SHADOW_WINDOW_MAX_MS,
    M8_UNIT_TRANSITION_PACKAGE_BYTES, PROTECTED_WRITER_VERSION,
};
use pqvcs_wire::roster_transition::RosterTransition;
use pqvcs_wire::signer_roster::Operator;
use pqvcs_wire_test_support::rec_codec as e;

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TEAM: [u8; 16] = [9; 16];
const LOG: [u8; 16] = [7; 16];
const TARGET: &[u8] = b"target-alpha";
const ORIGIN: &[u8] = b"log.example/roster";
const SIGNER: [u8; 48] = [77; 48];
const POLICY_ID: [u8; 48] = [31; 48];

fn strict_pk(fill: u8) -> Vec<u8> {
    [e::b(b"ML-DSA-87"), e::b(&vec![fill; 2592])].concat()
}

fn composite_pk(pq: u8, traditional: u8) -> Vec<u8> {
    let public = [vec![pq; 2592], vec![traditional; 97]].concat();
    [e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat()
}

fn operator(id: u8, strict_fill: u8, monitor: Vec<u8>) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: vec![vec![id, 0xaa]],
        strict_pk: Some(strict_pk(strict_fill)),
        monitor_pk: monitor,
    }
}

fn roster(epoch: u64) -> Roster {
    let rotating = u8::try_from(epoch % 200).unwrap() + 20;
    Roster {
        log: LOG,
        origin: ORIGIN.to_vec(),
        epoch,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, 1, composite_pk(11, 12)),
            operator(2, 2, composite_pk(13, 14)),
            operator(3, 3, strict_pk(15)),
            operator(4, rotating, composite_pk(16, 17)),
        ],
    }
}

fn scope() -> RosterEpochScope {
    RosterEpochScope {
        authority_domain: DOMAIN,
        journal: JOURNAL,
        repository: REPO,
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: LOG,
        origin: ORIGIN.to_vec(),
    }
}

fn policy(epoch: u64) -> RosterPolicyPin {
    let fill = u8::try_from(epoch % 200).unwrap() + 40;
    RosterPolicyPin {
        policy_id: POLICY_ID,
        digest: [fill; 48],
        epoch,
    }
}

fn strict_profile() -> ProfilePin {
    ProfilePin::new(Profile::Strict, ALG_STRICT.to_vec(), vec![SIGNER]).unwrap()
}

fn default_profile() -> ProfilePin {
    ProfilePin::new(
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        vec![[0xf5; 48], [0xae; 48]],
    )
    .unwrap()
}

fn genesis_path() -> TransitionPathState {
    let roster_bytes = roster(0).encode().unwrap();
    TransitionPathState::genesis_from_roster(&roster_bytes, scope(), policy(7), strict_profile())
        .unwrap()
}

fn header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: ALG_STRICT.to_vec(),
        key_ids: vec![SIGNER],
        profile_offset: 0,
    }
}

fn root(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn build_transition(path: &TransitionPathState) -> RosterTransition {
    let from_epoch = path.current_roster_epoch();
    let to_epoch = from_epoch + 1;
    let next_roster_bytes = roster(to_epoch).encode().unwrap();
    let cut_size = from_epoch + 11;
    RosterTransition {
        header: header(),
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: LOG,
            policy_epoch: 7 + to_epoch,
        },
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: LOG,
        origin: ORIGIN.to_vec(),
        prior_policy_digest: path.current_policy().digest,
        from_epoch,
        from_roster: path.current_roster_digest(),
        previous_transition: path.current_transition_id(),
        to_epoch,
        to_roster: sha384(&next_roster_bytes),
        next_roster_bytes,
        last_old_size: cut_size,
        last_old_root: root(90 + u8::try_from(from_epoch % 20).unwrap()),
        last_old_receipt: [80 + u8::try_from(from_epoch % 20).unwrap(); 48],
    }
}

fn frame_package(transition: &RosterTransition, evidence_len: usize) -> Vec<u8> {
    let payload = transition.encode().unwrap();
    let mut out = Vec::new();
    put_b(&mut out, &payload).unwrap();
    put_b(&mut out, ALG_STRICT).unwrap();
    put_b(&mut out, b"valid signature").unwrap();
    put_b(&mut out, &vec![0x42; evidence_len]).unwrap();
    put_b(&mut out, b"policy").unwrap();
    out
}

fn next_link(path: &TransitionPathState) -> TransitionLink {
    let transition = build_transition(path);
    let package = frame_package(&transition, 9);
    TransitionLink::from_canonical_package(
        &package,
        policy(7 + transition.to_epoch),
        strict_profile(),
    )
    .unwrap()
}

fn append_link(path: &mut TransitionPathState) {
    let link = next_link(path);
    path.record_verified_transition(link).unwrap();
}

fn unit(profile: ProfilePin) -> CompatibilityUnitPin {
    let entries = CompatibilityCapability::ALL
        .iter()
        .enumerate()
        .map(|(index, capability)| (*capability, [10 + index as u8; 48]))
        .collect::<Vec<_>>();
    CompatibilityUnitPin::new(profile, &entries).unwrap()
}

fn inventory() -> RolloutInventory {
    RolloutInventory::new(vec![
        InventoryEntry {
            instance: [1; 16],
            role: PeerRole::Reader,
        },
        InventoryEntry {
            instance: [2; 16],
            role: PeerRole::Writer,
        },
        InventoryEntry {
            instance: [3; 16],
            role: PeerRole::Worker,
        },
        InventoryEntry {
            instance: [4; 16],
            role: PeerRole::RecoveryImage,
        },
        InventoryEntry {
            instance: [5; 16],
            role: PeerRole::Operator,
        },
    ])
    .unwrap()
}

fn all_capabilities() -> BTreeSet<CompatibilityCapability> {
    CompatibilityCapability::ALL.iter().copied().collect()
}

fn capability_digests() -> BTreeMap<CompatibilityCapability, [u8; 48]> {
    CompatibilityCapability::ALL
        .iter()
        .enumerate()
        .map(|(index, capability)| (*capability, [10 + index as u8; 48]))
        .collect()
}

fn capability_digests_without(
    missing: CompatibilityCapability,
) -> BTreeMap<CompatibilityCapability, [u8; 48]> {
    let mut digests = capability_digests();
    digests.remove(&missing);
    digests
}

fn report(instance: u8, role: PeerRole, profile: ProfilePin) -> PeerCapabilityReport {
    let sequence = match role {
        PeerRole::Reader => 10,
        PeerRole::Writer => 20,
        PeerRole::Worker => 30,
        PeerRole::RecoveryImage => 40,
        PeerRole::Operator => 50,
    };
    PeerCapabilityReport::new(
        [instance; 16],
        all_capabilities(),
        capability_digests(),
        profile,
        sequence,
        false,
    )
    .unwrap()
}

fn full_readiness(profile: ProfilePin) -> ShadowReadiness {
    ShadowReadiness::new(
        vec![
            report(1, PeerRole::Reader, profile.clone()),
            report(2, PeerRole::Writer, profile.clone()),
            report(3, PeerRole::Worker, profile.clone()),
            report(4, PeerRole::RecoveryImage, profile.clone()),
            report(5, PeerRole::Operator, profile),
        ],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap()
}

fn cutover_plan(review_fill: u8) -> CutoverPlan {
    CutoverPlan::new(
        unit(strict_profile()),
        ShadowWindow::new(1_000, 1_000 + M8_SHADOW_WINDOW_MAX_MS).unwrap(),
        inventory(),
        PROTECTED_WRITER_VERSION,
        [review_fill; 48],
    )
    .unwrap()
}

fn history_floor(strict_native_heads: bool) -> HistoryRetentionFloor {
    HistoryRetentionFloor {
        oldest_policy_epoch: 0,
        oldest_roster_epoch: 0,
        oldest_receipt_sequence: 0,
        strict_native_heads_required: strict_native_heads,
        dependency_kinds: HistoryRetentionFloor::required_dependency_kinds(strict_native_heads),
        export_closure_digest: [77; 48],
        requires_private_key: false,
    }
}

fn prepared_state() -> (CutoverDurableState, ShadowReadiness, TransitionPathState) {
    let mut state = CutoverDurableState::new();
    let readiness = full_readiness(strict_profile());
    let plan = cutover_plan(88);
    state.open_shadow(plan, &readiness, 1_000).unwrap();
    state
        .fence_target_for_activation(&readiness, 1_500)
        .unwrap();
    let mut path = genesis_path();
    append_link(&mut path);
    append_link(&mut path);
    (state, readiness, path)
}

fn overlap_for(path: &TransitionPathState) -> CheckpointOverlapProof {
    CheckpointOverlapProof {
        prior_anchor_outcome_digest: path.current_outcome_digest(),
        checkpoint_outcome_digest: path.current_outcome_digest(),
        prior_anchor_export_digest: [201; 48],
        checkpoint_export_digest: [202; 48],
        retained_history_digest: path.retained_history_digest(),
    }
}

mod part_1;
mod part_2;
