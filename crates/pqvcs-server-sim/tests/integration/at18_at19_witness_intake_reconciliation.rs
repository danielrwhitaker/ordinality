//! Task 4.33 witness/intake reconciliation. Feature: m4-server-core,
//! AT-18/AT-19, requirements 7.1/7.3/7.6. Independent gossip, separate
//! obligation/pair/check clocks, quorum intersections, crash recovery and
//! fail-closed protected writes.

use std::collections::BTreeSet;

use pqvcs_server_core::publication_pair::PublicationClockPins;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::storage::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_core::time::TimeIntervalMs;
use pqvcs_server_core::witness_intake_reconciliation::{
    IntakeObligation, MonitorCheckQuorum, ObligationCoverage, PairClockObservation,
    ProtectedWriteRefusal, QuorumLinkStatus, ReconciliationError, ReconciliationMutationOutcome,
    ReconciliationPaths, WitnessGossip, WitnessGossipOutcome, WitnessIntakeReconciliation,
    WitnessIntakeReconciliationPin, WitnessedPairHead, MAX_TRACKED_HEADS,
};
use pqvcs_server_sim::SimFs;

use crate::common::fill_id as id;
const DOMAIN: [u8; 16] = [0xd0; 16];
const ACCOUNT: [u8; 16] = [0xa0; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const ROSTER_HASH: [u8; 48] = [0x44; 48];
const ROSTER_EPOCH: u64 = 7;

fn ivl(lo: u64, hi: u64) -> TimeIntervalMs {
    TimeIntervalMs::new(lo, hi).expect("test interval")
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> ReconciliationPaths {
    ReconciliationPaths::new(path("m4/at18-at19-witness-intake/state.bin")).expect("paths")
}

pub(crate) fn pin() -> WitnessIntakeReconciliationPin {
    WitnessIntakeReconciliationPin {
        domain: DOMAIN,
        account: ACCOUNT,
        origin: ORIGIN.to_vec(),
        roster_hash: ROSTER_HASH,
        roster_epoch: ROSTER_EPOCH,
        roster_operators: vec![[1; 16], [2; 16], [3; 16], [4; 16]],
        quorum_q: 3,
        fault_f: 1,
        native_hash: HashAlg::Sha384,
        pair_max_age_ms: 100,
        check_max_age_ms: 50,
    }
}

pub(crate) fn head(serial: u64, fill: u8) -> WitnessedPairHead {
    let anchor_position = serial.saturating_sub(1).saturating_mul(2);
    let dependent_position = anchor_position.saturating_add(1);
    let checkpoint_ms = serial.saturating_mul(1_000);
    WitnessedPairHead {
        head: id(fill),
        heartbeat_serial: serial,
        publication_size: dependent_position.saturating_add(1),
        publication_root: [fill; 32],
        publication_note_digest32: [fill.wrapping_add(9); 32],
        native_size: serial.saturating_mul(10),
        native_root: id(fill.wrapping_add(1)),
        anchor_position,
        anchor_payload: id(fill.wrapping_add(2)),
        dependent_position,
        dependent_payload: id(fill.wrapping_add(3)),
        checkpoint_ms,
        covered_through_ms: checkpoint_ms.saturating_sub(10),
    }
}

fn operators(pin: &WitnessIntakeReconciliationPin, indexes: &[usize]) -> BTreeSet<[u8; 16]> {
    indexes
        .iter()
        .filter_map(|index| pin.roster_operators.get(*index).copied())
        .collect()
}

fn gossip(
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
    operator_index: usize,
    evidence_fill: u8,
) -> WitnessGossip {
    WitnessGossip {
        domain: DOMAIN,
        origin: ORIGIN.to_vec(),
        roster_hash: ROSTER_HASH,
        roster_epoch: ROSTER_EPOCH,
        operator: pin.roster_operators[operator_index],
        evidence_id: id(evidence_fill),
        head: head.clone(),
    }
}

fn establish_witness(
    client: &mut WitnessIntakeReconciliation<&mut SimFs>,
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
    evidence_base: u8,
) {
    for operator_index in 0..3 {
        let evidence_fill = evidence_base.wrapping_add(operator_index as u8);
        client
            .observe_witness_gossip(&gossip(pin, head, operator_index, evidence_fill))
            .expect("independent witness gossip");
    }
}

fn pair_observation(head: &WitnessedPairHead) -> PairClockObservation {
    PairClockObservation {
        domain: DOMAIN,
        origin: ORIGIN.to_vec(),
        roster_hash: ROSTER_HASH,
        roster_epoch: ROSTER_EPOCH,
        head: head.head.clone(),
        clocks: PublicationClockPins {
            complete_tree_size: head.publication_size,
            complete_tree_root: head.publication_root.to_vec(),
            covered_through_ms: head.covered_through_ms,
            checkpoint_ms: Some(head.checkpoint_ms),
            heartbeat_serial: Some(head.heartbeat_serial),
            next_idle_tick_ms: 60_000,
        },
    }
}

fn check_for(
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
    interval: TimeIntervalMs,
) -> MonitorCheckQuorum {
    MonitorCheckQuorum {
        domain: DOMAIN,
        account: ACCOUNT,
        origin: ORIGIN.to_vec(),
        roster_hash: ROSTER_HASH,
        roster_epoch: ROSTER_EPOCH,
        note_digest32: head.publication_note_digest32,
        j_head: id(0x70),
        cut_size: head.native_size,
        cut_root: head.native_root.clone(),
        policy: id(0x71),
        interval,
        operators: operators(pin, &[0, 1, 2]),
    }
}

pub(crate) fn obligation() -> IntakeObligation {
    IntakeObligation {
        domain: DOMAIN,
        account: ACCOUNT,
        lineage: [0xbb; 16],
        serial: 3,
        stop_payload: id(0x51),
        issue_j_head: id(0x52),
        policy: id(0x53),
        first_observation: ivl(950, 960),
        coverage_deadline_ms: 2_000,
    }
}

pub(crate) fn coverage(head: &WitnessedPairHead) -> ObligationCoverage {
    ObligationCoverage {
        domain: DOMAIN,
        account: ACCOUNT,
        serial: 3,
        covering_head: head.head.clone(),
        covered_through_ms: head.covered_through_ms,
    }
}

pub(crate) fn state_bytes(client: &mut WitnessIntakeReconciliation<&mut SimFs>) -> Vec<u8> {
    client
        .storage_mut()
        .volatile_bytes(&path("m4/at18-at19-witness-intake/state.bin"))
        .expect("reconciliation state bytes")
        .to_vec()
}

fn bootstrap<'a>(
    fs: &'a mut SimFs,
    pin: &WitnessIntakeReconciliationPin,
) -> WitnessIntakeReconciliation<&'a mut SimFs> {
    WitnessIntakeReconciliation::bootstrap(fs, paths(), pin.clone()).expect("bootstrap")
}

fn open<'a>(
    fs: &'a mut SimFs,
    pin: &WitnessIntakeReconciliationPin,
) -> WitnessIntakeReconciliation<&'a mut SimFs> {
    WitnessIntakeReconciliation::open(fs, paths(), pin.clone()).expect("open")
}

pub(crate) fn ready_client<'a>(
    fs: &'a mut SimFs,
    pin: &WitnessIntakeReconciliationPin,
    head: &WitnessedPairHead,
) -> WitnessIntakeReconciliation<&'a mut SimFs> {
    let mut client = bootstrap(fs, pin);
    establish_witness(&mut client, pin, head, 0x20);
    assert_eq!(
        client
            .observe_pair_clock(&pair_observation(head))
            .expect("pair clock"),
        ReconciliationMutationOutcome::Recorded
    );
    assert_eq!(
        client
            .observe_check_quorum(&check_for(pin, head, ivl(980, 990)))
            .expect("check quorum"),
        ReconciliationMutationOutcome::Recorded
    );
    client
}

#[test]
fn at19_independent_gossip_forms_quorum_and_allows_only_fully_reconciled_write() {
    let pin = pin();
    let head = head(1, 0x31);
    let mut fs = SimFs::new();
    {
        let mut client = bootstrap(&mut fs, &pin);
        let cold = client.evaluate_protected_write(ivl(1_010, 1_020));
        assert!(!cold.write_allowed());
        assert!(cold
            .refusals
            .contains(&ProtectedWriteRefusal::NoWitnessQuorum));
        assert!(cold
            .refusals
            .contains(&ProtectedWriteRefusal::PairClockUnknown));
        assert!(cold
            .refusals
            .contains(&ProtectedWriteRefusal::CheckClockUnknown));

        for (operator_index, expected_quorum) in [(0, false), (1, false), (2, true)] {
            let report = client
                .observe_witness_gossip(&gossip(
                    &pin,
                    &head,
                    operator_index,
                    0x20u8.wrapping_add(operator_index as u8),
                ))
                .expect("independent gossip object");
            assert_eq!(report.outcome, WitnessGossipOutcome::Stored);
            assert_eq!(report.quorum_met, expected_quorum);
        }
        let historical = client.verify_historical(&head.head);
        assert!(historical.verified);
        assert_eq!(historical.operator_count, 3);

        assert_eq!(
            client
                .observe_pair_clock(&pair_observation(&head))
                .expect("complete pair clock"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(
            client
                .observe_check_quorum(&check_for(&pin, &head, ivl(980, 990)))
                .expect("write-enabling monitor check"),
            ReconciliationMutationOutcome::Recorded
        );

        let evaluation = client.evaluate_protected_write(ivl(1_010, 1_020));
        assert_eq!(evaluation.refusals, Vec::new());
        assert!(evaluation.write_allowed());
        assert_eq!(evaluation.witness_check_intersection_size, Some(3));
    }

    let reopened = open(&mut fs, &pin);
    assert!(reopened.verify_historical(&head.head).verified);
    assert_eq!(
        reopened
            .pair_clock()
            .expect("pair clock")
            .covered_through_ms,
        990
    );
    assert_eq!(
        reopened.check_clock().expect("check clock").interval,
        ivl(980, 990)
    );
    assert!(reopened
        .evaluate_protected_write(ivl(1_010, 1_020))
        .write_allowed());
}

#[test]
fn at19_out_of_order_gossip_relinks_and_exact_replay_is_inert() {
    let pin = pin();
    let first = head(1, 0x41);
    let second = head(2, 0x42);
    let mut fs = SimFs::new();
    let mut client = bootstrap(&mut fs, &pin);

    establish_witness(&mut client, &pin, &second, 0x30);
    assert_eq!(
        client.verify_historical(&second.head).unknown_reason,
        None,
        "the first retained quorum is the client's chain root"
    );
    establish_witness(&mut client, &pin, &first, 0x40);
    let second_history = client.verify_historical(&second.head);
    assert!(second_history.verified);
    assert_eq!(second_history.chain_intersection_size, Some(3));
    let report = client
        .observe_witness_gossip(&gossip(&pin, &second, 3, 0x33))
        .expect("extra independent operator evidence");
    assert_eq!(report.operator_count, 4);
    assert_eq!(report.link_status, QuorumLinkStatus::Linked);

    let before = state_bytes(&mut client);
    let replay = client
        .observe_witness_gossip(&gossip(&pin, &second, 0, 0x30))
        .expect("exact object replay");
    assert_eq!(replay.outcome, WitnessGossipOutcome::Replayed);
    assert_eq!(state_bytes(&mut client), before);

    let mut wrong_operator = gossip(&pin, &second, 1, 0x30);
    wrong_operator.operator = pin.roster_operators[1];
    assert_eq!(
        client
            .observe_witness_gossip(&wrong_operator)
            .expect_err("same evidence object cannot change operator"),
        ReconciliationError::Conflict("gossipEvidence")
    );
    assert_eq!(state_bytes(&mut client), before);

    let conflicting = head(1, 0x49);
    assert_eq!(
        client
            .observe_witness_gossip(&gossip(&pin, &conflicting, 0, 0x50))
            .expect_err("same serial with different bytes conflicts"),
        ReconciliationError::ConflictingHead
    );
    assert_eq!(state_bytes(&mut client), before);
}

#[test]
fn at18_incomplete_pair_never_refreshes_pair_or_any_other_clock() {
    let pin = pin();
    let head = head(1, 0x51);
    let mut fs = SimFs::new();
    let mut client = bootstrap(&mut fs, &pin);
    establish_witness(&mut client, &pin, &head, 0x20);
    let before = state_bytes(&mut client);

    let mut incomplete = pair_observation(&head);
    incomplete.clocks.checkpoint_ms = None;
    assert_eq!(
        client
            .observe_pair_clock(&incomplete)
            .expect_err("reservation-like incomplete clock input is refused"),
        ReconciliationError::IncompletePairClock
    );
    assert_eq!(state_bytes(&mut client), before);
    assert!(client.pair_clock().is_none());

    let mut wrong_shape = pair_observation(&head);
    wrong_shape.clocks.covered_through_ms = head.covered_through_ms.saturating_add(1);
    assert_eq!(
        client
            .observe_pair_clock(&wrong_shape)
            .expect_err("clock input must exact-match the witnessed complete head"),
        ReconciliationError::PairClockMismatch
    );
    assert_eq!(state_bytes(&mut client), before);

    assert_eq!(
        client
            .observe_pair_clock(&pair_observation(&head))
            .expect("complete pair clock"),
        ReconciliationMutationOutcome::Recorded
    );
    let pair_after = client.pair_clock().expect("pair clock").clone();
    assert_eq!(pair_after.checkpoint_ms, 1_000);
    assert_eq!(pair_after.covered_through_ms, 990);
    assert!(client.check_clock().is_none());

    let replay = client
        .observe_pair_clock(&pair_observation(&head))
        .expect("exact complete-pair replay");
    assert_eq!(replay, ReconciliationMutationOutcome::Replayed);
    assert_eq!(
        client.pair_clock().expect("pair clock").next_idle_tick_ms,
        60_000,
        "re-serving the same pair cannot renew the idle clock"
    );
}

#[test]
fn at19_uncovered_obligation_blocks_write_until_exact_coverage_is_reconciled() {
    let pin = pin();
    let head = head(1, 0x61);
    let mut fs = SimFs::new();
    {
        let mut client = ready_client(&mut fs, &pin, &head);
        assert!(client
            .evaluate_protected_write(ivl(1_010, 1_020))
            .write_allowed());

        assert_eq!(
            client
                .observe_obligation(&obligation())
                .expect("new intake obligation"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(client.uncovered_obligation_count(), 1);
        let blocked = client.evaluate_protected_write(ivl(1_010, 1_020));
        assert!(!blocked.write_allowed());
        assert!(blocked
            .refusals
            .contains(&ProtectedWriteRefusal::UncoveredObligations));
        assert!(client.verify_historical(&head.head).verified);

        let mut insufficient = coverage(&head);
        insufficient.covered_through_ms = 959;
        let before = state_bytes(&mut client);
        assert_eq!(
            client
                .cover_obligation(&insufficient)
                .expect_err("coverage before first observation is insufficient"),
            ReconciliationError::InsufficientCoverage
        );
        assert_eq!(state_bytes(&mut client), before);

        let pair_before = client.pair_clock().expect("pair clock").clone();
        let check_before = client.check_clock().expect("check clock").clone();
        assert_eq!(
            client
                .cover_obligation(&coverage(&head))
                .expect("verified obligation coverage"),
            ReconciliationMutationOutcome::Recorded
        );
        assert_eq!(client.uncovered_obligation_count(), 0);
        assert_eq!(
            client.obligation_clock().map(|(watermark, _)| *watermark),
            Some(990)
        );
        assert_eq!(client.pair_clock().expect("pair clock"), &pair_before);
        assert_eq!(client.check_clock().expect("check clock"), &check_before);
        assert!(client
            .evaluate_protected_write(ivl(1_010, 1_020))
            .write_allowed());
        assert_eq!(
            client
                .cover_obligation(&coverage(&head))
                .expect("exact coverage replay"),
            ReconciliationMutationOutcome::Replayed
        );
    }

    let reopened = open(&mut fs, &pin);
    assert_eq!(reopened.uncovered_obligation_count(), 0);
    assert!(reopened
        .evaluate_protected_write(ivl(1_010, 1_020))
        .write_allowed());
}

#[test]
fn at19_historical_verification_survives_unknown_or_stale_live_clocks() {
    let pin = pin();
    let head = head(1, 0x71);
    let mut fs = SimFs::new();
    let mut client = bootstrap(&mut fs, &pin);
    establish_witness(&mut client, &pin, &head, 0x20);
    assert_eq!(
        client
            .observe_pair_clock(&pair_observation(&head))
            .expect("pair clock"),
        ReconciliationMutationOutcome::Recorded
    );

    assert!(client.verify_historical(&head.head).verified);
    let unknown = client.evaluate_protected_write(ivl(1_010, 1_020));
    assert!(!unknown.write_allowed());
    assert!(unknown
        .refusals
        .contains(&ProtectedWriteRefusal::CheckClockUnknown));

    let mut mismatched = check_for(&pin, &head, ivl(980, 990));
    mismatched.note_digest32 = [0xee; 32];
    assert_eq!(
        client
            .observe_check_quorum(&mismatched)
            .expect("well-formed but unreconciled check quorum"),
        ReconciliationMutationOutcome::Recorded
    );
    let mismatch = client.evaluate_protected_write(ivl(1_010, 1_020));
    assert!(!mismatch.write_allowed());
    assert!(mismatch
        .refusals
        .contains(&ProtectedWriteRefusal::WitnessCheckMismatch));
    assert!(client.verify_historical(&head.head).verified);

    assert_eq!(
        client
            .observe_check_quorum(&check_for(&pin, &head, ivl(980, 990)))
            .expect_err("same-time check evidence cannot silently replace a conflict"),
        ReconciliationError::ConflictingCheck
    );
    assert_eq!(
        client
            .observe_check_quorum(&check_for(&pin, &head, ivl(991, 995)))
            .expect("newer correctly reconciled check"),
        ReconciliationMutationOutcome::Recorded
    );
    assert!(client
        .evaluate_protected_write(ivl(1_000, 1_010))
        .write_allowed());

    let stale = client.evaluate_protected_write(ivl(1_200, 1_210));
    assert!(!stale.write_allowed());
    assert!(stale
        .refusals
        .contains(&ProtectedWriteRefusal::PairClockStale));
    assert!(stale
        .refusals
        .contains(&ProtectedWriteRefusal::CheckClockStale));
    assert!(
        client.verify_historical(&head.head).verified,
        "stale live clocks do not erase verified history"
    );
}

#[test]
fn at18_every_crash_point_reopens_old_or_new_gossip_state_and_retry_is_safe() {
    let pin = pin();
    let head = head(1, 0x81);
    let mut seed = SimFs::new();
    drop(bootstrap(&mut seed, &pin));
    let input = gossip(&pin, &head, 0, 0x20);

    let runs = seed
        .enumerate_crashes(|fs| {
            let mut client = WitnessIntakeReconciliation::open(fs, paths(), pin.clone())
                .expect("open before crash probe");
            client
                .observe_witness_gossip(&input)
                .expect("crash-probe witness gossip");
        })
        .expect("enumerate reconciliation crash points");
    assert!(!runs.is_empty());

    let mut saw_old = false;
    let mut saw_new = false;
    for run in runs {
        let mut fs = run.into_fs();
        let mut client = open(&mut fs, &pin);
        match client.verify_historical(&head.head).operator_count {
            0 => saw_old = true,
            1 => saw_new = true,
            other => panic!("unexpected operator count after crash: {other}"),
        }
        client
            .observe_witness_gossip(&input)
            .expect("post-crash exact retry is safe whether old or new survived");
        assert_eq!(client.verify_historical(&head.head).operator_count, 1);
    }
    assert!(saw_old, "crash matrix includes the pre-publish state");
    assert!(saw_new, "crash matrix includes the synced successor");
}

#[test]
fn at19_stale_writer_cannot_overwrite_external_compare_and_publish_winner() {
    let pin = pin();
    let head = head(1, 0x91);
    let mut fs = SimFs::new();
    let mut client = bootstrap(&mut fs, &pin);
    let original = state_bytes(&mut client);
    let state_path = path("m4/at18-at19-witness-intake/state.bin");
    let metadata = client
        .storage_mut()
        .stat(&state_path)
        .expect("state metadata");
    client
        .storage_mut()
        .publish(
            &state_path,
            &original,
            PublishMode::ReplaceExpected {
                generation: metadata.generation,
                fence: metadata.fence,
            },
        )
        .expect("external writer wins compare-and-publish race");

    let error = client
        .observe_witness_gossip(&gossip(&pin, &head, 0, 0x20))
        .expect_err("stale in-memory generation cannot overwrite winner");
    assert!(
        error.code() == "ERR_STORAGE_GENERATION_MISMATCH"
            || error.code() == "ERR_STORAGE_FENCE_MISMATCH",
        "unexpected CAS refusal {}",
        error.code()
    );
    assert_eq!(state_bytes(&mut client), original);
    assert!(client.verify_historical(&head.head).operator_count == 0);
}

#[test]
fn at19_witness_capacity_refuses_before_mutation() {
    let pin = pin();
    let mut fs = SimFs::new();
    let mut client = bootstrap(&mut fs, &pin);
    for serial in 1..=u64::try_from(MAX_TRACKED_HEADS).expect("small capacity") {
        let item = head(serial, serial as u8);
        client
            .observe_witness_gossip(&gossip(&pin, &item, 0, serial as u8))
            .expect("retained witness head");
    }
    let before = state_bytes(&mut client);
    let extra = head(
        u64::try_from(MAX_TRACKED_HEADS)
            .expect("small capacity")
            .saturating_add(1),
        0xf0,
    );
    assert_eq!(
        client
            .observe_witness_gossip(&gossip(&pin, &extra, 0, 0xf1))
            .expect_err("full witness history refuses before mutation"),
        ReconciliationError::WitnessCapacity
    );
    assert_eq!(state_bytes(&mut client), before);
}

#[test]
fn at19_newer_single_operator_head_makes_protected_write_unknown() {
    let pin = pin();
    let first_head = head(1, 0xa1);
    let newer = head(2, 0xa2);
    let mut fs = SimFs::new();
    let mut client = ready_client(&mut fs, &pin, &first_head);
    assert!(client
        .evaluate_protected_write(ivl(1_010, 1_020))
        .write_allowed());

    assert_eq!(
        client
            .observe_witness_gossip(&gossip(&pin, &newer, 0, 0xb0))
            .expect("authenticated but insufficient newer witness evidence")
            .outcome,
        WitnessGossipOutcome::Stored
    );
    let evaluation = client.evaluate_protected_write(ivl(1_010, 1_020));
    assert!(!evaluation.write_allowed());
    assert!(evaluation
        .refusals
        .contains(&ProtectedWriteRefusal::WitnessHeadReconciliationUnknown));

    establish_witness(&mut client, &pin, &newer, 0xb1);
    assert!(client.verify_historical(&newer.head).verified);
}
