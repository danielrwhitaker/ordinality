//! Task 4.29 W/C publication recovery. Feature: m4-server-core,
//! AT-02 / AT-18 / AT-19, requirements 4.3 / 7.1.

use aws_lc_rs::digest;
use pqvcs_server_core::checkpoint_v2::CheckpointKind;
use pqvcs_server_core::checkpoint_v2::CheckpointPin;
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::{
    ProfileSet, PublicationCadence, PublicationCause, PublicationCut, PublicationHeadRecovery,
    PublicationLeafRecovery, PublicationOutcome, PublicationPairError, PublicationPairInput,
    PublicationPairPublisher, PublicationPaths, PublicationPins, PublicationRecoveryStatus,
    PublicationReservationStage, StoragePath,
};
use pqvcs_server_sim::SimFs;

use crate::common::{b, RingNativeHasher as Hasher};
const DOMAIN: [u8; 16] = [0xd0; 16];
const IDENTITY_LOG: [u8; 16] = [0x11; 16];
const JOURNAL_LOG: [u8; 16] = [0x33; 16];
const ORIGIN: &[u8] = b"authority.example/private-c2sp";
const STRICT: &[u8] = b"pqvcs-profile-strict-v1";

fn u64be(x: u64) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}
fn d(x: [u8; 16]) -> Vec<u8> {
    b(&x)
}
fn k(fill: u8) -> Vec<u8> {
    b(&[fill; 48])
}
fn id(fill: u8) -> Vec<u8> {
    [b(b"sha384"), b(&[fill; 48])].concat()
}
fn sh() -> Vec<u8> {
    let key_ids = [b(&[7; 48])].concat();
    let mut out = b(STRICT);
    out.extend(b(b"ML-DSA-87"));
    out.extend((1u32).to_be_bytes());
    out.extend(key_ids);
    out
}
fn sha384(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA384, bytes).as_ref().to_vec()
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> PublicationPaths {
    PublicationPaths::new(
        path("pub/pair-state.bin"),
        path("pub/head.bin"),
        path("pub/leaves"),
    )
    .expect("distinct paths")
}

fn pins() -> PublicationPins {
    PublicationPins {
        identity: CheckpointPin {
            domain: DOMAIN,
            log: IDENTITY_LOG,
            kind: CheckpointKind::Identity,
        },
        dependent: CheckpointPin {
            domain: DOMAIN,
            log: JOURNAL_LOG,
            kind: CheckpointKind::AuthorityJournal,
        },
        origin: ORIGIN.to_vec(),
        native: NativeHash::Sha384,
        profiles: ProfileSet::all(),
    }
}

fn publisher(fs: &mut SimFs) -> PublicationPairPublisher<&mut SimFs> {
    PublicationPairPublisher::new(
        fs,
        paths(),
        pins(),
        PublicationCadence::default_delta().expect("default cadence"),
        0,
    )
    .expect("valid publisher")
}

#[allow(clippy::too_many_arguments)]
fn checkpoint(
    log: [u8; 16],
    kind: u64,
    size: u64,
    root: u8,
    serial: u64,
    position: u64,
    anchor_index: u64,
    anchor_hash: &[u8],
    time_ms: u64,
) -> Vec<u8> {
    [
        b"pqvcs/checkpoint/v2\0".to_vec(),
        sh(),
        d(DOMAIN),
        d(log),
        u64be(kind),
        b(STRICT),
        b(b"sha384"),
        k(0x20),
        u64be(0),
        u64be(size),
        id(root),
        u64be(40),
        id(0x31),
        u64be(7),
        id(0x32),
        u64be(serial),
        u64be(position),
        b(ORIGIN),
        u64be(anchor_index),
        b(anchor_hash),
        u64be(time_ms),
        u64be(time_ms.saturating_sub(10)),
    ]
    .concat()
}

fn pair(serial: u64, anchor_position: u64, time_ms: u64, tweak_root: u8) -> (Vec<u8>, Vec<u8>) {
    let anchor = checkpoint(
        IDENTITY_LOG,
        2,
        7,
        0x32,
        serial,
        anchor_position,
        0,
        b"",
        time_ms,
    );
    let anchor_hash = sha384(&anchor);
    let dependent = checkpoint(
        JOURNAL_LOG,
        3,
        40,
        tweak_root,
        serial,
        anchor_position + 1,
        anchor_position,
        &anchor_hash,
        time_ms,
    );
    (anchor, dependent)
}

fn cut() -> PublicationCut {
    PublicationCut {
        cut_size: 40,
        cut_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x31; 48],
        },
        identity_size: 7,
        identity_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x32; 48],
        },
    }
}

fn input<'a>(
    anchor: &'a [u8],
    dependent: &'a [u8],
    cut: &'a PublicationCut,
) -> PublicationPairInput<'a> {
    PublicationPairInput {
        anchor_payload: anchor,
        dependent_payload: dependent,
        cut,
    }
}

fn first_complete(fs: &mut SimFs) -> (Vec<u8>, Vec<u8>, PublicationCut) {
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let mut publisher = publisher(fs);
    publisher
        .publish_pair(
            1_000,
            PublicationCause::DependentActivity,
            input(&anchor, &dependent, &cut),
            &Hasher,
        )
        .expect("first complete pair");
    (anchor, dependent, cut)
}

fn second_pair() -> (Vec<u8>, Vec<u8>) {
    pair(2, 2, 2_000, 0x31)
}

fn leaf_file_count(fs: &SimFs) -> usize {
    fs.volatile_snapshot()
        .keys()
        .filter(|path| {
            path.as_bytes().starts_with(b"pub/leaves/")
                && !path.as_bytes().starts_with(b"pub/leaves/nodes/")
        })
        .count()
}

fn publish_second(
    fs: &mut SimFs,
    anchor: &[u8],
    dependent: &[u8],
    cut: &PublicationCut,
) -> PublicationOutcome {
    let mut publisher = publisher(fs);
    publisher
        .publish_pair(
            2_000,
            PublicationCause::DependentActivity,
            input(anchor, dependent, cut),
            &Hasher,
        )
        .expect("exact second pair recovery")
}

fn gap_after_first_complete() -> (SimFs, Vec<u8>, Vec<u8>, PublicationCut) {
    let mut seed = SimFs::new();
    let (_first_anchor, _first_dependent, cut) = first_complete(&mut seed);
    let (anchor, dependent) = second_pair();
    let operation = |fs: &mut SimFs| {
        let mut publisher = publisher(fs);
        publisher
            .publish_pair(
                2_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("deterministic second publication");
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate crashes");
    let anchor_path = paths().leaf_path(2).expect("anchor path");
    let dependent_path = paths().leaf_path(3).expect("dependent path");
    let run = runs
        .into_iter()
        .find(|run| {
            let fs = run.fs();
            fs.volatile_bytes(&anchor_path) == Some(anchor.as_slice())
                && fs.volatile_bytes(&dependent_path).is_none()
        })
        .expect("one crash point lands after the durable anchor and before the dependent leaf");
    (run.into_fs(), anchor, dependent, cut)
}

#[test]
fn at18_kill_between_adjacent_leaves_resumes_reserved_position_without_clock_renewal() {
    let (mut crashed, anchor, dependent, cut) = gap_after_first_complete();
    let before = {
        let mut publisher = publisher(&mut crashed);
        publisher.inspect_recovery(&Hasher).expect("inspect gap")
    };
    assert_eq!(before.status, PublicationRecoveryStatus::ResumeReserved);
    assert_eq!(before.head, PublicationHeadRecovery::Prior);
    let reservation = before.reservation.expect("reserved pair");
    assert_eq!(reservation.stage, PublicationReservationStage::Appending);
    assert_eq!(reservation.anchor_position, 2);
    assert_eq!(reservation.dependent_position, 3);
    assert_eq!(reservation.anchor_leaf, PublicationLeafRecovery::Exact);
    assert_eq!(reservation.dependent_leaf, PublicationLeafRecovery::Missing);

    assert_eq!(before.clocks.complete_tree_size, 2);
    assert_eq!(before.clocks.covered_through_ms, 990);
    assert_eq!(before.clocks.checkpoint_ms, Some(1_000));
    assert_eq!(before.clocks.heartbeat_serial, Some(1));
    assert_eq!(before.clocks.next_idle_tick_ms, 60_000);
    assert!(
        before.clocks.covered_through_ms < 1_990,
        "the anchor-only gap must not renew coverage"
    );

    let outcome = publish_second(&mut crashed, &anchor, &dependent, &cut);
    let PublicationOutcome::Published(report) = outcome else {
        panic!("exact retry resumes and completes the pair")
    };
    assert!(report.resumed);
    assert_eq!(report.head.anchor_position, 2);
    assert_eq!(report.head.dependent_position, 3);
    assert_eq!(report.head.tree_size, 4);

    let after = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect complete")
    };
    assert_eq!(after.status, PublicationRecoveryStatus::Complete);
    assert!(after.reservation.is_none());
    assert_eq!(after.head, PublicationHeadRecovery::Prior);
    assert_eq!(after.clocks.complete_tree_size, 4);
    assert_eq!(after.clocks.covered_through_ms, 1_990);
    assert_eq!(after.clocks.checkpoint_ms, Some(2_000));
    assert_eq!(after.clocks.heartbeat_serial, Some(2));
    assert_eq!(leaf_file_count(&crashed), 4);
}

#[test]
fn at02_conflicting_reserved_input_is_refused_before_any_clock_renewal() {
    let (mut crashed, anchor, dependent, cut) = gap_after_first_complete();
    let (wrong_anchor, wrong_dependent) = pair(2, 2, 2_001, 0x31);
    let before = {
        let mut publisher = publisher(&mut crashed);
        publisher.inspect_recovery(&Hasher).expect("inspect before")
    };
    let error = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .publish_pair(
                2_001,
                PublicationCause::DependentActivity,
                input(&wrong_anchor, &wrong_dependent, &cut),
                &Hasher,
            )
            .expect_err("different payload cannot take the reserved positions")
    };
    assert_eq!(error, PublicationPairError::ConflictingReservation);
    let after_error = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect refusal")
    };
    assert_eq!(after_error, before);
    assert_eq!(after_error.clocks.covered_through_ms, 990);
    assert_eq!(after_error.clocks.next_idle_tick_ms, 60_000);

    let outcome = publish_second(&mut crashed, &anchor, &dependent, &cut);
    assert!(matches!(outcome, PublicationOutcome::Published(_)));
    let complete = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect completion")
    };
    assert_eq!(complete.clocks.covered_through_ms, 1_990);
}

#[test]
fn at18_foreign_dependent_leaf_is_fork_halt_and_never_renews_clocks() {
    use pqvcs_server_core::StorageFs;

    let (mut crashed, anchor, dependent, cut) = gap_after_first_complete();
    let dependent_path = paths().leaf_path(3).expect("dependent path");
    crashed
        .create_exclusive(&dependent_path, b"foreign dependent leaf")
        .expect("install conflicting winner");
    let before = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect conflict")
    };
    assert_eq!(before.status, PublicationRecoveryStatus::ForkHalt);
    let reservation = before.reservation.as_ref().expect("reservation");
    assert_eq!(reservation.anchor_leaf, PublicationLeafRecovery::Exact);
    assert_eq!(
        reservation.dependent_leaf,
        PublicationLeafRecovery::Conflict
    );
    assert_eq!(before.clocks.covered_through_ms, 990);
    assert_eq!(before.clocks.next_idle_tick_ms, 60_000);

    for _ in 0..2 {
        let error = {
            let mut publisher = publisher(&mut crashed);
            publisher
                .publish_pair(
                    2_000,
                    PublicationCause::DependentActivity,
                    input(&anchor, &dependent, &cut),
                    &Hasher,
                )
                .expect_err("conflicting occupied position halts")
        };
        assert_eq!(
            error,
            PublicationPairError::ForkHaltOccupiedLeaf { position: 3 }
        );
    }
    let after = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect after halt")
    };
    assert_eq!(after, before);
}

#[test]
fn at18_preexisting_leaf_conflict_halts_before_reservation_or_clock_mutation() {
    use pqvcs_server_core::StorageFs;

    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let anchor_path = paths().leaf_path(0).expect("anchor path");
    fs.create_exclusive(&anchor_path, b"foreign anchor")
        .expect("preoccupy anchor position");
    let before = {
        let mut publisher = publisher(&mut fs);
        publisher
            .inspect_recovery(&Hasher)
            .expect("initial inspection")
    };
    assert_eq!(before.status, PublicationRecoveryStatus::Complete);
    assert_eq!(before.head, PublicationHeadRecovery::Missing);
    assert_eq!(before.clocks.complete_tree_size, 0);

    let error = {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect_err("preexisting foreign leaf halts")
    };
    assert_eq!(
        error,
        PublicationPairError::ForkHaltOccupiedLeaf { position: 0 }
    );
    let after = {
        let mut publisher = publisher(&mut fs);
        publisher
            .inspect_recovery(&Hasher)
            .expect("post-halt inspection")
    };
    assert_eq!(after, before);
    assert!(fs.volatile_bytes(paths().state()).is_none());
}

#[test]
fn at19_crash_matrix_preserves_old_clocks_until_whole_pair_is_durable() {
    let mut seed = SimFs::new();
    let (_first_anchor, _first_dependent, cut) = first_complete(&mut seed);
    let (anchor, dependent) = second_pair();
    let operation = |fs: &mut SimFs| {
        let mut publisher = publisher(fs);
        publisher
            .publish_pair(
                2_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("deterministic second publication");
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate crashes");
    assert!(runs.len() >= 20);
    for run in runs {
        let plan = run.plan();
        let mut crashed = run.into_fs();
        let recovered = {
            let mut publisher = publisher(&mut crashed);
            publisher
                .inspect_recovery(&Hasher)
                .unwrap_or_else(|error| panic!("inspect at {plan:?}: {error:?}"))
        };
        if recovered.status == PublicationRecoveryStatus::ResumeReserved {
            assert_eq!(
                recovered.clocks.covered_through_ms, 990,
                "partial pair at {plan:?} renewed coverage"
            );
            assert_eq!(recovered.clocks.complete_tree_size, 2);
            assert_eq!(recovered.clocks.heartbeat_serial, Some(1));
        }
        let outcome = publish_second(&mut crashed, &anchor, &dependent, &cut);
        match outcome {
            PublicationOutcome::Published(report) => assert_eq!(report.head.tree_size, 4),
            PublicationOutcome::Duplicate => {}
        }
        let complete = {
            let mut publisher = publisher(&mut crashed);
            publisher
                .inspect_recovery(&Hasher)
                .unwrap_or_else(|error| panic!("final inspect at {plan:?}: {error:?}"))
        };
        assert_eq!(complete.status, PublicationRecoveryStatus::Complete);
        assert_eq!(complete.clocks.complete_tree_size, 4);
        assert_eq!(complete.clocks.covered_through_ms, 1_990);
        assert_eq!(complete.clocks.heartbeat_serial, Some(2));
        assert_eq!(leaf_file_count(&crashed), 4, "duplicate leaf at {plan:?}");
    }
}

#[test]
fn at19_reserved_idle_gap_does_not_advance_idle_or_coverage_clocks() {
    let tick = PublicationCadence::default_delta()
        .expect("cadence")
        .tick_interval_ms();
    let mut seed = SimFs::new();
    let cut = cut();
    let (idle1_anchor, idle1_dependent) = pair(1, 0, tick, 0x31);
    {
        let mut publisher = publisher(&mut seed);
        publisher
            .publish_pair(
                tick,
                PublicationCause::IdleTick,
                input(&idle1_anchor, &idle1_dependent, &cut),
                &Hasher,
            )
            .expect("first fixed idle pair");
    }
    let (idle2_anchor, idle2_dependent) = pair(2, 2, tick * 2, 0x31);
    let operation = |fs: &mut SimFs| {
        let mut publisher = publisher(fs);
        publisher
            .publish_pair(
                tick * 2,
                PublicationCause::IdleTick,
                input(&idle2_anchor, &idle2_dependent, &cut),
                &Hasher,
            )
            .expect("deterministic second idle publication");
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate crashes");
    let anchor_path = paths().leaf_path(2).expect("anchor path");
    let dependent_path = paths().leaf_path(3).expect("dependent path");
    let mut crashed = runs
        .into_iter()
        .find(|run| {
            let fs = run.fs();
            fs.volatile_bytes(&anchor_path) == Some(idle2_anchor.as_slice())
                && fs.volatile_bytes(&dependent_path).is_none()
        })
        .expect("adjacent-leaf kill point")
        .into_fs();

    let gap = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect idle gap")
    };
    assert_eq!(gap.status, PublicationRecoveryStatus::ResumeReserved);
    assert_eq!(gap.clocks.covered_through_ms, tick.saturating_sub(10));
    assert_eq!(gap.clocks.checkpoint_ms, Some(tick));
    assert_eq!(gap.clocks.next_idle_tick_ms, tick * 2);

    let outcome = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .publish_pair(
                tick * 2,
                PublicationCause::IdleTick,
                input(&idle2_anchor, &idle2_dependent, &cut),
                &Hasher,
            )
            .expect("exact idle reservation resumes")
    };
    assert!(matches!(outcome, PublicationOutcome::Published(_)));
    let complete = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("inspect idle completion")
    };
    assert_eq!(
        complete.clocks.covered_through_ms,
        (tick * 2).saturating_sub(10)
    );
    assert_eq!(complete.clocks.next_idle_tick_ms, tick * 3);
}

#[test]
fn at18_conflicting_or_missing_advertised_head_halts_without_clock_renewal() {
    use pqvcs_server_core::{PhysicalDisposalFs, PublishMode, StorageFs};

    for mutate_head in [true, false] {
        let mut fs = SimFs::new();
        let (_first_anchor, _first_dependent, cut) = first_complete(&mut fs);
        let head_path = paths().head().clone();
        let metadata = fs.stat(&head_path).expect("head metadata");
        if mutate_head {
            let original = fs.volatile_bytes(&head_path).expect("head").to_vec();
            let mut conflicting = pqvcs_server_core::PublicationHead::decode(&original, &pins())
                .expect("decode original");
            conflicting.checkpoint_ms += 1;
            let conflicting = conflicting.encode(&pins()).expect("encode conflict");
            fs.publish(
                &head_path,
                &conflicting,
                PublishMode::ReplaceExpected {
                    generation: metadata.generation,
                    fence: metadata.fence,
                },
            )
            .expect("install conflicting head");
        } else {
            fs.unlink_expected(&head_path, metadata.generation, metadata.fence)
                .expect("remove advertised head");
        }

        let before = {
            let mut publisher = publisher(&mut fs);
            publisher
                .inspect_recovery(&Hasher)
                .expect("inspect head fault")
        };
        assert_eq!(before.status, PublicationRecoveryStatus::ForkHalt);
        assert_eq!(before.head, PublicationHeadRecovery::Conflict);
        assert_eq!(before.clocks.covered_through_ms, 990);

        let (anchor2, dependent2) = second_pair();
        let error = {
            let mut publisher = publisher(&mut fs);
            publisher
                .publish_pair(
                    2_000,
                    PublicationCause::DependentActivity,
                    input(&anchor2, &dependent2, &cut),
                    &Hasher,
                )
                .expect_err("head conflict halts fresh publication")
        };
        assert_eq!(error, PublicationPairError::ForkHaltConflictingHead);
        let after = {
            let mut publisher = publisher(&mut fs);
            publisher
                .inspect_recovery(&Hasher)
                .expect("inspect after head halt")
        };
        assert_eq!(after, before);
    }
}

#[test]
fn at19_duplicate_old_head_replay_never_refreshes_coverage_or_idle_clocks() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("initial pair");
    }
    let before = {
        let mut publisher = publisher(&mut fs);
        publisher.inspect_recovery(&Hasher).expect("initial clocks")
    };
    let head_before = fs.volatile_bytes(paths().head()).expect("head").to_vec();
    let duplicate = {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                86_400_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("exact old pair is a duplicate")
    };
    assert_eq!(duplicate, PublicationOutcome::Duplicate);
    let after = {
        let mut publisher = publisher(&mut fs);
        publisher
            .inspect_recovery(&Hasher)
            .expect("clocks after duplicate")
    };
    assert_eq!(after, before);
    assert_eq!(
        fs.volatile_bytes(paths().head()).expect("head"),
        head_before.as_slice()
    );
    assert_eq!(after.clocks.covered_through_ms, 990);
    assert_eq!(after.clocks.next_idle_tick_ms, 60_000);
}

#[test]
fn at02_replayed_heartbeat_serial_cannot_create_a_fresh_clock_event() {
    let mut fs = SimFs::new();
    let (_first_anchor, _first_dependent, cut) = first_complete(&mut fs);
    let before = {
        let mut publisher = publisher(&mut fs);
        publisher
            .inspect_recovery(&Hasher)
            .expect("clocks before replay")
    };
    let (replayed_anchor, replayed_dependent) = pair(1, 2, 2_000, 0x31);
    let error = {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                2_000,
                PublicationCause::DependentActivity,
                input(&replayed_anchor, &replayed_dependent, &cut),
                &Hasher,
            )
            .expect_err("replayed serial is not a fresh heartbeat")
    };
    assert_eq!(error, PublicationPairError::MonotonicityViolation("anchor"));
    let after = {
        let mut publisher = publisher(&mut fs);
        publisher
            .inspect_recovery(&Hasher)
            .expect("clocks after replay")
    };
    assert_eq!(after, before);
    assert_eq!(leaf_file_count(&fs), 2);
}

#[test]
fn at18_ready_head_crash_is_exactly_resumable_and_not_double_advertised() {
    let mut seed = SimFs::new();
    let (_first_anchor, _first_dependent, cut) = first_complete(&mut seed);
    let (anchor, dependent) = second_pair();
    let operation = |fs: &mut SimFs| {
        let mut publisher = publisher(fs);
        publisher
            .publish_pair(
                2_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("deterministic second publication");
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate crashes");
    let ready_run = runs
        .into_iter()
        .find(|run| {
            let mut probe = run.fs().clone();
            let mut publisher = publisher(&mut probe);
            publisher
                .inspect_recovery(&Hasher)
                .is_ok_and(|report| report.head == PublicationHeadRecovery::Ready)
        })
        .expect("crash matrix includes the persisted ready-head boundary");
    let crashed_ready = ready_run.into_fs();
    {
        let mut crashed = crashed_ready;
        let before = {
            let mut publisher = publisher(&mut crashed);
            publisher
                .inspect_recovery(&Hasher)
                .expect("ready inspection")
        };
        assert_eq!(before.status, PublicationRecoveryStatus::ResumeReserved);
        let reservation = before.reservation.expect("ready reservation");
        assert_eq!(
            reservation.stage,
            PublicationReservationStage::ReadyToAdvertise
        );
        assert_eq!(reservation.anchor_leaf, PublicationLeafRecovery::Exact);
        assert_eq!(reservation.dependent_leaf, PublicationLeafRecovery::Exact);
        assert_eq!(before.clocks.complete_tree_size, 2);
        assert_eq!(before.clocks.covered_through_ms, 990);

        let outcome = publish_second(&mut crashed, &anchor, &dependent, &cut);
        let PublicationOutcome::Published(report) = outcome else {
            panic!("ready head completion publishes")
        };
        assert!(report.resumed);
        assert!(report.head_receipt.is_none());
        let after = {
            let mut publisher = publisher(&mut crashed);
            publisher
                .inspect_recovery(&Hasher)
                .expect("completed inspection")
        };
        assert_eq!(after.clocks.complete_tree_size, 4);
        assert_eq!(after.clocks.covered_through_ms, 1_990);
    }
}

#[test]
fn at19_recovery_inspection_is_read_only_across_repeated_samples() {
    let (mut crashed, _anchor, _dependent, _cut) = gap_after_first_complete();
    let volatile_before = crashed.volatile_snapshot();
    let durable_before = crashed.durable_snapshot();
    let first = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("first inspection")
    };
    let second = {
        let mut publisher = publisher(&mut crashed);
        publisher
            .inspect_recovery(&Hasher)
            .expect("second inspection")
    };
    assert_eq!(first, second);
    assert_eq!(crashed.volatile_snapshot(), volatile_before);
    assert_eq!(crashed.durable_snapshot(), durable_before);
    assert_eq!(first.status, PublicationRecoveryStatus::ResumeReserved);
}
