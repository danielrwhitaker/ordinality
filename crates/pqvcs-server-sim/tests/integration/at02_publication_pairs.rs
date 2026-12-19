//! Task 4.1 publication pairs. Feature: m4-server-core, AT-02 / AT-18 / AT-C17,
//! requirements 4.3 / 7.1 / 7.8.

use aws_lc_rs::digest;
use pqvcs_server_core::checkpoint_v2::CheckpointKind;
use pqvcs_server_core::checkpoint_v2::CheckpointPin;
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::StorageFailure;
use pqvcs_server_core::MAX_STORAGE_SEGMENTS;
use pqvcs_server_core::{
    ProfileSet, PublicationCadence, PublicationCause, PublicationCut, PublicationOutcome,
    PublicationPairError, PublicationPairInput, PublicationPairPublisher, PublicationPaths,
    PublicationPins, StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageOperation};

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

fn leaf_hash(payload: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, &[[0u8].as_slice(), payload].concat())
        .as_ref()
        .to_vec()
}

fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, &[[1u8].as_slice(), left, right].concat())
        .as_ref()
        .to_vec()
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

#[test]
fn at02_positive_pair_orders_anchor_then_dependent_and_persists_before_head() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let outcome = {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("valid pair")
    };
    let PublicationOutcome::Published(report) = outcome else {
        panic!("fresh pair must publish")
    };
    assert_eq!(report.head.anchor_position, 0);
    assert_eq!(report.head.dependent_position, 1);
    assert_eq!(report.head.tree_size, 2);
    assert!(!report.resumed);
    assert!(report.head_receipt.is_some());

    let paths = paths();
    let anchor_path = paths.leaf_path(0).expect("anchor path");
    let dependent_path = paths.leaf_path(1).expect("dependent path");
    assert_eq!(fs.volatile_bytes(&anchor_path), Some(anchor.as_slice()));
    assert_eq!(
        fs.volatile_bytes(&dependent_path),
        Some(dependent.as_slice())
    );
    assert_eq!(fs.durable_bytes(&anchor_path), Some(anchor.clone()));
    assert_eq!(fs.durable_bytes(&dependent_path), Some(dependent.clone()));
    assert!(fs.volatile_bytes(paths.head()).is_some());
    assert!(fs.durable_bytes(paths.head()).is_some());
    assert!(fs.dir_was_synced(&path("pub/leaves")));
    assert!(fs.dir_was_synced(&path("pub")));
}

#[test]
fn at02_idle_tick_is_fixed_and_fresh_pairs_use_new_serials() {
    let mut fs = SimFs::new();
    let cut = cut();
    let tick = PublicationCadence::default_delta()
        .expect("cadence")
        .tick_interval_ms();
    assert_eq!(tick, 60_000);
    let (a1, d1) = pair(1, 0, tick, 0x31);
    {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                tick,
                PublicationCause::IdleTick,
                input(&a1, &d1, &cut),
                &Hasher,
            )
            .expect("first fixed tick");
        let (early_a, early_d) = pair(2, 2, tick + 1, 0x31);
        let error = publisher
            .publish_pair(
                tick + 1,
                PublicationCause::IdleTick,
                input(&early_a, &early_d, &cut),
                &Hasher,
            )
            .expect_err("early idle publication");
        assert!(matches!(error, PublicationPairError::TickNotDue { .. }));

        let (a2, d2) = pair(2, 2, tick * 2, 0x31);
        let outcome = publisher
            .publish_pair(
                tick * 2,
                PublicationCause::IdleTick,
                input(&a2, &d2, &cut),
                &Hasher,
            )
            .expect("second fixed tick");
        let PublicationOutcome::Published(report) = outcome else {
            panic!("second tick publishes")
        };
        assert_eq!(report.head.tree_size, 4);
        let left = node_hash(&leaf_hash(&a1), &leaf_hash(&d1));
        let right = node_hash(&leaf_hash(&a2), &leaf_hash(&d2));
        assert_eq!(report.head.tree_root, node_hash(&left, &right));

        let (stale_a, stale_d) = pair(2, 4, tick * 3, 0x31);
        let error = publisher
            .publish_pair(
                tick * 3,
                PublicationCause::IdleTick,
                input(&stale_a, &stale_d, &cut),
                &Hasher,
            )
            .expect_err("serial must be fresh");
        assert_eq!(error, PublicationPairError::MonotonicityViolation("anchor"));
    }
}

#[test]
fn at18_duplicate_retry_is_exactly_idempotent_not_a_fresh_head() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let head_before;
    let operation_count_before;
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
        head_before = publisher
            .storage()
            .volatile_bytes(paths().head())
            .expect("head")
            .to_vec();
        operation_count_before = publisher.storage().operation_count();
        let retry = publisher
            .publish_pair(
                99_000,
                PublicationCause::IdleTick,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("exact retry is a duplicate");
        assert_eq!(retry, PublicationOutcome::Duplicate);
    }
    assert_eq!(
        fs.volatile_bytes(paths().head()).expect("head"),
        head_before.as_slice()
    );
    assert_eq!(
        fs.operation_count(),
        operation_count_before + 2,
        "exact retry re-reads the immutable subtree sidecar but writes nothing"
    );
    assert!(paths()
        .leaf_path(2)
        .is_ok_and(|p| fs.volatile_bytes(&p).is_none()));
}

#[test]
fn atc17_crash_matrix_retries_identical_pair_without_double_leaf_or_old_head() {
    let seed = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let operation = |fs: &mut SimFs| {
        let mut publisher = publisher(fs);
        publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("deterministic initial publication");
    };
    let runs = seed
        .enumerate_crashes(operation)
        .expect("enumerate crashes");
    assert!(runs.len() >= 20);
    for run in runs {
        let plan = run.plan();
        let mut crashed = run.into_fs();
        let outcome = {
            let mut publisher = publisher(&mut crashed);
            publisher.publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
        };
        match outcome.expect("exact retry must recover") {
            PublicationOutcome::Published(report) => assert_eq!(report.head.tree_size, 2),
            PublicationOutcome::Duplicate => {}
        }
        let leaf_count = crashed
            .volatile_snapshot()
            .keys()
            .filter(|path| {
                path.as_bytes().starts_with(b"pub/leaves/")
                    && !path.as_bytes().starts_with(b"pub/leaves/nodes/")
            })
            .count();
        assert_eq!(leaf_count, 2, "crash {:?} duplicated a leaf", plan);
        assert_eq!(
            crashed.volatile_bytes(&paths().leaf_path(0).expect("path")),
            Some(anchor.as_slice())
        );
        assert_eq!(
            crashed.volatile_bytes(&paths().leaf_path(1).expect("path")),
            Some(dependent.as_slice())
        );
        assert!(crashed.volatile_bytes(paths().head()).is_some());
    }
}

#[test]
fn atc17_half_pair_accepts_only_the_identical_second_half() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor_a, dependent_a) = pair(1, 0, 1_000, 0x31);
    fs.inject_failure(SimStorageOperation::SyncDir, StorageFailure::Timeout);
    {
        let mut publisher = publisher(&mut fs);
        let error = publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor_a, &dependent_a, &cut),
                &Hasher,
            )
            .expect_err("injected sync failure leaves a partial pair");
        assert!(matches!(
            error,
            PublicationPairError::Storage(StorageFailure::Timeout)
        ));
    }
    fs.clear_failure(SimStorageOperation::SyncDir);
    let (anchor_b, dependent_b) = pair(1, 0, 1_001, 0x31);
    {
        let mut publisher = publisher(&mut fs);
        let error = publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor_b, &dependent_b, &cut),
                &Hasher,
            )
            .expect_err("different bytes must not displace reservation");
        assert_eq!(error, PublicationPairError::ConflictingReservation);
        let retry = publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor_a, &dependent_a, &cut),
                &Hasher,
            )
            .expect("identical retry finishes reservation");
        let PublicationOutcome::Published(report) = retry else {
            panic!("reservation completion publishes")
        };
        assert!(report.resumed);
    }
}

#[test]
fn atc17_conflicting_occupied_leaf_is_fork_halt() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let leaf0 = paths().leaf_path(0).expect("path");
    use pqvcs_server_core::StorageFs;
    fs.create_exclusive(&leaf0, &vec![0xA5; 20_000])
        .expect("preoccupy slot");
    let mut publisher = publisher(&mut fs);
    let error = publisher
        .publish_pair(
            1_000,
            PublicationCause::DependentActivity,
            input(&anchor, &dependent, &cut),
            &Hasher,
        )
        .expect_err("foreign bytes at exact position halt as fork evidence");
    assert_eq!(
        error,
        PublicationPairError::ForkHaltOccupiedLeaf { position: 0 }
    );
}

#[test]
fn at02_cut_and_adjacency_mutants_are_refused() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x35);
    {
        let mut publisher = publisher(&mut fs);
        let error = publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect_err("dependent root must bind the durable journal cut");
        assert_eq!(error, PublicationPairError::CutMismatch("durable"));
        assert!(fs.volatile_snapshot().is_empty());
    }

    let mut fs = SimFs::new();
    let (anchor, _dependent) = pair(1, 0, 1_000, 0x31);
    let anchor_hash = sha384(&anchor);
    let dependent_gap = checkpoint(JOURNAL_LOG, 3, 40, 0x31, 1, 2, 1, &anchor_hash, 1_000);
    let mut publisher = publisher(&mut fs);
    let error = publisher
        .publish_pair(
            1_000,
            PublicationCause::DependentActivity,
            input(&anchor, &dependent_gap, &cut),
            &Hasher,
        )
        .expect_err("dependent leaf must be immediately adjacent");
    assert_eq!(error, PublicationPairError::AnchorMismatch("position"));
    assert!(publisher.storage().volatile_snapshot().is_empty());
}

#[test]
fn at02_invalid_tick_configuration_refuses_startup() {
    assert!(PublicationCadence::new(0).is_err());
    assert!(PublicationCadence::new(4).is_err());
    let cadence = PublicationCadence::new(8).expect("minimum valid cadence");
    assert_eq!(cadence.freshness_deadline_ms(), 2);
    assert_eq!(cadence.tick_interval_ms(), 1);
}

#[test]
fn at02_paths_reject_leaf_aliases_ancestors_and_unusable_derived_paths() {
    let leaf_zero = path("pub/leaves/0000000000000000");
    assert!(
        PublicationPaths::new(leaf_zero.clone(), path("pub/head"), path("pub/leaves")).is_err()
    );
    assert!(PublicationPaths::new(
        path("state"),
        path("pub/leaves/0000000000000001/child"),
        path("pub/leaves"),
    )
    .is_err());
    assert!(PublicationPaths::new(path("pub"), path("head"), path("pub/leaves")).is_err());

    let deep_directory = (0..MAX_STORAGE_SEGMENTS)
        .map(|_| "x")
        .collect::<Vec<_>>()
        .join("/");
    let deep_directory = path(&deep_directory);
    assert!(PublicationPaths::new(path("state"), path("head"), deep_directory).is_err());
}

#[test]
fn at02_idle_schedule_overflow_is_rejected_before_reservation() {
    let mut fs = SimFs::new();
    let cadence = PublicationCadence::default_delta().expect("cadence");
    let first_tick = u64::MAX - cadence.tick_interval_ms() + 1;
    let origin = first_tick - cadence.tick_interval_ms();
    let (anchor, dependent) = pair(1, 0, first_tick, 0x31);
    let mut publisher = PublicationPairPublisher::new(&mut fs, paths(), pins(), cadence, origin)
        .expect("publisher");
    let error = publisher
        .publish_pair(
            first_tick,
            PublicationCause::IdleTick,
            input(&anchor, &dependent, &cut()),
            &Hasher,
        )
        .expect_err("successor deadline must fit before publishing");
    assert_eq!(
        error,
        PublicationPairError::InvalidInput("schedule.overflow")
    );
    assert!(publisher.storage().volatile_snapshot().is_empty());
}

#[test]
fn at02_reserved_idle_and_activity_pairs_keep_the_original_cadence_decision() {
    let tick = PublicationCadence::default_delta()
        .expect("cadence")
        .tick_interval_ms();
    let cut = cut();
    let (idle_anchor, idle_dependent) = pair(1, 0, tick, 0x31);
    let mut fs = SimFs::new();
    fs.inject_failure_after(SimStorageOperation::SyncDir, 1, StorageFailure::Timeout);
    {
        let mut publisher = publisher(&mut fs);
        assert!(publisher
            .publish_pair(
                tick,
                PublicationCause::IdleTick,
                input(&idle_anchor, &idle_dependent, &cut),
                &Hasher,
            )
            .is_err());
    }
    fs.clear_failure(SimStorageOperation::SyncDir);
    {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                tick + 500_000,
                PublicationCause::DependentActivity,
                input(&idle_anchor, &idle_dependent, &cut),
                &Hasher,
            )
            .expect("idle reservation resumes with its original tick transition");
    }
    let (next_anchor, next_dependent) = pair(2, 2, tick * 2, 0x31);
    {
        let mut publisher = publisher(&mut fs);
        assert!(publisher
            .publish_pair(
                tick * 2,
                PublicationCause::IdleTick,
                input(&next_anchor, &next_dependent, &cut),
                &Hasher,
            )
            .is_ok());
    }

    let mut fs = SimFs::new();
    let (activity_anchor, activity_dependent) = pair(1, 0, 1_000, 0x31);
    fs.inject_failure_after(SimStorageOperation::SyncDir, 1, StorageFailure::Timeout);
    {
        let mut publisher = publisher(&mut fs);
        assert!(publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&activity_anchor, &activity_dependent, &cut),
                &Hasher,
            )
            .is_err());
    }
    fs.clear_failure(SimStorageOperation::SyncDir);
    {
        let mut publisher = publisher(&mut fs);
        publisher
            .publish_pair(
                tick,
                PublicationCause::IdleTick,
                input(&activity_anchor, &activity_dependent, &cut),
                &Hasher,
            )
            .expect("activity reservation must not become an idle tick");
    }
    let (next_anchor, next_dependent) = pair(2, 2, tick, 0x31);
    let mut publisher = publisher(&mut fs);
    assert!(publisher
        .publish_pair(
            tick,
            PublicationCause::IdleTick,
            input(&next_anchor, &next_dependent, &cut),
            &Hasher,
        )
        .is_ok());
}

#[test]
fn at18_same_size_conflicting_advertised_head_halts_publication() {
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
    let head_path = paths().head().clone();
    let original = fs.volatile_bytes(&head_path).expect("head").to_vec();
    let mut conflicting =
        pqvcs_server_core::PublicationHead::decode(&original, &pins()).expect("original head");
    conflicting.checkpoint_ms += 1;
    let conflicting = conflicting.encode(&pins()).expect("encode metadata mutant");
    use pqvcs_server_core::{PublishMode, StorageFs};
    let metadata = fs.stat(&head_path).expect("head metadata");
    fs.publish(
        &head_path,
        &conflicting,
        PublishMode::ReplaceExpected {
            generation: metadata.generation,
            fence: metadata.fence,
        },
    )
    .expect("install conflicting head");

    let (anchor2, dependent2) = pair(2, 2, 2_000, 0x31);
    let mut publisher = publisher(&mut fs);
    let error = publisher
        .publish_pair(
            2_000,
            PublicationCause::DependentActivity,
            input(&anchor2, &dependent2, &cut),
            &Hasher,
        )
        .expect_err("same-size conflicting head is fork evidence");
    assert_eq!(error, PublicationPairError::ForkHaltConflictingHead);
}

#[test]
fn at18_head_decode_rejects_frontier_count_and_root_mismatches() {
    let mut fs = SimFs::new();
    let cut = cut();
    let (anchor, dependent) = pair(1, 0, 1_000, 0x31);
    let report = {
        let mut publisher = publisher(&mut fs);
        let PublicationOutcome::Published(report) = publisher
            .publish_pair(
                1_000,
                PublicationCause::DependentActivity,
                input(&anchor, &dependent, &cut),
                &Hasher,
            )
            .expect("valid pair")
        else {
            panic!("first pair publishes")
        };
        report
    };

    let mut wrong_count = report.head.clone();
    wrong_count.frontier.clear();
    let wrong_count = wrong_count.encode(&pins()).expect("encode count mutant");
    assert!(pqvcs_server_core::PublicationHead::decode(&wrong_count, &pins()).is_err());

    let mut wrong_root = report.head;
    wrong_root.tree_root[0] ^= 1;
    let wrong_root = wrong_root.encode(&pins()).expect("encode root mutant");
    assert!(pqvcs_server_core::PublicationHead::decode(&wrong_root, &pins()).is_err());
}
