use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, Hwm, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    GroupInstallInput, GroupInstaller, GroupPaths, JournalRootVerifier, MerkleFrontier,
    Rfc9162FrontierVerifier,
};
use pqvcs_server_core::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::sealed_recovery::{
    DenyRecoveryFacts, KnownReceiptFloor, SealedGroupRecovery, SealedRecoveryError,
    SealedRecoveryInput, SealedRecoveryOutcome,
};
use pqvcs_server_core::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_sim::{SimFs, SimStorageOperation};

use crate::common::root_of;
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

pub(crate) fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

pub(crate) fn bootstrap_fs() -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, StorageRole::A, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

pub(crate) struct Rfc9162Roots(Rfc9162FrontierVerifier);

impl Default for Rfc9162Roots {
    fn default() -> Self {
        Self(Rfc9162FrontierVerifier::new(NativeHash::Sha384))
    }
}

impl JournalRootVerifier for Rfc9162Roots {
    fn reset(&mut self) {
        self.0.reset();
    }

    fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
        self.0.restore_frontier(frontier)
    }

    fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
        self.0.snapshot_frontier()
    }

    fn add_frame(&mut self, position: u64, payload: &[u8]) {
        self.0.add_frame(position, payload);
    }

    fn root(&self) -> Option<Vec<u8>> {
        self.0.root()
    }
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

pub(crate) fn installer(fs: SimFs) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

pub(crate) fn recovery(fs: SimFs) -> SealedGroupRecovery<SimFs, Rfc9162Roots> {
    SealedGroupRecovery::new(installer(fs))
}

fn first_input() -> GroupInstallInput {
    let frame_bytes = frame(b"genesis payload");
    let descriptor = Descriptor {
        old: Tuple {
            count: 0,
            end: 16,
            root: vec![0; 48],
        },
        new: Tuple {
            count: 1,
            end: 16 + frame_bytes.len() as u64,
            root: root_of(&[b"genesis payload"]),
        },
        deny_generation: 1,
    };
    GroupInstallInput::new(descriptor, frame_bytes, 1)
}

pub(crate) fn install_first(fs: SimFs) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let input = first_input();
    let mut installer = installer(fs);
    installer.install(&input).expect("install first group");
    (installer, input)
}

pub(crate) fn candidate_input(old: Tuple, with_checkpoint: bool) -> (GroupInstallInput, Tuple) {
    let land = frame(b"protected land payload");
    let seal = frame(b"adjacent issuance seal payload");
    let mut frame_bytes = land.clone();
    frame_bytes.extend_from_slice(&seal);
    let land_prefix = Tuple {
        count: old.count + 1,
        end: old.end + land.len() as u64,
        root: root_of(&[b"genesis payload", b"protected land payload"]),
    };
    let new = Tuple {
        count: old.count + 2,
        end: old.end + frame_bytes.len() as u64,
        root: root_of(&[
            b"genesis payload",
            b"protected land payload",
            b"adjacent issuance seal payload",
        ]),
    };
    let descriptor = Descriptor {
        old,
        new,
        deny_generation: 1,
    };
    let mut input = GroupInstallInput::new(descriptor, frame_bytes, 1);
    if with_checkpoint {
        input = input.with_additional_checkpoint(land_prefix.clone());
    }
    (input, land_prefix)
}

pub(crate) fn hwm_tuple(fs: &SimFs) -> Tuple {
    Hwm::decode(
        fs.volatile_bytes(paths().hwm()).expect("hwm"),
        StorageRole::A,
        NativeHash::Sha384,
    )
    .expect("valid hwm")
    .tuple
}

fn overwrite(path: &StoragePath, fs: &mut SimFs, bytes: &[u8]) {
    let metadata = fs.volatile_metadata(path).expect("metadata");
    fs.publish(
        path,
        bytes,
        PublishMode::ReplaceExpected {
            generation: metadata.0,
            fence: metadata.1,
        },
    )
    .expect("overwrite test object");
}

pub(crate) fn stage_tail(fs: &mut SimFs, tail: &[u8]) {
    let journal = paths().journal().clone();
    let mut image = fs.volatile_bytes(&journal).expect("journal").to_vec();
    image.extend_from_slice(tail);
    overwrite(&journal, fs, &image);
}

pub(crate) fn input_for<'a>(
    group: &'a GroupInstallInput,
    deny: DenyRecoveryFacts,
    known_receipt: Option<KnownReceiptFloor>,
) -> SealedRecoveryInput<'a> {
    SealedRecoveryInput {
        group,
        deny,
        known_receipt,
    }
}

#[test]
fn at09_unprotected_old_mark_aborts_partial_tail_without_promoting_any_frame() {
    let (installer, first) = install_first(bootstrap_fs());
    let mut fs = installer.into_storage();
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    stage_tail(&mut fs, b"partial unpublished tail");
    let before_hwm = hwm_tuple(&fs);
    assert_eq!(before_hwm, first.descriptor().new);

    let mut recovery = recovery(fs);
    let outcome = recovery
        .recover(&input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            None,
        ))
        .expect("old mark recovery");
    let SealedRecoveryOutcome::OldMarkAborted(report) = outcome else {
        panic!("unprotected old mark must abort, got {outcome:?}")
    };
    assert!(report.tail_quarantined);
    assert!(!report.deny_reconciliation_required);
    let fs = recovery.into_installer().into_storage();
    assert_eq!(hwm_tuple(&fs), first.descriptor().new);
    assert_eq!(
        fs.volatile_bytes(paths().journal())
            .map(|bytes| bytes.len() as u64),
        Some(16)
    );
    assert_eq!(
        fs.volatile_bytes(&paths().segment_path(first.descriptor()).expect("segment")),
        Some(first.frame_bytes())
    );
    assert!(fs
        .volatile_snapshot()
        .keys()
        .any(|path| { path.segments().any(|segment| segment == b"journal-tail") }));
    let candidate_descriptor = paths()
        .descriptor_path(candidate.descriptor())
        .expect("descriptor path");
    assert!(!fs.volatile_snapshot().contains_key(&candidate_descriptor));
}

#[test]
fn at09_known_receipt_floor_restores_whole_group_from_original_bytes_without_signing() {
    let (installer, first) = install_first(bootstrap_fs());
    let mut fs = installer.into_storage();
    let (candidate, land_prefix) = candidate_input(first.descriptor().new.clone(), true);
    stage_tail(&mut fs, b"partial tail before protected restore");

    let mut recovery = recovery(fs);
    let outcome = recovery
        .recover(&input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            Some(KnownReceiptFloor::new(land_prefix)),
        ))
        .expect("protected restore");
    let SealedRecoveryOutcome::InstalledReplayed(report) = outcome else {
        panic!("protected old mark must restore, got {outcome:?}")
    };
    assert!(report.restored_from_old_mark);
    assert!(report.tail_quarantined);
    assert!(!report.deny_reconciliation_required);
    let fs = recovery.into_installer().into_storage();
    assert_eq!(hwm_tuple(&fs), candidate.descriptor().new);
    assert_eq!(
        fs.volatile_bytes(paths().journal())
            .map(|bytes| bytes.len() as u64),
        Some(16)
    );
    assert_eq!(
        fs.volatile_bytes(
            &paths()
                .segment_path(candidate.descriptor())
                .expect("segment")
        ),
        Some(candidate.frame_bytes())
    );
    assert!(fs
        .volatile_snapshot()
        .keys()
        .any(|path| { path.segments().any(|segment| segment == b"journal-tail") }));
}

#[test]
fn at09_new_mark_replays_whole_installed_group_without_mutation() {
    let (mut installer, first) = install_first(bootstrap_fs());
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    installer.install(&candidate).expect("install candidate");
    let fs = installer.into_storage();
    let before = fs.volatile_snapshot();
    let mut recovery = recovery(fs);
    let outcome = recovery
        .recover(&input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            None,
        ))
        .expect("new mark replay");
    let SealedRecoveryOutcome::InstalledReplayed(report) = outcome else {
        panic!("new mark must replay installed group, got {outcome:?}")
    };
    assert!(!report.restored_from_old_mark);
    assert!(!report.tail_quarantined);
    assert!(!report.deny_reconciliation_required);
    assert_eq!(
        recovery.into_installer().into_storage().volatile_snapshot(),
        before
    );
}

#[test]
fn at10_missing_receipt_checkpoint_is_refused_before_restore() {
    let (installer, first) = install_first(bootstrap_fs());
    let fs = installer.into_storage();
    let (candidate, land_prefix) = candidate_input(first.descriptor().new.clone(), false);
    let before = fs.volatile_snapshot();
    let mut recovery = recovery(fs);
    let error = recovery
        .recover(&input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            Some(KnownReceiptFloor::new(land_prefix)),
        ))
        .expect_err("unbound receipt floor");
    assert!(matches!(
        error,
        SealedRecoveryError::ReceiptCheckpointMismatch
    ));
    assert!(!error.is_fail_stop());
    assert_eq!(
        recovery.into_installer().into_storage().volatile_snapshot(),
        before
    );
}

#[test]
fn at10_same_hwm_rollback_of_acknowledged_deny_is_failstop_and_preserves_bytes() {
    let (installer, first) = install_first(bootstrap_fs());
    let fs = installer.into_storage();
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    let before = fs.volatile_snapshot();
    let facts = DenyRecoveryFacts {
        local_generation: 0,
        acknowledged_generation: 1,
        greatest_anchor: Some(first.descriptor().new.clone()),
    };
    let mut recovery = recovery(fs);
    let error = recovery
        .recover(&input_for(&candidate, facts, None))
        .expect_err("acknowledged deny rollback");
    assert!(matches!(
        error,
        SealedRecoveryError::AcknowledgedDenyRollback {
            acknowledged: 1,
            local: 0
        }
    ));
    assert_eq!(error.code(), "ERR_SEALED_RECOVERY_DENY_ROLLBACK");
    assert!(error.is_fail_stop());
    assert_eq!(
        recovery.into_installer().into_storage().volatile_snapshot(),
        before
    );
}

#[test]
fn at10_newer_deny_at_same_prestate_closes_recovery_without_tail_abortion() {
    let (installer, first) = install_first(bootstrap_fs());
    let mut fs = installer.into_storage();
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    stage_tail(
        &mut fs,
        b"tail must not be silently destroyed during floor conflict",
    );
    let before = fs.volatile_snapshot();
    let facts = DenyRecoveryFacts::reconciled(2, Some(first.descriptor().new.clone()));
    let mut recovery = recovery(fs);
    let error = recovery
        .recover(&input_for(&candidate, facts, None))
        .expect_err("newer deny at same prestate");
    assert!(matches!(
        error,
        SealedRecoveryError::DenyFloorConflict { generation: 2 }
    ));
    assert!(!error.is_fail_stop());
    assert_eq!(
        recovery.into_installer().into_storage().volatile_snapshot(),
        before
    );
}

#[test]
fn at10_newer_deny_following_installed_group_replays_but_requires_reconciliation() {
    let (mut installer, first) = install_first(bootstrap_fs());
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    installer.install(&candidate).expect("install candidate");
    let fs = installer.into_storage();
    let facts = DenyRecoveryFacts::reconciled(2, Some(candidate.descriptor().new.clone()));
    let mut recovery = recovery(fs);
    let outcome = recovery
        .recover(&input_for(&candidate, facts, None))
        .expect("replay before independent deny drain");
    let SealedRecoveryOutcome::InstalledReplayed(report) = outcome else {
        panic!("expected replay, got {outcome:?}")
    };
    assert!(report.deny_reconciliation_required);
}

#[test]
fn at11_corrupt_installed_replay_is_failstop() {
    let (mut installer, first) = install_first(bootstrap_fs());
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    installer.install(&candidate).expect("install candidate");
    let mut fs = installer.into_storage();
    let segment = paths()
        .segment_path(candidate.descriptor())
        .expect("segment path");
    let mut corrupted = fs.volatile_bytes(&segment).expect("segment").to_vec();
    corrupted[9] ^= 1;
    overwrite(&segment, &mut fs, &corrupted);
    let mut recovery = recovery(fs);
    let error = recovery
        .recover(&input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            None,
        ))
        .expect_err("corrupt committed frame");
    assert!(error.is_fail_stop(), "unexpected error: {error:?}");
}

#[test]
fn at11_storage_eio_during_reopen_is_failstop_before_mutation() {
    let (installer, first) = install_first(bootstrap_fs());
    let mut fs = installer.into_storage();
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    fs.inject_failure(
        SimStorageOperation::ReadAt,
        pqvcs_server_core::StorageFailure::Corrupted,
    );
    let before = fs.volatile_snapshot();
    let mut recovery = recovery(fs);
    let error = recovery
        .recover(&input_for(&candidate, DenyRecoveryFacts::empty(), None))
        .expect_err("injected EIO");
    assert!(error.is_fail_stop(), "unexpected error: {error:?}");
    assert_eq!(
        recovery.into_installer().into_storage().volatile_snapshot(),
        before
    );
}

#[test]
fn at09_at10_at11_crash_closure_proves_old_abort_or_whole_installed_replay() {
    let (first_installer, first) = install_first(bootstrap_fs());
    let seed = first_installer.into_storage();
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    let closure_input = candidate.clone();
    let runs = seed
        .enumerate_crashes(move |fs| {
            let mut installing = installer(std::mem::take(fs));
            installing
                .install(&closure_input)
                .expect("enumerated install succeeds");
            *fs = installing.into_storage();
        })
        .expect("enumerate crash closure");
    assert!(runs.len() >= 20);

    let mut old_aborts = 0usize;
    let mut replays = 0usize;
    for run in runs {
        let plan = run.plan();
        let mut recovery = recovery(run.into_fs());
        let outcome = recovery
            .recover(&input_for(
                &candidate,
                DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
                None,
            ))
            .unwrap_or_else(|error| panic!("recovery at {plan:?} failed: {error:?}"));
        match outcome {
            SealedRecoveryOutcome::OldMarkAborted(report) => {
                old_aborts = old_aborts.saturating_add(1);
                let fs = recovery.into_installer().into_storage();
                assert_eq!(
                    hwm_tuple(&fs),
                    first.descriptor().new,
                    "old mark at {plan:?}"
                );
                assert_eq!(
                    fs.volatile_bytes(paths().journal())
                        .map(|bytes| bytes.len() as u64),
                    Some(16),
                    "header-only journal at {plan:?}"
                );
                assert_eq!(
                    fs.volatile_bytes(&paths().segment_path(first.descriptor()).expect("segment")),
                    Some(first.frame_bytes()),
                    "committed first segment intact at {plan:?}"
                );
                if report.tail_quarantined {
                    assert!(fs.volatile_snapshot().keys().any(|path| {
                        path.segments().any(|segment| {
                            segment == b"journal-tail" || segment == b"journal-segment"
                        })
                    }));
                }
            }
            SealedRecoveryOutcome::InstalledReplayed(report) => {
                replays = replays.saturating_add(1);
                assert!(!report.restored_from_old_mark);
                let fs = recovery.into_installer().into_storage();
                assert_eq!(
                    hwm_tuple(&fs),
                    candidate.descriptor().new,
                    "new mark at {plan:?}"
                );
                assert_eq!(
                    fs.volatile_bytes(paths().journal())
                        .map(|bytes| bytes.len() as u64),
                    Some(16),
                    "header-only journal at {plan:?}"
                );
                assert_eq!(
                    fs.volatile_bytes(
                        &paths()
                            .segment_path(candidate.descriptor())
                            .expect("segment")
                    ),
                    Some(candidate.frame_bytes()),
                    "new segment intact at {plan:?}"
                );
            }
        }
    }
    assert!(old_aborts > 0, "crash closure must include old aborts");
    assert!(
        replays > 0,
        "crash closure must include whole installed replay"
    );
}

#[test]
fn at09_new_mark_replay_isolates_uncommitted_later_tail() {
    let (mut installer, first) = install_first(bootstrap_fs());
    let (candidate, _) = candidate_input(first.descriptor().new.clone(), true);
    installer.install(&candidate).expect("install candidate");
    let mut fs = installer.into_storage();
    stage_tail(&mut fs, b"next incomplete group tail");
    let mut recovery = recovery(fs);
    let outcome = recovery
        .recover(&input_for(
            &candidate,
            DenyRecoveryFacts::reconciled(1, Some(first.descriptor().new.clone())),
            None,
        ))
        .expect("new mark replay with later tail");
    let SealedRecoveryOutcome::InstalledReplayed(report) = outcome else {
        panic!("expected replay, got {outcome:?}")
    };
    assert!(report.tail_quarantined);
    let fs = recovery.into_installer().into_storage();
    assert_eq!(hwm_tuple(&fs), candidate.descriptor().new);
    assert_eq!(
        fs.volatile_bytes(paths().journal())
            .map(|bytes| bytes.len() as u64),
        Some(16)
    );
    assert_eq!(
        fs.volatile_bytes(
            &paths()
                .segment_path(candidate.descriptor())
                .expect("segment")
        ),
        Some(candidate.frame_bytes())
    );
}
