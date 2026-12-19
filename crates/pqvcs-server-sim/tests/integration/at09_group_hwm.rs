use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, Hwm, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    FrameErrorKind, GroupInstallError, GroupInstallInput, GroupInstallOutcome, GroupInstaller,
    GroupPaths, JournalRootVerifier, MerkleFrontier, Rfc9162FrontierVerifier,
};
use pqvcs_server_core::idempotent_status::{InstalledGroupPin, InstalledGroupPinVerifier};
use pqvcs_server_core::log_bootstrap::{header_bytes, LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::sealed_recovery::{
    DenyRecoveryFacts, SealedGroupRecovery, SealedRecoveryInput, SealedRecoveryOutcome,
};
use pqvcs_server_core::{
    BoundedStorageFs, PublishMode, StorageBounds, StorageFs, StoragePath, DEFAULT_MAX_OBJECT_BYTES,
};
use pqvcs_server_sim::SimFs;

use crate::common::root_of;
fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

fn bootstrap_fs() -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, StorageRole::A, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

struct Rfc9162Roots(Rfc9162FrontierVerifier);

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
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

fn group_input(payloads: &[&[u8]]) -> (GroupInstallInput, Vec<u8>) {
    assert!(!payloads.is_empty());
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: 16u64
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    let descriptor = Descriptor {
        old: Tuple {
            count: 0,
            end: 16,
            root: vec![0; 48],
        },
        new,
        deny_generation: 1,
    };
    (
        GroupInstallInput::new(descriptor, frame_bytes, 1),
        Vec::new(),
    )
}

fn installer(fs: SimFs) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

fn install_one(fs: SimFs) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let mut installer = installer(fs);
    installer.install(&input).expect("install test group");
    (installer, input)
}

fn hwm_tuple(fs: &SimFs) -> Tuple {
    let bytes = fs
        .volatile_bytes(&path("authority/test/hwm.bin"))
        .expect("hwm");
    Hwm::decode(bytes, StorageRole::A, NativeHash::Sha384)
        .expect("valid hwm")
        .tuple
}

#[test]
fn at09_positive_installs_complete_descriptor_journal_and_hwm_then_exact_retry_revalidates() {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let paths = paths();
    let mut installer = installer(bootstrap_fs());
    let outcome = installer.install(&input).expect("install sealed group");
    let report = match outcome {
        GroupInstallOutcome::Installed(report) => report,
        GroupInstallOutcome::AlreadyInstalled => panic!("first install must install"),
    };
    assert!(report.descriptor_created);
    assert!(!report.tail_aborted);
    assert_eq!(report.journal_receipt.generation, 0);
    assert_eq!(report.hwm_receipt.generation, 1);
    assert_eq!(hwm_tuple(installer.storage()), input.descriptor().new);

    let descriptor_path = paths
        .descriptor_path(input.descriptor())
        .expect("descriptor path");
    assert_eq!(
        installer.storage().volatile_bytes(&descriptor_path),
        Some(
            input
                .descriptor()
                .encode(StorageRole::A, NativeHash::Sha384)
                .expect("descriptor")
                .as_slice()
        )
    );
    let segment_path = paths
        .segment_path(input.descriptor())
        .expect("segment path");
    assert_eq!(
        installer.storage().volatile_bytes(&segment_path),
        Some(input.frame_bytes())
    );
    let frontier_path = paths
        .frontier_path(&input.descriptor().new)
        .expect("frontier path");
    assert!(installer.storage().volatile_bytes(&frontier_path).is_some());
    assert_eq!(
        installer
            .storage()
            .volatile_bytes(paths.journal())
            .map(|bytes| bytes.len() as u64),
        Some(16)
    );
    assert!(installer.storage().dir_was_synced(&segment_path.parent()));
    assert!(installer.storage().dir_was_synced(&frontier_path.parent()));
    assert!(installer.storage().dir_was_synced(&paths.hwm().parent()));

    assert_eq!(
        installer.install(&input).expect("exact retry"),
        GroupInstallOutcome::AlreadyInstalled
    );
    assert_eq!(
        installer.storage().volatile_metadata(&segment_path),
        Some((0, report.journal_receipt.fence))
    );
    assert_eq!(
        installer.storage().volatile_metadata(paths.hwm()),
        Some((1, report.hwm_receipt.fence))
    );
}

#[test]
fn at09_mutant_lease_or_frame_bytes_are_refused_before_any_storage_write() {
    let (input, _) = group_input(&[b"genesis payload"]);
    let wrong_lease =
        GroupInstallInput::new(input.descriptor().clone(), input.frame_bytes().to_vec(), 2);
    let mut installer = installer(bootstrap_fs());
    let operations_before = installer.storage().operation_count();
    assert_eq!(
        installer.install(&wrong_lease),
        Err(GroupInstallError::LeaseMismatch {
            descriptor: 1,
            lease: 2
        })
    );
    assert_eq!(installer.storage().operation_count(), operations_before);

    let mut mutated_frames = input.frame_bytes().to_vec();
    let crc_byte = mutated_frames.len().saturating_sub(1);
    mutated_frames[crc_byte] ^= 1;
    let mutated = GroupInstallInput::new(input.descriptor().clone(), mutated_frames, 1);
    let before = installer.storage().volatile_snapshot();
    let error = installer
        .install(&mutated)
        .expect_err("mutated frame CRC must fail");
    assert!(matches!(error, GroupInstallError::Frame(_)));
    assert_eq!(installer.storage().volatile_snapshot(), before);
    assert!(installer
        .storage()
        .volatile_snapshot()
        .keys()
        .all(|path| !path.as_bytes().starts_with(b"authority/test/descriptors")));
}

#[test]
fn at10_torn_hwm_is_failstop_and_does_not_rewrite_journal_or_descriptor() {
    let (mut installer, input) = install_one(bootstrap_fs());
    let paths = paths();
    let journal_before = installer
        .storage()
        .volatile_bytes(paths.journal())
        .expect("journal")
        .to_vec();
    let descriptor_path = paths
        .descriptor_path(input.descriptor())
        .expect("descriptor path");
    let descriptor_before = installer
        .storage()
        .volatile_bytes(&descriptor_path)
        .expect("descriptor")
        .to_vec();

    let mut torn = installer
        .storage()
        .volatile_bytes(paths.hwm())
        .expect("hwm")
        .to_vec();
    let last = torn.len().saturating_sub(1);
    torn[last] ^= 1;
    let metadata = installer
        .storage()
        .volatile_metadata(paths.hwm())
        .expect("metadata");
    installer
        .storage_mut()
        .publish(
            paths.hwm(),
            &torn,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("inject torn hwm");

    let error = installer
        .install(&input)
        .expect_err("torn HWM must stop writes");
    assert!(matches!(error, GroupInstallError::TornHwm(_)));
    assert!(error.is_fail_stop());
    assert_eq!(error.code(), "ERR_GROUP_HWM_TORN");
    assert_eq!(
        installer.storage().volatile_bytes(paths.journal()),
        Some(journal_before.as_slice())
    );
    assert_eq!(
        installer.storage().volatile_bytes(&descriptor_path),
        Some(descriptor_before.as_slice())
    );
}

#[test]
fn at11_every_crash_point_recovers_to_old_abort_or_validated_new_mark() {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let seed = bootstrap_fs();
    let closure_input = input.clone();
    let runs = seed
        .enumerate_crashes(move |fs| {
            let mut installing = installer(std::mem::take(fs));
            installing
                .install(&closure_input)
                .expect("enumerated install succeeds");
            *fs = installing.into_storage();
        })
        .expect("enumerate install crash points");
    assert!(
        runs.len() >= 20,
        "install closure should expose a nontrivial crash closure"
    );

    let mut already_installed = 0usize;
    let mut installed_from_old = 0usize;
    let mut descriptor_reused = 0usize;
    for run in runs {
        let plan = run.plan();
        let mut recovered = installer(run.into_fs());
        let outcome = recovered
            .install(&input)
            .unwrap_or_else(|error| panic!("recovery at {plan:?} failed: {error:?}"));
        match outcome {
            GroupInstallOutcome::AlreadyInstalled => {
                already_installed = already_installed.saturating_add(1)
            }
            GroupInstallOutcome::Installed(report) => {
                installed_from_old = installed_from_old.saturating_add(1);
                if !report.descriptor_created {
                    descriptor_reused = descriptor_reused.saturating_add(1);
                }
            }
        }
        assert_eq!(
            hwm_tuple(recovered.storage()),
            input.descriptor().new,
            "final mark at {plan:?}"
        );
    }
    assert!(
        already_installed > 0,
        "some crash points must already be at the new mark"
    );
    assert!(
        installed_from_old > 0,
        "some crash points must install from the old mark"
    );
    assert!(
        descriptor_reused > 0,
        "some crash points must reuse an already-synced immutable descriptor"
    );
}

fn continuing_input(old: Tuple, payloads: &[&[u8]]) -> GroupInstallInput {
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let mut all = Vec::new();
    all.extend_from_slice(&[
        b"genesis payload".as_slice(),
        b"first land payload".as_slice(),
    ]);
    all.extend_from_slice(payloads);
    let new = Tuple {
        count: old.count.checked_add(payloads.len() as u64).expect("count"),
        end: old.end.checked_add(frame_bytes.len() as u64).expect("end"),
        root: root_of(&all),
    };
    GroupInstallInput::new(
        Descriptor {
            old,
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

#[test]
fn at09_positive_second_group_chains_from_validated_committed_prefix() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let second = continuing_input(first.descriptor().new.clone(), &[b"second land payload"]);
    let outcome = installer.install(&second).expect("install chained group");
    assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));
    assert_eq!(hwm_tuple(installer.storage()), second.descriptor().new);
    assert_eq!(
        installer.install(&second),
        Ok(GroupInstallOutcome::AlreadyInstalled)
    );
}

#[test]
fn at09_retry_rejects_different_crc_bytes_and_syncs_the_hwm_directory() {
    let (input, _) = group_input(&[b"genesis payload", b"first land payload"]);
    let mut installer = installer(bootstrap_fs());
    installer.storage_mut().inject_failure_after(
        pqvcs_server_sim::SimStorageOperation::SyncDir,
        4,
        pqvcs_server_core::StorageFailure::Corrupted,
    );
    assert!(matches!(
        installer.install(&input),
        Err(GroupInstallError::Storage(
            pqvcs_server_core::StorageFailure::Corrupted
        ))
    ));
    let mut changed = input.frame_bytes().to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let changed = GroupInstallInput::new(input.descriptor().clone(), changed, 1);
    assert!(matches!(
        installer.install(&changed),
        Err(GroupInstallError::InvalidInput("frameBytes.retryMismatch"))
    ));

    let hwm = path("authority/test/hwm.bin");
    assert_eq!(
        installer.install(&input),
        Ok(GroupInstallOutcome::AlreadyInstalled)
    );
    installer.storage_mut().crash();
    assert_eq!(
        installer.storage().volatile_bytes(&hwm),
        Some(
            Hwm {
                tuple: input.descriptor().new.clone()
            }
            .encode(StorageRole::A, NativeHash::Sha384)
            .expect("hwm")
            .as_slice()
        )
    );
}

#[test]
fn at09_bounded_reads_install_and_retry() {
    let (input, _) = group_input(&[b"bounded read payload"]);
    let bounded = BoundedStorageFs::new(
        bootstrap_fs(),
        StorageBounds::new(7, 1_048_576, 1024).expect("bounds"),
    );
    let mut installer = GroupInstaller::new(
        bounded,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    );
    assert!(matches!(
        installer.install(&input),
        Ok(GroupInstallOutcome::Installed(_))
    ));
    assert_eq!(
        installer.install(&input),
        Ok(GroupInstallOutcome::AlreadyInstalled)
    );
}

#[test]
fn at09_oversized_committed_end_is_failstop_without_large_allocation() {
    let mut storage = bootstrap_fs();
    let huge_old = Tuple {
        count: 1,
        end: 16_777_217,
        root: vec![0x31; 48],
    };
    let frame_bytes = frame(b"small next group");
    let descriptor = Descriptor {
        old: huge_old.clone(),
        new: Tuple {
            count: 2,
            end: huge_old.end + frame_bytes.len() as u64,
            root: root_of(&[b"small next group"]),
        },
        deny_generation: 1,
    };
    let input = GroupInstallInput::new(descriptor, frame_bytes, 1);
    let hwm_path = paths().hwm().clone();
    let metadata = storage.volatile_metadata(&hwm_path).expect("hwm metadata");
    let hwm = Hwm { tuple: huge_old };
    storage
        .publish(
            &hwm_path,
            &hwm.encode(StorageRole::A, NativeHash::Sha384)
                .expect("valid oversized hwm"),
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("publish hwm");
    let mut installer = installer(storage);
    let before = installer.storage().volatile_snapshot();
    let error = installer
        .install(&input)
        .expect_err("truncated oversized committed journal");
    assert_eq!(error, GroupInstallError::CommittedJournalTruncated);
    assert!(error.is_fail_stop());
    assert_eq!(installer.storage().volatile_snapshot(), before);
}

#[test]
fn at09_corrupt_predecessor_descriptor_blocks_chained_writes() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let predecessor = paths()
        .descriptor_path(first.descriptor())
        .expect("predecessor path");
    let metadata = installer
        .storage()
        .volatile_metadata(&predecessor)
        .expect("descriptor metadata");
    installer
        .storage_mut()
        .publish(
            &predecessor,
            b"corrupt",
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("corrupt descriptor");
    let next = continuing_input(first.descriptor().new.clone(), &[b"next payload"]);
    let before = installer.storage().volatile_snapshot();
    assert!(matches!(
        installer.install(&next),
        Err(GroupInstallError::InvalidDescriptor(_))
    ));
    assert_eq!(installer.storage().volatile_snapshot(), before);
}

#[test]
fn at09_rejected_candidate_preserves_staged_journal_tail() {
    let (input, _) = group_input(&[b"candidate payload"]);
    let mut installer = installer(bootstrap_fs());
    let journal = paths().journal().clone();
    let mut staged = installer
        .storage()
        .volatile_bytes(&journal)
        .expect("journal")
        .to_vec();
    staged.extend_from_slice(b"partial staged tail");
    let metadata = installer
        .storage()
        .volatile_metadata(&journal)
        .expect("metadata");
    installer
        .storage_mut()
        .publish(
            &journal,
            &staged,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("stage tail");
    let before = installer.storage().volatile_snapshot();
    let mut bad = input.frame_bytes().to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let rejected = GroupInstallInput::new(input.descriptor().clone(), bad, 1);
    assert!(matches!(
        installer.install(&rejected),
        Err(GroupInstallError::Frame(_))
    ));
    assert_eq!(installer.storage().volatile_snapshot(), before);
}

#[test]
fn at09_recovery_quarantines_distinct_tails_across_a_crash() {
    let (input, _) = group_input(&[b"recovery payload"]);
    let mut seed = bootstrap_fs();
    let journal = paths().journal().clone();
    let mut staged = seed.volatile_bytes(&journal).expect("journal").to_vec();
    staged.extend_from_slice(b"partial staged tail");
    let metadata = seed.volatile_metadata(&journal).expect("metadata");
    seed.publish(
        &journal,
        &staged,
        PublishMode::ReplaceExpected {
            generation: metadata.0,
            fence: metadata.1,
        },
    )
    .expect("stage tail");
    let runs = seed
        .enumerate_crashes({
            let input = input.clone();
            move |fs| {
                let mut current = installer(std::mem::take(fs));
                let _ = current.install(&input);
                *fs = current.into_storage();
            }
        })
        .expect("enumerate recovery crashes");
    let segment_path = paths()
        .segment_path(input.descriptor())
        .expect("segment path");
    let mut recovered_crash = false;
    for run in runs {
        let crashed = run.into_fs();
        if crashed.volatile_bytes(&segment_path) != Some(input.frame_bytes()) {
            continue;
        }
        if hwm_tuple(&crashed) != input.descriptor().old {
            continue;
        }
        let mut retry = installer(crashed);
        retry.install(&input).expect("retry after segment sync");
        let quarantined = retry
            .storage()
            .volatile_snapshot()
            .keys()
            .filter(|path| path.segments().any(|segment| segment == b"journal-tail"))
            .count();
        assert_eq!(quarantined, 1);
        assert_eq!(
            retry.storage().volatile_bytes(&journal).map(<[u8]>::len),
            Some(16)
        );
        recovered_crash = true;
        break;
    }
    assert!(
        recovered_crash,
        "enumeration should include segment-synced, old-mark state"
    );
}

#[test]
fn at09_mutant_nonmatching_predecessor_is_mixed_generation_failstop_without_writes() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let (competing, _) = group_input(&[b"different competing genesis"]);
    let before = installer.storage().volatile_snapshot();
    let error = installer
        .install(&competing)
        .expect_err("wrong predecessor must stop");
    assert!(matches!(error, GroupInstallError::MixedGeneration { .. }));
    assert!(error.is_fail_stop());
    assert_eq!(installer.storage().volatile_snapshot(), before);
    assert_eq!(hwm_tuple(installer.storage()), first.descriptor().new);
}

#[test]
fn at10_missing_post_hwm_journal_bytes_are_failstop_not_repair() {
    let (mut installer, input) = install_one(bootstrap_fs());
    let segment_path = paths()
        .segment_path(input.descriptor())
        .expect("segment path");
    let seg_len = input.frame_bytes().len();
    let truncated = installer
        .storage()
        .volatile_bytes(&segment_path)
        .expect("segment")[..seg_len.saturating_sub(1)]
        .to_vec();
    let metadata = installer
        .storage()
        .volatile_metadata(&segment_path)
        .expect("metadata");
    installer
        .storage_mut()
        .publish(
            &segment_path,
            &truncated,
            PublishMode::ReplaceExpected {
                generation: metadata.0,
                fence: metadata.1,
            },
        )
        .expect("inject truncated committed segment");
    let error = installer
        .install(&input)
        .expect_err("missing committed bytes must fail closed");
    assert_eq!(error, GroupInstallError::CommittedJournalTruncated);
    assert!(error.is_fail_stop());
}

#[test]
fn at09_additional_checkpoint_root_is_verified_on_install_and_exact_retry() {
    let payloads: [&[u8]; 2] = [b"genesis payload", b"first land payload"];
    let (input, _) = group_input(&payloads);
    let first = payloads[0];
    let checkpoint = Tuple {
        count: 1,
        end: 16 + frame(first).len() as u64,
        root: root_of(&[first]),
    };
    let valid = input.clone().with_additional_checkpoint(checkpoint.clone());
    let mut bad_checkpoint = checkpoint;
    bad_checkpoint.root[0] ^= 1;
    let invalid = input.with_additional_checkpoint(bad_checkpoint);
    let mut installer = installer(bootstrap_fs());

    let err = installer
        .install(&invalid)
        .expect_err("bad checkpoint root");
    assert!(matches!(
        err,
        GroupInstallError::Frame(error) if error.kind == FrameErrorKind::RootMismatch
    ));

    let outcome = installer
        .install(&valid)
        .expect("valid checkpoint installs");
    assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));
    assert_eq!(
        installer.install(&valid).expect("exact retry revalidates"),
        GroupInstallOutcome::AlreadyInstalled
    );
    let err = installer
        .exact_group_is_installed(&invalid)
        .expect_err("exact retry also checks the signed checkpoint");
    assert!(matches!(
        err,
        GroupInstallError::InvalidCommittedJournal(error)
            if error.kind == FrameErrorKind::RootMismatch
    ));
}

#[test]
fn at09_committed_interior_group_exact_retry_survives_later_hwm_advance() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let second = continuing_input(first.descriptor().new.clone(), &[b"second land payload"]);
    assert!(matches!(
        installer.install(&second).expect("second install"),
        GroupInstallOutcome::Installed(_)
    ));

    assert_eq!(
        installer.install(&first).expect("interior exact retry"),
        GroupInstallOutcome::AlreadyInstalled
    );
    assert_eq!(hwm_tuple(installer.storage()), second.descriptor().new);
}

#[test]
fn at09_install_binding_is_durable_and_exact_retry_cannot_change_or_omit_it() {
    let fs = bootstrap_fs();
    let (input, _) = group_input(&[b"bound payload"]);
    let input = input.with_install_binding(b"sealed-install-accounting".to_vec());
    let mut installer = installer(fs);
    assert!(matches!(
        installer.install(&input).expect("first install"),
        GroupInstallOutcome::Installed(_)
    ));

    let changed = input
        .clone()
        .with_install_binding(b"other-accounting".to_vec());
    assert_eq!(
        installer.install(&changed).expect_err("changed binding"),
        GroupInstallError::InstallBindingMismatch
    );

    let omitted = GroupInstallInput::new(
        input.descriptor().clone(),
        input.frame_bytes().to_vec(),
        input.lease_deny_generation(),
    );
    assert_eq!(
        installer.install(&omitted).expect_err("omitted binding"),
        GroupInstallError::InstallBindingMismatch
    );
    assert_eq!(
        installer.install(&input).expect("exact retry"),
        GroupInstallOutcome::AlreadyInstalled
    );

    let descriptor_path = paths()
        .descriptor_path(input.descriptor())
        .expect("descriptor path");
    let descriptor_segments: Vec<Vec<u8>> =
        descriptor_path.segments().map(<[u8]>::to_vec).collect();
    let binding_path = installer
        .storage()
        .volatile_snapshot()
        .keys()
        .find(|path| path.segments().any(|segment| segment == b"install-binding"))
        .expect("durable install binding path")
        .clone();
    let binding_segments: Vec<Vec<u8>> = binding_path.segments().map(<[u8]>::to_vec).collect();
    assert!(
        !binding_segments
            .iter()
            .zip(&descriptor_segments)
            .all(|(binding, descriptor)| binding == descriptor)
            || binding_segments.len() <= descriptor_segments.len(),
        "binding path must not be a child of the descriptor file"
    );
}

#[test]
fn at09_cumulative_history_exceeds_16mib_default_bounds_install_retry_and_recovery() {
    let bounded = BoundedStorageFs::new(bootstrap_fs(), StorageBounds::interface_default());
    let mut installer = GroupInstaller::new(
        bounded,
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        Rfc9162FrontierVerifier::new(NativeHash::Sha384),
    );
    let mut tracker = Rfc9162FrontierVerifier::new(NativeHash::Sha384);
    let mut current = Tuple {
        count: 0,
        end: 16,
        root: vec![0; 48],
    };
    let mut installed_inputs = Vec::new();
    // 20 sequential groups of ~1 MiB each => > 20 MiB > 16 MiB DEFAULT_MAX_OBJECT_BYTES.
    let payload_size = 1_048_560usize;
    for group_idx in 0u8..20u8 {
        let mut payload = vec![group_idx.wrapping_add(1); payload_size];
        payload[0] = group_idx;
        let frame_bytes = frame(&payload);
        tracker.add_frame(current.count, &payload);
        let new_tuple = Tuple {
            count: current.count + 1,
            end: current.end + frame_bytes.len() as u64,
            root: tracker.root().expect("root"),
        };
        let input = GroupInstallInput::new(
            Descriptor {
                old: current.clone(),
                new: new_tuple.clone(),
                deny_generation: 1,
            },
            frame_bytes,
            1,
        );
        assert!(matches!(
            installer.install(&input).expect("install past 16 MiB"),
            GroupInstallOutcome::Installed(_)
        ));
        assert_eq!(
            installer.install(&input).expect("exact retry"),
            GroupInstallOutcome::AlreadyInstalled
        );
        installed_inputs.push(input);
        current = new_tuple;
    }

    assert!(
        current.end > DEFAULT_MAX_OBJECT_BYTES as u64,
        "cumulative journal end {} must exceed 16 MiB cap {}",
        current.end,
        DEFAULT_MAX_OBJECT_BYTES
    );

    // Interior and tip exact retries and idempotent pin verifications succeed past 16 MiB.
    for idx in [0usize, 10, 19] {
        let group = &installed_inputs[idx];
        assert!(installer
            .exact_group_is_installed(group)
            .expect("exact_group_is_installed"));
        let pin = InstalledGroupPin::from_group_input(group);
        assert!(installer
            .verify_installed_group_pin(&pin)
            .expect("verify_installed_group_pin"));
    }

    // Recovery replays the final group cleanly past 16 MiB.
    let last = installed_inputs.last().expect("last group");
    let mut recovery = SealedGroupRecovery::new(installer);
    let outcome = recovery
        .recover(&SealedRecoveryInput {
            group: last,
            deny: DenyRecoveryFacts::reconciled(1, Some(last.descriptor().old.clone())),
            known_receipt: None,
        })
        .expect("recover past 16 MiB");
    assert!(matches!(
        outcome,
        SealedRecoveryOutcome::InstalledReplayed(_)
    ));
}

#[test]
fn at09_nth_group_commit_status_and_recovery_scale_o_delta() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    struct CountingVerifier {
        inner: Rfc9162FrontierVerifier,
        frames_hashed: Arc<AtomicU64>,
    }

    impl CountingVerifier {
        fn new(frames_hashed: Arc<AtomicU64>) -> Self {
            Self {
                inner: Rfc9162FrontierVerifier::new(NativeHash::Sha384),
                frames_hashed,
            }
        }
    }

    impl JournalRootVerifier for CountingVerifier {
        fn reset(&mut self) {
            self.inner.reset();
        }

        fn restore_frontier(&mut self, frontier: &MerkleFrontier) -> bool {
            self.inner.restore_frontier(frontier)
        }

        fn snapshot_frontier(&self) -> Option<MerkleFrontier> {
            self.inner.snapshot_frontier()
        }

        fn add_frame(&mut self, position: u64, payload: &[u8]) {
            self.frames_hashed.fetch_add(1, Ordering::Relaxed);
            self.inner.add_frame(position, payload);
        }

        fn root(&self) -> Option<Vec<u8>> {
            self.inner.root()
        }
    }

    let frames_hashed = Arc::new(AtomicU64::new(0));
    let mut installer = GroupInstaller::new(
        bootstrap_fs(),
        paths(),
        StorageRole::A,
        NativeHash::Sha384,
        CountingVerifier::new(Arc::clone(&frames_hashed)),
    );
    let mut tracker = Rfc9162FrontierVerifier::new(NativeHash::Sha384);
    let mut current = Tuple {
        count: 0,
        end: 16,
        root: vec![0; 48],
    };
    let frames_per_group = 4u64;
    let payload = vec![0x5Au8; 512];
    let one_frame = frame(&payload);
    let mut frame_bytes = Vec::new();
    for _ in 0..frames_per_group {
        frame_bytes.extend_from_slice(&one_frame);
    }
    let delta_bytes = frame_bytes.len() as u64;

    let mut group10_stats = None;
    let mut group100_stats = None;
    let mut last_input = None;

    for g in 1usize..=100usize {
        for i in 0..frames_per_group {
            tracker.add_frame(current.count + i, &payload);
        }
        let new_tuple = Tuple {
            count: current.count + frames_per_group,
            end: current.end + delta_bytes,
            root: tracker.root().expect("root"),
        };
        let input = GroupInstallInput::new(
            Descriptor {
                old: current.clone(),
                new: new_tuple.clone(),
                deny_generation: 1,
            },
            frame_bytes.clone(),
            1,
        );
        let read_before = installer.storage().bytes_read();
        let written_before = installer.storage().bytes_written();
        let read_ops_before = installer.storage().counts().read_at;
        let hashed_before = frames_hashed.load(Ordering::Relaxed);
        let outcome = installer.install(&input).expect("install group");
        assert!(matches!(outcome, GroupInstallOutcome::Installed(_)));
        let stats = (
            installer.storage().bytes_read() - read_before,
            installer.storage().bytes_written() - written_before,
            installer.storage().counts().read_at - read_ops_before,
            frames_hashed.load(Ordering::Relaxed) - hashed_before,
        );
        if g == 10 {
            group10_stats = Some(stats);
        }
        if g == 100 {
            group100_stats = Some(stats);
            last_input = Some(input);
        }
        current = new_tuple;
    }

    let (read10, written10, read_ops10, hashed10) = group10_stats.expect("group 10 stats");
    let (read100, written100, read_ops100, hashed100) = group100_stats.expect("group 100 stats");
    // 100th group must read, write, and hash O(delta), not O(100 * delta).
    assert_eq!(hashed10, frames_per_group * 2);
    assert_eq!(hashed100, frames_per_group * 2);
    assert!(
        written100 <= written10 + 1024,
        "write bytes grew linearly: group10={written10}, group100={written100}"
    );
    assert!(
        read100 <= read10 + 2048,
        "read bytes grew linearly: group10={read10}, group100={read100}"
    );
    assert!(
        read_ops100 <= read_ops10 + 4,
        "read op count grew linearly: group10={read_ops10}, group100={read_ops100}"
    );
    assert!(
        written100 < delta_bytes * 4,
        "written100={written100} should be O(delta={delta_bytes})"
    );
    assert!(
        read100 < delta_bytes * 6,
        "read100={read100} should be O(delta={delta_bytes})"
    );

    // Idempotent status pin lookup at group 100 reads and hashes O(delta).
    let last_input = last_input.expect("last input");
    let pin = InstalledGroupPin::from_group_input(&last_input);
    let pin_read_before = installer.storage().bytes_read();
    let pin_hashed_before = frames_hashed.load(Ordering::Relaxed);
    assert!(installer
        .verify_installed_group_pin(&pin)
        .expect("pin lookup"));
    let pin_read = installer.storage().bytes_read() - pin_read_before;
    let pin_hashed = frames_hashed.load(Ordering::Relaxed) - pin_hashed_before;
    assert_eq!(pin_hashed, frames_per_group);
    assert!(
        pin_read < delta_bytes * 6,
        "pin lookup read {pin_read} bytes, expected O(delta={delta_bytes})"
    );

    // Recovery at group 100 reads and hashes O(delta).
    let mut recovery = SealedGroupRecovery::new(installer);
    let rec_read_before = recovery.installer().storage().bytes_read();
    let rec_hashed_before = frames_hashed.load(Ordering::Relaxed);
    let rec_outcome = recovery
        .recover(&SealedRecoveryInput {
            group: &last_input,
            deny: DenyRecoveryFacts::reconciled(1, Some(last_input.descriptor().old.clone())),
            known_receipt: None,
        })
        .expect("recovery at group 100");
    assert!(matches!(
        rec_outcome,
        SealedRecoveryOutcome::InstalledReplayed(_)
    ));
    let rec_read = recovery.installer().storage().bytes_read() - rec_read_before;
    let rec_hashed = frames_hashed.load(Ordering::Relaxed) - rec_hashed_before;
    assert_eq!(rec_hashed, frames_per_group);
    assert!(
        rec_read < delta_bytes * 6,
        "recovery read {rec_read} bytes, expected O(delta={delta_bytes})"
    );
}

#[test]
fn at10_corrupt_or_mismatched_frontier_checkpoint_is_failstop() {
    let (mut installer, first) = install_one(bootstrap_fs());
    let frontier_path = paths()
        .frontier_path(&first.descriptor().new)
        .expect("frontier path");

    // 1. Corrupt frontier CRC -> InvalidFrontier (FailStop).
    let original = installer
        .storage()
        .volatile_bytes(&frontier_path)
        .expect("frontier")
        .to_vec();
    let mut corrupt = original.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let meta = installer
        .storage()
        .volatile_metadata(&frontier_path)
        .expect("meta");
    installer
        .storage_mut()
        .publish(
            &frontier_path,
            &corrupt,
            PublishMode::ReplaceExpected {
                generation: meta.0,
                fence: meta.1,
            },
        )
        .expect("corrupt frontier");
    let err = installer
        .exact_group_is_installed(&first)
        .expect_err("corrupt frontier must fail closed");
    assert!(matches!(err, GroupInstallError::InvalidFrontier(_)));
    assert!(err.is_fail_stop());
    assert_eq!(err.code(), "ERR_GROUP_FRONTIER_INVALID");

    // 2. Validly encoded frontier for wrong leaf count/root -> FrontierMismatch (FailStop).
    let wrong_frontier = MerkleFrontier {
        leaf_count: 1,
        peaks: vec![vec![0x77; 48]],
    }
    .encode(NativeHash::Sha384)
    .expect("encode wrong frontier");
    let meta = installer
        .storage()
        .volatile_metadata(&frontier_path)
        .expect("meta");
    installer
        .storage_mut()
        .publish(
            &frontier_path,
            &wrong_frontier,
            PublishMode::ReplaceExpected {
                generation: meta.0,
                fence: meta.1,
            },
        )
        .expect("replace with mismatched frontier");
    let err = installer
        .exact_group_is_installed(&first)
        .expect_err("mismatched frontier must fail closed");
    assert_eq!(err, GroupInstallError::FrontierMismatch);
    assert!(err.is_fail_stop());
    assert_eq!(err.code(), "ERR_GROUP_FRONTIER_MISMATCH");
}

#[test]
fn at09_legacy_monolithic_journal_reads_and_transitions_to_segments() {
    let mut fs = bootstrap_fs();
    let (first, _) = group_input(&[b"genesis payload", b"first land payload"]);
    // Write a legacy monolithic journal.log + descriptor + binding + hwm.bin (no segment or frontier).
    let mut legacy_image = header_bytes(StorageRole::A).to_vec();
    legacy_image.extend_from_slice(first.frame_bytes());
    let j_meta = fs.volatile_metadata(paths().journal()).expect("j meta");
    fs.publish(
        paths().journal(),
        &legacy_image,
        PublishMode::ReplaceExpected {
            generation: j_meta.0,
            fence: j_meta.1,
        },
    )
    .expect("publish legacy journal");
    let desc_path = paths().descriptor_path(first.descriptor()).expect("desc");
    fs.create_exclusive(
        &desc_path,
        &first
            .descriptor()
            .encode(StorageRole::A, NativeHash::Sha384)
            .expect("encode desc"),
    )
    .expect("write desc");
    let mut binding_key: Vec<Vec<u8>> = desc_path.segments().map(<[u8]>::to_vec).collect();
    let root_seg = binding_key.pop().expect("root seg");
    binding_key.push(b"install-binding".to_vec());
    binding_key.push(root_seg);
    let binding_bytes = binding_key.join(&b'/');
    let binding_path = StoragePath::parse(&binding_bytes).expect("binding path");
    fs.create_exclusive(&binding_path, b"pqvcs/group-install/no-binding/v1\0")
        .expect("write binding");
    let h_meta = fs.volatile_metadata(paths().hwm()).expect("h meta");
    fs.publish(
        paths().hwm(),
        &Hwm {
            tuple: first.descriptor().new.clone(),
        }
        .encode(StorageRole::A, NativeHash::Sha384)
        .expect("encode hwm"),
        PublishMode::ReplaceExpected {
            generation: h_meta.0,
            fence: h_meta.1,
        },
    )
    .expect("publish hwm");

    let mut inst = installer(fs);
    // Reading and verifying the legacy group succeeds.
    assert!(inst
        .exact_group_is_installed(&first)
        .expect("legacy exact_group_is_installed"));
    // Installing the next group transitions cleanly to immutable segments + frontier.
    let second = continuing_input(first.descriptor().new.clone(), &[b"second land payload"]);
    assert!(matches!(
        inst.install(&second).expect("transition install"),
        GroupInstallOutcome::Installed(_)
    ));
    assert!(inst
        .storage()
        .volatile_bytes(&paths().segment_path(second.descriptor()).expect("seg"))
        .is_some());
    assert!(inst
        .storage()
        .volatile_bytes(&paths().frontier_path(&second.descriptor().new).expect("fr"))
        .is_some());
    assert!(inst
        .exact_group_is_installed(&second)
        .expect("segmented second installed"));
}

#[test]
#[ignore = "RealFs DF-02 before/after benchmark"]
fn df02_realfs_sequential_group_benchmark() {
    use pqvcs_server_core::storage_performance::DF02_GROUP_FRAME_SWEEP;
    use pqvcs_server_sim::RealFs;
    use std::time::Instant;

    let payload = vec![0xABu8; 128];
    let one_frame = frame(&payload);
    let sweep: Vec<u32> = std::env::var("DF02_BENCH_FRAMES")
        .ok()
        .map(|raw| {
            raw.split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect()
        })
        .filter(|v: &Vec<u32>| !v.is_empty())
        .unwrap_or_else(|| DF02_GROUP_FRAME_SWEEP.to_vec());

    for &group_frames in &sweep {
        for &target_groups in &[100usize, 1000usize] {
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-df02-bench-{}-{group_frames}-{target_groups}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create bench dir");

            let boot_paths =
                LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
                    .expect("bootstrap paths");
            let mut boot = LogBootstrap::new(
                RealFs::new(dir.clone()),
                boot_paths,
                StorageRole::A,
                NativeHash::Sha384,
            );
            boot.install_empty().expect("install empty log");
            let mut installer = GroupInstaller::new(
                boot.into_storage(),
                paths(),
                StorageRole::A,
                NativeHash::Sha384,
                Rfc9162FrontierVerifier::new(NativeHash::Sha384),
            );

            let mut tracker = Rfc9162FrontierVerifier::new(NativeHash::Sha384);
            let mut current = Tuple {
                count: 0,
                end: 16,
                root: vec![0; 48],
            };
            let mut frame_bytes = Vec::with_capacity(one_frame.len() * group_frames as usize);
            for _ in 0..group_frames {
                frame_bytes.extend_from_slice(&one_frame);
            }

            let mut early_ns = Vec::new();
            let mut late_ns = Vec::new();
            let bytes_start = installer.storage().bytes_written();

            for g in 0..target_groups {
                for i in 0..group_frames {
                    tracker.add_frame(current.count + u64::from(i), &payload);
                }
                let new_tuple = Tuple {
                    count: current.count + u64::from(group_frames),
                    end: current.end + frame_bytes.len() as u64,
                    root: tracker.root().expect("root"),
                };
                let input = GroupInstallInput::new(
                    Descriptor {
                        old: current.clone(),
                        new: new_tuple.clone(),
                        deny_generation: 1,
                    },
                    frame_bytes.clone(),
                    1,
                );
                let t0 = Instant::now();
                let res = installer.install(&input);
                let dt = t0.elapsed().as_nanos();
                if let Err(err) = res {
                    println!(
                        "DF02_ROW frames={group_frames} groups={target_groups} stopped_at={g} err={err:?} total_bytes_written={}",
                        installer.storage().bytes_written() - bytes_start
                    );
                    break;
                }
                if g < 10 {
                    early_ns.push(dt);
                }
                if g + 10 >= target_groups {
                    late_ns.push(dt);
                }
                current = new_tuple;
            }
            if !late_ns.is_empty() {
                let early_avg_us = early_ns.iter().sum::<u128>() / early_ns.len() as u128 / 1000;
                let late_avg_us = late_ns.iter().sum::<u128>() / late_ns.len() as u128 / 1000;
                let total_bytes = installer.storage().bytes_written() - bytes_start;
                println!(
                    "DF02_ROW frames={group_frames} groups={target_groups} early_avg_us={early_avg_us} late_avg_us={late_avg_us} total_bytes_written={total_bytes}"
                );
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
