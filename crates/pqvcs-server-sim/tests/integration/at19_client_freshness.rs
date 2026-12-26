//! Task 4.18 client freshness clock. Feature: m4-server-core, AT-19,
//! requirements 7.4-7.8. Positive freshness, replay idempotence, continuity,
//! restart closure, exact write inhibition and deterministic storage seams.

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{
    PublishMode, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_governance::client_freshness::{
    ClientFreshnessClock, ClientFreshnessError, ClockContinuity, ContinuityAttestation,
    FreshnessObservationOutcome, FreshnessUnknownReason,
};
use pqvcs_server_identity::verify::FreshnessStatus;
use pqvcs_server_sim::{SimFs, SimStorageOperation};
use pqvcs_server_sim_test_support::client_freshness::{
    bootstrap, continuity_from, head, ivl, now, observation, open, path, paths, pin, OPERATOR,
    REBOOT_TIMEBASE, SOURCE_KEY, TIMEBASE,
};

fn state_bytes(fs: &SimFs, prefix: &str) -> Vec<u8> {
    fs.volatile_bytes(&path(&format!("{prefix}/state.bin")))
        .expect("freshness state bytes")
        .to_vec()
}

fn clock_state_bytes(clock: &mut ClientFreshnessClock<&mut SimFs>, prefix: &str) -> Vec<u8> {
    clock
        .storage_mut()
        .volatile_bytes(&path(&format!("{prefix}/state.bin")))
        .expect("freshness state bytes")
        .to_vec()
}

fn record_first(
    clock: &mut ClientFreshnessClock<&mut SimFs>,
    fill: u8,
    observation_interval: pqvcs_server_foundation::time::TimeIntervalMs,
) -> pqvcs_server_governance::client_freshness::ObservedPublicationHead {
    let first = head(1, fill);
    let report = clock
        .observe_independent_head(&observation(
            first.clone(),
            observation_interval,
            ContinuityAttestation::Genesis,
        ))
        .expect("first independent observation");
    assert_eq!(report.outcome, FreshnessObservationOutcome::Recorded);
    assert_eq!(report.earliest_observation, Some(observation_interval));
    first
}

#[test]
fn at19_fresh_observation_persists_and_enables_only_remote_write_dimension() {
    let pin = pin();
    let prefix = "m4/at19-freshness-positive";
    let mut fs = SimFs::new();
    {
        let mut clock = bootstrap(&mut fs, &pin, prefix);
        let first = record_first(&mut clock, 0x31, ivl(100, 104));
        assert_eq!(clock.current_head(), Some(first.head));
        assert_eq!(clock.current_serial(), Some(1));
        assert_eq!(clock.earliest_observation(), Some(ivl(100, 104)));

        let first_now = clock
            .evaluate_remote_write(&now(101, 4, 1_000, TIMEBASE))
            .expect("baseline now evaluation");
        assert_eq!(first_now.freshness, FreshnessStatus::Unknown);
        assert_eq!(
            first_now.unknown_reason,
            Some(FreshnessUnknownReason::ClockContinuityUnknown)
        );
        assert!(!first_now.write_decision.write_allowed());

        let second_now = clock
            .evaluate_remote_write(&now(106, 4, 1_005, TIMEBASE))
            .expect("continuous now evaluation");
        assert_eq!(second_now.freshness, FreshnessStatus::Fresh);
        assert_eq!(second_now.age_interval_ms, Some(ivl(2, 10)));
        assert_eq!(second_now.continuity, ClockContinuity::Continuous);
        assert!(second_now.write_decision.write_allowed());
        assert!(!second_now.write_decision.read_warning());
        assert!(!second_now.write_decision.local_save_blocked());
        assert_eq!(second_now.write_decision.next_step(), None);
    }

    let mut reopened = open(&mut fs, &pin, prefix);
    assert_eq!(reopened.current_serial(), Some(1));
    assert_eq!(reopened.earliest_observation(), Some(ivl(100, 104)));
    let persisted = reopened
        .persisted_evaluation()
        .expect("persisted freshness evaluation");
    assert_eq!(persisted.freshness, FreshnessStatus::Fresh);
    assert_eq!(persisted.age_interval_ms, Some(ivl(2, 10)));
    assert_eq!(persisted.continuity, ClockContinuity::Continuous);
    let continued = reopened
        .evaluate_remote_write(&now(111, 4, 1_010, TIMEBASE))
        .expect("same host timebase can re-establish continuity after reopen");
    assert_eq!(continued.freshness, FreshnessStatus::Fresh);
    assert_eq!(continued.age_interval_ms, Some(ivl(7, 15)));
}

#[test]
fn at19_replay_and_superseded_serial_never_refresh_earliest_observation() {
    let pin = pin();
    let prefix = "m4/at19-freshness-replay";
    let mut fs = SimFs::new();
    let mut clock = bootstrap(&mut fs, &pin, prefix);
    let first = record_first(&mut clock, 0x32, ivl(100, 104));
    clock
        .evaluate_remote_write(&now(101, 4, 1_000, TIMEBASE))
        .expect("baseline evaluation");
    clock
        .evaluate_remote_write(&now(106, 4, 1_005, TIMEBASE))
        .expect("continuous evaluation");
    let before = clock_state_bytes(&mut clock, prefix);

    let replay = clock
        .observe_independent_head(&observation(
            first.clone(),
            ivl(500, 504),
            continuity_from(&first),
        ))
        .expect("exact replay is idempotent");
    assert_eq!(replay.outcome, FreshnessObservationOutcome::Replayed);
    assert_eq!(replay.earliest_observation, Some(ivl(100, 104)));
    assert_eq!(clock.earliest_observation(), Some(ivl(100, 104)));
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let old = head(0, 0x33);
    let superseded = clock
        .observe_independent_head(&observation(
            old,
            ivl(600, 604),
            ContinuityAttestation::Genesis,
        ))
        .expect("old serial is inert");
    assert_eq!(superseded.outcome, FreshnessObservationOutcome::Superseded);
    assert_eq!(superseded.earliest_observation, Some(ivl(100, 104)));
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let mut conflict = head(1, 0x34);
    conflict.serial = 1;
    let error = clock
        .observe_independent_head(&observation(
            conflict,
            ivl(700, 704),
            continuity_from(&first),
        ))
        .expect_err("same serial with different shape conflicts");
    assert_eq!(error, ClientFreshnessError::ConflictingHead);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let evaluation = clock
        .evaluate_remote_write(&now(505, 4, 1_404, TIMEBASE))
        .expect("later age evaluation");
    assert_eq!(evaluation.freshness, FreshnessStatus::Stale);
    assert_eq!(evaluation.age_interval_ms, Some(ivl(401, 409)));
    assert!(!evaluation.write_decision.write_allowed());
    assert!(evaluation.write_decision.read_warning());
    assert!(!evaluation.write_decision.local_save_blocked());
    assert_eq!(
        evaluation.write_decision.next_step(),
        Some(pqvcs_server_governance::client_freshness::MONITOR_CHECK_NEXT_STEP)
    );
}

#[test]
fn at19_new_serial_requires_exact_continuity_and_starts_a_new_age() {
    let pin = pin();
    let prefix = "m4/at19-freshness-progress";
    let mut fs = SimFs::new();
    let mut clock = bootstrap(&mut fs, &pin, prefix);
    let first = record_first(&mut clock, 0x41, ivl(100, 104));
    let before = clock_state_bytes(&mut clock, prefix);

    let second = head(2, 0x42);
    let wrong = clock
        .observe_independent_head(&observation(
            second.clone(),
            ivl(200, 204),
            ContinuityAttestation::Genesis,
        ))
        .expect_err("new head requires exact continuity");
    assert_eq!(wrong, ClientFreshnessError::NonContiguousHead);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let wrong_prior = ContinuityAttestation::VerifiedSuffix {
        prior_serial: first.serial,
        prior_head: head(1, 0x99).head,
    };
    let wrong = clock
        .observe_independent_head(&observation(second.clone(), ivl(200, 204), wrong_prior))
        .expect_err("wrong prior head pin is not continuity");
    assert_eq!(wrong, ClientFreshnessError::NonContiguousHead);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    // An unchanged native root is not progress by itself, but it is a valid
    // new observation when carried by a new serial and verified adjacent pair.
    let mut unchanged_native = second.clone();
    unchanged_native.native_size = first.native_size;
    unchanged_native.native_root = first.native_root.clone();
    let mut regressed_positions = second.clone();
    regressed_positions.anchor_position = first.anchor_position;
    regressed_positions.dependent_position = first.dependent_position;
    regressed_positions.publication_size = first.publication_size;
    let error = clock
        .observe_independent_head(&observation(
            regressed_positions,
            ivl(200, 204),
            continuity_from(&first),
        ))
        .expect_err("new serial cannot reuse old pair positions");
    assert_eq!(error, ClientFreshnessError::NonMonotonicHead);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let report = clock
        .observe_independent_head(&observation(
            unchanged_native,
            ivl(200, 204),
            continuity_from(&first),
        ))
        .expect("exact verified continuity advances head");
    assert_eq!(report.outcome, FreshnessObservationOutcome::Recorded);
    assert_eq!(clock.current_head(), Some(second.head));
    assert_eq!(clock.current_serial(), Some(2));
    assert_eq!(clock.earliest_observation(), Some(ivl(200, 204)));

    drop(clock);
    let reopened = open(&mut fs, &pin, prefix);
    assert_eq!(reopened.current_serial(), Some(2));
    assert_eq!(reopened.earliest_observation(), Some(ivl(200, 204)));
}

#[test]
fn at19_head_advance_clears_prior_evaluation_and_reopens() {
    let pin = pin();
    let prefix = "m4/at19-freshness-advance-reopen";
    let mut fs = SimFs::new();
    {
        let mut clock = bootstrap(&mut fs, &pin, prefix);
        let first = record_first(&mut clock, 0x43, ivl(100, 104));
        clock
            .evaluate_remote_write(&now(101, 4, 1_000, TIMEBASE))
            .expect("baseline evaluation");
        let fresh = clock
            .evaluate_remote_write(&now(106, 4, 1_005, TIMEBASE))
            .expect("continuous evaluation");
        assert_eq!(fresh.freshness, FreshnessStatus::Fresh);

        let second = head(2, 0x44);
        let report = clock
            .observe_independent_head(&observation(second, ivl(200, 204), continuity_from(&first)))
            .expect("verified head advance");
        assert_eq!(report.outcome, FreshnessObservationOutcome::Recorded);
    }

    let mut reopened = open(&mut fs, &pin, prefix);
    assert_eq!(reopened.current_serial(), Some(2));
    assert_eq!(reopened.earliest_observation(), Some(ivl(200, 204)));
    assert_eq!(reopened.persisted_evaluation(), None);
    let evaluated = reopened
        .evaluate_remote_write(&now(201, 4, 1_100, TIMEBASE))
        .expect("reopened clock can evaluate the new head");
    assert_eq!(evaluated.freshness, FreshnessStatus::Fresh);
    assert_eq!(evaluated.age_interval_ms, Some(ivl(0, 5)));
    assert!(evaluated.write_decision.write_allowed());
}

#[test]
fn at19_unbounded_newer_head_keeps_remote_writes_closed_until_eligible_evidence() {
    let pin = pin();
    let prefix = "m4/at19-freshness-unbounded-progress";
    let mut fs = SimFs::new();
    let second;
    {
        let mut clock = bootstrap(&mut fs, &pin, prefix);
        let first = record_first(&mut clock, 0x63, ivl(100, 104));
        clock
            .evaluate_remote_write(&now(101, 4, 1_000, TIMEBASE))
            .expect("baseline evaluation");
        let fresh = clock
            .evaluate_remote_write(&now(106, 4, 1_005, TIMEBASE))
            .expect("continuous evaluation");
        assert_eq!(fresh.freshness, FreshnessStatus::Fresh);

        second = head(2, 0x64);
        let unbounded = observation(second.clone(), ivl(200, 212), continuity_from(&first));
        let error = clock
            .observe_independent_head(&unbounded)
            .expect_err("unbounded newer-head evidence is not an eligible observation");
        assert_eq!(error, ClientFreshnessError::UnboundedObservation);
        assert_eq!(clock.current_serial(), Some(2));
        assert_eq!(clock.earliest_observation(), None);
        let retained = clock
            .persisted_evaluation()
            .expect("unbounded newer-head evidence replaces stale freshness");
        assert_eq!(retained.freshness, FreshnessStatus::Unknown);
        assert_eq!(retained.age_interval_ms, None);

        let blocked = clock
            .evaluate_remote_write(&now(111, 4, 1_010, TIMEBASE))
            .expect("blocked freshness evaluation");
        assert_eq!(blocked.freshness, FreshnessStatus::Unknown);
        assert_eq!(
            blocked.unknown_reason,
            Some(FreshnessUnknownReason::UnboundedNewerHead)
        );
        assert_eq!(blocked.age_interval_ms, None);
        assert!(!blocked.write_decision.write_allowed());
        assert!(blocked.write_decision.read_warning());
        assert!(!blocked.write_decision.local_save_blocked());
    }

    let mut reopened = open(&mut fs, &pin, prefix);
    let still_blocked = reopened
        .evaluate_remote_write(&now(116, 4, 1_015, TIMEBASE))
        .expect("reopened blocked freshness evaluation");
    assert_eq!(still_blocked.freshness, FreshnessStatus::Unknown);
    assert_eq!(
        still_blocked.unknown_reason,
        Some(FreshnessUnknownReason::UnboundedNewerHead)
    );
    assert!(!still_blocked.write_decision.write_allowed());

    let report = reopened
        .observe_independent_head(&observation(
            second,
            ivl(200, 204),
            continuity_from(&head(1, 0x63)),
        ))
        .expect("eligible newer-head evidence clears the freshness block");
    assert_eq!(report.outcome, FreshnessObservationOutcome::Recorded);
    assert_eq!(reopened.current_serial(), Some(2));
    assert_eq!(reopened.earliest_observation(), Some(ivl(200, 204)));

    let fresh = reopened
        .evaluate_remote_write(&now(201, 4, 1_100, TIMEBASE))
        .expect("freshness recovers after eligible newer-head evidence");
    assert_eq!(fresh.freshness, FreshnessStatus::Fresh);
    assert_eq!(fresh.age_interval_ms, Some(ivl(0, 5)));
    assert!(fresh.write_decision.write_allowed());
}

#[test]
fn at19_unbounded_head_sync_failure_exact_retry_commits_pending_state() {
    let pin = pin();
    let prefix = "m4/at19-freshness-unbounded-retry";
    let mut fs = SimFs::new();
    let mut clock = bootstrap(&mut fs, &pin, prefix);
    let first = record_first(&mut clock, 0x65, ivl(100, 104));
    let second = head(2, 0x66);
    let unbounded = observation(second.clone(), ivl(200, 212), continuity_from(&first));
    clock.storage_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        0,
        StorageFailure::Cancelled,
    );
    let error = clock
        .observe_independent_head(&unbounded)
        .expect_err("directory sync failure is reported before the unbounded evidence error");
    assert_eq!(
        error,
        ClientFreshnessError::Storage(StorageFailure::Cancelled)
    );
    assert_eq!(clock.current_serial(), Some(1));

    clock
        .storage_mut()
        .clear_failure(SimStorageOperation::SyncDir);
    let error = clock
        .observe_independent_head(&unbounded)
        .expect_err("exact retry commits the pending head before reporting unbounded evidence");
    assert_eq!(error, ClientFreshnessError::UnboundedObservation);
    assert_eq!(clock.current_serial(), Some(2));
    assert_eq!(clock.earliest_observation(), None);
    drop(clock);

    let reopened = open(&mut fs, &pin, prefix);
    assert_eq!(reopened.current_serial(), Some(2));
    assert_eq!(reopened.earliest_observation(), None);
}

#[test]
fn at19_restart_with_new_timebase_starts_closed_then_recovers() {
    let pin = pin();
    let prefix = "m4/at19-freshness-restart";
    let mut fs = SimFs::new();
    {
        let mut clock = bootstrap(&mut fs, &pin, prefix);
        record_first(&mut clock, 0x51, ivl(100, 104));
        clock
            .evaluate_remote_write(&now(101, 4, 1_000, TIMEBASE))
            .expect("baseline evaluation");
        let fresh = clock
            .evaluate_remote_write(&now(106, 4, 1_005, TIMEBASE))
            .expect("continuous evaluation");
        assert_eq!(fresh.freshness, FreshnessStatus::Fresh);
    }

    let mut reopened = open(&mut fs, &pin, prefix);
    let reboot_baseline = reopened
        .evaluate_remote_write(&now(111, 4, 0, REBOOT_TIMEBASE))
        .expect("new timebase baseline");
    assert_eq!(reboot_baseline.freshness, FreshnessStatus::Unknown);
    assert_eq!(
        reboot_baseline.unknown_reason,
        Some(FreshnessUnknownReason::ClockContinuityUnknown)
    );
    assert!(!reboot_baseline.write_decision.write_allowed());
    assert!(reboot_baseline.write_decision.read_warning());
    assert!(!reboot_baseline.write_decision.local_save_blocked());

    let recovered = reopened
        .evaluate_remote_write(&now(116, 4, 5, REBOOT_TIMEBASE))
        .expect("continuous reboot evaluation");
    assert_eq!(recovered.freshness, FreshnessStatus::Fresh);
    assert_eq!(recovered.age_interval_ms, Some(ivl(12, 20)));
    assert!(recovered.write_decision.write_allowed());
}

#[test]
fn at19_no_observation_is_unknown_and_does_not_block_local_saves() {
    let pin = pin();
    let prefix = "m4/at19-freshness-no-observation";
    let mut fs = SimFs::new();
    let mut clock = bootstrap(&mut fs, &pin, prefix);
    clock
        .evaluate_remote_write(&now(100, 4, 1_000, TIMEBASE))
        .expect("time baseline");
    let evaluation = clock
        .evaluate_remote_write(&now(105, 4, 1_005, TIMEBASE))
        .expect("continuous evaluation without observation");
    assert_eq!(evaluation.freshness, FreshnessStatus::Unknown);
    assert_eq!(
        evaluation.unknown_reason,
        Some(FreshnessUnknownReason::NoObservation)
    );
    assert_eq!(evaluation.age_interval_ms, None);
    assert!(!evaluation.write_decision.write_allowed());
    assert!(evaluation.write_decision.read_warning());
    assert!(!evaluation.write_decision.local_save_blocked());
    assert_eq!(
        evaluation.write_decision.next_step(),
        Some(pqvcs_server_governance::client_freshness::MONITOR_CHECK_NEXT_STEP)
    );
}

#[test]
fn at19_future_unbounded_rollback_and_jump_inputs_fail_closed_without_mutation() {
    let pin = pin();
    let prefix = "m4/at19-freshness-negative-time";
    let mut fs = SimFs::new();
    let mut clock = bootstrap(&mut fs, &pin, prefix);
    record_first(&mut clock, 0x61, ivl(200, 204));
    clock
        .evaluate_remote_write(&now(100, 4, 1_000, TIMEBASE))
        .expect("baseline evaluation");
    let future = clock
        .evaluate_remote_write(&now(105, 4, 1_005, TIMEBASE))
        .expect("future observation evaluation");
    assert_eq!(future.freshness, FreshnessStatus::Unknown);
    assert_eq!(
        future.unknown_reason,
        Some(FreshnessUnknownReason::FutureObservation)
    );
    assert!(!future.write_decision.write_allowed());

    let before = clock_state_bytes(&mut clock, prefix);
    let unbounded = observation(head(2, 0x62), ivl(300, 311), ContinuityAttestation::Genesis);
    let error = clock
        .observe_independent_head(&unbounded)
        .expect_err("wide observation interval is unbounded");
    assert_eq!(error, ClientFreshnessError::UnboundedObservation);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let error = clock
        .evaluate_remote_write(&now(110, 11, 1_010, TIMEBASE))
        .expect_err("wide now interval is unbounded");
    assert_eq!(error, ClientFreshnessError::UnboundedNow);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let error = clock
        .evaluate_remote_write(&now(110, 4, 999, TIMEBASE))
        .expect_err("monotonic rollback refuses");
    assert_eq!(error, ClientFreshnessError::ClockRollback);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let error = clock
        .evaluate_remote_write(&now(300, 4, 1_010, TIMEBASE))
        .expect_err("realtime jump refuses");
    assert_eq!(error, ClientFreshnessError::ClockJump);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let mut wrong_scope = observation(head(2, 0x63), ivl(300, 304), ContinuityAttestation::Genesis);
    wrong_scope.origin = b"other-origin".to_vec();
    let error = clock
        .observe_independent_head(&wrong_scope)
        .expect_err("wrong origin is outside the independent pin");
    assert_eq!(error, ClientFreshnessError::ObservationScopeMismatch);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);

    let mut wrong_source =
        observation(head(2, 0x63), ivl(300, 304), ContinuityAttestation::Genesis);
    wrong_source.source_operator = OPERATOR.map(|byte| byte.wrapping_add(1));
    let error = clock
        .observe_independent_head(&wrong_source)
        .expect_err("unpinned operator is not independent evidence");
    assert_eq!(error, ClientFreshnessError::ObservationSourceMismatch);
    wrong_source.source_operator = OPERATOR;
    wrong_source.source_key = SOURCE_KEY.map(|byte| byte.wrapping_add(1));
    let error = clock
        .observe_independent_head(&wrong_source)
        .expect_err("unpinned source key is not independent evidence");
    assert_eq!(error, ClientFreshnessError::ObservationSourceMismatch);
    assert_eq!(clock_state_bytes(&mut clock, prefix), before);
}

struct PositiveShortRead<'a> {
    inner: &'a mut SimFs,
}

impl StorageFs for PositiveShortRead<'_> {
    fn max_read_bytes(&self) -> usize {
        1
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let len = buf.len().min(1);
        self.inner.read_at(path, offset, &mut buf[..len])
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(publish => self.inner);

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

#[derive(Debug)]
struct ZeroAfterFirstRead<'a> {
    inner: &'a mut SimFs,
}

impl StorageFs for ZeroAfterFirstRead<'_> {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if offset == 0 {
            let len = buf.len().min(1);
            self.inner.read_at(path, offset, &mut buf[..len])
        } else {
            Ok(0)
        }
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(publish => self.inner);

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

#[derive(Debug)]
struct MutatingOpen<'a> {
    inner: &'a mut SimFs,
    state: StoragePath,
    replacement: Vec<u8>,
    reads: u64,
    mutated: bool,
}

impl StorageFs for MutatingOpen<'_> {
    fn max_read_bytes(&self) -> usize {
        1
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let len = buf.len().min(1);
        let read = self.inner.read_at(path, offset, &mut buf[..len])?;
        if path == &self.state && !self.mutated {
            self.reads = self.reads.saturating_add(1);
            if self.reads == 7 {
                let metadata = self.inner.stat(&self.state)?;
                self.inner.publish(
                    &self.state,
                    &self.replacement,
                    PublishMode::ReplaceExpected {
                        generation: metadata.generation,
                        fence: metadata.fence,
                    },
                )?;
                self.mutated = true;
            }
        }
        Ok(read)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    pqvcs_server_sim_test_support::storage::delegate_storage_fs!(publish => self.inner);

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

#[test]
fn at19_reopen_validates_corruption_mutation_and_short_reads_exactly() {
    let pin = pin();
    let prefix = "m4/at19-freshness-reopen";
    let mut fs = SimFs::new();
    {
        let mut clock = bootstrap(&mut fs, &pin, prefix);
        record_first(&mut clock, 0x71, ivl(100, 104));
    }
    let good_bytes = state_bytes(&fs, prefix);
    let state_path = path(&format!("{prefix}/state.bin"));

    {
        let mut short = PositiveShortRead { inner: &mut fs };
        let clock = ClientFreshnessClock::open(&mut short, paths(prefix), pin.clone())
            .expect("positive one-byte short reads still reconstruct the object");
        assert_eq!(clock.current_serial(), Some(1));
    }
    {
        let mut truncated = ZeroAfterFirstRead { inner: &mut fs };
        let error = ClientFreshnessClock::open(&mut truncated, paths(prefix), pin.clone())
            .expect_err("premature EOF is not a valid complete state");
        assert_eq!(error.code(), "ERR_RECORD_TRUNCATED");
        if let ClientFreshnessError::Codec(record) = error {
            assert!(record.offset > 0);
        } else {
            panic!("expected codec refusal");
        }
    }
    {
        let mut mutating = MutatingOpen {
            inner: &mut fs,
            state: state_path.clone(),
            replacement: good_bytes.clone(),
            reads: 0,
            mutated: false,
        };
        let error = ClientFreshnessClock::open(&mut mutating, paths(prefix), pin.clone())
            .expect_err("mutation during reopen is a generation conflict");
        assert_eq!(error, ClientFreshnessError::Conflict("stateGeneration"));
    }

    let mut wrong_pin = pin.clone();
    wrong_pin.origin = b"other-origin".to_vec();
    let error = ClientFreshnessClock::open(&mut fs, paths(prefix), wrong_pin)
        .expect_err("state bound to another origin does not open");
    assert_eq!(error, ClientFreshnessError::Conflict("pin"));

    let metadata = fs.stat(&state_path).expect("state metadata");
    let mut corrupted = good_bytes;
    let last = corrupted.len().saturating_sub(1);
    if let Some(byte) = corrupted.get_mut(last) {
        *byte ^= 1;
    }
    fs.publish(
        &state_path,
        &corrupted,
        PublishMode::ReplaceExpected {
            generation: metadata.generation,
            fence: metadata.fence,
        },
    )
    .expect("install corrupted state");
    let error = ClientFreshnessClock::open(&mut fs, paths(prefix), pin)
        .expect_err("corrupted state is refused");
    assert_eq!(error.code(), "ERR_RECORD_TRUNCATED");
    if let ClientFreshnessError::Codec(record) = error {
        assert_eq!(record.offset, corrupted.len());
    } else {
        panic!("expected codec refusal");
    }
}

#[test]
fn at19_cas_conflict_and_injected_publish_fault_leave_durable_state_unchanged() {
    let pin = pin();
    let prefix = "m4/at19-freshness-cas";
    let mut fs = SimFs::new();
    let state_path = path(&format!("{prefix}/state.bin"));
    let mut clock = bootstrap(&mut fs, &pin, prefix);
    let original = clock_state_bytes(&mut clock, prefix);

    clock
        .storage_mut()
        .inject_failure(SimStorageOperation::Publish, StorageFailure::Busy);
    let first = head(1, 0x81);
    let input = observation(first, ivl(100, 104), ContinuityAttestation::Genesis);
    let error = clock
        .observe_independent_head(&input)
        .expect_err("injected publish failure refuses");
    assert_eq!(error.code(), "ERR_BUSY");
    assert_eq!(clock_state_bytes(&mut clock, prefix), original);
    clock
        .storage_mut()
        .clear_failure(SimStorageOperation::Publish);

    let metadata = clock
        .storage_mut()
        .stat(&state_path)
        .expect("state metadata");
    clock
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
    let error = clock
        .observe_independent_head(&input)
        .expect_err("stale in-memory generation cannot overwrite winner");
    assert!(
        error.code() == "ERR_STORAGE_GENERATION_MISMATCH"
            || error.code() == "ERR_STORAGE_FENCE_MISMATCH",
        "unexpected CAS refusal {}",
        error.code()
    );
    assert_eq!(clock_state_bytes(&mut clock, prefix), original);
    assert_eq!(clock.current_serial(), None);
}

#[test]
fn at19_every_crash_point_reopens_exact_old_or_new_state() {
    let pin = pin();
    let prefix = "m4/at19-freshness-crash";
    let mut seed = SimFs::new();
    drop(bootstrap(&mut seed, &pin, prefix));
    let first = head(1, 0x91);
    let input = observation(first, ivl(100, 104), ContinuityAttestation::Genesis);

    let runs = seed
        .enumerate_distinct_crashes(|fs| {
            let mut clock = ClientFreshnessClock::open(fs, paths(prefix), pin.clone())
                .expect("open before crash probe");
            clock
                .observe_independent_head(&input)
                .expect("crash probe observation");
        })
        .expect("enumerate freshness crash points");
    assert!(!runs.is_empty());

    let mut saw_old = false;
    let mut saw_new = false;
    for run in runs {
        let mut fs = run.into_fs();
        let clock = ClientFreshnessClock::open(&mut fs, paths(prefix), pin.clone())
            .expect("every crash point reopens a complete state");
        match clock.current_serial() {
            None => {
                assert_eq!(clock.earliest_observation(), None);
                saw_old = true;
            }
            Some(1) => {
                assert_eq!(clock.earliest_observation(), Some(ivl(100, 104)));
                saw_new = true;
            }
            other => panic!("unexpected serial after crash: {other:?}"),
        }
    }
    assert!(
        saw_old,
        "crash enumeration must include the pre-publish state"
    );
    assert!(
        saw_new,
        "crash enumeration must include the synced successor"
    );
}
