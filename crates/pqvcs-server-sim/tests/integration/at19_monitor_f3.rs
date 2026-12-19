//! Task 4.14 monitor and F3. Feature: m4-server-core, AT-19, requirements 7.1-7.8.
//! SV06-SV20: exact recovery, fork-halt independence, stale-cutoff independence,
//! durable reopen validation and deterministic refusal seams.

use crate::common::monitor_f3::{
    bootstrap, hex, key, native_digest, observation, path, paths, typed_id, F3Fixture,
};
use pqvcs_server_core::fork_evidence::{ForkEvidence, NestedHead, NestedLookup, MAX_ORIGIN_BYTES};
use pqvcs_server_core::{
    F3AlertStatus, FenceToken, IndependentMonitorF3, MonitorF3Error, PublishMode, PublishReceipt,
    StorageFailure, StorageFs, StorageObjectMetadata, StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageOperation};

fn evidence(fill: u8) -> Vec<u8> {
    let mut out = b"exact signed monitor evidence".to_vec();
    out.extend_from_slice(&[fill; 32]);
    out
}

fn setup(prefix: &str, fill: u8) -> (F3Fixture, SimFs, pqvcs_server_core::rec_codec::TypedId) {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let alert = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let input = observation(&evidence(fill), vec![key(0x42)], vec![[0xee; 48]], 20);
        monitor
            .observe_key_use(&input, &native_digest)
            .expect("unexpected key alert")
            .alerts
            .first()
            .expect("one alert")
            .clone()
    };
    (fixture, fs, alert)
}

fn open<'a>(
    fs: &'a mut SimFs,
    fixture: &F3Fixture,
    prefix: &str,
) -> IndependentMonitorF3<&'a mut SimFs> {
    IndependentMonitorF3::open(
        fs,
        paths(prefix),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("open monitor-f3")
}

fn fork_evidence(fixture: &F3Fixture) -> Vec<u8> {
    ForkEvidence {
        header: fixture.pin.monitor_header.clone(),
        domain: fixture.pin.domain,
        origin: b"witness-notes".to_vec(),
        kind: pqvcs_server_core::fork_evidence::ForkKind::WitnessedNotes,
        left: b"left-note".to_vec(),
        right: b"right-note".to_vec(),
    }
    .encode()
    .expect("fork evidence")
}

fn nested_resolver(item: &[u8]) -> NestedLookup {
    let root = if item == b"left-note" {
        vec![0x51; 32]
    } else {
        vec![0x52; 32]
    };
    NestedLookup::Head(NestedHead {
        origin: b"witness-notes".to_vec(),
        size: 7,
        root,
    })
}

fn resolver_with_left_root(left_root: Vec<u8>) -> impl FnMut(&[u8]) -> NestedLookup {
    move |item| {
        let root = if item == b"left-note" {
            left_root.clone()
        } else {
            vec![0x52; 32]
        };
        NestedLookup::Head(NestedHead {
            origin: b"witness-notes".to_vec(),
            size: 7,
            root,
        })
    }
}

fn max_fork_evidence(fixture: &F3Fixture) -> Vec<u8> {
    ForkEvidence {
        header: fixture.pin.monitor_header.clone(),
        domain: fixture.pin.domain,
        origin: vec![0x6f; MAX_ORIGIN_BYTES],
        kind: pqvcs_server_core::fork_evidence::ForkKind::WitnessedNotes,
        left: b"left-note".to_vec(),
        right: b"right-note".to_vec(),
    }
    .encode()
    .expect("maximum-size fork evidence")
}

fn max_fork_resolver(item: &[u8]) -> NestedLookup {
    let root = if item == b"left-note" {
        vec![0x51; 64]
    } else {
        vec![0x52; 64]
    };
    NestedLookup::Head(NestedHead {
        origin: vec![0x6f; MAX_ORIGIN_BYTES],
        size: 7,
        root,
    })
}

fn worst_case_fork_overhead(fixture: &F3Fixture) -> usize {
    let mut fs = SimFs::new();
    let prefix = "m4/fork-sizing";
    let state_path = path("m4/fork-sizing/state.bin");
    let mut monitor = bootstrap(&mut fs, fixture, prefix);
    let empty_len = monitor
        .storage_mut()
        .volatile_bytes(&state_path)
        .expect("empty sizing state")
        .len();
    let fork = max_fork_evidence(fixture);
    monitor
        .record_fork_halt(&fork, &mut max_fork_resolver, &native_digest)
        .expect("maximum-size fork fits default storage");
    let fork_len = monitor
        .storage_mut()
        .volatile_bytes(&state_path)
        .expect("fork sizing state")
        .len();
    fork_len.saturating_sub(empty_len)
}

fn three_alert_clearance_len(fixture: &F3Fixture) -> usize {
    let mut fs = SimFs::new();
    let prefix = "m4/clearance-sizing";
    let state_path = path("m4/clearance-sizing/state.bin");
    let mut monitor = bootstrap(&mut fs, fixture, prefix);
    let input = observation(
        &evidence(31),
        vec![key(0x42), key(0x43), key(0x44)],
        vec![[0xee; 48]],
        20,
    );
    let report = monitor
        .observe_key_use(&input, &native_digest)
        .expect("three sizing alerts");
    assert_eq!(report.alerts.len(), 3);
    for alert in &report.alerts {
        monitor
            .clear_alert_by_recovery(
                alert,
                b"ok",
                &|_alert: &[u8], _evidence: &[u8]| true,
                &native_digest,
            )
            .expect("sizing clearance");
    }
    monitor
        .storage_mut()
        .volatile_bytes(&state_path)
        .expect("clearance sizing state")
        .len()
}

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
        let read = self.inner.read_at(path, offset, buf)?;
        if path == &self.state && !self.mutated {
            self.reads = self.reads.saturating_add(1);
            if self.reads == 7 {
                self.inner.publish(
                    &self.state,
                    &self.replacement,
                    PublishMode::ReplaceExpected {
                        generation: 0,
                        fence: FenceToken::new(0),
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

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

struct PositiveShortRead<'a> {
    inner: &'a mut SimFs,
}

impl StorageFs for PositiveShortRead<'_> {
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        let short_len = buf.len().min(1);
        self.inner.read_at(path, offset, &mut buf[..short_len])
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.inner.create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

type SharedSimFs = crate::common::SharedStorage<SimFs>;

struct ObjectLimit {
    inner: SimFs,
    max_object_bytes: usize,
}

impl ObjectLimit {
    fn check_object(&self, bytes: &[u8]) -> Result<(), StorageFailure> {
        if bytes.len() > self.max_object_bytes {
            Err(StorageFailure::BoundsExceeded)
        } else {
            Ok(())
        }
    }
}

impl StorageFs for ObjectLimit {
    fn max_object_bytes(&self) -> usize {
        self.max_object_bytes
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.inner.read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.check_object(bytes)?;
        self.inner.create_exclusive(path, bytes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.check_object(bytes)?;
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.inner.sync_dir(path)
    }
}

#[test]
fn sv06_wrong_key_or_wrong_alert_ack_is_refused_without_durable_mutation() {
    let (fixture, mut fs, alert_id) = setup("m4/sv06", 6);
    let mut monitor = open(&mut fs, &fixture, "m4/sv06");
    let wrong_key_ack = fixture.signed_ack(&alert_id, [0x43; 48]);
    assert!(matches!(
        monitor.acknowledge_alert(&wrong_key_ack, &fixture.ack_verifier(), &native_digest),
        Err(MonitorF3Error::InvalidClearance)
    ));
    assert_eq!(monitor.alert_status(&alert_id), Some(F3AlertStatus::Active));
    let unknown_ack = fixture.signed_ack(&typed_id(b"no such alert"), [0x42; 48]);
    assert!(matches!(
        monitor.acknowledge_alert(&unknown_ack, &fixture.ack_verifier(), &native_digest),
        Err(MonitorF3Error::UnknownAlert)
    ));
    assert_eq!(monitor.alert_status(&alert_id), Some(F3AlertStatus::Active));
}

#[test]
fn sv07_exact_recovery_clears_alert_but_rejects_unverified_evidence() {
    let (fixture, mut fs, alert_id) = setup("m4/sv07", 7);
    let mut monitor = open(&mut fs, &fixture, "m4/sv07");
    let evidence = b"independent recovery decision: replaced key boundary".to_vec();
    assert!(matches!(
        monitor.clear_alert_by_recovery(
            &alert_id,
            b"forged",
            &|_alert: &[u8], evidence: &[u8]| evidence != b"forged",
            &native_digest
        ),
        Err(MonitorF3Error::InvalidClearance)
    ));
    let first = monitor
        .clear_alert_by_recovery(
            &alert_id,
            &evidence,
            &|_alert: &[u8], evidence: &[u8]| evidence.starts_with(b"independent"),
            &native_digest,
        )
        .expect("verified recovery");
    assert!(!first.replayed);
    assert_eq!(
        monitor.alert_status(&alert_id),
        Some(F3AlertStatus::ClearedByRecovery)
    );
    let replay = monitor
        .clear_alert_by_recovery(
            &alert_id,
            &evidence,
            &|_alert: &[u8], _evidence: &[u8]| true,
            &native_digest,
        )
        .expect("exact recovery retry");
    assert!(replay.replayed);
    assert_eq!(replay.clearance, first.clearance);
}

#[test]
fn sv08_fork_halt_is_exact_first_evidence_and_independent_of_alert_ack() {
    let (fixture, mut fs, alert_id) = setup("m4/sv08", 8);
    let mut monitor = open(&mut fs, &fixture, "m4/sv08");
    let fork = fork_evidence(&fixture);
    let first = monitor
        .record_fork_halt(&fork, &mut nested_resolver, &native_digest)
        .expect("valid fork halts");
    assert!(!first.replayed);
    assert!(monitor.fork_halted());
    let retry = monitor
        .record_fork_halt(&fork, &mut nested_resolver, &native_digest)
        .expect("same exact fork retry");
    assert!(retry.replayed);

    let input = observation(&evidence(9), vec![key(0x43)], vec![[0xee; 48]], 30);
    assert!(matches!(
        monitor.observe_key_use(&input, &native_digest),
        Err(MonitorF3Error::ForkHalted)
    ));

    let signed_ack = fixture.signed_ack(&alert_id, [0x42; 48]);
    monitor
        .acknowledge_alert(&signed_ack, &fixture.ack_verifier(), &native_digest)
        .expect("ack remains independent of fork halt");
    assert!(monitor.active_alerts().is_empty());
    assert!(monitor.fork_halted());

    let reopened = open(&mut fs, &fixture, "m4/sv08");
    assert!(reopened.fork_halted());
    assert_eq!(
        reopened.alert_status(&alert_id),
        Some(F3AlertStatus::ClearedByAck)
    );
}

#[test]
fn sv09_stale_cutoff_is_monotone_and_independent_of_alert_or_fork_state() {
    let (fixture, mut fs, alert_id) = setup("m4/sv09", 10);
    let mut monitor = open(&mut fs, &fixture, "m4/sv09");
    monitor.advance_stale_cutoff(100).expect("advance cutoff");
    assert_eq!(monitor.stale_cutoff_ms(), 100);
    assert!(matches!(
        monitor.advance_stale_cutoff(99),
        Err(MonitorF3Error::StaleCutoffRegression {
            current_ms: 100,
            candidate_ms: 99
        })
    ));
    let stale = observation(&evidence(11), vec![key(0x44)], vec![[0xee; 48]], 99);
    assert!(matches!(
        monitor.observe_key_use(&stale, &native_digest),
        Err(MonitorF3Error::StaleObservation {
            observed_hi_ms: 99,
            cutoff_ms: 100
        })
    ));

    let signed_ack = fixture.signed_ack(&alert_id, [0x42; 48]);
    monitor
        .acknowledge_alert(&signed_ack, &fixture.ack_verifier(), &native_digest)
        .expect("ack");
    assert_eq!(monitor.stale_cutoff_ms(), 100);
    let fork = fork_evidence(&fixture);
    monitor
        .record_fork_halt(&fork, &mut nested_resolver, &native_digest)
        .expect("fork");
    assert_eq!(monitor.stale_cutoff_ms(), 100);
    assert!(monitor.fork_halted());
}

#[test]
fn sv10_reopen_requires_exact_pin_and_uncorrupted_referenced_alert_object() {
    let (fixture, mut fs, alert_id) = setup("m4/sv10", 12);
    let mut wrong_pin = fixture.pin.clone();
    wrong_pin.roster_epoch = 1;
    assert!(matches!(
        IndependentMonitorF3::open(
            &mut fs,
            paths("m4/sv10"),
            wrong_pin,
            &fixture.profiles,
            &native_digest,
        ),
        Err(MonitorF3Error::Conflict("pin"))
    ));

    let alert_path = path(&format!(
        "m4/sv10/alerts/sha384/{}.bin",
        hex(&alert_id.digest)
    ));
    let corrupted = crate::common::stop_observation::CorruptRead {
        inner: &mut fs,
        path: alert_path,
        offset: 40,
    };
    assert!(matches!(
        IndependentMonitorF3::open(
            corrupted,
            paths("m4/sv10"),
            fixture.pin.clone(),
            &fixture.profiles,
            &native_digest,
        ),
        Err(MonitorF3Error::Conflict("alert"))
    ));
}

fn advanced_cutoff_state(fixture: &F3Fixture) -> Vec<u8> {
    let mut fs = SimFs::new();
    let state_path = path("m4/cutoff-seed/state.bin");
    {
        let mut monitor = bootstrap(&mut fs, fixture, "m4/cutoff-seed");
        monitor.advance_stale_cutoff(100).expect("advance seed");
    }
    fs.volatile_bytes(&state_path).expect("seed state").to_vec()
}

#[test]
fn sv11_open_refuses_state_bytes_mixed_across_generation() {
    let fixture = F3Fixture::new();
    let replacement = advanced_cutoff_state(&fixture);
    let mut fs = SimFs::new();
    {
        let _monitor = bootstrap(&mut fs, &fixture, "m4/sv11");
    }
    let state = path("m4/sv11/state.bin");
    let opener = MutatingOpen {
        inner: &mut fs,
        state,
        replacement,
        reads: 0,
        mutated: false,
    };
    assert!(matches!(
        IndependentMonitorF3::open(
            opener,
            paths("m4/sv11"),
            fixture.pin.clone(),
            &fixture.profiles,
            &native_digest,
        ),
        Err(MonitorF3Error::Conflict("stateGeneration"))
    ));
}

#[test]
fn sv12_admission_reserves_state_space_for_eventual_clearance() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let state_path = path("m4/sv12/state.bin");
    let empty_state_len = {
        let _monitor = bootstrap(&mut fs, &fixture, "m4/sv12");
        fs.volatile_bytes(&state_path).expect("empty state").len()
    };
    let limited = ObjectLimit {
        inner: fs,
        max_object_bytes: empty_state_len.saturating_add(74),
    };
    let mut monitor = IndependentMonitorF3::open(
        limited,
        paths("m4/sv12"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("open limited monitor");
    let input = observation(&evidence(21), vec![key(0x42)], vec![[0xee; 48]], 20);
    let files_before = monitor.storage_mut().inner.volatile_snapshot().len();
    assert!(matches!(
        monitor.observe_key_use(&input, &native_digest),
        Err(MonitorF3Error::RetentionExhausted { count: 1 })
    ));
    assert_eq!(
        monitor.storage_mut().inner.volatile_snapshot().len(),
        files_before
    );

    let fork_overhead = worst_case_fork_overhead(&fixture);
    monitor.storage_mut().max_object_bytes = monitor
        .storage_mut()
        .max_object_bytes
        .saturating_add(62usize.saturating_add(fork_overhead));
    let report = monitor
        .observe_key_use(&input, &native_digest)
        .expect("admission fits once clearance space is available");
    let alert = report.alerts.first().expect("one alert").clone();
    monitor
        .clear_alert_by_recovery(
            &alert,
            b"ok",
            &|_alert: &[u8], _evidence: &[u8]| true,
            &native_digest,
        )
        .expect("reserved clearance space admits recovery");
    assert_eq!(
        monitor.alert_status(&alert),
        Some(F3AlertStatus::ClearedByRecovery)
    );
}

#[test]
fn sv13_failed_cutoff_publish_is_repaired_before_exact_retry_success() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv13");
    let state_path = path("m4/sv13/state.bin");
    let initial = monitor
        .storage_mut()
        .durable_bytes(&state_path)
        .expect("initial durable state");
    monitor.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(matches!(
        monitor.advance_stale_cutoff(100),
        Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
    ));
    assert_eq!(
        monitor.storage_mut().durable_bytes(&state_path),
        Some(initial)
    );
    assert_eq!(monitor.stale_cutoff_ms(), 0);

    monitor
        .advance_stale_cutoff(100)
        .expect("exact retry republishes the pending cutoff");
    drop(monitor);
    let reopened = open(&mut fs, &fixture, "m4/sv13");
    assert_eq!(reopened.stale_cutoff_ms(), 100);
}

#[test]
fn sv14_failed_state_sync_is_completed_before_exact_retry_success() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv14");
    let state_path = path("m4/sv14/state.bin");
    let initial = monitor
        .storage_mut()
        .durable_bytes(&state_path)
        .expect("initial durable state");
    monitor.storage_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        0,
        StorageFailure::Cancelled,
    );
    assert!(matches!(
        monitor.advance_stale_cutoff(100),
        Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
    ));
    assert_eq!(
        monitor.storage_mut().durable_bytes(&state_path),
        Some(initial)
    );
    assert_eq!(monitor.stale_cutoff_ms(), 0);

    monitor
        .advance_stale_cutoff(100)
        .expect("exact retry finishes the pending state sync");
    drop(monitor);
    fs.crash();
    let reopened = open(&mut fs, &fixture, "m4/sv14");
    assert_eq!(reopened.stale_cutoff_ms(), 100);
}

#[test]
fn sv15_existing_exact_alert_object_is_synced_before_state_references_it() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv15");
    let input = observation(&evidence(22), vec![key(0x42)], vec![[0xee; 48]], 20);
    monitor.storage_mut().inject_failure_after(
        SimStorageOperation::SyncDir,
        0,
        StorageFailure::Cancelled,
    );
    assert!(matches!(
        monitor.observe_key_use(&input, &native_digest),
        Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
    ));

    let report = monitor
        .observe_key_use(&input, &native_digest)
        .expect("exact retry syncs the pre-existing alert object");
    assert!(!report.replayed);
    let alert = report.alerts.first().expect("one alert").clone();
    drop(monitor);
    fs.crash();
    let reopened = open(&mut fs, &fixture, "m4/sv15");
    assert_eq!(reopened.active_alerts(), vec![alert]);
}

#[test]
fn sv16_failed_observation_state_publish_is_not_exposed_and_retry_is_durable() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv16");
    let input = observation(&evidence(23), vec![key(0x42)], vec![[0xee; 48]], 20);
    monitor.storage_mut().inject_failure_after(
        SimStorageOperation::Publish,
        0,
        StorageFailure::Cancelled,
    );
    assert!(matches!(
        monitor.observe_key_use(&input, &native_digest),
        Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
    ));
    assert!(monitor.active_alerts().is_empty());

    let report = monitor
        .observe_key_use(&input, &native_digest)
        .expect("exact retry publishes the candidate state");
    assert!(!report.replayed);
    let alert = report.alerts.first().expect("one alert").clone();
    drop(monitor);
    fs.crash();
    let reopened = open(&mut fs, &fixture, "m4/sv16");
    assert_eq!(reopened.active_alerts(), vec![alert]);
}

#[test]
fn sv17_positive_short_reads_still_reopen_complete_state_and_alert() {
    let (fixture, mut fs, alert_id) = setup("m4/sv17", 17);
    let opener = PositiveShortRead { inner: &mut fs };
    let mut monitor = IndependentMonitorF3::open(
        opener,
        paths("m4/sv17"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("positive short reads still assemble the complete state");
    assert_eq!(monitor.active_alerts(), vec![alert_id.clone()]);
    let alert = monitor
        .alert_preimage(&alert_id, &native_digest)
        .expect("positive short reads assemble the referenced alert");
    assert_eq!(alert.unexpected_key, [0x42; 48]);
}

#[test]
fn sv18_fork_halt_rejects_roots_that_the_state_decoder_cannot_reopen() {
    let fixture = F3Fixture::new();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/sv18");
    let fork = fork_evidence(&fixture);

    let mut oversized = resolver_with_left_root(vec![0x51; 65]);
    assert!(matches!(
        monitor.record_fork_halt(&fork, &mut oversized, &native_digest),
        Err(MonitorF3Error::Malformed("forkRoot"))
    ));
    let mut empty = resolver_with_left_root(Vec::new());
    assert!(matches!(
        monitor.record_fork_halt(&fork, &mut empty, &native_digest),
        Err(MonitorF3Error::Malformed("forkRoot"))
    ));
    assert!(!monitor.fork_halted());

    monitor
        .record_fork_halt(&fork, &mut nested_resolver, &native_digest)
        .expect("valid reopenable roots still latch the fork");
    assert!(monitor.fork_halted());
    drop(monitor);
    let reopened = open(&mut fs, &fixture, "m4/sv18");
    assert!(reopened.fork_halted());
}

#[test]
fn sv19_alert_admission_reserves_fork_and_clearance_space_together() {
    let fixture = F3Fixture::new();
    let no_fork_len = three_alert_clearance_len(&fixture);
    let fork_overhead = worst_case_fork_overhead(&fixture);
    assert!(fork_overhead > 0);
    let reserved_len = no_fork_len.saturating_add(fork_overhead);

    let mut fs = SimFs::new();
    {
        let _monitor = bootstrap(&mut fs, &fixture, "m4/sv19");
    }
    let limited = ObjectLimit {
        inner: fs,
        max_object_bytes: no_fork_len,
    };
    let mut monitor = IndependentMonitorF3::open(
        limited,
        paths("m4/sv19"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("open limited monitor");
    let input = observation(
        &evidence(32),
        vec![key(0x42), key(0x43), key(0x44)],
        vec![[0xee; 48]],
        20,
    );
    assert!(matches!(
        monitor.observe_key_use(&input, &native_digest),
        Err(MonitorF3Error::RetentionExhausted { count: 3 })
    ));

    monitor.storage_mut().max_object_bytes = reserved_len;
    let report = monitor
        .observe_key_use(&input, &native_digest)
        .expect("admission fits once fork and clearance space are reserved");
    assert_eq!(report.alerts.len(), 3);
    let fork = fork_evidence(&fixture);
    monitor
        .record_fork_halt(&fork, &mut nested_resolver, &native_digest)
        .expect("valid first fork is not rejected for using its reserved space");
    for alert in &report.alerts {
        monitor
            .clear_alert_by_recovery(
                alert,
                b"ok",
                &|_alert: &[u8], _evidence: &[u8]| true,
                &native_digest,
            )
            .expect("clearance still fits after the fork halt");
    }
    assert!(monitor.active_alerts().is_empty());

    let storage = monitor.into_storage();
    let mut fs = storage.inner;
    let reopened = open(&mut fs, &fixture, "m4/sv19");
    assert!(reopened.fork_halted());
    for alert in &report.alerts {
        assert_eq!(
            reopened.alert_status(alert),
            Some(F3AlertStatus::ClearedByRecovery)
        );
    }
}

#[test]
fn sv20_failed_state_sync_cannot_overwrite_reconciled_cutoff_from_stale_handle() {
    let fixture = F3Fixture::new();
    let storage = SharedSimFs::new();
    let mut original = IndependentMonitorF3::bootstrap(
        storage.clone(),
        paths("m4/sv20"),
        fixture.pin.clone(),
        &fixture.profiles,
    )
    .expect("bootstrap shared monitor");
    storage.inject_failure_after(SimStorageOperation::SyncDir, 0, StorageFailure::Cancelled);
    assert!(matches!(
        original.advance_stale_cutoff(100),
        Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
    ));
    assert_eq!(original.stale_cutoff_ms(), 0);

    let reopened = IndependentMonitorF3::open(
        storage.clone(),
        paths("m4/sv20"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("reopen sees and durably syncs the pending cutoff");
    assert_eq!(reopened.stale_cutoff_ms(), 100);
    drop(reopened);

    assert!(matches!(
        original.advance_stale_cutoff(50),
        Err(MonitorF3Error::Conflict("pendingState"))
    ));
    original
        .advance_stale_cutoff(100)
        .expect("exact retry completes the pending state sync");
    drop(original);

    storage.crash();
    let final_monitor = IndependentMonitorF3::open(
        storage,
        paths("m4/sv20"),
        fixture.pin.clone(),
        &fixture.profiles,
        &native_digest,
    )
    .expect("final reopen");
    assert_eq!(final_monitor.stale_cutoff_ms(), 100);
}
