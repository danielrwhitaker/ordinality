//! Task 4.26 independent stop observation. Feature: m4-server-core, AT-02,
//! requirements 4.3 / 7.6: preimage-before-ticket persistence, exact retry,
//! bounded retention without eviction, and restart recovery.

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_hosted::stop_observation::{
    IndependentStopObservation, StopObservationError, StopObservationLimits,
    StopObservationSignFailure,
};
use pqvcs_server_proofs::intake_fence::{verify_ticket, InclusionProof, MonitorPins, VerifyError};
use pqvcs_server_sim::storage::SimStorageOperation;
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support::stop_observation::{
    bootstrap, input, native_digest, path, paths, CorruptRead, MonitorFixture, TestKeys, ACCOUNT,
    DOMAIN,
};

fn account_hex() -> String {
    ACCOUNT.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn preimage_path(prefix: &str, serial: u64) -> pqvcs_server_foundation::storage::StoragePath {
    path(&format!(
        "{prefix}/preimages/{}/{serial:020}.preimage",
        account_hex()
    ))
}

fn ticket_path(prefix: &str, serial: u64) -> pqvcs_server_foundation::storage::StoragePath {
    path(&format!(
        "{prefix}/tickets/{}/{serial:020}.ticket",
        account_hex()
    ))
}

#[test]
fn at02_positive_observation_persists_preimage_before_signed_ticket_and_verifies() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-positive";
    let stop = input(1);
    let receipt = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        monitor
            .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
            .expect("observe valid stop")
    };
    assert!(!receipt.replayed);
    assert_eq!(receipt.ticket.payload.leaf.serial, 0);
    assert_eq!(receipt.ticket.payload.new_size, 1);

    let preimage = preimage_path(prefix, 0);
    let ticket = ticket_path(prefix, 0);
    let durable_preimage = fs.durable_bytes(&preimage).expect("durable preimage");
    let durable_ticket = fs.durable_bytes(&ticket).expect("durable ticket");
    assert!(durable_preimage
        .windows(stop.stop_payload.len())
        .any(|w| w == stop.stop_payload));
    assert_eq!(durable_ticket, receipt.signed_bytes);

    let pins = MonitorPins {
        domain: DOMAIN,
        account: ACCOUNT,
        roster: &fixture.roster,
        roster_epoch: 0,
        native_hash: HashAlg::Sha384,
        profiles: &fixture.profiles,
    };
    verify_ticket(
        &receipt.ticket.payload,
        &pins,
        &InclusionProof { path: Vec::new() },
        &native_digest,
        &TestKeys,
    )
    .expect("first leaf verifies with empty inclusion proof");
}

#[test]
fn at02_exact_retry_is_byte_identical_before_and_after_restart() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-retry";
    let stop = input(2);
    let first = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        let first = monitor
            .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
            .expect("first observation");
        let retry = monitor
            .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
            .expect("exact retry");
        assert!(retry.replayed);
        assert_eq!(retry.signed_bytes, first.signed_bytes);
        first
    };

    let verifier = fixture.verifier();
    let mut reopened = IndependentStopObservation::open(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    )
    .expect("reopen monitor");
    assert_eq!(reopened.intake_size(&ACCOUNT), 1);
    assert_eq!(
        reopened.intake_root(&ACCOUNT),
        Some(&first.ticket.payload.new_root)
    );
    let mut signer = fixture.signer();
    let after_restart = reopened
        .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
        .expect("exact retry after restart");
    assert!(after_restart.replayed);
    assert_eq!(after_restart.signed_bytes, first.signed_bytes);
}

#[test]
fn at02_empty_or_duplicate_proof_gets_no_receipt_and_writes_nothing() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-empty";
    let operations_before = fs.operation_count();
    {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut empty = input(3);
        empty.stop_payload.clear();
        let mut signer = fixture.signer();
        let error = monitor
            .observe_stop(&empty, &mut signer, &fixture.verifier(), &native_digest)
            .expect_err("empty proof is not received");
        assert!(matches!(error, StopObservationError::NotReceived { .. }));
        assert_eq!(monitor.intake_size(&ACCOUNT), 0);

        let mut duplicate = input(3);
        duplicate.packages = vec![duplicate.packages[0].clone(), duplicate.packages[0].clone()];
        let error = monitor
            .observe_stop(&duplicate, &mut signer, &fixture.verifier(), &native_digest)
            .expect_err("duplicate package proof is not received");
        assert!(matches!(error, StopObservationError::NotReceived { .. }));
        assert_eq!(monitor.intake_size(&ACCOUNT), 0);
    }
    let operations_after = fs.operation_count();
    assert!(operations_after > operations_before);
    assert!(fs
        .volatile_snapshot()
        .keys()
        .all(|p| !p.as_bytes().ends_with(b".ticket")));
}

#[test]
fn at02_full_retention_refuses_new_stop_without_evicting_paid_ticket() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-capacity";
    let limits = StopObservationLimits {
        max_outstanding_per_account: 1,
        max_outstanding_per_domain: 1,
        ..StopObservationLimits::default()
    };
    let first_stop = input(4);
    let first = {
        let mut monitor = IndependentStopObservation::bootstrap(
            &mut fs,
            paths(prefix),
            fixture.pin.clone(),
            limits,
            &fixture.roster,
            &fixture.profiles,
            &TestKeys,
        )
        .expect("bootstrap limited monitor");
        let mut signer = fixture.signer();
        let first = monitor
            .observe_stop(
                &first_stop,
                &mut signer,
                &fixture.verifier(),
                &native_digest,
            )
            .expect("first ticket");
        let second = input(5);
        let error = monitor
            .observe_stop(&second, &mut signer, &fixture.verifier(), &native_digest)
            .expect_err("bounded retention refuses before mutation");
        assert!(matches!(
            error,
            StopObservationError::RetentionExhausted { .. }
        ));
        assert_eq!(monitor.intake_size(&ACCOUNT), 1);
        let retry = monitor
            .observe_stop(
                &first_stop,
                &mut signer,
                &fixture.verifier(),
                &native_digest,
            )
            .expect("retained ticket remains available");
        assert!(retry.replayed);
        first
    };
    assert_eq!(
        fs.durable_bytes(&ticket_path(prefix, 0)),
        Some(first.signed_bytes)
    );
    assert!(fs
        .volatile_snapshot()
        .keys()
        .all(|p| !p.as_bytes().ends_with(b"00000000000000000001.ticket")));
}

#[test]
fn at02_pending_stop_reserves_domain_capacity_until_exact_retry_commits() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-pending-capacity";
    let limits = StopObservationLimits {
        max_outstanding_per_domain: 1,
        ..StopObservationLimits::default()
    };
    let mut monitor = IndependentStopObservation::bootstrap(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        limits,
        &fixture.roster,
        &fixture.profiles,
        &TestKeys,
    )
    .expect("bootstrap limited monitor");
    let first = input(8);
    let mut failed_signer = |_: &[u8], _: &[u8]| Err(StopObservationSignFailure);
    assert!(matches!(
        monitor.observe_stop(
            &first,
            &mut failed_signer,
            &fixture.verifier(),
            &native_digest
        ),
        Err(StopObservationError::SignerUnavailable)
    ));
    assert!(monitor.has_pending_observation(&ACCOUNT));
    let mut second = input(9);
    second.account = [0xb0; 16];
    let mut signer = fixture.signer();
    assert!(matches!(
        monitor.observe_stop(&second, &mut signer, &fixture.verifier(), &native_digest),
        Err(StopObservationError::RetentionExhausted { count: 1 })
    ));
    let retry = monitor
        .observe_stop(&first, &mut signer, &fixture.verifier(), &native_digest)
        .expect("pending reservation converts to ticket");
    assert_eq!(retry.ticket.payload.new_size, 1);
}

#[test]
fn at02_retention_error_reports_the_limit_that_was_reached() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-retention-count";
    let limits = StopObservationLimits {
        max_outstanding_per_account: 1,
        max_outstanding_per_domain: 3,
        ..StopObservationLimits::default()
    };
    let mut monitor = IndependentStopObservation::bootstrap(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        limits,
        &fixture.roster,
        &fixture.profiles,
        &TestKeys,
    )
    .expect("bootstrap limited monitor");
    let mut signer = fixture.signer();
    for (account, fill) in [(ACCOUNT, 10), ([0xb0; 16], 11)] {
        let mut stop = input(fill);
        stop.account = account;
        monitor
            .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
            .expect("commit account stop");
    }
    let error = monitor
        .observe_stop(&input(12), &mut signer, &fixture.verifier(), &native_digest)
        .expect_err("account limit reached");
    assert!(matches!(
        error,
        StopObservationError::RetentionExhausted { count: 1 }
    ));
}

#[test]
fn at02_rejects_signature_from_unpinned_signer_before_ticket_persistence() {
    let fixture = MonitorFixture::new();
    let other_signer = MonitorFixture::other();
    let mut fs = SimFs::new();
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/at02-wrong-signer");
    let mut signer = other_signer.signer();
    let error = monitor
        .observe_stop(&input(13), &mut signer, &fixture.verifier(), &native_digest)
        .expect_err("unpinned signer is rejected");
    assert!(matches!(error, StopObservationError::Conflict { .. }));
    assert_eq!(monitor.intake_size(&ACCOUNT), 0);
}

#[test]
fn at02_reopen_rejects_preimage_package_corruption_instead_of_trusting_fingerprint() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-fingerprint-corruption";
    {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        monitor
            .observe_stop(&input(16), &mut signer, &fixture.verifier(), &native_digest)
            .expect("commit retained stop");
    }
    let preimage = preimage_path(prefix, 0);
    let bytes = fs.durable_bytes(&preimage).expect("durable preimage");
    let package = &input(16).packages[0];
    let offset = bytes
        .windows(package.len())
        .position(|candidate| candidate == package)
        .expect("retained package exists in preimage");
    let verifier = fixture.verifier();
    let result = IndependentStopObservation::open(
        CorruptRead {
            inner: &mut fs,
            path: preimage,
            offset,
        },
        paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    );
    assert!(matches!(
        result,
        Err(StopObservationError::Conflict { position: 0 })
    ));
}

#[test]
fn at02_existing_visible_ticket_is_synced_before_retry_commits_serial() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-ticket-sync";
    drop(bootstrap(&mut fs, &fixture, prefix));
    // Opening a monitor now syncs the validated state directory before a
    // retry can observe recovered objects. Keep the injected failure on the
    // newly created ticket directory sync.
    fs.inject_failure_after(SimStorageOperation::SyncDir, 3, StorageFailure::Corrupted);
    let verifier = fixture.verifier();
    let mut monitor = IndependentStopObservation::open(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    )
    .expect("reopen seeded monitor");
    let stop = input(14);
    let mut signer = fixture.signer();
    assert!(matches!(
        monitor.observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest),
        Err(StopObservationError::Storage(StorageFailure::Corrupted))
    ));
    let retry = monitor
        .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
        .expect("existing ticket parent sync completes on retry");
    assert!(retry.replayed);
    assert_eq!(monitor.intake_size(&ACCOUNT), 1);
}

#[test]
fn at02_exact_retry_finishes_a_published_but_unsynced_state_commit() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-state-sync";
    drop(bootstrap(&mut fs, &fixture, prefix));
    fs.inject_failure_after(SimStorageOperation::SyncDir, 3, StorageFailure::Corrupted);
    let verifier = fixture.verifier();
    let mut monitor = IndependentStopObservation::open(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    )
    .expect("reopen seeded monitor");
    let stop = input(15);
    let mut signer = fixture.signer();
    assert!(matches!(
        monitor.observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest),
        Err(StopObservationError::Storage(StorageFailure::Corrupted))
    ));
    let retry = monitor
        .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
        .expect("retry completes pending state directory sync");
    assert!(retry.replayed);
    assert_eq!(monitor.intake_size(&ACCOUNT), 1);
}

#[test]
fn at02_crash_at_any_observation_point_recovers_committed_or_pending_preimage() {
    let fixture = MonitorFixture::new();
    let prefix = "m4/at02-crash";
    let stop = input(6);
    let mut seed = SimFs::new();
    {
        let _monitor = bootstrap(&mut seed, &fixture, prefix);
    }

    let runs = seed
        .enumerate_distinct_crashes(|fs| {
            let verifier = fixture.verifier();
            let mut monitor = IndependentStopObservation::open(
                fs,
                paths(prefix),
                fixture.pin.clone(),
                &verifier,
                &native_digest,
            )
            .expect("open before observation");
            let mut signer = fixture.signer();
            monitor
                .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
                .expect("complete observation in probe");
        })
        .expect("enumerate observation crash points");
    assert!(runs.len() >= 2);

    for run in runs {
        let mut crashed = run.into_fs();
        let has_durable_ticket = crashed.durable_bytes(&ticket_path(prefix, 0)).is_some();
        let has_durable_preimage = crashed.durable_bytes(&preimage_path(prefix, 0)).is_some();
        let verifier = fixture.verifier();
        let mut monitor = IndependentStopObservation::open(
            &mut crashed,
            paths(prefix),
            fixture.pin.clone(),
            &verifier,
            &native_digest,
        )
        .expect("post-crash monitor reopens exact retained prefix");
        if has_durable_ticket {
            assert_eq!(monitor.intake_size(&ACCOUNT), 1);
            assert!(monitor.intake_root(&ACCOUNT).is_some());
            let mut unrelated = input(7);
            unrelated.account = [0xb0; 16];
            let mut signer = fixture.signer();
            monitor
                .observe_stop(&unrelated, &mut signer, &fixture.verifier(), &native_digest)
                .expect("unrelated publication after suffix recovery");
            drop(monitor);
            let verifier = fixture.verifier();
            monitor = IndependentStopObservation::open(
                &mut crashed,
                paths(prefix),
                fixture.pin.clone(),
                &verifier,
                &native_digest,
            )
            .expect("reopen after unrelated publication");
            assert_eq!(monitor.intake_size(&ACCOUNT), 1);
            assert!(monitor.intake_root(&ACCOUNT).is_some());
        } else if has_durable_preimage {
            assert_eq!(monitor.intake_size(&ACCOUNT), 0);
            assert!(monitor.has_pending_observation(&ACCOUNT));
        }
        let mut signer = fixture.signer();
        let retry = monitor
            .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
            .expect("exact retry completes or returns observation");
        assert_eq!(retry.ticket.payload.leaf.serial, 0);
        assert_eq!(retry.ticket.payload.new_size, 1);
        assert_eq!(monitor.intake_size(&ACCOUNT), 1);
    }
}

#[test]
fn at02_restart_with_wrong_domain_pin_is_scope_mismatch() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at02-pin";
    {
        let _monitor = bootstrap(&mut fs, &fixture, prefix);
    }
    let mut wrong = fixture.pin.clone();
    wrong.domain = [0xee; 16];
    let verifier = fixture.verifier();
    let error =
        IndependentStopObservation::open(&mut fs, paths(prefix), wrong, &verifier, &native_digest)
            .expect_err("wrong durable domain pin");
    assert!(matches!(
        error,
        StopObservationError::ScopeMismatch {
            field: "domain",
            ..
        }
    ));
    let _ = VerifyError::HasherUnavailable;
}

#[test]
fn at02_bootstrap_rejects_unknown_pin_wire_algorithm_before_publishing_state() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let mut pin = fixture.pin.clone();
    pin.header.algorithm = b"unknown-algorithm".to_vec();
    let error = IndependentStopObservation::bootstrap(
        &mut fs,
        paths("m4/at02-invalid-header"),
        pin,
        StopObservationLimits::default(),
        &fixture.roster,
        &fixture.profiles,
        &TestKeys,
    )
    .expect_err("unknown algorithm rejected before state publication");
    assert!(matches!(error, StopObservationError::Malformed { .. }));
    assert!(fs.volatile_snapshot().is_empty());
}
