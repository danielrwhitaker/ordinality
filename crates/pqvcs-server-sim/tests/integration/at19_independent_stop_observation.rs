//! Task 4.26 independent stop observation. Feature: m4-server-core, AT-19,
//! requirements 4.3 / 7.6: nonce-current exact-cut responses, exact retry
//! across restart, empty-tree responses without tickets, and wrong-domain
//! refusal.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::{BoundedStorageFs, StorageBounds};
use pqvcs_server_hosted::stop_observation::{
    ExactCutRequest, IndependentStopObservation, StopObservationError, StopObservationSignFailure,
};
use pqvcs_server_proofs::intake_fence::{verify_intake_response, MonitorPins, VerifyError};
use pqvcs_server_sim::SimFs;
use pqvcs_server_sim_test_support::stop_observation::{
    bootstrap, input, native_digest, path, paths, sha384, CorruptRead, MonitorFixture, TestKeys,
    ACCOUNT, DOMAIN, LINEAGE,
};

fn cut_request(lo: u64, hi: u64, expires: u64) -> ExactCutRequest {
    let mut nonce = [0; 16];
    SystemRandom::new().fill(&mut nonce).expect("random nonce");
    ExactCutRequest {
        account: ACCOUNT,
        lineage: LINEAGE,
        nonce,
        note_digest32: [0x44; 32],
        j_head: TypedId::sha384_filled(0x31),
        cut_size: 40,
        cut_root: TypedId::sha384_filled(0x33),
        policy: TypedId::sha384_filled(0x32),
        lo_ms: lo,
        hi_ms: hi,
        expires_ms: expires,
    }
}

use pqvcs_server_sim_test_support::operations::challenge;

fn pins<'a>(fixture: &'a MonitorFixture, domain: [u8; 16]) -> MonitorPins<'a> {
    MonitorPins {
        domain,
        account: ACCOUNT,
        roster: &fixture.roster,
        roster_epoch: 0,
        native_hash: HashAlg::Sha384,
        profiles: &fixture.profiles,
    }
}

#[test]
fn at19_exact_cut_response_is_nonce_current_verifiable_and_retained_across_restart() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at19-response";
    let stop = input(7);
    let request = cut_request(10, 20, 30);
    let (ticket, first) = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        let ticket = monitor
            .observe_stop(&stop, &mut signer, &fixture.verifier(), &native_digest)
            .expect("ticket");
        let first = monitor
            .respond_exact_cut(&request, &mut signer, &fixture.verifier(), &native_digest)
            .expect("exact-cut response");
        assert!(!first.replayed);
        assert_eq!(first.response.payload.intake_size, 1);
        assert_eq!(
            first.response.payload.intake_root,
            ticket.ticket.payload.new_root
        );
        let retry = monitor
            .respond_exact_cut(&request, &mut signer, &fixture.verifier(), &native_digest)
            .expect("live exact retry");
        assert!(retry.replayed);
        assert_eq!(retry.signed_bytes, first.signed_bytes);
        let mut changed_cut = request.clone();
        changed_cut.cut_root = TypedId::sha384_filled(0x55);
        assert!(matches!(
            monitor.respond_exact_cut(
                &changed_cut,
                &mut signer,
                &fixture.verifier(),
                &native_digest,
            ),
            Err(StopObservationError::Conflict { .. })
        ));
        (ticket, first)
    };

    verify_intake_response(
        &first.response.payload,
        &pins(&fixture, DOMAIN),
        &challenge(&request),
        20,
        &TestKeys,
    )
    .expect("fresh exact response verifies");

    let verifier = fixture.verifier();
    let mut reopened = IndependentStopObservation::open(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    )
    .expect("reopen");
    let mut signer = fixture.signer();
    let after_restart = reopened
        .respond_exact_cut(&request, &mut signer, &fixture.verifier(), &native_digest)
        .expect("retained exact response retry");
    assert!(after_restart.replayed);
    assert_eq!(after_restart.signed_bytes, first.signed_bytes);
    assert_eq!(ticket.ticket.payload.new_size, 1);
}

#[test]
fn at19_empty_tree_exact_response_carries_empty_root_and_no_ticket() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at19-empty-tree";
    let request = cut_request(100, 110, 120);
    let receipt = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        monitor
            .respond_exact_cut(&request, &mut signer, &fixture.verifier(), &native_digest)
            .expect("empty exact response")
    };
    assert_eq!(receipt.response.payload.intake_size, 0);
    assert_eq!(receipt.response.payload.intake_root.digest, sha384(&[]));
    verify_intake_response(
        &receipt.response.payload,
        &pins(&fixture, DOMAIN),
        &challenge(&request),
        110,
        &TestKeys,
    )
    .expect("empty-tree response verifies");
    assert!(fs
        .volatile_snapshot()
        .keys()
        .all(|p| !p.as_bytes().ends_with(b".ticket")));
}

#[test]
fn at19_wrong_domain_response_is_scope_mismatch() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at19-wrong-domain";
    let request = cut_request(10, 20, 30);
    let receipt = {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        monitor
            .respond_exact_cut(&request, &mut signer, &fixture.verifier(), &native_digest)
            .expect("response")
    };
    let error = verify_intake_response(
        &receipt.response.payload,
        &pins(&fixture, [0xee; 16]),
        &challenge(&request),
        20,
        &TestKeys,
    )
    .expect_err("wrong domain must be decisive scope mismatch");
    assert!(matches!(
        error,
        VerifyError::ScopeMismatch {
            field: "domain",
            ..
        }
    ));
}

#[test]
fn at19_rejects_a_fresh_response_signed_by_an_unpinned_key() {
    let fixture = MonitorFixture::new();
    let other_signer = MonitorFixture::other();
    let mut fs = SimFs::new();
    let request = cut_request(10, 20, 30);
    let mut monitor = bootstrap(&mut fs, &fixture, "m4/at19-wrong-signer");
    let mut wrong = other_signer.signer();
    assert!(matches!(
        monitor.respond_exact_cut(&request, &mut wrong, &fixture.verifier(), &native_digest,),
        Err(StopObservationError::Conflict { .. })
    ));
    let mut signer = fixture.signer();
    let good = monitor
        .respond_exact_cut(&request, &mut signer, &fixture.verifier(), &native_digest)
        .expect("valid pinned signature can be issued after refusal");
    assert!(!good.replayed);
}

#[test]
fn at19_response_crashes_recover_the_original_bytes_after_the_tree_advances() {
    let fixture = MonitorFixture::new();
    let prefix = "m4/at19-response-crash";
    let request = cut_request(10, 20, 30);
    let mut seed = SimFs::new();
    drop(bootstrap(&mut seed, &fixture, prefix));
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
            .expect("open before response");
            let mut signer = fixture.signer();
            monitor
                .respond_exact_cut(&request, &mut signer, &verifier, &native_digest)
                .expect("response probe");
        })
        .expect("enumerate response crash points");
    let mut recovered = 0;
    for run in runs {
        let mut fs = run.into_fs();
        let verifier = fixture.verifier();
        let mut monitor = IndependentStopObservation::open(
            &mut fs,
            paths(prefix),
            fixture.pin.clone(),
            &verifier,
            &native_digest,
        )
        .expect("reopen response crash");
        let mut signer = fixture.signer();
        let before = monitor
            .respond_exact_cut(&request, &mut signer, &verifier, &native_digest)
            .expect("retry response");
        if before.replayed {
            recovered += 1;
        }
        monitor
            .observe_stop(&input(20), &mut signer, &verifier, &native_digest)
            .expect("tree advances");
        let after = monitor
            .respond_exact_cut(&request, &mut signer, &verifier, &native_digest)
            .expect("retry still returns retained tree");
        assert_eq!(after.signed_bytes, before.signed_bytes);
        assert_eq!(after.response.payload.intake_size, 0);
    }
    assert!(recovered > 0);
}

#[test]
fn at19_expired_or_inverted_nonce_interval_is_not_signed() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at19-stale";
    {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        let stale = cut_request(10, 30, 30);
        let error = monitor
            .respond_exact_cut(&stale, &mut signer, &fixture.verifier(), &native_digest)
            .expect_err("expiry at hi is stale");
        assert!(matches!(
            error,
            StopObservationError::NonceNotCurrent { .. }
        ));
        let inverted = cut_request(30, 20, 40);
        let error = monitor
            .respond_exact_cut(&inverted, &mut signer, &fixture.verifier(), &native_digest)
            .expect_err("inverted observation interval");
        assert!(matches!(
            error,
            StopObservationError::NonceNotCurrent { .. }
        ));
    }
    assert!(fs
        .volatile_snapshot()
        .keys()
        .all(|p| !p.as_bytes().ends_with(b".response")));
}

#[test]
fn at19_zero_leaf_pending_account_survives_an_unrelated_state_publication() {
    let fixture = MonitorFixture::new();
    let mut fs = SimFs::new();
    let prefix = "m4/at19-zero-leaf-pending";
    let pending_stop = input(7);
    let mut other_stop = input(8);
    other_stop.account = [0xb0; 16];
    {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut unavailable = |_: &[u8], _: &[u8]| Err(StopObservationSignFailure);
        assert!(matches!(
            monitor.observe_stop(
                &pending_stop,
                &mut unavailable,
                &fixture.verifier(),
                &native_digest
            ),
            Err(StopObservationError::SignerUnavailable)
        ));
        assert!(monitor.has_pending_observation(&ACCOUNT));
        assert_eq!(monitor.intake_root(&ACCOUNT), None);
        let mut signer = fixture.signer();
        monitor
            .observe_stop(
                &other_stop,
                &mut signer,
                &fixture.verifier(),
                &native_digest,
            )
            .expect("unrelated account commits");
    }
    let verifier = fixture.verifier();
    let mut reopened = IndependentStopObservation::open(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    )
    .expect("reopen with zero-leaf account row");
    assert!(reopened.has_pending_observation(&ACCOUNT));
    assert_eq!(reopened.intake_root(&ACCOUNT), None);
    let mut signer = fixture.signer();
    let completed = reopened
        .observe_stop(&pending_stop, &mut signer, &verifier, &native_digest)
        .expect("exact retry completes pending stop");
    assert_eq!(completed.ticket.payload.new_size, 1);
}

#[test]
fn at19_oversized_response_state_refuses_candidate_without_wedging_live_nonces() {
    let fixture = MonitorFixture::new();
    let bounds = StorageBounds::new(16_000, 7_000, 1_024).expect("bounds");
    let mut fs = BoundedStorageFs::new(SimFs::new(), bounds);
    let prefix = "m4/at19-response-state-bound";
    let mut monitor = IndependentStopObservation::bootstrap(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        Default::default(),
        &fixture.roster,
        &fixture.profiles,
        &TestKeys,
    )
    .expect("bootstrap bounded monitor");
    let mut signer = fixture.signer();
    let first = cut_request(10, 20, 100);
    monitor
        .respond_exact_cut(&first, &mut signer, &fixture.verifier(), &native_digest)
        .expect("first response fits");
    let second = cut_request(10, 20, 100);
    assert!(matches!(
        monitor.respond_exact_cut(&second, &mut signer, &fixture.verifier(), &native_digest),
        Err(StopObservationError::NotReceived { .. })
    ));
    let replay = monitor
        .respond_exact_cut(&first, &mut signer, &fixture.verifier(), &native_digest)
        .expect("rejected candidate did not poison nonce state");
    assert!(replay.replayed);
}

#[test]
fn at19_reopen_syncs_validated_recovered_object_directories() {
    let fixture = MonitorFixture::new();
    let prefix = "m4/at19-reopen-sync";
    let mut fs = SimFs::new();
    {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut signer = fixture.signer();
        monitor
            .observe_stop(&input(7), &mut signer, &fixture.verifier(), &native_digest)
            .expect("commit ticket");
    }
    let paths = paths(prefix);
    let preimage = path(&format!(
        "{prefix}/preimages/{}/00000000000000000000.preimage",
        "a0".repeat(16)
    ));
    let ticket = path(&format!(
        "{prefix}/tickets/{}/00000000000000000000.ticket",
        "a0".repeat(16)
    ));
    fs.override_data_durable(&preimage, false);
    fs.override_data_durable(&ticket, false);
    let verifier = fixture.verifier();
    let _monitor = IndependentStopObservation::open(
        &mut fs,
        paths.clone(),
        fixture.pin.clone(),
        &verifier,
        &native_digest,
    )
    .expect("open and sync recovered objects");
    assert!(fs.durable_file(&preimage).expect("preimage").data_durable);
    assert!(fs.durable_file(&ticket).expect("ticket").data_durable);
    assert!(fs.dir_was_synced(&paths.state().parent()));
}

#[test]
fn at19_oversized_first_account_row_does_not_poison_expired_nonce_pruning() {
    let fixture = MonitorFixture::new();
    let prefix = "m4/at19-account-row-bound";
    let bounds_prefix = "m4/at19-account-row-bound-sizing";
    let mut sizing_fs = SimFs::new();
    let sizing_request = cut_request(10, 10, 15);
    {
        let mut monitor = IndependentStopObservation::bootstrap(
            &mut sizing_fs,
            paths(bounds_prefix),
            fixture.pin.clone(),
            Default::default(),
            &fixture.roster,
            &fixture.profiles,
            &TestKeys,
        )
        .expect("bootstrap sizing monitor");
        let mut signer = fixture.signer();
        monitor
            .respond_exact_cut(
                &sizing_request,
                &mut signer,
                &fixture.verifier(),
                &native_digest,
            )
            .expect("retain one response");
    }
    let response_state_len = sizing_fs
        .durable_bytes(paths(bounds_prefix).state())
        .expect("sized state")
        .len();

    let bounds = StorageBounds::new(16_000, response_state_len, 1_024).expect("bounds");
    let mut fs = BoundedStorageFs::new(SimFs::new(), bounds);
    let mut monitor = IndependentStopObservation::bootstrap(
        &mut fs,
        paths(prefix),
        fixture.pin.clone(),
        Default::default(),
        &fixture.roster,
        &fixture.profiles,
        &TestKeys,
    )
    .expect("bootstrap bounded monitor");
    let mut signer = fixture.signer();
    let expired = cut_request(10, 10, 15);
    monitor
        .respond_exact_cut(&expired, &mut signer, &fixture.verifier(), &native_digest)
        .expect("response fits exact state limit");

    assert!(matches!(
        monitor.observe_stop(&input(7), &mut signer, &fixture.verifier(), &native_digest),
        Err(StopObservationError::NotReceived { .. })
    ));
    let prune_request = cut_request(15, 20, 30);
    monitor
        .respond_exact_cut(
            &prune_request,
            &mut signer,
            &fixture.verifier(),
            &native_digest,
        )
        .expect("expired response is pruned and monitor remains usable");
    assert_eq!(monitor.intake_size(&ACCOUNT), 0);
    assert!(!monitor.has_pending_observation(&ACCOUNT));
}

#[test]
fn at19_pending_leaf_serial_mismatch_is_rejected_during_reopen() {
    let fixture = MonitorFixture::new();
    let prefix = "m4/at19-pending-serial";
    let mut fs = SimFs::new();
    {
        let mut monitor = bootstrap(&mut fs, &fixture, prefix);
        let mut unavailable = |_: &[u8], _: &[u8]| Err(StopObservationSignFailure);
        assert!(matches!(
            monitor.observe_stop(
                &input(7),
                &mut unavailable,
                &fixture.verifier(),
                &native_digest
            ),
            Err(StopObservationError::SignerUnavailable)
        ));
    }
    let preimage = path(&format!(
        "{prefix}/preimages/{}/00000000000000000000.preimage",
        "a0".repeat(16)
    ));
    assert!(fs.volatile_bytes(&preimage).is_some());
    let leaf_len_offset = b"pqvcs/stop-observation/preimage/v1\0".len() + 3 * 20 + 8;
    let verifier = fixture.verifier();
    let leaf_start = leaf_len_offset + 4;
    let serial_last_byte = leaf_start + 7;
    let payload_digest_byte = leaf_start + 8 + 20 + 4 + b"sha384".len() + 4;
    for offset in [serial_last_byte, payload_digest_byte] {
        let mut corrupt = CorruptRead {
            inner: &mut fs,
            path: preimage.clone(),
            offset,
        };
        assert!(matches!(
            IndependentStopObservation::open(
                &mut corrupt,
                paths(prefix),
                fixture.pin.clone(),
                &verifier,
                &native_digest
            ),
            Err(StopObservationError::Conflict { position: 0 })
        ));
    }
}
