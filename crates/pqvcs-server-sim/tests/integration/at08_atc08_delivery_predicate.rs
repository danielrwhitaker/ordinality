//! Task 4.37 delivery predicate integration with task-3.7 stored outcomes.
//! Feature: m4-server-core, AT-08 / AT-C08, requirements 4.5 / 9.3 / 14.7.

use pqvcs_server_admission::delivery_predicate::{
    DeliveryAttempt, DeliveryInput, DeliveryPredicate, DeliveryPredicateError, DeliveryReadKind,
    DeliveryVisibility, VerifiedFinalityCursor,
};
use pqvcs_server_admission::idempotent_status::IdempotentStatusIndex;
use pqvcs_server_governance::request_index::{RequestIndex, RequestToken};
use pqvcs_server_ops::cas::CasStore;
use pqvcs_server_ops::group_boundary::StorageRole;
use pqvcs_server_sim::SimStorageFs;

use pqvcs_server_sim_test_support::delivery::{
    covering_cursor, installed_group, intent, make_installer,
};
use pqvcs_server_sim_test_support::{scope, FoldHasher};

fn status_index(storage: SimStorageFs) -> IdempotentStatusIndex<SimStorageFs, FoldHasher> {
    IdempotentStatusIndex::new(RequestIndex::new(CasStore::new(storage, FoldHasher)))
}

fn response(tag: &[u8]) -> Vec<u8> {
    [b"internal/status-response/v1\0".as_slice(), tag].concat()
}

fn input<'a>(
    role: StorageRole,
    read: DeliveryReadKind,
    attempt: &'a DeliveryAttempt,
    finality: Option<&'a VerifiedFinalityCursor>,
) -> DeliveryInput<'a> {
    DeliveryInput {
        role,
        read,
        attempt,
        finality,
    }
}

// Feature: m4-server-core, Property AT-08: A exact retry/restart projection is byte-identical
#[test]
fn at08_atc08_positive_native_a_retry_restart_and_all_reads_return_stored_promise() {
    let (mut installer, group) = installed_group(StorageRole::A);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(41);
    let canonical = b"canonical land request payload";
    let original = intent(scope, 137, canonical, b"payload|signature-A");
    let exact_response = response(b"first-complete-response");

    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record first outcome");
    assert!(!first.is_replay());
    let recomputed = response(b"recomputed-candidate-must-not-win");
    let replay = status
        .finish_outcome(&mut installer, &original, &group, &recomputed)
        .expect("exact retry selects first stored outcome");
    assert!(replay.is_replay());
    assert_eq!(replay.stored().response_bytes(), exact_response.as_slice());

    let stored_storage = status.request_index().cas().storage().clone();
    let mut restarted_status = status_index(stored_storage);
    let mut restarted_installer = make_installer(installer.storage().clone(), StorageRole::A);
    let looked_up = restarted_status
        .lookup_outcome(
            &mut restarted_installer,
            scope,
            RequestToken::from_u64(137),
            canonical,
        )
        .expect("lookup across restart")
        .expect("stored outcome survives restart");
    assert_eq!(looked_up.response_bytes(), exact_response.as_slice());

    let attempt = DeliveryAttempt::from(&looked_up);
    let mut baseline = None;
    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let dto = DeliveryPredicate::project(input(StorageRole::A, read, &attempt, None))
            .expect("A stored promise is visible without finality");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        assert_eq!(dto.promise_bytes(), Some(exact_response.as_slice()));
        assert_eq!(dto.attempt().token(), RequestToken::from_u64(137));
        if let Some(previous) = &baseline {
            assert_eq!(&dto, previous, "one public DTO across all reads");
        } else {
            baseline = Some(dto);
        }
    }
}

// Feature: m4-server-core, Property AT-08/AT-C08: B crash restart cannot expose tentative bytes
#[test]
fn at08_atc08_positive_native_b_crash_restart_holds_until_durable_finality_then_replays_exactly() {
    let (mut installer, group) = installed_group(StorageRole::B);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(42);
    let canonical = b"canonical native-B request payload";
    let original = intent(scope, 138, canonical, b"payload|signature-B");
    let exact_response = response(b"native-b-first-response");
    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record native-B outcome");
    assert!(!first.is_replay());
    let stored_storage = status.request_index().cas().storage().clone();
    let mut restarted_status = status_index(stored_storage);
    let mut restarted_installer = make_installer(installer.storage().clone(), StorageRole::B);
    let stored = restarted_status
        .lookup_outcome(
            &mut restarted_installer,
            scope,
            RequestToken::from_u64(138),
            canonical,
        )
        .expect("lookup native-B outcome after restart")
        .expect("native-B outcome is durable");
    let attempt = DeliveryAttempt::from(&stored);

    let before_crash = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Status,
        &attempt,
        None,
    ))
    .expect("missing finality is a hold");
    assert_eq!(
        before_crash.visibility(),
        DeliveryVisibility::HeldForFinality
    );
    assert!(before_crash.conceals_promise());

    // A restart reconstructs the predicate with only durable inputs. The fact
    // that a projection was once evaluated is not state and cannot release bytes.
    let after_crash = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Head,
        &attempt,
        None,
    ))
    .expect("post-crash missing finality remains a hold");
    assert_eq!(
        after_crash.visibility(),
        DeliveryVisibility::HeldForFinality
    );
    assert!(after_crash.conceals_promise());

    let covering = covering_cursor(scope, &group.descriptor().new);
    let mut baseline = None;
    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let dto =
            DeliveryPredicate::project(input(StorageRole::B, read, &attempt, Some(&covering)))
                .expect("covering finality releases native-B promise");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        assert_eq!(dto.promise_bytes(), Some(exact_response.as_slice()));
        if let Some(previous) = &baseline {
            assert_eq!(&dto, previous, "one public DTO across all native-B reads");
        } else {
            baseline = Some(dto);
        }
    }
}

// Feature: m4-server-core, Property AT-C08: B status projection mutant fails at first disclosure
#[test]
fn atc08_negative_mutated_b_finality_cut_fails_before_promise_disclosure() {
    let (mut installer, group) = installed_group(StorageRole::B);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(43);
    let canonical = b"canonical mutant request payload";
    let original = intent(scope, 139, canonical, b"payload|signature-C");
    let exact_response = response(b"mutant-test-response");
    let first = status
        .finish_outcome(&mut installer, &original, &group, &exact_response)
        .expect("record native-B outcome");
    let attempt = DeliveryAttempt::from(first.stored());
    let mut mutated = covering_cursor(scope, &group.descriptor().new);
    if let Some(byte) = mutated.cut_root.digest.first_mut() {
        *byte = byte.wrapping_add(1);
    }

    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let error =
            DeliveryPredicate::project(input(StorageRole::B, read, &attempt, Some(&mutated)))
                .expect_err("mutated same-cut root must fail before disclosure");
        assert_eq!(error, DeliveryPredicateError::FinalityConflict("cutRoot"));
    }

    let correct = covering_cursor(scope, &group.descriptor().new);
    let dto = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Status,
        &attempt,
        Some(&correct),
    ))
    .expect("unchanged correct input remains valid after refused mutant");
    assert_eq!(dto.visibility(), DeliveryVisibility::Final);
    assert_eq!(dto.promise_bytes(), Some(exact_response.as_slice()));
}
