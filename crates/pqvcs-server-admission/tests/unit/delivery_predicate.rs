use pqvcs_server_admission::delivery_predicate::{
    project_delivery, DeliveryAttempt, DeliveryAttemptKey, DeliveryCompletion, DeliveryInput,
    DeliveryPredicate, DeliveryPredicateError, DeliveryReadKind, DeliveryVisibility,
    VerifiedFinalityCursor,
};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_governance::request_index::{RequestScope, RequestToken};
use pqvcs_server_ops::group_boundary::{StorageRole, Tuple, MIN_FRAME_BYTES};
use pqvcs_server_proofs::publication_pair::PublicationHead;
use pqvcs_server_proofs::publication_roles::PUBLICATION_DIGEST_BYTES;

fn scope(fill: u8) -> RequestScope {
    RequestScope::new(
        [fill; 16],
        [fill.wrapping_add(1); 16],
        [fill.wrapping_add(2); 16],
    )
}

fn key(fill: u8) -> DeliveryAttemptKey {
    DeliveryAttemptKey::new(
        scope(fill),
        RequestToken::from_u64(77),
        Digest48::from_array([fill.wrapping_add(3); 48]),
    )
}

fn hwm_for(role: StorageRole, count: u64, fill: u8) -> Tuple {
    Tuple {
        count,
        end: role
            .header_len()
            .checked_add(count.saturating_mul(MIN_FRAME_BYTES))
            .expect("small test hwm"),
        root: vec![fill; 48],
    }
}

fn hwm(count: u64, fill: u8) -> Tuple {
    hwm_for(StorageRole::A, count, fill)
}

fn cursor(cut_size: u64, cut_fill: u8) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain: [9; 16],
        repo_log: [10; 16],
        publication_size: 2,
        publication_root: [5; PUBLICATION_DIGEST_BYTES],
        note_digest: [6; PUBLICATION_DIGEST_BYTES],
        cut_size,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![cut_fill; 48],
        },
    }
}

fn stored_attempt_for(role: StorageRole, fill: u8) -> DeliveryAttempt {
    DeliveryAttempt::stored(
        key(9),
        hwm_for(role, 2, fill),
        b"exact stored promise bytes".to_vec(),
    )
    .expect("valid stored attempt")
}

fn stored_attempt(fill: u8) -> DeliveryAttempt {
    stored_attempt_for(StorageRole::A, fill)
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

// Feature: m4-server-core, Property AT-08: one A DTO across all read lanes
#[test]
fn positive_native_a_returns_identical_stored_promise_for_every_read_kind() {
    let attempt = stored_attempt(7);
    let mut baseline = None;
    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let dto = DeliveryPredicate::project(input(StorageRole::A, read, &attempt, None))
            .expect("native-A stored promise is visible");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        assert_eq!(
            dto.promise_bytes(),
            Some(b"exact stored promise bytes".as_slice())
        );
        assert_eq!(dto.hwm(), Some(&hwm(2, 7)));
        if let Some(previous) = &baseline {
            assert_eq!(&dto, previous, "read kind must not change the public DTO");
        } else {
            baseline = Some(dto);
        }
    }
}

// Feature: m4-server-core, Property AT-08/AT-C08: B holds unwitnessed bytes
#[test]
fn positive_native_b_holds_without_finality_then_exposes_same_promise_when_covered() {
    let attempt = stored_attempt_for(StorageRole::B, 8);
    let held = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Status,
        &attempt,
        None,
    ))
    .expect("missing finality is a hold, not an error");
    assert_eq!(held.visibility(), DeliveryVisibility::HeldForFinality);
    assert!(held.conceals_promise());
    assert_eq!(held.promise_bytes(), None);

    let covering = cursor(2, 8);
    let visible = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Proof,
        &attempt,
        Some(&covering),
    ))
    .expect("covering finality releases B promise");
    assert_eq!(visible.visibility(), DeliveryVisibility::Final);
    assert_eq!(
        visible.promise_bytes(),
        Some(b"exact stored promise bytes".as_slice())
    );
    assert_eq!(visible.finality(), Some(&covering));
}

// Feature: m4-server-core, Property AT-08: all B read kinds share one DTO
#[test]
fn positive_native_b_covered_projection_is_identical_across_all_reads() {
    let attempt = stored_attempt_for(StorageRole::B, 11);
    let covering = cursor(4, 33);
    let mut baseline = None;
    for read in [
        DeliveryReadKind::Status,
        DeliveryReadKind::Dedup,
        DeliveryReadKind::Proof,
        DeliveryReadKind::Head,
    ] {
        let dto = project_delivery(input(StorageRole::B, read, &attempt, Some(&covering)))
            .expect("newer verified cut covers attempt");
        assert_eq!(dto.visibility(), DeliveryVisibility::Final);
        if let Some(previous) = &baseline {
            assert_eq!(&dto, previous);
        } else {
            baseline = Some(dto);
        }
    }
}

// Feature: m4-server-core, Property AT-C08: pending completion exposes no bytes
#[test]
fn positive_pending_attempt_is_pending_for_both_roles_and_every_read() {
    let attempt = DeliveryAttempt::pending(key(9));
    for role in [StorageRole::A, StorageRole::B] {
        for read in [
            DeliveryReadKind::Status,
            DeliveryReadKind::Dedup,
            DeliveryReadKind::Proof,
            DeliveryReadKind::Head,
        ] {
            let dto = DeliveryPredicate::project(input(role, read, &attempt, None))
                .expect("pending is a valid public projection");
            assert_eq!(dto.visibility(), DeliveryVisibility::PendingCompletion);
            assert!(dto.conceals_promise());
            assert_eq!(dto.hwm(), None);
        }
    }
}

// Feature: m4-server-core, Property AT-C08: behind finality is held, never final
#[test]
fn negative_native_b_behind_finality_holds_without_promise() {
    let attempt = stored_attempt_for(StorageRole::B, 12);
    let behind = cursor(1, 12);
    let dto = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Head,
        &attempt,
        Some(&behind),
    ))
    .expect("behind finality is not contradictory");
    assert_eq!(dto.visibility(), DeliveryVisibility::HeldForFinality);
    assert!(dto.conceals_promise());
}

// Feature: m4-server-core, Property AT-C08: same-cut mutation fails closed
#[test]
fn negative_same_cut_root_conflict_is_error_even_when_a_does_not_need_finality() {
    let conflicting = cursor(2, 13);
    for role in [StorageRole::A, StorageRole::B] {
        let attempt = stored_attempt_for(role, 12);
        let error = DeliveryPredicate::project(input(
            role,
            DeliveryReadKind::Status,
            &attempt,
            Some(&conflicting),
        ))
        .expect_err("same-cut root mutation is contradictory evidence");
        assert_eq!(error, DeliveryPredicateError::FinalityConflict("cutRoot"));
        assert_eq!(error.code(), "ERR_DELIVERY_FINALITY_CONFLICT");
    }
}

// Feature: m4-server-core, Property AT-08: A visibility never waits for finality
#[test]
fn positive_native_a_returns_promise_even_when_verified_finality_is_behind() {
    let attempt = stored_attempt(7);
    let behind = cursor(1, 7);
    let dto = DeliveryPredicate::project(input(
        StorageRole::A,
        DeliveryReadKind::Head,
        &attempt,
        Some(&behind),
    ))
    .expect("behind finality is not a native-A visibility precondition");
    assert_eq!(dto.visibility(), DeliveryVisibility::Final);
    assert_eq!(
        dto.promise_bytes(),
        Some(b"exact stored promise bytes".as_slice())
    );
}

// Feature: m4-server-core, Property AT-C08: cross-domain cursor is refused
#[test]
fn negative_cross_domain_finality_cursor_is_scope_mismatch() {
    let attempt = stored_attempt_for(StorageRole::B, 7);
    let mut wrong = cursor(2, 7);
    wrong.domain = [8; 16];
    let error = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Dedup,
        &attempt,
        Some(&wrong),
    ))
    .expect_err("cursor verified for another domain must not be consumed");
    assert_eq!(error, DeliveryPredicateError::CursorScopeMismatch("domain"));
}

// Feature: m4-server-core, Property AT-C08: cross-log cursor is refused with exact field
#[test]
fn negative_cross_log_finality_cursor_is_scope_mismatch() {
    let attempt = stored_attempt_for(StorageRole::B, 7);
    let mut wrong = cursor(2, 7);
    wrong.repo_log = [11; 16];
    let error = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Status,
        &attempt,
        Some(&wrong),
    ))
    .expect_err("cursor verified for another repository log must not be consumed");
    assert_eq!(
        error,
        DeliveryPredicateError::CursorScopeMismatch("repoLog")
    );
}

// Feature: m4-server-core, Property AT-C08: malformed finality shape is exact
#[test]
fn negative_malformed_cursor_size_or_cut_digest_is_refused_before_projection() {
    let attempt = stored_attempt_for(StorageRole::B, 7);
    let mut odd = cursor(2, 7);
    odd.publication_size = 3;
    let error = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Proof,
        &attempt,
        Some(&odd),
    ))
    .expect_err("odd publication tree size is malformed");
    assert_eq!(
        error,
        DeliveryPredicateError::InvalidCursor("publicationSize")
    );

    let mut bad_digest = cursor(2, 7);
    bad_digest.cut_root.digest.pop();
    let error = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Proof,
        &attempt,
        Some(&bad_digest),
    ))
    .expect_err("wrong-width cut root is malformed");
    assert_eq!(error, DeliveryPredicateError::InvalidCursor("cutRoot"));
}

// Feature: m4-server-core, Property AT-C08: HWM shape and digest binding are exact
#[test]
fn negative_malformed_attempt_hwm_or_digest_width_is_refused() {
    let mut bad = stored_attempt(7);
    let DeliveryCompletion::Stored(promise) = bad.completion_mut_for_test() else {
        panic!("test attempt is stored")
    };
    promise.hwm_for_test().end = 1;

    let error =
        DeliveryPredicate::project(input(StorageRole::A, DeliveryReadKind::Status, &bad, None))
            .expect_err("role-invalid HWM cannot make a public promise");
    assert_eq!(error, DeliveryPredicateError::InvalidAttempt("hwm"));

    let attempt = stored_attempt_for(StorageRole::B, 7);
    let mut wrong_width = cursor(2, 7);
    wrong_width.cut_root.digest = vec![7; 64];
    wrong_width.cut_root.alg = HashAlg::Sha512;
    let error = DeliveryPredicate::project(input(
        StorageRole::B,
        DeliveryReadKind::Head,
        &attempt,
        Some(&wrong_width),
    ))
    .expect_err("different root widths cannot be compared as coverage");
    assert_eq!(error, DeliveryPredicateError::HwmAlgorithmMismatch);
}

// Feature: m4-server-core, Property AT-C08: empty candidate promise is not a promise
#[test]
fn negative_empty_promise_bytes_are_invalid_input() {
    let error = DeliveryAttempt::stored(key(9), hwm(2, 7), Vec::new())
        .expect_err("empty response cannot be a stored promise");
    assert_eq!(
        error,
        DeliveryPredicateError::InvalidAttempt("promiseBytes")
    );
}

// Feature: m4-server-core, Property AT-08: cursor extraction preserves exact head pins
#[test]
fn positive_cursor_from_publication_head_preserves_exact_finality_facts() {
    let head = PublicationHead {
        tree_size: 2,
        tree_root: vec![4; PUBLICATION_DIGEST_BYTES],
        frontier: vec![vec![4; PUBLICATION_DIGEST_BYTES]],
        anchor_position: 0,
        anchor_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![1; 48],
        },
        dependent_position: 1,
        dependent_payload_id: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![2; 48],
        },
        identity_size: 10,
        identity_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![3; 48],
        },
        cut_size: 2,
        cut_root: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![7; 48],
        },
        heartbeat_serial: 5,
        checkpoint_ms: 6,
        covered_through_ms: 7,
    };
    let extracted =
        VerifiedFinalityCursor::from_publication_head([9; 16], [10; 16], &head, [8; 32])
            .expect("valid head extracts cursor");
    assert_eq!(extracted.domain, [9; 16]);
    assert_eq!(extracted.repo_log, [10; 16]);
    assert_eq!(extracted.publication_size, 2);
    assert_eq!(extracted.publication_root, [4; 32]);
    assert_eq!(extracted.note_digest, [8; 32]);
    assert_eq!(extracted.cut_size, 2);
    assert_eq!(extracted.cut_root.digest, vec![7; 48]);
}
