use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::storage::{PublishMode, StorageFs};
use pqvcs_server_hosted::prepare::{PrepareError, PrepareScheduler};
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_ops::cas::{CasError, CasNonce};
use pqvcs_server_ops::quota::QuotaScope;
use pqvcs_server_ops::unpublished_work::{ObligationId, ObligationKind};
use pqvcs_server_sim::SimStorageFs;
use pqvcs_server_sim_test_support::prepare::{
    direct_charge, fixture, head_path, input, sha384, Sha384,
};

fn scheduler() -> PrepareScheduler<SimStorageFs, Sha384> {
    PrepareScheduler::new(SimStorageFs::new(), Sha384)
}

use pqvcs_server_sim_test_support::storage::zero_counts;

// Feature: m4-server-core, Property AT-C18: quota evidence cannot be substituted across scope
#[test]
fn quota_scope_substitution_refuses_before_storage() {
    let fixture = fixture();
    let mut request = input(&fixture, b"candidate", 201);
    request.scope = QuotaScope::new(
        [0xee; 16],
        fixture.scope.org(),
        fixture.scope.account(),
        fixture.scope.region().to_vec(),
    )
    .expect("valid replacement scope");
    let mut scheduler = scheduler();
    assert_eq!(
        scheduler.prepare(&request),
        Err(PrepareError::QuotaEvidenceMismatch("scope"))
    );
    assert!(zero_counts(scheduler.cas().storage()));
}

// Feature: m4-server-core, Property AT-C18: substituted account/tenant quota generation evidence refuses before storage
#[test]
fn quota_generation_substitution_refuses_before_storage() {
    let fixture = fixture();
    let mut request = input(&fixture, b"candidate", 211);
    request.prestate.quota_generations.account = 2;
    let mut scheduler = scheduler();
    assert_eq!(
        scheduler.prepare(&request),
        Err(PrepareError::QuotaEvidenceMismatch("generations"))
    );
    assert!(zero_counts(scheduler.cas().storage()));
}

// Feature: m4-server-core, Property AT-C18: unpublished-work reservation identity, kind, scope, and charge are input-bound
#[test]
fn usage_evidence_substitutions_refuse_before_storage() {
    let fixture = fixture();

    let mut wrong_id = input(&fixture, b"candidate", 202);
    wrong_id.usage_reservation.id = ObligationId::from_u64(999);
    let mut id_scheduler = scheduler();
    assert_eq!(
        id_scheduler.prepare(&wrong_id),
        Err(PrepareError::UsageEvidenceMismatch("obligation"))
    );
    assert!(zero_counts(id_scheduler.cas().storage()));

    let mut wrong_kind = input(&fixture, b"candidate", 203);
    wrong_kind.usage_reservation.kind = ObligationKind::SafetyPowerReduction;
    let mut kind_scheduler = scheduler();
    assert_eq!(
        kind_scheduler.prepare(&wrong_kind),
        Err(PrepareError::UsageEvidenceMismatch("kind"))
    );
    assert!(zero_counts(kind_scheduler.cas().storage()));

    let mut wrong_scope = input(&fixture, b"candidate", 204);
    wrong_scope.usage_input.account = [0xee; 16];
    let mut scope_scheduler = scheduler();
    assert_eq!(
        scope_scheduler.prepare(&wrong_scope),
        Err(PrepareError::UsageEvidenceMismatch("scope"))
    );
    assert!(zero_counts(scope_scheduler.cas().storage()));

    let mut wrong_durable_scope = input(&fixture, b"candidate", 212);
    wrong_durable_scope.usage_reservation.domain = [0xee; 16];
    let mut durable_scheduler = scheduler();
    assert_eq!(
        durable_scheduler.prepare(&wrong_durable_scope),
        Err(PrepareError::UsageEvidenceMismatch("durableScope"))
    );
    assert!(zero_counts(durable_scheduler.cas().storage()));

    let mut wrong_charge = input(&fixture, b"candidate", 205);
    wrong_charge.usage_reservation.direct = direct_charge();
    wrong_charge.usage_reservation.direct.event_bytes = 91;
    let mut charge_scheduler = scheduler();
    assert_eq!(
        charge_scheduler.prepare(&wrong_charge),
        Err(PrepareError::UsageEvidenceMismatch("charge"))
    );
    assert!(zero_counts(charge_scheduler.cas().storage()));
}

// Feature: m4-server-core, Property AT-C18: dependent-lineage order is canonical and duplicates cannot be smuggled in
#[test]
fn dependent_lineage_ordering_substitution_refuses_before_storage() {
    let fixture = fixture();
    let mut request = input(&fixture, b"candidate", 206);
    request.dependent_lineages.reverse();
    let mut scheduler = scheduler();
    assert_eq!(
        scheduler.prepare(&request),
        Err(PrepareError::MalformedInput("dependentLineages"))
    );
    assert!(zero_counts(scheduler.cas().storage()));
}

/// TEST-ONLY collision hasher. It deliberately creates a digest collision so
/// the immutable-winner check is exercised deterministically; it is not a hash
/// implementation and must never be used outside this negative test.
#[derive(Debug, Clone, Copy)]
struct CollisionHasher;

impl ObjectHasher for CollisionHasher {
    fn digest(&self, _bytes: &[u8]) -> Digest48 {
        Digest48::from_array([0xcc; 48])
    }
}

// Feature: m4-server-core, Property AT-C18: an immutable candidate winner cannot be replaced by substituted bytes
#[test]
fn candidate_byte_substitution_at_same_digest_is_corrupt_and_original_survives() {
    let fixture = fixture();
    let mut scheduler = PrepareScheduler::new(SimStorageFs::new(), CollisionHasher);
    let first_input = input(&fixture, b"candidate-bytes-A", 207);
    let first = scheduler.prepare(&first_input).expect("first candidate");
    assert_eq!(
        scheduler
            .cas()
            .storage()
            .file_bytes(first.candidate().path()),
        Some(b"candidate-bytes-A".as_slice())
    );

    let mut substituted = input(&fixture, b"candidate-bytes-B", 208);
    substituted.nonce = CasNonce::from_u64(208);
    assert_eq!(
        scheduler.prepare(&substituted),
        Err(PrepareError::Cas(CasError::CorruptWinner))
    );
    assert_eq!(
        scheduler
            .cas()
            .storage()
            .file_bytes(first.candidate().path()),
        Some(b"candidate-bytes-A".as_slice())
    );
    assert_eq!(first.candidate().digest(), Digest48::from_array([0xcc; 48]));
}

// Feature: m4-server-core, Property AT-C18: exact retry returns the same immutable candidate without changing conditional generations
#[test]
fn exact_candidate_retry_converges_to_same_conditional_input_object() {
    let fixture = fixture();
    let mut scheduler = scheduler();
    let request = input(&fixture, b"retry-canonical-candidate", 209);
    let first = scheduler.prepare(&request).expect("first prepare");
    let retry = scheduler.prepare(&request).expect("exact retry prepare");
    assert_eq!(retry, first);
    assert_eq!(
        retry.candidate().digest(),
        sha384(b"retry-canonical-candidate")
    );
    assert_eq!(retry.conditional_inputs().quota().generation, 71);
    assert_eq!(retry.conditional_inputs().usage().generation, 72);
}

// Feature: m4-server-core, Property AT-C18: conditional input substitution cannot silently widen to unconditioned publication
#[test]
fn prepared_mode_is_never_unconditioned_and_wrong_fence_fails_exactly() {
    let fixture = fixture();
    let mut scheduler = scheduler();
    scheduler
        .cas_mut()
        .storage_mut()
        .create_exclusive(&head_path(), b"head")
        .expect("head object");
    let mut request = input(&fixture, b"candidate", 210);
    request.prestate.head_metadata.generation = 0;
    request.prestate.head_metadata.fence = pqvcs_server_foundation::storage::FenceToken::new(0);
    let prepared = scheduler.prepare(&request).expect("prepare");

    match prepared.conditional_inputs().head_publish_mode() {
        PublishMode::ReplaceExpected { generation, fence } => {
            assert_eq!(generation, 0);
            assert_eq!(fence, pqvcs_server_foundation::storage::FenceToken::new(0));
        }
        PublishMode::NoReplace => panic!("prepared head install must be compare-and-replace"),
    }

    let err = scheduler
        .cas_mut()
        .storage_mut()
        .publish(
            &head_path(),
            b"bad",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: pqvcs_server_foundation::storage::FenceToken::new(123),
            },
        )
        .expect_err("wrong fence refuses");
    assert_eq!(
        err,
        StorageFailure::FenceMismatch {
            expected: 123,
            actual: 0
        }
    );
    assert_eq!(
        scheduler.cas().storage().file_bytes(&head_path()),
        Some(b"head".as_slice())
    );
}
