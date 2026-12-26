use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::{FenceToken, PublishMode, StorageFs};
use pqvcs_server_hosted::prepare::{
    PreconditionDimension, PrepareError, PrepareScheduler, PRECONDITION_FAILED_HTTP_STATUS,
};
use pqvcs_server_sim::SimStorageFs;
use pqvcs_server_sim_test_support::prepare::{
    fixture, head_path, input, path, position, sha384, tuple, PrepareFixture, Sha384,
};

fn scheduler() -> PrepareScheduler<SimStorageFs, Sha384> {
    PrepareScheduler::new(SimStorageFs::new(), Sha384)
}

fn prepare_one() -> (
    PrepareScheduler<SimStorageFs, Sha384>,
    PrepareFixture,
    pqvcs_server_hosted::prepare::PreparedCandidate,
) {
    let mut scheduler = scheduler();
    scheduler
        .cas_mut()
        .storage_mut()
        .create_exclusive(&head_path(), b"head-v3")
        .expect("initial head object");
    // Replace once so the sampled metadata is nonzero and generation rotation is visible.
    scheduler
        .cas_mut()
        .storage_mut()
        .publish(
            &head_path(),
            b"head-v3-current",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(0),
            },
        )
        .expect("head object advances to generation one");
    let mut fixture = fixture();
    fixture.prestate.head_metadata.generation = 1;
    fixture.prestate.head_metadata.fence = FenceToken::new(1);
    let request = input(&fixture, b"canonical prepared candidate/v1", 91);
    let prepared = scheduler.prepare(&request).expect("prepare succeeds");
    (scheduler, fixture, prepared)
}

use pqvcs_server_sim_test_support::storage::zero_counts;

// Feature: m4-server-core, Property AT-08: prepare produces immutable candidate plus exact conditional inputs, not durable success
#[test]
fn positive_prepare_stores_immutable_candidate_and_complete_conditional_inputs() {
    let (scheduler, fixture, prepared) = prepare_one();
    let expected = b"canonical prepared candidate/v1";

    assert_eq!(prepared.candidate().digest(), sha384(expected));
    assert_eq!(prepared.candidate().len(), expected.len() as u64);
    assert!(!prepared.candidate().is_empty());
    assert!(!prepared.is_durable_success());
    assert_eq!(prepared.expected_head(), &fixture.prestate.head);

    let conditional = prepared.conditional_inputs();
    assert_eq!(conditional.expected_head(), &fixture.prestate.head);
    assert_eq!(conditional.old_hwm(), &fixture.prestate.hwm);
    assert_eq!(conditional.head_object(), fixture.prestate.head_metadata);
    assert_eq!(conditional.deny_generation(), 6);
    assert_eq!(conditional.policy_generation(), 7);
    assert_eq!(
        conditional.quota().reservation,
        fixture.quota_reservation.id()
    );
    assert_eq!(conditional.quota().generation, 71);
    assert_eq!(conditional.quota().generations.account, 1);
    assert_eq!(conditional.quota().generations.tenant, 1);
    assert_eq!(conditional.usage().obligation, fixture.usage_input.id);
    assert_eq!(conditional.usage().generation, 72);
    assert_eq!(conditional.usage().sequence, 7);
    assert_eq!(conditional.dependent_lineages(), fixture.dependent_lineages);
    assert_eq!(
        conditional.head_publish_mode(),
        PublishMode::ReplaceExpected {
            generation: 1,
            fence: FenceToken::new(1)
        }
    );
    assert_eq!(
        conditional.ordinary_install_fence().old_hwm,
        fixture.prestate.hwm
    );
    assert_eq!(
        conditional.validate_install_prestate(&fixture.prestate),
        Ok(())
    );

    let bytes = scheduler
        .cas()
        .storage()
        .file_bytes(prepared.candidate().path())
        .expect("immutable candidate object");
    assert_eq!(bytes, expected);
    assert!(scheduler
        .cas()
        .storage()
        .dir_was_synced(&prepared.candidate().path().parent()));
    assert!(
        scheduler
            .cas()
            .storage()
            .file_bytes(&path("prepare/success"))
            .is_none(),
        "prepare must not fabricate a durable-success marker"
    );
}

// Feature: m4-server-core, Property AT-08: exact stale If-Match head is HTTP 412 before mutation
#[test]
fn stale_exact_if_match_expected_head_is_412_before_any_storage_dispatch() {
    for mutate_index in [true, false] {
        let fixture = fixture();
        let mut request = input(&fixture, b"candidate", 92);
        request.if_match.expected_head = if mutate_index {
            position(2, 0x41)
        } else {
            position(3, 0x99)
        };
        let mut scheduler = scheduler();
        let error = scheduler.prepare(&request).expect_err("stale head refuses");
        assert_eq!(
            error,
            PrepareError::PreconditionFailed(PreconditionDimension::ExpectedHead)
        );
        assert_eq!(error.http_status(), Some(PRECONDITION_FAILED_HTTP_STATUS));
        assert_eq!(PRECONDITION_FAILED_HTTP_STATUS, 412);
        assert!(
            zero_counts(scheduler.cas().storage()),
            "stale If-Match must not stage, publish, read, or sync"
        );
    }
}

// Feature: m4-server-core, Property AT-08: deny/policy generation preconditions are exact
#[test]
fn stale_deny_or_policy_generation_is_exact_412_before_storage() {
    for stale_deny in [true, false] {
        let fixture = fixture();
        let mut request = input(&fixture, b"candidate", 93);
        if stale_deny {
            request.if_match.deny_generation = 5;
        } else {
            request.if_match.policy_generation = 8;
        }
        let dimension = if stale_deny {
            PreconditionDimension::DenyGeneration
        } else {
            PreconditionDimension::PolicyGeneration
        };
        let mut scheduler = scheduler();
        assert_eq!(
            scheduler.prepare(&request),
            Err(PrepareError::PreconditionFailed(dimension))
        );
        assert!(zero_counts(scheduler.cas().storage()));
    }
}

// Feature: m4-server-core, Property AT-08: scheduler prepares only on the actual prior head
#[test]
fn replayed_base_other_than_actual_prior_head_refuses_before_storage() {
    let fixture = fixture();
    let mut request = input(&fixture, b"candidate", 94);
    request.replayed_base = position(2, 0x41);
    let mut scheduler = scheduler();
    assert_eq!(
        scheduler.prepare(&request),
        Err(PrepareError::NotOnActualHead)
    );
    assert!(zero_counts(scheduler.cas().storage()));
}

// Feature: m4-server-core, Property AT-08: ignoring the expected head cannot survive the conditional CAS input
#[test]
fn advanced_head_makes_prepared_conditional_publish_fail_without_replacing_bytes() {
    let (mut scheduler, fixture, prepared) = prepare_one();
    let winner = scheduler
        .cas_mut()
        .storage_mut()
        .publish(
            &head_path(),
            b"head-v4-other-writer",
            prepared.conditional_inputs().head_publish_mode(),
        )
        .expect("first exact conditional replacement wins");
    assert_eq!(winner.generation, 2);

    let before = scheduler
        .cas()
        .storage()
        .file_bytes(&head_path())
        .expect("winner bytes")
        .to_vec();
    assert_eq!(before, b"head-v4-other-writer");
    let err = scheduler
        .cas_mut()
        .storage_mut()
        .publish(
            &head_path(),
            b"stale-prepared-overwrite",
            prepared.conditional_inputs().head_publish_mode(),
        )
        .expect_err("stale generation/fence pair must fail");
    assert_eq!(
        err,
        StorageFailure::GenerationMismatch {
            expected: 1,
            actual: 2
        }
    );
    assert_eq!(
        scheduler.cas().storage().file_bytes(&head_path()),
        Some(before.as_slice())
    );

    let mut stale_prestate = fixture.prestate.clone();
    stale_prestate.head_metadata.generation = 2;
    stale_prestate.head_metadata.fence = FenceToken::new(2);
    assert_eq!(
        prepared
            .conditional_inputs()
            .validate_install_prestate(&stale_prestate),
        Err(PrepareError::PreconditionFailed(
            PreconditionDimension::HeadObject
        ))
    );
}

// Feature: m4-server-core, Property AT-08: semantic head/HWM mutations are exact install precondition failures
#[test]
fn install_revalidation_names_mutated_head_hwm_deny_or_policy_dimension() {
    let (_, fixture, prepared) = prepare_one();
    let cases = [
        (0u8, PreconditionDimension::ExpectedHead),
        (1, PreconditionDimension::Hwm),
        (2, PreconditionDimension::DenyGeneration),
        (3, PreconditionDimension::PolicyGeneration),
        (4, PreconditionDimension::AccountQuotaGeneration),
        (5, PreconditionDimension::TenantQuotaGeneration),
    ];
    for (case, dimension) in cases {
        let mut current = fixture.prestate.clone();
        match case {
            0 => current.head = position(4, 0x41),
            1 => current.hwm = tuple(5, 1_024, 0x42),
            2 => current.deny_generation = 7,
            3 => current.policy_generation = 8,
            4 => current.quota_generations.account = 2,
            5 => current.quota_generations.tenant = 2,
            _ => unreachable!(),
        }
        assert_eq!(
            prepared
                .conditional_inputs()
                .validate_install_prestate(&current),
            Err(PrepareError::PreconditionFailed(dimension))
        );
    }
}
