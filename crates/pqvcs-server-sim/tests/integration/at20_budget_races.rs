use pqvcs_server_core::{
    ByteLimits, CasObjectMeasurement, GroupCharge, ProofIoCharge, QuotaError,
    QuotaGenerationDimension, QuotaLedger, QuotaLimits, QuotaScope, ReservationId,
    ReservationStatus, RetainedBytes, RetentionVerification, StoragePath,
};
use pqvcs_server_sim::SimFs;

use crate::common::fill_id as typed_id;
fn ledger_event_path(sequence: u64) -> StoragePath {
    StoragePath::parse(format!("quota/ledger/{sequence:016x}").as_bytes())
        .expect("valid ledger path")
}

fn scope(account: u8, org: u8) -> QuotaScope {
    QuotaScope::new([1u8; 16], [org; 16], [account; 16], b"eu-1".to_vec())
        .expect("valid quota scope")
}

fn byte_limits(cap: u64) -> ByteLimits {
    ByteLimits {
        max_encoded_work_bytes: cap,
        max_operations: cap,
        max_proof_decoded_bytes: cap,
        max_proof_expansions: cap,
        max_proof_expanded_bytes: cap,
        max_proof_signature_checks: cap,
        max_proof_path_checks: cap,
        max_proof_outbound_bytes: cap,
        max_active_reservations: cap,
        max_staged_bytes: cap,
        max_retained_bytes: cap,
        max_backup_bytes: cap,
        max_physical_bytes: cap,
    }
}

fn limits(cap: u64) -> QuotaLimits {
    let bytes = byte_limits(cap);
    QuotaLimits {
        per_request: bytes,
        domain: bytes,
        org: bytes,
        account: bytes,
        region: bytes,
    }
}

fn charge(work: u64, object_len: u64) -> GroupCharge {
    let object = typed_id(2);
    GroupCharge {
        encoded_work_bytes: work,
        operation_count: 1,
        proof_io: ProofIoCharge::default(),
        staged_peak_bytes: 100,
        closure_objects: vec![object.clone()],
        object_measurements: vec![CasObjectMeasurement {
            object: object.clone(),
            encoded_len: object_len,
        }],
        verified_retained: vec![RetentionVerification {
            object,
            verified_same_region: false,
            authorized_same_scope: false,
        }],
        retained: RetainedBytes {
            journal_frame_bytes: 16,
            backup_bytes: 8,
            ..RetainedBytes::default()
        },
    }
}

fn open_ledger() -> QuotaLedger<SimFs> {
    QuotaLedger::recover(SimFs::new(), limits(10_000_000))
        .expect("empty ledger opens")
        .0
}

fn reserve(
    ledger: &mut QuotaLedger<SimFs>,
    id: u64,
    scope: &QuotaScope,
) -> pqvcs_server_core::Reservation {
    ledger
        .reserve(
            ReservationId::from_u64(id),
            scope.clone(),
            id,
            charge(100, 200),
        )
        .expect("reservation admitted")
}

// Feature: m4-server-core, Property AT-20: distinct account and tenant generations survive restart exactly
#[test]
fn at20_positive_distinct_account_and_tenant_generations_survive_restart() {
    let scope_a = scope(0xa0, 0x6f);
    let scope_b = scope(0xb0, 0x6f);
    let mut ledger = open_ledger();
    let first_a = reserve(&mut ledger, 101, &scope_a);
    let second_a = reserve(&mut ledger, 102, &scope_a);
    let first_b = reserve(&mut ledger, 103, &scope_b);

    assert_eq!(first_a.account_generation(), 1);
    assert_eq!(first_a.tenant_generation(), 1);
    assert_eq!(second_a.account_generation(), 2);
    assert_eq!(second_a.tenant_generation(), 2);
    assert_eq!(first_b.account_generation(), 1);
    assert_eq!(first_b.tenant_generation(), 3);
    assert_eq!(ledger.scoped_generations(&scope_a).account, 2);
    assert_eq!(ledger.scoped_generations(&scope_a).tenant, 3);
    assert_eq!(ledger.scoped_generations(&scope_b).account, 1);
    assert_eq!(ledger.scoped_generations(&scope_b).tenant, 3);

    let mut fs = ledger.into_storage();
    fs.crash();
    let (recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("generation ledger recovers");
    assert_eq!(report.events_replayed, 3);
    assert_eq!(recovered.reservation(first_a.id()), Some(&first_a));
    assert_eq!(recovered.reservation(second_a.id()), Some(&second_a));
    assert_eq!(recovered.reservation(first_b.id()), Some(&first_b));
    assert_eq!(recovered.scoped_generations(&scope_a).account, 2);
    assert_eq!(recovered.scoped_generations(&scope_a).tenant, 3);
    assert_eq!(recovered.scoped_generations(&scope_b).account, 1);
}

// Feature: m4-server-core, Property AT-16: Sybil agent keys cannot escape the delegating account/tenant budget generation
#[test]
fn at16_positive_sybil_agent_keys_share_delegating_account_budget_generation() {
    let scope = scope(0xa1, 0x70);
    let mut ledger = open_ledger();
    for index in 0..32u64 {
        reserve(&mut ledger, 200 + index, &scope);
    }
    let generations = ledger.scoped_generations(&scope);
    assert_eq!(generations.account, 32);
    assert_eq!(generations.tenant, 32);
    let usage = ledger.scoped_usage(&scope).expect("usage reconstructs");
    assert_eq!(usage.account.active_reservations, 32);
    assert_eq!(usage.org.active_reservations, 32);
}

// Feature: m4-server-core, Property AT-17/AT-20: same-account race stales final CAS and failed candidate terminates exactly once
#[test]
fn at17_at20_mutant_same_account_race_stales_final_cas_and_failed_candidate_cannot_double_consume()
{
    let scope = scope(0xa2, 0x71);
    let mut ledger = open_ledger();
    let loser = reserve(&mut ledger, 301, &scope);
    reserve(&mut ledger, 302, &scope);

    let error = ledger
        .commit_at_final_cas(&loser, 43)
        .expect_err("same-account race must be rechecked at final CAS");
    assert_eq!(
        error,
        QuotaError::GenerationMismatch {
            dimension: QuotaGenerationDimension::Account,
            expected: 1,
            actual: 2,
        }
    );
    assert_eq!(ledger.status(loser.id()), Some(ReservationStatus::Active));
    assert!(!ledger
        .storage()
        .volatile_snapshot()
        .contains_key(&ledger_event_path(2)));

    let abort = ledger
        .abort_failed_candidate(&loser, 44)
        .expect("failed candidate aborts");
    assert!(!abort.already_aborted);
    let operations_before_retry = ledger.storage().operation_count();
    let retry = ledger
        .abort_failed_candidate(&loser, 44)
        .expect("exact failed-candidate abort retry");
    assert!(retry.already_aborted);
    assert_eq!(
        ledger.storage().operation_count(),
        operations_before_retry,
        "exact retry appends and consumes nothing twice"
    );
    assert_eq!(
        ledger.commit_at_final_cas(&loser, 44),
        Err(QuotaError::ReservationConflict(loser.id()))
    );
    let usage = ledger.scoped_usage(&scope).expect("post-abort usage");
    assert_eq!(usage.account.active_reservations, 1);
}

// Feature: m4-server-core, Property AT-20: another account in one tenant stales only the tenant generation
#[test]
fn at20_mutant_other_account_same_tenant_stales_tenant_not_account_generation() {
    let scope_a = scope(0xa3, 0x72);
    let scope_b = scope(0xb3, 0x72);
    let mut ledger = open_ledger();
    let first = reserve(&mut ledger, 401, &scope_a);
    reserve(&mut ledger, 402, &scope_b);

    assert_eq!(
        ledger.commit_at_final_cas(&first, 53),
        Err(QuotaError::GenerationMismatch {
            dimension: QuotaGenerationDimension::Tenant,
            expected: 1,
            actual: 2,
        })
    );
    assert_eq!(ledger.status(first.id()), Some(ReservationStatus::Active));
}

// Feature: m4-server-core, Property AT-20: unraced final CAS commit is durable once and exact retry is idempotent
#[test]
fn at20_positive_unraced_final_cas_commit_and_exact_retry_do_not_double_consume() {
    let scope = scope(0xa4, 0x73);
    let mut ledger = open_ledger();
    let winner = reserve(&mut ledger, 501, &scope);
    let commit = ledger
        .commit_at_final_cas(&winner, 62)
        .expect("unraced final CAS commit");
    assert!(!commit.already_committed);
    assert_eq!(ledger.scoped_generations(&scope).account, 2);
    assert_eq!(ledger.scoped_generations(&scope).tenant, 2);

    let operations_before_retry = ledger.storage().operation_count();
    let retry = ledger
        .commit_at_final_cas(&winner, 62)
        .expect("exact final commit retry");
    assert!(retry.already_committed);
    assert_eq!(ledger.storage().operation_count(), operations_before_retry);
    assert_eq!(ledger.scoped_generations(&scope).account, 2);

    let mut fs = ledger.into_storage();
    fs.crash();
    let (mut recovered, report) =
        QuotaLedger::recover(fs, limits(10_000_000)).expect("committed race ledger recovers");
    assert_eq!(report.events_replayed, 2);
    assert_eq!(recovered.reservation(winner.id()), Some(&winner));
    let recovered_retry = recovered
        .commit_at_final_cas(&winner, 62)
        .expect("exact retry after recovery");
    assert!(recovered_retry.already_committed);
    assert_eq!(recovered.scoped_generations(&scope).account, 2);
}
