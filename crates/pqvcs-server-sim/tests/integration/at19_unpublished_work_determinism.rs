use std::collections::BTreeMap;

use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, HorizonStatus, ObligationId, ObligationInput, ObligationKind,
    ResolutionOutcome, UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge,
};
use pqvcs_server_sim::{SimFs, SimFsFileState};

use pqvcs_server_sim_test_support::charge;
fn input(id: u64, kind: ObligationKind, direct: WorkCharge) -> ObligationInput {
    ObligationInput {
        id: ObligationId::from_u64(id),
        domain: [1u8; 16],
        account: [2u8; 16],
        generation: id,
        kind,
        direct,
        headroom: HeadroomCharge::ZERO,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ScriptOutput {
    events: Vec<(u64, Vec<u8>)>,
    active: Vec<ObligationId>,
    committed: Vec<ObligationId>,
    aborted: Vec<ObligationId>,
    earliest_unpaid: Option<ObligationId>,
    latch_present: bool,
    status: HorizonStatus,
    volatile_fs: BTreeMap<StoragePath, SimFsFileState>,
    durable_fs: BTreeMap<StoragePath, SimFsFileState>,
}

/// One fixed deterministic script over the reserve ledger: preallocate and
/// commit the latch, reserve ordinary work with headroom, reserve idle and
/// monitor growth, commit in recovery order, then crash and recover.
fn run_script() -> ScriptOutput {
    let (mut ledger, _) = UnpublishedWorkLedger::recover(
        SimFs::new(),
        UnpublishedWorkLimits::finite_domain(),
        BTreeMap::new(),
    )
    .expect("empty ledger opens");

    let latch = input(1, ObligationKind::ClosedLatch, charge(1, 64, 0, 0, 128));
    let latch_id = ledger.reserve(latch).expect("latch preallocates").id;
    ledger
        .commit(latch_id, 100, HeadroomCharge::ZERO)
        .expect("latch commits");

    let mut headroom = HeadroomCharge::ZERO;
    headroom.safety = charge(1, 20, 0, 0, 40);
    let mut group = input(2, ObligationKind::OrdinaryGroup, charge(2, 90, 30, 10, 200));
    group.headroom = headroom;
    let group_id = ledger.reserve(group).expect("ordinary group admitted").id;

    let idle = input(
        3,
        ObligationKind::IdlePublicationPair,
        charge(0, 0, 0, 0, 60),
    );
    ledger.reserve(idle).expect("idle pair admitted");
    let monitor = input(4, ObligationKind::MonitorTicket, charge(0, 32, 0, 0, 48));
    let monitor_id = ledger.reserve(monitor).expect("monitor ticket admitted").id;

    let mut consumed = HeadroomCharge::ZERO;
    consumed.safety = charge(1, 20, 0, 0, 40);
    ledger
        .reconcile_recovery(group_id, 101, consumed, ResolutionOutcome::Committed)
        .expect("earliest unpaid obligation reconciles first");
    ledger
        .reconcile_recovery(
            ObligationId::from_u64(3),
            102,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Committed,
        )
        .expect("idle pair reconciles next");
    ledger
        .reconcile_recovery(
            monitor_id,
            103,
            HeadroomCharge::ZERO,
            ResolutionOutcome::Aborted,
        )
        .expect("monitor ticket reconciles last");

    let mut fs = ledger.into_storage();
    fs.crash();
    let (recovered, report) =
        UnpublishedWorkLedger::recover(fs, UnpublishedWorkLimits::finite_domain(), BTreeMap::new())
            .expect("ledger recovers after crash");
    let status = recovered
        .horizon_status([1u8; 16])
        .expect("status computes");
    let mut events = Vec::new();
    for sequence in 0..report.events_replayed {
        let text = format!("unpublished/ledger/{sequence:016x}");
        let path = StoragePath::parse(text.as_bytes()).expect("valid event path");
        let bytes = recovered
            .storage()
            .volatile_bytes(&path)
            .expect("replayed event exists")
            .to_vec();
        events.push((sequence, bytes));
    }
    ScriptOutput {
        events,
        active: report.active_obligations.clone(),
        committed: report.committed_obligations.clone(),
        aborted: report.aborted_obligations.clone(),
        earliest_unpaid: report.earliest_unpaid,
        latch_present: report.latch_present,
        status,
        volatile_fs: recovered.storage().volatile_snapshot(),
        durable_fs: recovered.storage().durable_snapshot(),
    }
}

#[test]
fn at19_positive_identical_scripts_replay_byte_identical_ledger_state() {
    let first = run_script();
    let second = run_script();
    assert_eq!(first, second);
    assert_eq!(first.events.len(), 8);
    assert!(first.latch_present);
    assert_eq!(first.earliest_unpaid, None);
    assert!(first.active.is_empty());
    assert!(!first.durable_fs.is_empty());
}

#[test]
fn at19_mutant_injected_storage_fault_is_deterministic_and_leaves_no_partial_reserve() {
    use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
    use pqvcs_server_sim::SimStorageOperation;

    let outcomes: Vec<_> = (0..2)
        .map(|_| {
            let (mut ledger, _) = UnpublishedWorkLedger::recover(
                SimFs::new(),
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
            )
            .expect("empty ledger opens");
            let latch = input(1, ObligationKind::ClosedLatch, charge(1, 64, 0, 0, 128));
            let latch_id = ledger.reserve(latch).expect("latch preallocates").id;
            ledger
                .commit(latch_id, 100, HeadroomCharge::ZERO)
                .expect("latch commits");

            let mut fs = ledger.into_storage();
            fs.inject_failure(
                SimStorageOperation::CreateExclusive,
                StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable)),
            );
            let (mut faulted, _) = UnpublishedWorkLedger::recover(
                fs,
                UnpublishedWorkLimits::finite_domain(),
                BTreeMap::new(),
            )
            .expect("ledger recovers with fault installed");
            let work = input(2, ObligationKind::OrdinaryGroup, charge(1, 10, 0, 0, 10));
            let refusal = faulted.reserve(work).err().map(|error| error.code());
            let files_after_refusal = faulted.storage().volatile_snapshot();
            let gate = faulted
                .check_signing_gate(ObligationId::from_u64(2))
                .err()
                .map(|error| error.code());
            (refusal, files_after_refusal, gate)
        })
        .collect();
    assert_eq!(outcomes[0], outcomes[1], "fault outcomes are deterministic");
    let (refusal, files, gate) = &outcomes[0];
    assert_eq!(*refusal, Some("ERR_STORAGE"));
    assert_eq!(*gate, Some("ERR_UNPUBLISHED_UNKNOWN_OBLIGATION"));
    assert_eq!(
        files
            .keys()
            .filter(|p| p.as_bytes().starts_with(b"unpublished/ledger/"))
            .count(),
        2,
        "the faulted reserve appended no partial event"
    );
}
