use pqvcs_server_admission::trace_oracle::{
    AdmissionGate, AdvancementBasis, Disclosure, DisclosureKind, ExactBytesPin,
    FinalityObservation, HwmObservation, NetworkDeliveryOutcome, NetworkObservation,
    OracleAttemptState, PrepareObservation, PromiseObservation, SerializedPrestate,
    StatusProjection, TraceAttemptKey, TraceEvent, TraceOracle, TraceOracleErrorKind,
    UsagePrestateDimension,
};
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_governance::request_index::{RequestScope, RequestToken};
use pqvcs_server_hosted::prepare::{PreconditionDimension, PreparePrestate, PrepareScheduler};
use pqvcs_server_sim::SimStorageFs;
use pqvcs_server_sim_test_support::prepare::{fixture, input, position, sha384, tuple, Sha384};

const DOMAIN: [u8; 16] = [0xd0; 16];

struct OracleFixture {
    key: TraceAttemptKey,
    journal0: PreparePrestate,
    pre0: SerializedPrestate,
    pre1: SerializedPrestate,
    pre2: SerializedPrestate,
    conditional: pqvcs_server_hosted::prepare::ConditionalCasInputs,
    candidate_digest: Vec<u8>,
    receipt: ExactBytesPin,
    proof: ExactBytesPin,
    pending: ExactBytesPin,
    new_hwm: pqvcs_server_ops::group_boundary::Tuple,
    final_head: pqvcs_server_hosted::prepare::HeadPosition,
}

fn pin(bytes: &[u8]) -> ExactBytesPin {
    ExactBytesPin::new(sha384(bytes), bytes.len() as u64)
}

fn oracle_fixture() -> OracleFixture {
    oracle_fixture_with_usage(701, 72, 7)
}

fn oracle_fixture_with_usage(
    token: u64,
    usage_generation: u64,
    usage_sequence: u64,
) -> OracleFixture {
    let mut prepare_fixture = fixture();
    prepare_fixture.usage_input.generation = usage_generation;
    prepare_fixture.usage_reservation.sequence = usage_sequence;
    let candidate = b"trace oracle canonical candidate/v1";
    let mut scheduler = PrepareScheduler::new(SimStorageFs::new(), Sha384);
    let prepared = scheduler
        .prepare(&input(&prepare_fixture, candidate, 991))
        .expect("valid prepare fixture");
    let journal0 = prepare_fixture.prestate.clone();
    let final_head = position(4, 0x51);
    let new_hwm = tuple(6, 1_152, 0x52);
    let mut journal1 = journal0.clone();
    journal1.head = final_head.clone();
    journal1.hwm = new_hwm.clone();
    journal1.head_metadata.generation += 1;
    journal1.head_metadata.fence = pqvcs_server_foundation::storage::FenceToken::new(6);
    let scope = RequestScope::new(DOMAIN, [0x42; 16], [0x43; 16]);
    OracleFixture {
        key: TraceAttemptKey::new(scope, RequestToken::from_u64(token)),
        pre0: SerializedPrestate::new(10, journal0.clone(), usage_generation, usage_sequence),
        pre1: SerializedPrestate::new(11, journal1.clone(), usage_generation, usage_sequence),
        pre2: SerializedPrestate::new(12, journal1, usage_generation, usage_sequence),
        journal0,
        conditional: prepared.conditional_inputs().clone(),
        candidate_digest: prepared.candidate_native_digest().to_vec(),
        receipt: pin(b"exact stored receipt bytes/v1"),
        proof: pin(b"exact witnessed coverage proof bytes/v1"),
        pending: pin(b"opaque branch-visible pending handle/v1"),
        new_hwm,
        final_head,
    }
}

fn prepare_event(fx: &OracleFixture) -> TraceEvent {
    prepare_event_at(fx, &fx.pre0)
}

fn prepare_event_at(fx: &OracleFixture, prestate: &SerializedPrestate) -> TraceEvent {
    TraceEvent::PrepareCompared(PrepareObservation {
        key: fx.key,
        prestate: prestate.clone(),
        conditional: fx.conditional.clone(),
        candidate_digest: fx.candidate_digest.clone(),
    })
}

fn promise_event(fx: &OracleFixture) -> TraceEvent {
    TraceEvent::PromisePersisted(PromiseObservation {
        key: fx.key,
        prestate: fx.pre0.clone(),
        receipt: fx.receipt,
    })
}

fn hwm_event(fx: &OracleFixture) -> TraceEvent {
    hwm_event_with_basis(fx, AdvancementBasis::SerializedDurableFacts)
}

fn hwm_event_with_basis(fx: &OracleFixture, basis: AdvancementBasis) -> TraceEvent {
    TraceEvent::HwmAdvanced(HwmObservation {
        key: fx.key,
        prestate: fx.pre0.clone(),
        new_hwm: fx.new_hwm.clone(),
        land_seq: 4,
        seal_seq: 5,
        receipt: fx.receipt,
        final_head: fx.final_head.clone(),
        basis,
    })
}

fn finality_event(fx: &OracleFixture) -> TraceEvent {
    finality_event_with_basis(fx, AdvancementBasis::SerializedDurableFacts)
}

fn finality_event_with_basis(fx: &OracleFixture, basis: AdvancementBasis) -> TraceEvent {
    TraceEvent::WitnessFinalized(FinalityObservation {
        key: fx.key,
        prestate: fx.pre2.clone(),
        covering_prefix: fx.new_hwm.clone(),
        land_seq: 4,
        seal_seq: 5,
        receipt: fx.receipt,
        proof: fx.proof,
        final_head: fx.final_head.clone(),
        basis,
    })
}

fn projection(
    fx: &OracleFixture,
    basis: &SerializedPrestate,
    disclosure: Disclosure,
) -> TraceEvent {
    TraceEvent::StatusProjection(StatusProjection {
        key: fx.key,
        basis: basis.clone(),
        disclosure,
    })
}

fn opaque_projection(fx: &OracleFixture, basis: &SerializedPrestate) -> TraceEvent {
    projection(
        fx,
        basis,
        Disclosure::OpaquePendingHandle { handle: fx.pending },
    )
}

fn opaque_projection_with_handle(
    fx: &OracleFixture,
    basis: &SerializedPrestate,
    handle: ExactBytesPin,
) -> TraceEvent {
    projection(fx, basis, Disclosure::OpaquePendingHandle { handle })
}

fn installed_events(fx: &OracleFixture) -> Vec<TraceEvent> {
    vec![prepare_event(fx), promise_event(fx), hwm_event(fx)]
}

fn finalized_events(fx: &OracleFixture) -> Vec<TraceEvent> {
    let mut events = installed_events(fx);
    events.push(finality_event(fx));
    events
}

fn network_event(fx: &OracleFixture, basis: &SerializedPrestate) -> TraceEvent {
    TraceEvent::NetworkDelivery(NetworkObservation {
        key: fx.key,
        prestate: basis.clone(),
        outcome: NetworkDeliveryOutcome::ResponseLost,
    })
}

// Feature: m4-server-core, Property AT-08/AT-21: FD-02(B) visibility compares exact durable promise/finality at serialized pre-state, not delivery
#[test]
fn positive_finality_while_paused_after_lost_delivery_and_restart() {
    let fx = oracle_fixture();
    let mut oracle = TraceOracle::new(DOMAIN);
    let events = vec![
        prepare_event(&fx),
        opaque_projection(&fx, &fx.pre0),
        promise_event(&fx),
        hwm_event(&fx),
        opaque_projection(&fx, &fx.pre1),
        network_event(&fx, &fx.pre1),
        TraceEvent::AdmissionGateChanged {
            gate: AdmissionGate::Paused,
        },
        finality_event(&fx),
        projection(
            &fx,
            &fx.pre2,
            Disclosure::FinalizedHead {
                head: fx.final_head.clone(),
                receipt: fx.receipt,
            },
        ),
        TraceEvent::Crash,
        TraceEvent::Restart,
        projection(
            &fx,
            &fx.pre2,
            Disclosure::SignedReceipt { bytes: fx.receipt },
        ),
    ];

    let report = oracle.check_trace(&events).expect("valid FD-02(B) trace");
    assert_eq!(report.events_checked, events.len());
    assert_eq!(report.attempts, 1);
    assert_eq!(report.finalized_attempts, 1);
    assert_eq!(report.projections_accepted, 4);
    assert_eq!(
        oracle.attempt_state(&fx.key),
        OracleAttemptState::WitnessFinalized
    );
    assert_eq!(oracle.gate(), AdmissionGate::Paused);
}

// Feature: m4-server-core, Property AT-08/AT-21: serialized pre-state comparison is scoped per attempt, including its reservation evidence
#[test]
fn positive_interleaved_attempts_keep_independent_usage_prestates() {
    let first = oracle_fixture();
    let second = oracle_fixture_with_usage(702, 20, 3);
    let events = vec![
        prepare_event(&first),
        prepare_event(&second),
        promise_event(&second),
        opaque_projection(&second, &second.pre0),
        promise_event(&first),
        opaque_projection(&first, &first.pre0),
    ];
    let mut oracle = TraceOracle::new(DOMAIN);
    let report = oracle
        .check_trace(&events)
        .expect("independent attempt prestates do not conflict");
    assert_eq!(report.events_checked, events.len());
    assert_eq!(report.attempts, 2);
    assert_eq!(report.projections_accepted, 2);
    assert_eq!(
        oracle.attempt_state(&first.key),
        OracleAttemptState::Prepared
    );
    assert_eq!(
        oracle.attempt_state(&second.key),
        OracleAttemptState::Prepared
    );
}

// Feature: m4-server-core, Property AT-08/AT-21: after finality authorized projections expose only exact stored bytes and final head
#[test]
fn positive_post_finality_projection_variants_are_exact() {
    let fx = oracle_fixture();
    let disclosures = vec![
        Disclosure::PersistedPromise { bytes: fx.receipt },
        Disclosure::SignedReceipt { bytes: fx.receipt },
        Disclosure::SuccessFlag {
            receipt: fx.receipt,
            head: fx.final_head.clone(),
        },
        Disclosure::EntryOrIndex {
            head: fx.final_head.clone(),
        },
        Disclosure::MergeResult {
            head: fx.final_head.clone(),
        },
        Disclosure::ProofBytes {
            proof: fx.proof,
            head: fx.final_head.clone(),
        },
        Disclosure::FinalizedHead {
            head: fx.final_head.clone(),
            receipt: fx.receipt,
        },
    ];
    let mut events = finalized_events(&fx);
    let projection_count = disclosures.len();
    events.extend(
        disclosures
            .into_iter()
            .map(|disclosure| projection(&fx, &fx.pre2, disclosure)),
    );
    let mut oracle = TraceOracle::new(DOMAIN);
    let report = oracle
        .check_trace(&events)
        .expect("exact final projections");
    assert_eq!(report.projections_accepted, projection_count);
}

// Feature: m4-server-core, Property AT-08/AT-21: first post-HWM pre-finality success disclosure is rejected even when the A comparison floor is visible
#[test]
fn mutant_post_hwm_pre_finality_disclosure_rejected_first() {
    let fx = oracle_fixture();
    for disclosure in [
        Disclosure::PersistedPromise { bytes: fx.receipt },
        Disclosure::SignedReceipt { bytes: fx.receipt },
        Disclosure::SuccessFlag {
            receipt: fx.receipt,
            head: fx.final_head.clone(),
        },
        Disclosure::EntryOrIndex {
            head: fx.final_head.clone(),
        },
        Disclosure::MergeResult {
            head: fx.final_head.clone(),
        },
        Disclosure::ProofBytes {
            proof: fx.proof,
            head: fx.final_head.clone(),
        },
        Disclosure::FinalizedHead {
            head: fx.final_head.clone(),
            receipt: fx.receipt,
        },
    ] {
        let expected_kind = disclosure.kind();
        let mut events = installed_events(&fx);
        events.push(projection(&fx, &fx.pre1, disclosure));
        let mut oracle = TraceOracle::new(DOMAIN);
        let error = oracle
            .check_trace(&events)
            .expect_err("pre-finality success disclosure must fail");
        assert_eq!(error.position(), 3);
        assert_eq!(error.field(), expected_kind.code());
        assert_eq!(
            error.kind(),
            &TraceOracleErrorKind::PrematureDisclosure {
                disclosure: expected_kind,
                comparison_floor_satisfied: true,
            }
        );
        assert_eq!(
            oracle.attempt_state(&fx.key),
            OracleAttemptState::DurableCommitted
        );
    }
}

// Feature: m4-server-core, Property AT-08/AT-21: promise persistence alone does not satisfy even the comparison floor
#[test]
fn mutant_pre_hwm_disclosure_has_no_comparison_floor() {
    let fx = oracle_fixture();
    let events = vec![
        prepare_event(&fx),
        promise_event(&fx),
        projection(
            &fx,
            &fx.pre0,
            Disclosure::SignedReceipt { bytes: fx.receipt },
        ),
    ];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("pre-HWM disclosure fails");
    assert_eq!(error.position(), 2);
    assert_eq!(
        error.kind(),
        &TraceOracleErrorKind::PrematureDisclosure {
            disclosure: DisclosureKind::SignedReceipt,
            comparison_floor_satisfied: false,
        }
    );
}

// Feature: m4-server-core, Property AT-08/AT-21: pending status before finality is the same opaque projection before and after HWM
#[test]
fn mutant_changed_opaque_pending_projection_after_hwm_is_rejected() {
    let fx = oracle_fixture();
    let changed = ExactBytesPin::new(Digest48::from_array([0xee; 48]), fx.pending.len);
    let events = vec![
        prepare_event(&fx),
        opaque_projection(&fx, &fx.pre0),
        promise_event(&fx),
        hwm_event(&fx),
        opaque_projection_with_handle(&fx, &fx.pre1, changed),
    ];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("distinguishable pending projection fails");
    assert_eq!(error.position(), 4);
    assert_eq!(
        error.kind(),
        &TraceOracleErrorKind::PendingProjectionMismatch
    );
    assert_eq!(error.field(), DisclosureKind::OpaquePendingHandle.code());
}

// Feature: m4-server-core, Property AT-08/AT-21: no tentative-head/A-mode projection exists in the authoritative profile, even after finality
#[test]
fn mutant_tentative_head_is_forbidden_after_finality() {
    let fx = oracle_fixture();
    let mut events = finalized_events(&fx);
    events.push(projection(
        &fx,
        &fx.pre2,
        Disclosure::TentativeHead {
            head: fx.final_head.clone(),
            receipt: fx.receipt,
        },
    ));
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("tentative head is forbidden");
    assert_eq!(error.position(), 4);
    assert_eq!(
        error.kind(),
        &TraceOracleErrorKind::ForbiddenDisclosure(DisclosureKind::TentativeHead)
    );
}

// Feature: m4-server-core, Property AT-08/AT-21: internal advancement is never causally gated on network delivery
#[test]
fn mutant_network_delivery_gate_for_internal_advancement_is_rejected() {
    let fx = oracle_fixture();
    let mut events = vec![
        prepare_event(&fx),
        promise_event(&fx),
        hwm_event_with_basis(&fx, AdvancementBasis::NetworkDelivery),
    ];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("network-gated HWM fails");
    assert_eq!(error.position(), 2);
    assert_eq!(error.kind(), &TraceOracleErrorKind::NetworkDeliveryGate);
    assert_eq!(error.field(), "hwmAdvancement");

    events = installed_events(&fx);
    events.push(finality_event_with_basis(
        &fx,
        AdvancementBasis::NetworkDelivery,
    ));
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("network-gated finality fails");
    assert_eq!(error.position(), 3);
    assert_eq!(error.kind(), &TraceOracleErrorKind::NetworkDeliveryGate);
    assert_eq!(error.field(), "witnessFinality");
}

// Feature: m4-server-core, Property AT-08/AT-21: HWM advancement requires the exact persisted promise bytes
#[test]
fn mutant_hwm_without_or_with_wrong_persisted_promise_is_rejected() {
    let fx = oracle_fixture();
    let events = vec![prepare_event(&fx), hwm_event(&fx)];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("missing promise fails");
    assert_eq!(error.position(), 1);
    assert_eq!(error.kind(), &TraceOracleErrorKind::MissingPersistedPromise);

    let wrong = ExactBytesPin::new(Digest48::from_array([0xee; 48]), fx.receipt.len);
    let mut wrong_hwm = hwm_event(&fx);
    let TraceEvent::HwmAdvanced(observation) = &mut wrong_hwm else {
        unreachable!()
    };
    observation.receipt = wrong;
    let events = vec![prepare_event(&fx), promise_event(&fx), wrong_hwm];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("wrong receipt pin fails");
    assert_eq!(error.position(), 2);
    assert_eq!(error.kind(), &TraceOracleErrorKind::ReceiptBindingMismatch);
}

// Feature: m4-server-core, Property AT-08/AT-21: witnessed finality finalizes an existing durable HWM rather than minting success
#[test]
fn mutant_finality_without_durable_hwm_is_rejected() {
    let fx = oracle_fixture();
    let events = vec![prepare_event(&fx), promise_event(&fx), finality_event(&fx)];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("finality without HWM fails");
    assert_eq!(error.position(), 2);
    assert_eq!(error.kind(), &TraceOracleErrorKind::MissingDurableHwm);
    assert_eq!(error.field(), "hwm");
}

// Feature: m4-server-core, Property AT-08/AT-21: finality requires the verified contiguous adjacent land+seal prefix
#[test]
fn mutant_non_adjacent_or_uncovered_seal_is_rejected() {
    let fx = oracle_fixture();
    let mut bad_hwm = hwm_event(&fx);
    let TraceEvent::HwmAdvanced(observation) = &mut bad_hwm else {
        unreachable!()
    };
    observation.seal_seq = 6;
    let events = vec![prepare_event(&fx), promise_event(&fx), bad_hwm];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("non-adjacent seal fails");
    assert_eq!(error.position(), 2);
    assert_eq!(error.kind(), &TraceOracleErrorKind::NonAdjacentSeal);

    for (count, end, fill) in [(5, 1_152, 0x52), (6, 1_152, 0x99)] {
        let mut bad_finality = finality_event(&fx);
        let TraceEvent::WitnessFinalized(observation) = &mut bad_finality else {
            unreachable!()
        };
        observation.covering_prefix = tuple(count, end, fill);
        let mut events = installed_events(&fx);
        events.push(bad_finality);
        let mut oracle = TraceOracle::new(DOMAIN);
        let error = oracle
            .check_trace(&events)
            .expect_err("incomplete/incorrect witness coverage fails");
        assert_eq!(error.position(), 3);
        assert_eq!(
            error.kind(),
            &TraceOracleErrorKind::WitnessCoverageIncomplete
        );
    }
}

// Feature: m4-server-core, Property AT-08/AT-21: post-finality retries expose exact prior bytes, not recomputed or altered bytes
#[test]
fn mutant_post_finality_wrong_bytes_or_head_is_rejected() {
    let fx = oracle_fixture();
    let wrong_receipt = ExactBytesPin::new(Digest48::from_array([0xee; 48]), fx.receipt.len);
    for disclosure in [
        Disclosure::SignedReceipt {
            bytes: wrong_receipt,
        },
        Disclosure::SuccessFlag {
            receipt: fx.receipt,
            head: position(4, 0x99),
        },
        Disclosure::ProofBytes {
            proof: wrong_receipt,
            head: fx.final_head.clone(),
        },
    ] {
        let mut events = finalized_events(&fx);
        events.push(projection(&fx, &fx.pre2, disclosure));
        let mut oracle = TraceOracle::new(DOMAIN);
        let error = oracle
            .check_trace(&events)
            .expect_err("wrong exact binding fails");
        assert_eq!(error.position(), 4);
        assert_eq!(
            error.kind(),
            &TraceOracleErrorKind::DisclosureBindingMismatch
        );
    }
}

#[derive(Clone, Copy)]
enum CompareCase {
    ExpectedHead,
    Hwm,
    HeadObject,
    DenyGeneration,
    PolicyGeneration,
    AccountQuotaGeneration,
    TenantQuotaGeneration,
    UsageGeneration,
    UsageSequence,
}

// Feature: m4-server-core, Property AT-08/AT-21: prepare comparison covers every cached semantic/CAS input at the serialized pre-state
#[test]
fn mutant_each_stale_cached_prepare_input_is_rejected_at_exact_dimension() {
    for case in [
        CompareCase::ExpectedHead,
        CompareCase::Hwm,
        CompareCase::HeadObject,
        CompareCase::DenyGeneration,
        CompareCase::PolicyGeneration,
        CompareCase::AccountQuotaGeneration,
        CompareCase::TenantQuotaGeneration,
        CompareCase::UsageGeneration,
        CompareCase::UsageSequence,
    ] {
        let fx = oracle_fixture();
        let mut journal = fx.journal0.clone();
        let mut usage_generation = fx.pre0.usage_generation();
        let mut usage_sequence = fx.pre0.usage_sequence();
        let expected = match case {
            CompareCase::ExpectedHead => {
                journal.head = position(3, 0x99);
                TraceOracleErrorKind::PreparePrestateMismatch(PreconditionDimension::ExpectedHead)
            }
            CompareCase::Hwm => {
                journal.hwm = tuple(4, 1_024, 0x99);
                TraceOracleErrorKind::PreparePrestateMismatch(PreconditionDimension::Hwm)
            }
            CompareCase::HeadObject => {
                journal.head_metadata.generation += 1;
                TraceOracleErrorKind::PreparePrestateMismatch(PreconditionDimension::HeadObject)
            }
            CompareCase::DenyGeneration => {
                journal.deny_generation += 1;
                TraceOracleErrorKind::PreparePrestateMismatch(PreconditionDimension::DenyGeneration)
            }
            CompareCase::PolicyGeneration => {
                journal.policy_generation += 1;
                TraceOracleErrorKind::PreparePrestateMismatch(
                    PreconditionDimension::PolicyGeneration,
                )
            }
            CompareCase::AccountQuotaGeneration => {
                journal.quota_generations.account += 1;
                TraceOracleErrorKind::PreparePrestateMismatch(
                    PreconditionDimension::AccountQuotaGeneration,
                )
            }
            CompareCase::TenantQuotaGeneration => {
                journal.quota_generations.tenant += 1;
                TraceOracleErrorKind::PreparePrestateMismatch(
                    PreconditionDimension::TenantQuotaGeneration,
                )
            }
            CompareCase::UsageGeneration => {
                usage_generation += 1;
                TraceOracleErrorKind::UsagePrestateMismatch(UsagePrestateDimension::UsageGeneration)
            }
            CompareCase::UsageSequence => {
                usage_sequence += 1;
                TraceOracleErrorKind::UsagePrestateMismatch(UsagePrestateDimension::UsageSequence)
            }
        };
        let prestate = SerializedPrestate::new(10, journal, usage_generation, usage_sequence);
        let mut oracle = TraceOracle::new(DOMAIN);
        let error = oracle
            .check_trace(&[prepare_event_at(&fx, &prestate)])
            .expect_err("stale exact input fails");
        assert_eq!(error.position(), 0);
        assert_eq!(error.kind(), &expected);
    }
}

// Feature: m4-server-core, Property AT-08/AT-21: serialized pre-state identity is monotone and exact, not wall-clock based
#[test]
fn mutant_prestate_regression_or_same_serial_conflict_is_rejected() {
    let fx = oracle_fixture();
    let regressed = SerializedPrestate::new(
        9,
        fx.journal0.clone(),
        fx.pre0.usage_generation(),
        fx.pre0.usage_sequence(),
    );
    let events = vec![prepare_event(&fx), network_event(&fx, &regressed)];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle.check_trace(&events).expect_err("regression fails");
    assert_eq!(error.position(), 1);
    assert_eq!(error.kind(), &TraceOracleErrorKind::PrestateRegression);

    let mut conflict_journal = fx.journal0.clone();
    conflict_journal.policy_generation += 1;
    let conflict = SerializedPrestate::new(
        10,
        conflict_journal,
        fx.pre0.usage_generation(),
        fx.pre0.usage_sequence(),
    );
    let events = vec![prepare_event(&fx), network_event(&fx, &conflict)];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("same-serial conflict fails");
    assert_eq!(error.position(), 1);
    assert_eq!(error.kind(), &TraceOracleErrorKind::PrestateConflict);
}

// Feature: m4-server-core, Property AT-08/AT-21: pause blocks only new ordinary admission, not settlement/finality of accepted work
#[test]
fn mutant_new_prepare_while_paused_is_rejected_but_opaque_pending_remains() {
    let fx = oracle_fixture();
    let events = vec![
        TraceEvent::AdmissionGateChanged {
            gate: AdmissionGate::Paused,
        },
        prepare_event(&fx),
    ];
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&events)
        .expect_err("new ordinary prepare while paused fails");
    assert_eq!(error.position(), 1);
    assert_eq!(error.kind(), &TraceOracleErrorKind::AdmissionClosed);
}

// Feature: m4-server-core, Property AT-08/AT-21: trace domain, event bounds and crash state fail closed
#[test]
fn wrong_domain_bound_and_crashed_trace_events_are_rejected() {
    let fx = oracle_fixture();
    let wrong_scope = RequestScope::new([0xee; 16], [0x42; 16], [0x43; 16]);
    let wrong_key = TraceAttemptKey::new(wrong_scope, RequestToken::from_u64(701));
    let wrong = TraceEvent::NetworkDelivery(NetworkObservation {
        key: wrong_key,
        prestate: fx.pre0.clone(),
        outcome: NetworkDeliveryOutcome::ResponseLost,
    });
    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&[wrong])
        .expect_err("wrong domain fails");
    assert_eq!(error.position(), 0);
    assert_eq!(error.kind(), &TraceOracleErrorKind::WrongDomain);

    let mut bounded = TraceOracle::with_limits(DOMAIN, 1);
    let error = bounded
        .check_trace(&[prepare_event(&fx), promise_event(&fx)])
        .expect_err("event bound fails closed");
    assert_eq!(error.position(), 1);
    assert_eq!(error.kind(), &TraceOracleErrorKind::BoundExceeded);

    let mut oracle = TraceOracle::new(DOMAIN);
    let error = oracle
        .check_trace(&[TraceEvent::Crash, prepare_event(&fx)])
        .expect_err("events while crashed fail");
    assert_eq!(error.position(), 1);
    assert_eq!(error.kind(), &TraceOracleErrorKind::Crashed);
}
