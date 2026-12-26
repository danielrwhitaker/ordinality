use pqvcs_server_error::error::{DomainError, RefusalReason, StorageFailure};
use pqvcs_server_foundation::config::AuthorityEra;
use pqvcs_server_foundation::id::{OperationId, SignRequestId};
use pqvcs_server_foundation::storage::{
    BoundedStorageFs, FenceToken, PublishMode, PublishReceipt, StorageBounds, StorageFs,
    StoragePath,
};
use pqvcs_server_governance::machine::{
    BoundedEffects, Core, CoreEvent, CoreLimits, Effect, EffectOutcome, LandBegin,
};
use pqvcs_server_identity::sign::{LogSigner, Remaining};
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, WorkCharge, WorkLane,
    WorkReservation,
};
use pqvcs_server_sim::{SimLogSigner, SimStorageFs};
use pqvcs_server_sim_test_support::{self as common, digest, validated_config};

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn limits() -> CoreLimits {
    CoreLimits::new(1024, 8, 40).expect("limits")
}

fn work_input(
    operation: OperationId,
    request_id: SignRequestId,
    entry_len: usize,
) -> ObligationInput {
    ObligationInput {
        id: ObligationId::from_array(request_id.to_array()),
        domain: common::domain(150).to_array(),
        account: [2; 16],
        generation: operation.get(),
        kind: ObligationKind::OrdinaryGroup,
        direct: WorkCharge {
            journal_frames: 1,
            event_bytes: entry_len as u64,
            referenced_bytes: 0,
            proof_replay_bytes: 0,
            history_bytes: entry_len as u64,
        },
        headroom: HeadroomCharge::ZERO,
    }
}

fn configured_core() -> (Core, OperationId, SignRequestId) {
    let mut core = Core::new(limits());
    let mut effects = BoundedEffects::new(8).expect("effects");
    core.step(CoreEvent::ConfigureLog(validated_config(150)), &mut effects)
        .expect("configure");
    (
        core,
        OperationId::new(1).expect("operation"),
        SignRequestId::from_u64(150),
    )
}

fn begin(core: &mut Core, operation: OperationId, request_id: SignRequestId) -> BoundedEffects {
    let mut effects = BoundedEffects::new(8).expect("effects");
    core.step(
        CoreEvent::BeginLand(LandBegin {
            operation,
            request_id,
            repo_log_id: common::repo_log_id(150),
            authority_era: AuthorityEra::GENESIS,
            entry_index: 0,
            entry_id: digest(151),
            envelope_hash: digest(152),
            entry_bytes: b"stored entry".to_vec(),
            unpublished_work: Box::new(work_input(operation, request_id, b"stored entry".len())),
        }),
        &mut effects,
    )
    .expect("begin");
    effects
}

#[test]
fn storage_positive_sim_create_read_compare_publish_and_sync_are_deterministic() {
    let file = path("objects/entry");
    let mut sim = SimStorageFs::new();
    sim.create_exclusive(&file, b"abcdef").expect("create");
    assert_eq!(
        sim.create_exclusive(&file, b"again"),
        Err(StorageFailure::AlreadyExists)
    );

    let mut buf = [0u8; 3];
    assert_eq!(sim.read_at(&file, 2, &mut buf).expect("read"), 3);
    assert_eq!(&buf, b"cde");
    assert_eq!(
        sim.read_at(&file, 7, &mut buf),
        Err(StorageFailure::OutOfRange)
    );

    assert_eq!(
        sim.publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 1,
                fence: FenceToken::new(0),
            },
        ),
        Err(StorageFailure::GenerationMismatch {
            expected: 1,
            actual: 0
        })
    );
    assert_eq!(
        sim.publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(9),
            },
        ),
        Err(StorageFailure::FenceMismatch {
            expected: 9,
            actual: 0
        })
    );
    let receipt = sim
        .publish(
            &file,
            b"replacement",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(0),
            },
        )
        .expect("compare publish");
    assert_eq!(receipt.generation, 1);
    assert_eq!(sim.file_bytes(&file), Some(b"replacement".as_slice()));

    let dir = path("objects");
    sim.sync_dir(&dir).expect("sync");
    assert!(sim.dir_was_synced(&dir));
}

#[test]
fn storage_mutant_bounded_wrapper_refuses_oversize_before_backend_dispatch() {
    let file = path("object");
    let sim = SimStorageFs::new();
    let mut bounded = BoundedStorageFs::new(sim, StorageBounds::new(2, 3, 1024).expect("bounds"));
    assert_eq!(
        bounded.create_exclusive(&file, b"1234"),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(bounded.inner().counts().create_exclusive, 0);

    let mut buf = [0u8; 3];
    assert_eq!(
        bounded.read_at(&file, 0, &mut buf),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(bounded.inner().counts().read_at, 0);
}

#[test]
fn storage_mutant_traversal_absolute_and_root_file_paths_are_rejected() {
    assert!(StoragePath::parse(b"/absolute").is_err());
    assert!(StoragePath::parse(b"../escape").is_err());
    assert!(StoragePath::parse(b"safe/../escape").is_err());
    assert!(StoragePath::parse(b"back\\slash").is_err());
    assert!(StoragePath::parse(b"double//slash").is_err());

    let mut sim = SimStorageFs::new();
    assert_eq!(
        sim.create_exclusive(&StoragePath::root(), b"x"),
        Err(StorageFailure::InvalidPath)
    );
}

#[test]
fn core_positive_store_sign_publish_sync_land_workflow_completes() {
    let (mut core, operation, request_id) = configured_core();
    let effects = begin(&mut core, operation, request_id);
    assert_eq!(core.active_operation(), Some(operation));
    assert_eq!(effects.len(), 1);
    let reserve = effects.as_slice().first().expect("reserve effect");
    let Effect::ReserveUnpublishedWork { input, .. } = reserve else {
        panic!("land must reserve before scheduling or storage");
    };
    let reservation = WorkReservation {
        id: input.id,
        domain: input.domain,
        account: input.account,
        kind: input.kind,
        lane: WorkLane::Ordinary,
        sequence: 2,
        direct: input.direct,
        headroom: input.headroom,
    };
    let mut step_effects = BoundedEffects::new(8).expect("step effects");
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::UnpublishedWorkReserved(reservation),
        },
        &mut step_effects,
    )
    .expect("durable reserve acknowledged");
    assert!(matches!(
        step_effects.as_slice().first(),
        Some(Effect::Schedule { .. })
    ));
    assert!(matches!(
        step_effects.as_slice().get(1),
        Some(Effect::StorageCreate { .. })
    ));

    step_effects.take();
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::StorageCreated,
        },
        &mut step_effects,
    )
    .expect("storage created");
    let gate_effect = step_effects.take().into_iter().next().expect("gate effect");
    let Effect::CheckUnpublishedWork { id, .. } = gate_effect else {
        panic!("storage completion must recheck active reservation before signing");
    };
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::UnpublishedWorkChecked(id),
        },
        &mut step_effects,
    )
    .expect("active reservation confirmed");
    let sign_effect = step_effects.take().into_iter().next().expect("sign effect");
    let Effect::SignLandReceipt { receipt, .. } = sign_effect else {
        panic!("expected land receipt signing effect");
    };

    let mut signer = SimLogSigner::new(b"core-log-key", Remaining::Unlimited).expect("signer");
    let package = signer
        .sign_land_receipt(request_id, receipt)
        .expect("simulated receipt signature");
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::LandReceiptSigned(package),
        },
        &mut step_effects,
    )
    .expect("signed");
    assert!(matches!(
        step_effects.as_slice().first(),
        Some(Effect::StoragePublish {
            mode: PublishMode::NoReplace,
            ..
        })
    ));
    step_effects.take();

    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::Published(PublishReceipt {
                generation: 0,
                fence: FenceToken::new(0),
            }),
        },
        &mut step_effects,
    )
    .expect("published");
    assert!(matches!(
        step_effects.as_slice().first(),
        Some(Effect::StorageSyncDir { .. })
    ));
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::DirSynced,
        },
        &mut step_effects,
    )
    .expect("synced");
    assert_eq!(core.active_operation(), None);
    assert_eq!(core.terminal_outcome(operation), Some("succeeded"));
}

#[test]
fn core_negative_reservation_or_signing_gate_failure_never_dispatches_work() {
    use pqvcs_server_ops::unpublished_work::UnpublishedWorkError;

    let (mut core, operation, request_id) = configured_core();
    let effects = begin(&mut core, operation, request_id);
    let Effect::ReserveUnpublishedWork { input, .. } = effects.as_slice().first().expect("reserve")
    else {
        panic!("reservation must be first");
    };
    let id = input.id;
    let mut next = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::UnpublishedWorkFailed(UnpublishedWorkError::Storage(
                    StorageFailure::NotFound
                ))
            },
            &mut next
        ),
        Err(DomainError::Storage(StorageFailure::NotFound)),
    );
    assert!(
        next.is_empty(),
        "failed reservation emits no staging or scheduling"
    );
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::StorageCreated
            },
            &mut next
        ),
        Err(DomainError::refused(RefusalReason::UnknownOperation)),
    );
    assert!(next.is_empty(), "failed reservation cannot reach signing");

    let (mut core, operation, request_id) = configured_core();
    let mut effects = begin(&mut core, operation, request_id);
    let Effect::ReserveUnpublishedWork { input, .. } =
        effects.take().into_iter().next().expect("reserve")
    else {
        panic!("reserve")
    };
    let reservation = WorkReservation {
        id: input.id,
        domain: input.domain,
        account: input.account,
        kind: input.kind,
        lane: WorkLane::Ordinary,
        sequence: 0,
        direct: input.direct,
        headroom: input.headroom,
    };
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::UnpublishedWorkReserved(reservation),
        },
        &mut next,
    )
    .expect("reserved");
    next.take();
    core.step(
        CoreEvent::EffectCompleted {
            operation,
            outcome: EffectOutcome::StorageCreated,
        },
        &mut next,
    )
    .expect("stored");
    let gate = next.take().into_iter().next().expect("gate");
    assert!(matches!(gate, Effect::CheckUnpublishedWork { id: gated, .. } if gated == id));
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::UnpublishedWorkFailed(
                    UnpublishedWorkError::TerminalObligation(id)
                )
            },
            &mut next
        ),
        Err(DomainError::refused(RefusalReason::BoundExceeded)),
    );
    assert!(next.is_empty(), "failed gate emits no signing effect");
}

#[test]
fn core_mutant_second_land_is_explicit_busy() {
    let (mut core, operation, request_id) = configured_core();
    let _effects = begin(&mut core, operation, request_id);
    let mut effects = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(
            CoreEvent::BeginLand(LandBegin {
                operation: OperationId::new(2).expect("operation"),
                request_id: SignRequestId::from_u64(151),
                repo_log_id: common::repo_log_id(150),
                authority_era: AuthorityEra::GENESIS,
                entry_index: 1,
                entry_id: digest(153),
                envelope_hash: digest(154),
                entry_bytes: b"other".to_vec(),
                unpublished_work: Box::new(work_input(
                    OperationId::new(2).expect("operation"),
                    SignRequestId::from_u64(151),
                    b"other".len(),
                )),
            }),
            &mut effects,
        ),
        Err(DomainError::Busy)
    );
}

#[test]
fn core_mutant_cancelled_completion_is_explicit_cancelled() {
    let (mut core, operation, request_id) = configured_core();
    let _effects = begin(&mut core, operation, request_id);
    let mut effects = BoundedEffects::new(8).expect("effects");
    core.step(CoreEvent::Cancel { operation }, &mut effects)
        .expect("cancel request accepted");
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::StorageCreated,
            },
            &mut effects,
        ),
        Err(DomainError::Cancelled)
    );
}

#[test]
fn core_mutant_deadline_is_explicit_timeout_and_completion_stays_timeout() {
    let (mut core, operation, request_id) = configured_core();
    let _effects = begin(&mut core, operation, request_id);
    let mut effects = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(CoreEvent::Tick { now_ms: 40 }, &mut effects),
        Err(DomainError::Timeout)
    );
    assert_eq!(
        core.step(
            CoreEvent::EffectCompleted {
                operation,
                outcome: EffectOutcome::StorageCreated,
            },
            &mut effects,
        ),
        Err(DomainError::Timeout)
    );
}

#[test]
fn core_mutant_effect_batch_overflow_is_atomic_and_prevents_dispatch() {
    let mut core = Core::new(limits());
    let mut configure_effects = BoundedEffects::new(1).expect("effects");
    core.step(
        CoreEvent::ConfigureLog(validated_config(150)),
        &mut configure_effects,
    )
    .expect("configure");
    let mut tiny = BoundedEffects::new(1).expect("tiny effects");
    assert_eq!(
        core.step(
            CoreEvent::BeginLand(LandBegin {
                operation: OperationId::new(9).expect("operation"),
                request_id: SignRequestId::from_u64(159),
                repo_log_id: common::repo_log_id(150),
                authority_era: AuthorityEra::GENESIS,
                entry_index: 0,
                entry_id: digest(155),
                envelope_hash: digest(156),
                entry_bytes: b"entry".to_vec(),
                unpublished_work: Box::new(work_input(
                    OperationId::new(9).expect("operation"),
                    SignRequestId::from_u64(159),
                    b"entry".len(),
                )),
            }),
            &mut tiny,
        ),
        Err(DomainError::refused(RefusalReason::BoundExceeded))
    );
    assert!(tiny.is_empty());
    assert_eq!(core.active_operation(), None);
}

#[test]
fn core_mutant_unknown_or_wrong_log_binding_is_refused_before_effects() {
    let mut core = Core::new(limits());
    let mut effects = BoundedEffects::new(8).expect("effects");
    assert_eq!(
        core.step(
            CoreEvent::BeginLand(LandBegin {
                operation: OperationId::new(3).expect("operation"),
                request_id: SignRequestId::from_u64(160),
                repo_log_id: common::repo_log_id(199),
                authority_era: AuthorityEra::GENESIS,
                entry_index: 0,
                entry_id: digest(157),
                envelope_hash: digest(158),
                entry_bytes: b"entry".to_vec(),
                unpublished_work: Box::new(work_input(
                    OperationId::new(3).expect("operation"),
                    SignRequestId::from_u64(160),
                    b"entry".len(),
                )),
            }),
            &mut effects,
        ),
        Err(DomainError::refused(RefusalReason::UnknownLog))
    );
    assert!(effects.is_empty());
}
