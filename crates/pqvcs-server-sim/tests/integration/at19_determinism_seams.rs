use std::collections::BTreeMap;

use pqvcs_server_foundation::id::SignRequestId;
use pqvcs_server_foundation::seams::{
    ensure_adapter_profile, AdapterPolicyError, AdapterProfile, Clock, ClockError, Entropy,
    EntropyError, OutboundMessage, SeamAdapter, Transport, TransportCompletion, TransportError,
};
use pqvcs_server_foundation::storage::{FenceToken, PublishMode, StorageFs, StoragePath};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::sign::{LogSigner, SignPurpose, VerifiedPackage};
use pqvcs_server_ops::scheduler::{ScheduledTask, ScheduledTaskKind, Scheduler};
use pqvcs_server_sim::{SimClock, SimFsFileState, SimSeams, SimTransportRecord};
use pqvcs_server_sim_test_support::checkpoint;

#[derive(Debug, PartialEq, Eq)]
struct ScriptOutput {
    clock: Vec<TimeIntervalMs>,
    entropy: Vec<Vec<u8>>,
    log: Vec<SimTransportRecord>,
    deliveries: Vec<TransportCompletion>,
    due: Vec<ScheduledTask>,
    signed: VerifiedPackage,
    volatile_fs: BTreeMap<StoragePath, SimFsFileState>,
    durable_fs: BTreeMap<StoragePath, SimFsFileState>,
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid at19 path")
}

fn positions(log: &[SimTransportRecord], deliveries: &[TransportCompletion]) -> Vec<usize> {
    deliveries
        .iter()
        .map(|completion| {
            log.iter()
                .position(|record| record.ticket() == completion.ticket())
                .expect("delivery ticket is in dispatch log")
        })
        .collect()
}

fn run_script(seed: u64) -> ScriptOutput {
    let mut seams = SimSeams::from_seed(seed).expect("seeded sim seams");
    let (clock, entropy, log, deliveries, due, signed) = {
        let core = seams.seams_mut();
        let mut clock = Vec::new();
        for _ in 0..4 {
            clock.push(core.clock.observe().expect("clock observation"));
        }

        let mut entropy = Vec::new();
        for len in [1usize, 32] {
            let mut bytes = vec![0u8; len];
            core.entropy.fill(&mut bytes).expect("entropy fill");
            entropy.push(bytes);
        }

        for byte in 0u8..6 {
            let message = OutboundMessage::new(vec![byte; 8]).expect("bounded message");
            core.transport
                .dispatch(message)
                .expect("transport dispatch");
        }
        let log = core.transport.dispatch_log().to_vec();
        let mut deliveries = Vec::new();
        while let Some(completion) = core.transport.next_delivery() {
            assert_eq!(completion.outcome(), Ok(()));
            deliveries.push(completion);
        }

        for (delay, kind) in [
            (4, ScheduledTaskKind::OperationTimeout),
            (1, ScheduledTaskKind::WitnessWait),
            (4, ScheduledTaskKind::Retry),
            (0, ScheduledTaskKind::Housekeeping),
        ] {
            core.scheduler
                .schedule_after(delay, kind)
                .expect("schedule task");
        }
        let due = core.scheduler.advance_to(4).expect("advance scheduler");
        let signed = core
            .signers
            .log
            .sign_checkpoint(SignRequestId::from_u64(19), checkpoint(19))
            .expect("sim signer is wired");
        assert_eq!(signed.purpose(), SignPurpose::Checkpoint);
        (clock, entropy, log, deliveries, due, signed)
    };

    let dir = path("at19/objects");
    let file = path("at19/objects/state");
    seams
        .fs_mut()
        .create_exclusive(&file, b"first")
        .expect("create simfs object");
    seams.fs_mut().sync_dir(&dir).expect("sync create");
    seams
        .fs_mut()
        .publish(
            &file,
            b"second",
            PublishMode::ReplaceExpected {
                generation: 0,
                fence: FenceToken::new(0),
            },
        )
        .expect("compare publish");
    seams.fs_mut().sync_dir(&dir).expect("sync publish");

    ScriptOutput {
        clock,
        entropy,
        log,
        deliveries,
        due,
        signed,
        volatile_fs: seams.fs().volatile_snapshot(),
        durable_fs: seams.fs().durable_snapshot(),
    }
}

#[test]
fn at19_positive_same_seed_reproduces_full_deterministic_script() {
    assert_eq!(run_script(101), run_script(101));
}

#[test]
fn at19_positive_different_seed_changes_entropy_and_delivery_order() {
    let first = run_script(101);
    let second = run_script(202);
    assert_ne!(first.entropy, second.entropy);
    assert_ne!(
        positions(&first.log, &first.deliveries),
        positions(&second.log, &second.deliveries)
    );
}

#[test]
fn at19_mutant_injected_faults_are_exact_and_do_not_mutate_state_or_dispatch() {
    let mut seams = SimSeams::from_seed(303).expect("seeded sim seams");
    let dir = path("at19/faults");
    let file = path("at19/faults/state");
    seams
        .fs_mut()
        .create_exclusive(&file, b"durable")
        .expect("create initial file");
    seams.fs_mut().sync_dir(&dir).expect("sync initial file");
    {
        let core = seams.seams_mut();
        let message = OutboundMessage::from_slice(b"before-fault").expect("bounded message");
        core.transport
            .dispatch(message)
            .expect("dispatch before fault");
    }
    let durable = seams.fs().durable_snapshot();
    let volatile = seams.fs().volatile_snapshot();
    let transport_log = seams.seams().transport.dispatch_log().to_vec();

    let mut bytes = [0xa5u8; 24];
    {
        let core = seams.seams_mut();
        core.entropy.inject_failure(EntropyError::Unavailable);
        assert_eq!(
            core.entropy.fill(&mut bytes),
            Err(EntropyError::Unavailable)
        );
    }
    assert_eq!(EntropyError::Unavailable.code(), "ERR_ENTROPY_UNAVAILABLE");
    assert_eq!(bytes, [0xa5u8; 24]);
    assert_eq!(seams.fs().durable_snapshot(), durable);
    assert_eq!(seams.fs().volatile_snapshot(), volatile);
    assert_eq!(
        seams.seams().transport.dispatch_log(),
        transport_log.as_slice()
    );

    {
        let core = seams.seams_mut();
        core.clock.inject_failure(ClockError::Unavailable);
        assert_eq!(core.clock.observe(), Err(ClockError::Unavailable));
    }
    assert_eq!(ClockError::Unavailable.code(), "ERR_CLOCK_UNAVAILABLE");

    {
        let core = seams.seams_mut();
        core.transport.inject_failure(TransportError::Timeout);
        let message = OutboundMessage::from_slice(b"not dispatched").expect("bounded message");
        assert_eq!(
            core.transport.dispatch(message),
            Err(TransportError::Timeout)
        );
    }
    assert_eq!(TransportError::Timeout.code(), "ERR_TIMEOUT");
    assert_eq!(
        seams.seams().transport.dispatch_log(),
        transport_log.as_slice()
    );
}

fn assert_production_refusal<A: SeamAdapter + ?Sized>(adapter: &A) {
    assert_eq!(
        ensure_adapter_profile(adapter, AdapterProfile::Production),
        Err(AdapterPolicyError::SimulationAdapterInProduction)
    );
}

#[test]
fn at19_positive_production_profile_refuses_every_simulation_adapter_before_use() {
    let seams = SimSeams::from_seed(505).expect("seeded sim seams");
    assert_production_refusal(&seams.seams().clock);
    assert_production_refusal(&seams.seams().entropy);
    assert_production_refusal(&seams.seams().transport);
    assert_production_refusal(&seams.seams().scheduler);
    assert_production_refusal(&seams.seams().signers.root);
    assert_production_refusal(&seams.seams().signers.log);
    assert_production_refusal(seams.fs());
    assert_eq!(
        AdapterPolicyError::SimulationAdapterInProduction.code(),
        "ERR_SIMULATION_ADAPTER_IN_PRODUCTION"
    );
    assert_eq!(
        ensure_adapter_profile(&seams.seams().clock, AdapterProfile::Simulation),
        Ok(())
    );
}

#[test]
fn at19_mutant_injected_clock_regression_is_refused_without_advancing_clock() {
    let mut clock = SimClock::new(606);
    clock.observe().expect("initial clock observation");
    let accepted_state = clock.clone();
    clock.inject_regression();
    assert_eq!(clock.observe(), Err(ClockError::Regression));
    assert_eq!(ClockError::Regression.code(), "ERR_CLOCK_REGRESSION");
    assert_eq!(clock, accepted_state);
}
