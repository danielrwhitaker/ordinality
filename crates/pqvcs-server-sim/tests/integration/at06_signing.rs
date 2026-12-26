use pqvcs_server_error::error::{BackendError, BackendErrorKind, RefusalReason, SignFailure};
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::storage::StorageFs;
use pqvcs_server_identity::sign::{
    CompositeRootSecret, HssL1RootSecret, LogSigner, Remaining, RootKeyType, RootSigner,
    RootSignerV2, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_ops::scheduler::{ScheduledTaskKind, SchedulerSeed};
use pqvcs_server_ops::scheduler::{Scheduler, SchedulerLimits};
use pqvcs_server_sim::{
    AdapterConfiguration, HardwareAttestation, RealAdapterBoundary, RealAdapterPolicy,
    SimLogSigner, SimRootSignerV2, SimScheduler, SimSignScript, SimStorageFs,
};
use pqvcs_server_sim_test_support::{checkpoint, composite_key, digest, hss_key, receipt};

fn composite_signer() -> SimRootSignerV2 {
    SimRootSignerV2::new(
        composite_key(41),
        b"composite-root-label",
        Remaining::Unlimited,
    )
    .expect("composite signer")
}

fn hss_signer(count: u64) -> SimRootSignerV2 {
    SimRootSignerV2::new(hss_key(42), b"hss-root-label", Remaining::Count(count))
        .expect("hss signer")
}

fn sign(
    signer: &mut SimRootSignerV2,
    request: u64,
    digest_byte: u8,
) -> Result<pqvcs_server_identity::sign::VerifiedPackage, SignFailure> {
    signer.sign(
        SignRequestId::from_u64(request),
        SignPurpose::LogKeyCertificate,
        digest(digest_byte),
    )
}

#[test]
fn at06_positive_exact_traits_are_implemented_by_deterministic_adapters() {
    fn root_trait<T: RootSignerV2>(_: &T) {}
    fn log_trait<T: LogSigner>(_: &T) {}
    fn storage_trait<T: StorageFs>(_: &T) {}
    fn scheduler_trait<T: Scheduler>(_: &T) {}

    fn canonical_root_trait<T: RootSigner>(_: &T) {}

    let root = composite_signer();
    let real_root = RealAdapterBoundary::unconfigured(
        composite_signer(),
        RealAdapterPolicy::allow_nonstrict_for_development(),
    );
    let log = SimLogSigner::new(b"log-key-label", Remaining::Unlimited).expect("log signer");
    let real_log = RealAdapterBoundary::unconfigured(
        SimLogSigner::new(b"real-log-key-label", Remaining::Unlimited).expect("real log signer"),
        RealAdapterPolicy::allow_nonstrict_for_development(),
    );
    let storage = SimStorageFs::new();
    let scheduler = SimScheduler::new(SchedulerSeed::new(7));
    root_trait(&root);
    canonical_root_trait(&root);
    root_trait(&real_root);
    canonical_root_trait(&real_root);
    log_trait(&log);
    log_trait(&real_log);
    storage_trait(&storage);
    scheduler_trait(&scheduler);
}

#[test]
fn at06_positive_composite_sign_is_verified_package_and_repeat_is_idempotent() {
    let mut signer = composite_signer();
    let first = sign(&mut signer, 1, 51).expect("first sign");
    assert_eq!(first.key_type(), RootKeyType::Composite);
    assert_eq!(first.one_time_index(), None);
    assert_eq!(first.remaining(), Remaining::Unlimited);
    assert_eq!(first.purpose(), SignPurpose::LogKeyCertificate);
    assert_eq!(first.digest48(), digest(51));
    assert!(!first.signature().is_empty());
    assert!(!first.verification_key().is_empty());
    assert_eq!(signer.dispatch_count(), 1);

    let repeated = sign(&mut signer, 1, 51).expect("idempotent repeat");
    assert_eq!(repeated, first);
    assert_eq!(signer.dispatch_count(), 1);
    assert_eq!(signer.journal_len(), 1);
}

#[test]
fn at06_positive_same_typed_key_and_label_produce_deterministic_package() {
    let mut a = composite_signer();
    let mut b = composite_signer();
    assert_eq!(
        sign(&mut a, 8, 52).expect("signer a"),
        sign(&mut b, 8, 52).expect("signer b")
    );
}

#[test]
fn at06_positive_hss_l1_consumes_indices_and_reports_countdown() {
    let mut signer = hss_signer(2);
    let first = sign(&mut signer, 1, 61).expect("first hss signature");
    assert_eq!(first.key_type(), RootKeyType::HssL1);
    assert_eq!(first.one_time_index(), Some(0));
    assert_eq!(first.remaining(), Remaining::Count(1));

    let second = sign(&mut signer, 2, 62).expect("second hss signature");
    assert_eq!(second.one_time_index(), Some(1));
    assert_eq!(second.remaining(), Remaining::Count(0));
    assert_eq!(signer.remaining(), Remaining::Count(0));
    assert_eq!(signer.dispatch_count(), 2);
}

#[test]
fn at06_mutant_hss_l1_exhaustion_is_terminal_not_wrapped_as_success() {
    let mut signer = hss_signer(0);
    assert_eq!(sign(&mut signer, 1, 63), Err(SignFailure::Exhausted));
    assert_eq!(signer.dispatch_count(), 1);
    assert_eq!(sign(&mut signer, 1, 63), Err(SignFailure::Exhausted));
    assert_eq!(signer.dispatch_count(), 1);
}

#[test]
fn at06_mutant_same_request_id_with_different_digest_is_refused_before_dispatch() {
    let mut signer = composite_signer();
    sign(&mut signer, 10, 70).expect("initial sign");
    let before = signer.dispatch_count();
    assert_eq!(
        sign(&mut signer, 10, 71),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(signer.dispatch_count(), before);
}

#[test]
fn at06_mutant_same_request_id_with_different_purpose_is_refused_before_dispatch() {
    let mut signer = composite_signer();
    sign(&mut signer, 11, 72).expect("initial sign");
    let before = signer.dispatch_count();
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(11),
            SignPurpose::AuthorityEraTransition,
            digest(72),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(signer.dispatch_count(), before);
}

#[test]
fn at06_mutant_unknown_outcome_is_cached_and_never_blindly_retried() {
    let mut signer = hss_signer(3);
    signer.set_script(SimSignScript::UnknownOutcome);
    assert_eq!(sign(&mut signer, 20, 80), Err(SignFailure::UnknownOutcome));
    assert_eq!(signer.dispatch_count(), 1);

    assert_eq!(sign(&mut signer, 20, 80), Err(SignFailure::UnknownOutcome));
    assert_eq!(signer.dispatch_count(), 1);

    assert_eq!(
        sign(&mut signer, 21, 80),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnknownOutcomeRetry
        ))
    );
    assert_eq!(signer.dispatch_count(), 1);

    assert_eq!(sign(&mut signer, 22, 81), Err(SignFailure::UnknownOutcome));
    assert_eq!(signer.dispatch_count(), 2);
}

#[test]
fn at06_mutant_backend_error_does_not_become_unknown_or_success() {
    let mut signer = composite_signer();
    let backend = BackendError::with_detail(BackendErrorKind::Unavailable, "test backend down");
    signer.set_script(SimSignScript::BackendError(backend));
    assert_eq!(
        sign(&mut signer, 30, 90),
        Err(SignFailure::BackendError(backend))
    );
    assert_eq!(
        sign(&mut signer, 30, 90),
        Err(SignFailure::BackendError(backend))
    );
    assert_eq!(signer.dispatch_count(), 1);
}

#[test]
fn at06_mutant_root_signer_refuses_log_oracle_purposes_before_dispatch() {
    let mut signer = composite_signer();
    assert_eq!(
        signer.sign(
            SignRequestId::from_u64(40),
            SignPurpose::LandReceipt,
            digest(100),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::SignArbitraryPayload
        ))
    );
    assert_eq!(signer.dispatch_count(), 0);
}

#[test]
fn at06_secret_wrappers_validate_shape_without_caller_valid_bit() {
    assert!(CompositeRootSecret::from_slice(&[1; 95]).is_err());
    assert!(CompositeRootSecret::from_slice(&[1; 96]).is_ok());
    assert!(HssL1RootSecret::from_slice(&[1; 31]).is_err());
    assert!(HssL1RootSecret::from_slice(&[1; 32]).is_ok());
}

#[test]
fn at06_positive_log_signer_has_typed_checkpoint_and_receipt_methods() {
    let mut signer = SimLogSigner::new(b"log-key", Remaining::Unlimited).expect("log signer");
    let cp = signer
        .sign_checkpoint(SignRequestId::from_u64(50), checkpoint(110))
        .expect("checkpoint");
    assert_eq!(cp.purpose(), SignPurpose::Checkpoint);
    let lr = signer
        .sign_land_receipt(SignRequestId::from_u64(51), receipt(111))
        .expect("receipt");
    assert_eq!(lr.purpose(), SignPurpose::LandReceipt);
    assert_eq!(signer.dispatch_count(), 2);

    assert_eq!(
        signer
            .sign_checkpoint(SignRequestId::from_u64(50), checkpoint(110))
            .expect("repeat checkpoint"),
        cp
    );
    assert_eq!(signer.dispatch_count(), 2);
}

#[test]
fn at06_mutant_log_signer_request_id_cannot_cross_checkpoint_and_receipt() {
    let mut signer = SimLogSigner::new(b"log-key", Remaining::Unlimited).expect("log signer");
    signer
        .sign_checkpoint(SignRequestId::from_u64(60), checkpoint(120))
        .expect("checkpoint");
    let before = signer.dispatch_count();
    assert_eq!(
        signer.sign_land_receipt(SignRequestId::from_u64(60), receipt(121)),
        Err(SignFailure::PolicyDenied(
            RefusalReason::ConflictingRequestId
        ))
    );
    assert_eq!(signer.dispatch_count(), before);
}

#[test]
fn at06_mutant_real_adapter_unconfigured_is_refused_before_dispatch() {
    let signer = composite_signer();
    let mut boundary = RealAdapterBoundary::unconfigured(
        signer,
        RealAdapterPolicy::allow_nonstrict_for_development(),
    );
    assert_eq!(
        boundary.sign(
            SignRequestId::from_u64(70),
            SignPurpose::LogKeyCertificate,
            Digest48::from_array([130; 48]),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::UnconfiguredAdapter
        ))
    );
    assert_eq!(boundary.admitted_dispatches(), 0);
    assert_eq!(boundary.inner().dispatch_count(), 0);
}

#[test]
fn at06_mutant_real_adapter_nonstrict_hardware_is_refused_before_dispatch() {
    let signer = composite_signer();
    let mut boundary = RealAdapterBoundary::configured(
        signer,
        RealAdapterPolicy::require_strict_hardware(),
        AdapterConfiguration::new(HardwareAttestation::NonStrictHardware),
    );
    assert_eq!(
        boundary.sign(
            SignRequestId::from_u64(71),
            SignPurpose::LogKeyCertificate,
            digest(131),
        ),
        Err(SignFailure::PolicyDenied(
            RefusalReason::StrictHardwareRequired
        ))
    );
    assert_eq!(boundary.admitted_dispatches(), 0);
    assert_eq!(boundary.inner().dispatch_count(), 0);
}

#[test]
fn at06_positive_strict_hardware_configuration_is_admitted() {
    let signer = composite_signer();
    let mut boundary = RealAdapterBoundary::configured(
        signer,
        RealAdapterPolicy::require_strict_hardware(),
        AdapterConfiguration::new(HardwareAttestation::StrictHardware),
    );
    boundary
        .sign(
            SignRequestId::from_u64(72),
            SignPurpose::LogKeyCertificate,
            digest(132),
        )
        .expect("strict hardware sign");
    assert_eq!(boundary.admitted_dispatches(), 1);
    assert_eq!(boundary.inner().dispatch_count(), 1);
}

#[test]
fn at06_scheduler_adapter_is_seeded_and_deterministic() {
    let mut a = SimScheduler::new(SchedulerSeed::new(42));
    let mut b = SimScheduler::new(SchedulerSeed::new(42));
    for _ in 0..6 {
        a.schedule_after(3, ScheduledTaskKind::WitnessWait)
            .expect("schedule a");
        b.schedule_after(3, ScheduledTaskKind::WitnessWait)
            .expect("schedule b");
    }
    assert_eq!(
        a.advance_to(3).expect("advance a"),
        b.advance_to(3).expect("advance b")
    );
}

#[test]
fn at06_mutant_log_result_cannot_use_root_only_hss_key_type() {
    let parts = VerifiedPackageParts {
        request_id: SignRequestId::from_u64(90),
        purpose: SignPurpose::Checkpoint,
        digest48: digest(140),
        key_type: RootKeyType::HssL1,
        signature: vec![1; 16],
        verification_key: vec![2; 16],
        one_time_index: Some(0),
        remaining: Remaining::Count(1),
    };
    assert!(VerifiedPackage::new(parts).is_err());
}

#[test]
fn at06_mutant_scheduler_capacity_is_bounded_before_mutation_in_core_and_sim() {
    let limits = SchedulerLimits::new(1).expect("nonzero limits");
    let mut core_scheduler =
        pqvcs_server_ops::scheduler::SeededScheduler::with_limits(SchedulerSeed::new(8), limits);
    let mut sim_scheduler = SimScheduler::with_limits(SchedulerSeed::new(8), limits);
    for scheduler in [
        &mut core_scheduler as &mut dyn Scheduler,
        &mut sim_scheduler as &mut dyn Scheduler,
    ] {
        assert_eq!(scheduler.max_pending_tasks(), 1);
        scheduler
            .schedule_after(2, ScheduledTaskKind::Retry)
            .expect("first task");
        assert_eq!(
            scheduler.schedule_after(2, ScheduledTaskKind::Housekeeping),
            Err(pqvcs_server_error::error::DomainError::refused(
                RefusalReason::BoundExceeded
            ))
        );
        assert_eq!(scheduler.len(), 1);
    }
}
