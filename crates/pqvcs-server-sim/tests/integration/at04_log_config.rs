use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::config::{
    AuthorityEra, ConfigInsertion, ExternalLogPin, LogConfig, LogConfigBook, LogKind, Profile,
    ProfileSet, ValidatedLogConfig,
};
use pqvcs_server_foundation::id::{
    AuthorityDomainId, GenesisPin, LogId, OperationId, RepoLogId, SignRequestId,
};
use pqvcs_server_governance::machine::{
    BoundedEffects, Core, CoreEvent, CoreLimits, Effect, LandBegin,
};
use pqvcs_server_ops::unpublished_work::{
    HeadroomCharge, ObligationId, ObligationInput, ObligationKind, WorkCharge,
};
use pqvcs_server_sim_test_support::{config, digest, domain, genesis_pin, log_id, repo_log_id};

fn variant_config(
    domain_byte: u8,
    log_byte: u8,
    repo_byte: u8,
    pin_byte: u8,
    kind: LogKind,
) -> LogConfig {
    LogConfig::new(
        domain(domain_byte),
        log_id(log_byte),
        repo_log_id(repo_byte),
        genesis_pin(pin_byte),
        ProfileSet::all(),
        AuthorityEra::GENESIS,
        kind,
    )
}

fn pin_for(config: &LogConfig) -> ExternalLogPin {
    ExternalLogPin::new(
        config.authority_domain(),
        config.log_id(),
        config.repo_log_id(),
        config.genesis_pin(),
        config.kind(),
    )
}

fn validated(config: &LogConfig) -> ValidatedLogConfig {
    pin_for(config)
        .validate_config(config)
        .expect("matching test pin")
}

fn admit(
    book: &mut LogConfigBook,
    pin: &ExternalLogPin,
    config: &LogConfig,
) -> Result<ConfigInsertion, DomainError> {
    let validated = pin.validate_config(config)?;
    book.insert(validated)
}

#[test]
fn at04_positive_validated_exact_duplicates_dedup_deterministically() {
    let first = config(11);
    let mut book = LogConfigBook::new();
    assert_eq!(
        book.insert(validated(&first)).expect("first insert"),
        ConfigInsertion::Inserted
    );
    assert_eq!(
        book.insert(validated(&first)).expect("exact duplicate"),
        ConfigInsertion::Duplicate
    );
    assert_eq!(book.len(), 1);
    assert_eq!(book.get_by_log_id(&first.log_id()), Some(&first));
    assert_eq!(
        book.get_by_repo_kind_era(first.repo_log_id(), LogKind::Repo, AuthorityEra::GENESIS),
        Some(&first)
    );
    let iterated: Vec<_> = book.iter().cloned().collect();
    assert_eq!(iterated, vec![first]);
}

#[test]
fn at04_positive_core_uses_validated_repo_kind_era_binding_before_land() {
    let cfg = config(21);
    let repo = cfg.repo_log_id();
    let mut core = Core::new(CoreLimits::new(1024, 8, 50).expect("limits"));
    let mut effects = BoundedEffects::new(4).expect("effects");
    core.step(CoreEvent::ConfigureLog(validated(&cfg)), &mut effects)
        .expect("configure valid log");

    let begin = LandBegin {
        operation: OperationId::new(1).expect("operation"),
        request_id: SignRequestId::from_u64(9),
        repo_log_id: repo,
        authority_era: AuthorityEra::GENESIS,
        entry_index: 0,
        entry_id: digest(31),
        envelope_hash: digest(32),
        entry_bytes: b"entry".to_vec(),
        unpublished_work: Box::new(ObligationInput {
            id: ObligationId::from_array(SignRequestId::from_u64(9).to_array()),
            domain: domain(21).to_array(),
            account: [2; 16],
            generation: 1,
            kind: ObligationKind::OrdinaryGroup,
            direct: WorkCharge {
                journal_frames: 1,
                event_bytes: 5,
                referenced_bytes: 0,
                proof_replay_bytes: 0,
                history_bytes: 5,
            },
            headroom: HeadroomCharge::ZERO,
        }),
    };
    core.step(CoreEvent::BeginLand(begin), &mut effects)
        .expect("begin land");
    let emitted = effects.take();
    assert_eq!(emitted.len(), 1);
    assert!(matches!(
        emitted.first(),
        Some(Effect::ReserveUnpublishedWork {
            input: ObligationInput {
                kind: ObligationKind::OrdinaryGroup,
                ..
            },
            ..
        })
    ));
}

#[test]
fn at04_mutant_same_log_id_with_domain_repo_kind_or_pin_conflict_is_rejected_before_dedup() {
    let cases = [
        (
            variant_config(90, 1, 1, 1, LogKind::Repo),
            RefusalReason::AuthorityDomainMismatch,
        ),
        (
            variant_config(1, 1, 91, 1, LogKind::Repo),
            RefusalReason::RepoLogMismatch,
        ),
        (
            variant_config(1, 1, 1, 1, LogKind::Identity),
            RefusalReason::LogKindMismatch,
        ),
        (
            variant_config(1, 1, 1, 92, LogKind::Repo),
            RefusalReason::GenesisPinMismatch,
        ),
    ];
    for (incoming, reason) in cases {
        let mut book = LogConfigBook::new();
        let first = config(1);
        book.insert(validated(&first)).expect("first config");
        assert_eq!(
            book.insert(validated(&incoming))
                .expect_err("conflict must be rejected"),
            DomainError::refused(reason),
            "reason for conflict"
        );
        assert_eq!(book.len(), 1);
    }
}

#[test]
fn at04_mutant_same_repo_kind_era_with_different_log_id_is_rejected() {
    let incoming = variant_config(2, 77, 2, 2, LogKind::Repo);
    let mut book = LogConfigBook::new();
    let first = config(2);
    book.insert(validated(&first)).expect("first config");
    assert_eq!(
        book.insert(validated(&incoming))
            .expect_err("log id conflict"),
        DomainError::refused(RefusalReason::LogIdMismatch)
    );
}

#[test]
fn at04_mutant_profile_difference_is_conflict_not_silent_union_or_dedup() {
    let first = config(5);
    let incoming = LogConfig::new(
        first.authority_domain(),
        first.log_id(),
        first.repo_log_id(),
        first.genesis_pin(),
        ProfileSet::singleton(Profile::Strict),
        first.authority_era(),
        first.kind(),
    );
    let mut book = LogConfigBook::new();
    book.insert(validated(&first)).expect("first config");
    assert_eq!(
        book.insert(validated(&incoming))
            .expect_err("profile conflict"),
        DomainError::refused(RefusalReason::ProfileSetMismatch)
    );
}

#[test]
fn at04_mutant_prior_exact_dedup_does_not_hide_a_later_conflict() {
    let exact = config(6);
    let conflict = LogConfig::new(
        exact.authority_domain(),
        exact.log_id(),
        exact.repo_log_id(),
        GenesisPin::from_array([99; 48]),
        exact.profiles().clone(),
        exact.authority_era(),
        exact.kind(),
    );
    let result = LogConfigBook::from_configs(vec![
        validated(&exact),
        validated(&exact),
        validated(&conflict),
    ]);
    assert_eq!(
        result.expect_err("later conflict must survive exact dedup"),
        DomainError::refused(RefusalReason::GenesisPinMismatch)
    );
}

#[test]
fn at04_positive_external_pin_accepts_exact_configuration_for_every_closed_kind() {
    for kind in LogKind::ALL {
        let cfg = variant_config(31, 32, 33, 34, kind);
        let pin = cfg.external_pin();
        assert_eq!(
            pin,
            ExternalLogPin::new(
                cfg.authority_domain(),
                cfg.log_id(),
                cfg.repo_log_id(),
                cfg.genesis_pin(),
                kind,
            )
        );
        let validated_cfg = pin.validate_config(&cfg).expect("exact external pin");
        assert_eq!(validated_cfg.config(), &cfg);
        assert_eq!(
            cfg.validate_external_pin(&pin).expect("reverse validation"),
            validated_cfg
        );
        assert_eq!(LogKind::from_wire_value(kind.wire_value()), Some(kind));
        assert_eq!(kind.cert_kind_bit(), 1_u64 << (kind.wire_value() - 1));
    }
    assert!(LogKind::from_wire_value(0).is_none());
    assert!(LogKind::from_wire_value(5).is_none());
}

#[test]
fn at04_mutant_external_pin_single_field_mismatch_is_exact_refusal() {
    let cfg = config(41);
    let pin = cfg.external_pin();
    let cases = [
        (
            ExternalLogPin::new(
                domain(90),
                pin.log_id(),
                pin.repo_log_id(),
                pin.genesis_pin(),
                pin.kind(),
            ),
            RefusalReason::AuthorityDomainMismatch,
        ),
        (
            ExternalLogPin::new(
                pin.authority_domain(),
                pin.log_id(),
                repo_log_id(91),
                pin.genesis_pin(),
                pin.kind(),
            ),
            RefusalReason::RepoLogMismatch,
        ),
        (
            ExternalLogPin::new(
                pin.authority_domain(),
                pin.log_id(),
                pin.repo_log_id(),
                pin.genesis_pin(),
                LogKind::Identity,
            ),
            RefusalReason::LogKindMismatch,
        ),
        (
            ExternalLogPin::new(
                pin.authority_domain(),
                pin.log_id(),
                pin.repo_log_id(),
                genesis_pin(92),
                pin.kind(),
            ),
            RefusalReason::GenesisPinMismatch,
        ),
        (
            ExternalLogPin::new(
                pin.authority_domain(),
                log_id(93),
                pin.repo_log_id(),
                pin.genesis_pin(),
                pin.kind(),
            ),
            RefusalReason::LogIdMismatch,
        ),
    ];
    for (bad_pin, reason) in cases {
        assert_eq!(
            cfg.validate_external_pin(&bad_pin)
                .expect_err("mismatched pin must refuse"),
            DomainError::refused(reason)
        );
    }
}

#[test]
fn at04_mutant_mismatched_trusted_pin_refuses_first_admission_before_mutation() {
    let cfg = variant_config(51, 52, 53, 54, LogKind::Repo);
    let bad_pin = ExternalLogPin::new(
        domain(90),
        cfg.log_id(),
        cfg.repo_log_id(),
        cfg.genesis_pin(),
        cfg.kind(),
    );
    let mut book = LogConfigBook::new();
    assert_eq!(
        admit(&mut book, &bad_pin, &cfg).expect_err("pin mismatch must refuse admission"),
        DomainError::refused(RefusalReason::AuthorityDomainMismatch)
    );
    assert!(book.is_empty());
}

#[test]
fn at04_mutant_exact_duplicate_is_checked_against_trusted_pin_before_dedup() {
    let cfg = config(55);
    let good_pin = pin_for(&cfg);
    let mut book = LogConfigBook::new();
    assert_eq!(
        admit(&mut book, &good_pin, &cfg).expect("first insert"),
        ConfigInsertion::Inserted
    );

    let bad_pin = ExternalLogPin::new(
        cfg.authority_domain(),
        log_id(93),
        cfg.repo_log_id(),
        cfg.genesis_pin(),
        cfg.kind(),
    );
    assert_eq!(
        admit(&mut book, &bad_pin, &cfg)
            .expect_err("mismatched trusted pin must refuse before duplicate collapse"),
        DomainError::refused(RefusalReason::LogIdMismatch)
    );
    assert_eq!(book.len(), 1);
    assert_eq!(
        admit(&mut book, &good_pin, &cfg).expect("exact duplicate"),
        ConfigInsertion::Duplicate
    );
    assert_eq!(book.len(), 1);
}

#[test]
fn at04_type_widths_are_enforced_at_the_boundary() {
    assert!(AuthorityDomainId::from_slice(&[1; 15]).is_err());
    assert!(AuthorityDomainId::from_slice(&[1; 16]).is_ok());
    assert!(LogId::from_slice(&[1; 15]).is_err());
    assert!(LogId::from_slice(&[1; 16]).is_ok());
    assert!(RepoLogId::from_slice(&[1; 15]).is_err());
    assert!(RepoLogId::from_slice(&[1; 16]).is_ok());
}

#[test]
fn at04_ambiguous_unversioned_repo_lookup_is_not_imagined() {
    let first = config(7);
    let later = LogConfig::new(
        first.authority_domain(),
        LogId::from_array([70; 16]),
        first.repo_log_id(),
        first.genesis_pin(),
        first.profiles().clone(),
        AuthorityEra::new(1),
        first.kind(),
    );
    let book =
        LogConfigBook::from_configs(vec![validated(&first), validated(&later)]).expect("two eras");
    assert!(book.get_repo_log(first.repo_log_id()).is_none());
    assert_eq!(
        book.get_by_repo_kind_era(first.repo_log_id(), LogKind::Repo, AuthorityEra::GENESIS),
        Some(&first)
    );
}
