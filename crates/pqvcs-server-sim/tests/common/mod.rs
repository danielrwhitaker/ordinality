#![allow(dead_code)]

use pqvcs_server_core::{
    AuthorityDomainId, AuthorityEra, CheckpointStatement, CompositeRootSecret, Digest48,
    ExternalLogPin, GenesisPin, HssL1RootSecret, LandReceipt, LogConfig, LogId, LogKind,
    ProfileSet, RepoLogId, TimeIntervalMs, TypedRootKey, ValidatedLogConfig,
};

pub fn domain(byte: u8) -> AuthorityDomainId {
    AuthorityDomainId::from_array([byte; 16])
}

pub fn log_id(byte: u8) -> LogId {
    LogId::from_array([byte; 16])
}

pub fn repo_log_id(byte: u8) -> RepoLogId {
    RepoLogId::from_array([byte; 16])
}

pub fn genesis_pin(byte: u8) -> GenesisPin {
    GenesisPin::from_array([byte; 48])
}

pub fn digest(byte: u8) -> Digest48 {
    Digest48::from_array([byte; 48])
}

pub fn config(byte: u8) -> LogConfig {
    LogConfig::new(
        domain(byte),
        log_id(byte),
        repo_log_id(byte),
        genesis_pin(byte),
        ProfileSet::all(),
        AuthorityEra::GENESIS,
        LogKind::Repo,
    )
}

pub fn validated_config(byte: u8) -> ValidatedLogConfig {
    let cfg = config(byte);
    let pin = ExternalLogPin::new(
        domain(byte),
        log_id(byte),
        repo_log_id(byte),
        genesis_pin(byte),
        LogKind::Repo,
    );
    pin.validate_config(&cfg).expect("matching test pin")
}

pub fn composite_key(byte: u8) -> TypedRootKey {
    TypedRootKey::Composite(
        CompositeRootSecret::from_slice(&[byte; 96]).expect("valid composite test secret"),
    )
}

pub fn hss_key(byte: u8) -> TypedRootKey {
    TypedRootKey::HssL1(HssL1RootSecret::from_slice(&[byte; 64]).expect("valid hss test secret"))
}

pub fn checkpoint(byte: u8) -> CheckpointStatement {
    CheckpointStatement::new(
        log_id(byte),
        7,
        digest(byte.wrapping_add(1)),
        AuthorityEra::GENESIS,
        Some(TimeIntervalMs::new(100, 200).expect("ordered interval")),
    )
}

pub fn receipt(byte: u8) -> LandReceipt {
    LandReceipt::new(
        repo_log_id(byte),
        log_id(byte),
        3,
        digest(byte.wrapping_add(2)),
        digest(byte.wrapping_add(3)),
        AuthorityEra::GENESIS,
    )
}

pub mod client_freshness;
pub mod closure_backup;
pub mod git_closure_privacy;
pub mod helpers;
pub mod monitor_f3;
pub mod prepare;
pub mod stop_observation;
pub mod tombstones;

pub use closure_backup::{b, fill_id, list};
pub use helpers::{
    charge, root_of, scope, AcceptMarkers, FoldHasher, RingNativeHasher, SharedStorage,
};
