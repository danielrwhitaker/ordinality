//! `pqvcs-server-sim-test-support`: dev-only shared test helpers for
//! `pqvcs-server-sim` integration tests.
//!
//! This crate is never a normal or build dependency of any production crate.

#![forbid(unsafe_code)]
#![allow(
    dead_code,
    unused_imports,
    unused_macros,
    missing_docs,
    missing_debug_implementations,
    clippy::new_without_default,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-server-sim-test-support is dev-only and must never be compiled into a release build"
);

use pqvcs_server_foundation::config::{
    AuthorityEra, ExternalLogPin, LogConfig, LogKind, ProfileSet, ValidatedLogConfig,
};
use pqvcs_server_foundation::id::{AuthorityDomainId, Digest48, GenesisPin, LogId, RepoLogId};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_identity::sign::{
    CheckpointStatement, CompositeRootSecret, HssL1RootSecret, LandReceipt, TypedRootKey,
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

pub mod acl;
pub mod client_freshness;
pub mod closure_backup;
pub mod delivery;
pub mod encoding;
pub mod git_closure_privacy;
pub mod helpers;
pub mod hosted;
pub mod m6_signed_proof;
pub mod m6_signed_proof_cache;
pub mod monitor_f3;
pub mod operations;
pub mod prepare;
pub mod publication;
pub mod real_os_temp;
pub mod release_closure;
pub mod stop_observation;
pub mod storage;
pub mod test_keys;
pub mod tombstones;
pub mod unpublished_work;

pub use closure_backup::{b, list};
pub use helpers::{
    charge, root_of, scope, AcceptMarkers, FoldHasher, RingNativeHasher, SharedStorage,
};
pub use real_os_temp::RealOsTestDir;

/// Threads bounded parallel integration test pools use:
/// `ORD_TEST_WORKERS` when set, else at most 2 under `cargo-nextest` (matching
/// `threads-required = 2` in `.config/nextest.toml` so sharded tests do not
/// oversubscribe host cores), else the machine's parallelism capped at 8.
pub fn workers() -> usize {
    if let Some(override_count) = std::env::var("ORD_TEST_WORKERS")
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count;
    }
    if std::env::var_os("NEXTEST").is_some_and(|value| !value.is_empty()) {
        return std::thread::available_parallelism().map_or(2, |n| n.get().min(2));
    }
    std::thread::available_parallelism().map_or(4, |n| n.get().min(8))
}
