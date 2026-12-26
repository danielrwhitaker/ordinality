//! `pqvcs-build-firewall`: executable M4 build-boundary checks.
//!
//! The crate reads the workspace manifest, the resolved `cargo metadata`
//! normal/build dependency graph and the workspace sources. It is read-only:
//! violations are reported as typed values and never by changing the checkout.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod capability;
mod error;
#[doc(hidden)]
pub mod firewall;
#[doc(hidden)]
pub mod json;
#[doc(hidden)]
pub mod license;
#[doc(hidden)]
pub mod lockfile;
#[doc(hidden)]
pub mod metadata;
#[doc(hidden)]
pub mod policy;
#[doc(hidden)]
pub mod precomputed;
#[cfg(feature = "provenance")]
pub mod provenance;
mod qualification;
pub mod regular_file;
mod repro;
mod scan_targets;
#[doc(hidden)]
pub mod toml_input;

pub use error::FirewallError;
pub use firewall::{
    analyze_workspace_inputs, check_workspace, check_workspace_offline, AnalysisReport,
    BoundaryRule, SourceFile, Violation,
};
pub use precomputed::{
    check_workspace_with_metadata_path, check_workspace_with_precomputed_graph, PrecomputedGraph,
    PRECOMPUTED_GRAPH_ENV,
};
#[cfg(feature = "provenance")]
pub use provenance::{
    attest_closure, attest_locked_graph, AttestedPackage, ClosurePackage, GraphAttestation,
    ProvenanceRefusal, SourceArchive, SourceReader,
};
pub use qualification::{
    qualify_locked_graph, LockedGraphPermit, QualificationRefusal, QualificationReport,
    ReproducibilityStatus,
};
pub use repro::{
    compare_builds, BuildRecord, ReproRefusal, ReproducibleRelease, REQUIRED_INPUT_KEYS,
};
