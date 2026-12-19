//! The working copy: scanning, ignore rules, portability, the WC_State cache,
//! checkout and conflict files (Requirements 8, 9, 10).

pub mod checkout;
pub mod conflict;
pub mod ignore;
pub mod overlay;
pub mod portable;
pub mod scan;
pub mod state;
pub(crate) mod tree;

/// Builds a hierarchical [`Tree`](pqvcs_kernel::history::Tree) from a flat
/// path map for integration tests.
#[cfg(feature = "test-utils")]
pub use tree::build_tree;
