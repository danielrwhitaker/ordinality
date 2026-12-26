//! The working copy: scanning, ignore rules, portability, the WC_State cache,
//! checkout, overlay, tree merge, and conflict files (Requirements 8, 9, 10).

pub mod checkout;
pub mod overlay;
pub mod scan;
pub mod tree_merge;

pub use pqvcs_cli_core::wc::{
    build_tree, conflict, file_kind, ignore, merge, myers, portable, state, tree, GitWcRules,
    MAX_EXCLUDE_FILE_BYTES, MAX_GIT_CONFIG_BYTES, RESCUE_DESCRIPTION,
};
