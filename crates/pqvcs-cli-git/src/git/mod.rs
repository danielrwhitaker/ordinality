//! The colocated Git bridge and its boundaries with the CLI and kernel.

#[doc(hidden)]
pub mod atomic_write;
pub mod attributes;
pub mod binary;
pub mod colocate;
pub mod config;
pub mod convert;
pub mod drift;
pub mod export;
pub mod import;
pub mod index;
pub mod lfs;
pub mod mapping;
pub mod objects;
pub mod refs;
pub mod remotes;
pub mod submodule;
pub mod sync;
pub mod validate;

pub use pqvcs_cli_bridge_api::GitUnavailablePolicy;

/// Builds the `CliError` returned when Git is unavailable under
/// [`GitUnavailablePolicy::Fail`].
pub(crate) fn git_unavailable_error(reason: &'static str) -> pqvcs_cli_core::CliError {
    pqvcs_cli_core::CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.to_owned(),
    }
}

/// Maximum size for Git configuration files (`.git/config`, global/system configs).
pub use pqvcs_cli_core::wc::MAX_GIT_CONFIG_BYTES;
/// Maximum size for `.git/shallow`.
#[doc(hidden)]
pub const MAX_SHALLOW_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for Git exclude files (`.git/info/exclude`, `core.excludesFile`).
pub use pqvcs_cli_core::wc::MAX_EXCLUDE_FILE_BYTES;
/// Maximum size for Git attributes files (`.git/info/attributes`, `core.attributesFile`).
#[doc(hidden)]
pub const MAX_ATTRIBUTES_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for `.ord/git/config`.
#[doc(hidden)]
pub const MAX_BRIDGE_CONFIG_BYTES: u64 = 1024 * 1024;
/// Maximum size for `.ord/git/export-pending`.
pub const MAX_EXPORT_MARKER_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for `.ord/git/mapping-cache`.
#[doc(hidden)]
pub const MAX_MAPPING_CACHE_BYTES: u64 = 16 * 1024 * 1024;
