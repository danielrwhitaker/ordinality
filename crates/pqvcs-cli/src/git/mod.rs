//! The colocated Git bridge and its boundaries with the CLI and kernel.

pub mod attributes;
pub mod binary;
pub mod colocate;
pub mod config;
pub mod convert;
pub mod drift;
pub mod export;
pub mod import;
pub mod index;
pub mod mapping;
pub mod objects;
pub mod refs;
pub mod sync;

/// Maximum size for Git configuration files (`.git/config`, global/system configs).
pub(crate) const MAX_GIT_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for `.git/shallow`.
pub(crate) const MAX_SHALLOW_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for Git exclude files (`.git/info/exclude`, `core.excludesFile`).
pub(crate) const MAX_EXCLUDE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for Git attributes files (`.git/info/attributes`, `core.attributesFile`).
pub(crate) const MAX_ATTRIBUTES_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum size for `.sor/git/config`.
pub(crate) const MAX_BRIDGE_CONFIG_BYTES: u64 = 1024 * 1024;
/// Maximum size for `.sor/git/export-pending`.
pub(crate) const MAX_EXPORT_MARKER_BYTES: u64 = 4 * 1024 * 1024;
