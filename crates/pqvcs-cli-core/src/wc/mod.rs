//! Core working-copy data structures: portability, tree building, WC_State,
//! conflict rendering, 3-way text merge, ignore rules, and file-kind checks.

pub mod conflict;
pub mod file_kind;
pub mod ignore;
pub mod merge;
pub mod myers;
pub mod portable;
pub mod state;
/// Cached Merkle tree flattening, diffing, and splicing helpers.
pub mod tree;
mod tree_empty_diff;
mod tree_inspect;
#[doc(hidden)]
pub mod tree_snapshot;

/// Builds a hierarchical [`Tree`](pqvcs_kernel::history::Tree) from a flat
/// path map.
pub use tree::build_tree;

/// Description written on rescue commits created before destructive checkout
/// or bridge sync operations.
pub const RESCUE_DESCRIPTION: &[u8] = b"rescued by ord before checkout";

/// Maximum size for Git configuration files (`.git/config`, global/system configs).
pub const MAX_GIT_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum size for Git exclude files (`.git/info/exclude`, `core.excludesFile`).
pub const MAX_EXCLUDE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Git's working-copy rules for one Snapshot (Requirements 11.1, 11.3).
///
/// Computed by `pqvcs-cli-git` when a repository is colocated and passed into
/// `pqvcs-cli-wc`'s scanner so the working-copy engine has zero dependency on
/// the Git bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitWcRules {
    /// Read a plain file whose bytes equal a symlink's target back as that
    /// symlink: always on Windows, elsewhere when `core.symlinks` is false.
    pub symlinks_as_files: bool,
    /// Match `.gitignore` and Git exclude patterns ASCII case-insensitively
    /// when `core.ignorecase` is true in the colocated Git configuration.
    pub ignore_case: bool,
    /// Skip-worktree paths Git's sparse checkout marked, excluding the
    /// Bridge's own marks.
    pub sparse: Vec<Vec<u8>>,
    /// Pre-resolved Git exclude files (lowest precedence first) supplied by
    /// `pqvcs-cli-git` from cached `GitConfig`. `None` tells `pqvcs-cli-wc` to
    /// fall back to [`ignore::git_excludes`].
    pub excludes: Option<Vec<(ignore::ExcludeSource, std::path::PathBuf)>>,
}

#[allow(clippy::derivable_impls)]
impl Default for GitWcRules {
    fn default() -> Self {
        Self {
            symlinks_as_files: cfg!(windows),
            ignore_case: false,
            sparse: Vec::new(),
            excludes: None,
        }
    }
}
