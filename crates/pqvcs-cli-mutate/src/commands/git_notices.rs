//! Shared Git colocation interop notice formatting for `ord init` and `ord git colocate`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::git::config::GitConfig;
use crate::git::{lfs, submodule};
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::tree::{flatten, EmptyDirs};

/// Inspects a newly initialized or colocated repository for active Git hooks,
/// submodules, and Git LFS pointers, returning actionable opt-in guidance when
/// any are detected.
pub fn format_colocation_interop_notices(
    repo: &Repo,
    idx: &OpIndex,
    git_dir: Option<&Path>,
    git_config: Option<&GitConfig>,
) -> Result<String, CliError> {
    let mut out = String::new();
    if !repo.config().git_hooks {
        let detected_hooks = match (git_dir, git_config) {
            (Some(git_dir), Some(config)) => crate::hooks::detect_git_hooks_in(
                repo.root(),
                git_dir,
                config.hooks_path.as_deref(),
            ),
            _ => crate::hooks::detect_git_hooks(repo.root()),
        };
        if !detected_hooks.is_empty() {
            let _ = writeln!(
                out,
                "note: detected Git hooks ({}); run `ord config set git_hooks true` to enable them during `ord save` and `ord git push`",
                detected_hooks.join(", ")
            );
        }
    }

    let Some(view_id) = idx.current_view() else {
        return Ok(out);
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let tree = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut entries = BTreeMap::new();
    flatten(repo.store(), &tree, &mut entries, None, EmptyDirs::Omit)?;

    let submodules = submodule::report(repo.store(), repo.root(), &entries)?;
    if !submodules.is_empty() {
        let noun = if submodules.len() == 1 {
            "submodule"
        } else {
            "submodules"
        };
        let _ = writeln!(
            out,
            "note: detected {} Git {noun}; run `ord git submodule update --init` to manage them with automatic sync",
            submodules.len()
        );
    }

    let lfs_count = lfs::count_pointers(repo.store(), &entries);
    if lfs_count > 0 {
        let noun = if lfs_count == 1 {
            "pointer"
        } else {
            "pointers"
        };
        let _ = writeln!(
            out,
            "note: detected {lfs_count} Git LFS {noun}; run `ord git lfs pull` to fetch objects (and `ord config set git_hooks true` for `pre-push` uploads)"
        );
    }

    Ok(out)
}
