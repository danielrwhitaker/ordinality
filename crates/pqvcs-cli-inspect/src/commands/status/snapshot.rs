//! Snapshot tree state reuse for `ord status`.

use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::integrate::load_change;
use crate::commands::BridgeContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::state::FlatEntries;
use crate::wc::tree::{EmptyDirs, TreeCache};

pub(super) struct ResolvedStatusSnapshot<'a> {
    pub(super) view: View,
    pub(super) change: Change,
    pub(super) cache: TreeCache<'a>,
    pub(super) current_entries: FlatEntries,
}

pub(super) fn resolve_status_snapshot<'a>(
    repo: &Repo,
    store: &'a dyn ObjectStore,
    idx: &OpIndex,
    view_override: Option<View>,
    bridge: &mut BridgeContext,
) -> Result<ResolvedStatusSnapshot<'a>, CliError> {
    let view = match view_override {
        Some(view) => view,
        None => {
            let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
                "status needs the init operation first",
            ))?;
            if let Some(snapshot) = bridge
                .take_snapshot_tree()
                .filter(|snapshot| snapshot.view_id == *view_id)
            {
                let mut cache = TreeCache::with_cached_trees(store, snapshot.cached_trees);
                let mut entries = snapshot.entries;
                // Preserve EmptyDirs::Omit semantics: filter out empty-directory
                // markers that the snapshot scan retained under EmptyDirs::Keep.
                let mut empty_dir_paths = Vec::new();
                for (path, entry) in entries.iter() {
                    if entry.kind == EntryKind::Directory && cache.is_empty_dir_entry(entry)? {
                        empty_dir_paths.push(path.to_vec());
                    }
                }
                for path in &empty_dir_paths {
                    entries.remove(path);
                }
                return Ok(ResolvedStatusSnapshot {
                    view: snapshot.view,
                    change: snapshot.working_copy,
                    cache,
                    current_entries: entries,
                });
            }
            load_view(store, view_id)?
        }
    };
    let change = load_change(store, repo.workspace_working_copy(&view)?)?;
    let mut cache = TreeCache::new(store);
    let mut current_entries = FlatEntries::new();
    cache.flatten_entries(&change.tree, &mut current_entries, None, EmptyDirs::Omit)?;
    Ok(ResolvedStatusSnapshot {
        view,
        change,
        cache,
        current_entries,
    })
}
