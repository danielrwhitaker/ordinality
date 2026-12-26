//! Structural three-way directory diff for Git HEAD moves.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use super::super::convert::FilterState;
use super::{
    attribute_probe_tree_inner, available_commit_root_tree, check_entry_name, convert,
    convert_git_leaf, foreign_warning, is_supported_git_mode, join, load, object,
    parse_commit_body, print_warning, store, validate_git_tree_budget, AttributeScratch,
    Attributes, AttributesLoader, CatFile, CliError, EntryKind, FilterReusePolicy, ForeignEntry,
    Git, GitCommitRecord, GitConfig, GitId, GitObjectType, ImportCaches, KernelError, Mapping,
    ObjectId, ObjectStore, Origin, ParsedGitTreeCache, ProbeCache, ProbeOutcome, Repo, Tree,
    TreeBudget, TreeBudgetCache, TreeEntry,
};
#[cfg(debug_assertions)]
use super::{
    record_checkout_move_git_tree_read, record_checkout_move_ord_tree_load, CheckoutMoveScope,
};
use crate::git::objects::GitTreeEntry;

/// Controls whether `checkout_tree_for_move` may reuse entries from
/// `fallback_tree` (`parent_change.tree`) instead of re-converting Git leaves.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub enum TargetTreeReuse<'a> {
    /// Fail closed: never copy entries from `fallback_tree` during normal move
    /// checkout.
    Disabled,
    /// `new_commit` was converted in the same import run, so `fallback_tree` is
    /// guaranteed fresh for the current filter configuration.
    FreshInRun,
    /// Verify `fallback_tree` against persisted [`FilterState`] and the current
    /// driver fingerprints via [`FilterReusePolicy`].
    Verify {
        filter_state: &'a FilterState,
        driver_fingerprints: &'a BTreeMap<Vec<u8>, String>,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) fn checkout_head_move(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    git: &Git,
    cfg: &GitConfig,
    cat_file: &mut CatFile,
    mapping: &Mapping,
    imported: &HashMap<GitId, ObjectId>,
    imported_foreign: &HashMap<GitId, Vec<ForeignEntry>>,
    old_commit: Option<&GitId>,
    new_commit: &GitId,
    old_working_tree: &ObjectId,
    fallback_tree: &ObjectId,
    caches: &mut ImportCaches,
) -> Result<ObjectId, CliError> {
    let (new_commit_has_foreign, new_commit_observed) =
        if let Some(foreign) = imported_foreign.get(new_commit) {
            (!foreign.is_empty(), true)
        } else if let Some(record_id) = mapping.commit_record(new_commit) {
            let record = load::<GitCommitRecord>(object_store, record_id)?;
            (
                !record.foreign_entries().is_empty(),
                record.origin == Origin::Observed,
            )
        } else {
            (true, false)
        };
    let target_reuse = if imported.contains_key(new_commit) {
        TargetTreeReuse::FreshInRun
    } else if new_commit_observed {
        TargetTreeReuse::Verify {
            filter_state: &caches.filter_state,
            driver_fingerprints: &caches.driver_fingerprints,
        }
    } else {
        // An Origin::Exported commit's Ordinality tree holds the bytes saved in
        // Ordinality rather than what `git checkout` produces after smudge/EOL
        // conversion (for example under `core.autocrlf = true`).
        TargetTreeReuse::Disabled
    };
    checkout_tree_for_move(
        repo,
        object_store,
        git,
        cfg,
        cat_file,
        &caches.empty_tree,
        CheckoutMove {
            old_commit,
            new_commit,
            old_working_tree,
            fallback_tree,
            target_reuse,
            new_commit_has_foreign,
        },
        &mut caches.probe_cache,
        &mut caches.budget_cache,
        &mut caches.tree_cache,
        &mut caches.attrs_loader,
        &mut caches.scratch,
    )
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct CheckoutMove<'a> {
    #[doc(hidden)]
    pub old_commit: Option<&'a GitId>,
    #[doc(hidden)]
    pub new_commit: &'a GitId,
    #[doc(hidden)]
    pub old_working_tree: &'a ObjectId,
    #[doc(hidden)]
    pub fallback_tree: &'a ObjectId,
    #[doc(hidden)]
    pub target_reuse: TargetTreeReuse<'a>,
    #[doc(hidden)]
    pub new_commit_has_foreign: bool,
}

fn expected_leaf_kind(mode: u64) -> Option<EntryKind> {
    match mode {
        0o100644 | 0o100664 => Some(EntryKind::File),
        0o100755 => Some(EntryKind::Executable),
        0o120000 => Some(EntryKind::Symlink),
        0o160000 => Some(EntryKind::Submodule),
        _ => None,
    }
}

fn reusable_target_leaf(target_ord: Option<TreeEntry>, new_e: &GitTreeEntry) -> Option<TreeEntry> {
    let entry = target_ord?;
    let expected_kind = expected_leaf_kind(new_e.mode)?;
    if entry.kind == expected_kind && entry.name == new_e.name {
        Some(entry)
    } else {
        None
    }
}

enum MoveOutcome {
    Tree(ObjectId),
    MissingOldTree,
}

struct PendingMoveEntry {
    name: Vec<u8>,
    old_git: Option<GitTreeEntry>,
    new_git: Option<GitTreeEntry>,
    old_wc: Option<TreeEntry>,
    target_ord: Option<TreeEntry>,
}

struct MoveFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    old_wc_id: Option<ObjectId>,
    old_wc_entries: Option<Vec<TreeEntry>>,
    /// If the parent had a local-only non-directory entry at `parent_name`,
    /// keep it here until we know whether this directory contains any updated
    /// target leaf. If `!has_updated_target`, the local entry wins.
    old_wc_leaf_on_conflict: Option<TreeEntry>,
    new_git_present: bool,
    new_git_has_representable: bool,
    has_updated_target: bool,
    need_updated_target: bool,
    pending: std::vec::IntoIter<PendingMoveEntry>,
    out_entries: Vec<TreeEntry>,
}

struct ChildMoveStep {
    name: Vec<u8>,
    path: Vec<u8>,
    depth: usize,
    old_git: Option<GitId>,
    new_git: Option<GitId>,
    old_wc: Option<ObjectId>,
    target_ord: Option<ObjectId>,
    old_wc_leaf_on_conflict: Option<TreeEntry>,
    need_updated_target: bool,
}

struct MoveCheckout<'a> {
    repo: &'a Repo,
    store: &'a dyn ObjectStore,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
    reader: &'a mut CatFile,
    budget_cache: &'a mut TreeBudgetCache,
    tree_cache: &'a mut ParsedGitTreeCache,
    empty_tree: &'a ObjectId,
    new_commit: &'a GitId,
    scratch: &'a mut AttributeScratch,
    old_budget: TreeBudget,
    new_budget: TreeBudget,
    wc_budget: TreeBudget,
    target_budget: TreeBudget,
    warnings: Vec<String>,
}

impl MoveCheckout<'_> {
    fn maybe_warn_foreign(&mut self, path: &[u8]) {
        if let Some(warning) = foreign_warning(path, self.new_commit) {
            self.warnings.push(warning);
        }
    }

    /// Checks whether a foreign (invalid-name) Git directory contains at least
    /// one leaf that differs from `old_dir`. Only called when an ancestor in
    /// `old_working_tree` is a local-only non-directory entry whose conflict
    /// decision depends on whether `new_dir` has any updated target leaf.
    fn foreign_dir_has_updated_leaf(
        &mut self,
        old_dir: Option<GitId>,
        new_dir: GitId,
        depth: usize,
        prefix_len: usize,
    ) -> Result<Option<bool>, CliError> {
        let mut work = vec![(old_dir, new_dir, depth, prefix_len)];
        while let Some((old_id, new_id, d, p_len)) = work.pop() {
            if old_id.as_ref() == Some(&new_id) {
                continue;
            }
            self.new_budget.check_depth(d)?;
            #[cfg(debug_assertions)]
            record_checkout_move_git_tree_read();
            let new_entries =
                self.tree_cache
                    .get_or_parse(self.reader, self.cfg.object_format, &new_id)?;
            self.new_budget
                .enter_raw(d, p_len, new_entries.iter().map(|e| e.name.len()))?;

            let old_map: HashMap<Vec<u8>, (u64, GitId)> = if let Some(oid) = old_id {
                self.old_budget.check_depth(d)?;
                #[cfg(debug_assertions)]
                record_checkout_move_git_tree_read();
                match self.tree_cache.get_or_parse_optional(
                    self.reader,
                    self.cfg.object_format,
                    &oid,
                )? {
                    None => return Ok(None),
                    Some(old_entries) => {
                        self.old_budget.enter_raw(
                            d,
                            p_len,
                            old_entries.iter().map(|e| e.name.len()),
                        )?;
                        old_entries
                            .iter()
                            .map(|e| (e.name.clone(), (e.mode, e.id.clone())))
                            .collect()
                    }
                }
            } else {
                HashMap::new()
            };

            let child_depth = d.saturating_add(1);
            let sep_len = p_len.saturating_add(usize::from(p_len > 0));
            for entry in new_entries.iter() {
                let old_entry = old_map.get(&entry.name);
                if entry.mode == 0o040000 {
                    let child_old = old_entry
                        .filter(|(m, _)| *m == 0o040000)
                        .map(|(_, id)| id.clone());
                    if child_old.as_ref() != Some(&entry.id) {
                        work.push((
                            child_old,
                            entry.id.clone(),
                            child_depth,
                            sep_len.saturating_add(entry.name.len()),
                        ));
                    }
                } else if old_entry != Some(&(entry.mode, entry.id.clone())) {
                    return Ok(Some(true));
                }
            }
        }
        Ok(Some(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn enter_dir(
        &mut self,
        parent_name: Option<Vec<u8>>,
        prefix: Vec<u8>,
        depth: usize,
        old_git: Option<GitId>,
        new_git: Option<GitId>,
        old_wc: Option<ObjectId>,
        target_ord: Option<ObjectId>,
        old_wc_leaf_on_conflict: Option<TreeEntry>,
        need_updated_target: bool,
    ) -> Result<Option<MoveFrame>, CliError> {
        let new_git_present = new_git.is_some();
        let new_entries: Option<Rc<[GitTreeEntry]>> = if let Some(ref new_id) = new_git {
            if old_git.is_none() {
                validate_git_tree_budget(
                    self.reader,
                    self.cfg.object_format,
                    new_id,
                    &prefix,
                    true,
                    self.budget_cache,
                    self.tree_cache,
                )?;
            }
            self.new_budget.check_depth(depth)?;
            #[cfg(debug_assertions)]
            record_checkout_move_git_tree_read();
            let entries =
                self.tree_cache
                    .get_or_parse(self.reader, self.cfg.object_format, new_id)?;
            self.new_budget
                .enter_raw(depth, prefix.len(), entries.iter().map(|e| e.name.len()))?;
            Some(entries)
        } else {
            None
        };

        let new_git_has_representable = new_entries.as_ref().is_some_and(|entries| {
            entries
                .iter()
                .any(|e| check_entry_name(&e.name).is_ok() && is_supported_git_mode(e.mode))
        });

        let old_entries: Option<Rc<[GitTreeEntry]>> = match (&old_git, &new_git) {
            (Some(old_id), Some(new_id)) if old_id == new_id => new_entries.as_ref().map(Rc::clone),
            (Some(old_id), _) => {
                self.old_budget.check_depth(depth)?;
                #[cfg(debug_assertions)]
                record_checkout_move_git_tree_read();
                match self.tree_cache.get_or_parse_optional(
                    self.reader,
                    self.cfg.object_format,
                    old_id,
                )? {
                    None => return Ok(None),
                    Some(entries) => {
                        self.old_budget.enter_raw(
                            depth,
                            prefix.len(),
                            entries.iter().map(|e| e.name.len()),
                        )?;
                        Some(entries)
                    }
                }
            }
            (None, _) => None,
        };

        let old_wc_entries = if let Some(ref wc_id) = old_wc {
            #[cfg(debug_assertions)]
            record_checkout_move_ord_tree_load();
            let wc_tree: Tree = load(self.store, wc_id)?;
            self.wc_budget.enter(&wc_tree, &prefix)?;
            Some(wc_tree.entries().to_vec())
        } else {
            None
        };

        let target_ord_entries = if let Some(ref target_id) = target_ord {
            #[cfg(debug_assertions)]
            record_checkout_move_ord_tree_load();
            let target_tree: Tree = load(self.store, target_id)?;
            self.target_budget.enter(&target_tree, &prefix)?;
            Some(target_tree.entries().to_vec())
        } else {
            None
        };

        #[derive(Default)]
        struct MergedMoveEntry {
            old_git: Option<GitTreeEntry>,
            new_git: Option<GitTreeEntry>,
            old_wc: Option<TreeEntry>,
            target_ord: Option<TreeEntry>,
        }

        let mut merged: BTreeMap<Vec<u8>, MergedMoveEntry> = BTreeMap::new();
        if let Some(entries) = old_entries {
            for entry in entries.iter() {
                merged.entry(entry.name.clone()).or_default().old_git = Some(entry.clone());
            }
        }
        if let Some(entries) = new_entries {
            for entry in entries.iter() {
                merged.entry(entry.name.clone()).or_default().new_git = Some(entry.clone());
            }
        }
        if let Some(ref wc_list) = old_wc_entries {
            for entry in wc_list {
                merged.entry(entry.name.clone()).or_default().old_wc = Some(entry.clone());
            }
        }
        if let Some(ref target_list) = target_ord_entries {
            for entry in target_list {
                if let Some(slot) = merged.get_mut(&entry.name) {
                    slot.target_ord = Some(entry.clone());
                }
            }
        }

        let pending: Vec<PendingMoveEntry> = merged
            .into_iter()
            .map(|(name, slot)| PendingMoveEntry {
                name,
                old_git: slot.old_git,
                new_git: slot.new_git,
                old_wc: slot.old_wc,
                target_ord: slot.target_ord,
            })
            .collect();

        Ok(Some(MoveFrame {
            parent_name,
            prefix,
            depth,
            old_wc_id: old_wc,
            old_wc_entries,
            old_wc_leaf_on_conflict,
            new_git_present,
            new_git_has_representable,
            has_updated_target: false,
            need_updated_target,
            pending: pending.into_iter(),
            out_entries: Vec::new(),
        }))
    }

    fn run(
        &mut self,
        old_git_tree: Option<GitId>,
        new_git_tree: GitId,
        old_working_tree: ObjectId,
        target_tree: Option<ObjectId>,
    ) -> Result<MoveOutcome, CliError> {
        let Some(root) = self.enter_dir(
            None,
            Vec::new(),
            0,
            old_git_tree,
            Some(new_git_tree),
            Some(old_working_tree),
            target_tree,
            None,
            false,
        )?
        else {
            return Ok(MoveOutcome::MissingOldTree);
        };
        let mut stack = vec![root];

        loop {
            let mut next_child: Option<ChildMoveStep> = None;
            let mut missing_old_tree = false;

            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty move checkout stack"));
                };
                for item in frame.pending.by_ref() {
                    let path = join(&frame.prefix, &item.name);
                    let valid_name = check_entry_name(&item.name).is_ok();

                    if !valid_name {
                        if let Some(new_e) = item.new_git {
                            self.maybe_warn_foreign(&path);
                            if frame.need_updated_target && !frame.has_updated_target {
                                let same = item
                                    .old_git
                                    .as_ref()
                                    .is_some_and(|o| o.mode == new_e.mode && o.id == new_e.id);
                                if !same {
                                    if new_e.mode == 0o040000 {
                                        let old_dir = item
                                            .old_git
                                            .filter(|o| o.mode == 0o040000)
                                            .map(|o| o.id);
                                        match self.foreign_dir_has_updated_leaf(
                                            old_dir,
                                            new_e.id,
                                            frame.depth.saturating_add(1),
                                            path.len(),
                                        )? {
                                            None => {
                                                missing_old_tree = true;
                                                break;
                                            }
                                            Some(true) => frame.has_updated_target = true,
                                            Some(false) => {}
                                        }
                                    } else {
                                        frame.has_updated_target = true;
                                    }
                                }
                            }
                        }
                        continue;
                    }

                    let old_is_dir = item.old_git.as_ref().is_some_and(|e| e.mode == 0o040000);
                    let new_is_dir = item.new_git.as_ref().is_some_and(|e| e.mode == 0o040000);

                    match (item.old_git, item.new_git) {
                        // Case 1: local-only entry in old_working_tree.
                        (None, None) => {
                            if let Some(wc_e) = item.old_wc
                                && (wc_e.kind != EntryKind::Directory
                                    || wc_e.target != *self.empty_tree)
                            {
                                frame.out_entries.push(wc_e);
                            }
                        }

                        // Case 2: new Git leaf added.
                        (None, Some(new_e)) if !new_is_dir => {
                            frame.has_updated_target = true;
                            if is_supported_git_mode(new_e.mode) {
                                let converted = match reusable_target_leaf(item.target_ord, &new_e)
                                {
                                    Some(reused) => reused,
                                    None => convert_git_leaf(
                                        self.repo,
                                        self.store,
                                        self.git,
                                        self.cfg,
                                        self.attrs,
                                        self.reader,
                                        self.scratch,
                                        &path,
                                        &new_e,
                                    )?,
                                };
                                frame.out_entries.push(converted);
                            } else {
                                self.maybe_warn_foreign(&path);
                            }
                        }

                        // Case 3: new Git directory added.
                        (None, Some(new_e)) => {
                            let (wc_dir, wc_leaf) = match item.old_wc {
                                Some(wc_e) if wc_e.kind == EntryKind::Directory => {
                                    (Some(wc_e.target), None)
                                }
                                Some(wc_e) => (None, Some(wc_e)),
                                None => (None, None),
                            };
                            let target_dir = item
                                .target_ord
                                .filter(|e| e.kind == EntryKind::Directory)
                                .map(|e| e.target);
                            let need = frame.need_updated_target || wc_leaf.is_some();
                            next_child = Some(ChildMoveStep {
                                name: item.name,
                                path,
                                depth: frame.depth.saturating_add(1),
                                old_git: None,
                                new_git: Some(new_e.id),
                                old_wc: wc_dir,
                                target_ord: target_dir,
                                old_wc_leaf_on_conflict: wc_leaf,
                                need_updated_target: need,
                            });
                            break;
                        }

                        // Case 4: Git leaf deleted.
                        (Some(_), None) if !old_is_dir => {
                            // Keep a local directory that replaced the deleted Git file.
                            if let Some(wc_e) = item.old_wc
                                && wc_e.kind == EntryKind::Directory
                                && wc_e.target != *self.empty_tree
                            {
                                frame.out_entries.push(wc_e);
                            }
                        }

                        // Case 5: Git leaf -> Git leaf.
                        (Some(old_e), Some(new_e)) if !old_is_dir && !new_is_dir => {
                            if old_e.mode == new_e.mode && old_e.id == new_e.id {
                                // Unchanged leaf: preserve old_working_tree entry as-is.
                                if let Some(wc_e) = item.old_wc
                                    && (wc_e.kind != EntryKind::Directory
                                        || wc_e.target != *self.empty_tree)
                                {
                                    frame.out_entries.push(wc_e);
                                }
                            } else {
                                // Changed leaf: replace any old_working_tree entry.
                                frame.has_updated_target = true;
                                if is_supported_git_mode(new_e.mode) {
                                    let converted =
                                        match reusable_target_leaf(item.target_ord, &new_e) {
                                            Some(reused) => reused,
                                            None => convert_git_leaf(
                                                self.repo,
                                                self.store,
                                                self.git,
                                                self.cfg,
                                                self.attrs,
                                                self.reader,
                                                self.scratch,
                                                &path,
                                                &new_e,
                                            )?,
                                        };
                                    frame.out_entries.push(converted);
                                } else {
                                    self.maybe_warn_foreign(&path);
                                }
                            }
                        }

                        // Case 6: Git leaf -> Git directory.
                        (Some(_), Some(new_e)) if !old_is_dir && new_is_dir => {
                            // Old Git leaf was removed, so any old_wc leaf at `path` is removed.
                            let wc_dir = item
                                .old_wc
                                .filter(|e| e.kind == EntryKind::Directory)
                                .map(|e| e.target);
                            let target_dir = item
                                .target_ord
                                .filter(|e| e.kind == EntryKind::Directory)
                                .map(|e| e.target);
                            next_child = Some(ChildMoveStep {
                                name: item.name,
                                path,
                                depth: frame.depth.saturating_add(1),
                                old_git: None,
                                new_git: Some(new_e.id),
                                old_wc: wc_dir,
                                target_ord: target_dir,
                                old_wc_leaf_on_conflict: None,
                                need_updated_target: frame.need_updated_target,
                            });
                            break;
                        }

                        // Case 7: Git directory deleted.
                        (Some(old_e), None) => match item.old_wc {
                            Some(wc_e) if wc_e.kind == EntryKind::Directory => {
                                next_child = Some(ChildMoveStep {
                                    name: item.name,
                                    path,
                                    depth: frame.depth.saturating_add(1),
                                    old_git: Some(old_e.id),
                                    new_git: None,
                                    old_wc: Some(wc_e.target),
                                    target_ord: None,
                                    old_wc_leaf_on_conflict: None,
                                    need_updated_target: false,
                                });
                                break;
                            }
                            Some(wc_e) => {
                                // Local-only non-directory at a deleted Git directory path: keep.
                                frame.out_entries.push(wc_e);
                            }
                            None => {}
                        },

                        // Case 8: Git directory -> Git leaf.
                        (Some(_), Some(new_e)) if old_is_dir && !new_is_dir => {
                            frame.has_updated_target = true;
                            if is_supported_git_mode(new_e.mode) {
                                let converted = match reusable_target_leaf(item.target_ord, &new_e)
                                {
                                    Some(reused) => reused,
                                    None => convert_git_leaf(
                                        self.repo,
                                        self.store,
                                        self.git,
                                        self.cfg,
                                        self.attrs,
                                        self.reader,
                                        self.scratch,
                                        &path,
                                        &new_e,
                                    )?,
                                };
                                frame.out_entries.push(converted);
                            } else {
                                self.maybe_warn_foreign(&path);
                            }
                        }

                        // Case 9: Git directory -> Git directory.
                        (Some(old_e), Some(new_e)) => {
                            if old_e.id == new_e.id {
                                if let Some(wc_e) = item.old_wc {
                                    // Unchanged Git subtree with an existing working-copy entry:
                                    // reuse directly with zero Git reads and zero Ord tree loads.
                                    frame.out_entries.push(wc_e);
                                    continue;
                                }
                                // Working copy lacks this directory; descend only to preserve
                                // any empty-directory markers for all-foreign subtrees.
                                next_child = Some(ChildMoveStep {
                                    name: item.name,
                                    path,
                                    depth: frame.depth.saturating_add(1),
                                    old_git: Some(old_e.id),
                                    new_git: Some(new_e.id),
                                    old_wc: None,
                                    target_ord: None,
                                    old_wc_leaf_on_conflict: None,
                                    need_updated_target: false,
                                });
                                break;
                            }
                            let (wc_dir, wc_leaf) = match item.old_wc {
                                Some(wc_e) if wc_e.kind == EntryKind::Directory => {
                                    (Some(wc_e.target), None)
                                }
                                Some(wc_e) => (None, Some(wc_e)),
                                None => (None, None),
                            };
                            let target_dir = item
                                .target_ord
                                .filter(|e| e.kind == EntryKind::Directory)
                                .map(|e| e.target);
                            let need = frame.need_updated_target || wc_leaf.is_some();
                            next_child = Some(ChildMoveStep {
                                name: item.name,
                                path,
                                depth: frame.depth.saturating_add(1),
                                old_git: Some(old_e.id),
                                new_git: Some(new_e.id),
                                old_wc: wc_dir,
                                target_ord: target_dir,
                                old_wc_leaf_on_conflict: wc_leaf,
                                need_updated_target: need,
                            });
                            break;
                        }
                    }
                }
            }

            if missing_old_tree {
                return Ok(MoveOutcome::MissingOldTree);
            }

            if let Some(child) = next_child {
                let Some(child_frame) = self.enter_dir(
                    Some(child.name),
                    child.path,
                    child.depth,
                    child.old_git,
                    child.new_git,
                    child.old_wc,
                    child.target_ord,
                    child.old_wc_leaf_on_conflict,
                    child.need_updated_target,
                )?
                else {
                    return Ok(MoveOutcome::MissingOldTree);
                };
                stack.push(child_frame);
                continue;
            }

            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty move checkout stack"));
            };
            frame.out_entries.sort_by(|a, b| a.name.cmp(&b.name));

            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing directory entry name"))?;
                let child_tree = if !frame.out_entries.is_empty() {
                    if let (Some(wc_id), Some(wc_entries)) =
                        (frame.old_wc_id.as_ref(), frame.old_wc_entries.as_ref())
                    {
                        if *wc_entries == frame.out_entries {
                            Some(wc_id.clone())
                        } else {
                            Some(store(self.store, &Tree::new(frame.out_entries)?)?)
                        }
                    } else {
                        Some(store(self.store, &Tree::new(frame.out_entries)?)?)
                    }
                } else if frame.new_git_present && !frame.new_git_has_representable {
                    Some(self.empty_tree.clone())
                } else {
                    None
                };

                if let Some(wc_leaf) = frame.old_wc_leaf_on_conflict {
                    if frame.has_updated_target {
                        parent.has_updated_target = true;
                        if let Some(target) = child_tree {
                            parent.out_entries.push(TreeEntry {
                                name,
                                kind: EntryKind::Directory,
                                target,
                            });
                        }
                    } else {
                        parent.out_entries.push(wc_leaf);
                    }
                } else {
                    parent.has_updated_target |= frame.has_updated_target;
                    if let Some(target) = child_tree {
                        parent.out_entries.push(TreeEntry {
                            name,
                            kind: EntryKind::Directory,
                            target,
                        });
                    }
                }
            } else {
                let root_target = if let (Some(wc_id), Some(wc_entries)) =
                    (frame.old_wc_id.as_ref(), frame.old_wc_entries.as_ref())
                {
                    if *wc_entries == frame.out_entries {
                        wc_id.clone()
                    } else {
                        store(self.store, &Tree::new(frame.out_entries)?)?
                    }
                } else {
                    store(self.store, &Tree::new(frame.out_entries)?)?
                };
                return Ok(MoveOutcome::Tree(root_target));
            }
        }
    }
}

/// Builds the exact tree a Git checkout from `old_commit` to `new_commit`
/// leaves behind via a structural three-way directory diff over
/// `(old_git_tree, new_git_tree, old_working_tree)`. Unchanged subtrees reuse
/// their existing Ordinality `ObjectId` directly without reading Git or
/// Ordinality child trees; only changed or newly added entries are converted.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn checkout_tree_for_move(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    git: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    empty_tree: &ObjectId,
    checkout: CheckoutMove<'_>,
    probe_cache: &mut ProbeCache,
    budget_cache: &mut TreeBudgetCache,
    tree_cache: &mut ParsedGitTreeCache,
    attrs_loader: &mut AttributesLoader,
    scratch: &mut AttributeScratch,
) -> Result<ObjectId, CliError> {
    #[cfg(debug_assertions)]
    let _scope = CheckoutMoveScope::enter();

    if checkout.old_commit.is_none()
        && checkout.old_working_tree == empty_tree
        && !checkout.new_commit_has_foreign
        && matches!(checkout.target_reuse, TargetTreeReuse::FreshInRun)
    {
        return Ok(checkout.fallback_tree.clone());
    }

    let old_git_tree = match checkout.old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_root_tree(reader, commit, tree_cache)? else {
                // Exact reconstruction needs the displaced tip's raw Git tree.
                // Git may have pruned it before ord first saw the move. Keep
                // the pre-overlay behavior for that degraded case rather than
                // blocking every later sync; the following snapshot reconciles
                // any line-ending differences it can observe.
                return Ok(checkout.fallback_tree.clone());
            };
            Some(tree)
        }
    };
    let body = object(reader, checkout.new_commit, GitObjectType::Commit)?;
    let parsed =
        parse_commit_body(checkout.new_commit.format(), &body).map_err(KernelError::from)?;
    let probe = match attribute_probe_tree_inner(
        repo,
        object_store,
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        probe_cache,
        tree_cache,
        true,
    )? {
        ProbeOutcome::Tree(probe) => probe,
        ProbeOutcome::MissingParentTree => return Ok(checkout.fallback_tree.clone()),
    };
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = attrs_loader.load_in(object_store, &attr_tree)?;
    let target_tree_fresh = match checkout.target_reuse {
        TargetTreeReuse::Disabled => false,
        TargetTreeReuse::FreshInRun => true,
        TargetTreeReuse::Verify {
            filter_state,
            driver_fingerprints,
        } => {
            if let Some(recorded_snapshot) = filter_state.get_import(&parsed.tree) {
                let current_snapshot = convert::snapshot_for_attrs(&attrs, driver_fingerprints);
                let filter_policy =
                    FilterReusePolicy::new(cfg, &current_snapshot, Some(recorded_snapshot));
                filter_policy.external_attrs_match()
                    && !attrs.has_non_reusable_delegated_rules_in_subtree(b"", &filter_policy)
            } else {
                false
            }
        }
    };
    if checkout.old_commit.is_none()
        && checkout.old_working_tree == empty_tree
        && !checkout.new_commit_has_foreign
        && target_tree_fresh
    {
        return Ok(checkout.fallback_tree.clone());
    }
    let target_tree = target_tree_fresh.then(|| checkout.fallback_tree.clone());
    let mut mover = MoveCheckout {
        repo,
        store: object_store,
        git,
        cfg,
        attrs: &attrs,
        reader,
        budget_cache,
        tree_cache,
        empty_tree,
        new_commit: checkout.new_commit,
        scratch,
        old_budget: TreeBudget::default(),
        new_budget: TreeBudget::default(),
        wc_budget: TreeBudget::default(),
        target_budget: TreeBudget::default(),
        warnings: Vec::new(),
    };
    match mover.run(
        old_git_tree,
        parsed.tree,
        checkout.old_working_tree.clone(),
        target_tree,
    )? {
        MoveOutcome::Tree(tree) => {
            for warning in &mover.warnings {
                print_warning(warning);
            }
            Ok(tree)
        }
        MoveOutcome::MissingOldTree => Ok(checkout.fallback_tree.clone()),
    }
}
