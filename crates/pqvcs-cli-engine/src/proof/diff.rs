use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use pqvcs_cli_core::wc::tree::TreeBudget;
use pqvcs_kernel::history::Tree;
use pqvcs_kernel::store::ObjectStore;

use super::{join, ChangedTargets, DiffContext, EntryClass, ProofSnapshotError};

impl std::fmt::Debug for DiffContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiffContext")
            .field("budget", &self.budget)
            .field("tree_cache_len", &self.tree_cache.len())
            .field("changed_len", &self.changed.len())
            .finish_non_exhaustive()
    }
}

impl<'a> DiffContext<'a> {
    #[doc(hidden)]
    pub fn new(store: &'a dyn ObjectStore) -> Self {
        Self {
            store,
            budget: TreeBudget::default(),
            tree_cache: HashMap::new(),
            changed: BTreeMap::new(),
        }
    }

    #[doc(hidden)]
    pub fn diff_trees(
        &mut self,
        old: &Tree,
        new: &Tree,
        prefix: &[u8],
        depth: usize,
    ) -> Result<(), ProofSnapshotError> {
        self.budget.check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut old_entries = old.entries().iter().peekable();
        let mut new_entries = new.entries().iter().peekable();

        while let (Some(&old_entry), Some(&new_entry)) = (old_entries.peek(), new_entries.peek()) {
            match old_entry.name.cmp(&new_entry.name) {
                Ordering::Less => {
                    old_entries.next();
                    self.budget.enter_raw(
                        depth,
                        prefix.len(),
                        std::iter::once(old_entry.name.len()),
                    )?;
                    self.collect_entry_leaves(old_entry, prefix, depth, false)?;
                }
                Ordering::Greater => {
                    new_entries.next();
                    self.budget.enter_raw(
                        depth,
                        prefix.len(),
                        std::iter::once(new_entry.name.len()),
                    )?;
                    self.collect_entry_leaves(new_entry, prefix, depth, true)?;
                }
                Ordering::Equal => {
                    old_entries.next();
                    new_entries.next();
                    self.budget.enter_raw(
                        depth,
                        prefix.len(),
                        std::iter::once(old_entry.name.len()),
                    )?;
                    if old_entry.kind == new_entry.kind && old_entry.target == new_entry.target {
                        continue;
                    }
                    let path = join(prefix, &old_entry.name);
                    match (
                        self.classify_entry(old_entry)?,
                        self.classify_entry(new_entry)?,
                    ) {
                        (EntryClass::ExpandedDir(old_sub), EntryClass::ExpandedDir(new_sub)) => {
                            self.diff_trees(&old_sub, &new_sub, &path, child_depth)?;
                        }
                        (EntryClass::ExpandedDir(old_sub), EntryClass::Leaf) => {
                            self.record_change(
                                path.clone(),
                                ChangedTargets {
                                    old: None,
                                    new: Some(new_entry.target.clone()),
                                },
                            )?;
                            self.collect_tree_leaves(&old_sub, &path, child_depth, false)?;
                        }
                        (EntryClass::Leaf, EntryClass::ExpandedDir(new_sub)) => {
                            self.record_change(
                                path.clone(),
                                ChangedTargets {
                                    old: Some(old_entry.target.clone()),
                                    new: None,
                                },
                            )?;
                            self.collect_tree_leaves(&new_sub, &path, child_depth, true)?;
                        }
                        (EntryClass::Leaf, EntryClass::Leaf) => {
                            self.record_change(
                                path,
                                ChangedTargets {
                                    old: Some(old_entry.target.clone()),
                                    new: Some(new_entry.target.clone()),
                                },
                            )?;
                        }
                    }
                }
            }
        }
        for old_entry in old_entries {
            self.budget
                .enter_raw(depth, prefix.len(), std::iter::once(old_entry.name.len()))?;
            self.collect_entry_leaves(old_entry, prefix, depth, false)?;
        }
        for new_entry in new_entries {
            self.budget
                .enter_raw(depth, prefix.len(), std::iter::once(new_entry.name.len()))?;
            self.collect_entry_leaves(new_entry, prefix, depth, true)?;
        }
        Ok(())
    }
}
