//! Read-only tree inspection helpers for [`TreeCache`].

use std::collections::HashMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree};

use super::tree::{TreeBudget, TreeCache, TreeStats};
use crate::error::CliError;

/// Cached conflict summary for a decoded directory subtree.
#[derive(Clone, Copy, Debug)]
pub enum SubtreeConflictSummary {
    /// Subtree contains at least one [`EntryKind::Conflict`] entry.
    Conflicted,
    /// Full subtree is conflict-free with aggregated [`TreeStats`].
    Clean(TreeStats),
}

impl TreeCache<'_> {
    /// True when the tree rooted at `root` contains at least one
    /// [`EntryKind::Conflict`] entry, enforced under [`TreeBudget`] bounds
    /// with per-subtree conflict summary memoization in [`TreeCache`].
    pub fn has_conflict(&mut self, root: &ObjectId) -> Result<bool, CliError> {
        if let Some(summary) = self.conflict_summary(root) {
            return match summary {
                SubtreeConflictSummary::Conflicted => Ok(true),
                SubtreeConflictSummary::Clean(stats) => {
                    stats.check_at(0, 0)?;
                    Ok(false)
                }
            };
        }
        let tree = self.load(root)?;
        let mut budget = TreeBudget::default();
        let summary = self.subtree_has_conflict(root, &tree, 0, 0, &mut budget)?;
        Ok(matches!(summary, SubtreeConflictSummary::Conflicted))
    }

    fn subtree_has_conflict(
        &mut self,
        tree_id: &ObjectId,
        tree: &Tree,
        depth: usize,
        prefix_len: usize,
        budget: &mut TreeBudget,
    ) -> Result<SubtreeConflictSummary, CliError> {
        budget.enter_raw(
            depth,
            prefix_len,
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        let child_depth = depth.saturating_add(1);
        let mut stats = TreeStats::default();
        for entry in tree.entries() {
            match entry.kind {
                EntryKind::Conflict => {
                    self.insert_conflict_summary(
                        tree_id.clone(),
                        SubtreeConflictSummary::Conflicted,
                    );
                    return Ok(SubtreeConflictSummary::Conflicted);
                }
                EntryKind::Directory => {
                    let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                    if let Some(summary) = self.conflict_summary(&entry.target) {
                        match summary {
                            SubtreeConflictSummary::Conflicted => {
                                budget.check_depth(child_depth)?;
                                self.insert_conflict_summary(
                                    tree_id.clone(),
                                    SubtreeConflictSummary::Conflicted,
                                );
                                return Ok(SubtreeConflictSummary::Conflicted);
                            }
                            SubtreeConflictSummary::Clean(child_stats) => {
                                budget.charge_stats(child_stats, child_depth, child_prefix_len)?;
                                stats.add_entry(entry.name.len(), Some(child_stats))?;
                            }
                        }
                    } else if let Some(sub) = self.try_load(&entry.target)? {
                        match self.subtree_has_conflict(
                            &entry.target,
                            &sub,
                            child_depth,
                            child_prefix_len,
                            budget,
                        )? {
                            SubtreeConflictSummary::Conflicted => {
                                self.insert_conflict_summary(
                                    tree_id.clone(),
                                    SubtreeConflictSummary::Conflicted,
                                );
                                return Ok(SubtreeConflictSummary::Conflicted);
                            }
                            SubtreeConflictSummary::Clean(child_stats) => {
                                stats.add_entry(entry.name.len(), Some(child_stats))?;
                            }
                        }
                    } else {
                        stats.add_entry(entry.name.len(), None)?;
                    }
                }
                EntryKind::File
                | EntryKind::Executable
                | EntryKind::Symlink
                | EntryKind::Submodule => {
                    stats.add_entry(entry.name.len(), None)?;
                }
            }
        }
        let summary = SubtreeConflictSummary::Clean(stats);
        self.insert_conflict_summary(tree_id.clone(), summary);
        Ok(summary)
    }

    /// Counts flattened leaf entries in `root` under `EmptyDirs::Keep` semantics
    /// and [`TreeBudget`] bounds in O(unique trees) using post-order DAG
    /// memoization.
    pub fn leaf_count(&mut self, root: &ObjectId) -> Result<usize, CliError> {
        struct Frame {
            id: ObjectId,
            parent_name_len: Option<usize>,
            depth: usize,
            stats: TreeStats,
            leaves: usize,
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        let root_tree = self.load(root)?;
        budget.check_depth(0)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut leaves = 0usize;
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
                    stats.add_entry(entry.name.len(), None)?;
                    leaves = leaves.saturating_add(1);
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                leaves,
                pending_dirs,
            })
        };

        let mut memo: HashMap<ObjectId, (TreeStats, usize)> = HashMap::new();
        let mut stack = vec![make_frame(root.clone(), &root_tree, None, 0)?];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(0);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    let child_depth = frame.depth.saturating_add(1);
                    if let Some(&(child_stats, child_leaves)) = memo.get(&child_id) {
                        budget.check_depth(child_depth)?;
                        frame.stats.add_entry(name_len, Some(child_stats))?;
                        frame.leaves = frame.leaves.saturating_add(child_leaves);
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        frame.stats.add_entry(name_len, None)?;
                        frame.leaves = frame.leaves.saturating_add(1);
                        continue;
                    };
                    if sub_tree.entries().is_empty() {
                        frame.stats.add_entry(name_len, None)?;
                        frame.leaves = frame.leaves.saturating_add(1);
                        continue;
                    }
                    budget.check_depth(child_depth)?;
                    next_child = Some((name_len, child_id, sub_tree, child_depth));
                    break;
                }
            }
            if let Some((name_len, child_id, sub_tree, child_depth)) = next_child {
                stack.push(make_frame(
                    child_id,
                    &sub_tree,
                    Some(name_len),
                    child_depth,
                )?);
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Ok(0);
            };
            memo.insert(frame.id, (frame.stats, frame.leaves));
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
                parent.leaves = parent.leaves.saturating_add(frame.leaves);
            } else {
                frame.stats.check_at(0, 0)?;
                return Ok(frame.leaves);
            }
        }
    }
}
