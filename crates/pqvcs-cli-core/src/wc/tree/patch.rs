//! Incremental tree patching (`TreeCache::patch_tree`) with cached subtree
//! [`TreeStats`] reuse.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::wc::state::{Entry, FlatEntries};

use super::{tree_entry_to_entry, EmptyDirs, TreeBudget, TreeCache, TreeStats};

#[derive(Default)]
struct TreePatchNode<'a> {
    leaf: Option<Option<&'a Entry>>,
    children: BTreeMap<&'a [u8], TreePatchNode<'a>>,
}

impl TreeCache<'_> {
    /// Flattens `root_id` into arena-backed [`FlatEntries`] while populating
    /// this [`TreeCache`] with every decoded [`Tree`] and post-order
    /// [`TreeStats`] encountered, using a single reusable path buffer.
    pub fn flatten_entries(
        &mut self,
        root_id: &ObjectId,
        out: &mut FlatEntries,
        opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
    ) -> Result<(), CliError> {
        let root = self.load(root_id)?;
        let mut path_buf = Vec::new();
        let _ = self.flatten_entries_at(
            root_id,
            &root,
            &mut path_buf,
            out,
            opaque,
            empty_dirs,
            &mut TreeBudget::default(),
        )?;
        out.finish_unsorted();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn flatten_entries_at(
        &mut self,
        tree_id: &ObjectId,
        tree: &Tree,
        path_buf: &mut Vec<u8>,
        out: &mut FlatEntries,
        mut opaque: Option<&mut Vec<Vec<u8>>>,
        empty_dirs: EmptyDirs,
        budget: &mut TreeBudget,
    ) -> Result<Option<TreeStats>, CliError> {
        budget.enter(tree, path_buf)?;
        let mut stats = Some(TreeStats::default());
        let prev_len = path_buf.len();
        for entry in tree.entries() {
            if prev_len > 0 {
                path_buf.push(b'/');
            }
            path_buf.extend_from_slice(&entry.name);
            if entry.kind == EntryKind::Directory {
                if let Some(sub) = self.try_load(&entry.target)? {
                    if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                        let child_stats = self.flatten_entries_at(
                            &entry.target,
                            &sub,
                            path_buf,
                            out,
                            opaque.as_deref_mut(),
                            empty_dirs,
                            budget,
                        )?;
                        match (stats.as_mut(), child_stats) {
                            (Some(parent_stats), Some(child_stats)) => {
                                if parent_stats
                                    .add_entry(entry.name.len(), Some(child_stats))
                                    .is_err()
                                {
                                    stats = None;
                                }
                            }
                            _ => {
                                stats = None;
                            }
                        }
                        path_buf.truncate(prev_len);
                        continue;
                    }
                    let empty_stats = TreeStats::default();
                    self.stats.insert(entry.target.clone(), Some(empty_stats));
                    if let Some(parent_stats) = stats.as_mut()
                        && parent_stats
                            .add_entry(entry.name.len(), Some(empty_stats))
                            .is_err()
                    {
                        stats = None;
                    }
                } else {
                    self.stats.insert(entry.target.clone(), None);
                    if let Some(parent_stats) = stats.as_mut()
                        && parent_stats.add_entry(entry.name.len(), None).is_err()
                    {
                        stats = None;
                    }
                }
            } else if let Some(parent_stats) = stats.as_mut()
                && parent_stats.add_entry(entry.name.len(), None).is_err()
            {
                stats = None;
            }
            if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule)
                && let Some(opaque) = opaque.as_deref_mut()
            {
                opaque.push(path_buf.clone());
            }
            out.push_unsorted(path_buf, tree_entry_to_entry(entry));
            path_buf.truncate(prev_len);
        }
        if let Some(tree_stats) = stats {
            self.stats.insert(tree_id.clone(), Some(tree_stats));
        }
        Ok(stats)
    }

    /// Incrementally patches `old_root` with a sorted map of inserted, updated
    /// (`Some(entry)`), and deleted (`None`) leaf paths, writing only affected
    /// ancestor [`Tree`] objects to `write_store` and enforcing [`TreeBudget`]
    /// inline via expanded DAG [`TreeStats`] aggregation.
    pub fn patch_tree(
        &mut self,
        write_store: &dyn ObjectStore,
        old_root: &ObjectId,
        changes: &BTreeMap<Vec<u8>, Option<Entry>>,
    ) -> Result<ObjectId, CliError> {
        if changes.is_empty() {
            return Ok(old_root.clone());
        }
        let mut root_patch = TreePatchNode::default();
        for (path, change) in changes {
            let mut node = &mut root_patch;
            for comp in path.split(|&b| b == b'/') {
                node = node.children.entry(comp).or_default();
            }
            node.leaf = Some(change.as_ref());
        }
        let old = self.load(old_root)?;
        let (entries, stats) = self.patch_level(write_store, Some(&old), &root_patch, 0)?;
        stats.check_at(0, 0)?;
        let tree = Tree::new(entries)?;
        let id = write_store.put(&tree.encode()?)?;
        self.trees.insert(id.clone(), Some(Rc::new(tree)));
        self.stats.insert(id.clone(), Some(stats));
        Ok(id)
    }

    fn patch_level(
        &mut self,
        write_store: &dyn ObjectStore,
        old: Option<&Tree>,
        patch: &TreePatchNode<'_>,
        depth: usize,
    ) -> Result<(Vec<TreeEntry>, TreeStats), CliError> {
        TreeBudget::default().check_depth(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut out = Vec::new();
        let mut stats = TreeStats::default();
        let mut old_entries = old.map_or(&[][..], Tree::entries).iter().peekable();
        let mut patch_entries = patch.children.iter().peekable();

        while let (Some(&old_entry), Some(&(&patch_name, child_patch))) =
            (old_entries.peek(), patch_entries.peek())
        {
            match old_entry.name.as_slice().cmp(patch_name) {
                Ordering::Less => {
                    old_entries.next();
                    self.keep_unchanged_entry(old_entry, child_depth, &mut stats, &mut out)?;
                }
                Ordering::Greater => {
                    patch_entries.next();
                    self.apply_patched_entry(
                        write_store,
                        patch_name,
                        None,
                        child_patch,
                        child_depth,
                        &mut stats,
                        &mut out,
                    )?;
                }
                Ordering::Equal => {
                    old_entries.next();
                    patch_entries.next();
                    self.apply_patched_entry(
                        write_store,
                        patch_name,
                        Some(old_entry),
                        child_patch,
                        child_depth,
                        &mut stats,
                        &mut out,
                    )?;
                }
            }
        }
        for old_entry in old_entries {
            self.keep_unchanged_entry(old_entry, child_depth, &mut stats, &mut out)?;
        }
        for (&patch_name, child_patch) in patch_entries {
            self.apply_patched_entry(
                write_store,
                patch_name,
                None,
                child_patch,
                child_depth,
                &mut stats,
                &mut out,
            )?;
        }
        Ok((out, stats))
    }

    fn keep_unchanged_entry(
        &mut self,
        old_entry: &TreeEntry,
        child_depth: usize,
        stats: &mut TreeStats,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(), CliError> {
        let child_stats = if old_entry.kind == EntryKind::Directory {
            self.subtree_stats_lenient(&old_entry.target, child_depth)?
        } else {
            None
        };
        stats.add_entry(old_entry.name.len(), child_stats)?;
        out.push(old_entry.clone());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_patched_entry(
        &mut self,
        write_store: &dyn ObjectStore,
        name: &[u8],
        old_entry: Option<&TreeEntry>,
        child_patch: &TreePatchNode<'_>,
        child_depth: usize,
        stats: &mut TreeStats,
        out: &mut Vec<TreeEntry>,
    ) -> Result<(), CliError> {
        if let Some(Some(entry)) = child_patch.leaf {
            let child_stats = if entry.kind == EntryKind::Directory {
                self.subtree_stats_lenient(&entry.target, child_depth)?
            } else {
                None
            };
            stats.add_entry(name.len(), child_stats)?;
            out.push(TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target.clone(),
            });
            return Ok(());
        }
        if !child_patch.children.is_empty() {
            let old_sub = match old_entry {
                Some(oe) if oe.kind == EntryKind::Directory => self.try_load(&oe.target)?,
                _ => None,
            };
            let (sub_entries, sub_stats) =
                self.patch_level(write_store, old_sub.as_deref(), child_patch, child_depth)?;
            if !sub_entries.is_empty() {
                stats.add_entry(name.len(), Some(sub_stats))?;
                let sub_tree = Tree::new(sub_entries)?;
                let target = write_store.put(&sub_tree.encode()?)?;
                self.trees.insert(target.clone(), Some(Rc::new(sub_tree)));
                self.stats.insert(target.clone(), Some(sub_stats));
                out.push(TreeEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Directory,
                    target,
                });
            }
        }
        Ok(())
    }

    /// Computes expanded DAG [`TreeStats`] for `root_id` under lenient
    /// [`super::flatten`] semantics (non-tree `Directory` targets return `None`).
    fn subtree_stats_lenient(
        &mut self,
        root_id: &ObjectId,
        initial_depth: usize,
    ) -> Result<Option<TreeStats>, CliError> {
        struct Frame {
            id: ObjectId,
            parent_name_len: Option<usize>,
            depth: usize,
            stats: TreeStats,
            pending_dirs: Vec<(usize, ObjectId)>,
        }

        let budget = TreeBudget::default();
        if let Some(&cached) = self.stats.get(root_id) {
            if let Some(stats) = cached {
                budget.check_depth(initial_depth)?;
                return Ok(Some(stats));
            }
            return Ok(None);
        }
        let Some(root_tree) = self.try_load(root_id)? else {
            self.stats.insert(root_id.clone(), None);
            return Ok(None);
        };
        budget.check_depth(initial_depth)?;

        let make_frame = |id: ObjectId,
                          tree: &Tree,
                          parent_name_len: Option<usize>,
                          depth: usize|
         -> Result<Frame, CliError> {
            let mut stats = TreeStats::default();
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
                    stats.add_entry(entry.name.len(), None)?;
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                pending_dirs,
            })
        };

        let mut stack = vec![make_frame(
            root_id.clone(),
            &root_tree,
            None,
            initial_depth,
        )?];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Ok(None);
                };
                while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                    if let Some(&cached) = self.stats.get(&child_id) {
                        if cached.is_some() {
                            budget.check_depth(frame.depth.saturating_add(1))?;
                        }
                        frame.stats.add_entry(name_len, cached)?;
                        continue;
                    }
                    let Some(sub_tree) = self.try_load(&child_id)? else {
                        self.stats.insert(child_id, None);
                        frame.stats.add_entry(name_len, None)?;
                        continue;
                    };
                    let child_depth = frame.depth.saturating_add(1);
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
                return Ok(None);
            };
            self.stats.insert(frame.id, Some(frame.stats));
            if let Some(parent) = stack.last_mut() {
                if let Some(name_len) = frame.parent_name_len {
                    parent.stats.add_entry(name_len, Some(frame.stats))?;
                }
            } else {
                return Ok(Some(frame.stats));
            }
        }
    }
}
