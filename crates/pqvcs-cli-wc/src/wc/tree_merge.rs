//! Local 3-way structural tree merger built on top of [`crate::wc::merge::merge_text`].
//!
//! Merges `(base, ours, theirs)` canonical [`Tree`] objects deterministically
//! in a single recursive pass backed by [`crate::wc::tree::TreeCache`]:
//! - Identical subtrees (`ours == theirs`, `ours == base`, `theirs == base`)
//!   short-circuit in O(1) without reading untouched child trees.
//! - Non-overlapping UTF-8 text edits merge cleanly.
//! - Overlapping text edits, binary files, mode mismatches, symlinks,
//!   add/add, modify/delete, and file/directory collisions are recorded as
//!   first-class [`EntryKind::Conflict`] entries in the resulting [`Tree`].

use std::collections::HashMap;
use std::rc::Rc;

use pqvcs_kernel::chunk::{read_file, read_file_prefix, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree, TreeEntry,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::merge::{self, MergeOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::{join, EntryClass, TreeBudget, TreeCache, TreeStats};
use pqvcs_cli_core::error::CliError;

#[doc(hidden)]
pub mod conflicts;

use conflicts::collect_conflict_paths_in_tree;
pub use conflicts::{conflict_paths, first_conflict_path, first_conflict_path_with_cache};

/// Result of a 3-way tree merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeMergeResult {
    /// The resulting canonical [`Tree`] ID stored in the object store.
    pub tree: ObjectId,
    /// Repository-relative paths that ended in [`EntryKind::Conflict`], sorted.
    pub conflicts: Vec<Vec<u8>>,
}

fn collect_entry_conflicts(
    ctx: &mut MergeCtx<'_, '_>,
    prefix: &[u8],
    depth: usize,
    entry: &TreeEntry,
) -> Result<(), CliError> {
    if entry.kind == EntryKind::Conflict {
        ctx.conflicts.push(join(prefix, &entry.name));
    } else if entry.kind == EntryKind::Directory {
        let child_depth = depth.saturating_add(1);
        let sep_prefix_len = prefix.len().saturating_add(usize::from(!prefix.is_empty()));
        if let Some(&child_stats) = ctx.clean_trees.get(&entry.target) {
            let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
            ctx.budget
                .charge_stats(child_stats, child_depth, child_prefix_len)?;
            return Ok(());
        }
        if let Some(sub) = ctx.cache.try_load(&entry.target)?
            && !sub.entries().is_empty()
        {
            let path = join(prefix, &entry.name);
            collect_conflict_paths_in_tree(
                ctx.cache,
                &entry.target,
                &sub,
                &path,
                child_depth,
                &mut ctx.budget,
                &mut ctx.clean_trees,
                &mut ctx.conflicts,
            )?;
        }
    }
    Ok(())
}

/// Performs a deterministic 3-way merge of `ours_tree` and `theirs_tree`
/// relative to `base_tree`, recording unresolved paths as [`MultiConflict`]
/// (or `pqvcs/conflict/v1` when 3-term) objects with `origin`.
pub fn merge_trees(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    let mut cache = TreeCache::new(store);
    merge_trees_with_cache(
        &mut cache,
        hash_alg,
        base_tree,
        ours_tree,
        theirs_tree,
        origin,
    )
}

struct MergeCtx<'a, 'b> {
    cache: &'a mut TreeCache<'b>,
    hash_alg: HashAlgorithm,
    origin: ConflictOrigin,
    budget: TreeBudget,
    clean_trees: HashMap<ObjectId, TreeStats>,
    conflicts: Vec<Vec<u8>>,
}

/// Performs a deterministic recursive 3-way tree merge using a shared
/// [`TreeCache`], short-circuiting untouched subtrees in O(1) and enforcing
/// [`TreeBudget`] limits.
pub fn merge_trees_with_cache(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    ours_tree: &ObjectId,
    theirs_tree: &ObjectId,
    origin: ConflictOrigin,
) -> Result<TreeMergeResult, CliError> {
    if ours_tree == theirs_tree {
        let mut budget = TreeBudget::default();
        let mut clean_trees = HashMap::new();
        let mut conflicts = Vec::new();
        let tree = cache.load(ours_tree)?;
        collect_conflict_paths_in_tree(
            cache,
            ours_tree,
            &tree,
            b"",
            0,
            &mut budget,
            &mut clean_trees,
            &mut conflicts,
        )?;
        conflicts.sort();
        conflicts.dedup();
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts,
        });
    }
    if ours_tree == base_tree {
        let mut budget = TreeBudget::default();
        let mut clean_trees = HashMap::new();
        let mut conflicts = Vec::new();
        let tree = cache.load(theirs_tree)?;
        collect_conflict_paths_in_tree(
            cache,
            theirs_tree,
            &tree,
            b"",
            0,
            &mut budget,
            &mut clean_trees,
            &mut conflicts,
        )?;
        conflicts.sort();
        conflicts.dedup();
        return Ok(TreeMergeResult {
            tree: theirs_tree.clone(),
            conflicts,
        });
    }
    if theirs_tree == base_tree {
        let mut budget = TreeBudget::default();
        let mut clean_trees = HashMap::new();
        let mut conflicts = Vec::new();
        let tree = cache.load(ours_tree)?;
        collect_conflict_paths_in_tree(
            cache,
            ours_tree,
            &tree,
            b"",
            0,
            &mut budget,
            &mut clean_trees,
            &mut conflicts,
        )?;
        conflicts.sort();
        conflicts.dedup();
        return Ok(TreeMergeResult {
            tree: ours_tree.clone(),
            conflicts,
        });
    }

    let base = cache.load(base_tree)?;
    let ours = cache.load(ours_tree)?;
    let theirs = cache.load(theirs_tree)?;

    let mut ctx = MergeCtx {
        cache,
        hash_alg,
        origin,
        budget: TreeBudget::default(),
        clean_trees: HashMap::new(),
        conflicts: Vec::new(),
    };
    let entries = merge_dir_entries(&mut ctx, Some(&base), Some(&ours), Some(&theirs), b"", 0)?;

    ctx.conflicts.sort();
    ctx.conflicts.dedup();

    let tree_id = if entries == ours.entries() {
        ours_tree.clone()
    } else if entries == theirs.entries() {
        theirs_tree.clone()
    } else if entries == base.entries() {
        base_tree.clone()
    } else {
        store_tree_cached(ctx.cache, entries)?
    };

    Ok(TreeMergeResult {
        tree: tree_id,
        conflicts: ctx.conflicts,
    })
}

enum Classified<'a> {
    Absent,
    Leaf(&'a TreeEntry),
    ExpandedDir(&'a TreeEntry, Rc<Tree>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ConflictExpr {
    #[doc(hidden)]
    pub bases: Vec<ConflictSide>,
    #[doc(hidden)]
    pub adds: Vec<ConflictSide>,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub enum MergedPath {
    Absent,
    Clean(Entry),
    Conflict(Entry),
}

fn classify_opt<'a>(
    cache: &mut TreeCache<'_>,
    entry: Option<&'a TreeEntry>,
) -> Result<Classified<'a>, CliError> {
    let Some(entry) = entry else {
        return Ok(Classified::Absent);
    };
    match cache.classify_entry(entry)? {
        EntryClass::ExpandedDir(sub) => Ok(Classified::ExpandedDir(entry, sub)),
        EntryClass::Leaf => Ok(Classified::Leaf(entry)),
    }
}

fn store_tree_cached(
    cache: &mut TreeCache<'_>,
    entries: Vec<TreeEntry>,
) -> Result<ObjectId, CliError> {
    let tree = Tree::new(entries)?;
    let id = cache.store().put(&tree.encode()?)?;
    cache.insert(id.clone(), Rc::new(tree));
    Ok(id)
}

enum EntryStep<'a> {
    Done(Option<TreeEntry>),
    Recurse {
        name: &'a [u8],
        path: Vec<u8>,
        b: Option<(&'a TreeEntry, Rc<Tree>)>,
        o: Option<(&'a TreeEntry, Rc<Tree>)>,
        t: Option<(&'a TreeEntry, Rc<Tree>)>,
    },
}

struct UnionEntry<'a> {
    name: &'a [u8],
    b: Option<&'a TreeEntry>,
    o: Option<&'a TreeEntry>,
    t: Option<&'a TreeEntry>,
}

fn next_union_entry<'a>(
    b_entries: &'a [TreeEntry],
    o_entries: &'a [TreeEntry],
    t_entries: &'a [TreeEntry],
    bi: &mut usize,
    oi: &mut usize,
    ti: &mut usize,
) -> Option<UnionEntry<'a>> {
    let b_peek = b_entries.get(*bi);
    let o_peek = o_entries.get(*oi);
    let t_peek = t_entries.get(*ti);
    let name = [
        b_peek.map(|e| e.name.as_slice()),
        o_peek.map(|e| e.name.as_slice()),
        t_peek.map(|e| e.name.as_slice()),
    ]
    .into_iter()
    .flatten()
    .min()?;

    let b = b_peek.filter(|e| e.name.as_slice() == name);
    if b.is_some() {
        *bi = bi.saturating_add(1);
    }
    let o = o_peek.filter(|e| e.name.as_slice() == name);
    if o.is_some() {
        *oi = oi.saturating_add(1);
    }
    let t = t_peek.filter(|e| e.name.as_slice() == name);
    if t.is_some() {
        *ti = ti.saturating_add(1);
    }
    Some(UnionEntry { name, b, o, t })
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn resolve_entry_step<'a>(
    ctx: &mut MergeCtx<'_, '_>,
    prefix: &[u8],
    depth: usize,
    name: &'a [u8],
    b: Option<&'a TreeEntry>,
    o: Option<&'a TreeEntry>,
    t: Option<&'a TreeEntry>,
) -> Result<EntryStep<'a>, CliError> {
    ctx.budget
        .enter_raw(depth, prefix.len(), std::iter::once(name.len()))?;

    // O(1) subtree short-circuits: never load child trees when all three sides
    // match. When a single side differs from `b`, collect any pre-existing
    // conflicts carried by the winning entry.
    if o == t {
        if o != b {
            if let Some(entry) = o {
                collect_entry_conflicts(ctx, prefix, depth, entry)?;
            }
        } else if let Some(entry) = o.filter(|e| e.kind == EntryKind::Conflict) {
            ctx.conflicts.push(join(prefix, &entry.name));
        }
        return Ok(EntryStep::Done(o.cloned()));
    }
    if o == b {
        if let Some(entry) = t {
            collect_entry_conflicts(ctx, prefix, depth, entry)?;
        }
        return Ok(EntryStep::Done(t.cloned()));
    }
    if t == b {
        if let Some(entry) = o {
            collect_entry_conflicts(ctx, prefix, depth, entry)?;
        }
        return Ok(EntryStep::Done(o.cloned()));
    }

    let path = join(prefix, name);
    let child_depth = depth.saturating_add(1);
    let cb = classify_opt(ctx.cache, b)?;
    let co = classify_opt(ctx.cache, o)?;
    let ct = classify_opt(ctx.cache, t)?;

    match (cb, co, ct) {
        (cb, Classified::ExpandedDir(oe, ot), Classified::ExpandedDir(te, tt)) => {
            let b_pair = match cb {
                Classified::ExpandedDir(be, bt) => Some((be, bt)),
                _ => None,
            };
            Ok(EntryStep::Recurse {
                name,
                path,
                b: b_pair,
                o: Some((oe, ot)),
                t: Some((te, tt)),
            })
        }
        (Classified::Leaf(_), Classified::ExpandedDir(oe, ot), Classified::Absent) => {
            collect_conflict_paths_in_tree(
                ctx.cache,
                &oe.target,
                &ot,
                &path,
                child_depth,
                &mut ctx.budget,
                &mut ctx.clean_trees,
                &mut ctx.conflicts,
            )?;
            Ok(EntryStep::Done(Some(oe.clone())))
        }
        (Classified::Leaf(_), Classified::Absent, Classified::ExpandedDir(te, tt)) => {
            collect_conflict_paths_in_tree(
                ctx.cache,
                &te.target,
                &tt,
                &path,
                child_depth,
                &mut ctx.budget,
                &mut ctx.clean_trees,
                &mut ctx.conflicts,
            )?;
            Ok(EntryStep::Done(Some(te.clone())))
        }
        (Classified::ExpandedDir(be, bt), Classified::ExpandedDir(oe, ot), Classified::Absent) => {
            Ok(EntryStep::Recurse {
                name,
                path,
                b: Some((be, bt)),
                o: Some((oe, ot)),
                t: None,
            })
        }
        (Classified::ExpandedDir(be, bt), Classified::Absent, Classified::ExpandedDir(te, tt)) => {
            Ok(EntryStep::Recurse {
                name,
                path,
                b: Some((be, bt)),
                o: None,
                t: Some((te, tt)),
            })
        }
        (cb, Classified::ExpandedDir(oe, ot), Classified::Leaf(te)) => {
            let b_sub = match &cb {
                Classified::ExpandedDir(_, bt) => Some(bt.as_ref()),
                _ => None,
            };
            if dir_has_surviving_entries(
                ctx.cache,
                b_sub,
                &ot,
                &path,
                child_depth,
                &mut ctx.budget,
            )? {
                resolve_collision(ctx, name, &path, b, Some(oe), Some(te))
            } else {
                if te.kind == EntryKind::Conflict {
                    ctx.conflicts.push(path);
                }
                Ok(EntryStep::Done(Some(te.clone())))
            }
        }
        (cb, Classified::Leaf(oe), Classified::ExpandedDir(te, tt)) => {
            let b_sub = match &cb {
                Classified::ExpandedDir(_, bt) => Some(bt.as_ref()),
                _ => None,
            };
            if dir_has_surviving_entries(
                ctx.cache,
                b_sub,
                &tt,
                &path,
                child_depth,
                &mut ctx.budget,
            )? {
                resolve_collision(ctx, name, &path, b, Some(oe), Some(te))
            } else {
                if oe.kind == EntryKind::Conflict {
                    ctx.conflicts.push(path);
                }
                Ok(EntryStep::Done(Some(oe.clone())))
            }
        }
        (Classified::ExpandedDir(_, _), co, ct) => {
            // Neither `ours` nor `theirs` has descendants under `path/`.
            // All of `base`'s descendants are deleted on both sides, so at
            // `path` itself the effective flattened base entry is `None`.
            match (co, ct) {
                (Classified::Absent, Classified::Leaf(te)) => {
                    if te.kind == EntryKind::Conflict {
                        ctx.conflicts.push(path);
                    }
                    Ok(EntryStep::Done(Some(te.clone())))
                }
                (Classified::Leaf(oe), Classified::Absent) => {
                    if oe.kind == EntryKind::Conflict {
                        ctx.conflicts.push(path);
                    }
                    Ok(EntryStep::Done(Some(oe.clone())))
                }
                (Classified::Leaf(oe), Classified::Leaf(te)) => {
                    resolve_collision(ctx, name, &path, None, Some(oe), Some(te))
                }
                _ => Ok(EntryStep::Done(None)),
            }
        }
        (cb, co, ct) => {
            let b_leaf = match cb {
                Classified::Leaf(e) => Some(e),
                _ => None,
            };
            let o_leaf = match co {
                Classified::Leaf(e) => Some(e),
                _ => None,
            };
            let t_leaf = match ct {
                Classified::Leaf(e) => Some(e),
                _ => None,
            };
            let merged_entry = merge_leaf_entries(
                ctx.cache.store(),
                ctx.hash_alg,
                ctx.origin,
                name,
                b_leaf,
                o_leaf,
                t_leaf,
            )?;
            match merged_entry {
                None => Ok(EntryStep::Done(None)),
                Some(entry) => {
                    if entry.kind == EntryKind::Conflict {
                        ctx.conflicts.push(path);
                    }
                    Ok(EntryStep::Done(Some(entry)))
                }
            }
        }
    }
}

#[inline(never)]
fn finish_dir_entry(
    cache: &mut TreeCache<'_>,
    name: &[u8],
    merged: Vec<TreeEntry>,
    b: Option<(&TreeEntry, Rc<Tree>)>,
    o: Option<(&TreeEntry, Rc<Tree>)>,
    t: Option<(&TreeEntry, Rc<Tree>)>,
) -> Result<Option<TreeEntry>, CliError> {
    if merged.is_empty() {
        return Ok(None);
    }
    let target = if let Some((oe, _)) = o.filter(|(_, ot)| merged == ot.entries()) {
        oe.target.clone()
    } else if let Some((te, _)) = t.filter(|(_, tt)| merged == tt.entries()) {
        te.target.clone()
    } else if let Some((be, _)) = b.filter(|(_, bt)| merged == bt.entries()) {
        be.target.clone()
    } else {
        store_tree_cached(cache, merged)?
    };
    Ok(Some(TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }))
}

fn merge_dir_entries(
    ctx: &mut MergeCtx<'_, '_>,
    base: Option<&Tree>,
    ours: Option<&Tree>,
    theirs: Option<&Tree>,
    prefix: &[u8],
    depth: usize,
) -> Result<Vec<TreeEntry>, CliError> {
    ctx.budget.check_depth(depth)?;
    let child_depth = depth.saturating_add(1);

    let b_entries = base.map_or(&[][..], Tree::entries);
    let o_entries = ours.map_or(&[][..], Tree::entries);
    let t_entries = theirs.map_or(&[][..], Tree::entries);
    let (mut bi, mut oi, mut ti) = (0usize, 0usize, 0usize);
    let mut out = Vec::new();

    while let Some(UnionEntry { name, b, o, t }) =
        next_union_entry(b_entries, o_entries, t_entries, &mut bi, &mut oi, &mut ti)
    {
        match resolve_entry_step(ctx, prefix, depth, name, b, o, t)? {
            EntryStep::Done(Some(entry)) => out.push(entry),
            EntryStep::Done(None) => {}
            EntryStep::Recurse {
                name,
                path,
                b,
                o,
                t,
            } => {
                let merged = merge_dir_entries(
                    ctx,
                    b.as_ref().map(|(_, bt)| bt.as_ref()),
                    o.as_ref().map(|(_, ot)| ot.as_ref()),
                    t.as_ref().map(|(_, tt)| tt.as_ref()),
                    &path,
                    child_depth,
                )?;
                if let Some(entry) = finish_dir_entry(ctx.cache, name, merged, b, o, t)? {
                    out.push(entry);
                }
            }
        }
    }

    Ok(out)
}

/// Returns `true` when `dir_tree` has at least one flattened entry (under
/// `EmptyDirs::Keep` semantics) that differs from `base_tree`, meaning the
/// directory side retains surviving entries when merged against an absent or
/// leaf sibling on the other side.
fn dir_has_surviving_entries(
    cache: &mut TreeCache<'_>,
    base_tree: Option<&Tree>,
    dir_tree: &Tree,
    prefix: &[u8],
    depth: usize,
    budget: &mut TreeBudget,
) -> Result<bool, CliError> {
    let Some(base_tree) = base_tree else {
        return Ok(!dir_tree.entries().is_empty());
    };
    budget.check_depth(depth)?;
    let child_depth = depth.saturating_add(1);

    for d_entry in dir_tree.entries() {
        budget.enter_raw(depth, prefix.len(), std::iter::once(d_entry.name.len()))?;
        let b_entry = base_tree.get(&d_entry.name);
        if b_entry == Some(d_entry) {
            continue;
        }
        match cache.classify_entry(d_entry)? {
            EntryClass::Leaf => return Ok(true),
            EntryClass::ExpandedDir(d_sub) => {
                let b_sub = match b_entry {
                    Some(be) => match cache.classify_entry(be)? {
                        EntryClass::ExpandedDir(sub) => Some(sub),
                        EntryClass::Leaf => None,
                    },
                    None => None,
                };
                let child_path = join(prefix, &d_entry.name);
                if dir_has_surviving_entries(
                    cache,
                    b_sub.as_deref(),
                    &d_sub,
                    &child_path,
                    child_depth,
                    budget,
                )? {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn compose_with_crisscross_guard(
    store: &dyn ObjectStore,
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<ConflictExpr, CliError> {
    let base_expr = entry_to_expr(store, base)?;
    let ours_expr = entry_to_expr(store, ours)?;
    let theirs_expr = entry_to_expr(store, theirs)?;
    let mut composed = compose_exprs(base_expr, ours_expr.clone(), theirs_expr.clone());

    // Guard against crisscross / opposing-resolution cancellation: when the
    // base is a conflict (e.g. a virtual merge base `A + B - O`) and `ours`
    // and `theirs` are distinct clean entries (`A` and `B`), pure algebraic
    // cancellation produces `O`, which would silently drop both edits.
    if base.is_some_and(|e| e.kind == EntryKind::Conflict)
        && composed.bases.is_empty()
        && composed.adds.len() == 1
        && let (Some(only), Some(o_side), Some(t_side)) = (
            composed.adds.first(),
            (ours_expr.bases.is_empty())
                .then(|| ours_expr.adds.first())
                .flatten(),
            (theirs_expr.bases.is_empty())
                .then(|| theirs_expr.adds.first())
                .flatten(),
        )
        && only != o_side
        && only != t_side
    {
        composed = ConflictExpr {
            bases: vec![only.clone()],
            adds: vec![o_side.clone(), t_side.clone()],
        };
    }

    Ok(composed)
}

fn resolve_collision<'a>(
    ctx: &mut MergeCtx<'_, '_>,
    name: &[u8],
    path: &[u8],
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<EntryStep<'a>, CliError> {
    let store = ctx.cache.store();
    let composed = compose_with_crisscross_guard(store, base, ours, theirs)?;
    match resolve_expr(store, ctx.hash_alg, composed, ctx.origin, false)? {
        MergedPath::Absent => Ok(EntryStep::Done(None)),
        MergedPath::Clean(entry) => Ok(EntryStep::Done(Some(TreeEntry {
            name: name.to_vec(),
            kind: entry.kind,
            target: entry.target,
        }))),
        MergedPath::Conflict(entry) => {
            ctx.conflicts.push(path.to_vec());
            Ok(EntryStep::Done(Some(TreeEntry {
                name: name.to_vec(),
                kind: entry.kind,
                target: entry.target,
            })))
        }
    }
}

fn merge_leaf_entries(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    origin: ConflictOrigin,
    name: &[u8],
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<Option<TreeEntry>, CliError> {
    let composed = compose_with_crisscross_guard(store, base, ours, theirs)?;
    match resolve_expr(store, hash_alg, composed, origin, true)? {
        MergedPath::Absent => Ok(None),
        MergedPath::Clean(entry) | MergedPath::Conflict(entry) => Ok(Some(TreeEntry {
            name: name.to_vec(),
            kind: entry.kind,
            target: entry.target,
        })),
    }
}

fn entry_to_expr(
    store: &dyn ObjectStore,
    entry: Option<&TreeEntry>,
) -> Result<ConflictExpr, CliError> {
    match entry {
        None => Ok(ConflictExpr {
            bases: Vec::new(),
            adds: vec![ConflictSide::absent()],
        }),
        Some(entry) if entry.kind == EntryKind::Conflict => {
            let mc =
                MultiConflict::decode_any(&store.get(&entry.target)?).map_err(KernelError::from)?;
            Ok(ConflictExpr {
                bases: mc.bases,
                adds: mc.adds,
            })
        }
        Some(entry) => Ok(ConflictExpr {
            bases: Vec::new(),
            adds: vec![ConflictSide::entry(entry.kind, entry.target.clone())],
        }),
    }
}

#[doc(hidden)]
pub fn compose_exprs(base: ConflictExpr, ours: ConflictExpr, theirs: ConflictExpr) -> ConflictExpr {
    let mut bases = ours.bases;
    bases.extend(theirs.bases);
    bases.extend(base.adds);

    let mut adds = ours.adds;
    adds.extend(theirs.adds);
    adds.extend(base.bases);

    let mut remaining_bases = bases;
    let mut remaining_adds = Vec::with_capacity(adds.len());
    for add in adds {
        if let Some(pos) = remaining_bases.iter().position(|b| b == &add) {
            remaining_bases.remove(pos);
        } else {
            remaining_adds.push(add);
        }
    }

    ConflictExpr {
        bases: remaining_bases,
        adds: remaining_adds,
    }
}

fn side_to_merged_path(side: &ConflictSide) -> Result<MergedPath, CliError> {
    match (side.kind, &side.target) {
        (None, None) => Ok(MergedPath::Absent),
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => Ok(MergedPath::Clean(Entry {
            kind,
            target: target.clone(),
        })),
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

#[doc(hidden)]
pub fn resolve_expr(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    expr: ConflictExpr,
    origin: ConflictOrigin,
    allow_text_merge: bool,
) -> Result<MergedPath, CliError> {
    if expr.bases.is_empty()
        && let [only] = expr.adds.as_slice()
    {
        return side_to_merged_path(only);
    }

    if allow_text_merge
        && let ([base], [ours, theirs]) = (expr.bases.as_slice(), expr.adds.as_slice())
    {
        if ours == theirs {
            return side_to_merged_path(ours);
        }
        if let Some(merged_entry) = try_merge_text_sides(store, hash_alg, base, ours, theirs)? {
            return Ok(MergedPath::Clean(merged_entry));
        }
    }

    let conflict = MultiConflict {
        origin,
        bases: expr.bases,
        adds: expr.adds,
    };
    let id = store.put(&conflict.encode_minimal()?)?;
    Ok(MergedPath::Conflict(Entry {
        kind: EntryKind::Conflict,
        target: id,
    }))
}

fn merge_file_mode(b_kind: EntryKind, o_kind: EntryKind, t_kind: EntryKind) -> Option<EntryKind> {
    if !matches!(b_kind, EntryKind::File | EntryKind::Executable)
        || !matches!(o_kind, EntryKind::File | EntryKind::Executable)
        || !matches!(t_kind, EntryKind::File | EntryKind::Executable)
    {
        return None;
    }
    if o_kind == t_kind || t_kind == b_kind {
        Some(o_kind)
    } else if o_kind == b_kind {
        Some(t_kind)
    } else {
        None
    }
}

fn try_merge_text_sides(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base: &ConflictSide,
    ours: &ConflictSide,
    theirs: &ConflictSide,
) -> Result<Option<Entry>, CliError> {
    let (
        (Some(b_kind), Some(b_target)),
        (Some(o_kind), Some(o_target)),
        (Some(t_kind), Some(t_target)),
    ) = (
        (base.kind, &base.target),
        (ours.kind, &ours.target),
        (theirs.kind, &theirs.target),
    )
    else {
        return Ok(None);
    };
    let Some(merged_kind) = merge_file_mode(b_kind, o_kind, t_kind) else {
        return Ok(None);
    };
    for id in [b_target, o_target, t_target] {
        let prefix = read_file_prefix(store, id, merge::MERGE_BINARY_SNIFF_LEN)?;
        if !merge::is_utf8_text_prefix(&prefix, prefix.len() == merge::MERGE_BINARY_SNIFF_LEN) {
            return Ok(None);
        }
    }
    let b_bytes = read_file(store, b_target)?;
    let o_bytes = read_file(store, o_target)?;
    let t_bytes = read_file(store, t_target)?;
    if !(merge::is_utf8_text(&b_bytes)
        && merge::is_utf8_text(&o_bytes)
        && merge::is_utf8_text(&t_bytes))
    {
        return Ok(None);
    }
    match merge::merge_text(&o_bytes, &b_bytes, &t_bytes) {
        MergeOutcome::Clean(merged) => {
            let target = store_file(store, hash_alg, &merged, &ChunkerParams::default())?;
            Ok(Some(Entry {
                kind: merged_kind,
                target,
            }))
        }
        MergeOutcome::Conflict { .. } => Ok(None),
    }
}
