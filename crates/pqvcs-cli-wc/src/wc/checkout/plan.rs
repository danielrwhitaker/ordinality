use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::ObjectKind;

use super::{clash_losers, reason_of, REPOSITORY_ALIAS};
use crate::wc::portable::{is_hfs_repository_alias, windows_name_problem, NameFolding, Problem};
use crate::wc::state::{self, Entry};
use crate::wc::tree::{join, CachedObject, TreeBudget, TreeCache, TreeDiffEntry};

/// Reasons this module records besides those in [`state::reason`] and
/// [`Problem::reason`].
pub mod reason {
    /// A directory holding ignored or untracked files is where a file must go.
    pub const DIRECTORY_IN_THE_WAY: &[u8] = b"directory in the way";
    /// Something that can't be removed is where a directory must go.
    pub const PATH_IN_THE_WAY: &[u8] = b"path in the way";
}

/// One rescue Operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rescue {
    /// The rescue Operation's Op_ID.
    pub op: ObjectId,
    /// The Rescue_Revision.
    pub revision: ObjectId,
    /// Its Change_ID, for `ord restore --from <prefix>`.
    pub change: ChangeId,
    /// The rescued paths.
    pub paths: Vec<Vec<u8>>,
}

/// Target entries split into writable leaves and Unmaterialized_Paths, plus the
/// diff and submodule-filtered source removal candidates collected in one pass.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct Plan {
    pub(super) budget: TreeBudget,
    /// Leaves that can be written here, by path, excluding paths at or below a
    /// submodule in either `from` or `to`.
    #[doc(hidden)]
    pub wanted: BTreeMap<Vec<u8>, Entry>,
    /// Shallowest paths that can't, with their entries and reasons.
    #[doc(hidden)]
    pub unmat: BTreeMap<Vec<u8>, (Entry, Vec<u8>)>,
    /// Structural `(from, to)` diff entries under `EmptyDirs::Omit` semantics.
    #[doc(hidden)]
    pub diff: BTreeMap<Vec<u8>, TreeDiffEntry>,
    /// Source leaf paths that are candidates for removal, already excluding
    /// paths at or below a submodule in either `from` or `to`.
    pub(super) removal_candidates: BTreeSet<Vec<u8>>,
}

/// Platform-specific name problem for a single Tree component.
#[doc(hidden)]
pub fn name_problem_for_platform(name: &[u8], is_windows: bool, is_macos: bool) -> Option<Problem> {
    if is_windows {
        windows_name_problem(name)
    } else if is_macos {
        std::str::from_utf8(name)
            .is_err()
            .then_some(Problem::NotUtf8)
    } else {
        None
    }
}

/// Whether `set` contains `path` or any path strictly below `path`.
fn has_at_or_below(set: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(path) {
        return true;
    }
    let mut prefix = Vec::with_capacity(path.len().saturating_add(1));
    prefix.extend_from_slice(path);
    prefix.push(b'/');
    set.range(prefix.clone()..)
        .next()
        .is_some_and(|k| k.starts_with(&prefix))
}

#[allow(clippy::too_many_arguments)]
fn collect_from_tree_leaves(
    cache: &mut TreeCache<'_>,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    in_submodule: bool,
    record_diff: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    plan.budget.check_depth(depth)?;
    for entry in tree.entries() {
        collect_from_entry_leaves(cache, entry, prefix, depth, in_submodule, record_diff, plan)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_from_entry_leaves(
    cache: &mut TreeCache<'_>,
    entry: &TreeEntry,
    prefix: &[u8],
    depth: usize,
    in_submodule: bool,
    record_diff: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    let path = join(prefix, &entry.name);
    let entry_in_sub = in_submodule || entry.kind == EntryKind::Submodule;
    if entry.kind == EntryKind::Directory
        && let Some(sub) = cache.try_load(&entry.target)?
    {
        return collect_from_tree_leaves(
            cache,
            &sub,
            &path,
            depth.saturating_add(1),
            entry_in_sub,
            record_diff,
            plan,
        );
    }
    if record_diff {
        plan.diff.insert(
            path.clone(),
            TreeDiffEntry {
                old: Some(Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                }),
                new: None,
            },
        );
    }
    if !entry_in_sub {
        plan.removal_candidates.insert(path);
    }
    Ok(())
}

/// Walks the source Tree `from` and target Tree `to` together in one pass,
/// splitting target entries into writable leaves (`plan.wanted`) and
/// Unmaterialized_Paths (`plan.unmat`) while simultaneously recording the
/// structural `(from, to)` diff (`plan.diff`) and submodule-filtered source
/// removal candidates (`plan.removal_candidates`) (Requirements 3.4, 3.6,
/// 10.1, 10.2, 11.2). Names are checked in every directory that changed; an
/// entry equal to the source's is skipped unless it is at, above, or below a
/// prior Unmaterialized_Path that may now be materializable.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn plan_and_diff_trees(
    cache: &mut TreeCache<'_>,
    from: Option<&Tree>,
    to: &Tree,
    prefix: &[u8],
    depth: usize,
    folding: NameFolding,
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
    in_from_submodule: bool,
    in_to_submodule: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    plan.budget.enter(to, prefix)?;
    let names: Vec<&[u8]> = to.entries().iter().map(|e| e.name.as_slice()).collect();
    let losers: BTreeSet<usize> = if folding.any() {
        clash_losers(&names, folding)
    } else {
        BTreeSet::new()
    };
    let child_depth = depth.saturating_add(1);
    let mut from_iter = from.into_iter().flat_map(|t| t.entries().iter()).peekable();
    let mut to_iter = to.entries().iter().enumerate().peekable();

    loop {
        match (from_iter.peek(), to_iter.peek()) {
            (Some(&from_e), Some(&(i, to_e))) => match from_e.name.cmp(&to_e.name) {
                Ordering::Less => {
                    from_iter.next();
                    collect_from_entry_leaves(
                        cache,
                        from_e,
                        prefix,
                        depth,
                        in_from_submodule || in_to_submodule,
                        true,
                        plan,
                    )?;
                }
                Ordering::Greater => {
                    to_iter.next();
                    plan_to_entry(
                        cache,
                        None,
                        to_e,
                        i,
                        &losers,
                        prefix,
                        depth,
                        child_depth,
                        folding,
                        prior_unmat,
                        in_unmat,
                        in_from_submodule,
                        in_to_submodule,
                        plan,
                    )?;
                }
                Ordering::Equal => {
                    from_iter.next();
                    to_iter.next();
                    plan_to_entry(
                        cache,
                        Some(from_e),
                        to_e,
                        i,
                        &losers,
                        prefix,
                        depth,
                        child_depth,
                        folding,
                        prior_unmat,
                        in_unmat,
                        in_from_submodule,
                        in_to_submodule,
                        plan,
                    )?;
                }
            },
            (Some(&from_e), None) => {
                from_iter.next();
                collect_from_entry_leaves(
                    cache,
                    from_e,
                    prefix,
                    depth,
                    in_from_submodule || in_to_submodule,
                    true,
                    plan,
                )?;
            }
            (None, Some(&(i, to_e))) => {
                to_iter.next();
                plan_to_entry(
                    cache,
                    None,
                    to_e,
                    i,
                    &losers,
                    prefix,
                    depth,
                    child_depth,
                    folding,
                    prior_unmat,
                    in_unmat,
                    in_from_submodule,
                    in_to_submodule,
                    plan,
                )?;
            }
            (None, None) => break,
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn plan_to_entry(
    cache: &mut TreeCache<'_>,
    from_e: Option<&TreeEntry>,
    to_e: &TreeEntry,
    to_idx: usize,
    losers: &BTreeSet<usize>,
    prefix: &[u8],
    depth: usize,
    child_depth: usize,
    folding: NameFolding,
    prior_unmat: &BTreeSet<Vec<u8>>,
    in_unmat: bool,
    in_from_submodule: bool,
    in_to_submodule: bool,
    plan: &mut Plan,
) -> Result<(), CliError> {
    let path = join(prefix, &to_e.name);
    let entry = Entry {
        kind: to_e.kind,
        target: to_e.target.clone(),
    };
    let sub_in_from = in_from_submodule || from_e.is_some_and(|h| h.kind == EntryKind::Submodule);
    let sub_in_to = in_to_submodule || to_e.kind == EntryKind::Submodule;
    let any_sub = sub_in_from || sub_in_to;
    let same_entry = from_e.is_some_and(|h| h.kind == to_e.kind && h.target == to_e.target);

    let unmat_name_reason = if is_hfs_repository_alias(&to_e.name) {
        Some(REPOSITORY_ALIAS.to_vec())
    } else {
        let name_problem =
            name_problem_for_platform(&to_e.name, cfg!(windows), cfg!(target_os = "macos"));
        name_problem
            .or_else(|| losers.contains(&to_idx).then_some(Problem::CaseClash))
            .map(reason_of)
    };
    if let Some(why) = unmat_name_reason {
        plan.unmat.insert(path, (entry, why));
        if let Some(from_e) = from_e {
            collect_from_entry_leaves(cache, from_e, prefix, depth, any_sub, !same_entry, plan)?;
        }
        return Ok(());
    }

    let revisit = in_unmat || has_at_or_below(prior_unmat, &path);
    if !revisit && same_entry {
        return Ok(());
    }

    match cache.inspect_object(&to_e.target)? {
        CachedObject::Tree(to_sub) if to_e.kind == EntryKind::Directory => {
            let from_sub = match from_e {
                Some(h) if h.kind == EntryKind::Directory => cache.try_load(&h.target)?,
                _ => None,
            };
            if let (Some(h), None) = (from_e, &from_sub) {
                plan.diff.insert(
                    path.clone(),
                    TreeDiffEntry {
                        old: Some(Entry {
                            kind: h.kind,
                            target: h.target.clone(),
                        }),
                        new: None,
                    },
                );
                if !any_sub {
                    plan.removal_candidates.insert(path.clone());
                }
            }
            let child_in_unmat = in_unmat || prior_unmat.contains(&path);
            plan_and_diff_trees(
                cache,
                from_sub.as_deref(),
                &to_sub,
                &path,
                child_depth,
                folding,
                prior_unmat,
                child_in_unmat,
                sub_in_from,
                sub_in_to,
                plan,
            )
        }
        inspected => {
            let mut is_unmat = false;
            match inspected {
                CachedObject::Other(None) => {
                    plan.unmat.insert(
                        path.clone(),
                        (entry.clone(), state::reason::UNSUPPORTED_KIND.to_vec()),
                    );
                    is_unmat = true;
                }
                // A submodule checkout belongs to Git: Checkout never materializes,
                // replaces or removes it (Requirement 11.2). A non-Git_Link target is
                // still the kind mismatch of Requirement 3.6 below.
                CachedObject::Other(Some(ObjectKind::GitLink))
                    if to_e.kind == EntryKind::Submodule => {}
                CachedObject::Other(Some(kind)) => {
                    let fits = matches!(
                        (to_e.kind, kind),
                        (
                            EntryKind::File | EntryKind::Executable,
                            ObjectKind::Blob | ObjectKind::FileManifest
                        ) | (EntryKind::Symlink, ObjectKind::Blob)
                            | (EntryKind::Conflict, ObjectKind::Conflict)
                    );
                    if fits {
                        if !any_sub {
                            plan.wanted.insert(path.clone(), entry.clone());
                        }
                    } else {
                        plan.unmat.insert(
                            path.clone(),
                            (entry.clone(), state::reason::KIND_MISMATCH.to_vec()),
                        );
                        is_unmat = true;
                    }
                }
                CachedObject::Tree(_) => {
                    plan.unmat.insert(
                        path.clone(),
                        (entry.clone(), state::reason::KIND_MISMATCH.to_vec()),
                    );
                    is_unmat = true;
                }
            }

            match from_e {
                None => {
                    plan.diff.insert(
                        path,
                        TreeDiffEntry {
                            old: None,
                            new: Some(entry),
                        },
                    );
                }
                Some(h) => {
                    let from_sub = if h.kind == EntryKind::Directory {
                        cache.try_load(&h.target)?
                    } else {
                        None
                    };
                    if let Some(from_sub) = from_sub {
                        plan.diff.insert(
                            path.clone(),
                            TreeDiffEntry {
                                old: None,
                                new: Some(entry),
                            },
                        );
                        collect_from_tree_leaves(
                            cache,
                            &from_sub,
                            &path,
                            child_depth,
                            any_sub,
                            true,
                            plan,
                        )?;
                    } else if !same_entry {
                        plan.diff.insert(
                            path.clone(),
                            TreeDiffEntry {
                                old: Some(Entry {
                                    kind: h.kind,
                                    target: h.target.clone(),
                                }),
                                new: Some(entry),
                            },
                        );
                        if !any_sub {
                            plan.removal_candidates.insert(path);
                        }
                    } else if is_unmat && !any_sub {
                        plan.removal_candidates.insert(path);
                    }
                }
            }
            Ok(())
        }
    }
}
