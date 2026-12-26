//! Stack topology ordering and Git/Ordinality branch metadata helpers for `ord pr`.

use std::collections::HashSet;
use std::ffi::OsStr;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::git::binary::Git;
use crate::ops::OpIndex;
use crate::repo::Repo;
use pqvcs_cli_git::git::remotes::{is_excluded_trunk, resolve_remote_trunk};

#[derive(Debug, Clone)]
pub(super) struct StackEntry {
    pub(super) head_ref: String,
    pub(super) base_ref: String,
    pub(super) revision: ObjectId,
    pub(super) description: String,
    pub(super) git_head: Option<String>,
}

/// Collects all local stack branches reachable from the working copy and orders
/// them topologically from bottom (targeting `trunk`) to top (each targeting its
/// immediate parent branch in the stack).
pub(super) fn collect_ordered_stack(
    repo: &Repo,
    idx: &OpIndex,
    git: &Git,
    remote: &str,
    trunk: &str,
) -> Result<Vec<StackEntry>, CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok(Vec::new());
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let wc = Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let mut roots = wc.parents;
    roots.push(view.working_copy.clone());
    let reachable = crate::revset::ancestors_of(repo, roots)?;
    let remote_trunk = resolve_remote_trunk(git, remote);

    let mut raw_branches: Vec<(String, ObjectId)> = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        if !reachable.contains(rev) {
            continue;
        }
        let Ok(branch) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if branch == trunk || is_excluded_trunk(branch, remote_trunk.as_deref()) {
            continue;
        }
        raw_branches.push((branch.to_owned(), rev.clone()));
    }

    if raw_branches.is_empty() {
        return Ok(Vec::new());
    }

    // Compute each branch's ancestor set so we can topologically sort bottom-to-top
    // and wire each branch's `base_ref` to its closest ancestor branch in the stack.
    let mut ancestors_by_branch: Vec<(String, ObjectId, HashSet<ObjectId>)> =
        Vec::with_capacity(raw_branches.len());
    for (name, rev) in raw_branches {
        let ancestors = crate::revset::ancestors_of(repo, vec![rev.clone()])?;
        ancestors_by_branch.push((name, rev, ancestors));
    }

    let ordered_pairs = order_stack_topologically(&ancestors_by_branch, trunk);
    let mut entries = Vec::with_capacity(ordered_pairs.len());
    for (head_ref, base_ref, revision) in ordered_pairs {
        let change = Change::decode(&repo.store().get(&revision)?).map_err(KernelError::from)?;
        let description = String::from_utf8_lossy(&change.description).into_owned();
        let git_head = git_rev_parse_head(git, &head_ref);
        entries.push(StackEntry {
            head_ref,
            base_ref,
            revision,
            description,
            git_head,
        });
    }
    Ok(entries)
}

/// Pure topological ordering helper: given `(branch_name, revision, ancestor_set)`
/// items and `trunk`, returns `(head_ref, base_ref, revision)` in bottom-to-top order.
pub(super) fn order_stack_topologically(
    items: &[(String, ObjectId, HashSet<ObjectId>)],
    trunk: &str,
) -> Vec<(String, String, ObjectId)> {
    // Count how many *other* stack branch revisions are strict ancestors of each branch.
    let mut scored: Vec<(usize, usize)> = items
        .iter()
        .enumerate()
        .map(|(idx, (_, rev, anc))| {
            let depth = items
                .iter()
                .enumerate()
                .filter(|(other_idx, (_, other_rev, _))| {
                    *other_idx != idx && other_rev != rev && anc.contains(other_rev)
                })
                .count();
            (depth, idx)
        })
        .collect();

    scored.sort_by(|(d1, i1), (d2, i2)| {
        let n1 = items.get(*i1).map(|x| x.0.as_str()).unwrap_or_default();
        let n2 = items.get(*i2).map(|x| x.0.as_str()).unwrap_or_default();
        d1.cmp(d2).then_with(|| n1.cmp(n2))
    });

    let mut out = Vec::with_capacity(scored.len());
    for (depth, idx) in &scored {
        let Some((head_ref, rev, anc)) = items.get(*idx) else {
            continue;
        };
        // Find the deepest earlier stack branch whose revision is a strict ancestor of `rev`.
        let parent_branch = scored
            .iter()
            .filter(|(other_depth, other_idx)| {
                if other_depth >= depth || other_idx == idx {
                    return false;
                }
                items
                    .get(*other_idx)
                    .is_some_and(|(_, other_rev, _)| other_rev != rev && anc.contains(other_rev))
            })
            .max_by_key(|(other_depth, _)| *other_depth)
            .and_then(|(_, other_idx)| items.get(*other_idx).map(|x| x.0.as_str()));

        let base_ref = parent_branch.unwrap_or(trunk).to_owned();
        out.push((head_ref.clone(), base_ref, rev.clone()));
    }
    out
}

pub(super) fn branch_revision_and_description(
    repo: &Repo,
    idx: &OpIndex,
    branch: &str,
) -> Result<(Option<ObjectId>, String), CliError> {
    let Some(view_id) = idx.current_view() else {
        return Ok((None, String::new()));
    };
    let view = View::decode(&repo.store().get(view_id)?).map_err(KernelError::from)?;
    let rev = view
        .branches()
        .iter()
        .find(|(name, _)| name.as_slice() == branch.as_bytes())
        .map(|(_, rev)| rev.clone());
    let Some(rev) = rev else {
        return Ok((None, String::new()));
    };
    let change = Change::decode(&repo.store().get(&rev)?).map_err(KernelError::from)?;
    let desc = String::from_utf8_lossy(&change.description).into_owned();
    Ok((Some(rev), desc))
}

pub(super) fn git_rev_parse_head(git: &Git, branch: &str) -> Option<String> {
    let local_ref = format!("refs/heads/{branch}");
    let out = git
        .run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(local_ref.as_str()),
            ],
            b"",
        )
        .ok()?;
    std::str::from_utf8(&out)
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

pub(super) fn split_description(description: &str, fallback_title: &str) -> (String, String) {
    let trimmed = description.trim();
    if trimmed.is_empty() {
        return (fallback_title.to_owned(), String::new());
    }
    let mut lines = trimmed.lines();
    let title = lines
        .next()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or(fallback_title)
        .to_owned();
    let rest: Vec<&str> = lines.collect();
    let body = rest.join("\n").trim().to_owned();
    (title, body)
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    fn fake_id(byte: u8) -> ObjectId {
        ObjectId::from_digest(HashAlgorithm::Sha384, &[byte; 48]).unwrap()
    }

    #[test]
    fn orders_three_branch_stack_topologically_with_parent_bases() {
        let r1 = fake_id(1);
        let r2 = fake_id(2);
        let r3 = fake_id(3);

        // Provide branches out of alphabetical & topological order: top, bottom, middle.
        let items = vec![
            (
                "z-top".to_owned(),
                r3.clone(),
                HashSet::from([r1.clone(), r2.clone(), r3.clone()]),
            ),
            (
                "m-mid".to_owned(),
                r2.clone(),
                HashSet::from([r1.clone(), r2.clone()]),
            ),
            ("a-base".to_owned(), r1.clone(), HashSet::from([r1.clone()])),
        ];
        let ordered = order_stack_topologically(&items, "main");
        assert_eq!(ordered.len(), 3);
        assert_eq!(ordered[0].0, "a-base");
        assert_eq!(ordered[0].1, "main");
        assert_eq!(ordered[1].0, "m-mid");
        assert_eq!(ordered[1].1, "a-base");
        assert_eq!(ordered[2].0, "z-top");
        assert_eq!(ordered[2].1, "m-mid");
    }

    #[test]
    fn splits_description_into_title_and_body() {
        assert_eq!(
            split_description("First line\n\nBody paragraph", "feat/x"),
            ("First line".to_owned(), "Body paragraph".to_owned())
        );
        assert_eq!(
            split_description("   ", "feat/x"),
            ("feat/x".to_owned(), String::new())
        );
    }
}
