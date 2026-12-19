//! `ord restore [--from R] [--force] [P...]` (Requirement 11.5).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::portable::fold_key;
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, EmptyDirs};

use super::save::{paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Arguments of `ord restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The revision to take files from (default `@-`, the parent).
    #[arg(long)]
    pub from: Option<String>,
    /// Allow restore during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// The paths to restore (default: every path).
    pub paths: Vec<PathBuf>,
}

/// Takes paths from another revision and checks them out.
pub fn restore(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let source_revision = revset::resolve(&repo, &idx, args.from.as_deref().unwrap_or("@-"))?;
    let source_change = load_change(&repo, &source_revision)?;
    let source = load_flat(&repo, &source_change.tree)?;
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "restore needs the init operation first",
        ))?;
    let view = load_view(&repo, &view_id)?;
    let current = load_change(&repo, &view.working_copy)?;
    let current_flat = load_flat(&repo, &current.tree)?;

    let mut target = current_flat.clone();
    let mut resolved_paths = Vec::with_capacity(paths.len());
    if paths.is_empty() {
        target = source;
    } else {
        let case_insensitive = repo.config().case_insensitive;
        for path in &paths {
            resolved_paths.push(resolve_restore_path(
                &current_flat,
                &source,
                path,
                case_insensitive,
            )?);
        }
        for path in &resolved_paths {
            replace_path(&mut target, &source, path);
        }
    }
    let target_tree = build_tree(repo.store(), &target)?;
    let restored_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: target_tree.clone(),
        description: current.description.clone(),
        time: SystemClock.now(),
    };
    let restored = repo.store().put(&restored_change.encode()?)?;
    let next_view = View::new(restored.clone(), view.branches().to_vec())?;

    checkout::begin(&repo, &current.tree, &target_tree)?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&restored),
        None,
    )?;
    let report = match checkout::checkout(&repo, &mut idx, &signer, &current.tree, &target_tree) {
        Ok(report) => report,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
        }
    };
    let text = render_restore(&resolved_paths, &report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn load_view(repo: &Repo, id: &ObjectId) -> Result<View, CliError> {
    Ok(View::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_change(repo: &Repo, id: &ObjectId) -> Result<Change, CliError> {
    Ok(Change::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn load_flat(repo: &Repo, tree: &ObjectId) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root = Tree::decode(&repo.store().get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Omit)?;
    Ok(flat)
}

/// Resolves a user restore path against `current` and `source`.
/// Empty paths (representing `.`) are returned unchanged.
/// On case-sensitive repositories, returns `path` if it exists in `source` or
/// `current`, and errors with [`CliError::PathNotFound`] otherwise.
/// On case-insensitive repositories, prefers an exact match in `source` or
/// `current`; otherwise falls back to an unambiguous case-folded match,
/// erroring if no path matches or if multiple distinct spellings match.
fn resolve_restore_path(
    current: &BTreeMap<Vec<u8>, Entry>,
    source: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if has_exact_path(source, path) || has_exact_path(current, path) {
        return Ok(path.to_vec());
    }
    if !case_insensitive {
        return Err(CliError::PathNotFound(path.to_vec()));
    }
    let wanted = component_matchers(current, source, path);
    let mut matches = BTreeSet::new();
    collect_case_matches(source, &wanted, &mut matches);
    collect_case_matches(current, &wanted, &mut matches);
    match matches.len() {
        0 => Err(CliError::PathNotFound(path.to_vec())),
        1 => {
            let resolved = matches.into_iter().next().unwrap_or_else(|| path.to_vec());
            if has_ancestor_case_clash(current, source, &resolved) {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "ambiguous path differing only in case; pass the exact spelling",
                )));
            }
            Ok(resolved)
        }
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn has_ancestor_case_clash(
    current: &BTreeMap<Vec<u8>, Entry>,
    source: &BTreeMap<Vec<u8>, Entry>,
    resolved: &[u8],
) -> bool {
    if !has_exact_path(source, resolved) {
        return false;
    }
    let mut wanted = Vec::new();
    for ancestor in ancestors(resolved) {
        wanted.clear();
        wanted.extend(
            ancestor
                .split(|&b| b == b'/')
                .map(|c| Component::Folded(fold_key(c))),
        );
        let mut spellings = BTreeSet::new();
        collect_case_matches(current, &wanted, &mut spellings);
        if spellings.iter().any(|s| s.as_slice() != ancestor) {
            return true;
        }
    }
    false
}

fn has_exact_path(map: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
    if map.contains_key(path) {
        return true;
    }
    let (lo, hi) = subtree_bounds(path);
    map.range(lo..hi).next().is_some()
}

/// One component of a requested path: matched exactly or case-folded.
enum Component {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl Component {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Builds the per-component matchers for 'path', resolving ancestors
/// component by component. A component is pinned to its exact spelling when
/// one tree holds both that spelling and another case variant of it at the
/// same level (case-distinct siblings such as 'Docs' and 'docs'), so matching
/// stays on the branch the request named. Otherwise it is case-folded.
fn component_matchers(
    current: &BTreeMap<Vec<u8>, Entry>,
    source: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
) -> Vec<Component> {
    let mut out: Vec<Component> = Vec::new();
    for comp in path.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_sibling_case_variant(current, &out, comp, &key)
            || has_sibling_case_variant(source, &out, comp, &key);
        out.push(if pinned {
            Component::Exact(comp.to_vec())
        } else {
            Component::Folded(key)
        });
    }
    out
}

/// Whether 'map' holds, under one exact parent prefix matching 'parents',
/// both the exact spelling 'comp' and a different spelling that folds to
/// 'key'. Spellings are tracked per exact parent prefix, so children of two
/// unrelated directories that both match a folded parent (such as
/// 'Docs/sub' and 'docs/Sub') are never treated as siblings.
fn has_sibling_case_variant(
    map: &BTreeMap<Vec<u8>, Entry>,
    parents: &[Component],
    comp: &[u8],
    key: &[u8],
) -> bool {
    let mut seen: BTreeMap<&[u8], (bool, bool)> = BTreeMap::new();
    for path in map.keys() {
        let Some((prefix, found)) = component_after(path, parents) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && fold_key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

/// The exact parent prefix of 'path' matching 'parents' (without a trailing
/// separator) and the component right after it.
fn component_after<'a>(path: &'a [u8], parents: &[Component]) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn collect_case_matches(
    map: &BTreeMap<Vec<u8>, Entry>,
    wanted: &[Component],
    out: &mut BTreeSet<Vec<u8>>,
) {
    for key in map.keys() {
        if let Some(prefix) = folded_prefix_spelling(key, wanted) {
            out.insert(prefix.to_vec());
        }
    }
}

fn folded_prefix_spelling<'a>(key: &'a [u8], wanted: &[Component]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = key.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = key.get(start..end)?;
        if !want.matches(comp) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return key.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}

fn replace_path(
    target: &mut BTreeMap<Vec<u8>, Entry>,
    source: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
) {
    if path.is_empty() {
        target.clone_from(source);
        return;
    }
    target.remove(path);
    remove_subtree(target, path);
    if let Some(entry) = source.get(path) {
        remove_ancestors(target, path);
        target.insert(path.to_vec(), entry.clone());
        return;
    }
    // Source entries never nest under a source file, so the subtree can be
    // inserted as one batch once blocking ancestors are gone.
    let (lo, hi) = subtree_bounds(path);
    let mut additions = source.range(lo..hi).peekable();
    if additions.peek().is_some() {
        remove_ancestors(target, path);
    }
    for (p, entry) in additions {
        target.insert(p.clone(), entry.clone());
    }
}

/// Removes every entry strictly below `path` with one bounded range scan.
fn remove_subtree(map: &mut BTreeMap<Vec<u8>, Entry>, path: &[u8]) {
    let (lo, hi) = subtree_bounds(path);
    let below: Vec<Vec<u8>> = map.range(lo..hi).map(|(p, _)| p.clone()).collect();
    for p in below {
        map.remove(&p);
    }
}

fn remove_ancestors(map: &mut BTreeMap<Vec<u8>, Entry>, path: &[u8]) {
    for ancestor in ancestors(path) {
        map.remove(ancestor);
    }
}

/// The key range holding exactly the paths strictly below a non-empty `path`:
/// `path/` inclusive to `path0` exclusive (`0` is the byte after `/`).
fn subtree_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut lo = path.to_vec();
    lo.push(b'/');
    let mut hi = path.to_vec();
    hi.push(b'/'.saturating_add(1));
    (lo, hi)
}

fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

fn render_restore(paths: &[Vec<u8>], report: &CheckoutReport) -> String {
    let mut out = String::new();
    if paths.is_empty() {
        out.push_str("restored all paths\n");
    } else {
        for path in paths {
            if path.is_empty() {
                out.push_str("restored .\n");
            } else {
                out.push_str("restored ");
                out.push_str(&escape(path));
                out.push('\n');
            }
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::EntryKind;

    use super::*;

    fn entry(tag: &[u8]) -> Entry {
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
        }
    }

    fn flat(paths: &[&[u8]]) -> BTreeMap<Vec<u8>, Entry> {
        paths.iter().map(|p| (p.to_vec(), entry(p))).collect()
    }

    #[test]
    fn case_sensitive_keeps_exact_bytes() {
        let current = flat(&[b"Notes.txt", b"Dir/File.txt"]);
        let source = current.clone();
        assert_eq!(
            resolve_restore_path(&current, &source, b"Notes.txt", false).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&current, &source, b"Dir", false).unwrap(),
            b"Dir"
        );
        assert_eq!(
            resolve_restore_path(&current, &source, b"", false).unwrap(),
            b""
        );
        assert!(matches!(
            resolve_restore_path(&current, &source, b"notes.txt", false),
            Err(CliError::PathNotFound(ref p)) if p == b"notes.txt"
        ));
        assert!(matches!(
            resolve_restore_path(&current, &source, b"dir", false),
            Err(CliError::PathNotFound(ref p)) if p == b"dir"
        ));
        assert!(matches!(
            resolve_restore_path(&current, &source, b"missing.txt", false),
            Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
        ));
    }

    #[test]
    fn case_insensitive_resolves_unambiguous_file_dir_deleted_and_added() {
        let source = flat(&[b"Notes.txt", b"Deleted.txt", b"Dir/Sub/Item.txt"]);
        let current = flat(&[b"Notes.txt", b"Added.txt", b"Dir/Sub/Item.txt"]);

        assert_eq!(
            resolve_restore_path(&current, &source, b"notes.txt", true).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&current, &source, b"deleted.txt", true).unwrap(),
            b"Deleted.txt"
        );
        assert_eq!(
            resolve_restore_path(&current, &source, b"added.txt", true).unwrap(),
            b"Added.txt"
        );
        assert_eq!(
            resolve_restore_path(&current, &source, b"dir/sub", true).unwrap(),
            b"Dir/Sub"
        );
        assert!(matches!(
            resolve_restore_path(&current, &source, b"missing.txt", true),
            Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
        ));
        assert_eq!(
            resolve_restore_path(&current, &source, b"", true).unwrap(),
            b""
        );
    }

    #[test]
    fn case_insensitive_prefers_exact_and_rejects_ambiguous_alias() {
        let source = flat(&[b"Notes.txt", b"notes.txt"]);
        let current = flat(&[b"Notes.txt"]);

        assert_eq!(
            resolve_restore_path(&current, &source, b"Notes.txt", true).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&current, &source, b"notes.txt", true).unwrap(),
            b"notes.txt"
        );
        let err = resolve_restore_path(&current, &source, b"NOTES.TXT", true).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn case_insensitive_rejects_deleted_child_under_case_renamed_directory() {
        let source = flat(&[b"Dir/a.txt", b"Dir/b.txt"]);
        let current = flat(&[b"dir/b.txt"]);

        let err = resolve_restore_path(&current, &source, b"dir/a.txt", true).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn case_insensitive_allows_removal_only_alias_under_case_renamed_directory() {
        let source = flat(&[b"Dir/b.txt"]);
        let current = flat(&[b"dir/b.txt", b"dir/New.txt"]);

        assert_eq!(
            resolve_restore_path(&current, &source, b"dir/new.txt", true).unwrap(),
            b"dir/New.txt"
        );
    }

    #[test]
    fn case_insensitive_keeps_exact_parent_among_case_distinct_siblings() {
        let source = flat(&[b"Docs/keep.txt"]);
        let current = flat(&[b"Docs/keep.txt", b"docs/New.txt"]);

        let err = resolve_restore_path(&current, &source, b"Docs/new.txt", true).unwrap_err();
        assert!(
            matches!(err, CliError::PathNotFound(ref p) if p == b"Docs/new.txt"),
            "unexpected error: {err:?}"
        );

        assert_eq!(
            resolve_restore_path(&current, &source, b"docs/new.txt", true).unwrap(),
            b"docs/New.txt"
        );
    }

    #[test]
    fn case_insensitive_tracks_siblings_per_exact_parent() {
        let source = flat(&[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
        let current = flat(&[
            b"Docs/sub/Old.txt",
            b"Docs/sub/New.txt",
            b"docs/Sub/keep.txt",
        ]);

        let resolved = resolve_restore_path(&current, &source, b"DOCS/Sub/new.txt", true).unwrap();
        assert_eq!(resolved, b"Docs/sub/New.txt");

        let mut target = current.clone();
        replace_path(&mut target, &source, &resolved);
        assert!(!target.contains_key(b"Docs/sub/New.txt".as_slice()));
        assert!(target.contains_key(b"docs/Sub/keep.txt".as_slice()));
    }

    #[test]
    fn case_insensitive_rejects_ambiguous_match_across_parents() {
        let source = flat(&[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
        let current = flat(&[
            b"Docs/sub/Old.txt",
            b"Docs/sub/New.txt",
            b"docs/Sub/keep.txt",
            b"docs/Sub/New.txt",
        ]);

        let err = resolve_restore_path(&current, &source, b"DOCS/Sub/new.txt", true).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }
}
