//! Importing Git commits and managed refs before the working-copy snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::{Attributes, AttributesLoader};
use super::binary::Git;
use super::config::{self, FoundGitConfig, GitConfig, RefStorage};
use super::convert::{self, AttributeScratch, FilterReusePolicy, Smudged};
use super::drift::{
    base_for_parked_branch, base_for_ref, branch_for_ref, parked_message, ref_for_branch,
    ref_for_tag, tag_for_ref, Parked,
};
use super::mapping::Mapping;
use super::objects::{parse_tree, CatFile, GitTreeEntry};
use super::refs::{self, GitState};
use super::{
    git_unavailable_error, GitUnavailablePolicy, MAX_GIT_CONFIG_BYTES, MAX_SHALLOW_FILE_BYTES,
};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::{Entry, PathState, WcState};
use pqvcs_cli_core::wc::tree::{validate_ord_tree_budget_cached, TreeBudget, TreeCache};
use pqvcs_cli_core::CliError;

#[doc(hidden)]
pub mod lazy;
mod overlay_tree;
#[doc(hidden)]
pub mod probe;
#[doc(hidden)]
pub mod tree_budget;
#[doc(hidden)]
pub mod tree_cache;

#[cfg(debug_assertions)]
use self::lazy::{
    record_latest_revisions_load, record_reachable_from_sync_call, record_shallow_commits_call,
};
use self::lazy::{ImportCaches, LazyCatFile, LazyParkedNumbering};
pub use self::overlay_tree::{convert_git_tree, Converted};
#[cfg(debug_assertions)]
use self::probe::record_conversion_dir_enter;
use self::probe::{
    attribute_probe_tree_inner, probe_attributes, probe_attributes_with_filter, ProbeOutcome,
};
pub(in crate::git) use self::probe::{
    probe_attributes_for_rescue, probe_attributes_for_rescue_with_filter, ProbeCache,
};
use tree_budget::{validate_git_tree_budget, TreeBudgetCache};
pub(in crate::git) use tree_cache::ParsedGitTreeCache;

const IMPORT_LIMIT: usize = 10_000;
#[doc(hidden)]
pub const IMPORT_LIMIT_ENV: &str = "ORD_TEST_IMPORT_LIMIT";

fn print_warning(message: &str) {
    pqvcs_cli_core::helpers::write_warning(message);
}

#[doc(hidden)]
pub mod fast_files;
mod stale;
use fast_files::{
    copy_state, fast_files_state_with_mapping, load_cached_sync_point_with_bridge,
    load_mapping_with_bridge, resolve_fast_state, FastFilesRead,
};
#[doc(hidden)]
pub use stale::has_pending_import_with_mapping;
pub use stale::{
    has_pending_import, stale_git_warning_with_mapping, warn_if_git_stale,
    warn_if_git_stale_with_mapping,
};

#[doc(hidden)]
pub fn load<T: Canonical>(object_store: &dyn ObjectStore, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&object_store.get(id)?).map_err(KernelError::from)?)
}

#[doc(hidden)]
pub fn store<T: Canonical>(
    object_store: &dyn ObjectStore,
    object: &T,
) -> Result<ObjectId, CliError> {
    Ok(object_store.put(&object.encode()?)?)
}

#[doc(hidden)]
pub fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

fn join(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn head_commit(head: &HeadState, refs: &BTreeMap<Vec<u8>, GitId>) -> Option<GitId> {
    match head {
        HeadState::Attached(name) => refs.get(name).cloned(),
        HeadState::Detached(id) => Some(id.clone()),
        HeadState::Unborn(_) => None,
    }
}

fn sync_refs(sync: &GitSyncRecord) -> BTreeMap<Vec<u8>, GitId> {
    sync.refs().iter().cloned().collect()
}

fn sync_head_commit(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    sync: &GitSyncRecord,
    sync_override: Option<&GitSyncRecord>,
) -> Result<Option<GitId>, CliError> {
    let refs = sync_refs(sync);
    if let Some(id) = head_commit(&sync.head, &refs) {
        return Ok(Some(id));
    }
    if sync_override.is_none()
        && matches!(&sync.head, HeadState::Attached(name) if !refs.contains_key(name))
        && let Some(op) = idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
    {
        let view: View = load(repo.store(), &op.output_view)?;
        let wc_id = repo
            .workspace_working_copy(&view)
            .unwrap_or(&view.working_copy);
        let working: Change = load(repo.store(), wc_id)?;
        return Ok(working
            .parents
            .first()
            .and_then(|rev| mapping.git_for_revision(rev))
            .cloned());
    }
    Ok(None)
}

fn same_state(state: &GitState, sync: &GitSyncRecord) -> bool {
    state.head == sync.head
        && state.refs.len() == sync.refs().len()
        && state
            .refs
            .iter()
            .zip(sync.refs())
            .all(|((name, id), (sync_name, sync_id))| name == sync_name && id == sync_id)
}

fn same_state_for_sync(
    repo: &Repo,
    idx: &OpIndex,
    mapping: Option<&Mapping>,
    state: &GitState,
    sync: &GitSyncRecord,
    sync_override: Option<&GitSyncRecord>,
    allow_write: bool,
) -> Result<bool, CliError> {
    if !same_state(state, sync) {
        return Ok(false);
    }
    if state.head_commit.is_some() {
        let loaded;
        let mapping = match mapping {
            Some(mapping) => mapping,
            None => {
                loaded = if allow_write {
                    super::mapping::load(repo, idx)?
                } else {
                    super::mapping::load_read_only(repo, idx)?
                };
                &loaded
            }
        };
        let old_head = sync_head_commit(repo, idx, mapping, sync, sync_override)?;
        return Ok(old_head == state.head_commit);
    }
    Ok(true)
}

fn import_limit() -> usize {
    pqvcs_cli_core::env::var(IMPORT_LIMIT_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(IMPORT_LIMIT)
}

fn read_commit(reader: &mut CatFile, id: &GitId) -> Result<Vec<u8>, CliError> {
    match reader.read(id)? {
        Some((GitObjectType::Commit, body)) => {
            if git_object_id(id.format(), GitObjectType::Commit, &body) == *id {
                Ok(body)
            } else {
                Err(CliError::GitData(
                    "Git commit body does not hash to its object ID",
                ))
            }
        }
        Some(_) => Err(CliError::GitData("Git ref does not name a commit")),
        None => Err(CliError::GitData("Git commit is missing")),
    }
}

/// The root tree of a commit when the commit and its root tree are present.
/// Missing objects return `None`; malformed objects and type mismatches remain
/// import errors. Descendant trees are checked lazily only when needed.
fn available_commit_root_tree(
    reader: &mut CatFile,
    commit: &GitId,
    tree_cache: &mut ParsedGitTreeCache,
) -> Result<Option<GitId>, CliError> {
    let Some((kind, body)) = reader.read(commit)? else {
        return Ok(None);
    };
    if kind != GitObjectType::Commit {
        return Err(CliError::GitData("Git ref does not name a commit"));
    }
    if git_object_id(commit.format(), GitObjectType::Commit, &body) != *commit {
        return Err(CliError::GitData(
            "Git commit body does not hash to its object ID",
        ));
    }
    let tree = parse_commit_body(commit.format(), &body)
        .map_err(KernelError::from)?
        .tree;
    #[cfg(debug_assertions)]
    record_checkout_move_git_tree_read();
    match tree_cache.get_or_parse_optional(reader, commit.format(), &tree)? {
        Some(_) => Ok(Some(tree)),
        None => Ok(None),
    }
}

/// The tree of a commit only when the commit and every tree below it are
/// still present. Missing objects return `None`; malformed objects and type
/// mismatches remain import errors.
#[doc(hidden)]
pub fn available_commit_tree(
    reader: &mut CatFile,
    commit: &GitId,
) -> Result<Option<GitId>, CliError> {
    fn trees_present(
        reader: &mut CatFile,
        format: ObjectFormat,
        tree: &GitId,
    ) -> Result<bool, CliError> {
        let mut budget = TreeBudget::default();
        let mut visited = HashSet::new();
        let mut work = vec![(0_usize, 0_usize, tree.clone())];
        while let Some((depth, prefix_len, id)) = work.pop() {
            budget.check_depth(depth)?;
            if !visited.insert(id.clone()) {
                continue;
            }
            let Some((kind, body)) = reader.read(&id)? else {
                return Ok(false);
            };
            if kind != GitObjectType::Tree {
                return Err(CliError::GitData(
                    "unexpected Git object type during import",
                ));
            }
            let entries = parse_tree(format, &body)?;
            budget.enter_raw(
                depth,
                prefix_len,
                entries.iter().map(|entry| entry.name.len()),
            )?;
            let child_depth = depth.saturating_add(1);
            let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
            for entry in entries.into_iter().rev() {
                if entry.mode == 0o040000 {
                    let child_prefix_len = sep_prefix_len.saturating_add(entry.name.len());
                    work.push((child_depth, child_prefix_len, entry.id));
                }
            }
        }
        Ok(true)
    }

    let Some((kind, body)) = reader.read(commit)? else {
        return Ok(None);
    };
    if kind != GitObjectType::Commit {
        return Err(CliError::GitData("Git ref does not name a commit"));
    }
    if git_object_id(commit.format(), GitObjectType::Commit, &body) != *commit {
        return Err(CliError::GitData(
            "Git commit body does not hash to its object ID",
        ));
    }
    let tree = parse_commit_body(commit.format(), &body)
        .map_err(KernelError::from)?
        .tree;
    if !trees_present(reader, commit.format(), &tree)? {
        return Ok(None);
    }
    Ok(Some(tree))
}

/// The commits Git's shallow file declares as history boundaries: Git treats
/// them as roots although their bodies still name the omitted parents.
pub fn shallow_commits(git: &Git, format: ObjectFormat) -> Result<HashSet<GitId>, CliError> {
    #[cfg(debug_assertions)]
    record_shallow_commits_call();
    let path = git.common_dir().join("shallow");
    let text = match read_bounded(&path, MAX_SHALLOW_FILE_BYTES) {
        Ok(BoundedFile::Bytes(text)) => text,
        Ok(BoundedFile::NotFound) => return Ok(HashSet::new()),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git shallow file is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData("Git shallow file exceeds size limit"));
        }
        Err(source) => return Err(CliError::Io { path, source }),
    };
    text.split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let bytes =
                hex::decode(line).map_err(|_| CliError::GitData("malformed Git shallow file"))?;
            GitId::new(format, &bytes).map_err(|_| CliError::GitData("malformed Git shallow file"))
        })
        .collect()
}

/// The parents import follows: none for a declared shallow commit.
fn effective_parents<'a>(
    id: &GitId,
    parents: &'a [GitId],
    shallow: &HashSet<GitId>,
) -> &'a [GitId] {
    if shallow.contains(id) {
        &[]
    } else {
        parents
    }
}

fn reachable_from_sync(
    reader: &mut CatFile,
    mapping: &Mapping,
    shallow: &HashSet<GitId>,
    sync: Option<&GitSyncRecord>,
) -> Result<HashSet<GitId>, CliError> {
    #[cfg(debug_assertions)]
    record_reachable_from_sync_call();
    let mut reachable = HashSet::new();
    let Some(sync) = sync else {
        return Ok(reachable);
    };
    let refs = sync_refs(sync);
    let mut work: Vec<GitId> = head_commit(&sync.head, &refs).into_iter().collect();
    work.extend(sync.refs().iter().map(|(_, id)| id.clone()));
    while let Some(id) = work.pop() {
        if mapping.revision_for_git(&id).is_some() || !reachable.insert(id.clone()) {
            continue;
        }
        let body = match reader.read(&id)? {
            Some((GitObjectType::Commit, body)) => body,
            Some(_) | None => continue,
        };
        let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
        work.extend_from_slice(effective_parents(&id, &parsed.parents, shallow));
    }
    Ok(reachable)
}

#[doc(hidden)]
pub mod walk;
use walk::{foreign_warning, object, walk_commits};

#[cfg(debug_assertions)]
std::thread_local! {
    static IN_CHECKOUT_MOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CHECKOUT_MOVE_GIT_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CHECKOUT_MOVE_ORD_TREE_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FLATTEN_TREE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_checkout_move_git_tree_read_if_active() {
    IN_CHECKOUT_MOVE.with(|active| {
        if active.get() {
            record_checkout_move_git_tree_read();
        }
    });
}

#[cfg(debug_assertions)]
fn record_checkout_move_git_tree_read() {
    CHECKOUT_MOVE_GIT_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_checkout_move_git_tree_reads() -> usize {
    CHECKOUT_MOVE_GIT_TREE_READS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
fn record_checkout_move_ord_tree_load() {
    CHECKOUT_MOVE_ORD_TREE_LOADS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_checkout_move_ord_tree_loads() -> usize {
    CHECKOUT_MOVE_ORD_TREE_LOADS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
fn record_flatten_tree_call() {
    FLATTEN_TREE_CALLS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_flatten_tree_calls() -> usize {
    FLATTEN_TREE_CALLS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
struct CheckoutMoveScope(bool);

#[cfg(debug_assertions)]
impl CheckoutMoveScope {
    fn enter() -> Self {
        let prev = IN_CHECKOUT_MOVE.with(|active| active.replace(true));
        Self(prev)
    }
}

#[cfg(debug_assertions)]
impl Drop for CheckoutMoveScope {
    fn drop(&mut self) {
        IN_CHECKOUT_MOVE.with(|active| active.set(self.0));
    }
}

fn is_supported_git_mode(mode: u64) -> bool {
    matches!(
        mode,
        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
    )
}

#[allow(clippy::too_many_arguments)]
fn convert_git_file(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    git: &Git,
    cfg: &GitConfig,
    attrs: &Attributes,
    reader: &mut CatFile,
    scratch: &mut AttributeScratch,
    path: &[u8],
    entry_id: &GitId,
) -> Result<ObjectId, CliError> {
    let attrs_for_path = attrs.for_path(path)?;
    let bytes = if convert::asks_git(&attrs_for_path) {
        convert::smudge_with_attributes(git, scratch, attrs, path, entry_id)?
    } else {
        let blob = object(reader, entry_id, GitObjectType::Blob)?;
        match convert::smudge(&attrs_for_path, cfg, &blob)? {
            Smudged::Bytes(bytes) => bytes,
            Smudged::AskGit => {
                convert::smudge_with_attributes(git, scratch, attrs, path, entry_id)?
            }
        }
    };
    Ok(store_file(
        object_store,
        repo.config().hash,
        &bytes,
        &ChunkerParams::default(),
    )?)
}

#[allow(clippy::too_many_arguments)]
fn convert_git_leaf(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    git: &Git,
    cfg: &GitConfig,
    attrs: &Attributes,
    reader: &mut CatFile,
    scratch: &mut AttributeScratch,
    path: &[u8],
    entry: &super::objects::GitTreeEntry,
) -> Result<TreeEntry, CliError> {
    match entry.mode {
        0o100644 | 0o100664 | 0o100755 => {
            let kind = if entry.mode == 0o100755 {
                EntryKind::Executable
            } else {
                EntryKind::File
            };
            Ok(TreeEntry {
                name: entry.name.clone(),
                kind,
                target: convert_git_file(
                    repo,
                    object_store,
                    git,
                    cfg,
                    attrs,
                    reader,
                    scratch,
                    path,
                    &entry.id,
                )?,
            })
        }
        0o120000 => {
            let blob = object(reader, &entry.id, GitObjectType::Blob)?;
            Ok(TreeEntry {
                name: entry.name.clone(),
                kind: EntryKind::Symlink,
                target: store_blob(object_store, &blob)?,
            })
        }
        0o160000 => {
            let link = GitLink {
                id: entry.id.clone(),
            };
            Ok(TreeEntry {
                name: entry.name.clone(),
                kind: EntryKind::Submodule,
                target: store(object_store, &link)?,
            })
        }
        _ => Err(CliError::GitData("unsupported mode in Git tree")),
    }
}
#[doc(hidden)]
pub mod conversion;
#[doc(hidden)]
pub use self::conversion::{AttrReuse, Conversion};

#[derive(Default)]
#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct GitTreeShape {
    #[doc(hidden)]
    pub leaves: BTreeMap<Vec<u8>, (u64, GitId)>,
    /// Directories whose representable Git entries are all foreign or absent.
    /// Conversion still puts such a directory in the ord Tree, so the checkout
    /// overlay has to carry it even though no leaf path names it.
    #[cfg_attr(not(test), allow(dead_code))]
    #[doc(hidden)]
    pub empty_dirs: BTreeSet<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn flatten_git_tree(
    reader: &mut CatFile,
    format: ObjectFormat,
    tree: &GitId,
    prefix: &[u8],
    representable_path: bool,
    budget_cache: &mut TreeBudgetCache,
    tree_cache: &mut ParsedGitTreeCache,
    out: &mut GitTreeShape,
) -> Result<(), CliError> {
    validate_git_tree_budget(
        reader,
        format,
        tree,
        prefix,
        false,
        budget_cache,
        tree_cache,
    )?;
    let mut budget = TreeBudget::default();
    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    let mut work = vec![(
        tree.clone(),
        prefix.to_vec(),
        initial_depth,
        representable_path,
    )];
    while let Some((tree_id, dir_prefix, depth, is_representable_path)) = work.pop() {
        let entries = tree_cache.get_or_parse(reader, format, &tree_id)?;
        budget.enter_raw(
            depth,
            dir_prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        let mut representable = false;
        let mut subdirs = Vec::new();
        for entry in entries.iter() {
            let path = join(&dir_prefix, &entry.name);
            let name_valid = check_entry_name(&entry.name).is_ok();
            let supported = matches!(
                entry.mode,
                0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
            );
            if name_valid && supported {
                representable = true;
            }
            if entry.mode == 0o040000 {
                subdirs.push((
                    entry.id.clone(),
                    path,
                    depth.saturating_add(1),
                    is_representable_path && name_valid,
                ));
            } else {
                out.leaves.insert(path, (entry.mode, entry.id.clone()));
            }
        }
        if !representable && is_representable_path && !dir_prefix.is_empty() {
            out.empty_dirs.insert(dir_prefix);
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

#[doc(hidden)]
pub mod move_checkout;

mod checkout;
use checkout::checkout_tree_for_unborn;
use move_checkout::{checkout_tree_for_move, CheckoutMove, TargetTreeReuse};

#[doc(hidden)]
pub mod import_tree;
use import_tree::*;

fn latest_revisions(
    object_store: &dyn ObjectStore,
    idx: &OpIndex,
) -> Result<HashMap<ChangeId, ObjectId>, CliError> {
    let mut latest = HashMap::new();
    for revision in idx.revisions() {
        #[cfg(debug_assertions)]
        record_latest_revisions_load();
        let change: Change = load(object_store, revision)?;
        latest.insert(change.id, revision.clone());
    }
    Ok(latest)
}

fn state_values(state: &GitState) -> Vec<GitId> {
    let mut values: Vec<GitId> = state.refs.values().cloned().collect();
    if let Some(head) = state.head_commit().cloned() {
        values.push(head);
    }
    values.sort();
    values.dedup();
    values
}

fn changed_values(state: &GitState, sync: Option<&GitSyncRecord>) -> Vec<GitId> {
    let Some(sync) = sync else {
        return state_values(state);
    };
    let old_refs = sync_refs(sync);
    let mut names: HashSet<&[u8]> = state.refs.keys().map(Vec::as_slice).collect();
    names.extend(old_refs.keys().map(Vec::as_slice));
    let mut values = Vec::new();
    for name in names {
        if state.refs.get(name) != old_refs.get(name)
            && let Some(id) = state.refs.get(name)
        {
            values.push(id.clone());
        }
    }
    let old_head = head_commit(&sync.head, &old_refs);
    let new_head = state.head_commit().cloned();
    if state.head != sync.head || new_head != old_head {
        values.extend(new_head);
    }
    values.sort();
    values.dedup();
    values
}

fn revision_for_git(
    mapping: &Mapping,
    imported: &HashMap<GitId, ObjectId>,
    git: &GitId,
) -> Option<ObjectId> {
    mapping
        .revision_for_git(git)
        .or_else(|| imported.get(git))
        .cloned()
}

/// Whether `target` is `start` itself or one of its first-class Revision
/// ancestors. Predecessor links are snapshot history inside one Change, not
/// commit ancestry, so they are not followed here.
#[doc(hidden)]
pub fn revision_reaches(
    object_store: &dyn ObjectStore,
    start: &ObjectId,
    target: &ObjectId,
) -> Result<bool, CliError> {
    let mut seen = HashSet::new();
    let mut work = vec![start.clone()];
    while let Some(id) = work.pop() {
        if id == *target {
            return Ok(true);
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        let change: Change = load(object_store, &id)?;
        work.extend(change.parents);
    }
    Ok(false)
}

type RefPlan = (
    BTreeMap<Vec<u8>, ObjectId>,
    BTreeMap<Vec<u8>, ObjectId>,
    Vec<Parked>,
);

fn update_refs(
    object_store: &dyn ObjectStore,
    mapping: &Mapping,
    imported: &HashMap<GitId, ObjectId>,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
    numbering: &mut LazyParkedNumbering<'_>,
) -> Result<RefPlan, CliError> {
    let old_refs = sync.map(sync_refs).unwrap_or_default();
    let mut branches: BTreeMap<Vec<u8>, ObjectId> = view.branches().iter().cloned().collect();
    let mut tags: BTreeMap<Vec<u8>, ObjectId> = view.tags().iter().cloned().collect();
    let mut parked = Vec::new();
    let mut names: BTreeSet<Vec<u8>> = state.refs.keys().cloned().collect();
    names.extend(old_refs.keys().cloned());
    names.extend(
        view.branches()
            .iter()
            .map(|(branch, _)| ref_for_branch(branch)),
    );
    names.extend(view.tags().iter().map(|(tag, _)| ref_for_tag(tag)));
    let mut drift = Vec::new();
    // First apply every ordinary move and deletion. Parking decisions are
    // made only against this final branch map: a parked ref deleted in the
    // same Git state must not protect a displaced commit merely because ref
    // iteration used to visit it before its deletion.
    for name in names {
        if let Some(tag) = tag_for_ref(&name) {
            let g = state.refs.get(&name);
            let s = old_refs.get(&name);
            if g == s {
                continue;
            }
            let c = tags.get(&tag).cloned();
            let c_matches_git = match (c.as_ref(), g) {
                (None, None) => true,
                (Some(revision), Some(git)) => mapping.git_for_revision(revision) == Some(git),
                _ => false,
            };
            if c_matches_git {
                continue;
            }
            let c_unchanged = match (c.as_ref(), s) {
                (None, None) => true,
                (Some(revision), Some(old)) => mapping.git_for_revision(revision) == Some(old),
                _ => false,
            };
            if c_unchanged {
                match g {
                    Some(git) => {
                        let revision = revision_for_git(mapping, imported, git)
                            .ok_or(CliError::GitData("imported Git ref has no Revision"))?;
                        tags.insert(tag, revision);
                    }
                    None => {
                        tags.remove(&tag);
                    }
                }
                continue;
            }
            if let Some(git) = g {
                drift.push((name, tag, git.clone(), c));
            }
            continue;
        }
        let Some(branch) = branch_for_ref(&name) else {
            continue;
        };
        let g = state.refs.get(&name);
        let s = old_refs.get(&name);
        if g == s {
            continue;
        }
        let c = branches.get(&branch).cloned();
        let c_matches_git = match (c.as_ref(), g) {
            (None, None) => true,
            (Some(revision), Some(git)) => mapping.git_for_revision(revision) == Some(git),
            _ => false,
        };
        if c_matches_git {
            continue;
        }
        let c_unchanged = match (c.as_ref(), s) {
            (None, None) => true,
            (Some(revision), Some(old)) => mapping.git_for_revision(revision) == Some(old),
            _ => false,
        };
        if c_unchanged {
            match g {
                Some(git) => {
                    let revision = revision_for_git(mapping, imported, git)
                        .ok_or(CliError::GitData("imported Git ref has no Revision"))?;
                    branches.insert(branch, revision);
                }
                None => {
                    branches.remove(&branch);
                }
            }
            continue;
        }

        if let Some(git) = g {
            drift.push((name, branch, git.clone(), c));
        }
    }

    for (name, _branch, git, c) in drift {
        // Drift: the Repository's branch stays put. A Git-side commit that is
        // not already part of that branch's Revision ancestry gets a new
        // Parked_Branch, so the losing Git value remains named and reachable.
        let git_revision = revision_for_git(mapping, imported, &git)
            .ok_or(CliError::GitData("imported Git ref has no Revision"))?;
        let reachable = match &c {
            Some(repository_revision) => {
                revision_reaches(object_store, repository_revision, &git_revision)?
            }
            None => false,
        };
        if reachable {
            continue;
        }
        let Some(base) = base_for_ref(&name) else {
            continue;
        };
        let mut already_parked = false;
        for (existing, revision) in &branches {
            if base_for_parked_branch(existing) == Some(base.as_slice())
                && revision_reaches(object_store, revision, &git_revision)?
            {
                already_parked = true;
                break;
            }
        }
        if already_parked {
            continue;
        }
        let name = numbering.allocate(&base)?;
        branches.insert(name.branch.clone(), git_revision.clone());
        parked.push(Parked {
            branch: name.branch,
            git_ref: name.git_ref,
            revision: git_revision,
        });
    }
    Ok((branches, tags, parked))
}

fn is_special_path_state(state: &PathState) -> bool {
    matches!(
        state,
        PathState::Unmaterialized { .. }
            | PathState::Pending { .. }
            | PathState::ConflictWritten { .. }
    )
}

#[doc(hidden)]
pub fn filter_wc_state(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<Option<WcState>, CliError> {
    let mut state = WcState::load(repo)?;
    if !state
        .records
        .values()
        .any(|record| is_special_path_state(&record.state))
    {
        return Ok(None);
    }
    let mut flat = BTreeMap::new();
    flatten_tree(object_store, tree, b"", &mut flat)?;
    let before = state.records.len();
    state.records.retain(|path, record| {
        if is_special_path_state(&record.state) {
            flat.get(path) == record.state.entry().as_ref()
        } else {
            true
        }
    });
    if state.records.len() != before {
        Ok(Some(state))
    } else {
        Ok(None)
    }
}

/// Summary of commits and parked refs imported from colocated Git.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    /// Number of Git commits imported into the repository.
    pub commits: usize,
    /// Parked Git refs created during import (for example, `refs/ord/parked/main/1`).
    pub parked_refs: Vec<Vec<u8>>,
    /// Whether import was skipped because Git was unavailable or refused ownership.
    pub unavailable: bool,
}

impl ImportSummary {
    /// Returns `true` when no commits were imported, no refs were parked, and
    /// Git did not degrade as unavailable.
    pub fn is_empty(&self) -> bool {
        self.commits == 0 && self.parked_refs.is_empty() && !self.unavailable
    }

    /// Merges another import summary into this one.
    pub fn extend(&mut self, other: Self) {
        self.commits = self.commits.saturating_add(other.commits);
        self.parked_refs.extend(other.parked_refs);
        self.unavailable |= other.unavailable;
    }
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct Prepared {
    #[doc(hidden)]
    pub view: View,
    #[doc(hidden)]
    pub commits: Vec<ObjectId>,
    #[doc(hidden)]
    pub revisions: Vec<ObjectId>,
    parked: Vec<Parked>,
    #[doc(hidden)]
    pub wc_state: Option<WcState>,
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn prepare_import(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    idx: &OpIndex,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    state: &GitState,
    sync_override: Option<&GitSyncRecord>,
) -> Result<Prepared, CliError> {
    let sync = sync_override.or_else(|| mapping.sync_point());
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git import needs a current view",
    ))?;
    let old_view: View = load(object_store, view_id)?;
    let old_wc_id = repo.workspace_working_copy(&old_view)?;
    let old_working: Change = load(object_store, old_wc_id)?;
    let tips_only = sync.is_none();
    let values = changed_values(state, sync);
    let roots: Vec<GitId> = values
        .into_iter()
        .filter(|id| mapping.revision_for_git(id).is_none())
        .collect();
    let mut reader = LazyCatFile::new(git);
    let mut caches: Option<ImportCaches> = None;
    let mut imported: HashMap<GitId, ObjectId> = HashMap::new();
    let mut imported_foreign: HashMap<GitId, Vec<ForeignEntry>> = HashMap::new();
    let mut commits = Vec::new();
    let mut revisions = Vec::new();
    let wc_first_git = old_working
        .parents
        .first()
        .and_then(|revision| mapping.git_for_revision(revision));

    if !roots.is_empty() {
        let shallow = shallow_commits(git, cfg.object_format)?;
        let cat_file = reader.get_mut()?;
        let sync_reachable = reachable_from_sync(cat_file, mapping, &shallow, sync)?;
        let walk = walk_commits(
            cat_file,
            mapping,
            &sync_reachable,
            &shallow,
            &roots,
            tips_only,
        )?;

        if !walk.order.is_empty() {
            let caches = ImportCaches::get_or_init(&mut caches, repo, object_store, cfg)?;
            let mut latest = latest_revisions(object_store, idx)?;
            let mut used_working_change = false;

            for git_id in &walk.order {
                let body = walk
                    .bodies
                    .get(git_id)
                    .ok_or(CliError::GitData("walked commit body missing"))?;
                let parsed = parse_commit_body(git_id.format(), body).map_err(KernelError::from)?;
                let git_parents = effective_parents(git_id, &parsed.parents, &shallow);
                let is_shallow = shallow.contains(git_id);
                let mut parents = Vec::new();
                let mut boundary_parents = Vec::new();
                for parent in &parsed.parents {
                    if !is_shallow
                        && let Some(revision) = mapping
                            .revision_for_git(parent)
                            .or_else(|| imported.get(parent))
                    {
                        parents.push(revision.clone());
                        continue;
                    }
                    boundary_parents.push(parent.clone());
                }
                boundary_parents.sort_by(|a, b| a.bytes().cmp(b.bytes()));
                boundary_parents.dedup();

                let first_parent_git = git_parents.first().cloned();
                let first_parent_revision = first_parent_git
                    .as_ref()
                    .and_then(|parent| {
                        mapping
                            .revision_for_git(parent)
                            .or_else(|| imported.get(parent))
                    })
                    .cloned();
                let (parent_tree, parent_git_tree) = first_parent_revision
                    .as_ref()
                    .map(
                        |revision| -> Result<(Option<ObjectId>, Option<GitId>), CliError> {
                            let change: Change = load(object_store, revision)?;
                            let body = if let Some(parent) = first_parent_git.as_ref() {
                                if let Some(body) = walk.bodies.get(parent) {
                                    body.clone()
                                } else if let Some(record_id) = mapping.commit_record(parent) {
                                    let record: GitCommitRecord = load(object_store, record_id)?;
                                    record.body
                                } else {
                                    Vec::new()
                                }
                            } else {
                                Vec::new()
                            };
                            let tree = if body.is_empty() {
                                None
                            } else {
                                Some(
                                    parse_commit_body(git_id.format(), &body)
                                        .map_err(KernelError::from)?
                                        .tree,
                                )
                            };
                            Ok((Some(change.tree), tree))
                        },
                    )
                    .transpose()?
                    .unwrap_or((None, None));
                let inherited = match (&first_parent_git, &parent_git_tree) {
                    (Some(parent), Some(_)) => {
                        if let Some(foreign) = imported_foreign.get(parent) {
                            foreign.clone()
                        } else if let Some(record_id) = mapping.commit_record(parent) {
                            load::<GitCommitRecord>(object_store, record_id)?
                                .foreign_entries()
                                .to_vec()
                        } else {
                            Vec::new()
                        }
                    }
                    _ => Vec::new(),
                };
                let probe = probe_attributes(
                    repo,
                    object_store,
                    cat_file,
                    cfg.object_format,
                    &parsed.tree,
                    parent_git_tree.as_ref(),
                    parent_tree.as_ref(),
                    &mut caches.probe_cache,
                    &mut caches.tree_cache,
                    true,
                )?;
                let attrs_tree = probe.tree.unwrap_or_else(|| caches.empty_tree.clone());
                let mut attrs = caches.attrs_loader.load_in(object_store, &attrs_tree)?;
                let parent_attrs = if probe.pruned
                    || !probe.changed_attr_dirs.is_empty()
                    || attrs.has_delegated_rules()
                {
                    parent_tree
                        .as_ref()
                        .map(|tree| caches.attrs_loader.load_in(object_store, tree))
                        .transpose()?
                } else {
                    None
                };
                let current_snapshot =
                    convert::snapshot_for_attrs(&attrs, &caches.driver_fingerprints);
                let parent_snapshot = parent_git_tree
                    .as_ref()
                    .and_then(|tree| caches.filter_state.get_import(tree));
                let filter_policy = FilterReusePolicy::new(cfg, &current_snapshot, parent_snapshot);
                let dir_has_non_reusable = |dir: &[u8]| {
                    !filter_policy.external_attrs_match()
                        || attrs.has_non_reusable_delegated_rules_in_subtree(dir, &filter_policy)
                        || parent_attrs.as_deref().is_some_and(|parent| {
                            parent.has_non_reusable_delegated_rules_in_subtree(dir, &filter_policy)
                        })
                };
                if probe
                    .pruned_dirs
                    .iter()
                    .any(|dir| dir_has_non_reusable(dir))
                {
                    let scoped_probe = probe_attributes_with_filter(
                        repo,
                        object_store,
                        cat_file,
                        cfg.object_format,
                        &parsed.tree,
                        parent_git_tree.as_ref(),
                        parent_tree.as_ref(),
                        &mut caches.probe_cache,
                        &mut caches.tree_cache,
                        false,
                        &dir_has_non_reusable,
                    )?;
                    let scoped_attrs_tree = scoped_probe
                        .tree
                        .unwrap_or_else(|| caches.empty_tree.clone());
                    attrs = caches
                        .attrs_loader
                        .load_in(object_store, &scoped_attrs_tree)?;
                }
                let mut conversion = Conversion {
                    repo,
                    store: object_store,
                    git,
                    cfg,
                    attrs: &attrs,
                    attr_reuse: AttrReuse::Check {
                        parent_attrs: parent_attrs.as_deref(),
                        changed_dirs: &probe.changed_attr_dirs,
                        filter_policy: Some(&filter_policy),
                    },
                    reader: cat_file,
                    budget_cache: &mut caches.budget_cache,
                    tree_cache: &mut caches.tree_cache,
                    inherited: &inherited,
                    scratch: &mut caches.scratch,
                    foreign: Vec::new(),
                    warnings: Vec::new(),
                    pending_smudge: Vec::new(),
                    pending_trees: Vec::new(),
                };
                let tree = conversion.directory(
                    &parsed.tree,
                    b"",
                    parent_git_tree.as_ref(),
                    parent_tree.as_ref(),
                    git_id,
                )?;
                caches
                    .filter_state
                    .record_import(&parsed.tree, current_snapshot.clone());
                caches.filter_state.record_export(&tree, current_snapshot);
                for warning in &conversion.warnings {
                    print_warning(warning);
                }

                let takes_working_id = parsed.ord_change.is_none()
                    && wc_first_git.is_some()
                    && git_parents.first() == wc_first_git
                    && !used_working_change;
                let change_id = if let Some(id) = parsed.ord_change {
                    id
                } else if takes_working_id {
                    old_working.id
                } else {
                    ChangeId::random()?
                };
                if change_id == old_working.id {
                    used_working_change = true;
                }
                let predecessor = latest.get(&change_id).cloned();
                let time = parsed
                    .committer_time
                    .and_then(|seconds| seconds.checked_mul(1_000))
                    .unwrap_or(0);
                let change = Change {
                    id: change_id,
                    parents,
                    predecessors: predecessor.into_iter().collect(),
                    tree,
                    description: parsed.message.to_vec(),
                    time,
                };
                let revision = store(object_store, &change)?;
                let record = GitCommitRecord::with_boundary_parents(
                    git_id.clone(),
                    body.clone(),
                    revision.clone(),
                    Origin::Observed,
                    conversion.foreign,
                    boundary_parents,
                )?;
                let record_id = store(object_store, &record)?;
                imported_foreign.insert(git_id.clone(), record.foreign_entries().to_vec());
                latest.insert(change_id, revision.clone());
                imported.insert(git_id.clone(), revision.clone());
                commits.push(record_id);
                revisions.push(revision);
            }
            caches.filter_state.save_best_effort(repo);
        }
    }

    let mut numbering = LazyParkedNumbering::new(object_store, idx, state, sync, &old_view, cfg);
    let (mut branches, tags, mut parked) = update_refs(
        object_store,
        mapping,
        &imported,
        state,
        sync,
        &old_view,
        &mut numbering,
    )?;
    let mut working_copy = repo.workspace_working_copy(&old_view)?.clone();
    let old_head = match sync {
        Some(sync) => sync_head_commit(repo, idx, mapping, sync, sync_override)?,
        None => None,
    };
    let new_head = state.head_commit().cloned();
    let repo_head_changed = if sync.is_none() && idx.ops().len() > 1 {
        true
    } else {
        match (old_working.parents.first(), old_head.as_ref()) {
            (None, None) => false,
            (Some(parent), Some(old)) => mapping.git_for_revision(parent) != Some(old),
            _ => true,
        }
    };
    let git_head_changed = sync.is_none_or(|sync| state.head != sync.head) || new_head != old_head;
    let wc_parent_head_matches = wc_first_git == new_head.as_ref();
    let mut wc_state = None;
    if git_head_changed && !repo_head_changed && !wc_parent_head_matches {
        if let Some(head_git) = &new_head {
            let parent = mapping
                .revision_for_git(head_git)
                .or_else(|| imported.get(head_git))
                .ok_or(CliError::GitData("imported HEAD has no Revision"))?;
            let parent_change: Change = load(object_store, parent)?;
            let new_commit_has_foreign = if let Some(foreign) = imported_foreign.get(head_git) {
                !foreign.is_empty()
            } else if let Some(record_id) = mapping.commit_record(head_git) {
                !load::<GitCommitRecord>(object_store, record_id)?
                    .foreign_entries()
                    .is_empty()
            } else {
                true
            };
            let caches = ImportCaches::get_or_init(&mut caches, repo, object_store, cfg)?;
            let target_reuse = if imported.contains_key(head_git) {
                TargetTreeReuse::FreshInRun
            } else {
                TargetTreeReuse::Verify {
                    filter_state: &caches.filter_state,
                    driver_fingerprints: &caches.driver_fingerprints,
                }
            };
            let cat_file = reader.get_mut()?;
            let tree = checkout_tree_for_move(
                repo,
                object_store,
                git,
                cfg,
                cat_file,
                &caches.empty_tree,
                CheckoutMove {
                    old_commit: old_head.as_ref(),
                    new_commit: head_git,
                    old_working_tree: &old_working.tree,
                    fallback_tree: &parent_change.tree,
                    target_reuse,
                    new_commit_has_foreign,
                },
                &mut caches.probe_cache,
                &mut caches.budget_cache,
                &mut caches.tree_cache,
                &mut caches.attrs_loader,
                &mut caches.scratch,
            )?;
            let revision = store(
                object_store,
                &Change {
                    id: ChangeId::random()?,
                    parents: vec![parent.clone()],
                    predecessors: Vec::new(),
                    tree: tree.clone(),
                    description: Vec::new(),
                    time: SystemClock.now(),
                },
            )?;
            working_copy = revision;
            wc_state = filter_wc_state(repo, object_store, &tree)?;
        } else if matches!(state.head, HeadState::Unborn(_)) {
            let caches = ImportCaches::get_or_init(&mut caches, repo, object_store, cfg)?;
            let tree = checkout_tree_for_unborn(
                object_store,
                cfg,
                &mut reader,
                old_head.as_ref(),
                &old_working.tree,
                &caches.empty_tree,
                &mut caches.budget_cache,
                &mut caches.tree_cache,
            )?;
            let revision = store(
                object_store,
                &Change {
                    id: ChangeId::random()?,
                    parents: Vec::new(),
                    predecessors: Vec::new(),
                    tree: tree.clone(),
                    description: Vec::new(),
                    time: SystemClock.now(),
                },
            )?;
            working_copy = revision;
            wc_state = filter_wc_state(repo, object_store, &tree)?;
        }
    } else if git_head_changed
        && repo_head_changed
        && let Some(head_git) = &new_head
    {
        let head_revision = revision_for_git(mapping, &imported, head_git)
            .ok_or(CliError::GitData("imported HEAD has no Revision"))?;
        let mut branch_reaches = false;
        for branch_revision in branches.values() {
            if revision_reaches(object_store, branch_revision, &head_revision)? {
                branch_reaches = true;
                break;
            }
        }
        if !branch_reaches {
            let name = numbering.allocate(b"HEAD")?;
            branches.insert(name.branch.clone(), head_revision.clone());
            parked.push(Parked {
                branch: name.branch,
                git_ref: name.git_ref,
                revision: head_revision,
            });
        }
    }

    let view = View::new_with_workspaces(
        old_view.working_copy.clone(),
        branches.into_iter().collect::<Vec<(Vec<u8>, ObjectId)>>(),
        tags.into_iter().collect::<Vec<(Vec<u8>, ObjectId)>>(),
        old_view.workspaces().to_vec(),
    )?
    .with_workspace_revision(repo.workspace_name().as_bytes(), working_copy)?;
    Ok(Prepared {
        view,
        commits,
        revisions,
        parked,
        wc_state,
    })
}

fn print_parked(repo: &Repo, parked: &Parked) -> Result<(), CliError> {
    let change: Change = load(repo.store(), &parked.revision)?;
    let rendered = change.id.render();
    let prefix: String = rendered.chars().take(8).collect();
    let message = parked_message(
        &parked.branch,
        &parked.git_ref,
        &change.description,
        &prefix,
    );
    pqvcs_cli_core::stderr::write_line(&message);
    Ok(())
}

enum ImportOutcome {
    NotColocated,
    Unavailable,
    Synced(GitState, ImportSummary),
}

fn import_impl(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
    mut ctx: Option<&mut crate::bridge_context::BridgeContext>,
    policy: GitUnavailablePolicy,
) -> Result<ImportOutcome, CliError> {
    let colocated = match ctx.as_deref_mut() {
        Some(ctx) => ctx.is_colocated(repo),
        None => super::colocate::is_colocated(repo),
    };
    if !colocated {
        return Ok(ImportOutcome::NotColocated);
    }
    let git_dirs = match ctx.as_deref_mut() {
        Some(ctx) => ctx.resolved_git_dirs(repo)?,
        None => super::colocate::resolve_git_dirs(repo.root())?,
    };
    let bridge_config = if baseline.is_none() || ctx.is_some() {
        match ctx.as_deref_mut() {
            Some(ctx) => ctx.bridge_config(repo)?,
            None => super::colocate::read_config(repo)?,
        }
    } else {
        None
    };
    let mut mapping = ctx.as_deref_mut().and_then(|c| c.take_mapping(idx));
    let mut cached_sync: Option<GitSyncRecord> = None;
    if mapping.is_none() && baseline.is_none() {
        if idx.git_sync_entries().is_empty() {
            mapping = Some(Mapping::empty());
        } else {
            match load_cached_sync_point_with_bridge(repo, idx, bridge_config)? {
                Some(sync) => cached_sync = Some(sync),
                None => mapping = Some(load_mapping_with_bridge(repo, idx, bridge_config)?),
            }
        }
    }
    let effective_sync = baseline
        .or_else(|| mapping.as_ref().and_then(Mapping::sync_point))
        .or(cached_sync.as_ref());
    let mut fast_state = None;
    let mut fast_fallback = None;
    if baseline.is_none()
        && let Some(bridge) = bridge_config
    {
        match fast_files_state_with_mapping(
            repo,
            &git_dirs.git_dir,
            &git_dirs.common_dir,
            bridge.object_format,
            mapping.as_ref(),
            effective_sync,
        ) {
            FastFilesRead::State(state) => {
                if effective_sync.is_some_and(|sync| same_state(&state, sync)) {
                    if let Some(ctx) = ctx.as_deref_mut() {
                        ctx.set_mapping_or_sync_point(idx, mapping, cached_sync);
                        ctx.set_git_state(state.clone());
                    }
                    return Ok(ImportOutcome::Synced(state, ImportSummary::default()));
                }
                let dirs = (git_dirs.git_dir, git_dirs.common_dir);
                fast_state = Some((dirs.0, dirs.1, bridge.object_format, state));
            }
            FastFilesRead::Fallback {
                git_dir,
                common_dir,
                format,
            } => {
                fast_fallback = Some((git_dir, common_dir, format));
            }
            FastFilesRead::Skipped => {}
        }
    }
    let found = match (
        ctx.as_deref_mut().and_then(|c| c.take_git()),
        ctx.as_deref_mut().and_then(|c| c.take_config()),
    ) {
        (Some(git), Some(cfg)) => Ok(FoundGitConfig::Ready(git, Box::new(cfg))),
        (Some(git), None) => {
            config::read(&git, repo).map(|cfg| FoundGitConfig::Ready(git, Box::new(cfg)))
        }
        (None, Some(cfg)) => Ok(match Git::find(repo.root()) {
            Ok(git) => FoundGitConfig::Ready(git, Box::new(cfg)),
            Err(unavailable) => FoundGitConfig::Unavailable(unavailable),
        }),
        (None, None) => config::find_and_read(repo),
    };
    let (git, cfg) = match found {
        Ok(FoundGitConfig::Ready(git, cfg)) => (git, *cfg),
        Ok(FoundGitConfig::Unavailable(unavailable)) => {
            if matches!(policy, GitUnavailablePolicy::Fail) {
                return Err(git_unavailable_error(unavailable.0));
            }
            print_warning(&format!(
                "Git bridge is off for this command ({}); install or repair Git 2.34 or newer, then run 'ord git sync'",
                unavailable.0
            ));
            return Ok(ImportOutcome::Unavailable);
        }
        Err(CliError::GitOwnershipRefused(message)) => {
            if matches!(policy, GitUnavailablePolicy::Fail) {
                return Err(CliError::GitOwnershipRefused(message));
            }
            print_warning(&format!(
                "Git bridge is off for this command: Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                escape(message.trim().as_bytes())
            ));
            return Ok(ImportOutcome::Unavailable);
        }
        Err(error) => return Err(error),
    };
    let state = resolve_fast_state(
        &git,
        &cfg,
        mapping.as_ref(),
        effective_sync,
        fast_state,
        fast_fallback,
    )?;
    if let Some(sync) = effective_sync
        && same_state_for_sync(repo, idx, mapping.as_ref(), &state, sync, baseline, true)?
    {
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.set_mapping_or_sync_point(idx, mapping, cached_sync);
            ctx.set_git(git);
            ctx.set_config(cfg);
            ctx.set_git_state(state.clone());
        }
        return Ok(ImportOutcome::Synced(state, ImportSummary::default()));
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
        if let Some(ctx) = ctx.as_deref_mut() {
            if let Some(mapping) = mapping {
                ctx.set_mapping(idx, mapping);
            }
            ctx.set_git(git);
            ctx.set_config(cfg);
            ctx.set_git_state(state.clone());
        }
        return Ok(ImportOutcome::Synced(state, ImportSummary::default()));
    }
    let mapping = match mapping {
        Some(mapping) => mapping,
        None => load_mapping_with_bridge(repo, idx, bridge_config)?,
    };
    let observed = copy_state(&state);
    let batch = repo.store().batch();
    let prepared = prepare_import(repo, &batch, idx, &mapping, &git, &cfg, &state, baseline)?;
    let summary = ImportSummary {
        commits: prepared.commits.len(),
        parked_refs: prepared
            .parked
            .iter()
            .map(|parked| parked.git_ref.clone())
            .collect(),
        unavailable: false,
    };
    let (sync_head, sync_refs) = if let Some(publish) = publish {
        (publish.head.clone(), publish.refs().to_vec())
    } else {
        (
            state.head.clone(),
            state
                .refs
                .iter()
                .map(|(name, id)| (name.clone(), id.clone()))
                .collect(),
        )
    };
    let sync = GitSyncRecord::new(
        cfg.object_format,
        sync_head,
        sync_refs,
        prepared.commits,
        prepared.revisions,
    )?;
    let sync_id = store(&batch, &sync)?;
    store(&batch, &prepared.view)?;
    batch.finish()?;
    let op_id = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::GIT_IMPORT,
        &prepared.view,
        std::slice::from_ref(&sync_id),
        None,
    )?;
    if publish.is_none() && baseline.is_none() {
        reconcile_local_head_after_import(repo, &op_id, &state.head, &prepared.view)?;
    }
    if let Some(wc_state) = prepared.wc_state {
        wc_state.save(repo)?;
        if let Some(ctx) = ctx.as_deref_mut() {
            ctx.set_wc_state(wc_state);
        }
    }
    for parked in &prepared.parked {
        print_parked(repo, parked)?;
    }
    if let Some(ctx) = ctx {
        ctx.invalidate_mapping();
        ctx.set_git(git);
        ctx.set_config(cfg);
        ctx.set_git_state(observed.clone());
    }
    Ok(ImportOutcome::Synced(observed, summary))
}

fn outcome_to_summary(outcome: ImportOutcome) -> ImportSummary {
    match outcome {
        ImportOutcome::NotColocated => ImportSummary::default(),
        ImportOutcome::Unavailable => ImportSummary {
            unavailable: true,
            ..ImportSummary::default()
        },
        ImportOutcome::Synced(_, summary) => summary,
    }
}

fn reconcile_local_head_after_import(
    repo: &Repo,
    op_id: &ObjectId,
    git_head: &HeadState,
    view: &View,
) -> Result<(), CliError> {
    use pqvcs_cli_core::head::{self, LocalHead};

    let Some(current) = head::read(repo)? else {
        return Ok(());
    };
    let desired = match git_head {
        HeadState::Attached(ref_name) => match branch_for_ref(ref_name) {
            Some(branch) if view.branch(&branch).is_some() => LocalHead::Attached(branch),
            _ => LocalHead::Detached,
        },
        HeadState::Detached(_) => LocalHead::Detached,
        HeadState::Unborn(ref_name) => match branch_for_ref(ref_name) {
            Some(branch) => LocalHead::Attached(branch),
            None => LocalHead::Detached,
        },
    };
    if current != desired {
        head::write_transition(repo, op_id, Some(current), &desired)?;
    }
    Ok(())
}

/// Imports Git-side changes using the command's signer.
pub fn import(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<(), CliError> {
    import_impl(
        repo,
        idx,
        signer,
        None,
        None,
        None,
        GitUnavailablePolicy::WarnAndContinue,
    )?;
    Ok(())
}

/// Imports Git-side changes using the command's signer and returns a summary of
/// imported commits and parked refs.
pub fn import_with_summary(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
) -> Result<ImportSummary, CliError> {
    Ok(outcome_to_summary(import_impl(
        repo,
        idx,
        signer,
        None,
        None,
        None,
        GitUnavailablePolicy::WarnAndContinue,
    )?))
}

/// Imports Git-side changes using the command's signer and the requested
/// unavailability policy, populating `ctx` with any cached Git state.
pub fn import_with_context_and_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
    policy: GitUnavailablePolicy,
) -> Result<ImportSummary, CliError> {
    Ok(outcome_to_summary(import_impl(
        repo,
        idx,
        signer,
        None,
        None,
        Some(ctx),
        policy,
    )?))
}

/// Imports against a transient recovery baseline. The recorded Sync_Point is
/// still the state read from Git; the baseline only decides which values are
/// Git-side changes for the drift rule.
pub(crate) fn import_with_baseline(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    baseline: Option<&GitSyncRecord>,
) -> Result<(), CliError> {
    import_impl(
        repo,
        idx,
        signer,
        baseline,
        None,
        None,
        GitUnavailablePolicy::WarnAndContinue,
    )?;
    Ok(())
}

/// Imports one export-retry observation. `baseline` is the transient state
/// reconciled by the previous attempt, while `publish` is the last completed
/// Sync_Point. The operation retains the imported commits and View changes but
/// publishes only `publish`'s refs and `HEAD`; the successful export is what
/// advances the visible Sync_Point state.
pub(crate) fn import_transient(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
    policy: GitUnavailablePolicy,
) -> Result<Option<(GitState, ImportSummary)>, CliError> {
    match import_impl(repo, idx, signer, baseline, publish, None, policy)? {
        ImportOutcome::Synced(observed, summary) => Ok(Some((observed, summary))),
        ImportOutcome::NotColocated | ImportOutcome::Unavailable => Ok(None),
    }
}
