//! Importing Git commits and managed refs before the working-copy snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, HeadState, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    check_entry_name, fold, Change, ChangeId, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::Attributes;
use super::binary::Git;
use super::config::{self, GitConfig};
use super::convert::{self, AttributeScratch, Smudged};
use super::drift::{
    base_for_parked_branch, base_for_ref, branch_for_ref, parked_message, ref_for_branch, Parked,
    ParkedNumbering,
};
use super::mapping::Mapping;
use super::objects::{parse_tree, CatFile};
use super::refs::{self, GitState};
use super::{MAX_GIT_CONFIG_BYTES, MAX_SHALLOW_FILE_BYTES};
use crate::display::escape;
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{validate_ord_tree_budget, TreeBudget, TreeStats};
use crate::CliError;

const IMPORT_LIMIT: usize = 10_000;
const IMPORT_LIMIT_ENV: &str = "ORD_TEST_IMPORT_LIMIT";

fn print_warning(message: &str) {
    eprintln!("ord: warning: {message}");
}

fn fast_files_state(repo: &Repo, format: pqvcs_kernel::git::ObjectFormat) -> Option<GitState> {
    let git_dir = repo.root().join(".git");
    if !git_dir.is_dir() {
        return None;
    }
    let BoundedFile::Bytes(config) =
        read_bounded(&git_dir.join("config"), MAX_GIT_CONFIG_BYTES).ok()?
    else {
        return None;
    };
    let lower = config.to_ascii_lowercase();
    if lower
        .windows(b"refstorage".len())
        .any(|w| w == b"refstorage")
        && lower.windows(b"reftable".len()).any(|w| w == b"reftable")
    {
        return None;
    }
    refs::read_files_state_fast(&git_dir, format).ok().flatten()
}

fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn store<T: Canonical>(repo: &Repo, object: &T) -> Result<ObjectId, CliError> {
    Ok(repo.store().put(&object.encode()?)?)
}

fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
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

fn same_state(state: &GitState, sync: &GitSyncRecord) -> bool {
    state.head == sync.head
        && state.refs.len() == sync.refs().len()
        && state
            .refs
            .iter()
            .zip(sync.refs())
            .all(|((name, id), (sync_name, sync_id))| name == sync_name && id == sync_id)
}

fn import_limit() -> usize {
    crate::env::var(IMPORT_LIMIT_ENV)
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

/// The tree of a commit only when the commit and every tree below it are
/// still present. Missing objects return `None`; malformed objects and type
/// mismatches remain import errors.
fn available_commit_tree(reader: &mut CatFile, commit: &GitId) -> Result<Option<GitId>, CliError> {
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
fn shallow_commits(git: &Git, format: ObjectFormat) -> Result<HashSet<GitId>, CliError> {
    let path = git.git_dir().join("shallow");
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

enum Visit {
    Enter(GitId),
    Finish(GitId),
}

struct Walk {
    order: Vec<GitId>,
    bodies: HashMap<GitId, Vec<u8>>,
}

/// Walks parents-first from `roots`. Every root is required: it is visited
/// even when reached first as another root's ancestor, and it never counts
/// against the limit, which only bounds the optional unmapped ancestors.
fn walk_commits(
    reader: &mut CatFile,
    mapping: &Mapping,
    sync_reachable: &HashSet<GitId>,
    shallow: &HashSet<GitId>,
    roots: &[GitId],
    tips_only: bool,
) -> Result<Walk, CliError> {
    let required: HashSet<&GitId> = roots.iter().collect();
    let optional_limit = import_limit().saturating_sub(required.len());
    let mut optional = 0_usize;
    let mut order = Vec::new();
    let mut bodies = HashMap::new();
    let mut active = HashSet::new();
    let mut done = HashSet::new();
    let mut boundary = HashSet::new();
    let mut work: Vec<Visit> = roots
        .iter()
        .rev()
        .map(|id| Visit::Enter(id.clone()))
        .collect();
    while let Some(visit) = work.pop() {
        match visit {
            Visit::Enter(id) => {
                let root = required.contains(&id);
                if mapping.revision_for_git(&id).is_some()
                    || (!root && sync_reachable.contains(&id))
                    || done.contains(&id)
                    || active.contains(&id)
                    || boundary.contains(&id)
                {
                    continue;
                }
                if !root {
                    if tips_only || optional >= optional_limit {
                        boundary.insert(id);
                        continue;
                    }
                    optional = optional.saturating_add(1);
                }
                let body = read_commit(reader, &id)?;
                let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
                let parents = effective_parents(&id, &parsed.parents, shallow).to_vec();
                active.insert(id.clone());
                bodies.insert(id.clone(), body);
                work.push(Visit::Finish(id));
                for parent in parents.iter().rev() {
                    work.push(Visit::Enter(parent.clone()));
                }
            }
            Visit::Finish(id) => {
                active.remove(&id);
                if done.insert(id.clone()) {
                    order.push(id);
                }
            }
        }
    }
    Ok(Walk { order, bodies })
}

fn object(reader: &mut CatFile, id: &GitId, expected: GitObjectType) -> Result<Vec<u8>, CliError> {
    match reader.read(id)? {
        Some((kind, body)) if kind == expected => Ok(body),
        Some(_) => Err(CliError::GitData(
            "unexpected Git object type during import",
        )),
        None => Err(CliError::GitData("Git object is missing during import")),
    }
}

fn sor_alias(name: &[u8]) -> bool {
    let end = name
        .iter()
        .rposition(|&b| b != b' ' && b != b'.')
        .map_or(0, |p| p.saturating_add(1));
    let trimmed = name.get(..end).unwrap_or_default();
    let folded = match std::str::from_utf8(trimmed) {
        Ok(s) => fold(s).into_bytes(),
        Err(_) => trimmed.to_ascii_uppercase(),
    };
    folded == b".SOR"
        || folded
            .strip_prefix(b"SOR~")
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
}

fn sor_alias_in_path(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(sor_alias)
}

fn foreign_warning(path: &[u8], commit: &GitId) -> Option<String> {
    sor_alias_in_path(path).then(|| {
        format!(
            "imported commit {} leaves Git path {} inside .sor as a foreign entry",
            hex::encode(commit.bytes()),
            escape(path)
        )
    })
}

type TreeBudgetCache = HashMap<(GitId, bool), TreeStats>;

#[cfg(test)]
std::thread_local! {
    static TREE_BUDGET_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_tree_budget_read() {
    TREE_BUDGET_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_tree_budget_reads() -> usize {
    TREE_BUDGET_READS.with(|count| count.replace(0))
}

fn validate_git_tree_budget(
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    prefix: &[u8],
    skip_invalid_names: bool,
    cache: &mut TreeBudgetCache,
) -> Result<(), CliError> {
    struct Frame {
        id: GitId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        pending_dirs: Vec<(usize, GitId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    if let Some(&stats) = cache.get(&(tree_id.clone(), skip_invalid_names)) {
        stats.check_at(initial_depth, prefix.len())?;
        return Ok(());
    }
    let budget = TreeBudget::default();
    let enter = |reader: &mut CatFile,
                 id: GitId,
                 parent_name_len: Option<usize>,
                 depth: usize|
     -> Result<Frame, CliError> {
        budget.check_depth(depth)?;
        #[cfg(test)]
        record_tree_budget_read();
        let body = object(reader, &id, GitObjectType::Tree)?;
        let entries = parse_tree(format, &body)?;
        let mut stats = TreeStats::default();
        let mut pending_dirs = Vec::new();
        for entry in entries {
            let valid = !skip_invalid_names || check_entry_name(&entry.name).is_ok();
            if entry.mode == 0o040000 && valid {
                pending_dirs.push((entry.name.len(), entry.id));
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

    let mut stack = vec![enter(reader, tree_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&child_stats) = cache.get(&(child_id.clone(), skip_invalid_names)) {
                    child_stats.check_at(child_depth, 0)?;
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(reader, child_id, Some(name_len), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        if let Some(parent) = stack.last_mut() {
            cache.insert((frame.id, skip_invalid_names), frame.stats);
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            cache.insert((frame.id, skip_invalid_names), frame.stats);
            return Ok(());
        }
    }
}

struct Conversion<'a> {
    repo: &'a Repo,
    git: &'a Git,
    cfg: &'a GitConfig,
    attrs: &'a Attributes,
    reader: &'a mut CatFile,
    budget_cache: &'a mut TreeBudgetCache,
    /// The first parent's foreign entries, carried into reused directories.
    inherited: &'a [ForeignEntry],
    scratch: AttributeScratch,
    foreign: Vec<ForeignEntry>,
    warnings: Vec<String>,
}

impl Conversion<'_> {
    fn foreign(&mut self, path: Vec<u8>, mode: u64, id: GitId, commit: &GitId) {
        if let Some(warning) = foreign_warning(&path, commit) {
            self.warnings.push(warning);
        }
        self.foreign.push(ForeignEntry {
            path,
            mode: u32::try_from(mode).unwrap_or(u32::MAX),
            id,
        });
    }

    /// Keeps the first parent's foreign entries below the unchanged
    /// directory `dir`: equal Git tree IDs mean equal contents.
    fn carry_foreign(&mut self, dir: &[u8], commit: &GitId) {
        let prefix = join(dir, b"");
        let inherited = self.inherited;
        for entry in inherited
            .iter()
            .filter(|entry| entry.path.starts_with(&prefix))
        {
            self.foreign(
                entry.path.clone(),
                u64::from(entry.mode),
                entry.id.clone(),
                commit,
            );
        }
    }

    fn convert_file(
        &mut self,
        path: &[u8],
        entry: &super::objects::GitTreeEntry,
    ) -> Result<ObjectId, CliError> {
        let blob = object(self.reader, &entry.id, GitObjectType::Blob)?;
        let attrs = self.attrs.for_path(path)?;
        let bytes = match convert::smudge(&attrs, self.cfg, &blob)? {
            Smudged::Bytes(bytes) => bytes,
            Smudged::AskGit => convert::smudge_with_attributes(
                self.git,
                &mut self.scratch,
                self.attrs,
                path,
                &entry.id,
            )?,
        };
        Ok(store_file(
            self.repo.store(),
            self.repo.config().hash,
            &bytes,
            &ChunkerParams::default(),
        )?)
    }

    #[allow(clippy::too_many_arguments)]
    fn enter_directory(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        tree_id: &GitId,
        prefix: Vec<u8>,
        depth: usize,
        parent_git: Option<&GitId>,
        parent_sor: Option<&ObjectId>,
    ) -> Result<ConvertFrame, CliError> {
        let body = object(self.reader, tree_id, GitObjectType::Tree)?;
        let entries = parse_tree(self.cfg.object_format, &body)?;
        budget.enter_raw(
            depth,
            prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        let parent_git_body = parent_git
            .map(|id| object(self.reader, id, GitObjectType::Tree))
            .transpose()?;
        let parent_git_entries = parent_git_body
            .as_deref()
            .map(|body| parse_tree(self.cfg.object_format, body))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|entry| (entry.name, (entry.mode, entry.id)))
            .collect();
        let parent_sor_tree = parent_sor
            .map(|id| load::<Tree>(self.repo, id))
            .transpose()?
            .unwrap_or_default();
        Ok(ConvertFrame {
            parent_name,
            prefix,
            depth,
            entries: entries.into_iter(),
            parent_git_entries,
            parent_sor_tree,
            converted: Vec::new(),
        })
    }

    fn directory(
        &mut self,
        tree_id: &GitId,
        prefix: &[u8],
        parent_git: Option<&GitId>,
        parent_sor: Option<&ObjectId>,
        commit: &GitId,
    ) -> Result<ObjectId, CliError> {
        validate_git_tree_budget(
            self.reader,
            self.cfg.object_format,
            tree_id,
            prefix,
            true,
            self.budget_cache,
        )?;
        let mut budget = TreeBudget::default();
        let initial_depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        let root = self.enter_directory(
            &mut budget,
            None,
            tree_id,
            prefix.to_vec(),
            initial_depth,
            parent_git,
            parent_sor,
        )?;
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty Git tree conversion stack"));
                };
                for entry in frame.entries.by_ref() {
                    let path = join(&frame.prefix, &entry.name);
                    let valid = check_entry_name(&entry.name).is_ok();
                    let supported = matches!(
                        entry.mode,
                        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
                    );
                    if !valid || !supported {
                        self.foreign(path, entry.mode, entry.id, commit);
                        continue;
                    }
                    let parent_entry = frame.parent_git_entries.get(&entry.name);
                    let parent_sor_entry = frame.parent_sor_tree.get(&entry.name);
                    if parent_entry.is_some_and(|(mode, id)| *mode == entry.mode && *id == entry.id)
                    {
                        if let Some(parent_sor_entry) = parent_sor_entry {
                            if entry.mode == 0o040000 {
                                self.carry_foreign(&path, commit);
                            }
                            frame.converted.push(parent_sor_entry.clone());
                            continue;
                        }
                    }
                    if entry.mode == 0o040000 {
                        let child_parent_git = parent_entry
                            .filter(|(mode, _)| *mode == 0o040000)
                            .map(|(_, id)| id.clone());
                        let child_parent_sor = parent_sor_entry
                            .filter(|entry| entry.kind == EntryKind::Directory)
                            .map(|entry| entry.target.clone());
                        next_child = Some((
                            entry.name,
                            entry.id,
                            path,
                            frame.depth.saturating_add(1),
                            child_parent_git,
                            child_parent_sor,
                        ));
                        break;
                    }
                    let converted_entry = match entry.mode {
                        0o100644 | 0o100664 | 0o100755 => {
                            let kind = if entry.mode == 0o100755 {
                                EntryKind::Executable
                            } else {
                                EntryKind::File
                            };
                            TreeEntry {
                                name: entry.name.clone(),
                                kind,
                                target: self.convert_file(&path, &entry)?,
                            }
                        }
                        0o120000 => {
                            let blob = object(self.reader, &entry.id, GitObjectType::Blob)?;
                            TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Symlink,
                                target: store_blob(self.repo.store(), &blob)?,
                            }
                        }
                        0o160000 => {
                            let link = GitLink {
                                id: entry.id.clone(),
                            };
                            TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Submodule,
                                target: store(self.repo, &link)?,
                            }
                        }
                        _ => return Err(CliError::GitData("unsupported mode in Git tree")),
                    };
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((name, id, path, depth, child_parent_git, child_parent_sor)) = next_child {
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &id,
                    path,
                    depth,
                    child_parent_git.as_ref(),
                    child_parent_sor.as_ref(),
                )?;
                stack.push(child);
                continue;
            }
            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty Git tree conversion stack"));
            };
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            let target = store(self.repo, &tree)?;
            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing directory entry name"))?;
                parent.converted.push(TreeEntry {
                    name,
                    kind: EntryKind::Directory,
                    target,
                });
            } else {
                return Ok(target);
            }
        }
    }
}

struct ConvertFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    entries: std::vec::IntoIter<super::objects::GitTreeEntry>,
    parent_git_entries: HashMap<Vec<u8>, (u64, GitId)>,
    parent_sor_tree: Tree,
    converted: Vec<TreeEntry>,
}

#[derive(Default)]
struct GitTreeShape {
    leaves: BTreeMap<Vec<u8>, (u64, GitId)>,
    /// Directories whose representable Git entries are all foreign or absent.
    /// Conversion still puts such a directory in the ord Tree, so the checkout
    /// overlay has to carry it even though no leaf path names it.
    empty_dirs: BTreeSet<Vec<u8>>,
}

fn flatten_git_tree(
    reader: &mut CatFile,
    format: ObjectFormat,
    tree: &GitId,
    prefix: &[u8],
    representable_path: bool,
    budget_cache: &mut TreeBudgetCache,
    out: &mut GitTreeShape,
) -> Result<(), CliError> {
    validate_git_tree_budget(reader, format, tree, prefix, false, budget_cache)?;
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
        let body = object(reader, &tree_id, GitObjectType::Tree)?;
        let entries = parse_tree(format, &body)?;
        budget.enter_raw(
            depth,
            dir_prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        let mut representable = false;
        let mut subdirs = Vec::new();
        for entry in entries {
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
                    entry.id,
                    path,
                    depth.saturating_add(1),
                    is_representable_path && name_valid,
                ));
            } else {
                out.leaves.insert(path, (entry.mode, entry.id));
            }
        }
        if !representable && is_representable_path && !dir_prefix.is_empty() {
            out.empty_dirs.insert(dir_prefix);
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

/// The entries a checkout overlay can hold flat: leaves plus empty-directory
/// markers. Non-empty directories are implied by the paths below them.
fn checkout_entries(repo: &Repo, tree: &ObjectId) -> Result<BTreeMap<Vec<u8>, Entry>, CliError> {
    let root: Tree = load(repo, tree)?;
    let mut out = BTreeMap::new();
    crate::wc::tree::flatten(
        repo.store(),
        &root,
        &mut out,
        None,
        crate::wc::tree::EmptyDirs::Keep,
    )?;
    Ok(out)
}

/// Whether `path` or a structural neighbor already has an entry in `entries`.
fn entry_blocks_path(entries: &BTreeMap<Vec<u8>, Entry>, path: &[u8]) -> bool {
    if entries.contains_key(path) {
        return true;
    }
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    if entries
        .range(prefix.clone()..)
        .next()
        .is_some_and(|(candidate, _)| candidate.starts_with(&prefix))
    {
        return true;
    }
    path.iter().enumerate().any(|(index, byte)| {
        *byte == b'/'
            && path
                .get(..index)
                .is_some_and(|ancestor| entries.contains_key(ancestor))
    })
}

fn conflicts_with_target(path: &[u8], target_paths: &BTreeSet<Vec<u8>>) -> bool {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    if target_paths
        .range(prefix.clone()..)
        .next()
        .is_some_and(|candidate| candidate.starts_with(&prefix))
    {
        return true;
    }
    path.iter().enumerate().any(|(index, byte)| {
        *byte == b'/'
            && path
                .get(..index)
                .is_some_and(|ancestor| target_paths.contains(ancestor))
    })
}

struct CheckoutMove<'a> {
    old_commit: Option<&'a GitId>,
    new_commit: &'a GitId,
    old_working_tree: &'a ObjectId,
    fallback_tree: &'a ObjectId,
}

/// Builds the exact tree a Git checkout from `old_commit` to `new_commit`
/// leaves behind. Passing the old Git tree and working-copy tree to the
/// converter makes entries Git did not touch reuse the bytes they already had;
/// only entries whose raw Git object or mode changed are converted afresh.
/// Reusing either the whole target Revision or a whole fresh-checkout
/// conversion is wrong when conversion changes bytes at the Git boundary,
/// because checkout rewrites only changed entries.
#[allow(clippy::too_many_arguments)]
fn checkout_tree_for_move(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    reader: &mut CatFile,
    empty_tree: &ObjectId,
    checkout: CheckoutMove<'_>,
    probe_cache: &mut ProbeCache,
    budget_cache: &mut TreeBudgetCache,
) -> Result<ObjectId, CliError> {
    let old_git_tree = match checkout.old_commit {
        None => None,
        Some(commit) => {
            let Some(tree) = available_commit_tree(reader, commit)? else {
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
    let probe = attribute_probe_tree(
        repo,
        reader,
        cfg.object_format,
        &parsed.tree,
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        probe_cache,
    )?;
    let attr_tree = probe.unwrap_or_else(|| empty_tree.clone());
    let attrs = Attributes::from_tree(repo, &attr_tree, cfg)?;
    let mut conversion = Conversion {
        repo,
        git,
        cfg,
        attrs: &attrs,
        reader,
        budget_cache,
        inherited: &[],
        scratch: AttributeScratch::new(repo, cfg),
        foreign: Vec::new(),
        warnings: Vec::new(),
    };
    let converted = conversion.directory(
        &parsed.tree,
        b"",
        old_git_tree.as_ref(),
        Some(checkout.old_working_tree),
        checkout.new_commit,
    )?;
    for warning in &conversion.warnings {
        print_warning(warning);
    }

    let converted_flat = checkout_entries(repo, &converted)?;
    let old_working_flat = checkout_entries(repo, checkout.old_working_tree)?;
    let mut hybrid = old_working_flat.clone();
    let mut old_shape = GitTreeShape::default();
    if let Some(tree) = old_git_tree.as_ref() {
        flatten_git_tree(
            reader,
            cfg.object_format,
            tree,
            b"",
            true,
            budget_cache,
            &mut old_shape,
        )?;
    }
    let mut new_shape = GitTreeShape::default();
    flatten_git_tree(
        reader,
        cfg.object_format,
        &parsed.tree,
        b"",
        true,
        budget_cache,
        &mut new_shape,
    )?;

    let mut paths = BTreeSet::new();
    paths.extend(old_shape.leaves.keys().cloned());
    paths.extend(new_shape.leaves.keys().cloned());
    let mut updated_target_paths = BTreeSet::new();
    for path in paths {
        if old_shape.leaves.get(&path) == new_shape.leaves.get(&path) {
            continue;
        }
        if new_shape.leaves.contains_key(&path) {
            updated_target_paths.insert(path.clone());
        }
        if let Some(entry) = converted_flat.get(&path) {
            hybrid.insert(path.clone(), entry.clone());
        } else {
            hybrid.remove(&path);
        }
    }

    let local_only: Vec<Vec<u8>> = old_working_flat
        .into_keys()
        .filter(|path| !old_shape.leaves.contains_key(path) && !new_shape.leaves.contains_key(path))
        .collect();
    for path in local_only {
        if conflicts_with_target(&path, &updated_target_paths) {
            hybrid.remove(&path);
        }
    }

    // Empty directories are target-state markers: they arise only where a Git
    // tree directory has no representable ord entries (for example because
    // every entry below it is foreign). Replace the old set with the target's
    // set, but do not represent one as empty when local entries below it mean
    // the checkout left it non-empty.
    hybrid.retain(|_, entry| entry.kind != EntryKind::Directory);
    for path in &new_shape.empty_dirs {
        if entry_blocks_path(&hybrid, path) {
            continue;
        }
        hybrid.insert(
            path.clone(),
            Entry {
                kind: EntryKind::Directory,
                target: empty_tree.clone(),
            },
        );
    }

    crate::wc::tree::build_tree(repo.store(), &hybrid)
}

type ProbeCache = HashMap<GitId, (Option<ObjectId>, TreeStats)>;

#[cfg(test)]
std::thread_local! {
    static ATTRIBUTE_PROBE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_attribute_probe_tree_read() {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
fn take_attribute_probe_tree_reads() -> usize {
    ATTRIBUTE_PROBE_TREE_READS.with(|count| count.replace(0))
}

struct PendingProbeDir {
    name: Vec<u8>,
    tree_id: GitId,
    parent_git: Option<GitId>,
    parent_sor: Option<ObjectId>,
}

struct ProbeFrame {
    tree_id: GitId,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix_len: usize,
    stats: TreeStats,
    pruned: bool,
    converted: Vec<TreeEntry>,
    pending_dirs: Vec<PendingProbeDir>,
}

#[allow(clippy::too_many_arguments)]
fn enter_probe_frame(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    budget: &mut TreeBudget,
    tree_id: GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    parent_name: Option<Vec<u8>>,
    depth: usize,
    prefix_len: usize,
) -> Result<ProbeFrame, CliError> {
    #[cfg(test)]
    record_attribute_probe_tree_read();
    let body = object(reader, &tree_id, GitObjectType::Tree)?;
    let entries = parse_tree(format, &body)?;
    budget.enter_raw(
        depth,
        prefix_len,
        entries.iter().map(|entry| entry.name.len()),
    )?;
    let pruning_parent = parent_git.zip(parent_sor);
    let has_subdir = entries
        .iter()
        .any(|entry| entry.mode == 0o040000 && check_entry_name(&entry.name).is_ok());
    let parent_context = match (pruning_parent, has_subdir) {
        (Some((parent_git_id, parent_sor_id)), true) => {
            let parent_git_entries = if parent_git_id == &tree_id {
                None
            } else {
                #[cfg(test)]
                record_attribute_probe_tree_read();
                let parent_body = object(reader, parent_git_id, GitObjectType::Tree)?;
                Some(parse_tree(format, &parent_body)?)
            };
            let parent_sor_tree: Tree = load(repo, parent_sor_id)?;
            Some((parent_git_entries, parent_sor_tree))
        }
        _ => None,
    };
    let parent_git_by_name: Option<HashMap<&[u8], (u64, &GitId)>> = parent_context
        .as_ref()
        .and_then(|(parent_entries, _)| parent_entries.as_ref())
        .map(|parent_entries| {
            parent_entries
                .iter()
                .map(|entry| (entry.name.as_slice(), (entry.mode, &entry.id)))
                .collect()
        });

    let mut stats = TreeStats::default();
    let mut pruned = false;
    let mut converted = Vec::new();
    let mut pending_dirs = Vec::new();
    for entry in entries {
        if check_entry_name(&entry.name).is_err() {
            stats.add_entry(entry.name.len(), None)?;
            continue;
        }
        match entry.mode {
            0o040000 => {
                let mut child_parent_git = None;
                let mut child_parent_sor = None;
                if let Some((_, parent_sor_tree)) = parent_context.as_ref() {
                    let parent_sor_dir = parent_sor_tree
                        .get(&entry.name)
                        .filter(|sor_entry| sor_entry.kind == EntryKind::Directory)
                        .map(|sor_entry| &sor_entry.target);
                    let parent_git_entry = match parent_git_by_name.as_ref() {
                        Some(by_name) => by_name.get(entry.name.as_slice()).copied(),
                        None => Some((entry.mode, &entry.id)),
                    };
                    if parent_git_entry
                        .is_some_and(|(mode, id)| mode == 0o040000 && *id == entry.id)
                        && parent_sor_dir.is_some()
                    {
                        pruned = true;
                        stats.add_entry(entry.name.len(), None)?;
                        continue;
                    }
                    child_parent_git = parent_git_entry
                        .filter(|(mode, _)| *mode == 0o040000)
                        .map(|(_, id)| id.clone());
                    child_parent_sor = parent_sor_dir.cloned();
                }
                pending_dirs.push(PendingProbeDir {
                    name: entry.name,
                    tree_id: entry.id,
                    parent_git: child_parent_git,
                    parent_sor: child_parent_sor,
                });
            }
            0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                stats.add_entry(entry.name.len(), None)?;
                let blob = object(reader, &entry.id, GitObjectType::Blob)?;
                let target = store_file(
                    repo.store(),
                    repo.config().hash,
                    &blob,
                    &ChunkerParams::default(),
                )?;
                converted.push(TreeEntry {
                    name: entry.name,
                    kind: if entry.mode == 0o100755 {
                        EntryKind::Executable
                    } else {
                        EntryKind::File
                    },
                    target,
                });
            }
            _ => {
                stats.add_entry(entry.name.len(), None)?;
            }
        }
    }
    pending_dirs.reverse();
    Ok(ProbeFrame {
        tree_id,
        parent_name,
        depth,
        prefix_len,
        stats,
        pruned,
        converted,
        pending_dirs,
    })
}

/// Stores the incoming commit's `.gitattributes` files in a Tree of their
/// directories, raw as Git stores them. This is only a probe for attribute
/// rules: ordinary blobs are neither read nor smudged here; the real
/// conversion below converts them under the incoming rules.
///
/// Subtrees unchanged relative to `(parent_git, parent_sor)` are skipped
/// because `Conversion::directory` skips them and `.gitattributes` rules only
/// apply to descendant paths. Full (unpruned) subtree probes are memoized by
/// Git tree ID in `cache`.
fn attribute_probe_tree(
    repo: &Repo,
    reader: &mut CatFile,
    format: ObjectFormat,
    tree_id: &GitId,
    parent_git: Option<&GitId>,
    parent_sor: Option<&ObjectId>,
    cache: &mut ProbeCache,
) -> Result<Option<ObjectId>, CliError> {
    let pruning_parent = parent_git.zip(parent_sor);
    if pruning_parent.is_none() {
        if let Some((cached, stats)) = cache.get(tree_id) {
            stats.check_at(0, 0)?;
            return Ok(cached.clone());
        }
    } else if let Some((None, stats)) = cache.get(tree_id) {
        stats.check_at(0, 0)?;
        return Ok(None);
    }

    let mut budget = TreeBudget::default();
    let root = enter_probe_frame(
        repo,
        reader,
        format,
        &mut budget,
        tree_id.clone(),
        parent_git,
        parent_sor,
        None,
        0,
        0,
    )?;
    let mut stack = vec![root];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Err(CliError::GitData("empty attribute probe stack"));
            };
            while let Some(child) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                let child_pruning = child.parent_git.as_ref().zip(child.parent_sor.as_ref());
                if child_pruning.is_none() {
                    if let Some((cached, child_stats)) = cache.get(&child.tree_id) {
                        frame
                            .stats
                            .add_entry(child.name.len(), Some(*child_stats))?;
                        if let Some(target) = cached {
                            frame.converted.push(TreeEntry {
                                name: child.name,
                                kind: EntryKind::Directory,
                                target: target.clone(),
                            });
                        }
                        continue;
                    }
                } else if let Some((None, child_stats)) = cache.get(&child.tree_id) {
                    frame
                        .stats
                        .add_entry(child.name.len(), Some(*child_stats))?;
                    continue;
                }
                let sep_prefix_len = frame
                    .prefix_len
                    .saturating_add(usize::from(frame.prefix_len > 0));
                let child_prefix_len = sep_prefix_len.saturating_add(child.name.len());
                next_child = Some((child, child_depth, child_prefix_len));
                break;
            }
        }
        if let Some((child, child_depth, child_prefix_len)) = next_child {
            let child_frame = enter_probe_frame(
                repo,
                reader,
                format,
                &mut budget,
                child.tree_id,
                child.parent_git.as_ref(),
                child.parent_sor.as_ref(),
                Some(child.name),
                child_depth,
                child_prefix_len,
            )?;
            stack.push(child_frame);
            continue;
        }
        let Some(mut frame) = stack.pop() else {
            return Err(CliError::GitData("empty attribute probe stack"));
        };
        let result = if frame.converted.is_empty() {
            None
        } else {
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            Some(store(repo, &tree)?)
        };
        if !frame.pruned {
            cache.insert(frame.tree_id, (result.clone(), frame.stats));
        }
        if let Some(parent) = stack.last_mut() {
            parent.pruned |= frame.pruned;
            if let Some(name) = frame.parent_name {
                parent.stats.add_entry(name.len(), Some(frame.stats))?;
                if let Some(target) = result {
                    parent.converted.push(TreeEntry {
                        name,
                        kind: EntryKind::Directory,
                        target,
                    });
                }
            }
        } else {
            frame.stats.check_at(0, 0)?;
            return Ok(result);
        }
    }
}

fn flatten_tree(
    repo: &Repo,
    tree: &ObjectId,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    validate_ord_tree_budget(repo.store(), tree, prefix)?;
    let mut budget = TreeBudget::default();
    let mut work = vec![(tree.clone(), prefix.to_vec())];
    while let Some((tree_id, dir_prefix)) = work.pop() {
        let tree: Tree = load(repo, &tree_id)?;
        budget.enter(&tree, &dir_prefix)?;
        let mut subdirs = Vec::new();
        for entry in tree.entries() {
            let path = join(&dir_prefix, &entry.name);
            out.insert(
                path.clone(),
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
            if entry.kind == EntryKind::Directory {
                subdirs.push((entry.target.clone(), path));
            }
        }
        work.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

fn latest_revisions(repo: &Repo, idx: &OpIndex) -> Result<HashMap<ChangeId, ObjectId>, CliError> {
    let mut latest = HashMap::new();
    for revision in idx.revisions() {
        let change: Change = load(repo, revision)?;
        latest.insert(change.id, revision.clone());
    }
    Ok(latest)
}

fn state_values(state: &GitState) -> Vec<GitId> {
    let mut values: Vec<GitId> = state.refs.values().cloned().collect();
    if let Some(head) = head_commit(&state.head, &state.refs) {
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
        if state.refs.get(name) != old_refs.get(name) {
            if let Some(id) = state.refs.get(name) {
                values.push(id.clone());
            }
        }
    }
    let old_head = head_commit(&sync.head, &old_refs);
    let new_head = head_commit(&state.head, &state.refs);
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
fn revision_reaches(repo: &Repo, start: &ObjectId, target: &ObjectId) -> Result<bool, CliError> {
    let mut seen = HashSet::new();
    let mut work = vec![start.clone()];
    while let Some(id) = work.pop() {
        if id == *target {
            return Ok(true);
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        let change: Change = load(repo, &id)?;
        work.extend(change.parents);
    }
    Ok(false)
}

fn parked_numbering(
    repo: &Repo,
    idx: &OpIndex,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
) -> Result<ParkedNumbering, CliError> {
    let mut numbering = ParkedNumbering::default();
    for (branch, _) in view.branches() {
        numbering.observe_branch(branch);
    }
    for name in state.refs.keys() {
        numbering.observe_ref(name);
    }
    if let Some(sync) = sync {
        for (name, _) in sync.refs() {
            numbering.observe_ref(name);
        }
    }
    let mut seen = HashSet::new();
    for op in idx.ops() {
        for view_id in op.input_view.iter().chain(std::iter::once(&op.output_view)) {
            if !seen.insert(view_id.clone()) {
                continue;
            }
            let historical: View = load(repo, view_id)?;
            for (branch, _) in historical.branches() {
                numbering.observe_branch(branch);
            }
        }
    }
    Ok(numbering)
}

type RefPlan = (BTreeMap<Vec<u8>, ObjectId>, Vec<Parked>);

fn update_refs(
    repo: &Repo,
    mapping: &Mapping,
    imported: &HashMap<GitId, ObjectId>,
    state: &GitState,
    sync: Option<&GitSyncRecord>,
    view: &View,
    numbering: &mut ParkedNumbering,
) -> Result<RefPlan, CliError> {
    let old_refs = sync.map(sync_refs).unwrap_or_default();
    let mut branches: BTreeMap<Vec<u8>, ObjectId> = view.branches().iter().cloned().collect();
    let mut parked = Vec::new();
    let mut names: BTreeSet<Vec<u8>> = state.refs.keys().cloned().collect();
    names.extend(old_refs.keys().cloned());
    names.extend(
        view.branches()
            .iter()
            .map(|(branch, _)| ref_for_branch(branch)),
    );
    let mut drift = Vec::new();
    // First apply every ordinary move and deletion. Parking decisions are
    // made only against this final branch map: a parked ref deleted in the
    // same Git state must not protect a displaced commit merely because ref
    // iteration used to visit it before its deletion.
    for name in names {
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
                revision_reaches(repo, repository_revision, &git_revision)?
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
                && revision_reaches(repo, revision, &git_revision)?
            {
                already_parked = true;
                break;
            }
        }
        if already_parked {
            continue;
        }
        let name = numbering.allocate(&base);
        branches.insert(name.branch.clone(), git_revision.clone());
        parked.push(Parked {
            branch: name.branch,
            git_ref: name.git_ref,
            revision: git_revision,
        });
    }
    Ok((branches, parked))
}

fn filter_wc_state(repo: &Repo, tree: &ObjectId) -> Result<(), CliError> {
    let mut flat = BTreeMap::new();
    flatten_tree(repo, tree, b"", &mut flat)?;
    let mut state = WcState::load(repo)?;
    state.records.retain(|path, record| {
        let keep_special = match &record.state {
            PathState::Unmaterialized { .. }
            | PathState::Pending { .. }
            | PathState::ConflictWritten { .. } => flat.get(path) == record.state.entry().as_ref(),
            PathState::Normal(_) | PathState::SymlinkAsFile { .. } => true,
        };
        keep_special
    });
    state.save(repo)
}

struct Prepared {
    view: View,
    commits: Vec<ObjectId>,
    revisions: Vec<ObjectId>,
    parked: Vec<Parked>,
}

fn prepare_import(
    repo: &Repo,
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
    let old_view: View = load(repo, view_id)?;
    let old_working: Change = load(repo, &old_view.working_copy)?;
    let tips_only = sync.is_none();
    let values = changed_values(state, sync);
    let roots: Vec<GitId> = values
        .into_iter()
        .filter(|id| mapping.revision_for_git(id).is_none())
        .collect();
    let shallow = shallow_commits(git, cfg.object_format)?;
    let mut reader = CatFile::start_without_replacements(git)?;
    let sync_reachable = reachable_from_sync(&mut reader, mapping, &shallow, sync)?;
    let walk = walk_commits(
        &mut reader,
        mapping,
        &sync_reachable,
        &shallow,
        &roots,
        tips_only,
    )?;

    let empty_tree = store(repo, &Tree::empty())?;
    let mut probe_cache: ProbeCache = HashMap::new();
    let mut budget_cache: TreeBudgetCache = HashMap::new();
    let mut imported: HashMap<GitId, ObjectId> = HashMap::new();
    let mut imported_foreign: HashMap<GitId, Vec<ForeignEntry>> = HashMap::new();
    let mut latest = latest_revisions(repo, idx)?;
    let mut commits = Vec::new();
    let mut revisions = Vec::new();
    let mut used_working_change = false;
    let wc_first_git = old_working
        .parents
        .first()
        .and_then(|revision| mapping.git_for_revision(revision));

    for git_id in &walk.order {
        let body = walk
            .bodies
            .get(git_id)
            .ok_or(CliError::GitData("walked commit body missing"))?;
        let parsed = parse_commit_body(git_id.format(), body).map_err(KernelError::from)?;
        let git_parents = effective_parents(git_id, &parsed.parents, &shallow);
        let mut parents = Vec::new();
        for parent in git_parents {
            if let Some(revision) = mapping
                .revision_for_git(parent)
                .or_else(|| imported.get(parent))
            {
                parents.push(revision.clone());
            }
        }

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
                    let change: Change = load(repo, revision)?;
                    let body = if let Some(parent) = first_parent_git.as_ref() {
                        if let Some(body) = walk.bodies.get(parent) {
                            body.clone()
                        } else if let Some(record_id) = mapping.commit_record(parent) {
                            let record: GitCommitRecord = load(repo, record_id)?;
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
                    load::<GitCommitRecord>(repo, record_id)?
                        .foreign_entries()
                        .to_vec()
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        };
        let attrs_tree = attribute_probe_tree(
            repo,
            &mut reader,
            cfg.object_format,
            &parsed.tree,
            parent_git_tree.as_ref(),
            parent_tree.as_ref(),
            &mut probe_cache,
        )?
        .unwrap_or_else(|| empty_tree.clone());
        let attrs = Attributes::from_tree(repo, &attrs_tree, cfg)?;
        let mut conversion = Conversion {
            repo,
            git,
            cfg,
            attrs: &attrs,
            reader: &mut reader,
            budget_cache: &mut budget_cache,
            inherited: &inherited,
            scratch: AttributeScratch::new(repo, cfg),
            foreign: Vec::new(),
            warnings: Vec::new(),
        };
        let tree = conversion.directory(
            &parsed.tree,
            b"",
            parent_git_tree.as_ref(),
            parent_tree.as_ref(),
            git_id,
        )?;
        for warning in &conversion.warnings {
            print_warning(warning);
        }

        let takes_working_id = parsed.sor_change.is_none()
            && wc_first_git.is_some()
            && git_parents.first() == wc_first_git
            && !used_working_change;
        let change_id = if let Some(id) = parsed.sor_change {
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
        let revision = store(repo, &change)?;
        let record = GitCommitRecord::new(
            git_id.clone(),
            body.clone(),
            revision.clone(),
            Origin::Observed,
            conversion.foreign,
        )?;
        let record_id = store(repo, &record)?;
        imported_foreign.insert(git_id.clone(), record.foreign_entries().to_vec());
        latest.insert(change_id, revision.clone());
        imported.insert(git_id.clone(), revision.clone());
        commits.push(record_id);
        revisions.push(revision);
    }

    let mut numbering = parked_numbering(repo, idx, state, sync, &old_view)?;
    let (mut branches, mut parked) = update_refs(
        repo,
        mapping,
        &imported,
        state,
        sync,
        &old_view,
        &mut numbering,
    )?;
    let mut working_copy = old_view.working_copy.clone();
    let old_refs = sync.map(sync_refs).unwrap_or_default();
    let old_head = sync.and_then(|sync| head_commit(&sync.head, &old_refs));
    let new_head = head_commit(&state.head, &state.refs);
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
    if git_head_changed && !repo_head_changed && !wc_parent_head_matches {
        if let Some(head_git) = &new_head {
            let parent = mapping
                .revision_for_git(head_git)
                .or_else(|| imported.get(head_git))
                .ok_or(CliError::GitData("imported HEAD has no Revision"))?;
            let parent_change: Change = load(repo, parent)?;
            let tree = checkout_tree_for_move(
                repo,
                git,
                cfg,
                &mut reader,
                &empty_tree,
                CheckoutMove {
                    old_commit: old_head.as_ref(),
                    new_commit: head_git,
                    old_working_tree: &old_working.tree,
                    fallback_tree: &parent_change.tree,
                },
                &mut probe_cache,
                &mut budget_cache,
            )?;
            let revision = store(
                repo,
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
            filter_wc_state(repo, &tree)?;
        }
    } else if git_head_changed && repo_head_changed {
        if let Some(head_git) = &new_head {
            let head_revision = revision_for_git(mapping, &imported, head_git)
                .ok_or(CliError::GitData("imported HEAD has no Revision"))?;
            let mut branch_reaches = false;
            for branch_revision in branches.values() {
                if revision_reaches(repo, branch_revision, &head_revision)? {
                    branch_reaches = true;
                    break;
                }
            }
            if !branch_reaches {
                let name = numbering.allocate(b"HEAD");
                branches.insert(name.branch.clone(), head_revision.clone());
                parked.push(Parked {
                    branch: name.branch,
                    git_ref: name.git_ref,
                    revision: head_revision,
                });
            }
        }
    }

    let view = View::new(
        working_copy,
        branches.into_iter().collect::<Vec<(Vec<u8>, ObjectId)>>(),
    )?;
    Ok(Prepared {
        view,
        commits,
        revisions,
        parked,
    })
}

fn print_parked(repo: &Repo, parked: &Parked) -> Result<(), CliError> {
    let change: Change = load(repo, &parked.revision)?;
    let rendered = change.id.render();
    let prefix: String = rendered.chars().take(8).collect();
    let message = parked_message(
        &parked.branch,
        &parked.git_ref,
        &change.description,
        &prefix,
    );
    let _ = writeln!(std::io::stderr(), "{message}");
    Ok(())
}

fn copy_state(state: &GitState) -> GitState {
    GitState {
        head: state.head.clone(),
        refs: state.refs.clone(),
    }
}

fn import_impl(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
) -> Result<Option<GitState>, CliError> {
    if !super::colocate::is_colocated(repo) {
        return Ok(None);
    }
    let mapping = super::mapping::load(repo, idx)?;
    let effective_sync = baseline.or_else(|| mapping.sync_point());
    if baseline.is_none() {
        if let Some(sync) = effective_sync {
            if let Some(bridge) = super::colocate::read_config(repo)? {
                if let Some(state) = fast_files_state(repo, bridge.object_format) {
                    if same_state(&state, sync) {
                        return Ok(Some(state));
                    }
                }
            }
        }
    }
    let git = match Git::find(repo.root()) {
        Ok(git) => git,
        Err(unavailable) => {
            print_warning(&format!(
                "Git bridge is off for this command ({}); install or repair Git 2.34 or newer, then run 'ord git sync'",
                unavailable.0
            ));
            return Ok(None);
        }
    };
    let cfg = match config::read(&git, repo) {
        Ok(cfg) => cfg,
        Err(CliError::GitOwnershipRefused(message)) => {
            print_warning(&format!(
                "Git bridge is off for this command: Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                escape(message.trim().as_bytes())
            ));
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let state = refs::read_state(git.git_dir(), &cfg, &git)?;
    if effective_sync.is_some_and(|sync| same_state(&state, sync)) {
        return Ok(Some(state));
    }
    if effective_sync.is_none()
        && state.refs.is_empty()
        && matches!(state.head, HeadState::Unborn(_))
    {
        return Ok(Some(state));
    }
    let observed = copy_state(&state);
    let prepared = prepare_import(repo, idx, &mapping, &git, &cfg, &state, baseline)?;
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
    let sync_id = store(repo, &sync)?;
    record(
        repo,
        idx,
        signer,
        op_type::GIT_IMPORT,
        &prepared.view,
        std::slice::from_ref(&sync_id),
        None,
    )?;
    for parked in &prepared.parked {
        print_parked(repo, parked)?;
    }
    Ok(Some(observed))
}

/// Imports Git-side changes using the command's signer.
pub fn import(repo: &Repo, idx: &mut OpIndex, signer: &Signer) -> Result<(), CliError> {
    import_impl(repo, idx, signer, None, None)?;
    Ok(())
}

/// Imports against a transient recovery baseline. The recorded Sync_Point is
/// still the state read from Git; the baseline only decides which values are
/// Git-side changes for the drift rule.
pub(crate) fn import_with_baseline(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    baseline: Option<&GitSyncRecord>,
) -> Result<(), CliError> {
    import_impl(repo, idx, signer, baseline, None)?;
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
    signer: &Signer,
    baseline: Option<&GitSyncRecord>,
    publish: Option<&GitSyncRecord>,
) -> Result<Option<GitState>, CliError> {
    import_impl(repo, idx, signer, baseline, publish)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::process::Command;

    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitLink, GitSyncRecord};
    use pqvcs_kernel::history::{Change, EntryKind, View};

    use super::*;
    use crate::git::binary::test_support::{fake_git, isolate_git_env, real_git, EnvGuard};
    use crate::ops::test_support::{fixture, init};
    use crate::wc::state::{WcRecord, WcState};

    fn git(root: &std::path::Path, args: &[&str]) -> Vec<u8> {
        let out = real_git(root, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out.stdout
    }

    fn git_stdin(root: &std::path::Path, args: &[&str], input: &[u8]) -> Vec<u8> {
        let mut command = Command::new("git");
        crate::env::apply_to_command(&mut command);
        let mut child = command
            .current_dir(root)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out.stdout
    }

    fn root(f: &crate::ops::test_support::Fixture) -> std::path::PathBuf {
        f._dir.0.clone()
    }

    fn init_git(f: &crate::ops::test_support::Fixture) {
        let root = root(f);
        git(&root, &["init", "-q"]);
        git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    }

    fn commit_empty(f: &crate::ops::test_support::Fixture, message: &str) -> String {
        let root = root(f);
        git(
            &root,
            &[
                "-c",
                "maintenance.auto=false",
                "commit",
                "--allow-empty",
                "-qm",
                message,
            ],
        );
        text(&git(&root, &["rev-parse", "HEAD"]))
    }

    fn text(bytes: &[u8]) -> String {
        std::str::from_utf8(bytes).unwrap().trim().to_string()
    }

    fn import_now(f: &mut crate::ops::test_support::Fixture) {
        import(&f.repo, &mut f.idx, &f.device).unwrap();
    }

    fn latest_sync(f: &crate::ops::test_support::Fixture) -> GitSyncRecord {
        let id = f.idx.git_syncs().last().unwrap();
        GitSyncRecord::decode(&f.repo.store().get(id).unwrap()).unwrap()
    }

    fn object<T: Canonical>(f: &crate::ops::test_support::Fixture, id: &ObjectId) -> T {
        T::decode(&f.repo.store().get(id).unwrap()).unwrap()
    }

    fn current_view(f: &crate::ops::test_support::Fixture) -> View {
        object(f, f.idx.current_view().unwrap())
    }

    fn change(f: &crate::ops::test_support::Fixture, id: &ObjectId) -> Change {
        object(f, id)
    }

    fn flat(f: &crate::ops::test_support::Fixture, tree: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
        let mut out = BTreeMap::new();
        flatten_tree(&f.repo, tree, b"", &mut out).unwrap();
        out
    }

    fn start_repo(name: &str) -> (crate::ops::test_support::Fixture, EnvGuard) {
        let _ = name;
        let mut f = fixture();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &f._dir.0);
        env.remove("ORD_GIT");
        init(&mut f);
        init_git(&f);
        (f, env)
    }

    fn save_repo_side(f: &mut crate::ops::test_support::Fixture, tag: u8) -> ObjectId {
        let parent = branch_revision(f, b"main");
        let tree = store(&f.repo, &Tree::empty()).unwrap();
        let tip = store(
            &f.repo,
            &Change {
                id: ChangeId([tag; 16]),
                parents: vec![parent],
                predecessors: Vec::new(),
                tree: tree.clone(),
                description: format!("ord side {tag}\n").into_bytes(),
                time: 1,
            },
        )
        .unwrap();
        let wc = store(
            &f.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(80); 16]),
                parents: vec![tip.clone()],
                predecessors: Vec::new(),
                tree,
                description: b"working copy\n".to_vec(),
                time: 1,
            },
        )
        .unwrap();
        let view = View::new(wc, vec![(b"main".to_vec(), tip.clone())]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), view.working_copy.clone()],
            None,
        )
        .unwrap();
        tip
    }

    fn save_repo_side_preserving_branches(
        f: &mut crate::ops::test_support::Fixture,
        tag: u8,
    ) -> ObjectId {
        let parent = branch_revision(f, b"main");
        let mut branches: Vec<(Vec<u8>, ObjectId)> = current_view(f)
            .branches()
            .iter()
            .map(|(name, revision)| (name.clone(), revision.clone()))
            .collect();
        let tree = store(&f.repo, &Tree::empty()).unwrap();
        let tip = store(
            &f.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(40); 16]),
                parents: vec![parent],
                predecessors: Vec::new(),
                tree: tree.clone(),
                description: format!(
                    "ord side {tag}
"
                )
                .into_bytes(),
                time: 1,
            },
        )
        .unwrap();
        let wc = store(
            &f.repo,
            &Change {
                id: ChangeId([tag.wrapping_add(120); 16]),
                parents: vec![tip.clone()],
                predecessors: Vec::new(),
                tree,
                description: b"working copy
"
                .to_vec(),
                time: 1,
            },
        )
        .unwrap();
        for (name, revision) in &mut branches {
            if name == b"main" {
                *revision = tip.clone();
            }
        }
        let view = View::new(wc, branches).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SAVE,
            &view,
            &[tip.clone(), view.working_copy.clone()],
            None,
        )
        .unwrap();
        tip
    }

    #[test]
    fn import_limit_stops_at_boundary_commits() {
        let (mut f, mut env) = start_repo("limit");
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        for message in ["c1", "c2", "c3", "c4"] {
            commit_empty(&f, message);
        }
        env.set(IMPORT_LIMIT_ENV, "2");
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 2);
        let records: Vec<GitCommitRecord> = sync.commits.iter().map(|id| object(&f, id)).collect();
        assert_eq!(
            hex::encode(records[0].id.bytes()),
            text(&git(&root(&f), &["rev-parse", "HEAD~1"]))
        );
        assert_eq!(
            hex::encode(records[1].id.bytes()),
            text(&git(&root(&f), &["rev-parse", "HEAD"]))
        );
        let older = change(&f, &records[0].revision);
        let newer = change(&f, &records[1].revision);
        assert!(
            older.parents.is_empty(),
            "commit beyond the limit is a boundary"
        );
        assert_eq!(newer.parents, vec![records[0].revision.clone()]);
    }

    fn commit_tree(f: &crate::ops::test_support::Fixture, parent: &str, message: &str) -> String {
        let root = root(f);
        let tree = text(&git(&root, &["rev-parse", &format!("{parent}^{{tree}}")]));
        text(&git(
            &root,
            &["commit-tree", &tree, "-p", parent, "-m", message],
        ))
    }

    fn branch_revision(f: &crate::ops::test_support::Fixture, branch: &[u8]) -> ObjectId {
        current_view(f)
            .branches()
            .iter()
            .find(|(name, _)| name == branch)
            .map(|(_, revision)| revision.clone())
            .unwrap()
    }

    fn mapped_git(f: &crate::ops::test_support::Fixture, revision: &ObjectId) -> String {
        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        hex::encode(mapping.git_for_revision(revision).unwrap().bytes())
    }

    #[test]
    fn colocation_imports_a_tip_at_another_tips_parent() {
        let (mut f, _env) = start_repo("tip-at-parent");
        let root = root(&f);
        let parent = commit_empty(&f, "parent");
        // The walk visits roots in sorted order; make the child sort first so
        // it reaches `release`'s tip as an ancestor before `release` itself.
        let child = (0..)
            .map(|n| commit_tree(&f, &parent, &format!("child {n}")))
            .find(|child| *child < parent)
            .unwrap();
        git(&root, &["update-ref", "refs/heads/main", &child]);
        git(&root, &["update-ref", "refs/heads/release", &parent]);
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let main = branch_revision(&f, b"main");
        let release = branch_revision(&f, b"release");
        assert_eq!(mapped_git(&f, &main), child);
        assert_eq!(mapped_git(&f, &release), parent);
        assert_eq!(change(&f, &main).parents, vec![release]);
    }

    #[test]
    fn changed_tips_are_imported_before_ancestors_use_the_limit() {
        let (mut f, mut env) = start_repo("tips-before-ancestors");
        let root = root(&f);
        let base = commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let mut main = base.clone();
        let mut topic = base;
        for n in 0..3 {
            main = commit_tree(&f, &main, &format!("main {n}"));
            topic = commit_tree(&f, &topic, &format!("topic {n}"));
        }
        git(&root, &["update-ref", "refs/heads/main", &main]);
        git(&root, &["update-ref", "refs/heads/topic", &topic]);
        env.set(IMPORT_LIMIT_ENV, "3");
        import_now(&mut f);

        assert_eq!(latest_sync(&f).commits.len(), 3);
        assert_eq!(mapped_git(&f, &branch_revision(&f, b"main")), main);
        assert_eq!(mapped_git(&f, &branch_revision(&f, b"topic")), topic);
    }

    #[test]
    fn shallow_fetch_imports_up_to_the_declared_boundary() {
        let (mut f, _env) = start_repo("shallow");
        let root = root(&f);
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        git(&source, &["init", "-q", "-b", "main"]);
        let commit = |message: &str| {
            git(
                &source,
                &[
                    "-c",
                    "maintenance.auto=false",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    message,
                ],
            );
            text(&git(&source, &["rev-parse", "HEAD"]))
        };
        commit("s1");
        let first = commit("s2");
        let url = format!("file://{}", source.display());
        git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
        git(&root, &["update-ref", "refs/heads/main", &first]);
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        commit("s3");
        let tip = commit("s4");
        git(&root, &["fetch", "-q", "--depth=1", &url, "main"]);
        git(&root, &["update-ref", "refs/heads/main", &tip]);
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 1);
        let record: GitCommitRecord = object(&f, &sync.commits[0]);
        assert_eq!(hex::encode(record.id.bytes()), tip);
        let parsed = parse_commit_body(record.id.format(), &record.body).unwrap();
        assert_eq!(parsed.parents.len(), 1, "the raw body keeps its parent");
        assert!(change(&f, &record.revision).parents.is_empty());
    }

    #[test]
    fn missing_parent_outside_a_shallow_boundary_still_fails() {
        let (mut f, _env) = start_repo("missing-parent");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
        let body = format!(
            "tree {tree}\nparent {}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\n\norphan\n",
            "1".repeat(40)
        );
        let commit = text(&git_stdin(
            &root,
            &[
                "hash-object",
                "-t",
                "commit",
                "-w",
                "--stdin",
                "--literally",
            ],
            body.as_bytes(),
        ));
        git(&root, &["update-ref", "refs/heads/main", &commit]);
        let error = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
        assert!(
            matches!(error, CliError::GitData("Git commit is missing")),
            "{error:?}"
        );
    }

    #[test]
    fn replacement_refs_do_not_change_imported_commit_bodies() {
        let (mut f, _env) = start_repo("replace");
        let root = root(&f);
        fs::write(root.join(".gitattributes"), b"version.txt ident\n").unwrap();
        fs::write(root.join("version.txt"), b"$Id$\n").unwrap();
        git(&root, &["add", ".gitattributes", "version.txt"]);
        let original = commit_empty(&f, "original");
        let original_blob = text(&git(&root, &["rev-parse", "HEAD:version.txt"]));
        let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
        let replacement = text(&git(&root, &["commit-tree", &tree, "-m", "replacement"]));
        assert_ne!(original, replacement);
        git(&root, &["replace", &original, &replacement]);
        let replacement_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"replacement blob\n",
        ));
        git(&root, &["replace", &original_blob, &replacement_blob]);
        let displayed = git(&root, &["cat-file", "commit", &original]);
        assert!(
            String::from_utf8_lossy(&displayed).contains("replacement"),
            "test setup did not make Git display the replacement"
        );

        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 1);
        let record: GitCommitRecord = object(&f, &sync.commits[0]);
        assert_eq!(hex::encode(record.id.bytes()), original);
        assert_eq!(
            pqvcs_kernel::git::git_object_id(
                record.id.format(),
                GitObjectType::Commit,
                &record.body,
            ),
            record.id
        );
        let body = String::from_utf8_lossy(&record.body);
        assert!(body.contains("original"), "{body}");
        assert!(!body.contains("replacement"), "{body}");
        let imported = change(&f, &record.revision);
        let flat = flat(&f, &imported.tree);
        let version =
            pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"version.txt".as_slice()].target)
                .unwrap();
        assert_eq!(version, format!("$Id: {original_blob} $\n").into_bytes());
    }

    #[test]
    fn removed_required_filter_does_not_block_the_childs_import() {
        let (mut f, _env) = start_repo("obsolete-filter");
        let root = root(&f);
        fs::write(root.join(".gitattributes"), b"secret filter=reject\n").unwrap();
        fs::write(root.join("secret"), b"ciphertext\n").unwrap();
        git(&root, &["config", "filter.reject.clean", "cat"]);
        git(&root, &["config", "filter.reject.smudge", "cat"]);
        git(&root, &["config", "filter.reject.required", "true"]);
        git(&root, &["add", ".gitattributes", "secret"]);
        commit_empty(&f, "parent with required filter");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join(".gitattributes"), b"").unwrap();
        fs::write(root.join("secret"), b"plaintext\n").unwrap();
        git(&root, &["add", ".gitattributes", "secret"]);
        commit_empty(&f, "child removes the filter");
        git(&root, &["config", "filter.reject.smudge", "false"]);

        import_now(&mut f);
        let record: GitCommitRecord = object(&f, latest_sync(&f).commits.last().unwrap());
        let imported = change(&f, &record.revision);
        let flat = flat(&f, &imported.tree);
        let secret =
            pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"secret".as_slice()].target)
                .unwrap();
        assert_eq!(secret, b"plaintext\n");
    }

    #[test]
    fn head_move_keeps_foreign_only_directories_in_the_working_copy_tree() {
        let (mut f, _env) = start_repo("head-move-foreign-dir");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"foreign bytes\n",
        ));
        git(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("100644,{blob},docs/sor~1/data"),
            ],
        );
        commit_empty(&f, "foreign-only directory");
        git(&root, &["reset", "-q", "--hard", "HEAD"]);
        import_now(&mut f);

        let view = current_view(&f);
        let working = change(&f, &view.working_copy);
        let working_flat = flat(&f, &working.tree);
        let docs = working_flat
            .get(b"docs".as_slice())
            .expect("foreign-only docs directory");
        assert_eq!(docs.kind, EntryKind::Directory);
        let docs_tree: Tree = object(&f, &docs.target);
        assert!(docs_tree.entries().is_empty());
        let scan = crate::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
        assert!(
            scan.changed.is_none(),
            "foreign-only directory marker must not be shadowed by an empty snapshot"
        );

        fs::write(root.join(".gitignore"), b"/docs\n").unwrap();
        fs::remove_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs"), b"ignored replacement\n").unwrap();
        let scan = crate::wc::scan::scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let (_, revision) = scan
            .changed
            .expect("the ignore rule itself is a working-copy change");
        let scanned = change(&f, &revision);
        let scanned_flat = flat(&f, &scanned.tree);
        assert_eq!(
            scanned_flat[b"docs".as_slice()].kind,
            EntryKind::Directory,
            "an ignored file replacing the marker must not become tracked"
        );
    }

    #[test]
    fn pruned_displaced_tip_does_not_block_the_head_move_import() {
        let (mut f, _env) = start_repo("head-move-pruned-tip");
        let root = root(&f);
        fs::write(root.join("note.txt"), b"first\n").unwrap();
        git(&root, &["add", "note.txt"]);
        let first = commit_empty(&f, "first");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        fs::write(root.join("note.txt"), b"second\n").unwrap();
        git(&root, &["add", "note.txt"]);
        let second = commit_empty(&f, "second");
        import_now(&mut f);

        git(&root, &["reset", "-q", "--hard", &first]);
        git(
            &root,
            &["-c", "gc.reflogExpireUnreachable=now", "gc", "--prune=now"],
        );
        let missing = real_git(&root, &["cat-file", "-e", &second]);
        assert!(!missing.status.success(), "git gc did not prune {second}");

        import_now(&mut f);
        let main = branch_revision(&f, b"main");
        let target = change(&f, &main);
        let view = current_view(&f);
        let working = change(&f, &view.working_copy);
        assert_eq!(working.tree, target.tree);
    }

    #[test]
    fn conversion_modes_submodules_foreign_entries_and_sor_warning() {
        let (mut f, _env) = start_repo("conversion");
        let root = root(&f);
        let base = commit_empty(&f, "base");
        fs::write(root.join("exec"), b"#!/bin/sh\n").unwrap();
        git(&root, &["add", "exec"]);
        git(&root, &["update-index", "--chmod=+x", "exec"]);
        let blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"content",
        ));
        let link_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"target",
        ));
        let attrs_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"crlf.txt text eol=crlf\n",
        ));
        let lf_blob = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"a\nb\n",
        ));
        for (mode, oid, path) in [
            ("100644", blob.as_str(), "file"),
            ("100644", attrs_blob.as_str(), ".gitattributes"),
            ("100644", lf_blob.as_str(), "crlf.txt"),
            ("100644", blob.as_str(), ".sor/in"),
            ("120000", link_blob.as_str(), "link"),
            ("160000", base.as_str(), "sub"),
        ] {
            git(
                &root,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("{mode},{oid},{path}"),
                ],
            );
        }
        commit_empty(&f, "tip");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 1);
        let record: GitCommitRecord = object(&f, &sync.commits[0]);
        assert_eq!(record.origin, Origin::Observed);
        let imported = change(&f, &record.revision);
        let flat = flat(&f, &imported.tree);
        assert_eq!(flat[b"file".as_slice()].kind, EntryKind::File);
        assert_eq!(flat[b"exec".as_slice()].kind, EntryKind::Executable);
        assert_eq!(flat[b"link".as_slice()].kind, EntryKind::Symlink);
        assert_eq!(flat[b"sub".as_slice()].kind, EntryKind::Submodule);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(f.repo.store(), &flat[b"crlf.txt".as_slice()].target)
                .unwrap(),
            b"a\r\nb\r\n"
        );
        let link: GitLink = object(&f, &flat[b"sub".as_slice()].target);
        assert_eq!(hex::encode(link.id.bytes()), base);
        assert!(!flat.contains_key(b".sor/in".as_slice()));
        assert_eq!(record.foreign_entries().len(), 1);
        assert_eq!(record.foreign_entries()[0].path, b".sor");
        let warning = foreign_warning(b".sor", &record.id).unwrap();
        assert!(warning.contains(".sor"));
        assert!(warning.contains(&hex::encode(record.id.bytes())));
    }

    #[test]
    fn reused_directories_keep_the_parents_foreign_entries() {
        let (mut f, _env) = start_repo("foreign-reuse");
        let root = root(&f);
        let readme = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"readme",
        ));
        let data = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"data",
        ));
        for (oid, path) in [
            (readme.as_str(), "docs/readme"),
            (data.as_str(), "docs/sor~1/data"),
        ] {
            git(
                &root,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{oid},{path}"),
                ],
            );
        }
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let base: GitCommitRecord = object(&f, &latest_sync(&f).commits[0]);
        let docs_alias: Vec<Vec<u8>> = base
            .foreign_entries()
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        assert_eq!(docs_alias, vec![b"docs/sor~1".to_vec()]);

        fs::write(root.join("top"), b"top").unwrap();
        git(&root, &["add", "top"]);
        commit_empty(&f, "root file only");
        fs::write(root.join("other"), b"other").unwrap();
        git(&root, &["add", "other"]);
        commit_empty(&f, "another root file");
        import_now(&mut f);
        let sync = latest_sync(&f);
        assert_eq!(sync.commits.len(), 2);
        for id in &sync.commits {
            let record: GitCommitRecord = object(&f, id);
            assert_eq!(record.foreign_entries(), base.foreign_entries());
        }

        git(&root, &["rm", "-q", "--cached", "-r", "docs/sor~1"]);
        commit_empty(&f, "remove the alias");
        import_now(&mut f);
        let record: GitCommitRecord = object(&f, latest_sync(&f).commits.last().unwrap());
        assert!(record.foreign_entries().is_empty());
    }

    #[test]
    fn delegated_smudge_uses_the_imported_commits_attributes() {
        let (mut f, _env) = start_repo("smudge-attributes");
        let root = root(&f);
        fs::write(root.join("version.txt"), b"$Id$\n").unwrap();
        git(&root, &["add", "version.txt"]);
        commit_empty(&f, "main");
        let version = text(&git(&root, &["rev-parse", "HEAD:version.txt"]));
        let attrs = text(&git_stdin(
            &root,
            &["hash-object", "-w", "--stdin"],
            b"version.txt ident\n",
        ));
        let listing =
            format!("100644 blob {attrs}\t.gitattributes\n100644 blob {version}\tversion.txt\n");
        let tree = text(&git_stdin(&root, &["mktree"], listing.as_bytes()));
        let release = text(&git(&root, &["commit-tree", &tree, "-m", "release"]));
        git(&root, &["update-ref", "refs/heads/release", &release]);
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let file = |branch: &[u8]| {
            let revision = current_view(&f)
                .branches()
                .iter()
                .find(|(name, _)| name == branch)
                .map(|(_, revision)| revision.clone())
                .unwrap();
            let tree = flat(&f, &change(&f, &revision).tree);
            pqvcs_kernel::chunk::read_file(f.repo.store(), &tree[b"version.txt".as_slice()].target)
                .unwrap()
        };
        assert_eq!(file(b"main"), b"$Id$\n");
        assert_eq!(file(b"release"), format!("$Id: {version} $\n").into_bytes());
        assert!(!f.repo.dir().join("git").join("attributes").exists());
    }

    #[test]
    fn change_id_comes_from_the_working_copy_then_a_valid_header_wins() {
        let (mut f, _env) = start_repo("change-id");
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let wc_id = change(&f, &current_view(&f).working_copy).id;

        commit_empty(&f, "child");
        import_now(&mut f);
        let sync = latest_sync(&f);
        let record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
        assert_eq!(change(&f, &record.revision).id, wc_id);

        let root = root(&f);
        let tree = text(&git(&root, &["rev-parse", "HEAD^{tree}"]));
        let parent = text(&git(&root, &["rev-parse", "HEAD"]));
        let body = format!(
            "tree {tree}\nparent {parent}\nauthor A <a@example> 100 +0000\ncommitter C <c@example> 100 +0000\nsor-change {}\n\nheader wins\n",
            "z".repeat(32)
        );
        let commit = text(&git_stdin(
            &root,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
            body.as_bytes(),
        ));
        git(&root, &["update-ref", "refs/heads/main", &commit]);
        import_now(&mut f);
        let sync = latest_sync(&f);
        let record: GitCommitRecord = object(&f, sync.commits.last().unwrap());
        assert_eq!(change(&f, &record.revision).id, ChangeId([0; 16]));
        assert_eq!(change(&f, &record.revision).time, 100_000);
    }

    #[test]
    fn wc_state_special_records_survive_only_entries_the_new_tree_shares() {
        let (mut f, _env) = start_repo("wc-state");
        let root = root(&f);
        fs::write(root.join("same"), b"same").unwrap();
        fs::write(root.join("changed"), b"before").unwrap();
        git(&root, &["add", "same", "changed"]);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let working = change(&f, &current_view(&f).working_copy);
        let parent = change(&f, &working.parents[0]);
        let before = flat(&f, &parent.tree);
        let mut state = WcState::new(1);
        for path in [b"same".as_slice(), b"changed".as_slice()] {
            state.records.insert(
                path.to_vec(),
                WcRecord {
                    state: PathState::Unmaterialized {
                        entry: before[path].clone(),
                        reason: b"test".to_vec(),
                    },
                    size: 1,
                    mtime_ns: 1,
                },
            );
        }
        state.save(&f.repo).unwrap();

        fs::write(root.join("changed"), b"after").unwrap();
        git(&root, &["add", "changed"]);
        commit_empty(&f, "move head");
        import_now(&mut f);
        let state = WcState::load(&f.repo).unwrap();
        assert!(state.records.contains_key(b"same".as_slice()));
        assert!(!state.records.contains_key(b"changed".as_slice()));
    }

    #[test]
    fn equal_observed_state_records_nothing_and_does_not_start_git() {
        let (mut f, mut env) = start_repo("no-process");
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let operations = f.idx.ops().len();
        let marker = root(&f).join("git-started");
        let unix = format!(
            "#!/bin/sh\necho started >> '{}'\nexit 1\n",
            marker.display()
        );
        let windows = format!(
            "@echo off\r\necho started>>\"{}\"\r\nexit /b 1\r\n",
            marker.display()
        );
        let fake = fake_git(&root(&f), "git-no-start", &unix, &windows);
        env.set("ORD_GIT", &fake);
        import_now(&mut f);
        assert_eq!(f.idx.ops().len(), operations);
        assert!(
            !marker.exists(),
            "import started Git although nothing changed"
        );
    }
    #[test]
    fn drift_parks_the_git_side_and_export_names_it() {
        let (mut f, _env) = start_repo("drift-parks");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let git_side = commit_empty(&f, "git side");
        let sor_side = save_repo_side(&mut f, 41);

        import_now(&mut f);

        let view = current_view(&f);
        assert_eq!(
            view.branches()
                .iter()
                .find(|(name, _)| name == b"main")
                .map(|(_, revision)| revision),
            Some(&sor_side)
        );
        let parked_revision = branch_revision(&f, b"parked:main:1");
        assert_eq!(mapped_git(&f, &parked_revision), git_side);
        assert!(
            view.branches()
                .iter()
                .all(|(name, _)| name != b"parked:HEAD:1"),
            "the parked branch reaches the Git-side HEAD commit"
        );

        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
        assert_eq!(
            text(&git(&root, &["rev-parse", "refs/sor/parked/main/1"])),
            git_side
        );
        assert_eq!(
            mapped_git(&f, &branch_revision(&f, b"main")),
            text(&git(&root, &["rev-parse", "refs/heads/main"]))
        );
    }

    #[test]
    fn deleting_the_only_park_does_not_hide_drift_to_its_commit() {
        let (mut f, _env) = start_repo("deleted-park-drift");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let git_side = commit_empty(&f, "git side");
        save_repo_side(&mut f, 51);
        import_now(&mut f);
        // Use enough equivalent parks that the old unordered iteration is
        // overwhelmingly likely to leave at least one of them after `main`.
        // A single park makes the old failure depend entirely on HashSet's
        // randomized iteration order.
        for n in 2..=64 {
            git(
                &root,
                &[
                    "update-ref",
                    &format!("refs/sor/parked/main/{n}"),
                    &git_side,
                ],
            );
        }
        import_now(&mut f);
        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();
        assert_eq!(
            text(&git(&root, &["rev-parse", "refs/sor/parked/main/1"])),
            git_side
        );

        save_repo_side_preserving_branches(&mut f, 52);
        git(&root, &["update-ref", "refs/heads/main", &git_side]);
        for n in 1..=64 {
            git(
                &root,
                &["update-ref", "-d", &format!("refs/sor/parked/main/{n}")],
            );
        }
        import_now(&mut f);

        let view = current_view(&f);
        for n in 1..=16 {
            let branch = format!("parked:main:{n}").into_bytes();
            assert!(
                view.branches().iter().all(|(name, _)| name != &branch),
                "the deleted parked ref's branch is still removed"
            );
        }
        let parked_revision = branch_revision(&f, b"parked:main:65");
        assert_eq!(
            mapped_git(&f, &parked_revision),
            git_side,
            "the displaced Git commit gets a fresh park after its only old park is deleted"
        );
    }

    #[test]
    fn deleting_a_parked_ref_removes_only_its_branch() {
        let (mut f, _env) = start_repo("delete-parked");
        let root = root(&f);
        commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        commit_empty(&f, "git side");
        save_repo_side(&mut f, 42);
        import_now(&mut f);
        let parked_revision = branch_revision(&f, b"parked:main:1");
        let mapping = super::super::mapping::load(&f.repo, &f.idx).unwrap();
        super::super::sync::export(&f.repo, &mut f.idx, &f.device, &mapping).unwrap();

        git(&root, &["update-ref", "-d", "refs/sor/parked/main/1"]);
        import_now(&mut f);

        assert!(current_view(&f)
            .branches()
            .iter()
            .all(|(name, _)| name != b"parked:main:1"));
        let _: Change = object(&f, &parked_revision);
    }

    #[test]
    fn detached_head_drift_parks_a_commit_no_branch_reaches() {
        let (mut f, _env) = start_repo("head-drift");
        let root = root(&f);
        let base = commit_empty(&f, "base");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        save_repo_side(&mut f, 43);
        let detached = commit_tree(&f, &base, "detached git side");
        git(&root, &["checkout", "-q", "--detach", &detached]);

        import_now(&mut f);

        let parked_revision = branch_revision(&f, b"parked:HEAD:1");
        assert_eq!(mapped_git(&f, &parked_revision), detached);
    }

    #[test]
    fn revision_reachability_follows_only_first_class_parents() {
        let f = fixture();
        let parent_change = Change {
            id: ChangeId([90; 16]),
            parents: Vec::new(),
            predecessors: Vec::new(),
            tree: store(&f.repo, &Tree::empty()).unwrap(),
            description: b"parent".to_vec(),
            time: 0,
        };
        let parent = store(&f.repo, &parent_change).unwrap();
        let child = store(
            &f.repo,
            &Change {
                id: ChangeId([91; 16]),
                parents: vec![parent.clone()],
                predecessors: Vec::new(),
                tree: parent_change.tree.clone(),
                description: b"child".to_vec(),
                time: 0,
            },
        )
        .unwrap();
        let unrelated = store(
            &f.repo,
            &Change {
                id: ChangeId([92; 16]),
                parents: Vec::new(),
                predecessors: vec![parent.clone()],
                tree: parent_change.tree,
                description: b"predecessor is not ancestry".to_vec(),
                time: 0,
            },
        )
        .unwrap();
        assert!(revision_reaches(&f.repo, &child, &parent).unwrap());
        assert!(!revision_reaches(&f.repo, &unrelated, &parent).unwrap());
        assert!(revision_reaches(&f.repo, &parent, &parent).unwrap());
    }

    fn parse_git_id(hex_str: &str) -> GitId {
        let bytes = hex::decode(hex_str.trim()).unwrap();
        GitId::new(ObjectFormat::Sha1, &bytes).unwrap()
    }

    fn build_shared_subtree_dag(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
        let blob_hex = text(&git_stdin(
            root,
            &["hash-object", "-w", "--stdin"],
            b"marker\n",
        ));
        let mut tree_hex = text(&git_stdin(
            root,
            &["mktree"],
            format!("100644 blob {blob_hex}\tf.txt\n").as_bytes(),
        ));
        for _ in 0..levels {
            tree_hex = text(&git_stdin(
                root,
                &["mktree"],
                format!("040000 tree {tree_hex}\ta\n040000 tree {tree_hex}\tb\n").as_bytes(),
            ));
        }
        let commit_hex = text(&git(
            root,
            &["commit-tree", &tree_hex, "-m", "shared-subtree DAG"],
        ));
        git(root, &["update-ref", "refs/heads/main", &commit_hex]);
        (parse_git_id(&tree_hex), parse_git_id(&commit_hex))
    }

    fn build_nested_git_tree(root: &std::path::Path, levels: usize) -> (GitId, GitId) {
        let mut stream = String::with_capacity(levels * 2 + 160);
        stream.push_str(
            "commit refs/heads/main\n\
             mark :1\n\
             committer Test <test@example.com> 0 +0000\n\
             data 16\n\
             deep nested tree\n\
             M 100644 inline ",
        );
        for _ in 0..levels {
            stream.push_str("d/");
        }
        stream.push_str(
            "f.txt\n\
             data 5\n\
             deep\n\
             \n\
             get-mark :1\n\
             ls :1 \"\"\n\
             done\n",
        );
        let out = text(&git_stdin(
            root,
            &["fast-import", "--quiet", "--done"],
            stream.as_bytes(),
        ));
        let mut lines = out.lines();
        let commit_hex = lines.next().expect("fast-import commit mark").trim();
        let tree_line = lines.next().expect("fast-import root tree");
        let tree_hex = tree_line
            .strip_prefix("040000 tree ")
            .expect("fast-import tree line prefix")
            .trim();
        (parse_git_id(tree_hex), parse_git_id(commit_hex))
    }

    #[test]
    fn rejects_30_level_shared_subtree_git_dag_within_budget() {
        let (mut f, _env) = start_repo("dag-30");
        let root = root(&f);
        let (tree_id, commit_id) = build_shared_subtree_dag(&root, 30);
        super::super::colocate::colocate(&f.repo).unwrap();

        let git_handle = Git::find(&root).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
        assert_eq!(
            available_commit_tree(&mut reader, &commit_id).unwrap(),
            Some(tree_id.clone())
        );
        let mut cache = HashMap::new();
        assert!(matches!(
            attribute_probe_tree(
                &f.repo,
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                None,
                None,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));
        let mut shape = GitTreeShape::default();
        let mut budget_cache = TreeBudgetCache::new();
        assert!(matches!(
            flatten_git_tree(
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                b"",
                true,
                &mut budget_cache,
                &mut shape
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));

        let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }
                ))
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_300_level_nested_git_and_ord_trees_within_budget() {
        let (mut f, _env) = start_repo("deep-300");
        let root = root(&f);
        let (tree_id, commit_id) = build_nested_git_tree(&root, 300);
        super::super::colocate::colocate(&f.repo).unwrap();

        let git_handle = Git::find(&root).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
        assert!(matches!(
            available_commit_tree(&mut reader, &commit_id),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        let mut cache = HashMap::new();
        assert!(matches!(
            attribute_probe_tree(
                &f.repo,
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                None,
                None,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        let mut shape = GitTreeShape::default();
        let mut budget_cache = TreeBudgetCache::new();
        assert!(matches!(
            flatten_git_tree(
                &mut reader,
                ObjectFormat::Sha1,
                &tree_id,
                b"",
                true,
                &mut budget_cache,
                &mut shape
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));

        let err = import(&f.repo, &mut f.idx, &f.device).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree depth limit",
                    }
                ))
            ),
            "unexpected error: {err:?}"
        );

        let batch = f.repo.store().batch();
        let mut ord_tree = batch.put(&Tree::empty().encode().unwrap()).unwrap();
        for _ in 0..300 {
            ord_tree = batch
                .put(
                    &Tree::new(vec![TreeEntry {
                        name: b"d".to_vec(),
                        kind: EntryKind::Directory,
                        target: ord_tree,
                    }])
                    .unwrap()
                    .encode()
                    .unwrap(),
                )
                .unwrap();
        }
        batch.finish().unwrap();
        let mut flat_out = BTreeMap::new();
        assert!(matches!(
            flatten_tree(&f.repo, &ord_tree, b"", &mut flat_out),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
    }

    #[test]
    fn attribute_probe_prunes_unchanged_sibling_with_gitattributes() {
        let (mut f, _env) = start_repo("probe-unchanged-sibling");
        let root = root(&f);
        fs::create_dir_all(root.join("alpha")).unwrap();
        fs::create_dir_all(root.join("beta")).unwrap();
        fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("alpha/a.txt"), b"one\ntwo\n").unwrap();
        fs::write(root.join("beta/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("beta/b.txt"), b"first\nsecond\n").unwrap();
        git(&root, &["add", "."]);
        commit_empty(&f, "initial");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join("beta/b.txt"), b"first\nsecond\nthird\n").unwrap();
        git(&root, &["add", "beta/b.txt"]);
        commit_empty(&f, "modify beta only");

        let _ = take_attribute_probe_tree_reads();
        import_now(&mut f);
        let reads = take_attribute_probe_tree_reads();
        assert!(
            reads <= 6,
            "unchanged sibling directory should be pruned (expected <= 6 tree reads, got {reads})"
        );

        let tip = branch_revision(&f, b"main");
        let tip_flat = flat(&f, &change(&f, &tip).tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"alpha/a.txt".as_slice()].target
            )
            .unwrap(),
            b"one\r\ntwo\r\n"
        );
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"beta/b.txt".as_slice()].target
            )
            .unwrap(),
            b"first\r\nsecond\r\nthird\r\n"
        );
    }

    #[test]
    fn attribute_probe_applies_unchanged_ancestor_gitattributes_to_modified_descendant() {
        let (mut f, _env) = start_repo("probe-ancestor-attrs");
        let root = root(&f);
        fs::create_dir_all(root.join("pkg/deep/nested")).unwrap();
        fs::write(root.join("pkg/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\n").unwrap();
        git(&root, &["add", "."]);
        commit_empty(&f, "initial");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        fs::write(root.join("pkg/deep/nested/file.txt"), b"a\nb\nc\n").unwrap();
        git(&root, &["add", "pkg/deep/nested/file.txt"]);
        commit_empty(&f, "modify deep file");
        import_now(&mut f);

        let tip = branch_revision(&f, b"main");
        let tip_flat = flat(&f, &change(&f, &tip).tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"pkg/deep/nested/file.txt".as_slice()].target,
            )
            .unwrap(),
            b"a\r\nb\r\nc\r\n"
        );
    }

    #[test]
    fn attribute_probe_applies_gitattributes_for_renamed_directory() {
        let (mut f, _env) = start_repo("probe-renamed-dir");
        let root = root(&f);
        fs::create_dir_all(root.join("old_dir")).unwrap();
        fs::write(
            root.join("old_dir/.gitattributes"),
            b"*.txt text eol=crlf\n",
        )
        .unwrap();
        fs::write(root.join("old_dir/doc.txt"), b"line1\nline2\n").unwrap();
        git(&root, &["add", "."]);
        commit_empty(&f, "initial");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        git(&root, &["mv", "old_dir", "new_dir"]);
        commit_empty(&f, "rename dir");
        import_now(&mut f);

        let tip = branch_revision(&f, b"main");
        let tip_flat = flat(&f, &change(&f, &tip).tree);
        assert!(!tip_flat.contains_key(b"old_dir/doc.txt".as_slice()));
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &tip_flat[b"new_dir/doc.txt".as_slice()].target,
            )
            .unwrap(),
            b"line1\r\nline2\r\n"
        );
    }

    #[test]
    fn checkout_tree_for_move_probes_directory_deleted_from_working_copy() {
        let (mut f, _env) = start_repo("probe-wc-delete-move");
        let root = root(&f);
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("sub/keep.txt"), b"x\ny\n").unwrap();
        fs::write(root.join("top.txt"), b"v1\n").unwrap();
        git(&root, &["add", "."]);
        let c1 = commit_empty(&f, "c1");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        // Create a second commit where `sub/` is unchanged relative to `c1`,
        // while `top.txt` changes.
        fs::write(root.join("top.txt"), b"v2\n").unwrap();
        git(&root, &["add", "top.txt"]);
        let c2 = commit_empty(&f, "c2");

        // Simulate a working copy that deleted `sub/` before HEAD moved from c1 to c2.
        let git_bin = Git::find(f.repo.root()).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
        let empty_tree = store(&f.repo, &Tree::empty()).unwrap();
        let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
        let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
        let c1_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;
        let c2_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c2_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;

        // With `old_working_tree` missing `sub/`, `attribute_probe_tree` must NOT
        // prune `sub/` even though its Git tree ID matches `c1_tree`.
        let mut cache = HashMap::new();
        let probe = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            Some(&c1_tree),
            Some(&empty_tree),
            &mut cache,
        )
        .unwrap()
        .expect("probe must include sub/.gitattributes when parent_sor lacks sub/");
        let probe_flat = flat(&f, &probe);
        assert!(probe_flat.contains_key(b"sub/.gitattributes".as_slice()));

        // Also exercise `checkout_tree_for_move` end-to-end when `sub/` was deleted
        // in `old_working_tree` and `c2` adds a new file under `sub/`.
        fs::write(root.join("sub/added.txt"), b"hello\nworld\n").unwrap();
        git(&root, &["add", "sub/added.txt"]);
        let c3 = commit_empty(&f, "c3");
        let c3_id = GitId::new(cfg.object_format, &hex::decode(&c3).unwrap()).unwrap();
        let mut budget_cache = TreeBudgetCache::new();
        let wc_tree = checkout_tree_for_move(
            &f.repo,
            &git_bin,
            &cfg,
            &mut reader,
            &empty_tree,
            CheckoutMove {
                old_commit: Some(&c1_id),
                new_commit: &c3_id,
                old_working_tree: &empty_tree,
                fallback_tree: &empty_tree,
            },
            &mut cache,
            &mut budget_cache,
        )
        .unwrap();
        let wc_flat = flat(&f, &wc_tree);
        assert_eq!(
            pqvcs_kernel::chunk::read_file(
                f.repo.store(),
                &wc_flat[b"sub/added.txt".as_slice()].target,
            )
            .unwrap(),
            b"hello\r\nworld\r\n"
        );
    }

    #[test]
    fn incremental_import_does_not_walk_unchanged_subtrees_in_attribute_probe() {
        let (mut f, _env) = start_repo("probe-incremental-read-count");
        let root = root(&f);
        let dir_count = 64_usize;
        for i in 0..dir_count {
            let dir = root.join(format!("d{i:03}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        }
        git(&root, &["add", "."]);
        commit_empty(&f, "initial 64 dirs");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        // Create 5 incremental commits, each modifying only 1 directory.
        let commit_count = 5_usize;
        for step in 0..commit_count {
            let target = root.join(format!("d{step:03}/file.txt"));
            fs::write(&target, format!("updated {step}\n")).unwrap();
            git(&root, &["add", &format!("d{step:03}/file.txt")]);
            commit_empty(&f, &format!("update {step}"));
        }

        let _ = take_attribute_probe_tree_reads();
        import_now(&mut f);
        let reads = take_attribute_probe_tree_reads();
        // Each commit visits root + parent root + 1 changed leaf dir = 3 reads,
        // plus checkout_tree_for_move at most 2 + commit_count reads.
        // Without pruning, 5 commits + checkout_tree_for_move would read > 300 trees.
        assert!(
            reads < dir_count,
            "expected O(changed_directories) tree reads (< {dir_count}), got {reads}"
        );
    }

    #[test]
    fn attribute_probe_memoizes_full_probes_and_never_caches_pruned_results() {
        let (mut f, _env) = start_repo("probe-memoize-cache");
        let root = root(&f);
        fs::create_dir_all(root.join("alpha")).unwrap();
        fs::create_dir_all(root.join("beta")).unwrap();
        fs::write(root.join("alpha/.gitattributes"), b"*.txt text eol=crlf\n").unwrap();
        fs::write(root.join("alpha/a.txt"), b"one\n").unwrap();
        fs::write(root.join("beta/b.txt"), b"v1\n").unwrap();
        git(&root, &["add", "."]);
        let c1 = commit_empty(&f, "c1");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);
        let c1_rev = branch_revision(&f, b"main");
        let c1_sor_tree = change(&f, &c1_rev).tree;

        fs::write(root.join("beta/b.txt"), b"v2\n").unwrap();
        git(&root, &["add", "beta/b.txt"]);
        let c2 = commit_empty(&f, "c2");

        let git_bin = Git::find(f.repo.root()).unwrap();
        let cfg = config::read(&git_bin, &f.repo).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_bin).unwrap();
        let c1_id = GitId::new(cfg.object_format, &hex::decode(&c1).unwrap()).unwrap();
        let c2_id = GitId::new(cfg.object_format, &hex::decode(&c2).unwrap()).unwrap();
        let c1_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c1_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;
        let c2_tree = parse_commit_body(
            cfg.object_format,
            &super::object(&mut reader, &c2_id, GitObjectType::Commit).unwrap(),
        )
        .unwrap()
        .tree;

        // Pruned probe of c2 skips unchanged `alpha/` and must NOT cache `c2_tree`.
        let mut cache = HashMap::new();
        let pruned = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            Some(&c1_tree),
            Some(&c1_sor_tree),
            &mut cache,
        )
        .unwrap();
        assert!(pruned.is_none());
        assert!(
            !cache.contains_key(&c2_tree),
            "pruned probe result must not be stored in cache"
        );

        // Full (unpruned) probe of c2 must still find `alpha/.gitattributes` and cache it.
        let full = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            None,
            None,
            &mut cache,
        )
        .unwrap()
        .expect("unpruned probe must find alpha/.gitattributes");
        let full_flat = flat(&f, &full);
        assert!(full_flat.contains_key(b"alpha/.gitattributes".as_slice()));
        assert!(cache.contains_key(&c2_tree));

        // Second unpruned probe of c2 must hit the cache with zero tree reads.
        let _ = take_attribute_probe_tree_reads();
        let cached = attribute_probe_tree(
            &f.repo,
            &mut reader,
            cfg.object_format,
            &c2_tree,
            None,
            None,
            &mut cache,
        )
        .unwrap();
        assert_eq!(cached, Some(full));
        assert_eq!(
            take_attribute_probe_tree_reads(),
            0,
            "cached full probe should perform zero Git tree reads"
        );
    }

    #[test]
    fn incremental_import_does_not_reread_unchanged_subtrees_in_budget_validation() {
        let (mut f, _env) = start_repo("budget-incremental-read-count");
        let root = root(&f);
        let dir_count = 64_usize;
        for i in 0..dir_count {
            let dir = root.join(format!("d{i:03}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("file.txt"), format!("initial {i}\n")).unwrap();
        }
        git(&root, &["add", "."]);
        commit_empty(&f, "initial 64 dirs");
        super::super::colocate::colocate(&f.repo).unwrap();
        import_now(&mut f);

        let commit_count = 5_usize;
        for step in 0..commit_count {
            let target = root.join(format!("d{step:03}/file.txt"));
            fs::write(&target, format!("updated {step}\n")).unwrap();
            git(&root, &["add", &format!("d{step:03}/file.txt")]);
            commit_empty(&f, &format!("update {step}"));
        }

        let _ = take_tree_budget_reads();
        import_now(&mut f);
        let reads = take_tree_budget_reads();
        // First imported commit walks all 64 dirs + root (65 reads) for skip_invalid_names=true,
        // each of the remaining 4 commits walks only root + 1 changed dir (8 reads),
        // and checkout_tree_for_move's flatten_git_tree walks old + new roots plus dirs once
        // for skip_invalid_names=false (<= dir_count + commit_count + 2 reads).
        // Without cross-commit caching, 5 commits + 3 checkout walks would read > 500 trees.
        let max_expected = 2 * dir_count + 4 * commit_count + 10;
        assert!(
            reads <= max_expected,
            "unchanged subtrees should not be re-read across commits (expected <= {max_expected}, got {reads})"
        );
    }

    #[test]
    fn cached_tree_budget_still_enforces_depth_and_path_byte_limits() {
        let (f, _env) = start_repo("budget-cached-limits");
        let root = root(&f);
        let (deep_tree, _) = build_nested_git_tree(&root, 200);

        let git_handle = Git::find(&root).unwrap();
        let mut reader = CatFile::start_without_replacements(&git_handle).unwrap();
        let mut cache = TreeBudgetCache::new();

        // Depth 200 fits at root (depth 0) and populates the cache.
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &deep_tree,
            b"",
            true,
            &mut cache,
        )
        .unwrap();
        assert!(cache.contains_key(&(deep_tree.clone(), true)));

        // Reusing the cached subtree at a prefix of depth 60 exceeds MAX_DEPTH (256)
        // without performing any additional Git tree reads.
        let deep_prefix = vec!["p"; 60].join("/");
        let _ = take_tree_budget_reads();
        assert!(matches!(
            validate_git_tree_budget(
                &mut reader,
                ObjectFormat::Sha1,
                &deep_tree,
                deep_prefix.as_bytes(),
                true,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        assert_eq!(take_tree_budget_reads(), 0);

        // Also verify nesting a cached subtree inside a new parent tree enforces MAX_DEPTH.
        let blob_id = git_object_id(ObjectFormat::Sha1, GitObjectType::Blob, b"x");
        let writer = super::super::objects::LooseWriter::new(
            root.join(".git").join("objects"),
            ObjectFormat::Sha1,
        );
        let _ = writer.write(GitObjectType::Blob, b"x").unwrap();
        let mut wrapped = deep_tree.clone();
        for _ in 0..60 {
            let body = super::super::objects::tree_body(&[super::super::objects::GitTreeEntry {
                mode: 0o040000,
                name: b"w".to_vec(),
                id: wrapped,
            }])
            .unwrap();
            wrapped = writer.write(GitObjectType::Tree, &body).unwrap();
        }
        assert!(matches!(
            validate_git_tree_budget(
                &mut reader,
                ObjectFormat::Sha1,
                &wrapped,
                b"",
                true,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));

        // Build a wide single-level tree (2000 entries), cache it at root, then verify
        // a large prefix still triggers the path byte limit (128 MiB) on cache hit.
        let wide_entries: Vec<_> = (0..2000)
            .map(|i| super::super::objects::GitTreeEntry {
                mode: 0o100644,
                name: format!("f{i:04}").into_bytes(),
                id: blob_id.clone(),
            })
            .collect();
        let wide_tree = writer
            .write(
                GitObjectType::Tree,
                &super::super::objects::tree_body(&wide_entries).unwrap(),
            )
            .unwrap();
        validate_git_tree_budget(
            &mut reader,
            ObjectFormat::Sha1,
            &wide_tree,
            b"",
            true,
            &mut cache,
        )
        .unwrap();
        let huge_prefix = vec![b'a'; 70_000];
        let _ = take_tree_budget_reads();
        assert!(matches!(
            validate_git_tree_budget(
                &mut reader,
                ObjectFormat::Sha1,
                &wide_tree,
                &huge_prefix,
                true,
                &mut cache,
            ),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree path byte limit",
                }
            )))
        ));
        assert_eq!(take_tree_budget_reads(), 0);
    }

    #[test]
    fn fast_files_state_and_shallow_commits_reject_oversized_and_non_regular_files() {
        let f = fixture();
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, &root(&f));
        init_git(&f);
        let git_bin = Git::find(&root(&f)).unwrap();

        // Oversized .git/config -> fast_files_state falls back to None.
        let cfg_path = root(&f).join(".git/config");
        let saved_cfg = fs::read(&cfg_path).unwrap();
        fs::File::create(&cfg_path)
            .unwrap()
            .set_len(MAX_GIT_CONFIG_BYTES + 1)
            .unwrap();
        assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
        fs::write(&cfg_path, &saved_cfg).unwrap();

        // Oversized .git/shallow -> shallow_commits fails closed.
        let shallow_path = root(&f).join(".git/shallow");
        fs::File::create(&shallow_path)
            .unwrap()
            .set_len(MAX_SHALLOW_FILE_BYTES + 1)
            .unwrap();
        assert!(matches!(
            shallow_commits(&git_bin, ObjectFormat::Sha1),
            Err(CliError::GitData(_))
        ));
        fs::remove_file(&shallow_path).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // FIFO .git/config and symlink to /dev/null -> fall back to None without blocking.
            fs::remove_file(&cfg_path).unwrap();
            mkfifoat(CWD, &cfg_path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
            fs::remove_file(&cfg_path).unwrap();
            symlink("/dev/null", &cfg_path).unwrap();
            assert!(fast_files_state(&f.repo, ObjectFormat::Sha1).is_none());
            fs::remove_file(&cfg_path).unwrap();
            fs::write(&cfg_path, &saved_cfg).unwrap();

            // FIFO .git/shallow and symlink to /dev/null -> fail closed without blocking.
            mkfifoat(CWD, &shallow_path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                shallow_commits(&git_bin, ObjectFormat::Sha1),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&shallow_path).unwrap();
            symlink("/dev/null", &shallow_path).unwrap();
            assert!(matches!(
                shallow_commits(&git_bin, ObjectFormat::Sha1),
                Err(CliError::GitData(_))
            ));
            fs::remove_file(&shallow_path).unwrap();
        }
    }
}
