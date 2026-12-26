//! Planning Git exports and constructing their objects.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, ForeignEntry, GitCommitRecord, GitId, GitLink, GitObjectType,
    Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, MultiConflict, Tree, TreeEntry, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::attributes::{Attributes, AttributesLoader};
use super::binary::Git;
use super::config::{self, GitConfig, RefStorage};
use super::convert::{self, AttributeScratch, Cleaned, FilterReusePolicy, FilterState};
use super::drift::{ref_for_branch, ref_for_tag};
use super::mapping::Mapping;
use super::objects::{
    commit_body, loose_object_exists, parse_tree, read_blob_source, read_loose_stored_object,
    tree_body, CatFile, CatFileCheck, GitTreeEntry, LooseWriter, NewCommit,
};
use super::refs::{self, GitState, RefUpdate};
use crate::bridge_context::DesiredHead;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::conflict;
use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_core::wc::tree::TreeBudget;
use pqvcs_cli_core::CliError;

mod types;

pub use types::{ExportReport, ExportedCommit};

/// Plans ref targets and writes saved Revisions and their records (steps 1 and 2).
/// Steps 3 to 6 are in `sync.rs`; this function changes no refs, index or Operations.
pub fn export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
) -> Result<ExportReport, CliError> {
    let cfg = config::read(git, repo)?;
    export_with_config(repo, idx, signer, mapping, git, &cfg, None)
}

mod batch;
#[doc(hidden)]
pub use batch::export_with_config;
pub(crate) use batch::flush_export_batch_and_writer;

/// Stages all Git loose objects and Ordinality `GitCommitRecord` objects for
/// `view` into the caller's `FsStoreBatch` and a returned `LooseWriter`,
/// without flushing either yet so callers can coalesce durability barriers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_export_with_batch(
    repo: &Repo,
    idx: &OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    observed: Option<GitState>,
    desired_head: Option<&DesiredHead>,
    batch: &pqvcs_kernel::store::FsStoreBatch,
    view: &View,
) -> Result<(ExportReport, LooseWriter, Option<CatFile>), CliError> {
    let observed = match observed {
        Some(state) => state,
        None => refs::read_state_with_mapping(git.git_dir(), cfg, git, Some(mapping))?,
    };
    let mut report = ExportReport {
        observed,
        updates: Vec::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
    };
    let active_wc = repo.workspace_working_copy(view)?;
    let wc: Change = load_from(batch, active_wc)?;
    let mut exporter = Exporter {
        objects: Objects {
            repo,
            store: batch,
            git,
            cfg,
            writer: LooseWriter::new(git.common_dir().join("objects"), cfg.object_format),
            reader: None,
            checker: None,
        },
        attrs_loader: AttributesLoader::new(repo, cfg),
        scratch: AttributeScratch::new(repo, cfg),
        filter_state: FilterState::load(repo),
        driver_fingerprints: convert::compute_driver_fingerprints(repo.root(), cfg),
        idx,
        signer,
        mapping,
        resolved: HashMap::new(),
        written: HashMap::new(),
        commits: Vec::new(),
        warnings: Vec::new(),
    };
    for revision in wc
        .parents
        .iter()
        .chain(view.branches().iter().map(|(_, id)| id))
        .chain(view.tags().iter().map(|(_, id)| id))
    {
        exporter.resolve(revision, active_wc)?;
    }
    plan_refs(
        repo,
        idx,
        mapping,
        cfg,
        view,
        wc.parents.first(),
        &exporter.resolved,
        desired_head,
        &mut report,
    )?;
    for revision in wc.parents.iter().skip(1) {
        if let Err(reason) = planned(&exporter.resolved, revision)? {
            report.warnings.push(format!(
                "could not export working-copy parent {}: {reason}; restore the missing objects, then run 'ord git sync'",
                hex::encode(revision.digest())
            ));
        }
    }
    exporter.filter_state.save_best_effort(repo);
    report
        .warnings
        .extend(std::mem::take(&mut exporter.warnings));
    report.commits = std::mem::take(&mut exporter.commits);
    let writer = exporter.objects.writer;
    let reader = exporter.objects.reader;
    Ok((report, writer, reader))
}

fn load_from<T: Canonical>(store: &dyn ObjectStore, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&store.get(id)?).map_err(KernelError::from)?)
}

fn store_in(store: &dyn ObjectStore, object: &impl Canonical) -> Result<ObjectId, CliError> {
    Ok(store.put(&object.encode()?)?)
}

#[doc(hidden)]
pub fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    load_from(repo.store(), id)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn store(repo: &Repo, object: &impl Canonical) -> Result<ObjectId, CliError> {
    store_in(repo.store(), object)
}

#[derive(Debug)]
#[doc(hidden)]
pub enum BuildError {
    Cli(CliError),
    Missing(String),
}

impl From<CliError> for BuildError {
    fn from(error: CliError) -> Self {
        match error {
            CliError::Kernel(KernelError::NotFound(id)) => Self::Missing(format!(
                "ord object {} is missing",
                hex::encode(id.digest())
            )),
            other => Self::Cli(other),
        }
    }
}

type BuildResult<T> = Result<T, BuildError>;
type Resolved = HashMap<ObjectId, Result<GitId, String>>;

enum Visit {
    Enter(ObjectId),
    Finish(ObjectId, Change),
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct Exporter<'a, S: SignerProvider + ?Sized> {
    #[doc(hidden)]
    pub objects: Objects<'a>,
    #[doc(hidden)]
    pub attrs_loader: AttributesLoader,
    #[doc(hidden)]
    pub scratch: AttributeScratch,
    #[doc(hidden)]
    pub filter_state: FilterState,
    #[doc(hidden)]
    pub driver_fingerprints: BTreeMap<Vec<u8>, String>,
    #[doc(hidden)]
    pub idx: &'a OpIndex,
    #[doc(hidden)]
    pub signer: &'a S,
    #[doc(hidden)]
    pub mapping: &'a Mapping,
    #[doc(hidden)]
    pub resolved: Resolved,
    #[doc(hidden)]
    pub written: HashMap<GitId, usize>,
    #[doc(hidden)]
    pub commits: Vec<ExportedCommit>,
    #[doc(hidden)]
    pub warnings: Vec<String>,
}

impl<S: SignerProvider + ?Sized> Exporter<'_, S> {
    #[doc(hidden)]
    pub fn resolve(&mut self, root: &ObjectId, wc: &ObjectId) -> Result<(), CliError> {
        let mut work = vec![Visit::Enter(root.clone())];
        let mut active = HashSet::new();
        while let Some(visit) = work.pop() {
            match visit {
                Visit::Enter(id) => {
                    if self.resolved.contains_key(&id) {
                        continue;
                    }
                    if &id == wc {
                        self.resolved
                            .insert(id, Err("it names the working-copy change".to_owned()));
                        continue;
                    }
                    if let Some(git) = self.mapping.git_for_revision(&id)
                        && self.objects.exists(git, GitObjectType::Commit)?
                    {
                        self.resolved.insert(id, Ok(git.clone()));
                        continue;
                    }
                    let change =
                        load_from::<Change>(self.objects.store, &id).map_err(BuildError::from);
                    let Some(change) = self.remember_missing(&id, change)? else {
                        continue;
                    };
                    if !active.insert(id.clone()) {
                        return Err(CliError::GitData("cycle in Revision parents"));
                    }
                    let parents: Vec<_> = change
                        .parents
                        .iter()
                        .rev()
                        .cloned()
                        .map(Visit::Enter)
                        .collect();
                    work.push(Visit::Finish(id, change));
                    work.extend(parents);
                }
                Visit::Finish(id, change) => {
                    active.remove(&id);
                    let built = self.write_revision(&id, change);
                    if let Some(git) = self.remember_missing(&id, built)? {
                        self.resolved.insert(id, Ok(git));
                    }
                }
            }
        }
        Ok(())
    }

    fn remember_missing<T>(
        &mut self,
        revision: &ObjectId,
        result: BuildResult<T>,
    ) -> Result<Option<T>, CliError> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(BuildError::Missing(reason)) => {
                self.resolved.insert(revision.clone(), Err(reason));
                Ok(None)
            }
            Err(BuildError::Cli(error)) => Err(error),
        }
    }

    fn written_commit(&self, git: &GitId) -> Option<&ExportedCommit> {
        self.written
            .get(git)
            .and_then(|index| self.commits.get(*index))
    }

    fn record_for(&self, git: &GitId) -> Result<GitCommitRecord, CliError> {
        let record = self
            .written_commit(git)
            .map(|written| &written.record)
            .or_else(|| self.mapping.commit_record(git))
            .ok_or(CliError::GitData("mapped commit has no Git_Commit_Record"))?;
        load_from(self.objects.store, record)
    }

    fn write_revision(&mut self, revision: &ObjectId, change: Change) -> BuildResult<GitId> {
        let parents = change
            .parents
            .iter()
            .map(|id| {
                planned(&self.resolved, id)?
                    .as_ref()
                    .map_err(|reason| BuildError::Missing(reason.clone()))
                    .cloned()
            })
            .collect::<BuildResult<Vec<_>>>()?;
        let old = self
            .mapping
            .git_for_revision(revision)
            .map(|git| self.record_for(git))
            .transpose()?;
        let first = parents
            .first()
            .map(|git| self.record_for(git))
            .transpose()?;
        let parent = change
            .parents
            .first()
            .zip(first.as_ref())
            .map(|(id, record)| {
                let change: Change = load_from(self.objects.store, id)?;
                let parsed = parse_commit_body(record.id.format(), &record.body)
                    .map_err(KernelError::from)?;
                Ok::<_, CliError>(ParentDir {
                    ord: Some(change.tree),
                    git: parsed.tree,
                })
            })
            .transpose()?;
        let inherited: &[ForeignEntry] =
            first.as_ref().map_or(&[], GitCommitRecord::foreign_entries);
        let foreign = old
            .as_ref()
            .map_or(inherited, GitCommitRecord::foreign_entries);
        let attrs = self
            .attrs_loader
            .load_in(self.objects.store, &change.tree)?;
        let parent_attrs = parent
            .as_ref()
            .and_then(|parent| parent.ord.as_ref())
            .map(|tree| self.attrs_loader.load_in(self.objects.store, tree))
            .transpose()?;
        let current_snapshot = convert::snapshot_for_attrs(&attrs, &self.driver_fingerprints);
        let parent_snapshot = parent
            .as_ref()
            .and_then(|parent| parent.ord.as_ref())
            .and_then(|tree| self.filter_state.get_export(tree));
        let filter_policy =
            FilterReusePolicy::new(self.objects.cfg, &current_snapshot, parent_snapshot);
        let mut trees = TreeBuilder::new(
            &mut self.objects,
            &mut self.attrs_loader,
            &attrs,
            parent_attrs.as_deref(),
            &filter_policy,
            &mut self.scratch,
            inherited,
        );
        let tree = trees.directory(b"", Some(&change.tree), parent, foreign)?;
        self.filter_state
            .record_export(&change.tree, current_snapshot.clone());
        self.filter_state.record_import(&tree, current_snapshot);
        let kept = trees.kept;
        for path in trees.omitted_conflicts {
            self.warnings.push(format!(
                "omitted unmaterializable conflict at {} in revision {} during Git export; resolve the conflict in Ordinality and run 'ord git sync'",
                escape(&path),
                hex::encode(revision.digest()),
            ));
        }
        let (body, boundary_parents) = if let Some(old) = old {
            self.rebuild_body(old, &tree, &change.parents, &parents)?
        } else {
            let creator = self.idx.creator(revision);
            let key = match creator {
                Some(op) => op.signer,
                None => self.signer.resolve()?.key().key_id(),
            };
            let (name, email) = identity(self.objects.cfg, key);
            let emit = self.objects.repo.config().git_provenance_trailers;
            let body = commit_body(&NewCommit {
                tree,
                parents,
                name,
                email,
                time_ms: change.time,
                change_id: change.id,
                message: change.description,
                ord_signer: emit.then_some(key),
                ord_agent_run: creator.filter(|_| emit).and_then(|op| op.run.clone()),
            })?;
            (body, Vec::new())
        };
        let git = git_object_id(self.objects.cfg.object_format, GitObjectType::Commit, &body);
        let existing = self
            .written_commit(&git)
            .map(|written| &written.revision)
            .or_else(|| self.mapping.revision_for_git(&git));
        if existing.is_some_and(|id| id != revision) {
            return Err(CliError::GitData("exported commit would map to two Revisions").into());
        }
        self.objects.writer.write(GitObjectType::Commit, &body)?;
        let record = GitCommitRecord::with_boundary_parents(
            git.clone(),
            body,
            revision.clone(),
            Origin::Exported,
            kept,
            boundary_parents,
        )
        .map_err(CliError::from)?;
        let record = store_in(self.objects.store, &record)?;
        self.written.insert(git.clone(), self.commits.len());
        self.commits.push(ExportedCommit {
            git: git.clone(),
            record,
            revision: revision.clone(),
        });
        Ok(git)
    }

    fn rebuild_body(
        &mut self,
        old: GitCommitRecord,
        tree: &GitId,
        revisions: &[ObjectId],
        parents: &[GitId],
    ) -> BuildResult<(Vec<u8>, Vec<GitId>)> {
        let parsed = parse_commit_body(old.id.format(), &old.body)
            .map_err(KernelError::from)
            .map_err(CliError::from)?;
        let mut keep_exact = &parsed.tree == tree;
        for parent in &parsed.parents {
            let is_boundary = old.boundary_parents().contains(parent);
            let mapped = !is_boundary
                && self
                    .mapping
                    .revision_for_git(parent)
                    .is_some_and(|id| revisions.contains(id));
            if (keep_exact || !mapped) && !self.objects.exists(parent, GitObjectType::Commit)? {
                if !mapped {
                    return Err(BuildError::Missing(format!(
                        "boundary commit {} is missing from Git",
                        git_hex(parent)
                    )));
                }
                keep_exact = false;
            }
        }
        if keep_exact {
            let boundary_parents = old.boundary_parents().to_vec();
            return Ok((old.body, boundary_parents));
        }
        Ok((
            replace_tree_and_parents(&old.body, tree, parents),
            Vec::new(),
        ))
    }
}

#[doc(hidden)]
pub mod format;
use self::format::{git_hex, identity, replace_tree_and_parents};

#[cfg(debug_assertions)]
std::thread_local! {
    static EXPORT_GIT_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_export_git_tree_read() {
    EXPORT_GIT_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_export_git_tree_reads() -> usize {
    EXPORT_GIT_TREE_READS.with(|count| count.replace(0))
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct Objects<'a> {
    #[doc(hidden)]
    pub repo: &'a Repo,
    #[doc(hidden)]
    pub store: &'a dyn ObjectStore,
    #[doc(hidden)]
    pub git: &'a Git,
    #[doc(hidden)]
    pub cfg: &'a GitConfig,
    #[doc(hidden)]
    pub writer: LooseWriter,
    #[doc(hidden)]
    pub reader: Option<CatFile>,
    #[doc(hidden)]
    pub checker: Option<CatFileCheck>,
}

impl Objects<'_> {
    fn exists(&mut self, id: &GitId, expected: GitObjectType) -> Result<bool, CliError> {
        if id.format() != self.cfg.object_format {
            return Err(CliError::GitData(
                "object ID does not match Git's object format",
            ));
        }
        if let Some(kind) = self.writer.contains_staged(id) {
            return if kind == expected {
                Ok(true)
            } else {
                Err(CliError::GitData(
                    "unexpected Git object type during export",
                ))
            };
        }
        if loose_object_exists(self.git, id) {
            return Ok(true);
        }
        let reader = match &mut self.reader {
            Some(reader) => reader,
            slot => slot.insert(CatFile::start_with_config(self.git, self.cfg)?),
        };
        if let Some(kind) = reader.check_in_process(id) {
            return if kind == expected {
                Ok(true)
            } else {
                Err(CliError::GitData(
                    "unexpected Git object type during export",
                ))
            };
        }
        let checker = match &mut self.checker {
            Some(checker) => checker,
            slot => slot.insert(CatFileCheck::start(self.git)?),
        };
        match checker.check(id)? {
            Some(kind) if kind == expected => Ok(true),
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during export",
            )),
            None => Ok(false),
        }
    }

    fn read(&mut self, id: &GitId, expected: GitObjectType) -> Result<Option<Vec<u8>>, CliError> {
        if id.format() != self.cfg.object_format {
            return Err(CliError::GitData(
                "object ID does not match Git's object format",
            ));
        }
        #[cfg(debug_assertions)]
        if expected == GitObjectType::Tree {
            record_export_git_tree_read();
        }
        if let Some((kind, body)) = self.writer.read_staged(id)? {
            return if kind == expected {
                Ok(Some(body))
            } else {
                Err(CliError::GitData(
                    "unexpected Git object type during export",
                ))
            };
        }
        if let Some((kind, body)) = read_loose_stored_object(self.git, id) {
            return if kind == expected {
                Ok(Some(body))
            } else {
                Err(CliError::GitData(
                    "unexpected Git object type during export",
                ))
            };
        }
        let reader = match &mut self.reader {
            Some(reader) => reader,
            slot => slot.insert(CatFile::start_with_config(self.git, self.cfg)?),
        };
        match reader.read(id)? {
            Some((kind, body)) if kind == expected => Ok(Some(body)),
            Some(_) => Err(CliError::GitData(
                "unexpected Git object type during export",
            )),
            None => Ok(None),
        }
    }

    fn require_foreign(&mut self, entry: &ForeignEntry) -> BuildResult<()> {
        let mut budget = TreeBudget::default();
        let initial_depth = if entry.path.is_empty() {
            0
        } else {
            entry.path.split(|&b| b == b'/').count()
        };
        let mut work = vec![(
            initial_depth,
            entry.path.len(),
            u64::from(entry.mode),
            entry.id.clone(),
        )];
        let mut visited = HashSet::new();
        while let Some((depth, prefix_len, mode, id)) = work.pop() {
            let kind = match mode & 0o170000 {
                0o160000 => continue,
                0o040000 => GitObjectType::Tree,
                _ => GitObjectType::Blob,
            };
            if kind == GitObjectType::Tree {
                budget.check_depth(depth)?;
            }
            if !visited.insert((kind, id.clone())) {
                continue;
            }
            if kind == GitObjectType::Tree {
                let Some(body) = self.read(&id, GitObjectType::Tree)? else {
                    return Err(BuildError::Missing(format!(
                        "Git object {} for foreign entry {} is missing",
                        git_hex(&id),
                        escape(&entry.path)
                    )));
                };
                let entries = parse_tree(self.cfg.object_format, &body)?;
                budget.enter_raw(
                    depth,
                    prefix_len,
                    entries.iter().map(|entry| entry.name.len()),
                )?;
                let child_depth = depth.saturating_add(1);
                let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
                for child in entries.into_iter().rev() {
                    let child_prefix_len = sep_prefix_len.saturating_add(child.name.len());
                    work.push((child_depth, child_prefix_len, child.mode, child.id));
                }
            } else if !self.exists(&id, kind)? {
                return Err(BuildError::Missing(format!(
                    "Git object {} for foreign entry {} is missing",
                    git_hex(&id),
                    escape(&entry.path)
                )));
            }
        }
        Ok(())
    }
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct ParentDir {
    ord: Option<ObjectId>,
    git: GitId,
}

struct PendingClean {
    path: Vec<u8>,
    bytes: Vec<u8>,
}

enum DeferredEntry {
    Ready(GitTreeEntry),
    PendingClean {
        mode: u64,
        name: Vec<u8>,
        clean_index: usize,
    },
    PendingDir {
        name: Vec<u8>,
        tree_index: usize,
    },
}

enum LeafOutcome {
    Omit,
    Ready(GitId),
    PendingClean(usize),
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct TreeBuilder<'a, 'repo> {
    #[doc(hidden)]
    pub objects: &'a mut Objects<'repo>,
    attrs_loader: &'a mut AttributesLoader,
    attrs: &'a Attributes,
    parent_attrs: Option<&'a Attributes>,
    same_tree_attrs: bool,
    filter_policy: &'a FilterReusePolicy,
    scratch: &'a mut AttributeScratch,
    inherited: &'a [ForeignEntry],
    kept: Vec<ForeignEntry>,
    omitted_conflicts: Vec<Vec<u8>>,
    pending_clean: Vec<PendingClean>,
    pending_trees: Vec<Vec<DeferredEntry>>,
}

impl<'a, 'repo> TreeBuilder<'a, 'repo> {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        objects: &'a mut Objects<'repo>,
        attrs_loader: &'a mut AttributesLoader,
        attrs: &'a Attributes,
        parent_attrs: Option<&'a Attributes>,
        filter_policy: &'a FilterReusePolicy,
        scratch: &'a mut AttributeScratch,
        inherited: &'a [ForeignEntry],
    ) -> Self {
        let same_tree_attrs = parent_attrs
            .is_some_and(|parent| std::ptr::eq(parent, attrs) || parent.same_attr_sources(attrs));
        Self {
            objects,
            attrs_loader,
            attrs,
            parent_attrs,
            same_tree_attrs,
            filter_policy,
            scratch,
            inherited,
            kept: Vec::new(),
            omitted_conflicts: Vec::new(),
            pending_clean: Vec::new(),
            pending_trees: Vec::new(),
        }
    }

    fn can_reuse_subtree(&self, path: &[u8]) -> bool {
        self.same_tree_attrs
            && self.filter_policy.external_attrs_match()
            && !self
                .attrs
                .has_non_reusable_delegated_rules_in_subtree(path, self.filter_policy)
            && self.parent_attrs.is_some_and(|parent| {
                std::ptr::eq(parent, self.attrs)
                    || !parent.has_non_reusable_delegated_rules_in_subtree(path, self.filter_policy)
            })
    }
}

enum EnterDir<'f> {
    Reused(GitId),
    Frame(DirFrame<'f>),
}

struct DirFrame<'f> {
    parent_name: Option<Vec<u8>>,
    path: Vec<u8>,
    prefix: Vec<u8>,
    depth: usize,
    tree: Tree,
    tree_index: usize,
    parent_ord: Tree,
    parent_git: BTreeMap<Vec<u8>, GitTreeEntry>,
    foreign: &'f [ForeignEntry],
    foreign_rest: &'f [ForeignEntry],
    entries: Vec<DeferredEntry>,
    has_pending: bool,
}

impl TreeBuilder<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    fn enter_directory<'f>(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        path: Vec<u8>,
        depth: usize,
        ord: Option<&ObjectId>,
        parent: Option<ParentDir>,
        foreign: &'f [ForeignEntry],
    ) -> BuildResult<EnterDir<'f>> {
        budget.check_depth(depth)?;
        let prefix = join(&path, b"");
        let parent_git = if let Some(parent) = &parent {
            if ord == parent.ord.as_ref()
                && foreign == below(self.inherited, &prefix)
                && self.can_reuse_subtree(&path)
            {
                if self.objects.exists(&parent.git, GitObjectType::Tree)? {
                    for entry in foreign {
                        self.objects.require_foreign(entry)?;
                    }
                    self.kept.extend_from_slice(foreign);
                    return Ok(EnterDir::Reused(parent.git.clone()));
                }
                Vec::new()
            } else if let Some(body) = self.objects.read(&parent.git, GitObjectType::Tree)? {
                parse_tree(self.objects.cfg.object_format, &body)?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let parent_git: BTreeMap<Vec<u8>, GitTreeEntry> = parent_git
            .into_iter()
            .map(|entry| (entry.name.clone(), entry))
            .collect();
        let parent_ord = parent
            .and_then(|parent| parent.ord)
            .map(|id| load_from::<Tree>(self.objects.store, &id))
            .transpose()?
            .unwrap_or_default();
        let tree = ord
            .map(|id| load_from::<Tree>(self.objects.store, id))
            .transpose()?
            .unwrap_or_default();
        budget.enter(&tree, &path)?;
        Ok(EnterDir::Frame(DirFrame {
            parent_name,
            path,
            prefix,
            depth,
            tree,
            tree_index: 0,
            parent_ord,
            parent_git,
            foreign,
            foreign_rest: foreign,
            entries: Vec::new(),
            has_pending: false,
        }))
    }

    #[doc(hidden)]
    pub fn directory(
        &mut self,
        path: &[u8],
        ord: Option<&ObjectId>,
        parent: Option<ParentDir>,
        foreign: &[ForeignEntry],
    ) -> BuildResult<GitId> {
        let mut budget = TreeBudget::default();
        let initial_depth = if path.is_empty() {
            0
        } else {
            path.split(|&b| b == b'/').count()
        };
        let root = match self.enter_directory(
            &mut budget,
            None,
            path.to_vec(),
            initial_depth,
            ord,
            parent,
            foreign,
        )? {
            EnterDir::Reused(id) => return Ok(id),
            EnterDir::Frame(frame) => frame,
        };
        if let Some(ord_id) = ord {
            self.attrs_loader
                .validate_tree_budget(self.objects.store, ord_id, path)?;
        }
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty export tree stack").into());
                };
                while let Some(entry) = frame.tree.entries().get(frame.tree_index) {
                    frame.tree_index = frame.tree_index.saturating_add(1);
                    let child_path = join(&frame.path, &entry.name);
                    let had = frame.parent_git.get(entry.name.as_slice());
                    if entry.kind == EntryKind::Directory {
                        let child_prefix = join(&child_path, b"");
                        let child_parent = parent_dir(frame.parent_ord.get(&entry.name), had);
                        let child_foreign = below(frame.foreign, &child_prefix);
                        next_child = Some((
                            entry.name.clone(),
                            child_path,
                            frame.depth.saturating_add(1),
                            Some(entry.target.clone()),
                            child_parent,
                            child_foreign,
                        ));
                        break;
                    }
                    match self.leaf(&child_path, entry, frame.parent_ord.get(&entry.name), had)? {
                        LeafOutcome::Omit => {}
                        LeafOutcome::Ready(id) => {
                            frame.entries.push(DeferredEntry::Ready(GitTreeEntry {
                                mode: mode(entry.kind),
                                name: entry.name.clone(),
                                id,
                            }));
                        }
                        LeafOutcome::PendingClean(clean_index) => {
                            frame.has_pending = true;
                            frame.entries.push(DeferredEntry::PendingClean {
                                mode: mode(entry.kind),
                                name: entry.name.clone(),
                                clean_index,
                            });
                        }
                    }
                }
                if next_child.is_none() {
                    while let Some(entry) = frame.foreign_rest.first() {
                        let relative = entry
                            .path
                            .strip_prefix(frame.prefix.as_slice())
                            .ok_or(CliError::GitData("foreign entry path"))?;
                        let mut parts = relative.splitn(2, |&byte| byte == b'/');
                        let name = parts
                            .next()
                            .filter(|name| !name.is_empty())
                            .ok_or(CliError::GitData("empty foreign entry path component"))?;
                        let child_path = join(&frame.path, name);
                        if parts.next().is_none() {
                            frame.foreign_rest = frame
                                .foreign_rest
                                .get(1..)
                                .ok_or(CliError::GitData("foreign entry range"))?;
                            if frame.tree.get(name).is_none() {
                                budget.enter_raw(
                                    frame.depth,
                                    frame.path.len(),
                                    std::iter::once(name.len()),
                                )?;
                                self.objects.require_foreign(entry)?;
                                self.kept.push(entry.clone());
                                frame.entries.push(DeferredEntry::Ready(GitTreeEntry {
                                    mode: u64::from(entry.mode),
                                    name: name.to_vec(),
                                    id: entry.id.clone(),
                                }));
                            }
                        } else {
                            let child_prefix = join(&child_path, b"");
                            let group = below(frame.foreign_rest, &child_prefix);
                            frame.foreign_rest = frame
                                .foreign_rest
                                .get(group.len()..)
                                .ok_or(CliError::GitData("foreign entry range"))?;
                            if frame.tree.get(name).is_none() {
                                budget.enter_raw(
                                    frame.depth,
                                    frame.path.len(),
                                    std::iter::once(name.len()),
                                )?;
                                let had = frame.parent_git.get(name);
                                let child_parent = parent_dir(frame.parent_ord.get(name), had);
                                next_child = Some((
                                    name.to_vec(),
                                    child_path,
                                    frame.depth.saturating_add(1),
                                    None,
                                    child_parent,
                                    group,
                                ));
                                break;
                            }
                        }
                    }
                }
            }
            if let Some((name, child_path, child_depth, child_ord, child_parent, child_foreign)) =
                next_child
            {
                match self.enter_directory(
                    &mut budget,
                    Some(name.clone()),
                    child_path,
                    child_depth,
                    child_ord.as_ref(),
                    child_parent,
                    child_foreign,
                )? {
                    EnterDir::Reused(id) => {
                        if let Some(parent) = stack.last_mut() {
                            parent.entries.push(DeferredEntry::Ready(GitTreeEntry {
                                mode: mode(EntryKind::Directory),
                                name,
                                id,
                            }));
                        }
                    }
                    EnterDir::Frame(child) => stack.push(child),
                }
                continue;
            }
            let Some(frame) = stack.pop() else {
                return Err(CliError::GitData("empty export tree stack").into());
            };
            if frame.has_pending {
                let tree_index = self.pending_trees.len();
                self.pending_trees.push(frame.entries);
                if let Some(parent) = stack.last_mut() {
                    let name = frame
                        .parent_name
                        .ok_or(CliError::GitData("missing directory entry name"))?;
                    parent.has_pending = true;
                    parent
                        .entries
                        .push(DeferredEntry::PendingDir { name, tree_index });
                } else {
                    return self.finish_pending_trees();
                }
            } else {
                let entries: Vec<GitTreeEntry> = frame
                    .entries
                    .into_iter()
                    .map(|entry| match entry {
                        DeferredEntry::Ready(entry) => Ok(entry),
                        DeferredEntry::PendingClean { .. } | DeferredEntry::PendingDir { .. } => {
                            Err(CliError::GitData("unexpected pending entry in ready tree"))
                        }
                    })
                    .collect::<Result<_, _>>()?;
                let id = self
                    .objects
                    .writer
                    .write(GitObjectType::Tree, &tree_body(&entries)?)?;
                if let Some(parent) = stack.last_mut() {
                    let name = frame
                        .parent_name
                        .ok_or(CliError::GitData("missing directory entry name"))?;
                    parent.entries.push(DeferredEntry::Ready(GitTreeEntry {
                        mode: mode(EntryKind::Directory),
                        name,
                        id,
                    }));
                } else {
                    return Ok(id);
                }
            }
        }
    }

    fn finish_pending_trees(&mut self) -> BuildResult<GitId> {
        let items: Vec<(&[u8], &[u8])> = self
            .pending_clean
            .iter()
            .map(|item| (item.path.as_slice(), item.bytes.as_slice()))
            .collect();
        let cleaned_ids = convert::clean_batch_with_git(
            self.objects.git,
            self.scratch,
            self.attrs,
            self.objects.cfg.object_format,
            &items,
        )?;
        self.pending_clean.clear();
        let pending_trees = std::mem::take(&mut self.pending_trees);
        let mut resolved_trees: Vec<GitId> = Vec::with_capacity(pending_trees.len());
        for deferred_entries in pending_trees {
            let mut entries = Vec::with_capacity(deferred_entries.len());
            for entry in deferred_entries {
                match entry {
                    DeferredEntry::Ready(entry) => entries.push(entry),
                    DeferredEntry::PendingClean {
                        mode,
                        name,
                        clean_index,
                    } => {
                        let id = cleaned_ids
                            .get(clean_index)
                            .ok_or(CliError::GitData("missing cleaned blob ID"))?
                            .clone();
                        entries.push(GitTreeEntry { mode, name, id });
                    }
                    DeferredEntry::PendingDir { name, tree_index } => {
                        let id = resolved_trees
                            .get(tree_index)
                            .ok_or(CliError::GitData("missing resolved child tree ID"))?
                            .clone();
                        entries.push(GitTreeEntry {
                            mode: mode(EntryKind::Directory),
                            name,
                            id,
                        });
                    }
                }
            }
            let id = self
                .objects
                .writer
                .write(GitObjectType::Tree, &tree_body(&entries)?)?;
            resolved_trees.push(id);
        }
        resolved_trees
            .pop()
            .ok_or_else(|| CliError::GitData("missing root resolved tree ID").into())
    }

    fn reuse_parent_blob(
        &mut self,
        entry: &TreeEntry,
        parent_ord: Option<&TreeEntry>,
        parent: Option<&GitTreeEntry>,
    ) -> Result<Option<GitId>, CliError> {
        let (Some(prev), Some(had)) = (parent_ord, parent) else {
            return Ok(None);
        };
        if (prev.kind, &prev.target) != (entry.kind, &entry.target) || had.mode != mode(entry.kind)
        {
            return Ok(None);
        }
        if self.objects.exists(&had.id, GitObjectType::Blob)? {
            Ok(Some(had.id.clone()))
        } else {
            Ok(None)
        }
    }

    fn leaf(
        &mut self,
        path: &[u8],
        entry: &TreeEntry,
        parent_ord: Option<&TreeEntry>,
        parent: Option<&GitTreeEntry>,
    ) -> BuildResult<LeafOutcome> {
        let store = self.objects.store;
        let body = match entry.kind {
            EntryKind::File | EntryKind::Executable => {
                let attrs = self.attrs.for_path(path)?;
                let filter_reusable = self.filter_policy.is_path_reusable(&attrs);
                if filter_reusable
                    && let (Some(prev), Some(had), Some(parent_attrs)) =
                        (parent_ord, parent, self.parent_attrs)
                {
                    let attrs_match = self.same_tree_attrs || parent_attrs.for_path(path)? == attrs;
                    if (prev.kind, &prev.target) == (entry.kind, &entry.target)
                        && had.mode == mode(entry.kind)
                        && attrs_match
                        && self.objects.exists(&had.id, GitObjectType::Blob)?
                    {
                        return Ok(LeafOutcome::Ready(had.id.clone()));
                    }
                }
                let bytes = read_blob_source(store, &entry.target)?;
                let parent_blob = match parent {
                    Some(had)
                        if convert::needs_parent(&attrs, self.objects.cfg, &bytes)
                            && matches!(had.mode & 0o170000, 0o100000 | 0o120000) =>
                    {
                        self.objects.read(&had.id, GitObjectType::Blob)?
                    }
                    _ => None,
                };
                match convert::clean(&attrs, self.objects.cfg, &bytes, parent_blob.as_deref())? {
                    Cleaned::Bytes(bytes) => bytes,
                    Cleaned::AskGit => {
                        let clean_index = self.pending_clean.len();
                        self.pending_clean.push(PendingClean {
                            path: path.to_vec(),
                            bytes,
                        });
                        return Ok(LeafOutcome::PendingClean(clean_index));
                    }
                }
            }
            EntryKind::Symlink => {
                if let Some(id) = self.reuse_parent_blob(entry, parent_ord, parent)? {
                    return Ok(LeafOutcome::Ready(id));
                }
                read_blob_source(store, &entry.target)?
            }
            EntryKind::Conflict => {
                if let Some(id) = self.reuse_parent_blob(entry, parent_ord, parent)? {
                    return Ok(LeafOutcome::Ready(id));
                }
                let raw = store.get(&entry.target).map_err(CliError::from)?;
                let conflict = MultiConflict::decode_any(&raw)
                    .map_err(|e| CliError::from(KernelError::from(e)))?;
                let Some(bytes) = conflict::render_multi(store, &conflict)? else {
                    self.omitted_conflicts.push(path.to_vec());
                    return Ok(LeafOutcome::Omit);
                };
                bytes
            }
            EntryKind::Submodule => {
                let link = load_from::<GitLink>(store, &entry.target)?;
                if link.id.format() != self.objects.cfg.object_format {
                    return Err(
                        CliError::GitData("submodule object format does not match Git").into(),
                    );
                }
                return Ok(LeafOutcome::Ready(link.id));
            }
            EntryKind::Directory => return Err(CliError::GitData("expected a tree leaf").into()),
        };
        Ok(LeafOutcome::Ready(
            self.objects.writer.write(GitObjectType::Blob, &body)?,
        ))
    }
}

fn parent_dir(ord: Option<&TreeEntry>, git: Option<&GitTreeEntry>) -> Option<ParentDir> {
    let git = git.filter(|entry| entry.mode & 0o170000 == mode(EntryKind::Directory))?;
    Some(ParentDir {
        ord: ord
            .filter(|entry| entry.kind == EntryKind::Directory)
            .map(|entry| entry.target.clone()),
        git: git.id.clone(),
    })
}

fn below<'a>(foreign: &'a [ForeignEntry], prefix: &[u8]) -> &'a [ForeignEntry] {
    let start = foreign.partition_point(|entry| entry.path.as_slice() < prefix);
    let tail = foreign.get(start..).unwrap_or_default();
    let len = tail.partition_point(|entry| entry.path.starts_with(prefix));
    tail.get(..len).unwrap_or_default()
}

fn join(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

fn mode(kind: EntryKind) -> u64 {
    match kind {
        EntryKind::File | EntryKind::Conflict => 0o100644,
        EntryKind::Executable => 0o100755,
        EntryKind::Symlink => 0o120000,
        EntryKind::Directory => 0o040000,
        EntryKind::Submodule => 0o160000,
    }
}

#[doc(hidden)]
pub const MAIN_REF: &[u8] = b"refs/heads/main";

fn planned<'a>(
    resolved: &'a Resolved,
    id: &ObjectId,
) -> Result<&'a Result<GitId, String>, CliError> {
    resolved
        .get(id)
        .ok_or(CliError::GitData("Revision was not planned for export"))
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn plan_refs(
    repo: &Repo,
    idx: &OpIndex,
    mapping: &Mapping,
    cfg: &GitConfig,
    view: &View,
    head_parent: Option<&ObjectId>,
    resolved: &Resolved,
    desired_head: Option<&DesiredHead>,
    report: &mut ExportReport,
) -> Result<(), CliError> {
    let mut branches = BTreeMap::new();
    for (branch, revision) in view.branches() {
        let name = ref_for_branch(branch);
        let target = match planned(resolved, revision)? {
            Ok(git) => Some(git.clone()),
            Err(reason) => {
                warn_unchanged(report, &name, reason);
                None
            }
        };
        branches.insert(name, target);
    }
    let mut desired_refs = branches.clone();
    for (tag, revision) in view.tags() {
        let name = ref_for_tag(tag);
        if revision == &view.working_copy {
            warn_unchanged(report, &name, "it names the working-copy change");
            desired_refs.insert(name, None);
            continue;
        }
        let target = match planned(resolved, revision)? {
            Ok(git) => Some(git.clone()),
            Err(reason) => {
                warn_unchanged(report, &name, reason);
                None
            }
        };
        desired_refs.insert(name, target);
    }
    let candidates: BTreeSet<_> = report
        .observed
        .refs
        .keys()
        .filter(|name| {
            !desired_refs.contains_key(*name)
                && !pqvcs_kernel::git::is_remote_tracking_ref_name(name)
        })
        .cloned()
        .collect();
    let deletions = repository_deletion_intent(repo, idx, mapping, &candidates)?;
    let ignorecase = matches!(cfg.ref_storage, RefStorage::Files) && cfg.ignorecase;
    if ignorecase {
        filter_case_colliding_refs(&mut desired_refs, &deletions, report);
        for (name, target) in &mut branches {
            if desired_refs.get(name).is_none_or(Option::is_none) {
                *target = None;
            }
        }
    }
    let mut updates = Vec::new();
    for (name, target) in &desired_refs {
        if let Some(git) = target {
            let observed_commit = report.observed.refs.get(name);
            if observed_commit != Some(git) {
                let old = report.observed.raw_ref_oid(name).cloned();
                updates.push(RefUpdate {
                    name: name.clone(),
                    old,
                    new: Some(git.clone()),
                });
            }
        }
    }
    for name in deletions {
        let old = report.observed.raw_ref_oid(&name).cloned();
        updates.push(RefUpdate {
            name,
            old,
            new: None,
        });
    }
    updates.sort_by(|left, right| left.name.cmp(&right.name));
    report.updates = updates;
    let local_head = pqvcs_cli_core::head::read(repo)?;
    let (target, head_commit) = match head_parent {
        None => (
            Some(unborn_head(&report.observed.head, mapping.sync_point())),
            None,
        ),
        Some(revision) => match planned(resolved, revision)? {
            Ok(git) => (
                Some(target_head(
                    &report.observed,
                    mapping,
                    &branches,
                    git,
                    desired_head,
                    local_head.as_ref(),
                    ignorecase,
                )),
                Some(git.clone()),
            ),
            Err(reason) => {
                warn_unchanged(report, b"HEAD", reason);
                (None, None)
            }
        },
    };
    report.head_commit = head_commit;
    report.head = target.filter(|head| *head != report.observed.head);
    Ok(())
}

#[doc(hidden)]
pub mod rehydrate;
pub(crate) use rehydrate::rehydrate_commits;

#[doc(hidden)]
pub mod head;
use head::{repository_deletion_intent, target_head, unborn_head};

mod case_fold;
use case_fold::filter_case_colliding_refs;

fn warn_unchanged(report: &mut ExportReport, name: &[u8], reason: &str) {
    report.warnings.push(format!(
        "left {} unchanged: {reason}; restore the missing objects, then run 'ord git sync'",
        escape(name)
    ));
}
