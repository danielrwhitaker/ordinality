//! Staged Git tree rescue into an Ordinality Change during index updates.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::git::{GitId, GitLink, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::attributes::{Attributes, AttributesLoader};
use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::convert::{self, AttributeScratch, Smudged};
use super::super::import::{
    probe_attributes_for_rescue, probe_attributes_for_rescue_with_filter, ParsedGitTreeCache,
    ProbeCache,
};
use super::super::objects::{CatFile, GitTreeEntry};
use super::{
    current_view, fault, print_warning, store_in, write_marker, Marker, MarkerRescue,
    RESCUE_DESCRIPTION,
};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::keys::{DynSignerRef, SignerProvider};
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::is_hfs_repository_alias;
use pqvcs_cli_core::wc::tree::TreeBudget;
use pqvcs_cli_core::CliError;

fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

fn join_path(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

struct RescueFrame {
    parent_name: Option<Vec<u8>>,
    prefix: Vec<u8>,
    depth: usize,
    ancestor_attr_changed: bool,
    entries: Rc<[GitTreeEntry]>,
    entry_index: usize,
    base_git_entries: HashMap<Vec<u8>, (u64, GitId)>,
    base_ord_tree: Tree,
    converted: Vec<TreeEntry>,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct RescueTreeImporter<'a> {
    #[doc(hidden)]
    pub repo: &'a Repo,
    #[doc(hidden)]
    pub store: &'a dyn ObjectStore,
    #[doc(hidden)]
    pub git: &'a Git,
    #[doc(hidden)]
    pub cfg: &'a GitConfig,
    #[doc(hidden)]
    pub attrs: &'a Attributes,
    #[doc(hidden)]
    pub parent_attrs: Option<&'a Attributes>,
    #[doc(hidden)]
    pub changed_attr_dirs: &'a HashSet<Vec<u8>>,
    #[doc(hidden)]
    pub reader: &'a mut CatFile,
    #[doc(hidden)]
    pub tree_cache: &'a mut ParsedGitTreeCache,
    #[doc(hidden)]
    pub scratch: AttributeScratch,
    #[doc(hidden)]
    pub warnings: Vec<String>,
}

impl RescueTreeImporter<'_> {
    #[doc(hidden)]
    pub fn object(&mut self, id: &GitId, expected: GitObjectType) -> Result<Vec<u8>, CliError> {
        match self.reader.read(id)? {
            Some((kind, body)) if kind == expected => Ok(body),
            Some(_) => Err(CliError::GitData(
                "unexpected object type in staged Git tree",
            )),
            None => Err(CliError::GitData("staged Git tree object is missing")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn enter_directory(
        &mut self,
        budget: &mut TreeBudget,
        parent_name: Option<Vec<u8>>,
        id: &GitId,
        prefix: Vec<u8>,
        depth: usize,
        base_git: Option<&GitId>,
        base_ord: Option<&ObjectId>,
        ancestor_attr_changed: bool,
    ) -> Result<RescueFrame, CliError> {
        let entries = self
            .tree_cache
            .get_or_parse(self.reader, self.cfg.object_format, id)?;
        budget.enter_raw(
            depth,
            prefix.len(),
            entries.iter().map(|entry| entry.name.len()),
        )?;
        let base_git_entries = base_git
            .map(|base_id| {
                self.tree_cache
                    .get_or_parse(self.reader, self.cfg.object_format, base_id)
            })
            .transpose()?
            .map(|parsed| {
                parsed
                    .iter()
                    .map(|entry| (entry.name.clone(), (entry.mode, entry.id.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let base_ord_tree = base_ord
            .map(|base_id| -> Result<Tree, CliError> {
                Ok(Tree::decode(&self.store.get(base_id)?).map_err(KernelError::from)?)
            })
            .transpose()?
            .unwrap_or_default();
        Ok(RescueFrame {
            parent_name,
            prefix,
            depth,
            ancestor_attr_changed,
            entries,
            entry_index: 0,
            base_git_entries,
            base_ord_tree,
            converted: Vec::new(),
        })
    }

    #[doc(hidden)]
    pub fn tree(
        &mut self,
        id: &GitId,
        prefix: &[u8],
        base_git: Option<&GitId>,
        base_ord: Option<&ObjectId>,
    ) -> Result<ObjectId, CliError> {
        let mut budget = TreeBudget::default();
        let initial_depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        let root_attr_changed = self.changed_attr_dirs.contains(prefix);
        let root = self.enter_directory(
            &mut budget,
            None,
            id,
            prefix.to_vec(),
            initial_depth,
            base_git,
            base_ord,
            root_attr_changed,
        )?;
        let mut stack = vec![root];
        loop {
            let mut next_child = None;
            {
                let Some(frame) = stack.last_mut() else {
                    return Err(CliError::GitData("empty staged Git tree rescue stack"));
                };
                while let Some(entry) = frame.entries.get(frame.entry_index) {
                    frame.entry_index = frame.entry_index.saturating_add(1);
                    let path = join_path(&frame.prefix, &entry.name);
                    let valid_name = check_entry_name(&entry.name).is_ok()
                        && !is_hfs_repository_alias(&entry.name);
                    let supported_mode = matches!(
                        entry.mode,
                        0o040000 | 0o100644 | 0o100664 | 0o100755 | 0o120000 | 0o160000
                    );
                    if !valid_name || !supported_mode {
                        self.warnings.push(format!(
                            "skipped staged Git path '{}' that ord cannot represent during index rescue",
                            escape(&path)
                        ));
                        continue;
                    }
                    let base_entry = frame.base_git_entries.get(&entry.name);
                    let base_ord_entry = frame.base_ord_tree.get(&entry.name);
                    if base_entry.is_some_and(|(mode, id)| *mode == entry.mode && *id == entry.id)
                        && let Some(base_ord_entry) = base_ord_entry
                    {
                        let can_reuse = if entry.mode == 0o040000 {
                            base_ord_entry.kind == EntryKind::Directory
                                && !frame.ancestor_attr_changed
                                && !self.attrs.has_delegated_rules_in_subtree(&path)
                        } else if matches!(entry.mode, 0o100644 | 0o100664 | 0o100755) {
                            let expected_kind = if entry.mode == 0o100755 {
                                EntryKind::Executable
                            } else {
                                EntryKind::File
                            };
                            if base_ord_entry.kind != expected_kind {
                                false
                            } else if !frame.ancestor_attr_changed
                                && !self.attrs.has_delegated_rules_for_dir(&frame.prefix)
                            {
                                true
                            } else {
                                let path_attrs = self.attrs.for_path(&path)?;
                                if convert::asks_git(&path_attrs) {
                                    false
                                } else if let Some(parent_attrs) = self.parent_attrs {
                                    parent_attrs.for_path(&path)? == path_attrs
                                } else {
                                    false
                                }
                            }
                        } else if entry.mode == 0o120000 {
                            base_ord_entry.kind == EntryKind::Symlink
                        } else if entry.mode == 0o160000 {
                            base_ord_entry.kind == EntryKind::Submodule
                        } else {
                            false
                        };
                        if can_reuse {
                            frame.converted.push(base_ord_entry.clone());
                            continue;
                        }
                    }
                    if entry.mode == 0o040000 {
                        let child_base_git = base_entry
                            .filter(|(mode, _)| *mode == 0o040000)
                            .map(|(_, id)| id.clone());
                        let child_base_ord = base_ord_entry
                            .filter(|ord_entry| ord_entry.kind == EntryKind::Directory)
                            .map(|ord_entry| ord_entry.target.clone());
                        let child_attr_changed =
                            frame.ancestor_attr_changed || self.changed_attr_dirs.contains(&path);
                        next_child = Some((
                            entry.name.clone(),
                            entry.id.clone(),
                            path,
                            frame.depth.saturating_add(1),
                            child_base_git,
                            child_base_ord,
                            child_attr_changed,
                        ));
                        break;
                    }
                    let converted_entry = match entry.mode {
                        0o160000 => {
                            let link = GitLink {
                                id: entry.id.clone(),
                            };
                            let target = store_in(self.store, &link)?;
                            TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Submodule,
                                target,
                            }
                        }
                        0o120000 => {
                            let blob = self.object(&entry.id, GitObjectType::Blob)?;
                            TreeEntry {
                                name: entry.name.clone(),
                                kind: EntryKind::Symlink,
                                target: store_blob(self.store, &blob)?,
                            }
                        }
                        0o100644 | 0o100664 | 0o100755 => {
                            let attrs = self.attrs.for_path(&path)?;
                            let bytes = if convert::asks_git(&attrs) {
                                convert::smudge_with_attributes(
                                    self.git,
                                    &mut self.scratch,
                                    self.attrs,
                                    &path,
                                    &entry.id,
                                )?
                            } else {
                                let blob = self.object(&entry.id, GitObjectType::Blob)?;
                                match convert::smudge(&attrs, self.cfg, &blob)? {
                                    Smudged::Bytes(bytes) => bytes,
                                    Smudged::AskGit => convert::smudge_with_attributes(
                                        self.git,
                                        &mut self.scratch,
                                        self.attrs,
                                        &path,
                                        &entry.id,
                                    )?,
                                }
                            };
                            let kind = if entry.mode == 0o100755 {
                                EntryKind::Executable
                            } else {
                                EntryKind::File
                            };
                            TreeEntry {
                                name: entry.name.clone(),
                                kind,
                                target: store_file(
                                    self.store,
                                    self.repo.config().hash,
                                    &bytes,
                                    &ChunkerParams::default(),
                                )?,
                            }
                        }
                        _ => unreachable!("mode checked above"),
                    };
                    frame.converted.push(converted_entry);
                }
            }
            if let Some((
                name,
                child_id,
                child_path,
                child_depth,
                child_base_git,
                child_base_ord,
                child_attr_changed,
            )) = next_child
            {
                let child = self.enter_directory(
                    &mut budget,
                    Some(name),
                    &child_id,
                    child_path,
                    child_depth,
                    child_base_git.as_ref(),
                    child_base_ord.as_ref(),
                    child_attr_changed,
                )?;
                stack.push(child);
                continue;
            }
            let Some(mut frame) = stack.pop() else {
                return Err(CliError::GitData("empty staged Git tree rescue stack"));
            };
            frame.converted.sort_by(|a, b| a.name.cmp(&b.name));
            let tree = Tree::new(frame.converted)?;
            let target = store_in(self.store, &tree)?;
            if let Some(parent) = stack.last_mut() {
                let name = frame
                    .parent_name
                    .ok_or(CliError::GitData("missing rescued directory name"))?;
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

fn rescue_parent(store: &dyn ObjectStore, idx: &OpIndex) -> Result<ObjectId, CliError> {
    let op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type != op_type::RESCUE)
        .ok_or(KernelError::InvalidParams(
            "Git index rescue needs an earlier operation",
        ))?;
    let view = op.input_view.as_ref().unwrap_or(&op.output_view);
    Ok(View::decode(&store.get(view)?)
        .map_err(KernelError::from)?
        .working_copy)
}

pub(super) fn record_rescue_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    revision: &ObjectId,
) -> Result<(), CliError> {
    if idx.creator(revision).is_some() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer.resolve()?,
        op_type::RESCUE,
        &view,
        std::slice::from_ref(revision),
        None,
    )?;
    fault::hit(fault::Point::RescueRecorded)
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn ensure_rescue(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    git: &Git,
    cfg: &GitConfig,
    staged_tree: &GitId,
    base: Option<(&GitId, &ObjectId)>,
    marker: &mut Marker,
) -> Result<(), CliError> {
    ensure_rescue_dyn(
        repo,
        idx,
        &DynSignerRef(signer),
        git,
        cfg,
        staged_tree,
        base,
        marker,
    )
}

#[allow(clippy::too_many_arguments)]
fn ensure_rescue_dyn(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &dyn SignerProvider,
    git: &Git,
    cfg: &GitConfig,
    staged_tree: &GitId,
    base: Option<(&GitId, &ObjectId)>,
    marker: &mut Marker,
) -> Result<(), CliError> {
    if let Some(rescue) = marker.rescue.clone() {
        if rescue.staged_tree.as_ref() == Some(staged_tree) {
            return record_rescue_operation(repo, idx, signer, &rescue.revision);
        }
        // The index changed after this rescue was taken: keep the earlier
        // rescue reachable, then rescue what is staged now.
        record_rescue_operation(repo, idx, signer, &rescue.revision)?;
    }

    let mut reader = CatFile::start_without_replacements(git)?;
    let (warnings, revision) = repo.with_store_batch(|batch| {
        let mut probe_cache = ProbeCache::new();
        let mut tree_cache = ParsedGitTreeCache::default();
        let mut attrs_loader = AttributesLoader::new(repo, cfg);
        let base_git = base.map(|(git_tree, _)| git_tree);
        let base_ord = base.map(|(_, ord_tree)| ord_tree);
        let probe = probe_attributes_for_rescue(
            repo,
            batch,
            &mut reader,
            cfg.object_format,
            staged_tree,
            base_git,
            base_ord,
            &mut probe_cache,
            &mut tree_cache,
            true,
        )?;
        let empty_tree = store_in(batch, &Tree::default())?;
        let attrs_tree = probe.tree.unwrap_or_else(|| empty_tree.clone());
        let mut attrs = attrs_loader.load_in(batch, &attrs_tree)?;
        let parent_attrs =
            if probe.pruned || !probe.changed_attr_dirs.is_empty() || attrs.has_delegated_rules() {
                base_ord
                    .map(|tree| attrs_loader.load_in(batch, tree))
                    .transpose()?
            } else {
                None
            };
        let pruned_has_delegated = probe.pruned_dirs.iter().any(|dir| {
            attrs.has_delegated_rules_in_subtree(dir)
                || parent_attrs
                    .as_deref()
                    .is_some_and(|parent| parent.has_delegated_rules_in_subtree(dir))
        });
        if pruned_has_delegated {
            let scoped_probe = probe_attributes_for_rescue_with_filter(
                repo,
                batch,
                &mut reader,
                cfg.object_format,
                staged_tree,
                base_git,
                base_ord,
                &mut probe_cache,
                &mut tree_cache,
                false,
                &|dir| {
                    attrs.has_delegated_rules_in_subtree(dir)
                        || parent_attrs
                            .as_deref()
                            .is_some_and(|parent| parent.has_delegated_rules_in_subtree(dir))
                },
            )?;
            let scoped_attrs_tree = scoped_probe.tree.unwrap_or(empty_tree);
            attrs = attrs_loader.load_in(batch, &scoped_attrs_tree)?;
        }
        let (tree, warnings) = {
            let mut importer = RescueTreeImporter {
                repo,
                store: batch,
                git,
                cfg,
                attrs: &attrs,
                parent_attrs: parent_attrs.as_deref(),
                changed_attr_dirs: &probe.changed_attr_dirs,
                reader: &mut reader,
                tree_cache: &mut tree_cache,
                scratch: AttributeScratch::new(repo, cfg),
                warnings: Vec::new(),
            };
            let tree = importer.tree(staged_tree, b"", base_git, base_ord)?;
            (tree, importer.warnings)
        };
        let parent = rescue_parent(batch, idx)?;
        let change = Change {
            id: ChangeId::random()?,
            parents: vec![parent],
            predecessors: vec![],
            tree,
            description: RESCUE_DESCRIPTION.to_vec(),
            time: SystemClock.now(),
        };
        let revision = store_in(batch, &change)?;
        Ok((warnings, revision))
    })?;
    for warning in &warnings {
        print_warning(warning);
    }
    marker.rescue = Some(MarkerRescue {
        revision: revision.clone(),
        staged_tree: Some(staged_tree.clone()),
    });
    write_marker(repo, marker)?;
    record_rescue_operation(repo, idx, signer, &revision)
}
