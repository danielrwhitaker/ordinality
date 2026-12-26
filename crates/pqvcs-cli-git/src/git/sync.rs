//! Git export transactions and recovery of interrupted exports.
//!
//! `export.rs` plans the Git commits and ref targets; this module owns the crash marker, the
//! compare-and-swap ref transaction, `HEAD`, the index and the git export Operation (design.md
//! export steps 3 to 6). The marker makes every crash window resumable: Git objects and commit
//! records exist before it is written, the Operation is appended only after the state is read back,
//! and the marker is removed only when the export and index update are done.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::PathBuf;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    parse_commit_body, GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::binary::Git;
use super::config::GitConfig;
use super::drift::{branch_for_ref, tag_for_ref};
use super::export::ExportReport;
use super::index::{self, CaptureOutcome, MarkOutcome, PendingReset, ResetOutcome, ResetTarget};
use super::mapping::Mapping;
use super::objects::{loose_object_exists, CatFile, CatFileCheck};
use super::refs::{self, GitState, HeadUpdate, RefUpdate};
use super::{GitUnavailablePolicy, MAX_EXPORT_MARKER_BYTES};
use crate::bridge_context::{BridgeContext, DesiredHead};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::{record, record_batch_coalesced, OpIndex, PendingOp};
use pqvcs_cli_core::repo::{flush_dir, Repo};
use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_core::wc::state::{PathState, WcState};
use pqvcs_cli_core::wc::RESCUE_DESCRIPTION;
use pqvcs_cli_core::CliError;

/// The marker's file name in `.ord/git` (Requirement 13.2).
pub const MARKER: &str = "export-pending";

#[doc(hidden)]
pub mod retry;
use retry::wait_for_index_retry;
#[cfg(debug_assertions)]
pub use retry::INDEX_RETRY_DELAY_ENV;

/// The test-only fault-injection hook, in the same style as checkout's.
/// Built only for unit tests and with the `fault-injection` feature, which is
/// off by default.
#[cfg(any(debug_assertions, feature = "fault-injection"))]
pub mod fault;

/// Normal builds: the points exist and do nothing.
#[cfg(not(any(debug_assertions, feature = "fault-injection")))]
pub(crate) mod fault;

#[doc(hidden)]
pub use state::{PendingIndex, PendingStage};

/// A Rescue_Revision the marker names, with the staged Git tree it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct MarkerRescue {
    #[doc(hidden)]
    pub revision: ObjectId,
    /// Missing only in a marker written before `rescue-tree` was recorded.
    #[doc(hidden)]
    pub staged_tree: Option<GitId>,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct Marker {
    #[doc(hidden)]
    pub sync: ObjectId,
    #[doc(hidden)]
    pub from: Option<ObjectId>,
    /// `HEAD` as the export read it before its transaction. Missing only in
    /// a marker written before the observed values were recorded.
    #[doc(hidden)]
    pub before_head: Option<HeadState>,
    /// The commit `before_head` resolved to before the export transaction
    /// (`Some(None)` when unborn). Missing only in legacy markers.
    #[doc(hidden)]
    pub before_head_commit: Option<Option<GitId>>,
    /// Each managed ref observed before the export's transaction, plus every
    /// transaction ref absent then as `None`. The map itself is missing only
    /// in a marker written before the observed values were recorded.
    #[doc(hidden)]
    pub before_refs: Option<BTreeMap<Vec<u8>, Option<GitId>>>,
    #[doc(hidden)]
    pub index: Option<PendingIndex>,
    #[doc(hidden)]
    pub rescue: Option<MarkerRescue>,
    /// The Git_Sync_Record of the recorded export Operation: refs and `HEAD`
    /// are done and only index work remains.
    #[doc(hidden)]
    pub exported: Option<ObjectId>,
    /// The next Operation_Log position when the marker was written. The
    /// export Operation for this marker cannot appear before it.
    #[doc(hidden)]
    pub operation_cursor: Option<usize>,
}

#[doc(hidden)]
pub fn marker_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join(MARKER)
}

#[doc(hidden)]
pub fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> Result<T, CliError> {
    Ok(T::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn store_in<T: Canonical>(store: &dyn ObjectStore, object: &T) -> Result<ObjectId, CliError> {
    Ok(store.put(&object.encode()?)?)
}

#[doc(hidden)]
pub fn store<T: Canonical>(repo: &Repo, object: &T) -> Result<ObjectId, CliError> {
    store_in(repo.store(), object)
}

mod staged_save;
use staged_save::export_once;
#[cfg(target_os = "linux")]
pub(crate) use staged_save::same_filesystem;
pub use staged_save::{try_stage_save_export, StagedSaveExport, StagedSaveExportOutcome};

#[doc(hidden)]
pub fn write_marker(repo: &Repo, marker: &Marker) -> Result<(), CliError> {
    write_marker_with_durability(repo, marker, WriteDurability::FULL)
}

fn write_marker_with_durability(
    repo: &Repo,
    marker: &Marker,
    durability: WriteDurability,
) -> Result<(), CliError> {
    let path = marker_path(repo);
    let mut text = format!("sync = {}\n", marker.sync.render());
    text.push_str(&match &marker.from {
        Some(from) => format!("from = {}\n", from.render()),
        None => "from = none\n".to_owned(),
    });
    if let Some(before_head) = &marker.before_head {
        text.push_str(&format!("before-head = {}\n", render_head(before_head)));
    }
    if let Some(before_head_commit) = &marker.before_head_commit {
        let value = before_head_commit
            .as_ref()
            .map_or_else(|| "none".to_owned(), |id| hex::encode(id.bytes()));
        text.push_str(&format!("before-head-commit = {value}\n"));
    }
    if let Some(before_refs) = &marker.before_refs {
        for (name, value) in before_refs {
            let value = value
                .as_ref()
                .map_or_else(|| "none".to_owned(), |id| hex::encode(id.bytes()));
            text.push_str(&format!("before-ref = {} {value}\n", hex::encode(name)));
        }
    }
    if let Some(rescue) = &marker.rescue {
        text.push_str(&format!("rescue = {}\n", rescue.revision.render()));
        if let Some(staged_tree) = &rescue.staged_tree {
            text.push_str(&format!(
                "rescue-tree = {}\n",
                hex::encode(staged_tree.bytes())
            ));
        }
    }
    if let Some(exported) = &marker.exported {
        text.push_str(&format!("exported = {}\n", exported.render()));
    }
    if let Some(operation_cursor) = marker.operation_cursor {
        text.push_str(&format!("operation-cursor = {operation_cursor}\n"));
    }
    if let Some(index) = &marker.index {
        text.push_str("index = pending\n");
        text.push_str(&format!("index-stage = {}\n", index.stage.name()));
        match &index.target {
            Some(ResetTarget::Commit(head)) => {
                text.push_str(&format!("index-head = {}\n", hex::encode(head.bytes())));
            }
            Some(ResetTarget::Empty) => text.push_str("index-head = empty\n"),
            None => {}
        }
        if let Some(staged) = &index.staged {
            text.push_str(&format!("index-staged = {}\n", hex::encode(staged.bytes())));
        }
        for path in &index.sparse {
            text.push_str(&format!("index-sparse = {}\n", hex::encode(path)));
        }
    }

    atomic_write_with_retry(&path, text.as_bytes(), durability)
}

fn remove_marker(repo: &Repo) -> Result<(), CliError> {
    remove_marker_coalesced(repo, false)
}

fn remove_marker_coalesced(repo: &Repo, defer_dir_sync: bool) -> Result<(), CliError> {
    let path = marker_path(repo);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    }
    if defer_dir_sync {
        return Ok(());
    }
    path.parent().map_or(Ok(()), flush_dir)
}

fn parse_object_id(value: &str) -> Result<ObjectId, CliError> {
    ObjectId::parse(value).map_err(|_| CliError::GitData("malformed export marker object ID"))
}

fn parse_git_id(format: pqvcs_kernel::git::ObjectFormat, value: &str) -> Result<GitId, CliError> {
    let bytes =
        hex::decode(value).map_err(|_| CliError::GitData("malformed export marker Git ID"))?;
    GitId::new(format, &bytes).map_err(|_| CliError::GitData("export marker Git ID length"))
}

fn parse_ref_name(value: &str) -> Result<Vec<u8>, CliError> {
    match hex::decode(value) {
        Ok(name) if !name.is_empty() => Ok(name),
        _ => Err(CliError::GitData("malformed export marker ref name")),
    }
}

fn parse_head(format: pqvcs_kernel::git::ObjectFormat, value: &str) -> Result<HeadState, CliError> {
    let malformed = CliError::GitData("malformed export marker HEAD");
    let Some((kind, value)) = value.split_once(' ') else {
        return Err(malformed);
    };
    match kind {
        "attached" => Ok(HeadState::Attached(parse_ref_name(value)?)),
        "unborn" => Ok(HeadState::Unborn(parse_ref_name(value)?)),
        "detached" => Ok(HeadState::Detached(parse_git_id(format, value)?)),
        _ => Err(malformed),
    }
}

#[doc(hidden)]
pub fn parse_marker(
    repo: &Repo,
    format: pqvcs_kernel::git::ObjectFormat,
) -> Result<Marker, CliError> {
    let path = marker_path(repo);
    let bytes = match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::io(
                path.as_path(),
                io::Error::from(io::ErrorKind::NotFound),
            ));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData(
                ".ord/git/export-pending is not a regular file",
            ));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData(
                ".ord/git/export-pending exceeds size limit",
            ));
        }
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    let text =
        std::str::from_utf8(&bytes).map_err(|_| CliError::GitData("export marker is not UTF-8"))?;
    let mut sync = None;
    let mut from = None;
    let mut before_head = None;
    let mut before_head_commit = None;
    let mut before_refs = BTreeMap::new();
    let mut before_refs_seen = false;
    let mut rescue = None;
    let mut rescue_tree = None;
    let mut exported = None;
    let mut operation_cursor = None;
    let mut index = false;
    let mut stage = None;
    let mut head = None;
    let mut staged = None;
    let mut sparse = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            return Err(CliError::GitData("malformed export marker line"));
        };
        match key {
            "sync" if sync.is_none() => sync = Some(parse_object_id(value)?),
            "from" if from.is_none() => {
                from = Some(if value == "none" {
                    None
                } else {
                    Some(parse_object_id(value)?)
                });
            }
            "before-head" if before_head.is_none() => {
                before_head = Some(parse_head(format, value)?)
            }
            "before-head-commit" if before_head_commit.is_none() => {
                before_head_commit = Some(if value == "none" {
                    None
                } else {
                    Some(parse_git_id(format, value)?)
                });
            }
            "before-ref" => {
                before_refs_seen = true;
                let (name, id) = value
                    .split_once(' ')
                    .ok_or(CliError::GitData("malformed export marker ref"))?;
                let id = if id == "none" {
                    None
                } else {
                    Some(parse_git_id(format, id)?)
                };
                if before_refs.insert(parse_ref_name(name)?, id).is_some() {
                    return Err(CliError::GitData("repeated export marker ref"));
                }
            }
            "rescue" if rescue.is_none() => rescue = Some(parse_object_id(value)?),
            "rescue-tree" if rescue_tree.is_none() => {
                rescue_tree = Some(parse_git_id(format, value)?);
            }
            "exported" if exported.is_none() => exported = Some(parse_object_id(value)?),
            "operation-cursor" if operation_cursor.is_none() => {
                operation_cursor =
                    Some(value.parse::<usize>().map_err(|_| {
                        CliError::GitData("malformed export marker operation cursor")
                    })?);
            }
            "index" if !index && value == "pending" => index = true,
            "index-stage" if stage.is_none() => {
                stage = Some(
                    PendingStage::parse(value)
                        .ok_or(CliError::GitData("unknown export marker index stage"))?,
                );
            }
            "index-head" if head.is_none() => {
                head = Some(if value == "empty" {
                    ResetTarget::Empty
                } else {
                    ResetTarget::Commit(parse_git_id(format, value)?)
                });
            }
            "index-staged" if staged.is_none() => staged = Some(parse_git_id(format, value)?),
            "index-sparse" => {
                sparse.push(
                    hex::decode(value)
                        .map_err(|_| CliError::GitData("malformed export marker sparse path"))?,
                );
            }
            _ => return Err(CliError::GitData("unknown or repeated export marker key")),
        }
    }
    let err = CliError::GitData;
    let sync = sync.ok_or(err("export marker has no sync record"))?;
    let from = from.ok_or(err("export marker has no from record"))?;
    if before_head.is_none() && before_refs_seen {
        return Err(err("export marker has before-ref without before-head"));
    }
    if rescue.is_none() && rescue_tree.is_some() {
        return Err(err("export marker has rescue-tree without rescue"));
    }
    let before_refs = before_head.as_ref().map(|_| before_refs);
    let rescue = rescue.map(|revision| MarkerRescue {
        revision,
        staged_tree: rescue_tree,
    });
    let index = if index {
        let stage = stage.ok_or(err("pending index has no stage"))?;
        if matches!(stage, PendingStage::Capture | PendingStage::Reset) && head.is_none() {
            return Err(err("pending index reset has no head"));
        }
        Some(PendingIndex {
            stage,
            target: head,
            sparse,
            staged,
        })
    } else {
        if stage.is_some() || head.is_some() || staged.is_some() || !sparse.is_empty() {
            return Err(err("export marker has index state without pending"));
        }
        None
    };
    Ok(Marker {
        sync,
        from,
        before_head,
        before_head_commit,
        before_refs,
        index,
        rescue,
        exported,
        operation_cursor,
    })
}

#[doc(hidden)]
pub fn marker_exists(repo: &Repo) -> bool {
    marker_path(repo).is_file()
}

fn print_warning(message: &str) {
    pqvcs_cli_core::helpers::write_warning(message);
}

fn print_git_unavailable(reason: &str) {
    print_warning(&format!(
        "Git bridge is off for this command ({reason}); install or repair Git 2.34 or newer, then run 'ord git sync'"
    ));
}

fn print_git_ownership_refused(message: &str) {
    let detail = escape(message.trim().as_bytes());
    print_warning(&format!(
        "Git bridge is off for this command: Git refused the repository ({detail}); review safe.directory, then run 'ord git sync'"
    ));
}

/// Whether the Bridge's remembered skip-worktree marks differ from `WcState`,
/// reusing cached `WcState` and `bridge_marked` sets when already loaded.
pub fn marks_need_update_with_cache(
    repo: &Repo,
    wc_state: Option<&WcState>,
    bridge_marked: Option<&BTreeSet<Vec<u8>>>,
) -> Result<bool, CliError> {
    Ok(mark_plan_with_cache(repo, wc_state, bridge_marked)?.changed)
}

#[doc(hidden)]
pub fn filter_updates(
    planned: Vec<RefUpdate>,
    operation: Option<&'static str>,
    attached: Option<&[u8]>,
) -> (Vec<RefUpdate>, bool) {
    let mut updates = Vec::new();
    let mut deferred = false;
    for update in planned {
        let skip_for_operation = operation.is_some()
            && (update.name.starts_with(b"refs/heads/")
                || attached.is_some_and(|name| name == update.name.as_slice()));
        if skip_for_operation {
            deferred = true;
            print_warning(&format!(
                "left {} unchanged while a Git {} is in progress; finish or abort it in Git, then run 'ord git sync'",
                escape(&update.name),
                operation.unwrap_or("operation")
            ));
            continue;
        }
        updates.push(update);
    }
    (updates, deferred)
}

fn ref_path_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

fn ref_update_collides(del: &[u8], cre: &[u8], ignorecase: bool) -> bool {
    if !ignorecase {
        return ref_path_collides(del, cre);
    }
    let del_folded = fold_key(del);
    let cre_folded = fold_key(cre);
    del_folded == cre_folded || ref_path_collides(&del_folded, &cre_folded)
}

#[doc(hidden)]
pub fn split_df_swap_deletions(
    cfg: &GitConfig,
    updates: &[RefUpdate],
) -> Option<(Vec<RefUpdate>, Vec<RefUpdate>)> {
    let ignorecase = refs::files_ignorecase(cfg);
    let is_blocking_delete = |u: &RefUpdate| {
        u.new.is_none()
            && updates.iter().any(|cre| {
                cre.new.is_some()
                    && cre.old.is_none()
                    && ref_update_collides(&u.name, &cre.name, ignorecase)
            })
    };
    if !updates.iter().any(is_blocking_delete) {
        return None;
    }
    let mut deletes = Vec::new();
    let mut rest = Vec::new();
    for update in updates {
        let cloned = RefUpdate {
            name: update.name.clone(),
            old: update.old.clone(),
            new: update.new.clone(),
        };
        if is_blocking_delete(update) {
            deletes.push(cloned);
        } else {
            rest.push(cloned);
        }
    }
    Some((deletes, rest))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplyRefsOutcome {
    Atomic,
    Split,
}

fn apply_refs_and_head(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<HeadUpdate>,
) -> Result<ApplyRefsOutcome, ApplyRefsError> {
    apply_refs_and_head_with_barrier(cfg, git, updates, head, false)
}

fn apply_refs_and_head_with_barrier(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<HeadUpdate>,
    defer_barrier: bool,
) -> Result<ApplyRefsOutcome, ApplyRefsError> {
    fault::hit(fault::Point::BeforeRefsTransaction).map_err(ApplyRefsError::Cli)?;
    let split = split_df_swap_deletions(cfg, updates);
    let updates = if let Some((deletes, rest)) = &split {
        refs::transaction(cfg, git, deletes, None, "export").map_err(ApplyRefsError::Refs)?;
        rest.as_slice()
    } else {
        updates
    };
    if !fault::split_refs_and_head()
        && !updates.is_empty()
        && head.is_some()
        && refs::can_unify_transaction(git, updates, head.as_ref())
    {
        let unified = refs::transaction_reporting_atomic_with_barrier(
            cfg,
            git,
            updates,
            head.as_ref(),
            "export",
            defer_barrier,
        )
        .map_err(ApplyRefsError::Refs)?;
        return Ok(if split.is_none() && unified {
            ApplyRefsOutcome::Atomic
        } else {
            ApplyRefsOutcome::Split
        });
    }
    let refs_atomic = refs::transaction_reporting_atomic_with_barrier(
        cfg,
        git,
        updates,
        None,
        "export",
        defer_barrier,
    )
    .map_err(ApplyRefsError::Refs)?;
    fault::hit(fault::Point::RefsWritten).map_err(ApplyRefsError::Cli)?;
    let head_requested = head.is_some();
    let head_atomic = if let Some(head) = head {
        let atomic = refs::transaction_reporting_atomic_with_barrier(
            cfg,
            git,
            &[],
            Some(&head),
            "export",
            defer_barrier,
        )
        .map_err(ApplyRefsError::Head)?;
        fault::hit(fault::Point::HeadWritten).map_err(ApplyRefsError::Cli)?;
        atomic
    } else {
        true
    };
    let single_step = !fault::split_refs_and_head()
        && split.is_none()
        && refs_atomic
        && head_atomic
        && (updates.is_empty() || !head_requested);
    Ok(if single_step {
        ApplyRefsOutcome::Atomic
    } else {
        ApplyRefsOutcome::Split
    })
}

enum AttemptError {
    MovedInRefs { deletions: BTreeSet<Vec<u8>> },
    Cli(CliError),
}

impl From<CliError> for AttemptError {
    fn from(error: CliError) -> Self {
        Self::Cli(error)
    }
}

impl From<KernelError> for AttemptError {
    fn from(error: KernelError) -> Self {
        Self::Cli(error.into())
    }
}

fn commit_tree_with(
    git: &Git,
    cfg: &GitConfig,
    reader: &mut Option<CatFile>,
    id: &GitId,
) -> Result<Option<GitId>, CliError> {
    let reader = match reader {
        Some(reader) => reader,
        slot => slot.insert(CatFile::start_with_config(git, cfg)?),
    };
    let body = match reader.read(id)? {
        Some((GitObjectType::Commit, body)) => body,
        Some(_) => return Err(CliError::GitData("Git ref does not name a commit")),
        None => return Ok(None),
    };
    let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
    Ok(Some(parsed.tree))
}

#[allow(clippy::too_many_arguments)]
fn resolve_commit_tree(
    repo: &Repo,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    reader: &mut Option<CatFile>,
    allow_recorded: bool,
    commit: &GitId,
) -> Result<Option<GitId>, CliError> {
    if allow_recorded
        && let Some(tree) = recorded_target_tree(
            repo,
            mapping,
            cfg,
            planned,
            &ResetTarget::Commit(commit.clone()),
        )?
    {
        return Ok(Some(tree));
    }
    commit_tree_with(git, cfg, reader, commit)
}

#[allow(clippy::too_many_arguments)]
fn resolve_target_tree(
    repo: &Repo,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    reader: &mut Option<CatFile>,
    allow_recorded: bool,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    match target {
        ResetTarget::Commit(commit) => resolve_commit_tree(
            repo,
            mapping,
            git,
            cfg,
            planned,
            reader,
            allow_recorded,
            commit,
        ),
        ResetTarget::Empty => Ok(Some(index::empty_tree(cfg.object_format))),
    }
}

fn current_view(repo: &Repo, idx: &OpIndex) -> Result<View, CliError> {
    let view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "Git export needs a current view",
    ))?;
    load(repo, view_id)
}

/// The tree of an index reset target already known through the operation
/// log's Git commit records, without asking Git to read the commit object.
/// Reused commits are in `mapping`; commits written by this export are only
/// in `planned` until the export Operation is appended.
fn recorded_target_tree(
    repo: &Repo,
    mapping: &Mapping,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    target: &ResetTarget,
) -> Result<Option<GitId>, CliError> {
    let ResetTarget::Commit(commit) = target else {
        return Ok(Some(index::empty_tree(cfg.object_format)));
    };
    let mut record_ids = Vec::new();
    if let Some(record_id) = mapping.commit_record(commit) {
        record_ids.push(record_id.clone());
    }
    for record_id in &planned.commits {
        if !record_ids.contains(record_id) {
            record_ids.push(record_id.clone());
        }
    }
    for record_id in record_ids {
        let record: GitCommitRecord = load(repo, &record_id)?;
        if record.id == *commit {
            let parsed =
                parse_commit_body(commit.format(), &record.body).map_err(KernelError::from)?;
            return Ok(Some(parsed.tree));
        }
    }
    Ok(None)
}

/// Resolves a reusable `(git_tree, ord_tree)` base pair for staged index rescue
/// from a recorded [`Origin::Exported`] commit without foreign entries.
///
/// Returns `None` when replacement refs may apply (because rescue reads without
/// replacements), when the commit is unmapped, when it has `foreign_entries`,
/// or when it was `Origin::Observed` (whose Ordinality tree may contain HFS
/// repository aliases that rescue must skip with warnings).
#[doc(hidden)]
pub fn recorded_rescue_base(
    repo: &Repo,
    mapping: &Mapping,
    planned: &GitSyncRecord,
    allow_recorded: bool,
    commit: &GitId,
) -> Result<Option<(GitId, ObjectId)>, CliError> {
    if !allow_recorded {
        return Ok(None);
    }
    let mut record_ids = Vec::new();
    if let Some(record_id) = mapping.commit_record(commit) {
        record_ids.push(record_id.clone());
    }
    for record_id in &planned.commits {
        if !record_ids.contains(record_id) {
            record_ids.push(record_id.clone());
        }
    }
    for record_id in record_ids {
        let record: GitCommitRecord = load(repo, &record_id)?;
        if record.id == *commit {
            if record.origin != Origin::Exported || !record.foreign_entries().is_empty() {
                return Ok(None);
            }
            let parsed =
                parse_commit_body(commit.format(), &record.body).map_err(KernelError::from)?;
            let change: Change = load(repo, &record.revision)?;
            return Ok(Some((parsed.tree, change.tree)));
        }
    }
    Ok(None)
}

fn working_copy_matches_first_parent(repo: &Repo, idx: &OpIndex) -> Result<bool, CliError> {
    let view = current_view(repo, idx)?;
    let working: Change = load(repo, repo.workspace_working_copy(&view)?)?;
    working.parents.first().map_or(Ok(false), |parent_id| {
        Ok(load::<Change>(repo, parent_id)?.tree == working.tree)
    })
}

#[doc(hidden)]
pub mod rescue;
use rescue::ensure_rescue;

struct MarkPlan {
    mark: Vec<Vec<u8>>,
    unmark: Vec<Vec<u8>>,
    changed: bool,
}

fn mark_plan(repo: &Repo) -> Result<MarkPlan, CliError> {
    mark_plan_with_cache(repo, None, None)
}

fn mark_plan_with_cache(
    repo: &Repo,
    cached_state: Option<&WcState>,
    cached_marked: Option<&BTreeSet<Vec<u8>>>,
) -> Result<MarkPlan, CliError> {
    let loaded_state;
    let state = match cached_state {
        Some(state) => state,
        None => {
            loaded_state = WcState::load(repo)?;
            &loaded_state
        }
    };
    let wanted: BTreeSet<Vec<u8>> = state
        .records
        .iter()
        .filter(|(_, record)| {
            matches!(
                record.state,
                PathState::Unmaterialized { .. } | PathState::Pending { .. }
            )
        })
        .map(|(path, _)| path.clone())
        .collect();
    let loaded_marked;
    let marked = match cached_marked {
        Some(marked) => marked,
        None => {
            loaded_marked = index::bridge_marked(repo)?;
            &loaded_marked
        }
    };
    let unmark: Vec<Vec<u8>> = marked.difference(&wanted).cloned().collect();
    let mark: Vec<Vec<u8>> = wanted.iter().cloned().collect();
    let changed = *marked != wanted;
    Ok(MarkPlan {
        mark,
        unmark,
        changed,
    })
}

fn note_index_pending(
    repo: &Repo,
    marker: &mut Marker,
    stage: PendingStage,
    target: Option<ResetTarget>,
    sparse: Vec<Vec<u8>>,
    staged: Option<GitId>,
) -> Result<(), CliError> {
    marker.index = Some(PendingIndex {
        stage,
        target,
        sparse,
        staged,
    });
    write_marker(repo, marker)?;
    pqvcs_cli_core::stderr::write_line(
        "ord: Git index update is pending because .git/index.lock is held; it will retry at the start of the next command",
    );
    Ok(())
}

#[doc(hidden)]
pub fn head_matches_plan(
    git: &Git,
    cfg: &GitConfig,
    planned_head: &HeadState,
    new_commit: Option<&GitId>,
) -> Result<bool, CliError> {
    let (current_head, current_commit) = refs::read_head_and_commit(git.git_dir(), cfg, git)?;
    Ok(current_commit.as_ref() == new_commit
        && (new_commit.is_some() || current_head == *planned_head))
}

#[allow(clippy::too_many_arguments)]
fn perform_index_update(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    git: &Git,
    cfg: &GitConfig,
    old_commit: Option<&GitId>,
    mapping: &Mapping,
    planned: &GitSyncRecord,
    marker: &mut Marker,
    cached_marks: Option<&MarkPlan>,
) -> Result<bool, CliError> {
    perform_index_update_with_barrier(
        repo,
        idx,
        signer,
        git,
        cfg,
        old_commit,
        mapping,
        planned,
        marker,
        cached_marks,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn perform_index_update_with_barrier(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    git: &Git,
    cfg: &GitConfig,
    old_commit: Option<&GitId>,
    mapping: &Mapping,
    planned: &GitSyncRecord,
    marker: &mut Marker,
    cached_marks: Option<&MarkPlan>,
    defer_barrier: bool,
    cat_file: Option<CatFile>,
) -> Result<bool, CliError> {
    const MAX_CHANGED_RETRIES: usize = 5;

    let planned_refs = sync_ref_map(planned);
    let new_commit = head_commit(&planned.head, &planned_refs).or_else(|| {
        if matches!(&planned.head, HeadState::Attached(_)) && old_commit.is_some() {
            // Export never writes to an unmanaged symbolic HEAD target; when it
            // stays attached, its commit remains the observed pre-export commit.
            old_commit.cloned()
        } else {
            None
        }
    });
    let stage = marker.index.as_ref().map(|pending| pending.stage);
    let reset_was_pending = matches!(stage, Some(PendingStage::Capture | PendingStage::Reset));
    let head_changed = old_commit != new_commit.as_ref();

    let head_still_matches = || -> Result<bool, CliError> {
        head_matches_plan(git, cfg, &planned.head, new_commit.as_ref())
    };
    let target = new_commit
        .clone()
        .map_or(ResetTarget::Empty, ResetTarget::Commit);
    let mut session = index::IndexSession::new();

    if (head_changed || reset_was_pending)
        && stage != Some(PendingStage::Mark)
        && head_still_matches()?
    {
        let allow_recorded = !index::replacement_refs_may_apply(git, cfg);
        let mut cat_file = cat_file;
        if stage == Some(PendingStage::Reset) {
            let pending = marker
                .index
                .clone()
                .ok_or(CliError::GitData("pending reset is missing its state"))?;
            let mut reset = PendingReset {
                target: pending
                    .target
                    .clone()
                    .ok_or(CliError::GitData("pending reset is missing its head"))?,
                sparse: pending.sparse.clone(),
            };
            let reset_tree = resolve_target_tree(
                repo,
                mapping,
                git,
                cfg,
                planned,
                &mut cat_file,
                allow_recorded,
                &reset.target,
            )?;
            let mut checked = pending.staged.clone().or_else(|| reset_tree.clone());
            let working_tree = if working_copy_matches_first_parent(repo, idx)? {
                reset_tree.clone()
            } else {
                None
            };
            let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
            let mut changed_retries = 0usize;
            let mut first_attempt = true;
            loop {
                if !first_attempt && !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                first_attempt = false;
                let captured = match index::capture_staged_once_in_session(
                    &mut session,
                    git,
                    checked.as_ref(),
                    working_tree.as_ref(),
                )? {
                    CaptureOutcome::Clean(captured) => captured,
                    CaptureOutcome::Rescue(captured)
                        if Some(&captured.staged) == reset_tree.as_ref() =>
                    {
                        captured
                    }
                    CaptureOutcome::Rescue(captured) => {
                        let base = match &reset.target {
                            ResetTarget::Commit(commit) => recorded_rescue_base(
                                repo,
                                mapping,
                                planned,
                                allow_recorded,
                                commit,
                            )?,
                            ResetTarget::Empty => None,
                        };
                        ensure_rescue(
                            repo,
                            idx,
                            signer,
                            git,
                            cfg,
                            &captured.staged,
                            base.as_ref().map(|(g, o)| (g, o)),
                            marker,
                        )?;
                        checked = Some(captured.staged.clone());
                        captured
                    }
                    CaptureOutcome::Pending => match waits.next() {
                        Some(&ms) => {
                            session.invalidate_in_progress();
                            wait_for_index_retry(ms);
                            continue;
                        }
                        None => {
                            note_index_pending(
                                repo,
                                marker,
                                PendingStage::Reset,
                                Some(reset.target),
                                reset.sparse,
                                checked,
                            )?;
                            return Ok(true);
                        }
                    },
                    CaptureOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        return Ok(true);
                    }
                };
                fault::hit(fault::Point::IndexCaptured)?;
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let cache_tree = recorded_target_tree(repo, mapping, cfg, planned, &reset.target)?;
                match index::retry_pending_reset_in_session(
                    &mut session,
                    git,
                    cfg,
                    &reset,
                    &captured.snapshot,
                    cache_tree.as_ref(),
                    &mut cat_file,
                )? {
                    ResetOutcome::Updated => {
                        marker.index = None;
                        break;
                    }
                    ResetOutcome::Changed(next_pending) => {
                        reset = next_pending;
                        if changed_retries < MAX_CHANGED_RETRIES {
                            changed_retries = changed_retries.saturating_add(1);
                            continue;
                        }
                        match waits.next() {
                            Some(&ms) => {
                                session.invalidate_in_progress();
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(reset.target),
                                    reset.sparse,
                                    Some(captured.staged),
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::Pending(next_pending) => {
                        reset = next_pending;
                        match waits.next() {
                            Some(&ms) => {
                                session.invalidate_in_progress();
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(reset.target),
                                    reset.sparse,
                                    Some(captured.staged),
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        return Ok(true);
                    }
                }
            }
        } else {
            let mut checked_tree = match old_commit {
                Some(commit) => resolve_commit_tree(
                    repo,
                    mapping,
                    git,
                    cfg,
                    planned,
                    &mut cat_file,
                    allow_recorded,
                    commit,
                )?,
                None => None,
            };
            let working_tree = if working_copy_matches_first_parent(repo, idx)? {
                resolve_target_tree(
                    repo,
                    mapping,
                    git,
                    cfg,
                    planned,
                    &mut cat_file,
                    allow_recorded,
                    &target,
                )?
            } else {
                None
            };
            let mut resume_reset: Option<PendingReset> = None;
            let mut last_staged: Option<GitId> = None;
            let mut waits = index::INDEX_LOCK_BACKOFF_MS.iter();
            let mut changed_retries = 0usize;
            let mut first_attempt = true;
            loop {
                if !first_attempt && !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                first_attempt = false;
                let captured = match index::capture_staged_once_in_session(
                    &mut session,
                    git,
                    checked_tree.as_ref(),
                    working_tree.as_ref(),
                )? {
                    CaptureOutcome::Clean(captured) => captured,
                    CaptureOutcome::Rescue(captured) => {
                        let base = match old_commit {
                            Some(commit) => recorded_rescue_base(
                                repo,
                                mapping,
                                planned,
                                allow_recorded,
                                commit,
                            )?,
                            None => None,
                        };
                        ensure_rescue(
                            repo,
                            idx,
                            signer,
                            git,
                            cfg,
                            &captured.staged,
                            base.as_ref().map(|(g, o)| (g, o)),
                            marker,
                        )?;
                        checked_tree = Some(captured.staged.clone());
                        captured
                    }
                    CaptureOutcome::Pending => match waits.next() {
                        Some(&ms) => {
                            session.invalidate_in_progress();
                            wait_for_index_retry(ms);
                            continue;
                        }
                        None => {
                            if let Some(pending) = resume_reset {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                            } else {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Capture,
                                    Some(target),
                                    Vec::new(),
                                    None,
                                )?;
                            }
                            return Ok(true);
                        }
                    },
                    CaptureOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        marker.index = Some(PendingIndex {
                            stage: PendingStage::Capture,
                            target: Some(target.clone()),
                            sparse: Vec::new(),
                            staged: marker.index.take().and_then(|pending| pending.staged),
                        });
                        return Ok(true);
                    }
                };
                fault::hit(fault::Point::IndexCaptured)?;
                if !head_still_matches()? {
                    marker.index = None;
                    break;
                }
                let reset_target = resume_reset.as_ref().map_or(&target, |p| &p.target);
                let cache_tree = recorded_target_tree(repo, mapping, cfg, planned, reset_target)?;
                let reset_result = match &resume_reset {
                    Some(pending) => index::retry_pending_reset_in_session(
                        &mut session,
                        git,
                        cfg,
                        pending,
                        &captured.snapshot,
                        cache_tree.as_ref(),
                        &mut cat_file,
                    )?,
                    None => index::reset_to_head_in_session_with_barrier(
                        &mut session,
                        git,
                        cfg,
                        &target,
                        &captured.snapshot,
                        cache_tree.as_ref(),
                        defer_barrier,
                        &mut cat_file,
                    )?,
                };
                match reset_result {
                    ResetOutcome::Updated => {
                        marker.index = None;
                        break;
                    }
                    ResetOutcome::Changed(pending) => {
                        last_staged = Some(captured.staged);
                        if changed_retries < MAX_CHANGED_RETRIES {
                            changed_retries = changed_retries.saturating_add(1);
                            resume_reset = Some(pending);
                            continue;
                        }
                        match waits.next() {
                            Some(&ms) => {
                                session.invalidate_in_progress();
                                resume_reset = Some(pending);
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::Pending(pending) => {
                        last_staged = Some(captured.staged);
                        match waits.next() {
                            Some(&ms) => {
                                session.invalidate_in_progress();
                                resume_reset = Some(pending);
                                wait_for_index_retry(ms);
                                continue;
                            }
                            None => {
                                note_index_pending(
                                    repo,
                                    marker,
                                    PendingStage::Reset,
                                    Some(pending.target),
                                    pending.sparse,
                                    last_staged,
                                )?;
                                return Ok(true);
                            }
                        }
                    }
                    ResetOutcome::InProgress(operation) => {
                        print_warning(&format!(
                            "left the Git index unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                        ));
                        marker.index = Some(PendingIndex {
                            stage: PendingStage::Capture,
                            target: Some(target.clone()),
                            sparse: Vec::new(),
                            staged: Some(captured.staged),
                        });
                        return Ok(true);
                    }
                }
            }
        }
    }

    {
        let computed_plan;
        let plan = match cached_marks {
            Some(plan) => plan,
            None => {
                computed_plan = mark_plan(repo)?;
                &computed_plan
            }
        };
        match index::mark_skip_worktree_in_session(
            &mut session,
            git,
            repo,
            &plan.mark,
            &plan.unmark,
        )? {
            MarkOutcome::Applied => {}
            MarkOutcome::Pending => {
                note_index_pending(repo, marker, PendingStage::Mark, None, Vec::new(), None)?;
                return Ok(true);
            }
            MarkOutcome::InProgress(operation) => {
                print_warning(&format!(
                    "left Git skip-worktree marks unchanged while a Git {operation} is in progress; finish or abort it in Git, then run 'ord git sync'"
                ));
                return Ok(false);
            }
        }
    }
    fault::hit(fault::Point::IndexDone)?;
    Ok(false)
}

#[derive(Debug, Default)]
#[doc(hidden)]
pub struct Interference {
    #[doc(hidden)]
    pub refs: BTreeSet<Vec<u8>>,
    #[doc(hidden)]
    pub head: bool,
}

impl Interference {
    fn any(&self) -> bool {
        !self.refs.is_empty() || self.head
    }
}

#[doc(hidden)]
pub mod state;
use state::{
    copy_state, copy_updates, derive_post_export_state, first_sync_has_unreconciled_commit,
    head_matches_before_during_recovery, logical_sync_state, marker_observed_state,
    planned_interference, planned_refs, render_head, resolve_git_and_config, same_git_state,
    state_from_sync, sync_for_state, ApplyRefsError,
};
#[doc(hidden)]
pub use state::{detect_interference, head_commit, sync_ref_map};

fn deletion_names(updates: &[RefUpdate]) -> BTreeSet<Vec<u8>> {
    updates
        .iter()
        .filter(|update| update.new.is_none())
        .map(|update| update.name.clone())
        .collect()
}

fn apply_carried_deletions(
    repo: &Repo,
    idx: &OpIndex,
    report: &ExportReport,
    updates: &mut Vec<RefUpdate>,
    carried: &BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    if carried.is_empty() {
        return Ok(());
    }
    let view = current_view(repo, idx)?;
    for name in carried {
        if updates.iter().any(|update| update.name == *name) {
            continue;
        }
        if let Some(branch) = branch_for_ref(name) {
            if view.branch(&branch).is_some() {
                continue;
            }
        } else if let Some(tag) = tag_for_ref(name) {
            if view.tag(&tag).is_some() {
                continue;
            }
        } else {
            continue;
        }
        let Some(old) = report.observed.raw_ref_oid(name).cloned() else {
            continue;
        };
        updates.push(RefUpdate {
            name: name.clone(),
            old: Some(old),
            new: None,
        });
    }
    updates.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(())
}

fn import_interference_if_needed(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    cfg: &GitConfig,
    source: Option<&GitState>,
    actual: &GitState,
    interference: &Interference,
) -> Result<(), CliError> {
    if !interference.any() {
        return Ok(());
    }
    let logical = logical_sync_state(source, actual, interference);
    let baseline = GitSyncRecord::new(
        cfg.object_format,
        logical.head,
        logical.refs.into_iter().collect(),
        Vec::new(),
        Vec::new(),
    )?;
    super::import::import_with_baseline(repo, idx, signer, Some(&baseline))
}

fn export_operation_sync(idx: &OpIndex, position: usize) -> Option<ObjectId> {
    idx.operation(position)
        .ok()
        .and_then(|operation| operation.outputs.get(1).cloned())
}

fn export_sync_already_recorded(idx: &OpIndex, sync_id: &ObjectId, cursor: usize) -> bool {
    idx.ops().iter().skip(cursor).any(|indexed| {
        indexed.op_type == op_type::GIT_EXPORT
            && export_operation_sync(idx, indexed.position).as_ref() == Some(sync_id)
    })
}

fn record_export_operation(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    format: pqvcs_kernel::git::ObjectFormat,
    state: GitState,
    commits: &[ObjectId],
    dedupe_after: Option<usize>,
) -> Result<ObjectId, CliError> {
    record_export_operation_with_barrier(
        repo,
        idx,
        signer,
        format,
        state,
        commits,
        dedupe_after,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_export_operation_with_barrier(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    format: pqvcs_kernel::git::ObjectFormat,
    state: GitState,
    commits: &[ObjectId],
    dedupe_after: Option<usize>,
    force_syncfs: bool,
) -> Result<ObjectId, CliError> {
    let refs: Vec<(Vec<u8>, GitId)> = state.refs.into_iter().collect();
    let sync = GitSyncRecord::new(format, state.head, refs, commits.to_vec(), Vec::new())?;
    let sync_id = store(repo, &sync)?;
    if dedupe_after.is_some_and(|cursor| export_sync_already_recorded(idx, &sync_id, cursor)) {
        return Ok(sync_id);
    }
    let view = current_view(repo, idx)?;
    if force_syncfs {
        let pending = [PendingOp {
            op_type: op_type::GIT_EXPORT,
            view: &view,
            created: std::slice::from_ref(&sync_id),
            second_input: None,
        }];
        record_batch_coalesced(repo, idx, signer.resolve()?, &pending, None, true)?;
    } else {
        record(
            repo,
            idx,
            signer.resolve()?,
            op_type::GIT_EXPORT,
            &view,
            std::slice::from_ref(&sync_id),
            None,
        )?;
    }
    fault::hit(fault::Point::OperationRecorded)?;
    Ok(sync_id)
}

mod summary;

use summary::summarize_ref_updates;
pub use summary::{ExportRefChange, ExportSummary, RefChangeKind};

enum AttemptOutcome {
    Unavailable,
    NoWrite {
        state: GitState,
        reconciled: bool,
        summary: ExportSummary,
    },
    Written(ExportSummary),
}

/// Runs an export, re-importing and replanning when Git moves after the
/// state reconciled by import or the compare-and-swap ref transaction reports
/// that it moved. Retry imports retain their imported history but publish the
/// original ref/`HEAD` state; only a successful export advances that state.
pub fn export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
) -> Result<ExportSummary, CliError> {
    export_with_context(repo, idx, signer, mapping, None)
}

/// Export bookmarks and HEAD to Git, reusing cached [`BridgeContext`] state
/// (`Git`, `GitConfig`, `GitState`, `WcState`, and `bridge_marked`) when
/// available.
pub fn export_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    ctx: Option<&mut BridgeContext>,
) -> Result<ExportSummary, CliError> {
    export_with_context_and_policy(
        repo,
        idx,
        signer,
        mapping,
        ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )
}

/// Export bookmarks and HEAD to Git with an explicit unavailability policy,
/// reusing cached [`BridgeContext`] state when available.
pub fn export_with_context_and_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    mut ctx: Option<&mut BridgeContext>,
    policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    if idx.take_git_recovery_interference() {
        return Ok(ExportSummary::default());
    }
    let desired_head = ctx
        .as_deref_mut()
        .and_then(BridgeContext::take_desired_head);
    let expected = mapping.sync_point().map(state_from_sync);
    match export_once(
        repo,
        idx,
        signer,
        mapping,
        expected.as_ref(),
        ctx.as_deref_mut(),
        &BTreeSet::new(),
        desired_head.as_ref(),
        policy,
    ) {
        Err(AttemptError::MovedInRefs { deletions }) => {
            let format = mapping
                .sync_point()
                .map(|sync| sync.format)
                .or_else(|| {
                    ctx.as_deref()
                        .and_then(BridgeContext::config)
                        .map(|c| c.object_format)
                })
                .or_else(|| {
                    super::colocate::read_config(repo)
                        .ok()
                        .flatten()
                        .map(|cfg| cfg.object_format)
                })
                .ok_or(CliError::GitData(
                    "Git export needs a colocated object format",
                ))?;
            let published_sync = idx.git_syncs().last().cloned();
            let published = mapping.sync_point().map(state_from_sync);
            reimport_and_export(
                repo,
                idx,
                signer,
                3,
                format,
                expected,
                published,
                published_sync,
                deletions,
                super::import::ImportSummary::default(),
                desired_head.as_ref(),
                policy,
            )
        }
        Err(AttemptError::Cli(error)) => Err(error),
        Ok(AttemptOutcome::Unavailable) => Ok(ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        }),
        Ok(AttemptOutcome::NoWrite { summary, .. } | AttemptOutcome::Written(summary)) => {
            Ok(summary)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reimport_and_export(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    imports_left: usize,
    format: pqvcs_kernel::git::ObjectFormat,
    mut expected: Option<GitState>,
    published: Option<GitState>,
    published_sync: Option<ObjectId>,
    mut carried_deletions: BTreeSet<Vec<u8>>,
    mut reimported: super::import::ImportSummary,
    desired_head: Option<&DesiredHead>,
    policy: GitUnavailablePolicy,
) -> Result<ExportSummary, CliError> {
    if imports_left == 0 {
        restore_sync_point(repo, idx, signer, published_sync.as_ref())?;
        return Err(CliError::GitBusy);
    }
    if marker_path(repo).is_file() {
        remove_marker(repo)?;
    }
    let baseline = expected
        .as_ref()
        .map(|state| sync_for_state(format, state))
        .transpose()?;
    let publish = published
        .as_ref()
        .map(|state| sync_for_state(format, state))
        .transpose()?;
    let mut observed_for_retry = None;
    if let Some((observed, import_summary)) = super::import::import_transient(
        repo,
        idx,
        signer,
        baseline.as_ref(),
        publish.as_ref(),
        policy,
    )? {
        observed_for_retry = Some(copy_state(&observed));
        expected = Some(observed);
        reimported.extend(import_summary);
    }
    let mut retry_ctx = BridgeContext::default();
    if let Some(observed) = observed_for_retry {
        retry_ctx.set_git_state(observed);
    }
    let mapping = super::mapping::load(repo, idx)?;
    match export_once(
        repo,
        idx,
        signer,
        &mapping,
        expected.as_ref(),
        Some(&mut retry_ctx),
        &carried_deletions,
        desired_head,
        policy,
    ) {
        Err(AttemptError::MovedInRefs { deletions }) => {
            carried_deletions.extend(deletions);
            if imports_left == 1 {
                restore_sync_point(repo, idx, signer, published_sync.as_ref())?;
                Err(CliError::GitBusy)
            } else {
                reimport_and_export(
                    repo,
                    idx,
                    signer,
                    imports_left.saturating_sub(1),
                    format,
                    expected,
                    published,
                    published_sync,
                    carried_deletions,
                    reimported,
                    desired_head,
                    policy,
                )
            }
        }
        Err(AttemptError::Cli(error)) => Err(error),
        Ok(AttemptOutcome::NoWrite {
            state,
            reconciled,
            mut summary,
        }) => {
            if reconciled
                && published
                    .as_ref()
                    .is_none_or(|state_before| !same_git_state(state_before, &state))
            {
                record_export_operation(repo, idx, signer, format, state, &[], None)?;
            }
            summary.reimported = reimported;
            Ok(summary)
        }
        Ok(AttemptOutcome::Unavailable) => Ok(ExportSummary {
            reimported,
            unavailable: true,
            ..ExportSummary::default()
        }),
        Ok(AttemptOutcome::Written(mut summary)) => {
            summary.reimported = reimported;
            Ok(summary)
        }
    }
}

/// Re-appends the original Sync_Point after retry exhaustion. Retry imports
/// already kept its refs and `HEAD` in their records; this final no-change
/// import makes the log tip exact again without discarding their history.
fn restore_sync_point(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    sync_id: Option<&ObjectId>,
) -> Result<(), CliError> {
    let Some(sync_id) = sync_id.filter(|id| idx.git_syncs().last() != Some(*id)) else {
        return Ok(());
    };
    let view = current_view(repo, idx)?;
    record(
        repo,
        idx,
        signer.resolve()?,
        op_type::GIT_IMPORT,
        &view,
        std::slice::from_ref(sync_id),
        None,
    )?;
    Ok(())
}

fn commit_exists(
    git: &Git,
    cfg: &GitConfig,
    reader: &mut Option<CatFile>,
    checker: &mut Option<CatFileCheck>,
    id: &GitId,
) -> Result<bool, CliError> {
    if loose_object_exists(git, id) {
        return Ok(true);
    }
    let reader = match reader {
        Some(reader) => reader,
        slot => slot.insert(CatFile::start_with_config(git, cfg)?),
    };
    if let Some(kind) = reader.check_in_process(id) {
        return Ok(kind == GitObjectType::Commit);
    }
    let checker = match checker {
        Some(checker) => checker,
        slot => slot.insert(CatFileCheck::start(git)?),
    };
    Ok(checker.check(id)? == Some(GitObjectType::Commit))
}

/// Finishes the interrupted export's transaction under the compare-and-swap
/// it started with: a ref or `HEAD` is set to its planned value only while it
/// still holds the value the export observed, including absence, and only if
/// the target commit exists in Git.
fn finish_interrupted_refs(
    cfg: &GitConfig,
    git: &Git,
    current: &GitState,
    previous: Option<&GitSyncRecord>,
    marker: &Marker,
    planned: &GitSyncRecord,
) -> Result<Interference, CliError> {
    let interference = detect_interference(current, previous, marker, planned);
    for name in &interference.refs {
        print_warning(&format!(
            "left {} unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
            escape(name)
        ));
    }
    if interference.head {
        print_warning(
            "left HEAD unchanged during export recovery: it changed in Git; finish the Git-side work, then run 'ord git sync'",
        );
    }
    let planned_refs = sync_ref_map(planned);
    let mut reader: Option<CatFile> = None;
    let mut checker: Option<CatFileCheck> = None;
    let mut updates = Vec::new();
    let mut barrier_refs: BTreeSet<Vec<u8>> = BTreeSet::new();
    if let Some(before_refs) = &marker.before_refs {
        for (name, before) in before_refs {
            let target = planned_refs.get(name).cloned();
            let now = current.refs.get(name).cloned();
            if now == target {
                if *before != target {
                    barrier_refs.insert(name.clone());
                }
                continue;
            }
            if now == *before {
                if let Some(target_id) = &target
                    && !commit_exists(git, cfg, &mut reader, &mut checker, target_id)?
                {
                    print_warning(&format!(
                            "left {} unchanged during export recovery: target commit {} is missing from Git; run 'ord git sync'",
                            escape(name),
                            hex::encode(target_id.bytes())
                        ));
                    continue;
                }
                updates.push(RefUpdate {
                    name: name.clone(),
                    old: current.raw_ref_oid(name).cloned(),
                    new: target,
                });
            }
        }
        for (name, target_id) in &planned_refs {
            if !before_refs.contains_key(name) && current.refs.get(name) == Some(target_id) {
                barrier_refs.insert(name.clone());
            }
        }
    } else {
        // Legacy markers carry no observed refs; use the previous Sync_Point.
        let previous_refs = previous.map(sync_ref_map).unwrap_or_default();
        let mut names: BTreeSet<_> = previous_refs.keys().cloned().collect();
        names.extend(planned_refs.keys().cloned());
        for name in names {
            let before = previous_refs.get(&name).cloned();
            let target = planned_refs.get(&name).cloned();
            let now = current.refs.get(&name).cloned();
            if now == target {
                if before != target || (previous.is_none() && target.is_some()) {
                    barrier_refs.insert(name);
                }
                continue;
            }
            if previous.is_none() || now == before || now == target {
                if let Some(target_id) = &target
                    && !commit_exists(git, cfg, &mut reader, &mut checker, target_id)?
                {
                    print_warning(&format!(
                        "left {} unchanged during export recovery: target commit {} is missing from Git; run 'ord git sync'",
                        escape(&name),
                        hex::encode(target_id.bytes())
                    ));
                    continue;
                }
                updates.push(RefUpdate {
                    old: current.raw_ref_oid(&name).cloned(),
                    name,
                    new: target,
                });
            }
        }
    }

    // An attached HEAD moves only onto a ref that holds its planned commit,
    // never onto one Git moved while the export was interrupted. A detached
    // HEAD moves only to a commit present in Git.
    let head_ref_ready = match &planned.head {
        HeadState::Attached(name) => {
            updates.iter().any(|update| update.name == *name)
                || current.refs.get(name) == planned_refs.get(name)
        }
        HeadState::Detached(id) => commit_exists(git, cfg, &mut reader, &mut checker, id)?,
        HeadState::Unborn(_) => true,
    };
    drop(reader);
    drop(checker);
    let mut head_update = None;
    let mut barrier_head = false;
    if current.head != planned.head {
        let before_head = marker
            .before_head
            .as_ref()
            .or_else(|| previous.map(|sync| &sync.head));
        let can_replay = head_ref_ready
            && before_head.is_none_or(|before| {
                head_matches_before_during_recovery(&current.head, before, &planned_refs)
            });
        if can_replay {
            head_update = Some(HeadUpdate {
                new: planned.head.clone(),
                old: current.head.clone(),
            });
        }
    } else {
        let head_was_planned = marker.before_head.as_ref().map_or_else(
            || previous.is_none() || previous.is_some_and(|sync| sync.head != planned.head),
            |before_head| *before_head != planned.head,
        );
        if head_was_planned {
            barrier_head = true;
        }
    }
    refs::flush_barriers(cfg, git, &barrier_refs, barrier_head)?;
    apply_refs_and_head(cfg, git, &updates, head_update).map_err(|error| error.into_cli())?;
    Ok(interference)
}

/// Imports Git-side changes after export recovery and before the Snapshot,
/// populating `ctx` with any Git state read during import.
pub fn import_before_snapshot_with_context(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
) -> Result<super::import::ImportSummary, CliError> {
    import_before_snapshot_with_context_and_policy(
        repo,
        idx,
        signer,
        ctx,
        GitUnavailablePolicy::WarnAndContinue,
    )
}

/// Imports Git-side changes after export recovery and before the Snapshot
/// using an explicit unavailability policy, populating `ctx` with any Git state
/// read during import.
pub fn import_before_snapshot_with_context_and_policy(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    ctx: &mut crate::bridge_context::BridgeContext,
    policy: GitUnavailablePolicy,
) -> Result<super::import::ImportSummary, CliError> {
    super::import::import_with_context_and_policy(repo, idx, signer, ctx, policy)
}

mod resume;
pub use resume::{
    has_pending_export, resume_export, resume_export_for_recovery,
    resume_export_for_recovery_with_context, resume_export_with_context,
    resume_export_with_context_and_unavailable_policy, resume_export_with_unavailable_policy,
};
