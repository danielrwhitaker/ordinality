//! `ord resolve` — inspect and resolve working-copy conflicts.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use clap::{ArgGroup, Args, ValueEnum};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, Change, Conflict, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::display::escape;
use crate::error::CliError;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::conflict;
use crate::wc::portable::fold_key;
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, join, EmptyDirs};

use super::mergetool;
use super::save::{paths_for_repo, print_snapshot_warnings, write_stdout};

/// Which side of a conflict to inspect or apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConflictSideArg {
    /// The working-copy side before the conflicting undo.
    Current,
    /// The side after the agent run (base).
    After,
    /// The side before the agent run (other).
    Before,
}

impl ConflictSideArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::After => "after",
            Self::Before => "before",
        }
    }
}

/// Arguments of `ord resolve`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("mode")
        .required(true)
        .args(["list", "extract", "take", "mark_resolved", "tool"])
))]
pub struct ResolveArgs {
    /// List all conflicted paths with their conflict kind and sides.
    #[arg(long, conflicts_with_all = ["extract", "side", "take", "mark_resolved", "tool", "all", "paths"])]
    pub list: bool,

    /// Write one side of a conflicted path to this destination without changing repository state.
    #[arg(
        long,
        value_name = "DEST",
        requires = "side",
        conflicts_with_all = ["take", "mark_resolved", "tool", "all"]
    )]
    pub extract: Option<PathBuf>,

    /// Which conflict side to extract (used with --extract).
    #[arg(long, value_enum, requires = "extract")]
    pub side: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths by taking this side.
    #[arg(long, value_enum, conflicts_with_all = ["extract", "side", "mark_resolved", "tool"])]
    pub take: Option<ConflictSideArg>,

    /// Resolve the given conflicted paths using their current on-disk state.
    #[arg(long, conflicts_with_all = ["extract", "side", "take", "tool"])]
    pub mark_resolved: bool,

    /// Launch an external 3-way merge tool (presets: vimdiff, meld, kdiff3, code, smerge, opendiff; or set $ORD_MERGETOOL).
    #[arg(
        long,
        value_name = "TOOL",
        conflicts_with_all = ["extract", "side", "take", "mark_resolved"]
    )]
    pub tool: Option<String>,

    /// Target all conflicted paths in the working copy.
    #[arg(long, conflicts_with_all = ["list", "extract", "side", "paths"])]
    pub all: bool,

    /// Allow resolve during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,

    /// Conflicted paths to inspect or resolve.
    pub paths: Vec<PathBuf>,
}

/// Inspects or resolves working-copy conflicts.
pub fn resolve(args: &ResolveArgs) -> Result<(), CliError> {
    let cwd = env::current_dir().map_err(|source| CliError::Io {
        path: PathBuf::from("<current directory>"),
        source,
    })?;
    if args.list {
        return list_conflicts(&cwd);
    }
    if let (Some(dest), Some(side)) = (&args.extract, args.side) {
        return extract_side(&cwd, dest, side, &args.paths);
    }
    if let Some(side) = args.take {
        return apply_resolution(
            &cwd,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::Take(side),
        );
    }
    if args.mark_resolved {
        return apply_resolution(
            &cwd,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::MarkResolved,
        );
    }
    if let Some(tool) = args.tool.as_deref() {
        return apply_resolution(
            &cwd,
            args.force,
            args.all,
            &args.paths,
            ResolutionMode::Tool(tool),
        );
    }
    Err(CliError::Resolve(
        "choose one of --list, --extract, --take, --mark-resolved, or --tool".to_owned(),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolutionMode<'a> {
    Take(ConflictSideArg),
    MarkResolved,
    Tool(&'a str),
}

struct WorkingCopy {
    view: View,
    change: Change,
    flat: BTreeMap<Vec<u8>, Entry>,
}

struct PreparedResolution {
    resolved_paths: Vec<Vec<u8>>,
    current: Change,
    next_view: View,
    resolved_id: ObjectId,
    target_tree: ObjectId,
}

fn list_conflicts(cwd: &Path) -> Result<(), CliError> {
    let repo = Repo::open(cwd, LockMode::Read)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let wc = load_working_copy(&repo, &idx)?;
    let conflicts = conflict_entries(&wc.flat);
    if conflicts.is_empty() {
        return write_stdout("no conflicts\n");
    }
    let mut out = String::new();
    for (path, entry) in conflicts {
        let conflict = load_conflict(&repo, &entry.target)?;
        let summary = conflict::summarize(repo.store(), &conflict)?;
        out.push_str(&format!(
            "{} [{}]\n  current: {}\n  after:   {}\n  before:  {}\n",
            escape(&path),
            summary.kind.as_str(),
            summary.current.render_detailed(),
            summary.after.render_detailed(),
            summary.before.render_detailed(),
        ));
    }
    write_stdout(&out)
}

fn extract_side(
    cwd: &Path,
    dest: &Path,
    side_arg: ConflictSideArg,
    raw_paths: &[PathBuf],
) -> Result<(), CliError> {
    if raw_paths.len() != 1 {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    }
    let repo = Repo::open(cwd, LockMode::Read)?;
    let (idx, _) = OpIndex::open(&repo)?;
    let paths = paths_for_repo(&repo, cwd, raw_paths)?;
    let Some(req_path) = paths.first() else {
        return Err(CliError::Resolve(
            "--extract requires exactly one conflicted path".to_owned(),
        ));
    };
    let wc = load_working_copy(&repo, &idx)?;
    let conflicts = conflict_entries(&wc.flat);
    let resolved = resolve_conflict_path(&conflicts, req_path, repo.config().case_insensitive)?;
    let entry = conflicts
        .get(&resolved)
        .ok_or_else(|| not_conflicted_error(req_path, &conflicts))?;
    let conflict = load_conflict(&repo, &entry.target)?;
    let side = select_side(&conflict, side_arg);

    let dest_abs = normalize_extract_path(cwd, dest);
    let trusted_anchor = extract_trusted_anchor(cwd, dest, &dest_abs);
    match (side.kind, &side.target) {
        (None, None) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {} side of {}: side is absent",
                side_arg.as_str(),
                escape(&resolved)
            )));
        }
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            reject_symlink_leaf(&dest_abs)?;
            let bytes = read_file(repo.store(), target)?;
            write_extracted_file(
                &dest_abs,
                &bytes,
                side.kind == Some(EntryKind::Executable),
                trusted_anchor,
            )?;
        }
        (Some(EntryKind::Symlink), Some(target)) => {
            let bytes = read_file(repo.store(), target)?;
            write_extracted_symlink(&dest_abs, &bytes, trusted_anchor)?;
        }
        (Some(EntryKind::Directory), Some(target)) => {
            reject_symlink_leaf(&dest_abs)?;
            let tree = Tree::decode(&repo.store().get(target)?).map_err(KernelError::from)?;
            extract_tree(repo.store(), &tree, &dest_abs, trusted_anchor)?;
        }
        (Some(EntryKind::Submodule), Some(_)) => {
            return Err(CliError::Resolve(format!(
                "cannot extract {} side of {}: submodule entries cannot be extracted",
                side_arg.as_str(),
                escape(&resolved)
            )));
        }
        _ => {
            return Err(KernelError::InvalidParams("invalid conflict side").into());
        }
    }

    let text = format!(
        "extracted {} side of {} to {}\n",
        side_arg.as_str(),
        escape(&resolved),
        escape(dest.as_os_str().as_encoded_bytes())
    );
    write_stdout(&text)
}

fn apply_resolution(
    cwd: &Path,
    force: bool,
    all: bool,
    raw_paths: &[PathBuf],
    mode: ResolutionMode<'_>,
) -> Result<(), CliError> {
    if all && !raw_paths.is_empty() {
        return Err(CliError::Resolve(
            "--all cannot be combined with explicit path arguments".to_owned(),
        ));
    }
    if !all && raw_paths.is_empty() {
        let flag = match mode {
            ResolutionMode::Take(_) => "--take",
            ResolutionMode::MarkResolved => "--mark-resolved",
            ResolutionMode::Tool(_) => "--tool",
        };
        return Err(CliError::Resolve(format!(
            "{flag} requires at least one conflicted path (or pass --all)"
        )));
    }
    let repo = Repo::open(cwd, LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = if all {
        Vec::new()
    } else {
        paths_for_repo(&repo, cwd, raw_paths)?
    };
    let pre_snapshot_conflicts = if all && matches!(mode, ResolutionMode::MarkResolved) {
        load_working_copy(&repo, &idx)
            .ok()
            .map(|wc| conflict_entries(&wc.flat).into_keys().collect::<Vec<_>>())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    if all && matches!(mode, ResolutionMode::MarkResolved) && !pre_snapshot_conflicts.is_empty() {
        let post_wc = load_working_copy(&repo, &idx)
            .map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;
        let post_conflicts = conflict_entries(&post_wc.flat);
        if post_conflicts.is_empty() {
            let text = render_resolved(&pre_snapshot_conflicts, mode, None);
            return write_stdout(&text)
                .and_then(|()| super::finish(&repo, &mut idx, &signer))
                .map_err(|err| after_snapshot(snapshot_op.as_ref(), err));
        }
    }

    let result = (|| -> Result<PreparedResolution, CliError> {
        let wc = load_working_copy(&repo, &idx)?;
        let conflicts = conflict_entries(&wc.flat);
        let case_insensitive = repo.config().case_insensitive;
        let resolved_paths = if all {
            if conflicts.is_empty() {
                return Err(CliError::Resolve(
                    "there are no conflicted paths to resolve".to_owned(),
                ));
            }
            conflicts.keys().cloned().collect::<Vec<_>>()
        } else {
            let mut out = Vec::with_capacity(paths.len());
            let mut seen = BTreeSet::new();
            for req in &paths {
                let resolved = resolve_conflict_path(&conflicts, req, case_insensitive)?;
                if seen.insert(resolved.clone()) {
                    out.push(resolved);
                }
            }
            out
        };

        // For `--tool`, validate all selected conflicts are text files up front
        // before launching any external merge tool.
        if let ResolutionMode::Tool(_) = mode {
            for path in &resolved_paths {
                let entry = conflicts
                    .get(path)
                    .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
                let conflict = load_conflict(&repo, &entry.target)?;
                validate_tool_conflict(repo.store(), path, &conflict)?;
            }
        }

        let mut target_flat = wc.flat;
        for path in &resolved_paths {
            let entry = conflicts
                .get(path)
                .ok_or_else(|| not_conflicted_error(path, &conflicts))?;
            match mode {
                ResolutionMode::Take(side_arg) => {
                    let conflict = load_conflict(&repo, &entry.target)?;
                    let side = select_side(&conflict, side_arg);
                    apply_conflict_side(repo.store(), &mut target_flat, path, side)?;
                }
                ResolutionMode::MarkResolved => {
                    apply_disk_state(&repo, &mut target_flat, path)?;
                }
                ResolutionMode::Tool(tool) => {
                    let conflict = load_conflict(&repo, &entry.target)?;
                    apply_tool_resolution(&repo, &mut target_flat, path, &conflict, tool)?;
                }
            }
        }

        let target_tree = build_tree(repo.store(), &target_flat)?;
        let resolved_change = Change {
            id: wc.change.id,
            parents: wc.change.parents.clone(),
            predecessors: vec![wc.view.working_copy.clone()],
            tree: target_tree.clone(),
            description: wc.change.description.clone(),
            time: SystemClock.now(),
        };
        let resolved_id = repo.store().put(&resolved_change.encode()?)?;
        let next_view = View::new(resolved_id.clone(), wc.view.branches().to_vec())?;
        Ok(PreparedResolution {
            resolved_paths,
            current: wc.change,
            next_view,
            resolved_id,
            target_tree,
        })
    })();

    let PreparedResolution {
        resolved_paths,
        current,
        next_view,
        resolved_id,
        target_tree,
    } = match result {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    };

    checkout::begin(&repo, &current.tree, &target_tree)
        .map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&resolved_id),
        None,
    )
    .map_err(|err| after_snapshot(snapshot_op.as_ref(), err))?;
    let checkout_report = checkout::checkout(&repo, &mut idx, &signer, &current.tree, &target_tree)
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;

    let text = render_resolved(&resolved_paths, mode, Some(&checkout_report));
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

fn load_working_copy(repo: &Repo, idx: &OpIndex) -> Result<WorkingCopy, CliError> {
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    let view = View::decode(&repo.store().get(&view_id)?).map_err(KernelError::from)?;
    let change =
        Change::decode(&repo.store().get(&view.working_copy)?).map_err(KernelError::from)?;
    let root = Tree::decode(&repo.store().get(&change.tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(repo.store(), &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(WorkingCopy { view, change, flat })
}

fn conflict_entries(flat: &BTreeMap<Vec<u8>, Entry>) -> BTreeMap<Vec<u8>, Entry> {
    flat.iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect()
}

fn load_conflict(repo: &Repo, id: &ObjectId) -> Result<Conflict, CliError> {
    Ok(Conflict::decode(&repo.store().get(id)?).map_err(KernelError::from)?)
}

fn select_side(conflict: &Conflict, side: ConflictSideArg) -> &pqvcs_kernel::history::ConflictSide {
    match side {
        ConflictSideArg::Current => &conflict.current,
        ConflictSideArg::After => &conflict.base,
        ConflictSideArg::Before => &conflict.other,
    }
}

fn resolve_conflict_path(
    conflicts: &BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if conflicts.contains_key(path) {
        return Ok(path.to_vec());
    }
    if case_insensitive && !path.is_empty() {
        let wanted: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(fold_key).collect();
        let matches: Vec<&Vec<u8>> = conflicts
            .keys()
            .filter(|candidate| {
                let parts: Vec<Vec<u8>> = candidate.split(|&b| b == b'/').map(fold_key).collect();
                parts == wanted
            })
            .collect();
        match matches.as_slice() {
            [only] => return Ok((*only).clone()),
            [] => {}
            _ => {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "ambiguous path differing only in case; pass the exact spelling",
                )));
            }
        }
    }
    Err(not_conflicted_error(path, conflicts))
}

fn not_conflicted_error(path: &[u8], conflicts: &BTreeMap<Vec<u8>, Entry>) -> CliError {
    CliError::NotConflicted {
        path: escape(path),
        conflicted: conflicts.keys().map(|p| escape(p)).collect(),
    }
}

fn validate_tool_conflict(
    store: &dyn ObjectStore,
    path: &[u8],
    conflict: &Conflict,
) -> Result<(), CliError> {
    let kind = conflict::classify(store, conflict)?;
    if !kind.is_text() {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for {} conflict at {}; use 'ord resolve --take <side>' or 'ord resolve --extract <dest> --side <side>' instead",
            kind.as_str(),
            escape(path)
        )));
    }
    let has_non_file_side = [
        conflict.current.kind,
        conflict.base.kind,
        conflict.other.kind,
    ]
    .into_iter()
    .flatten()
    .any(|k| !matches!(k, EntryKind::File | EntryKind::Executable));
    if has_non_file_side {
        return Err(CliError::Resolve(format!(
            "cannot launch merge tool for non-file conflict at {}; use 'ord resolve --take <side>' or 'ord resolve --extract <dest> --side <side>' instead",
            escape(path)
        )));
    }
    Ok(())
}

fn load_tool_side_bytes(
    store: &dyn ObjectStore,
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<Vec<u8>, CliError> {
    match (side.kind, &side.target) {
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            read_file(store, target).map_err(CliError::from)
        }
        (None, None) => Ok(Vec::new()),
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

fn apply_tool_resolution(
    repo: &Repo,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    conflict: &Conflict,
    tool: &str,
) -> Result<(), CliError> {
    let base_bytes = load_tool_side_bytes(repo.store(), &conflict.base)?;
    let current_bytes = load_tool_side_bytes(repo.store(), &conflict.current)?;
    let other_bytes = load_tool_side_bytes(repo.store(), &conflict.other)?;
    let initial_output = conflict::render(repo.store(), conflict)?.unwrap_or_default();

    let merged_bytes = mergetool::run_merge_tool(
        tool,
        path,
        &base_bytes,
        &current_bytes,
        &other_bytes,
        &initial_output,
    )?;

    let kind = match (
        conflict.current.kind,
        conflict.other.kind,
        conflict.base.kind,
    ) {
        (Some(EntryKind::Executable), _, _)
        | (None, Some(EntryKind::Executable), _)
        | (None, None, Some(EntryKind::Executable)) => EntryKind::Executable,
        _ => EntryKind::File,
    };
    let target = store_file(
        repo.store(),
        repo.config().hash,
        &merged_bytes,
        &ChunkerParams::default(),
    )?;
    target_flat.insert(path.to_vec(), Entry { kind, target });
    Ok(())
}

fn apply_conflict_side(
    store: &dyn ObjectStore,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    side: &pqvcs_kernel::history::ConflictSide,
) -> Result<(), CliError> {
    target_flat.remove(path);
    match (side.kind, &side.target) {
        (None, None) => Ok(()),
        (Some(EntryKind::Directory), Some(tree_id)) => {
            // Validate the stored tree before inserting it into the target tree.
            let _ = Tree::decode(&store.get(tree_id)?).map_err(KernelError::from)?;
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind: EntryKind::Directory,
                    target: tree_id.clone(),
                },
            );
            Ok(())
        }
        (Some(kind), Some(target)) if kind != EntryKind::Conflict => {
            target_flat.insert(
                path.to_vec(),
                Entry {
                    kind,
                    target: target.clone(),
                },
            );
            Ok(())
        }
        _ => Err(KernelError::InvalidParams("invalid conflict side").into()),
    }
}

fn apply_disk_state(
    repo: &Repo,
    target_flat: &mut BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
) -> Result<(), CliError> {
    target_flat.remove(path);
    let abs = disk_path(repo.root(), path)?;
    let meta = match fs::symlink_metadata(&abs) {
        Ok(meta) => meta,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(());
        }
        Err(source) => return Err(CliError::Io { path: abs, source }),
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        let link = fs::read_link(&abs).map_err(|source| CliError::Io {
            path: abs.clone(),
            source,
        })?;
        let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
            KernelError::InvalidParams("symlink target is not valid Unicode on this platform"),
        ))?;
        let target = store_file(
            repo.store(),
            repo.config().hash,
            &bytes,
            &ChunkerParams::default(),
        )?;
        target_flat.insert(
            path.to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target,
            },
        );
        return Ok(());
    }
    if ft.is_file() {
        let bytes = fs::read(&abs).map_err(|source| CliError::Io {
            path: abs.clone(),
            source,
        })?;
        let kind = if is_executable(&meta) {
            EntryKind::Executable
        } else {
            EntryKind::File
        };
        let target = store_file(
            repo.store(),
            repo.config().hash,
            &bytes,
            &ChunkerParams::default(),
        )?;
        target_flat.insert(path.to_vec(), Entry { kind, target });
        return Ok(());
    }
    if ft.is_dir() {
        scan_dir_into_flat(repo, &abs, path, target_flat)?;
        return Ok(());
    }
    Err(CliError::Resolve(format!(
        "cannot mark {} resolved: unsupported file type on disk",
        escape(path)
    )))
}

fn scan_dir_into_flat(
    repo: &Repo,
    dir: &Path,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    let entries = fs::read_dir(dir).map_err(|source| CliError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| CliError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let os_name = entry.file_name();
        let name = os_bytes(&os_name).ok_or(CliError::Kernel(KernelError::InvalidParams(
            "path is not valid Unicode on this platform",
        )))?;
        if name == b".sor" || name == b".git" {
            continue;
        }
        if check_entry_name(&name).is_err() {
            return Err(CliError::Kernel(KernelError::InvalidParams(
                "path contains a name a tree cannot hold",
            )));
        }
        children.push((name, entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_abs) in children {
        let child_rel = join(prefix, &name);
        let meta = fs::symlink_metadata(&child_abs).map_err(|source| CliError::Io {
            path: child_abs.clone(),
            source,
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link = fs::read_link(&child_abs).map_err(|source| CliError::Io {
                path: child_abs.clone(),
                source,
            })?;
            let bytes = os_bytes(link.as_os_str()).ok_or(CliError::Kernel(
                KernelError::InvalidParams("symlink target is not valid Unicode on this platform"),
            ))?;
            let target = store_file(
                repo.store(),
                repo.config().hash,
                &bytes,
                &ChunkerParams::default(),
            )?;
            out.insert(
                child_rel,
                Entry {
                    kind: EntryKind::Symlink,
                    target,
                },
            );
        } else if ft.is_file() {
            let bytes = fs::read(&child_abs).map_err(|source| CliError::Io {
                path: child_abs.clone(),
                source,
            })?;
            let kind = if is_executable(&meta) {
                EntryKind::Executable
            } else {
                EntryKind::File
            };
            let target = store_file(
                repo.store(),
                repo.config().hash,
                &bytes,
                &ChunkerParams::default(),
            )?;
            out.insert(child_rel, Entry { kind, target });
        } else if ft.is_dir() {
            scan_dir_into_flat(repo, &child_abs, &child_rel, out)?;
        }
    }
    Ok(())
}

fn extract_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    dest: &Path,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    let mut entries = BTreeMap::new();
    flatten(store, tree, &mut entries, None, EmptyDirs::Keep)?;
    ensure_dir_no_symlinks(dest, trusted_anchor)?;
    for (rel, entry) in entries {
        let full = disk_path(dest, &rel)?;
        match entry.kind {
            EntryKind::Directory => {
                ensure_dir_no_symlinks(&full, Some(dest))?;
            }
            EntryKind::File | EntryKind::Executable => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_file(
                    &full,
                    &bytes,
                    entry.kind == EntryKind::Executable,
                    Some(dest),
                )?;
            }
            EntryKind::Symlink => {
                let bytes = read_file(store, &entry.target)?;
                write_extracted_symlink(&full, &bytes, Some(dest))?;
            }
            EntryKind::Submodule | EntryKind::Conflict => {}
        }
    }
    Ok(())
}

fn write_extracted_file(
    dest: &Path,
    bytes: &[u8],
    executable: bool,
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_no_symlinks(parent, trusted_anchor)?;
        }
    }
    reject_symlink_leaf(dest)?;
    let mut file = open_extracted_file_nofollow(dest)?;
    file.write_all(bytes).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o755);
        file.set_permissions(perms).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(())
}

fn write_extracted_symlink(
    dest: &Path,
    target_bytes: &[u8],
    trusted_anchor: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_no_symlinks(parent, trusted_anchor)?;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if !meta.file_type().is_dir() {
                fs::remove_file(dest).map_err(|source| CliError::Io {
                    path: dest.to_path_buf(),
                    source,
                })?;
            }
        }
        let target = OsStr::from_bytes(target_bytes);
        std::os::unix::fs::symlink(target, dest).map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        write_extracted_file(dest, target_bytes, false, trusted_anchor)
    }
}

/// Joins relative destinations against `cwd` and strips trailing slashes and
/// `.` components so `symlink_metadata` inspects the leaf itself rather than
/// following a symlink via POSIX trailing-slash resolution.
fn normalize_extract_path(cwd: &Path, dest: &Path) -> PathBuf {
    let raw = if dest.is_absolute() {
        dest.to_path_buf()
    } else {
        cwd.join(dest)
    };
    let mut out = PathBuf::new();
    for comp in raw.components() {
        if comp != Component::CurDir {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        cwd.to_path_buf()
    } else {
        out
    }
}

/// Returns `Some(cwd)` when `dest_abs` descends strictly beneath `cwd` without
/// `..` components, so walking components starts at `cwd` instead of re-checking
/// OS-level symlinks above `cwd`.
fn extract_trusted_anchor<'a>(cwd: &'a Path, dest: &Path, dest_abs: &Path) -> Option<&'a Path> {
    let has_parent_dir = dest.components().any(|c| matches!(c, Component::ParentDir));
    if has_parent_dir {
        return None;
    }
    dest_abs.starts_with(cwd).then_some(cwd)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn symlink_extract_error(path: &Path) -> CliError {
    CliError::Resolve(format!(
        "cannot extract through symlink {}",
        escape(path.as_os_str().as_encoded_bytes())
    ))
}

fn reject_symlink_leaf(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(path.as_os_str().as_encoded_bytes())
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotADirectory => Ok(()),
        Err(source) => Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Rewrites macOS top-level OS symlinks (`/var`, `/tmp`, `/etc`) to their
/// canonical `/private/...` targets when they appear as a proper ancestor prefix.
#[cfg(target_os = "macos")]
fn rewrite_macos_os_prefix(path: &Path) -> PathBuf {
    for (alias, real) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(rest) = path.strip_prefix(alias) {
            if !rest.as_os_str().is_empty() {
                return Path::new(real).join(rest);
            }
        }
    }
    path.to_path_buf()
}

/// Walks every component of `dir` (starting from `trusted_anchor` when
/// applicable) using `symlink_metadata`, rejecting any symlink or non-directory
/// component and creating missing directories one component at a time.
fn ensure_dir_no_symlinks(dir: &Path, trusted_anchor: Option<&Path>) -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    let owned_dir;
    let (mut cur, remainder): (PathBuf, &Path) = match trusted_anchor
        .and_then(|anchor| dir.strip_prefix(anchor).ok().map(|rest| (anchor, rest)))
    {
        Some((anchor, rest)) if !rest.components().any(|c| matches!(c, Component::ParentDir)) => {
            (anchor.to_path_buf(), rest)
        }
        _ => {
            #[cfg(target_os = "macos")]
            {
                owned_dir = rewrite_macos_os_prefix(dir);
                (PathBuf::new(), owned_dir.as_path())
            }
            #[cfg(not(target_os = "macos"))]
            {
                (PathBuf::new(), dir)
            }
        }
    };

    for comp in remainder.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if is_symlink_or_reparse(&meta) => {
                        return Err(symlink_extract_error(&cur));
                    }
                    Ok(meta) if meta.file_type().is_dir() => {}
                    Ok(_) => {
                        return Err(CliError::Resolve(format!(
                            "cannot extract through non-directory {}",
                            escape(cur.as_os_str().as_encoded_bytes())
                        )));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {}
                            Err(create_err)
                                if create_err.kind() == io::ErrorKind::AlreadyExists =>
                            {
                                let meta =
                                    fs::symlink_metadata(&cur).map_err(|source| CliError::Io {
                                        path: cur.clone(),
                                        source,
                                    })?;
                                if is_symlink_or_reparse(&meta) {
                                    return Err(symlink_extract_error(&cur));
                                }
                                if !meta.file_type().is_dir() {
                                    return Err(CliError::Resolve(format!(
                                        "cannot extract through non-directory {}",
                                        escape(cur.as_os_str().as_encoded_bytes())
                                    )));
                                }
                            }
                            Err(source) => {
                                return Err(CliError::Io { path: cur, source });
                            }
                        }
                    }
                    Err(source) => {
                        return Err(CliError::Io { path: cur, source });
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use rustix::fs::{open, Mode, OFlags};

    let fd = open(
        dest,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::TRUNC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH,
    )
    .map_err(|err| {
        if err == rustix::io::Errno::LOOP {
            CliError::Resolve(format!(
                "cannot extract to symlink {}",
                escape(dest.as_os_str().as_encoded_bytes())
            ))
        } else {
            CliError::Io {
                path: dest.to_path_buf(),
                source: io::Error::from(err),
            }
        }
    })?;
    let file = fs::File::from(fd);
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    let meta = file.metadata().map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.file_type().is_symlink() {
        return Err(CliError::Resolve(format!(
            "cannot extract to symlink {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    if !meta.is_file() {
        return Err(CliError::Resolve(format!(
            "cannot extract to non-regular file {}",
            escape(dest.as_os_str().as_encoded_bytes())
        )));
    }
    file.set_len(0).map_err(|source| CliError::Io {
        path: dest.to_path_buf(),
        source,
    })?;
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_extracted_file_nofollow(dest: &Path) -> Result<fs::File, CliError> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dest)
        .map_err(|source| CliError::Io {
            path: dest.to_path_buf(),
            source,
        })
}

fn disk_path(root: &Path, rel: &[u8]) -> Result<PathBuf, CliError> {
    let mut out = root.to_path_buf();
    for comp in rel.split(|&b| b == b'/') {
        if comp.is_empty() {
            continue;
        }
        let os = bytes_to_os(comp).ok_or(CliError::Kernel(KernelError::InvalidParams(
            "path is not valid Unicode on this platform",
        )))?;
        out.push(os);
    }
    Ok(out)
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(unix)]
fn bytes_to_os(bytes: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(bytes))
}

#[cfg(not(unix))]
fn bytes_to_os(bytes: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(bytes).ok().map(OsStr::new)
}

fn render_resolved(
    paths: &[Vec<u8>],
    mode: ResolutionMode<'_>,
    report: Option<&CheckoutReport>,
) -> String {
    let mut out = String::new();
    let how = match mode {
        ResolutionMode::Take(side) => format!("took {}", side.as_str()),
        ResolutionMode::MarkResolved => "marked resolved".to_owned(),
        ResolutionMode::Tool(tool) => format!("merged with {}", escape(tool.as_bytes())),
    };
    for path in paths {
        out.push_str(&format!("resolved {} ({how})\n", escape(path)));
    }
    if let Some(report) = report {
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
    }
    out
}

fn id_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let prefix: String = hex.chars().take(12).collect();
    format!("{}:{prefix}", id.alg().name())
}

fn after_snapshot(snapshot: Option<&ObjectId>, error: CliError) -> CliError {
    match snapshot {
        Some(op) => CliError::RecordedThenFailed {
            op: id_prefix(op),
            source: Box::new(error),
        },
        None => error,
    }
}
