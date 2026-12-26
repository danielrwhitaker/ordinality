//! `ord status` (Requirements 8.11, 10.8, 11.4).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io::Write;

use clap::Args;
use pqvcs_cli_core::wc::portable::portability_warnings;
use pqvcs_cli_git::{git::lfs, BridgeContextGitExt};
use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, MultiConflict, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::integrate::load_change;
use super::log::prefix;
use super::{open_index_read_only, BridgeContext, RunContext};
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::config::{self, FoundGitConfig, GitConfig};
use crate::git::refs::{self, GitState};
use crate::git::{index, submodule, MAX_EXPORT_MARKER_BYTES};
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::term::{Style, CHANGE_PREFIX, HEX_PREFIX, MIN_UNIQUE_PREFIX};
use crate::wc::conflict;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::{self, Warning};
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::tree::{TreeCache, TreeDiffEntry};

/// Arguments of `ord status`.
#[derive(Debug, Default, Args)]
pub struct StatusArgs {
    /// Inspect the working copy read-only without taking a snapshot or acquiring a write lock.
    #[arg(long)]
    pub no_snapshot: bool,
}

/// Snapshots the working copy and shows what changed.
pub fn status(args: &StatusArgs, ctx: &RunContext) -> Result<(), CliError> {
    status_with_output(args, ctx, |report| {
        status_render::print_status(report, ctx.is_json(), ctx)
    })
}

/// Snapshots the working copy and writes the rendered status output to `out`
/// instead of global standard output.
pub fn status_to_writer(
    args: &StatusArgs,
    ctx: &RunContext,
    out: &mut impl Write,
) -> Result<(), CliError> {
    status_with_output(args, ctx, |report| {
        status_render::write_status(report, ctx.is_json(), ctx, out)
    })
}

fn status_with_output(
    args: &StatusArgs,
    ctx: &RunContext,
    mut emit: impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let _git_guard = ctx.scope_git_executable();
    if args.no_snapshot {
        return status_read_only(ctx, emit);
    }
    let is_json = ctx.is_json();
    let repo = ctx.open_repo(LockMode::Write)?;
    let (mut idx, open_report) = OpIndex::open(&repo)?;
    let mut warnings = Vec::new();
    if open_report.discarded_tail_bytes != 0 {
        let warning = format!(
            "discarded {} bytes of an unacknowledged operation log tail into a sidecar file",
            open_report.discarded_tail_bytes
        );
        if is_json {
            warnings.push(warning);
        } else {
            ctx.presentation().warn(&warning);
        }
    }
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let ops_before = idx.ops().len();
    let snapshot = super::prepare_for_status(&repo, &mut idx, &signer, signer.verified_key_store());
    let snapshot_op = if idx.ops().len() == ops_before {
        None
    } else {
        idx.ops().last().map(|op| op.op_id.clone())
    };
    let (report, mut bridge) = match snapshot {
        Ok(prepared) => prepared,
        Err(source) => {
            return Err(match snapshot_op {
                Some(op) => CliError::RecordedThenFailed {
                    op: revision_prefix(&op),
                    source: Box::new(source),
                },
                None => source,
            });
        }
    };
    let result = (|| {
        emit_scan_warnings(&report, is_json, ctx, &mut warnings);
        if bridge.wc_state().is_none() {
            bridge.set_wc_state(WcState::load(&repo)?);
        }
        let status_report = collect_status(&repo, &idx, &report, &mut bridge, warnings)?;
        emit(&status_report)?;
        super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge))
    })();
    if let Err(source) = result {
        return Err(match snapshot_op {
            Some(op) => CliError::RecordedThenFailed {
                op: revision_prefix(&op),
                source: Box::new(source),
            },
            None => source,
        });
    }
    Ok(())
}

/// Inspects the working copy read-only without recording a snapshot, touching keys, or writing `.ord/`/`.git/`.
fn status_read_only(
    ctx: &RunContext,
    mut emit: impl FnMut(&StatusReport) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let is_json = ctx.is_json();
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = open_index_read_only(&repo)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan::scan_revision_with_store(&repo, &idx, &[], &overlay)?;
    let mut warnings = Vec::new();
    emit_scan_warnings(&scan.report, is_json, ctx, &mut warnings);
    let mut bridge = BridgeContext::default();
    bridge.set_wc_state(scan.state);
    let status_report = collect_status_with_store_and_view(
        &repo,
        &overlay,
        &idx,
        scan.changed.map(|(view, _)| view),
        &scan.report,
        &mut bridge,
        warnings,
    )?;
    emit(&status_report)
}

fn emit_scan_warnings(
    report: &scan::SnapshotReport,
    json: bool,
    ctx: &RunContext,
    warnings: &mut Vec<String>,
) {
    for warning in &report.warnings {
        if !matches!(warning, Warning::Portability { .. }) {
            let message = warning.to_string();
            if json {
                warnings.push(message);
            } else {
                ctx.presentation().warn(&message);
            }
        }
    }
}

struct ConflictItem {
    path: Vec<u8>,
    kind: &'static str,
    origin: Option<&'static str>,
    is_multi_sided: bool,
    sides_count: usize,
    bases_count: usize,
    current_label: &'static str,
    base_label: &'static str,
    other_label: &'static str,
    current_kind: &'static str,
    base_kind: &'static str,
    other_kind: &'static str,
}

struct PathReason {
    path: Vec<u8>,
    reason: Vec<u8>,
}

struct TooLargeItem {
    path: Vec<u8>,
    bytes: u64,
}

struct RescueItem {
    change_id: String,
    change_id_prefix: String,
    files_count: u64,
    summary: String,
}

struct PortabilityItem {
    path: Vec<u8>,
    reason: &'static str,
}

struct SubmoduleItem {
    path: Vec<u8>,
    description: String,
}

struct LfsMissingItem {
    path: Vec<u8>,
    oid_prefix: String,
    size: u64,
}

struct StatusReport {
    working_copy: String,
    working_copy_prefix: String,
    parent: Option<String>,
    parent_prefix: Option<String>,
    git: Option<(GitObservation, View)>,
    changes: Vec<PathChange>,
    conflicts: Vec<ConflictItem>,
    unmaterialized: Vec<PathReason>,
    pending: Vec<PathReason>,
    too_large: Vec<TooLargeItem>,
    submodules: Vec<SubmoduleItem>,
    lfs_missing: Vec<LfsMissingItem>,
    rescues: Vec<RescueItem>,
    portability: Vec<PortabilityItem>,
    warnings: Vec<String>,
}

#[cfg(test)]
fn render_status(
    repo: &Repo,
    idx: &OpIndex,
    report: &scan::SnapshotReport,
    bridge: &mut BridgeContext,
    style: Style,
) -> Result<String, CliError> {
    let status_report = collect_status(repo, idx, report, bridge, Vec::new())?;
    Ok(status_render::render_status_text(&status_report, style))
}

fn collect_status(
    repo: &Repo,
    idx: &OpIndex,
    report: &scan::SnapshotReport,
    bridge: &mut BridgeContext,
    warnings: Vec<String>,
) -> Result<StatusReport, CliError> {
    collect_status_with_store(repo, repo.store(), idx, report, bridge, warnings)
}

fn collect_status_with_store(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    report: &scan::SnapshotReport,
    bridge: &mut BridgeContext,
    warnings: Vec<String>,
) -> Result<StatusReport, CliError> {
    collect_status_with_store_and_view(repo, store, idx, None, report, bridge, warnings)
}

fn collect_status_with_store_and_view(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view_override: Option<View>,
    report: &scan::SnapshotReport,
    bridge: &mut BridgeContext,
    warnings: Vec<String>,
) -> Result<StatusReport, CliError> {
    let cache_view_change = view_override.is_none();
    let snapshot::ResolvedStatusSnapshot {
        view,
        change,
        mut cache,
        current_entries,
    } = snapshot::resolve_status_snapshot(repo, store, idx, view_override, bridge)?;
    let (parent_revision, parent_tree_id) = match change.parents.first() {
        Some(parent) => {
            let parent_change = load_change(store, parent)?;
            (Some(parent.clone()), Some(parent_change.tree))
        }
        None => (None, None),
    };
    let git = observe_git(repo, idx, bridge)?;
    let mut lazy_attrs = match &git {
        Some(GitObservation::Active { config, .. }) => {
            Some(LazyStatusAttributes::new(repo, &current_entries, config))
        }
        _ => None,
    };
    let loaded_state;
    let state = match bridge.wc_state() {
        Some(state) => state,
        None => {
            loaded_state = WcState::load(repo)?;
            &loaded_state
        }
    };
    let changes = match parent_tree_id.as_ref() {
        Some(parent_id) if parent_id == &change.tree => Vec::new(),
        Some(parent_id) => {
            let diff = cache.diff_trees(parent_id, &change.tree)?;
            changed_paths_from_diff(&mut cache, diff, lazy_attrs.as_mut())?
        }
        None => current_entries
            .keys()
            .map(|path| PathChange {
                path: path.clone(),
                kind: PathChangeKind::Added,
            })
            .collect(),
    };
    let mut conflicts = Vec::new();
    for (path, entry) in current_entries
        .iter()
        .filter(|(_, entry)| entry.kind == EntryKind::Conflict)
    {
        let conflict =
            MultiConflict::decode_any(&store.get(&entry.target)?).map_err(KernelError::from)?;
        let summary = conflict::summarize_multi(store, &conflict)?;
        let (current_label, base_label, other_label) = conflict::side_labels(summary.origin);
        conflicts.push(ConflictItem {
            path: path.clone(),
            kind: summary.kind.as_str(),
            origin: conflict::origin_label(summary.origin),
            is_multi_sided: summary.is_multi_sided(),
            sides_count: summary.adds.len(),
            bases_count: summary.bases.len(),
            current_label,
            base_label,
            other_label,
            current_kind: summary.current.kind_name,
            base_kind: summary.after.kind_name,
            other_kind: summary.before.kind_name,
        });
    }
    let tree_paths: Vec<&[u8]> = current_entries.keys().map(Vec::as_slice).collect();
    let portability = portability_warnings(repo.root(), &tree_paths)
        .into_iter()
        .map(|(path, problem)| PortabilityItem {
            path: path.to_vec(),
            reason: problem.reason(),
        })
        .collect();
    let rescues = rescue_items(repo, store, idx, &mut cache)?;
    let unmaterialized = state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Unmaterialized { reason, .. } => Some(PathReason {
                path: path.clone(),
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect();
    let pending = state
        .records
        .iter()
        .filter_map(|(path, record)| match &record.state {
            PathState::Pending { reason, .. } => Some(PathReason {
                path: path.clone(),
                reason: reason.clone(),
            }),
            _ => None,
        })
        .collect();
    let too_large = report
        .too_large
        .iter()
        .map(|(path, bytes)| TooLargeItem {
            path: path.clone(),
            bytes: *bytes,
        })
        .collect();
    let submodules = submodule::report(store, repo.root(), &current_entries)?
        .into_iter()
        .filter(|state| {
            !matches!(&state.worktree, submodule::SubmoduleWorktree::At(head) if *head == state.recorded)
        })
        .map(|state| SubmoduleItem {
            description: state.describe(),
            path: state.path,
        })
        .collect();
    let lfs_missing = if let Some(lazy) = lazy_attrs.as_mut() {
        if let Some((attrs, config)) = lazy.get(store)? {
            if attrs.has_lfs_filter() {
                let lfs_git_dir = crate::git::colocate::resolve_git_dirs(repo.root())
                    .map(|d| d.common_dir)
                    .unwrap_or_else(|_| repo.root().join(".git"));
                let storage_dir =
                    lfs::storage_dir(&lfs_git_dir, repo.root(), config.lfs_storage.as_deref());
                lfs::missing_objects_in(store, &storage_dir, &current_entries, attrs)?
                    .into_iter()
                    .map(|item| LfsMissingItem {
                        oid_prefix: prefix(&item.pointer.oid, 12).to_owned(),
                        size: item.pointer.size,
                        path: item.path,
                    })
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let working_copy = change.id.render();
    let working_copy_prefix = prefix(&working_copy, CHANGE_PREFIX).to_owned();
    let git_report = if cache_view_change {
        if let Some(view_id) = idx.current_view() {
            match git {
                Some(observation) => {
                    bridge.set_view_change(view_id.clone(), view.clone(), change);
                    Some((observation, view))
                }
                None => {
                    bridge.set_view_change(view_id.clone(), view, change);
                    None
                }
            }
        } else {
            git.map(|observation| (observation, view))
        }
    } else {
        git.map(|observation| (observation, view))
    };
    Ok(StatusReport {
        working_copy,
        working_copy_prefix,
        parent: parent_revision.as_ref().map(revision_full),
        parent_prefix: parent_revision.as_ref().map(revision_prefix),
        git: git_report,
        changes,
        conflicts,
        unmaterialized,
        pending,
        too_large,
        submodules,
        lfs_missing,
        rescues,
        portability,
        warnings,
    })
}

mod attributes;
#[cfg(test)]
use self::attributes::status_attributes;
use self::attributes::LazyStatusAttributes;

/// Upstream tracking status for the attached Git branch.
struct UpstreamStatus {
    /// Upstream ref name (with `refs/remotes/` stripped when applicable).
    name: Vec<u8>,
    /// Commits reachable from local branch but not upstream.
    ahead: u64,
    /// Commits reachable from upstream but not local branch.
    behind: u64,
}

/// What `ord status` learned about the colocated Git repository.
enum GitObservation {
    /// The Bridge can read Git.
    Active {
        /// Git's effective configuration.
        config: Box<GitConfig>,
        /// `HEAD` and the managed refs as Git has them now.
        state: GitState,
        /// Ahead/behind counts against the configured upstream ref, if any.
        upstream: Option<UpstreamStatus>,
        /// The Git operation in progress, if one blocks `HEAD` and the index.
        operation: Option<&'static str>,
        /// Paths skip-worktree because of Git's sparse checkout, not the Bridge.
        sparse: Vec<Vec<u8>>,
        /// Whether an earlier index update is still pending.
        pending_index: bool,
    },
    /// No supported Git binary is available.
    Unavailable(&'static str),
    /// Git's ownership check refused this repository.
    OwnershipRefused(String),
}

/// Reads the live colocated Git state for display, without writing anything,
/// reusing cached Git handles, config, ref state, and bridge marks from
/// `bridge` when already populated during `prepare`.
fn observe_git(
    repo: &Repo,
    idx: &OpIndex,
    bridge: &mut BridgeContext,
) -> Result<Option<GitObservation>, CliError> {
    if !bridge.is_colocated(repo) {
        return Ok(None);
    }
    let dot_git = bridge.validated_dot_git(repo)?;
    let (git, config) = match (bridge.take_git(), bridge.take_config()) {
        (Some(git), Some(config)) => (git, config),
        (Some(git), None) => match config::read(&git, repo) {
            Ok(config) => (git, config),
            Err(CliError::GitOwnershipRefused(message)) => {
                bridge.set_git(git);
                return Ok(Some(GitObservation::OwnershipRefused(message)));
            }
            Err(error) => {
                bridge.set_git(git);
                return Err(error);
            }
        },
        (None, Some(config)) => match Git::find(repo.root()) {
            Ok(git) => (git, config),
            Err(unavailable) => {
                bridge.set_config(config);
                return Ok(Some(GitObservation::Unavailable(unavailable.0)));
            }
        },
        (None, None) => {
            let found = if repo.lock_mode() == LockMode::Read {
                config::find_and_read_read_only(repo)
            } else {
                config::find_and_read(repo)
            };
            match found {
                Ok(FoundGitConfig::Ready(git, config)) => (git, *config),
                Ok(FoundGitConfig::Unavailable(unavailable)) => {
                    return Ok(Some(GitObservation::Unavailable(unavailable.0)));
                }
                Err(CliError::GitOwnershipRefused(message)) => {
                    return Ok(Some(GitObservation::OwnershipRefused(message)));
                }
                Err(error) => return Err(error),
            }
        }
    };
    let state = match bridge.git_state() {
        Some(state) => state.clone(),
        None => {
            if bridge.mapping(idx).is_none() {
                let loaded = crate::git::mapping::load(repo, idx)?;
                bridge.set_mapping(idx, loaded);
            }
            let mapping = bridge.mapping(idx);
            let state = refs::read_state_with_mapping(git.git_dir(), &config, &git, mapping)?;
            bridge.set_git_state(state.clone());
            state
        }
    };
    let upstream = observe_upstream(&git, &state);
    let operation = index::in_progress(git.git_dir())?;
    let sparse_file = bridge.sparse_checkout_exists(&dot_git);
    let sparse = if !config.sparse_checkout && !sparse_file {
        Vec::new()
    } else {
        let loaded_marked;
        let bridge_marked = match bridge.bridge_marked() {
            Some(marked) => marked,
            None => {
                loaded_marked = index::bridge_marked(repo)?;
                &loaded_marked
            }
        };
        let mut sparse: Vec<Vec<u8>> = index::sparse_paths(&git, &config)?
            .into_iter()
            .filter(|path| !bridge_marked.contains(path))
            .collect();
        sparse.sort();
        if bridge.bridge_marked().is_none() {
            bridge.set_bridge_marked(bridge_marked.clone());
        }
        sparse
    };
    let pending_index = if bridge.export_pending(repo) {
        pending_index_update(repo)?
    } else {
        false
    };
    bridge.set_git(git);
    bridge.set_config(config.clone());
    Ok(Some(GitObservation::Active {
        config: Box::new(config),
        state,
        upstream,
        operation,
        sparse,
        pending_index,
    }))
}

#[cfg(unix)]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(name))
}

#[cfg(not(unix))]
fn os_ref_name(name: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(name).ok().map(OsStr::new)
}

/// Computes ahead/behind commit counts for the attached local branch against
/// its configured Git upstream ref, returning `None` when no upstream is set
/// or the upstream ref does not exist locally yet.
fn observe_upstream(git: &Git, state: &GitState) -> Option<UpstreamStatus> {
    let HeadState::Attached(local_ref) = &state.head else {
        return None;
    };
    let local_oid = state.refs.get(local_ref)?;
    // Fast path: avoid spawning `git` on repositories with no branch upstream
    // tracking configured (preserves zero-child `ord status` on the no-change path).
    if let Ok(BoundedFile::Bytes(cfg)) = read_bounded(
        &git.git_dir().join("config"),
        crate::git::MAX_GIT_CONFIG_BYTES,
    ) {
        let lower = cfg.to_ascii_lowercase();
        let has_branch_section = lower.windows(b"[branch ".len()).any(|w| w == b"[branch ");
        let has_merge_key = lower.windows(b"merge".len()).any(|w| w == b"merge");
        if !has_branch_section || !has_merge_key {
            return None;
        }
    }
    let local_ref_os = os_ref_name(local_ref)?;
    let upstream_out = git
        .run(
            &[
                OsStr::new("for-each-ref"),
                OsStr::new("--format=%(upstream)"),
                OsStr::new("--"),
                local_ref_os,
            ],
            b"",
        )
        .ok()?;
    let upstream_ref = upstream_out
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    if upstream_ref.is_empty() {
        return None;
    }
    let upstream_oid = state.refs.get(upstream_ref)?;
    let display_name = upstream_ref
        .strip_prefix(b"refs/remotes/")
        .or_else(|| upstream_ref.strip_prefix(b"refs/heads/"))
        .unwrap_or(upstream_ref)
        .to_vec();
    if local_oid == upstream_oid {
        return Some(UpstreamStatus {
            name: display_name,
            ahead: 0,
            behind: 0,
        });
    }
    let range = format!(
        "{}...{}",
        hex::encode(local_oid.bytes()),
        hex::encode(upstream_oid.bytes())
    );
    let counts_out = git
        .run(
            &[
                OsStr::new("rev-list"),
                OsStr::new("--left-right"),
                OsStr::new("--count"),
                OsStr::new(&range),
            ],
            b"",
        )
        .ok()?;
    let line = std::str::from_utf8(&counts_out).ok()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let ahead: u64 = parts.next()?.parse().ok()?;
    let behind: u64 = parts.next()?.parse().ok()?;
    Some(UpstreamStatus {
        name: display_name,
        ahead,
        behind,
    })
}

/// Whether `.ord/git/export-pending` records a pending Git index update.
fn pending_index_update(repo: &Repo) -> Result<bool, CliError> {
    let path = repo.dir().join("git").join("export-pending");
    match read_bounded(&path, MAX_EXPORT_MARKER_BYTES) {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes
            .split(|byte| *byte == b'\n')
            .any(|line| line == b"index = pending")),
        Ok(BoundedFile::NotFound) => Ok(false),
        Ok(BoundedFile::NotRegular) => Err(CliError::GitData(
            ".ord/git/export-pending is not a regular file",
        )),
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData(
            ".ord/git/export-pending exceeds size limit",
        )),
        Err(source) => Err(CliError::Io { path, source }),
    }
}

/// Writes the `git:` section. Every byte string Git supplied is escaped.
fn render_git_section(
    out: &mut String,
    observation: &GitObservation,
    view: &View,
    rev_unique: &HashMap<String, usize>,
    style: Style,
) {
    line(out, &style.header("git:"));
    match observation {
        GitObservation::Unavailable(reason) => line(
            out,
            &format!(
                "  {} {reason}; install or repair Git 2.34 or newer, then run 'ord git sync'",
                style.warning("bridge off:")
            ),
        ),
        GitObservation::OwnershipRefused(message) => line(
            out,
            &format!(
                "  {} Git refused the repository ({}); review safe.directory, then run 'ord git sync'",
                style.warning("bridge off:"),
                escape(message.trim().as_bytes())
            ),
        ),
        GitObservation::Active {
            state,
            upstream,
            operation,
            sparse,
            pending_index,
            ..
        } => {
            render_git_head(out, state, upstream.as_ref(), style);
            render_parked_branches(out, state, view, rev_unique, style);
            if *pending_index {
                line(
                    out,
                    &format!(
                        "  {} it will retry at the start of the next command",
                        style.warning("index update: pending;")
                    ),
                );
            }
            if let Some(operation) = operation {
                line(
                    out,
                    &format!("  {}", style.warning(&format!("git {operation} in progress"))),
                );
            }
            if !sparse.is_empty() {
                line(out, &format!("  {}", style.warning("outside Git's sparse checkout:")));
                for path in sparse {
                    line(out, &format!("    {}", escape(path)));
                }
            }
        }
    }
}

fn format_upstream_tracking(upstream: &UpstreamStatus) -> String {
    let name = escape(&upstream.name);
    match (upstream.ahead, upstream.behind) {
        (0, 0) => format!("tracking {name}, up to date"),
        (ahead, 0) => format!("tracking {name}, ahead {ahead}"),
        (0, behind) => format!("tracking {name}, behind {behind}"),
        (ahead, behind) => format!("tracking {name}, ahead {ahead}, behind {behind}"),
    }
}

fn render_git_head(
    out: &mut String,
    state: &GitState,
    upstream: Option<&UpstreamStatus>,
    style: Style,
) {
    match &state.head {
        HeadState::Attached(name) => {
            let branch = name
                .strip_prefix(b"refs/heads/")
                .map_or(name.as_slice(), |branch| branch);
            if let Some(upstream) = upstream {
                line(
                    out,
                    &format!(
                        "  branch: {} ({})",
                        style.branch_badge(&escape(branch)),
                        format_upstream_tracking(upstream)
                    ),
                );
            } else {
                line(
                    out,
                    &format!("  branch: {}", style.branch_badge(&escape(branch))),
                );
            }
            match state.head_commit() {
                Some(id) => line(
                    out,
                    &format!("  HEAD: {}", style.revision_id_unique(&git_prefix(id))),
                ),
                None => line(out, &format!("  HEAD: {}", style.dim("none"))),
            }
        }
        HeadState::Detached(id) => {
            line(
                out,
                &format!(
                    "  detached HEAD: {}",
                    style.revision_id_unique(&git_prefix(id))
                ),
            );
        }
        HeadState::Unborn(name) => {
            let branch = name
                .strip_prefix(b"refs/heads/")
                .map_or(name.as_slice(), |branch| branch);
            line(
                out,
                &format!("  branch: {} (unborn)", style.branch_badge(&escape(branch))),
            );
            line(out, &format!("  HEAD: {}", style.dim("none")));
        }
    }
}

fn render_parked_branches(
    out: &mut String,
    state: &GitState,
    view: &View,
    rev_unique: &HashMap<String, usize>,
    style: Style,
) {
    for (name, revision) in view
        .branches()
        .iter()
        .filter(|(name, _)| name.starts_with(b"parked:"))
    {
        if let Some(refname) = parked_git_ref(name)
            && let Some(id) = state.refs.get(&refname)
        {
            line(
                out,
                &format!(
                    "  parked branch {}: {} {}",
                    style.branch_badge(&escape(name)),
                    escape(&refname),
                    style.revision_id_unique(&git_prefix(id))
                ),
            );
            continue;
        }
        let rev_hex = hex::encode(revision.digest());
        let rev_u = rev_unique
            .get(&rev_hex)
            .copied()
            .unwrap_or(MIN_UNIQUE_PREFIX);
        let styled_rev = format!(
            "{}:{}",
            revision.alg().name(),
            style.format_unique_prefix(
                prefix(&rev_hex, HEX_PREFIX),
                rev_u,
                Style::revision_id_unique,
            )
        );
        line(
            out,
            &format!(
                "  parked branch {}: revision {styled_rev} (no Git ref yet)",
                style.branch_badge(&escape(name)),
            ),
        );
    }
}

/// The Git ref name for a well-formed Parked_Branch `parked:<branch>:<n>`.
fn parked_git_ref(name: &[u8]) -> Option<Vec<u8>> {
    crate::git::drift::parked_ref_for_branch(name)
}

fn git_prefix(id: &GitId) -> String {
    prefix(&hex::encode(id.bytes()), HEX_PREFIX).to_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEndings {
    No,
    Only,
    GitIgnoresOnly,
}

#[derive(Debug)]
enum PathChangeKind {
    Added,
    Modified { line_endings: LineEndings },
    Deleted,
    KindChanged { from: EntryKind, to: EntryKind },
}

#[derive(Debug)]
struct PathChange {
    path: Vec<u8>,
    kind: PathChangeKind,
}

impl PathChange {
    fn render(&self, style: Style) -> String {
        let path = escape(&self.path);
        match self.kind {
            PathChangeKind::Added => format!("  {} {path}", style.added("added")),
            PathChangeKind::Modified { line_endings } => {
                let marker = style.modified("modified");
                match line_endings {
                    LineEndings::No => format!("  {marker} {path}"),
                    LineEndings::Only => {
                        format!("  {marker} {path} {}", style.dim("(line endings only)"))
                    }
                    LineEndings::GitIgnoresOnly => format!(
                        "  {marker} {path} {}",
                        style.dim("(line endings only (Git sees no change))")
                    ),
                }
            }
            PathChangeKind::Deleted => format!("  {} {path}", style.deleted("deleted")),
            PathChangeKind::KindChanged { from, to } => format!(
                "  {} {path} ({} -> {})",
                style.kind_changed("kind changed"),
                kind_name(from),
                kind_name(to)
            ),
        }
    }
}

fn classify_path_change(
    cache: &mut TreeCache<'_>,
    path: &[u8],
    before: Option<&Entry>,
    after: Option<&Entry>,
    git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Option<PathChangeKind>, CliError> {
    Ok(match (before, after) {
        (None, Some(_)) => Some(PathChangeKind::Added),
        (Some(_), None) => Some(PathChangeKind::Deleted),
        (Some(old), Some(new)) if old.kind != new.kind => Some(PathChangeKind::KindChanged {
            from: old.kind,
            to: new.kind,
        }),
        (Some(old), Some(new)) if old.target != new.target => Some(PathChangeKind::Modified {
            line_endings: line_endings(cache, path, old, new, git)?,
        }),
        _ => None,
    })
}

fn changed_paths_from_diff(
    cache: &mut TreeCache<'_>,
    diff: BTreeMap<Vec<u8>, TreeDiffEntry>,
    mut git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Vec<PathChange>, CliError> {
    let mut out = Vec::new();
    for (path, TreeDiffEntry { old, new }) in diff {
        let before = match old {
            Some(entry) if !cache.is_empty_dir_entry(&entry)? => Some(entry),
            _ => None,
        };
        let after = match new {
            Some(entry) if !cache.is_empty_dir_entry(&entry)? => Some(entry),
            _ => None,
        };
        if let Some(kind) = classify_path_change(
            cache,
            &path,
            before.as_ref(),
            after.as_ref(),
            git.as_deref_mut(),
        )? {
            out.push(PathChange { path, kind });
        }
    }
    Ok(out)
}

#[cfg(test)]
fn changed_paths(
    repo: &Repo,
    parent: &BTreeMap<Vec<u8>, Entry>,
    current: &BTreeMap<Vec<u8>, Entry>,
    mut git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<Vec<PathChange>, CliError> {
    let paths: BTreeSet<Vec<u8>> = parent.keys().chain(current.keys()).cloned().collect();
    let mut cache = TreeCache::new(repo.store());
    let mut out = Vec::new();
    for path in paths {
        if let Some(kind) = classify_path_change(
            &mut cache,
            &path,
            parent.get(&path),
            current.get(&path),
            git.as_deref_mut(),
        )? {
            out.push(PathChange { path, kind });
        }
    }
    Ok(out)
}

fn line_endings(
    cache: &mut TreeCache<'_>,
    path: &[u8],
    old: &Entry,
    new: &Entry,
    git: Option<&mut LazyStatusAttributes<'_>>,
) -> Result<LineEndings, CliError> {
    let file_kind = |kind| matches!(kind, EntryKind::File | EntryKind::Executable);
    if !file_kind(old.kind) || !file_kind(new.kind) {
        return Ok(LineEndings::No);
    }
    let store = cache.store();
    let Ok(before) = open_file(store, &old.target) else {
        return Ok(LineEndings::No);
    };
    let Ok(after) = open_file(store, &new.target) else {
        return Ok(LineEndings::No);
    };
    if !crlf::lengths_compatible(before.total_length(), after.total_length()) {
        return Ok(LineEndings::No);
    }
    if !crlf::readers_differ_only_in_crlf(before, after).unwrap_or(false) {
        return Ok(LineEndings::No);
    }
    if let Some(lazy) = git
        && let Some((attrs, config)) = lazy.get(store)?
    {
        let (Ok(before), Ok(after)) =
            (read_file(store, &old.target), read_file(store, &new.target))
        else {
            return Ok(LineEndings::No);
        };
        if crlf::clean_removes_difference(attrs, config, path, &before, &after) == Some(true) {
            return Ok(LineEndings::GitIgnoresOnly);
        }
    }
    Ok(LineEndings::Only)
}

fn kind_name(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable file",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn rescue_items(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    cache: &mut TreeCache<'_>,
) -> Result<Vec<RescueItem>, CliError> {
    let mut out = Vec::new();
    for op in idx.ops().iter().filter(|op| op.op_type == op_type::RESCUE) {
        for revision in &op.created {
            let change = load_change(store, revision)?;
            let count = match &op.input_view {
                Some(input_view) => {
                    let before_view = load_view(store, input_view)?;
                    let before_wc = repo
                        .workspace_working_copy(&before_view)
                        .unwrap_or(&before_view.working_copy);
                    let before_change = load_change(store, before_wc)?;
                    let mut changed = BTreeSet::new();
                    cache.diff_paths_into(&before_change.tree, &change.tree, &mut changed)?;
                    changed.len()
                }
                None => 0,
            };
            let change_id = change.id.render();
            let change_id_prefix = prefix(&change_id, CHANGE_PREFIX).to_owned();
            let files_count = u64::try_from(count).unwrap_or(u64::MAX);
            out.push(RescueItem {
                change_id,
                summary: format!("rescued {count} files into {change_id_prefix}"),
                change_id_prefix,
                files_count,
            });
        }
    }
    Ok(out)
}

fn revision_full(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

fn revision_prefix(id: &ObjectId) -> String {
    let hex = hex::encode(id.digest());
    let p = prefix(&hex, HEX_PREFIX);
    format!("{}:{p}", id.alg().name())
}

fn line(out: &mut String, text: &str) {
    out.push_str(text);
    out.push('\n');
}

mod crlf;
#[cfg(test)]
mod lfs_tests;
mod snapshot;
#[cfg(test)]
mod snapshot_reuse_tests;
mod status_json;
mod status_render;
#[cfg(test)]
mod tests;
