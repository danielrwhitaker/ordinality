//! `ord log [-n N] [-r REV] [PATHS...] | [--ops]` (Requirements 15.1 to 15.3).
//!
//! Takes the repository's shared lock and takes no Snapshot, so it never
//! writes anything and can run next to other readers.
//!
//! - Without `--ops`: the Revisions from the Working_Copy_Change back along
//!   first parents, each with its Change_ID prefix, Revision prefix, time,
//!   signer and description. A Revision's signer is the signer of the
//!   Operation that created it.
//! - With `--ops`: every Operation, newest first, with its Op_ID prefix,
//!   time, type, signer and whether it is undone.
//!
//! A signer is shown as `you <Key_ID prefix>` for this computer's Device_Key,
//! `other device <Key_ID prefix>` for any other key, or `agent <Run_ID prefix>
//! <workload>` for an Operation signed under an Agent_Run. Rescue and run
//! closed Operations carry their name, and so do the Revisions they created.
//! Descriptions and workload IDs are untrusted bytes, so they are shown
//! through [`escape`] (Requirement 18.3).
//!
//! This command reads; it does not verify. A tampered Operation_Log can name
//! a signer it was not signed by, and `ord verify` is what finds that.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitSyncRecord, Origin};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::{op_type, DelegationRecord, LocalOperationRecord, StoredRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::{device_entry_name, KeyStore, KeyStoreError};

use super::log_graph::{self, GraphNode};
use super::tree_path::{self, TreeEntry};
use crate::display::escape;
use crate::error::CliError;
use crate::git::mapping::{self, Mapping};
use crate::keys::delegation_path;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset::{self, RevsetContext};

/// Hex digits of a Revision, Op_ID or Key_ID prefix. Longer than the shortest
/// prefix `ord` accepts (Requirements 11.6, 12.3), so a shown prefix resolves.
pub(crate) const HEX_PREFIX: usize = 12;
/// Letters of a Change_ID prefix (at least 4 are accepted; Requirement 11.6).
const CHANGE_PREFIX: usize = 8;
/// Hex digits of a Run_ID prefix.
pub(crate) const RUN_PREFIX: usize = 8;
/// Largest Delegation file read. A composite Delegation is about 6 KB.
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// Arguments of `ord log`.
#[derive(Debug, Args)]
pub struct LogArgs {
    /// Show at most this many entries.
    #[arg(short = 'n')]
    pub count: Option<u64>,
    /// List Operations instead of Revisions.
    #[arg(long)]
    pub ops: bool,
    /// Revision or revset expression to list (defaults to `@`).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with = "ops"
    )]
    pub revision: Option<String>,
    /// Show revisions reachable from `@` and all local branches.
    #[arg(long, conflicts_with = "ops")]
    pub all: bool,
    /// Print flat revision lines without the ASCII DAG graph.
    #[arg(long = "no-graph", conflicts_with = "ops")]
    pub no_graph: bool,
    /// Show only revisions whose description contains TEXT.
    #[arg(long, value_name = "TEXT", conflicts_with = "ops")]
    pub grep: Option<String>,
    /// Show only revisions whose signer or Git author contains TEXT.
    #[arg(long, value_name = "TEXT", conflicts_with = "ops")]
    pub author: Option<String>,
    /// Show only revisions where at least one of these paths changed.
    #[arg(value_name = "PATH", conflicts_with = "ops")]
    pub paths: Vec<PathBuf>,
}

/// Lists Revisions or Operations (Requirements 15.1 to 15.3).
pub fn log(args: &LogArgs) -> Result<(), CliError> {
    let cwd = std::env::current_dir().map_err(|e| io_err(PathBuf::from("."), e))?;
    let repo = Repo::open(&cwd, LockMode::Read)?;
    let paths: Vec<Vec<Vec<u8>>> = args
        .paths
        .iter()
        .map(|path| tree_path::repo_names(repo.root(), &cwd, path))
        .collect::<Result<_, _>>()?;
    let idx = open_index(&repo)?;
    let mut listing = Listing::open(&repo, &idx, warn_unreadable_key)?;
    let limit = args
        .count
        .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let text = if args.ops {
        listing.operations(limit)
    } else {
        let query = RevisionQuery {
            limit,
            revision: args.revision.as_deref(),
            all: args.all,
            no_graph: args.no_graph,
            grep: args.grep.as_deref(),
            author: args.author.as_deref(),
            paths: &paths,
        };
        listing.revisions(&query)?
    };
    print(&text)
}

struct RevisionQuery<'a> {
    limit: usize,
    revision: Option<&'a str>,
    all: bool,
    no_graph: bool,
    grep: Option<&'a str>,
    author: Option<&'a str>,
    paths: &'a [Vec<Vec<u8>>],
}

/// Replays the Operation_Log for a listing without changing it, so it works
/// on a read-only repository. A missing or unreadable log is an error, not an
/// empty listing that would hide a damaged repository. A torn tail is left
/// for the next writing command to recover, with a warning.
pub(crate) fn open_index(repo: &Repo) -> Result<OpIndex, CliError> {
    let (idx, report) = OpIndex::open_read_only(repo)?;
    if report.unrecovered_tail_bytes > 0 {
        eprintln!(
            "ord: warning: the operation log ends in {} bytes of an unfinished operation, not shown; \
             the next command that writes moves them to a sidecar",
            report.unrecovered_tail_bytes
        );
    }
    Ok(idx)
}

/// What an Operation type is called in listings.
pub(crate) fn type_name(t: u64) -> String {
    match t {
        op_type::INIT => "init",
        op_type::SNAPSHOT => "snapshot",
        op_type::SAVE => "save",
        op_type::UNDO => "undo",
        op_type::RESTORE => "restore",
        op_type::RUN_START => "run start",
        op_type::RUN_END => "run end",
        op_type::UNDO_RUN => "undo run",
        op_type::RESCUE => "rescue",
        op_type::RUN_CLOSED => "run closed",
        op_type::GIT_IMPORT => "git import",
        op_type::GIT_EXPORT => "git export",
        other => return format!("type {other}"),
    }
    .to_owned()
}

/// The first `n` characters of `s`, all of it when it is shorter. `s` is
/// ASCII (hex or Change_ID letters).
pub(crate) fn prefix(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or(s)
}

/// `bytes` as lowercase hex, cut to `n` digits.
pub(crate) fn hex_prefix(bytes: &[u8], n: usize) -> String {
    prefix(&hex::encode(bytes), n).to_owned()
}

/// The Device_Key entry's algorithm for `profile` in this build (as
/// `current_signer` picks it).
pub(crate) fn device_algorithm(profile: Profile) -> SigAlgorithm {
    match profile {
        Profile::Default => default_composite_algorithm(),
        Profile::Strict => SigAlgorithm::MlDsa87,
    }
}

/// This computer's Device_Key for `repo`, if it has one: its Key_ID and
/// algorithm, with the key store it came from. Never creates a key.
pub(crate) fn device_key(
    repo: &Repo,
    store: &KeyStore,
) -> Result<Option<(KeyId, SigAlgorithm)>, KeyStoreError> {
    let entry = device_entry_name(device_algorithm(repo.config().profile));
    Ok(store
        .load(entry)?
        .map(|secret| (secret.key_id(), secret.alg())))
}

/// The Device_Key's Key_ID for labels, or `None` with a warning when the key
/// can't be read: a log is still worth showing without "you".
pub(crate) fn warn_unreadable_key(repo: &Repo) -> Option<KeyId> {
    let found = KeyStore::device_default().and_then(|store| device_key(repo, &store));
    match found {
        Ok(key) => key.map(|(id, _)| id),
        Err(e) => {
            eprintln!("ord: warning: can't read the device key, so no signer is shown as you: {e}");
            None
        }
    }
}

/// Writes `text` to standard output. A closed pipe (`ord log | head`) ends
/// the output quietly.
pub(crate) fn print(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
            Err(io_err(PathBuf::from("standard output"), e))
        }
        _ => Ok(()),
    }
}

pub(crate) fn io_err(path: PathBuf, source: io::Error) -> CliError {
    CliError::Io { path, source }
}

struct OperationDetails {
    time: u64,
    delegation: Option<Vec<u8>>,
    outputs: Vec<ObjectId>,
}

struct ObservedIdentity {
    author: Vec<u8>,
    committer: Vec<u8>,
}

struct GitOperationInfo {
    commits: usize,
    /// Refs that differ from the previous Git_Sync_Record. A record holds
    /// every live ref, so this includes moves made in Git, not only the
    /// ref updates this Operation applied.
    refs_since_previous_sync: Vec<Vec<u8>>,
}

/// A repository opened for listing: the replayed Operation_Log, plus what
/// the index doesn't keep (each Operation's time, Delegation and outputs).
pub(crate) struct Listing<'a> {
    repo: &'a Repo,
    idx: &'a OpIndex,
    /// This computer's Device_Key, when it has one.
    you: Option<KeyId>,
    /// Per Operation position: its client time, Delegation's Entry_ID and outputs.
    details: Vec<OperationDetails>,
    /// Workload IDs by Run_ID, `None` when the run's Delegation can't vouch
    /// for one.
    workloads: HashMap<Vec<u8>, Option<Vec<u8>>>,
    /// The Git correspondence reconstructed from all Git sync Operations.
    mapping: Mapping,
    /// Git author and committer claims for Git_Observed_Revisions.
    observed: HashMap<ObjectId, ObservedIdentity>,
    /// Import/export information by Operation position.
    git_operations: HashMap<usize, GitOperationInfo>,
}

impl<'a> Listing<'a> {
    /// Reads each Operation's time and Delegation from the index's replay;
    /// `find_you` supplies the Device_Key's Key_ID.
    pub(crate) fn open(
        repo: &'a Repo,
        idx: &'a OpIndex,
        find_you: impl FnOnce(&Repo) -> Option<KeyId>,
    ) -> Result<Self, CliError> {
        let mut details = Vec::with_capacity(idx.records().len());
        for (position, stored) in idx.records().iter().enumerate() {
            let corrupt = || KernelError::Corrupt {
                index: u64::try_from(position).unwrap_or(u64::MAX),
            };
            let record = stored
                .to_signed::<LocalOperationRecord>()
                .and_then(|signed| signed.decode_record())
                .map_err(|_| corrupt())?;
            let LocalOperationRecord {
                client_time,
                delegation,
                outputs,
                ..
            } = record;
            details.push(OperationDetails {
                time: client_time,
                delegation,
                outputs,
            });
        }
        let mapping = mapping::load(repo, idx)?;
        let mut syncs = Vec::new();
        for op in idx.ops() {
            if !matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
                continue;
            }
            let sync_id = details
                .get(op.position)
                .and_then(|details| details.outputs.get(1))
                .ok_or(CliError::GitData(
                    "git sync operation has no Git_Sync_Record output",
                ))?;
            let sync =
                GitSyncRecord::decode(&repo.store().get(sync_id)?).map_err(KernelError::from)?;
            syncs.push((op.position, sync));
        }
        let mut observed = HashMap::new();
        let mut git_operations = HashMap::new();
        let mut previous: Option<&GitSyncRecord> = None;
        for (position, sync) in &syncs {
            for commit_id in &sync.commits {
                let commit = GitCommitRecord::decode(&repo.store().get(commit_id)?)
                    .map_err(KernelError::from)?;
                if commit.origin != Origin::Observed {
                    continue;
                }
                let parsed =
                    parse_commit_body(sync.format, &commit.body).map_err(KernelError::from)?;
                observed
                    .entry(commit.revision.clone())
                    .or_insert(ObservedIdentity {
                        author: parsed.author.to_vec(),
                        committer: parsed.committer.to_vec(),
                    });
            }
            git_operations.insert(
                *position,
                GitOperationInfo {
                    commits: sync.commits.len(),
                    refs_since_previous_sync: changed_git_refs(previous, sync),
                },
            );
            previous = Some(sync);
        }
        Ok(Self {
            repo,
            idx,
            you: find_you(repo),
            details,
            workloads: HashMap::new(),
            mapping,
            observed,
            git_operations,
        })
    }

    /// Revisions matching `query` in deterministic topological DAG order,
    /// rendered with an ASCII DAG graph by default or flat lines with
    /// `--no-graph`.
    fn revisions(&mut self, query: &RevisionQuery<'_>) -> Result<String, CliError> {
        let view = self.view()?;
        let mut selected = if query.all {
            let mut set = revset::all_reachable(self.repo, self.idx)?;
            if let Some(expr) = query.revision {
                let extra = revset::resolve_log_set(self.repo, self.idx, expr, self)?;
                set.extend(extra);
            }
            set
        } else if let Some(expr) = query.revision {
            revset::resolve_log_set(self.repo, self.idx, expr, self)?
        } else {
            match &view {
                Some(view) => revset::ancestors_of(self.repo, [view.working_copy.clone()])?,
                None => return Ok(String::new()),
            }
        };

        if query.limit == 0 || selected.is_empty() {
            return Ok(String::new());
        }

        let mut changes: HashMap<ObjectId, Change> = HashMap::with_capacity(selected.len());
        for id in &selected {
            let change = self.change(id)?;
            changes.insert(id.clone(), change);
        }

        if let Some(grep) = query.grep {
            let needle = grep.to_lowercase();
            selected.retain(|id| {
                changes.get(id).is_some_and(|change| {
                    escape(&change.description).to_lowercase().contains(&needle)
                })
            });
        }

        if let Some(author) = query.author {
            let needle = author.to_lowercase();
            let mut kept = HashSet::with_capacity(selected.len());
            for id in selected {
                let fields = self.author_fields(&id)?;
                if fields
                    .iter()
                    .any(|field| field.to_lowercase().contains(&needle))
                {
                    kept.insert(id);
                }
            }
            selected = kept;
        }

        if !query.paths.is_empty() && !selected.is_empty() {
            let mut path_cache: HashMap<ObjectId, Vec<TreeEntry>> = HashMap::new();
            let mut kept = HashSet::with_capacity(selected.len());
            for id in &selected {
                let Some((tree, parents)) = changes
                    .get(id)
                    .map(|change| (change.tree.clone(), change.parents.clone()))
                else {
                    continue;
                };
                let here = cached_lookup_paths(self.repo, &tree, query.paths, &mut path_cache)?;
                let changed = if parents.is_empty() {
                    here.iter().any(Option::is_some)
                } else {
                    let mut differs_from_all = true;
                    for parent_id in &parents {
                        let parent_tree = if let Some(p) = changes.get(parent_id) {
                            p.tree.clone()
                        } else {
                            let p = self.change(parent_id)?;
                            let tree = p.tree.clone();
                            changes.insert(parent_id.clone(), p);
                            tree
                        };
                        let before = cached_lookup_paths(
                            self.repo,
                            &parent_tree,
                            query.paths,
                            &mut path_cache,
                        )?;
                        if !here.iter().zip(&before).any(|(h, b)| h != b) {
                            differs_from_all = false;
                            break;
                        }
                    }
                    differs_from_all
                };
                if changed {
                    kept.insert(id.clone());
                }
            }
            selected = kept;
        }

        if selected.is_empty() {
            return Ok(String::new());
        }

        // Compute effective parent edges within `selected` (nearest selected
        // ancestors), preserving edges when intermediate revisions are filtered.
        let mut effective_parents: HashMap<ObjectId, Vec<ObjectId>> =
            HashMap::with_capacity(selected.len());
        for id in &selected {
            let parents = find_effective_parents(self.repo, id, &selected, &mut changes)?;
            effective_parents.insert(id.clone(), parents);
        }

        let working_copy = view.as_ref().map(|v| v.working_copy.clone());
        let mut ordered = topo_sort_revisions(
            &selected,
            &effective_parents,
            &changes,
            self.idx,
            working_copy.as_ref(),
        );
        ordered.truncate(query.limit);

        if query.no_graph {
            let mut out = String::new();
            for id in &ordered {
                let Some(change) = changes.get(id) else {
                    continue;
                };
                let marker = if working_copy.as_ref() == Some(id) {
                    '@'
                } else {
                    ' '
                };
                let row = self.revision_row(id, change);
                let _ = writeln!(out, "{marker} {row}");
            }
            return Ok(out);
        }

        let mut branch_map: HashMap<ObjectId, Vec<String>> = HashMap::new();
        if let Some(view) = &view {
            for (name, rev) in view.branches() {
                branch_map
                    .entry(rev.clone())
                    .or_default()
                    .push(escape(name));
            }
        }

        let displayed_set: HashSet<&ObjectId> = ordered.iter().collect();
        let mut nodes = Vec::with_capacity(ordered.len());
        for id in &ordered {
            let Some(change) = changes.get(id) else {
                continue;
            };
            let branches = branch_map.get(id).map_or(&[][..], Vec::as_slice);
            let row = self.revision_row_with_branches(id, change, branches);
            let parents = effective_parents.get(id).map_or_else(Vec::new, |ps| {
                ps.iter()
                    .filter(|p| displayed_set.contains(*p))
                    .cloned()
                    .collect()
            });
            nodes.push(GraphNode {
                id: id.clone(),
                parents,
                is_working_copy: working_copy.as_ref() == Some(id),
                row,
            });
        }
        Ok(log_graph::render(&nodes))
    }

    /// Every Operation, newest first, at most `limit`.
    fn operations(&mut self, limit: usize) -> String {
        let mut out = String::new();
        for op in self.idx.ops().iter().rev().take(limit) {
            let time = self.time(op);
            let signer = self.signer(op);
            let git = self
                .git_operations
                .get(&op.position)
                .map_or_else(String::new, |info| {
                    format!("  {}", render_git_operation(op.op_type, info))
                });
            let undone = if op.undone { "  (undone)" } else { "" };
            let _ = writeln!(
                out,
                "{}  {}  {:<10}  {}{}{}",
                hex_prefix(op.op_id.digest(), HEX_PREFIX),
                format_time(time),
                type_name(op.op_type),
                signer,
                git,
                undone
            );
        }
        out
    }

    /// `<Change_ID prefix> <Revision prefix> <time> <signer>[ [tag]]  <description>`
    /// for a Revision.
    pub(crate) fn revision_row(&mut self, id: &ObjectId, change: &Change) -> String {
        self.revision_row_with_branches(id, change, &[])
    }

    /// Formats a revision row with optional escaped branch decorations from
    /// `View::branches`.
    fn revision_row_with_branches(
        &mut self,
        id: &ObjectId,
        change: &Change,
        branches: &[String],
    ) -> String {
        let (time, signer, tag) = self.revision_origin(id, change);
        let git = self
            .mapping
            .git_for_revision(id)
            .map_or_else(String::new, |git| {
                format!(" git:{}", hex_prefix(git.bytes(), HEX_PREFIX))
            });
        let branch_badge = if branches.is_empty() {
            String::new()
        } else {
            format!(" [{}]", branches.join(", "))
        };
        let mut row = format!(
            "{} {}{} {} {}{}{}",
            prefix(&change.id.render(), CHANGE_PREFIX),
            hex_prefix(id.digest(), HEX_PREFIX),
            git,
            format_time(time),
            signer,
            tag,
            branch_badge,
        );
        if let Some(identity) = self.observed.get(id) {
            row.push_str("  git author ");
            row.push_str(&escape(&identity.author));
            row.push_str(" (unverified); git committer ");
            row.push_str(&escape(&identity.committer));
            row.push_str(" (unverified)");
        }
        // Nothing follows an empty description, so no line ends in spaces
        // that could be mistaken for part of one.
        if !change.description.is_empty() {
            row.push_str("  ");
            row.push_str(&escape(&change.description));
        }
        row
    }

    /// The time, signer and tag of a Revision: its own time, and the signer
    /// of the Operation that created it. The tag names a rescue or run closed
    /// Operation.
    pub(crate) fn revision_origin(
        &mut self,
        id: &ObjectId,
        change: &Change,
    ) -> (u64, String, &'static str) {
        let Some(op) = self.idx.creator(id) else {
            return (change.time, "unknown signer".to_owned(), "");
        };
        let tag = match op.op_type {
            op_type::RESCUE => " [rescue]",
            op_type::RUN_CLOSED => " [run closed]",
            _ => "",
        };
        (change.time, self.signer(op), tag)
    }

    /// An Operation's signer as listings show it (Requirement 15.2).
    pub(crate) fn signer(&mut self, op: &IndexedOp) -> String {
        if let Some(run) = &op.run {
            let run_prefix = hex_prefix(run, RUN_PREFIX);
            return match self.workload(op, run) {
                Some(workload) => format!("agent {run_prefix} {}", escape(&workload)),
                None => format!("agent {run_prefix} (workload unknown)"),
            };
        }
        let key = hex_prefix(op.signer.as_bytes(), HEX_PREFIX);
        if self.you.as_ref() == Some(&op.signer) {
            format!("you {key}")
        } else {
            format!("other device {key}")
        }
    }

    /// The workload ID of the Delegation `op` names, read from the run's
    /// `delegation` file, if that file is the one `op` names.
    fn workload(&mut self, op: &IndexedOp, run: &[u8]) -> Option<Vec<u8>> {
        if let Some(known) = self.workloads.get(run) {
            return known.clone();
        }
        let named = self
            .details
            .get(op.position)
            .and_then(|d| d.delegation.as_ref());
        let found = named.and_then(|named| read_workload(self.repo, run, named));
        self.workloads.insert(run.to_vec(), found.clone());
        found
    }

    /// An Operation's client time.
    pub(crate) fn time(&self, op: &IndexedOp) -> u64 {
        self.details.get(op.position).map_or(0, |d| d.time)
    }

    /// The current View, or `None` when the log is empty.
    pub(crate) fn view(&self) -> Result<Option<View>, CliError> {
        let Some(id) = self.idx.current_view() else {
            return Ok(None);
        };
        let bytes = self.repo.store().get(id)?;
        Ok(Some(View::decode(&bytes).map_err(KernelError::from)?))
    }

    /// The Change stored at `id`.
    pub(crate) fn change(&self, id: &ObjectId) -> Result<Change, CliError> {
        let bytes = self.repo.store().get(id)?;
        Ok(Change::decode(&bytes).map_err(KernelError::from)?)
    }
}

/// Looks up every requested path in `root`, caching results by tree ID.
fn cached_lookup_paths(
    repo: &Repo,
    root: &ObjectId,
    paths: &[Vec<Vec<u8>>],
    cache: &mut HashMap<ObjectId, Vec<TreeEntry>>,
) -> Result<Vec<TreeEntry>, CliError> {
    if let Some(entries) = cache.get(root) {
        return Ok(entries.clone());
    }
    let entries: Vec<TreeEntry> = paths
        .iter()
        .map(|names| tree_path::lookup(repo, root, names))
        .collect::<Result<_, _>>()?;
    cache.insert(root.clone(), entries.clone());
    Ok(entries)
}

impl RevsetContext for Listing<'_> {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        let change = self.change(id)?;
        let (_, signer, _) = self.revision_origin(id, &change);
        let mut fields = vec![signer];
        if let Some(identity) = self.observed.get(id) {
            fields.push(escape(&identity.author));
        }
        Ok(fields)
    }
}

/// Finds nearest ancestors of `id` that belong to `selected`, preserving
/// `Change.parents` order and avoiding transitive walk past selected nodes.
fn find_effective_parents(
    repo: &Repo,
    id: &ObjectId,
    selected: &HashSet<ObjectId>,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<Vec<ObjectId>, CliError> {
    let direct_parents = changes.get(id).map_or_else(Vec::new, |c| c.parents.clone());
    let mut visited: HashSet<ObjectId> = HashSet::new();
    let mut queue: VecDeque<ObjectId> = direct_parents.into_iter().collect();
    let mut result: Vec<ObjectId> = Vec::new();
    while let Some(cand) = queue.pop_front() {
        if !visited.insert(cand.clone()) {
            continue;
        }
        if selected.contains(&cand) {
            result.push(cand);
            continue;
        }
        let next_parents = if let Some(change) = changes.get(&cand) {
            change.parents.clone()
        } else {
            let bytes = repo.store().get(&cand)?;
            let change = Change::decode(&bytes).map_err(KernelError::from)?;
            let ps = change.parents.clone();
            changes.insert(cand, change);
            ps
        };
        for p in next_parents {
            if !visited.contains(&p) {
                queue.push_back(p);
            }
        }
    }
    Ok(result)
}

#[derive(Clone, Eq, PartialEq)]
struct TopoKey {
    time: u64,
    is_working_copy: bool,
    op_position: Option<usize>,
    id: ObjectId,
}

impl Ord for TopoKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.time
            .cmp(&other.time)
            .then_with(|| self.is_working_copy.cmp(&other.is_working_copy))
            .then_with(|| self.op_position.cmp(&other.op_position))
            .then_with(|| self.id.digest().cmp(other.id.digest()))
    }
}

impl PartialOrd for TopoKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic topological sort (children before parents) using Kahn's
/// algorithm with a max-heap keyed by timestamp, working-copy status,
/// operation-log position, and Object_ID digest.
fn topo_sort_revisions(
    selected: &HashSet<ObjectId>,
    effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
    changes: &HashMap<ObjectId, Change>,
    idx: &OpIndex,
    working_copy: Option<&ObjectId>,
) -> Vec<ObjectId> {
    let mut in_degree: HashMap<ObjectId, usize> = HashMap::with_capacity(selected.len());
    for id in selected {
        in_degree.insert(id.clone(), 0);
    }
    for parents in effective_parents.values() {
        for parent in parents {
            if let Some(deg) = in_degree.get_mut(parent) {
                *deg = deg.saturating_add(1);
            }
        }
    }

    let make_key = |id: &ObjectId| TopoKey {
        time: changes.get(id).map_or(0, |c| c.time),
        is_working_copy: working_copy == Some(id),
        op_position: idx.creator(id).map(|op| op.position),
        id: id.clone(),
    };

    let mut heap: BinaryHeap<TopoKey> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            heap.push(make_key(id));
        }
    }

    let mut ordered = Vec::with_capacity(selected.len());
    while let Some(key) = heap.pop() {
        let id = key.id;
        ordered.push(id.clone());
        if let Some(parents) = effective_parents.get(&id) {
            for parent in parents {
                if let Some(deg) = in_degree.get_mut(parent) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        heap.push(make_key(parent));
                    }
                }
            }
        }
    }

    // Defensive fallback if a damaged repository contains a parent cycle:
    // emit remaining nodes deterministically without looping.
    if ordered.len() < selected.len() {
        let emitted: HashSet<&ObjectId> = ordered.iter().collect();
        let mut remaining: Vec<TopoKey> = selected
            .iter()
            .filter(|id| !emitted.contains(id))
            .map(make_key)
            .collect();
        remaining.sort_by(|a, b| b.cmp(a));
        ordered.extend(remaining.into_iter().map(|k| k.id));
    }

    ordered
}

/// The refs whose state differs between the previous Git sync and `current`.
/// `HEAD` is included as a Managed_Ref. Without a previous sync, everything
/// the first record holds changed from nothing. Records hold every live ref,
/// so this is not limited to refs the Operation itself updated.
fn changed_git_refs(previous: Option<&GitSyncRecord>, current: &GitSyncRecord) -> Vec<Vec<u8>> {
    let before: BTreeMap<&[u8], _> = previous.map_or_else(BTreeMap::new, |sync| {
        sync.refs()
            .iter()
            .map(|(name, id)| (name.as_slice(), id))
            .collect()
    });
    let after: BTreeMap<&[u8], _> = current
        .refs()
        .iter()
        .map(|(name, id)| (name.as_slice(), id))
        .collect();
    let mut refs: Vec<Vec<u8>> = after
        .iter()
        .filter(|(name, id)| before.get(*name) != Some(*id))
        .map(|(name, _)| (*name).to_vec())
        .chain(
            before
                .keys()
                .filter(|name| !after.contains_key(*name))
                .map(|name| (*name).to_vec()),
        )
        .collect();
    refs.sort();
    if previous.is_none_or(|sync| sync.head != current.head) {
        let mut out = vec![b"HEAD".to_vec()];
        out.extend(refs);
        out
    } else {
        refs
    }
}

fn render_git_operation(op_type_value: u64, info: &GitOperationInfo) -> String {
    let verb = if op_type_value == op_type::GIT_IMPORT {
        "imported"
    } else {
        "exported"
    };
    let commits = if info.commits == 1 {
        "commit"
    } else {
        "commits"
    };
    let refs = if info.refs_since_previous_sync.is_empty() {
        "none".to_owned()
    } else {
        info.refs_since_previous_sync
            .iter()
            .map(|name| escape(name))
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "{} {} {}; ref changes since previous sync: {}",
        verb, info.commits, commits, refs
    )
}

/// The workload ID in `.sor/runs/<run>/delegation`, only if its Entry_ID is
/// `named`, the Delegation the Operation says it ran under.
pub(crate) fn read_workload(repo: &Repo, run: &[u8], named: &[u8]) -> Option<Vec<u8>> {
    let run: [u8; 16] = run.try_into().ok()?;
    let mut bytes = Vec::new();
    File::open(delegation_path(repo, &run))
        .ok()?
        .take(MAX_DELEGATION_FILE_LEN.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if u64::try_from(bytes.len()).ok()? > MAX_DELEGATION_FILE_LEN {
        return None;
    }
    let signed = StoredRecord::decode(&bytes)
        .ok()?
        .to_signed::<DelegationRecord>()
        .ok()?;
    if signed.entry_id(repo.config().hash) != named {
        return None;
    }
    Some(signed.decode_record().ok()?.workload)
}

/// A time in milliseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`
/// (UTC), or `ms:<n>` when it is past the year 9999.
pub(crate) fn format_time(ms: u64) -> String {
    civil(ms).unwrap_or_else(|| format!("ms:{ms}"))
}

/// The proleptic Gregorian date and time of `ms`, by Howard Hinnant's
/// days-to-civil algorithm, with checked arithmetic throughout.
fn civil(ms: u64) -> Option<String> {
    let secs = ms.checked_div(1000)?;
    let days = secs.checked_div(86_400)?;
    let in_day = secs.checked_rem(86_400)?;
    let hour = in_day.checked_div(3600)?;
    let minute = in_day.checked_rem(3600)?.checked_div(60)?;
    let second = in_day.checked_rem(60)?;

    // Days from 0000-03-01.
    let z = days.checked_add(719_468)?;
    let era = z.checked_div(146_097)?;
    let day_of_era = z.checked_rem(146_097)?;
    let year_of_era = day_of_era
        .checked_sub(day_of_era.checked_div(1460)?)?
        .checked_add(day_of_era.checked_div(36_524)?)?
        .checked_sub(day_of_era.checked_div(146_096)?)?
        .checked_div(365)?;
    let day_of_year = day_of_era.checked_sub(
        year_of_era
            .checked_mul(365)?
            .checked_add(year_of_era.checked_div(4)?)?
            .checked_sub(year_of_era.checked_div(100)?)?,
    )?;
    let mp = day_of_year
        .checked_mul(5)?
        .checked_add(2)?
        .checked_div(153)?;
    let day = day_of_year
        .checked_sub(mp.checked_mul(153)?.checked_add(2)?.checked_div(5)?)?
        .checked_add(1)?;
    let month = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let mut year = year_of_era.checked_add(era.checked_mul(400)?)?;
    if month <= 2 {
        year = year.checked_add(1)?;
    }
    if year > 9999 {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_utc_dates() {
        assert_eq!(format_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_time(999), "1970-01-01T00:00:00Z");
        assert_eq!(format_time(1_000_000_000_000), "2001-09-09T01:46:40Z");
        // A leap day, and the day after it.
        assert_eq!(format_time(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(format_time(951_868_800_000), "2000-03-01T00:00:00Z");
        // 2100 is not a leap year.
        assert_eq!(format_time(4_107_542_400_000), "2100-03-01T00:00:00Z");
        assert_eq!(format_time(4_107_456_000_000), "2100-02-28T00:00:00Z");
        assert_eq!(format_time(253_402_300_799_999), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn times_past_year_9999_and_u64_max_do_not_panic() {
        assert_eq!(format_time(253_402_300_800_000), "ms:253402300800000");
        assert_eq!(format_time(u64::MAX), format!("ms:{}", u64::MAX));
    }

    #[test]
    fn prefixes_cut_and_never_panic() {
        assert_eq!(prefix("abcdef", 3), "abc");
        assert_eq!(prefix("ab", 3), "ab");
        assert_eq!(hex_prefix(&[0xab, 0xcd, 0xef], 4), "abcd");
        assert_eq!(hex_prefix(&[], 4), "");
    }

    #[test]
    fn type_names_cover_every_type() {
        for t in 1..=12 {
            assert!(!type_name(t).starts_with("type "), "type {t}");
        }
        assert_eq!(type_name(99), "type 99");
        assert_eq!(type_name(0), "type 0");
    }
}

#[cfg(test)]
mod git_tests {
    use pqvcs_kernel::git::{git_object_id, GitObjectType, HeadState, ObjectFormat, Origin};
    use pqvcs_kernel::history::ChangeId;
    use pqvcs_kernel::record::op_type;

    use super::*;
    use crate::ops::record;
    use crate::ops::test_support::*;

    const FORMAT: ObjectFormat = ObjectFormat::Sha1;

    fn store_commit(
        f: &Fixture,
        revision: &ObjectId,
        body: Vec<u8>,
        origin: Origin,
    ) -> (pqvcs_kernel::git::GitId, ObjectId) {
        let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
        let commit =
            GitCommitRecord::new(git.clone(), body, revision.clone(), origin, vec![]).unwrap();
        let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
        (git, id)
    }

    fn hostile_commit_body() -> Vec<u8> {
        let mut body = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor ".to_vec();
        body.extend_from_slice(b"Bad \x1bName <bad@example.invalid> 0 +0000\ncommitter ");
        body.extend_from_slice(b"C\xffD <cd@example.invalid> 0 +0000\n\nmessage\n");
        body
    }

    fn plain_commit_body(message: &str) -> Vec<u8> {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author Test <test@example.invalid> 0 +0000\n\
             committer Test <test@example.invalid> 0 +0000\n\n{message}\n"
        )
        .into_bytes()
    }

    fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
        let sync = f.repo.store().put(&sync.encode().unwrap()).unwrap();
        record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap()
    }

    #[test]
    fn git_revision_rows_show_prefix_and_unverified_claims() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev = revision(&f.repo, ChangeId([7; 16]), None, b"imported revision");
        let (git, commit) = store_commit(&f, &rev, hostile_commit_body(), Origin::Observed);
        let refs = vec![(b"refs/heads/main".to_vec(), git.clone())];
        let sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            refs,
            vec![commit],
            vec![rev.clone()],
        )
        .unwrap();
        let imported_view = view(&wc, Some(&rev));
        record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);

        let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let change = listing.change(&rev).unwrap();
        let row = listing.revision_row(&rev, &change);
        assert!(
            row.contains(&format!("git:{}", hex_prefix(git.bytes(), HEX_PREFIX))),
            "{row}"
        );
        assert!(
            row.contains("git author Bad \\x1bName <bad@example.invalid> 0 +0000 (unverified)"),
            "{row}"
        );
        assert!(
            row.contains("git committer C\\xffD <cd@example.invalid> 0 +0000 (unverified)"),
            "{row}"
        );
        assert!(row.ends_with("imported revision"), "{row}");
    }

    #[test]
    fn git_operation_rows_show_counts_and_ref_changes_since_previous_sync() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev = revision(&f.repo, ChangeId([8; 16]), None, b"imported revision");
        let (old_git, old_commit) =
            store_commit(&f, &rev, plain_commit_body("old"), Origin::Observed);
        let imported = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![(b"refs/heads/main".to_vec(), old_git.clone())],
            vec![old_commit],
            vec![rev.clone()],
        )
        .unwrap();
        let imported_view = view(&wc, Some(&rev));
        record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &imported);

        let (new_git, new_commit) =
            store_commit(&f, &rev, plain_commit_body("new"), Origin::Exported);
        let exported = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![
                (b"refs/heads/main".to_vec(), new_git),
                (b"refs/heads/topic".to_vec(), old_git),
            ],
            vec![new_commit],
            vec![],
        )
        .unwrap();
        record_sync(&mut f, op_type::GIT_EXPORT, &imported_view, &exported);

        let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        let rows = listing.operations(10);
        assert!(rows.contains("git import  other device"), "{rows}");
        assert!(
            rows.contains(
                "imported 1 commit; ref changes since previous sync: HEAD, refs/heads/main"
            ),
            "{rows}"
        );
        assert!(rows.contains("git export  other device"), "{rows}");
        assert!(
            rows.contains(
                "exported 1 commit; ref changes since previous sync: refs/heads/main, refs/heads/topic"
            ),
            "{rows}"
        );
        assert!(!rows.contains("exported 1 commit; changed refs:"), "{rows}");
    }

    #[test]
    fn author_filter_matches_unverified_git_author_and_verified_signer() {
        let mut f = fixture();
        let wc = init(&mut f);
        let rev = revision(&f.repo, ChangeId([9; 16]), None, b"imported revision");
        let (git, commit) = store_commit(&f, &rev, hostile_commit_body(), Origin::Observed);
        let refs = vec![(b"refs/heads/main".to_vec(), git)];
        let sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            refs,
            vec![commit],
            vec![rev.clone()],
        )
        .unwrap();
        let imported_view = view(&wc, Some(&rev));
        record_sync(&mut f, op_type::GIT_IMPORT, &imported_view, &sync);

        let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
        // Matches unverified Git author email via both revset `author(...)` and `--author`.
        let by_revset = listing
            .revisions(&RevisionQuery {
                limit: 10,
                revision: Some("author(\"bad@example.invalid\")"),
                all: false,
                no_graph: true,
                grep: None,
                author: None,
                paths: &[],
            })
            .unwrap();
        assert!(by_revset.contains("imported revision"), "{by_revset}");
        assert_eq!(by_revset.lines().count(), 1, "{by_revset}");

        let by_flag = listing
            .revisions(&RevisionQuery {
                limit: 10,
                revision: None,
                all: true,
                no_graph: true,
                grep: None,
                author: Some("bad@example.invalid"),
                paths: &[],
            })
            .unwrap();
        assert_eq!(by_flag, by_revset);

        // Matches verified signer label ("other device").
        let by_signer = listing
            .revisions(&RevisionQuery {
                limit: 10,
                revision: Some("author(\"other device\")"),
                all: false,
                no_graph: true,
                grep: None,
                author: None,
                paths: &[],
            })
            .unwrap();
        assert!(by_signer.contains("imported revision"), "{by_signer}");
    }
}
