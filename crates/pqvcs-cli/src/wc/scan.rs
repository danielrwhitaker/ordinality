//! Snapshot: reading the working copy into a Tree (Requirements 8, 10.4 to
//! 10.6, 10.9; design.md, "CLI: snapshot").

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, Metadata};
use std::io;
use std::ops::Bound;
use std::path::Path;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::{Canonical, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::git::{binary::Git, colocate, config, index, MAX_EXCLUDE_FILE_BYTES};
use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::repo::Repo;
use crate::wc::ignore::{git_excludes, ExcludeSource, IgnoreRules};
use crate::wc::portable::{fold_key, is_hfs_repository_alias, portability_warnings, Problem};
use crate::wc::state::{mtime_ns, reason, Entry, PathState, WcRecord, WcState};
use crate::wc::tree::{build_tree, flatten, join, validate, EmptyDirs};

/// Something a Snapshot skipped or kept, named for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// A file or directory couldn't be read; its previous entries were kept
    /// (Requirement 8.8).
    Unreadable {
        /// The path, `/`-separated.
        path: Vec<u8>,
        /// The error, as text.
        error: String,
    },
    /// A directory below the root holds `.sor` or `.git`; its previous
    /// entries were kept (Requirement 8.5).
    NestedRepository {
        /// The directory.
        path: Vec<u8>,
    },
    /// A socket, device or FIFO; its previous entries were kept.
    OtherKind {
        /// The path.
        path: Vec<u8>,
    },
    /// A name a Tree can't hold, a repository alias, or on Windows one
    /// that isn't valid Unicode (Requirement 10.6); skipped.
    BadName {
        /// The path, escaped where it isn't UTF-8.
        path: Vec<u8>,
    },
    /// An Unmaterialized_Path's entry was kept over what the disk has there
    /// (Requirement 8.9).
    UnmaterializedKept {
        /// The path.
        path: Vec<u8>,
    },
    /// A new path that another supported platform can't hold as it is
    /// (Requirement 10.9). It is still recorded.
    Portability {
        /// The path.
        path: Vec<u8>,
        /// Why.
        problem: Problem,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { path, error } => {
                write!(f, "can't read {}, keeping it as it was: {error}", escape(path))
            }
            Self::NestedRepository { path } => write!(
                f,
                "{} holds another repository, keeping it as it was",
                escape(path)
            ),
            Self::OtherKind { path } => write!(
                f,
                "{} is not a file, directory or symlink, keeping it as it was",
                escape(path)
            ),
            Self::BadName { path } => write!(f, "skipping {}: name not allowed", escape(path)),
            Self::UnmaterializedKept { path } => write!(
                f,
                "{} couldn't be written on this disk; keeping the recorded version, not what is there now",
                escape(path)
            ),
            Self::Portability { path, problem } => write!(
                f,
                "{} may not work on other systems: {}",
                escape(path),
                problem.reason()
            ),
        }
    }
}

/// What a Snapshot did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotReport {
    /// The snapshot Operation's Op_ID, or `None` when nothing changed
    /// (Requirements 8.2, 8.3).
    pub op: Option<ObjectId>,
    /// Untracked files over `max_new_file_size` that weren't added, with
    /// their sizes (Requirement 8.11).
    pub too_large: Vec<(Vec<u8>, u64)>,
    /// Warnings, in the order found.
    pub warnings: Vec<Warning>,
}

/// Reads the working copy and records a snapshot Operation if it changed
/// (design.md, "CLI: snapshot"). Returns the Op_ID, or `None` when nothing
/// changed. Warnings go to standard error.
pub fn snapshot(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
) -> Result<Option<ObjectId>, CliError> {
    let report = snapshot_with(repo, idx, signer, &[])?;
    for w in &report.warnings {
        eprintln!("ord: warning: {w}");
    }
    Ok(report.op)
}

/// [`snapshot`], adding the untracked paths in `include` (and below them)
/// whatever their size (`ord save --include`, Requirement 8.11), and
/// returning the warnings and too-large files instead of printing them.
/// Paths are relative to the root, `/`-separated.
///
/// 1. Walks the root with `read_dir`, entries in name-byte order.
/// 2. Skips `.sor` and `.git` everywhere, `.sor-init-*` at the root, nested
///    repositories (keeping their tracked entries) and ignored untracked paths.
/// 3. Records each file (reusing the WC_State Object_ID on the fast path),
///    symlink and directory; keeps the previous entries of anything it can't read.
/// 4. Adds back Unmaterialized_Paths, untouched conflict files and Pending_Paths
///    whose disk content is unchanged.
/// 5. Builds the Trees and, if the root differs, records a snapshot Operation.
/// 6. Warns about new unportable paths and rewrites WC_State.
pub fn snapshot_with(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    include: &[Vec<u8>],
) -> Result<SnapshotReport, CliError> {
    let RevisionScan {
        changed,
        state,
        mut report,
    } = scan_revision(repo, idx, include)?;
    if let Some((view, rev)) = changed {
        report.op = Some(record(
            repo,
            idx,
            signer,
            op_type::SNAPSHOT,
            &view,
            std::slice::from_ref(&rev),
            None,
        )?);
    }
    state.save(repo)?;
    Ok(report)
}

/// What [`scan_revision`] found, before any Operation is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionScan {
    /// When the Working_Copy's Tree differs: the new View and the new
    /// Revision it names, both already stored and flushed.
    pub changed: Option<(View, ObjectId)>,
    /// The new WC_State, not yet saved. Save it only after the Operation
    /// naming the Revision is appended: until then it describes files the
    /// Operation_Log doesn't hold, and Checkout would replace them unrescued.
    pub state: WcState,
    /// Warnings and too-large files; `op` is `None`.
    pub report: SnapshotReport,
}

/// Git's working-copy rules for one Snapshot (Requirements 11.1, 11.3).
struct GitWcRules {
    /// Read a plain file whose bytes equal a symlink's target back as that
    /// symlink: always on Windows, elsewhere when `core.symlinks` is false.
    symlinks_as_files: bool,
    /// Skip-worktree paths Git's sparse checkout marked, excluding the
    /// Bridge's own marks.
    sparse: Vec<Vec<u8>>,
}

/// Reads the Git settings and sparse-checkout marks a Snapshot needs. A
/// Repository that isn't colocated, or whose bridge is off because Git is
/// missing or refused ownership, has only the Windows rule. `sparse_paths`
/// itself starts no Git process when sparse checkout is off.
fn git_wc_rules(repo: &Repo) -> Result<GitWcRules, CliError> {
    let mut rules = GitWcRules {
        symlinks_as_files: cfg!(windows),
        sparse: Vec::new(),
    };
    if !colocate::is_colocated(repo) {
        return Ok(rules);
    }
    let cached = config::read_cache_valid(repo);
    let (git, cfg) = if let Some(cfg) = cached {
        rules.symlinks_as_files |= !cfg.symlinks;
        let sparse_file = repo
            .root()
            .join(".git/info/sparse-checkout")
            .try_exists()
            .unwrap_or(false);
        if !cfg.sparse_checkout && !sparse_file {
            return Ok(rules);
        }
        match Git::find(repo.root()) {
            Ok(git) => (git, cfg),
            Err(_) => return Ok(rules),
        }
    } else {
        let git = match Git::find(repo.root()) {
            Ok(git) => git,
            Err(_) => return Ok(rules),
        };
        let cfg = match config::read(&git, repo) {
            Ok(cfg) => cfg,
            Err(CliError::GitOwnershipRefused(_)) => return Ok(rules),
            Err(error) => return Err(error),
        };
        rules.symlinks_as_files |= !cfg.symlinks;
        (git, cfg)
    };
    let sparse = index::sparse_paths(&git, &cfg)?;
    if !sparse.is_empty() {
        let bridge = index::bridge_marked(repo)?;
        rules.sparse = sparse
            .into_iter()
            .filter(|path| !bridge.contains(path))
            .collect();
    }
    Ok(rules)
}

/// Steps 1 to 6 of [`snapshot_with`] without recording an Operation or
/// saving WC_State, for callers that record another Operation type with
/// the new Revision (a run closed Operation, Requirement 13.10).
pub fn scan_revision(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
) -> Result<RevisionScan, CliError> {
    let batch = repo.store().batch();
    let scan = scan_revision_with_store(repo, idx, include, &batch)?;
    batch.finish()?;
    Ok(scan)
}

/// [`scan_revision`] over a caller-supplied object store. Objects written while
/// scanning remain the caller's responsibility; no batch is finished here.
pub(crate) fn scan_revision_with_store(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
) -> Result<RevisionScan, CliError> {
    let started = SystemClock.now();
    let store = repo.store();
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "snapshot needs the init operation first",
        ))?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let old_rev = Change::decode(&store.get(&view.working_copy)?).map_err(KernelError::from)?;
    let old_root = Tree::decode(&store.get(&old_rev.tree)?).map_err(KernelError::from)?;
    let mut old = BTreeMap::new();
    let mut opaque = Vec::new();
    // Empty-directory markers can carry Git foreign-only structure that the
    // filesystem scan cannot observe; keep them as opaque entries.
    flatten(
        store,
        &old_root,
        &mut old,
        Some(&mut opaque),
        EmptyDirs::Keep,
    )?;
    let old_state = WcState::load(repo)?;

    let resolved_include: Vec<Vec<u8>> = if repo.config().case_insensitive {
        include
            .iter()
            .map(|p| resolve_include_path(repo.root(), p))
            .collect()
    } else {
        include.to_vec()
    };
    let git_rules = git_wc_rules(repo)?;
    let mut scan = Scan {
        batch: scan_store,
        alg: repo.config().hash,
        params: ChunkerParams::default(),
        max_new: repo.config().max_new_file_size,
        include: &resolved_include,
        old: &old,
        old_state: &old_state,
        rules: IgnoreRules::new(),
        symlinks_as_files: git_rules.symlinks_as_files,
        sparse: git_rules.sparse.iter().cloned().collect(),
        new: BTreeMap::new(),
        new_state: WcState::new(started),
        seen: HashSet::new(),
        kept: git_rules.sparse,
        report: SnapshotReport::default(),
    };
    // Requirement 5.1: a Repository with a Colocated_Git also reads Git's own
    // exclude files, below every `.gitignore`.
    let excludes_read = scan.add_excludes(repo.root(), repo.dir());
    // Steps 1 to 3.
    if excludes_read {
        scan.walk(repo.root(), b"", false)?;
    }
    // Step 4.
    scan.add_back(&opaque);
    // Step 5.
    let root = build_tree(scan_store, &scan.new)?;
    let Scan {
        new,
        new_state,
        mut report,
        ..
    } = scan;
    let changed = if root != old_rev.tree {
        let tree = Tree::decode(&scan_store.get(&root)?).map_err(KernelError::from)?;
        validate(scan_store, &tree)?;
        let change = Change {
            id: old_rev.id,
            parents: old_rev.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: root,
            description: old_rev.description.clone(),
            time: SystemClock.now(),
        };
        let rev = scan_store.put(&change.encode()?)?;
        let new_view = View::new(rev.clone(), view.branches().to_vec())?;
        scan_store.put(&new_view.encode()?)?;
        Some((new_view, rev))
    } else {
        None
    };
    // Step 6.
    if new.keys().any(|p| !old.contains_key(p)) {
        let paths: Vec<Vec<u8>> = new.keys().cloned().collect();
        for (path, problem) in portability_warnings(repo.root(), &paths) {
            if !old.contains_key(&path) {
                report.warnings.push(Warning::Portability { path, problem });
            }
        }
    }
    Ok(RevisionScan {
        changed,
        state: new_state,
        report,
    })
}

/// `path` as a warning names it: relative to the root when it is inside it,
/// `/`-separated.
fn shown_path(root: &Path, path: &Path) -> Vec<u8> {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let mut bytes = rel.as_os_str().as_encoded_bytes().to_vec();
    if cfg!(windows) {
        for b in &mut bytes {
            if *b == b'\\' {
                *b = b'/';
            }
        }
    }
    bytes
}

/// Resolves one `include` path against actual on-disk directory entries for
/// case-insensitive repositories: prefers an exact match per component and
/// falls back to an unambiguous case-folded match. Leaves the path unchanged
/// when no unambiguous match exists or when an intermediate component is not
/// a real directory (never traverses symlinks).
fn resolve_include_path(root: &Path, path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return Vec::new();
    }
    let mut dir = root.to_path_buf();
    let mut resolved = Vec::with_capacity(path.len());
    let mut comps = path.split(|&b| b == b'/').peekable();
    while let Some(comp) = comps.next() {
        let Ok(entries) = list_dir(&dir) else {
            return path.to_vec();
        };
        let matched = if let Some((_, os)) = entries
            .iter()
            .find(|(name, _)| name.as_deref() == Some(comp))
        {
            (comp, os)
        } else {
            let wanted = fold_key(comp);
            let mut folded = entries.iter().filter_map(|(name, os)| {
                let name = name.as_deref()?;
                (fold_key(name) == wanted).then_some((name, os))
            });
            let Some(first) = folded.next() else {
                return path.to_vec();
            };
            if folded.next().is_some() {
                return path.to_vec();
            }
            first
        };
        if is_hfs_repository_alias(matched.0) {
            return path.to_vec();
        }
        if !resolved.is_empty() {
            resolved.push(b'/');
        }
        resolved.extend_from_slice(matched.0);
        if comps.peek().is_some() {
            dir.push(matched.1);
            let Ok(meta) = fs::symlink_metadata(&dir) else {
                return path.to_vec();
            };
            let ft = meta.file_type();
            if !ft.is_dir() || ft.is_symlink() {
                return path.to_vec();
            }
        }
    }
    resolved
}

/// Whether `path` is `prefix` or below it; every path is below the root `b""`.
fn under(path: &[u8], prefix: &[u8]) -> bool {
    prefix.is_empty()
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

/// Every proper ancestor directory of `path`, shallowest first.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

/// The keys of `map` at `path` and below it.
fn keys_under<V>(map: &BTreeMap<Vec<u8>, V>, path: &[u8]) -> Vec<Vec<u8>> {
    if path.is_empty() {
        return map.keys().cloned().collect();
    }
    // Keys below `path` sort from `path/` up to, not including, `path0`.
    let lo = join(path, b"");
    let mut hi = path.to_vec();
    hi.push(b'0');
    let mut keys: Vec<Vec<u8>> = map
        .range::<[u8], _>((
            Bound::Included(lo.as_slice()),
            Bound::Excluded(hi.as_slice()),
        ))
        .map(|(k, _)| k.clone())
        .collect();
    if map.contains_key(path) {
        keys.push(path.to_vec());
    }
    keys
}

/// A file name as Tree bytes: the raw bytes on Unix, UTF-8 elsewhere, or
/// `None` when the name isn't valid Unicode (Requirement 10.6).
#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

/// Stores `data` as one Blob, never chunked: symlink targets (Requirement 8.4).
fn store_blob(store: &dyn ObjectStore, data: &[u8]) -> Result<ObjectId, CliError> {
    let mut e = Encoder::new(DomainTag::BLOB);
    e.bytes(data);
    Ok(store.put(&e.finish()?)?)
}

/// The kind of the regular file `meta`: the owner execute bit on Unix.
#[cfg(unix)]
fn disk_kind(meta: &Metadata, _old: Option<&Entry>) -> EntryKind {
    use std::os::unix::fs::PermissionsExt;
    if meta.permissions().mode() & 0o100 != 0 {
        EntryKind::Executable
    } else {
        EntryKind::File
    }
}

/// Elsewhere: the previous Tree's file kind, else file (Requirement 10.4).
#[cfg(not(unix))]
fn disk_kind(_meta: &Metadata, old: Option<&Entry>) -> EntryKind {
    match old.map(|e| e.kind) {
        Some(EntryKind::Executable) => EntryKind::Executable,
        _ => EntryKind::File,
    }
}

/// What reading a file gave.
enum Read {
    /// Stored, with the number of bytes read.
    Stored(ObjectId, u64),
    /// It vanished after it was listed.
    Gone,
    /// It couldn't be read; already recorded as unreadable.
    Failed,
}

/// One Snapshot's working state.
struct Scan<'a> {
    batch: &'a dyn ObjectStore,
    alg: HashAlgorithm,
    params: ChunkerParams,
    max_new: u64,
    include: &'a [Vec<u8>],
    /// The Working_Copy_Change's Tree, by path.
    old: &'a BTreeMap<Vec<u8>, Entry>,
    old_state: &'a WcState,
    rules: IgnoreRules,
    /// Whether plain files written for symlinks read back as symlinks.
    symlinks_as_files: bool,
    /// Sparse-checkout skip-worktree paths kept without reading them.
    sparse: BTreeSet<Vec<u8>>,
    /// The new Tree, by path.
    new: BTreeMap<Vec<u8>, Entry>,
    new_state: WcState,
    /// Every path found on disk.
    seen: HashSet<Vec<u8>>,
    /// Paths whose previous entries and records are kept as they were.
    kept: Vec<Vec<u8>>,
    report: SnapshotReport,
}

impl Scan<'_> {
    fn warn(&mut self, w: Warning) {
        self.report.warnings.push(w);
    }

    /// Keeps `path`'s previous entries and records, and warns (Requirement 8.8).
    fn unreadable(&mut self, path: &[u8], error: &dyn fmt::Display) {
        self.kept.push(path.to_vec());
        self.warn(Warning::Unreadable {
            path: path.to_vec(),
            error: error.to_string(),
        });
    }

    /// Whether the Working_Copy_Change's Tree has a non-directory entry at
    /// `path` or below, or WC_State has a Checkout record there (a Pending_Path
    /// that Checkout wanted removed has no entry, but must still be looked at).
    fn tracked_under(&self, path: &[u8]) -> bool {
        keys_under(self.old, path).iter().any(|k| {
            self.old
                .get(k)
                .is_some_and(|entry| entry.kind != EntryKind::Directory)
        }) || keys_under(&self.old_state.records, path).iter().any(|k| {
            self.old_state
                .records
                .get(k)
                .is_some_and(|r| !matches!(r.state, PathState::Normal(_)))
        })
    }

    /// Whether the old Tree has a non-directory entry exactly at `path`.
    /// Empty-directory markers are Git round-trip metadata, not tracked file
    /// content, so they do not make a replacement file tracked.
    fn has_nondirectory_entry(&self, path: &[u8]) -> bool {
        self.old
            .get(path)
            .is_some_and(|entry| entry.kind != EntryKind::Directory)
    }

    /// Puts `entry` at `path`, removing new entries and records at, below and
    /// above it. Returns whether any were removed.
    fn put_entry(&mut self, path: Vec<u8>, entry: Entry) -> bool {
        let mut gone = keys_under(&self.new, &path);
        gone.extend(
            ancestors(&path)
                .filter(|a| self.new.contains_key(*a))
                .map(<[u8]>::to_vec),
        );
        for k in &gone {
            self.new.remove(k);
            // A record for displaced disk content would tell Checkout it is
            // stored in the Tree, so it would replace it without a rescue.
            self.new_state.records.remove(k);
        }
        self.new.insert(path, entry);
        !gone.is_empty()
    }

    /// Adds the Repository's Git exclude files, when it has a Colocated_Git
    /// (Requirement 5.1): `.git/info/exclude` and the file `core.excludesFile`
    /// names, below every `.gitignore`. A Repository that isn't colocated has
    /// none, and its Snapshot reads no Git file at all.
    ///
    /// Returns `false` when one of them can't be read: its patterns are
    /// missing, so the files it would keep out could come in, and the caller
    /// keeps the whole working copy as it was instead, as for an unreadable
    /// `.gitignore`.
    fn add_excludes(&mut self, root: &Path, sor_dir: &Path) -> bool {
        let Some(files) = git_excludes(root, sor_dir) else {
            return true;
        };
        for (source, path) in &files {
            let read = match source {
                ExcludeSource::InfoExclude => read_bounded(path, MAX_EXCLUDE_FILE_BYTES),
                ExcludeSource::ExcludesFile => {
                    read_bounded_following_symlinks(path, MAX_EXCLUDE_FILE_BYTES)
                }
            };
            match read {
                Ok(BoundedFile::Bytes(contents)) => self.rules.add_exclude_file(*source, &contents),
                Ok(BoundedFile::NotFound) => {}
                Ok(BoundedFile::NotRegular) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path),
                        error: "expected a regular file".to_string(),
                    });
                    return false;
                }
                Ok(BoundedFile::TooLarge) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path),
                        error: format!("exceeds maximum size of {MAX_EXCLUDE_FILE_BYTES} bytes"),
                    });
                    return false;
                }
                Err(e) => {
                    self.kept.push(Vec::new());
                    self.warn(Warning::Unreadable {
                        path: shown_path(root, path),
                        error: e.to_string(),
                    });
                    return false;
                }
            }
        }
        true
    }

    /// Steps 1 to 3 for the directory `abs`, at `rel` (`b""` for the root).
    /// `ignored` says whether an ancestor is ignored.
    fn walk(&mut self, abs: &Path, rel: &[u8], ignored: bool) -> Result<(), CliError> {
        let names = match list_dir(abs) {
            Ok(n) => n,
            Err(e) => {
                self.unreadable(rel, &e);
                return Ok(());
            }
        };
        // A `.gitignore` this directory can't read would let ignored files in,
        // so the whole directory is kept as it was instead.
        // It is opened by name rather than matched in the listing, so the
        // disk's own name rules apply: a case-insensitive disk finds
        // `.GitIgnore` too, as Git does there.
        if !ignored {
            let file = abs.join(".gitignore");
            match fs::symlink_metadata(&file).and_then(|m| {
                if m.is_file() {
                    fs::read(&file).map(Some)
                } else {
                    Ok(None)
                }
            }) {
                Ok(Some(c)) => self.rules.add_file(rel, &c),
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    self.unreadable(rel, &format_args!(".gitignore: {e}"));
                    return Ok(());
                }
            }
        }
        for (name, os) in names {
            let Some(name) = name else {
                let lossy = os.to_string_lossy().into_owned().into_bytes();
                self.warn(Warning::BadName {
                    path: join(rel, &lossy),
                });
                continue;
            };
            if name == b".sor"
                || name == b".git"
                || (rel.is_empty() && name.starts_with(b".sor-init-"))
            {
                continue;
            }
            let path = join(rel, &name);
            let hfs_alias = is_hfs_repository_alias(&name);
            if check_entry_name(&name).is_err() || hfs_alias {
                if hfs_alias && self.tracked_under(&path) {
                    self.kept.push(path.clone());
                }
                self.warn(Warning::BadName { path });
                continue;
            }
            self.entry(&abs.join(&os), path, ignored)?;
        }
        Ok(())
    }

    /// Step 3 for one directory entry.
    fn entry(&mut self, abs: &Path, path: Vec<u8>, ignored: bool) -> Result<(), CliError> {
        // Git's sparse checkout owns this path. It is added back from the
        // Tree in step 4, whatever is or is not on disk here.
        if self.sparse.contains(&path) {
            return Ok(());
        }
        let meta = match fs::symlink_metadata(abs) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                self.seen.insert(path.clone());
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        self.seen.insert(path.clone());
        let ft = meta.file_type();
        if ft.is_dir() {
            match nested_repository(abs) {
                Ok(false) => {}
                Ok(true) => {
                    if self.tracked_under(&path) {
                        self.kept.push(path.clone());
                        self.warn(Warning::NestedRepository { path });
                    }
                    return Ok(());
                }
                Err(e) => {
                    self.unreadable(&path, &e);
                    return Ok(());
                }
            }
            // A Submodule_Entry is kept whole and its path is not entered,
            // whatever the submodule checkout holds (Requirement 11.2).
            if self
                .old
                .get(&path)
                .is_some_and(|entry| entry.kind == EntryKind::Submodule)
            {
                return Ok(());
            }
            let ignored = ignored || self.rules.is_ignored_entry(&path, true);
            if ignored && !self.tracked_under(&path) {
                return Ok(());
            }
            return self.walk(abs, &path, ignored);
        }
        // A file or link has nothing below it, so only an entry or a
        // Checkout record at exactly this path makes it tracked.
        let ignored = ignored || self.rules.is_ignored_entry(&path, false);
        let checkout_record = self
            .old_state
            .records
            .get(&path)
            .is_some_and(|r| !matches!(r.state, PathState::Normal(_)));
        if ignored && !self.has_nondirectory_entry(&path) && !checkout_record {
            return Ok(());
        }
        // Step 4 keeps an Unmaterialized_Path's entry over whatever is here,
        // file, link or anything else, and warns.
        if let Some(PathState::Unmaterialized { .. }) =
            self.old_state.records.get(&path).map(|r| &r.state)
        {
            return Ok(());
        }
        if ft.is_symlink() {
            self.symlink(abs, path, &meta)
        } else if ft.is_file() {
            self.file(abs, path, &meta)
        } else {
            // A socket, device or FIFO: nothing to read, so the previous
            // entry stays rather than reading as deleted.
            self.kept.push(path.clone());
            self.warn(Warning::OtherKind { path });
            Ok(())
        }
    }

    fn symlink(&mut self, abs: &Path, path: Vec<u8>, meta: &Metadata) -> Result<(), CliError> {
        let target = match fs::read_link(abs) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.seen.remove(&path);
                return Ok(());
            }
            Err(e) => {
                self.unreadable(&path, &e);
                return Ok(());
            }
        };
        let Some(bytes) = os_bytes(target.as_os_str()) else {
            self.unreadable(&path, &"the link target isn't valid Unicode");
            return Ok(());
        };
        let target = store_blob(self.batch, &bytes)?;
        let entry = Entry {
            kind: EntryKind::Symlink,
            target,
        };
        self.record(
            path,
            PathState::Normal(entry.clone()),
            entry,
            meta.len(),
            mtime_ns(meta),
        );
        Ok(())
    }

    /// Reads and stores the file, unless the record `known` describes it
    /// (Requirement 8.7), in which case `known_id` is its content.
    fn content(
        &mut self,
        abs: &Path,
        path: &[u8],
        meta: &Metadata,
        known: Option<(&WcRecord, &ObjectId)>,
        link: bool,
    ) -> Result<Read, CliError> {
        if let Some((rec, id)) = known {
            if self.old_state.is_fresh(rec, meta.len(), mtime_ns(meta)) {
                return Ok(Read::Stored(id.clone(), meta.len()));
            }
        }
        // shortcut: store_file takes a slice, so a file is read whole into
        // memory; add streaming when tracked files over a few hundred MiB matter.
        match fs::read(abs) {
            Ok(data) => {
                let id = if link {
                    store_blob(self.batch, &data)?
                } else {
                    store_file(self.batch, self.alg, &data, &self.params)?
                };
                Ok(Read::Stored(
                    id,
                    u64::try_from(data.len()).unwrap_or(u64::MAX),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.seen.remove(path);
                Ok(Read::Gone)
            }
            Err(e) => {
                self.unreadable(path, &e);
                Ok(Read::Failed)
            }
        }
    }

    fn record(&mut self, path: Vec<u8>, state: PathState, entry: Entry, size: u64, mtime_ns: u64) {
        self.new_state.records.insert(
            path.clone(),
            WcRecord {
                state,
                size,
                mtime_ns,
            },
        );
        self.new.insert(path, entry);
    }

    fn file(&mut self, abs: &Path, path: Vec<u8>, meta: &Metadata) -> Result<(), CliError> {
        let mtime = mtime_ns(meta);
        let old_state = self.old_state;
        let rec = old_state.records.get(&path);
        let state = rec.map(|r| &r.state);
        let old_entry = self.old.get(&path);
        let kind = disk_kind(meta, old_entry);
        let git_link_target =
            if self.symlinks_as_files && !matches!(state, Some(PathState::SymlinkAsFile { .. })) {
                old_entry
                    .filter(|entry| entry.kind == EntryKind::Symlink)
                    .map(|entry| entry.target.clone())
            } else {
                None
            };
        let known = match (rec, state) {
            (Some(r), Some(PathState::Normal(e))) if e.kind == kind => Some((r, &e.target)),
            (Some(r), Some(s)) if !matches!(s, PathState::Normal(_)) => {
                s.disk_content().map(|id| (r, id))
            }
            _ => None,
        };
        // Pending_Paths, conflicts and links written as files are Checkout's
        // own, so the size cap is only for plain untracked files.
        if matches!(state, None | Some(PathState::Normal(_)))
            && !self.has_nondirectory_entry(&path)
            && self.max_new != 0
            && meta.len() > self.max_new
            && !self.include.iter().any(|p| under(&path, p))
        {
            self.report.too_large.push((path, meta.len()));
            return Ok(());
        }
        // A link target is always one blob, whatever its size (Requirement 8.4).
        let link = matches!(state, Some(PathState::SymlinkAsFile { .. }));
        let (id, size) = match self.content(abs, &path, meta, known, link)? {
            Read::Stored(id, size) => (id, size),
            Read::Gone | Read::Failed => return Ok(()),
        };
        // On Windows, or when Git checks symlinks out as plain files, a file
        // holding exactly the symlink target is still that symlink
        // (Requirement 11.1).
        if git_link_target.as_ref() == Some(&id) {
            let entry = Entry {
                kind: EntryKind::Symlink,
                target: id.clone(),
            };
            // Unlike a symlink Checkout itself had to write as a file, this
            // is only Git's placeholder while the platform rule applies. A
            // normal record makes a later ordinary file read as a file again
            // when `core.symlinks` is enabled.
            self.record(path, PathState::Normal(entry.clone()), entry, size, mtime);
            return Ok(());
        }
        match state {
            // Unchanged since Checkout couldn't replace it: keep what it wanted
            // (Requirement 8.12).
            Some(PathState::Pending {
                wanted,
                disk,
                reason,
            }) if *disk == id => {
                let carried = PathState::Pending {
                    wanted: wanted.clone(),
                    disk: disk.clone(),
                    reason: reason.clone(),
                };
                self.new_state.records.insert(
                    path.clone(),
                    WcRecord {
                        state: carried,
                        size,
                        mtime_ns: mtime,
                    },
                );
                if let Some(w) = wanted {
                    self.new.insert(path, w.clone());
                }
            }
            // Untouched since Checkout wrote it (Requirement 8.10).
            Some(PathState::ConflictWritten { conflict, written })
                if written.as_ref() == Some(&id) =>
            {
                let entry = Entry {
                    kind: EntryKind::Conflict,
                    target: conflict.clone(),
                };
                let carried = PathState::ConflictWritten {
                    conflict: conflict.clone(),
                    written: written.clone(),
                };
                self.record(path, carried, entry, size, mtime);
            }
            // A link written as a plain file reads back as the link (Requirement 10.5).
            Some(PathState::SymlinkAsFile { .. }) => {
                let entry = Entry {
                    kind: EntryKind::Symlink,
                    target: id.clone(),
                };
                self.record(
                    path,
                    PathState::SymlinkAsFile { target: id },
                    entry,
                    size,
                    mtime,
                );
            }
            _ => {
                let entry = Entry { kind, target: id };
                self.record(path, PathState::Normal(entry.clone()), entry, size, mtime);
            }
        }
        Ok(())
    }

    /// Whether scanning or another keep rule already put a structurally
    /// overlapping entry in the new Tree.
    fn overlaps_new_entry(&self, path: &[u8]) -> bool {
        !keys_under(&self.new, path).is_empty()
            || ancestors(path).any(|ancestor| self.new.contains_key(ancestor))
    }

    /// Step 4, and the paths kept in step 3.
    fn add_back(&mut self, opaque: &[Vec<u8>]) {
        let old = self.old;
        let old_state = self.old_state;
        for prefix in std::mem::take(&mut self.kept) {
            for k in keys_under(old, &prefix) {
                if let Some(e) = old.get(&k) {
                    self.put_entry(k, e.clone());
                }
            }
            for k in keys_under(&old_state.records, &prefix) {
                if let Some(r) = old_state.records.get(&k) {
                    // Not looked at now, so never trusted without reading.
                    let rec = WcRecord {
                        mtime_ns: 0,
                        ..r.clone()
                    };
                    self.new_state.records.insert(k, rec);
                }
            }
        }
        for path in opaque {
            let Some(e) = old.get(path) else {
                continue;
            };
            if e.kind != EntryKind::Submodule {
                if e.kind == EntryKind::Directory && self.overlaps_new_entry(path) {
                    continue;
                }
                self.put_entry(path.clone(), e.clone());
                continue;
            }
            // Checkout never writes a submodule, so it is an
            // Unmaterialized_Path even without Checkout's record, never a
            // deletion. A record already there is kept, but its entry follows
            // the current Tree: the record may have been written for an older
            // submodule commit before a restore that Checkout did not touch.
            if let Some(rec) = old_state
                .records
                .get(path)
                .filter(|r| matches!(r.state, PathState::Unmaterialized { .. }))
            {
                let kept = self.new.get(path) == Some(e);
                let displaced = self.put_entry(path.clone(), e.clone());
                if !kept && (displaced || self.seen.contains(path)) {
                    self.warn(Warning::UnmaterializedKept { path: path.clone() });
                }
                if let PathState::Unmaterialized { reason: why, .. } = &rec.state {
                    self.new_state.records.insert(
                        path.clone(),
                        WcRecord {
                            state: PathState::Unmaterialized {
                                entry: e.clone(),
                                reason: why.clone(),
                            },
                            size: 0,
                            mtime_ns: 0,
                        },
                    );
                }
                continue;
            }
            // Already put back as part of a nested repository's kept entries.
            let kept = self.new.get(path) == Some(e);
            let displaced = self.put_entry(path.clone(), e.clone());
            if !kept && (displaced || self.seen.contains(path)) {
                self.warn(Warning::UnmaterializedKept { path: path.clone() });
            }
            self.new_state.records.insert(
                path.clone(),
                WcRecord {
                    state: PathState::Unmaterialized {
                        entry: e.clone(),
                        reason: reason::UNSUPPORTED_KIND.to_vec(),
                    },
                    size: 0,
                    mtime_ns: 0,
                },
            );
        }
        for (path, rec) in &old_state.records {
            if self.new_state.records.contains_key(path) {
                continue;
            }
            let keep = match &rec.state {
                // Requirement 8.9.
                PathState::Unmaterialized { entry, .. } => {
                    let displaced = self.put_entry(path.clone(), entry.clone());
                    if displaced || self.seen.contains(path) {
                        self.warn(Warning::UnmaterializedKept { path: path.clone() });
                    }
                    true
                }
                // Not on disk at all: a Pending_Path's file gone missing is
                // not a deletion to record (Requirement 8.12), and a conflict
                // that Checkout wrote no file for is untouched (Requirement 8.10).
                PathState::Pending {
                    wanted: Some(w), ..
                } if !self.seen.contains(path) => {
                    self.put_entry(path.clone(), w.clone());
                    true
                }
                PathState::ConflictWritten {
                    conflict,
                    written: None,
                } if !self.seen.contains(path) => {
                    let entry = Entry {
                        kind: EntryKind::Conflict,
                        target: conflict.clone(),
                    };
                    self.put_entry(path.clone(), entry);
                    true
                }
                _ => false,
            };
            if keep {
                let rec = WcRecord {
                    mtime_ns: 0,
                    ..rec.clone()
                };
                self.new_state.records.insert(path.clone(), rec);
            }
        }
    }
}

/// The entries of `dir`, sorted by name bytes; a name is `None` where it
/// isn't valid Unicode on Windows. Any error listing it is returned.
fn list_dir(dir: &Path) -> io::Result<Vec<(Option<Vec<u8>>, OsString)>> {
    let mut names = Vec::new();
    for e in fs::read_dir(dir)? {
        let os = e?.file_name();
        names.push((os_bytes(&os), os));
    }
    names.sort();
    Ok(names)
}

/// Whether the directory `dir` holds a `.sor` or `.git` entry of any kind.
fn nested_repository(dir: &Path) -> io::Result<bool> {
    for name in [".sor", ".git"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use pqvcs_kernel::chunk::read_file;
    use pqvcs_kernel::crypto::{KeyPair, Profile};
    use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
    use pqvcs_kernel::history::{Conflict, ConflictOrigin, ConflictSide};

    use super::*;
    use crate::git::binary::test_support::{isolate_git_env, EnvGuard, TestDir as GitTestDir};
    use crate::ops::test_support::{fixture, init, Fixture, TestDir};

    fn setup() -> Fixture {
        let mut f = fixture();
        init(&mut f);
        f
    }

    fn logical_units(path: &Path) -> usize {
        path.to_str().unwrap().encode_utf16().count()
    }

    fn setup_long_root() -> Fixture {
        let dir = TestDir::new();
        let padding = 201usize
            .saturating_sub(logical_units(&dir.0).saturating_add(1))
            .max(1);
        let root = dir.0.join("r".repeat(padding));
        fs::create_dir(&root).unwrap();
        let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
        let mut f = Fixture {
            _dir: dir,
            repo,
            idx,
            device,
        };
        init(&mut f);
        f
    }

    fn root(f: &Fixture) -> PathBuf {
        f.repo.root().to_path_buf()
    }

    fn write(f: &Fixture, path: &str, bytes: &[u8]) {
        let p = root(f).join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    /// Whether writing `path` creates a directory entry a scan can see. Some
    /// Windows versions open a reserved device name instead (or fail), even
    /// when it has an extension.
    fn visible_file_supported(path: &str) -> bool {
        let dir = TestDir::new();
        let p = dir.0.join(path);
        if let Some(parent) = p.parent() {
            if fs::create_dir_all(parent).is_err() {
                eprintln!("skipping {path}: this OS does not create directory entries for reserved device names");
                return false;
            }
        }
        let visible = fs::write(&p, b"x").is_ok()
            && p.parent().is_some_and(|parent| {
                p.file_name().is_some_and(|name| {
                    fs::read_dir(parent).is_ok_and(|mut entries| {
                        entries.any(|entry| entry.is_ok_and(|entry| entry.file_name() == name))
                    })
                })
            });
        if !visible {
            eprintln!("skipping {path}: this OS does not create directory entries for reserved device names");
        }
        visible
    }

    fn snap(f: &mut Fixture) -> SnapshotReport {
        snap_with(f, &[])
    }

    fn snap_with(f: &mut Fixture, include: &[&str]) -> SnapshotReport {
        let include: Vec<Vec<u8>> = include.iter().map(|p| p.as_bytes().to_vec()).collect();
        snapshot_with(&f.repo, &mut f.idx, &f.device, &include).unwrap()
    }

    fn current_change(f: &Fixture) -> (ObjectId, Change) {
        let store = f.repo.store();
        let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
        (view.working_copy, change)
    }

    /// The Working_Copy_Change's Tree: path to kind and content (the target's
    /// rendered ID for directories and conflicts).
    fn tree(f: &Fixture) -> BTreeMap<String, (EntryKind, Vec<u8>)> {
        let store = f.repo.store();
        let (_, change) = current_change(f);
        let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(
            store,
            &root,
            &mut flat,
            Some(&mut Vec::new()),
            EmptyDirs::Omit,
        )
        .unwrap();
        flat.into_iter()
            .map(|(p, e)| {
                let content = match e.kind {
                    EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => {
                        e.target.render().into_bytes()
                    }
                    _ => read_file(store, &e.target).unwrap(),
                };
                (String::from_utf8(p).unwrap(), (e.kind, content))
            })
            .collect()
    }

    fn file(content: &str) -> (EntryKind, Vec<u8>) {
        (EntryKind::File, content.as_bytes().to_vec())
    }

    /// Makes the Working_Copy_Change's Tree exactly `entries`, recorded as a snapshot.
    fn set_tree(f: &mut Fixture, entries: &[(&str, Entry)]) {
        let store = f.repo.store();
        let map: BTreeMap<Vec<u8>, Entry> = entries
            .iter()
            .map(|(p, e)| (p.as_bytes().to_vec(), e.clone()))
            .collect();
        let tree = build_tree(store, &map).unwrap();
        let (old, change) = current_change(f);
        let change = Change {
            tree,
            predecessors: vec![old],
            ..change
        };
        let rev = store.put(&change.encode().unwrap()).unwrap();
        let view = View::new(rev.clone(), vec![]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::SNAPSHOT,
            &view,
            &[rev],
            None,
        )
        .unwrap();
    }

    fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
        store_file(
            f.repo.store(),
            HashAlgorithm::Sha384,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn state(f: &Fixture) -> WcState {
        WcState::load(&f.repo).unwrap()
    }

    /// Makes the fixture root a real, empty Git repository for tests of the
    /// colocated working-copy rules.
    fn init_git_repo(f: &Fixture) {
        let mut command = std::process::Command::new("git");
        crate::env::apply_to_command(&mut command);
        let output = command
            .current_dir(root(f))
            .args(["init", "--quiet", "--template=", "-b", "main"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    fn put_record(f: &Fixture, path: &str, state: PathState) {
        let mut s = WcState::load(&f.repo).unwrap();
        let meta = fs::symlink_metadata(root(f).join(path)).ok();
        s.records.insert(
            path.as_bytes().to_vec(),
            WcRecord {
                state,
                size: meta.as_ref().map_or(0, Metadata::len),
                mtime_ns: meta.as_ref().map_or(0, mtime_ns),
            },
        );
        s.save(&f.repo).unwrap();
    }

    #[test]
    fn records_files_dirs_and_links_and_nothing_when_unchanged() {
        let mut f = setup();
        write(&f, "a.txt", b"one");
        write(&f, "d/e/b.txt", b"two");
        fs::create_dir_all(root(&f).join("empty/inner")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("d/missing", root(&f).join("link")).unwrap();
        let (rev0, before) = current_change(&f);
        let r = snap(&mut f);
        assert!(r.op.is_some());
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let t = tree(&f);
        assert_eq!(t.get("a.txt"), Some(&file("one")));
        assert_eq!(t.get("d/e/b.txt"), Some(&file("two")));
        assert!(
            !t.keys().any(|k| k.starts_with("empty")),
            "empty dirs: {t:?}"
        );
        #[cfg(unix)]
        assert_eq!(
            t.get("link"),
            Some(&(EntryKind::Symlink, b"d/missing".to_vec()))
        );
        // Same Change, old Revision as predecessor (Requirement 8.2).
        let (_, after) = current_change(&f);
        assert_eq!(after.id, before.id);
        assert_eq!(after.predecessors, vec![rev0]);
        assert_eq!(after.description, before.description);
        // Nothing changed: no Operation (Requirement 8.3).
        let n = f.idx.ops().len();
        assert_eq!(snap(&mut f).op, None);
        assert_eq!(f.idx.ops().len(), n);
        // An edit and a deletion are recorded.
        write(&f, "a.txt", b"one!");
        fs::remove_file(root(&f).join("d/e/b.txt")).unwrap();
        assert!(snap(&mut f).op.is_some());
        let t = tree(&f);
        assert_eq!(t.get("a.txt"), Some(&file("one!")));
        assert!(!t.contains_key("d/e/b.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_refuses_an_over_budget_tree_without_recording_it() {
        let mut f = setup();
        write(&f, &format!("{}file", "d/".repeat(256)), b"nested");
        let view = f.idx.current_view().cloned();
        let oplog = f.repo.dir().join("oplog");
        let before = fs::read(&oplog).unwrap();
        assert!(matches!(
            snapshot_with(&f.repo, &mut f.idx, &f.device, &[]),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        assert_eq!(f.idx.current_view(), view.as_ref());
        assert_eq!(fs::read(&oplog).unwrap(), before);
        fs::remove_dir_all(root(&f).join("d")).unwrap();
        write(&f, "file", b"ordinary");
        assert!(snap(&mut f).op.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn executable_bit_gives_the_executable_kind() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = setup();
        write(&f, "run.sh", b"#!/bin/sh\n");
        fs::set_permissions(root(&f).join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        snap(&mut f);
        assert_eq!(tree(&f)["run.sh"].0, EntryKind::Executable);
    }

    #[test]
    fn skips_repository_dirs_ignored_untracked_paths_and_bad_names() {
        let mut f = setup();
        write(&f, "tracked.log", b"keep me");
        snap(&mut f);
        write(&f, ".gitignore", b"*.log\nbuild/\n");
        write(&f, "new.log", b"ignored");
        write(&f, "build/out", b"ignored");
        write(&f, "src/.gitignore", b"local\n");
        write(&f, "src/local", b"ignored");
        write(&f, "src/main.rs", b"fn main() {}");
        write(&f, ".git/config", b"x");
        write(&f, "sub/.sor/config", b"x");
        write(&f, "sub/file", b"x");
        write(&f, ".sor-init-abc/config", b"x");
        write(
            &f,
            "deep/.sor-init-abc",
            b"kept: only the root's are skipped",
        );
        let r = snap(&mut f);
        let t = tree(&f);
        let paths: Vec<&str> = t.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            [
                ".gitignore",
                "deep/.sor-init-abc",
                "src/.gitignore",
                "src/main.rs",
                "tracked.log"
            ]
        );
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }

    /// `.Git` sits alone: next to `.git` on a case-insensitive disk (Windows)
    /// both names are one directory, listed as `.git`, which is skipped.
    #[test]
    fn names_a_tree_cannot_hold_are_skipped_with_a_warning() {
        let mut f = setup();
        write(&f, ".Git/HEAD", b"bad name");
        write(&f, "ok", b"x");
        let r = snap(&mut f);
        assert_eq!(tree(&f).keys().collect::<Vec<_>>(), ["ok"]);
        assert_eq!(
            r.warnings,
            [Warning::BadName {
                path: b".Git".to_vec()
            }]
        );
    }

    #[test]
    fn snapshot_skips_hfs_repository_aliases() {
        let mut f = setup();
        let alias = ".g\u{200c}it";
        write(&f, &format!("{alias}/file"), b"aliased");
        write(&f, "ok", b"ordinary");
        let report = snap(&mut f);
        assert_eq!(tree(&f).keys().collect::<Vec<_>>(), ["ok"]);
        assert_eq!(
            report.warnings,
            [Warning::BadName {
                path: alias.as_bytes().to_vec()
            }]
        );
    }

    #[test]
    fn snapshot_keeps_tracked_hfs_aliases_without_reading_them() {
        let mut f = setup();
        let alias = ".g\u{200c}it";
        let path = format!("{alias}/note.txt");
        let entry = Entry {
            kind: EntryKind::File,
            target: blob(&f, b"tracked"),
        };
        set_tree(&mut f, &[(&path, entry.clone())]);
        write(&f, &path, b"tracked");
        put_record(&f, &path, PathState::Normal(entry));
        assert_eq!(snap(&mut f).op, None);

        write(&f, &path, b"not snapshotted");
        assert_eq!(snap(&mut f).op, None);
        assert_eq!(tree(&f)[&path], file("tracked"));

        fs::rename(root(&f).join(alias), root(&f).join("renamed")).unwrap();
        assert!(snap(&mut f).op.is_some());
        assert!(!tree(&f).contains_key(&path));
        assert_eq!(tree(&f)["renamed/note.txt"], file("not snapshotted"));
    }

    #[test]
    fn nested_repository_keeps_its_tracked_entries() {
        let mut f = setup();
        write(&f, "sub/a", b"tracked");
        snap(&mut f);
        write(&f, "sub/a", b"changed inside the nested repository");
        write(&f, "sub/b", b"new");
        fs::create_dir(root(&f).join("sub/.git")).unwrap();
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert_eq!(tree(&f)["sub/a"], file("tracked"));
        assert_eq!(
            r.warnings,
            [Warning::NestedRepository {
                path: b"sub".to_vec()
            }]
        );
    }

    #[test]
    fn new_files_over_the_cap_need_include() {
        let mut f = setup();
        let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
        write(&f, "big.bin", &big);
        write(&f, "dir/big2.bin", &big);
        let r = snap(&mut f);
        assert_eq!(
            r.too_large,
            [
                (b"big.bin".to_vec(), DEFAULT_CAP + 1),
                (b"dir/big2.bin".to_vec(), DEFAULT_CAP + 1)
            ]
        );
        assert!(tree(&f).is_empty());
        let r = snap_with(&mut f, &["big.bin", "dir"]);
        assert!(r.too_large.is_empty());
        let t = tree(&f);
        assert_eq!(t["big.bin"].1, big);
        assert_eq!(t["dir/big2.bin"].1, big);
        // 1 MiB and over is chunked: the target is a File_Manifest (Requirement 8.4).
        let (_, change) = current_change(&f);
        let store = f.repo.store();
        let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
        let target = &root.get(b"big.bin").unwrap().target;
        assert!(store
            .get(target)
            .unwrap()
            .starts_with(b"pqvcs/manifest/v1\0"));
        // Once tracked, a larger edit is recorded without --include.
        let bigger = vec![8u8; (DEFAULT_CAP + 2) as usize];
        write(&f, "big.bin", &bigger);
        assert!(snap(&mut f).op.is_some());
        assert_eq!(tree(&f)["big.bin"].1, bigger);
    }

    #[test]
    fn include_case_aliases_follow_repo_case_sensitivity() {
        let f = setup();
        let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
        write(&f, "Big.bin", &big);
        write(&f, "Sub/Nested.bin", &big);

        let reopen = |f: Fixture, ci: bool| -> Fixture {
            let Fixture {
                _dir,
                repo,
                idx,
                device,
            } = f;
            let root_path = repo.root().to_path_buf();
            drop(repo);
            let config_path = root_path.join(".sor/config");
            let text = fs::read_to_string(&config_path).unwrap();
            let updated = if ci {
                text.replace("case_insensitive = false", "case_insensitive = true")
            } else {
                text.replace("case_insensitive = true", "case_insensitive = false")
            };
            fs::write(&config_path, updated).unwrap();
            let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
            Fixture {
                _dir,
                repo,
                idx,
                device,
            }
        };

        let mut f = reopen(f, false);
        let r = snap_with(&mut f, &["big.bin", "sub"]);
        assert_eq!(r.too_large.len(), 2);
        assert!(tree(&f).is_empty());

        let mut f = reopen(f, true);
        let r = snap_with(&mut f, &["big.bin", "sub"]);
        assert!(r.too_large.is_empty());
        let t = tree(&f);
        assert_eq!(t["Big.bin"].1, big);
        assert_eq!(t["Sub/Nested.bin"].1, big);
    }

    #[test]
    fn exact_include_does_not_pull_in_case_clash_sibling() {
        let f = setup();
        let big = vec![7u8; (DEFAULT_CAP + 1) as usize];
        write(&f, "Big.bin", &big);
        write(&f, "big.bin", &big);
        // Only case-sensitive filesystems hold both files at once.
        let entries = list_dir(&root(&f)).unwrap();
        let has_both = entries
            .iter()
            .any(|(n, _)| n.as_deref() == Some(b"Big.bin"))
            && entries
                .iter()
                .any(|(n, _)| n.as_deref() == Some(b"big.bin"));
        if !has_both {
            return;
        }
        let Fixture {
            _dir,
            repo,
            idx,
            device,
        } = f;
        let root_path = repo.root().to_path_buf();
        drop(repo);
        let config_path = root_path.join(".sor/config");
        let text = fs::read_to_string(&config_path).unwrap();
        fs::write(
            &config_path,
            text.replace("case_insensitive = false", "case_insensitive = true"),
        )
        .unwrap();
        let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
        let mut f = Fixture {
            _dir,
            repo,
            idx,
            device,
        };

        let r = snap_with(&mut f, &["Big.bin"]);
        assert_eq!(r.too_large, [(b"big.bin".to_vec(), DEFAULT_CAP + 1)]);
        let t = tree(&f);
        assert!(t.contains_key("Big.bin"));
        assert!(!t.contains_key("big.bin"));
    }

    #[test]
    fn resolve_include_path_does_not_traverse_directory_symlinks() {
        let f = setup();
        let target = root(&f).join("Target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("Secret.bin"), b"x").unwrap();
        let link = root(&f).join("Link");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_dir(&target, &link).is_ok();
        if !linked {
            return;
        }
        // Must not follow `Link` to discover `Secret.bin`.
        assert_eq!(
            resolve_include_path(&root(&f), b"link/secret.bin"),
            b"link/secret.bin"
        );
    }

    const DEFAULT_CAP: u64 = crate::repo::DEFAULT_MAX_NEW_FILE_SIZE;

    #[test]
    fn fast_path_reuses_the_record_only_two_seconds_after_the_mtime() {
        let mut f = setup();
        write(&f, "a", b"real");
        let meta = fs::metadata(root(&f).join("a")).unwrap();
        let fake = blob(&f, b"fake");
        let fake_record = |written_ms| {
            let mut s = WcState::new(written_ms);
            s.records.insert(
                b"a".to_vec(),
                WcRecord {
                    state: PathState::Normal(Entry {
                        kind: EntryKind::File,
                        target: fake.clone(),
                    }),
                    size: meta.len(),
                    mtime_ns: mtime_ns(&meta),
                },
            );
            s
        };
        let mtime_ms = mtime_ns(&meta) / 1_000_000;
        // Under 2 seconds: the file is read.
        fake_record(mtime_ms + 1_000).save(&f.repo).unwrap();
        snap(&mut f);
        assert_eq!(tree(&f)["a"], file("real"));
        // 2 seconds or more: the record is trusted and the file isn't read.
        set_tree(&mut f, &[]);
        fake_record(mtime_ms + 2_001).save(&f.repo).unwrap();
        snap(&mut f);
        assert_eq!(tree(&f)["a"], file("fake"));
        // The new cache records the file as normal, taken when the scan began.
        let s = state(&f);
        assert!(matches!(&s.records[&b"a"[..]].state, PathState::Normal(e) if e.target == fake));
        assert!(s.written_ms >= mtime_ms);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_files_and_dirs_keep_their_entries() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = setup();
        write(&f, "secret", b"old");
        write(&f, "locked/inner", b"old inner");
        snap(&mut f);
        write(&f, "secret", b"new");
        let base = root(&f);
        let mode =
            |p: &str, m| fs::set_permissions(base.join(p), fs::Permissions::from_mode(m)).unwrap();
        mode("secret", 0o000);
        mode("locked", 0o000);
        if fs::read(root(&f).join("secret")).is_ok() {
            // Running as root: permissions don't stop reads, nothing to test.
            mode("locked", 0o755);
            return;
        }
        let r = snap(&mut f);
        mode("locked", 0o755);
        mode("secret", 0o644);
        assert_eq!(r.op, None, "unreadable paths must not read as deleted");
        let t = tree(&f);
        assert_eq!(t["secret"], file("old"));
        assert_eq!(t["locked/inner"], file("old inner"));
        let named: Vec<&[u8]> = r
            .warnings
            .iter()
            .map(|w| match w {
                Warning::Unreadable { path, .. } => path.as_slice(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(named, [&b"locked"[..], b"secret"]);
        // Readable again: the edit is recorded.
        assert!(snap(&mut f).op.is_some());
        assert_eq!(tree(&f)["secret"], file("new"));
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_in_place_of_a_file_keeps_the_entry() {
        let mut f = setup();
        write(&f, "s", b"was a file");
        snap(&mut f);
        fs::remove_file(root(&f).join("s")).unwrap();
        let _sock = std::os::unix::net::UnixListener::bind(root(&f).join("s")).unwrap();
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert_eq!(
            r.warnings,
            [Warning::OtherKind {
                path: b"s".to_vec()
            }]
        );
    }

    fn submodule_with(f: &Fixture, byte: u8) -> Entry {
        let id = GitId::new(ObjectFormat::Sha1, &[byte; 20]).unwrap();
        Entry {
            kind: EntryKind::Submodule,
            target: f
                .repo
                .store()
                .put(&GitLink { id }.encode().unwrap())
                .unwrap(),
        }
    }

    fn submodule(f: &Fixture) -> Entry {
        submodule_with(f, 7)
    }

    fn unsupported_kind(f: &Fixture, path: &str) -> bool {
        matches!(
            &state(f).records[path.as_bytes()].state,
            PathState::Unmaterialized { reason: r, .. } if r == reason::UNSUPPORTED_KIND
        )
    }

    #[test]
    fn a_submodule_without_a_record_is_unmaterialized_not_deleted() {
        let mut f = setup();
        let sub = submodule(&f);
        set_tree(&mut f, &[("sub", sub)]);
        let before = tree(&f);
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(tree(&f), before);
        assert!(unsupported_kind(&f, "sub"));
        // Files at the path don't replace the entry and aren't recorded as stored.
        write(&f, "sub/x", b"local");
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert_eq!(
            r.warnings,
            [Warning::UnmaterializedKept {
                path: b"sub".to_vec()
            }]
        );
        assert_eq!(tree(&f), before);
        assert!(!state(&f).records.contains_key(&b"sub/x"[..]));
    }

    #[test]
    fn a_submodule_with_a_nested_repository_on_disk_is_kept() {
        let mut f = setup();
        let sub = submodule(&f);
        set_tree(&mut f, &[("sub", sub)]);
        let before = tree(&f);
        write(&f, "sub/.git", b"gitdir: ../.git/modules/sub");
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert_eq!(
            r.warnings,
            [Warning::NestedRepository {
                path: b"sub".to_vec()
            }]
        );
        assert_eq!(tree(&f), before);
        assert!(unsupported_kind(&f, "sub"));
    }

    #[test]
    fn unmaterialized_paths_are_kept() {
        let mut f = setup();
        let target = blob(&f, b"from linux");
        let e = Entry {
            kind: EntryKind::File,
            target,
        };
        // `dir` is a directory entry whose target is a blob (kind mismatch).
        // It has no WC_State record: flatten alone keeps it whole.
        let not_a_tree = Entry {
            kind: EntryKind::Directory,
            target: blob(&f, b"not a tree"),
        };
        set_tree(
            &mut f,
            &[
                ("CON", e.clone()),
                ("dir", not_a_tree),
                ("sub/aux", e.clone()),
            ],
        );
        put_record(
            &f,
            "CON",
            PathState::Unmaterialized {
                entry: e.clone(),
                reason: b"reserved name".to_vec(),
            },
        );
        put_record(
            &f,
            "sub/aux",
            PathState::Unmaterialized {
                entry: e.clone(),
                reason: b"reserved name".to_vec(),
            },
        );
        let before = tree(&f);
        // Nothing on disk at all: not a deletion (Requirement 8.9).
        let r = snap(&mut f);
        assert_eq!(r.op, None, "{:?}", tree(&f));
        assert_eq!(tree(&f), before);
        assert!(matches!(
            state(&f).records[&b"CON"[..]].state,
            PathState::Unmaterialized { .. }
        ));
        // Something the user put at the path doesn't replace the entry.
        let con_visible = visible_file_supported("CON");
        let aux_child_visible = visible_file_supported("sub/aux/x");
        if con_visible {
            write(&f, "CON", b"local file");
        }
        if aux_child_visible {
            write(&f, "sub/aux/x", b"local dir");
        }
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        let mut expected = Vec::new();
        if con_visible {
            expected.push(Warning::UnmaterializedKept {
                path: b"CON".to_vec(),
            });
        }
        if aux_child_visible {
            expected.push(Warning::UnmaterializedKept {
                path: b"sub/aux".to_vec(),
            });
        }
        assert_eq!(r.warnings, expected);
        // And no record claims the local bytes are stored (Checkout must rescue them).
        assert!(!state(&f).records.contains_key(&b"sub/aux/x"[..]));
        // A local symlink at the path doesn't replace the entry either.
        #[cfg(unix)]
        {
            fs::remove_file(root(&f).join("CON")).unwrap();
            std::os::unix::fs::symlink("elsewhere", root(&f).join("CON")).unwrap();
            let r = snap(&mut f);
            assert_eq!(r.op, None);
            assert!(r.warnings.contains(&Warning::UnmaterializedKept {
                path: b"CON".to_vec()
            }));
            assert_eq!(tree(&f), before);
            assert!(matches!(
                state(&f).records[&b"CON"[..]].state,
                PathState::Unmaterialized { .. }
            ));
        }
    }

    #[test]
    fn an_ignored_file_replacing_a_tracked_dir_is_not_added() {
        let mut f = setup();
        write(&f, "output/report.txt", b"tracked");
        snap(&mut f);
        write(&f, ".gitignore", b"/output\n");
        fs::remove_dir_all(root(&f).join("output")).unwrap();
        write(&f, "output", b"an ignored file");
        snap(&mut f);
        let t = tree(&f);
        assert!(!t.contains_key("output"), "{t:?}");
        assert!(!t.contains_key("output/report.txt"));
    }

    #[test]
    fn ignored_pending_removals_stay_pending() {
        let mut f = setup();
        write(&f, ".gitignore", b"q\nignored/\n");
        write(&f, "q", b"held");
        write(&f, "ignored/r", b"held too");
        snap(&mut f);
        for p in ["q", "ignored/r"] {
            let content = fs::read(root(&f).join(p)).unwrap();
            put_record(
                &f,
                p,
                PathState::Pending {
                    wanted: None,
                    disk: blob(&f, &content),
                    reason: crate::wc::state::reason::IN_USE.to_vec(),
                },
            );
        }
        write(&f, "ignored/untracked", b"still ignored");
        assert_eq!(snap(&mut f).op, None);
        let s = state(&f);
        for p in [&b"q"[..], b"ignored/r"] {
            assert!(
                matches!(s.records[p].state, PathState::Pending { wanted: None, .. }),
                "{p:?}"
            );
        }
        assert!(!tree(&f).contains_key("ignored/untracked"));
    }

    #[test]
    fn pending_paths_keep_the_wanted_entry_until_the_disk_changes() {
        let mut f = setup();
        let wanted = Entry {
            kind: EntryKind::File,
            target: blob(&f, b"wanted"),
        };
        set_tree(&mut f, &[("p", wanted.clone())]);
        write(&f, "p", b"old held");
        put_record(
            &f,
            "p",
            PathState::Pending {
                wanted: Some(wanted.clone()),
                disk: blob(&f, b"old held"),
                reason: crate::wc::state::reason::IN_USE.to_vec(),
            },
        );
        assert_eq!(snap(&mut f).op, None);
        assert!(matches!(
            state(&f).records[&b"p"[..]].state,
            PathState::Pending { .. }
        ));
        // Gone from disk: still not a deletion.
        fs::remove_file(root(&f).join("p")).unwrap();
        assert_eq!(snap(&mut f).op, None);
        assert!(matches!(
            state(&f).records[&b"p"[..]].state,
            PathState::Pending { .. }
        ));
        // The user's edit is recorded as such.
        write(&f, "p", b"user edit");
        assert!(snap(&mut f).op.is_some());
        assert_eq!(tree(&f)["p"], file("user edit"));
        assert!(matches!(
            state(&f).records[&b"p"[..]].state,
            PathState::Normal(_)
        ));
    }

    #[test]
    fn pending_removal_and_a_large_pending_file_stay_pending() {
        let mut f = setup();
        let held = vec![1u8; (DEFAULT_CAP + 1) as usize];
        write(&f, "q", &held);
        put_record(
            &f,
            "q",
            PathState::Pending {
                wanted: None,
                disk: blob(&f, &held),
                reason: crate::wc::state::reason::READ_ONLY.to_vec(),
            },
        );
        let r = snap(&mut f);
        assert_eq!(r.op, None);
        assert!(r.too_large.is_empty());
        assert!(matches!(
            state(&f).records[&b"q"[..]].state,
            PathState::Pending { wanted: None, .. }
        ));
    }

    fn conflict(f: &Fixture) -> ObjectId {
        let c = Conflict {
            origin: ConflictOrigin::from_code(1).unwrap(),
            base: ConflictSide::absent(),
            current: ConflictSide::entry(EntryKind::File, blob(f, b"cur")),
            other: ConflictSide::entry(EntryKind::File, blob(f, b"oth")),
        };
        f.repo.store().put(&c.encode().unwrap()).unwrap()
    }

    #[test]
    fn conflicts_are_kept_until_the_file_is_edited() {
        let mut f = setup();
        let c = conflict(&f);
        let entry = Entry {
            kind: EntryKind::Conflict,
            target: c.clone(),
        };
        set_tree(&mut f, &[("c", entry.clone()), ("gone", entry.clone())]);
        let markers = b"<<<<<<< current\ncur\n=======\noth\n>>>>>>> before agent run\n";
        write(&f, "c", markers);
        put_record(
            &f,
            "c",
            PathState::ConflictWritten {
                conflict: c.clone(),
                written: Some(blob(&f, markers)),
            },
        );
        put_record(
            &f,
            "gone",
            PathState::ConflictWritten {
                conflict: c.clone(),
                written: None,
            },
        );
        let before = tree(&f);
        assert_eq!(snap(&mut f).op, None);
        assert_eq!(tree(&f), before);
        write(&f, "c", b"resolved");
        assert!(snap(&mut f).op.is_some());
        let t = tree(&f);
        assert_eq!(t["c"], file("resolved"));
        assert_eq!(t["gone"].0, EntryKind::Conflict);
    }

    #[test]
    fn a_link_written_as_a_file_reads_back_as_a_link() {
        let mut f = setup();
        let target = blob(&f, b"../elsewhere");
        set_tree(
            &mut f,
            &[(
                "l",
                Entry {
                    kind: EntryKind::Symlink,
                    target: target.clone(),
                },
            )],
        );
        write(&f, "l", b"../elsewhere");
        put_record(&f, "l", PathState::SymlinkAsFile { target });
        assert_eq!(snap(&mut f).op, None);
        write(&f, "l", b"new/target");
        assert!(snap(&mut f).op.is_some());
        assert_eq!(tree(&f)["l"], (EntryKind::Symlink, b"new/target".to_vec()));
        assert!(matches!(
            state(&f).records[&b"l"[..]].state,
            PathState::SymlinkAsFile { .. }
        ));
        // At the chunking threshold the target is still one blob.
        let long = vec![b'x'; (DEFAULT_CAP + 1) as usize];
        write(&f, "l", &long);
        assert!(snap(&mut f).op.is_some());
        let (_, change) = current_change(&f);
        let store = f.repo.store();
        let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
        let target = &root.get(b"l").unwrap().target;
        assert!(store.get(target).unwrap().starts_with(b"pqvcs/blob/v1\0"));
        assert_eq!(tree(&f)["l"], (EntryKind::Symlink, long));
    }

    #[test]
    fn new_unportable_paths_are_warned_about_and_recorded() {
        let mut f = setup();
        if visible_file_supported("old/aux.c") {
            write(&f, "old/aux.c", b"x");
        }
        snap(&mut f);
        let nul_visible = visible_file_supported("nul.txt");
        if nul_visible {
            write(&f, "nul.txt", b"x");
        }
        write(&f, "ok.txt", b"x");
        let r = snap(&mut f);
        let mut expected = Vec::new();
        if nul_visible {
            assert!(tree(&f).contains_key("nul.txt"));
            expected.push(Warning::Portability {
                path: b"nul.txt".to_vec(),
                problem: Problem::ReservedName,
            });
        } else {
            assert!(!tree(&f).contains_key("nul.txt"));
        }
        assert_eq!(r.warnings, expected);
    }

    #[test]
    fn scan_revision_warns_when_the_root_makes_a_new_path_too_long() {
        let f = setup_long_root();
        let root_units = logical_units(f.repo.root());
        assert_eq!(root_units, 201, "test root length calculation failed");
        let name_len = 260usize - root_units;
        let control = "b".repeat(name_len - 1);
        let name = "a".repeat(name_len);
        write(&f, &control, b"x");
        write(&f, &name, b"x");
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        assert_eq!(
            scan.report.warnings,
            [Warning::Portability {
                path: name.into_bytes(),
                problem: Problem::PathTooLong
            }]
        );
    }

    #[test]
    fn a_damaged_cache_stops_the_snapshot() {
        let mut f = setup();
        write(&f, "a", b"x");
        fs::write(crate::wc::state::path(&f.repo), b"junk").unwrap();
        assert!(snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).is_err());
        assert_eq!(f.idx.ops().len(), 1);
    }

    #[test]
    fn scan_revision_records_nothing_and_saves_nothing() {
        let f = setup();
        write(&f, "a", b"x");
        let n = f.idx.ops().len();
        let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
        let (view, rev) = scan.changed.clone().unwrap();
        assert_eq!(view.working_copy, rev);
        assert!(f.repo.store().contains(&rev).unwrap());
        assert!(f
            .repo
            .store()
            .contains(&ObjectId::of(HashAlgorithm::Sha384, &view).unwrap())
            .unwrap());
        assert_eq!(f.idx.ops().len(), n);
        assert!(!crate::wc::state::path(&f.repo).exists());
        assert!(scan.state.records.contains_key(&b"a"[..]));
        assert_eq!(scan.report.op, None);
    }

    #[test]
    fn git_excludes_apply_only_when_colocated() {
        let home = GitTestDir::new("scan-excludes-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        write(&f, ".git/info/exclude", b"*.log\n");
        write(&f, "a.log", b"a");
        // Not colocated, `.sor/git/config` missing: the Snapshot reads no Git
        // file and the log file stays (Requirement 5.1).
        snap(&mut f);
        assert_eq!(tree(&f)["a.log"], file("a"));
        // Colocation writes `.sor/git/config` (Requirement 4.4); from then on
        // `.git/info/exclude` keeps new files out, but a recorded path stays.
        init_git_repo(&f);
        write(
            &f,
            ".sor/git/config",
            b"format = 1\nobject_format = sha384\n",
        );
        write(&f, "b.log", b"b");
        snap(&mut f);
        let t = tree(&f);
        assert_eq!(t["a.log"], file("a"));
        assert!(!t.contains_key("b.log"));
        // A `.gitignore` override it, a negation too.
        write(&f, ".gitignore", b"!b.log\n");
        snap(&mut f);
        assert!(tree(&f).contains_key("b.log"));
    }

    #[test]
    fn core_excludes_file_applies_when_colocated() {
        let home = GitTestDir::new("scan-cfg-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        write(&f, ".sor/git/config", b"format = 1\n");
        // Colocation needs `.git` to be a directory too (Requirement 4.4).
        fs::create_dir_all(root(&f).join(".git")).unwrap();
        init_git_repo(&f);
        // Git's default `$XDG_CONFIG_HOME/git/ignore`.
        let default = home.path().join("xdg").join("git").join("ignore");
        fs::create_dir_all(default.parent().unwrap()).unwrap();
        fs::write(&default, b"*.tmp\n").unwrap();
        env.set("XDG_CONFIG_HOME", home.path().join("xdg"));
        write(&f, "x.tmp", b"x");
        write(&f, "keep.txt", b"k");
        snap(&mut f);
        let t = tree(&f);
        assert!(!t.contains_key("x.tmp"));
        assert_eq!(t["keep.txt"], file("k"));
        // The Repository's own `core.excludesFile` wins over the default one.
        let mine = root(&f).join(".git").join("mine");
        fs::create_dir_all(mine.parent().unwrap()).unwrap();
        fs::write(&mine, b"*.txt\n").unwrap();
        // Git config uses backslashes as escapes, so write the path in the
        // forward-slash form Windows Git also accepts.
        let mine_config = mine.display().to_string().replace('\\', "/");
        let cfg = format!("[core]\n\texcludesFile = {mine_config}\n");
        write(&f, ".git/config", cfg.as_bytes());
        write(&f, "y.txt", b"y");
        snap(&mut f);
        let t = tree(&f);
        assert_eq!(t["x.tmp"], file("x"));
        assert!(!t.contains_key("y.txt"));
    }

    #[test]
    fn an_unreadable_exclude_file_keeps_the_working_copy() {
        let home = GitTestDir::new("scan-unreadable-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        write(&f, "a", b"one");
        snap(&mut f);
        assert_eq!(tree(&f)["a"], file("one"));
        // Colocated, with a `.git/info/exclude` that is a directory, so it
        // can't be read: its patterns are missing, so the whole working copy
        // is kept as it was.
        write(&f, ".sor/git/config", b"format = 1\n");
        fs::create_dir_all(root(&f).join(".git").join("info").join("exclude")).unwrap();
        init_git_repo(&f);
        write(&f, "a", b"two");
        write(&f, "b", b"new");
        let r = snap(&mut f);
        assert_eq!(r.op, None, "an unreadable exclude file must not lose files");
        let t = tree(&f);
        assert_eq!(t["a"], file("one"));
        assert!(!t.contains_key("b"));
        match r.warnings.as_slice() {
            [Warning::Unreadable { path, .. }] => assert_eq!(path, b".git/info/exclude"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn helpers() {
        assert!(under(b"a/b", b"a"));
        assert!(under(b"a", b"a"));
        assert!(!under(b"ab", b"a"));
        assert!(under(b"x", b""));
        assert_eq!(ancestors(b"a/b/c").collect::<Vec<_>>(), [&b"a"[..], b"a/b"]);
        let mut m = BTreeMap::new();
        for k in ["a", "a.b", "a/x", "a/y/z", "a0", "b"] {
            m.insert(k.as_bytes().to_vec(), ());
        }
        let mut got = keys_under(&m, b"a");
        got.sort();
        assert_eq!(got, [b"a".to_vec(), b"a/x".to_vec(), b"a/y/z".to_vec()]);
    }

    /// Signature-dependent tests for the M3 Git working-copy rules: they
    /// record snapshot Operations, so the backend filter includes them.
    #[cfg(test)]
    mod git_tests {
        use super::*;

        fn git(f: &Fixture, args: &[&str]) {
            let mut command = std::process::Command::new("git");
            crate::env::apply_to_command(&mut command);
            let output = command.current_dir(root(f)).args(args).output().unwrap();
            assert!(output.status.success(), "git {args:?}: {output:?}");
        }

        fn mark_colocated(f: &Fixture) {
            write(f, ".sor/git/config", b"format = 1\nobject_format = sha1\n");
        }

        #[test]
        fn git_symlink_placeholders_read_back_only_while_git_writes_them() {
            let home = GitTestDir::new("scan-git-symlink-home");
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, home.path());
            let mut f = setup();
            init_git_repo(&f);
            mark_colocated(&f);
            git(&f, &["config", "--local", "core.symlinks", "false"]);

            let target = b"dir/target";
            let link = Entry {
                kind: EntryKind::Symlink,
                target: blob(&f, target),
            };
            set_tree(&mut f, &[("link", link)]);
            write(&f, "link", target);
            let r = snap(&mut f);
            assert_eq!(r.op, None, "the placeholder is still the symlink");
            assert_eq!(
                tree(&f).get("link"),
                Some(&(EntryKind::Symlink, target.to_vec()))
            );

            env.set("ORD_GIT", home.path().join("missing-git"));
            let r = snap(&mut f);
            assert_eq!(
                r.op, None,
                "an unavailable Git keeps the last matching symlink setting"
            );
            assert_eq!(
                tree(&f).get("link"),
                Some(&(EntryKind::Symlink, target.to_vec()))
            );
            env.remove("ORD_GIT");

            #[cfg(not(windows))]
            {
                git(&f, &["config", "--local", "core.symlinks", "true"]);
                let r = snap(&mut f);
                assert!(
                    r.op.is_some(),
                    "with symlinks enabled the same bytes are a plain file"
                );
                assert_eq!(
                    tree(&f).get("link"),
                    Some(&(EntryKind::File, target.to_vec()))
                );
            }
        }

        #[test]
        fn a_checkout_symlink_file_keeps_its_record_when_git_uses_files() {
            let home = GitTestDir::new("scan-checkout-symlink-home");
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, home.path());
            let mut f = setup();
            init_git_repo(&f);
            mark_colocated(&f);
            git(&f, &["config", "--local", "core.symlinks", "false"]);

            let target = blob(&f, b"first/target");
            set_tree(
                &mut f,
                &[(
                    "link",
                    Entry {
                        kind: EntryKind::Symlink,
                        target: target.clone(),
                    },
                )],
            );
            write(&f, "link", b"first/target");
            put_record(&f, "link", PathState::SymlinkAsFile { target });
            assert_eq!(snap(&mut f).op, None);
            assert!(matches!(
                state(&f).records[&b"link"[..]].state,
                PathState::SymlinkAsFile { .. }
            ));

            write(&f, "link", b"edited/target");
            assert!(snap(&mut f).op.is_some());
            assert_eq!(
                tree(&f).get("link"),
                Some(&(EntryKind::Symlink, b"edited/target".to_vec()))
            );
            assert!(matches!(
                state(&f).records[&b"link"[..]].state,
                PathState::SymlinkAsFile { .. }
            ));
        }

        #[test]
        fn sparse_skip_worktree_paths_are_kept_and_bridge_marks_are_not_sparse() {
            let home = GitTestDir::new("scan-sparse-home");
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, home.path());
            let mut f = setup();
            init_git_repo(&f);
            mark_colocated(&f);

            write(&f, "sparse/keep", b"base");
            assert!(snap(&mut f).op.is_some());
            git(&f, &["add", "sparse/keep"]);
            git(&f, &["commit", "--quiet", "-m", "base"]);
            git(&f, &["config", "--local", "core.sparseCheckout", "true"]);
            git(&f, &["update-index", "--skip-worktree", "sparse/keep"]);
            fs::remove_file(root(&f).join("sparse/keep")).unwrap();

            let r = snap(&mut f);
            assert_eq!(r.op, None, "Git's sparse mark keeps the Tree entry");
            assert_eq!(tree(&f)["sparse/keep"], file("base"));

            // The same index bit is not a sparse-checkout rule when the Bridge
            // made it itself; then WC_State alone decides whether to keep it.
            write(&f, ".sor/git/skip-worktree", b"sparse/keep\0");
            let r = snap(&mut f);
            assert!(r.op.is_some());
            assert!(!tree(&f).contains_key("sparse/keep"));
        }

        #[test]
        fn malformed_git_config_fails_the_snapshot_without_changes() {
            let home = GitTestDir::new("scan-bad-config-home");
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, home.path());
            let mut f = setup();
            init_git_repo(&f);
            mark_colocated(&f);

            write(&f, "a", b"one");
            assert!(snap(&mut f).op.is_some());
            let ops = f.idx.ops().len();
            let before = tree(&f);
            let state_before = state(&f);
            write(
                &f,
                ".git/config",
                b"[core]\n\texcludesFile = C:\\Users\\tester\\mine\n",
            );
            write(&f, "a", b"two");

            let error = snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap_err();
            match error {
                CliError::Git {
                    command, stderr, ..
                } => {
                    assert_eq!(command, "rev-parse");
                    assert!(stderr.contains("bad config line"), "{stderr}");
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(f.idx.ops().len(), ops);
            assert_eq!(tree(&f), before);
            assert_eq!(state(&f), state_before);
        }

        #[test]
        fn a_sparse_checkout_file_enables_sparse_marks_through_the_config_cache() {
            let home = GitTestDir::new("scan-sparse-file-only-home");
            let mut env = EnvGuard::new();
            isolate_git_env(&mut env, home.path());
            let mut f = setup();
            init_git_repo(&f);
            mark_colocated(&f);

            write(&f, "sparse/keep", b"base");
            assert!(snap(&mut f).op.is_some());
            git(&f, &["add", "sparse/keep"]);
            git(&f, &["commit", "--quiet", "-m", "base"]);
            git(&f, &["config", "--local", "core.sparseCheckout", "false"]);
            write(&f, ".git/info/sparse-checkout", b"sparse/keep\n");
            git(&f, &["update-index", "--skip-worktree", "sparse/keep"]);
            fs::remove_file(root(&f).join("sparse/keep")).unwrap();

            let r = snap(&mut f);
            assert_eq!(r.op, None, "the sparse file enables the mark");
            assert_eq!(tree(&f)["sparse/keep"], file("base"));
            assert!(
                root(&f).join(".sor/git/config-cache").is_file(),
                "test setup: the second snapshot must use the config cache"
            );

            let r = snap(&mut f);
            assert_eq!(r.op, None, "the cached sparse-file check keeps the entry");
            assert_eq!(tree(&f)["sparse/keep"], file("base"));

            fs::remove_file(root(&f).join(".git/info/sparse-checkout")).unwrap();
            let r = snap(&mut f);
            assert!(
                r.op.is_some(),
                "without sparse config or the file, the missing file is a deletion"
            );
            assert!(!tree(&f).contains_key("sparse/keep"));
        }

        #[test]
        fn a_submodule_path_is_not_entered() {
            let mut f = setup();
            let sub = submodule(&f);
            set_tree(&mut f, &[("sub", sub)]);
            write(&f, "sub/.Git", b"a name a Tree cannot hold");
            let before = tree(&f);
            let r = snap(&mut f);
            assert_eq!(r.op, None);
            assert_eq!(tree(&f), before);
            assert!(
                !r.warnings.iter().any(|warning| matches!(
                    warning,
                    Warning::BadName { path } if path == b"sub/.Git"
                )),
                "the walk entered the submodule: {:?}",
                r.warnings
            );
        }

        #[test]
        fn a_newer_submodule_entry_replaces_a_stale_state_record() {
            let mut f = setup();
            let first = submodule_with(&f, 7);
            set_tree(&mut f, &[("sub", first)]);
            assert!(snap(&mut f).op.is_none());
            assert!(unsupported_kind(&f, "sub"));

            let second = submodule_with(&f, 8);
            set_tree(&mut f, &[("sub", second.clone())]);
            let r = snap(&mut f);
            assert_eq!(r.op, None);
            assert_eq!(
                tree(&f).get("sub").map(|(kind, _)| *kind),
                Some(EntryKind::Submodule)
            );
            match state(&f).records[&b"sub"[..]].state {
                PathState::Unmaterialized { ref entry, .. } => assert_eq!(*entry, second),
                ref other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn add_excludes_rejects_oversized_and_non_regular_files_and_allows_symlinked_excludes_file() {
        let home = GitTestDir::new("scan-bounded-home");
        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, home.path());
        let mut f = setup();
        init_git_repo(&f);
        write(&f, ".sor/git/config", b"format = 1\nobject_format = sha1\n");

        // Oversized .git/info/exclude fails closed with Warning::Unreadable.
        let info_exclude = root(&f).join(".git/info/exclude");
        fs::create_dir_all(info_exclude.parent().unwrap()).unwrap();
        fs::File::create(&info_exclude)
            .unwrap()
            .set_len(MAX_EXCLUDE_FILE_BYTES + 1)
            .unwrap();
        let report = snap(&mut f);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| matches!(w, Warning::Unreadable { .. })),
            "expected Unreadable warning for oversized .git/info/exclude: {:?}",
            report.warnings
        );
        fs::remove_file(&info_exclude).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // FIFO .git/info/exclude does not hang and warns Unreadable.
            mkfifoat(CWD, &info_exclude, Mode::RUSR | Mode::WUSR).unwrap();
            let report = snap(&mut f);
            assert!(report
                .warnings
                .iter()
                .any(|w| matches!(w, Warning::Unreadable { .. })));
            fs::remove_file(&info_exclude).unwrap();

            // Symlink to /dev/null at .git/info/exclude does not hang and warns Unreadable.
            symlink("/dev/null", &info_exclude).unwrap();
            let report = snap(&mut f);
            assert!(report
                .warnings
                .iter()
                .any(|w| matches!(w, Warning::Unreadable { .. })));
            fs::remove_file(&info_exclude).unwrap();

            // User-configured core.excludesFile symlinked to a regular file still works.
            let real_excludes = home.path().join("real-excludes");
            fs::write(&real_excludes, b"*.ignored\n").unwrap();
            let xdg_ignore = home.path().join("xdg/git/ignore");
            fs::create_dir_all(xdg_ignore.parent().unwrap()).unwrap();
            symlink(&real_excludes, &xdg_ignore).unwrap();
            env.set("XDG_CONFIG_HOME", home.path().join("xdg"));
            write(&f, "skip.ignored", b"x");
            write(&f, "keep.txt", b"k");
            let report = snap(&mut f);
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            assert!(!tree(&f).contains_key("skip.ignored"));
            assert!(tree(&f).contains_key("keep.txt"));

            // core.excludesFile symlinked to a FIFO does not hang and warns Unreadable.
            let fifo_excl = home.path().join("fifo-excludes");
            mkfifoat(CWD, &fifo_excl, Mode::RUSR | Mode::WUSR).unwrap();
            fs::remove_file(&xdg_ignore).unwrap();
            symlink(&fifo_excl, &xdg_ignore).unwrap();
            let report = snap(&mut f);
            assert!(report
                .warnings
                .iter()
                .any(|w| matches!(w, Warning::Unreadable { .. })));
        }
    }
}
