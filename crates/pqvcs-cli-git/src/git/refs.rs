//! Managed Git refs and compare-and-swap transactions.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{
    is_remote_tracking_ref_name, GitId, GitSyncRecord, HeadState, ObjectFormat,
};
use pqvcs_kernel::regular_file::{open_read_only, read_bounded, BoundedFile};

use super::binary::Git;
use super::config::{GitConfig, RefStorage};
use super::mapping::Mapping;
use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_core::CliError;

#[doc(hidden)]
pub mod barriers;
mod files_txn;
#[doc(hidden)]
pub mod txn;

#[cfg(debug_assertions)]
#[doc(hidden)]
pub use barriers::file_sync_log;
pub use barriers::flush_barriers;
use barriers::{flush_transaction_dirs_scoped, BarrierSnapshot};
pub(crate) use txn::can_unify_transaction;
use txn::{
    head_link_matches, is_mixed_case_head, plan_unified_head, run_update_ref_stdin,
    transaction_input, transaction_input_with_head, update_head, HeadTxnOp,
};

/// Git 2.46 added `symref-update` and `symref-verify` to `update-ref --stdin`.
#[doc(hidden)]
pub const SYMREF_TXN_VERSION: (u32, u32, u32) = (2, 46, 0);
/// Git 2.52 checks dangling symrefs under its own ref lock during `update-ref --stdin`.
const DANGLING_SYMREF_CHECK_VERSION: (u32, u32, u32) = (2, 52, 0);

/// The Git state observed by the bridge.
#[derive(Debug, Clone)]
pub struct GitState {
    /// Git's attached, detached or unborn HEAD.
    pub head: HeadState,
    /// Resolved commit ID when `head` is `HeadState::Attached` to an unmanaged
    /// symbolic ref that is not present in `refs`, or `None` otherwise.
    pub head_commit: Option<GitId>,
    /// Managed ref names and the commits they point to (annotated tags are peeled).
    pub refs: BTreeMap<Vec<u8>, GitId>,
    /// Raw tag object IDs for peeled annotated tags, keyed by full ref name.
    /// Used as the expected `old` value in compare-and-swap ref updates.
    pub raw_tag_oids: BTreeMap<Vec<u8>, GitId>,
}

impl GitState {
    /// The raw object ID currently stored at `name` in Git: the tag object ID
    /// for a peeled annotated tag, or the commit ID otherwise.
    pub fn raw_ref_oid(&self, name: &[u8]) -> Option<&GitId> {
        self.raw_tag_oids.get(name).or_else(|| self.refs.get(name))
    }

    /// The commit ID that `HEAD` resolves to, including when `HEAD` points
    /// symbolically to an existing unmanaged ref.
    pub fn head_commit(&self) -> Option<&GitId> {
        match &self.head {
            HeadState::Attached(name) => self.refs.get(name).or(self.head_commit.as_ref()),
            HeadState::Detached(id) => Some(id),
            HeadState::Unborn(_) => None,
        }
    }
}

/// One ref update with an expected old value.
#[derive(Debug)]
pub struct RefUpdate {
    /// The full Git ref name.
    pub name: Vec<u8>,
    /// The new value, or `None` to delete the ref.
    pub new: Option<GitId>,
    /// The expected old value, or `None` if the ref must not exist.
    pub old: Option<GitId>,
}

/// A requested `HEAD` move with the `HEAD` observed when it was planned.
#[derive(Debug)]
pub struct HeadUpdate {
    /// The `HEAD` to write.
    pub new: HeadState,
    /// The `HEAD` that `read_state` returned; anything else is `RefError::Moved`.
    pub old: HeadState,
}

/// A Git ref transaction failure.
#[derive(Debug)]
pub enum RefError {
    /// A ref no longer has the expected value.
    Moved,
    /// Another command or repository error.
    Cli(CliError),
}

#[derive(Debug)]
#[doc(hidden)]
pub enum FastRead {
    State(GitState),
    Fallback,
}

#[derive(Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum HeadLink {
    Symbolic(Vec<u8>),
    Detached(GitId),
}

fn byte_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut parts = data.split(|&b| b == b'\n').peekable();
    while let Some(line) = parts.next() {
        if line.is_empty() && parts.peek().is_none() {
            break;
        }
        out.push(line);
    }
    out
}

fn hex_len(format: ObjectFormat) -> usize {
    format.digest_len().saturating_mul(2)
}

fn is_valid_hex_id(format: ObjectFormat, text: &[u8]) -> bool {
    text.len() == hex_len(format) && text.iter().all(u8::is_ascii_hexdigit)
}

#[doc(hidden)]
pub fn parse_git_id(format: ObjectFormat, text: &[u8]) -> Option<GitId> {
    if text.len() != hex_len(format) {
        return None;
    }
    let bytes = hex::decode(text).ok()?;
    GitId::new(format, &bytes).ok()
}

fn parse_git_id_any(text: &[u8]) -> Option<GitId> {
    if text.len() == hex_len(ObjectFormat::Sha1) {
        parse_git_id(ObjectFormat::Sha1, text)
    } else if text.len() == hex_len(ObjectFormat::Sha256) {
        parse_git_id(ObjectFormat::Sha256, text)
    } else {
        None
    }
}

/// Returns whether `name` is a valid Git ref name under `git check-ref-format`.
pub fn valid_ref_name(name: &[u8]) -> bool {
    if name.is_empty()
        || name == b"@"
        || !name.contains(&b'/')
        || name.first() == Some(&b'-')
        || name.first() == Some(&b'/')
        || name.last() == Some(&b'/')
        || name.last() == Some(&b'.')
        || name.windows(2).any(|w| w == b".." || w == b"@{")
    {
        return false;
    }
    for &b in name {
        if b < 0x20
            || b == 0x7f
            || matches!(b, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        {
            return false;
        }
    }
    for component in name.split(|&b| b == b'/') {
        if component.is_empty() || component.first() == Some(&b'.') || component.ends_with(b".lock")
        {
            return false;
        }
    }
    true
}

fn valid_head_ref_name(name: &[u8]) -> bool {
    name.starts_with(b"refs/") && valid_ref_name(name)
}

fn is_parked_ref_name(name: &[u8]) -> bool {
    let Some(parked) = name.strip_prefix(b"refs/ord/parked/") else {
        return false;
    };
    match parked.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let (branch, slash_n) = parked.split_at(pos);
            let n = slash_n.get(1..).unwrap_or_default();
            !branch.is_empty() && !n.is_empty() && n.iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

pub(crate) fn is_writable_ref_name(name: &[u8]) -> bool {
    name.strip_prefix(b"refs/heads/")
        .is_some_and(|branch| !branch.is_empty())
        || name
            .strip_prefix(b"refs/tags/")
            .is_some_and(|tag| !tag.is_empty())
        || is_parked_ref_name(name)
}

pub(crate) fn is_managed_ref_name(name: &[u8]) -> bool {
    is_writable_ref_name(name) || is_remote_tracking_ref_name(name)
}

type RefMaps = (BTreeMap<Vec<u8>, GitId>, BTreeMap<Vec<u8>, GitId>);

#[doc(hidden)]
#[allow(clippy::result_unit_err)]
pub fn packed_refs(data: &[u8], format: ObjectFormat) -> Result<RefMaps, ()> {
    let mut refs = BTreeMap::new();
    let mut raw_tag_oids = BTreeMap::new();
    let mut has_peeled_header = false;
    let mut last_ref: Option<(Vec<u8>, GitId)> = None;
    for line in byte_lines(data) {
        if let Some(comment) = line.strip_prefix(b"#") {
            if let Some(rest) = comment.strip_prefix(b" pack-refs with:")
                && rest
                    .split(|&b| b == b' ')
                    .any(|tok| tok == b"peeled" || tok == b"fully-peeled")
            {
                has_peeled_header = true;
            }
            continue;
        }
        if let Some(peeled_hex) = line.strip_prefix(b"^") {
            if let Some((last_name, raw_id)) = last_ref.take() {
                let peeled_id = parse_git_id(format, peeled_hex).ok_or(())?;
                if last_name.starts_with(b"refs/tags/") {
                    refs.insert(last_name.clone(), peeled_id);
                    raw_tag_oids.insert(last_name, raw_id);
                }
            } else if !is_valid_hex_id(format, peeled_hex) {
                return Err(());
            }
            continue;
        }
        last_ref = None;
        if line.is_empty() {
            return Err(());
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let hex = fields.next().ok_or(())?;
        let name = fields.next().ok_or(())?;
        if hex.is_empty() || name.is_empty() || !valid_ref_name(name) {
            return Err(());
        }
        if is_managed_ref_name(name) {
            if name.starts_with(b"refs/tags/") && !has_peeled_header {
                return Err(());
            }
            let id = parse_git_id(format, hex).ok_or(())?;
            if refs.insert(name.to_vec(), id.clone()).is_some() {
                return Err(());
            }
            last_ref = Some((name.to_vec(), id));
        } else if !is_valid_hex_id(format, hex) {
            return Err(());
        }
    }
    Ok((refs, raw_tag_oids))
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
fn os_name(c: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(c))
}

#[cfg(not(unix))]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(c).ok().map(OsStr::new)
}

#[doc(hidden)]
pub const MAX_REF_FILE_BYTES: u64 = 8 << 10;
#[doc(hidden)]
pub const MAX_PACKED_REFS_BYTES: u64 = 32 << 20;
#[doc(hidden)]
pub const MAX_LOOSE_REF_DEPTH: usize = 64;
const MAX_LOOSE_REF_ENTRIES: usize = 100_000;

#[derive(Debug)]
#[doc(hidden)]
pub struct LooseRefBudget {
    #[doc(hidden)]
    pub max_depth: usize,
    #[doc(hidden)]
    pub remaining_entries: usize,
}

impl Default for LooseRefBudget {
    fn default() -> Self {
        Self {
            max_depth: MAX_LOOSE_REF_DEPTH,
            remaining_entries: MAX_LOOSE_REF_ENTRIES,
        }
    }
}

impl LooseRefBudget {
    fn take_entry(&mut self) -> bool {
        let Some(remaining) = self.remaining_entries.checked_sub(1) else {
            return false;
        };
        self.remaining_entries = remaining;
        true
    }

    fn allows_depth(&self, depth: usize) -> bool {
        depth <= self.max_depth
    }
}

pub(super) fn files_ignorecase(cfg: &GitConfig) -> bool {
    matches!(cfg.ref_storage, RefStorage::Files) && cfg.ignorecase
}

pub(super) fn find_folded_ref<'a>(
    refs: &'a BTreeMap<Vec<u8>, GitId>,
    target: &[u8],
) -> Option<&'a Vec<u8>> {
    let wanted = fold_key(target);
    refs.keys().find(|name| fold_key(name) == wanted)
}

fn scan_loose_dir(
    dir: &Path,
    prefix: &[u8],
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::GitData("Git loose ref is not a regular file"));
        }
        Ok(_) => return Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(CliError::io(dir, e)),
    }

    let mut stack = vec![(dir.to_path_buf(), prefix.to_vec(), 0usize)];
    while let Some((current_dir, current_prefix, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => return Err(CliError::io(current_dir.as_path(), e)),
        };
        for entry in entries {
            if !budget.take_entry() {
                return Ok(true);
            }
            let entry = entry.map_err(|e| CliError::io(current_dir.as_path(), e))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|e| CliError::io(path.as_path(), e))?;
            let os = entry.file_name();
            let Some(name) = os_bytes(&os) else {
                return Ok(true);
            };
            let mut ref_name = current_prefix.clone();
            ref_name.push(b'/');
            ref_name.extend_from_slice(&name);
            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if !budget.allows_depth(next_depth) {
                    return Ok(true);
                }
                stack.push((path, ref_name, next_depth));
            } else if file_type.is_file() {
                if !is_managed_ref_name(&ref_name) {
                    continue;
                }
                if !valid_ref_name(&ref_name) {
                    return Ok(true);
                }
                let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                    Ok(BoundedFile::Bytes(data)) => data,
                    Ok(BoundedFile::NotFound) => return Ok(true),
                    Ok(BoundedFile::NotRegular) => {
                        return Err(CliError::GitData("Git loose ref is not a regular file"));
                    }
                    Ok(BoundedFile::TooLarge) => {
                        return Err(CliError::GitData("Git loose ref exceeds size limit"));
                    }
                    Err(e) => return Err(CliError::io(path.as_path(), e)),
                };
                if data.starts_with(b"ref:") {
                    return Ok(true);
                }
                let lines = byte_lines(&data);
                let Some(line) = lines.first() else {
                    return Ok(true);
                };
                if lines.len() != 1 {
                    return Ok(true);
                }
                let Some(id) = parse_git_id(format, line) else {
                    return Ok(true);
                };
                if let Some(folded) = folded_keys.as_deref_mut() {
                    let key = fold_key(&ref_name);
                    if let Some(existing) = folded.remove(&key) {
                        for old_name in existing {
                            if old_name != ref_name {
                                refs.remove(&old_name);
                            }
                        }
                    }
                    folded.insert(key, vec![ref_name.clone()]);
                }
                refs.insert(ref_name, id);
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(false)
}

mod loose_commit;
use loose_commit::{inspect_loose_tag_object, loose_object_is_commit, LooseTagTarget};

fn is_verified_commit(
    git_dir: &Path,
    id: &GitId,
    known_commits: &HashSet<GitId>,
    mapping: Option<&Mapping>,
) -> bool {
    known_commits.contains(id)
        || mapping.is_some_and(|m| m.revision_for_git(id).is_some())
        || loose_object_is_commit(git_dir, id)
}

#[allow(clippy::too_many_arguments)]
fn scan_loose_tags(
    git_dir: &Path,
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
    raw_tag_oids: &mut BTreeMap<Vec<u8>, GitId>,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    let dir = git_dir.join("refs").join("tags");
    let has_loose_tags_dir = match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => true,
        Ok(meta) if meta.is_file() => false,
        Ok(_) => {
            return Err(CliError::GitData("Git loose ref is not a regular file"));
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            false
        }
        Err(e) => return Err(CliError::io(dir.as_path(), e)),
    };

    let has_packed_tags = refs
        .range::<[u8], _>((
            std::ops::Bound::Included(b"refs/tags/".as_slice()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|(name, _)| name.starts_with(b"refs/tags/"));
    if !has_loose_tags_dir && !has_packed_tags {
        return Ok(false);
    }

    let mut known_commits: HashSet<GitId> = refs
        .iter()
        .filter(|(name, _)| !name.starts_with(b"refs/tags/"))
        .map(|(_, id)| id.clone())
        .collect();
    if let Some(sync) = sync_point {
        known_commits.extend(sync.refs().iter().map(|(_, id)| id.clone()));
        if let HeadState::Detached(id) = &sync.head {
            known_commits.insert(id.clone());
        }
    }

    if has_loose_tags_dir {
        let mut stack = vec![(dir, b"refs/tags".to_vec(), 0usize)];
        while let Some((current_dir, current_prefix, depth)) = stack.pop() {
            let entries = match fs::read_dir(&current_dir) {
                Ok(entries) => entries,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(CliError::io(current_dir.as_path(), e)),
            };
            for entry in entries {
                if !budget.take_entry() {
                    return Ok(true);
                }
                let entry = entry.map_err(|e| CliError::io(current_dir.as_path(), e))?;
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .map_err(|e| CliError::io(path.as_path(), e))?;
                let os = entry.file_name();
                let Some(name) = os_bytes(&os) else {
                    return Ok(true);
                };
                let mut ref_name = current_prefix.clone();
                ref_name.push(b'/');
                ref_name.extend_from_slice(&name);
                if file_type.is_dir() {
                    let next_depth = depth.saturating_add(1);
                    if !budget.allows_depth(next_depth) {
                        return Ok(true);
                    }
                    stack.push((path, ref_name, next_depth));
                } else if file_type.is_file() {
                    if !is_managed_ref_name(&ref_name) {
                        continue;
                    }
                    if !valid_ref_name(&ref_name) {
                        return Ok(true);
                    }
                    let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                        Ok(BoundedFile::Bytes(data)) => data,
                        Ok(BoundedFile::NotFound) => return Ok(true),
                        Ok(BoundedFile::NotRegular) => {
                            return Err(CliError::GitData("Git loose ref is not a regular file"));
                        }
                        Ok(BoundedFile::TooLarge) => {
                            return Err(CliError::GitData("Git loose ref exceeds size limit"));
                        }
                        Err(e) => return Err(CliError::io(path.as_path(), e)),
                    };
                    if data.starts_with(b"ref:") {
                        return Ok(true);
                    }
                    let lines = byte_lines(&data);
                    let Some(line) = lines.first() else {
                        return Ok(true);
                    };
                    if lines.len() != 1 {
                        return Ok(true);
                    }
                    let Some(id) = parse_git_id(format, line) else {
                        return Ok(true);
                    };
                    let (commit_id, raw_tag_oid) = if known_commits.contains(&id)
                        || mapping.is_some_and(|m| m.revision_for_git(&id).is_some())
                    {
                        (id, None)
                    } else {
                        match inspect_loose_tag_object(git_dir, format, &id) {
                            Some(LooseTagTarget::Commit) => (id, None),
                            Some(LooseTagTarget::PeeledCommit(peeled)) => {
                                if !is_verified_commit(git_dir, &peeled, &known_commits, mapping) {
                                    return Ok(true);
                                }
                                (peeled, Some(id))
                            }
                            None => return Ok(true),
                        }
                    };
                    known_commits.insert(commit_id.clone());
                    if let Some(folded) = folded_keys.as_deref_mut() {
                        let key = fold_key(&ref_name);
                        if let Some(existing) = folded.remove(&key) {
                            for old_name in existing {
                                if old_name != ref_name {
                                    refs.remove(&old_name);
                                    raw_tag_oids.remove(&old_name);
                                }
                            }
                        }
                        folded.insert(key, vec![ref_name.clone()]);
                    }
                    if let Some(raw_oid) = raw_tag_oid {
                        raw_tag_oids.insert(ref_name.clone(), raw_oid);
                    } else {
                        raw_tag_oids.remove(&ref_name);
                    }
                    refs.insert(ref_name, commit_id);
                } else {
                    return Err(CliError::GitData("Git loose ref is not a regular file"));
                }
            }
        }
    }

    for (_, id) in refs
        .range::<[u8], _>((
            std::ops::Bound::Included(b"refs/tags/".as_slice()),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(name, _)| name.starts_with(b"refs/tags/"))
    {
        if !is_verified_commit(git_dir, id, &known_commits, mapping) {
            return Ok(true);
        }
        known_commits.insert(id.clone());
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn scan_loose_refs(
    git_dir: &Path,
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
    raw_tag_oids: &mut BTreeMap<Vec<u8>, GitId>,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    let heads = git_dir.join("refs").join("heads");
    if scan_loose_dir(
        &heads,
        b"refs/heads",
        format,
        refs,
        folded_keys.as_deref_mut(),
        budget,
    )? {
        return Ok(true);
    }
    let parked = git_dir.join("refs").join("ord").join("parked");
    if scan_loose_dir(
        &parked,
        b"refs/ord/parked",
        format,
        refs,
        folded_keys.as_deref_mut(),
        budget,
    )? {
        return Ok(true);
    }
    let remotes = git_dir.join("refs").join("remotes");
    if scan_loose_dir(
        &remotes,
        b"refs/remotes",
        format,
        refs,
        folded_keys.as_deref_mut(),
        budget,
    )? {
        return Ok(true);
    }
    scan_loose_tags(
        git_dir,
        format,
        refs,
        folded_keys,
        raw_tag_oids,
        mapping,
        sync_point,
        budget,
    )
}

fn parse_files_head(
    data: &[u8],
    format: ObjectFormat,
    refs: &BTreeMap<Vec<u8>, GitId>,
    ignorecase: bool,
) -> Option<HeadState> {
    let lines = byte_lines(data);
    if lines.len() != 1 {
        return None;
    }
    let line = lines.first()?;
    if let Some(target) = line.strip_prefix(b"ref: ") {
        if !valid_ref_name(target) || !is_managed_ref_name(target) {
            return None;
        }
        if refs.contains_key(target) {
            Some(HeadState::Attached(target.to_vec()))
        } else if ignorecase {
            if let Some(canonical) = find_folded_ref(refs, target) {
                Some(HeadState::Attached(canonical.clone()))
            } else {
                Some(HeadState::Unborn(target.to_vec()))
            }
        } else {
            Some(HeadState::Unborn(target.to_vec()))
        }
    } else {
        parse_git_id(format, line).map(HeadState::Detached)
    }
}

#[cfg(debug_assertions)]
mod counters;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use counters::{
    files_state_scan_count, read_files_state, read_state_count, reset_files_state_scan_count,
    reset_read_state_count,
};

#[doc(hidden)]
pub fn read_files_state_with_mapping(
    git_dir: &Path,
    common_dir: &Path,
    format: ObjectFormat,
    ignorecase: bool,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
) -> Result<FastRead, CliError> {
    read_files_state_with_limits(
        git_dir,
        common_dir,
        format,
        ignorecase,
        MAX_PACKED_REFS_BYTES,
        mapping,
        sync_point,
        &mut LooseRefBudget::default(),
    )
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn read_files_state_with_limits(
    git_dir: &Path,
    common_dir: &Path,
    format: ObjectFormat,
    ignorecase: bool,
    max_packed_refs_bytes: u64,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    budget: &mut LooseRefBudget,
) -> Result<FastRead, CliError> {
    #[cfg(debug_assertions)]
    counters::record_files_state_scan();

    let packed_path = common_dir.join("packed-refs");
    let (mut refs, mut raw_tag_oids) = match read_bounded(&packed_path, max_packed_refs_bytes) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, format) {
            Ok(maps) => maps,
            Err(()) => return Ok(FastRead::Fallback),
        },
        Ok(BoundedFile::NotFound) => (BTreeMap::new(), BTreeMap::new()),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git packed-refs is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => return Ok(FastRead::Fallback),
        Err(e) => return Err(CliError::io(packed_path.as_path(), e)),
    };
    let mut folded_keys = if ignorecase {
        let mut map: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
        for name in refs.keys() {
            map.entry(fold_key(name)).or_default().push(name.clone());
        }
        Some(map)
    } else {
        None
    };
    if scan_loose_refs(
        common_dir,
        format,
        &mut refs,
        folded_keys.as_mut(),
        &mut raw_tag_oids,
        mapping,
        sync_point,
        budget,
    )? {
        return Ok(FastRead::Fallback);
    }
    let head_path = git_dir.join("HEAD");
    let head_data = match read_bounded(&head_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::GitData("missing Git HEAD"));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git HEAD is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData("Git HEAD exceeds size limit"));
        }
        Err(e) => return Err(CliError::io(head_path.as_path(), e)),
    };
    let Some(head) = parse_files_head(&head_data, format, &refs, ignorecase) else {
        return Ok(FastRead::Fallback);
    };
    Ok(FastRead::State(GitState {
        head,
        head_commit: None,
        refs,
        raw_tag_oids,
    }))
}

#[doc(hidden)]
pub fn parse_for_each_ref(data: &[u8], format: ObjectFormat) -> Result<RefMaps, CliError> {
    let mut refs = BTreeMap::new();
    let mut raw_tag_oids = BTreeMap::new();
    for line in byte_lines(data) {
        if line.is_empty() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        let mut fields = line.split(|&b| b == b' ');
        let name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let obj_type = fields.next();
        let peeled_hex = fields.next();
        let peeled_type = fields.next();
        if fields.next().is_some() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        if name.is_empty() || hex.is_empty() || !valid_ref_name(name) {
            return Err(CliError::GitData("invalid Git ref name"));
        }
        let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
        if !is_managed_ref_name(name) {
            continue;
        }
        let is_tag_ref = name.starts_with(b"refs/tags/");
        if is_tag_ref {
            match obj_type {
                Some(b"tag") => {
                    let Some(p_hex) = peeled_hex.filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    if peeled_type != Some(b"commit") {
                        // Annotated tag pointing to a non-commit (e.g. blob/tree): skip.
                        continue;
                    }
                    let peeled_id = parse_git_id(format, p_hex)
                        .ok_or(CliError::GitData("invalid Git object id"))?;
                    if refs.insert(name.to_vec(), peeled_id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                    raw_tag_oids.insert(name.to_vec(), id);
                }
                Some(b"commit") | None => {
                    if refs.insert(name.to_vec(), id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                }
                Some(_) => {
                    // Lightweight tag pointing to a non-commit (e.g. blob/tree): skip.
                }
            }
        } else if refs.insert(name.to_vec(), id).is_some() {
            return Err(CliError::GitData("repeated Git ref output"));
        }
    }
    Ok((refs, raw_tag_oids))
}

fn cli_git_status(error: &CliError) -> Option<i32> {
    if let CliError::Git { status, .. } = error {
        *status
    } else {
        None
    }
}

#[doc(hidden)]
pub fn head_ref_exists(git: &Git, name: &[u8]) -> Result<bool, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("for-each-ref");
    let format = OsStr::new("--format=%(refname)");
    let end_of_options = OsStr::new("--");
    let out = git.run(&[command, format, end_of_options, name_os], &[])?;
    Ok(byte_lines(&out).into_iter().any(|line| line == name))
}

fn read_single_ref(
    git: &Git,
    format: ObjectFormat,
    name: &[u8],
) -> Result<Option<GitId>, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("for-each-ref");
    let fmt = OsStr::new("--format=%(refname) %(objectname)");
    let end_of_options = OsStr::new("--");
    let out = git.run(&[command, fmt, end_of_options, name_os], &[])?;
    for line in byte_lines(&out) {
        let mut fields = line.splitn(2, |&b| b == b' ');
        let ref_name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        if ref_name == name {
            let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn read_folded_ref_via_state(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    let state = read_state(git_dir, cfg, git)?;
    if let Some(id) = state.refs.get(name) {
        return Ok(Some((name.to_vec(), id.clone())));
    }
    Ok(find_folded_ref(&state.refs, name).and_then(|canonical| {
        state
            .refs
            .get(canonical)
            .map(|id| (canonical.clone(), id.clone()))
    }))
}

fn read_folded_packed_ref(
    git_dir: &Path,
    packed_path: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    let refs = match read_bounded(packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, cfg.object_format) {
            Ok((refs, _)) => refs,
            Err(()) => return read_folded_ref_via_state(git_dir, cfg, git, name),
        },
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git packed-refs is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => return read_folded_ref_via_state(git_dir, cfg, git, name),
        Err(e) => return Err(CliError::io(packed_path, e)),
    };
    Ok(find_folded_ref(&refs, name).and_then(|canonical| {
        refs.get(canonical)
            .map(|id| (canonical.clone(), id.clone()))
    }))
}

fn read_files_managed_ref(
    git_dir: &Path,
    common_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    let path = loose_ref_path(common_dir, name)?;
    match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            if !data.starts_with(b"ref:") {
                let lines = byte_lines(&data);
                if let [line] = lines.as_slice()
                    && let Some(id) = parse_git_id(cfg.object_format, line)
                {
                    return Ok(Some((name.to_vec(), id)));
                }
            }
            Ok(read_single_ref(git, cfg.object_format, name)?.map(|id| (name.to_vec(), id)))
        }
        Ok(BoundedFile::NotFound) => {
            let packed_path = common_dir.join("packed-refs");
            if !files_ignorecase(cfg) {
                if !packed_path.exists() {
                    return Ok(None);
                }
                return Ok(
                    read_single_ref(git, cfg.object_format, name)?.map(|id| (name.to_vec(), id))
                );
            }
            if packed_path.exists()
                && let Some(id) = read_single_ref(git, cfg.object_format, name)?
            {
                return Ok(Some((name.to_vec(), id)));
            }
            read_folded_packed_ref(git_dir, &packed_path, cfg, git, name)
        }
        Ok(BoundedFile::NotRegular) => {
            Err(CliError::GitData("Git loose ref is not a regular file"))
        }
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData("Git loose ref exceeds size limit")),
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

/// Reads `HEAD` and its resolved commit without scanning unrelated refs.
///
/// Mirrors `(state.head, state.head_commit().cloned())` from [`read_state`],
/// resolving an existing unmanaged symbolic `HEAD` target to its commit and
/// returning `HeadState::Unborn` with `None` if dangling or non-commit.
#[doc(hidden)]
pub fn read_head_and_commit(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
) -> Result<(HeadState, Option<GitId>), CliError> {
    match cfg.ref_storage {
        RefStorage::Files => match read_files_head_link(git_dir)? {
            HeadLink::Detached(id) => Ok((HeadState::Detached(id.clone()), Some(id))),
            HeadLink::Symbolic(target) => {
                if is_managed_ref_name(&target) {
                    match read_files_managed_ref(git_dir, git.common_dir(), cfg, git, &target)? {
                        Some((canonical, id)) => Ok((HeadState::Attached(canonical), Some(id))),
                        None => Ok((HeadState::Unborn(target), None)),
                    }
                } else if head_ref_exists(git, &target)? {
                    match head::rev_parse_head_commit(git, cfg.object_format)? {
                        Some(commit) => Ok((HeadState::Attached(target), Some(commit))),
                        None => Ok((HeadState::Unborn(target), None)),
                    }
                } else {
                    Ok((HeadState::Unborn(target), None))
                }
            }
        },
        RefStorage::Reftable => {
            let args = [
                OsStr::new("rev-parse"),
                OsStr::new("HEAD^{commit}"),
                OsStr::new("--symbolic-full-name"),
                OsStr::new("HEAD"),
                OsStr::new("--"),
            ];
            match git.run(&args, &[]) {
                Ok(out) => {
                    let lines = byte_lines(&out);
                    let [oid_line, sym, ..] = lines.as_slice() else {
                        return Err(CliError::GitData("malformed Git HEAD rev-parse output"));
                    };
                    let oid = parse_git_id(cfg.object_format, oid_line)
                        .ok_or(CliError::GitData("invalid Git HEAD object id"))?;
                    if *sym == b"HEAD" {
                        Ok((HeadState::Detached(oid.clone()), Some(oid)))
                    } else if valid_head_ref_name(sym) {
                        Ok((HeadState::Attached(sym.to_vec()), Some(oid)))
                    } else {
                        Err(CliError::GitData("invalid Git HEAD ref name"))
                    }
                }
                Err(error) if cli_git_status(&error) == Some(128) => {
                    match read_head_link(git_dir, cfg, git)? {
                        HeadLink::Symbolic(target) => Ok((HeadState::Unborn(target), None)),
                        HeadLink::Detached(id) => Ok((HeadState::Detached(id.clone()), Some(id))),
                    }
                }
                Err(error) => Err(error),
            }
        }
    }
}

#[doc(hidden)]
pub mod head;
#[doc(hidden)]
pub use head::{parse_head_file, parse_symbolic_ref, read_files_head_link, read_head_link};
use head::{read_head_fallback, rev_parse_head};

#[doc(hidden)]
pub fn read_state_fallback(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
) -> Result<GitState, CliError> {
    let command = OsStr::new("for-each-ref");
    let format =
        OsStr::new("--format=%(refname) %(objectname) %(objecttype) %(*objectname) %(*objecttype)");
    let end_of_options = OsStr::new("--");
    let heads = OsStr::new("refs/heads");
    let parked = OsStr::new("refs/ord/parked");
    let remotes = OsStr::new("refs/remotes");
    let tags = OsStr::new("refs/tags");
    let out = git.run(
        &[
            command,
            format,
            end_of_options,
            heads,
            parked,
            remotes,
            tags,
        ],
        &[],
    )?;
    let (refs, raw_tag_oids) = parse_for_each_ref(&out, cfg.object_format)?;
    let (head, head_commit) = read_head_fallback(git_dir, cfg, git, &refs)?;
    Ok(GitState {
        head,
        head_commit,
        refs,
        raw_tag_oids,
    })
}

/// Reads HEAD and the managed refs of a files-backend repository without starting Git.
/// None means the files backend cannot represent the state unambiguously.
pub(crate) fn read_files_state_fast(
    git_dir: &Path,
    common_dir: &Path,
    format: ObjectFormat,
    ignorecase: bool,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
) -> Result<Option<GitState>, CliError> {
    Ok(
        match read_files_state_with_mapping(
            git_dir, common_dir, format, ignorecase, mapping, sync_point,
        )? {
            FastRead::State(state) => Some(state),
            FastRead::Fallback => None,
        },
    )
}

/// Reads HEAD and the managed Git refs.
pub fn read_state(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<GitState, CliError> {
    read_state_with_known_commits(git_dir, cfg, git, None, None)
}

/// Reads HEAD and the managed Git refs, using `mapping` as known commit OIDs
/// when verifying tag targets on the files backend.
pub fn read_state_with_mapping(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    mapping: Option<&Mapping>,
) -> Result<GitState, CliError> {
    let sync_point = mapping.and_then(Mapping::sync_point);
    read_state_with_known_commits(git_dir, cfg, git, mapping, sync_point)
}

/// Reads HEAD and the managed Git refs, using `mapping` and/or `sync_point` as
/// known commit OIDs when verifying tag targets on the files backend.
pub(crate) fn read_state_with_known_commits(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
) -> Result<GitState, CliError> {
    #[cfg(debug_assertions)]
    counters::record_read_state_call();

    match &cfg.ref_storage {
        RefStorage::Reftable => read_state_fallback(git_dir, cfg, git),
        RefStorage::Files => {
            match read_files_state_with_mapping(
                git_dir,
                git.common_dir(),
                cfg.object_format,
                cfg.ignorecase,
                mapping,
                sync_point,
            )? {
                FastRead::State(state) => Ok(state),
                FastRead::Fallback => read_state_fallback(git_dir, cfg, git),
            }
        }
    }
}

fn valid_update_name(name: &[u8]) -> bool {
    is_writable_ref_name(name) && valid_ref_name(name)
}

fn loose_ref_path(git_dir: &Path, name: &[u8]) -> Result<PathBuf, CliError> {
    let mut path = git_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let Some(component) = os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        path.push(component);
    }
    Ok(path)
}

// Verifies that every `/`-separated component of `name` exists on disk under
// `git_dir` with exact byte spelling, so case-insensitive filesystems do not
// treat a differently-cased loose ref as an exact match.
fn exact_loose_ref_spelling(git_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let mut dir = git_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(CliError::io(dir.as_path(), e)),
        };
        let mut found = false;
        for entry in entries {
            let entry = entry.map_err(|e| CliError::io(dir.as_path(), e))?;
            if os_bytes(&entry.file_name()).as_deref() == Some(component) {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
        let Some(os) = os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        dir.push(os);
    }
    Ok(true)
}

// A symbolic ref whose target is missing still has its loose file, though
// `for-each-ref` leaves it out. On case-insensitive filesystems, verify exact
// on-disk component spelling so a case-colliding loose ref does not trigger
// false `RefError::Moved` retry loops.
#[doc(hidden)]
pub fn files_ref_present(git_dir: &Path, name: &[u8], ignorecase: bool) -> Result<bool, CliError> {
    let path = loose_ref_path(git_dir, name)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() => Ok(false),
        Ok(_) => {
            if ignorecase {
                exact_loose_ref_spelling(git_dir, name)
            } else {
                Ok(true)
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(CliError::io(path.as_path(), e)),
    }
}

// Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always
// there. A direct ref is left to `update-ref`'s own existence check.
fn reftable_symbolic_ref_present(git: &Git, name: &[u8]) -> Result<bool, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("symbolic-ref");
    let no_recurse = OsStr::new("--no-recurse");
    let quiet = OsStr::new("-q");
    let end_of_options = OsStr::new("--");
    match git.run(&[command, no_recurse, quiet, end_of_options, name_os], &[]) {
        Ok(_) => Ok(true),
        Err(error) if cli_git_status(&error) == Some(1) => Ok(false),
        Err(error) => Err(error),
    }
}

fn raw_ref_present(cfg: &GitConfig, git: &Git, name: &[u8]) -> Result<bool, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => files_ref_present(git.common_dir(), name, cfg.ignorecase),
        RefStorage::Reftable => reftable_symbolic_ref_present(git, name),
    }
}

// Before Git 2.52, a no-deref `create` or zero-old `verify` passes over a
// symbolic ref whose target is missing, and `create` replaces it. So each ref
// expected to be absent is checked without following it before the batch is
// sent. Git 2.52 also checks under its ref lock; older Git leaves the window
// between this check and `prepare`.
#[doc(hidden)]
pub fn expected_absence_holds(
    updates: &[RefUpdate],
    mut present: impl FnMut(&[u8]) -> Result<bool, CliError>,
) -> Result<bool, CliError> {
    for update in updates.iter().filter(|update| update.old.is_none()) {
        if present(&update.name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn skip_absence_precheck(cfg: &GitConfig, git: &Git) -> bool {
    matches!(cfg.ref_storage, RefStorage::Reftable)
        && git.version() >= DANGLING_SYMREF_CHECK_VERSION
}

/// Applies ref updates atomically, then applies a requested HEAD update.
///
/// On Git 2.46 or newer, compatible ref and `HEAD` updates are merged into a
/// single `git update-ref --stdin -z` transaction using `symref-update` and
/// `symref-verify`. On older Git releases or incompatible transitions, `HEAD`
/// is compared with `head.old` before the ref updates and again just before it
/// is written, so a checkout since `read_state` returns `RefError::Moved`.
pub fn transaction(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
) -> Result<(), RefError> {
    transaction_reporting_atomic(cfg, git, updates, head, message).map(|_| ())
}

pub(crate) use files_txn::transaction_reporting_atomic;

pub(crate) fn transaction_reporting_atomic_with_barrier(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
    defer_barrier: bool,
) -> Result<bool, RefError> {
    if updates.iter().any(|u| !valid_update_name(&u.name)) {
        return Err(RefError::Cli(CliError::GitData(
            "ref update is not a Managed_Ref",
        )));
    }
    if updates.is_empty() && head.is_none() {
        return Ok(true);
    }
    let snapshot = (!defer_barrier).then(|| BarrierSnapshot::capture(cfg, git, updates));
    let reason = format!("ord: {message}");

    if let files_txn::FilesTxnOutcome::Applied =
        files_txn::try_apply_files_transaction(cfg, git, updates, head, &reason)?
    {
        files_txn::finish_txn_barriers(cfg, git, updates, head, snapshot.as_ref(), defer_barrier)?;
        return Ok(true);
    }

    if !is_mixed_case_head(cfg, git, head)? && can_unify_transaction(git, updates, head) {
        let head_op = head.and_then(|h| plan_unified_head(updates, h));
        if let Some(update) = head {
            if let HeadState::Attached(name) | HeadState::Unborn(name) = &update.new
                && !valid_head_ref_name(name)
            {
                return Err(RefError::Cli(CliError::GitData(
                    "invalid Git HEAD ref name",
                )));
            }
            if matches!(
                head_op,
                Some(
                    HeadTxnOp::SymrefUpdateFromOid { .. }
                        | HeadTxnOp::AlreadySymbolicVerifyPre
                        | HeadTxnOp::DetachedUpdate { .. }
                        | HeadTxnOp::DetachedVerify { .. }
                )
            ) {
                let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
                if !head_link_matches(&link, &update.old, files_ignorecase(cfg)) {
                    return Err(RefError::Moved);
                }
            }
        }
        if !skip_absence_precheck(cfg, git) {
            let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
            if !absent.map_err(RefError::Cli)? {
                return Err(RefError::Moved);
            }
        }
        let emits_head_cmd =
            head_op.is_some() && !matches!(head_op, Some(HeadTxnOp::AlreadySymbolicVerifyPre));
        if !updates.is_empty() || emits_head_cmd {
            let input = transaction_input_with_head(updates, head_op.as_ref());
            run_update_ref_stdin(git, &input, &reason)?;
        }
        files_txn::finish_txn_barriers(cfg, git, updates, head, snapshot.as_ref(), defer_barrier)?;
        return Ok(true);
    }

    if let Some(update) = head {
        let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
        if !head_link_matches(&link, &update.old, files_ignorecase(cfg)) {
            return Err(RefError::Moved);
        }
    }
    if !skip_absence_precheck(cfg, git) {
        let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
        if !absent.map_err(RefError::Cli)? {
            return Err(RefError::Moved);
        }
    }
    if !updates.is_empty() {
        let input = transaction_input(updates);
        run_update_ref_stdin(git, &input, &reason)?;
        super::sync::fault::hit(super::sync::fault::Point::BeforeRefsBarrier)
            .map_err(RefError::Cli)?;
    }
    if let Some(update) = head {
        update_head(cfg, git, update, &reason)?;
        super::sync::fault::hit(super::sync::fault::Point::BeforeHeadBarrier)
            .map_err(RefError::Cli)?;
    }
    if !defer_barrier {
        flush_transaction_dirs_scoped(cfg, git, updates, head, snapshot.as_ref())
            .map_err(RefError::Cli)?;
    }
    Ok(updates.is_empty() || head.is_none())
}
