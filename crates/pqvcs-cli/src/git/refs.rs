//! Managed Git refs and compare-and-swap transactions.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::binary::Git;
use super::config::{GitConfig, RefStorage};
use crate::repo::flush_dir;
use crate::CliError;

/// The Git state observed by the bridge.
#[derive(Debug)]
pub struct GitState {
    /// Git's attached, detached or unborn HEAD.
    pub head: HeadState,
    /// Managed ref names and the commits they point to.
    pub refs: BTreeMap<Vec<u8>, GitId>,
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
enum FastRead {
    State(GitState),
    Fallback,
}

#[derive(Debug, PartialEq, Eq)]
enum HeadLink {
    Symbolic(Vec<u8>),
    Detached(GitId),
}

#[derive(Debug)]
struct HeadNow {
    symbolic: Option<Vec<u8>>,
    commit: Option<GitId>,
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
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

fn parse_git_id(format: ObjectFormat, text: &[u8]) -> Option<GitId> {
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

fn valid_ref_name(name: &[u8]) -> bool {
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
    let Some(parked) = name.strip_prefix(b"refs/sor/parked/") else {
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

fn is_managed_ref_name(name: &[u8]) -> bool {
    name.strip_prefix(b"refs/heads/")
        .is_some_and(|branch| !branch.is_empty())
        || is_parked_ref_name(name)
}

fn packed_refs(data: &[u8], format: ObjectFormat) -> Result<BTreeMap<Vec<u8>, GitId>, ()> {
    let mut refs = BTreeMap::new();
    for line in byte_lines(data) {
        if line.first() == Some(&b'#') || line.first() == Some(&b'^') {
            continue;
        }
        if line.is_empty() {
            return Err(());
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let hex = fields.next().ok_or(())?;
        let name = fields.next().ok_or(())?;
        if hex.is_empty() || name.is_empty() || !valid_ref_name(name) {
            return Err(());
        }
        let id = parse_git_id(format, hex).ok_or(())?;
        if (name.strip_prefix(b"refs/heads/").is_some() || is_parked_ref_name(name))
            && refs.insert(name.to_vec(), id).is_some()
        {
            return Err(());
        }
    }
    Ok(refs)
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

const MAX_REF_FILE_BYTES: u64 = 8 << 10;
const MAX_PACKED_REFS_BYTES: u64 = 32 << 20;
const MAX_LOOSE_REF_DEPTH: usize = 64;
const MAX_LOOSE_REF_ENTRIES: usize = 100_000;

#[derive(Debug)]
struct LooseRefBudget {
    max_depth: usize,
    remaining_entries: usize,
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

fn scan_loose_dir(
    dir: &Path,
    prefix: &[u8],
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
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
        Err(e) => return Err(io_err(dir, e)),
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
            Err(e) => return Err(io_err(&current_dir, e)),
        };
        for entry in entries {
            if !budget.take_entry() {
                return Ok(true);
            }
            let entry = entry.map_err(|e| io_err(&current_dir, e))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| io_err(&path, e))?;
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
                    Err(e) => return Err(io_err(&path, e)),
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
                refs.insert(ref_name, id);
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(false)
}

fn scan_loose_refs(
    git_dir: &Path,
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    let heads = git_dir.join("refs").join("heads");
    if scan_loose_dir(&heads, b"refs/heads", format, refs, budget)? {
        return Ok(true);
    }
    let parked = git_dir.join("refs").join("sor").join("parked");
    scan_loose_dir(&parked, b"refs/sor/parked", format, refs, budget)
}

fn parse_files_head(
    data: &[u8],
    format: ObjectFormat,
    refs: &BTreeMap<Vec<u8>, GitId>,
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
        } else {
            Some(HeadState::Unborn(target.to_vec()))
        }
    } else {
        parse_git_id(format, line).map(HeadState::Detached)
    }
}

fn read_files_state(git_dir: &Path, format: ObjectFormat) -> Result<FastRead, CliError> {
    read_files_state_with_limits(
        git_dir,
        format,
        MAX_PACKED_REFS_BYTES,
        &mut LooseRefBudget::default(),
    )
}

fn read_files_state_with_limits(
    git_dir: &Path,
    format: ObjectFormat,
    max_packed_refs_bytes: u64,
    budget: &mut LooseRefBudget,
) -> Result<FastRead, CliError> {
    let packed_path = git_dir.join("packed-refs");
    let mut refs = match read_bounded(&packed_path, max_packed_refs_bytes) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, format) {
            Ok(refs) => refs,
            Err(()) => return Ok(FastRead::Fallback),
        },
        Ok(BoundedFile::NotFound) => BTreeMap::new(),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git packed-refs is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => return Ok(FastRead::Fallback),
        Err(e) => return Err(io_err(&packed_path, e)),
    };
    if scan_loose_refs(git_dir, format, &mut refs, budget)? {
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
        Err(e) => return Err(io_err(&head_path, e)),
    };
    let Some(head) = parse_files_head(&head_data, format, &refs) else {
        return Ok(FastRead::Fallback);
    };
    Ok(FastRead::State(GitState { head, refs }))
}

fn parse_for_each_ref(
    data: &[u8],
    format: ObjectFormat,
) -> Result<BTreeMap<Vec<u8>, GitId>, CliError> {
    let mut refs = BTreeMap::new();
    for line in byte_lines(data) {
        if line.is_empty() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        if name.is_empty() || hex.is_empty() || !valid_ref_name(name) {
            return Err(CliError::GitData("invalid Git ref name"));
        }
        let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
        if is_managed_ref_name(name) && refs.insert(name.to_vec(), id).is_some() {
            return Err(CliError::GitData("repeated Git ref output"));
        }
    }
    Ok(refs)
}

fn parse_symbolic_ref(data: &[u8]) -> Result<Vec<u8>, CliError> {
    let lines = byte_lines(data);
    if lines.len() != 1 {
        return Err(CliError::GitData("malformed Git symbolic-ref output"));
    }
    let name = lines
        .first()
        .ok_or(CliError::GitData("malformed Git symbolic-ref output"))?;
    if !valid_head_ref_name(name) {
        return Err(CliError::GitData("invalid Git HEAD ref name"));
    }
    Ok(name.to_vec())
}

fn cli_git_status(error: &CliError) -> Option<i32> {
    if let CliError::Git { status, .. } = error {
        *status
    } else {
        None
    }
}

fn head_ref_exists(git: &Git, name: &[u8]) -> Result<bool, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("for-each-ref");
    let format = OsStr::new("--format=%(refname)");
    let end_of_options = OsStr::new("--");
    let out = git.run(&[command, format, end_of_options, name_os], &[])?;
    Ok(byte_lines(&out).into_iter().any(|line| line == name))
}

fn rev_parse_head(git: &Git) -> Result<GitId, CliError> {
    let rev_parse = OsStr::new("rev-parse");
    let verify = OsStr::new("--verify");
    let head = OsStr::new("HEAD");
    let out = git.run(&[rev_parse, verify, head], &[])?;
    let lines = byte_lines(&out);
    if lines.len() != 1 {
        return Err(CliError::GitData("malformed Git HEAD object id"));
    }
    let line = lines
        .first()
        .ok_or(CliError::GitData("malformed Git HEAD object id"))?;
    parse_git_id_any(line).ok_or(CliError::GitData("invalid Git HEAD object id"))
}

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((first, rest)) = data.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    while let Some((last, rest)) = data.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    data
}

fn parse_head_file(data: &[u8]) -> Result<HeadLink, CliError> {
    let data = trim_ascii_whitespace(data);
    if let Some(target) = data.strip_prefix(b"ref:") {
        let target = trim_ascii_whitespace(target);
        if !valid_head_ref_name(target) {
            return Err(CliError::GitData("invalid Git HEAD ref name"));
        }
        return Ok(HeadLink::Symbolic(target.to_vec()));
    }
    parse_git_id_any(data)
        .map(HeadLink::Detached)
        .ok_or(CliError::GitData("malformed Git HEAD"))
}

fn read_files_head_link(git_dir: &Path) -> Result<HeadLink, CliError> {
    let path = git_dir.join("HEAD");
    let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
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
        Err(e) => return Err(io_err(&path, e)),
    };
    parse_head_file(&data)
}

/// Reads what `HEAD` names, one level deep, without following a symbolic branch.
fn read_head_link(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<HeadLink, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => read_files_head_link(git_dir),
        // Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always there.
        RefStorage::Reftable => {
            let command = OsStr::new("symbolic-ref");
            let no_recurse = OsStr::new("--no-recurse");
            let quiet = OsStr::new("-q");
            let end_of_options = OsStr::new("--");
            let head = OsStr::new("HEAD");
            match git.run(&[command, no_recurse, quiet, end_of_options, head], &[]) {
                Ok(out) => Ok(HeadLink::Symbolic(parse_symbolic_ref(&out)?)),
                Err(error) if cli_git_status(&error) == Some(1) => {
                    rev_parse_head(git).map(HeadLink::Detached)
                }
                Err(error) => Err(error),
            }
        }
    }
}

fn read_head_fallback(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    refs: &BTreeMap<Vec<u8>, GitId>,
) -> Result<HeadState, CliError> {
    match read_head_link(git_dir, cfg, git)? {
        HeadLink::Symbolic(target) => {
            let exists = if is_managed_ref_name(&target) {
                refs.contains_key(target.as_slice())
            } else {
                head_ref_exists(git, &target)?
            };
            if exists {
                Ok(HeadState::Attached(target))
            } else {
                Ok(HeadState::Unborn(target))
            }
        }
        HeadLink::Detached(id) => Ok(HeadState::Detached(id)),
    }
}

fn read_state_fallback(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<GitState, CliError> {
    let command = OsStr::new("for-each-ref");
    let format = OsStr::new("--format=%(refname) %(objectname)");
    let end_of_options = OsStr::new("--");
    let heads = OsStr::new("refs/heads");
    let parked = OsStr::new("refs/sor/parked");
    let out = git.run(&[command, format, end_of_options, heads, parked], &[])?;
    let refs = parse_for_each_ref(&out, cfg.object_format)?;
    let head = read_head_fallback(git_dir, cfg, git, &refs)?;
    Ok(GitState { head, refs })
}

/// Reads HEAD and the managed refs of a files-backend repository without starting Git.
/// None means the files backend cannot represent the state unambiguously.
pub(crate) fn read_files_state_fast(
    git_dir: &Path,
    format: ObjectFormat,
) -> Result<Option<GitState>, CliError> {
    Ok(match read_files_state(git_dir, format)? {
        FastRead::State(state) => Some(state),
        FastRead::Fallback => None,
    })
}

/// Reads HEAD and the managed Git refs.
pub fn read_state(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<GitState, CliError> {
    match &cfg.ref_storage {
        RefStorage::Reftable => read_state_fallback(git_dir, cfg, git),
        RefStorage::Files => match read_files_state(git_dir, cfg.object_format)? {
            FastRead::State(state) => Ok(state),
            FastRead::Fallback => read_state_fallback(git_dir, cfg, git),
        },
    }
}

fn valid_update_name(name: &[u8]) -> bool {
    is_managed_ref_name(name) && valid_ref_name(name)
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

// A symbolic ref whose target is missing still has its loose file, though
// `for-each-ref` leaves it out.
fn files_ref_present(git_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let path = loose_ref_path(git_dir, name)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => Ok(!meta.is_dir()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(io_err(&path, e)),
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
        RefStorage::Files => files_ref_present(git.git_dir(), name),
        RefStorage::Reftable => reftable_symbolic_ref_present(git, name),
    }
}

// Before Git 2.52, a no-deref `create` or zero-old `verify` passes over a
// symbolic ref whose target is missing, and `create` replaces it. So each ref
// expected to be absent is checked without following it before the batch is
// sent. Git 2.52 also checks under its ref lock; older Git leaves the window
// between this check and `prepare`.
fn expected_absence_holds(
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

// Every command is `no-deref`: a symbolic Managed_Ref is written or deleted by
// its own name and never redirects the write to its target.
fn transaction_input(updates: &[RefUpdate]) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(b"start\0");
    for update in updates {
        input.extend_from_slice(b"option no-deref\0");
        match (&update.new, &update.old) {
            (Some(new), Some(old)) => {
                input.extend_from_slice(b"update ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            (Some(new), None) => {
                input.extend_from_slice(b"create ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
            }
            (None, Some(old)) => {
                input.extend_from_slice(b"delete ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            (None, None) => {
                input.extend_from_slice(b"verify ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.push(0);
            }
        }
    }
    input.extend_from_slice(b"prepare\0commit\0");
    input
}

fn moved_error(error: &CliError) -> bool {
    let CliError::Git { stderr, .. } = error else {
        return false;
    };
    stderr.contains("cannot lock ref")
        && (stderr.contains("but expected")
            || stderr.contains("reference already exists")
            || stderr.contains("unable to resolve reference")
            || stderr.contains("dangling symref already exists"))
}

fn ref_error(error: CliError) -> RefError {
    if moved_error(&error) {
        RefError::Moved
    } else {
        RefError::Cli(error)
    }
}

fn read_head_now(cfg: &GitConfig, git: &Git) -> Result<HeadNow, CliError> {
    match read_head_link(git.git_dir(), cfg, git)? {
        HeadLink::Detached(id) => Ok(HeadNow {
            symbolic: None,
            commit: Some(id),
        }),
        HeadLink::Symbolic(name) => match rev_parse_head(git) {
            Ok(commit) => Ok(HeadNow {
                symbolic: Some(name),
                commit: Some(commit),
            }),
            Err(error) if cli_git_status(&error) == Some(128) => Ok(HeadNow {
                symbolic: Some(name),
                commit: None,
            }),
            Err(error) => Err(error),
        },
    }
}

// Attached and unborn compare only the branch name: whether that branch
// exists is a ref value, checked by the branch transaction.
fn head_link_matches(link: &HeadLink, state: &HeadState) -> bool {
    match (link, state) {
        (HeadLink::Symbolic(now), HeadState::Attached(name) | HeadState::Unborn(name)) => {
            now == name
        }
        (HeadLink::Detached(now), HeadState::Detached(id)) => now == id,
        _ => false,
    }
}

fn head_matches(now: &HeadNow, target: &HeadState) -> bool {
    match target {
        HeadState::Attached(name) | HeadState::Unborn(name) => {
            now.symbolic.as_deref() == Some(name.as_slice())
        }
        HeadState::Detached(id) => now.symbolic.is_none() && now.commit.as_ref() == Some(id),
    }
}

fn update_head(
    cfg: &GitConfig,
    git: &Git,
    update: &HeadUpdate,
    message: &str,
) -> Result<(), RefError> {
    let now = read_head_now(cfg, git).map_err(RefError::Cli)?;
    if !head_matches(&now, &update.old) {
        return Err(RefError::Moved);
    }
    let target = &update.new;
    if head_matches(&now, target) {
        return Ok(());
    }
    let reason = OsString::from(message);
    let end_of_options = OsStr::new("--");
    let head = OsStr::new("HEAD");
    match target {
        HeadState::Attached(name) | HeadState::Unborn(name) => {
            if !valid_head_ref_name(name) {
                return Err(RefError::Cli(CliError::GitData(
                    "invalid Git HEAD ref name",
                )));
            }
            let Some(name_os) = os_name(name) else {
                return Err(RefError::Cli(CliError::GitData(
                    "Git HEAD ref name is not representable",
                )));
            };
            let symbolic_ref = OsStr::new("symbolic-ref");
            let message_arg = OsStr::new("-m");
            let result = git.run(
                &[
                    symbolic_ref,
                    message_arg,
                    reason.as_os_str(),
                    end_of_options,
                    head,
                    name_os,
                ],
                &[],
            );
            result.map_err(ref_error)?;
        }
        HeadState::Detached(id) => {
            let update_ref = OsStr::new("update-ref");
            let message_arg = OsStr::new("-m");
            let no_deref = OsStr::new("--no-deref");
            let new_hex = hex::encode(id.bytes());
            let new_os = OsStr::new(&new_hex);
            if let Some(old) = &now.commit {
                let old_hex = hex::encode(old.bytes());
                let old_os = OsStr::new(&old_hex);
                let result = git.run(
                    &[
                        update_ref,
                        message_arg,
                        reason.as_os_str(),
                        no_deref,
                        end_of_options,
                        head,
                        new_os,
                        old_os,
                    ],
                    &[],
                );
                result.map_err(ref_error)?;
            } else {
                let result = git.run(
                    &[
                        update_ref,
                        message_arg,
                        reason.as_os_str(),
                        no_deref,
                        end_of_options,
                        head,
                        new_os,
                    ],
                    &[],
                );
                result.map_err(ref_error)?;
            }
        }
    }
    let after = read_head_now(cfg, git).map_err(RefError::Cli)?;
    if head_matches(&after, target) {
        Ok(())
    } else {
        Err(RefError::Moved)
    }
}

/// Adds `dir` and every ancestor through `git_dir` to `dirs`. `dir` itself
/// must already be inside `git_dir`; malformed or nonrepresentable ref names
/// were rejected before the transaction.
fn add_dir_chain(dirs: &mut BTreeSet<PathBuf>, git_dir: &Path, mut dir: PathBuf) {
    if !dir.starts_with(git_dir) {
        return;
    }
    loop {
        let at_root = dir == git_dir;
        dirs.insert(dir.clone());
        if at_root || !dir.pop() {
            break;
        }
    }
}

/// Syncs `path` when it is a regular file. Missing paths are deletions whose
/// durability is the parent directory's barrier, and other file types are not
/// ref data Git wrote.
fn sync_file_if_present(path: &Path) -> Result<(), CliError> {
    match fs::metadata(path) {
        // Windows' FlushFileBuffers needs a write handle; opening for write
        // does not itself modify the already committed ref file.
        Ok(metadata) if metadata.is_file() => OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .and_then(|file| file.sync_all())
            .map_err(|error| io_err(path, error)),
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(io_err(path, error)),
    }
}

/// Syncs the files and directories that make the named ref and/or `HEAD`
/// changes durable. Git versions before its `core.fsync=reference` support do
/// not necessarily flush the committed lockfile data themselves, so the bridge
/// syncs the final loose ref, HEAD, packed-refs or reftable files before
/// flushing each containing directory. Missing leaf directories are skipped
/// because deleting the last ref in a namespace may remove them. Reflog
/// durability is deliberately Git's own concern: recovery never depends on
/// reflog entries.
pub fn flush_barriers<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    let names: Vec<Vec<u8>> = ref_names
        .into_iter()
        .map(|name| name.as_ref().to_vec())
        .collect();
    if names.is_empty() && !flush_head {
        return Ok(());
    }
    if names.iter().any(|name| !valid_update_name(name)) {
        return Err(CliError::GitData("ref update is not a Managed_Ref"));
    }
    let git_dir = git.git_dir();
    let mut dirs = BTreeSet::new();
    match cfg.ref_storage {
        RefStorage::Files => {
            if !names.is_empty() {
                sync_file_if_present(&git_dir.join("packed-refs"))?;
                for name in &names {
                    let path = loose_ref_path(git_dir, name)?;
                    sync_file_if_present(&path)?;
                    if let Some(parent) = path.parent() {
                        add_dir_chain(&mut dirs, git_dir, parent.to_path_buf());
                    }
                }
            }
            if flush_head {
                sync_file_if_present(&git_dir.join("HEAD"))?;
                dirs.insert(git_dir.to_path_buf());
            }
        }
        RefStorage::Reftable => {
            if !names.is_empty() || flush_head {
                let tables = git_dir.join("reftable");
                match fs::read_dir(&tables) {
                    Ok(entries) => {
                        for entry in entries {
                            let entry = entry.map_err(|error| io_err(&tables, error))?;
                            let path = entry.path();
                            if entry
                                .file_type()
                                .map_err(|error| io_err(&path, error))?
                                .is_file()
                            {
                                sync_file_if_present(&path)?;
                            }
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => return Err(io_err(&tables, error)),
                }
                dirs.insert(tables);
            }
            if flush_head {
                sync_file_if_present(&git_dir.join("HEAD"))?;
                dirs.insert(git_dir.to_path_buf());
            }
        }
    }
    for dir in dirs {
        match fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => flush_dir(&dir)?,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(io_err(&dir, error)),
        }
    }
    Ok(())
}

fn flush_transaction_dirs(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
) -> Result<(), CliError> {
    flush_barriers(
        cfg,
        git,
        updates.iter().map(|update| update.name.as_slice()),
        head.is_some(),
    )
}

/// Applies ref updates atomically, then applies a requested HEAD update.
///
/// `HEAD` is compared with `head.old` before the ref updates and again just
/// before it is written, so a checkout since `read_state` returns
/// `RefError::Moved`.
pub fn transaction(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
) -> Result<(), RefError> {
    if updates
        .iter()
        .any(|update| !valid_update_name(&update.name))
    {
        return Err(RefError::Cli(CliError::GitData(
            "ref update is not a Managed_Ref",
        )));
    }
    if let Some(update) = head {
        let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
        if !head_link_matches(&link, &update.old) {
            return Err(RefError::Moved);
        }
    }
    let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
    if !absent.map_err(RefError::Cli)? {
        return Err(RefError::Moved);
    }
    let reason = format!("ord: {message}");
    if !updates.is_empty() {
        let input = transaction_input(updates);
        let update_ref = OsStr::new("update-ref");
        let stdin = OsStr::new("--stdin");
        let nul = OsStr::new("-z");
        let message_arg = OsStr::new("-m");
        let reason_os = OsString::from(reason.clone());
        let result = git.run(
            &[update_ref, stdin, nul, message_arg, reason_os.as_os_str()],
            &input,
        );
        result.map_err(ref_error)?;
        super::sync::fault::hit(super::sync::fault::Point::BeforeRefsBarrier)
            .map_err(RefError::Cli)?;
    }
    if let Some(update) = head {
        update_head(cfg, git, update, &reason)?;
        super::sync::fault::hit(super::sync::fault::Point::BeforeHeadBarrier)
            .map_err(RefError::Cli)?;
    }
    flush_transaction_dirs(cfg, git, updates, head).map_err(RefError::Cli)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::env;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Output, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    use pqvcs_kernel::git::ObjectFormat;

    use super::*;
    use crate::git::config::{AutoCrlf, Eol};

    struct Scratch {
        root: PathBuf,
        home: PathBuf,
        work: PathBuf,
    }

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root =
                env::temp_dir().join(format!("sor-refs-{name}-{}-{stamp}", std::process::id()));
            let home = root.join("home");
            let work = root.join("work");
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&work).unwrap();
            Scratch { root, home, work }
        }

        fn git_dir(&self) -> PathBuf {
            self.work.join(".git")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn isolate(command: &mut Command, scratch: &Scratch) {
        command
            .env("HOME", &scratch.home)
            .env("USERPROFILE", &scratch.home)
            .env("XDG_CONFIG_HOME", scratch.home.join(".config"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "Sor Test Author")
            .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
            .env("GIT_COMMITTER_NAME", "Sor Test Committer")
            .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
        for variable in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_NAMESPACE",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GIT_REPLACE_REF_BASE",
            "GIT_NO_REPLACE_OBJECTS",
            "GIT_CONFIG",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_DEFAULT_HASH",
            "GIT_DEFAULT_REF_FORMAT",
            "GIT_TEMPLATE_DIR",
            "ORD_AGENT_KEY",
            "ORD_AGENT_RUN",
        ] {
            command.env_remove(variable);
        }
    }

    fn run_git(scratch: &Scratch, args: &[&str]) -> Output {
        let mut command = Command::new("git");
        command.current_dir(&scratch.work).args(args);
        isolate(&mut command, scratch);
        command.output().unwrap()
    }

    fn run_git_stdin(scratch: &Scratch, args: &[&str], input: &[u8]) -> Output {
        let mut command = Command::new("git");
        command.current_dir(&scratch.work).args(args);
        command.stdin(Stdio::piped());
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        isolate(&mut command, scratch);
        let mut child = command.spawn().unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn git_ok(scratch: &Scratch, args: &[&str]) -> Output {
        let out = run_git(scratch, args);
        assert!(out.status.success(), "git {args:?}: {out:?}");
        out
    }

    fn init_repo(name: &str, extra_init_args: &[&str]) -> Scratch {
        let scratch = Scratch::new(name);
        let mut args = vec!["init", "--quiet", "--template=", "-b", "main"];
        args.extend_from_slice(extra_init_args);
        git_ok(&scratch, &args);
        git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
        scratch
    }

    fn init_scratch(name: &str) -> Scratch {
        init_repo(name, &[])
    }

    fn output_text(out: &Output) -> String {
        String::from_utf8(out.stdout.clone())
            .unwrap()
            .trim()
            .to_owned()
    }

    fn head_hex(scratch: &Scratch) -> String {
        output_text(&git_ok(scratch, &["rev-parse", "HEAD"]))
    }

    fn id_from_hex(text: &str) -> GitId {
        let bytes = hex::decode(text).unwrap();
        let format = match bytes.len() {
            20 => ObjectFormat::Sha1,
            32 => ObjectFormat::Sha256,
            len => panic!("unexpected Git ID length {len}"),
        };
        GitId::new(format, &bytes).unwrap()
    }

    fn commit_file(scratch: &Scratch, name: &str, content: &str) -> GitId {
        fs::write(scratch.work.join(name), content).unwrap();
        git_ok(scratch, &["add", name]);
        git_ok(scratch, &["commit", "-qm", content]);
        id_from_hex(&head_hex(scratch))
    }

    fn test_config(format: ObjectFormat, ref_storage: RefStorage) -> GitConfig {
        GitConfig {
            autocrlf: AutoCrlf::False,
            eol: Eol::Native,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            excludes_file: None,
            attributes_file: None,
            object_format: format,
            ref_storage,
            sparse_checkout: false,
            worktree: None,
            bare: false,
        }
    }

    fn fixed_id(fill: u8) -> GitId {
        GitId::new(ObjectFormat::Sha1, &[fill; 20]).unwrap()
    }

    fn ref_get<'a>(refs: &'a BTreeMap<Vec<u8>, GitId>, name: &[u8]) -> Option<&'a GitId> {
        refs.get(name)
    }

    fn files_state(scratch: &Scratch) -> GitState {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        match read_files_state(&scratch.git_dir(), cfg.object_format).unwrap() {
            FastRead::State(state) => state,
            FastRead::Fallback => panic!("files backend needed the fallback"),
        }
    }

    #[test]
    fn files_ref_store_reads_packed_and_loose_override() {
        let scratch = init_scratch("packed-loose");
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        git_ok(&scratch, &["branch", "topic", &first_hex]);
        git_ok(
            &scratch,
            &["update-ref", "refs/sor/parked/topic/1", &first_hex],
        );
        git_ok(&scratch, &["update-ref", "refs/sor/other", &first_hex]);
        git_ok(&scratch, &["pack-refs", "--all"]);
        assert!(
            !scratch.git_dir().join("refs/heads/topic").exists(),
            "test setup expected topic to be packed"
        );
        git_ok(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);

        let state = files_state(&scratch);
        assert_eq!(
            ref_get(&state.refs, b"refs/heads/topic"),
            Some(&second),
            "the loose value must override the packed value"
        );
        assert_eq!(
            ref_get(&state.refs, b"refs/sor/parked/topic/1"),
            Some(&first)
        );
        assert_eq!(ref_get(&state.refs, b"refs/sor/other"), None);
        assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    }

    #[test]
    fn files_ref_store_reads_unborn_head() {
        let scratch = init_scratch("unborn");
        let state = files_state(&scratch);
        assert!(state.refs.is_empty());
        assert_eq!(state.head, HeadState::Unborn(b"refs/heads/main".to_vec()));
    }

    #[test]
    fn unmanaged_refs_sor_parked_file_is_ignored() {
        let scratch = init_scratch("sor-parked-file");
        let id = commit_file(&scratch, "x", "x");
        let sor = scratch.git_dir().join("refs").join("sor");
        fs::create_dir_all(&sor).unwrap();
        fs::write(sor.join("parked"), hex::encode(id.bytes())).unwrap();
        let state = files_state(&scratch);
        assert!(ref_get(&state.refs, b"refs/sor/parked").is_none());
        assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&id));
    }

    #[test]
    fn packed_refs_parser_skips_comments_and_peeled_lines() {
        let branch = fixed_id(1);
        let other = fixed_id(2);
        let packed = format!(
            "# pack-refs with: peeled fully-peeled sorted\n{} refs/heads/topic\n^{}\n{} refs/tags/tag\n",
            hex::encode(branch.bytes()),
            hex::encode(other.bytes()),
            hex::encode(other.bytes()),
        );
        let refs = packed_refs(packed.as_bytes(), ObjectFormat::Sha1).unwrap();
        assert_eq!(ref_get(&refs, b"refs/heads/topic"), Some(&branch));
        assert_eq!(ref_get(&refs, b"refs/tags/tag"), None);
        assert_eq!(refs.len(), 1);
    }

    #[test]
    fn loose_symbolic_ref_needs_fallback() {
        let scratch = init_scratch("symbolic-loose");
        commit_file(&scratch, "x", "x");
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
        );
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        assert!(matches!(
            read_files_state(&scratch.git_dir(), cfg.object_format).unwrap(),
            FastRead::Fallback
        ));
    }

    #[test]
    fn malformed_or_invalid_loose_refs_need_fallback() {
        for (name, file_name, content) in [
            ("bad-loose-value", "fine", "not an object id\n"),
            ("bad-loose-name", "bad..name", ""),
        ] {
            let scratch = init_scratch(name);
            let id = commit_file(&scratch, "x", "x");
            let content = if content.is_empty() {
                hex::encode(id.bytes())
            } else {
                content.to_owned()
            };
            fs::write(
                scratch.git_dir().join("refs/heads").join(file_name),
                content,
            )
            .unwrap();
            let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            assert!(
                matches!(
                    read_files_state(&scratch.git_dir(), cfg.object_format).unwrap(),
                    FastRead::Fallback
                ),
                "{file_name} must need the fallback"
            );
        }
    }

    #[test]
    fn ref_name_rules_match_git_check_ref_format() {
        for name in [
            &b"refs/heads/main"[..],
            b"refs/heads/foo./bar",
            b"refs/heads/@",
            b"refs/heads/foo]bar",
            b"refs/heads/foo{bar",
            b"refs/heads/foo@bar",
            b"refs/sor/parked/main/1",
        ] {
            assert!(valid_ref_name(name), "valid: {}", escape_bytes(name));
        }
        for name in [
            &b"refs/heads/foo."[..],
            b"refs/heads/.foo/bar",
            b"refs/heads/foo/.bar",
            b"refs/heads/foo..bar",
            b"refs/heads/foo@{bar",
            b"refs/heads/foo bar",
            b"refs/heads/foo.lock/bar",
            b"refs/heads/foo//bar",
            b"refs/heads/foo\\bar",
            b"refs/heads/foo~bar",
            b"refs/heads/foo^bar",
            b"refs/heads/foo:bar",
            b"refs/heads/foo?bar",
            b"refs/heads/foo*bar",
            b"refs/heads/foo[bar",
            b"@",
            b"foo",
            b"--sort=bad/keys",
            b"-x/y",
        ] {
            assert!(!valid_ref_name(name), "invalid: {}", escape_bytes(name));
        }
    }

    fn escape_bytes(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(|b| match b {
                b' '..=b'~' => char::from(*b).to_string(),
                _ => format!("\\x{b:02x}"),
            })
            .collect()
    }

    #[test]
    fn for_each_ref_parser_rejects_malformed_output() {
        let id = hex::encode(fixed_id(1).bytes());
        for (input, error) in [
            ("\n", "malformed Git ref output"),
            ("refs/heads/main\n", "malformed Git ref output"),
            (
                "refs/heads/a..b 0123456789abcdef0123456789abcdef01234567\n",
                "invalid Git ref name",
            ),
            (
                "refs/heads/main 0123456789abcdef0123456789abcdef0123456\n",
                "invalid Git object id",
            ),
            (
                "refs/heads/main 0123456789abcdef0123456789abcdef0123456z\n",
                "invalid Git object id",
            ),
        ] {
            assert!(
                matches!(
                    parse_for_each_ref(input.as_bytes(), ObjectFormat::Sha1),
                    Err(CliError::GitData(message)) if message == error
                ),
                "{input:?} did not reject with {error}"
            );
        }

        let sha256_id = "1".repeat(64);
        assert!(matches!(
            parse_for_each_ref(
                format!("refs/heads/main {id}\n").as_bytes(),
                ObjectFormat::Sha256,
            ),
            Err(CliError::GitData("invalid Git object id"))
        ));
        assert!(matches!(
            parse_for_each_ref(
                format!("refs/heads/main {sha256_id}\n").as_bytes(),
                ObjectFormat::Sha256,
            ),
            Ok(refs) if refs.len() == 1
        ));
    }

    #[test]
    fn for_each_ref_parser_rejects_repeated_managed_refs_only() {
        let id = hex::encode(fixed_id(1).bytes());
        let repeated = format!("refs/heads/main {id}\nrefs/heads/main {id}\n");
        assert!(matches!(
            parse_for_each_ref(repeated.as_bytes(), ObjectFormat::Sha1),
            Err(CliError::GitData("repeated Git ref output"))
        ));

        let unmanaged = format!("refs/tags/v1 {id}\nrefs/tags/v1 {id}\n");
        let refs = parse_for_each_ref(unmanaged.as_bytes(), ObjectFormat::Sha1).unwrap();
        assert!(refs.is_empty());
    }

    #[test]
    fn symbolic_ref_parser_rejects_malformed_output() {
        for (input, error) in [
            ("", "malformed Git symbolic-ref output"),
            (
                "refs/heads/main\nrefs/heads/other\n",
                "malformed Git symbolic-ref output",
            ),
            ("refs/heads/a..b\n", "invalid Git HEAD ref name"),
            ("--sort=bad/keys\n", "invalid Git HEAD ref name"),
            ("-x/y\n", "invalid Git HEAD ref name"),
            ("heads/main\n", "invalid Git HEAD ref name"),
        ] {
            assert!(
                matches!(
                    parse_symbolic_ref(input.as_bytes()),
                    Err(CliError::GitData(message)) if message == error
                ),
                "{input:?} did not reject with {error}"
            );
        }
        assert_eq!(
            parse_symbolic_ref(b"refs/heads/main\n").unwrap(),
            b"refs/heads/main"
        );
    }

    #[test]
    fn transaction_rejects_updates_outside_managed_refs_before_writing() {
        let scratch = init_scratch("managed-ref-guard");
        let id = commit_file(&scratch, "x", "x");
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        for name in [
            &b"refs/tags/v1"[..],
            b"HEAD",
            b"refs/remotes/origin/main",
            b"refs/heads/",
            b"refs/heads/a..b",
        ] {
            let updates = [RefUpdate {
                name: name.to_vec(),
                new: Some(id.clone()),
                old: None,
            }];
            assert!(
                matches!(
                    transaction(&cfg, &git, &updates, None, "guard test"),
                    Err(RefError::Cli(CliError::GitData(
                        "ref update is not a Managed_Ref"
                    )))
                ),
                "{} was not rejected",
                escape_bytes(name)
            );
        }

        let mixed = [
            RefUpdate {
                name: b"refs/heads/created".to_vec(),
                new: Some(id.clone()),
                old: None,
            },
            RefUpdate {
                name: b"refs/tags/v1".to_vec(),
                new: Some(id),
                old: None,
            },
        ];
        assert!(matches!(
            transaction(&cfg, &git, &mixed, None, "guard test"),
            Err(RefError::Cli(CliError::GitData(
                "ref update is not a Managed_Ref"
            )))
        ));
        assert!(!ref_exists(&scratch, "refs/heads/created"));
    }

    #[test]
    fn transaction_detaches_an_unborn_head_without_an_old_commit() {
        let scratch = init_scratch("unborn-to-detached");
        let tree = output_text(&run_git_stdin(&scratch, &["mktree"], &[]));
        let commit = output_text(&git_ok(&scratch, &["commit-tree", &tree, "-m", "root"]));
        let id = id_from_hex(&commit);
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        transaction(
            &cfg,
            &git,
            &[],
            Some(&HeadUpdate {
                old: HeadState::Unborn(b"refs/heads/main".to_vec()),
                new: HeadState::Detached(id),
            }),
            "detach unborn",
        )
        .unwrap();

        assert!(!run_git(&scratch, &["symbolic-ref", "-q", "HEAD"])
            .status
            .success());
        assert_eq!(rev_parse(&scratch, "HEAD"), commit);
    }

    #[test]
    fn transaction_input_is_nul_terminated_update_ref_commands() {
        let one = fixed_id(1);
        let two = fixed_id(2);
        let one_hex = hex::encode(one.bytes());
        let two_hex = hex::encode(two.bytes());
        let updates = [
            RefUpdate {
                name: b"refs/heads/update".to_vec(),
                new: Some(two.clone()),
                old: Some(one.clone()),
            },
            RefUpdate {
                name: b"refs/heads/create".to_vec(),
                new: Some(one.clone()),
                old: None,
            },
            RefUpdate {
                name: b"refs/heads/delete".to_vec(),
                new: None,
                old: Some(two.clone()),
            },
            RefUpdate {
                name: b"refs/heads/absent".to_vec(),
                new: None,
                old: None,
            },
        ];
        let expected = format!(
            "start\0option no-deref\0update refs/heads/update\0{two_hex}\0{one_hex}\0option no-deref\0create refs/heads/create\0{one_hex}\0option no-deref\0delete refs/heads/delete\0{two_hex}\0option no-deref\0verify refs/heads/absent\0\0prepare\0commit\0"
        );
        assert_eq!(transaction_input(&updates), expected.as_bytes());
    }

    #[test]
    fn encoded_transaction_is_atomic_in_real_git() {
        let scratch = init_scratch("encoded-transaction");
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        run_git(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);
        let wrong = [
            RefUpdate {
                name: b"refs/heads/topic".to_vec(),
                new: Some(first.clone()),
                old: Some(first.clone()),
            },
            RefUpdate {
                name: b"refs/heads/created".to_vec(),
                new: Some(first.clone()),
                old: None,
            },
        ];
        let args = ["update-ref", "--stdin", "-z", "-m", "ord: encoding"];
        let failed = run_git_stdin(&scratch, &args, &transaction_input(&wrong));
        assert!(!failed.status.success(), "moved input unexpectedly applied");
        assert_eq!(rev_parse(&scratch, "refs/heads/topic"), second_hex);
        assert!(!ref_exists(&scratch, "refs/heads/created"));

        let second_id = id_from_hex(&second_hex);
        let good = [
            RefUpdate {
                name: b"refs/heads/topic".to_vec(),
                new: Some(first.clone()),
                old: Some(second_id),
            },
            RefUpdate {
                name: b"refs/heads/created".to_vec(),
                new: Some(first.clone()),
                old: None,
            },
        ];
        let applied = run_git_stdin(&scratch, &args, &transaction_input(&good));
        assert!(
            applied.status.success(),
            "encoded input failed: {applied:?}"
        );
        let stdout = String::from_utf8_lossy(&applied.stdout);
        assert_eq!(
            stdout,
            "start: ok
prepare: ok
commit: ok
"
        );
        assert_eq!(rev_parse(&scratch, "refs/heads/topic"), first_hex);
        assert_eq!(rev_parse(&scratch, "refs/heads/created"), first_hex);
    }

    fn find_git(scratch: &Scratch) -> Option<Git> {
        match Git::find(&scratch.work) {
            Ok(git) => Some(git),
            Err(unavailable) => {
                eprintln!(
                    "skipping Git-dependent refs test until git binary support is available: {}",
                    unavailable.0
                );
                None
            }
        }
    }

    fn rev_parse(scratch: &Scratch, name: &str) -> String {
        output_text(&git_ok(scratch, &["rev-parse", name]))
    }

    fn ref_exists(scratch: &Scratch, name: &str) -> bool {
        run_git(scratch, &["show-ref", "--verify", "--quiet", name])
            .status
            .success()
    }

    #[test]
    fn moved_ref_transaction_fails_and_changes_nothing() {
        let scratch = init_scratch("moved-transaction");
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        git_ok(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let first = id_from_hex(&first_hex);
        let updates = [
            RefUpdate {
                name: b"refs/heads/topic".to_vec(),
                new: Some(first.clone()),
                old: Some(first.clone()),
            },
            RefUpdate {
                name: b"refs/heads/created".to_vec(),
                new: Some(first),
                old: None,
            },
        ];
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let result = transaction(&cfg, &git, &updates, None, "moved test");
        assert!(
            matches!(result, Err(RefError::Moved)),
            "expected Moved, got {result:?}"
        );
        assert_eq!(rev_parse(&scratch, "refs/heads/topic"), second_hex);
        assert!(!ref_exists(&scratch, "refs/heads/created"));
    }

    #[test]
    fn transaction_updates_refs_and_moves_head() {
        let scratch = init_scratch("head-transaction");
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let updates = [RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        transaction(
            &cfg,
            &git,
            &updates,
            Some(&HeadUpdate {
                new: HeadState::Attached(b"refs/heads/topic".to_vec()),
                old: HeadState::Attached(b"refs/heads/main".to_vec()),
            }),
            "create topic",
        )
        .unwrap();
        assert_eq!(
            output_text(&git_ok(&scratch, &["symbolic-ref", "-q", "HEAD"])),
            "refs/heads/topic"
        );
        assert_eq!(rev_parse(&scratch, "refs/heads/topic"), first_hex);
        let reflog = output_text(&git_ok(&scratch, &["reflog", "show", "refs/heads/topic"]));
        assert!(
            reflog.contains("ord: create topic"),
            "reflog misses the ord reason: {reflog}"
        );

        transaction(
            &cfg,
            &git,
            &[],
            Some(&HeadUpdate {
                new: HeadState::Detached(second.clone()),
                old: HeadState::Attached(b"refs/heads/topic".to_vec()),
            }),
            "detach",
        )
        .unwrap();
        assert!(!run_git(&scratch, &["symbolic-ref", "-q", "HEAD"])
            .status
            .success());
        assert_eq!(rev_parse(&scratch, "HEAD"), second_hex);

        transaction(
            &cfg,
            &git,
            &[],
            Some(&HeadUpdate {
                new: HeadState::Unborn(b"refs/heads/next".to_vec()),
                old: HeadState::Detached(second.clone()),
            }),
            "unborn",
        )
        .unwrap();
        assert_eq!(
            output_text(&git_ok(&scratch, &["symbolic-ref", "-q", "HEAD"])),
            "refs/heads/next"
        );
        assert!(!run_git(&scratch, &["rev-parse", "--verify", "HEAD"])
            .status
            .success());
    }

    fn git_version_at_least(major: u32, minor: u32) -> bool {
        // Not a Scratch: callers may already hold one, and each Scratch holds the env lock.
        let out = Command::new("git").arg("version").output().unwrap();
        assert!(out.status.success(), "git version failed: {out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        let version = text.strip_prefix("git version ").unwrap();
        let mut parts = version.split('.');
        let actual_major = parts.next().unwrap().parse::<u32>().unwrap();
        let actual_minor = parts.next().unwrap().parse::<u32>().unwrap();
        (actual_major, actual_minor) >= (major, minor)
    }

    #[test]
    fn reftable_repository_is_read_through_fallback() {
        if !git_version_at_least(2, 45) {
            eprintln!("skipping reftable refs test: installed git is older than 2.45");
            return;
        }
        let scratch = init_repo("reftable", &["--ref-format=reftable"]);
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        git_ok(
            &scratch,
            &["update-ref", "refs/sor/parked/main/1", &first_hex],
        );
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
        let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
        assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
        assert_eq!(
            ref_get(&state.refs, b"refs/sor/parked/main/1"),
            Some(&first)
        );
    }

    #[test]
    fn symbolic_loose_ref_is_read_through_fallback() {
        let scratch = init_scratch("symbolic-fallback");
        let first = commit_file(&scratch, "x", "first");
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
        );
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
        assert_eq!(ref_get(&state.refs, b"refs/heads/alias"), Some(&first));
        assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    }

    fn tag_symbolic_release(scratch: &Scratch, target: &str) {
        git_ok(scratch, &["tag", "published", target]);
        git_ok(
            scratch,
            &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
        );
    }

    fn loose_ref_text(scratch: &Scratch, name: &str) -> Option<String> {
        fs::read_to_string(scratch.git_dir().join(name)).ok()
    }

    #[test]
    fn symbolic_branch_writes_never_reach_the_target() {
        let scratch = init_scratch("symbolic-writes");
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        let args = ["update-ref", "--stdin", "-z", "-m", "ord: symbolic"];
        tag_symbolic_release(&scratch, &first_hex);

        let update = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(second.clone()),
            old: Some(first.clone()),
        }];
        let out = run_git_stdin(&scratch, &args, &transaction_input(&update));
        assert!(out.status.success(), "update failed: {out:?}");
        assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
        assert_eq!(rev_parse(&scratch, "refs/heads/release"), second_hex);
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some(format!("{second_hex}\n").as_str()),
            "the alias itself must become the plain ref"
        );

        git_ok(
            &scratch,
            &["update-ref", "-d", "--no-deref", "refs/heads/release"],
        );
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
        );
        let delete = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: None,
            old: Some(first.clone()),
        }];
        let out = run_git_stdin(&scratch, &args, &transaction_input(&delete));
        assert!(out.status.success(), "delete failed: {out:?}");
        assert!(!ref_exists(&scratch, "refs/heads/release"));
        assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);

        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
        );
        let wrong = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(first.clone()),
            old: Some(second.clone()),
        }];
        let create = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(second.clone()),
            old: None,
        }];
        for (case, updates) in [("wrong old value", &wrong), ("create", &create)] {
            let out = run_git_stdin(&scratch, &args, &transaction_input(updates));
            assert!(!out.status.success(), "{case} unexpectedly applied");
            let error = CliError::Git {
                command: "update-ref".to_owned(),
                status: out.status.code(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            };
            assert!(moved_error(&error), "{case} is not Moved: {error:?}");
            assert_eq!(
                loose_ref_text(&scratch, "refs/heads/release").as_deref(),
                Some("ref: refs/tags/published\n"),
                "{case} changed the alias"
            );
            assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
        }
    }

    #[test]
    fn ref_transaction_flushes_changed_ref_and_head_directories() {
        let scratch = init_scratch("ref-flush");
        let first = commit_file(&scratch, "x", "first");
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let update = [RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let head = HeadUpdate {
            new: HeadState::Detached(first),
            old: HeadState::Attached(b"refs/heads/main".to_vec()),
        };
        crate::repo::dir_flush_log::take();

        transaction(&cfg, &git, &update, Some(&head), "flush").unwrap();

        let flushed = crate::repo::dir_flush_log::take();
        for expected in [
            scratch.git_dir(),
            scratch.git_dir().join("refs"),
            scratch.git_dir().join("refs/heads"),
        ] {
            assert!(
                flushed.contains(&expected),
                "{expected:?} was not flushed: {flushed:?}"
            );
        }
    }

    #[test]
    fn symbolic_branch_transaction_writes_the_branch_by_name() {
        let scratch = init_scratch("symbolic-transaction");
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        tag_symbolic_release(&scratch, &first_hex);
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(ref_get(&state.refs, b"refs/heads/release"), Some(&first));
        let update = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(second.clone()),
            old: Some(first.clone()),
        }];
        transaction(&cfg, &git, &update, None, "update").unwrap();
        assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
        assert_eq!(rev_parse(&scratch, "refs/heads/release"), second_hex);

        git_ok(
            &scratch,
            &["update-ref", "-d", "--no-deref", "refs/heads/release"],
        );
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
        );
        let delete = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: None,
            old: Some(first),
        }];
        transaction(&cfg, &git, &delete, None, "delete").unwrap();
        assert!(!ref_exists(&scratch, "refs/heads/release"));
        assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    }

    fn dangle_release(scratch: &Scratch, target: &str) {
        tag_symbolic_release(scratch, target);
        git_ok(scratch, &["tag", "-d", "published"]);
        let listed = output_text(&git_ok(
            scratch,
            &["for-each-ref", "--format=%(refname)", "refs/heads"],
        ));
        assert!(
            !listed.contains("refs/heads/release"),
            "for-each-ref lists the dangling alias: {listed}"
        );
    }

    #[test]
    fn dangling_branch_alias_is_present_on_disk() {
        let scratch = init_scratch("dangling-present");
        let first = commit_file(&scratch, "x", "first");
        dangle_release(&scratch, &hex::encode(first.bytes()));
        fs::create_dir_all(scratch.git_dir().join("refs/heads/emptied")).unwrap();
        let git_dir = scratch.git_dir();
        assert!(files_ref_present(&git_dir, b"refs/heads/release").unwrap());
        assert!(files_ref_present(&git_dir, b"refs/heads/main").unwrap());
        assert!(!files_ref_present(&git_dir, b"refs/heads/absent").unwrap());
        assert!(!files_ref_present(&git_dir, b"refs/heads/emptied").unwrap());
        assert!(!files_ref_present(&git_dir, b"refs/heads/main/below").unwrap());
    }

    #[test]
    fn creation_over_a_dangling_alias_is_refused_before_git_runs() {
        let scratch = init_scratch("dangling-create");
        let first = commit_file(&scratch, "x", "first");
        dangle_release(&scratch, &hex::encode(first.bytes()));
        let args = ["update-ref", "--stdin", "-z", "-m", "ord: dangling"];
        let create = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let verify = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: None,
            old: None,
        }];
        let present = |name: &[u8]| files_ref_present(&scratch.git_dir(), name);
        for updates in [&create, &verify] {
            assert!(!expected_absence_holds(updates, present).unwrap());
        }
        let other = [RefUpdate {
            name: b"refs/heads/other".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        assert!(expected_absence_holds(&other, present).unwrap());

        // Without the check, Git before 2.52 replaces the alias and Git 2.52
        // reports the dangling symref, which is `Moved`.
        let out = run_git_stdin(&scratch, &args, &transaction_input(&create));
        if git_version_at_least(2, 52) {
            assert!(!out.status.success(), "create over the alias applied");
            let error = CliError::Git {
                command: "update-ref".to_owned(),
                status: out.status.code(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            };
            assert!(moved_error(&error), "not Moved: {error:?}");
            assert_eq!(
                loose_ref_text(&scratch, "refs/heads/release").as_deref(),
                Some(
                    "ref: refs/tags/published
"
                )
            );
        } else {
            assert!(out.status.success(), "unchecked create failed: {out:?}");
            assert_eq!(
                loose_ref_text(&scratch, "refs/heads/release").as_deref(),
                Some(
                    format!(
                        "{}
",
                        hex::encode(first.bytes())
                    )
                    .as_str()
                ),
                "Git older than 2.52 no longer replaces a dangling alias"
            );
        }
    }

    #[test]
    fn dangling_alias_transaction_is_moved_and_changes_nothing() {
        let scratch = init_scratch("dangling-transaction");
        let first = commit_file(&scratch, "x", "first");
        dangle_release(&scratch, &hex::encode(first.bytes()));
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(ref_get(&state.refs, b"refs/heads/release"), None);
        let updates = [
            RefUpdate {
                name: b"refs/heads/topic".to_vec(),
                new: Some(first.clone()),
                old: None,
            },
            RefUpdate {
                name: b"refs/heads/release".to_vec(),
                new: Some(first),
                old: None,
            },
        ];
        let result = transaction(&cfg, &git, &updates, None, "dangling");
        assert!(
            matches!(result, Err(RefError::Moved)),
            "expected Moved, got {result:?}"
        );
        assert!(!ref_exists(&scratch, "refs/heads/topic"));
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some(
                "ref: refs/tags/published
"
            )
        );
    }

    #[test]
    fn reftable_dangling_alias_transaction_is_moved() {
        if !git_version_at_least(2, 45) {
            eprintln!("skipping reftable refs test: installed git is older than 2.45");
            return;
        }
        let scratch = init_repo("reftable-dangling", &["--ref-format=reftable"]);
        let first = commit_file(&scratch, "x", "first");
        dangle_release(&scratch, &hex::encode(first.bytes()));
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
        let updates = [RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(first),
            old: None,
        }];
        let result = transaction(&cfg, &git, &updates, None, "dangling");
        assert!(
            matches!(result, Err(RefError::Moved)),
            "expected Moved, got {result:?}"
        );
        assert_eq!(
            output_text(&git_ok(
                &scratch,
                &["symbolic-ref", "--no-recurse", "refs/heads/release"]
            )),
            "refs/tags/published"
        );
    }

    #[test]
    fn head_file_parsing_follows_git() {
        let id = fixed_id(7);
        let hex = hex::encode(id.bytes());
        for (data, expected) in [
            (
                &b"ref: refs/heads/main\n"[..],
                HeadLink::Symbolic(b"refs/heads/main".to_vec()),
            ),
            (
                b"ref:refs/heads/main",
                HeadLink::Symbolic(b"refs/heads/main".to_vec()),
            ),
            (
                b"ref: refs/heads/main\r\n",
                HeadLink::Symbolic(b"refs/heads/main".to_vec()),
            ),
        ] {
            assert_eq!(parse_head_file(data).unwrap(), expected);
        }
        assert_eq!(
            parse_head_file(format!("{hex}\n").as_bytes()).unwrap(),
            HeadLink::Detached(id)
        );
        for bad in [
            &b""[..],
            b"ref: refs/heads/a..b\n",
            b"ref: --sort=bad/keys\n",
            b"ref: -x/y\n",
            b"ref: heads/main\n",
            b"not an id\n",
            b"ref:\n",
        ] {
            assert!(parse_head_file(bad).is_err(), "{}", escape_bytes(bad));
        }
    }

    #[test]
    fn head_on_a_branch_alias_is_read_one_level() {
        let scratch = init_scratch("head-alias");
        let first = commit_file(&scratch, "x", "first");
        git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
        );
        git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        assert_eq!(
            read_files_head_link(&scratch.git_dir()).unwrap(),
            HeadLink::Symbolic(b"refs/heads/main".to_vec())
        );
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
        assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
    }

    #[test]
    fn attaching_head_to_a_branch_alias_succeeds() {
        let scratch = init_scratch("attach-alias");
        let first = commit_file(&scratch, "x", "first");
        git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
        );
        git_ok(&scratch, &["checkout", "-q", "--detach"]);
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let head = HeadUpdate {
            new: HeadState::Attached(b"refs/heads/main".to_vec()),
            old: HeadState::Detached(first),
        };
        transaction(&cfg, &git, &[], Some(&head), "attach").unwrap();
        assert_eq!(
            read_files_head_link(&scratch.git_dir()).unwrap(),
            HeadLink::Symbolic(b"refs/heads/main".to_vec())
        );
    }

    #[test]
    fn reftable_head_on_a_branch_alias_is_read_one_level() {
        if !git_version_at_least(2, 45) {
            eprintln!("skipping reftable HEAD test: installed git is older than 2.45");
            return;
        }
        let scratch = init_repo("reftable-alias", &["--ref-format=reftable"]);
        commit_file(&scratch, "x", "first");
        git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
        );
        git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
        assert_eq!(
            read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
            HeadLink::Symbolic(b"refs/heads/main".to_vec())
        );
    }

    #[test]
    fn head_only_change_after_the_read_is_moved() {
        let scratch = init_scratch("head-only-change");
        let first = commit_file(&scratch, "x", "first");
        let second = commit_file(&scratch, "x", "second");
        let second_hex = hex::encode(second.bytes());
        git_ok(&scratch, &["branch", "topic"]);
        for (case, checkout) in [
            ("detached", &["checkout", "-q", "--detach", "HEAD~1"][..]),
            ("attached", &["checkout", "-q", "topic"][..]),
        ] {
            git_ok(&scratch, &["checkout", "-q", "--detach", &second_hex]);
            let observed = files_state(&scratch).head;
            assert_eq!(observed, HeadState::Detached(second.clone()));
            git_ok(&scratch, checkout);
            let link = read_files_head_link(&scratch.git_dir()).unwrap();
            assert!(
                !head_link_matches(&link, &observed),
                "{case}: a HEAD-only change must not match the observed HEAD"
            );
            let Some(git) = find_git(&scratch) else {
                continue;
            };
            let after_checkout = link;
            let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            let updates = [RefUpdate {
                name: b"refs/heads/created".to_vec(),
                new: Some(first.clone()),
                old: None,
            }];
            let head = HeadUpdate {
                new: HeadState::Detached(first.clone()),
                old: observed,
            };
            let result = transaction(&cfg, &git, &updates, Some(&head), "head-only change");
            assert!(
                matches!(result, Err(RefError::Moved)),
                "{case}: expected Moved, got {result:?}"
            );
            assert!(!ref_exists(&scratch, "refs/heads/created"));
            assert_eq!(
                read_files_head_link(&scratch.git_dir()).unwrap(),
                after_checkout,
                "{case}: the intervening checkout was overwritten"
            );
        }
    }

    #[test]
    fn head_ref_exists_treats_option_like_names_safely() {
        let scratch = init_scratch("head-ref-exists-options");
        commit_file(&scratch, "x", "first");
        let Some(git) = find_git(&scratch) else {
            return;
        };
        assert!(head_ref_exists(&git, b"refs/heads/main").unwrap());
        assert!(!head_ref_exists(&git, b"--sort=bad/keys").unwrap());
        assert!(!head_ref_exists(&git, b"-x/y").unwrap());
    }

    #[test]
    fn transaction_rejects_invalid_symbolic_head_targets_before_writing() {
        let scratch = init_scratch("invalid-head-target");
        let first = commit_file(&scratch, "x", "first");
        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        for bad in [&b"--sort=bad/keys"[..], b"-x/y", b"heads/main"] {
            for target in [
                HeadState::Attached(bad.to_vec()),
                HeadState::Unborn(bad.to_vec()),
            ] {
                let head = HeadUpdate {
                    new: target,
                    old: HeadState::Attached(b"refs/heads/main".to_vec()),
                };
                let result = transaction(&cfg, &git, &[], Some(&head), "invalid head");
                assert!(
                    matches!(
                        result,
                        Err(RefError::Cli(CliError::GitData(
                            "invalid Git HEAD ref name"
                        )))
                    ),
                    "{}: unexpected result {result:?}",
                    escape_bytes(bad)
                );
            }
        }
        assert_eq!(
            read_files_head_link(&scratch.git_dir()).unwrap(),
            HeadLink::Symbolic(b"refs/heads/main".to_vec())
        );
        assert_eq!(rev_parse(&scratch, "HEAD"), hex::encode(first.bytes()));
    }

    #[test]
    fn reftable_leading_hyphen_symbolic_head_is_rejected() {
        if !git_version_at_least(2, 45) {
            eprintln!("skipping reftable HEAD test: installed git is older than 2.45");
            return;
        }
        let scratch = init_repo("reftable-leading-hyphen", &["--ref-format=reftable"]);
        commit_file(&scratch, "x", "first");

        let reftable_dir = scratch.git_dir().join("reftable");
        let old_target = b"refs/heads/main";
        let new_target = b"--sort=bad/keys";
        assert_eq!(old_target.len(), new_target.len());
        let mut patched = false;
        for entry in fs::read_dir(&reftable_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("ref") {
                continue;
            }
            let mut data = fs::read(&path).unwrap();
            if let Some(pos) = data.windows(old_target.len()).position(|w| w == old_target) {
                data[pos..pos + old_target.len()].copy_from_slice(new_target);
                fs::write(&path, &data).unwrap();
                patched = true;
                break;
            }
        }
        assert!(patched, "failed to locate refs/heads/main in reftable");

        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
        let result = read_state(&scratch.git_dir(), &cfg, &git);
        assert!(
            matches!(result, Err(CliError::GitData("invalid Git HEAD ref name"))),
            "expected invalid Git HEAD ref name, got {result:?}"
        );
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        let status = Command::new("mkfifo").arg(path).status().unwrap();
        assert!(status.success(), "mkfifo failed for {}", path.display());
    }

    #[cfg(unix)]
    #[test]
    fn fifo_packed_refs_fails_closed_without_blocking() {
        let scratch = init_scratch("fifo-packed-refs");
        commit_file(&scratch, "x", "first");
        let packed_path = scratch.git_dir().join("packed-refs");
        let _ = fs::remove_file(&packed_path);
        make_fifo(&packed_path);

        let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                fast,
                Err(CliError::GitData("Git packed-refs is not a regular file"))
            ),
            "expected non-regular packed-refs error, got {fast:?}"
        );

        let Some(git) = find_git(&scratch) else {
            return;
        };
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git);
        assert!(
            matches!(
                state,
                Err(CliError::GitData("Git packed-refs is not a regular file"))
            ),
            "read_state must not fall back to git on FIFO packed-refs, got {state:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fifo_head_fails_closed_without_blocking() {
        let scratch = init_scratch("fifo-head");
        commit_file(&scratch, "x", "first");
        let head_path = scratch.git_dir().join("HEAD");
        fs::remove_file(&head_path).unwrap();
        make_fifo(&head_path);

        let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                fast,
                Err(CliError::GitData("Git HEAD is not a regular file"))
            ),
            "expected non-regular HEAD error from read_files_state, got {fast:?}"
        );

        let link = read_files_head_link(&scratch.git_dir());
        assert!(
            matches!(
                link,
                Err(CliError::GitData("Git HEAD is not a regular file"))
            ),
            "expected non-regular HEAD error from read_files_head_link, got {link:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fifo_loose_ref_fails_closed_without_blocking() {
        let scratch = init_scratch("fifo-loose-ref");
        commit_file(&scratch, "x", "first");
        let fifo_ref = scratch.git_dir().join("refs/heads/fifo-branch");
        make_fifo(&fifo_ref);

        let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                fast,
                Err(CliError::GitData("Git loose ref is not a regular file"))
            ),
            "expected non-regular loose ref error, got {fast:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_ref_files_fail_closed_without_following() {
        use std::os::unix::fs::symlink;

        let scratch = init_scratch("symlink-refs");
        let id = commit_file(&scratch, "x", "first");
        let target = scratch.root.join("outside-target");
        fs::write(&target, format!("{}\n", hex::encode(id.bytes()))).unwrap();

        // Symlinked loose ref file
        let loose_sym = scratch.git_dir().join("refs/heads/sym-branch");
        symlink(&target, &loose_sym).unwrap();
        let loose_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                loose_res,
                Err(CliError::GitData("Git loose ref is not a regular file"))
            ),
            "expected symlinked loose ref rejection, got {loose_res:?}"
        );
        fs::remove_file(&loose_sym).unwrap();

        // Symlinked packed-refs
        let packed_sym = scratch.git_dir().join("packed-refs");
        symlink(&target, &packed_sym).unwrap();
        let packed_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                packed_res,
                Err(CliError::GitData("Git packed-refs is not a regular file"))
            ),
            "expected symlinked packed-refs rejection, got {packed_res:?}"
        );
        fs::remove_file(&packed_sym).unwrap();

        // Symlinked HEAD
        let head_path = scratch.git_dir().join("HEAD");
        fs::remove_file(&head_path).unwrap();
        symlink(&target, &head_path).unwrap();
        let head_state_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                head_state_res,
                Err(CliError::GitData("Git HEAD is not a regular file"))
            ),
            "expected symlinked HEAD rejection in read_files_state, got {head_state_res:?}"
        );
        let head_link_res = read_files_head_link(&scratch.git_dir());
        assert!(
            matches!(
                head_link_res,
                Err(CliError::GitData("Git HEAD is not a regular file"))
            ),
            "expected symlinked HEAD rejection in read_files_head_link, got {head_link_res:?}"
        );
    }

    #[test]
    fn oversized_loose_ref_and_head_fail_closed() {
        let scratch = init_scratch("oversized-ref");
        commit_file(&scratch, "x", "first");
        let oversized = vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1];

        let loose_path = scratch.git_dir().join("refs/heads/huge");
        fs::write(&loose_path, &oversized).unwrap();
        let loose_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                loose_res,
                Err(CliError::GitData("Git loose ref exceeds size limit"))
            ),
            "expected oversized loose ref error, got {loose_res:?}"
        );
        fs::remove_file(&loose_path).unwrap();

        let head_path = scratch.git_dir().join("HEAD");
        fs::write(&head_path, &oversized).unwrap();
        let head_state_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1);
        assert!(
            matches!(
                head_state_res,
                Err(CliError::GitData("Git HEAD exceeds size limit"))
            ),
            "expected oversized HEAD error in read_files_state, got {head_state_res:?}"
        );
        let head_link_res = read_files_head_link(&scratch.git_dir());
        assert!(
            matches!(
                head_link_res,
                Err(CliError::GitData("Git HEAD exceeds size limit"))
            ),
            "expected oversized HEAD error in read_files_head_link, got {head_link_res:?}"
        );
    }

    #[test]
    fn oversized_packed_refs_falls_back_cleanly() {
        let scratch = init_scratch("oversized-packed-refs");
        commit_file(&scratch, "x", "first");
        git_ok(&scratch, &["pack-refs", "--all"]);
        let packed_len = fs::metadata(scratch.git_dir().join("packed-refs"))
            .unwrap()
            .len();
        assert!(packed_len > 16);

        let mut budget = LooseRefBudget::default();
        let res = read_files_state_with_limits(
            &scratch.git_dir(),
            ObjectFormat::Sha1,
            packed_len - 1,
            &mut budget,
        )
        .unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "oversized packed-refs must fall back cleanly, got {res:?}"
        );
    }

    #[test]
    fn deeply_nested_loose_ref_dirs_fall_back_without_recursion() {
        let scratch = init_scratch("deep-loose-dirs");
        let id = commit_file(&scratch, "x", "first");
        let mut dir = scratch.git_dir().join("refs/heads");
        for _ in 0..=MAX_LOOSE_REF_DEPTH {
            dir.push("a");
        }
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("leaf"), format!("{}\n", hex::encode(id.bytes()))).unwrap();

        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "deeply nested loose ref directories must fall back, got {res:?}"
        );
    }

    #[test]
    fn loose_ref_entry_budget_exhaustion_falls_back() {
        let scratch = init_scratch("loose-entry-budget");
        let id = commit_file(&scratch, "x", "first");
        let hex = format!("{}\n", hex::encode(id.bytes()));
        for i in 0..5 {
            fs::write(scratch.git_dir().join(format!("refs/heads/b{i}")), &hex).unwrap();
        }

        let mut tight_budget = LooseRefBudget {
            max_depth: MAX_LOOSE_REF_DEPTH,
            remaining_entries: 3,
        };
        let res = read_files_state_with_limits(
            &scratch.git_dir(),
            ObjectFormat::Sha1,
            MAX_PACKED_REFS_BYTES,
            &mut tight_budget,
        )
        .unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "exhausted loose ref entry budget must fall back, got {res:?}"
        );
    }
}
