//! Git loose object writes, batch reads and object body formats.

#[doc(hidden)]
pub mod loose;
#[doc(hidden)]
pub mod pack;
#[doc(hidden)]
pub mod zlib;

use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::time::Duration;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::store::ObjectStore;

use super::binary::{Batch, Git};
use super::config::GitConfig;
use super::index::{replacement_refs_may_apply, replacement_refs_may_apply_without_config};
use pqvcs_cli_core::CliError;

pub use loose::LooseWriter;
use pack::PackStore;
pub(crate) use zlib::inflate_zlib_prefix;

/// Reads the complete stored file (including all manifest chunks) for clean conversion.
pub fn read_blob_source(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, CliError> {
    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    Ok(read_file(store, id)?)
}

#[doc(hidden)]
pub const CAT_FILE_HEADER_LIMIT: usize = 128;
#[doc(hidden)]
pub const CAT_FILE_OBJECT_LIMIT: u64 = 256 * 1024 * 1024;

#[cfg(debug_assertions)]
std::thread_local! {
    static CAT_FILE_STARTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_TREE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAT_FILE_BLOB_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_cat_file_start() {
    CAT_FILE_STARTS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of `CatFile` processes started on the current
/// thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_cat_file_starts() -> usize {
    CAT_FILE_STARTS.with(|count| count.replace(0))
}

#[cfg(debug_assertions)]
fn record_cat_file_read(kind: GitObjectType) {
    match kind {
        GitObjectType::Tree => {
            CAT_FILE_TREE_READS.with(|count| count.set(count.get().saturating_add(1)));
        }
        GitObjectType::Blob => {
            CAT_FILE_BLOB_READS.with(|count| count.set(count.get().saturating_add(1)));
        }
        _ => {}
    }
}

/// Resets and returns `(tree_reads, blob_reads)` recorded by [`CatFile::read`]
/// on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_cat_file_read_counts() -> (usize, usize) {
    let trees = CAT_FILE_TREE_READS.with(|count| count.replace(0));
    let blobs = CAT_FILE_BLOB_READS.with(|count| count.replace(0));
    (trees, blobs)
}

/// A reader that reads loose and packed Git objects in-process when allowed and
/// lazily falls back to a single Git `cat-file --batch` child process.
#[derive(Debug)]
pub struct CatFile {
    git: Git,
    no_replace: bool,
    allow_in_process: bool,
    packs: Option<PackStore>,
    packs_loaded: bool,
    batch: Option<Batch>,
}

impl CatFile {
    /// Creates a replacement-aware reader backed by in-process loose and packed
    /// object reads (when replacement refs cannot apply) and a lazily started
    /// Git child.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        let allow_in_process = !replacement_refs_may_apply_without_config(git);
        Ok(Self::start_with_allow_in_process(git, allow_in_process))
    }

    /// Creates a replacement-aware reader using `cfg` to determine whether
    /// replacement refs may apply before allowing in-process object reads.
    pub(crate) fn start_with_config(git: &Git, cfg: &GitConfig) -> Result<Self, CliError> {
        let allow_in_process = !replacement_refs_may_apply(git, cfg);
        Ok(Self::start_with_allow_in_process(git, allow_in_process))
    }

    /// Creates a replacement-aware reader using a caller-probed `allow_in_process`
    /// decision without probing the filesystem for replacement refs again.
    pub(crate) fn start_with_allow_in_process(git: &Git, allow_in_process: bool) -> Self {
        Self {
            git: git.clone(),
            no_replace: false,
            allow_in_process,
            packs: None,
            packs_loaded: false,
            batch: None,
        }
    }

    /// Whether this reader allows direct in-process object reads (i.e.
    /// replacement refs were probed as absent or ignored).
    pub(crate) fn allow_in_process(&self) -> bool {
        self.allow_in_process
    }

    /// Creates a reader that ignores Git replacement refs, allowing in-process
    /// loose and packed object reads unconditionally before lazily starting
    /// `git --no-replace-objects cat-file --batch`.
    #[doc(hidden)]
    pub fn start_without_replacements(git: &Git) -> Result<Self, CliError> {
        Ok(Self {
            git: git.clone(),
            no_replace: true,
            allow_in_process: true,
            packs: None,
            packs_loaded: false,
            batch: None,
        })
    }

    fn ensure_packs(&mut self, format: ObjectFormat) -> Option<&mut PackStore> {
        if !self.packs_loaded {
            self.packs_loaded = true;
            let objects_dir = self.git.common_dir().join("objects");
            self.packs = PackStore::open(&objects_dir, format);
        }
        self.packs.as_mut().filter(|store| store.format() == format)
    }

    /// Checks whether `id` exists in a local packfile and returns its resolved
    /// object type without spawning `git cat-file`.
    ///
    /// Returns `None` if replacement refs may apply, if `id` is not present in
    /// local packs, or if the pack layout requires falling back to Git.
    pub(crate) fn check_in_process(&mut self, id: &GitId) -> Option<GitObjectType> {
        if !self.allow_in_process {
            return None;
        }
        self.ensure_packs(id.format())?.object_type(id)
    }

    fn ensure_batch(&mut self) -> Result<&mut Batch, CliError> {
        if self.batch.is_none() {
            #[cfg(debug_assertions)]
            record_cat_file_start();
            let batch = if self.no_replace {
                self.git.batch(&[
                    OsStr::new("--no-replace-objects"),
                    OsStr::new("cat-file"),
                    OsStr::new("--batch"),
                ])?
            } else {
                self.git
                    .batch(&[OsStr::new("cat-file"), OsStr::new("--batch")])?
            };
            self.batch = Some(batch);
        }
        self.batch
            .as_mut()
            .ok_or(CliError::GitData("cat-file batch unavailable"))
    }

    fn read_via_batch(&mut self, hex: &str) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let batch = self.ensure_batch()?;
        writeln!(batch, "{hex}")
            .and_then(|()| batch.flush())
            .map_err(|_| CliError::GitData("could not send cat-file request"))?;
        let response = read_cat_file_response(batch, hex.as_bytes())?;
        #[cfg(debug_assertions)]
        if let Some((kind, _)) = &response {
            record_cat_file_read(*kind);
        }
        Ok(response)
    }

    /// Reads an object's type and body, or returns `None` if it is missing.
    ///
    /// Drop this reader after an error, since the batch stream may not be aligned.
    pub fn read(&mut self, id: &GitId) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        let hex = hex::encode(id.bytes());
        if self.allow_in_process {
            if let Some((shard, name)) = hex.split_at_checked(2) {
                let path = self.git.common_dir().join("objects").join(shard).join(name);
                match zlib::read_loose_zlib(&path) {
                    Ok((kind, body)) => {
                        #[cfg(debug_assertions)]
                        record_cat_file_read(kind);
                        return Ok(Some((kind, body)));
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => {
                        // A loose file exists on disk but could not be inflated in-process
                        // (e.g. corrupt or oversized); fall back to `git cat-file --batch`.
                        return self.read_via_batch(&hex);
                    }
                }
            }
            if let Some((kind, body)) = self
                .ensure_packs(id.format())
                .and_then(|packs| packs.read_object(id))
            {
                #[cfg(debug_assertions)]
                record_cat_file_read(kind);
                return Ok(Some((kind, body)));
            }
        }
        self.read_via_batch(&hex)
    }
}

/// Whether `id` is present as a loose object file, without starting `git cat-file`.
/// Packed objects return `false` here and are checked through Git.
#[doc(hidden)]
pub fn loose_object_exists(git: &Git, id: &GitId) -> bool {
    let hex = hex::encode(id.bytes());
    let Some((shard, name)) = hex.split_at_checked(2) else {
        return false;
    };
    fs::metadata(git.common_dir().join("objects").join(shard).join(name)).is_ok()
}

/// Reads a loose stored-zlib Git object directly from `.git/objects`, returning
/// `None` if the object is absent, packed, or deflate-compressed.
pub(crate) fn read_loose_stored_object(git: &Git, id: &GitId) -> Option<(GitObjectType, Vec<u8>)> {
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at_checked(2)?;
    let path = git.common_dir().join("objects").join(shard).join(name);
    zlib::read_stored_zlib(&path).ok()
}

/// An object-existence checker backed by a single Git `cat-file --batch-check` process.
#[derive(Debug)]
pub struct CatFileCheck {
    batch: Batch,
}

impl CatFileCheck {
    /// Starts one Git child for all existence checks through this checker.
    pub fn start(git: &Git) -> Result<Self, CliError> {
        let batch = git.batch(&[OsStr::new("cat-file"), OsStr::new("--batch-check")])?;
        Ok(Self { batch })
    }

    /// Returns an object's type if it exists in Git, or `None` if it is missing.
    ///
    /// Drop this checker after an error, since the batch stream may not be aligned.
    pub fn check(&mut self, id: &GitId) -> Result<Option<GitObjectType>, CliError> {
        let hex = hex::encode(id.bytes());
        writeln!(self.batch, "{hex}")
            .and_then(|()| self.batch.flush())
            .map_err(|_| CliError::GitData("could not send cat-file request"))?;
        read_cat_file_check_response(&mut self.batch, hex.as_bytes())
    }
}

/// Checks an object's type in-process from local packfiles when allowed,
/// falling back to `git cat-file --batch-check` only when needed.
pub(crate) fn check_object_type(
    git: &Git,
    cfg: &GitConfig,
    reader: &mut Option<CatFile>,
    checker: &mut Option<CatFileCheck>,
    id: &GitId,
) -> Result<Option<GitObjectType>, CliError> {
    let reader = match reader {
        Some(reader) => reader,
        slot => slot.insert(CatFile::start_with_config(git, cfg)?),
    };
    if let Some(kind) = reader.check_in_process(id) {
        return Ok(Some(kind));
    }
    let checker = match checker {
        Some(checker) => checker,
        slot => slot.insert(CatFileCheck::start(git)?),
    };
    checker.check(id)
}

#[doc(hidden)]
pub fn read_cat_file_header(input: &mut impl BufRead) -> Result<Vec<u8>, CliError> {
    let mut header = Vec::with_capacity(CAT_FILE_HEADER_LIMIT);
    let read = Read::take(&mut *input, CAT_FILE_HEADER_LIMIT as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| CliError::GitData("incomplete cat-file header"))?;
    if header.last() == Some(&b'\n') {
        header.pop();
        return Ok(header);
    }
    if read == CAT_FILE_HEADER_LIMIT {
        return Err(CliError::GitData("cat-file header exceeds size limit"));
    }
    Err(CliError::GitData("incomplete cat-file header"))
}

fn parse_cat_file_header(
    header: &[u8],
    requested_hex: &[u8],
) -> Result<Option<(GitObjectType, u64)>, CliError> {
    let (hex, rest) =
        split_field(header, b' ').ok_or(CliError::GitData("malformed cat-file header"))?;
    if hex != requested_hex {
        return Err(CliError::GitData(
            "cat-file object ID did not match request",
        ));
    }
    if rest == b"missing" {
        return Ok(None);
    }
    let (ty, size) =
        split_field(rest, b' ').ok_or(CliError::GitData("malformed cat-file header"))?;
    let ty = match ty {
        b"blob" => GitObjectType::Blob,
        b"tree" => GitObjectType::Tree,
        b"commit" => GitObjectType::Commit,
        b"tag" => GitObjectType::Tag,
        _ => return Err(CliError::GitData("unknown cat-file object type")),
    };
    let size = std::str::from_utf8(size)
        .ok()
        .filter(|size| size.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|size| size.parse::<u64>().ok())
        .ok_or(CliError::GitData(
            "invalid or oversized cat-file object size",
        ))?;
    Ok(Some((ty, size)))
}

fn read_cat_file_check_response(
    input: &mut impl BufRead,
    requested_hex: &[u8],
) -> Result<Option<GitObjectType>, CliError> {
    let header = read_cat_file_header(input)?;
    Ok(parse_cat_file_header(&header, requested_hex)?.map(|(ty, _)| ty))
}

#[doc(hidden)]
pub fn read_cat_file_response(
    input: &mut impl BufRead,
    requested_hex: &[u8],
) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
    let header = read_cat_file_header(input)?;
    let Some((ty, size)) = parse_cat_file_header(&header, requested_hex)? else {
        return Ok(None);
    };
    if size > CAT_FILE_OBJECT_LIMIT {
        return Err(CliError::GitData(
            "invalid or oversized cat-file object size",
        ));
    }
    let capacity = usize::try_from(size)
        .map_err(|_| CliError::GitData("invalid or oversized cat-file object size"))?;

    // shortcut: whole-file buffer, as M2's snapshot does; stream when tracked files over a few hundred MiB matter.
    let mut body = Vec::with_capacity(capacity);
    let mut contents = Read::take(&mut *input, size);
    contents
        .read_to_end(&mut body)
        .map_err(|_| CliError::GitData("could not read cat-file object body"))?;
    if contents.limit() != 0 {
        return Err(CliError::GitData("truncated cat-file object body"));
    }
    let mut terminator = [0];
    input
        .read_exact(&mut terminator)
        .map_err(|_| CliError::GitData("missing cat-file object terminator"))?;
    if terminator != *b"\n" {
        return Err(CliError::GitData("invalid cat-file object terminator"));
    }
    Ok(Some((ty, body)))
}

/// An entry in a Git tree.
#[derive(Debug, Clone)]
pub struct GitTreeEntry {
    /// The entry's Git mode.
    pub mode: u64,
    /// The entry name as raw bytes.
    pub name: Vec<u8>,
    /// The object named by the entry.
    pub id: GitId,
}

/// Inputs to a newly exported Git commit.
#[derive(Debug)]
pub struct NewCommit {
    /// The root Git tree.
    pub tree: GitId,
    /// Parent commits in Revision parent order.
    pub parents: Vec<GitId>,
    /// The resolved author and committer name (configured or fallback).
    pub name: Vec<u8>,
    /// The resolved author and committer email (configured or fallback).
    pub email: Vec<u8>,
    /// The Change's UTC time in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// The Change_ID to render in the `ord-change` header.
    pub change_id: ChangeId,
    /// The Change description, copied verbatim as the commit message.
    pub message: Vec<u8>,
    /// Optional signer Key_ID to append as an advisory `Ord-Signer` Git trailer.
    pub ord_signer: Option<KeyId>,
    /// Optional agent run ID to append as an advisory `Ord-Agent-Run` Git trailer.
    pub ord_agent_run: Option<Vec<u8>>,
}

impl GitTreeEntry {
    fn sort_name(&self) -> impl Iterator<Item = u8> + '_ {
        let directory = self.mode & 0o170000 == 0o040000;
        self.name.iter().copied().chain(directory.then_some(b'/'))
    }

    pub(crate) fn cmp_tree_order(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_name().cmp(other.sort_name())
    }
}

fn valid_tree_name(name: &[u8]) -> bool {
    !name.is_empty() && !name.contains(&b'/') && !name.contains(&0)
}

/// Encodes a tree body in Git tree order without changing the input slice.
pub fn tree_body(entries: &[GitTreeEntry]) -> Result<Vec<u8>, CliError> {
    let format = entries.first().map(|entry| entry.id.format());
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_by(|left, right| left.sort_name().cmp(right.sort_name()));
    let mut body = Vec::new();
    for entry in sorted {
        if !valid_tree_name(&entry.name) {
            return Err(CliError::GitData("tree entry name"));
        }
        if Some(entry.id.format()) != format {
            return Err(CliError::GitData("tree entry object format"));
        }
        if entry.mode > u64::from(u32::MAX) {
            return Err(CliError::GitData("tree entry mode"));
        }
        body.extend_from_slice(format!("{:o} ", entry.mode).as_bytes());
        body.extend_from_slice(&entry.name);
        body.push(0);
        body.extend_from_slice(entry.id.bytes());
    }
    Ok(body)
}

fn split_field(input: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let position = input.iter().position(|&byte| byte == delimiter)?;
    let (field, rest) = input.split_at_checked(position)?;
    Some((field, rest.get(1..)?))
}

/// Parses the tree body without applying Ordinality's mode or name policy.
pub fn parse_tree(format: ObjectFormat, mut body: &[u8]) -> Result<Vec<GitTreeEntry>, CliError> {
    let mut entries = Vec::new();
    while !body.is_empty() {
        let (mode, rest) = split_field(body, b' ').ok_or(CliError::GitData("tree entry mode"))?;
        if !mode.iter().all(|&byte| matches!(byte, b'0'..=b'7')) {
            return Err(CliError::GitData("tree entry mode"));
        }
        let mode = std::str::from_utf8(mode)
            .ok()
            .and_then(|mode| u32::from_str_radix(mode, 8).ok())
            .ok_or(CliError::GitData("tree entry mode"))?;
        let (name, rest) = split_field(rest, 0).ok_or(CliError::GitData("tree entry name"))?;
        if !valid_tree_name(name) {
            return Err(CliError::GitData("tree entry name"));
        }
        let (raw_id, tail) = rest
            .split_at_checked(format.digest_len())
            .ok_or(CliError::GitData("truncated tree entry object ID"))?;
        let id =
            GitId::new(format, raw_id).map_err(|_| CliError::GitData("tree entry object ID"))?;
        entries.push(GitTreeEntry {
            mode: u64::from(mode),
            name: name.to_vec(),
            id,
        });
        body = tail;
    }
    Ok(entries)
}

fn valid_identity_field(field: &[u8]) -> bool {
    !field.is_empty()
        && !field
            .iter()
            .any(|&byte| matches!(byte, 0 | b'\n' | b'\r' | b'<' | b'>'))
}

/// Builds a commit body with a `ord-change` header and the exact message bytes.
pub fn commit_body(commit: &NewCommit) -> Result<Vec<u8>, CliError> {
    if !valid_identity_field(&commit.name) || !valid_identity_field(&commit.email) {
        return Err(CliError::GitData("commit identity"));
    }
    let mut body = format!("tree {}\n", hex::encode(commit.tree.bytes())).into_bytes();
    for parent in &commit.parents {
        if parent.format() != commit.tree.format() {
            return Err(CliError::GitData("commit parent object format"));
        }
        body.extend_from_slice(format!("parent {}\n", hex::encode(parent.bytes())).as_bytes());
    }

    let seconds = Duration::from_millis(commit.time_ms).as_secs();
    let date = format!("> {seconds} +0000\n");
    for role in ["author ", "committer "] {
        body.extend_from_slice(role.as_bytes());
        body.extend_from_slice(&commit.name);
        body.extend_from_slice(b" <");
        body.extend_from_slice(&commit.email);
        body.extend_from_slice(date.as_bytes());
    }
    body.extend_from_slice(format!("ord-change {}\n\n", commit.change_id.render()).as_bytes());
    append_message_with_trailers(
        &mut body,
        &commit.message,
        commit.ord_signer,
        commit.ord_agent_run.as_deref(),
    );
    Ok(body)
}

/// Returns whether `line` (without trailing newline) has the syntax of a Git
/// trailer (`Token: value`, where `Token` is ASCII alphanumeric or `-`).
fn is_git_trailer_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let Some(token) = line.get(..colon) else {
        return false;
    };
    let Some(rest) = line.get(colon.saturating_add(1)..) else {
        return false;
    };
    !token.is_empty()
        && token
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && rest.starts_with(b" ")
}

/// Appends `message` to `body`, adding advisory `Ord-Signer` and
/// `Ord-Agent-Run` Git trailers when present using standard Git trailer
/// spacing without duplicating trailers already present in a trailing block.
///
/// When both `ord_signer` and `ord_agent_run` are `None`, `message` is copied
/// byte-for-byte unchanged.
fn append_message_with_trailers(
    body: &mut Vec<u8>,
    message: &[u8],
    ord_signer: Option<KeyId>,
    ord_agent_run: Option<&[u8]>,
) {
    let mut wanted: Vec<Vec<u8>> = Vec::new();
    if let Some(signer) = ord_signer {
        wanted.push(format!("Ord-Signer: {}", hex::encode(signer.as_bytes())).into_bytes());
    }
    if let Some(run) = ord_agent_run {
        wanted.push(format!("Ord-Agent-Run: {}", hex::encode(run)).into_bytes());
    }
    if wanted.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    // Strip trailing LF/CR bytes only to inspect the final paragraph.
    let trimmed_end = message
        .iter()
        .rposition(|&b| b != b'\n' && b != b'\r')
        .map_or(0, |idx| idx.saturating_add(1));
    let trimmed = message.get(..trimmed_end).unwrap_or(&[]);

    if trimmed.is_empty() {
        for trailer in &wanted {
            body.extend_from_slice(trailer);
            body.push(b'\n');
        }
        return;
    }

    // Find the last paragraph (lines after the last blank line).
    let last_para_start = trimmed
        .windows(2)
        .rposition(|w| w == b"\n\n")
        .map_or(0, |pos| pos.saturating_add(2));
    let last_para = trimmed.get(last_para_start..).unwrap_or(trimmed);
    let para_lines: Vec<&[u8]> = last_para
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect();
    let ends_with_trailers =
        !para_lines.is_empty() && para_lines.iter().all(|line| is_git_trailer_line(line));

    let missing: Vec<&[u8]> = if ends_with_trailers {
        wanted
            .iter()
            .map(Vec::as_slice)
            .filter(|trailer| !para_lines.contains(trailer))
            .collect()
    } else {
        wanted.iter().map(Vec::as_slice).collect()
    };

    if missing.is_empty() {
        body.extend_from_slice(message);
        return;
    }

    body.extend_from_slice(trimmed);
    if ends_with_trailers {
        body.push(b'\n');
    } else {
        body.extend_from_slice(b"\n\n");
    }
    for trailer in missing {
        body.extend_from_slice(trailer);
        body.push(b'\n');
    }
}
