//! The relation between Git commits and ord revisions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitCommitRecord, GitId, GitSyncRecord, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::Change;
use pqvcs_kernel::regular_file::{open_read_only, read_bounded, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::atomic_write::{atomic_write_with_retry, WriteDurability};
use super::{colocate, validate, MAX_MAPPING_CACHE_BYTES};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::CliError;

/// Magic header and draft format version for `.ord/git/mapping-cache`.
/// This file is a purely derived cache with no format stability guarantee.
const CACHE_MAGIC: &[u8; 8] = b"ORDMAP\x00\x02";

#[cfg(debug_assertions)]
std::thread_local! {
    static FULL_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static HEADER_CACHE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_HEADER_READ_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets thread-local mapping-cache read counters for tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_cache_read_counts() {
    FULL_CACHE_READS.with(|c| c.set(0));
    HEADER_CACHE_READS.with(|c| c.set(0));
    LAST_HEADER_READ_BYTES.with(|c| c.set(0));
}

/// Returns the number of full `.ord/git/mapping-cache` reads on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn full_cache_read_count() -> usize {
    FULL_CACHE_READS.with(std::cell::Cell::get)
}

/// Returns the number of header-only `.ord/git/mapping-cache` reads on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn header_cache_read_count() -> usize {
    HEADER_CACHE_READS.with(std::cell::Cell::get)
}

/// Returns the byte count of the last header-only `.ord/git/mapping-cache` read.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn last_header_read_bytes() -> usize {
    LAST_HEADER_READ_BYTES.with(std::cell::Cell::get)
}

/// The mapping and most recent sync point, replayed from the operation log.
#[derive(Debug)]
pub struct Mapping {
    #[doc(hidden)]
    pub by_git: HashMap<GitId, ObjectId>,
    #[doc(hidden)]
    pub by_rev: HashMap<ObjectId, GitId>,
    #[doc(hidden)]
    pub records: HashMap<GitId, ObjectId>,
    #[doc(hidden)]
    pub sync_point: Option<GitSyncRecord>,
}

impl Mapping {
    /// An empty mapping, before any Operation's Git_Commit_Records are replayed.
    pub fn empty() -> Self {
        Self {
            by_git: HashMap::new(),
            by_rev: HashMap::new(),
            records: HashMap::new(),
            sync_point: None,
        }
    }

    /// Adds one Git_Commit_Record object to the replayed mapping.
    pub fn add_commit(&mut self, commit_id: &ObjectId, commit: &GitCommitRecord) {
        self.by_git
            .insert(commit.id.clone(), commit.revision.clone());
        self.by_rev
            .insert(commit.revision.clone(), commit.id.clone());
        self.records.insert(commit.id.clone(), commit_id.clone());
    }

    /// The Revision recorded for a Git commit, including older exports.
    pub fn revision_for_git(&self, git: &GitId) -> Option<&ObjectId> {
        self.by_git.get(git)
    }

    /// Every recorded Git commit and its Revision, including older exports.
    pub fn commits(&self) -> impl Iterator<Item = (&GitId, &ObjectId)> {
        self.by_git.iter()
    }

    /// The most recently recorded Git commit for a Revision.
    pub fn git_for_revision(&self, revision: &ObjectId) -> Option<&GitId> {
        self.by_rev.get(revision)
    }

    /// The Object_ID of the most recent Git_Commit_Record for a Git commit.
    pub fn commit_record(&self, git: &GitId) -> Option<&ObjectId> {
        self.records.get(git)
    }

    /// The Git_Sync_Record of the most recent git import or export.
    pub fn sync_point(&self) -> Option<&GitSyncRecord> {
        self.sync_point.as_ref()
    }

    /// Remote-tracking refs from the most recent sync point that resolve to a
    /// known Revision, keyed by `<remote>/<branch>` (without `refs/remotes/`).
    pub fn remote_branches(&self) -> BTreeMap<Vec<u8>, ObjectId> {
        let Some(sync) = &self.sync_point else {
            return BTreeMap::new();
        };
        let mut out = BTreeMap::new();
        for (name, git_id) in sync.refs() {
            if let Some(short) = super::drift::remote_branch_for_ref(name)
                && let Some(revision) = self.revision_for_git(git_id)
            {
                out.insert(short, revision.clone());
            }
        }
        out
    }
}

/// Loads the mapping from recorded Git sync operations, using the incremental
/// on-disk cache under `.ord/git/mapping-cache` when valid and updating it
/// atomically when `repo` holds [`LockMode::Write`].
pub fn load(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_inner(
        repo,
        repo.store(),
        idx,
        repo.lock_mode() == LockMode::Write,
        None,
    )
}

/// Loads the mapping without ever writing or creating cache files under
/// `.ord/git/`. Reads a valid on-disk cache if one is already present.
pub fn load_read_only(repo: &Repo, idx: &OpIndex) -> Result<Mapping, CliError> {
    load_read_only_with_store(repo, repo.store(), idx)
}

/// Like [`load_read_only`], reusing a pre-read `.ord/git/config`
/// [`ObjectFormat`] when the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub(crate) fn load_read_only_with_format(
    repo: &Repo,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Mapping, CliError> {
    load_read_only_with_store_and_format(repo, repo.store(), idx, config_format)
}

/// Store-generic variant of [`load_read_only`] that reads a valid on-disk
/// `.ord/git/mapping-cache` in O(1) and reads any uncached tail or full replay
/// objects from `store` without ever writing under `.ord/git/`.
pub fn load_read_only_with_store<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
) -> Result<Mapping, CliError> {
    load_inner(repo, store, idx, false, None)
}

/// Like [`load_read_only_with_store`], reusing a pre-read `.ord/git/config`
/// [`ObjectFormat`] when the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub fn load_read_only_with_store_and_format<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Mapping, CliError> {
    load_inner(repo, store, idx, false, Some(config_format))
}

/// Like [`load`], reusing a pre-read `.ord/git/config` [`ObjectFormat`] when
/// the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub fn load_with_format(
    repo: &Repo,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Mapping, CliError> {
    load_inner(
        repo,
        repo.store(),
        idx,
        repo.lock_mode() == LockMode::Write,
        Some(config_format),
    )
}

/// Reads only the checksummed sync-point header prefix from
/// `.ord/git/mapping-cache` without reading, hashing, or decoding the commit
/// maps.
///
/// Strictly read-only: never writes or creates files under `.ord/git/`.
/// Returns `Ok(Some(sync_point))` when the cache header is valid, matches
/// `repo.config().repository`, `config_format`, and is exactly up to date with
/// `idx.git_sync_entries()`. Returns `Ok(None)` when there are no sync entries
/// or when the cache is missing, outdated, uses an older format version, or
/// fails header validation (in which case callers should fall back to full
/// mapping loading).
#[doc(hidden)]
pub fn load_cached_sync_point(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<Option<GitSyncRecord>, CliError> {
    load_cached_sync_point_inner(repo, idx, None)
}

/// Like [`load_cached_sync_point`], reusing a pre-read `.ord/git/config`
/// [`ObjectFormat`] when the caller already loaded [`BridgeConfig`](colocate::BridgeConfig).
pub(crate) fn load_cached_sync_point_with_format(
    repo: &Repo,
    idx: &OpIndex,
    config_format: Option<ObjectFormat>,
) -> Result<Option<GitSyncRecord>, CliError> {
    load_cached_sync_point_inner(repo, idx, Some(config_format))
}

fn load_cached_sync_point_inner(
    repo: &Repo,
    idx: &OpIndex,
    known_config_format: Option<Option<ObjectFormat>>,
) -> Result<Option<GitSyncRecord>, CliError> {
    let entries = idx.git_sync_entries();
    let Some((_, last_sync_id)) = entries.last() else {
        return Ok(None);
    };
    let config_format = match known_config_format {
        Some(fmt) => fmt,
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };
    let Some(cached) = read_cache_header(repo) else {
        return Ok(None);
    };
    let format_matches_config = config_format.is_none_or(|fmt| cached.sync_point.format == fmt);
    if !format_matches_config {
        return Ok(None);
    }
    if usize::try_from(cached.sync_count).ok() == Some(entries.len())
        && &cached.last_sync_id == last_sync_id
    {
        Ok(Some(cached.sync_point))
    } else {
        Ok(None)
    }
}

/// Loads and validates the first `count` Git sync operations from `idx`.
pub fn load_prefix(repo: &Repo, idx: &OpIndex, count: usize) -> Result<Mapping, CliError> {
    let entries = idx.git_sync_entries();
    let prefix = entries.get(..count.min(entries.len())).unwrap_or(entries);
    let mut mapping = Mapping::empty();
    let mut expected_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    replay_entries(
        repo.store(),
        &mut mapping,
        &mut expected_format,
        prefix,
        0,
        |_, _, _| Ok(()),
        |_, _, _| Ok(()),
    )?;
    Ok(mapping)
}

/// Replays every `GitSyncRecord` and `GitCommitRecord` in `idx.git_sync_entries()` in
/// a single pass, populating [`Mapping`] while invoking `on_commit` for each
/// commit record and `on_sync` for each sync record (with the previous sync
/// record, if any). Strictly read-only: never writes to `.ord/git/`.
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub fn load_single_pass<FSync, FCommit>(
    repo: &Repo,
    idx: &OpIndex,
    on_sync: FSync,
    on_commit: FCommit,
) -> Result<Mapping, CliError>
where
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    load_single_pass_with_store(repo, repo.store(), idx, on_sync, on_commit)
}

/// Store-generic variant of [`load_single_pass`] that reads all `GitSyncRecord`,
/// `GitCommitRecord`, and `Change` objects from `store` in a single pass.
pub fn load_single_pass_with_store<S, FSync, FCommit>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    on_sync: FSync,
    on_commit: FCommit,
) -> Result<Mapping, CliError>
where
    S: ObjectStore,
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    let mut mapping = Mapping::empty();
    let mut expected_format = colocate::read_config(repo)?.map(|bridge| bridge.object_format);
    replay_entries(
        store,
        &mut mapping,
        &mut expected_format,
        idx.git_sync_entries(),
        0,
        on_sync,
        on_commit,
    )?;
    Ok(mapping)
}

fn load_inner<S: ObjectStore>(
    repo: &Repo,
    store: &S,
    idx: &OpIndex,
    allow_write: bool,
    known_config_format: Option<Option<ObjectFormat>>,
) -> Result<Mapping, CliError> {
    let entries = idx.git_sync_entries();
    let Some((_, last_sync_id)) = entries.last() else {
        return Ok(Mapping::empty());
    };
    let can_write = allow_write && repo.lock_mode() == LockMode::Write;
    let config_format = match known_config_format {
        Some(fmt) => fmt,
        None => colocate::read_config(repo)?.map(|bridge| bridge.object_format),
    };

    if let Some(cached) = read_cache(repo) {
        let format_matches_config = config_format.is_none_or(|fmt| {
            cached
                .mapping
                .sync_point()
                .is_some_and(|sync| sync.format == fmt)
        });
        if format_matches_config && let Ok(cached_count) = usize::try_from(cached.sync_count) {
            if cached_count == entries.len() && last_sync_id == &cached.last_sync_id {
                return Ok(cached.mapping);
            }
            if let Some(prev_idx) = cached_count.checked_sub(1)
                && let Some(tail) = entries.get(cached_count..)
                && !tail.is_empty()
                && entries.get(prev_idx).map(|(_, id)| id) == Some(&cached.last_sync_id)
            {
                let mut mapping = cached.mapping;
                let mut expected_format =
                    config_format.or_else(|| mapping.sync_point().map(|sync| sync.format));
                replay_entries(
                    store,
                    &mut mapping,
                    &mut expected_format,
                    tail,
                    cached_count,
                    |_, _, _| Ok(()),
                    |_, _, _| Ok(()),
                )?;
                if can_write {
                    write_cache(repo, entries.len() as u64, last_sync_id, &mapping)?;
                }
                return Ok(mapping);
            }
        }
    }

    let mut mapping = Mapping::empty();
    let mut expected_format = config_format;
    replay_entries(
        store,
        &mut mapping,
        &mut expected_format,
        entries,
        0,
        |_, _, _| Ok(()),
        |_, _, _| Ok(()),
    )?;
    if can_write {
        write_cache(repo, entries.len() as u64, last_sync_id, &mapping)?;
    }
    Ok(mapping)
}

#[allow(clippy::too_many_arguments)]
fn replay_entries<S, FSync, FCommit>(
    store: &S,
    mapping: &mut Mapping,
    expected_format: &mut Option<ObjectFormat>,
    entries: &[(u64, ObjectId)],
    start_index: usize,
    mut on_sync: FSync,
    mut on_commit: FCommit,
) -> Result<(), CliError>
where
    S: ObjectStore,
    FSync: FnMut(usize, Option<&GitSyncRecord>, &GitSyncRecord) -> Result<(), CliError>,
    FCommit: FnMut(&GitSyncRecord, &ObjectId, &GitCommitRecord) -> Result<(), CliError>,
{
    for (offset, (op_type, sync_id)) in entries.iter().enumerate() {
        let sync = GitSyncRecord::decode(&store.get(sync_id)?).map_err(KernelError::from)?;
        validate::check_object_format(
            expected_format,
            sync.format,
            format!("git sync record {}", sync_id.render()),
        )
        .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        let mut sync_git_ids = HashSet::new();
        let mut decoded_commits = Vec::with_capacity(sync.commits.len());
        for commit_id in &sync.commits {
            let bytes = store.get(commit_id)?;
            let commit = GitCommitRecord::decode(&bytes).map_err(KernelError::from)?;
            sync_git_ids.insert(commit.id.clone());
            decoded_commits.push(commit);
        }
        validate::validate_sync_revisions(*op_type, &sync, &decoded_commits)
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
        let expected_origin = validate::expected_origin(*op_type);
        for (commit_id, commit) in sync.commits.iter().zip(&decoded_commits) {
            let change =
                Change::decode(&store.get(&commit.revision)?).map_err(KernelError::from)?;
            validate::validate_commit_record(
                commit_id,
                commit,
                expected_format,
                expected_origin,
                &change,
                mapping,
                None,
                Some(&sync_git_ids),
            )
            .map_err(|violation| CliError::GitData(violation.git_data_message()))?;
            mapping.add_commit(commit_id, commit);
            on_commit(&sync, commit_id, commit)?;
        }
        on_sync(
            start_index.saturating_add(offset),
            mapping.sync_point(),
            &sync,
        )?;
        mapping.sync_point = Some(sync);
    }
    Ok(())
}

struct CachedSyncPointHeader {
    sync_count: u64,
    last_sync_id: ObjectId,
    sync_point: GitSyncRecord,
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct CachedMappingFile {
    #[doc(hidden)]
    pub sync_count: u64,
    last_sync_id: ObjectId,
    mapping: Mapping,
}

#[doc(hidden)]
pub fn cache_path(repo: &Repo) -> PathBuf {
    repo.dir().join("git").join("mapping-cache")
}

fn read_cache_header(repo: &Repo) -> Option<CachedSyncPointHeader> {
    let path = cache_path(repo);
    let mut file = open_read_only(&path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len > MAX_MAPPING_CACHE_BYTES {
        return None;
    }

    // Fixed preamble: magic (8) + repository (16) + sync_count (8) + last_sync_id alg tag (1).
    const PREAMBLE_LEN: usize = 8 + 16 + 8 + 1;
    let mut preamble = [0u8; PREAMBLE_LEN];
    file.read_exact(&mut preamble).ok()?;
    let mut pre_cursor = preamble.as_slice();
    if take_bytes(&mut pre_cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    if take_bytes(&mut pre_cursor, 16)? != repo.config().repository {
        return None;
    }
    let sync_count = take_u64(&mut pre_cursor)?;
    if sync_count == 0 {
        return None;
    }
    let alg = match *take_bytes(&mut pre_cursor, 1)?.first()? {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };

    // Next: last_sync_id digest (48 or 64) + sync_len (4).
    let alg_len = alg.len();
    let mid_len = alg_len.checked_add(4)?;
    let mut mid_buf = [0u8; 64 + 4];
    let mid_slice = mid_buf.get_mut(..mid_len)?;
    file.read_exact(mid_slice).ok()?;
    let mut mid_cursor: &[u8] = mid_slice;
    let last_sync_id = ObjectId::from_digest(alg, take_bytes(&mut mid_cursor, alg_len)?).ok()?;
    let sync_len = usize::try_from(take_u32(&mut mid_cursor)?).ok()?;

    let prefix_len = PREAMBLE_LEN.checked_add(mid_len)?;
    let header_payload_len = prefix_len.checked_add(sync_len)?;
    let digest_len = repo.config().hash.len();
    let total_header_len = header_payload_len.checked_add(digest_len)?;
    let max_allowed = file_len.min(MAX_MAPPING_CACHE_BYTES);
    if u64::try_from(total_header_len).ok()? > max_allowed {
        return None;
    }

    let mut header_buf = Vec::new();
    header_buf.try_reserve_exact(total_header_len).ok()?;
    header_buf.extend_from_slice(&preamble);
    header_buf.extend_from_slice(mid_buf.get(..mid_len)?);
    header_buf.resize(total_header_len, 0);
    file.read_exact(header_buf.get_mut(prefix_len..)?).ok()?;

    #[cfg(debug_assertions)]
    {
        HEADER_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
        LAST_HEADER_READ_BYTES.with(|c| c.set(total_header_len));
    }

    let (header_payload, expected_header_digest) =
        header_buf.split_at_checked(header_payload_len)?;
    if repo.config().hash.digest(header_payload).as_slice() != expected_header_digest {
        return None;
    }
    let sync_point = GitSyncRecord::decode(header_payload.get(prefix_len..)?).ok()?;
    Some(CachedSyncPointHeader {
        sync_count,
        last_sync_id,
        sync_point,
    })
}

#[doc(hidden)]
pub fn read_cache(repo: &Repo) -> Option<CachedMappingFile> {
    let path = cache_path(repo);
    let BoundedFile::Bytes(bytes) = read_bounded(&path, MAX_MAPPING_CACHE_BYTES).ok()? else {
        return None;
    };
    #[cfg(debug_assertions)]
    FULL_CACHE_READS.with(|c| c.set(c.get().saturating_add(1)));
    parse_cache(repo, &bytes)
}

#[doc(hidden)]
pub fn write_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    let encoded = encode_cache(repo, sync_count, last_sync_id, mapping)?;
    if (encoded.len() as u64) > MAX_MAPPING_CACHE_BYTES {
        return Ok(());
    }
    // The cache is purely derived and digest-verified, so it does not pay for
    // file and directory fsyncs. The rename is still atomic to concurrent
    // readers; after a power loss a missing or malformed file rebuilds from
    // the operation log.
    atomic_write_with_retry(&cache_path(repo), &encoded, WriteDurability::NONE)
}

#[doc(hidden)]
pub fn encode_cache(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<Vec<u8>, CliError> {
    let Some(sync_point) = &mapping.sync_point else {
        return Err(CliError::GitData("mapping cache requires a sync point"));
    };
    let sync_bytes = sync_point.encode()?;
    let sync_len = u32::try_from(sync_bytes.len())
        .map_err(|_| CliError::GitData("mapping cache sync point overflow"))?;

    let mut out = Vec::new();
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.extend_from_slice(&sync_count.to_le_bytes());
    encode_object_id(&mut out, last_sync_id);
    out.extend_from_slice(&sync_len.to_le_bytes());
    out.extend_from_slice(&sync_bytes);

    let header_payload_len = out.len();
    let header_digest = repo.config().hash.digest(&out);
    out.extend_from_slice(&header_digest);

    let commit_count = u32::try_from(mapping.by_git.len())
        .map_err(|_| CliError::GitData("mapping cache commit count overflow"))?;
    out.extend_from_slice(&commit_count.to_le_bytes());
    for (git_id, rev_id) in &mapping.by_git {
        let record_id = mapping
            .records
            .get(git_id)
            .ok_or(CliError::GitData("mapping cache missing commit record"))?;
        encode_git_id(&mut out, git_id);
        encode_object_id(&mut out, rev_id);
        encode_object_id(&mut out, record_id);
    }

    let rev_count = u32::try_from(mapping.by_rev.len())
        .map_err(|_| CliError::GitData("mapping cache revision count overflow"))?;
    out.extend_from_slice(&rev_count.to_le_bytes());
    for (rev_id, git_id) in &mapping.by_rev {
        encode_object_id(&mut out, rev_id);
        encode_git_id(&mut out, git_id);
    }

    // Bind the body to the header by hashing `header_digest || body_payload`.
    let body_hash_input = out.get(header_payload_len..).ok_or(CliError::GitData(
        "mapping cache header slice out of bounds",
    ))?;
    let body_digest = repo.config().hash.digest(body_hash_input);
    out.extend_from_slice(&body_digest);
    Ok(out)
}

fn parse_cache(repo: &Repo, bytes: &[u8]) -> Option<CachedMappingFile> {
    let digest_len = repo.config().hash.len();
    let min_len = CACHE_MAGIC
        .len()
        .checked_add(16)?
        .checked_add(digest_len)?
        .checked_add(digest_len)?;
    if bytes.len() < min_len {
        return None;
    }

    let mut cursor = bytes;
    if take_bytes(&mut cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    if take_bytes(&mut cursor, 16)? != repo.config().repository {
        return None;
    }
    let sync_count = take_u64(&mut cursor)?;
    if sync_count == 0 {
        return None;
    }
    let last_sync_id = decode_object_id(&mut cursor)?;
    let sync_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let sync_bytes = take_bytes(&mut cursor, sync_len)?;

    let header_payload_len = bytes.len().checked_sub(cursor.len())?;
    let expected_header_digest = take_bytes(&mut cursor, digest_len)?;
    let header_payload = bytes.get(..header_payload_len)?;
    if repo.config().hash.digest(header_payload).as_slice() != expected_header_digest {
        return None;
    }

    let body_start = header_payload_len.checked_add(digest_len)?;
    let body_digest_start = bytes.len().checked_sub(digest_len)?;
    if body_digest_start < body_start {
        return None;
    }
    let expected_body_digest = bytes.get(body_digest_start..)?;
    let body_hash_input = bytes.get(header_payload_len..body_digest_start)?;
    if repo.config().hash.digest(body_hash_input).as_slice() != expected_body_digest {
        return None;
    }

    let mut body_cursor = bytes.get(body_start..body_digest_start)?;
    let commit_count = usize::try_from(take_u32(&mut body_cursor)?).ok()?;
    let mut by_git = HashMap::with_capacity(commit_count.min(4096));
    let mut records = HashMap::with_capacity(commit_count.min(4096));
    for _ in 0..commit_count {
        let git_id = decode_git_id(&mut body_cursor)?;
        let rev_id = decode_object_id(&mut body_cursor)?;
        let record_id = decode_object_id(&mut body_cursor)?;
        if by_git.insert(git_id.clone(), rev_id).is_some() {
            return None;
        }
        records.insert(git_id, record_id);
    }

    let rev_count = usize::try_from(take_u32(&mut body_cursor)?).ok()?;
    let mut by_rev = HashMap::with_capacity(rev_count.min(4096));
    for _ in 0..rev_count {
        let rev_id = decode_object_id(&mut body_cursor)?;
        let git_id = decode_git_id(&mut body_cursor)?;
        if by_rev.insert(rev_id, git_id).is_some() {
            return None;
        }
    }

    if !body_cursor.is_empty() {
        return None;
    }
    let sync_point = GitSyncRecord::decode(sync_bytes).ok()?;

    Some(CachedMappingFile {
        sync_count,
        last_sync_id,
        mapping: Mapping {
            by_git,
            by_rev,
            records,
            sync_point: Some(sync_point),
        },
    })
}

fn encode_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    let tag = match id.alg() {
        HashAlgorithm::Sha384 => 0u8,
        HashAlgorithm::Sha512 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.digest());
}

fn decode_object_id(cursor: &mut &[u8]) -> Option<ObjectId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let alg = match tag {
        0 => HashAlgorithm::Sha384,
        1 => HashAlgorithm::Sha512,
        _ => return None,
    };
    let digest = take_bytes(cursor, alg.len())?;
    ObjectId::from_digest(alg, digest).ok()
}

fn encode_git_id(out: &mut Vec<u8>, id: &GitId) {
    let tag = match id.format() {
        ObjectFormat::Sha1 => 0u8,
        ObjectFormat::Sha256 => 1u8,
    };
    out.push(tag);
    out.extend_from_slice(id.bytes());
}

fn decode_git_id(cursor: &mut &[u8]) -> Option<GitId> {
    let tag = *take_bytes(cursor, 1)?.first()?;
    let format = match tag {
        0 => ObjectFormat::Sha1,
        1 => ObjectFormat::Sha256,
        _ => return None,
    };
    let bytes = take_bytes(cursor, format.digest_len())?;
    GitId::new(format, bytes).ok()
}

fn take_bytes<'a>(cursor: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if cursor.len() < len {
        return None;
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Some(head)
}

fn take_u32(cursor: &mut &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = take_bytes(cursor, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn take_u64(cursor: &mut &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = take_bytes(cursor, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[doc(hidden)]
pub fn write_cache_for_test(
    repo: &Repo,
    sync_count: u64,
    last_sync_id: &ObjectId,
    mapping: &Mapping,
) -> Result<(), CliError> {
    write_cache(repo, sync_count, last_sync_id, mapping)
}
