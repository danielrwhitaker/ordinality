//! Derived, CRC32C-checked binary cache for [`OpIndex`](crate::ops::OpIndex)
//! (`.ord/oplog-index.cache`).
//!
//! Strictly derived and non-authoritative: any missing, stale, truncated, or
//! corrupt cache file is ignored and rebuilt cleanly by a full streaming scan
//! of `.ord/oplog`.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::log::crc32c_bytes;
use pqvcs_kernel::log::frames::Frame;
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use crate::ops::{IndexData, IndexedOp};
use crate::repo::Repo;
use crate::temp_name::{create_prefixed_temp_file, OPLOG_INDEX_CACHE_TEMP_PREFIX};

/// Magic header and draft format version for `.ord/oplog-index.cache`.
/// Purely derived cache with no format stability guarantee.
const CACHE_MAGIC: &[u8; 8] = b"ORDIDX\x00\x01";

/// Maximum cache file size read or written (64 MiB).
const MAX_INDEX_CACHE_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(debug_assertions)]
std::thread_local! {
    static CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CACHE_MISSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets thread-local oplog index cache hit/miss counters for tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn reset_cache_counts() {
    CACHE_HITS.with(|c| c.set(0));
    CACHE_MISSES.with(|c| c.set(0));
}

/// Returns the number of `.ord/oplog-index.cache` hits on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn cache_hit_count() -> usize {
    CACHE_HITS.with(std::cell::Cell::get)
}

/// Returns the number of `.ord/oplog-index.cache` misses on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn cache_miss_count() -> usize {
    CACHE_MISSES.with(std::cell::Cell::get)
}

pub(crate) fn note_cache_hit() {
    #[cfg(debug_assertions)]
    CACHE_HITS.with(|c| c.set(c.get().saturating_add(1)));
}

pub(crate) fn note_cache_miss() {
    #[cfg(debug_assertions)]
    CACHE_MISSES.with(|c| c.set(c.get().saturating_add(1)));
}

/// Path to the derived oplog index cache file (`.ord/oplog-index.cache`).
pub fn cache_path(repo: &Repo) -> PathBuf {
    repo.dir().join("oplog-index.cache")
}

/// Removes `.ord/oplog-index.cache` if present (best effort, e.g. after
/// `ord gc` compacts `.ord/oplog`).
pub fn invalidate_cache(repo: &Repo) {
    let _ = fs::remove_file(cache_path(repo));
}

/// Decoded contents of a valid `.ord/oplog-index.cache` file.
#[derive(Debug)]
pub(crate) struct CachedOpIndex {
    pub(crate) cached_end: u64,
    pub(crate) frames: Vec<Frame>,
    pub(crate) first_op_digest: Vec<u8>,
    pub(crate) last_op_digest: Vec<u8>,
    pub(crate) index: IndexData,
}

/// Reads and CRC32C-verifies `.ord/oplog-index.cache`, returning `None` on any
/// I/O, magic, repository, algorithm, truncation, or checksum mismatch.
pub(crate) fn read_cache(repo: &Repo) -> Option<CachedOpIndex> {
    let path = cache_path(repo);
    let BoundedFile::Bytes(bytes) = read_bounded(&path, MAX_INDEX_CACHE_BYTES).ok()? else {
        return None;
    };
    parse_cache(repo, &bytes)
}

/// Atomically writes `.ord/oplog-index.cache` without fsyncing (purely derived
/// cache, mirroring `.ord/git/mapping-cache`). Errors are ignored by callers
/// so cache I/O can never fail a repository operation.
pub(crate) fn write_cache(repo: &Repo, frames: &[Frame], cached_end: u64, index: &IndexData) {
    if frames.is_empty() || frames.len() != index.ops.len() || cached_end == 0 {
        return;
    }
    let Some(encoded) = encode_cache(repo, frames, cached_end, index) else {
        return;
    };
    if (encoded.len() as u64) > MAX_INDEX_CACHE_BYTES {
        return;
    }
    let path = cache_path(repo);
    let Ok((tmp, mut file)) = create_prefixed_temp_file(repo.dir(), OPLOG_INDEX_CACHE_TEMP_PREFIX)
    else {
        return;
    };
    let write_ok = file.write_all(&encoded).and_then(|()| {
        drop(file);
        pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, &path)
    });
    if write_ok.is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn alg_tag(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 0,
        HashAlgorithm::Sha512 => 1,
    }
}

fn alg_from_tag(tag: u8) -> Option<HashAlgorithm> {
    match tag {
        0 => Some(HashAlgorithm::Sha384),
        1 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn encode_cache(
    repo: &Repo,
    frames: &[Frame],
    cached_end: u64,
    index: &IndexData,
) -> Option<Vec<u8>> {
    let first_op = index.ops.first()?;
    let last_op = index.ops.last()?;
    let alg = repo.config().hash;
    let frame_count = u32::try_from(frames.len()).ok()?;

    let mut out = Vec::with_capacity(frames.len().saturating_mul(256).saturating_add(128));
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&repo.config().repository);
    out.push(alg_tag(alg));
    out.extend_from_slice(&cached_end.to_le_bytes());
    out.extend_from_slice(&frame_count.to_le_bytes());
    encode_bytes(&mut out, first_op.op_id.digest())?;
    encode_bytes(&mut out, last_op.op_id.digest())?;

    for frame in frames {
        out.extend_from_slice(&frame.offset.to_le_bytes());
        out.extend_from_slice(&frame.len.to_le_bytes());
    }

    // IndexedOp list
    for op in &index.ops {
        let pos = u32::try_from(op.position).ok()?;
        out.extend_from_slice(&pos.to_le_bytes());
        encode_object_id(&mut out, &op.op_id);
        out.extend_from_slice(op.signer.as_bytes());
        out.extend_from_slice(&op.op_type.to_le_bytes());
        encode_opt_bytes(&mut out, op.run.as_deref())?;
        encode_opt_object_id(&mut out, op.input_view.as_ref());
        encode_opt_object_id(&mut out, op.second_input.as_ref());
        encode_object_id(&mut out, &op.output_view);
        let created_len = u32::try_from(op.created.len()).ok()?;
        out.extend_from_slice(&created_len.to_le_bytes());
        for rev in &op.created {
            encode_object_id(&mut out, rev);
        }
        out.extend_from_slice(&op.client_time.to_le_bytes());
        out.push(u8::from(op.undone));
    }

    // Per-signer heads
    let heads_len = u32::try_from(index.heads.len()).ok()?;
    out.extend_from_slice(&heads_len.to_le_bytes());
    for (signer, head) in &index.heads {
        out.extend_from_slice(signer.as_bytes());
        encode_bytes(&mut out, head)?;
    }

    // Git sync entries
    let syncs_len = u32::try_from(index.git_sync_entries.len()).ok()?;
    out.extend_from_slice(&syncs_len.to_le_bytes());
    for (op_t, sync_id) in &index.git_sync_entries {
        out.extend_from_slice(&op_t.to_le_bytes());
        encode_object_id(&mut out, sync_id);
    }

    // Undo marks (marked_by & marks_set_by)
    let marks_len = u32::try_from(index.marks_set_by.len()).ok()?;
    out.extend_from_slice(&marks_len.to_le_bytes());
    for (&undo_pos, targets) in &index.marks_set_by {
        let undo_u32 = u32::try_from(undo_pos).ok()?;
        out.extend_from_slice(&undo_u32.to_le_bytes());
        let t_len = u32::try_from(targets.len()).ok()?;
        out.extend_from_slice(&t_len.to_le_bytes());
        for &p in targets {
            let p_u32 = u32::try_from(p).ok()?;
            out.extend_from_slice(&p_u32.to_le_bytes());
        }
    }

    let crc = crc32c_bytes(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Some(out)
}

fn parse_cache(repo: &Repo, bytes: &[u8]) -> Option<CachedOpIndex> {
    let (body, crc_bytes) = bytes.split_last_chunk::<4>()?;
    if crc32c_bytes(body) != u32::from_le_bytes(*crc_bytes) {
        return None;
    }
    let mut cursor = body;
    if take_bytes(&mut cursor, CACHE_MAGIC.len())? != CACHE_MAGIC {
        return None;
    }
    if take_bytes(&mut cursor, 16)? != repo.config().repository {
        return None;
    }
    let alg = alg_from_tag(*take_bytes(&mut cursor, 1)?.first()?)?;
    if alg != repo.config().hash {
        return None;
    }
    let cached_end = take_u64(&mut cursor)?;
    let frame_count = usize::try_from(take_u32(&mut cursor)?).ok()?;
    if frame_count == 0 || cached_end == 0 {
        return None;
    }
    let first_op_digest = take_len_bytes(&mut cursor)?.to_vec();
    let last_op_digest = take_len_bytes(&mut cursor)?.to_vec();

    let mut frames = Vec::with_capacity(frame_count.min(4096));
    for _ in 0..frame_count {
        let offset = take_u64(&mut cursor)?;
        let len = take_u32(&mut cursor)?;
        frames.push(Frame { offset, len });
    }

    let mut ops = Vec::with_capacity(frame_count.min(4096));
    let mut positions = HashMap::with_capacity(frame_count.min(4096));
    let mut revision_creator = HashMap::new();
    let mut revisions = Vec::new();
    for expected_pos in 0..frame_count {
        let position = usize::try_from(take_u32(&mut cursor)?).ok()?;
        if position != expected_pos {
            return None;
        }
        let op_id = decode_object_id(&mut cursor)?;
        let signer = KeyId::from_slice(take_bytes(&mut cursor, 48)?)?;
        let op_type = take_u64(&mut cursor)?;
        let run = decode_opt_bytes(&mut cursor)?;
        let input_view = decode_opt_object_id(&mut cursor)?;
        let second_input = decode_opt_object_id(&mut cursor)?;
        let output_view = decode_object_id(&mut cursor)?;
        let created_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let mut created = Vec::with_capacity(created_len.min(1024));
        for _ in 0..created_len {
            let rev = decode_object_id(&mut cursor)?;
            if !revision_creator.contains_key(&rev) {
                revision_creator.insert(rev.clone(), position);
                revisions.push(rev.clone());
            }
            created.push(rev);
        }
        let client_time = take_u64(&mut cursor)?;
        let undone_byte = *take_bytes(&mut cursor, 1)?.first()?;
        let undone = match undone_byte {
            0 => false,
            1 => true,
            _ => return None,
        };
        positions.insert(op_id.clone(), position);
        ops.push(IndexedOp {
            position,
            op_id,
            signer,
            op_type,
            run,
            input_view,
            second_input,
            output_view,
            created,
            client_time,
            undone,
        });
    }

    let heads_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut heads = HashMap::with_capacity(heads_len.min(1024));
    for _ in 0..heads_len {
        let signer = KeyId::from_slice(take_bytes(&mut cursor, 48)?)?;
        let head = take_len_bytes(&mut cursor)?.to_vec();
        heads.insert(signer, head);
    }

    let syncs_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut git_sync_entries = Vec::with_capacity(syncs_len.min(4096));
    let mut git_syncs = Vec::with_capacity(syncs_len.min(4096));
    for _ in 0..syncs_len {
        let op_t = take_u64(&mut cursor)?;
        let sync_id = decode_object_id(&mut cursor)?;
        git_syncs.push(sync_id.clone());
        git_sync_entries.push((op_t, sync_id));
    }

    let marks_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
    let mut marked_by: Vec<Vec<usize>> = (0..frame_count).map(|_| Vec::new()).collect();
    let mut marks_set_by = HashMap::with_capacity(marks_len.min(1024));
    for _ in 0..marks_len {
        let undo_pos = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let t_len = usize::try_from(take_u32(&mut cursor)?).ok()?;
        let mut targets = Vec::with_capacity(t_len.min(1024));
        for _ in 0..t_len {
            let p = usize::try_from(take_u32(&mut cursor)?).ok()?;
            let slot = marked_by.get_mut(p)?;
            slot.push(undo_pos);
            targets.push(p);
        }
        marks_set_by.insert(undo_pos, targets);
    }

    if !cursor.is_empty() {
        return None;
    }

    Some(CachedOpIndex {
        cached_end,
        frames,
        first_op_digest,
        last_op_digest,
        index: IndexData {
            ops,
            heads,
            revision_creator,
            revisions,
            git_syncs,
            git_sync_entries,
            positions,
            marked_by,
            marks_set_by,
        },
    })
}

fn encode_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    let len = u32::try_from(bytes.len()).ok()?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Some(())
}

fn encode_opt_bytes(out: &mut Vec<u8>, opt: Option<&[u8]>) -> Option<()> {
    match opt {
        Some(bytes) => {
            out.push(1);
            encode_bytes(out, bytes)
        }
        None => {
            out.push(0);
            Some(())
        }
    }
}

fn encode_object_id(out: &mut Vec<u8>, id: &ObjectId) {
    out.push(alg_tag(id.alg()));
    out.extend_from_slice(id.digest());
}

fn encode_opt_object_id(out: &mut Vec<u8>, opt: Option<&ObjectId>) {
    match opt {
        Some(id) => {
            out.push(1);
            encode_object_id(out, id);
        }
        None => out.push(0),
    }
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

fn take_len_bytes<'a>(cursor: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(take_u32(cursor)?).ok()?;
    take_bytes(cursor, len)
}

fn decode_opt_bytes(cursor: &mut &[u8]) -> Option<Option<Vec<u8>>> {
    match *take_bytes(cursor, 1)?.first()? {
        0 => Some(None),
        1 => Some(Some(take_len_bytes(cursor)?.to_vec())),
        _ => None,
    }
}

fn decode_object_id(cursor: &mut &[u8]) -> Option<ObjectId> {
    let alg = alg_from_tag(*take_bytes(cursor, 1)?.first()?)?;
    let digest = take_bytes(cursor, alg.len())?;
    ObjectId::from_digest(alg, digest).ok()
}

fn decode_opt_object_id(cursor: &mut &[u8]) -> Option<Option<ObjectId>> {
    match *take_bytes(cursor, 1)?.first()? {
        0 => Some(None),
        1 => Some(Some(decode_object_id(cursor)?)),
        _ => None,
    }
}
