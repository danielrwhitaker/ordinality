//! Draft compressed packfile and sorted index format (`.pack` / `.idx`).
//!
//! Files live under `<root>/objects/packs/` as pairs:
//! - `pack-<32-hex>.pack` — header (`ORDPACK\x01` or `ORDPACK\x02`), sequential
//!   compressed or intra-pack offset-delta object entries, CRC32C trailer.
//! - `pack-<32-hex>.idx`  — header (`ORDPIDX\x01`), lexicographically sorted
//!   object index, CRC32C trailer.
//!
//! This format is a draft in the early developer preview and is not frozen.
//!
//! Publication is two-phase and atomic:
//! 1. Write `.pack` to a temp file, `sync_data`, rename to `pack-<id>.pack`, `sync_dir`.
//! 2. Write `.idx` to a temp file, `sync_data`, rename to `pack-<id>.idx`, `sync_dir`.
//!
//! Readers discover published packs solely through `*.idx` files. A crash before
//! step 2 completes leaves an orphaned `.pack` (or `.tmp-*`) ignored by readers
//! while all loose objects and previous packs remain intact.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;

mod base_cache;
mod delta;
mod writer;

pub(super) use base_cache::{DeltaBaseCache, DEFAULT_DELTA_CACHE_BYTES};
pub use writer::write_pack_stream;
#[cfg(debug_assertions)]
pub use writer::{write_pack, write_v1_pack};

use super::fs::MAX_OBJECT_LEN;
use super::verified;
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::regular_file;

const PACK_MAGIC_V1: &[u8; 8] = b"ORDPACK\x01";
const PACK_MAGIC: &[u8; 8] = b"ORDPACK\x02";
const IDX_MAGIC: &[u8; 8] = b"ORDPIDX\x01";

#[doc(hidden)]
pub const HEADER_LEN: usize = 16;
#[doc(hidden)]
pub const TRAILER_LEN: usize = 4;
#[doc(hidden)]
pub const ENTRY_HEADER_LEN: usize = 9; // comp (1) + uncompressed_len (4) + stored_len (4)
#[doc(hidden)]
pub const ENTRY_CRC_LEN: usize = 4;
const IDX_RECORD_META_LEN: usize = 16; // offset (8) + stored_len (4) + uncompressed_len (4)
const OFS_DELTA_HEADER_LEN: usize = 8; // base_rel_offset (8)
const OFS_DELTA_LZ4_HEADER_LEN: usize = 12; // base_rel_offset (8) + raw_delta_len (4)

#[doc(hidden)]
pub const COMP_RAW: u8 = 0;
#[doc(hidden)]
pub const COMP_LZ4: u8 = 1;
#[doc(hidden)]
pub const COMP_OFS_DELTA_RAW: u8 = 2;
#[doc(hidden)]
pub const COMP_OFS_DELTA_LZ4: u8 = 3;

/// Maximum number of delta hops allowed when encoding or reconstructing an entry.
#[doc(hidden)]
pub const MAX_DELTA_CHAIN_DEPTH: usize = 32;

/// Maximum index file size accepted on read (256 MiB).
const MAX_IDX_LEN: u64 = 256 << 20;

/// Buffer capacity for sequential `.pack` writes (64 KiB).
const PACK_WRITE_BUF_CAPACITY: usize = 65_536;

/// Monotonic identifier assigned to each opened [`VerifiedPackFile`].
static NEXT_PACK_ID: AtomicU64 = AtomicU64::new(1);

/// Summary returned after publishing a new packfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackSummary {
    /// Path of the published `.pack` file.
    pub pack_path: PathBuf,
    /// Path of the published `.idx` file.
    pub idx_path: PathBuf,
    /// Number of objects written into the packfile.
    pub object_count: u64,
    /// Total uncompressed bytes of all packed objects.
    pub uncompressed_bytes: u64,
    /// Final `.pack` file size in bytes.
    pub pack_bytes: u64,
    /// Final `.idx` file size in bytes.
    pub idx_bytes: u64,
}

/// Metadata about a published `.pack` / `.idx` pair on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackFileInfo {
    /// Path to the `.pack` file.
    pub pack_path: PathBuf,
    /// Path to the `.idx` file.
    pub idx_path: PathBuf,
    /// Packfile format version (`1` for `ORDPACK\x01`, `2` for `ORDPACK\x02`).
    pub format_version: u8,
    /// Hash algorithm recorded in the pack header.
    pub alg: HashAlgorithm,
    /// Number of objects recorded in the `.idx` header.
    pub object_count: u64,
    /// Size of the `.pack` file in bytes.
    pub pack_bytes: u64,
    /// Size of the `.idx` file in bytes.
    pub idx_bytes: u64,
}

impl PackFileInfo {
    /// Combined on-disk size of the `.pack` and `.idx` files.
    pub fn total_bytes(&self) -> u64 {
        self.pack_bytes.saturating_add(self.idx_bytes)
    }
}

#[derive(Debug, Clone)]
struct IndexEntry {
    digest: Vec<u8>,
    offset: u64,
    stored_len: u32,
    uncompressed_len: u32,
}

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct LookupHit {
    offset: u64,
    stored_len: u32,
    uncompressed_len: u32,
}

/// A verified `.idx` table retained in memory for repeated binary search.
#[derive(Debug)]
#[doc(hidden)]
pub struct LoadedPackIndex {
    idx_path: PathBuf,
    pack_path: PathBuf,
    alg: HashAlgorithm,
    digest_len: usize,
    count: usize,
    record_len: usize,
    table: Vec<u8>,
}

impl LoadedPackIndex {
    pub(super) fn idx_path(&self) -> &Path {
        &self.idx_path
    }

    pub(super) fn pack_path(&self) -> &Path {
        &self.pack_path
    }

    pub(super) fn lookup(&self, id: &ObjectId) -> io::Result<Option<LookupHit>> {
        if self.alg != id.alg() {
            return Ok(None);
        }

        let target = id.digest();
        let mut lo: usize = 0;
        let mut hi: usize = self.count;
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
            let rec_start = mid
                .checked_mul(self.record_len)
                .ok_or_else(|| invalid_data("index offset overflow"))?;
            let digest_end = rec_start
                .checked_add(self.digest_len)
                .ok_or_else(|| invalid_data("index digest offset overflow"))?;
            let rec_digest = self
                .table
                .get(rec_start..digest_end)
                .ok_or_else(|| invalid_data("index record out of bounds"))?;
            match rec_digest.cmp(target) {
                Ordering::Less => {
                    lo = mid.saturating_add(1);
                }
                Ordering::Greater => {
                    hi = mid;
                }
                Ordering::Equal => {
                    let meta_end = digest_end
                        .checked_add(IDX_RECORD_META_LEN)
                        .ok_or_else(|| invalid_data("index meta overflow"))?;
                    let meta = self
                        .table
                        .get(digest_end..meta_end)
                        .ok_or_else(|| invalid_data("index meta out of bounds"))?;
                    let offset = meta
                        .get(0..8)
                        .and_then(read_u64_be)
                        .ok_or_else(|| invalid_data("index offset decode"))?;
                    let stored_len = meta
                        .get(8..12)
                        .and_then(read_u32_be)
                        .ok_or_else(|| invalid_data("index stored_len decode"))?;
                    let uncompressed_len = meta
                        .get(12..16)
                        .and_then(read_u32_be)
                        .ok_or_else(|| invalid_data("index uncompressed_len decode"))?;
                    return Ok(Some(LookupHit {
                        offset,
                        stored_len,
                        uncompressed_len,
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Counts how many entries in this index are absent from `reachable`.
    pub(super) fn count_unreachable(&self, reachable: &HashSet<ObjectId>) -> io::Result<u64> {
        let mut unreachable: u64 = 0;
        for i in 0..self.count {
            let rec_start = i
                .checked_mul(self.record_len)
                .ok_or_else(|| invalid_data("index offset overflow"))?;
            let digest_end = rec_start
                .checked_add(self.digest_len)
                .ok_or_else(|| invalid_data("index digest offset overflow"))?;
            let rec_digest = self
                .table
                .get(rec_start..digest_end)
                .ok_or_else(|| invalid_data("index record out of bounds"))?;
            let id = ObjectId::from_digest(self.alg, rec_digest)
                .map_err(|_| invalid_data("index digest length mismatch"))?;
            if !reachable.contains(&id) {
                unreachable = unreachable.saturating_add(1);
            }
        }
        Ok(unreachable)
    }

    /// Returns the uncompressed length of `id` if present in this index.
    pub(super) fn lookup_uncompressed_len(&self, id: &ObjectId) -> io::Result<Option<u32>> {
        Ok(self.lookup(id)?.map(|hit| hit.uncompressed_len))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackVersion {
    V1,
    V2,
}

/// A `.pack` file handle whose header magic and algorithm were verified on open.
#[derive(Debug)]
#[doc(hidden)]
pub struct VerifiedPackFile {
    file: File,
    alg: HashAlgorithm,
    version: PackVersion,
    pack_id: u64,
}

impl VerifiedPackFile {
    pub(super) fn pack_id(&self) -> u64 {
        self.pack_id
    }
}

fn alg_to_byte(alg: HashAlgorithm) -> u8 {
    match alg {
        HashAlgorithm::Sha384 => 1,
        HashAlgorithm::Sha512 => 2,
    }
}

fn byte_to_alg(b: u8) -> Option<HashAlgorithm> {
    match b {
        1 => Some(HashAlgorithm::Sha384),
        2 => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn read_u32_be(bytes: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_u64_be(bytes: &[u8]) -> Option<u64> {
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(arr))
}

/// Lists all published `.idx` files under `packs_dir` in deterministic name order.
/// Returns an empty list if `packs_dir` does not exist.
pub(crate) fn list_index_files(packs_dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(packs_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut idxs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("idx") && entry.file_type()?.is_file()
        {
            idxs.push(path);
        }
    }
    idxs.sort();
    Ok(idxs)
}

/// Inspects headers and sizes of all published `.pack` / `.idx` pairs under `packs_dir`.
pub(super) fn list_pack_infos(packs_dir: &Path) -> io::Result<Vec<PackFileInfo>> {
    let idxs = list_index_files(packs_dir)?;
    let mut infos = Vec::with_capacity(idxs.len());
    for idx_path in idxs {
        let (idx_file, idx_meta) = regular_file::open_with_metadata(&idx_path, false)?;
        let mut idx_hdr = [0u8; HEADER_LEN];
        read_exact_at(&idx_file, &mut idx_hdr, 0)
            .map_err(|_| invalid_data("pack index header truncated"))?;
        if idx_hdr.get(..8) != Some(IDX_MAGIC.as_slice()) {
            return Err(invalid_data("invalid pack index magic"));
        }
        let alg = idx_hdr
            .get(8)
            .copied()
            .and_then(byte_to_alg)
            .ok_or_else(|| invalid_data("unknown pack algorithm"))?;
        let object_count = idx_hdr
            .get(12..16)
            .and_then(read_u32_be)
            .ok_or_else(|| invalid_data("truncated index count"))?;

        let pack_path = idx_path.with_extension("pack");
        let (pack_file, pack_meta) = regular_file::open_with_metadata(&pack_path, false)?;
        let mut pack_hdr = [0u8; HEADER_LEN];
        read_exact_at(&pack_file, &mut pack_hdr, 0)
            .map_err(|_| invalid_data("pack header truncated"))?;
        let format_version = match pack_hdr.get(..8) {
            Some(m) if m == PACK_MAGIC_V1.as_slice() => 1,
            Some(m) if m == PACK_MAGIC.as_slice() => 2,
            _ => return Err(invalid_data("invalid pack magic")),
        };
        let pack_alg = pack_hdr
            .get(8)
            .copied()
            .and_then(byte_to_alg)
            .ok_or_else(|| invalid_data("unknown pack algorithm"))?;
        if pack_alg != alg {
            return Err(invalid_data("pack and index algorithm mismatch"));
        }

        infos.push(PackFileInfo {
            pack_path,
            idx_path,
            format_version,
            alg,
            object_count: u64::from(object_count),
            pack_bytes: pack_meta.len(),
            idx_bytes: idx_meta.len(),
        });
    }
    Ok(infos)
}

/// Lists orphaned `.pack` files under `packs_dir` that have no sibling `.idx` file.
#[doc(hidden)]
pub fn list_orphaned_packs(packs_dir: &Path) -> io::Result<Vec<(PathBuf, u64)>> {
    let entries = match fs::read_dir(packs_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut orphans = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("pack") && entry.file_type()?.is_file()
        {
            let idx_path = path.with_extension("idx");
            if !idx_path.try_exists()? {
                let len = entry.metadata()?.len();
                orphans.push((path, len));
            }
        }
    }
    orphans.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(orphans)
}

/// Opens, validates, and CRC32C-verifies an `.idx` file, returning its in-memory
/// sorted digest table.
pub(super) fn load_index(idx_path: &Path) -> io::Result<LoadedPackIndex> {
    let (file, metadata) = regular_file::open_with_metadata(idx_path, false)?;
    let len = metadata.len();
    if len > MAX_IDX_LEN {
        return Err(invalid_data("pack index exceeds maximum size"));
    }
    let min_len = u64::try_from(HEADER_LEN.saturating_add(TRAILER_LEN))
        .map_err(|_| invalid_data("index size overflow"))?;
    if len < min_len {
        return Err(invalid_data("pack index truncated"));
    }
    let cap = usize::try_from(len).map_err(|_| invalid_data("pack index size overflow"))?;
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    file.take(MAX_IDX_LEN.saturating_add(1))
        .read_to_end(&mut buf)?;

    if buf.len() < HEADER_LEN.saturating_add(TRAILER_LEN) {
        return Err(invalid_data("pack index truncated"));
    }
    if buf.get(..8) != Some(IDX_MAGIC.as_slice()) {
        return Err(invalid_data("invalid pack index magic"));
    }
    let alg_byte = *buf.get(8).ok_or_else(|| invalid_data("truncated index"))?;
    let idx_alg = byte_to_alg(alg_byte).ok_or_else(|| invalid_data("unknown pack algorithm"))?;
    let digest_len = usize::from(*buf.get(9).ok_or_else(|| invalid_data("truncated index"))?);
    if digest_len != idx_alg.len() {
        return Err(invalid_data("pack index digest length mismatch"));
    }
    let count_u32 = buf
        .get(12..16)
        .and_then(read_u32_be)
        .ok_or_else(|| invalid_data("truncated index count"))?;
    let count = usize::try_from(count_u32).map_err(|_| invalid_data("index count overflow"))?;
    let record_len = digest_len
        .checked_add(IDX_RECORD_META_LEN)
        .ok_or_else(|| invalid_data("index record size overflow"))?;
    let table_len = count
        .checked_mul(record_len)
        .ok_or_else(|| invalid_data("index table size overflow"))?;
    let expected_len = HEADER_LEN
        .checked_add(table_len)
        .and_then(|n| n.checked_add(TRAILER_LEN))
        .ok_or_else(|| invalid_data("index total size overflow"))?;
    if buf.len() != expected_len {
        return Err(invalid_data("pack index length mismatch"));
    }

    let body_end = expected_len
        .checked_sub(TRAILER_LEN)
        .ok_or_else(|| invalid_data("index trailer underflow"))?;
    let body = buf
        .get(..body_end)
        .ok_or_else(|| invalid_data("index body slice"))?;
    let expected_crc = buf
        .get(body_end..)
        .and_then(read_u32_be)
        .ok_or_else(|| invalid_data("index trailer slice"))?;
    if crc32c::crc32c(body) != expected_crc {
        return Err(invalid_data("pack index CRC32C mismatch"));
    }

    let table = buf
        .get(HEADER_LEN..body_end)
        .ok_or_else(|| invalid_data("index table slice"))?
        .to_vec();

    Ok(LoadedPackIndex {
        idx_path: idx_path.to_path_buf(),
        pack_path: idx_path.with_extension("pack"),
        alg: idx_alg,
        digest_len,
        count,
        record_len,
        table,
    })
}

/// Reads and validates an `.idx` file, then binary-searches it for `id`.
#[cfg(debug_assertions)]
fn lookup_in_index(idx_path: &Path, id: &ObjectId) -> io::Result<Option<LookupHit>> {
    load_index(idx_path)?.lookup(id)
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                let n_u64 =
                    u64::try_from(n).map_err(|_| invalid_data("pack read length overflow"))?;
                offset = offset
                    .checked_add(n_u64)
                    .ok_or_else(|| invalid_data("pack read offset overflow"))?;
                buf = buf
                    .get_mut(n..)
                    .ok_or_else(|| invalid_data("pack read slice overflow"))?;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Opens a `.pack` file and validates its 16-byte header magic (`ORDPACK\x01`
/// or `ORDPACK\x02`) and hash algorithm once.
pub(super) fn open_verified_pack(
    pack_path: &Path,
    id: &ObjectId,
) -> Result<VerifiedPackFile, KernelError> {
    let file = regular_file::open(pack_path, false)?;
    let mut header = [0u8; HEADER_LEN];
    read_exact_at(&file, &mut header, 0).map_err(|_| KernelError::Integrity(id.clone()))?;
    let version = match header.get(..8) {
        Some(m) if m == PACK_MAGIC_V1.as_slice() => PackVersion::V1,
        Some(m) if m == PACK_MAGIC.as_slice() => PackVersion::V2,
        _ => return Err(KernelError::Integrity(id.clone())),
    };
    let pack_alg = header
        .get(8)
        .copied()
        .and_then(byte_to_alg)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if pack_alg != id.alg() {
        return Err(KernelError::Integrity(id.clone()));
    }
    let pack_id = NEXT_PACK_ID.fetch_add(1, AtomicOrdering::Relaxed);
    Ok(VerifiedPackFile {
        file,
        alg: pack_alg,
        version,
        pack_id,
    })
}

enum DecodedFrame {
    Full(Vec<u8>),
    Delta {
        base_offset: u64,
        expected_len: usize,
        delta_bytes: Vec<u8>,
    },
}

fn read_and_decode_frame(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    offset: u64,
    expected_hit: Option<LookupHit>,
) -> Result<DecodedFrame, KernelError> {
    let (frame, stored_usize, uncompressed_usize) = if let Some(hit) = expected_hit {
        if u64::from(hit.uncompressed_len) > MAX_OBJECT_LEN
            || u64::from(hit.stored_len) > MAX_OBJECT_LEN
        {
            return Err(KernelError::Integrity(id.clone()));
        }
        let stored_usize =
            usize::try_from(hit.stored_len).map_err(|_| KernelError::Integrity(id.clone()))?;
        let uncompressed_usize = usize::try_from(hit.uncompressed_len)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        let frame_len = ENTRY_HEADER_LEN
            .checked_add(stored_usize)
            .and_then(|n| n.checked_add(ENTRY_CRC_LEN))
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(frame_len)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        frame.resize(frame_len, 0);
        read_exact_at(&pack.file, &mut frame, offset)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        (frame, stored_usize, uncompressed_usize)
    } else {
        let mut hdr = [0u8; ENTRY_HEADER_LEN];
        read_exact_at(&pack.file, &mut hdr, offset)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        let entry_uncompressed = hdr
            .get(1..5)
            .and_then(read_u32_be)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let entry_stored = hdr
            .get(5..9)
            .and_then(read_u32_be)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        if u64::from(entry_uncompressed) > MAX_OBJECT_LEN
            || u64::from(entry_stored) > MAX_OBJECT_LEN
        {
            return Err(KernelError::Integrity(id.clone()));
        }
        let stored_usize =
            usize::try_from(entry_stored).map_err(|_| KernelError::Integrity(id.clone()))?;
        let uncompressed_usize =
            usize::try_from(entry_uncompressed).map_err(|_| KernelError::Integrity(id.clone()))?;
        let tail_len = stored_usize
            .checked_add(ENTRY_CRC_LEN)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let frame_len = ENTRY_HEADER_LEN
            .checked_add(tail_len)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(frame_len)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        frame.extend_from_slice(&hdr);
        frame.resize(frame_len, 0);
        let tail_offset = offset
            .checked_add(u64::try_from(ENTRY_HEADER_LEN).unwrap_or(9))
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        let tail_slice = frame
            .get_mut(ENTRY_HEADER_LEN..)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
        read_exact_at(&pack.file, tail_slice, tail_offset)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        (frame, stored_usize, uncompressed_usize)
    };

    let crc_start = ENTRY_HEADER_LEN
        .checked_add(stored_usize)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_body = frame
        .get(..crc_start)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let expected_crc = frame
        .get(crc_start..)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if crc32c::crc32c(entry_body) != expected_crc {
        return Err(KernelError::Integrity(id.clone()));
    }

    let comp = *entry_body
        .first()
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_uncompressed = entry_body
        .get(1..5)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    let entry_stored = entry_body
        .get(5..9)
        .and_then(read_u32_be)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    if let Some(hit) = expected_hit
        && (entry_uncompressed != hit.uncompressed_len || entry_stored != hit.stored_len)
    {
        return Err(KernelError::Integrity(id.clone()));
    }

    let payload = entry_body
        .get(ENTRY_HEADER_LEN..)
        .ok_or_else(|| KernelError::Integrity(id.clone()))?;

    match comp {
        COMP_RAW => {
            if payload.len() != uncompressed_usize {
                return Err(KernelError::Integrity(id.clone()));
            }
            Ok(DecodedFrame::Full(payload.to_vec()))
        }
        COMP_LZ4 => {
            let decompressed = lz4_flex::block::decompress(payload, uncompressed_usize)
                .map_err(|_| KernelError::Integrity(id.clone()))?;
            if decompressed.len() != uncompressed_usize {
                return Err(KernelError::Integrity(id.clone()));
            }
            Ok(DecodedFrame::Full(decompressed))
        }
        COMP_OFS_DELTA_RAW | COMP_OFS_DELTA_LZ4 => {
            if pack.version != PackVersion::V2 {
                return Err(KernelError::Integrity(id.clone()));
            }
            let rel_offset = payload
                .get(..OFS_DELTA_HEADER_LEN)
                .and_then(read_u64_be)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            let header_len_u64 = u64::try_from(HEADER_LEN).unwrap_or(16);
            if rel_offset == 0 {
                return Err(KernelError::Integrity(id.clone()));
            }
            let base_offset = offset
                .checked_sub(rel_offset)
                .ok_or_else(|| KernelError::Integrity(id.clone()))?;
            if base_offset < header_len_u64 {
                return Err(KernelError::Integrity(id.clone()));
            }

            let delta_bytes = if comp == COMP_OFS_DELTA_RAW {
                payload
                    .get(OFS_DELTA_HEADER_LEN..)
                    .ok_or_else(|| KernelError::Integrity(id.clone()))?
                    .to_vec()
            } else {
                let raw_delta_len_u32 = payload
                    .get(OFS_DELTA_HEADER_LEN..OFS_DELTA_LZ4_HEADER_LEN)
                    .and_then(read_u32_be)
                    .ok_or_else(|| KernelError::Integrity(id.clone()))?;
                if u64::from(raw_delta_len_u32) > MAX_OBJECT_LEN {
                    return Err(KernelError::Integrity(id.clone()));
                }
                let raw_delta_len = usize::try_from(raw_delta_len_u32)
                    .map_err(|_| KernelError::Integrity(id.clone()))?;
                let compressed_delta = payload
                    .get(OFS_DELTA_LZ4_HEADER_LEN..)
                    .ok_or_else(|| KernelError::Integrity(id.clone()))?;
                let decompressed = lz4_flex::block::decompress(compressed_delta, raw_delta_len)
                    .map_err(|_| KernelError::Integrity(id.clone()))?;
                if decompressed.len() != raw_delta_len {
                    return Err(KernelError::Integrity(id.clone()));
                }
                decompressed
            };

            Ok(DecodedFrame::Delta {
                base_offset,
                expected_len: uncompressed_usize,
                delta_bytes,
            })
        }
        _ => Err(KernelError::Integrity(id.clone())),
    }
}

/// Reads and decompresses a single object entry from an already-verified `.pack`
/// file at `hit`, iteratively resolving bounded intra-pack offset-delta chains
/// and verifying the final bytes against `id`.
pub(super) fn read_pack_entry_from_file(
    pack: &VerifiedPackFile,
    id: &ObjectId,
    hit: LookupHit,
    base_cache: Option<&DeltaBaseCache>,
) -> Result<Vec<u8>, KernelError> {
    if pack.alg != id.alg()
        || u64::from(hit.uncompressed_len) > MAX_OBJECT_LEN
        || u64::from(hit.stored_len) > MAX_OBJECT_LEN
    {
        return Err(KernelError::Integrity(id.clone()));
    }

    let max_output_len =
        usize::try_from(MAX_OBJECT_LEN).map_err(|_| KernelError::Integrity(id.clone()))?;

    struct PendingDelta {
        entry_offset: u64,
        expected_len: usize,
        delta_bytes: Vec<u8>,
    }

    let mut chain: Vec<PendingDelta> = Vec::new();
    let mut cur_offset = hit.offset;

    let (base_offset, mut current_arc): (u64, Arc<Vec<u8>>) = loop {
        if !chain.is_empty()
            && let Some(cache) = base_cache
            && let Some(cached) = cache.get(pack.pack_id, cur_offset)
        {
            break (cur_offset, cached);
        }

        let expected_hit = if chain.is_empty() { Some(hit) } else { None };
        match read_and_decode_frame(pack, id, cur_offset, expected_hit)? {
            DecodedFrame::Full(bytes) => {
                if chain.is_empty() {
                    return verified(id, bytes);
                }
                break (cur_offset, Arc::new(bytes));
            }
            DecodedFrame::Delta {
                base_offset,
                expected_len,
                delta_bytes,
            } => {
                if chain.len() >= MAX_DELTA_CHAIN_DEPTH {
                    return Err(KernelError::Integrity(id.clone()));
                }
                chain.push(PendingDelta {
                    entry_offset: cur_offset,
                    expected_len,
                    delta_bytes,
                });
                cur_offset = base_offset;
            }
        }
    };

    if let Some(cache) = base_cache {
        cache.insert(pack.pack_id, base_offset, Arc::clone(&current_arc));
    }

    while let Some(step) = chain.pop() {
        let reconstructed = delta::apply_delta(&current_arc, &step.delta_bytes, max_output_len)
            .map_err(|_| KernelError::Integrity(id.clone()))?;
        if reconstructed.len() != step.expected_len {
            return Err(KernelError::Integrity(id.clone()));
        }
        if chain.is_empty() {
            if let Some(cache) = base_cache {
                cache.insert(
                    pack.pack_id,
                    step.entry_offset,
                    Arc::new(reconstructed.clone()),
                );
            }
            return verified(id, reconstructed);
        }
        let next_arc = Arc::new(reconstructed);
        if let Some(cache) = base_cache {
            cache.insert(pack.pack_id, step.entry_offset, Arc::clone(&next_arc));
        }
        current_arc = next_arc;
    }

    Err(KernelError::Integrity(id.clone()))
}

/// Reads and decompresses a single object entry from a `.pack` file at `hit`.
#[cfg(debug_assertions)]
fn read_pack_entry(
    pack_path: &Path,
    id: &ObjectId,
    hit: LookupHit,
) -> Result<Vec<u8>, KernelError> {
    let pack = open_verified_pack(pack_path, id)?;
    read_pack_entry_from_file(&pack, id, hit, None)
}

/// Looks up `id` across all published packs in `packs_dir`.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn get_from_packs(packs_dir: &Path, id: &ObjectId) -> Result<Option<Vec<u8>>, KernelError> {
    for idx_path in list_index_files(packs_dir)? {
        if let Some(hit) = lookup_in_index(&idx_path, id)? {
            let pack_path = idx_path.with_extension("pack");
            let bytes = read_pack_entry(&pack_path, id, hit)?;
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

/// Returns whether `id` exists in any published pack index under `packs_dir`.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn contains_in_packs(packs_dir: &Path, id: &ObjectId) -> Result<bool, KernelError> {
    for idx_path in list_index_files(packs_dir)? {
        if lookup_in_index(&idx_path, id)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod publish_hook {
    use std::cell::RefCell;
    use std::io;

    thread_local! {
        static FAIL_BEFORE_IDX: RefCell<bool> = const { RefCell::new(false) };
    }

    #[doc(hidden)]
    pub fn fail_before_idx() {
        FAIL_BEFORE_IDX.with(|f| *f.borrow_mut() = true);
    }

    pub(super) fn check_before_idx() -> io::Result<()> {
        FAIL_BEFORE_IDX.with(|f| {
            let mut flag = f.borrow_mut();
            if *flag {
                *flag = false;
                return Err(io::Error::other("simulated crash before index publication"));
            }
            Ok(())
        })
    }
}
