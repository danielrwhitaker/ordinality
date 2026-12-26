//! Pure-Rust Git pack index v2 (`.idx`) and packfile v2 (`.pack`) reader.
//!
//! Reads undeltified (`commit`, `tree`, `blob`, `tag`) and deltified
//! (`OFS_DELTA`, `REF_DELTA`) Git objects in-process for both SHA-1 and
//! SHA-256 repositories, reusing the bounded pure-Rust zlib inflater in
//! [`super::zlib`]. Any unsupported layout (alternates, `.idx` v1, corrupt
//! data, concurrent repack, or exceeded bounds) returns `None` so callers fall
//! back cleanly to `git cat-file`.

use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{GitId, GitObjectType, ObjectFormat};

use super::zlib::{
    inflate_zlib_embedded, read_loose_zlib, MAX_LOOSE_INFLATE_COMPRESSED_BYTES,
    MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES,
};
use super::CAT_FILE_OBJECT_LIMIT;

/// Pack index v2 magic bytes (`\xfftOc`).
const IDX_V2_MAGIC: [u8; 4] = [0xff, 0x74, 0x4f, 0x63];
/// Pack index v2 header + 256-entry fanout table size in bytes.
const IDX_HEADER_AND_FANOUT_LEN: usize = 8 + 256 * 4;
/// Packfile v2 magic bytes (`PACK`).
const PACK_MAGIC: [u8; 4] = *b"PACK";
/// Packfile v2 header length (`PACK` + version u32 + object count u32).
const PACK_HEADER_LEN: u64 = 12;

/// Maximum `.idx` file size loaded into memory (64 MiB).
#[doc(hidden)]
pub const MAX_PACK_IDX_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum compressed payload bytes read for a single packfile object.
#[doc(hidden)]
pub const MAX_PACK_INFLATE_COMPRESSED_BYTES: usize = MAX_LOOSE_INFLATE_COMPRESSED_BYTES as usize;

/// Maximum uncompressed object or delta size decoded in-process from a packfile.
/// Always bounded by [`CAT_FILE_OBJECT_LIMIT`].
#[doc(hidden)]
pub const MAX_PACK_INFLATE_UNCOMPRESSED_BYTES: usize = MAX_LOOSE_INFLATE_UNCOMPRESSED_BYTES;

/// Maximum delta chain depth followed in-process before falling back to Git.
#[doc(hidden)]
pub const MAX_PACK_DELTA_DEPTH: usize = 64;

/// Maximum initial bytes read for an entry header (type/size varint +
/// OFS_DELTA varint or 32-byte REF_DELTA base OID).
const ENTRY_HEADER_READ_LEN: usize = 64;

/// Parsed Git pack index v2 (`.idx`) supporting SHA-1 and SHA-256 with 32-bit
/// and 64-bit packfile offsets.
#[derive(Debug)]
#[doc(hidden)]
pub struct PackIndex {
    format: ObjectFormat,
    data: Vec<u8>,
    object_count: usize,
    oids_offset: usize,
    offsets32_offset: usize,
    offsets64_offset: usize,
    offsets64_count: usize,
}

impl PackIndex {
    /// Parses a pack index v2 byte slice for the given [`ObjectFormat`].
    pub fn parse(data: Vec<u8>, format: ObjectFormat) -> Option<Self> {
        let hash_len = format.digest_len();
        if data.len() < IDX_HEADER_AND_FANOUT_LEN {
            return None;
        }
        if data.get(0..4) != Some(&IDX_V2_MAGIC) {
            return None;
        }
        let version = read_be_u32(&data, 4)?;
        if version != 2 {
            return None;
        }

        // Validate that the 256-entry fanout table is monotonically non-decreasing.
        let mut prev = 0u32;
        for i in 0..256usize {
            let offset = 8usize.checked_add(i.checked_mul(4)?)?;
            let val = read_be_u32(&data, offset)?;
            if val < prev {
                return None;
            }
            prev = val;
        }
        let object_count = usize::try_from(prev).ok()?;

        let oids_offset = IDX_HEADER_AND_FANOUT_LEN;
        let oids_len = object_count.checked_mul(hash_len)?;
        let crc_offset = oids_offset.checked_add(oids_len)?;
        let crc_len = object_count.checked_mul(4)?;
        let offsets32_offset = crc_offset.checked_add(crc_len)?;
        let offsets32_len = object_count.checked_mul(4)?;
        let offsets64_offset = offsets32_offset.checked_add(offsets32_len)?;
        let trailer_len = hash_len.checked_mul(2)?;
        let min_len = offsets64_offset.checked_add(trailer_len)?;
        if data.len() < min_len {
            return None;
        }
        let large_bytes = data.len().checked_sub(min_len)?;
        if large_bytes.checked_rem(8)? != 0 {
            return None;
        }
        let offsets64_count = large_bytes.checked_div(8)?;

        Some(Self {
            format,
            data,
            object_count,
            oids_offset,
            offsets32_offset,
            offsets64_offset,
            offsets64_count,
        })
    }

    /// Looks up `id` via fanout-bounded binary search and returns its byte
    /// offset in the corresponding `.pack` file, resolving 64-bit offsets when
    /// the MSB of the 32-bit offset entry is set.
    pub fn find_offset(&self, id: &GitId) -> Option<u64> {
        if id.format() != self.format || self.object_count == 0 {
            return None;
        }
        let target = id.bytes();
        let hash_len = self.format.digest_len();
        let first_byte = usize::from(*target.first()?);

        let lo = if first_byte == 0 {
            0usize
        } else {
            let fanout_pos = 8usize.checked_add(first_byte.checked_sub(1)?.checked_mul(4)?)?;
            usize::try_from(read_be_u32(&self.data, fanout_pos)?).ok()?
        };
        let hi_pos = 8usize.checked_add(first_byte.checked_mul(4)?)?;
        let hi = usize::try_from(read_be_u32(&self.data, hi_pos)?).ok()?;
        if lo > hi || hi > self.object_count {
            return None;
        }

        let mut left = lo;
        let mut right = hi;
        while left < right {
            let mid = left.checked_add(right.checked_sub(left)?.checked_div(2)?)?;
            let oid_start = self.oids_offset.checked_add(mid.checked_mul(hash_len)?)?;
            let oid_end = oid_start.checked_add(hash_len)?;
            let candidate = self.data.get(oid_start..oid_end)?;
            match candidate.cmp(target) {
                Ordering::Less => left = mid.checked_add(1)?,
                Ordering::Greater => right = mid,
                Ordering::Equal => return self.offset_at(mid),
            }
        }
        None
    }

    fn offset_at(&self, index: usize) -> Option<u64> {
        let pos = self.offsets32_offset.checked_add(index.checked_mul(4)?)?;
        let raw = read_be_u32(&self.data, pos)?;
        if (raw & 0x8000_0000) == 0 {
            Some(u64::from(raw))
        } else {
            let large_idx = usize::try_from(raw & 0x7fff_ffff).ok()?;
            if large_idx >= self.offsets64_count {
                return None;
            }
            let pos64 = self
                .offsets64_offset
                .checked_add(large_idx.checked_mul(8)?)?;
            read_be_u64(&self.data, pos64)
        }
    }
}

#[derive(Debug)]
struct PackEntry {
    index: PackIndex,
    pack_path: PathBuf,
    file: Option<File>,
    pack_len: u64,
}

impl PackEntry {
    fn open_pack(&mut self, hash_len: usize) -> Option<(&mut File, u64)> {
        if self.file.is_none() {
            let mut file = File::open(&self.pack_path).ok()?;
            let meta = file.metadata().ok()?;
            if !meta.is_file() {
                return None;
            }
            let pack_len = meta.len();
            let min_pack_len = PACK_HEADER_LEN.checked_add(u64::try_from(hash_len).ok()?)?;
            if pack_len < min_pack_len {
                return None;
            }
            let mut header = [0u8; 12];
            file.read_exact(&mut header).ok()?;
            if header.get(0..4) != Some(&PACK_MAGIC) {
                return None;
            }
            let version = read_be_u32(&header, 4)?;
            if version != 2 {
                return None;
            }
            self.pack_len = pack_len;
            self.file = Some(file);
        }
        let pack_len = self.pack_len;
        let file = self.file.as_mut()?;
        Some((file, pack_len))
    }
}

/// Decoded packfile entry header.
#[derive(Debug)]
enum EntryHeader {
    Full {
        kind: GitObjectType,
        size: usize,
        data_offset: u64,
    },
    OfsDelta {
        base_offset: u64,
        delta_size: usize,
        data_offset: u64,
    },
    RefDelta {
        base_id: GitId,
        delta_size: usize,
        data_offset: u64,
    },
}

/// In-process packfile store for a single Git `objects/` directory and
/// [`ObjectFormat`].
#[derive(Debug)]
#[doc(hidden)]
pub struct PackStore {
    objects_dir: PathBuf,
    format: ObjectFormat,
    packs: Vec<PackEntry>,
}

impl PackStore {
    /// Opens all `.idx` v2 packfiles in `objects_dir/pack`.
    ///
    /// Returns `None` if alternates or external object directory overrides are
    /// configured, or if `objects_dir/pack` cannot be inspected safely.
    pub fn open(objects_dir: &Path, format: ObjectFormat) -> Option<Self> {
        if std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some()
            || std::env::var_os("GIT_OBJECT_DIRECTORY").is_some()
        {
            return None;
        }
        // If alternates exist (or cannot be checked), fall back to `git cat-file`.
        let info_dir = objects_dir.join("info");
        for alt in ["alternates", "http-alternates"] {
            match info_dir.join(alt).try_exists() {
                Ok(false) => {}
                _ => return None,
            }
        }

        let pack_dir = objects_dir.join("pack");
        let entries = match fs::read_dir(&pack_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Some(Self {
                    objects_dir: objects_dir.to_path_buf(),
                    format,
                    packs: Vec::new(),
                });
            }
            Err(_) => return None,
        };

        let mut idx_paths = Vec::new();
        for entry in entries {
            let entry = entry.ok()?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("idx") {
                idx_paths.push(path);
            }
        }
        idx_paths.sort();

        let mut packs = Vec::with_capacity(idx_paths.len());
        for idx_path in idx_paths {
            let meta = fs::metadata(&idx_path).ok()?;
            if !meta.is_file() || meta.len() > MAX_PACK_IDX_BYTES {
                return None;
            }
            let bytes = fs::read(&idx_path).ok()?;
            let index = PackIndex::parse(bytes, format)?;
            let pack_path = idx_path.with_extension("pack");
            packs.push(PackEntry {
                index,
                pack_path,
                file: None,
                pack_len: 0,
            });
        }

        Some(Self {
            objects_dir: objects_dir.to_path_buf(),
            format,
            packs,
        })
    }

    /// Returns the format this store was opened for.
    pub fn format(&self) -> ObjectFormat {
        self.format
    }

    fn locate(&self, id: &GitId) -> Option<(usize, u64)> {
        if id.format() != self.format {
            return None;
        }
        for (pack_idx, pack) in self.packs.iter().enumerate() {
            if let Some(offset) = pack.index.find_offset(id) {
                return Some((pack_idx, offset));
            }
        }
        None
    }

    /// Returns the object type of `id` if it is present in a local packfile,
    /// without inflating any object payloads.
    pub fn object_type(&mut self, id: &GitId) -> Option<GitObjectType> {
        let (mut pack_idx, mut offset) = self.locate(id)?;
        for _ in 0..=MAX_PACK_DELTA_DEPTH {
            match self.read_entry_header(pack_idx, offset)? {
                EntryHeader::Full { kind, .. } => return Some(kind),
                EntryHeader::OfsDelta { base_offset, .. } => {
                    offset = base_offset;
                }
                EntryHeader::RefDelta { base_id, .. } => {
                    if let Some((next_pack, next_offset)) = self.locate(&base_id) {
                        pack_idx = next_pack;
                        offset = next_offset;
                    } else {
                        // Base may be loose; read loose header to resolve type.
                        let (kind, _) = read_loose_in_dir(&self.objects_dir, &base_id)?;
                        return Some(kind);
                    }
                }
            }
        }
        None
    }

    /// Reads and reconstructs `id` (including `OFS_DELTA` and `REF_DELTA`
    /// chains) from the local packfiles. Returns `None` if `id` is not found
    /// or cannot be decoded within safety bounds.
    pub fn read_object(&mut self, id: &GitId) -> Option<(GitObjectType, Vec<u8>)> {
        let (pack_idx, offset) = self.locate(id)?;
        self.read_at(pack_idx, offset)
    }

    fn read_at(
        &mut self,
        start_pack: usize,
        start_offset: u64,
    ) -> Option<(GitObjectType, Vec<u8>)> {
        let mut pack_idx = start_pack;
        let mut offset = start_offset;
        // Stack of raw (inflated) delta buffers from target down to base.
        let mut deltas: Vec<Vec<u8>> = Vec::new();
        let mut total_delta_bytes = 0usize;

        let (base_kind, mut body) = loop {
            match self.read_entry_header(pack_idx, offset)? {
                EntryHeader::Full {
                    kind,
                    size,
                    data_offset,
                } => {
                    let body = self.inflate_entry(pack_idx, data_offset, size)?;
                    break (kind, body);
                }
                EntryHeader::OfsDelta {
                    base_offset,
                    delta_size,
                    data_offset,
                } => {
                    if deltas.len() >= MAX_PACK_DELTA_DEPTH {
                        return None;
                    }
                    total_delta_bytes = total_delta_bytes.checked_add(delta_size)?;
                    if total_delta_bytes > MAX_PACK_INFLATE_UNCOMPRESSED_BYTES {
                        return None;
                    }
                    let delta = self.inflate_entry(pack_idx, data_offset, delta_size)?;
                    deltas.push(delta);
                    offset = base_offset;
                }
                EntryHeader::RefDelta {
                    base_id,
                    delta_size,
                    data_offset,
                } => {
                    if deltas.len() >= MAX_PACK_DELTA_DEPTH {
                        return None;
                    }
                    total_delta_bytes = total_delta_bytes.checked_add(delta_size)?;
                    if total_delta_bytes > MAX_PACK_INFLATE_UNCOMPRESSED_BYTES {
                        return None;
                    }
                    let delta = self.inflate_entry(pack_idx, data_offset, delta_size)?;
                    deltas.push(delta);
                    if let Some((next_pack, next_offset)) = self.locate(&base_id) {
                        pack_idx = next_pack;
                        offset = next_offset;
                    } else {
                        let (kind, loose_body) = read_loose_in_dir(&self.objects_dir, &base_id)?;
                        break (kind, loose_body);
                    }
                }
            }
        };

        let max_out = max_uncompressed_limit();
        for delta in deltas.into_iter().rev() {
            body = apply_delta(&body, &delta, max_out)?;
        }
        Some((base_kind, body))
    }

    fn read_entry_header(&mut self, pack_idx: usize, offset: u64) -> Option<EntryHeader> {
        let hash_len = self.format.digest_len();
        let pack = self.packs.get_mut(pack_idx)?;
        let (file, pack_len) = pack.open_pack(hash_len)?;
        let data_end = pack_len.checked_sub(u64::try_from(hash_len).ok()?)?;
        if offset < PACK_HEADER_LEN || offset >= data_end {
            return None;
        }

        let max_header = usize::try_from(data_end.checked_sub(offset)?)
            .unwrap_or(ENTRY_HEADER_READ_LEN)
            .min(ENTRY_HEADER_READ_LEN);
        let mut buf = [0u8; ENTRY_HEADER_READ_LEN];
        let header_slice = buf.get_mut(..max_header)?;
        file.seek(SeekFrom::Start(offset)).ok()?;
        let read_len = read_up_to(file, header_slice).ok()?;
        let header_bytes = header_slice.get(..read_len)?;

        let mut pos = 0usize;
        let first = *header_bytes.get(pos)?;
        pos = pos.checked_add(1)?;
        let obj_type = (first >> 4) & 0x07;
        let mut size = u64::from(first & 0x0f);
        let mut shift = 4u32;
        let mut c = first;
        while (c & 0x80) != 0 {
            if shift >= 64 {
                return None;
            }
            c = *header_bytes.get(pos)?;
            pos = pos.checked_add(1)?;
            let part = u64::from(c & 0x7f).checked_shl(shift)?;
            size |= part;
            shift = shift.checked_add(7)?;
        }
        let max_out = u64::try_from(max_uncompressed_limit()).ok()?;
        if size > max_out {
            return None;
        }
        let size_usize = usize::try_from(size).ok()?;

        match obj_type {
            1..=4 => {
                let kind = match obj_type {
                    1 => GitObjectType::Commit,
                    2 => GitObjectType::Tree,
                    3 => GitObjectType::Blob,
                    4 => GitObjectType::Tag,
                    _ => return None,
                };
                let data_offset = offset.checked_add(u64::try_from(pos).ok()?)?;
                Some(EntryHeader::Full {
                    kind,
                    size: size_usize,
                    data_offset,
                })
            }
            6 => {
                let mut b = *header_bytes.get(pos)?;
                pos = pos.checked_add(1)?;
                let mut rel = u64::from(b & 0x7f);
                while (b & 0x80) != 0 {
                    b = *header_bytes.get(pos)?;
                    pos = pos.checked_add(1)?;
                    rel = rel
                        .checked_add(1)?
                        .checked_shl(7)?
                        .checked_add(u64::from(b & 0x7f))?;
                }
                if rel == 0 {
                    return None;
                }
                let base_offset = offset.checked_sub(rel)?;
                if base_offset < PACK_HEADER_LEN {
                    return None;
                }
                let data_offset = offset.checked_add(u64::try_from(pos).ok()?)?;
                Some(EntryHeader::OfsDelta {
                    base_offset,
                    delta_size: size_usize,
                    data_offset,
                })
            }
            7 => {
                let oid_end = pos.checked_add(hash_len)?;
                let raw_oid = header_bytes.get(pos..oid_end)?;
                let base_id = GitId::new(self.format, raw_oid).ok()?;
                let data_offset = offset.checked_add(u64::try_from(oid_end).ok()?)?;
                Some(EntryHeader::RefDelta {
                    base_id,
                    delta_size: size_usize,
                    data_offset,
                })
            }
            _ => None,
        }
    }

    fn inflate_entry(
        &mut self,
        pack_idx: usize,
        data_offset: u64,
        expected_size: usize,
    ) -> Option<Vec<u8>> {
        let max_out = max_uncompressed_limit();
        if expected_size > max_out {
            return None;
        }
        let hash_len = self.format.digest_len();
        let pack = self.packs.get_mut(pack_idx)?;
        let (file, pack_len) = pack.open_pack(hash_len)?;
        let data_end = pack_len.checked_sub(u64::try_from(hash_len).ok()?)?;
        if data_offset >= data_end {
            return None;
        }
        let available = usize::try_from(data_end.checked_sub(data_offset)?)
            .unwrap_or(MAX_PACK_INFLATE_COMPRESSED_BYTES)
            .min(MAX_PACK_INFLATE_COMPRESSED_BYTES);

        // Start with a tight estimate covering almost all compressed and
        // incompressible streams in a single read syscall, growing only on
        // UnexpectedEof.
        let mut chunk_len = expected_size
            .saturating_add(expected_size.checked_div(64).unwrap_or(0))
            .saturating_add(256)
            .clamp(512, MAX_PACK_INFLATE_COMPRESSED_BYTES)
            .min(available);

        let mut buf = Vec::new();
        loop {
            let already_read = buf.len();
            if chunk_len <= already_read {
                return None;
            }
            buf.resize(chunk_len, 0);
            let seek_pos = data_offset.checked_add(u64::try_from(already_read).ok()?)?;
            file.seek(SeekFrom::Start(seek_pos)).ok()?;
            let dest = buf.get_mut(already_read..chunk_len)?;
            let n = read_up_to(file, dest).ok()?;
            buf.truncate(already_read.checked_add(n)?);

            match inflate_zlib_embedded(&buf, expected_size, max_out) {
                Ok(out) => return Some(out),
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    if buf.len() >= available {
                        return None;
                    }
                    chunk_len = buf.len().saturating_mul(2).min(available);
                }
                Err(_) => return None,
            }
        }
    }
}

/// Applies a Git pack delta instruction stream to `base`, returning the
/// reconstructed object bytes if valid and within `max_out`.
#[doc(hidden)]
pub fn apply_delta(base: &[u8], delta: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let expected_base_len = read_delta_varint(delta, &mut pos)?;
    if expected_base_len != base.len() {
        return None;
    }
    let result_len = read_delta_varint(delta, &mut pos)?;
    if result_len > max_out {
        return None;
    }

    let mut out = Vec::with_capacity(result_len);
    while pos < delta.len() {
        let cmd = *delta.get(pos)?;
        pos = pos.checked_add(1)?;
        if (cmd & 0x80) != 0 {
            let mut cp_off = 0usize;
            let mut cp_size = 0usize;
            if (cmd & 0x01) != 0 {
                cp_off |= usize::from(*delta.get(pos)?);
                pos = pos.checked_add(1)?;
            }
            if (cmd & 0x02) != 0 {
                cp_off |= usize::from(*delta.get(pos)?).checked_shl(8)?;
                pos = pos.checked_add(1)?;
            }
            if (cmd & 0x04) != 0 {
                cp_off |= usize::from(*delta.get(pos)?).checked_shl(16)?;
                pos = pos.checked_add(1)?;
            }
            if (cmd & 0x08) != 0 {
                cp_off |= usize::from(*delta.get(pos)?).checked_shl(24)?;
                pos = pos.checked_add(1)?;
            }
            if (cmd & 0x10) != 0 {
                cp_size |= usize::from(*delta.get(pos)?);
                pos = pos.checked_add(1)?;
            }
            if (cmd & 0x20) != 0 {
                cp_size |= usize::from(*delta.get(pos)?).checked_shl(8)?;
                pos = pos.checked_add(1)?;
            }
            if (cmd & 0x40) != 0 {
                cp_size |= usize::from(*delta.get(pos)?).checked_shl(16)?;
                pos = pos.checked_add(1)?;
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            let cp_end = cp_off.checked_add(cp_size)?;
            let slice = base.get(cp_off..cp_end)?;
            if out.len().checked_add(cp_size)? > result_len {
                return None;
            }
            out.extend_from_slice(slice);
        } else if cmd != 0 {
            let lit_len = usize::from(cmd);
            let lit_end = pos.checked_add(lit_len)?;
            let slice = delta.get(pos..lit_end)?;
            if out.len().checked_add(lit_len)? > result_len {
                return None;
            }
            out.extend_from_slice(slice);
            pos = lit_end;
        } else {
            // Opcode 0 is reserved/invalid in Git pack deltas.
            return None;
        }
    }

    if out.len() != result_len {
        return None;
    }
    Some(out)
}

fn read_delta_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
    let mut size = 0usize;
    let mut shift = 0u32;
    loop {
        let byte = *data.get(*pos)?;
        *pos = pos.checked_add(1)?;
        if shift >= usize::BITS {
            return None;
        }
        let part = usize::from(byte & 0x7f).checked_shl(shift)?;
        size |= part;
        if (byte & 0x80) == 0 {
            return Some(size);
        }
        shift = shift.checked_add(7)?;
    }
}

fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = data.get(offset..end)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let Some(slice) = buf.get_mut(total..) else {
            break;
        };
        match file.read(slice) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

fn read_loose_in_dir(objects_dir: &Path, id: &GitId) -> Option<(GitObjectType, Vec<u8>)> {
    let hex = hex::encode(id.bytes());
    let (shard, name) = hex.split_at_checked(2)?;
    let path = objects_dir.join(shard).join(name);
    read_loose_zlib(&path).ok()
}

fn max_uncompressed_limit() -> usize {
    let cat_limit = usize::try_from(CAT_FILE_OBJECT_LIMIT).unwrap_or(usize::MAX);
    MAX_PACK_INFLATE_UNCOMPRESSED_BYTES.min(cat_limit)
}
