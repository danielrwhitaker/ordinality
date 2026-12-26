//! Streaming v2 offset-delta packfile writer (and v1 writer for test coverage).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use super::delta::DeltaIndex;
#[cfg(debug_assertions)]
use super::publish_hook;
use super::{
    alg_to_byte, invalid_data, IndexEntry, PackSummary, COMP_LZ4, COMP_OFS_DELTA_LZ4,
    COMP_OFS_DELTA_RAW, COMP_RAW, ENTRY_HEADER_LEN, HEADER_LEN, IDX_MAGIC, IDX_RECORD_META_LEN,
    MAX_DELTA_CHAIN_DEPTH, OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN, PACK_MAGIC,
    PACK_MAGIC_V1, PACK_WRITE_BUF_CAPACITY, TRAILER_LEN,
};
use crate::atomic_rename::{atomic_publish_file, rename_with_retry, AtomicPublishOptions};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::log::combine_prefix_crc;
use crate::store::fs::{create_dirs_durably, create_temp, sync_dir, MAX_OBJECT_LEN};

/// Maximum number of candidate base objects retained per `(domain_tag, size_bucket)` window.
const DELTA_WINDOW_SIZE: usize = 16;
/// Maximum total bytes of raw candidate payloads retained across all delta windows (16 MiB).
const MAX_WINDOW_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Maximum single object size eligible for delta encoding / window retention (2 MiB).
const MAX_DELTA_OBJECT_LEN: usize = 2 * 1024 * 1024;
/// Maximum canonical domain tag prefix bytes inspected when bucketing objects.
const MAX_TAG_PREFIX_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct WindowKey {
    tag: Vec<u8>,
    size_bucket: u8,
}

struct WindowEntry {
    offset: u64,
    depth: usize,
    raw: Vec<u8>,
    index: DeltaIndex,
    seq: u64,
}

struct DeltaWindow {
    buckets: BTreeMap<WindowKey, VecDeque<WindowEntry>>,
    total_bytes: usize,
    next_seq: u64,
}

impl DeltaWindow {
    fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
            total_bytes: 0,
            next_seq: 0,
        }
    }

    fn find_best_delta(
        &self,
        key: &WindowKey,
        target: &[u8],
        entry_offset: u64,
        best_non_delta_len: usize,
    ) -> Option<(u64, usize, Vec<u8>)> {
        let bucket = self.buckets.get(key)?;
        if best_non_delta_len <= OFS_DELTA_HEADER_LEN {
            return None;
        }
        // Raw delta must beat `best_non_delta_len` after adding the 8-byte base_rel_offset.
        // We also allow slightly larger raw deltas that might beat `best_non_delta_len`
        // once LZ4-compressed, capped at `target.len()`.
        let max_raw_delta = target.len().min(best_non_delta_len.saturating_mul(2));
        let mut best: Option<(u64, usize, Vec<u8>, usize)> = None;

        // Iterate newest-to-oldest deterministically so recent bases win ties.
        for cand in bucket.iter().rev() {
            if cand.depth >= MAX_DELTA_CHAIN_DEPTH {
                continue;
            }
            let Some(rel_offset) = entry_offset.checked_sub(cand.offset) else {
                continue;
            };
            if rel_offset == 0 {
                continue;
            }
            // Limit search to bases within 4x size ratio.
            if cand.raw.len().saturating_mul(4) < target.len()
                || target.len().saturating_mul(4) < cand.raw.len()
            {
                continue;
            }
            let current_limit = best
                .as_ref()
                .map_or(max_raw_delta, |(_, _, _, best_encoded)| {
                    best_encoded.saturating_mul(2).min(max_raw_delta)
                });
            let Some(delta) = cand.index.encode(&cand.raw, target, current_limit) else {
                continue;
            };
            let raw_stored = OFS_DELTA_HEADER_LEN.saturating_add(delta.len());
            let effective_len = if delta.len() >= 32 {
                let lz4_len = lz4_flex::block::compress(&delta).len();
                let lz4_stored = OFS_DELTA_LZ4_HEADER_LEN.saturating_add(lz4_len);
                raw_stored.min(lz4_stored)
            } else {
                raw_stored
            };
            if effective_len < best_non_delta_len
                && best
                    .as_ref()
                    .is_none_or(|(_, _, _, prev_len)| effective_len < *prev_len)
            {
                best = Some((
                    rel_offset,
                    cand.depth.saturating_add(1),
                    delta,
                    effective_len,
                ));
            }
        }

        best.map(|(rel_offset, depth, delta, _)| (rel_offset, depth, delta))
    }

    fn insert(&mut self, key: WindowKey, offset: u64, depth: usize, raw: Vec<u8>) {
        let len = raw.len();
        if len > MAX_DELTA_OBJECT_LEN || len > MAX_WINDOW_TOTAL_BYTES {
            return;
        }
        // Only insert entries that can still serve as delta bases.
        if depth >= MAX_DELTA_CHAIN_DEPTH {
            return;
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let index = DeltaIndex::new(&raw);

        let entry = WindowEntry {
            offset,
            depth,
            raw,
            index,
            seq,
        };

        let bucket = self.buckets.entry(key).or_default();
        if bucket.len() >= DELTA_WINDOW_SIZE
            && let Some(evicted) = bucket.pop_front()
        {
            self.total_bytes = self.total_bytes.saturating_sub(evicted.raw.len());
        }
        bucket.push_back(entry);
        self.total_bytes = self.total_bytes.saturating_add(len);

        while self.total_bytes > MAX_WINDOW_TOTAL_BYTES {
            let oldest_key = self
                .buckets
                .iter()
                .filter_map(|(k, q)| q.front().map(|e| (e.seq, k.clone())))
                .min_by_key(|(s, _)| *s)
                .map(|(_, k)| k);
            let Some(evict_k) = oldest_key else {
                break;
            };
            if let Some(q) = self.buckets.get_mut(&evict_k) {
                if let Some(evicted) = q.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.raw.len());
                }
                if q.is_empty() {
                    self.buckets.remove(&evict_k);
                }
            }
        }
    }
}

fn extract_domain_tag(raw: &[u8]) -> &[u8] {
    let probe_len = raw.len().min(MAX_TAG_PREFIX_LEN);
    let prefix = raw.get(..probe_len).unwrap_or(&[]);
    match prefix.iter().position(|&b| b == 0) {
        Some(nul_pos) => prefix.get(..nul_pos).unwrap_or(&[]),
        None => &[],
    }
}

fn size_bucket(len: usize) -> u8 {
    let bits = usize::BITS.saturating_sub(len.leading_zeros());
    u8::try_from(bits).unwrap_or(u8::MAX)
}

fn write_pack_chunk(
    writer: &mut impl Write,
    hash: &mut aws_lc_rs::digest::Context,
    off: &mut u64,
    chunk: &[u8],
) -> io::Result<()> {
    writer.write_all(chunk)?;
    hash.update(chunk);
    let len_u64 =
        u64::try_from(chunk.len()).map_err(|_| invalid_data("pack chunk length overflow"))?;
    *off = off
        .checked_add(len_u64)
        .ok_or_else(|| invalid_data("pack offset overflow"))?;
    Ok(())
}

fn encode_delta_payload(rel_offset: u64, delta: &[u8]) -> Result<(u8, Vec<u8>), KernelError> {
    let raw_delta_len =
        u32::try_from(delta.len()).map_err(|_| invalid_data("delta length exceeds u32"))?;
    let raw_total = OFS_DELTA_HEADER_LEN.saturating_add(delta.len());
    let compressed = lz4_flex::block::compress(delta);
    let lz4_total = OFS_DELTA_LZ4_HEADER_LEN.saturating_add(compressed.len());

    if lz4_total < raw_total {
        let mut buf = Vec::with_capacity(lz4_total);
        buf.extend_from_slice(&rel_offset.to_be_bytes());
        buf.extend_from_slice(&raw_delta_len.to_be_bytes());
        buf.extend_from_slice(&compressed);
        Ok((COMP_OFS_DELTA_LZ4, buf))
    } else {
        let mut buf = Vec::with_capacity(raw_total);
        buf.extend_from_slice(&rel_offset.to_be_bytes());
        buf.extend_from_slice(delta);
        Ok((COMP_OFS_DELTA_RAW, buf))
    }
}

fn write_pack_stream_with_version<F>(
    packs_dir: &Path,
    alg: HashAlgorithm,
    mut ids: Vec<ObjectId>,
    mut load_object: F,
    use_v2_delta: bool,
) -> Result<PackSummary, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    if ids.is_empty() {
        return Err(KernelError::InvalidParams("cannot write an empty packfile"));
    }
    for id in &ids {
        if id.alg() != alg {
            return Err(KernelError::InvalidParams(
                "packfile objects must share one hash algorithm",
            ));
        }
    }

    ids.sort_by(|a, b| a.digest().cmp(b.digest()));
    ids.dedup();

    let count_u32 = u32::try_from(ids.len())
        .map_err(|_| KernelError::InvalidParams("too many objects for one packfile"))?;

    create_dirs_durably(packs_dir)?;
    let (pack_temp, pack_file) = create_temp(packs_dir)?;

    let magic = if use_v2_delta {
        PACK_MAGIC
    } else {
        PACK_MAGIC_V1
    };
    let mut pack_header = [0u8; HEADER_LEN];
    if let Some(slot) = pack_header.get_mut(..8) {
        slot.copy_from_slice(magic);
    }
    if let Some(slot) = pack_header.get_mut(8) {
        *slot = alg_to_byte(alg);
    }
    if let Some(slot) = pack_header.get_mut(12..16) {
        slot.copy_from_slice(&count_u32.to_be_bytes());
    }

    let mut hash_ctx = aws_lc_rs::digest::Context::new(match alg {
        HashAlgorithm::Sha384 => &aws_lc_rs::digest::SHA384,
        HashAlgorithm::Sha512 => &aws_lc_rs::digest::SHA512,
    });
    let mut pack_crc: u32 = crc32c::crc32c(&pack_header);
    let mut offset: u64 = 0;

    let build_result: Result<(Vec<IndexEntry>, u64, u64), KernelError> = (|| {
        let mut pack_writer = io::BufWriter::with_capacity(PACK_WRITE_BUF_CAPACITY, pack_file);
        write_pack_chunk(&mut pack_writer, &mut hash_ctx, &mut offset, &pack_header)?;

        let mut index_entries = Vec::with_capacity(ids.len());
        let mut total_uncompressed: u64 = 0;
        let mut delta_window = DeltaWindow::new();

        for id in &ids {
            let raw = load_object(id)?;
            if u64::try_from(raw.len()).map_or(true, |n| n > MAX_OBJECT_LEN) {
                return Err(
                    io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB").into(),
                );
            }
            let uncompressed_len =
                u32::try_from(raw.len()).map_err(|_| invalid_data("object length exceeds u32"))?;
            let entry_offset = offset;

            let compressed = lz4_flex::block::compress(&raw);
            let (base_comp, base_payload) = if compressed.len() < raw.len() {
                (COMP_LZ4, compressed.as_slice())
            } else {
                (COMP_RAW, raw.as_slice())
            };

            let window_key = if use_v2_delta && raw.len() <= MAX_DELTA_OBJECT_LEN {
                Some(WindowKey {
                    tag: extract_domain_tag(&raw).to_vec(),
                    size_bucket: size_bucket(raw.len()),
                })
            } else {
                None
            };

            let delta_choice = window_key.as_ref().and_then(|key| {
                delta_window.find_best_delta(key, &raw, entry_offset, base_payload.len())
            });

            let (comp, owned_delta, entry_depth) =
                if let Some((rel_offset, depth, delta_bytes)) = delta_choice {
                    let (d_comp, d_payload) = encode_delta_payload(rel_offset, &delta_bytes)?;
                    if d_payload.len() < base_payload.len() {
                        (d_comp, Some(d_payload), depth)
                    } else {
                        (base_comp, None, 0)
                    }
                } else {
                    (base_comp, None, 0)
                };

            let payload: &[u8] = match &owned_delta {
                Some(buf) => buf.as_slice(),
                None => base_payload,
            };

            let stored_len = u32::try_from(payload.len())
                .map_err(|_| invalid_data("stored length exceeds u32"))?;

            let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
            if let Some(slot) = entry_hdr.get_mut(0) {
                *slot = comp;
            }
            if let Some(slot) = entry_hdr.get_mut(1..5) {
                slot.copy_from_slice(&uncompressed_len.to_be_bytes());
            }
            if let Some(slot) = entry_hdr.get_mut(5..9) {
                slot.copy_from_slice(&stored_len.to_be_bytes());
            }
            let mut entry_crc = crc32c::crc32c(&entry_hdr);
            entry_crc = crc32c::crc32c_append(entry_crc, payload);
            let entry_crc_bytes = entry_crc.to_be_bytes();

            total_uncompressed = total_uncompressed.saturating_add(u64::from(uncompressed_len));

            write_pack_chunk(&mut pack_writer, &mut hash_ctx, &mut offset, &entry_hdr)?;
            write_pack_chunk(&mut pack_writer, &mut hash_ctx, &mut offset, payload)?;
            write_pack_chunk(
                &mut pack_writer,
                &mut hash_ctx,
                &mut offset,
                &entry_crc_bytes,
            )?;

            let entry_body_len = ENTRY_HEADER_LEN
                .checked_add(payload.len())
                .ok_or_else(|| invalid_data("pack entry length overflow"))?;
            pack_crc = combine_prefix_crc(pack_crc, entry_crc, entry_body_len);
            pack_crc = crc32c::crc32c_append(pack_crc, &entry_crc_bytes);

            index_entries.push(IndexEntry {
                digest: id.digest().to_vec(),
                offset: entry_offset,
                stored_len,
                uncompressed_len,
            });

            if let Some(key) = window_key {
                delta_window.insert(key, entry_offset, entry_depth, raw);
            }
        }

        let trailer = pack_crc.to_be_bytes();
        pack_writer.write_all(&trailer)?;
        hash_ctx.update(&trailer);
        let pack_bytes = offset
            .checked_add(u64::try_from(TRAILER_LEN).unwrap_or(4))
            .ok_or_else(|| invalid_data("pack total length overflow"))?;
        let pack_file = pack_writer.into_inner().map_err(|e| e.into_error())?;
        pack_file.sync_data()?;
        Ok((index_entries, total_uncompressed, pack_bytes))
    })();

    let (index_entries, uncompressed_bytes, pack_bytes) = match build_result {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&pack_temp);
            return Err(e);
        }
    };

    let pack_digest = hash_ctx.finish();
    let id_slice = pack_digest
        .as_ref()
        .get(..16)
        .unwrap_or_else(|| pack_digest.as_ref());
    let base_name = format!("pack-{}", hex::encode(id_slice));
    let pack_path = packs_dir.join(format!("{base_name}.pack"));
    let idx_path = packs_dir.join(format!("{base_name}.idx"));

    if let Err(e) = rename_with_retry(&pack_temp, &pack_path) {
        let _ = fs::remove_file(&pack_temp);
        return Err(e.into());
    }
    sync_dir(packs_dir)?;

    #[cfg(debug_assertions)]
    publish_hook::check_before_idx()?;

    // Build and atomically publish the sorted index.
    let digest_len_u8 =
        u8::try_from(alg.len()).map_err(|_| invalid_data("digest length exceeds u8"))?;
    let mut idx_bytes_buf = Vec::new();
    let record_len = alg.len().saturating_add(IDX_RECORD_META_LEN);
    let expected_idx_len = HEADER_LEN
        .saturating_add(index_entries.len().saturating_mul(record_len))
        .saturating_add(TRAILER_LEN);
    idx_bytes_buf
        .try_reserve_exact(expected_idx_len)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;

    let mut idx_header = [0u8; HEADER_LEN];
    if let Some(slot) = idx_header.get_mut(..8) {
        slot.copy_from_slice(IDX_MAGIC);
    }
    if let Some(slot) = idx_header.get_mut(8) {
        *slot = alg_to_byte(alg);
    }
    if let Some(slot) = idx_header.get_mut(9) {
        *slot = digest_len_u8;
    }
    if let Some(slot) = idx_header.get_mut(12..16) {
        slot.copy_from_slice(&count_u32.to_be_bytes());
    }
    idx_bytes_buf.extend_from_slice(&idx_header);

    for entry in &index_entries {
        idx_bytes_buf.extend_from_slice(&entry.digest);
        idx_bytes_buf.extend_from_slice(&entry.offset.to_be_bytes());
        idx_bytes_buf.extend_from_slice(&entry.stored_len.to_be_bytes());
        idx_bytes_buf.extend_from_slice(&entry.uncompressed_len.to_be_bytes());
    }

    let idx_crc = crc32c::crc32c(&idx_bytes_buf);
    idx_bytes_buf.extend_from_slice(&idx_crc.to_be_bytes());

    atomic_publish_file(
        &idx_path,
        &idx_bytes_buf,
        AtomicPublishOptions::default().with_temp_prefix(".tmp"),
    )
    .map_err(io::Error::from)?;

    let idx_bytes =
        u64::try_from(idx_bytes_buf.len()).map_err(|_| invalid_data("index length exceeds u64"))?;
    let object_count = u64::from(count_u32);

    Ok(PackSummary {
        pack_path,
        idx_path,
        object_count,
        uncompressed_bytes,
        pack_bytes,
        idx_bytes,
    })
}

/// Streams objects identified by `ids` into a new v2 delta-compressed `.pack`
/// and sorted `.idx` under `packs_dir`, publishing `.pack` then `.idx`
/// atomically with fsync.
///
/// Target IDs are validated, sorted by digest, and deduplicated before streaming
/// so entries are written in deterministic order and every unique object is
/// loaded once.
#[doc(hidden)]
pub fn write_pack_stream<F>(
    packs_dir: &Path,
    alg: HashAlgorithm,
    ids: Vec<ObjectId>,
    load_object: F,
) -> Result<PackSummary, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    write_pack_stream_with_version(packs_dir, alg, ids, load_object, true)
}

/// Writes `objects` into a new v2 delta-compressed `.pack` and sorted `.idx`
/// under `packs_dir`, publishing `.pack` then `.idx` atomically with fsync.
///
/// Every object in `objects` must use `alg`. Duplicate `ObjectId`s are deduplicated.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_pack(
    packs_dir: &Path,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
) -> Result<PackSummary, KernelError> {
    let mut ids = Vec::with_capacity(objects.len());
    let mut payloads = std::collections::HashMap::with_capacity(objects.len());
    for (id, bytes) in objects {
        ids.push(id.clone());
        payloads.entry(id).or_insert(bytes);
    }
    write_pack_stream(packs_dir, alg, ids, |id| {
        payloads
            .remove(id)
            .ok_or_else(|| KernelError::NotFound(id.clone()))
    })
}

/// Writes `objects` into a legacy v1 (`ORDPACK\x01`) `.pack` and `.idx` pair
/// for backward-compatibility and GC upgrade tests.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn write_v1_pack(
    packs_dir: &Path,
    alg: HashAlgorithm,
    objects: Vec<(ObjectId, Vec<u8>)>,
) -> Result<PackSummary, KernelError> {
    let mut ids = Vec::with_capacity(objects.len());
    let mut payloads = std::collections::HashMap::with_capacity(objects.len());
    for (id, bytes) in objects {
        ids.push(id.clone());
        payloads.entry(id).or_insert(bytes);
    }
    write_pack_stream_with_version(
        packs_dir,
        alg,
        ids,
        |id| {
            payloads
                .remove(id)
                .ok_or_else(|| KernelError::NotFound(id.clone()))
        },
        false,
    )
}
