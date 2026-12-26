//! Pure-Rust copy-and-insert byte-delta encoder and decoder for v2 packfiles.
//!
//! Wire format:
//! - `base_len`: LEB128 unsigned varint (`u64`)
//! - `target_len`: LEB128 unsigned varint (`u64`)
//! - Sequence of instructions until end of stream:
//!   - `cmd & 0x80 != 0` (COPY from base):
//!     - Bits 0..=3 select up to 4 little-endian bytes of `copy_offset: u32`.
//!     - Bits 4..=6 select up to 3 little-endian bytes of `copy_len: u32`.
//!     - `copy_len == 0` encodes `0x10000` (65,536 bytes).
//!   - `1..=127` (INSERT literal): `cmd` literal bytes follow immediately.
//!   - `0x00`: reserved/invalid opcode.

/// Hash window size in bytes for indexing base buffers.
const HASH_LEN: usize = 8;
/// Minimum match length required to emit a COPY instruction instead of literals.
const MIN_MATCH_LEN: usize = 12;
/// Maximum number of candidate offsets stored per hash bucket.
const BUCKET_SLOTS: usize = 4;
/// Maximum number of hash buckets (power of two).
const MAX_BUCKETS: usize = 16_384;
/// Minimum number of hash buckets (power of two).
const MIN_BUCKETS: usize = 64;
/// Maximum number of indexed base positions per `DeltaIndex`.
const MAX_INDEXED_POSITIONS: usize = 32_768;
/// Maximum single COPY instruction length representable in 3 bytes.
const MAX_COPY_LEN: usize = 0x00FF_FFFF;
/// Special length represented when copy length field is 0 (64 KiB).
const ZERO_COPY_LEN: usize = 0x1_0000;
/// Maximum single INSERT instruction length.
const MAX_INSERT_LEN: usize = 127;
/// Sentinel marking an empty hash bucket slot.
const EMPTY_SLOT: u32 = u32::MAX;

/// Errors returned when decoding or applying a byte delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeltaError {
    Truncated,
    VarintOverflow,
    BaseLengthMismatch,
    OutputTooLarge,
    InvalidOpcode,
    CopyOutOfBounds,
    OutputLengthMismatch,
    OutOfMemory,
}

/// Precomputed hash index over a base byte slice for fast, deterministic
/// copy-and-insert delta encoding.
#[derive(Debug)]
pub(super) struct DeltaIndex {
    buckets: Vec<[u32; BUCKET_SLOTS]>,
    mask: usize,
    stride: usize,
}

impl DeltaIndex {
    /// Builds a bounded hash index over `base`.
    pub(super) fn new(base: &[u8]) -> Self {
        if base.len() < HASH_LEN || u32::try_from(base.len()).is_err() {
            return Self {
                buckets: Vec::new(),
                mask: 0,
                stride: 1,
            };
        }

        let stride = (base.len() / MAX_INDEXED_POSITIONS).max(4);
        let approx_entries = base.len().checked_div(stride).unwrap_or(1).max(1);
        let bucket_count = approx_entries
            .saturating_mul(2)
            .next_power_of_two()
            .clamp(MIN_BUCKETS, MAX_BUCKETS);
        let mask = bucket_count.saturating_sub(1);
        let mut buckets = vec![[EMPTY_SLOT; BUCKET_SLOTS]; bucket_count];

        let max_pos = base.len().saturating_sub(HASH_LEN);
        let mut pos: usize = 0;
        while pos <= max_pos {
            if let Some(window) = base.get(pos..pos.saturating_add(HASH_LEN)) {
                let b_idx = hash_window(window) & mask;
                if let Some(bucket) = buckets.get_mut(b_idx)
                    && let Ok(pos_u32) = u32::try_from(pos)
                {
                    // Shift right and insert newest position at slot 0 (bounded O(1)).
                    bucket[3] = bucket[2];
                    bucket[2] = bucket[1];
                    bucket[1] = bucket[0];
                    bucket[0] = pos_u32;
                }
            }
            pos = pos.saturating_add(stride);
        }

        Self {
            buckets,
            mask,
            stride,
        }
    }

    /// Encodes `target` as a delta against `base`, returning `None` if the
    /// resulting delta would exceed `max_delta_len` bytes or if `base` / `target`
    /// cannot be delta-encoded.
    pub(super) fn encode(
        &self,
        base: &[u8],
        target: &[u8],
        max_delta_len: usize,
    ) -> Option<Vec<u8>> {
        if self.buckets.is_empty()
            || base.len() < MIN_MATCH_LEN
            || target.len() < MIN_MATCH_LEN
            || max_delta_len == 0
        {
            return None;
        }
        let base_len_u64 = u64::try_from(base.len()).ok()?;
        let target_len_u64 = u64::try_from(target.len()).ok()?;

        let mut out = Vec::with_capacity(max_delta_len.min(4096));
        write_varint(&mut out, base_len_u64);
        write_varint(&mut out, target_len_u64);
        if out.len() > max_delta_len {
            return None;
        }

        let mut t: usize = 0;
        let mut lit_start: usize = 0;
        let max_t = target.len().saturating_sub(HASH_LEN);

        while t <= max_t {
            let Some(window) = target.get(t..t.saturating_add(HASH_LEN)) else {
                break;
            };
            let b_idx = hash_window(window) & self.mask;
            let mut best_base_start: usize = 0;
            let mut best_target_start: usize = t;
            let mut best_len: usize = 0;

            if let Some(bucket) = self.buckets.get(b_idx) {
                for &slot in bucket {
                    if slot == EMPTY_SLOT {
                        break;
                    }
                    let cand_b = usize::try_from(slot).ok()?;
                    if base.get(cand_b..cand_b.saturating_add(HASH_LEN)) != Some(window) {
                        continue;
                    }

                    // Extend backward up to `stride - 1` bytes to recover exact match start.
                    let max_back = (t.saturating_sub(lit_start))
                        .min(cand_b)
                        .min(self.stride.saturating_sub(1));
                    let mut back: usize = 0;
                    while back < max_back {
                        let next_back = back.saturating_add(1);
                        let b_pos = cand_b.saturating_sub(next_back);
                        let t_pos = t.saturating_sub(next_back);
                        if base.get(b_pos) == target.get(t_pos) {
                            back = next_back;
                        } else {
                            break;
                        }
                    }

                    let m_b = cand_b.saturating_sub(back);
                    let m_t = t.saturating_sub(back);
                    let fwd = common_prefix_len(
                        base.get(cand_b.saturating_add(HASH_LEN)..).unwrap_or(&[]),
                        target.get(t.saturating_add(HASH_LEN)..).unwrap_or(&[]),
                    );
                    let m_len = back.saturating_add(HASH_LEN).saturating_add(fwd);
                    if m_len > best_len {
                        best_len = m_len;
                        best_base_start = m_b;
                        best_target_start = m_t;
                    }
                }
            }

            if best_len >= MIN_MATCH_LEN {
                if best_target_start > lit_start {
                    let literals = target.get(lit_start..best_target_start)?;
                    emit_inserts(&mut out, literals);
                }
                emit_copies(&mut out, best_base_start, best_len)?;
                if out.len() > max_delta_len {
                    return None;
                }
                t = best_target_start.saturating_add(best_len);
                lit_start = t;
            } else {
                t = t.saturating_add(1);
            }
        }

        if lit_start < target.len() {
            let literals = target.get(lit_start..)?;
            emit_inserts(&mut out, literals);
        }

        if out.len() > max_delta_len {
            return None;
        }
        Some(out)
    }
}

/// Applies `delta` to `base`, returning the reconstructed target bytes.
///
/// Rejects malformed streams, base length mismatches, out-of-bounds copies,
/// and targets larger than `max_output_len`.
pub(super) fn apply_delta(
    base: &[u8],
    delta: &[u8],
    max_output_len: usize,
) -> Result<Vec<u8>, DeltaError> {
    let mut pos: usize = 0;
    let base_len_u64 = read_varint(delta, &mut pos)?;
    let target_len_u64 = read_varint(delta, &mut pos)?;

    let base_len = usize::try_from(base_len_u64).map_err(|_| DeltaError::BaseLengthMismatch)?;
    if base_len != base.len() {
        return Err(DeltaError::BaseLengthMismatch);
    }
    let target_len = usize::try_from(target_len_u64).map_err(|_| DeltaError::OutputTooLarge)?;
    if target_len > max_output_len {
        return Err(DeltaError::OutputTooLarge);
    }

    let mut out = Vec::new();
    out.try_reserve_exact(target_len)
        .map_err(|_| DeltaError::OutOfMemory)?;

    while pos < delta.len() {
        let cmd = *delta.get(pos).ok_or(DeltaError::Truncated)?;
        pos = pos.saturating_add(1);

        if cmd & 0x80 != 0 {
            let mut copy_off: u32 = 0;
            let mut copy_len: u32 = 0;
            if cmd & 0x01 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_off |= u32::from(b);
            }
            if cmd & 0x02 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_off |= u32::from(b) << 8;
            }
            if cmd & 0x04 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_off |= u32::from(b) << 16;
            }
            if cmd & 0x08 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_off |= u32::from(b) << 24;
            }
            if cmd & 0x10 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_len |= u32::from(b);
            }
            if cmd & 0x20 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_len |= u32::from(b) << 8;
            }
            if cmd & 0x40 != 0 {
                let b = *delta.get(pos).ok_or(DeltaError::Truncated)?;
                pos = pos.saturating_add(1);
                copy_len |= u32::from(b) << 16;
            }

            let len_usize = if copy_len == 0 {
                ZERO_COPY_LEN
            } else {
                usize::try_from(copy_len).map_err(|_| DeltaError::CopyOutOfBounds)?
            };
            let off_usize = usize::try_from(copy_off).map_err(|_| DeltaError::CopyOutOfBounds)?;
            let src_end = off_usize
                .checked_add(len_usize)
                .ok_or(DeltaError::CopyOutOfBounds)?;
            let src = base
                .get(off_usize..src_end)
                .ok_or(DeltaError::CopyOutOfBounds)?;
            let next_out_len = out
                .len()
                .checked_add(len_usize)
                .ok_or(DeltaError::OutputLengthMismatch)?;
            if next_out_len > target_len {
                return Err(DeltaError::OutputLengthMismatch);
            }
            out.extend_from_slice(src);
        } else if cmd != 0 {
            let lit_len = usize::from(cmd);
            let lit_end = pos.checked_add(lit_len).ok_or(DeltaError::Truncated)?;
            let literals = delta.get(pos..lit_end).ok_or(DeltaError::Truncated)?;
            pos = lit_end;
            let next_out_len = out
                .len()
                .checked_add(lit_len)
                .ok_or(DeltaError::OutputLengthMismatch)?;
            if next_out_len > target_len {
                return Err(DeltaError::OutputLengthMismatch);
            }
            out.extend_from_slice(literals);
        } else {
            return Err(DeltaError::InvalidOpcode);
        }
    }

    if out.len() != target_len {
        return Err(DeltaError::OutputLengthMismatch);
    }
    Ok(out)
}

fn hash_window(window: &[u8]) -> usize {
    let arr: [u8; 8] = window.try_into().unwrap_or([0u8; 8]);
    let v = u64::from_le_bytes(arr);
    // SplitMix64 finalizer step for uniform bucket distribution.
    let mixed = v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let shifted = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    usize::try_from(shifted >> 32).unwrap_or(0)
}

fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len());
    let mut n: usize = 0;
    while n.saturating_add(8) <= limit {
        let end = n.saturating_add(8);
        if a.get(n..end) == b.get(n..end) {
            n = end;
        } else {
            break;
        }
    }
    while n < limit && a.get(n) == b.get(n) {
        n = n.saturating_add(1);
    }
    n
}

fn write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = u8::try_from(val & 0x7F).unwrap_or(0);
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn read_varint(input: &[u8], pos: &mut usize) -> Result<u64, DeltaError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = *input.get(*pos).ok_or(DeltaError::Truncated)?;
        *pos = pos.saturating_add(1);
        if shift >= 64 {
            return Err(DeltaError::VarintOverflow);
        }
        let low = u64::from(byte & 0x7F);
        let shifted = low.checked_shl(shift).ok_or(DeltaError::VarintOverflow)?;
        if (shifted >> shift) != low {
            return Err(DeltaError::VarintOverflow);
        }
        result |= shifted;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift = shift.saturating_add(7);
    }
}

fn emit_inserts(out: &mut Vec<u8>, mut literals: &[u8]) {
    while !literals.is_empty() {
        let chunk_len = literals.len().min(MAX_INSERT_LEN);
        if let Some(chunk) = literals.get(..chunk_len)
            && let Ok(cmd) = u8::try_from(chunk_len)
        {
            out.push(cmd);
            out.extend_from_slice(chunk);
        }
        literals = literals.get(chunk_len..).unwrap_or(&[]);
    }
}

fn emit_copies(out: &mut Vec<u8>, mut offset: usize, mut remaining: usize) -> Option<()> {
    while remaining > 0 {
        let chunk_len = remaining.min(MAX_COPY_LEN);
        let off_u32 = u32::try_from(offset).ok()?;
        let len_u32 = if chunk_len == ZERO_COPY_LEN {
            0u32
        } else {
            u32::try_from(chunk_len).ok()?
        };

        let mut cmd: u8 = 0x80;
        let mut buf = [0u8; 7];
        let mut n: usize = 0;

        let b0 = u8::try_from(off_u32 & 0xFF).unwrap_or(0);
        let b1 = u8::try_from((off_u32 >> 8) & 0xFF).unwrap_or(0);
        let b2 = u8::try_from((off_u32 >> 16) & 0xFF).unwrap_or(0);
        let b3 = u8::try_from((off_u32 >> 24) & 0xFF).unwrap_or(0);
        if b0 != 0 {
            cmd |= 0x01;
            if let Some(slot) = buf.get_mut(n) {
                *slot = b0;
            }
            n = n.saturating_add(1);
        }
        if b1 != 0 {
            cmd |= 0x02;
            if let Some(slot) = buf.get_mut(n) {
                *slot = b1;
            }
            n = n.saturating_add(1);
        }
        if b2 != 0 {
            cmd |= 0x04;
            if let Some(slot) = buf.get_mut(n) {
                *slot = b2;
            }
            n = n.saturating_add(1);
        }
        if b3 != 0 {
            cmd |= 0x08;
            if let Some(slot) = buf.get_mut(n) {
                *slot = b3;
            }
            n = n.saturating_add(1);
        }

        let l0 = u8::try_from(len_u32 & 0xFF).unwrap_or(0);
        let l1 = u8::try_from((len_u32 >> 8) & 0xFF).unwrap_or(0);
        let l2 = u8::try_from((len_u32 >> 16) & 0xFF).unwrap_or(0);
        if l0 != 0 {
            cmd |= 0x10;
            if let Some(slot) = buf.get_mut(n) {
                *slot = l0;
            }
            n = n.saturating_add(1);
        }
        if l1 != 0 {
            cmd |= 0x20;
            if let Some(slot) = buf.get_mut(n) {
                *slot = l1;
            }
            n = n.saturating_add(1);
        }
        if l2 != 0 {
            cmd |= 0x40;
            if let Some(slot) = buf.get_mut(n) {
                *slot = l2;
            }
            n = n.saturating_add(1);
        }

        out.push(cmd);
        if let Some(slice) = buf.get(..n) {
            out.extend_from_slice(slice);
        }

        offset = offset.saturating_add(chunk_len);
        remaining = remaining.saturating_sub(chunk_len);
    }
    Some(())
}
