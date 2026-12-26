//! Append-only delta journal (`.ord/wc-state.journal`) for [`super::WcState`].
//!
//! Layout:
//! - Fixed 40-byte header bound to the current base `.ord/wc-state` generation:
//!   - 16-byte magic `b"pqvcs/wcjrn/v1\0\0"`
//!   - `base_len: u64` (big-endian)
//!   - `base_written_ms: u64` (big-endian)
//!   - `base_crc32c: u32` (big-endian)
//!   - `header_crc32c: u32` (CRC32C of the preceding 36 bytes)
//! - One or more checksummed frames:
//!   - `payload_len: u32` (big-endian)
//!   - `payload: [u8; payload_len]`
//!   - `frame_crc32c: u32` (CRC32C of `payload_len || payload`)
//!
//! Payloads:
//! - Kind `1` (`TimestampOnly`): `written_ms: u64` (17 bytes total on disk).
//! - Kind `2` (`Records`): `written_ms: u64`, `upsert_count: u32`, upserts,
//!   `delete_count: u32`, deleted paths.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::{DecodeError, KernelError};

use super::{
    check_path, decode_state, invalid, Entry, PathState, WcFingerprint, WcRecord, WcState,
};

/// The delta journal's file name in `.ord`.
#[doc(hidden)]
pub const JOURNAL_FILE_NAME: &str = "wc-state.journal";

/// Maximum number of frames in `.ord/wc-state.journal` before compacting into
/// a new atomic `.ord/wc-state`.
#[doc(hidden)]
pub const JOURNAL_MAX_FRAMES: usize = 256;

/// Denominator for the 10% base-file size threshold (`new_len * 10 > base_len`).
const JOURNAL_MAX_SIZE_RATIO_DENOM: u64 = 10;

/// Fixed 16-byte journal header magic.
const JOURNAL_MAGIC: &[u8; 16] = b"pqvcs/wcjrn/v1\0\0";

/// Fixed journal header size in bytes.
#[doc(hidden)]
pub const JOURNAL_HEADER_LEN: usize = 40;

const FRAME_KIND_TIMESTAMP_ONLY: u8 = 1;
const FRAME_KIND_RECORDS: u8 = 2;

/// Smallest encoded upsert in a delta frame (48 bytes + 1-byte fingerprint flag).
const MIN_JOURNAL_UPSERT_LEN: usize = 49;

/// Smallest encoded delete path in a delta frame (4-byte length prefix + 1 byte).
const MIN_JOURNAL_DELETE_LEN: usize = 5;

/// A working-copy state delta to append to `.ord/wc-state.journal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WcStateDelta {
    /// Only `written_ms` changed (e.g. a clean scan crossing `FAST_PATH_MARGIN_NS`).
    TimestampOnly {
        /// New `written_ms` timestamp.
        written_ms: u64,
    },
    /// Added/modified records and/or removed paths, together with the new `written_ms`.
    Records {
        /// New `written_ms` timestamp.
        written_ms: u64,
        /// Paths whose records were added or modified.
        upserts: Vec<(Vec<u8>, WcRecord)>,
        /// Paths whose records were removed.
        deletes: Vec<Vec<u8>>,
    },
}

/// Metadata tracking the on-disk base `.ord/wc-state` generation and active
/// `.ord/wc-state.journal` size/frame count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct JournalMeta {
    pub(super) base_len: u64,
    pub(super) base_written_ms: u64,
    pub(super) base_crc32c: u32,
    pub(super) journal_exists: bool,
    pub(super) journal_len: u64,
    pub(super) journal_frames: usize,
    pub(super) needs_compaction: bool,
}

/// Outcome of replaying a matching `.ord/wc-state.journal` onto a base state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct JournalReplay {
    pub(super) valid_len: u64,
    pub(super) frames: usize,
    pub(super) truncated_tail: bool,
}

impl JournalMeta {
    pub(super) fn should_compact(&self, frame_len: usize) -> bool {
        if self.needs_compaction {
            return true;
        }
        let added = u64::try_from(frame_len).unwrap_or(u64::MAX);
        let new_len = if self.journal_exists {
            self.journal_len.saturating_add(added)
        } else {
            (JOURNAL_HEADER_LEN as u64).saturating_add(added)
        };
        let new_frames = if self.journal_exists {
            self.journal_frames.saturating_add(1)
        } else {
            1
        };
        new_frames > JOURNAL_MAX_FRAMES
            || new_len.saturating_mul(JOURNAL_MAX_SIZE_RATIO_DENOM) > self.base_len
    }
}

/// Encodes the 40-byte journal header bound to the current base snapshot.
#[doc(hidden)]
pub fn encode_header(
    base_len: u64,
    base_written_ms: u64,
    base_crc32c: u32,
) -> [u8; JOURNAL_HEADER_LEN] {
    let mut hdr = [0u8; JOURNAL_HEADER_LEN];
    hdr[..16].copy_from_slice(JOURNAL_MAGIC);
    hdr[16..24].copy_from_slice(&base_len.to_be_bytes());
    hdr[24..32].copy_from_slice(&base_written_ms.to_be_bytes());
    hdr[32..36].copy_from_slice(&base_crc32c.to_be_bytes());
    let crc = pqvcs_kernel::crc32c(&hdr[..36]);
    hdr[36..40].copy_from_slice(&crc.to_be_bytes());
    hdr
}

/// Encodes one checksummed journal frame (`payload_len || payload || crc32c`).
#[doc(hidden)]
pub fn encode_frame(delta: &WcStateDelta) -> Result<Vec<u8>, KernelError> {
    let mut payload = Vec::new();
    match delta {
        WcStateDelta::TimestampOnly { written_ms } => {
            payload.push(FRAME_KIND_TIMESTAMP_ONLY);
            payload.extend_from_slice(&written_ms.to_be_bytes());
        }
        WcStateDelta::Records {
            written_ms,
            upserts,
            deletes,
        } => {
            payload.push(FRAME_KIND_RECORDS);
            payload.extend_from_slice(&written_ms.to_be_bytes());
            put_u32_len(&mut payload, upserts.len())?;
            for (path, rec) in upserts {
                put_bytes(&mut payload, path)?;
                payload.extend_from_slice(&rec.state.code().to_be_bytes());
                let entry = rec.state.entry_ref();
                payload
                    .extend_from_slice(&entry.map_or(0u64, |(kind, _)| kind.code()).to_be_bytes());
                put_opt_id(&mut payload, entry.map(|(_, target)| target))?;
                let disk = match &rec.state {
                    PathState::Pending { disk, .. } => Some(disk),
                    PathState::ConflictWritten { written, .. } => written.as_ref(),
                    _ => None,
                };
                put_opt_id(&mut payload, disk)?;
                payload.extend_from_slice(&rec.size.to_be_bytes());
                payload.extend_from_slice(&rec.mtime_ns.to_be_bytes());
                match &rec.state {
                    PathState::Unmaterialized { reason, .. }
                    | PathState::Pending { reason, .. } => put_bytes(&mut payload, reason)?,
                    _ => put_bytes(&mut payload, b"")?,
                }
                match rec.fingerprint {
                    Some(WcFingerprint::Unix {
                        dev,
                        ino,
                        ctime_ns,
                        mode,
                    }) => {
                        payload.push(1);
                        payload.extend_from_slice(&dev.to_be_bytes());
                        payload.extend_from_slice(&ino.to_be_bytes());
                        payload.extend_from_slice(&ctime_ns.to_be_bytes());
                        payload.extend_from_slice(&mode.to_be_bytes());
                    }
                    Some(WcFingerprint::Windows {
                        volume_serial,
                        file_index,
                        creation_time_ns,
                        file_attributes,
                    }) => {
                        payload.push(2);
                        payload.extend_from_slice(&volume_serial.to_be_bytes());
                        payload.extend_from_slice(&file_index.to_be_bytes());
                        payload.extend_from_slice(&creation_time_ns.to_be_bytes());
                        payload.extend_from_slice(&file_attributes.to_be_bytes());
                    }
                    None => payload.push(0),
                }
            }
            put_u32_len(&mut payload, deletes.len())?;
            for path in deletes {
                put_bytes(&mut payload, path)?;
            }
        }
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| KernelError::InvalidParams("wc-state journal frame exceeds u32"))?;
    let mut frame = Vec::with_capacity(payload.len().saturating_add(8));
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&payload);
    let crc = pqvcs_kernel::crc32c(&frame);
    frame.extend_from_slice(&crc.to_be_bytes());
    Ok(frame)
}

/// Validates and replays `bytes` onto `state`.
///
/// Returns:
/// - `Ok(Some(JournalReplay))` when the journal matches the base generation.
///   All complete CRC32C-verified frames are replayed; if trailing bytes after
///   the 40-byte header are incomplete or fail the final frame's CRC32C check,
///   those tail bytes are discarded and `truncated_tail` is set to `true`.
/// - `Ok(None)` when the journal has a valid checksummed header bound to a
///   different (superseded) base generation.
/// - `Err(_)` on header corruption (truncated header, bad magic, bad header
///   CRC, empty journal), mid-journal frame checksum mismatch, or invalid
///   payload inside a checksum-valid frame.
pub(super) fn replay_journal(
    state: &mut WcState,
    base_len: u64,
    base_written_ms: u64,
    base_crc32c: u32,
    bytes: &[u8],
) -> Result<Option<JournalReplay>, DecodeError> {
    let Some((hdr, mut rest)) = bytes.split_at_checked(JOURNAL_HEADER_LEN) else {
        return Err(DecodeError::Truncated);
    };
    let Some((magic, after_magic)) = hdr.split_at_checked(16) else {
        return Err(DecodeError::Truncated);
    };
    if magic != JOURNAL_MAGIC {
        return Err(invalid("wc-state journal magic"));
    }
    let Some((hdr_body, hdr_crc_slice)) = hdr.split_at_checked(36) else {
        return Err(DecodeError::Truncated);
    };
    let hdr_crc_arr: [u8; 4] = hdr_crc_slice
        .try_into()
        .map_err(|_| DecodeError::Truncated)?;
    if pqvcs_kernel::crc32c(hdr_body) != u32::from_be_bytes(hdr_crc_arr) {
        return Err(invalid("wc-state journal header checksum"));
    }
    let mut hdr_reader = Reader { rest: after_magic };
    let hdr_base_len = hdr_reader.u64()?;
    let hdr_base_written_ms = hdr_reader.u64()?;
    let hdr_base_crc32c = hdr_reader.u32()?;
    if (hdr_base_len, hdr_base_written_ms, hdr_base_crc32c)
        != (base_len, base_written_ms, base_crc32c)
    {
        return Ok(None);
    }

    if rest.is_empty() {
        return Err(invalid("wc-state journal empty"));
    }
    let mut frames = 0usize;
    let mut valid_len = JOURNAL_HEADER_LEN as u64;
    let mut truncated_tail = false;
    while !rest.is_empty() {
        let Some((len_slice, after_len)) = rest.split_at_checked(4) else {
            truncated_tail = true;
            break;
        };
        let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
            truncated_tail = true;
            break;
        };
        let Ok(payload_len) = usize::try_from(u32::from_be_bytes(len_arr)) else {
            truncated_tail = true;
            break;
        };
        let Some((payload, after_payload)) = after_len.split_at_checked(payload_len) else {
            truncated_tail = true;
            break;
        };
        let Some((crc_slice, next_rest)) = after_payload.split_at_checked(4) else {
            truncated_tail = true;
            break;
        };
        let Ok(crc_arr) = <[u8; 4]>::try_from(crc_slice) else {
            truncated_tail = true;
            break;
        };
        let expected_crc = u32::from_be_bytes(crc_arr);
        let Some(covered_len) = payload_len.checked_add(4) else {
            truncated_tail = true;
            break;
        };
        let Some(covered) = rest.get(..covered_len) else {
            truncated_tail = true;
            break;
        };
        if pqvcs_kernel::crc32c(covered) != expected_crc {
            if next_rest.is_empty() {
                truncated_tail = true;
                break;
            }
            return Err(invalid("wc-state journal frame checksum"));
        }
        apply_frame_payload(state, payload)?;
        rest = next_rest;
        valid_len = bytes.len().saturating_sub(rest.len()) as u64;
        frames = frames.saturating_add(1);
    }
    Ok(Some(JournalReplay {
        valid_len,
        frames,
        truncated_tail,
    }))
}

fn apply_frame_payload(state: &mut WcState, payload: &[u8]) -> Result<(), DecodeError> {
    let mut r = Reader { rest: payload };
    let kind = r.u8()?;
    match kind {
        FRAME_KIND_TIMESTAMP_ONLY => {
            let written_ms = r.u64()?;
            r.finish()?;
            state.written_ms = written_ms;
            Ok(())
        }
        FRAME_KIND_RECORDS => {
            let written_ms = r.u64()?;
            let upsert_count = r.count(MIN_JOURNAL_UPSERT_LEN)?;
            let mut upserts = Vec::with_capacity(upsert_count);
            for _ in 0..upsert_count {
                let path = r.bytes()?.to_vec();
                check_path(&path)?;
                let code = r.u64()?;
                let kind_code = r.u64()?;
                let target = r.opt_id()?;
                let disk = r.opt_id()?;
                let size = r.u64()?;
                let mtime_ns = r.u64()?;
                let reason = r.bytes()?.to_vec();
                let entry = match (EntryKind::from_code(kind_code), target) {
                    (Some(kind), Some(target)) => Some(Entry { kind, target }),
                    (None, None) if kind_code == 0 => None,
                    _ => return Err(invalid("wc-state entry")),
                };
                let path_state = decode_state(code, entry, disk, reason)?;
                let fingerprint = match r.u8()? {
                    0 => None,
                    1 => Some(WcFingerprint::Unix {
                        dev: r.u64()?,
                        ino: r.u64()?,
                        ctime_ns: r.u64()?,
                        mode: r.u32()?,
                    }),
                    2 => Some(WcFingerprint::Windows {
                        volume_serial: r.u32()?,
                        file_index: r.u64()?,
                        creation_time_ns: r.u64()?,
                        file_attributes: r.u32()?,
                    }),
                    _ => return Err(invalid("wc-state fingerprint")),
                };
                upserts.push((
                    path,
                    WcRecord {
                        state: path_state,
                        size,
                        mtime_ns,
                        fingerprint,
                    },
                ));
            }
            let delete_count = r.count(MIN_JOURNAL_DELETE_LEN)?;
            let mut deletes = Vec::with_capacity(delete_count);
            for _ in 0..delete_count {
                let path = r.bytes()?.to_vec();
                check_path(&path)?;
                deletes.push(path);
            }
            r.finish()?;
            state.written_ms = written_ms;
            state.records.apply_delta(&upserts, &deletes);
            Ok(())
        }
        _ => Err(invalid("wc-state journal frame kind")),
    }
}

fn put_u32_len(buf: &mut Vec<u8>, len: usize) -> Result<(), KernelError> {
    let n = u32::try_from(len)
        .map_err(|_| KernelError::InvalidParams("wc-state journal length exceeds u32"))?;
    buf.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), KernelError> {
    put_u32_len(buf, bytes.len())?;
    buf.extend_from_slice(bytes);
    Ok(())
}

fn put_opt_id(buf: &mut Vec<u8>, id: Option<&ObjectId>) -> Result<(), KernelError> {
    match id {
        Some(id) => {
            put_bytes(buf, id.alg().name().as_bytes())?;
            put_bytes(buf, id.digest())
        }
        None => put_bytes(buf, b""),
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .rest
            .split_at_checked(n)
            .ok_or(DecodeError::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        self.take(1)?.first().copied().ok_or(DecodeError::Truncated)
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u64::from_be_bytes(b))
    }

    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.u32()?).map_err(|_| DecodeError::LengthExceedsInput)?;
        let (head, tail) = self
            .rest
            .split_at_checked(len)
            .ok_or(DecodeError::LengthExceedsInput)?;
        self.rest = tail;
        Ok(head)
    }

    fn count(&mut self, min_item_len: usize) -> Result<usize, DecodeError> {
        let count = usize::try_from(self.u32()?).map_err(|_| DecodeError::CountExceedsInput)?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or(DecodeError::CountExceedsInput)?;
        if needed > self.rest.len() {
            return Err(DecodeError::CountExceedsInput);
        }
        Ok(count)
    }

    fn opt_id(&mut self) -> Result<Option<ObjectId>, DecodeError> {
        let name = self.bytes()?;
        if name.is_empty() {
            return Ok(None);
        }
        let alg = HashAlgorithm::from_name(name).ok_or(invalid("object id algorithm"))?;
        let digest = self.bytes()?;
        ObjectId::from_digest(alg, digest)
            .map(Some)
            .map_err(|_| invalid("object id digest"))
    }

    fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}
