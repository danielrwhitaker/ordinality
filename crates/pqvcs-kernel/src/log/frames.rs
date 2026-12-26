//! Append-only frame files, shared by M1's [`FileLogStorage`] and M2's
//! [`OpLogFile`] (M2 Requirement 4.7).
//!
//! A file is a sequence of frames:
//!
//! ```text
//! u32 BE length || body || u32 BE CRC32C of the body
//! ```
//!
//! [`append`] writes one frame and calls `sync_data` before it returns.
//! [`open`] reads the frames in order, checks each body with the caller's
//! decoder, and handles the bytes after the last good frame (the *tail*)
//! with M1's recovery rules, described in [`super::file`]: an unacknowledged
//! tail is copied to a sidecar `<log file name>.discarded-<unix-ms>-<offset>`,
//! which is synced before the log is truncated, and a damaged frame that isn't
//! part of such a tail is [`KernelError::Corrupt`] with nothing changed.
//! [`read`] applies the same checks to a file opened only for reading and
//! leaves an accepted tail where it is, so readers never change the file.
//!
//! **The strict tail rule** ([`TailRule::Strict`], M2 Requirements 4.9, 4.10).
//! M1's rule treats a length prefix damaged so that it points past the end of
//! the file as a torn final frame, and cuts every later frame off into the
//! sidecar. For a log that is a commit point, that loses acknowledged
//! records from view. Under the strict rule a tail is accepted only if it is
//! no longer than one maximum frame and no offset inside it starts a frame
//! whose length fits in the file and whose CRC32C is valid. Otherwise `open`
//! returns [`KernelError::Corrupt`] with the index of the first damaged frame,
//! and copies and truncates nothing. A frame with an empty body is not
//! counted: its CRC32C is 0, so every 8 zero bytes of a zero-filled tail
//! would look like one.
//!
//! [`FileLogStorage`]: super::FileLogStorage
//! [`OpLogFile`]: super::OpLogFile

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use crate::clock::{Clock, SystemClock};
use crate::error::KernelError;
use crate::regular_file;

/// Bytes of the length prefix and of the CRC.
const PREFIX_LEN: u64 = 4;
const CRC_LEN: u64 = 4;

/// Bytes a frame adds to its body: the length prefix and the CRC.
#[doc(hidden)]
pub const FRAME_OVERHEAD: u64 = PREFIX_LEN + CRC_LEN;

/// Read buffer size for sequential log scans and full-log iterations.
pub(crate) const SCAN_READ_BUF_CAPACITY: usize = 64 * 1024;

/// Most times a taken sidecar name is retried with a later timestamp.
const MAX_SIDECAR_ATTEMPTS: u32 = 1000;

/// What opening a file log found at the end of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReport {
    /// Bytes removed from the end of the file because they were an
    /// unacknowledged tail. Zero when the file ended cleanly.
    pub discarded_tail_bytes: u64,
    /// Where the discarded tail started: the length of the log file after
    /// recovery. When nothing was discarded, the file's length.
    pub discarded_tail_offset: u64,
    /// The file that now holds the discarded bytes. `None` when nothing was discarded.
    pub sidecar: Option<PathBuf>,
}

/// What reading a file log without changing it found at the end of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadReport {
    /// Bytes after the last good frame that the tail rule accepts as an
    /// unacknowledged tail, left in the file. Zero when the file ended cleanly.
    pub unrecovered_tail_bytes: u64,
    /// Where that tail starts: the end of the last good frame.
    pub unrecovered_tail_offset: u64,
}

/// Where one frame starts and how long its body is.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct Frame {
    #[doc(hidden)]
    pub offset: u64,
    #[doc(hidden)]
    pub len: u32,
}

/// How [`open`] treats the bytes after the last good frame.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum TailRule {
    /// M1's rule: any unacknowledged tail goes to a sidecar.
    M1,
    /// The Operation_Log's rule: as M1's, but a tail longer than `max_tail`
    /// bytes, or one that holds a frame with a valid CRC32C, is corruption.
    Strict {
        /// The longest tail accepted: one maximum frame, overhead included.
        max_tail: u64,
        /// Required prefix of a valid frame body (empty matches any non-empty body).
        body_prefix: &'static [u8],
    },
}

/// Whether this log object can safely accept another append.
#[derive(Debug, Default)]
#[doc(hidden)]
pub struct AppendState {
    rollback_uncertain: bool,
}

impl AppendState {
    fn refuse_if_uncertain(&self) -> Result<(), KernelError> {
        if self.rollback_uncertain {
            Err(KernelError::AppendStateUncertain)
        } else {
            Ok(())
        }
    }

    fn mark_uncertain(&mut self) {
        self.rollback_uncertain = true;
    }
}

/// A file opened by [`open`].
#[derive(Debug)]
#[doc(hidden)]
pub struct Opened<T> {
    /// The file, open for reading and writing.
    #[doc(hidden)]
    pub file: File,
    /// Every good frame, in order.
    #[doc(hidden)]
    pub frames: Vec<Frame>,
    /// The end of the last good frame: where the next frame goes.
    #[doc(hidden)]
    pub end: u64,
    /// What the decoder returned for each good frame, in order.
    #[doc(hidden)]
    pub bodies: Vec<T>,
    /// What happened to the tail.
    #[doc(hidden)]
    pub report: OpenReport,
}

/// A file read by [`read`].
#[derive(Debug)]
#[doc(hidden)]
pub struct ReadOnly<T> {
    /// The file, open for reading only.
    pub(crate) file: File,
    /// Every good frame, in order.
    pub(crate) frames: Vec<Frame>,
    /// What the decoder returned for each good frame, in order.
    #[doc(hidden)]
    pub bodies: Vec<T>,
    /// The tail left in place.
    pub(crate) report: ReadReport,
}

/// A file read by [`read_prefix`].
#[derive(Debug)]
pub(crate) struct ReadPrefix<T> {
    /// What the decoder returned for each good frame before any corruption.
    pub(crate) bodies: Vec<T>,
    /// The accepted tail left in place.
    pub(crate) report: ReadReport,
    /// The first damaged frame, if the scan hit one.
    pub(crate) corruption: Option<u64>,
}

/// The number of frames, as a frame index.
#[doc(hidden)]
pub fn frame_index(frames: &[Frame]) -> u64 {
    u64::try_from(frames.len()).unwrap_or(u64::MAX)
}

/// The size of a whole frame whose body is `len` bytes long.
#[doc(hidden)]
pub fn frame_size(len: u32) -> u64 {
    PREFIX_LEN
        .saturating_add(u64::from(len))
        .saturating_add(CRC_LEN)
}

/// Whether every byte from `pos` to the end of the file is zero.
fn all_zero_from(reader: &mut BufReader<&File>, pos: u64) -> io::Result<bool> {
    reader.seek(SeekFrom::Start(pos))?;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(true);
        }
        if buf.iter().take(n).any(|b| *b != 0) {
            return Ok(false);
        }
    }
}

/// The result of reading every frame of a file.
struct Scan<T> {
    frames: Vec<Frame>,
    /// The end of the last good frame. Everything after it is the tail or damage.
    end: u64,
    bodies: Vec<T>,
    /// The first damaged frame, if one stopped the scan.
    corruption: Option<u64>,
}

/// Reads every frame from `start_offset`, stopping at an unacknowledged tail.
/// A frame is good when its CRC is valid and `decode` returns `Some`.
fn scan_from<T>(
    file: &File,
    file_len: u64,
    start_offset: u64,
    mut frames: Vec<Frame>,
    decode: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Result<Scan<T>, KernelError> {
    let mut reader = BufReader::with_capacity(SCAN_READ_BUF_CAPACITY, file);
    if start_offset > 0 && start_offset < file_len {
        reader.seek(SeekFrom::Start(start_offset))?;
    }
    let mut bodies = Vec::new();
    let mut scratch = Vec::new();
    let mut corruption = None;
    let mut pos: u64 = start_offset;
    loop {
        let index = frame_index(&frames);
        let remaining = file_len.saturating_sub(pos);
        if remaining < PREFIX_LEN {
            break;
        }
        let mut prefix = [0u8; 4];
        reader.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix);
        let size = frame_size(len);
        // The declared size is checked against the file before anything is
        // allocated, so a hostile prefix can't ask for more than the file holds.
        if size > remaining {
            break;
        }
        let body_len = usize::try_from(len).map_err(|_| KernelError::Corrupt { index })?;
        let body_and_crc_len = body_len
            .checked_add(4)
            .ok_or(KernelError::Corrupt { index })?;
        scratch.resize(body_and_crc_len, 0);
        reader.read_exact(&mut scratch)?;
        let (body, crc) = scratch
            .split_last_chunk::<4>()
            .ok_or(KernelError::Corrupt { index })?;
        let end = pos.saturating_add(size);
        let crc_ok = crc32c::crc32c(body) == u32::from_be_bytes(*crc);
        if !crc_ok && end == file_len {
            break;
        }
        match crc_ok.then(|| decode(body)).flatten() {
            Some(decoded) => {
                bodies.push(decoded);
                frames.push(Frame { offset: pos, len });
                pos = end;
            }
            // Damage, unless everything from here on is zero: then it is a
            // zero-filled tail that was never acknowledged.
            None if all_zero_from(&mut reader, pos)? => break,
            None => {
                corruption = Some(index);
                break;
            }
        }
    }
    Ok(Scan {
        frames,
        end: pos,
        bodies,
        corruption,
    })
}

const GF2_DIM: usize = 32;

/// Precomputed GF(2) zero-shift matrices for `2^k` bytes (`0 <= k < 32`),
/// matching `crc32c::crc32c_combine` without recomputing matrix squares per candidate.
static CRC32C_ZERO_BYTE_POW2: LazyLock<[[u32; GF2_DIM]; 32]> =
    LazyLock::new(build_crc32c_zero_byte_pow2);

fn gf2_matrix_times(mat: &[u32; GF2_DIM], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    for &row in mat {
        if vec == 0 {
            break;
        }
        if (vec & 1) != 0 {
            sum ^= row;
        }
        vec >>= 1;
    }
    sum
}

fn gf2_matrix_square(mat: &[u32; GF2_DIM]) -> [u32; GF2_DIM] {
    let mut sq = [0u32; GF2_DIM];
    for (dst, &row) in sq.iter_mut().zip(mat.iter()) {
        *dst = gf2_matrix_times(mat, row);
    }
    sq
}

fn build_crc32c_zero_byte_pow2() -> [[u32; GF2_DIM]; 32] {
    // Operator for 1 zero bit (Castagnoli CRC32C polynomial 0x82F63B78).
    let mut one_bit = [0u32; GF2_DIM];
    if let Some((first, rest)) = one_bit.split_first_mut() {
        *first = 0x82F6_3B78;
        let mut row = 1u32;
        for slot in rest {
            *slot = row;
            row <<= 1;
        }
    }
    // Square 3 times: 1 bit -> 2 bits -> 4 bits -> 8 bits (1 byte).
    let two_bits = gf2_matrix_square(&one_bit);
    let four_bits = gf2_matrix_square(&two_bits);
    let mut cur = gf2_matrix_square(&four_bits);

    let mut table = [[0u32; GF2_DIM]; 32];
    for slot in &mut table {
        *slot = cur;
        cur = gf2_matrix_square(&cur);
    }
    table
}

/// Combines `crc1` and `crc2` across `len2` bytes (identical to
/// `crc32c::crc32c_combine(crc1, crc2, len2)` for `len2 <= u32::MAX`) using
/// precomputed power-of-two GF(2) byte-shift matrices.
#[doc(hidden)]
pub fn combine_prefix_crc(mut crc1: u32, crc2: u32, mut len2: usize) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    for mat in CRC32C_ZERO_BYTE_POW2.iter() {
        if len2 == 0 {
            break;
        }
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times(mat, crc1);
        }
        len2 >>= 1;
    }
    crc1 ^ crc2
}

fn prefix_crc_matches(
    prefix_crc: &[u32],
    body_start: usize,
    body_end: usize,
    expected_crc: u32,
    len: usize,
) -> bool {
    prefix_crc
        .get(body_start)
        .zip(prefix_crc.get(body_end))
        .is_some_and(|(&start_crc, &end_crc)| {
            combine_prefix_crc(start_crc, expected_crc, len) == end_crc
        })
}

/// Reflected Castagnoli CRC32C polynomial.
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Precomputed 256-entry byte-at-a-time Castagnoli CRC32C lookup table.
const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut rem: &mut [u32] = &mut table;
    let mut i: u32 = 0;
    while let Some((slot, rest)) = rem.split_first_mut() {
        let mut crc = i;
        let mut bit: u8 = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit = bit.saturating_add(1);
        }
        *slot = crc;
        rem = rest;
        i = i.saturating_add(1);
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Builds a prefix-CRC32C table where `prefix[k] == crc32c(&tail[..k])`.
#[doc(hidden)]
pub fn build_prefix_crcs(tail: &[u8]) -> Vec<u32> {
    let mut prefix = Vec::with_capacity(tail.len().saturating_add(1));
    let mut crc = !0u32;
    prefix.push(!crc);
    for &b in tail {
        let idx = usize::from((crc & 0xff) as u8 ^ b);
        let entry = CRC32C_TABLE.get(idx).copied().unwrap_or(0);
        crc = (crc >> 8) ^ entry;
        prefix.push(!crc);
    }
    prefix
}

/// Whether some offset in `tail` starts a frame with a non-empty body that
/// starts with `body_prefix`, fits in `tail`, and whose CRC32C is valid.
///
/// Candidates whose body does not start with `body_prefix` are skipped before
/// hashing. If cumulative hashed bytes would exceed `tail.len()`, a prefix-CRC
/// table is built once and remaining candidates are checked in O(log len) via
/// `combine_prefix_crc`.
#[doc(hidden)]
pub fn hides_a_frame(tail: &[u8], body_prefix: &[u8]) -> bool {
    let mut hashed_bytes: usize = 0;
    let mut prefix_crcs: Option<Vec<u32>> = None;

    for start in 0..tail.len() {
        let Some(rest) = tail.get(start..) else {
            break;
        };
        let Some((prefix, after)) = rest.split_first_chunk::<4>() else {
            break;
        };
        let len = usize::try_from(u32::from_be_bytes(*prefix)).unwrap_or(usize::MAX);
        if len == 0 || len < body_prefix.len() {
            continue;
        }
        let Some((body, trailer)) = after.split_at_checked(len) else {
            continue;
        };
        let Some((crc_bytes, _)) = trailer.split_first_chunk::<4>() else {
            continue;
        };
        if !body.starts_with(body_prefix) {
            continue;
        }
        let expected_crc = u32::from_be_bytes(*crc_bytes);
        let matched = if let Some(prefix_crc) = prefix_crcs.as_deref() {
            let body_start = start.saturating_add(4);
            let body_end = body_start.saturating_add(len);
            prefix_crc_matches(prefix_crc, body_start, body_end, expected_crc, len)
        } else {
            hashed_bytes = hashed_bytes.saturating_add(len);
            if hashed_bytes > tail.len() {
                let table = build_prefix_crcs(tail);
                let body_start = start.saturating_add(4);
                let body_end = body_start.saturating_add(len);
                let ok = prefix_crc_matches(&table, body_start, body_end, expected_crc, len);
                prefix_crcs = Some(table);
                ok
            } else {
                crc32c::crc32c(body) == expected_crc
            }
        };
        if matched {
            return true;
        }
    }
    false
}

/// Whether the strict rule accepts the tail from `start` to `file_len`.
fn strict_tail_ok(
    file: &File,
    start: u64,
    file_len: u64,
    max_tail: u64,
    body_prefix: &[u8],
) -> io::Result<bool> {
    let tail_len = file_len.saturating_sub(start);
    if tail_len > max_tail {
        return Ok(false);
    }
    let Ok(n) = usize::try_from(tail_len) else {
        return Ok(false);
    };
    let mut tail = vec![0u8; n];
    let mut reader = file;
    reader.seek(SeekFrom::Start(start))?;
    reader.read_exact(&mut tail)?;
    Ok(!hides_a_frame(&tail, body_prefix))
}

/// Scans `file` from `start_offset` with existing `prefix_frames` and applies
/// `rule`'s corruption boundary without changing anything.
fn scan_checked_from<T>(
    file: &File,
    file_len: u64,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    decode: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Result<Scan<T>, KernelError> {
    let mut scanned = scan_from(file, file_len, start_offset, prefix_frames, decode)?;
    if scanned.corruption.is_none()
        && let TailRule::Strict {
            max_tail,
            body_prefix,
        } = rule
        && file_len > scanned.end
        && !strict_tail_ok(file, scanned.end, file_len, max_tail, body_prefix)?
    {
        scanned.corruption = Some(frame_index(&scanned.frames));
    }
    Ok(scanned)
}

/// Scans `file` and applies `rule`'s corruption boundary without changing anything.
/// Returns the scan and the file's length.
fn scan_checked<T>(
    file: &File,
    rule: TailRule,
    decode: &mut impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Scan<T>, u64), KernelError> {
    let file_len = file.metadata()?.len();
    let scanned = scan_checked_from(file, file_len, rule, 0, Vec::new(), decode)?;
    Ok((scanned, file_len))
}

/// Opens the existing frame file at `path` for reading only and scans it.
fn scan_file<T>(
    path: &Path,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(File, Scan<T>, u64), KernelError> {
    let file = regular_file::open(path, false)?;
    let (scan, file_len) = scan_checked(&file, rule, &mut decode)?;
    Ok((file, scan, file_len))
}

/// The report of a read-only scan that ended at `end` in a file of `file_len` bytes.
fn read_report(end: u64, file_len: u64, corruption: Option<u64>) -> ReadReport {
    ReadReport {
        unrecovered_tail_bytes: if corruption.is_none() {
            file_len.saturating_sub(end)
        } else {
            0
        },
        unrecovered_tail_offset: end,
    }
}

/// The directory a sidecar for the log at `path` goes in.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Makes a new directory entry durable. Windows offers no portable way to fsync a directory.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// `<log file name>.discarded-<unix-ms>-<offset>`, next to the log.
fn sidecar_path(log_path: &Path, unix_ms: u64, offset: u64) -> PathBuf {
    let mut name = log_path
        .file_name()
        .map_or_else(|| OsString::from("log"), OsString::from);
    name.push(format!(".discarded-{unix_ms}-{offset}"));
    log_path.with_file_name(name)
}

/// Copies `len` bytes of `file` from `offset` to `out`.
fn copy_tail(file: &File, offset: u64, len: u64, out: &mut File) -> io::Result<()> {
    let mut src = file;
    src.seek(SeekFrom::Start(offset))?;
    if io::copy(&mut src.take(len), out)? == len {
        Ok(())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Copies the tail of `file` to a new sidecar and makes the copy durable.
/// A half-written sidecar is removed again (best effort).
fn save_tail(file: &File, log_path: &Path, offset: u64, len: u64) -> Result<PathBuf, KernelError> {
    let mut unix_ms = SystemClock.now();
    let mut attempts: u32 = 0;
    let (path, mut sidecar) = loop {
        let path = sidecar_path(log_path, unix_ms, offset);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => break (path, f),
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists && attempts < MAX_SIDECAR_ATTEMPTS =>
            {
                unix_ms = unix_ms.saturating_add(1);
                attempts = attempts.saturating_add(1);
            }
            Err(e) => return Err(e.into()),
        }
    };
    let saved = copy_tail(file, offset, len, &mut sidecar)
        .and_then(|()| sidecar.sync_data())
        .and_then(|()| sync_dir(parent_dir(&path)));
    if let Err(e) = saved {
        drop(sidecar);
        let _ = fs::remove_file(&path);
        return Err(e.into());
    }
    Ok(path)
}

/// Opens the frame file at `path`, creating an empty file if there is none,
/// and reads every frame, keeping what `decode` returns for each good one.
///
/// A tail the `rule` accepts is copied to a sidecar, then truncated away and
/// reported. Nothing is deleted without a copy.
///
/// - [`KernelError::Corrupt`] with the index of the first damaged frame that
///   is not part of an accepted tail. The file is left as it was and no
///   sidecar is made.
/// - [`KernelError::Io`] if the file can't be opened, read or truncated, or
///   the sidecar can't be written. If the sidecar can't be written the file
///   is left as it was.
#[doc(hidden)]
pub fn open<T>(
    path: &Path,
    rule: TailRule,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Opened<T>, KernelError> {
    let file = regular_file::open(path, true)?;
    let (
        Scan {
            frames,
            end,
            bodies,
            corruption,
        },
        file_len,
    ) = scan_checked(&file, rule, &mut decode)?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(Opened {
        file,
        frames,
        end,
        bodies,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    })
}

/// Opens the frame file at `path` and scans only frames at or after
/// `start_offset` once `file_len >= start_offset` and `verify_boundary` returns
/// `Ok(true)`. Returns `Ok(None)` if the file is shorter than `start_offset` or
/// `verify_boundary` rejects the prefix, signaling the caller to fall back to a
/// full byte-0 [`open`].
#[doc(hidden)]
pub fn open_from<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<Opened<T>>, KernelError> {
    let file = regular_file::open(path, true)?;
    let file_len = file.metadata()?.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let Scan {
        frames,
        end,
        bodies,
        corruption,
    } = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(&file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok(Some(Opened {
        file,
        frames,
        end,
        bodies,
        report: OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    }))
}

/// Scans newly appended frames on an already-open writable `file` starting at
/// `start_offset`, applying `rule`'s torn-tail recovery identically to [`open`].
#[doc(hidden)]
pub fn refresh_from<T>(
    file: &File,
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<(Vec<Frame>, u64, OpenReport), KernelError> {
    let file_len = file.metadata()?.len();
    let Scan {
        frames,
        end,
        bodies: _,
        corruption,
    } = scan_checked_from(
        file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = corruption {
        return Err(KernelError::Corrupt { index });
    }
    let discarded_tail_bytes = file_len.saturating_sub(end);
    let sidecar = if discarded_tail_bytes > 0 {
        let sidecar = save_tail(file, path, end, discarded_tail_bytes)?;
        file.set_len(end)?;
        file.sync_data()?;
        Some(sidecar)
    } else {
        None
    };
    Ok((
        frames,
        end,
        OpenReport {
            discarded_tail_bytes,
            discarded_tail_offset: end,
            sidecar,
        },
    ))
}

/// Opens the existing frame file at `path` for reading only and reads every
/// frame, keeping what `decode` returns for each good one. The file is never
/// created, written, copied or truncated.
///
/// A tail the `rule` accepts is left in place and reported; the frames
/// returned are the ones [`open`] would keep. A tail or frame the `rule`
/// refuses is [`KernelError::Corrupt`], as for [`open`]. [`KernelError::Io`]
/// if the file is missing or can't be read.
#[doc(hidden)]
pub fn read<T>(
    path: &Path,
    rule: TailRule,
    decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadOnly<T>, KernelError> {
    let (file, scan, file_len) = scan_file(path, rule, decode)?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    })
}

/// Opens the existing frame file at `path` for reading only and scans only
/// frames at or after `start_offset` once `file_len >= start_offset` and
/// `verify_boundary` returns `Ok(true)`. Never creates, writes, copies, or
/// truncates the file. Returns `Ok(None)` if the prefix check fails, signaling
/// the caller to fall back to a full byte-0 [`read`].
#[doc(hidden)]
pub fn read_from<T>(
    path: &Path,
    rule: TailRule,
    start_offset: u64,
    prefix_frames: Vec<Frame>,
    verify_boundary: impl FnOnce(&File, u64) -> Result<bool, KernelError>,
    mut decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<ReadOnly<T>>, KernelError> {
    let file = regular_file::open(path, false)?;
    let file_len = file.metadata()?.len();
    if file_len < start_offset || !verify_boundary(&file, file_len)? {
        return Ok(None);
    }
    let scan = scan_checked_from(
        &file,
        file_len,
        rule,
        start_offset,
        prefix_frames,
        &mut decode,
    )?;
    if let Some(index) = scan.corruption {
        return Err(KernelError::Corrupt { index });
    }
    Ok(Some(ReadOnly {
        file,
        frames: scan.frames,
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, None),
    }))
}

/// Opens the existing frame file at `path` for reading only and returns the
/// decoded prefix before the first corruption boundary, with that boundary.
/// The file is never created, written, copied or truncated. This is for audit
/// readers that must inspect the good prefix even when [`read`] fails.
pub(crate) fn read_prefix<T>(
    path: &Path,
    rule: TailRule,
    decode: impl FnMut(&[u8]) -> Option<T>,
) -> Result<ReadPrefix<T>, KernelError> {
    let (_file, scan, file_len) = scan_file(path, rule, decode)?;
    let corruption = scan.corruption;
    Ok(ReadPrefix {
        bodies: scan.bodies,
        report: read_report(scan.end, file_len, corruption),
        corruption,
    })
}

/// The size of a frame buffer in memory, guarding against `usize` overflow on
/// 32-bit targets.
fn frame_buffer_len(index: u64, len: u32) -> Result<usize, KernelError> {
    usize::try_from(frame_size(len)).map_err(|_| KernelError::Corrupt { index })
}

/// Maps a frame read I/O error to [`KernelError`], treating a short read at EOF
/// as corruption for `index`.
fn read_error(index: u64, err: io::Error) -> KernelError {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        KernelError::Corrupt { index }
    } else {
        KernelError::Io(err)
    }
}

/// Validates a complete frame (`u32 BE length || body || u32 BE CRC32C`) against
/// `len` and returns the body slice on success.
fn validate_frame_bytes(frame: &[u8], index: u64, len: u32) -> Result<&[u8], KernelError> {
    let (prefix, rest) = frame
        .split_first_chunk::<4>()
        .ok_or(KernelError::Corrupt { index })?;
    let (body, crc) = rest
        .split_last_chunk::<4>()
        .ok_or(KernelError::Corrupt { index })?;
    let expected_len = usize::try_from(len).map_err(|_| KernelError::Corrupt { index })?;
    if u32::from_be_bytes(*prefix) != len || body.len() != expected_len {
        return Err(KernelError::Corrupt { index });
    }
    if crc32c::crc32c(body) != u32::from_be_bytes(*crc) {
        return Err(KernelError::Corrupt { index });
    }
    Ok(body)
}

/// Reads the frame whose body is `len` bytes long from the reader's position
/// into `buf` and returns the validated body slice without compacting `buf`.
/// A different length prefix, a short read, a length overflow, or a bad CRC
/// is [`KernelError::Corrupt`] for `index`.
#[doc(hidden)]
pub fn read_frame_into<'a, R: Read>(
    reader: &mut R,
    buf: &'a mut Vec<u8>,
    index: u64,
    len: u32,
) -> Result<&'a [u8], KernelError> {
    let total_len = frame_buffer_len(index, len)?;
    buf.resize(total_len, 0);
    reader.read_exact(buf).map_err(|e| read_error(index, e))?;
    validate_frame_bytes(buf, index, len)
}

/// Reads the frame whose body is `len` bytes long from the reader's position
/// and returns the body. A different length prefix, a short read or a bad
/// CRC is [`KernelError::Corrupt`] for `index`.
#[cfg(any(not(unix), debug_assertions))]
#[doc(hidden)]
pub fn read_frame<R: Read>(reader: &mut R, index: u64, len: u32) -> Result<Vec<u8>, KernelError> {
    let total_len = frame_buffer_len(index, len)?;
    let mut buf = vec![0u8; total_len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| read_error(index, e))?;
    validate_frame_bytes(&buf, index, len).map(|body| body.to_vec())
}

/// Reads the frame whose body is `len` bytes long from `file` at `offset` into
/// `buf` without moving the file's seek cursor, and returns the validated body
/// slice without compacting `buf`. A different length prefix, a short read, a
/// length overflow, or a bad CRC is [`KernelError::Corrupt`] for `index`.
#[cfg(unix)]
#[doc(hidden)]
pub fn read_frame_at_into<'a>(
    file: &File,
    buf: &'a mut Vec<u8>,
    offset: u64,
    index: u64,
    len: u32,
) -> Result<&'a [u8], KernelError> {
    use std::os::unix::fs::FileExt;

    let total_len = frame_buffer_len(index, len)?;
    buf.resize(total_len, 0);
    file.read_exact_at(buf, offset)
        .map_err(|e| read_error(index, e))?;
    validate_frame_bytes(buf, index, len)
}

/// The frame for `body`, and the body's length.
#[doc(hidden)]
pub fn encode_frame(body: &[u8]) -> Result<(Vec<u8>, u32), KernelError> {
    let len = u32::try_from(body.len())
        .map_err(|_| KernelError::InvalidParams("frame body is longer than u32::MAX bytes"))?;
    let mut frame = Vec::with_capacity(body.len().saturating_add(8));
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    frame.extend_from_slice(&crc32c::crc32c(body).to_be_bytes());
    Ok((frame, len))
}

/// The small file interface an append needs. Tests implement it with fault
/// injection; production uses [`File`].
#[doc(hidden)]
pub trait AppendIo {
    fn seek_to(&mut self, offset: u64) -> io::Result<()>;
    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()>;
    fn sync_data(&mut self) -> io::Result<()>;
    fn truncate(&mut self, len: u64) -> io::Result<()>;
}

impl AppendIo for File {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        self.seek(SeekFrom::Start(offset)).map(|_| ())
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        self.write_all(frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        File::sync_data(self)
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }
}

/// Writes `frame` at `offset` and flushes it to stable storage.
fn write_durably(file: &mut impl AppendIo, offset: u64, frame: &[u8]) -> io::Result<()> {
    file.seek_to(offset)?;
    file.write_frame(frame)?;
    file.sync_data()
}

/// Restores the acknowledged prefix after a failed append. Both the
/// truncation and its flush must succeed: without the first the tail is still
/// visible, and without the second a power cut can still expose it.
fn rollback_append(file: &mut impl AppendIo, start: u64) -> io::Result<()> {
    file.truncate(start)?;
    file.sync_data()
}

/// Appends a frame holding `body` at `end` and `sync_data`s it before
/// returning, then records it in `frames` and moves `end` past it. If the
/// write or the sync fails, the file is cut back to `end` and the rollback is
/// flushed. A rollback failure poisons `state`: the in-memory prefix is still
/// valid, but whether the failed frame is present on disk is unknown, so no
/// later append is safe until the log is reopened and replayed.
#[doc(hidden)]
pub fn append(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    body: &[u8],
) -> Result<(), KernelError> {
    state.refuse_if_uncertain()?;
    let (frame, len) = encode_frame(body)?;
    let start = *end;
    let frame_len =
        u64::try_from(frame.len()).map_err(|_| KernelError::InvalidParams("frame is too long"))?;
    let new_end = start
        .checked_add(frame_len)
        .ok_or(KernelError::InvalidParams("log file is too long"))?;
    if let Err(source) = write_durably(file, start, &frame) {
        if let Err(rollback) = rollback_append(file, start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    frames.push(Frame { offset: start, len });
    *end = new_end;
    Ok(())
}

/// Appends every item in `items` as contiguous frames starting at `end` by
/// encoding each body directly into one contiguous frame buffer with one
/// `seek_to`, one `write_frame`, and one `sync_data` call. `frames` and `end`
/// are updated only after `sync_data` succeeds. If the write or sync fails,
/// the file is cut back to the pre-batch offset and that rollback is flushed;
/// a rollback failure poisons `state` exactly as in [`append`].
#[doc(hidden)]
pub fn append_batch_with<T>(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    items: &[T],
    estimated_body_len: impl Fn(&T) -> usize,
    encode_body: impl Fn(&T, &mut Vec<u8>) -> Result<(), KernelError>,
) -> Result<(), KernelError> {
    state.refuse_if_uncertain()?;
    if items.is_empty() {
        return Ok(());
    }
    let batch_start = *end;
    let mut total_bytes: usize = 0;
    for item in items {
        let frame_bytes = estimated_body_len(item).saturating_add(8);
        total_bytes = total_bytes.saturating_add(frame_bytes);
    }
    let mut buf = Vec::with_capacity(total_bytes);
    let mut pending_frames = Vec::with_capacity(items.len());
    let mut offset = batch_start;
    for item in items {
        let prefix_pos = buf.len();
        buf.extend_from_slice(&[0u8; 4]);
        let body_start = buf.len();
        encode_body(item, &mut buf)?;
        let body_len = buf
            .len()
            .checked_sub(body_start)
            .ok_or(KernelError::InvalidParams("frame body length underflow"))?;
        let len = u32::try_from(body_len)
            .map_err(|_| KernelError::InvalidParams("frame body is longer than u32::MAX bytes"))?;
        let frame_len = frame_size(len);
        let next_offset = offset
            .checked_add(frame_len)
            .ok_or(KernelError::InvalidParams("log file is too long"))?;
        let crc = {
            let body = buf
                .get(body_start..)
                .ok_or(KernelError::InvalidParams("frame body slice out of bounds"))?;
            crc32c::crc32c(body)
        };
        let prefix = buf
            .get_mut(prefix_pos..body_start)
            .ok_or(KernelError::InvalidParams(
                "frame prefix slice out of bounds",
            ))?;
        prefix.copy_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(&crc.to_be_bytes());
        pending_frames.push(Frame { offset, len });
        offset = next_offset;
    }
    if let Err(source) = write_durably(file, batch_start, &buf) {
        if let Err(rollback) = rollback_append(file, batch_start) {
            state.mark_uncertain();
            return Err(KernelError::AppendRollbackUncertain { source, rollback });
        }
        return Err(source.into());
    }
    frames.extend(pending_frames);
    *end = offset;
    Ok(())
}
/// Appends every body in `bodies` as contiguous frames starting at `end` with
/// one `seek_to`, one `write_frame`, and one `sync_data` call. `frames` and
/// `end` are updated only after `sync_data` succeeds. If the write or sync
/// fails, the file is cut back to the pre-batch offset and that rollback is
/// flushed; a rollback failure poisons `state` exactly as in [`append`].
#[doc(hidden)]
pub fn append_batch(
    file: &mut impl AppendIo,
    frames: &mut Vec<Frame>,
    end: &mut u64,
    state: &mut AppendState,
    bodies: &[impl AsRef<[u8]>],
) -> Result<(), KernelError> {
    append_batch_with(
        file,
        frames,
        end,
        state,
        bodies,
        |body| body.as_ref().len(),
        |body, buf| {
            buf.extend_from_slice(body.as_ref());
            Ok(())
        },
    )
}
