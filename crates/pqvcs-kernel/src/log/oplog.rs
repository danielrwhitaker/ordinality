//! M2's Operation_Log file, `.ord/oplog` (M2 Requirement 4).
//!
//! One file of frames, shared with M1's file log ([`super::frames`]): each
//! frame body is a [`StoredRecord`] whose payload is a `pqvcs/localop/v1`
//! Local_Operation_Record. Appends are durable on return. Opening applies M1's
//! recovery rules with the strict tail rule ([`super::frames`]): a torn or
//! zero-filled tail no longer than one maximum frame goes to a sidecar
//! `<log>.discarded-<unix-ms>-<offset>`, synced before the log is truncated;
//! a damaged frame before the end, a tail longer than one maximum frame, and
//! a tail that hides a frame with a valid CRC32C are all
//! [`KernelError::Corrupt`] for the first damaged frame, with nothing changed.
//!
//! The Operation_Log is the commit point for every M2 command, which is why
//! it never cuts off a record that may have been acknowledged.
//!
//! [`OpLogFile`] retains only lightweight frame offsets (`Vec<Frame>`) in
//! memory for both writable and read-only handles and reads full records on
//! demand by log position.
//!
//! [`OpLogFile::open_read_only`] is for readers holding only the shared
//! repository lock: it reads the same frames with the same tail rule, but
//! never creates, writes or truncates the file, and leaves an accepted tail
//! for the next writer to recover.
//!
//! Opening doesn't verify signatures; `ord verify` does.

use std::fs::File;
use std::io::{self, BufReader};
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};

use super::frames::{self, AppendState, Frame, OpenReport, ReadReport, TailRule, FRAME_OVERHEAD};
use super::index_out_of_range;
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::record::{LocalOperationRecord, Payload, SignedRecord, StoredRecord};
use crate::regular_file;

/// The longest Stored_Record an Operation_Log frame holds: 64 KiB. A
/// composite Operation is about 6 KB.
pub const MAX_OP_RECORD: usize = 64 * 1024;

/// The longest tail the strict rule accepts: one maximum frame.
#[doc(hidden)]
pub const MAX_TAIL: u64 = (MAX_OP_RECORD as u64) + FRAME_OVERHEAD;

/// Canonical prefix of every `StoredRecord` frame body (`DomainTag::STORED_RECORD` + NUL).
#[doc(hidden)]
pub const STORED_RECORD_PREFIX: &[u8] = b"pqvcs/storedrecord/v1\0";

/// Strict tail rule for the Operation_Log: at most one maximum frame and no
/// hidden `StoredRecord` frame with a valid CRC32C.
const STRICT_TAIL_RULE: TailRule = TailRule::Strict {
    max_tail: MAX_TAIL,
    body_prefix: STORED_RECORD_PREFIX,
};

/// An open Operation_Log retaining only lightweight frame offsets in memory.
#[derive(Debug)]
pub struct OpLogFile {
    path: PathBuf,
    /// Open file handle (`Some` for both writable and read-only opens; taken
    /// only temporarily during `append_batch`).
    #[doc(hidden)]
    pub file: Option<File>,
    writable: bool,
    frames: Vec<Frame>,
    /// Where the next frame goes: the end of the last acknowledged frame.
    #[doc(hidden)]
    pub end: u64,
    append_state: AppendState,
}

/// The good prefix of an Operation_Log scanned for an audit without write access.
#[derive(Debug)]
pub struct OpLogPrefix {
    records: Vec<StoredRecord>,
    report: ReadReport,
    corruption: Option<u64>,
}

impl OpLogPrefix {
    /// Every good record before the first corruption boundary.
    pub fn records(&self) -> &[StoredRecord] {
        &self.records
    }

    /// The accepted tail left in place.
    pub fn report(&self) -> &ReadReport {
        &self.report
    }

    /// The first damaged frame, if the scan hit one.
    pub fn corruption(&self) -> Option<u64> {
        self.corruption
    }

    /// The byte offset immediately after the last valid frame in the scanned prefix.
    pub fn valid_prefix_bytes(&self) -> u64 {
        self.report.unrecovered_tail_offset
    }
}

/// One decoded Operation_Log entry pairing its signed bytes with its
/// already-decoded header and record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedOpLogEntry {
    /// The signed operation bytes and signature.
    pub signed: SignedRecord<LocalOperationRecord>,
    /// The already-decoded signed header and local operation record.
    pub payload: Payload<LocalOperationRecord>,
}

/// The good prefix of an Operation_Log scanned once for audit verification,
/// retaining each entry's [`SignedRecord`] and already-decoded [`Payload`].
#[derive(Debug)]
pub struct DecodedOpLogPrefix {
    entries: Vec<DecodedOpLogEntry>,
    report: ReadReport,
    corruption: Option<u64>,
}

impl DecodedOpLogPrefix {
    /// Every good decoded entry before the first corruption boundary.
    pub fn entries(&self) -> &[DecodedOpLogEntry] {
        &self.entries
    }

    /// Consumes the prefix and returns its decoded entries without cloning.
    pub fn into_entries(self) -> Vec<DecodedOpLogEntry> {
        self.entries
    }

    /// The accepted tail left in place.
    pub fn report(&self) -> &ReadReport {
        &self.report
    }

    /// The first damaged frame, if the scan hit one.
    pub fn corruption(&self) -> Option<u64> {
        self.corruption
    }

    /// The byte offset immediately after the last valid frame in the scanned prefix.
    pub fn valid_prefix_bytes(&self) -> u64 {
        self.report.unrecovered_tail_offset
    }
}

/// Validates that `body` is a `StoredRecord` holding a well-formed
/// `LocalOperationRecord` without allocating payload or signature buffers.
fn validate_operation(body: &[u8]) -> Option<()> {
    StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
        .ok()
        .map(|_| ())
}

/// `body` as a Stored_Record holding a well-formed Local_Operation_Record
/// payload whose header algorithm is the signature's, or `None`.
fn decode_operation(body: &[u8]) -> Option<StoredRecord> {
    let stored = StoredRecord::decode(body).ok()?;
    stored
        .decode_signed_payload::<LocalOperationRecord>()
        .ok()?;
    Some(stored)
}

/// Decodes `body` once into a [`DecodedOpLogEntry`], moving `StoredRecord`'s
/// payload and signature into [`SignedRecord`] without cloning.
fn decode_signed_operation_entry(body: &[u8]) -> Option<DecodedOpLogEntry> {
    let stored = StoredRecord::decode(body).ok()?;
    let payload = stored
        .decode_signed_payload::<LocalOperationRecord>()
        .ok()?;
    let signed = SignedRecord::from_parts(stored.payload, stored.signature);
    Some(DecodedOpLogEntry { signed, payload })
}

/// Validates that `start_offset` and `prefix_frames` agree with the last frame
/// on disk and that its canonical payload satisfies `expected_last_payload`.
/// Returns `Ok(false)` on any boundary mismatch or frame-level discrepancy so
/// callers can fall back transparently to a full byte-0 scan.
fn verify_boundary_frame(
    file: &File,
    start_offset: u64,
    prefix_frames: &[Frame],
    expected_last_payload: impl FnOnce(&[u8]) -> bool,
) -> Result<bool, KernelError> {
    if start_offset == 0 {
        return Ok(prefix_frames.is_empty());
    }
    let Some(last) = prefix_frames.last() else {
        return Ok(false);
    };
    if last.offset.checked_add(frames::frame_size(last.len)) != Some(start_offset) {
        return Ok(false);
    }
    let last_index = u64::try_from(prefix_frames.len().saturating_sub(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    let body = {
        #[cfg(unix)]
        {
            frames::read_frame_at_into(file, &mut buf, last.offset, last_index, last.len)
        }
        #[cfg(not(unix))]
        {
            let mut reader = file;
            if reader.seek(SeekFrom::Start(last.offset)).is_err() {
                return Ok(false);
            }
            frames::read_frame_into(&mut reader, &mut buf, last_index, last.len)
        }
    };
    let Ok(body) = body else {
        return Ok(false);
    };
    let Ok((payload, _)) =
        StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
    else {
        return Ok(false);
    };
    Ok(expected_last_payload(payload))
}

impl OpLogFile {
    /// Opens the Operation_Log at `path`, creating an empty one if there is
    /// none, and indexes every frame offset without retaining record payloads.
    ///
    /// - [`KernelError::Corrupt`] with the index of the first damaged frame:
    ///   one that fails its CRC32C or doesn't decode as a Stored_Record of a
    ///   Local_Operation_Record, unless it starts an accepted tail; or the
    ///   start of a tail the strict rule refuses. The file is left as it was
    ///   and no sidecar is made.
    /// - [`KernelError::Io`] if the file can't be opened, read or truncated,
    ///   or the sidecar can't be written. If the sidecar can't be written the
    ///   log is left as it was.
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, OpenReport), KernelError> {
        let path = path.as_ref().to_path_buf();
        let opened = frames::open(&path, STRICT_TAIL_RULE, validate_operation)?;
        Ok((
            Self {
                path,
                file: Some(opened.file),
                writable: true,
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
            },
            opened.report,
        ))
    }

    /// [`open`](Self::open), streaming each accepted frame's canonical payload
    /// slice and decoded [`LocalOperationRecord`] to `visit` in a single pass
    /// so decoded records and signature bytes are dropped immediately.
    ///
    /// Frame-level corruption and tail recovery follow [`open`](Self::open)
    /// identically. If `visit` returns an error on some frame, the first such
    /// error is returned in the third tuple element once frame scanning and
    /// recovery complete without frame-level corruption.
    pub fn open_and_stream<E>(
        path: impl AsRef<Path>,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<(Self, OpenReport, Option<E>), KernelError> {
        let path = path.as_ref().to_path_buf();
        let mut position: usize = 0;
        let mut first_err: Option<E> = None;
        let opened = frames::open(&path, STRICT_TAIL_RULE, |body| {
            let (payload, decoded) =
                StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body).ok()?;
            if first_err.is_none()
                && let Err(err) = visit(position, payload, decoded.record)
            {
                first_err = Some(err);
            }
            position = position.saturating_add(1);
            Some(())
        })?;
        Ok((
            Self {
                path,
                file: Some(opened.file),
                writable: true,
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
            },
            opened.report,
            first_err,
        ))
    }

    /// [`open_and_stream`](Self::open_and_stream), resuming from a verified
    /// checkpoint at `start_offset` with known `prefix_frames` and streaming
    /// only frames at or after `start_offset`.
    ///
    /// Returns `Ok(None)` if the file is shorter than `start_offset`, if
    /// `prefix_frames` does not end at `start_offset`, or if the boundary frame
    /// immediately before `start_offset` fails CRC/decoding or
    /// `expected_last_payload`. Callers should fall back to
    /// [`open_and_stream`](Self::open_and_stream) on `Ok(None)`.
    #[doc(hidden)]
    pub fn open_from_offset_and_stream<E>(
        path: impl AsRef<Path>,
        start_offset: u64,
        prefix_frames: Vec<Frame>,
        expected_last_payload: impl FnOnce(&[u8]) -> bool,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<Option<(Self, OpenReport, Option<E>)>, KernelError> {
        let path = path.as_ref().to_path_buf();
        let mut position: usize = prefix_frames.len();
        let mut first_err: Option<E> = None;
        let last_frame = prefix_frames.last().copied();
        let prefix_len = prefix_frames.len();
        let Some(opened) = frames::open_from(
            &path,
            STRICT_TAIL_RULE,
            start_offset,
            prefix_frames,
            |file, _file_len| {
                if start_offset == 0 {
                    return Ok(prefix_len == 0);
                }
                let Some(last) = last_frame else {
                    return Ok(false);
                };
                verify_boundary_frame(file, start_offset, &[last], expected_last_payload)
            },
            |body| {
                let (payload, decoded) =
                    StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
                        .ok()?;
                if first_err.is_none()
                    && let Err(err) = visit(position, payload, decoded.record)
                {
                    first_err = Some(err);
                }
                position = position.saturating_add(1);
                Some(())
            },
        )?
        else {
            return Ok(None);
        };
        Ok(Some((
            Self {
                path,
                file: Some(opened.file),
                writable: true,
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
            },
            opened.report,
            first_err,
        )))
    }

    /// [`open`](Self::open), also returning each accepted frame's decoded
    /// Local_Operation_Record in log order.
    ///
    /// The records are decoded once while the frames are scanned and checked,
    /// without retaining `StoredRecord` payloads or signature bytes in memory.
    /// The recovery and corruption behavior is exactly [`open`]'s.
    pub fn open_with_operations(
        path: impl AsRef<Path>,
    ) -> Result<(Self, OpenReport, Vec<LocalOperationRecord>), KernelError> {
        let mut operations = Vec::new();
        let (log, report, _) = Self::open_and_stream(path, |_, _, op| {
            operations.push(op);
            Ok::<(), std::convert::Infallible>(())
        })?;
        Ok((log, report, operations))
    }

    /// Reads the existing Operation_Log at `path` without changing it: the
    /// same frames [`open`](Self::open) would accept, with the same
    /// [`KernelError::Corrupt`] cases. An accepted tail is left in the file
    /// and reported. [`KernelError::Io`] if the file is missing or can't be
    /// read; it is never created. The result refuses [`append`](Self::append).
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<(Self, ReadReport), KernelError> {
        let path = path.as_ref().to_path_buf();
        let read = frames::read(&path, STRICT_TAIL_RULE, validate_operation)?;
        Ok((
            Self {
                path,
                file: Some(read.file),
                writable: false,
                frames: read.frames,
                end: read.report.unrecovered_tail_offset,
                append_state: AppendState::default(),
            },
            read.report,
        ))
    }

    /// [`open_read_only`](Self::open_read_only), streaming each accepted
    /// frame's canonical payload slice and decoded [`LocalOperationRecord`] to
    /// `visit` in a single pass. The file is never created, written, copied,
    /// or truncated.
    pub fn open_read_only_and_stream<E>(
        path: impl AsRef<Path>,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<(Self, ReadReport, Option<E>), KernelError> {
        let path = path.as_ref().to_path_buf();
        let mut position: usize = 0;
        let mut first_err: Option<E> = None;
        let read = frames::read(&path, STRICT_TAIL_RULE, |body| {
            let (payload, decoded) =
                StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body).ok()?;
            if first_err.is_none()
                && let Err(err) = visit(position, payload, decoded.record)
            {
                first_err = Some(err);
            }
            position = position.saturating_add(1);
            Some(())
        })?;
        Ok((
            Self {
                path,
                file: Some(read.file),
                writable: false,
                frames: read.frames,
                end: read.report.unrecovered_tail_offset,
                append_state: AppendState::default(),
            },
            read.report,
            first_err,
        ))
    }

    /// [`open_read_only_and_stream`](Self::open_read_only_and_stream), resuming
    /// from a verified checkpoint at `start_offset` with known `prefix_frames`
    /// and streaming only frames at or after `start_offset`. Never creates,
    /// writes, copies, or truncates the file.
    ///
    /// Returns `Ok(None)` if the file is shorter than `start_offset`, if
    /// `prefix_frames` does not end at `start_offset`, or if the boundary frame
    /// immediately before `start_offset` fails CRC/decoding or
    /// `expected_last_payload`. Callers should fall back to
    /// [`open_read_only_and_stream`](Self::open_read_only_and_stream) on
    /// `Ok(None)`.
    #[doc(hidden)]
    pub fn open_read_only_from_offset_and_stream<E>(
        path: impl AsRef<Path>,
        start_offset: u64,
        prefix_frames: Vec<Frame>,
        expected_last_payload: impl FnOnce(&[u8]) -> bool,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<Option<(Self, ReadReport, Option<E>)>, KernelError> {
        let path = path.as_ref().to_path_buf();
        let mut position: usize = prefix_frames.len();
        let mut first_err: Option<E> = None;
        let last_frame = prefix_frames.last().copied();
        let prefix_len = prefix_frames.len();
        let Some(read) = frames::read_from(
            &path,
            STRICT_TAIL_RULE,
            start_offset,
            prefix_frames,
            |file, _file_len| {
                if start_offset == 0 {
                    return Ok(prefix_len == 0);
                }
                let Some(last) = last_frame else {
                    return Ok(false);
                };
                verify_boundary_frame(file, start_offset, &[last], expected_last_payload)
            },
            |body| {
                let (payload, decoded) =
                    StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
                        .ok()?;
                if first_err.is_none()
                    && let Err(err) = visit(position, payload, decoded.record)
                {
                    first_err = Some(err);
                }
                position = position.saturating_add(1);
                Some(())
            },
        )?
        else {
            return Ok(None);
        };
        Ok(Some((
            Self {
                path,
                file: Some(read.file),
                writable: false,
                frames: read.frames,
                end: read.report.unrecovered_tail_offset,
                append_state: AppendState::default(),
            },
            read.report,
            first_err,
        )))
    }

    /// Streams newly appended frames starting from `self.end` on an already
    /// open writable log, verifying the boundary frame first. Returns `Ok(None)`
    /// if the file shrank or the boundary frame no longer matches (signaling
    /// the caller to reopen from byte 0).
    #[doc(hidden)]
    pub fn refresh_tail_and_stream<E>(
        &mut self,
        expected_last_payload: impl FnOnce(&[u8]) -> bool,
        mut visit: impl FnMut(usize, &[u8], LocalOperationRecord) -> Result<(), E>,
    ) -> Result<Option<(OpenReport, Option<E>)>, KernelError> {
        if !self.writable {
            return Err(KernelError::InvalidParams(
                "operation log is open read-only",
            ));
        }
        let file = self.file.as_ref().ok_or(KernelError::InvalidParams(
            "operation log file handle is unavailable",
        ))?;
        let file_len = file.metadata()?.len();
        if file_len < self.end {
            return Ok(None);
        }
        if !verify_boundary_frame(file, self.end, &self.frames, expected_last_payload)? {
            return Ok(None);
        }
        let mut position: usize = self.frames.len();
        let mut first_err: Option<E> = None;
        let prefix_frames = self.frames.clone();
        let (frames, end, report) = frames::refresh_from(
            file,
            &self.path,
            STRICT_TAIL_RULE,
            self.end,
            prefix_frames,
            |body| {
                let (payload, decoded) =
                    StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
                        .ok()?;
                if first_err.is_none()
                    && let Err(err) = visit(position, payload, decoded.record)
                {
                    first_err = Some(err);
                }
                position = position.saturating_add(1);
                Some(())
            },
        )?;
        if first_err.is_none() {
            self.frames = frames;
            self.end = end;
        }
        Ok(Some((report, first_err)))
    }

    /// [`open_read_only`](Self::open_read_only), also returning each accepted
    /// frame's decoded Local_Operation_Record in log order.
    ///
    /// The records are decoded once while the frames are scanned and checked,
    /// without retaining `StoredRecord` payloads or signature bytes in memory.
    /// The file is never created, written, copied or truncated.
    pub fn open_read_only_with_operations(
        path: impl AsRef<Path>,
    ) -> Result<(Self, ReadReport, Vec<LocalOperationRecord>), KernelError> {
        let mut operations = Vec::new();
        let (log, report, _) = Self::open_read_only_and_stream(path, |_, _, op| {
            operations.push(op);
            Ok::<(), std::convert::Infallible>(())
        })?;
        Ok((log, report, operations))
    }

    /// Reads the existing Operation_Log at `path` without changing it, for an
    /// audit that needs the good prefix even where [`open_read_only`](Self::open_read_only)
    /// finds corruption. The file is never created, written, copied or
    /// truncated; an accepted tail is left for a writer holding the exclusive
    /// repository lock to recover.
    pub fn scan_read_only_prefix(path: impl AsRef<Path>) -> Result<OpLogPrefix, KernelError> {
        let read = frames::read_prefix(path.as_ref(), STRICT_TAIL_RULE, decode_operation)?;
        Ok(OpLogPrefix {
            records: read.bodies,
            report: read.report,
            corruption: read.corruption,
        })
    }

    /// Single-pass read-only prefix scan returning each good frame as both a
    /// [`SignedRecord<LocalOperationRecord>`] and its already-decoded
    /// [`Payload<LocalOperationRecord>`] without cloning or re-decoding.
    ///
    /// The file is never created, written, copied, or truncated.
    pub fn scan_read_only_prefix_decoded(
        path: impl AsRef<Path>,
    ) -> Result<DecodedOpLogPrefix, KernelError> {
        let read = frames::read_prefix(
            path.as_ref(),
            STRICT_TAIL_RULE,
            decode_signed_operation_entry,
        )?;
        Ok(DecodedOpLogPrefix {
            entries: read.bodies,
            report: read.report,
            corruption: read.corruption,
        })
    }

    /// Appends `record` and flushes it to stable storage before returning.
    ///
    /// [`KernelError::InvalidParams`], with the file unchanged, if the encoded
    /// record is longer than [`MAX_OP_RECORD`] (M2 Requirement 4.10), or if it
    /// isn't a Stored_Record of a Local_Operation_Record that [`open`](Self::open)
    /// would accept, or if the log was opened with
    /// [`open_read_only`](Self::open_read_only). If the write or the sync
    /// fails, the file is cut back to the last acknowledged frame and that
    /// rollback is flushed. If rollback cannot establish the prefix, the error
    /// is [`KernelError::AppendRollbackUncertain`], the in-memory log is
    /// unchanged, and further appends are refused with
    /// [`KernelError::AppendStateUncertain`] until the log is reopened.
    pub fn append(&mut self, record: &StoredRecord) -> Result<(), KernelError> {
        self.append_batch(std::slice::from_ref(record))
    }

    /// Appends every record in `records` as contiguous frames with a single
    /// write and a single `sync_data` flush before returning.
    ///
    /// Every record is encoded and validated before anything is written:
    /// [`KernelError::InvalidParams`], with the file and in-memory log
    /// unchanged, if any encoded record is longer than [`MAX_OP_RECORD`], if
    /// any record isn't a Stored_Record of a Local_Operation_Record that
    /// [`open`](Self::open) would accept, or if the log was opened with
    /// [`open_read_only`](Self::open_read_only). If the write or sync fails,
    /// the file is cut back to the pre-batch offset (`self.end`) and that
    /// rollback is flushed; a rollback failure poisons the log with
    /// [`KernelError::AppendRollbackUncertain`] and refuses further appends
    /// with [`KernelError::AppendStateUncertain`] until reopened.
    pub fn append_batch(&mut self, records: &[StoredRecord]) -> Result<(), KernelError> {
        if !self.writable {
            return Err(KernelError::InvalidParams(
                "operation log is open read-only",
            ));
        }
        let mut file = self.file.take().ok_or(KernelError::InvalidParams(
            "operation log is open read-only",
        ))?;
        let res = self.append_batch_with_io(&mut file, records);
        self.file = Some(file);
        res
    }

    /// Like [`append_batch`](Self::append_batch), but replaces the durability
    /// barrier after writing the batch with `sync_fn` (for example, to publish
    /// sibling metadata files and issue a single coalesced `syncfs` barrier).
    /// Rollback syncs on write/sync failure always use `File::sync_data`.
    pub fn append_batch_with_sync<F>(
        &mut self,
        records: &[StoredRecord],
        sync_fn: F,
    ) -> Result<(), KernelError>
    where
        F: FnMut(&File) -> io::Result<()>,
    {
        if !self.writable {
            return Err(KernelError::InvalidParams(
                "operation log is open read-only",
            ));
        }
        let mut file = self.file.take().ok_or(KernelError::InvalidParams(
            "operation log is open read-only",
        ))?;
        let mut custom = CustomSyncFile {
            file: &mut file,
            sync_fn,
            rolling_back: false,
        };
        let res = self.append_batch_with_io(&mut custom, records);
        self.file = Some(file);
        res
    }

    #[doc(hidden)]
    pub fn append_batch_with_io(
        &mut self,
        io: &mut impl frames::AppendIo,
        records: &[StoredRecord],
    ) -> Result<(), KernelError> {
        let mut bodies = Vec::with_capacity(records.len());
        for record in records {
            let body = record.encode()?;
            if body.len() > MAX_OP_RECORD {
                return Err(KernelError::InvalidParams(
                    "operation record is longer than 64 KiB",
                ));
            }
            if validate_operation(&body).is_none() {
                return Err(KernelError::InvalidParams(
                    "not a stored local operation record",
                ));
            }
            bodies.push(body);
        }
        frames::append_batch(
            io,
            &mut self.frames,
            &mut self.end,
            &mut self.append_state,
            &bodies,
        )?;
        Ok(())
    }

    /// The number of acknowledged frames in this log.
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Whether this log contains no frames.
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// The byte offset immediately after the last acknowledged frame in this log.
    pub fn end_offset(&self) -> u64 {
        self.end
    }

    /// The current on-disk byte length of the log file, queried through the
    /// open file handle when available.
    pub fn file_len(&self) -> Result<u64, KernelError> {
        if let Some(file) = self.file.as_ref() {
            Ok(file.metadata()?.len())
        } else {
            Ok(std::fs::metadata(&self.path)?.len())
        }
    }

    /// The frame offset/length table for every acknowledged frame in this log.
    #[doc(hidden)]
    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    /// Validates and encodes a single `StoredRecord` into a framed oplog byte
    /// sequence (`u32 BE len || body || u32 BE CRC32C`), suitable for writing
    /// a compacted oplog file starting with a `CHECKPOINT` frame.
    #[doc(hidden)]
    pub fn encode_frame_record(record: &StoredRecord) -> Result<Vec<u8>, KernelError> {
        let body = record.encode()?;
        if body.len() > MAX_OP_RECORD {
            return Err(KernelError::InvalidParams(
                "operation record is longer than 64 KiB",
            ));
        }
        if validate_operation(&body).is_none() {
            return Err(KernelError::InvalidParams(
                "not a stored local operation record",
            ));
        }
        frames::encode_frame(&body).map(|(frame, _)| frame)
    }

    /// Decodes an in-memory sequence of complete oplog frames (such as a
    /// decompressed archived oplog prefix) into [`DecodedOpLogEntry`] values.
    #[doc(hidden)]
    pub fn scan_bytes_decoded(bytes: &[u8]) -> Result<Vec<DecodedOpLogEntry>, KernelError> {
        frames::scan_slice(bytes, decode_signed_operation_entry)
    }
    fn read_frame_body<'a>(
        &self,
        position: usize,
        buf: &'a mut Vec<u8>,
    ) -> Result<&'a [u8], KernelError> {
        let frame = self.frames.get(position).ok_or_else(index_out_of_range)?;
        let index = u64::try_from(position).unwrap_or(u64::MAX);
        #[cfg(unix)]
        {
            let file = self.file.as_ref().ok_or(KernelError::InvalidParams(
                "operation log file handle is unavailable",
            ))?;
            frames::read_frame_at_into(file, buf, frame.offset, index, frame.len)
        }
        #[cfg(not(unix))]
        {
            let mut file = regular_file::open(&self.path, false)?;
            file.seek(SeekFrom::Start(frame.offset))?;
            frames::read_frame_into(&mut file, buf, index, frame.len)
        }
    }

    /// Reads and decodes the single [`StoredRecord`] at `position` on demand.
    ///
    /// Returns [`KernelError::InvalidParams`] if `position >= self.len()`, or
    /// [`KernelError::Corrupt`] if the frame fails its CRC32C or decoding.
    pub fn get(&self, position: usize) -> Result<StoredRecord, KernelError> {
        let index = u64::try_from(position).unwrap_or(u64::MAX);
        let mut buf = Vec::new();
        let body = self.read_frame_body(position, &mut buf)?;
        decode_operation(body).ok_or(KernelError::Corrupt { index })
    }

    /// Reads and decodes the single [`LocalOperationRecord`] at `position` on
    /// demand without allocating a buffer for the record's signature bytes.
    ///
    /// Returns [`KernelError::InvalidParams`] if `position >= self.len()`, or
    /// [`KernelError::Corrupt`] if the frame fails its CRC32C or decoding.
    pub fn get_operation(&self, position: usize) -> Result<LocalOperationRecord, KernelError> {
        let index = u64::try_from(position).unwrap_or(u64::MAX);
        let mut buf = Vec::new();
        let body = self.read_frame_body(position, &mut buf)?;
        StoredRecord::decode_borrowed_signed_payload::<LocalOperationRecord>(body)
            .map(|(_, payload)| payload.record)
            .map_err(|_| KernelError::Corrupt { index })
    }

    /// Reads every acknowledged [`StoredRecord`] sequentially from disk in log
    /// order.
    pub fn read_all(&self) -> Result<Vec<StoredRecord>, KernelError> {
        let file = regular_file::open(&self.path, false)?;
        let mut reader = BufReader::with_capacity(frames::SCAN_READ_BUF_CAPACITY, file);
        let mut scratch = Vec::new();
        let mut records = Vec::with_capacity(self.frames.len());
        for (i, frame) in self.frames.iter().enumerate() {
            let index = u64::try_from(i).unwrap_or(u64::MAX);
            let body = frames::read_frame_into(&mut reader, &mut scratch, index, frame.len)?;
            let stored = decode_operation(body).ok_or(KernelError::Corrupt { index })?;
            records.push(stored);
        }
        Ok(records)
    }
}
struct CustomSyncFile<'a, F> {
    file: &'a mut File,
    sync_fn: F,
    rolling_back: bool,
}

impl<F: FnMut(&File) -> io::Result<()>> frames::AppendIo for CustomSyncFile<'_, F> {
    fn seek_to(&mut self, offset: u64) -> io::Result<()> {
        frames::AppendIo::seek_to(self.file, offset)
    }

    fn write_frame(&mut self, frame: &[u8]) -> io::Result<()> {
        frames::AppendIo::write_frame(self.file, frame)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        if self.rolling_back {
            File::sync_data(self.file)
        } else {
            (self.sync_fn)(self.file)
        }
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.rolling_back = true;
        frames::AppendIo::truncate(self.file, len)
    }
}

/// Magic header for compressed `.ord/oplog-archive/*.oplog.lz4` segments.
const OPLOG_ARCHIVE_MAGIC: &[u8; 8] = b"ORDARC\x00\x01";

/// Maximum uncompressed size of a single archived oplog segment (512 MiB).
const MAX_OPLOG_ARCHIVE_UNCOMPRESSED: usize = 512 * 1024 * 1024;

/// Computes the Castagnoli CRC32C checksum of `bytes`.
#[doc(hidden)]
pub fn crc32c_bytes(bytes: &[u8]) -> u32 {
    crc32c::crc32c(bytes)
}

/// Compresses raw framed oplog prefix bytes into a checksummed LZ4 archive
/// (`ORDARC\0\x01 || u64 LE raw_len || u32 LE crc32c(raw) || lz4_block`).
#[doc(hidden)]
pub fn encode_oplog_archive(raw_prefix: &[u8]) -> Result<Vec<u8>, KernelError> {
    if raw_prefix.len() > MAX_OPLOG_ARCHIVE_UNCOMPRESSED {
        return Err(KernelError::InvalidParams(
            "oplog archive prefix exceeds maximum size",
        ));
    }
    let raw_len = u64::try_from(raw_prefix.len())
        .map_err(|_| KernelError::InvalidParams("oplog archive length overflow"))?;
    let crc = crc32c::crc32c(raw_prefix);
    let compressed = lz4_flex::block::compress(raw_prefix);
    let mut out = Vec::with_capacity(
        OPLOG_ARCHIVE_MAGIC
            .len()
            .saturating_add(12)
            .saturating_add(compressed.len()),
    );
    out.extend_from_slice(OPLOG_ARCHIVE_MAGIC);
    out.extend_from_slice(&raw_len.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&compressed);
    Ok(out)
}

/// Decompresses and CRC32C-verifies an archive created by [`encode_oplog_archive`].
#[doc(hidden)]
pub fn decode_oplog_archive(archive: &[u8]) -> Result<Vec<u8>, KernelError> {
    let Some((magic, rest)) = archive.split_first_chunk::<8>() else {
        return Err(KernelError::Corrupt { index: 0 });
    };
    if magic != OPLOG_ARCHIVE_MAGIC {
        return Err(KernelError::Corrupt { index: 0 });
    }
    let Some((len_bytes, rest)) = rest.split_first_chunk::<8>() else {
        return Err(KernelError::Corrupt { index: 0 });
    };
    let Some((crc_bytes, compressed)) = rest.split_first_chunk::<4>() else {
        return Err(KernelError::Corrupt { index: 0 });
    };
    let raw_len = usize::try_from(u64::from_le_bytes(*len_bytes))
        .map_err(|_| KernelError::Corrupt { index: 0 })?;
    if raw_len > MAX_OPLOG_ARCHIVE_UNCOMPRESSED {
        return Err(KernelError::Corrupt { index: 0 });
    }
    let expected_crc = u32::from_le_bytes(*crc_bytes);
    let raw = lz4_flex::block::decompress(compressed, raw_len)
        .map_err(|_| KernelError::Corrupt { index: 0 })?;
    if raw.len() != raw_len || crc32c::crc32c(&raw) != expected_crc {
        return Err(KernelError::Corrupt { index: 0 });
    }
    Ok(raw)
}
