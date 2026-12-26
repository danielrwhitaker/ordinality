//! File-backed append-only log storage (Requirements 9.7, 9.8).
//!
//! One file. Each entry is one frame:
//!
//! ```text
//! u32 BE length || STORED_ENTRY canonical bytes || u32 BE CRC32C of those bytes
//! ```
//!
//! The frame code is shared with M2's Operation_Log in [`super::frames`]
//! (M2 Requirement 4.7); this file keeps M1's tail rule unchanged.
//!
//! [`append`](LogStorage::append) writes the frame and calls `sync_data`
//! before it returns, so an acknowledged entry is on stable storage.
//!
//! **Recovery.** [`FileLogStorage::open`] reads the frames in order. The bytes
//! after the last good frame are an *unacknowledged tail* if they are any of:
//!
//! - an incomplete frame;
//! - a complete final frame that fails its CRC;
//! - entirely zero bytes. Some filesystems leave a zero-filled tail after
//!   power loss, and a zero-length frame has CRC32C 0, so it would otherwise
//!   pass its CRC.
//!
//! **`open` never deletes bytes.** Before it truncates an unacknowledged
//! tail, it copies the tail to a sidecar file next to the log, named
//! `<log file name>.discarded-<unix-ms>-<offset>` (`offset` is where the tail
//! started; if that name is taken, the time is moved on by a millisecond until
//! it is free). It syncs the sidecar and its directory, and only then
//! truncates the log. If the sidecar can't be written, `open` returns the I/O
//! error and leaves the log untouched. The tail is reported in [`OpenReport`].
//! On Windows there is no portable way to sync a directory, so only the
//! sidecar file itself is synced there.
//!
//! A frame that fails its CRC but has non-zero bytes after it, or doesn't
//! decode and isn't followed by an all-zero tail, is damage rather than a
//! torn write. `open` returns [`KernelError::Corrupt`] with the frame's index
//! and changes nothing: no truncation and no sidecar.
//!
//! CRC32C detects torn writes only. Integrity comes from the hash chain. A
//! length prefix damaged in a non-final frame so that it points past the end
//! of the file can't be told apart from a torn final frame, so it takes the
//! tail path. The log is cut back to the frame before it, and the sidecar
//! keeps every byte of the cut-off region. (M2's Operation_Log uses a
//! stricter rule for this case; see [`super::frames`].)
use std::fs::File;
use std::io::BufReader;
#[cfg(not(unix))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};

use super::frames::{self, frame_index, AppendState, Frame, OpenReport, TailRule};
use super::{index_out_of_range, LogStorage, StoredEntry};
use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::regular_file;

/// A log in one append-only file.
#[derive(Debug)]
pub struct FileLogStorage {
    path: PathBuf,
    file: File,
    frames: Vec<Frame>,
    /// Where the next frame goes: the end of the last acknowledged frame.
    #[doc(hidden)]
    pub end: u64,
    append_state: AppendState,
}

impl FileLogStorage {
    /// Opens the log at `path`, creating an empty file if there is none.
    ///
    /// An unacknowledged tail is copied to a sidecar file, then truncated away
    /// and reported. Nothing is deleted without a copy. See the module
    /// documentation for what counts as unacknowledged.
    ///
    /// - [`KernelError::Corrupt`] with the index of the first damaged frame
    ///   that is not part of an unacknowledged tail. The file is left as it
    ///   was and no sidecar is made.
    /// - [`KernelError::Io`] if the file can't be opened, read or truncated,
    ///   or the sidecar can't be written. If the sidecar can't be written the
    ///   log file is left as it was.
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, OpenReport), KernelError> {
        let path = path.as_ref().to_path_buf();
        let opened = frames::open(&path, TailRule::M1, |body| {
            StoredEntry::decode(body).ok().map(|_| ())
        })?;
        Ok((
            Self {
                path,
                file: opened.file,
                frames: opened.frames,
                end: opened.end,
                append_state: AppendState::default(),
            },
            opened.report,
        ))
    }

    /// [`open`](Self::open), also returning each accepted frame's decoded
    /// [`StoredEntry`] in log order.
    ///
    /// Entries are decoded once while the frames are scanned and checked, so
    /// replaying callers such as [`ActionLog::open_file`](super::ActionLog::open_file)
    /// do not reopen the file or re-check CRC32C a second time. Recovery and
    /// corruption behavior is identical to [`open`](Self::open).
    pub fn open_with_entries(
        path: impl AsRef<Path>,
    ) -> Result<(Self, OpenReport, Vec<StoredEntry>), KernelError> {
        let path = path.as_ref().to_path_buf();
        let frames::Opened {
            file,
            frames,
            end,
            bodies,
            report,
        } = frames::open(&path, TailRule::M1, |body| StoredEntry::decode(body).ok())?;
        Ok((
            Self {
                path,
                file,
                frames,
                end,
                append_state: AppendState::default(),
            },
            report,
            bodies,
        ))
    }
}
impl LogStorage for FileLogStorage {
    /// Writes the frame and `sync_data`s it before returning. If the write or
    /// the sync fails, the file is cut back to the last acknowledged frame and
    /// that rollback is flushed. If rollback cannot establish the prefix, the
    /// error is [`KernelError::AppendRollbackUncertain`], the in-memory log is
    /// unchanged, and further appends are refused with
    /// [`KernelError::AppendStateUncertain`] until the log is reopened.
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
        self.append_batch(std::slice::from_ref(stored))
    }

    fn append_batch(&mut self, entries: &[StoredEntry]) -> Result<(), KernelError> {
        frames::append_batch_with(
            &mut self.file,
            &mut self.frames,
            &mut self.end,
            &mut self.append_state,
            entries,
            StoredEntry::encoded_len_hint,
            |entry, buf| Ok(entry.encode_into(buf)?),
        )
    }

    fn len(&self) -> u64 {
        frame_index(&self.frames)
    }

    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        let frame = usize::try_from(index)
            .ok()
            .and_then(|i| self.frames.get(i))
            .ok_or_else(index_out_of_range)?;
        let mut buf = Vec::new();
        #[cfg(unix)]
        let body =
            frames::read_frame_at_into(&self.file, &mut buf, frame.offset, index, frame.len)?;
        #[cfg(not(unix))]
        let body = {
            let mut file = regular_file::open(&self.path, false)?;
            file.seek(SeekFrom::Start(frame.offset))?;
            frames::read_frame_into(&mut file, &mut buf, index, frame.len)?
        };
        StoredEntry::decode(body).map_err(|_| KernelError::Corrupt { index })
    }

    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
        // Frames are contiguous from the start of the file.
        let mut reader = match regular_file::open(&self.path, false) {
            Ok(f) => BufReader::with_capacity(frames::SCAN_READ_BUF_CAPACITY, f),
            Err(e) => return Box::new(std::iter::once(Err(e.into()))),
        };
        let mut scratch = Vec::new();
        let mut failed = false;
        Box::new(self.frames.iter().enumerate().map_while(move |(i, frame)| {
            if failed {
                return None;
            }
            let index = u64::try_from(i).unwrap_or(u64::MAX);
            let entry = frames::read_frame_into(&mut reader, &mut scratch, index, frame.len)
                .and_then(|body| {
                    StoredEntry::decode(body).map_err(|_| KernelError::Corrupt { index })
                });
            failed = entry.is_err();
            Some(entry)
        }))
    }
}
