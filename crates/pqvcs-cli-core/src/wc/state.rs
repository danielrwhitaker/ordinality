//! The WC_State cache, `pqvcs/wcstate/v1` (Requirements 8.7, 8.9, 8.10,
//! 8.12, 10.5; design.md, "Data Models").
//!
//! `.ord/wc-state` holds, for each path the last Snapshot or Checkout saw,
//! what the Working_Copy_Change's Tree has there and what the disk had: its
//! size and modification time, and its content where that differs from the
//! Tree. It is a local file, never exchanged, and only a cache for normal
//! paths. Unmaterialized_Paths, Pending_Paths and written conflict files are
//! known only from it, so a damaged file is an error, never read as empty.
//!
//! Encoding, after the tag: written time (u64 ms), then a list sorted by path
//! of: path (bytes, `/`-separated), state (u64: 1 normal, 2 unmaterialized,
//! 3 pending, 4 symlink stored as file, 5 conflict written), Tree_Entry kind
//! (u64), target Object_ID, disk content Object_ID (absent unless it differs
//! from the target), size (u64), modification time (u64 ns), reason (bytes).
//!
//! Interpretations of the Data Models row, which leaves these open:
//! - A Pending_Path whose wanted state is "no entry" (a removal that failed)
//!   has kind 0 and an absent target. No other state may.
//! - A written conflict file's disk content is absent when Checkout wrote no
//!   file (a binary conflict whose current side is absent).
//! - The reason is non-empty for unmaterialized and pending paths and empty
//!   for the others.

use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use pqvcs_kernel::encoding::{Canonical, Decoder, DomainTag, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{check_entry_name, EntryKind};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::repo::Repo;
use crate::temp_name;

mod journal;
mod records;

pub use journal::WcStateDelta;
pub use records::{FlatEntries, WcRecords};

#[cfg(test)]
use journal::JOURNAL_MAX_FRAMES;
use journal::{
    encode_frame, encode_header, replay_journal, JournalMeta, JOURNAL_FILE_NAME, JOURNAL_HEADER_LEN,
};

/// The cache's file name in `.ord`.
pub const FILE_NAME: &str = "wc-state";

/// Reasons recorded for Unmaterialized_Paths and Pending_Paths that don't
/// come from [`crate::wc::portable::Problem::reason`].
pub mod reason {
    /// The target's Domain_Tag is not an object kind this build reads (Requirement 3.4).
    pub const UNSUPPORTED_KIND: &[u8] = b"unsupported object kind";
    /// The target's kind doesn't fit the entry's kind (Requirement 3.6).
    pub const KIND_MISMATCH: &[u8] = b"kind mismatch";
    /// The file to replace or remove is read-only (Requirement 9.11).
    pub const READ_ONLY: &[u8] = b"read-only file";
    /// Another program held the file through every retry (Requirement 9.5).
    pub const IN_USE: &[u8] = b"file in use";
}

/// How far a record's written time must be past a file's modification time
/// before Snapshot trusts the record without reading the file when strong
/// sub-second fingerprint metadata is unavailable (Requirement 8.7).
pub const FAST_PATH_MARGIN_NS: u64 = 2_000_000_000;

/// Minimum margin (1 ms) that `written_ms` must be past both `mtime_ns` and
/// `ctime_ns` before Snapshot trusts a matching sub-second Unix
/// [`WcFingerprint`] without reading the file.
pub const FINGERPRINT_FAST_PATH_MARGIN_NS: u64 = 1_000_000;

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// A Tree_Entry without its name: what a path holds in a Tree.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// The entry's kind.
    pub kind: EntryKind,
    /// The entry's target.
    pub target: ObjectId,
}

/// What a path is on disk compared with the Working_Copy_Change's Tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathState {
    /// State 1: the disk holds `entry` (a file, an executable file, a symlink
    /// or a submodule; submodule records decode for import's WC_State carry-over).
    Normal(Entry),
    /// State 2: Checkout couldn't write `entry` here; nothing it wrote is on
    /// disk. Snapshot keeps the entry unchanged (Requirement 8.9).
    Unmaterialized {
        /// The Tree's entry, of any kind (a directory keeps its whole Tree).
        entry: Entry,
        /// Why, such as [`reason::KIND_MISMATCH`] or a portability reason.
        reason: Vec<u8>,
    },
    /// State 3: Checkout couldn't replace or remove the file here. Snapshot
    /// keeps `wanted` while the disk still holds `disk` (Requirement 8.12).
    Pending {
        /// The entry Checkout wanted; `None` when it wanted the path removed.
        wanted: Option<Entry>,
        /// The content on disk when the path became pending.
        disk: ObjectId,
        /// Why, such as [`reason::READ_ONLY`] or [`reason::IN_USE`].
        reason: Vec<u8>,
    },
    /// State 4: a symlink written as a plain file holding its target, because
    /// the platform refused the link (Requirement 10.5). `target` is the
    /// symlink entry's blob, which is also the file's content.
    SymlinkAsFile {
        /// The symlink entry's target blob.
        target: ObjectId,
    },
    /// State 5: Checkout wrote a conflict file for the Conflict object
    /// `conflict`. Snapshot keeps the conflict entry while the disk holds
    /// `written` (Requirement 8.10).
    ConflictWritten {
        /// The conflict entry's target.
        conflict: ObjectId,
        /// The written file's content; `None` when Checkout wrote no file.
        written: Option<ObjectId>,
    },
}

impl PathState {
    /// The state's number in the encoding.
    pub fn code(&self) -> u64 {
        match self {
            Self::Normal(_) => 1,
            Self::Unmaterialized { .. } => 2,
            Self::Pending { .. } => 3,
            Self::SymlinkAsFile { .. } => 4,
            Self::ConflictWritten { .. } => 5,
        }
    }

    /// The Tree_Entry the Working_Copy_Change's Tree has for this path, or
    /// `None` for a Pending_Path that Checkout wanted removed.
    pub fn entry(&self) -> Option<Entry> {
        self.entry_ref().map(|(kind, target)| Entry {
            kind,
            target: target.clone(),
        })
    }

    /// Borrowed equivalent of [`Self::entry`]: returns the entry's kind and
    /// target [`ObjectId`] without cloning.
    pub fn entry_ref(&self) -> Option<(EntryKind, &ObjectId)> {
        match self {
            Self::Normal(e) | Self::Unmaterialized { entry: e, .. } => Some((e.kind, &e.target)),
            Self::Pending { wanted, .. } => wanted.as_ref().map(|e| (e.kind, &e.target)),
            Self::SymlinkAsFile { target } => Some((EntryKind::Symlink, target)),
            Self::ConflictWritten { conflict, .. } => Some((EntryKind::Conflict, conflict)),
        }
    }

    /// What the disk holds when it is as this record left it: `None` when
    /// nothing was written there (unmaterialized, or a conflict with no file).
    pub fn disk_content(&self) -> Option<&ObjectId> {
        match self {
            Self::Normal(e) => Some(&e.target),
            Self::Unmaterialized { .. } => None,
            Self::Pending { disk, .. } => Some(disk),
            Self::SymlinkAsFile { target } => Some(target),
            Self::ConflictWritten { written, .. } => written.as_ref(),
        }
    }
}

/// Strong platform file fingerprint metadata recorded alongside `size` and
/// `mtime_ns` in local `.ord/wc-state` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WcFingerprint {
    /// Strong Unix file fingerprint metadata (`stat` / `fstat`, tag `1`).
    Unix {
        /// Device ID (`st_dev`).
        dev: u64,
        /// Inode number (`st_ino`).
        ino: u64,
        /// Status-change time in ns since the Unix epoch (`st_ctime` /
        /// `st_ctime_nsec`), or 0 when unknown or before the epoch.
        ctime_ns: u64,
        /// Raw file mode bits (`st_mode`).
        mode: u32,
    },
    /// Strong Windows file fingerprint metadata (`GetFileInformationByHandle`,
    /// tag `2`).
    Windows {
        /// Volume serial number (`dwVolumeSerialNumber`).
        volume_serial: u32,
        /// 64-bit file index (`(nFileIndexHigh << 32) | nFileIndexLow`).
        file_index: u64,
        /// Creation time in ns since the Unix epoch (`ftCreationTime`), or 0
        /// when unknown or before the epoch.
        creation_time_ns: u64,
        /// Raw non-reparse regular file attributes (`dwFileAttributes`).
        file_attributes: u32,
    },
}

/// One path's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WcRecord {
    /// The path's state and entries.
    pub state: PathState,
    /// The disk file's size in bytes when recorded (0 when nothing is on disk).
    pub size: u64,
    /// The disk file's modification time in ns since the Unix epoch when
    /// recorded; 0 when unknown, which never matches (see [`mtime_ns`]).
    pub mtime_ns: u64,
    /// Strong platform file fingerprint metadata (`Unix` or `Windows`) when
    /// captured, or `None` when unavailable or decoded from records without
    /// fingerprint metadata.
    pub fingerprint: Option<WcFingerprint>,
}

/// The decoded `.ord/wc-state` (with any active `.ord/wc-state.journal`
/// deltas replayed onto it).
#[derive(Debug, Clone, Default)]
pub struct WcState {
    /// When the records were taken, in ms since the Unix epoch: the time a
    /// Snapshot or Checkout started looking at the disk.
    pub written_ms: u64,
    /// The records, sorted by `/`-separated path.
    pub records: WcRecords,
    /// On-disk base generation and active journal metadata, populated on load
    /// or save so incremental delta appends avoid re-reading `.ord/wc-state`.
    journal_meta: Option<JournalMeta>,
}

impl PartialEq for WcState {
    fn eq(&self, other: &Self) -> bool {
        self.written_ms == other.written_ms && self.records == other.records
    }
}

impl Eq for WcState {}

/// A file's modification time in ns since the Unix epoch, or 0 when the
/// platform doesn't give one or it is before the epoch.
pub fn mtime_ns(meta: &Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// Strong Unix file fingerprint metadata from `meta`, or `None` on non-Unix
/// platforms.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub fn fingerprint_of_metadata(meta: &Metadata) -> Option<WcFingerprint> {
    use std::os::unix::fs::MetadataExt;
    let ctime_sec = meta.ctime();
    let ctime_nsec = meta.ctime_nsec();
    let ctime_ns = if ctime_sec < 0 || ctime_nsec < 0 {
        0
    } else {
        (ctime_sec as u64)
            .checked_mul(1_000_000_000)
            .and_then(|s| s.checked_add(ctime_nsec as u64))
            .unwrap_or(0)
    };
    Some(WcFingerprint::Unix {
        dev: meta.dev(),
        ino: meta.ino(),
        ctime_ns,
        mode: meta.mode(),
    })
}

/// Strong Unix file fingerprint metadata from `meta`, or `None` on non-Unix
/// platforms (use [`fingerprint_of_path`] on Windows, where `Metadata` does
/// not expose `GetFileInformationByHandle` volume serial or file index).
#[cfg(not(unix))]
pub fn fingerprint_of_metadata(_meta: &Metadata) -> Option<WcFingerprint> {
    None
}

/// Captures a strong platform file fingerprint for a regular file at `path`
/// without following symlinks or Windows reparse points.
pub fn fingerprint_of_path(path: &Path) -> Option<WcFingerprint> {
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(path).ok()?;
        meta.file_type()
            .is_file()
            .then(|| fingerprint_of_metadata(&meta))
            .flatten()
    }
    #[cfg(windows)]
    {
        crate::windows_file_info::regular_file_info_for_path(path)
            .ok()
            .flatten()
            .map(|info| info.wc_fingerprint())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        None
    }
}

/// The path of `.ord/wc-state` for this workspace.
pub fn path(repo: &Repo) -> PathBuf {
    repo.workspace_dir().join(FILE_NAME)
}

/// The path of `.ord/wc-state.journal`.
pub fn journal_path(repo: &Repo) -> PathBuf {
    repo.dir().join(JOURNAL_FILE_NAME)
}

/// The journal path corresponding to an explicit base `wc-state` file path.
pub(crate) fn journal_path_for(base_file: &Path) -> PathBuf {
    let mut os = base_file.as_os_str().to_os_string();
    os.push(".journal");
    PathBuf::from(os)
}

impl WcState {
    /// An empty cache taken at `written_ms`.
    pub fn new(written_ms: u64) -> Self {
        Self {
            written_ms,
            records: WcRecords::new(),
            journal_meta: None,
        }
    }

    /// Constructs a [`WcState`] from `written_ms` and `records`.
    pub fn from_parts(written_ms: u64, records: WcRecords) -> Self {
        Self {
            written_ms,
            records,
            journal_meta: None,
        }
    }

    /// Reads `.ord/wc-state` (replaying any active `.ord/wc-state.journal`).
    /// A missing file is an empty cache (a repository before its first
    /// Snapshot). A file that doesn't decode is an error: reading it as empty
    /// would record its Unmaterialized_Paths as deleted.
    pub fn load(repo: &Repo) -> Result<Self, CliError> {
        Self::load_from(&path(repo))
    }

    /// Reads `.ord/wc-state` (replaying any active `.ord/wc-state.journal`),
    /// returning `None` when the base file does not yet exist on disk.
    pub fn load_optional(repo: &Repo) -> Result<Option<Self>, CliError> {
        Self::load_from_optional(&path(repo))
    }

    /// [`load`](Self::load) from an explicit file.
    pub fn load_from(file: &Path) -> Result<Self, CliError> {
        Ok(Self::load_from_optional(file)?.unwrap_or_default())
    }

    /// [`load_optional`](Self::load_optional) from an explicit file, replaying
    /// any matching sibling `.journal` file transparently.
    pub fn load_from_optional(file: &Path) -> Result<Option<Self>, CliError> {
        #[cfg(any(test, debug_assertions))]
        note_load();
        let bytes = match fs::read(file) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CliError::io(file, e)),
        };
        let mut state = Self::decode(&bytes).map_err(|e| {
            CliError::corrupt_local_metadata(file, format!("corrupt wc-state: {e}"))
        })?;
        let base_len = bytes.len() as u64;
        let base_written_ms = state.written_ms;
        let base_crc32c = pqvcs_kernel::crc32c(&bytes);

        let jpath = journal_path_for(file);
        let (journal_exists, journal_len, journal_frames, needs_compaction) = match fs::read(&jpath)
        {
            Ok(jbytes) => {
                match replay_journal(&mut state, base_len, base_written_ms, base_crc32c, &jbytes) {
                    Ok(Some(replay)) => {
                        (true, replay.valid_len, replay.frames, replay.truncated_tail)
                    }
                    Ok(None) => (false, 0, 0, false),
                    Err(e) => {
                        return Err(CliError::corrupt_local_metadata(
                            jpath,
                            format!("corrupt wc-state journal: {e}"),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (false, 0, 0, false),
            Err(e) => return Err(CliError::io(jpath, e)),
        };

        state.journal_meta = Some(JournalMeta {
            base_len,
            base_written_ms,
            base_crc32c,
            journal_exists,
            journal_len,
            journal_frames,
            needs_compaction,
        });
        Ok(Some(state))
    }

    /// Whether the active `.ord/wc-state.journal` had a truncated or damaged
    /// tail frame that was discarded during replay and needs compaction on the
    /// next write.
    pub fn journal_had_truncated_tail(&self) -> bool {
        self.journal_meta.is_some_and(|meta| meta.needs_compaction)
    }

    /// Writes `.ord/wc-state` atomically: a new temporary file in `.ord`,
    /// written and flushed, renamed over the old file, any superseded
    /// `.ord/wc-state.journal` removed, then the directory flushed. A crash
    /// leaves the old file or the new one, never a mix.
    pub fn save(&self, repo: &Repo) -> Result<(), CliError> {
        self.save_to(repo.workspace_dir())
    }

    /// [`save`](Self::save) into the directory `dir`.
    pub fn save_to(&self, dir: &Path) -> Result<(), CliError> {
        let _ = self.save_base_to(dir)?;
        Ok(())
    }

    fn save_base_to(&self, dir: &Path) -> Result<JournalMeta, CliError> {
        let bytes = self.encode()?;
        let base_len = bytes.len() as u64;
        let base_crc32c = pqvcs_kernel::crc32c(&bytes);
        let target = dir.join(FILE_NAME);
        let (temp, mut file) =
            temp_name::create_prefixed_temp_file(dir, temp_name::WC_STATE_TEMP_PREFIX)
                .map_err(|(path, source)| CliError::io(path, source))?;
        let written = file.write_all(&bytes);
        drop(file);
        let renamed =
            written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &target));
        if let Err(e) = renamed {
            // Best effort: the temporary file is ours and useless now.
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(target, e));
        }
        let jpath = dir.join(JOURNAL_FILE_NAME);
        match fs::remove_file(&jpath) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(CliError::io(jpath, e)),
        }
        Ok(JournalMeta {
            base_len,
            base_written_ms: self.written_ms,
            base_crc32c,
            journal_exists: false,
            journal_len: 0,
            journal_frames: 0,
            needs_compaction: false,
        })
    }

    /// Persists `self` to `.ord/`, appending a checksummed delta frame to
    /// `.ord/wc-state.journal` when `delta` is `Some` and compaction thresholds
    /// are not exceeded, or performing an atomic base compaction otherwise.
    pub fn save_with_delta(
        &mut self,
        repo: &Repo,
        delta: Option<&WcStateDelta>,
    ) -> Result<(), CliError> {
        self.save_with_delta_to(repo.dir(), delta)
    }

    /// [`save_with_delta`](Self::save_with_delta) into the directory `dir`.
    pub fn save_with_delta_to(
        &mut self,
        dir: &Path,
        delta: Option<&WcStateDelta>,
    ) -> Result<(), CliError> {
        let (Some(delta), Some(meta)) = (delta, self.journal_meta) else {
            self.journal_meta = Some(self.save_base_to(dir)?);
            return Ok(());
        };
        let frame = encode_frame(delta)?;
        if meta.should_compact(frame.len()) {
            self.journal_meta = Some(self.save_base_to(dir)?);
            return Ok(());
        }
        let jpath = dir.join(JOURNAL_FILE_NAME);
        if meta.journal_exists {
            match OpenOptions::new().append(true).open(&jpath) {
                Ok(mut file) => {
                    file.write_all(&frame)
                        .map_err(|e| CliError::io(jpath.as_path(), e))?;
                    self.journal_meta = Some(JournalMeta {
                        journal_exists: true,
                        journal_len: meta.journal_len.saturating_add(frame.len() as u64),
                        journal_frames: meta.journal_frames.saturating_add(1),
                        ..meta
                    });
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    // Journal vanished externally; fall back to atomic base compaction.
                    self.journal_meta = Some(self.save_base_to(dir)?);
                    return Ok(());
                }
                Err(e) => return Err(CliError::io(jpath, e)),
            }
        }
        // Creating a new journal file: write header + first frame to a staging
        // temp file and atomically rename. As a rebuildable cache, it relies on
        // the oplog durability boundary instead of blocking fsyncs.
        let header = encode_header(meta.base_len, meta.base_written_ms, meta.base_crc32c);
        let (temp, mut file) =
            temp_name::create_prefixed_temp_file(dir, temp_name::WC_STATE_JOURNAL_TEMP_PREFIX)
                .map_err(|(path, source)| CliError::io(path, source))?;
        let written = file
            .write_all(&header)
            .and_then(|()| file.write_all(&frame));
        drop(file);
        let renamed =
            written.and_then(|()| pqvcs_kernel::atomic_rename::rename_with_retry(&temp, &jpath));
        if let Err(e) = renamed {
            let _ = fs::remove_file(&temp);
            return Err(CliError::io(jpath, e));
        }
        self.journal_meta = Some(JournalMeta {
            journal_exists: true,
            journal_len: (JOURNAL_HEADER_LEN as u64).saturating_add(frame.len() as u64),
            journal_frames: 1,
            ..meta
        });
        Ok(())
    }

    /// Whether `rec` may be trusted without reading the file at `written_ms`,
    /// given the file's current `size`, `mtime_ns`, and platform
    /// [`WcFingerprint`] (Requirement 8.7).
    ///
    /// On Unix with sub-second timestamps, a matching [`WcFingerprint::Unix`]
    /// (`dev`, `ino`, `ctime_ns`, `mode`) allows trusting the record once
    /// `written_ms` is at least [`FINGERPRINT_FAST_PATH_MARGIN_NS`] past both
    /// `mtime_ns` and `ctime_ns`. When either fingerprint is absent, or when
    /// timestamps have coarse whole-second granularity (`mtime_ns` and
    /// `ctime_ns` are both whole seconds), this falls back to
    /// [`FAST_PATH_MARGIN_NS`]. A mismatched fingerprint is never trusted.
    pub fn is_fresh_at(
        written_ms: u64,
        rec: &WcRecord,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) -> bool {
        if rec.size != size || rec.mtime_ns != mtime_ns || rec.mtime_ns == 0 {
            return false;
        }
        let Some(taken) = written_ms.checked_mul(1_000_000) else {
            return false;
        };
        match (rec.fingerprint, fingerprint) {
            (Some(recorded), Some(current)) => {
                if recorded != current {
                    return false;
                }
                match recorded {
                    WcFingerprint::Unix { ctime_ns, .. }
                        if ctime_ns != 0
                            && (!rec.mtime_ns.is_multiple_of(NANOS_PER_SEC)
                                || !ctime_ns.is_multiple_of(NANOS_PER_SEC)) =>
                    {
                        let latest = rec.mtime_ns.max(ctime_ns);
                        latest
                            .checked_add(FINGERPRINT_FAST_PATH_MARGIN_NS)
                            .is_some_and(|needed| taken >= needed)
                    }
                    _ => rec
                        .mtime_ns
                        .checked_add(FAST_PATH_MARGIN_NS)
                        .is_some_and(|needed| taken >= needed),
                }
            }
            (None, _) | (_, None) => rec
                .mtime_ns
                .checked_add(FAST_PATH_MARGIN_NS)
                .is_some_and(|needed| taken >= needed),
        }
    }

    /// Whether `rec` may be trusted without reading the file, given the
    /// file's current `size`, `mtime_ns`, and platform [`WcFingerprint`]
    /// (Requirement 8.7). The caller also compares the kind.
    pub fn is_fresh(
        &self,
        rec: &WcRecord,
        size: u64,
        mtime_ns: u64,
        fingerprint: Option<WcFingerprint>,
    ) -> bool {
        Self::is_fresh_at(self.written_ms, rec, size, mtime_ns, fingerprint)
    }
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

fn encode_opt_id(e: &mut Encoder, id: Option<&ObjectId>) {
    match id {
        Some(id) => id.encode_into(e),
        None => e.absent(),
    }
}

/// Reads an Object_ID or an absent one (a single empty byte string).
fn decode_opt_id(d: &mut Decoder<'_>) -> Result<Option<ObjectId>, DecodeError> {
    let name = d.bytes()?;
    if name.is_empty() {
        return Ok(None);
    }
    let alg = HashAlgorithm::from_name(name).ok_or(invalid("object id algorithm"))?;
    let digest = d.bytes()?;
    ObjectId::from_digest(alg, digest)
        .map(Some)
        .map_err(|_| invalid("object id digest"))
}

/// Every component of `path` is a valid Tree_Entry name.
fn check_path(path: &[u8]) -> Result<(), DecodeError> {
    path.split(|&b| b == b'/').try_for_each(check_entry_name)
}

/// Smallest encoded record: an empty path, an absent target, an absent disk
/// content and an empty reason (4 bytes each), and four u64s (8 bytes each).
const MIN_RECORD_LEN: usize = 48;

impl Canonical for WcState {
    const TAG: DomainTag = DomainTag::WC_STATE;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.written_ms);
        e.list_iter(self.records.iter(), |e, (path, rec)| {
            e.bytes(path);
            e.u64(rec.state.code());
            let entry = rec.state.entry_ref();
            e.u64(entry.map_or(0, |(kind, _)| kind.code()));
            encode_opt_id(e, entry.map(|(_, target)| target));
            let disk = match &rec.state {
                PathState::Pending { disk, .. } => Some(disk),
                PathState::ConflictWritten { written, .. } => written.as_ref(),
                _ => None,
            };
            encode_opt_id(e, disk);
            e.u64(rec.size);
            e.u64(rec.mtime_ns);
            match &rec.state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    e.bytes(reason);
                }
                _ => e.bytes(b""),
            }
        });
        if self.records.values().any(|rec| rec.fingerprint.is_some()) {
            e.list_iter(self.records.values(), |e, rec| match rec.fingerprint {
                Some(WcFingerprint::Unix {
                    dev,
                    ino,
                    ctime_ns,
                    mode,
                }) => {
                    e.u64(1);
                    e.u64(dev);
                    e.u64(ino);
                    e.u64(ctime_ns);
                    e.u64(u64::from(mode));
                }
                Some(WcFingerprint::Windows {
                    volume_serial,
                    file_index,
                    creation_time_ns,
                    file_attributes,
                }) => {
                    e.u64(2);
                    e.u64(u64::from(volume_serial));
                    e.u64(file_index);
                    e.u64(creation_time_ns);
                    e.u64(u64::from(file_attributes));
                }
                None => e.u64(0),
            });
        }
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for paths that aren't strictly ascending
    /// or hold an invalid name, an undefined state or kind, or fields that
    /// don't fit the state (see the module notes).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let written_ms = d.u64()?;
        let count = d.list_len(MIN_RECORD_LEN)?;
        let mut records = WcRecords::with_capacity(count);
        let mut order_ok = true;
        for _ in 0..count {
            let path = d.bytes()?;
            check_path(path)?;
            let code = d.u64()?;
            let kind = d.u64()?;
            let target = decode_opt_id(&mut d)?;
            let disk = decode_opt_id(&mut d)?;
            let size = d.u64()?;
            let mtime_ns = d.u64()?;
            let reason = d.bytes()?.to_vec();
            let entry = match (EntryKind::from_code(kind), target) {
                (Some(kind), Some(target)) => Some(Entry { kind, target }),
                (None, None) if kind == 0 => None,
                _ => return Err(invalid("wc-state entry")),
            };
            let state = decode_state(code, entry, disk, reason)?;
            if !records.push_decoded(
                path,
                WcRecord {
                    state,
                    size,
                    mtime_ns,
                    fingerprint: None,
                },
            ) {
                order_ok = false;
            }
        }
        if !d.is_empty() {
            let fp_count = d.list_len(Decoder::MIN_U64_LEN)?;
            if fp_count != records.len() {
                return Err(invalid("wc-state fingerprints"));
            }
            let mut any_some = false;
            for rec in records.values_mut() {
                let fp = match d.u64()? {
                    0 => None,
                    1 => {
                        let dev = d.u64()?;
                        let ino = d.u64()?;
                        let ctime_ns = d.u64()?;
                        let mode = u32::try_from(d.u64()?)
                            .map_err(|_| invalid("wc-state fingerprint mode"))?;
                        any_some = true;
                        Some(WcFingerprint::Unix {
                            dev,
                            ino,
                            ctime_ns,
                            mode,
                        })
                    }
                    2 => {
                        let volume_serial = u32::try_from(d.u64()?)
                            .map_err(|_| invalid("wc-state fingerprint volume_serial"))?;
                        let file_index = d.u64()?;
                        let creation_time_ns = d.u64()?;
                        let file_attributes = u32::try_from(d.u64()?)
                            .map_err(|_| invalid("wc-state fingerprint file_attributes"))?;
                        any_some = true;
                        Some(WcFingerprint::Windows {
                            volume_serial,
                            file_index,
                            creation_time_ns,
                            file_attributes,
                        })
                    }
                    _ => return Err(invalid("wc-state fingerprint")),
                };
                rec.fingerprint = fp;
            }
            if !any_some {
                return Err(invalid("wc-state fingerprints"));
            }
        }
        d.finish()?;
        if !order_ok {
            return Err(invalid("wc-state path order"));
        }
        Ok(Self {
            written_ms,
            records,
            journal_meta: None,
        })
    }
}

fn decode_state(
    code: u64,
    entry: Option<Entry>,
    disk: Option<ObjectId>,
    reason: Vec<u8>,
) -> Result<PathState, DecodeError> {
    let bad = || invalid("wc-state record");
    let has_reason = matches!(code, 2 | 3);
    if has_reason == reason.is_empty() {
        return Err(bad());
    }
    Ok(match (code, entry, disk) {
        (1, Some(e), None)
            if matches!(
                e.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Submodule
            ) =>
        {
            PathState::Normal(e)
        }
        (2, Some(entry), None) => PathState::Unmaterialized { entry, reason },
        (3, wanted, Some(disk)) => PathState::Pending {
            wanted,
            disk,
            reason,
        },
        (4, Some(e), None) if e.kind == EntryKind::Symlink => {
            PathState::SymlinkAsFile { target: e.target }
        }
        (5, Some(e), written) if e.kind == EntryKind::Conflict => PathState::ConflictWritten {
            conflict: e.target,
            written,
        },
        _ => return Err(bad()),
    })
}

#[cfg(any(test, debug_assertions))]
std::thread_local! {
    static LOAD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, debug_assertions))]
fn note_load() {
    LOAD_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Resets the test-only `WC_State` load counter to zero.
#[cfg(any(test, debug_assertions))]
pub fn reset_load_count() {
    LOAD_COUNT.with(|c| c.set(0));
}

/// Returns the number of `WC_State` loads recorded on the current thread.
#[cfg(any(test, debug_assertions))]
pub fn load_count() -> usize {
    LOAD_COUNT.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_fingerprints;
