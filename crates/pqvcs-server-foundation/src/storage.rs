//! Bounded, portable storage abstraction.
//!
//! `StorageFs` is deliberately not `std::fs`. It is a small compare-and-publish
//! boundary that a host adapter can implement with ordinary files, a storage
//! service, or a deterministic simulation. Paths are validated relative byte
//! paths; adapters must map them under one configured root and must not treat
//! them as host paths directly.

use crate::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_error::error::{
    BackendError, BackendErrorKind, DomainError, RefusalReason, StorageFailure,
};

/// Maximum number of path segments accepted by [`StoragePath`].
pub const MAX_STORAGE_SEGMENTS: usize = 16;
/// Maximum length of one path segment in bytes.
pub const MAX_STORAGE_SEGMENT_BYTES: usize = 128;
/// Maximum encoded storage-path length in bytes.
pub const MAX_STORAGE_PATH_BYTES: usize = 1024;
/// Default maximum object size accepted by [`BoundedStorageFs`].
pub const DEFAULT_MAX_OBJECT_BYTES: usize = 16_777_216;

/// A relative storage path made of nonempty non-traversing byte segments.
///
/// The empty path is the storage root and is valid for `sync_dir` only. File
/// operations validate that the path is not root at the adapter boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct StoragePath {
    segments: Vec<Vec<u8>>,
    encoded_len: usize,
}

impl StoragePath {
    /// The storage root.
    pub fn root() -> Self {
        Self {
            segments: Vec::new(),
            encoded_len: 0,
        }
    }

    /// Parses `/`-separated relative path bytes. Empty input is the root.
    ///
    /// Rejects absolute-looking leading separators, empty segments, `.` and
    /// `..`, backslash, NUL and ASCII control bytes. Validation is byte-wise
    /// so behavior does not change between Linux and Windows adapters.
    pub fn parse(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.is_empty() {
            return Ok(Self::root());
        }
        if bytes.len() > MAX_STORAGE_PATH_BYTES {
            return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
        }
        let mut segments = Vec::new();
        for segment in bytes.split(|byte| *byte == b'/') {
            if segment.is_empty()
                || segment == b"."
                || segment == b".."
                || segment.len() > MAX_STORAGE_SEGMENT_BYTES
                || segment
                    .iter()
                    .any(|byte| *byte == b'\\' || *byte == 0 || *byte < 0x20)
            {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
            segments.push(segment.to_vec());
            if segments.len() > MAX_STORAGE_SEGMENTS {
                return Err(DomainError::refused(RefusalReason::InvalidStoragePath));
            }
        }
        Ok(Self::from_valid_segments(segments))
    }

    fn from_valid_segments(segments: Vec<Vec<u8>>) -> Self {
        let segment_bytes = segments
            .iter()
            .fold(0usize, |total, segment| total.saturating_add(segment.len()));
        let separators = segments.len().saturating_sub(1);
        Self {
            segments,
            encoded_len: segment_bytes.saturating_add(separators),
        }
    }

    /// Whether this is the storage root.
    pub fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// Path segments in order.
    pub fn segments(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.segments.iter().map(Vec::as_slice)
    }

    /// Encoded relative-path length in bytes.
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// The parent directory, or root when this path has no parent.
    pub fn parent(&self) -> Self {
        let mut segments = self.segments.clone();
        segments.pop();
        Self::from_valid_segments(segments)
    }

    /// Whether `self` begins with all segments of `prefix`.
    pub fn starts_with(&self, prefix: &Self) -> bool {
        self.segments.starts_with(&prefix.segments)
    }

    /// Encodes the path with `/` separators. The root encodes as empty bytes.
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len);
        for (index, segment) in self.segments.iter().enumerate() {
            if index != 0 {
                out.push(b'/');
            }
            out.extend_from_slice(segment);
        }
        out
    }
}

/// A fencing token supplied by the lease or epoch machinery outside the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FenceToken(u64);

impl FenceToken {
    /// Wraps a token value.
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The token value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Atomic publication precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishMode {
    /// Publish only if no object exists at the path.
    NoReplace,
    /// Replace only if the current object has exactly this generation and
    /// fence token. Both comparisons are mandatory; neither is a hint.
    ReplaceExpected {
        /// Expected current generation.
        generation: u64,
        /// Expected current fence token.
        fence: FenceToken,
    },
}

/// Receipt for a successful atomic publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishReceipt {
    /// Generation assigned to the newly published object.
    pub generation: u64,
    /// Fence token now associated with the object.
    pub fence: FenceToken,
}

/// Current compare-and-publish metadata for one stored object.
///
/// The generation and fence are opaque ordering values. A caller uses them
/// only as the preconditions of a later [`PublishMode::ReplaceExpected`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageObjectMetadata {
    /// Current object generation.
    pub generation: u64,
    /// Fence token currently associated with the object.
    pub fence: FenceToken,
}

/// Per-item outcome of [`StorageFs::create_exclusive_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateExclusiveOutcome {
    /// A new object was created at the path.
    Created,
    /// An object already existed at the path and was left untouched.
    AlreadyExists,
}

/// The bounded storage contract used by the sans-I/O core.
///
/// Implementations must preserve these semantics:
///
/// - `read_at` writes at most `buf.len()` bytes and returns the count written;
///   a short count at end of object is valid.
/// - `create_exclusive` fails with [`StorageFailure::AlreadyExists`] rather
///   than replacing or truncating an existing object.
/// - `publish` is atomic with respect to readers and honors [`PublishMode`]
///   comparisons before replacement.
/// - `sync_dir` makes prior creates and publishes in that directory durable
///   before returning success.
pub trait StorageFs {
    /// Maximum buffer size accepted by one `read_at` call.
    fn max_read_bytes(&self) -> usize {
        usize::MAX
    }

    /// Maximum object size supported by this adapter.
    fn max_object_bytes(&self) -> usize {
        DEFAULT_MAX_OBJECT_BYTES
    }

    /// Reads bytes at `offset` into `buf`, returning the count read.
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure>;

    /// Returns the current compare-and-publish metadata for `path`.
    ///
    /// Metadata reads are linearized with byte reads and publications. A
    /// compare-and-publish update must sample metadata before reading object
    /// bytes; if another writer wins before publication, the generation or
    /// fence comparison fails and the update can be retried.
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure>;

    /// Creates a new object with exactly `bytes`, never replacing an object.
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure>;

    /// Creates multiple new objects exclusively, never replacing an existing
    /// object.
    ///
    /// Returns one [`CreateExclusiveOutcome`] per input item in input order.
    /// An existing object at one path is reported as
    /// [`CreateExclusiveOutcome::AlreadyExists`] rather than aborting the
    /// batch, allowing callers to verify existing immutable bytes and fail
    /// closed on conflicts. Any other storage failure aborts the call and is
    /// returned as `Err`.
    ///
    /// The default implementation loops over [`StorageFs::create_exclusive`].
    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        let mut outcomes = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            match self.create_exclusive(path, bytes) {
                Ok(()) => outcomes.push(CreateExclusiveOutcome::Created),
                Err(StorageFailure::AlreadyExists) => {
                    outcomes.push(CreateExclusiveOutcome::AlreadyExists);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(outcomes)
    }

    /// Atomically publishes `bytes` under the no-replace or compare-and-replace
    /// precondition selected by `mode`.
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure>;

    /// Durably synchronizes the named directory. [`StoragePath::root`] names
    /// the adapter root.
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure>;

    /// Lists stored object paths matching `prefix` (all stored paths when
    /// `prefix` is [`StoragePath::root`]), returning at most `max_entries`
    /// paths in deterministic [`StoragePath`] order.
    ///
    /// Adapters that do not support prefix listing return `Ok(None)` so callers
    /// can fall back to explicit probing. Adapters that do support prefix
    /// listing must return [`StorageFailure::BoundsExceeded`] if more than
    /// `max_entries` paths match `prefix`.
    fn list_prefix(
        &mut self,
        _prefix: &StoragePath,
        _max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        Ok(None)
    }
}

/// Byte and path limits enforced before any storage backend is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageBounds {
    max_read_bytes: usize,
    max_object_bytes: usize,
    max_path_bytes: usize,
}

impl StorageBounds {
    /// Constructs nonzero bounds.
    pub fn new(
        max_read_bytes: usize,
        max_object_bytes: usize,
        max_path_bytes: usize,
    ) -> Result<Self, DomainError> {
        if max_read_bytes == 0 || max_object_bytes == 0 || max_path_bytes == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_read_bytes,
                max_object_bytes,
                max_path_bytes,
            })
        }
    }

    /// Conservative defaults suitable for interface tests, not a production sizing.
    pub fn interface_default() -> Self {
        Self {
            max_read_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
            max_path_bytes: MAX_STORAGE_PATH_BYTES,
        }
    }

    /// Maximum bytes accepted for one read.
    pub const fn max_read_bytes(self) -> usize {
        self.max_read_bytes
    }

    /// Maximum bytes accepted for one created or published object.
    pub const fn max_object_bytes(self) -> usize {
        self.max_object_bytes
    }

    /// Maximum encoded path bytes.
    pub const fn max_path_bytes(self) -> usize {
        self.max_path_bytes
    }
}

/// A storage adapter wrapper that enforces [`StorageBounds`] before dispatch.
///
/// This wrapper is deliberately part of the core: a backend must not be given
/// an oversized read, object or path even when the backend itself is trusted.
#[derive(Debug, Clone)]
pub struct BoundedStorageFs<T> {
    inner: T,
    bounds: StorageBounds,
}

impl<T> BoundedStorageFs<T> {
    /// Wraps `inner` with `bounds`.
    pub const fn new(inner: T, bounds: StorageBounds) -> Self {
        Self { inner, bounds }
    }

    /// The configured bounds.
    pub const fn bounds(&self) -> StorageBounds {
        self.bounds
    }

    /// Borrows the wrapped adapter.
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Mutably borrows the wrapped adapter.
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    fn check_path(&self, path: &StoragePath) -> Result<(), StorageFailure> {
        if path.encoded_len() > self.bounds.max_path_bytes() {
            return Err(StorageFailure::BoundsExceeded);
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn check_file_path(&self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.check_path(path)?;
        if path.is_root() {
            return Err(StorageFailure::InvalidPath);
        }
        Ok(())
    }

    fn check_object(&self, bytes: &[u8]) -> Result<(), StorageFailure> {
        if bytes.len() > self.bounds.max_object_bytes() {
            return Err(StorageFailure::BoundsExceeded);
        }
        Ok(())
    }
}

impl<T: SeamAdapter> SeamAdapter for BoundedStorageFs<T> {
    const ADAPTER_KIND: AdapterKind = T::ADAPTER_KIND;
}

impl<T: StorageFs> StorageFs for BoundedStorageFs<T> {
    fn max_read_bytes(&self) -> usize {
        self.bounds.max_read_bytes()
    }

    fn max_object_bytes(&self) -> usize {
        self.bounds.max_object_bytes()
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        self.check_file_path(path)?;
        if buf.len() > self.bounds.max_read_bytes() {
            return Err(StorageFailure::BoundsExceeded);
        }
        let count = self.inner.read_at(path, offset, buf)?;
        if count > buf.len() {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        Ok(count)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        self.check_file_path(path)?;
        self.inner.stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.check_file_path(path)?;
        self.check_object(bytes)?;
        self.inner.create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        for (path, bytes) in items {
            self.check_file_path(path)?;
            self.check_object(bytes)?;
        }
        let outcomes = self.inner.create_exclusive_batch(items)?;
        if outcomes.len() != items.len() {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        Ok(outcomes)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.check_file_path(path)?;
        self.check_object(bytes)?;
        self.inner.publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.check_path(path)?;
        self.inner.sync_dir(path)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        self.check_path(prefix)?;
        let Some(entries) = self.inner.list_prefix(prefix, max_entries)? else {
            return Ok(None);
        };
        if entries.len() > max_entries {
            return Err(StorageFailure::Backend(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        Ok(Some(entries))
    }
}

/// How [`StorageFailure::OutOfRange`] is treated during [`read_bounded_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum OutOfRangePolicy {
    /// Propagate `StorageFailure::OutOfRange` as an error.
    Error,
    /// Treat `StorageFailure::OutOfRange` as EOF only after at least one byte
    /// has been read (`offset != options.start_offset`).
    EofAfterStart,
    /// Treat `StorageFailure::OutOfRange` as EOF at any offset.
    EofAlways,
}

impl<T: StorageFs + ?Sized> StorageFs for &mut T {
    fn max_read_bytes(&self) -> usize {
        (**self).max_read_bytes()
    }

    fn max_object_bytes(&self) -> usize {
        (**self).max_object_bytes()
    }

    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        (**self).read_at(path, offset, buf)
    }

    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        (**self).stat(path)
    }

    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        (**self).create_exclusive(path, bytes)
    }

    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        (**self).create_exclusive_batch(items)
    }

    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        (**self).publish(path, bytes, mode)
    }

    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        (**self).sync_dir(path)
    }

    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        (**self).list_prefix(prefix, max_entries)
    }
}

/// Explicit configuration for [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedReadOptions {
    /// Byte offset to begin reading from.
    pub start_offset: u64,
    /// Optional maximum total bytes to read from `start_offset`.
    pub max_bytes: Option<usize>,
    /// Preferred per-call chunk size in bytes.
    pub chunk_bytes: usize,
    /// Optional initial chunk size in bytes for the first read call before
    /// escalating to `chunk_bytes` after the first full chunk read.
    pub initial_chunk_bytes: Option<usize>,
    /// Whether to clamp `chunk_bytes` to `storage.max_read_bytes()`.
    pub clamp_to_adapter_max: bool,
    /// When `true` and `max_bytes` is `Some(limit)`, stop cleanly once `limit`
    /// bytes have been read instead of treating additional bytes as an error.
    pub stop_at_limit: bool,
    /// When `true`, treat a short read (`0 < count < chunk.len()`) as EOF.
    pub stop_on_short_read: bool,
    /// How `StorageFailure::OutOfRange` is handled.
    pub out_of_range: OutOfRangePolicy,
    /// When `true`, halve the chunk size (down to 1) and retry on
    /// `StorageFailure::BoundsExceeded`.
    pub halve_on_bounds_exceeded: bool,
}

impl BoundedReadOptions {
    /// Constructs standard options starting at offset 0 with `chunk_bytes` and
    /// `max_bytes`, stopping only on `count == 0`, with no adapter clamping,
    /// prefix stop, `OutOfRange` EOF, or halving retry.
    pub const fn new(chunk_bytes: usize, max_bytes: Option<usize>) -> Self {
        Self {
            start_offset: 0,
            max_bytes,
            chunk_bytes,
            initial_chunk_bytes: None,
            clamp_to_adapter_max: false,
            stop_at_limit: false,
            stop_on_short_read: false,
            out_of_range: OutOfRangePolicy::Error,
            halve_on_bounds_exceeded: false,
        }
    }
}

/// Successful output of [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedReadOutput {
    /// Bytes read from the object.
    pub bytes: Vec<u8>,
    /// Effective chunk size in bytes after any `BoundsExceeded` halving retry.
    pub effective_chunk_bytes: usize,
}

/// Typed failure returned by [`read_bounded_object`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedReadError {
    /// `StorageFailure::NotFound` occurred at the initial read (`bytes.is_empty()`
    /// and `offset == options.start_offset`).
    NotFoundAtStart,
    /// `StorageFailure::NotFound` occurred after one or more bytes were already read.
    NotFoundMidRead,
    /// Effective read chunk size was zero (`chunk_bytes == 0` or clamped adapter
    /// `max_read_bytes() == 0`).
    ZeroReadBound,
    /// Object exceeded `max_bytes` or total length addition overflowed `usize`.
    SizeLimitExceeded {
        /// Bytes accumulated before the overflowing read.
        bytes_read: usize,
    },
    /// Byte offset arithmetic overflowed `u64` or read count could not convert to `u64`.
    OffsetOverflow {
        /// Offset prior to the overflowing addition.
        offset: u64,
    },
    /// Adapter returned a byte count greater than the supplied buffer length.
    ProtocolCountViolation {
        /// Bytes accumulated before the invalid read.
        bytes_read: usize,
    },
    /// Underlying storage failure.
    Storage(StorageFailure),
}

/// Reads an object (or bounded prefix/tail) from `storage` using chunked
/// [`StorageFs::read_at`] calls configured by `options`.
#[doc(hidden)]
pub fn read_bounded_object<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    options: BoundedReadOptions,
) -> Result<BoundedReadOutput, BoundedReadError> {
    let mut scratch = Vec::new();
    read_bounded_object_with_scratch(storage, path, options, &mut scratch)
}

/// Reads an object (or bounded prefix/tail) from `storage` using chunked
/// [`StorageFs::read_at`] calls configured by `options`, reusing `scratch` as
/// the per-chunk read buffer across calls.
#[doc(hidden)]
pub fn read_bounded_object_with_scratch<S: StorageFs + ?Sized>(
    storage: &mut S,
    path: &StoragePath,
    options: BoundedReadOptions,
    scratch: &mut Vec<u8>,
) -> Result<BoundedReadOutput, BoundedReadError> {
    let mut bytes = Vec::new();
    let mut offset = options.start_offset;
    let mut chunk_size = options
        .initial_chunk_bytes
        .map_or(options.chunk_bytes, |initial| {
            initial.min(options.chunk_bytes)
        });
    let mut pending_escalation = chunk_size < options.chunk_bytes;

    loop {
        if options.stop_at_limit
            && let Some(limit) = options.max_bytes
            && bytes.len() >= limit
        {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }

        let mut buf_len = if options.clamp_to_adapter_max {
            chunk_size.min(storage.max_read_bytes())
        } else {
            chunk_size
        };
        if options.stop_at_limit
            && let Some(limit) = options.max_bytes
        {
            buf_len = buf_len.min(limit.saturating_sub(bytes.len()));
        }
        if buf_len == 0 {
            return Err(BoundedReadError::ZeroReadBound);
        }

        if scratch.len() < buf_len {
            if scratch.is_empty() && scratch.capacity() == 0 {
                *scratch = vec![0u8; buf_len];
            } else {
                scratch.resize(buf_len, 0);
            }
        }
        let Some(chunk) = scratch.get_mut(..buf_len) else {
            return Err(BoundedReadError::ZeroReadBound);
        };
        let count = match storage.read_at(path, offset, chunk) {
            Ok(count) => count,
            Err(StorageFailure::BoundsExceeded)
                if options.halve_on_bounds_exceeded && chunk_size > 1 =>
            {
                chunk_size = chunk_size.saturating_div(2).max(1);
                pending_escalation = false;
                continue;
            }
            Err(StorageFailure::NotFound) if offset == options.start_offset && bytes.is_empty() => {
                return Err(BoundedReadError::NotFoundAtStart);
            }
            Err(StorageFailure::NotFound) => return Err(BoundedReadError::NotFoundMidRead),
            Err(StorageFailure::OutOfRange) => match options.out_of_range {
                OutOfRangePolicy::EofAlways => {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
                OutOfRangePolicy::EofAfterStart if offset != options.start_offset => {
                    return Ok(BoundedReadOutput {
                        bytes,
                        effective_chunk_bytes: chunk_size,
                    });
                }
                OutOfRangePolicy::Error | OutOfRangePolicy::EofAfterStart => {
                    return Err(BoundedReadError::Storage(StorageFailure::OutOfRange));
                }
            },
            Err(failure) => return Err(BoundedReadError::Storage(failure)),
        };

        if count > buf_len {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        }
        if count == 0 {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }
        if let Some(limit) = options.max_bytes {
            let next_len =
                bytes
                    .len()
                    .checked_add(count)
                    .ok_or(BoundedReadError::SizeLimitExceeded {
                        bytes_read: bytes.len(),
                    })?;
            if next_len > limit {
                return Err(BoundedReadError::SizeLimitExceeded {
                    bytes_read: bytes.len(),
                });
            }
        }
        let Some(source) = scratch.get(..count) else {
            return Err(BoundedReadError::ProtocolCountViolation {
                bytes_read: bytes.len(),
            });
        };
        let count_u64 =
            u64::try_from(count).map_err(|_| BoundedReadError::OffsetOverflow { offset })?;
        let next_offset = offset
            .checked_add(count_u64)
            .ok_or(BoundedReadError::OffsetOverflow { offset })?;

        bytes
            .try_reserve(count)
            .map_err(|_| BoundedReadError::Storage(StorageFailure::BoundsExceeded))?;
        bytes.extend_from_slice(source);
        offset = next_offset;

        if options.stop_on_short_read && count < buf_len {
            return Ok(BoundedReadOutput {
                bytes,
                effective_chunk_bytes: chunk_size,
            });
        }
        if pending_escalation && count == buf_len {
            chunk_size = options.chunk_bytes;
            pending_escalation = false;
        }
    }
}

/// Storage seam extended with `(generation, fence)` metadata reads for floor custody.
pub trait FloorStorageFs: StorageFs {
    /// Returns `(generation, fence)` for an existing object.
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure>;
}

impl<T: FloorStorageFs> FloorStorageFs for BoundedStorageFs<T> {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        self.check_file_path(path)?;
        self.inner().object_metadata(path)
    }
}

impl<T: FloorStorageFs + ?Sized> FloorStorageFs for &mut T {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        (**self).object_metadata(path)
    }
}

/// Durable storage seam for staged and published hosted proof archive packages.
pub trait HostedArchiveStore: std::fmt::Debug {
    /// Stages the complete package beside its final subject.
    fn stage_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure>;
    /// Flushes the staged package bytes.
    fn sync_staged_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Independently reads the complete staged package.
    fn read_staged_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Publishes the staged package only when the subject is absent.
    /// Returns `false` on a lost no-replace race.
    fn publish_package_no_replace(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure>;
    /// Synchronizes the parent namespace entry after publication.
    fn sync_package_parent(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Independently reads the complete published package.
    fn read_published_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Purges the package for an approved expiry deletion job.
    fn delete_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        proof_id: &[u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Publishes an immutable export package only when absent (or identical).
    /// Returns `false` on a lost no-replace race with different bytes.
    fn publish_export_no_replace(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure>;
    /// Independently reads the complete published export package by its digest.
    fn read_export_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure>;
    /// Purges a published export package for an approved expiry deletion job.
    fn delete_export_package(
        &mut self,
        scope: &pqvcs_wire::hosted_enrollment::HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure>;
}

#[cfg(test)]
mod tests;
