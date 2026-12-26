//! Canonical encoding (Requirement 1) and domain tags (Requirements 2.1, 2.2).
//!
//! Every hashed or signed record is encoded as:
//!
//! - its Domain_Tag: the ASCII tag bytes followed by one zero byte, not
//!   length-prefixed, written first;
//! - then its fields in the fixed order for that record type and version, where
//!   - a byte string is a 4-byte big-endian length followed by the bytes,
//!   - an integer is an 8-byte big-endian unsigned value,
//!   - a list is a 4-byte big-endian item count followed by the items in order,
//!   - an absent field is a zero-length byte string.
//!
//! The [`Decoder`] checks every length and count against the remaining input
//! before using it, so a hostile prefix can't make it allocate the declared
//! size (Requirement 1.10).

use std::fmt;

use crate::error::{DecodeError, KernelError};

/// Most tag bytes kept in [`DecodeError::UnknownRecord`]. Real tags are far shorter.
#[doc(hidden)]
pub const MAX_REPORTED_TAG: usize = 64;

/// A domain tag: `pqvcs/<record type>/v<version>`, written followed by one zero byte.
///
/// Tags are fixed by the kernel; there is no public constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainTag(&'static str);

impl DomainTag {
    /// `pqvcs/blob/v1`
    pub const BLOB: Self = Self("pqvcs/blob/v1");
    /// `pqvcs/chunk/v1`
    pub const CHUNK: Self = Self("pqvcs/chunk/v1");
    /// `pqvcs/manifest/v1`
    pub const FILE_MANIFEST: Self = Self("pqvcs/manifest/v1");
    /// `pqvcs/action/v1`
    pub const ACTION: Self = Self("pqvcs/action/v1");
    /// `pqvcs/envelope/v1`
    pub const ENVELOPE: Self = Self("pqvcs/envelope/v1");
    /// `pqvcs/identity/v1`
    pub const IDENTITY: Self = Self("pqvcs/identity/v1");
    /// `pqvcs/approval/v1`
    pub const APPROVAL: Self = Self("pqvcs/approval/v1");
    /// `pqvcs/delegation/v1`
    pub const DELEGATION: Self = Self("pqvcs/delegation/v1");
    /// `pqvcs/localop/v1`
    pub const LOCAL_OP: Self = Self("pqvcs/localop/v1");
    /// `pqvcs/checkpoint/v1`
    pub const CHECKPOINT: Self = Self("pqvcs/checkpoint/v1");
    /// `pqvcs/logkeycert/v1`
    pub const LOG_KEY_CERT: Self = Self("pqvcs/logkeycert/v1");
    /// `pqvcs/rootdigest/v1`
    pub const ROOT_DIGEST: Self = Self("pqvcs/rootdigest/v1");
    /// `pqvcs/storedentry/v1`
    pub const STORED_ENTRY: Self = Self("pqvcs/storedentry/v1");
    /// `pqvcs/artifactsig/v1`: the on-ramp's signed Artifact_Statement.
    pub const ARTIFACT_SIG: Self = Self("pqvcs/artifactsig/v1");
    /// `pqvcs/artifactsigfile/v1`: the on-ramp's Signature_File container
    /// (neither hashed nor signed).
    pub const ARTIFACT_SIG_FILE: Self = Self("pqvcs/artifactsigfile/v1");
    /// `pqvcs/secretkey/v1`: an exported private key (neither hashed nor signed).
    pub const SECRET_KEY: Self = Self("pqvcs/secretkey/v1");
    /// `pqvcs/tree/v1`: an M2 Tree object.
    pub const TREE: Self = Self("pqvcs/tree/v1");
    /// `pqvcs/change/v1`: an M2 Change object (one Revision).
    pub const CHANGE: Self = Self("pqvcs/change/v1");
    /// `pqvcs/view/v1`: an M2 View object.
    pub const VIEW: Self = Self("pqvcs/view/v1");
    /// `pqvcs/view/v2`: a View object with lightweight tags.
    pub const VIEW_V2: Self = Self("pqvcs/view/v2");
    /// `pqvcs/view/v3`: a View object with named secondary workspaces.
    pub const VIEW_V3: Self = Self("pqvcs/view/v3");
    /// `pqvcs/conflict/v1`: an M2 Conflict object.
    pub const CONFLICT: Self = Self("pqvcs/conflict/v1");
    /// `pqvcs/conflict/v2`: a multi-sided Conflict object.
    pub const CONFLICT_V2: Self = Self("pqvcs/conflict/v2");
    /// `pqvcs/storedrecord/v1`: a signed record as stored in M2's
    /// Operation_Log and run directories (neither hashed nor signed).
    pub const STORED_RECORD: Self = Self("pqvcs/storedrecord/v1");
    /// `pqvcs/publickey/v1`: an M2 signer public key file (neither hashed nor signed).
    pub const PUBLIC_KEY: Self = Self("pqvcs/publickey/v1");
    /// `pqvcs/wcstate/v1`: the CLI's local working-copy cache, never exchanged.
    pub const WC_STATE: Self = Self("pqvcs/wcstate/v1");
    /// `pqvcs/gitcommit/v1`: an M3 Git_Commit_Record object.
    pub const GIT_COMMIT: Self = Self("pqvcs/gitcommit/v1");
    /// `pqvcs/gitsync/v1`: an M3 Git_Sync_Record object.
    pub const GIT_SYNC: Self = Self("pqvcs/gitsync/v1");
    /// `pqvcs/gitlink/v1`: an M3 Git_Link object.
    pub const GIT_LINK: Self = Self("pqvcs/gitlink/v1");
    /// `pqvcs/agent-change-warrant/v1`: an M5 Agent_Change_Warrant signed payload.
    pub const AGENT_CHANGE_WARRANT: Self = Self("pqvcs/agent-change-warrant/v1");
    /// Team-bound signed portable policy bytes.
    pub const HOSTED_POLICY_RELEASE: Self = Self("pqvcs/hosted-policy-release/v2");
    /// `pqvcs/hosted-policy-decision/v1`: signed portable policy decision frames for the M5 hosted-policy boundary.
    pub const HOSTED_POLICY_DECISION: Self = Self("pqvcs/hosted-policy-decision/v1");
    /// `pqvcs/oplog-checkpoint/v1`: a local operation-log compaction checkpoint manifest.
    pub const OPLOG_CHECKPOINT: Self = Self("pqvcs/oplog-checkpoint/v1");

    /// Every tag the kernel defines.
    pub const ALL: [Self; 33] = [
        Self::BLOB,
        Self::CHUNK,
        Self::FILE_MANIFEST,
        Self::ACTION,
        Self::ENVELOPE,
        Self::IDENTITY,
        Self::APPROVAL,
        Self::DELEGATION,
        Self::LOCAL_OP,
        Self::CHECKPOINT,
        Self::LOG_KEY_CERT,
        Self::ROOT_DIGEST,
        Self::STORED_ENTRY,
        Self::ARTIFACT_SIG,
        Self::ARTIFACT_SIG_FILE,
        Self::SECRET_KEY,
        Self::TREE,
        Self::CHANGE,
        Self::VIEW,
        Self::VIEW_V2,
        Self::VIEW_V3,
        Self::CONFLICT,
        Self::CONFLICT_V2,
        Self::STORED_RECORD,
        Self::PUBLIC_KEY,
        Self::WC_STATE,
        Self::GIT_COMMIT,
        Self::GIT_SYNC,
        Self::GIT_LINK,
        Self::AGENT_CHANGE_WARRANT,
        Self::HOSTED_POLICY_RELEASE,
        Self::HOSTED_POLICY_DECISION,
        Self::OPLOG_CHECKPOINT,
    ];

    /// The tag text without the terminating zero byte, for example `pqvcs/blob/v1`.
    pub fn name(&self) -> &'static str {
        self.0
    }
}

/// Builds the canonical encoding of one record. The domain tag is written first.
///
/// A byte string or list longer than `u32::MAX` can't be encoded. The encoder
/// remembers that and [`finish`](Self::finish) returns an error, so callers
/// can chain field writes without checking each one.
pub struct Encoder {
    buf: Vec<u8>,
    overflow: bool,
    /// The first value a record type refused to encode, if any.
    refused: Option<&'static str>,
}

impl fmt::Debug for Encoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("len", &self.buf.len())
            .field("overflow", &self.overflow)
            .field("refused", &self.refused)
            .finish()
    }
}

impl Encoder {
    /// Starts a record: writes the tag bytes and one zero byte.
    pub fn new(tag: DomainTag) -> Self {
        Self::with_capacity(tag, 0)
    }

    /// Like [`new`](Self::new), with room for `capacity` bytes in total, tag
    /// included. A record of known size written into it never makes the
    /// buffer grow, so no reallocation leaves a stale copy behind; secret-key
    /// encodings rely on that (on-ramp Requirement 2.11).
    pub fn with_capacity(tag: DomainTag, capacity: usize) -> Self {
        let name = tag.name().as_bytes();
        let mut buf = Vec::with_capacity(capacity.max(name.len().saturating_add(1)));
        buf.extend_from_slice(name);
        buf.push(0);
        Self {
            buf,
            overflow: false,
            refused: None,
        }
    }

    /// Writes a 4-byte big-endian prefix (a length or a count).
    fn prefix(&mut self, n: usize) -> bool {
        match u32::try_from(n) {
            Ok(n) => {
                self.buf.extend_from_slice(&n.to_be_bytes());
                true
            }
            Err(_) => {
                self.overflow = true;
                false
            }
        }
    }

    /// Writes a byte string: 4-byte big-endian length, then the bytes (Requirement 1.1).
    pub fn bytes(&mut self, b: &[u8]) {
        if self.prefix(b.len()) {
            self.buf.extend_from_slice(b);
        }
    }

    /// Writes the concatenation of `a` and `b` as one byte string: 4-byte
    /// big-endian combined length, then `a`, then `b` (Requirement 1.1).
    pub fn bytes_concat(&mut self, a: &[u8], b: &[u8]) {
        let Some(len) = a.len().checked_add(b.len()) else {
            self.overflow = true;
            return;
        };
        if self.prefix(len) {
            self.buf.reserve(len);
            self.buf.extend_from_slice(a);
            self.buf.extend_from_slice(b);
        }
    }

    /// Writes an integer as 8 bytes, big-endian (Requirement 1.2).
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Writes a list: 4-byte big-endian item count, then each item with `f` (Requirement 1.3).
    pub fn list<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        if self.prefix(items.len()) {
            for item in items {
                f(self, item);
            }
        }
    }

    /// Writes a list from an [`ExactSizeIterator`] without requiring a slice
    /// (Requirement 1.3).
    pub fn list_iter<I>(&mut self, items: I, mut f: impl FnMut(&mut Self, I::Item))
    where
        I: ExactSizeIterator,
    {
        if self.prefix(items.len()) {
            for item in items {
                f(self, item);
            }
        }
    }

    /// Writes an absent field: a zero-length byte string (Requirement 1.4).
    pub fn absent(&mut self) {
        self.bytes(&[]);
    }

    /// Writes an optional byte string: [`absent`](Self::absent) for `None`.
    ///
    /// `Some(&[])` encodes exactly like `None`, so a record type that uses an
    /// optional field must not allow a present empty value.
    pub fn optional(&mut self, b: Option<&[u8]>) {
        self.bytes(b.unwrap_or_default());
    }

    /// Marks the record as one that can't be encoded, for a field value its
    /// record type forbids (for example an empty or over-long on-ramp claim).
    /// [`finish`](Self::finish) then returns [`KernelError::InvalidParams`]
    /// with the first `reason` given, so `encode_fields` can stay infallible.
    pub fn refuse(&mut self, reason: &'static str) {
        self.refused.get_or_insert(reason);
    }

    /// Returns the encoded bytes, or an error if a byte string or list was too
    /// long or a value was [refused](Self::refuse).
    pub fn finish(self) -> Result<Vec<u8>, KernelError> {
        if let Some(reason) = self.refused {
            Err(KernelError::InvalidParams(reason))
        } else if self.overflow {
            Err(KernelError::InvalidParams(
                "byte string or list longer than u32::MAX can't be encoded",
            ))
        } else {
            Ok(self.buf)
        }
    }
}

/// Reads one canonical record. Every read checks the remaining input first.
pub struct Decoder<'a> {
    rest: &'a [u8],
}

impl fmt::Debug for Decoder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("remaining", &self.rest.len())
            .finish()
    }
}

impl<'a> Decoder<'a> {
    /// Smallest encoded size of a byte string item, for [`list`](Self::list).
    pub const MIN_BYTES_LEN: usize = 4;
    /// Encoded size of an integer item, for [`list`](Self::list).
    pub const MIN_U64_LEN: usize = 8;

    /// Reads the domain tag up to and including its zero byte and checks it is `expected`.
    ///
    /// - [`DecodeError::Truncated`] if the input ends inside the expected tag.
    /// - [`DecodeError::UnknownRecord`] for any other tag (Requirement 1.9).
    pub fn new(input: &'a [u8], expected: DomainTag) -> Result<Self, DecodeError> {
        let name = expected.name().as_bytes();
        let unknown = |tag: &[u8]| DecodeError::UnknownRecord {
            tag: tag.get(..MAX_REPORTED_TAG).unwrap_or(tag).to_vec(),
        };
        match input.iter().position(|&b| b == 0) {
            Some(p) => {
                let (tag, rest) = input.split_at_checked(p).ok_or(DecodeError::Truncated)?;
                // `rest` starts with the zero byte found at `p`.
                let rest = rest.get(1..).ok_or(DecodeError::Truncated)?;
                if tag == name {
                    Ok(Self { rest })
                } else {
                    Err(unknown(tag))
                }
            }
            // No terminator yet: a cut-off copy of the expected tag is truncated
            // input; anything else is a tag the kernel doesn't define.
            None if name.starts_with(input) => Err(DecodeError::Truncated),
            None => Err(unknown(input)),
        }
    }

    /// Takes exactly `n` bytes, or fails with [`DecodeError::Truncated`].
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, rest) = self
            .rest
            .split_at_checked(n)
            .ok_or(DecodeError::Truncated)?;
        self.rest = rest;
        Ok(head)
    }

    /// Reads a 4-byte big-endian prefix.
    fn prefix(&mut self) -> Result<u32, DecodeError> {
        let b = self.take(4)?;
        let arr: [u8; 4] = b.try_into().map_err(|_| DecodeError::Truncated)?;
        Ok(u32::from_be_bytes(arr))
    }

    /// Reads a byte string. The length is checked against the remaining input
    /// before use; [`DecodeError::LengthExceedsInput`] if it doesn't fit.
    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.prefix()?).map_err(|_| DecodeError::LengthExceedsInput)?;
        let (b, rest) = self
            .rest
            .split_at_checked(len)
            .ok_or(DecodeError::LengthExceedsInput)?;
        self.rest = rest;
        Ok(b)
    }

    /// Reads an optional byte string: `None` if it is absent (zero length).
    pub fn optional(&mut self) -> Result<Option<&'a [u8]>, DecodeError> {
        let b = self.bytes()?;
        Ok(if b.is_empty() { None } else { Some(b) })
    }

    /// Reads an 8-byte big-endian integer.
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take(8)?;
        let arr: [u8; 8] = b.try_into().map_err(|_| DecodeError::Truncated)?;
        Ok(u64::from_be_bytes(arr))
    }

    /// Reads a list, decoding each item with `f`.
    ///
    /// `min_item_len` is the smallest number of bytes one encoded item can take
    /// ([`MIN_BYTES_LEN`](Self::MIN_BYTES_LEN) for a byte string,
    /// [`MIN_U64_LEN`](Self::MIN_U64_LEN) for an integer, the sum of its
    /// fields' minimums for a compound item). The count times this minimum is
    /// checked against the remaining input before anything is allocated;
    /// [`DecodeError::CountExceedsInput`] if it can't fit (Requirement 1.10).
    /// A minimum of zero is treated as one.
    pub fn list<T>(
        &mut self,
        min_item_len: usize,
        f: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let count = usize::try_from(self.prefix()?).map_err(|_| DecodeError::CountExceedsInput)?;
        self.list_items(count, min_item_len, f)
    }

    /// Reads a list like [`list`](Self::list), but rejects a count above
    /// `max_count` before allocating for it. The offending value is reported as
    /// [`DecodeError::InvalidValue`] in `field`.
    pub fn list_bounded<T>(
        &mut self,
        max_count: usize,
        field: &'static str,
        min_item_len: usize,
        f: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let count = usize::try_from(self.prefix()?).map_err(|_| DecodeError::CountExceedsInput)?;
        if count > max_count {
            return Err(DecodeError::InvalidValue { field });
        }
        self.list_items(count, min_item_len, f)
    }

    /// Reads a list's item count and validates that `count * min_item_len.max(1)`
    /// fits in the remaining input, without allocating a `Vec`.
    pub fn list_len(&mut self, min_item_len: usize) -> Result<usize, DecodeError> {
        let count = usize::try_from(self.prefix()?).map_err(|_| DecodeError::CountExceedsInput)?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or(DecodeError::CountExceedsInput)?;
        if needed > self.rest.len() {
            return Err(DecodeError::CountExceedsInput);
        }
        Ok(count)
    }

    /// Reads `count` already-decoded list items after the input-fit check.
    fn list_items<T>(
        &mut self,
        count: usize,
        min_item_len: usize,
        mut f: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or(DecodeError::CountExceedsInput)?;
        if needed > self.rest.len() {
            return Err(DecodeError::CountExceedsInput);
        }
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(f(self)?);
        }
        Ok(items)
    }

    /// Whether all input bytes have been consumed.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Ends the record: [`DecodeError::TrailingBytes`] if any input is left (Requirement 1.7).
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

/// A record type with a canonical encoding.
pub trait Canonical: Sized {
    /// The record type's domain tag, written first.
    const TAG: DomainTag;

    /// The canonical bytes, starting with [`TAG`](Self::TAG).
    ///
    /// Fails only if a byte string or list is longer than `u32::MAX`.
    fn encode(&self) -> Result<Vec<u8>, KernelError>;

    /// Parses canonical bytes. Rejects any other tag, truncated input and trailing bytes.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError>;
}
