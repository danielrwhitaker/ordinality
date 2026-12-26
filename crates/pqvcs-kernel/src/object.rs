//! Stored object kinds: M1's blobs, chunks and file manifests (Requirement
//! 4.4), and M2's Trees, Changes, Views and Conflicts ([`crate::history`],
//! M2 Requirement 2.11).
//!
//! Field order (design.md, Data Models):
//!
//! - **Blob** (`pqvcs/blob/v1`): content (bytes).
//! - **Chunk** (`pqvcs/chunk/v1`): content (bytes).
//! - **FileManifest** (`pqvcs/manifest/v1`): chunker ID (bytes), min, avg,
//!   max (u64 each), normalization (u64), total length (u64), chunks
//!   (list of: Object_ID, length u64).
//!
//! Decoding checks structure and value ranges only. Whether a manifest's
//! lengths add up, and whether its chunks exist, is checked when the file is
//! read (task 3.3).

use std::io;

use crate::chunk::ChunkerParams;
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::git::{GitCommitRecord, GitLink, GitSyncRecord};
use crate::hash::ObjectId;
use crate::history::{Change, Conflict, MultiConflict, Tree, View};
use crate::record::{AgentChangeWarrant, OpLogCheckpoint, Payload, Signable};

/// A whole small file (under the 1 MiB chunking threshold).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// The file's bytes.
    pub content: Vec<u8>,
}

/// One content-defined chunk of a large file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// The chunk's bytes.
    pub content: Vec<u8>,
}

/// The ordered list of chunks that make up a large file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    /// The chunker that produced the chunks, for example `fastcdc-2020`.
    pub chunker_id: String,
    /// The chunker parameters used.
    pub params: ChunkerParams,
    /// The file length in bytes.
    pub total_length: u64,
    /// Each chunk's Object_ID and length, in file order.
    pub chunks: Vec<(ObjectId, u64)>,
}

/// Fixed 19-byte canonical header length for [`DomainTag::CHUNK`]:
/// `b"pqvcs/chunk/v1\0"` (15 bytes) followed by a 4-byte big-endian payload length.
#[doc(hidden)]
pub const CHUNK_HEADER_LEN: usize = 19;

/// Builds the canonical 19-byte [`DomainTag::CHUNK`] header for a payload of
/// `content_len` bytes, matching [`Encoder::bytes`].
///
/// Returns [`KernelError::InvalidParams`] if `content_len` exceeds `u32::MAX`.
#[doc(hidden)]
pub fn chunk_header(content_len: usize) -> Result<[u8; CHUNK_HEADER_LEN], KernelError> {
    let len = u32::try_from(content_len).map_err(|_| {
        KernelError::InvalidParams("byte string or list longer than u32::MAX can't be encoded")
    })?;
    let [b0, b1, b2, b3] = len.to_be_bytes();
    Ok([
        b'p', b'q', b'v', b'c', b's', b'/', b'c', b'h', b'u', b'n', b'k', b'/', b'v', b'1', 0, b0,
        b1, b2, b3,
    ])
}

/// Exact encoded size for a single-bytes record (`tag`, NUL, 4-byte length, `content`),
/// or `0` if `content_len` exceeds `u32::MAX` (so `Encoder::bytes` reports
/// [`KernelError::InvalidParams`] without an oversized allocation).
#[doc(hidden)]
pub fn content_encoded_capacity(tag: DomainTag, content_len: usize) -> usize {
    if u32::try_from(content_len).is_ok() {
        tag.name()
            .len()
            .checked_add(5)
            .and_then(|n| n.checked_add(content_len))
            .unwrap_or(0)
    } else {
        0
    }
}

/// Spare capacity reserved beyond the hinted payload length so `Read::read_to_end`
/// can perform its trailing EOF probe without reallocating the buffer.
const READ_TO_END_SLACK: usize = 32;

/// Header length in bytes for a single-bytes canonical object (`tag`, NUL, 4-byte BE length).
#[doc(hidden)]
pub fn content_header_len(tag: DomainTag) -> usize {
    tag.name().len().saturating_add(5)
}

/// Allocates a single buffer pre-prefixed with `tag`, NUL, and a 4-byte length
/// placeholder so callers can read payload bytes directly into the tail without
/// an intermediate copy.
#[doc(hidden)]
pub fn pre_prefixed_content_buf(tag: DomainTag, payload_hint: usize) -> io::Result<Vec<u8>> {
    let header_len = content_header_len(tag);
    let cap = header_len
        .saturating_add(payload_hint)
        .saturating_add(READ_TO_END_SLACK);
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
    buf.extend_from_slice(tag.name().as_bytes());
    buf.push(0);
    buf.extend_from_slice(&[0u8; 4]);
    Ok(buf)
}

/// Writes the 4-byte big-endian payload length into a buffer created by
/// [`pre_prefixed_content_buf`] and returns the payload length in bytes.
#[doc(hidden)]
pub fn finish_pre_prefixed_content(buf: &mut [u8], tag: DomainTag) -> Result<u64, KernelError> {
    let header_len = content_header_len(tag);
    let len_offset = tag.name().len().saturating_add(1);
    let payload_len = buf
        .len()
        .checked_sub(header_len)
        .ok_or(KernelError::InvalidParams(
            "pre-prefixed buffer shorter than canonical header",
        ))?;
    let len_u32 = u32::try_from(payload_len)
        .map_err(|_| KernelError::InvalidParams("canonical byte string exceeds u32::MAX bytes"))?;
    let slot = buf
        .get_mut(len_offset..header_len)
        .ok_or(KernelError::InvalidParams(
            "pre-prefixed buffer missing length slot",
        ))?;
    slot.copy_from_slice(&len_u32.to_be_bytes());
    Ok(u64::from(len_u32))
}

#[doc(hidden)]
pub fn encode_content(tag: DomainTag, content: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::with_capacity(tag, content_encoded_capacity(tag, content.len()));
    e.bytes(content);
    e.finish()
}

#[doc(hidden)]
pub fn decode_content_slice(bytes: &[u8], tag: DomainTag) -> Result<&[u8], DecodeError> {
    let mut d = Decoder::new(bytes, tag)?;
    let content = d.bytes()?;
    d.finish()?;
    Ok(content)
}

fn decode_content(bytes: &[u8], tag: DomainTag) -> Result<Vec<u8>, DecodeError> {
    decode_content_slice(bytes, tag).map(<[u8]>::to_vec)
}

#[doc(hidden)]
pub fn has_tag(encoded: &[u8], tag: DomainTag) -> bool {
    encoded
        .strip_prefix(tag.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

fn inspect_content_len(bytes: &[u8], tag: DomainTag) -> Result<u64, DecodeError> {
    let content = decode_content_slice(bytes, tag)?;
    u64::try_from(content.len()).map_err(|_| DecodeError::LengthExceedsInput)
}

impl Canonical for Blob {
    const TAG: DomainTag = DomainTag::BLOB;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        encode_content(Self::TAG, &self.content)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_content(bytes, Self::TAG).map(|content| Self { content })
    }
}

impl Canonical for Chunk {
    const TAG: DomainTag = DomainTag::CHUNK;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        encode_content(Self::TAG, &self.content)
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_content(bytes, Self::TAG).map(|content| Self { content })
    }
}

/// Reads a u64 that must fit in `T`.
fn ranged<T: TryFrom<u64>>(d: &mut Decoder<'_>, field: &'static str) -> Result<T, DecodeError> {
    T::try_from(d.u64()?).map_err(|_| DecodeError::InvalidValue { field })
}

impl Canonical for FileManifest {
    const TAG: DomainTag = DomainTag::FILE_MANIFEST;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(self.chunker_id.as_bytes());
        e.u64(self.params.min.into());
        e.u64(self.params.avg.into());
        e.u64(self.params.max.into());
        e.u64(self.params.normalization.into());
        e.u64(self.total_length);
        e.list(&self.chunks, |e, (id, len)| {
            id.encode_into(e);
            e.u64(*len);
        });
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let chunker_id = std::str::from_utf8(d.bytes()?)
            .map_err(|_| DecodeError::InvalidValue {
                field: "chunker id",
            })?
            .to_owned();
        let params = ChunkerParams {
            min: ranged(&mut d, "chunker min")?,
            avg: ranged(&mut d, "chunker avg")?,
            max: ranged(&mut d, "chunker max")?,
            normalization: ranged(&mut d, "chunker normalization")?,
        };
        let total_length = d.u64()?;
        let item_len = ObjectId::MIN_ENCODED_LEN.saturating_add(Decoder::MIN_U64_LEN);
        let chunks = d.list(item_len, |d| Ok((ObjectId::decode_from(d)?, d.u64()?)))?;
        d.finish()?;
        Ok(Self {
            chunker_id,
            params,
            total_length,
            chunks,
        })
    }
}

/// The kinds of object an object store accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// A [`Blob`].
    Blob,
    /// A [`Chunk`].
    Chunk,
    /// A [`FileManifest`].
    FileManifest,
    /// An M2 [`Tree`].
    Tree,
    /// An M2 [`Change`].
    Change,
    /// An M2 [`View`].
    View,
    /// An M2 [`Conflict`].
    Conflict,
    /// An M3 [`GitCommitRecord`].
    GitCommit,
    /// An M3 [`GitSyncRecord`].
    GitSync,
    /// An M3 [`GitLink`].
    GitLink,
    /// An M5 device-signed agent change warrant.
    AgentChangeWarrant,
    /// A local operation-log compaction checkpoint manifest.
    OpLogCheckpoint,
}

/// The result of validating and inspecting a canonical stored object in one pass.
///
/// Payload-heavy [`Blob`] and [`Chunk`] objects are validated in place without
/// copying their byte slices; only their validated payload lengths are returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectedObject {
    /// A validated [`Blob`] and its payload length in bytes.
    Blob {
        /// The blob's byte length.
        len: u64,
    },
    /// A validated [`Chunk`] and its payload length in bytes.
    Chunk {
        /// The chunk's byte length.
        len: u64,
    },
    /// A decoded [`FileManifest`].
    FileManifest(FileManifest),
    /// A decoded [`Tree`].
    Tree(Tree),
    /// A decoded [`Change`].
    Change(Change),
    /// A decoded [`View`].
    View(View),
    /// A decoded [`Conflict`].
    Conflict(Conflict),
    /// A decoded [`MultiConflict`].
    MultiConflict(MultiConflict),
    /// A decoded [`GitCommitRecord`].
    GitCommit(GitCommitRecord),
    /// A decoded [`GitSyncRecord`].
    GitSync(GitSyncRecord),
    /// A decoded [`GitLink`].
    GitLink(GitLink),
    /// A decoded [`AgentChangeWarrant`] payload.
    AgentChangeWarrant(Box<Payload<AgentChangeWarrant>>),
    /// A decoded [`OpLogCheckpoint`].
    OpLogCheckpoint(OpLogCheckpoint),
}

/// Expected target kind for a child reference emitted by [`InspectedObject::child_refs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExpect {
    /// Target must be a [`View`].
    View,
    /// Target must be a [`Change`].
    Change,
    /// Target must be a [`Tree`].
    Tree,
    /// Target must be a [`Chunk`] with the declared payload length.
    Chunk {
        /// Declared payload length in bytes from the [`FileManifest`] entry.
        len: u64,
    },
    /// Target must be a [`GitCommitRecord`].
    GitCommit,
    /// Target must be a [`GitSyncRecord`].
    GitSync,
    /// Target may be any object kind (including an unknown future kind).
    Any,
}

/// A directed reference from an [`InspectedObject`] to a child [`ObjectId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildRef {
    /// The referenced child object's ID.
    pub id: ObjectId,
    /// Expected kind (and chunk length, when applicable) of the target object.
    pub expect: ChildExpect,
}

impl InspectedObject {
    /// Returns the [`ObjectKind`] of this inspected object.
    pub fn kind(&self) -> ObjectKind {
        match self {
            Self::Blob { .. } => ObjectKind::Blob,
            Self::Chunk { .. } => ObjectKind::Chunk,
            Self::FileManifest(_) => ObjectKind::FileManifest,
            Self::Tree(_) => ObjectKind::Tree,
            Self::Change(_) => ObjectKind::Change,
            Self::View(_) => ObjectKind::View,
            Self::Conflict(_) | Self::MultiConflict(_) => ObjectKind::Conflict,
            Self::GitCommit(_) => ObjectKind::GitCommit,
            Self::GitSync(_) => ObjectKind::GitSync,
            Self::GitLink(_) => ObjectKind::GitLink,
            Self::AgentChangeWarrant(_) => ObjectKind::AgentChangeWarrant,
            Self::OpLogCheckpoint(_) => ObjectKind::OpLogCheckpoint,
        }
    }

    /// Extracts every outgoing child object reference from this inspected object
    /// along with its expected target kind.
    ///
    /// Shared by `ord verify` and `ord gc` so their reachability graphs stay
    /// identical across every object kind.
    pub fn child_refs(&self) -> Vec<ChildRef> {
        match self {
            Self::View(view) => {
                let cap = 1usize
                    .saturating_add(view.branches().len())
                    .saturating_add(view.tags().len())
                    .saturating_add(view.workspaces().len());
                let mut out = Vec::with_capacity(cap);
                out.push(ChildRef {
                    id: view.working_copy.clone(),
                    expect: ChildExpect::Change,
                });
                for (_, target) in view.branches() {
                    out.push(ChildRef {
                        id: target.clone(),
                        expect: ChildExpect::Change,
                    });
                }
                for (_, target) in view.tags() {
                    out.push(ChildRef {
                        id: target.clone(),
                        expect: ChildExpect::Change,
                    });
                }
                for (_, target) in view.workspaces() {
                    out.push(ChildRef {
                        id: target.clone(),
                        expect: ChildExpect::Change,
                    });
                }
                out
            }
            Self::Change(change) => {
                let cap = change
                    .parents
                    .len()
                    .saturating_add(change.predecessors.len())
                    .saturating_add(1);
                let mut out = Vec::with_capacity(cap);
                for parent in &change.parents {
                    out.push(ChildRef {
                        id: parent.clone(),
                        expect: ChildExpect::Change,
                    });
                }
                for pred in &change.predecessors {
                    out.push(ChildRef {
                        id: pred.clone(),
                        expect: ChildExpect::Change,
                    });
                }
                out.push(ChildRef {
                    id: change.tree.clone(),
                    expect: ChildExpect::Tree,
                });
                out
            }
            Self::Tree(tree) => tree
                .entries()
                .iter()
                .map(|entry| ChildRef {
                    id: entry.target.clone(),
                    expect: ChildExpect::Any,
                })
                .collect(),
            Self::Conflict(conflict) => [&conflict.base, &conflict.current, &conflict.other]
                .into_iter()
                .filter_map(|side| side.target.clone())
                .map(|id| ChildRef {
                    id,
                    expect: ChildExpect::Any,
                })
                .collect(),
            Self::MultiConflict(conflict) => conflict
                .bases
                .iter()
                .chain(conflict.adds.iter())
                .filter_map(|side| side.target.clone())
                .map(|id| ChildRef {
                    id,
                    expect: ChildExpect::Any,
                })
                .collect(),
            Self::FileManifest(manifest) => manifest
                .chunks
                .iter()
                .map(|(id, len)| ChildRef {
                    id: id.clone(),
                    expect: ChildExpect::Chunk { len: *len },
                })
                .collect(),
            Self::GitSync(sync) => {
                let mut out =
                    Vec::with_capacity(sync.commits.len().saturating_add(sync.revisions.len()));
                for commit in &sync.commits {
                    out.push(ChildRef {
                        id: commit.clone(),
                        expect: ChildExpect::GitCommit,
                    });
                }
                for rev in &sync.revisions {
                    out.push(ChildRef {
                        id: rev.clone(),
                        expect: ChildExpect::Change,
                    });
                }
                out
            }
            Self::GitCommit(commit) => vec![ChildRef {
                id: commit.revision.clone(),
                expect: ChildExpect::Change,
            }],
            Self::OpLogCheckpoint(checkpoint) => {
                let mut out =
                    Vec::with_capacity(1usize.saturating_add(checkpoint.git_sync_entries.len()));
                out.push(ChildRef {
                    id: checkpoint.view.clone(),
                    expect: ChildExpect::View,
                });
                for (_, sync_id) in &checkpoint.git_sync_entries {
                    out.push(ChildRef {
                        id: sync_id.clone(),
                        expect: ChildExpect::GitSync,
                    });
                }
                out
            }
            Self::Blob { .. }
            | Self::Chunk { .. }
            | Self::GitLink(_)
            | Self::AgentChangeWarrant(_) => Vec::new(),
        }
    }
}

/// Validates that `encoded` is a complete, canonical object of a known kind
/// and returns its inspected representation in a single pass.
///
/// The kind is chosen by the domain tag. Bytes that start with no object tag
/// fail as [`DecodeError::UnknownRecord`] (or [`DecodeError::Truncated`] if
/// they are a cut-off blob tag). [`Blob`] and [`Chunk`] payloads are validated
/// in place without copying their bytes.
pub fn inspect_object(encoded: &[u8]) -> Result<InspectedObject, DecodeError> {
    let has_tag = |tag: DomainTag| has_tag(encoded, tag);
    if has_tag(Chunk::TAG) {
        inspect_content_len(encoded, Chunk::TAG).map(|len| InspectedObject::Chunk { len })
    } else if has_tag(FileManifest::TAG) {
        FileManifest::decode(encoded).map(InspectedObject::FileManifest)
    } else if has_tag(Tree::TAG) {
        Tree::decode(encoded).map(InspectedObject::Tree)
    } else if has_tag(Change::TAG) {
        Change::decode(encoded).map(InspectedObject::Change)
    } else if has_tag(View::TAG) || has_tag(DomainTag::VIEW_V2) || has_tag(DomainTag::VIEW_V3) {
        View::decode(encoded).map(InspectedObject::View)
    } else if has_tag(Conflict::TAG) {
        Conflict::decode(encoded).map(InspectedObject::Conflict)
    } else if has_tag(MultiConflict::TAG) {
        MultiConflict::decode(encoded).map(InspectedObject::MultiConflict)
    } else if has_tag(GitCommitRecord::TAG) {
        GitCommitRecord::decode(encoded).map(InspectedObject::GitCommit)
    } else if has_tag(GitSyncRecord::TAG) {
        GitSyncRecord::decode(encoded).map(InspectedObject::GitSync)
    } else if has_tag(GitLink::TAG) {
        GitLink::decode(encoded).map(InspectedObject::GitLink)
    } else if has_tag(AgentChangeWarrant::TAG) {
        Payload::<AgentChangeWarrant>::decode(encoded)
            .map(|p| InspectedObject::AgentChangeWarrant(Box::new(p)))
    } else if has_tag(OpLogCheckpoint::TAG) {
        OpLogCheckpoint::decode(encoded).map(InspectedObject::OpLogCheckpoint)
    } else {
        inspect_content_len(encoded, Blob::TAG).map(|len| InspectedObject::Blob { len })
    }
}

/// Checks that `encoded` is a complete, valid object of a known kind, and returns its kind.
///
/// The kind is chosen by the domain tag. Bytes that start with no object tag
/// fail as [`DecodeError::UnknownRecord`] (or [`DecodeError::Truncated`] if
/// they are a cut-off blob tag). That is how an M2 reader fails cleanly on an
/// object kind a later version adds (E11).
pub fn check_object(encoded: &[u8]) -> Result<ObjectKind, DecodeError> {
    inspect_object(encoded).map(|obj| obj.kind())
}
