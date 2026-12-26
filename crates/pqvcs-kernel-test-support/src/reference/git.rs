//! Reference encoders for M3's Git bridge formats, written from the Data
//! Models tables in `.kiro/specs/m3-colocated-git/design.md` without calling
//! production code.
//!
//! - **Git_Commit_Record** (`pqvcs/gitcommit/v1`): object format (u64),
//!   Git_ID (bytes), commit body (bytes), revision Object_ID, origin (u64),
//!   foreign entries (list of path bytes, mode u64, Git_ID bytes), strictly
//!   ascending by path.
//! - **Git_Sync_Record** (`pqvcs/gitsync/v1`): object format (u64), `HEAD`
//!   kind (u64), `HEAD` value (bytes), refs (list of name bytes and Git_ID
//!   bytes, strictly ascending by name), commits (list<Object_ID>) and
//!   revisions (list<Object_ID>).
//! - **Git_Link** (`pqvcs/gitlink/v1`): object format (u64), Git_ID (bytes).
//! - **Git object ID**: the object-format hash of
//!   `<type> <decimal length>\0` followed by the object body.
//!
//! Object_IDs are passed in as the reference encoder's fields (an algorithm
//! name and a digest, from [`super::encoding::object_id`]).

use aws_lc_rs::digest;

use super::encoding::{encode_record, Field};

/// `pqvcs/gitcommit/v1`
pub const TAG_GIT_COMMIT: &str = "pqvcs/gitcommit/v1";
/// `pqvcs/gitsync/v1`
pub const TAG_GIT_SYNC: &str = "pqvcs/gitsync/v1";
/// `pqvcs/gitlink/v1`
pub const TAG_GIT_LINK: &str = "pqvcs/gitlink/v1";

/// Object format numbers.
pub const FORMAT_SHA1: u64 = 1;
/// Object format numbers.
pub const FORMAT_SHA256: u64 = 2;

/// Origin numbers.
pub const ORIGIN_EXPORTED: u64 = 1;
/// Origin numbers.
pub const ORIGIN_OBSERVED: u64 = 2;

/// `HEAD` kind numbers.
pub const HEAD_ATTACHED: u64 = 1;
/// `HEAD` kind numbers.
pub const HEAD_DETACHED: u64 = 2;
/// `HEAD` kind numbers.
pub const HEAD_UNBORN: u64 = 3;

/// Operation type numbers (M3 design.md, Data Models).
pub const OP_GIT_IMPORT: u64 = 11;
/// Operation type numbers (M3 design.md, Data Models).
pub const OP_GIT_EXPORT: u64 = 12;

/// A Git object format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObjectFormat {
    /// Git's original SHA-1 object format (1), with 20-byte IDs.
    Sha1,
    /// Git's SHA-256 object format (2), with 32-byte IDs.
    Sha256,
}

impl ObjectFormat {
    /// The format's number in the Data Models tables.
    pub fn code(self) -> u64 {
        match self {
            Self::Sha1 => FORMAT_SHA1,
            Self::Sha256 => FORMAT_SHA256,
        }
    }

    /// The format with this number, if the table defines one.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            FORMAT_SHA1 => Some(Self::Sha1),
            FORMAT_SHA256 => Some(Self::Sha256),
            _ => None,
        }
    }

    /// The Git_ID length in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// A Git object type, as written in a Git object header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GitObjectType {
    /// A blob.
    Blob,
    /// A tree.
    Tree,
    /// A commit.
    Commit,
    /// A tag.
    Tag,
}

impl GitObjectType {
    /// The type's name in a Git object header.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }
}

/// The reference Git object ID: the object format's hash of
/// `<type> <decimal length>\0` followed by `body`.
pub fn git_object_id(format: ObjectFormat, ty: GitObjectType, body: &[u8]) -> Vec<u8> {
    let algorithm = match format {
        ObjectFormat::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        ObjectFormat::Sha256 => &digest::SHA256,
    };
    let header = format!("{} {}\0", ty.as_str(), body.len());
    let mut input = Vec::with_capacity(header.len() + body.len());
    input.extend_from_slice(header.as_bytes());
    input.extend_from_slice(body);
    digest::digest(algorithm, &input).as_ref().to_vec()
}

/// One foreign entry, in reference vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignEntry {
    /// The full `/`-separated path.
    pub path: Vec<u8>,
    /// The Git mode.
    pub mode: u64,
    /// The entry's Git_ID bytes.
    pub id: Vec<u8>,
}

fn foreign_item(entry: &ForeignEntry) -> Vec<Field> {
    vec![
        Field::Bytes(entry.path.clone()),
        Field::U64(entry.mode),
        Field::Bytes(entry.id.clone()),
    ]
}

/// A Git_Commit_Record's encoding with foreign entries and boundary parents in
/// the order given (for malformed cases).
pub fn git_commit_in_order(
    format: ObjectFormat,
    id: &[u8],
    body: &[u8],
    revision: &[Field],
    origin: u64,
    foreign: &[ForeignEntry],
    boundary_parents: &[Vec<u8>],
) -> Vec<u8> {
    let mut fields = vec![
        Field::U64(format.code()),
        Field::Bytes(id.to_vec()),
        Field::Bytes(body.to_vec()),
    ];
    fields.extend(revision.iter().cloned());
    fields.push(Field::U64(origin));
    fields.push(Field::List(foreign.iter().map(foreign_item).collect()));
    fields.push(Field::List(
        boundary_parents
            .iter()
            .map(|parent| vec![Field::Bytes(parent.clone())])
            .collect(),
    ));
    encode_record(TAG_GIT_COMMIT, &fields)
}

/// A Git_Commit_Record's encoding: foreign entries sorted by path bytes and
/// boundary parents sorted by Git_ID bytes, as the format requires.
pub fn git_commit(
    format: ObjectFormat,
    id: &[u8],
    body: &[u8],
    revision: &[Field],
    origin: u64,
    foreign: &[ForeignEntry],
    boundary_parents: &[Vec<u8>],
) -> Vec<u8> {
    let mut sorted = foreign.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut sorted_parents = boundary_parents.to_vec();
    sorted_parents.sort();
    git_commit_in_order(format, id, body, revision, origin, &sorted, &sorted_parents)
}

/// Git's `HEAD` state, in reference vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadState {
    /// Attached to the named ref (kind 1).
    Attached(Vec<u8>),
    /// Detached at a commit Git_ID (kind 2).
    Detached(Vec<u8>),
    /// Unborn, pointing at the named ref (kind 3).
    Unborn(Vec<u8>),
}

fn ref_item((name, id): &(Vec<u8>, Vec<u8>)) -> Vec<Field> {
    vec![Field::Bytes(name.clone()), Field::Bytes(id.clone())]
}

/// A Git_Sync_Record's encoding with refs in the order given (for malformed
/// cases).
pub fn git_sync_in_order(
    format: ObjectFormat,
    head: &HeadState,
    refs: &[(Vec<u8>, Vec<u8>)],
    commits: &[Vec<Field>],
    revisions: &[Vec<Field>],
) -> Vec<u8> {
    let (kind, value) = match head {
        HeadState::Attached(name) => (HEAD_ATTACHED, name),
        HeadState::Detached(id) => (HEAD_DETACHED, id),
        HeadState::Unborn(name) => (HEAD_UNBORN, name),
    };
    encode_record(
        TAG_GIT_SYNC,
        &[
            Field::U64(format.code()),
            Field::U64(kind),
            Field::Bytes(value.clone()),
            Field::List(refs.iter().map(ref_item).collect()),
            Field::List(commits.to_vec()),
            Field::List(revisions.to_vec()),
        ],
    )
}

/// A Git_Sync_Record's encoding: refs sorted by name bytes, as the format
/// requires.
pub fn git_sync(
    format: ObjectFormat,
    head: &HeadState,
    refs: &[(Vec<u8>, Vec<u8>)],
    commits: &[Vec<Field>],
    revisions: &[Vec<Field>],
) -> Vec<u8> {
    let mut sorted = refs.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    git_sync_in_order(format, head, &sorted, commits, revisions)
}

/// A Git_Link's encoding.
pub fn git_link(format: ObjectFormat, id: &[u8]) -> Vec<u8> {
    encode_record(
        TAG_GIT_LINK,
        &[Field::U64(format.code()), Field::Bytes(id.to_vec())],
    )
}
