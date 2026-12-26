//! M3 Git bridge formats and Git object IDs (Requirements 1.3, 2).
//!
//! Git_IDs are a distinct type from [`ObjectId`]: they are produced only for
//! Git objects and there is deliberately no conversion in either direction.

use aws_lc_rs::digest;

use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError, PrimitiveError};
use crate::hash::ObjectId;
use crate::history::ChangeId;

#[doc(hidden)]
pub fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

/// A Git object format: the hash algorithm a Git repository uses for object IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObjectFormat {
    /// Git's original SHA-1 object format (1).
    Sha1 = 1,
    /// Git's SHA-256 object format (2).
    Sha256 = 2,
}

impl ObjectFormat {
    /// The format's number in a canonical encoding.
    pub fn code(self) -> u64 {
        match self {
            Self::Sha1 => 1,
            Self::Sha256 => 2,
        }
    }

    /// The format with this number, if it is defined.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Sha1),
            2 => Some(Self::Sha256),
            _ => None,
        }
    }

    /// The Git_ID length in bytes: 20 for SHA-1 and 32 for SHA-256.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    fn hex_len(self) -> usize {
        self.digest_len().saturating_mul(2)
    }
}

/// The ID of a Git object under one object format.
///
/// This is not a `pqvcs` [`ObjectId`] and cannot be converted into one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GitId {
    format: ObjectFormat,
    bytes: Vec<u8>,
}

impl GitId {
    /// A Git_ID of `bytes`, which must have `format`'s digest length.
    pub fn new(format: ObjectFormat, bytes: &[u8]) -> Result<Self, KernelError> {
        if bytes.len() == format.digest_len() {
            Ok(Self {
                format,
                bytes: bytes.to_vec(),
            })
        } else {
            Err(KernelError::InvalidParams(
                "Git_ID length does not match the object format",
            ))
        }
    }

    /// The object format this ID belongs to.
    pub fn format(&self) -> ObjectFormat {
        self.format
    }

    /// The raw object ID bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

fn git_id_from_bytes(
    format: ObjectFormat,
    bytes: &[u8],
    field: &'static str,
) -> Result<GitId, DecodeError> {
    if bytes.len() == format.digest_len() {
        Ok(GitId {
            format,
            bytes: bytes.to_vec(),
        })
    } else {
        Err(invalid(field))
    }
}

fn decode_git_id(
    d: &mut Decoder<'_>,
    format: ObjectFormat,
    field: &'static str,
) -> Result<GitId, DecodeError> {
    git_id_from_bytes(format, d.bytes()?, field)
}

fn check_id_format(
    format: ObjectFormat,
    id: &GitId,
    field: &'static str,
) -> Result<(), DecodeError> {
    if id.format() == format {
        Ok(())
    } else {
        Err(invalid(field))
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

/// Computes the Git_ID Git assigns to an object with this type and body.
///
/// The hashed bytes are `<type> <decimal length>\0` followed by the body.
pub fn git_object_id(format: ObjectFormat, ty: GitObjectType, body: &[u8]) -> GitId {
    // Requirement 1.3: SHA-1 is used only for Git_IDs of the sha1 Object_Format,
    // never for any pqvcs Object_ID, Op_ID or signature.
    let algorithm = match format {
        ObjectFormat::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        ObjectFormat::Sha256 => &digest::SHA256,
    };
    let header = format!("{} {}\0", ty.as_str(), body.len());
    let mut input = Vec::with_capacity(header.len().saturating_add(body.len()));
    input.extend_from_slice(header.as_bytes());
    input.extend_from_slice(body);
    GitId {
        format,
        bytes: digest::digest(algorithm, &input).as_ref().to_vec(),
    }
}

/// Computes the trailing checksum of a Git index file for `format`.
pub fn git_index_checksum(format: ObjectFormat, body: &[u8]) -> Vec<u8> {
    // Requirement 1.3: SHA-1 is used only for Git index/object checksums of
    // the sha1 Object_Format, never for any pqvcs Object_ID, Op_ID or signature.
    let algorithm = match format {
        ObjectFormat::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        ObjectFormat::Sha256 => &digest::SHA256,
    };
    digest::digest(algorithm, body).as_ref().to_vec()
}

/// How the bridge learned of a Git commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The bridge wrote the commit itself (1).
    Exported = 1,
    /// The bridge observed a commit written outside the bridge (2).
    Observed = 2,
}

impl Origin {
    /// The origin's number in a canonical encoding.
    pub fn code(self) -> u64 {
        match self {
            Self::Exported => 1,
            Self::Observed => 2,
        }
    }

    /// The origin with this number, if it is defined.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Exported),
            2 => Some(Self::Observed),
            _ => None,
        }
    }
}

/// A Git tree entry an `ord` Tree cannot hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ForeignEntry {
    /// The full `/`-separated path as bytes.
    pub path: Vec<u8>,
    /// The Git mode.
    pub mode: u32,
    /// The entry's Git_ID.
    pub id: GitId,
}

fn check_foreign_order(foreign: &[ForeignEntry]) -> Result<(), DecodeError> {
    if foreign
        .iter()
        .zip(foreign.iter().skip(1))
        .all(|(a, b)| a.path < b.path)
    {
        Ok(())
    } else {
        Err(invalid("foreign entry order"))
    }
}

fn check_boundary_parent_order(boundary_parents: &[GitId]) -> Result<(), DecodeError> {
    if boundary_parents
        .iter()
        .zip(boundary_parents.iter().skip(1))
        .all(|(a, b)| a.bytes() < b.bytes())
    {
        Ok(())
    } else {
        Err(invalid("boundary parent order"))
    }
}

/// An object (`pqvcs/gitcommit/v1`) tying one Git commit to one Revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitCommitRecord {
    /// The commit's Git_ID.
    pub id: GitId,
    /// The commit object exactly as Git stores it, after the object header.
    pub body: Vec<u8>,
    /// The Revision (a Change).
    pub revision: ObjectId,
    /// Whether the bridge exported or observed the commit.
    pub origin: Origin,
    foreign: Vec<ForeignEntry>,
    boundary_parents: Vec<GitId>,
}

impl GitCommitRecord {
    /// A record whose foreign entries are sorted by path; repeated paths and
    /// Git_IDs of another object format are rejected.
    pub fn new(
        id: GitId,
        body: Vec<u8>,
        revision: ObjectId,
        origin: Origin,
        foreign: Vec<ForeignEntry>,
    ) -> Result<Self, KernelError> {
        Self::with_boundary_parents(id, body, revision, origin, foreign, Vec::new())
    }

    /// A record with explicit omitted boundary parents.
    ///
    /// Foreign entries are sorted by path and boundary parents are sorted by
    /// Git_ID bytes; duplicates and Git_IDs of another object format are
    /// rejected.
    pub fn with_boundary_parents(
        id: GitId,
        body: Vec<u8>,
        revision: ObjectId,
        origin: Origin,
        mut foreign: Vec<ForeignEntry>,
        mut boundary_parents: Vec<GitId>,
    ) -> Result<Self, KernelError> {
        foreign.sort_by(|a, b| a.path.cmp(&b.path));
        check_foreign_order(&foreign)?;
        for entry in &foreign {
            check_id_format(id.format(), &entry.id, "foreign entry object format")?;
        }
        for parent in &boundary_parents {
            check_id_format(id.format(), parent, "boundary parent object format")?;
        }
        boundary_parents.sort_by(|a, b| a.bytes().cmp(b.bytes()));
        check_boundary_parent_order(&boundary_parents)?;
        Ok(Self {
            id,
            body,
            revision,
            origin,
            foreign,
            boundary_parents,
        })
    }

    /// The foreign entries, sorted by path.
    pub fn foreign_entries(&self) -> &[ForeignEntry] {
        &self.foreign
    }

    /// Git parent IDs omitted at the history boundary, sorted and duplicate-free.
    pub fn boundary_parents(&self) -> &[GitId] {
        &self.boundary_parents
    }
}

const MIN_FOREIGN_ENTRY_LEN: usize = Decoder::MIN_BYTES_LEN
    .saturating_add(Decoder::MIN_U64_LEN)
    .saturating_add(Decoder::MIN_BYTES_LEN);

impl Canonical for GitCommitRecord {
    const TAG: DomainTag = DomainTag::GIT_COMMIT;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let format = self.id.format();
        let mut e = Encoder::new(Self::TAG);
        e.u64(format.code());
        e.bytes(self.id.bytes());
        e.bytes(&self.body);
        self.revision.encode_into(&mut e);
        e.u64(self.origin.code());
        e.list(&self.foreign, |e, entry| {
            if entry.id.format() != format {
                e.refuse("foreign entry object format does not match the record");
            }
            e.bytes(&entry.path);
            e.u64(u64::from(entry.mode));
            e.bytes(entry.id.bytes());
        });
        e.list(&self.boundary_parents, |e, parent| {
            if parent.format() != format {
                e.refuse("boundary parent object format does not match the record");
            }
            e.bytes(parent.bytes());
        });
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined object format or origin,
    /// a Git_ID of the wrong length, a mode above `u32::MAX`, foreign entries
    /// not strictly ascending by path, or boundary parents not strictly
    /// ascending by Git_ID bytes.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let format = ObjectFormat::from_code(d.u64()?).ok_or(invalid("object format"))?;
        let id = decode_git_id(&mut d, format, "git id")?;
        let body = d.bytes()?.to_vec();
        let revision = ObjectId::decode_from(&mut d)?;
        let origin = Origin::from_code(d.u64()?).ok_or(invalid("origin"))?;
        let foreign = d.list(MIN_FOREIGN_ENTRY_LEN, |d| {
            let path = d.bytes()?.to_vec();
            let mode = u32::try_from(d.u64()?).map_err(|_| invalid("foreign entry mode"))?;
            let id = decode_git_id(d, format, "foreign entry git id")?;
            Ok(ForeignEntry { path, mode, id })
        })?;
        let boundary_parents = d.list(Decoder::MIN_BYTES_LEN, |d| {
            decode_git_id(d, format, "boundary parent git id")
        })?;
        d.finish()?;
        check_foreign_order(&foreign)?;
        check_boundary_parent_order(&boundary_parents)?;
        Ok(Self {
            id,
            body,
            revision,
            origin,
            foreign,
            boundary_parents,
        })
    }
}

/// Git's `HEAD` state after a sync.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HeadState {
    /// Attached to the named ref (kind 1).
    Attached(Vec<u8>),
    /// Detached at a commit (kind 2).
    Detached(GitId),
    /// Unborn, pointing at the named ref that does not exist yet (kind 3).
    Unborn(Vec<u8>),
}

fn check_head_format(format: ObjectFormat, head: &HeadState) -> Result<(), DecodeError> {
    match head {
        HeadState::Detached(id) => check_id_format(format, id, "head object format"),
        HeadState::Attached(_) | HeadState::Unborn(_) => Ok(()),
    }
}

fn check_ref_order(refs: &[(Vec<u8>, GitId)]) -> Result<(), DecodeError> {
    if refs.iter().zip(refs.iter().skip(1)).all(|(a, b)| a.0 < b.0) {
        Ok(())
    } else {
        Err(invalid("ref order"))
    }
}

/// Whether `name` is a remote-tracking ref `refs/remotes/<remote>/<branch>`,
/// excluding the symbolic default-branch pointer `refs/remotes/<remote>/HEAD`.
pub fn is_remote_tracking_ref_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b"refs/remotes/") else {
        return false;
    };
    let Some(slash) = rest.iter().position(|&b| b == b'/') else {
        return false;
    };
    let remote = rest.get(..slash).unwrap_or_default();
    let branch = rest.get(slash.saturating_add(1)..).unwrap_or_default();
    !remote.is_empty() && !branch.is_empty() && branch != b"HEAD"
}

/// Whether `name` is a Managed_Ref other than `HEAD`: `refs/heads/<name>`,
/// `refs/tags/<name>`, `refs/remotes/<remote>/<branch>`, or
/// `refs/ord/parked/<branch>/<n>` with a decimal `<n>`.
fn is_managed_ref_name(name: &[u8]) -> bool {
    if let Some(branch) = name.strip_prefix(b"refs/heads/") {
        return !branch.is_empty();
    }
    if let Some(tag) = name.strip_prefix(b"refs/tags/") {
        return !tag.is_empty();
    }
    if is_remote_tracking_ref_name(name) {
        return true;
    }
    let Some(parked) = name.strip_prefix(b"refs/ord/parked/") else {
        return false;
    };
    match parked.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let (branch, slash_n) = parked.split_at(pos);
            let n = slash_n.get(1..).unwrap_or_default();
            !branch.is_empty() && !n.is_empty() && n.iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

fn check_ref_names(refs: &[(Vec<u8>, GitId)]) -> Result<(), DecodeError> {
    if refs.iter().all(|(name, _)| is_managed_ref_name(name)) {
        Ok(())
    } else {
        Err(invalid("ref name"))
    }
}

/// An object (`pqvcs/gitsync/v1`) holding the Git-side state after a sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSyncRecord {
    /// The colocated repository's object format.
    pub format: ObjectFormat,
    /// The `HEAD` state read back after the sync.
    pub head: HeadState,
    refs: Vec<(Vec<u8>, GitId)>,
    /// Git_Commit_Records this Operation added, parents first.
    pub commits: Vec<ObjectId>,
    /// Revisions this Operation created, in creation order.
    pub revisions: Vec<ObjectId>,
}

impl GitSyncRecord {
    /// A record whose refs are sorted by name; repeated names, names that are
    /// not Managed_Refs and Git_IDs of another object format are rejected.
    pub fn new(
        format: ObjectFormat,
        head: HeadState,
        mut refs: Vec<(Vec<u8>, GitId)>,
        commits: Vec<ObjectId>,
        revisions: Vec<ObjectId>,
    ) -> Result<Self, KernelError> {
        refs.sort_by(|a, b| a.0.cmp(&b.0));
        check_ref_order(&refs)?;
        check_ref_names(&refs)?;
        check_head_format(format, &head)?;
        for (_, id) in &refs {
            check_id_format(format, id, "ref object format")?;
        }
        Ok(Self {
            format,
            head,
            refs,
            commits,
            revisions,
        })
    }

    /// The managed refs as name and Git_ID pairs, sorted by name.
    pub fn refs(&self) -> &[(Vec<u8>, GitId)] {
        &self.refs
    }
}

const MIN_REF_LEN: usize = Decoder::MIN_BYTES_LEN.saturating_add(Decoder::MIN_BYTES_LEN);

impl Canonical for GitSyncRecord {
    const TAG: DomainTag = DomainTag::GIT_SYNC;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.format.code());
        let (kind, value) = match &self.head {
            HeadState::Attached(name) => (1u64, name.as_slice()),
            HeadState::Detached(id) => {
                if id.format() != self.format {
                    e.refuse("HEAD object format does not match the record");
                }
                (2u64, id.bytes())
            }
            HeadState::Unborn(name) => (3u64, name.as_slice()),
        };
        e.u64(kind);
        e.bytes(value);
        e.list(&self.refs, |e, (name, id)| {
            if id.format() != self.format {
                e.refuse("ref object format does not match the record");
            }
            e.bytes(name);
            e.bytes(id.bytes());
        });
        e.list(&self.commits, |e, id| id.encode_into(e));
        e.list(&self.revisions, |e, id| id.encode_into(e));
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined object format or `HEAD`
    /// kind, a Git_ID of the wrong length, refs not strictly ascending by name, or
    /// a ref name that is not a Managed_Ref.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let format = ObjectFormat::from_code(d.u64()?).ok_or(invalid("object format"))?;
        let head_kind = d.u64()?;
        let head_value = d.bytes()?;
        let head = match head_kind {
            1 => HeadState::Attached(head_value.to_vec()),
            2 => HeadState::Detached(git_id_from_bytes(format, head_value, "head git id")?),
            3 => HeadState::Unborn(head_value.to_vec()),
            _ => return Err(invalid("head kind")),
        };
        let refs = d.list(MIN_REF_LEN, |d| {
            Ok((d.bytes()?.to_vec(), decode_git_id(d, format, "ref git id")?))
        })?;
        let commits = d.list(ObjectId::MIN_ENCODED_LEN, ObjectId::decode_from)?;
        let revisions = d.list(ObjectId::MIN_ENCODED_LEN, ObjectId::decode_from)?;
        d.finish()?;
        check_ref_order(&refs)?;
        check_ref_names(&refs)?;
        Ok(Self {
            format,
            head,
            refs,
            commits,
            revisions,
        })
    }
}

/// An object (`pqvcs/gitlink/v1`) holding a submodule's commit Git_ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitLink {
    /// The submodule commit's Git_ID.
    pub id: GitId,
}

impl Canonical for GitLink {
    const TAG: DomainTag = DomainTag::GIT_LINK;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.id.format().code());
        e.bytes(self.id.bytes());
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined object format or a
    /// Git_ID of the wrong length.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let format = ObjectFormat::from_code(d.u64()?).ok_or(invalid("object format"))?;
        let id = decode_git_id(&mut d, format, "git id")?;
        d.finish()?;
        Ok(Self { id })
    }
}

/// The useful fields of a Git commit object's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitBody<'a> {
    /// The commit's tree.
    pub tree: GitId,
    /// The commit's parents, in order.
    pub parents: Vec<GitId>,
    /// The complete author header value.
    pub author: &'a [u8],
    /// The complete committer header value.
    pub committer: &'a [u8],
    /// The `ord-change` Change_ID, or `None` if the header is absent or malformed.
    pub ord_change: Option<ChangeId>,
    /// The committer timestamp, if the second-to-last committer field parses as one.
    pub committer_time: Option<u64>,
    /// The exact commit message bytes after the empty line.
    pub message: &'a [u8],
}

enum CommitStage {
    Tree,
    ParentsOrAuthor,
    Committer,
    Other,
}

fn take_line<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], DecodeError> {
    let input = *rest;
    let pos = input
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(DecodeError::Truncated)?;
    let (line, with_lf) = input.split_at_checked(pos).ok_or(DecodeError::Truncated)?;
    let tail = with_lf.get(1..).ok_or(DecodeError::Truncated)?;
    *rest = tail;
    Ok(line)
}

fn parse_hex_id(
    format: ObjectFormat,
    value: &[u8],
    field: &'static str,
) -> Result<GitId, DecodeError> {
    if value.len() != format.hex_len() {
        return Err(invalid(field));
    }
    let bytes = hex::decode(value).map_err(|_| invalid(field))?;
    git_id_from_bytes(format, &bytes, field)
}

fn parse_ord_change(value: &[u8]) -> Option<ChangeId> {
    if value.len() != ChangeId::LEN.saturating_mul(2) {
        return None;
    }
    let text = std::str::from_utf8(value).ok()?;
    let nibbles = ChangeId::parse_prefix(text)?;
    if nibbles.len() != ChangeId::LEN.saturating_mul(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(ChangeId::LEN);
    for &[high, low] in nibbles.as_chunks::<2>().0 {
        bytes.push((high << 4) | low);
    }
    <[u8; ChangeId::LEN]>::try_from(bytes.as_slice())
        .ok()
        .map(ChangeId)
}

fn parse_committer_time(committer: &[u8]) -> Option<u64> {
    let mut fields = committer
        .split(|b| b.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    let _timezone = fields.next_back()?;
    let time = fields.next_back()?;
    std::str::from_utf8(time).ok()?.parse().ok()
}

fn is_header(line: &[u8], name: &[u8]) -> bool {
    line == name
        || line
            .strip_prefix(name)
            .is_some_and(|rest| rest.first() == Some(&b' '))
}

/// Parses a Git commit object's body.
///
/// The header order is exactly one `tree`, any number of `parent` lines, then
/// `author`, `committer` and any other headers. Continuation lines of
/// multi-line headers (lines starting with a space) are skipped with their
/// header. A malformed `ord-change` value yields `None`, never an error.
pub fn parse_commit_body(format: ObjectFormat, body: &[u8]) -> Result<CommitBody<'_>, DecodeError> {
    let mut rest = body;
    let mut stage = CommitStage::Tree;
    let mut tree = None;
    let mut parents = Vec::new();
    let mut author = None;
    let mut committer = None;
    let mut committer_time = None;
    let mut ord_change = None;
    let mut ord_change_open = false;
    let mut seen_other_header = false;

    let message = loop {
        let line = take_line(&mut rest)?;
        if line.is_empty() {
            if !matches!(stage, CommitStage::Other) {
                return Err(invalid("commit headers"));
            }
            break rest;
        }
        match stage {
            CommitStage::Tree => {
                let value = line.strip_prefix(b"tree ").ok_or(invalid("commit tree"))?;
                tree = Some(parse_hex_id(format, value, "commit tree")?);
                stage = CommitStage::ParentsOrAuthor;
            }
            CommitStage::ParentsOrAuthor => {
                if let Some(value) = line.strip_prefix(b"parent ") {
                    parents.push(parse_hex_id(format, value, "commit parent")?);
                } else {
                    author = Some(
                        line.strip_prefix(b"author ")
                            .ok_or(invalid("commit author"))?,
                    );
                    stage = CommitStage::Committer;
                }
            }
            CommitStage::Committer => {
                let value = line
                    .strip_prefix(b"committer ")
                    .ok_or(invalid("commit committer"))?;
                committer_time = parse_committer_time(value);
                committer = Some(value);
                stage = CommitStage::Other;
            }
            CommitStage::Other => {
                if line.first() == Some(&b' ') {
                    if !seen_other_header {
                        return Err(invalid("commit header continuation"));
                    }
                    if ord_change_open {
                        ord_change = None;
                        ord_change_open = false;
                    }
                    continue;
                }
                seen_other_header = true;
                ord_change_open = false;
                if is_header(line, b"tree") {
                    return Err(invalid("commit tree"));
                }
                if is_header(line, b"parent") {
                    return Err(invalid("commit parent"));
                }
                if is_header(line, b"author") {
                    return Err(invalid("commit author"));
                }
                if is_header(line, b"committer") {
                    return Err(invalid("commit committer"));
                }
                if is_header(line, b"ord-change") {
                    let value = line.strip_prefix(b"ord-change ").unwrap_or(&[]);
                    ord_change = parse_ord_change(value);
                    ord_change_open = true;
                }
            }
        }
    };

    Ok(CommitBody {
        tree: tree.ok_or(invalid("commit tree"))?,
        parents,
        author: author.ok_or(invalid("commit author"))?,
        committer: committer.ok_or(invalid("commit committer"))?,
        ord_change,
        committer_time,
        message,
    })
}
