//! M2 history objects: Tree, Change, View and Conflict (M2 Requirements 2, 3).
//!
//! All four are unsigned, content-addressed objects, stored like M1's blobs
//! and named by signed Operations. Field order (M2 design.md, Data Models):
//!
//! - **Tree** (`pqvcs/tree/v1`): entries, a list of (name bytes, kind u64,
//!   target Object_ID), strictly ascending by name bytes. Kinds: 1 file,
//!   2 executable file, 3 symlink, 4 directory, 5 conflict, 6 submodule.
//! - **Change** (`pqvcs/change/v1`): Change_ID (16 bytes), parents
//!   (list<Object_ID>), predecessors (list<Object_ID>), tree (Object_ID),
//!   description (bytes), time (u64 ms since the Unix epoch).
//! - **View** (`pqvcs/view/v1`): working-copy Revision (Object_ID), branches
//!   (list of name bytes and Revision Object_ID, strictly ascending by name).
//! - **Conflict** (`pqvcs/conflict/v1`): origin (u64, 1 undo by agent run),
//!   then the base, current and other sides, each a kind (u64, 0 for absent)
//!   and an Object_ID (one empty byte string when absent).
//!
//! **E11 (M2 Requirement 3).** A Tree_Entry holds only its name, kind and
//! target Object_ID. The kind says what to put on disk, not which object kind
//! the target is: the target's own domain tag says that. Decoding never reads
//! a target and accepts an Object_ID of either hash algorithm; the CLI checks
//! that targets use the Repository's hash when it writes and when it verifies.

use std::fmt;

use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError, PrimitiveError};
use crate::hash::ObjectId;
use crate::record::action::{decode_optional_object_id, encode_optional_object_id};

/// The longest Tree_Entry name, in bytes (M2 Requirement 2.8).
pub const MAX_NAME_LEN: usize = 255;

/// What a Tree_Entry puts on disk (M2 Requirement 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EntryKind {
    /// A regular file (1).
    File,
    /// An executable file (2).
    Executable,
    /// A symbolic link, whose target path is stored as a blob (3).
    Symlink,
    /// A directory, pointing at a Tree (4).
    Directory,
    /// A conflicted path, pointing at a Conflict (5).
    Conflict,
    /// A submodule, pointing at a Git_Link (6).
    Submodule,
}

impl EntryKind {
    /// Every kind, in code order.
    pub const ALL: [Self; 6] = [
        Self::File,
        Self::Executable,
        Self::Symlink,
        Self::Directory,
        Self::Conflict,
        Self::Submodule,
    ];

    /// The kind's number in an encoding.
    pub fn code(&self) -> u64 {
        match self {
            Self::File => 1,
            Self::Executable => 2,
            Self::Symlink => 3,
            Self::Directory => 4,
            Self::Conflict => 5,
            Self::Submodule => 6,
        }
    }

    /// The kind with this number.
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }
}

/// One entry of a [`Tree`]: a name, a kind and a target Object_ID, nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TreeEntry {
    /// The entry's name: one path component, as bytes (see [`check_entry_name`]).
    pub name: Vec<u8>,
    /// What the entry puts on disk.
    pub kind: EntryKind,
    /// The target object. Its kind comes from its own domain tag.
    pub target: ObjectId,
}

/// A directory listing (`pqvcs/tree/v1`). Entries are sorted by name bytes,
/// with no repeated names, and every name passes [`check_entry_name`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Tree {
    entries: Vec<TreeEntry>,
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

/// Checks every name, and that names are strictly ascending.
fn check_entries(entries: &[TreeEntry]) -> Result<(), DecodeError> {
    for e in entries {
        check_entry_name(&e.name)?;
    }
    if entries
        .iter()
        .zip(entries.iter().skip(1))
        .all(|(a, b)| a.name < b.name)
    {
        Ok(())
    } else {
        Err(invalid("tree entry order"))
    }
}

impl Tree {
    /// A Tree of `entries`, in any order. They are sorted by name bytes;
    /// a repeated name or a name [`check_entry_name`] rejects is
    /// [`DecodeError::InvalidValue`].
    pub fn new(mut entries: Vec<TreeEntry>) -> Result<Self, KernelError> {
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        check_entries(&entries)?;
        Ok(Self { entries })
    }

    /// The Tree with no entries.
    pub fn empty() -> Self {
        Self::default()
    }

    /// The entries, sorted by name bytes.
    pub fn entries(&self) -> &[TreeEntry] {
        &self.entries
    }

    /// The entry named `name`, if there is one.
    pub fn get(&self, name: &[u8]) -> Option<&TreeEntry> {
        self.entries
            .binary_search_by(|e| e.name.as_slice().cmp(name))
            .ok()
            .and_then(|i| self.entries.get(i))
    }
}

/// Smallest encoded size of a Tree_Entry: an empty name, a kind and an
/// Object_ID of two empty byte strings.
const MIN_ENTRY_LEN: usize = Decoder::MIN_BYTES_LEN
    .saturating_add(Decoder::MIN_U64_LEN)
    .saturating_add(ObjectId::MIN_ENCODED_LEN);

impl Canonical for Tree {
    const TAG: DomainTag = DomainTag::TREE;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.list(&self.entries, |e, entry| {
            e.bytes(&entry.name);
            e.u64(entry.kind.code());
            entry.target.encode_into(e);
        });
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined kind, a name
    /// [`check_entry_name`] rejects, or names that aren't strictly ascending.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let entries = d.list(MIN_ENTRY_LEN, |d| {
            let name = d.bytes()?.to_vec();
            let kind = EntryKind::from_code(d.u64()?).ok_or(invalid("tree entry kind"))?;
            let target = ObjectId::decode_from(d)?;
            Ok(TreeEntry { name, kind, target })
        })?;
        d.finish()?;
        check_entries(&entries)?;
        Ok(Self { entries })
    }
}

/// Checks one Tree_Entry name (M2 Requirements 2.8, 2.9).
///
/// Rejected: an empty name; more than [`MAX_NAME_LEN`] bytes; `.` and `..`;
/// any `/` or zero byte; and any name that, after removing trailing spaces
/// and periods and folding with [`fold`] (ASCII uppercase when the name isn't
/// valid UTF-8), is `.ORD` or `.GIT`, or `ORD~` or `GIT~` followed by one or
/// more ASCII digits. The last rule keeps a tree from writing into the
/// repository's own directory, or Git's, on disks that ignore case, trailing
/// dots and spaces, or use 8.3 short names. It is a format rule: every
/// platform refuses such a tree.
pub fn check_entry_name(name: &[u8]) -> Result<(), DecodeError> {
    let malformed = name.is_empty()
        || name.len() > MAX_NAME_LEN
        || name == b"."
        || name == b".."
        || name.iter().any(|&b| b == b'/' || b == 0);
    if malformed || pqvcs_path_guard::is_repository_alias(name) {
        Err(invalid("tree entry name"))
    } else {
        Ok(())
    }
}

/// Folds each character to its Unicode simple uppercase: the character's
/// `to_uppercase` when that is exactly one character, otherwise the character
/// itself. `ı` becomes `I`, so `.gıt` folds to `.GIT`.
///
/// Delegates to [`pqvcs_path_guard::fold`] so kernel, CLI, and server crates
/// share one canonical implementation (M2 Requirement 10.1).
pub fn fold(s: &str) -> String {
    pqvcs_path_guard::fold(s)
}

/// A Change_ID: 16 random bytes naming a Change across all its Revisions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChangeId(pub [u8; 16]);

impl ChangeId {
    /// Change_ID length in bytes.
    pub const LEN: usize = 16;

    /// A new random Change_ID from AWS-LC's random generator.
    pub fn random() -> Result<Self, KernelError> {
        let mut b = [0u8; Self::LEN];
        aws_lc_rs::rand::fill(&mut b)
            .map_err(|_| KernelError::InvalidParams("random number generation failed"))?;
        Ok(Self(b))
    }

    /// The text form: 32 letters from `k` to `z`, one per hex digit, with `0`
    /// as `z` and `f` as `k` (M2 Requirement 11.7), so a Change_ID can't be
    /// mistaken for a Revision's hex digest.
    pub fn render(&self) -> String {
        self.0
            .iter()
            .flat_map(|b| [b >> 4, b & 0x0f])
            .map(|n| char::from(b'z'.wrapping_sub(n)))
            .collect()
    }

    /// The hex digits (each 0 to 15) a rendered prefix stands for, or `None`
    /// if a character is outside `k` to `z` or the prefix is longer than a
    /// whole Change_ID.
    pub fn parse_prefix(s: &str) -> Option<Vec<u8>> {
        if s.len() > Self::LEN.saturating_mul(2) {
            return None;
        }
        s.bytes()
            .map(|c| (b'k'..=b'z').contains(&c).then(|| b'z'.wrapping_sub(c)))
            .collect()
    }
}

impl fmt::Debug for ChangeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChangeId({})", self.render())
    }
}

/// One Revision of a Change (`pqvcs/change/v1`). Who wrote it isn't stored
/// here; it comes from the signed Operation that created it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Change {
    /// The Change_ID, the same for every Revision of the Change.
    pub id: ChangeId,
    /// Parent Revisions. M2 writes zero or one.
    pub parents: Vec<ObjectId>,
    /// Earlier Revisions of this Change. M2 writes zero or one.
    pub predecessors: Vec<ObjectId>,
    /// The Revision's Tree.
    pub tree: ObjectId,
    /// The description: any bytes, shown escaped.
    pub description: Vec<u8>,
    /// Client time in milliseconds since the Unix epoch, UTC.
    pub time: u64,
}

fn decode_ids(d: &mut Decoder<'_>) -> Result<Vec<ObjectId>, DecodeError> {
    d.list(ObjectId::MIN_ENCODED_LEN, ObjectId::decode_from)
}

impl Canonical for Change {
    const TAG: DomainTag = DomainTag::CHANGE;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(&self.id.0);
        e.list(&self.parents, |e, id| id.encode_into(e));
        e.list(&self.predecessors, |e, id| id.encode_into(e));
        self.tree.encode_into(&mut e);
        e.bytes(&self.description);
        e.u64(self.time);
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] if the Change_ID isn't 16 bytes.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let id = <[u8; ChangeId::LEN]>::try_from(d.bytes()?)
            .map(ChangeId)
            .map_err(|_| invalid("change id"))?;
        let change = Self {
            id,
            parents: decode_ids(&mut d)?,
            predecessors: decode_ids(&mut d)?,
            tree: ObjectId::decode_from(&mut d)?,
            description: d.bytes()?.to_vec(),
            time: d.u64()?,
        };
        d.finish()?;
        Ok(change)
    }
}

/// The Repository's state after an Operation (`pqvcs/view/v1`,
/// `pqvcs/view/v2`, or `pqvcs/view/v3`): the default workspace's
/// Working_Copy_Change Revision, named branches, optional lightweight tags,
/// and optional named secondary workspaces, each sorted by name with no
/// repeats.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct View {
    /// The `default` workspace's Working_Copy_Change Revision.
    pub working_copy: ObjectId,
    pub(crate) branches: Vec<(Vec<u8>, ObjectId)>,
    pub(crate) tags: Vec<(Vec<u8>, ObjectId)>,
    pub(crate) workspaces: Vec<(Vec<u8>, ObjectId)>,
}

fn check_branches(branches: &[(Vec<u8>, ObjectId)]) -> Result<(), DecodeError> {
    if branches
        .iter()
        .zip(branches.iter().skip(1))
        .all(|(a, b)| a.0 < b.0)
    {
        Ok(())
    } else {
        Err(invalid("view branch order"))
    }
}

fn check_tags(tags: &[(Vec<u8>, ObjectId)]) -> Result<(), DecodeError> {
    if tags.iter().zip(tags.iter().skip(1)).all(|(a, b)| a.0 < b.0) {
        Ok(())
    } else {
        Err(invalid("view tag order"))
    }
}

use crate::history_workspace::check_workspaces;

impl View {
    /// The implicit primary workspace name (`default`), whose revision is
    /// always stored in [`Self::working_copy`].
    pub const DEFAULT_WORKSPACE: &'static [u8] = b"default";

    /// A View with `branches` in any order and no tags or secondary workspaces.
    /// Branches are sorted by name bytes; a repeated name is
    /// [`DecodeError::InvalidValue`].
    pub fn new(
        working_copy: ObjectId,
        branches: Vec<(Vec<u8>, ObjectId)>,
    ) -> Result<Self, KernelError> {
        Self::new_with_tags(working_copy, branches, Vec::new())
    }

    /// A View with `branches` and `tags` in any order and no secondary
    /// workspaces. Both lists are sorted by name bytes; a repeated name in
    /// either list is [`DecodeError::InvalidValue`].
    pub fn new_with_tags(
        working_copy: ObjectId,
        branches: Vec<(Vec<u8>, ObjectId)>,
        tags: Vec<(Vec<u8>, ObjectId)>,
    ) -> Result<Self, KernelError> {
        Self::new_with_workspaces(working_copy, branches, tags, Vec::new())
    }

    /// A View with `branches`, `tags`, and secondary `workspaces` in any order.
    /// All lists are sorted by name bytes; repeated names, empty workspace
    /// names, or a secondary workspace named `default` are
    /// [`DecodeError::InvalidValue`].
    pub fn new_with_workspaces(
        working_copy: ObjectId,
        mut branches: Vec<(Vec<u8>, ObjectId)>,
        mut tags: Vec<(Vec<u8>, ObjectId)>,
        mut workspaces: Vec<(Vec<u8>, ObjectId)>,
    ) -> Result<Self, KernelError> {
        branches.sort_by(|a, b| a.0.cmp(&b.0));
        check_branches(&branches)?;
        tags.sort_by(|a, b| a.0.cmp(&b.0));
        check_tags(&tags)?;
        workspaces.sort_by(|a, b| a.0.cmp(&b.0));
        check_workspaces(&workspaces)?;
        Ok(Self {
            working_copy,
            branches,
            tags,
            workspaces,
        })
    }

    /// The branches, sorted by name bytes.
    pub fn branches(&self) -> &[(Vec<u8>, ObjectId)] {
        &self.branches
    }

    /// The Revision the branch `name` points at, if it is set.
    pub fn branch(&self, name: &[u8]) -> Option<&ObjectId> {
        self.branches
            .binary_search_by(|(n, _)| n.as_slice().cmp(name))
            .ok()
            .and_then(|i| self.branches.get(i))
            .map(|(_, id)| id)
    }

    /// The lightweight tags, sorted by name bytes.
    pub fn tags(&self) -> &[(Vec<u8>, ObjectId)] {
        &self.tags
    }

    /// The Revision the tag `name` points at, if it is set.
    pub fn tag(&self, name: &[u8]) -> Option<&ObjectId> {
        self.tags
            .binary_search_by(|(n, _)| n.as_slice().cmp(name))
            .ok()
            .and_then(|i| self.tags.get(i))
            .map(|(_, id)| id)
    }
}

impl Canonical for View {
    const TAG: DomainTag = DomainTag::VIEW;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let tag = if !self.workspaces.is_empty() {
            DomainTag::VIEW_V3
        } else if !self.tags.is_empty() {
            DomainTag::VIEW_V2
        } else {
            DomainTag::VIEW
        };
        let mut e = Encoder::new(tag);
        self.working_copy.encode_into(&mut e);
        e.list(&self.branches, |e, (name, id)| {
            e.bytes(name);
            id.encode_into(e);
        });
        if tag == DomainTag::VIEW_V2 || tag == DomainTag::VIEW_V3 {
            e.list(&self.tags, |e, (name, id)| {
                e.bytes(name);
                id.encode_into(e);
            });
        }
        if tag == DomainTag::VIEW_V3 {
            e.list(&self.workspaces, |e, (name, id)| {
                e.bytes(name);
                id.encode_into(e);
            });
        }
        e.finish()
    }

    /// Decodes `pqvcs/view/v1` (empty tags and workspaces), `pqvcs/view/v2`
    /// (empty workspaces), and `pqvcs/view/v3` (non-empty secondary
    /// workspaces). [`DecodeError::InvalidValue`] if branch, tag, or workspace
    /// names aren't strictly ascending or if a secondary workspace is empty or
    /// named `default`.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let has_tag = |tag: DomainTag| {
            bytes
                .strip_prefix(tag.name().as_bytes())
                .is_some_and(|rest| rest.first() == Some(&0))
        };
        let tag = if has_tag(DomainTag::VIEW_V3) {
            DomainTag::VIEW_V3
        } else if has_tag(DomainTag::VIEW_V2) {
            DomainTag::VIEW_V2
        } else {
            DomainTag::VIEW
        };
        let mut d = Decoder::new(bytes, tag)?;
        let working_copy = ObjectId::decode_from(&mut d)?;
        let item_len = Decoder::MIN_BYTES_LEN.saturating_add(ObjectId::MIN_ENCODED_LEN);
        let branches = d.list(item_len, |d| {
            Ok((d.bytes()?.to_vec(), ObjectId::decode_from(d)?))
        })?;
        let tags = if tag == DomainTag::VIEW_V2 || tag == DomainTag::VIEW_V3 {
            d.list(item_len, |d| {
                Ok((d.bytes()?.to_vec(), ObjectId::decode_from(d)?))
            })?
        } else {
            Vec::new()
        };
        let workspaces = if tag == DomainTag::VIEW_V3 {
            let ws = d.list(item_len, |d| {
                Ok((d.bytes()?.to_vec(), ObjectId::decode_from(d)?))
            })?;
            if ws.is_empty() {
                return Err(invalid("view v3 empty workspaces"));
            }
            ws
        } else {
            Vec::new()
        };
        d.finish()?;
        check_branches(&branches)?;
        check_tags(&tags)?;
        check_workspaces(&workspaces)?;
        Ok(Self {
            working_copy,
            branches,
            tags,
            workspaces,
        })
    }
}

/// Why a Conflict was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConflictOrigin {
    /// `ord undo --run` met later work on a path the run changed (1).
    UndoRun,
    /// `ord merge` met divergent changes on a path (2).
    Merge,
    /// `ord rebase` or `ord duplicate` met divergent changes on a path (3).
    Rebase,
}

impl ConflictOrigin {
    /// The origin's number in an encoding.
    pub fn code(&self) -> u64 {
        match self {
            Self::UndoRun => 1,
            Self::Merge => 2,
            Self::Rebase => 3,
        }
    }

    /// The origin with this number.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::UndoRun),
            2 => Some(Self::Merge),
            3 => Some(Self::Rebase),
            _ => None,
        }
    }
}

/// One side of a [`Conflict`]: a kind and a target, both present or both
/// absent. A side never has kind [`EntryKind::Conflict`]; encoding such a
/// side, or one with only one of the two, is refused.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct ConflictSide {
    /// The side's kind, `None` when the path is absent on this side.
    pub kind: Option<EntryKind>,
    /// The side's target, `None` when the path is absent on this side.
    pub target: Option<ObjectId>,
}

impl ConflictSide {
    /// A side on which the path is absent.
    pub fn absent() -> Self {
        Self::default()
    }

    /// A side holding an entry of `kind` pointing at `target`.
    pub fn entry(kind: EntryKind, target: ObjectId) -> Self {
        Self {
            kind: Some(kind),
            target: Some(target),
        }
    }

    #[doc(hidden)]
    pub fn encode_into(&self, e: &mut Encoder) {
        match (self.kind, &self.target) {
            (Some(kind), Some(_)) if kind != EntryKind::Conflict => e.u64(kind.code()),
            (None, None) => e.u64(0),
            _ => {
                e.refuse(
                    "a conflict side needs both a kind and a target, or neither, and not kind 5",
                );
                e.u64(0);
            }
        }
        encode_optional_object_id(e, self.target.as_ref());
    }

    #[doc(hidden)]
    pub fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let code = d.u64()?;
        let target = decode_optional_object_id(d)?;
        match (code, target) {
            (0, None) => Ok(Self::absent()),
            (0, Some(_)) | (_, None) => Err(invalid("conflict side")),
            (code, Some(target)) => match EntryKind::from_code(code) {
                Some(kind) if kind != EntryKind::Conflict => Ok(Self::entry(kind, target)),
                _ => Err(invalid("conflict side kind")),
            },
        }
    }
}

/// A per-file conflict (`pqvcs/conflict/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Conflict {
    /// Why it was recorded.
    pub origin: ConflictOrigin,
    /// The common base.
    pub base: ConflictSide,
    /// The side the Working_Copy had.
    pub current: ConflictSide,
    /// The side the command wanted.
    pub other: ConflictSide,
}

impl Canonical for Conflict {
    const TAG: DomainTag = DomainTag::CONFLICT;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        e.u64(self.origin.code());
        self.base.encode_into(&mut e);
        self.current.encode_into(&mut e);
        self.other.encode_into(&mut e);
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined origin or kind, a side
    /// of kind 5, kind 0 with an Object_ID, or a non-zero kind without one.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let origin = ConflictOrigin::from_code(d.u64()?).ok_or(invalid("conflict origin"))?;
        let conflict = Self {
            origin,
            base: ConflictSide::decode_from(&mut d)?,
            current: ConflictSide::decode_from(&mut d)?,
            other: ConflictSide::decode_from(&mut d)?,
        };
        d.finish()?;
        Ok(conflict)
    }
}

/// A multi-sided per-file conflict (`pqvcs/conflict/v2`).
///
/// Represents an ordered conflict-algebra expression with `bases` (removed /
/// base terms) and `adds` (added / positive terms), preserving the invariant
/// `bases.len() >= 1` and `adds.len() == bases.len() + 1`. Every individual
/// [`ConflictSide`] obeys the same rules as `pqvcs/conflict/v1` (in particular,
/// [`EntryKind::Conflict`] is forbidden inside a side).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MultiConflict {
    /// Why it was recorded.
    pub origin: ConflictOrigin,
    /// Ordered list of base (removed) terms.
    pub bases: Vec<ConflictSide>,
    /// Ordered list of added (positive) terms.
    pub adds: Vec<ConflictSide>,
}

impl MultiConflict {
    /// Converts a 3-term `pqvcs/conflict/v1` [`Conflict`] into a [`MultiConflict`].
    pub fn from_v1(conflict: &Conflict) -> Self {
        Self {
            origin: conflict.origin,
            bases: vec![conflict.base.clone()],
            adds: vec![conflict.current.clone(), conflict.other.clone()],
        }
    }

    /// Converts a 3-term [`MultiConflict`] (`bases.len() == 1 && adds.len() == 2`)
    /// into a `pqvcs/conflict/v1` [`Conflict`]. Returns `None` for conflicts with
    /// more than three terms or invalid term counts.
    pub fn to_v1(&self) -> Option<Conflict> {
        match (self.bases.as_slice(), self.adds.as_slice()) {
            ([base], [current, other]) => Some(Conflict {
                origin: self.origin,
                base: base.clone(),
                current: current.clone(),
                other: other.clone(),
            }),
            _ => None,
        }
    }

    /// Returns `true` when this conflict has more than two added sides (more than
    /// three total terms).
    pub fn is_multi_sided(&self) -> bool {
        self.adds.len() > 2
    }

    /// Decodes either a `pqvcs/conflict/v1` or `pqvcs/conflict/v2` object into a
    /// [`MultiConflict`].
    pub fn decode_any(bytes: &[u8]) -> Result<Self, DecodeError> {
        let is_v2 = bytes
            .strip_prefix(Self::TAG.name().as_bytes())
            .is_some_and(|rest| rest.first() == Some(&0));
        if is_v2 {
            Self::decode(bytes)
        } else {
            Conflict::decode(bytes).map(|c| Self::from_v1(&c))
        }
    }

    /// Encodes as `pqvcs/conflict/v1` when the conflict has 1 base and 2 added
    /// terms, or as `pqvcs/conflict/v2` otherwise.
    pub fn encode_minimal(&self) -> Result<Vec<u8>, KernelError> {
        if let Some(v1) = self.to_v1() {
            Ok(v1.encode()?)
        } else {
            Ok(self.encode()?)
        }
    }
}

impl Canonical for MultiConflict {
    const TAG: DomainTag = DomainTag::CONFLICT_V2;

    fn encode(&self) -> Result<Vec<u8>, PrimitiveError> {
        let mut e = Encoder::new(Self::TAG);
        if self.bases.is_empty() || self.bases.len().checked_add(1) != Some(self.adds.len()) {
            e.refuse(
                "a multi-sided conflict needs at least one base term and one more added term than base terms",
            );
        }
        e.u64(self.origin.code());
        e.list(&self.bases, |e, side| side.encode_into(e));
        e.list(&self.adds, |e, side| side.encode_into(e));
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for an undefined origin, invalid term counts,
    /// or any invalid [`ConflictSide`] (including [`EntryKind::Conflict`]).
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let origin = ConflictOrigin::from_code(d.u64()?).ok_or(invalid("conflict origin"))?;
        let bases = d.list(12, ConflictSide::decode_from)?;
        let adds = d.list(12, ConflictSide::decode_from)?;
        if bases.is_empty() || bases.len().checked_add(1) != Some(adds.len()) {
            return Err(invalid("multi-conflict term counts"));
        }
        d.finish()?;
        Ok(Self {
            origin,
            bases,
            adds,
        })
    }
}
