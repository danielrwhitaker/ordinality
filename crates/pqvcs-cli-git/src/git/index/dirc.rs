//! Shared DIRC v2/v3 Git index reader, writer, staged-tree hasher, and
//! in-memory target-tree merger.
//!
//! This module provides one validated DIRC v2/v3 parser shared by staged-tree
//! capture, in-process index reset, and targeted stat refresh. Non-standard
//! index layouts (DIRC v4, split-index `"link"`, non-zero merge stages,
//! intent-to-add entries, or malformed data) return `None` so callers fall back
//! to Git.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::git::{
    git_index_checksum, git_object_id, parse_commit_body, GitId, GitObjectType, ObjectFormat,
};

use crate::git::binary::Git;
use crate::git::objects::{parse_tree, tree_body, CatFile, GitTreeEntry};

use super::{empty_tree, IndexSnapshot, ResetTarget};

/// Maximum directory nesting depth handled in process before falling back to Git.
const MAX_TREE_DEPTH: usize = 256;

#[cfg(debug_assertions)]
std::thread_local! {
    static DIRC_OBJECT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_dirc_object_read() {
    DIRC_OBJECT_READS.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of Git object reads performed by
/// [`build_replacement_index`] on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_dirc_object_read_count() -> usize {
    DIRC_OBJECT_READS.with(|count| count.replace(0))
}

/// Cached filesystem stat metadata stored in a DIRC v2/v3 index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(hidden)]
pub struct StatFields {
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub dev: u32,
    pub ino: u32,
    pub uid: u32,
    pub gid: u32,
    pub file_size: u32,
}

impl StatFields {
    pub(super) const ZERO: Self = Self {
        ctime_sec: 0,
        ctime_nsec: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        dev: 0,
        ino: 0,
        uid: 0,
        gid: 0,
        file_size: 0,
    };

    pub(super) fn is_zeroed(&self) -> bool {
        *self == Self::ZERO
    }

    #[cfg(unix)]
    pub(super) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        Some(Self {
            ctime_sec: u32::try_from(meta.ctime()).ok()?,
            ctime_nsec: u32::try_from(meta.ctime_nsec()).ok()?,
            mtime_sec: u32::try_from(meta.mtime()).ok()?,
            mtime_nsec: u32::try_from(meta.mtime_nsec()).ok()?,
            dev: meta.dev() as u32,
            ino: meta.ino() as u32,
            uid: meta.uid(),
            gid: meta.gid(),
            file_size: meta.size() as u32,
        })
    }

    #[cfg(not(unix))]
    pub(super) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        stat_fields_from_mtime(meta.modified().ok()?, meta.len())
    }

    #[doc(hidden)]
    pub fn smudge_if_racy(&mut self, index_write_sec: u32) {
        if self.mtime_sec >= index_write_sec {
            self.file_size = 0;
        }
    }

    pub(super) fn read_from(buf: &[u8], offset: usize) -> Option<Self> {
        Some(Self {
            ctime_sec: read_u32_be(buf, offset)?,
            ctime_nsec: read_u32_be(buf, offset.checked_add(4)?)?,
            mtime_sec: read_u32_be(buf, offset.checked_add(8)?)?,
            mtime_nsec: read_u32_be(buf, offset.checked_add(12)?)?,
            dev: read_u32_be(buf, offset.checked_add(16)?)?,
            ino: read_u32_be(buf, offset.checked_add(20)?)?,
            // offset + 24..28 is mode.
            uid: read_u32_be(buf, offset.checked_add(28)?)?,
            gid: read_u32_be(buf, offset.checked_add(32)?)?,
            file_size: read_u32_be(buf, offset.checked_add(36)?)?,
        })
    }

    pub(super) fn write_into(&self, buf: &mut [u8], offset: usize) -> Option<()> {
        write_u32_be(buf, offset, self.ctime_sec)?;
        write_u32_be(buf, offset.checked_add(4)?, self.ctime_nsec)?;
        write_u32_be(buf, offset.checked_add(8)?, self.mtime_sec)?;
        write_u32_be(buf, offset.checked_add(12)?, self.mtime_nsec)?;
        write_u32_be(buf, offset.checked_add(16)?, self.dev)?;
        write_u32_be(buf, offset.checked_add(20)?, self.ino)?;
        // offset + 24..28 is mode; preserve it verbatim.
        write_u32_be(buf, offset.checked_add(28)?, self.uid)?;
        write_u32_be(buf, offset.checked_add(32)?, self.gid)?;
        write_u32_be(buf, offset.checked_add(36)?, self.file_size)?;
        Some(())
    }

    fn extend_into(&self, out: &mut Vec<u8>, mode: u32) {
        out.extend_from_slice(&self.ctime_sec.to_be_bytes());
        out.extend_from_slice(&self.ctime_nsec.to_be_bytes());
        out.extend_from_slice(&self.mtime_sec.to_be_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_be_bytes());
        out.extend_from_slice(&self.dev.to_be_bytes());
        out.extend_from_slice(&self.ino.to_be_bytes());
        out.extend_from_slice(&mode.to_be_bytes());
        out.extend_from_slice(&self.uid.to_be_bytes());
        out.extend_from_slice(&self.gid.to_be_bytes());
        out.extend_from_slice(&self.file_size.to_be_bytes());
    }
}

#[cfg(any(not(unix), debug_assertions))]
#[doc(hidden)]
pub fn stat_fields_from_mtime(mtime: SystemTime, file_size: u64) -> Option<StatFields> {
    let mtime = mtime.duration_since(UNIX_EPOCH).ok()?;
    let mtime_sec = u32::try_from(mtime.as_secs()).ok()?;
    let mtime_nsec = mtime.subsec_nanos();
    // Git for Windows `mingw_lstat` sets `st_ctime` from `ftLastWriteTime`
    // (same as `st_mtime`) rather than file creation time, and filesystems
    // that omit creation timestamps still have a valid modification time.
    Some(StatFields {
        ctime_sec: mtime_sec,
        ctime_nsec: mtime_nsec,
        mtime_sec,
        mtime_nsec,
        dev: 0,
        ino: 0,
        uid: 0,
        gid: 0,
        file_size: file_size as u32,
    })
}

pub(super) fn system_time_to_u32_secs(time: SystemTime) -> u32 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u32::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn write_u32_be(buf: &mut [u8], offset: usize, value: u32) -> Option<()> {
    let end = offset.checked_add(4)?;
    buf.get_mut(offset..end)?
        .copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// A borrowed entry parsed from a validated DIRC v2/v3 index buffer.
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub struct DircEntryRef<'a> {
    pub(super) offset: usize,
    pub stat: StatFields,
    pub mode: u32,
    pub oid: &'a [u8],
    pub(super) stage: u8,
    pub(super) assume_valid: bool,
    pub(super) skip_worktree: bool,
    pub(super) intent_to_add: bool,
    pub path: &'a [u8],
}

/// A validated DIRC v2/v3 index parsed from raw bytes.
#[derive(Debug)]
#[doc(hidden)]
pub struct ParsedDirc<'a> {
    pub(super) format: ObjectFormat,
    pub(super) body_end: usize,
    pub entries: Vec<DircEntryRef<'a>>,
    pub tree_extension: Option<&'a [u8]>,
    pub(super) has_non_zero_stage: bool,
    pub(super) has_intent_to_add: bool,
}

/// An owned DIRC v2 entry ready for serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DircEntry {
    pub stat: StatFields,
    pub mode: u32,
    pub oid: Vec<u8>,
    pub path: Vec<u8>,
}

/// Parses and validates a DIRC v2/v3 index buffer for `format`, rejecting
/// DIRC v4, split-index (`"link"`), bad checksums, and malformed layouts.
#[doc(hidden)]
pub fn parse_dirc(format: ObjectFormat, buf: &[u8]) -> Option<ParsedDirc<'_>> {
    let oid_len = format.digest_len();
    let min_len = 12usize.checked_add(oid_len)?;
    if buf.len() < min_len {
        return None;
    }
    if buf.get(0..4) != Some(b"DIRC".as_slice()) {
        return None;
    }
    let version = read_u32_be(buf, 4)?;
    if version != 2 && version != 3 {
        return None;
    }
    let num_entries = usize::try_from(read_u32_be(buf, 8)?).ok()?;
    let body_end = buf.len().checked_sub(oid_len)?;
    let (body_slice, checksum_slice) = (buf.get(..body_end)?, buf.get(body_end..)?);
    if git_index_checksum(format, body_slice).as_slice() != checksum_slice {
        return None;
    }

    let oid_and_fixed = 40usize.checked_add(oid_len)?;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(num_entries.min(4096));
    let mut has_non_zero_stage = false;
    let mut has_intent_to_add = false;

    for _ in 0..num_entries {
        let entry_start = pos;
        let flags_offset = entry_start.checked_add(oid_and_fixed)?;
        let flags_end = flags_offset.checked_add(2)?;
        if flags_end > body_end {
            return None;
        }
        let flags = read_u16_be(buf, flags_offset)?;
        let extended = (flags & 0x4000) != 0;
        if extended && version < 3 {
            return None;
        }
        let (extended_flags, name_start) = if extended {
            let ext_end = flags_offset.checked_add(4)?;
            if ext_end > body_end {
                return None;
            }
            (read_u16_be(buf, flags_end)?, ext_end)
        } else {
            (0u16, flags_end)
        };
        if name_start >= body_end {
            return None;
        }
        let flag_name_len = usize::from(flags & 0x0FFF);
        let name_end = if flag_name_len < 0x0FFF {
            let end = name_start.checked_add(flag_name_len)?;
            if end >= body_end || buf.get(end) != Some(&0) {
                return None;
            }
            end
        } else {
            let tail = buf.get(name_start..body_end)?;
            let rel = tail.iter().position(|&b| b == 0)?;
            name_start.checked_add(rel)?
        };
        let path = buf.get(name_start..name_end)?;
        if path.is_empty() || path.starts_with(b"/") {
            return None;
        }
        let raw_len = name_end.checked_sub(entry_start)?;
        let padded_len = raw_len.checked_add(8).map(|n| n & !7)?;
        let next_pos = entry_start.checked_add(padded_len)?;
        let padding = buf.get(name_end..next_pos)?;
        if next_pos > body_end || !padding.iter().all(|&b| b == 0) {
            return None;
        }

        let stat = StatFields::read_from(buf, entry_start)?;
        let mode = read_u32_be(buf, entry_start.checked_add(24)?)?;
        let oid = buf.get(entry_start.checked_add(40)?..flags_offset)?;
        let stage = ((flags >> 12) & 0x3) as u8;
        let assume_valid = (flags & 0x8000) != 0;
        let skip_worktree = (extended_flags & 0x4000) != 0;
        let intent_to_add = (extended_flags & 0x2000) != 0;
        if stage != 0 {
            has_non_zero_stage = true;
        }
        if intent_to_add {
            has_intent_to_add = true;
        }
        entries.push(DircEntryRef {
            offset: entry_start,
            stat,
            mode,
            oid,
            stage,
            assume_valid,
            skip_worktree,
            intent_to_add,
            path,
        });
        pos = next_pos;
    }

    let mut tree_extension = None;
    let mut saw_tree_extension = false;
    while pos < body_end {
        let ext_sig_end = pos.checked_add(4)?;
        let ext_hdr_end = pos.checked_add(8)?;
        if ext_hdr_end > body_end {
            return None;
        }
        let sig = buf.get(pos..ext_sig_end)?;
        if sig == b"link" {
            return None;
        }
        let ext_size = usize::try_from(read_u32_be(buf, ext_sig_end)?).ok()?;
        let next_pos = ext_hdr_end.checked_add(ext_size)?;
        if next_pos > body_end {
            return None;
        }
        if sig == b"TREE" {
            if saw_tree_extension {
                tree_extension = None;
            } else {
                tree_extension = buf.get(ext_hdr_end..next_pos);
                saw_tree_extension = true;
            }
        }
        pos = next_pos;
    }
    if pos != body_end {
        return None;
    }

    Some(ParsedDirc {
        format,
        body_end,
        entries,
        tree_extension,
        has_non_zero_stage,
        has_intent_to_add,
    })
}

/// Parses a DIRC v2/v3 buffer when the caller may or may not know `ObjectFormat`.
/// When `expected_format` is `None`, the trailing checksum unambiguously selects
/// SHA-1 or SHA-256.
pub(super) fn parse_dirc_auto(
    buf: &[u8],
    expected_format: Option<ObjectFormat>,
) -> Option<ParsedDirc<'_>> {
    if let Some(format) = expected_format {
        return parse_dirc(format, buf);
    }
    parse_dirc(ObjectFormat::Sha1, buf).or_else(|| parse_dirc(ObjectFormat::Sha256, buf))
}

/// Serializes `entries` into a valid DIRC v2 index with trailing checksum and
/// no `TREE` or `REUC` extensions. Entries are sorted in raw path byte order.
#[doc(hidden)]
pub fn serialize_dirc(format: ObjectFormat, entries: &[DircEntry]) -> Option<Vec<u8>> {
    let oid_len = format.digest_len();
    let num_entries = u32::try_from(entries.len()).ok()?;
    let mut sorted: Vec<&DircEntry> = entries.iter().collect();
    sorted.sort_by(|left, right| left.path.cmp(&right.path));

    let mut out = Vec::with_capacity(
        12usize
            .saturating_add(oid_len)
            .saturating_add(sorted.len().saturating_mul(64)),
    );
    out.extend_from_slice(b"DIRC");
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(&num_entries.to_be_bytes());

    let mut prev_path: Option<&[u8]> = None;
    for entry in sorted {
        if entry.oid.len() != oid_len
            || entry.path.is_empty()
            || entry.path.starts_with(b"/")
            || entry.path.contains(&0)
        {
            return None;
        }
        if prev_path.is_some_and(|prev| prev == entry.path.as_slice()) {
            return None;
        }
        prev_path = Some(entry.path.as_slice());

        let entry_start = out.len();
        entry.stat.extend_into(&mut out, entry.mode);
        out.extend_from_slice(&entry.oid);
        let name_len = entry.path.len().min(0x0FFF) as u16;
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(&entry.path);
        let raw_len = out.len().checked_sub(entry_start)?;
        let rem = raw_len & 7;
        let pad = 8usize.checked_sub(rem)?;
        out.resize(out.len().checked_add(pad)?, 0);
    }

    let checksum = git_index_checksum(format, &out);
    out.extend_from_slice(&checksum);
    Some(out)
}

/// Computes the staged root tree ID in process for a snapshot, or returns `None`
/// if the caller should fall back to `git write-tree`.
pub(super) fn compute_staged_tree_for_snapshot(
    snapshot: &IndexSnapshot,
    expected_format: Option<ObjectFormat>,
) -> Option<GitId> {
    let Some(bytes) = snapshot.bytes.as_deref() else {
        return expected_format.map(empty_tree);
    };
    let parsed = parse_dirc_auto(bytes, expected_format)?;
    compute_staged_tree(&parsed)
}

/// Computes the staged root tree ID from a validated DIRC v2/v3 index.
///
/// Uses the root `TREE` cache-tree extension when it covers all entries, or
/// hashes hierarchical `GitTreeEntry` lists with `tree_body` and `git_object_id`.
#[doc(hidden)]
pub fn compute_staged_tree(parsed: &ParsedDirc<'_>) -> Option<GitId> {
    if parsed.has_non_zero_stage || parsed.has_intent_to_add {
        return None;
    }
    if parsed.entries.is_empty() {
        return Some(empty_tree(parsed.format));
    }
    if let Some(tree_ext) = parsed.tree_extension
        && let Some(root_id) =
            parse_valid_root_cache_tree(parsed.format, tree_ext, parsed.entries.len())
    {
        return Some(root_id);
    }
    hash_entries_as_tree(parsed.format, &parsed.entries)
}

fn parse_ascii_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse::<usize>().ok()
}

/// Parses the root entry of a Git `TREE` cache-tree extension.
///
/// Returns `Some(GitId)` only when the root path is empty, the entry count is
/// non-negative and equals `expected_entries`, and the root tree OID is present.
fn parse_valid_root_cache_tree(
    format: ObjectFormat,
    payload: &[u8],
    expected_entries: usize,
) -> Option<GitId> {
    // Root node path component is empty, terminated by NUL.
    let rest = payload.strip_prefix(b"\0")?;
    let space = rest.iter().position(|&b| b == b' ')?;
    let count_bytes = rest.get(..space)?;
    let entry_count = parse_ascii_usize(count_bytes)?;
    if entry_count != expected_entries {
        return None;
    }
    let after_space = rest.get(space.checked_add(1)?..)?;
    let newline = after_space.iter().position(|&b| b == b'\n')?;
    let subtree_count = parse_ascii_usize(after_space.get(..newline)?)?;
    let after_newline = after_space.get(newline.checked_add(1)?..)?;
    let oid_len = format.digest_len();
    let oid_bytes = after_newline.get(..oid_len)?;
    if subtree_count == 0 && after_newline.len() != oid_len {
        return None;
    }
    GitId::new(format, oid_bytes).ok()
}

#[derive(Default)]
struct TreeNode {
    files: BTreeMap<Vec<u8>, GitTreeEntry>,
    dirs: BTreeMap<Vec<u8>, TreeNode>,
}

fn is_valid_index_leaf_mode(mode: u32) -> bool {
    matches!(mode, 0o100644 | 0o100755 | 0o120000 | 0o160000)
}

fn hash_entries_as_tree(format: ObjectFormat, entries: &[DircEntryRef<'_>]) -> Option<GitId> {
    let mut root = TreeNode::default();
    for entry in entries {
        if !is_valid_index_leaf_mode(entry.mode) {
            return None;
        }
        let id = GitId::new(format, entry.oid).ok()?;
        let mut parts = entry.path.split(|&b| b == b'/');
        let mut components: Vec<&[u8]> = Vec::new();
        for part in &mut parts {
            if part.is_empty() || part == b"." || part == b".." {
                return None;
            }
            components.push(part);
        }
        let (leaf, dir_parts) = components.split_last()?;
        if dir_parts.len() > MAX_TREE_DEPTH {
            return None;
        }
        let mut node = &mut root;
        for dir in dir_parts {
            if node.files.contains_key(*dir) {
                return None;
            }
            node = node.dirs.entry((*dir).to_vec()).or_default();
        }
        if node.dirs.contains_key(*leaf) || node.files.contains_key(*leaf) {
            return None;
        }
        node.files.insert(
            (*leaf).to_vec(),
            GitTreeEntry {
                mode: u64::from(entry.mode),
                name: (*leaf).to_vec(),
                id,
            },
        );
    }
    hash_tree_node(format, &root, 0)
}

fn hash_tree_node(format: ObjectFormat, node: &TreeNode, depth: usize) -> Option<GitId> {
    if depth > MAX_TREE_DEPTH {
        return None;
    }
    let mut entries = Vec::with_capacity(node.files.len().saturating_add(node.dirs.len()));
    for file in node.files.values() {
        entries.push(file.clone());
    }
    let next_depth = depth.checked_add(1)?;
    for (name, child) in &node.dirs {
        let child_id = hash_tree_node(format, child, next_depth)?;
        entries.push(GitTreeEntry {
            mode: 0o040000,
            name: name.clone(),
            id: child_id,
        });
    }
    let body = tree_body(&entries).ok()?;
    Some(git_object_id(format, GitObjectType::Tree, &body))
}

fn is_clean_prior_entry(entry: &DircEntryRef<'_>) -> bool {
    entry.stage == 0 && !entry.assume_valid && !entry.skip_worktree && !entry.intent_to_add
}

fn is_prunable_prior_entry(entry: &DircEntryRef<'_>) -> bool {
    is_clean_prior_entry(entry)
        && is_valid_index_leaf_mode(entry.mode)
        && entry.path.iter().filter(|&&b| b == b'/').count() <= MAX_TREE_DEPTH
}

fn prior_entries_strictly_sorted(entries: &[DircEntryRef<'_>]) -> bool {
    entries.windows(2).all(|pair| {
        matches!(
            (pair.first(), pair.get(1)),
            (Some(left), Some(right)) if left.path < right.path
        )
    })
}

fn is_git_tree_strictly_sorted(entries: &[GitTreeEntry]) -> bool {
    entries.windows(2).all(|pair| {
        matches!(
            (pair.first(), pair.get(1)),
            (Some(left), Some(right)) if left.cmp_tree_order(right) == Ordering::Less
        )
    })
}

fn prior_dir_slice<'a>(entries: &'a [DircEntryRef<'a>], dir_path: &[u8]) -> &'a [DircEntryRef<'a>] {
    let mut dir_prefix = Vec::with_capacity(dir_path.len().saturating_add(1));
    dir_prefix.extend_from_slice(dir_path);
    dir_prefix.push(b'/');
    let start = entries.partition_point(|entry| entry.path < dir_prefix.as_slice());
    let tail = entries.get(start..).unwrap_or(&[]);
    let len = tail.partition_point(|entry| entry.path.starts_with(dir_prefix.as_slice()));
    tail.get(..len).unwrap_or(&[])
}

fn try_copy_pruned_slice(
    slice: &[DircEntryRef<'_>],
    prior_mtime_sec: u32,
    merged: &mut Vec<DircEntry>,
) -> bool {
    if !slice.iter().all(is_prunable_prior_entry) {
        return false;
    }
    merged.reserve(slice.len());
    for prev in slice {
        let mut stat = prev.stat;
        stat.smudge_if_racy(prior_mtime_sec);
        merged.push(DircEntry {
            stat,
            mode: prev.mode,
            oid: prev.oid.to_vec(),
            path: prev.path.to_vec(),
        });
    }
    true
}

enum PriorLookup<'a> {
    None,
    Sorted(&'a [DircEntryRef<'a>]),
    Map(HashMap<&'a [u8], DircEntryRef<'a>>),
}

impl<'a> PriorLookup<'a> {
    fn get(&self, path: &[u8]) -> Option<DircEntryRef<'a>> {
        match self {
            Self::None => None,
            Self::Sorted(entries) => entries
                .binary_search_by(|entry| entry.path.cmp(path))
                .ok()
                .and_then(|idx| entries.get(idx).copied()),
            Self::Map(map) => map.get(path).copied(),
        }
    }
}

struct WalkFrame {
    prefix: Vec<u8>,
    target_tree: GitId,
    prior_tree: Option<GitId>,
    depth: usize,
}

/// Builds a replacement DIRC v2 index in memory by walking `target` through
/// `cat_file` and merging with prior `expected` index entries.
///
/// When `prior_tree` is provided and matches the prior parsed index, unchanged
/// subtrees are pruned by copying their sorted entry slices from `expected`
/// with racy-git smudging applied instead of reading unchanged Git tree objects.
///
/// Returns `None` if any precondition fails (invalid/unsupported prior index,
/// missing prior mtime when prior bytes exist, missing/unexpected Git object,
/// or excessive tree depth), signalling the caller to fall back to Git.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn build_replacement_index(
    git: &Git,
    format: ObjectFormat,
    target: &ResetTarget,
    expected: &IndexSnapshot,
    prior_tree: Option<&GitId>,
    target_tree: Option<&GitId>,
    cat_file: &mut Option<CatFile>,
) -> Option<Vec<u8>> {
    let prior = match &expected.bytes {
        Some(bytes) => {
            let parsed = parse_dirc(format, bytes)?;
            if parsed.has_non_zero_stage || parsed.has_intent_to_add {
                return None;
            }
            let prior_mtime_sec = system_time_to_u32_secs(expected.mtime?);
            Some((parsed, prior_mtime_sec))
        }
        None => None,
    };

    let root_tree = match target {
        ResetTarget::Empty => return serialize_dirc(format, &[]),
        ResetTarget::Commit(commit_id) => {
            if let Some(tree_id) = target_tree {
                if tree_id.format() != format {
                    return None;
                }
                tree_id.clone()
            } else {
                read_commit_tree_id(git, format, commit_id, cat_file)?
            }
        }
    };

    let empty_tree_id = empty_tree(format);
    if root_tree == empty_tree_id {
        return serialize_dirc(format, &[]);
    }

    let prior_sorted = prior
        .as_ref()
        .is_some_and(|(parsed, _)| prior_entries_strictly_sorted(&parsed.entries));
    let valid_prior_tree = prior_tree.filter(|pt| prior_sorted && pt.format() == format);

    if let Some((ref parsed, prior_mtime_sec)) = prior
        && valid_prior_tree == Some(&root_tree)
        && !parsed.entries.is_empty()
    {
        let mut merged = Vec::new();
        if try_copy_pruned_slice(&parsed.entries, prior_mtime_sec, &mut merged) {
            return serialize_dirc(format, &merged);
        }
    }

    let prior_mtime_sec = prior.as_ref().map(|(_, mtime_sec)| *mtime_sec);
    let prior_lookup = match &prior {
        Some((parsed, _)) if prior_sorted && valid_prior_tree.is_some() => {
            PriorLookup::Sorted(&parsed.entries)
        }
        Some((parsed, _)) => {
            let mut map = HashMap::with_capacity(parsed.entries.len());
            for entry in &parsed.entries {
                map.insert(entry.path, *entry);
            }
            PriorLookup::Map(map)
        }
        None => PriorLookup::None,
    };

    let mut merged =
        Vec::with_capacity(prior.as_ref().map_or(0, |(parsed, _)| parsed.entries.len()));
    let mut stack = vec![WalkFrame {
        prefix: Vec::new(),
        target_tree: root_tree,
        prior_tree: valid_prior_tree.cloned(),
        depth: 0,
    }];
    while let Some(frame) = stack.pop() {
        if frame.depth > MAX_TREE_DEPTH {
            return None;
        }
        let body = read_git_object(git, &frame.target_tree, GitObjectType::Tree, cat_file)?;
        let target_entries = parse_tree(format, &body).ok()?;
        let prior_entries = frame.prior_tree.as_ref().and_then(|prior_id| {
            let prior_body = read_git_object(git, prior_id, GitObjectType::Tree, cat_file)?;
            let parsed_prior = parse_tree(format, &prior_body).ok()?;
            (is_git_tree_strictly_sorted(&target_entries)
                && is_git_tree_strictly_sorted(&parsed_prior))
            .then_some(parsed_prior)
        });
        let next_depth = frame.depth.checked_add(1)?;
        let mut prior_idx = 0usize;
        for entry in target_entries {
            if entry.name.is_empty() || entry.name == b"." || entry.name == b".." {
                return None;
            }
            if let Some(ref p_entries) = prior_entries {
                while p_entries
                    .get(prior_idx)
                    .is_some_and(|p| p.cmp_tree_order(&entry) == Ordering::Less)
                {
                    prior_idx = prior_idx.saturating_add(1);
                }
            }
            let matched_prior = prior_entries
                .as_deref()
                .and_then(|p_entries| p_entries.get(prior_idx))
                .filter(|p| p.cmp_tree_order(&entry) == Ordering::Equal);

            let mut full_path = Vec::with_capacity(
                frame
                    .prefix
                    .len()
                    .saturating_add(usize::from(!frame.prefix.is_empty()))
                    .saturating_add(entry.name.len()),
            );
            if !frame.prefix.is_empty() {
                full_path.extend_from_slice(&frame.prefix);
                full_path.push(b'/');
            }
            full_path.extend_from_slice(&entry.name);

            if entry.mode & 0o170000 == 0o040000 {
                if next_depth > MAX_TREE_DEPTH {
                    return None;
                }
                if let Some(prior_dir) = matched_prior {
                    if prior_dir.id == entry.id {
                        if entry.id == empty_tree_id {
                            continue;
                        }
                        if let Some((ref parsed, prior_sec)) = prior {
                            let slice = prior_dir_slice(&parsed.entries, &full_path);
                            if !slice.is_empty()
                                && try_copy_pruned_slice(slice, prior_sec, &mut merged)
                            {
                                continue;
                            }
                        }
                        stack.push(WalkFrame {
                            prefix: full_path,
                            target_tree: entry.id,
                            prior_tree: None,
                            depth: next_depth,
                        });
                    } else {
                        stack.push(WalkFrame {
                            prefix: full_path,
                            target_tree: entry.id,
                            prior_tree: Some(prior_dir.id.clone()),
                            depth: next_depth,
                        });
                    }
                } else {
                    stack.push(WalkFrame {
                        prefix: full_path,
                        target_tree: entry.id,
                        prior_tree: None,
                        depth: next_depth,
                    });
                }
            } else {
                let mode = u32::try_from(entry.mode).ok()?;
                if !is_valid_index_leaf_mode(mode) {
                    return None;
                }
                let oid = entry.id.bytes().to_vec();
                let stat = match prior_lookup.get(full_path.as_slice()) {
                    Some(prev)
                        if prev.mode == mode
                            && prev.oid == oid.as_slice()
                            && is_clean_prior_entry(&prev) =>
                    {
                        let mut stat = prev.stat;
                        if let Some(prior_sec) = prior_mtime_sec {
                            stat.smudge_if_racy(prior_sec);
                        }
                        stat
                    }
                    _ => StatFields::ZERO,
                };
                merged.push(DircEntry {
                    stat,
                    mode,
                    oid,
                    path: full_path,
                });
            }
        }
    }

    serialize_dirc(format, &merged)
}

fn read_commit_tree_id(
    git: &Git,
    format: ObjectFormat,
    commit_id: &GitId,
    cat_file: &mut Option<CatFile>,
) -> Option<GitId> {
    if commit_id.format() != format {
        return None;
    }
    let body = read_git_object(git, commit_id, GitObjectType::Commit, cat_file)?;
    let parsed = parse_commit_body(format, &body).ok()?;
    Some(parsed.tree)
}

fn read_git_object(
    git: &Git,
    id: &GitId,
    expected_kind: GitObjectType,
    cat_file: &mut Option<CatFile>,
) -> Option<Vec<u8>> {
    #[cfg(debug_assertions)]
    record_dirc_object_read();
    let reader = match cat_file {
        Some(reader) => reader,
        slot => slot.insert(CatFile::start_with_allow_in_process(git, true)),
    };
    let (kind, body) = reader.read(id).ok()??;
    if kind != expected_kind {
        return None;
    }
    Some(body)
}
