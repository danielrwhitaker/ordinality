//! Core tree-diff planning, computation, and rendering shared across `ord diff`,
//! `ord show`, `ord range-diff`, `ord log -p`, and `ord agent diff`.

pub mod plan;
pub mod render;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::file_diff::{diff_text_lines, diff_text_words, DEFAULT_CONTEXT_LINES};
use crate::display::escape;
use crate::error::CliError;
use crate::wc::merge::is_utf8_text;
use crate::wc::state::Entry;

pub use self::plan::{plan_tree_diffs, PlannedDiffEntry};
#[cfg(test)]
pub(crate) use self::render::render_patches;
pub use self::render::{
    collect_matching_paths, render_name_only, render_name_status_styled, render_patches_styled,
    render_patches_styled_with_options, render_stat_entries_styled, render_stat_summary_styled,
    resolve_changed_filter, write_diff_files, write_diff_summary, PatchRenderMode,
};

/// Maximum blob size considered for fuzzy rename/copy similarity scoring.
pub(crate) const MAX_SIMILARITY_BLOB_BYTES: usize = 1024 * 1024;
/// Maximum number of candidate files scored pairwise for fuzzy rename/copy detection.
pub const MAX_FUZZY_CANDIDATES: usize = 256;

/// High-level change classification for one path between two trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffChangeKind {
    /// Path was added in the target tree.
    Added,
    /// Path was deleted from the base tree.
    Deleted,
    /// Path content or mode was modified.
    Modified,
    /// Path was renamed from `old_path`.
    Renamed,
    /// Path was copied from `old_path`.
    Copied,
}

impl DiffChangeKind {
    /// Machine-readable lowercase name for this change kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Deleted => "deleted",
            Self::Modified => "modified",
            Self::Renamed => "renamed",
            Self::Copied => "copied",
        }
    }

    /// Single-letter status code (`A`, `D`, `M`, `R`, `C`).
    pub fn code(self) -> char {
        match self {
            Self::Added => 'A',
            Self::Deleted => 'D',
            Self::Modified => 'M',
            Self::Renamed => 'R',
            Self::Copied => 'C',
        }
    }
}

/// Computed stat and optional unified patch for one changed path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    /// Destination path bytes (repository-relative, `/`-separated).
    pub path: Vec<u8>,
    /// Source path bytes for renames and copies.
    pub old_path: Option<Vec<u8>>,
    /// Similarity percentage (0..=100) for renames and copies.
    pub similarity: Option<u8>,
    /// High-level change kind.
    pub change: DiffChangeKind,
    /// Entry kind in the base tree, if present.
    pub before_kind: Option<EntryKind>,
    /// Entry kind in the target tree, if present.
    pub after_kind: Option<EntryKind>,
    /// Whether either side is binary content.
    pub binary: bool,
    /// Inserted line count for text diffs.
    pub insertions: Option<usize>,
    /// Deleted line count for text diffs.
    pub deletions: Option<usize>,
    /// Rendered unified patch text, when requested.
    pub patch: Option<String>,
}

/// Controls how much per-file detail [`compute_tree_diffs`] computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffDetail {
    /// Only tree-diff metadata (`path`, `old_path`, `similarity`, `change`,
    /// `before_kind`, `after_kind`); skips blob reads and line diffing.
    MetadataOnly,
    /// Computes `binary`, `insertions`, and `deletions` stats without
    /// formatting unified patch hunks.
    StatsOnly,
    /// Computes stats and formats full unified (or word) patch hunks.
    FullPatch,
}

/// Options controlling tree diff computation across `ord diff`, `ord show`, and
/// `ord log -p`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffOptions {
    /// Number of context lines around each hunk.
    pub context: usize,
    /// Level of per-file detail to compute.
    pub detail: DiffDetail,
    /// Whether to render inline word-level diffs.
    pub word_diff: bool,
    /// Optional rename detection similarity threshold (0..=100).
    pub find_renames: Option<u8>,
    /// Optional copy detection similarity threshold (0..=100).
    pub find_copies: Option<u8>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            context: DEFAULT_CONTEXT_LINES,
            detail: DiffDetail::FullPatch,
            word_diff: false,
            find_renames: None,
            find_copies: None,
        }
    }
}

/// Computes changed file diffs between `from_tree` (or empty tree when `None`)
/// and `to_tree`, optionally applying path filters and rename/copy detection.
pub fn compute_tree_diffs(
    store: &dyn ObjectStore,
    from_tree: Option<&ObjectId>,
    to_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
    options: DiffOptions,
) -> Result<Vec<FileDiff>, CliError> {
    let planned = plan_tree_diffs(
        store,
        from_tree,
        to_tree,
        include,
        case_insensitive,
        options.find_renames,
        options.find_copies,
    )?;

    let mut diffs = Vec::with_capacity(planned.len());
    for item in &planned {
        diffs.push(diff_planned_entry(store, item, options)?);
    }
    Ok(diffs)
}

/// Filters `changed` by optional `include` path prefixes, matching both files
/// and directories and respecting `case_insensitive` repositories. Unmatched
/// filters simply select no paths without returning an error.
fn select_changed_paths(
    changed: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() {
        return Ok(changed.clone());
    }
    let mut matched = BTreeSet::new();
    for filter in include {
        if let Some(prefix) = resolve_changed_filter(changed, filter, case_insensitive)? {
            collect_matching_paths(changed, &prefix, &mut matched);
        }
    }
    Ok(matched)
}

/// Machine-readable string label for an [`EntryKind`].
pub fn entry_kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Executable => "executable",
        EntryKind::Symlink => "symlink",
        EntryKind::Directory => "directory",
        EntryKind::Conflict => "conflict",
        EntryKind::Submodule => "submodule",
    }
}

fn entry_mode_str(kind: EntryKind) -> Option<&'static str> {
    match kind {
        EntryKind::File => Some("100644"),
        EntryKind::Executable => Some("100755"),
        EntryKind::Symlink => Some("120000"),
        EntryKind::Directory | EntryKind::Conflict | EntryKind::Submodule => None,
    }
}

/// Returns `true` for regular or executable file entries.
pub fn is_regular_file(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

/// Computes diff metadata and an optional unified patch for one changed path.
pub fn diff_path_entries(
    store: &dyn ObjectStore,
    path: &[u8],
    before: Option<&Entry>,
    after: Option<&Entry>,
    context: usize,
    include_patch: bool,
) -> Result<FileDiff, CliError> {
    let change = match (before, after) {
        (None, Some(_)) => DiffChangeKind::Added,
        (Some(_), None) => DiffChangeKind::Deleted,
        _ => DiffChangeKind::Modified,
    };
    let item = PlannedDiffEntry {
        path: path.to_vec(),
        old_path: None,
        similarity: None,
        change,
        before: before.cloned(),
        after: after.cloned(),
    };
    diff_planned_entry(
        store,
        &item,
        DiffOptions {
            context,
            detail: if include_patch {
                DiffDetail::FullPatch
            } else {
                DiffDetail::StatsOnly
            },
            word_diff: false,
            find_renames: None,
            find_copies: None,
        },
    )
}

fn diff_planned_entry(
    store: &dyn ObjectStore,
    item: &PlannedDiffEntry,
    options: DiffOptions,
) -> Result<FileDiff, CliError> {
    let path = item.path.as_slice();
    let old_path = item.old_path.as_deref();
    let before = item.before.as_ref();
    let after = item.after.as_ref();
    let change = item.change;
    let before_kind = before.map(|entry| entry.kind);
    let after_kind = after.map(|entry| entry.kind);

    if options.detail == DiffDetail::MetadataOnly {
        return Ok(FileDiff {
            path: path.to_vec(),
            old_path: item.old_path.clone(),
            similarity: item.similarity,
            change,
            before_kind,
            after_kind,
            binary: false,
            insertions: None,
            deletions: None,
            patch: None,
        });
    }

    let include_patch = options.detail == DiffDetail::FullPatch;
    let escaped_new = escape(path);
    let escaped_old = old_path.map_or_else(|| escaped_new.clone(), escape);

    let both_regular = before.is_none_or(|entry| is_regular_file(entry.kind))
        && after.is_none_or(|entry| is_regular_file(entry.kind));

    if both_regular {
        let before_bytes = match before {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let after_bytes = match after {
            Some(entry) => Some(read_file(store, &entry.target)?),
            None => None,
        };
        let is_text = before_bytes.as_deref().is_none_or(is_utf8_text)
            && after_bytes.as_deref().is_none_or(is_utf8_text);

        if is_text {
            let old_slice = before_bytes.as_deref().unwrap_or(&[]);
            let new_slice = after_bytes.as_deref().unwrap_or(&[]);
            let text_diff = if options.word_diff {
                diff_text_words(old_slice, new_slice, options.context)
            } else {
                diff_text_lines(old_slice, new_slice, options.context)
            };
            let patch = if include_patch {
                let mut text = String::new();
                let _ = writeln!(text, "diff --ord a/{escaped_old} b/{escaped_new}");
                write_rename_copy_headers(
                    &mut text,
                    change,
                    item.similarity,
                    &escaped_old,
                    &escaped_new,
                );
                write_mode_headers(&mut text, before_kind, after_kind);
                if old_slice != new_slice
                    || (before.is_none() || after.is_none())
                        && !matches!(change, DiffChangeKind::Renamed | DiffChangeKind::Copied)
                {
                    if before.is_none() {
                        let _ = writeln!(text, "--- /dev/null");
                    } else {
                        let _ = writeln!(text, "--- a/{escaped_old}");
                    }
                    if after.is_none() {
                        let _ = writeln!(text, "+++ /dev/null");
                    } else {
                        let _ = writeln!(text, "+++ b/{escaped_new}");
                    }
                    text.push_str(&text_diff.hunks);
                }
                Some(text)
            } else {
                None
            };
            return Ok(FileDiff {
                path: path.to_vec(),
                old_path: item.old_path.clone(),
                similarity: item.similarity,
                change,
                before_kind,
                after_kind,
                binary: false,
                insertions: Some(text_diff.insertions),
                deletions: Some(text_diff.deletions),
                patch,
            });
        }

        let patch = if include_patch {
            let mut text = String::new();
            let _ = writeln!(text, "diff --ord a/{escaped_old} b/{escaped_new}");
            write_rename_copy_headers(
                &mut text,
                change,
                item.similarity,
                &escaped_old,
                &escaped_new,
            );
            write_mode_headers(&mut text, before_kind, after_kind);
            if before_bytes != after_bytes
                || !matches!(change, DiffChangeKind::Renamed | DiffChangeKind::Copied)
            {
                let old_label = if before.is_none() {
                    "/dev/null".to_owned()
                } else {
                    format!("a/{escaped_old}")
                };
                let new_label = if after.is_none() {
                    "/dev/null".to_owned()
                } else {
                    format!("b/{escaped_new}")
                };
                let _ = writeln!(text, "Binary files {old_label} and {new_label} differ");
            }
            Some(text)
        } else {
            None
        };
        return Ok(FileDiff {
            path: path.to_vec(),
            old_path: item.old_path.clone(),
            similarity: item.similarity,
            change,
            before_kind,
            after_kind,
            binary: true,
            insertions: None,
            deletions: None,
            patch,
        });
    }

    let patch = if include_patch {
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped_old} b/{escaped_new}");
        match (before, after) {
            (None, Some(entry)) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "new file mode 120000");
                let _ = writeln!(text, "symlink added: -> {}", escape(&target));
            }
            (Some(entry), None) if entry.kind == EntryKind::Symlink => {
                let target = read_file(store, &entry.target)?;
                let _ = writeln!(text, "deleted file mode 120000");
                let _ = writeln!(text, "symlink deleted: -> {}", escape(&target));
            }
            (Some(old_entry), Some(new_entry))
                if old_entry.kind == EntryKind::Symlink && new_entry.kind == EntryKind::Symlink =>
            {
                let old_target = read_file(store, &old_entry.target)?;
                let new_target = read_file(store, &new_entry.target)?;
                let _ = writeln!(
                    text,
                    "symlink changed: {} -> {}",
                    escape(&old_target),
                    escape(&new_target),
                );
            }
            (old_opt, new_opt)
                if old_opt.is_some_and(|e| e.kind == EntryKind::Conflict)
                    || new_opt.is_some_and(|e| e.kind == EntryKind::Conflict) =>
            {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "conflict entry: {before_label} -> {after_label}");
            }
            _ => {
                let before_label = before_kind.map_or("absent", entry_kind_str);
                let after_label = after_kind.map_or("absent", entry_kind_str);
                let _ = writeln!(text, "type changed: {before_label} -> {after_label}");
                if let Some(entry) = before.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "old symlink target: {}", escape(&target));
                }
                if let Some(entry) = after.filter(|e| e.kind == EntryKind::Symlink) {
                    let target = read_file(store, &entry.target)?;
                    let _ = writeln!(text, "new symlink target: {}", escape(&target));
                }
            }
        }
        Some(text)
    } else {
        None
    };

    Ok(FileDiff {
        path: path.to_vec(),
        old_path: item.old_path.clone(),
        similarity: item.similarity,
        change,
        before_kind,
        after_kind,
        binary: false,
        insertions: None,
        deletions: None,
        patch,
    })
}

fn write_rename_copy_headers(
    out: &mut String,
    change: DiffChangeKind,
    similarity: Option<u8>,
    escaped_old: &str,
    escaped_new: &str,
) {
    match change {
        DiffChangeKind::Renamed => {
            if let Some(sim) = similarity {
                let _ = writeln!(out, "similarity index {sim}%");
            }
            let _ = writeln!(out, "rename from {escaped_old}");
            let _ = writeln!(out, "rename to {escaped_new}");
        }
        DiffChangeKind::Copied => {
            if let Some(sim) = similarity {
                let _ = writeln!(out, "similarity index {sim}%");
            }
            let _ = writeln!(out, "copy from {escaped_old}");
            let _ = writeln!(out, "copy to {escaped_new}");
        }
        _ => {}
    }
}

fn write_mode_headers(
    out: &mut String,
    before_kind: Option<EntryKind>,
    after_kind: Option<EntryKind>,
) {
    match (before_kind, after_kind) {
        (None, Some(after)) => {
            if let Some(mode) = entry_mode_str(after) {
                let _ = writeln!(out, "new file mode {mode}");
            }
        }
        (Some(before), None) => {
            if let Some(mode) = entry_mode_str(before) {
                let _ = writeln!(out, "deleted file mode {mode}");
            }
        }
        (Some(before), Some(after)) if before != after => {
            if let (Some(old_mode), Some(new_mode)) =
                (entry_mode_str(before), entry_mode_str(after))
            {
                let _ = writeln!(out, "old mode {old_mode}");
                let _ = writeln!(out, "new mode {new_mode}");
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;
    use pqvcs_kernel::KernelError;

    use super::*;
    use crate::wc::tree::build_tree;

    struct CountingBlobStore {
        inner: MemoryStore,
        blob_ids: HashSet<ObjectId>,
        blob_reads: AtomicUsize,
    }

    impl ObjectStore for CountingBlobStore {
        fn put(&self, object: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(object)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            if self.blob_ids.contains(id) {
                self.blob_reads.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    #[test]
    fn metadata_only_diff_performs_zero_blob_reads() {
        let mem = MemoryStore::new(HashAlgorithm::Sha384);
        let params = ChunkerParams::default();
        let b1 = store_file(&mem, HashAlgorithm::Sha384, b"line 1\nline 2\n", &params).unwrap();
        let b2 = store_file(
            &mem,
            HashAlgorithm::Sha384,
            b"line 1\nline 2 changed\n",
            &params,
        )
        .unwrap();
        let b3 = store_file(&mem, HashAlgorithm::Sha384, b"added file\n", &params).unwrap();

        let mut old_entries = BTreeMap::new();
        old_entries.insert(
            b"mod.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: b1.clone(),
            },
        );
        let from_tree = build_tree(&mem, &old_entries).unwrap();

        let mut new_entries = BTreeMap::new();
        new_entries.insert(
            b"mod.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: b2.clone(),
            },
        );
        new_entries.insert(
            b"add.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: b3.clone(),
            },
        );
        let to_tree = build_tree(&mem, &new_entries).unwrap();

        let store = CountingBlobStore {
            inner: mem,
            blob_ids: HashSet::from([b1, b2, b3]),
            blob_reads: AtomicUsize::new(0),
        };

        let meta_diffs = compute_tree_diffs(
            &store,
            Some(&from_tree),
            &to_tree,
            &[],
            false,
            DiffOptions {
                detail: DiffDetail::MetadataOnly,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert_eq!(store.blob_reads.load(Ordering::Relaxed), 0);
        assert_eq!(meta_diffs.len(), 2);
        assert_eq!(meta_diffs[0].path, b"add.txt");
        assert_eq!(meta_diffs[0].change, DiffChangeKind::Added);
        assert_eq!(meta_diffs[0].insertions, None);
        assert_eq!(meta_diffs[0].patch, None);
        assert_eq!(meta_diffs[1].path, b"mod.txt");
        assert_eq!(meta_diffs[1].change, DiffChangeKind::Modified);
        assert_eq!(meta_diffs[1].insertions, None);
        assert_eq!(meta_diffs[1].patch, None);

        // Contrast with StatsOnly: reads blobs and computes insertions/deletions.
        let stat_diffs = compute_tree_diffs(
            &store,
            Some(&from_tree),
            &to_tree,
            &[],
            false,
            DiffOptions {
                detail: DiffDetail::StatsOnly,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert_eq!(store.blob_reads.load(Ordering::Relaxed), 3);
        assert_eq!(stat_diffs[0].insertions, Some(1));
        assert_eq!(stat_diffs[0].deletions, Some(0));
        assert_eq!(stat_diffs[0].patch, None);
        assert_eq!(stat_diffs[1].insertions, Some(1));
        assert_eq!(stat_diffs[1].deletions, Some(1));
        assert_eq!(stat_diffs[1].patch, None);
    }
}
