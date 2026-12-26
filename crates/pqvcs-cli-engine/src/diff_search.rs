//! Shared read-only diff-content matching for `ord log -S`/`-G` and the
//! `diff_contains()` revset predicate.
//!
//! Compares each revision against its first parent (or an empty tree for root
//! revisions), reuses [`TreeCache`] to skip identical subtrees in O(1), skips
//! binary and oversized (> 1 MiB) blobs without reading unbounded files into
//! memory, and short-circuits on the first matching changed file per revision.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::chunk::read_file_prefix;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::file_diff;
use crate::commands::file_search::{is_binary_content, PatternMatcher};
use crate::error::CliError;
use crate::wc::merge::split_lines;
use crate::wc::state::Entry;
use crate::wc::tree::{EmptyDirs, TreeCache, TreeDiffEntry};
use pqvcs_cli_core::tree_path;

/// Maximum blob size (1 MiB) inspected for diff-content search, matching
/// `MAX_STAT_BLOB_BYTES` in `ord log --stat`.
pub const MAX_DIFF_SEARCH_BLOB_BYTES: usize = 1024 * 1024;

/// Compiled diff-content filter supporting `-S` (literal occurrence-count
/// pickaxe) and `-G` / `diff_contains()` (Thompson NFA regex over inserted or
/// deleted lines).
#[derive(Debug)]
pub struct DiffFilter {
    pickaxe: Option<PatternMatcher>,
    regex: Option<PatternMatcher>,
}

impl DiffFilter {
    /// Compiles optional `-S` literal pickaxe and `-G` regex filters.
    /// Returns `Ok(None)` when neither filter is requested, or
    /// `Err(CliError::InvalidPattern)` if `regex` is invalid.
    pub fn compile(pickaxe: Option<&str>, regex: Option<&str>) -> Result<Option<Self>, CliError> {
        if pickaxe.is_none() && regex.is_none() {
            return Ok(None);
        }
        let pickaxe = pickaxe
            .map(|text| PatternMatcher::compile(text, true, false))
            .transpose()?;
        let regex = regex
            .map(|pattern| PatternMatcher::compile(pattern, false, false))
            .transpose()?;
        Ok(Some(Self { pickaxe, regex }))
    }

    /// Compiles a regex-only diff filter for `diff_contains()`.
    pub fn from_regex(pattern: &str) -> Result<Self, CliError> {
        let regex = PatternMatcher::compile(pattern, false, false)?;
        Ok(Self {
            pickaxe: None,
            regex: Some(regex),
        })
    }

    /// Filters `selected` in place, keeping only revisions matching this diff
    /// filter (optionally restricted to `path_filters`).
    pub fn filter_revisions(
        &self,
        store: &dyn ObjectStore,
        selected: &HashSet<ObjectId>,
        changes: &mut HashMap<ObjectId, Change>,
        path_filters: &[Vec<Vec<u8>>],
        case_insensitive: bool,
    ) -> Result<HashSet<ObjectId>, CliError> {
        let mut tree_cache = TreeCache::new(store);
        let mut kept = HashSet::with_capacity(selected.len());
        for id in selected {
            if self.matches_revision_id(
                store,
                id,
                changes,
                &mut tree_cache,
                path_filters,
                case_insensitive,
            )? {
                kept.insert(id.clone());
            }
        }
        Ok(kept)
    }

    /// Returns `true` if the revision `id` matches this diff filter.
    pub fn matches_revision_id(
        &self,
        store: &dyn ObjectStore,
        id: &ObjectId,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
        path_filters: &[Vec<Vec<u8>>],
        case_insensitive: bool,
    ) -> Result<bool, CliError> {
        let change = load_change_cached(store, id, changes)?;
        self.matches_revision(
            store,
            &change,
            changes,
            tree_cache,
            path_filters,
            case_insensitive,
        )
    }

    /// Returns `true` if `change` (compared against its first parent, or an
    /// empty tree for root revisions) matches this diff filter, short-circuiting
    /// on the first matching file.
    pub fn matches_revision(
        &self,
        store: &dyn ObjectStore,
        change: &Change,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
        path_filters: &[Vec<Vec<u8>>],
        case_insensitive: bool,
    ) -> Result<bool, CliError> {
        let mut changed_entries: Vec<TreeDiffEntry> = Vec::new();
        if let Some(parent_id) = change.parents.first() {
            let parent_tree = load_change_cached(store, parent_id, changes)?.tree;
            if parent_tree == change.tree {
                return Ok(false);
            }
            tree_cache.diff_entries_into(&parent_tree, &change.tree, &mut |path, entry| {
                if path_matches_any(&path, path_filters, case_insensitive)
                    && is_candidate_diff(&entry)
                {
                    changed_entries.push(entry);
                }
            })?;
        } else {
            let diff = tree_cache.diff_from_empty_with(&change.tree, EmptyDirs::Omit)?;
            for (path, entry) in diff {
                if path_matches_any(&path, path_filters, case_insensitive)
                    && is_candidate_diff(&entry)
                {
                    changed_entries.push(entry);
                }
            }
        }

        let mut pickaxe_matched = self.pickaxe.is_none();
        let mut regex_matched = self.regex.is_none();

        for entry in changed_entries {
            let Some(old_bytes) = read_searchable_blob(store, entry.old.as_ref())? else {
                continue;
            };
            let Some(new_bytes) = read_searchable_blob(store, entry.new.as_ref())? else {
                continue;
            };
            if old_bytes == new_bytes {
                continue;
            }

            if !pickaxe_matched && let Some(pickaxe) = &self.pickaxe {
                let before = pickaxe.count_literal_occurrences(&old_bytes);
                let after = pickaxe.count_literal_occurrences(&new_bytes);
                if before != after {
                    pickaxe_matched = true;
                }
            }

            if !regex_matched
                && let Some(regex) = &self.regex
                && diff_lines_match(&old_bytes, &new_bytes, regex)
            {
                regex_matched = true;
            }

            if pickaxe_matched && regex_matched {
                return Ok(true);
            }
        }

        Ok(false)
    }
}

fn load_change_cached(
    store: &dyn ObjectStore,
    id: &ObjectId,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<Change, CliError> {
    if let Some(change) = changes.get(id) {
        return Ok(change.clone());
    }
    let bytes = store.get(id)?;
    let change = Change::decode(&bytes).map_err(KernelError::from)?;
    changes.insert(id.clone(), change.clone());
    Ok(change)
}

fn is_candidate_diff(entry: &TreeDiffEntry) -> bool {
    if entry.old == entry.new {
        return false;
    }
    if let (Some(old), Some(new)) = (&entry.old, &entry.new)
        && old.target == new.target
    {
        return false;
    }
    true
}

fn path_matches_any(path: &[u8], filters: &[Vec<Vec<u8>>], case_insensitive: bool) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters
        .iter()
        .any(|filter| path_matches_filter(path, filter, case_insensitive))
}

#[doc(hidden)]
pub fn path_matches_filter(path: &[u8], filter: &[Vec<u8>], case_insensitive: bool) -> bool {
    tree_path::path_matches_prefix_components(path, filter, case_insensitive)
}

/// Reads a text blob up to [`MAX_DIFF_SEARCH_BLOB_BYTES`] using
/// [`read_file_prefix`] so oversized files are skipped without reading
/// unbounded chunks into memory. Returns `Ok(None)` for non-file entries,
/// oversized blobs, and binary blobs.
fn read_searchable_blob(
    store: &dyn ObjectStore,
    entry: Option<&Entry>,
) -> Result<Option<Vec<u8>>, CliError> {
    let Some(entry) = entry else {
        return Ok(Some(Vec::new()));
    };
    if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
        return Ok(None);
    }
    let limit = MAX_DIFF_SEARCH_BLOB_BYTES.saturating_add(1);
    let bytes = read_file_prefix(store, &entry.target, limit)?;
    if bytes.len() > MAX_DIFF_SEARCH_BLOB_BYTES || is_binary_content(&bytes) {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn strip_line_ending(line: &[u8]) -> &[u8] {
    let without_lf = line.strip_suffix(b"\n").unwrap_or(line);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

/// Returns `true` if any inserted or deleted line between `old_bytes` and
/// `new_bytes` matches `regex`.
fn diff_lines_match(old_bytes: &[u8], new_bytes: &[u8], regex: &PatternMatcher) -> bool {
    let old_lines = split_lines(old_bytes);
    let new_lines = split_lines(new_bytes);

    if old_lines.is_empty() {
        return new_lines
            .iter()
            .any(|line| regex.is_match(strip_line_ending(line)));
    }
    if new_lines.is_empty() {
        return old_lines
            .iter()
            .any(|line| regex.is_match(strip_line_ending(line)));
    }

    let matches = file_diff::match_lines(&old_lines, &new_lines);
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;

    for (m_old, m_new) in matches {
        while old_pos < m_old {
            if let Some(line) = old_lines.get(old_pos)
                && regex.is_match(strip_line_ending(line))
            {
                return true;
            }
            old_pos = old_pos.saturating_add(1);
        }
        while new_pos < m_new {
            if let Some(line) = new_lines.get(new_pos)
                && regex.is_match(strip_line_ending(line))
            {
                return true;
            }
            new_pos = new_pos.saturating_add(1);
        }
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }

    while old_pos < old_lines.len() {
        if let Some(line) = old_lines.get(old_pos)
            && regex.is_match(strip_line_ending(line))
        {
            return true;
        }
        old_pos = old_pos.saturating_add(1);
    }
    while new_pos < new_lines.len() {
        if let Some(line) = new_lines.get(new_pos)
            && regex.is_match(strip_line_ending(line))
        {
            return true;
        }
        new_pos = new_pos.saturating_add(1);
    }

    false
}
