//! Pure-Rust deterministic line-level 3-way text merge (diff3).
//!
//! Merges `(current, base, other)` for UTF-8 text files with no NUL in the first 8000 bytes (as Git):
//! - Non-overlapping hunks and identical edits on both sides merge cleanly.
//! - Overlapping edits emit diff3 conflict markers (`CURRENT_MARKER`,
//!   `BASE_MARKER`, `OTHER_MARKER`, `END_MARKER`) only around conflicting hunks,
//!   leaving shared context lines outside markers.

use std::ops::Range;

use crate::wc::conflict::{
    MarkerSet, BASE_MARKER, CURRENT_MARKER, END_MARKER, MERGE_MARKERS, REBASE_MARKERS,
    UNDO_RUN_MARKERS,
};
use crate::wc::myers::collect_matches;

/// Result of a 3-way text merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// All hunks merged without overlapping conflicts.
    Clean(Vec<u8>),
    /// One or more hunks conflicted; `bytes` contain diff3 conflict markers
    /// only around the conflicting hunks, and `hunks` is the number of
    /// conflicting hunks emitted.
    Conflict {
        /// Merged bytes with diff3 conflict markers around conflicting hunks.
        bytes: Vec<u8>,
        /// Number of conflicting hunks emitted.
        hunks: usize,
    },
}

impl MergeOutcome {
    /// Returns the merged or conflict-marked bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Clean(bytes) | Self::Conflict { bytes, .. } => bytes,
        }
    }

    /// Returns `true` when the merge completed with zero conflicting hunks.
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }

    /// Returns the number of conflicting hunks (`0` for a clean merge).
    pub fn conflict_hunk_count(&self) -> usize {
        match self {
            Self::Clean(_) => 0,
            Self::Conflict { hunks, .. } => *hunks,
        }
    }
}

/// Number of leading bytes sniffed before loading full file contents for a
/// 3-way text merge.
pub const MERGE_BINARY_SNIFF_LEN: usize = 8_192;

/// Number of leading bytes searched for a NUL, matching Git's `buffer_is_binary`.
pub const BINARY_DETECTION_WINDOW: usize = 8000;

/// Returns `true` when `bytes` has a NUL (`0x00`) byte in its first
/// [`BINARY_DETECTION_WINDOW`] bytes, the same rule Git uses.
pub fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(BINARY_DETECTION_WINDOW).any(|&b| b == 0)
}

/// Returns `true` when `bytes` is valid UTF-8 and not [`looks_binary`].
pub fn is_utf8_text(bytes: &[u8]) -> bool {
    !looks_binary(bytes) && std::str::from_utf8(bytes).is_ok()
}

/// Returns `true` when a leading `prefix` of a file can still be valid UTF-8
/// text without NUL bytes. When `truncated` is `true` (the file may have more
/// bytes beyond `prefix`), an incomplete trailing multi-byte UTF-8 sequence is
/// allowed so valid UTF-8 files straddling the prefix boundary are not falsely
/// classified as binary.
pub fn is_utf8_text_prefix(prefix: &[u8], truncated: bool) -> bool {
    if looks_binary(prefix) {
        return false;
    }
    match std::str::from_utf8(prefix) {
        Ok(_) => true,
        Err(err) => truncated && err.error_len().is_none(),
    }
}

/// Returns `true` when `bytes` appears to contain unresolved diff3 / conflict
/// markers (either `ord` markers or standard 7-character `<<<<<<<` / `>>>>>>>`
/// conflict lines).
pub fn contains_conflict_markers(bytes: &[u8]) -> bool {
    let current_trimmed = strip_line_ending(CURRENT_MARKER);
    let base_trimmed = strip_line_ending(BASE_MARKER);
    let end_trimmed = strip_line_ending(END_MARKER);
    let merge_base_trimmed = strip_line_ending(MERGE_MARKERS.base);
    let rebase_base_trimmed = strip_line_ending(REBASE_MARKERS.base);

    for line in split_lines(bytes) {
        let trimmed = strip_line_ending(line);
        if trimmed == current_trimmed
            || trimmed == base_trimmed
            || trimmed == end_trimmed
            || trimmed == merge_base_trimmed
            || trimmed == rebase_base_trimmed
            || trimmed == b"<<<<<<<"
            || trimmed.starts_with(b"<<<<<<< ")
            || trimmed == b">>>>>>>"
            || trimmed.starts_with(b">>>>>>> ")
        {
            return true;
        }
    }
    false
}

fn strip_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Splits `bytes` into line slices, keeping each line's trailing `\n` (or
/// `\r\n`) attached so concatenating the returned slices reproduces `bytes`
/// verbatim.
pub fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            let end = idx.saturating_add(1);
            if let Some(slice) = bytes.get(start..end) {
                lines.push(slice);
            }
            start = end;
        }
    }
    if start < bytes.len()
        && let Some(slice) = bytes.get(start..)
    {
        lines.push(slice);
    }
    lines
}

/// A contiguous edit hunk mapping `base[base_range]` to `side[side_range]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffHunk {
    base: Range<usize>,
    side: Range<usize>,
}

/// Performs a deterministic line-level 3-way merge of `current` and `other`
/// against their common `base`, using undo-run conflict marker labels.
///
/// For `ord undo --run`, `base` is the after-run state, `current` is the
/// working-copy state, and `other` is the before-run state.
pub fn merge_text(current: &[u8], base: &[u8], other: &[u8]) -> MergeOutcome {
    merge_text_with_markers(current, base, other, UNDO_RUN_MARKERS)
}

/// Performs a deterministic line-level 3-way merge of `current` and `other`
/// against their common `base`, emitting conflict hunks with `markers`.
pub fn merge_text_with_markers(
    current: &[u8],
    base: &[u8],
    other: &[u8],
    markers: MarkerSet,
) -> MergeOutcome {
    if current == other {
        return MergeOutcome::Clean(current.to_vec());
    }
    if current == base {
        return MergeOutcome::Clean(other.to_vec());
    }
    if other == base {
        return MergeOutcome::Clean(current.to_vec());
    }

    let base_lines = split_lines(base);
    let current_lines = split_lines(current);
    let other_lines = split_lines(other);

    let current_hunks = diff_hunks(&base_lines, &current_lines);
    let other_hunks = diff_hunks(&base_lines, &other_lines);

    let mut out = Vec::with_capacity(
        current
            .len()
            .max(base.len())
            .max(other.len())
            .saturating_add(128),
    );
    let mut conflict_hunks = 0usize;

    let mut b_pos = 0usize;
    let mut c_pos = 0usize;
    let mut o_pos = 0usize;
    let mut ci = 0usize;
    let mut oi = 0usize;

    loop {
        let next_c = current_hunks.get(ci);
        let next_o = other_hunks.get(oi);

        let next_start = match (next_c, next_o) {
            (None, None) => break,
            (Some(c), None) => c.base.start,
            (None, Some(o)) => o.base.start,
            (Some(c), Some(o)) => c.base.start.min(o.base.start),
        };

        // Emit unchanged base lines before the next hunk cluster.
        if next_start > b_pos {
            let count = next_start.saturating_sub(b_pos);
            append_lines(&mut out, slice_range(&base_lines, b_pos..next_start));
            b_pos = next_start;
            c_pos = c_pos.saturating_add(count);
            o_pos = o_pos.saturating_add(count);
        }

        // Gather the maximal overlapping cluster of hunks from both sides.
        let mut cluster_base = next_start..next_start;
        let mut cluster_has_c = false;
        let mut cluster_has_o = false;
        let mut seeded = false;

        // Seed the cluster with whichever hunk starts at `next_start` (preferring
        // an empty insertion if one starts here, or whichever starts first).
        if let Some(c) = current_hunks.get(ci)
            && c.base.start == next_start
        {
            cluster_base = c.base.clone();
            cluster_has_c = true;
            seeded = true;
            ci = ci.saturating_add(1);
        }
        if !seeded
            && let Some(o) = other_hunks.get(oi)
            && o.base.start == next_start
        {
            cluster_base = o.base.clone();
            cluster_has_o = true;
            oi = oi.saturating_add(1);
        }

        // Expand cluster while the next hunk on either side overlaps `cluster_base`.
        loop {
            let mut extended = false;
            if let Some(c) = current_hunks.get(ci)
                && ranges_overlap(&cluster_base, &c.base)
            {
                cluster_base.start = cluster_base.start.min(c.base.start);
                cluster_base.end = cluster_base.end.max(c.base.end);
                cluster_has_c = true;
                ci = ci.saturating_add(1);
                extended = true;
            }
            if let Some(o) = other_hunks.get(oi)
                && ranges_overlap(&cluster_base, &o.base)
            {
                cluster_base.start = cluster_base.start.min(o.base.start);
                cluster_base.end = cluster_base.end.max(o.base.end);
                cluster_has_o = true;
                oi = oi.saturating_add(1);
                extended = true;
            }
            if !extended {
                break;
            }
        }

        // Compute the corresponding end positions in `current_lines` and `other_lines`.
        let c_end = side_end_for_base(&current_hunks, ci, b_pos, c_pos, cluster_base.end);
        let o_end = side_end_for_base(&other_hunks, oi, b_pos, o_pos, cluster_base.end);

        let b_slice = slice_range(&base_lines, cluster_base.clone());
        let c_slice = slice_range(&current_lines, c_pos..c_end);
        let o_slice = slice_range(&other_lines, o_pos..o_end);

        if !cluster_has_o {
            append_lines(&mut out, c_slice);
        } else if !cluster_has_c {
            append_lines(&mut out, o_slice);
        } else if c_slice == o_slice {
            append_lines(&mut out, c_slice);
        } else if c_slice == b_slice {
            append_lines(&mut out, o_slice);
        } else if o_slice == b_slice {
            append_lines(&mut out, c_slice);
        } else {
            conflict_hunks = conflict_hunks.saturating_add(1);
            emit_conflict_hunk(&mut out, c_slice, b_slice, o_slice, markers);
        }

        b_pos = cluster_base.end;
        c_pos = c_end;
        o_pos = o_end;
    }

    // Emit any remaining trailing unchanged base lines.
    if b_pos < base_lines.len() {
        append_lines(&mut out, slice_range(&base_lines, b_pos..base_lines.len()));
    }

    if conflict_hunks > 0 {
        MergeOutcome::Conflict {
            bytes: out,
            hunks: conflict_hunks,
        }
    } else {
        MergeOutcome::Clean(out)
    }
}

/// Maps `cluster_base_end` to the corresponding end index in a side's line
/// array given the hunks consumed up to index `consumed_count`.
fn side_end_for_base(
    hunks: &[DiffHunk],
    consumed_count: usize,
    b_pos: usize,
    side_pos: usize,
    cluster_base_end: usize,
) -> usize {
    if consumed_count > 0
        && let Some(last) = hunks.get(consumed_count.saturating_sub(1))
        && last.base.end >= b_pos
    {
        let trailing_unchanged = cluster_base_end.saturating_sub(last.base.end);
        return last.side.end.saturating_add(trailing_unchanged);
    }
    let unchanged = cluster_base_end.saturating_sub(b_pos);
    side_pos.saturating_add(unchanged)
}

/// Returns `true` when two base ranges overlap or when a pure insertion touches
/// the boundary of another hunk.
fn ranges_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    if a.start < a.end && b.start < b.end {
        a.start < b.end && b.start < a.end
    } else {
        a.start <= b.end && b.start <= a.end
    }
}

fn slice_range<'a>(lines: &'a [&'a [u8]], range: Range<usize>) -> &'a [&'a [u8]] {
    lines.get(range).unwrap_or(&[])
}

fn append_lines(out: &mut Vec<u8>, lines: &[&[u8]]) {
    for line in lines {
        out.extend_from_slice(line);
    }
}

fn emit_conflict_hunk(
    out: &mut Vec<u8>,
    current: &[&[u8]],
    base: &[&[u8]],
    other: &[&[u8]],
    markers: MarkerSet,
) {
    for (marker, lines) in [
        (markers.current, current),
        (markers.base, base),
        (markers.other, other),
    ] {
        out.extend_from_slice(marker);
        append_lines(out, lines);
        if let Some(last) = lines.last()
            && !last.is_empty()
            && !last.ends_with(b"\n")
        {
            out.push(b'\n');
        }
    }
    out.extend_from_slice(markers.end);
}

/// Computes sorted, disjoint edit hunks transforming `base` into `side`.
fn diff_hunks(base: &[&[u8]], side: &[&[u8]]) -> Vec<DiffHunk> {
    let mut matches = Vec::new();
    collect_matches(base, 0, base.len(), side, 0, side.len(), &mut matches);

    let mut hunks = Vec::new();
    let mut b_cur = 0usize;
    let mut s_cur = 0usize;

    for (b_match, s_match, len) in matches {
        if b_cur < b_match || s_cur < s_match {
            hunks.push(DiffHunk {
                base: b_cur..b_match,
                side: s_cur..s_match,
            });
        }
        b_cur = b_match.saturating_add(len);
        s_cur = s_match.saturating_add(len);
    }
    if b_cur < base.len() || s_cur < side.len() {
        hunks.push(DiffHunk {
            base: b_cur..base.len(),
            side: s_cur..side.len(),
        });
    }
    hunks
}
