//! Pure-Rust deterministic line-level 3-way text merge (diff3).
//!
//! Merges `(current, base, other)` for UTF-8 text files without NUL bytes:
//! - Non-overlapping hunks and identical edits on both sides merge cleanly.
//! - Overlapping edits emit diff3 conflict markers (`CURRENT_MARKER`,
//!   `BASE_MARKER`, `OTHER_MARKER`, `END_MARKER`) only around conflicting hunks,
//!   leaving shared context lines outside markers.

use std::ops::Range;

use crate::wc::conflict::{BASE_MARKER, CURRENT_MARKER, END_MARKER, OTHER_MARKER};

/// Maximum edit distance explored by the Myers middle-snake search on a single
/// subproblem before falling back to a whole-subproblem replacement hunk.
/// Keeps worst-case runtime strictly bounded on huge, completely unrelated files.
const MAX_EDIT_DISTANCE: usize = 4096;

/// Result of a 3-way text merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// All hunks merged without overlapping conflicts.
    Clean(Vec<u8>),
    /// One or more hunks conflicted; bytes contain diff3 conflict markers only
    /// around the conflicting hunks.
    Conflict(Vec<u8>),
}

impl MergeOutcome {
    /// Returns the merged or conflict-marked bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self::Clean(bytes) | Self::Conflict(bytes) => bytes,
        }
    }

    /// Returns `true` when the merge completed with zero conflicting hunks.
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }
}

/// Returns `true` when `bytes` is valid UTF-8 and contains no NUL (`0x00`) byte.
pub fn is_utf8_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

/// Returns `true` when `bytes` appears to contain unresolved diff3 / conflict
/// markers (either `ord` markers or standard 7-character `<<<<<<<` / `>>>>>>>`
/// conflict lines).
pub fn contains_conflict_markers(bytes: &[u8]) -> bool {
    let current_trimmed = strip_line_ending(CURRENT_MARKER);
    let base_trimmed = strip_line_ending(BASE_MARKER);
    let end_trimmed = strip_line_ending(END_MARKER);

    for line in split_lines(bytes) {
        let trimmed = strip_line_ending(line);
        if trimmed == current_trimmed
            || trimmed == base_trimmed
            || trimmed == end_trimmed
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
pub(crate) fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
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
    if start < bytes.len() {
        if let Some(slice) = bytes.get(start..) {
            lines.push(slice);
        }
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
/// against their common `base`.
///
/// For `ord undo --run`, `base` is the after-run state, `current` is the
/// working-copy state, and `other` is the before-run state.
pub fn merge_text(current: &[u8], base: &[u8], other: &[u8]) -> MergeOutcome {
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
    let mut has_conflict = false;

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
        if let Some(c) = current_hunks.get(ci) {
            if c.base.start == next_start {
                cluster_base = c.base.clone();
                cluster_has_c = true;
                seeded = true;
                ci = ci.saturating_add(1);
            }
        }
        if !seeded {
            if let Some(o) = other_hunks.get(oi) {
                if o.base.start == next_start {
                    cluster_base = o.base.clone();
                    cluster_has_o = true;
                    oi = oi.saturating_add(1);
                }
            }
        }

        // Expand cluster while the next hunk on either side overlaps `cluster_base`.
        loop {
            let mut extended = false;
            if let Some(c) = current_hunks.get(ci) {
                if ranges_overlap(&cluster_base, &c.base) {
                    cluster_base.start = cluster_base.start.min(c.base.start);
                    cluster_base.end = cluster_base.end.max(c.base.end);
                    cluster_has_c = true;
                    ci = ci.saturating_add(1);
                    extended = true;
                }
            }
            if let Some(o) = other_hunks.get(oi) {
                if ranges_overlap(&cluster_base, &o.base) {
                    cluster_base.start = cluster_base.start.min(o.base.start);
                    cluster_base.end = cluster_base.end.max(o.base.end);
                    cluster_has_o = true;
                    oi = oi.saturating_add(1);
                    extended = true;
                }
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
            has_conflict = true;
            emit_conflict_hunk(&mut out, c_slice, b_slice, o_slice);
        }

        b_pos = cluster_base.end;
        c_pos = c_end;
        o_pos = o_end;
    }

    // Emit any remaining trailing unchanged base lines.
    if b_pos < base_lines.len() {
        append_lines(&mut out, slice_range(&base_lines, b_pos..base_lines.len()));
    }

    if has_conflict {
        MergeOutcome::Conflict(out)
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
    if consumed_count > 0 {
        if let Some(last) = hunks.get(consumed_count.saturating_sub(1)) {
            if last.base.end >= b_pos {
                let trailing_unchanged = cluster_base_end.saturating_sub(last.base.end);
                return last.side.end.saturating_add(trailing_unchanged);
            }
        }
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

fn emit_conflict_hunk(out: &mut Vec<u8>, current: &[&[u8]], base: &[&[u8]], other: &[&[u8]]) {
    for (marker, lines) in [
        (CURRENT_MARKER, current),
        (BASE_MARKER, base),
        (OTHER_MARKER, other),
    ] {
        out.extend_from_slice(marker);
        append_lines(out, lines);
        if let Some(last) = lines.last() {
            if !last.is_empty() && !last.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
    }
    out.extend_from_slice(END_MARKER);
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

/// Appends `(base_start, side_start, len)` matching runs in strictly ascending
/// order using common prefix/suffix trimming and Myers' linear-space
/// divide-and-conquer algorithm.
fn collect_matches(
    base: &[&[u8]],
    b_lo: usize,
    b_hi: usize,
    side: &[&[u8]],
    s_lo: usize,
    s_hi: usize,
    out: &mut Vec<(usize, usize, usize)>,
) {
    let mut b_start = b_lo;
    let mut b_end = b_hi;
    let mut s_start = s_lo;
    let mut s_end = s_hi;

    // Trim common prefix.
    let prefix_b = b_start;
    let prefix_s = s_start;
    while b_start < b_end && s_start < s_end && base.get(b_start) == side.get(s_start) {
        b_start = b_start.saturating_add(1);
        s_start = s_start.saturating_add(1);
    }
    let prefix_len = b_start.saturating_sub(prefix_b);
    if prefix_len > 0 {
        push_match(out, prefix_b, prefix_s, prefix_len);
    }

    // Trim common suffix.
    let mut suffix_len = 0usize;
    while b_end > b_start
        && s_end > s_start
        && base.get(b_end.saturating_sub(1)) == side.get(s_end.saturating_sub(1))
    {
        b_end = b_end.saturating_sub(1);
        s_end = s_end.saturating_sub(1);
        suffix_len = suffix_len.saturating_add(1);
    }

    let n = b_end.saturating_sub(b_start);
    let m = s_end.saturating_sub(s_start);
    if n > 0 && m > 0 {
        if let Some(snake) = find_middle_snake(
            slice_range(base, b_start..b_end),
            slice_range(side, s_start..s_end),
        ) {
            let mid_b_start = b_start.saturating_add(snake.x);
            let mid_s_start = s_start.saturating_add(snake.y);
            let mid_b_end = b_start.saturating_add(snake.u);
            let mid_s_end = s_start.saturating_add(snake.v);

            if snake.x > 0 && snake.y > 0 {
                collect_matches(base, b_start, mid_b_start, side, s_start, mid_s_start, out);
            }
            let snake_len = snake.u.saturating_sub(snake.x);
            if snake_len > 0 {
                push_match(out, mid_b_start, mid_s_start, snake_len);
            }
            if snake.u < n && snake.v < m {
                collect_matches(base, mid_b_end, b_end, side, mid_s_end, s_end, out);
            }
        }
    }

    if suffix_len > 0 {
        push_match(out, b_end, s_end, suffix_len);
    }
}

fn push_match(out: &mut Vec<(usize, usize, usize)>, b: usize, s: usize, len: usize) {
    if let Some((last_b, last_s, last_len)) = out.last_mut() {
        if last_b.saturating_add(*last_len) == b && last_s.saturating_add(*last_len) == s {
            *last_len = last_len.saturating_add(len);
            return;
        }
    }
    out.push((b, s, len));
}

#[derive(Debug, Clone, Copy)]
struct MiddleSnake {
    x: usize,
    y: usize,
    u: usize,
    v: usize,
}

/// Finds a middle snake of an optimal edit script between `a` and `b` using
/// Eugene Myers' linear-space bidirectional algorithm (1986, Section 4b).
///
/// Returns `None` if no edit script exists within `MAX_EDIT_DISTANCE`, in which
/// case the caller treats the remaining subproblem as a single replacement hunk.
fn find_middle_snake(a: &[&[u8]], b: &[&[u8]]) -> Option<MiddleSnake> {
    let n = a.len();
    let m = b.len();
    let total = n.checked_add(m)?;
    let max_d = total.saturating_add(1).checked_div(2)?;
    if max_d > MAX_EDIT_DISTANCE {
        return None;
    }

    let n_i = isize::try_from(n).ok()?;
    let m_i = isize::try_from(m).ok()?;
    let delta = n_i.checked_sub(m_i)?;
    let delta_is_odd = delta.rem_euclid(2) != 0;

    let offset = isize::try_from(max_d).ok()?;
    let v_len = max_d.checked_mul(2)?.checked_add(3)?;
    let mut vf = vec![0isize; v_len];
    let mut vb = vec![0isize; v_len];

    let idx = |k: isize| -> Option<usize> {
        usize::try_from(k.checked_add(offset)?.checked_add(1)?).ok()
    };

    if let Some(slot) = idx(1).and_then(|i| vf.get_mut(i)) {
        *slot = 0;
    }
    if let Some(slot) = idx(1).and_then(|i| vb.get_mut(i)) {
        *slot = 0;
    }

    for d in 0..=max_d {
        let d_i = isize::try_from(d).ok()?;

        // Forward pass.
        let mut k = d_i.checked_neg()?;
        while k <= d_i {
            let x_start = if k == d_i.checked_neg()?
                || (k != d_i
                    && idx(k.checked_sub(1)?).and_then(|i| vf.get(i).copied())
                        < idx(k.checked_add(1)?).and_then(|i| vf.get(i).copied()))
            {
                idx(k.checked_add(1)?).and_then(|i| vf.get(i).copied())?
            } else {
                idx(k.checked_sub(1)?)
                    .and_then(|i| vf.get(i).copied())?
                    .checked_add(1)?
            };
            let y_start = x_start.checked_sub(k)?;
            let mut x = x_start;
            let mut y = y_start;

            while x < n_i && y < m_i {
                let xu = usize::try_from(x).ok()?;
                let yu = usize::try_from(y).ok()?;
                if a.get(xu) == b.get(yu) {
                    x = x.checked_add(1)?;
                    y = y.checked_add(1)?;
                } else {
                    break;
                }
            }

            if let Some(slot) = idx(k).and_then(|i| vf.get_mut(i)) {
                *slot = x;
            }

            if delta_is_odd {
                let rev_k = delta.checked_sub(k)?;
                let bound = d_i.checked_sub(1)?;
                if rev_k >= bound.checked_neg()? && rev_k <= bound {
                    let rev_x = idx(rev_k).and_then(|i| vb.get(i).copied())?;
                    if x.checked_add(rev_x)? >= n_i {
                        let snake_x = usize::try_from(x_start.clamp(0, n_i)).ok()?;
                        let snake_y = usize::try_from(y_start.clamp(0, m_i)).ok()?;
                        let snake_u = usize::try_from(x.clamp(0, n_i)).ok()?;
                        let snake_v = usize::try_from(y.clamp(0, m_i)).ok()?;
                        return Some(MiddleSnake {
                            x: snake_x,
                            y: snake_y,
                            u: snake_u,
                            v: snake_v,
                        });
                    }
                }
            }

            k = k.checked_add(2)?;
        }

        // Reverse pass.
        let mut k = d_i.checked_neg()?;
        while k <= d_i {
            let x_start = if k == d_i.checked_neg()?
                || (k != d_i
                    && idx(k.checked_sub(1)?).and_then(|i| vb.get(i).copied())
                        < idx(k.checked_add(1)?).and_then(|i| vb.get(i).copied()))
            {
                idx(k.checked_add(1)?).and_then(|i| vb.get(i).copied())?
            } else {
                idx(k.checked_sub(1)?)
                    .and_then(|i| vb.get(i).copied())?
                    .checked_add(1)?
            };
            let y_start = x_start.checked_sub(k)?;
            let mut x = x_start;
            let mut y = y_start;

            while x < n_i && y < m_i {
                let ax = usize::try_from(n_i.checked_sub(1)?.checked_sub(x)?).ok()?;
                let by = usize::try_from(m_i.checked_sub(1)?.checked_sub(y)?).ok()?;
                if a.get(ax) == b.get(by) {
                    x = x.checked_add(1)?;
                    y = y.checked_add(1)?;
                } else {
                    break;
                }
            }

            if let Some(slot) = idx(k).and_then(|i| vb.get_mut(i)) {
                *slot = x;
            }

            if !delta_is_odd {
                let fwd_k = delta.checked_sub(k)?;
                if fwd_k >= d_i.checked_neg()? && fwd_k <= d_i {
                    let fwd_x = idx(fwd_k).and_then(|i| vf.get(i).copied())?;
                    if fwd_x.checked_add(x)? >= n_i {
                        let snake_x = usize::try_from(n_i.checked_sub(x)?.clamp(0, n_i)).ok()?;
                        let snake_y = usize::try_from(m_i.checked_sub(y)?.clamp(0, m_i)).ok()?;
                        let snake_u =
                            usize::try_from(n_i.checked_sub(x_start)?.clamp(0, n_i)).ok()?;
                        let snake_v =
                            usize::try_from(m_i.checked_sub(y_start)?.clamp(0, m_i)).ok()?;
                        return Some(MiddleSnake {
                            x: snake_x,
                            y: snake_y,
                            u: snake_u,
                            v: snake_v,
                        });
                    }
                }
            }

            k = k.checked_add(2)?;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_overlapping_edits_merge_cleanly() {
        let base = b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
        let current = b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
        let other = b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n";

        let got = merge_text(current, base, other);
        assert_eq!(
            got,
            MergeOutcome::Clean(
                b"line 1 (user)\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n".to_vec()
            )
        );
    }

    #[test]
    fn identical_edits_on_both_sides_merge_cleanly() {
        let base = b"a\nb\nc\n";
        let current = b"a\nB\nc\n";
        let other = b"a\nB\nc\n";

        assert_eq!(
            merge_text(current, base, other),
            MergeOutcome::Clean(b"a\nB\nc\n".to_vec())
        );
    }

    #[test]
    fn overlapping_edit_emits_hunk_markers_only_around_conflict() {
        let base = b"line 1\nline 2\nline 3\nline 4\nline 5 (agent)\nline 6\n";
        let current = b"line 1\nline 2\nline 3\nline 4\nline 5 (user)\nline 6\n";
        let other = b"line 1\nline 2\nline 3\nline 4\nline 5 (before)\nline 6\n";

        let got = merge_text(current, base, other);
        let want = b"line 1\nline 2\nline 3\nline 4\n\
<<<<<<< current\n\
line 5 (user)\n\
||||||| after agent run\n\
line 5 (agent)\n\
=======\n\
line 5 (before)\n\
>>>>>>> before agent run\n\
line 6\n";
        assert_eq!(got, MergeOutcome::Conflict(want.to_vec()));
    }

    #[test]
    fn mixed_clean_and_conflicting_hunks_auto_merge_clean_parts() {
        let base = b"h1\nc1\nc2\nmid_base\nc3\nc4\ntail_agent\n";
        let current = b"h1_user\nc1\nc2\nmid_user\nc3\nc4\ntail_agent\n";
        let other = b"h1\nc1\nc2\nmid_before\nc3\nc4\ntail_before\n";

        let got = merge_text(current, base, other);
        let want = b"h1_user\nc1\nc2\n\
<<<<<<< current\n\
mid_user\n\
||||||| after agent run\n\
mid_base\n\
=======\n\
mid_before\n\
>>>>>>> before agent run\n\
c3\nc4\ntail_before\n";
        assert_eq!(got, MergeOutcome::Conflict(want.to_vec()));
    }

    #[test]
    fn insertions_and_deletions_at_distinct_positions_merge_cleanly() {
        let base = b"a\nb\nc\nd\n";
        let current = b"header\na\nb\nc\nd\n";
        let other = b"a\nb\nd\nfooter\n";

        assert_eq!(
            merge_text(current, base, other),
            MergeOutcome::Clean(b"header\na\nb\nd\nfooter\n".to_vec())
        );
    }

    #[test]
    fn conflicting_insertions_at_same_point_emit_conflict() {
        let base = b"a\nb\n";
        let current = b"a\nfrom_current\nb\n";
        let other = b"a\nfrom_other\nb\n";

        let got = merge_text(current, base, other);
        let want = b"a\n\
<<<<<<< current\n\
from_current\n\
||||||| after agent run\n\
=======\n\
from_other\n\
>>>>>>> before agent run\n\
b\n";
        assert_eq!(got, MergeOutcome::Conflict(want.to_vec()));
    }

    #[test]
    fn crlf_and_missing_trailing_newline_are_preserved() {
        let base = b"one\r\ntwo\r\nthree";
        let current = b"ONE\r\ntwo\r\nthree";
        let other = b"one\r\ntwo\r\nTHREE";

        assert_eq!(
            merge_text(current, base, other),
            MergeOutcome::Clean(b"ONE\r\ntwo\r\nTHREE".to_vec())
        );
    }

    #[test]
    fn merge_is_deterministic() {
        let base = b"1\n2\n3\n4\n5\n";
        let current = b"1\n2c\n3\n4c\n5\n";
        let other = b"1\n2o\n3\n4\n5o\n";
        let first = merge_text(current, base, other);
        for _ in 0..10 {
            assert_eq!(merge_text(current, base, other), first);
        }
    }

    #[test]
    fn contains_conflict_markers_detects_markers_without_markdown_false_positive() {
        assert!(contains_conflict_markers(
            b"ok\n<<<<<<< current\na\n||||||| after agent run\nb\n=======\nc\n>>>>>>> before agent run\n"
        ));
        assert!(contains_conflict_markers(
            b"<<<<<<< HEAD\na\n=======\nb\n>>>>>>> branch\n"
        ));
        assert!(!contains_conflict_markers(
            b"Heading\n=======\nNormal text\n"
        ));
        assert!(!contains_conflict_markers(b"clean file\n"));
    }

    #[test]
    fn is_utf8_text_rejects_nul_and_invalid_utf8() {
        assert!(is_utf8_text(b"hello\nworld\n"));
        assert!(is_utf8_text(b""));
        assert!(!is_utf8_text(b"a\0b"));
        assert!(!is_utf8_text(b"\xff\xfe"));
    }
}
