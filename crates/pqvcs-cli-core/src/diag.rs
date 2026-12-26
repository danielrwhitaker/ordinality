//! Zero-dependency single-line caret diagnostics and bounded Levenshtein typo
//! suggestions for revsets and log templates.
//!
//! Every untrusted source string and candidate is escaped through
//! [`crate::display::escape`] before formatting so control bytes, ANSI escapes,
//! and bidirectional overrides can never reach the terminal unescaped.

use std::fmt::Write as _;

use crate::display::escape;

/// Maximum character length considered for bounded Levenshtein matching so
/// hostile inputs stay strictly O(1) in time and memory.
const MAX_EDIT_DISTANCE_CHARS: usize = 128;

/// Computes the Levenshtein edit distance between `a` and `b` if it is at most
/// `max_dist`, returning `None` otherwise.
///
/// Uses a two-row dynamic programming table with bounded character lengths and
/// panic-free indexing/arithmetic.
#[doc(hidden)]
pub fn levenshtein_bounded(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    let a_chars: Vec<char> = a
        .chars()
        .take(MAX_EDIT_DISTANCE_CHARS.saturating_add(1))
        .collect();
    let b_chars: Vec<char> = b
        .chars()
        .take(MAX_EDIT_DISTANCE_CHARS.saturating_add(1))
        .collect();
    if a_chars.len() > MAX_EDIT_DISTANCE_CHARS || b_chars.len() > MAX_EDIT_DISTANCE_CHARS {
        return None;
    }
    let len_diff = a_chars.len().abs_diff(b_chars.len());
    if len_diff > max_dist {
        return None;
    }
    if a_chars.is_empty() {
        return Some(b_chars.len());
    }
    if b_chars.is_empty() {
        return Some(a_chars.len());
    }

    let cols = b_chars.len().saturating_add(1);
    let mut prev: Vec<usize> = (0..cols).collect();
    let mut curr: Vec<usize> = vec![0; cols];

    for (i, &ca) in a_chars.iter().enumerate() {
        let row_num = i.saturating_add(1);
        if let Some(slot) = curr.first_mut() {
            *slot = row_num;
        }
        let mut row_min = row_num;
        for (j, &cb) in b_chars.iter().enumerate() {
            let col = j.saturating_add(1);
            let cost = usize::from(ca != cb);
            let deletion = prev
                .get(col)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let insertion = curr.get(j).copied().unwrap_or(usize::MAX).saturating_add(1);
            let substitution = prev
                .get(j)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(cost);
            let best = deletion.min(insertion).min(substitution);
            if let Some(slot) = curr.get_mut(col) {
                *slot = best;
            }
            if best < row_min {
                row_min = best;
            }
        }
        if row_min > max_dist {
            return None;
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    let dist = prev.get(b_chars.len()).copied()?;
    (dist <= max_dist).then_some(dist)
}

/// Finds the closest matching candidate to `query` within `max_dist`
/// Levenshtein edits.
///
/// Ties are broken deterministically by smallest distance first, then
/// lexicographical order.
pub fn closest_match<'a>(
    query: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    max_dist: usize,
) -> Option<&'a str> {
    if query.is_empty() {
        return None;
    }
    let mut best: Option<(usize, &'a str)> = None;
    for candidate in candidates {
        if candidate.is_empty() {
            continue;
        }
        let Some(dist) = levenshtein_bounded(query, candidate, max_dist) else {
            continue;
        };
        let replace = match best {
            None => true,
            Some((best_dist, best_name)) => {
                dist < best_dist || (dist == best_dist && candidate < best_name)
            }
        };
        if replace {
            best = Some((dist, candidate));
        }
    }
    best.map(|(_, name)| name)
}

/// Clamps `byte_idx` to a valid UTF-8 character boundary at or before
/// `byte_idx` in `source`.
fn floor_char_boundary(source: &str, byte_idx: usize) -> usize {
    let mut idx = byte_idx.min(source.len());
    while idx > 0 && !source.is_char_boundary(idx) {
        idx = idx.saturating_sub(1);
    }
    idx
}

/// Renders a zero-dependency single-line caret diagnostic for `span_start..span_end`
/// in `source`, escaping all untrusted bytes through [`crate::display::escape`]
/// while keeping the `^~~~` underline column-accurate.
pub fn format_span_diagnostic(
    source: &str,
    span_start: usize,
    span_end: usize,
    message: &str,
    hint: Option<&str>,
) -> String {
    let start = floor_char_boundary(source, span_start);
    let end = floor_char_boundary(source, span_end.max(start));

    let prefix = source.get(..start).unwrap_or("");
    let marked = source.get(start..end).unwrap_or("");
    let suffix = source.get(end..).unwrap_or("");

    let escaped_prefix = escape(prefix.as_bytes());
    let escaped_marked = escape(marked.as_bytes());
    let escaped_suffix = escape(suffix.as_bytes());

    let col = escaped_prefix.chars().count();
    let width = escaped_marked.chars().count().max(1);
    let tildes = width.saturating_sub(1);

    let mut out = String::new();
    let _ = write!(
        out,
        "{message}\n  {escaped_prefix}{escaped_marked}{escaped_suffix}\n  {}^{}",
        " ".repeat(col),
        "~".repeat(tildes)
    );
    if let Some(hint_text) = hint {
        let _ = write!(out, "\nhint: {hint_text}");
    }
    out
}
