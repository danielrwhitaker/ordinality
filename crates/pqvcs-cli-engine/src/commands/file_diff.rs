//! Zero-panic line-level diff for `ord file annotate`, `ord agent diff`, and
//! `ord agent show`.
//!
//! Uses Myers' O(ND) shortest-edit-script algorithm after stripping common
//! prefix and suffix lines, returning sorted matching `(parent_idx, child_idx)`
//! pairs for lines unchanged between `parent` and `child`, and building
//! unified diff hunks and insertion/deletion counts on top of those matches.

pub mod hunk_select;
mod hunks;

pub(crate) use hunks::diff_text_hunks;

use std::fmt::Write as _;

use crate::display::escape;
use crate::wc::merge::split_lines;
use crate::wc::myers::collect_matches;

/// Default number of unchanged context lines around each unified diff hunk.
pub const DEFAULT_CONTEXT_LINES: usize = 3;

/// Maximum display width (in Unicode scalar values) for enclosing hunk context headers.
const MAX_HUNK_CONTEXT_CHARS: usize = 80;

/// Line-level unified diff and statistics for two UTF-8 text byte slices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextDiff {
    /// Number of inserted lines in `after`.
    pub insertions: usize,
    /// Number of deleted lines from `before`.
    pub deletions: usize,
    /// Formatted unified diff hunks (`@@ -a,b +c,d @@` and body lines).
    pub hunks: String,
}

/// Computes line-level insertion/deletion counts and unified diff hunks between
/// `before` and `after` using [`match_lines`].
pub fn diff_text_lines(before: &[u8], after: &[u8], context: usize) -> TextDiff {
    let old_lines = split_lines(before);
    let new_lines = split_lines(after);
    let matches = match_lines(&old_lines, &new_lines);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EditOp {
        Equal(usize, usize),
        Delete(usize),
        Insert(usize),
    }

    let mut ops = Vec::with_capacity(old_lines.len().saturating_add(new_lines.len()));
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    for (m_old, m_new) in matches {
        while old_pos < m_old {
            ops.push(EditOp::Delete(old_pos));
            old_pos = old_pos.saturating_add(1);
            deletions = deletions.saturating_add(1);
        }
        while new_pos < m_new {
            ops.push(EditOp::Insert(new_pos));
            new_pos = new_pos.saturating_add(1);
            insertions = insertions.saturating_add(1);
        }
        ops.push(EditOp::Equal(m_old, m_new));
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    while old_pos < old_lines.len() {
        ops.push(EditOp::Delete(old_pos));
        old_pos = old_pos.saturating_add(1);
        deletions = deletions.saturating_add(1);
    }
    while new_pos < new_lines.len() {
        ops.push(EditOp::Insert(new_pos));
        new_pos = new_pos.saturating_add(1);
        insertions = insertions.saturating_add(1);
    }

    // Collect windows of `ops` indices around non-Equal runs, merging overlapping windows.
    let mut windows: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while let Some(op) = ops.get(idx) {
        if matches!(op, EditOp::Equal(_, _)) {
            idx = idx.saturating_add(1);
            continue;
        }
        let change_start = idx;
        while ops
            .get(idx)
            .is_some_and(|item| !matches!(item, EditOp::Equal(_, _)))
        {
            idx = idx.saturating_add(1);
        }
        let change_end = idx;
        let win_start = change_start.saturating_sub(context);
        let win_end = change_end.saturating_add(context).min(ops.len());
        if let Some(last) = windows.last_mut()
            && win_start <= last.1
        {
            last.1 = last.1.max(win_end);
            continue;
        }
        windows.push((win_start, win_end));
    }

    let mut hunks = String::new();
    for (win_start, win_end) in windows {
        let Some(slice) = ops.get(win_start..win_end) else {
            continue;
        };
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut first_old: Option<usize> = None;
        let mut first_new: Option<usize> = None;

        for op in slice {
            match *op {
                EditOp::Equal(oi, ni) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    old_count = old_count.saturating_add(1);
                    new_count = new_count.saturating_add(1);
                }
                EditOp::Delete(oi) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    old_count = old_count.saturating_add(1);
                }
                EditOp::Insert(ni) => {
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    new_count = new_count.saturating_add(1);
                }
            }
        }

        // Standard unified diff 1-based start line (or 0 when count == 0 at start).
        let old_start = match first_old {
            Some(oi) => oi.saturating_add(1),
            None => 0,
        };
        let new_start = match first_new {
            Some(ni) => ni.saturating_add(1),
            None => 0,
        };

        if let Some(header) = find_hunk_context(&old_lines, first_old) {
            let _ = writeln!(
                hunks,
                "@@ -{old_start},{old_count} +{new_start},{new_count} @@ {header}"
            );
        } else {
            let _ = writeln!(
                hunks,
                "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
            );
        }
        for op in slice {
            match *op {
                EditOp::Equal(oi, _) => {
                    if let Some(line) = old_lines.get(oi) {
                        push_diff_line(&mut hunks, ' ', line);
                    }
                }
                EditOp::Delete(oi) => {
                    if let Some(line) = old_lines.get(oi) {
                        push_diff_line(&mut hunks, '-', line);
                    }
                }
                EditOp::Insert(ni) => {
                    if let Some(line) = new_lines.get(ni) {
                        push_diff_line(&mut hunks, '+', line);
                    }
                }
            }
        }
    }

    TextDiff {
        insertions,
        deletions,
        hunks,
    }
}

/// Computes token-level inline word diffs (`[-removed-]` and `{+added+}`) on
/// top of Myers line matches between `before` and `after`.
pub fn diff_text_words(before: &[u8], after: &[u8], context: usize) -> TextDiff {
    let old_lines = split_lines(before);
    let new_lines = split_lines(after);
    let matches = match_lines(&old_lines, &new_lines);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EditOp {
        Equal(usize, usize),
        Delete(usize),
        Insert(usize),
    }

    let mut ops = Vec::with_capacity(old_lines.len().saturating_add(new_lines.len()));
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    let mut insertions = 0usize;
    let mut deletions = 0usize;

    for (m_old, m_new) in matches {
        while old_pos < m_old {
            ops.push(EditOp::Delete(old_pos));
            old_pos = old_pos.saturating_add(1);
            deletions = deletions.saturating_add(1);
        }
        while new_pos < m_new {
            ops.push(EditOp::Insert(new_pos));
            new_pos = new_pos.saturating_add(1);
            insertions = insertions.saturating_add(1);
        }
        ops.push(EditOp::Equal(m_old, m_new));
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    while old_pos < old_lines.len() {
        ops.push(EditOp::Delete(old_pos));
        old_pos = old_pos.saturating_add(1);
        deletions = deletions.saturating_add(1);
    }
    while new_pos < new_lines.len() {
        ops.push(EditOp::Insert(new_pos));
        new_pos = new_pos.saturating_add(1);
        insertions = insertions.saturating_add(1);
    }

    let mut windows: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0usize;
    while let Some(op) = ops.get(idx) {
        if matches!(op, EditOp::Equal(_, _)) {
            idx = idx.saturating_add(1);
            continue;
        }
        let change_start = idx;
        while ops
            .get(idx)
            .is_some_and(|item| !matches!(item, EditOp::Equal(_, _)))
        {
            idx = idx.saturating_add(1);
        }
        let change_end = idx;
        let win_start = change_start.saturating_sub(context);
        let win_end = change_end.saturating_add(context).min(ops.len());
        if let Some(last) = windows.last_mut()
            && win_start <= last.1
        {
            last.1 = last.1.max(win_end);
            continue;
        }
        windows.push((win_start, win_end));
    }

    let mut hunks = String::new();
    for (win_start, win_end) in windows {
        let Some(slice) = ops.get(win_start..win_end) else {
            continue;
        };
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut first_old: Option<usize> = None;
        let mut first_new: Option<usize> = None;

        for op in slice {
            match *op {
                EditOp::Equal(oi, ni) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    old_count = old_count.saturating_add(1);
                    new_count = new_count.saturating_add(1);
                }
                EditOp::Delete(oi) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    old_count = old_count.saturating_add(1);
                }
                EditOp::Insert(ni) => {
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    new_count = new_count.saturating_add(1);
                }
            }
        }

        let old_start = match first_old {
            Some(oi) => oi.saturating_add(1),
            None => 0,
        };
        let new_start = match first_new {
            Some(ni) => ni.saturating_add(1),
            None => 0,
        };
        let _ = writeln!(
            hunks,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );

        let mut pos = 0usize;
        while let Some(op) = slice.get(pos) {
            match *op {
                EditOp::Equal(oi, _) => {
                    if let Some(line) = old_lines.get(oi) {
                        push_diff_line(&mut hunks, ' ', line);
                    }
                    pos = pos.saturating_add(1);
                }
                EditOp::Delete(_) | EditOp::Insert(_) => {
                    let mut dels: Vec<&[u8]> = Vec::new();
                    let mut ins: Vec<&[u8]> = Vec::new();
                    while let Some(next_op) = slice.get(pos) {
                        match *next_op {
                            EditOp::Delete(oi) => {
                                if let Some(line) = old_lines.get(oi) {
                                    dels.push(line);
                                }
                                pos = pos.saturating_add(1);
                            }
                            EditOp::Insert(ni) => {
                                if let Some(line) = new_lines.get(ni) {
                                    ins.push(line);
                                }
                                pos = pos.saturating_add(1);
                            }
                            EditOp::Equal(_, _) => break,
                        }
                    }

                    let paired = dels.len().min(ins.len());
                    for i in 0..paired {
                        if let (Some(&old_line), Some(&new_line)) = (dels.get(i), ins.get(i)) {
                            push_word_diff_line(&mut hunks, old_line, new_line);
                        }
                    }
                    for &old_line in dels.get(paired..).unwrap_or_default() {
                        push_whole_word_line(&mut hunks, "[-", "-]", old_line);
                    }
                    for &new_line in ins.get(paired..).unwrap_or_default() {
                        push_whole_word_line(&mut hunks, "{+", "+}", new_line);
                    }
                }
            }
        }
    }

    TextDiff {
        insertions,
        deletions,
        hunks,
    }
}

fn push_whole_word_line(out: &mut String, open: &str, close: &str, line: &[u8]) {
    let text = String::from_utf8_lossy(line);
    let (body, has_nl) = match text.strip_suffix('\n') {
        Some(stripped) => (stripped, true),
        None => (text.as_ref(), false),
    };
    out.push_str(open);
    out.push_str(body);
    out.push_str(close);
    out.push('\n');
    if !has_nl {
        out.push_str("\\ No newline at end of file\n");
    }
}

fn push_word_diff_line(out: &mut String, old_line: &[u8], new_line: &[u8]) {
    let old_body = old_line.strip_suffix(b"\n").unwrap_or(old_line);
    let new_body = new_line.strip_suffix(b"\n").unwrap_or(new_line);
    let old_tokens = tokenize_words(old_body);
    let new_tokens = tokenize_words(new_body);
    let matches = match_lines(&old_tokens, &new_tokens);

    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    for (m_old, m_new) in matches {
        if old_pos < m_old {
            out.push_str("[-");
            for &tok in old_tokens.get(old_pos..m_old).unwrap_or_default() {
                out.push_str(&String::from_utf8_lossy(tok));
            }
            out.push_str("-]");
        }
        if new_pos < m_new {
            out.push_str("{+");
            for &tok in new_tokens.get(new_pos..m_new).unwrap_or_default() {
                out.push_str(&String::from_utf8_lossy(tok));
            }
            out.push_str("+}");
        }
        if let Some(&tok) = old_tokens.get(m_old) {
            out.push_str(&String::from_utf8_lossy(tok));
        }
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    if old_pos < old_tokens.len() {
        out.push_str("[-");
        for &tok in old_tokens.get(old_pos..).unwrap_or_default() {
            out.push_str(&String::from_utf8_lossy(tok));
        }
        out.push_str("-]");
    }
    if new_pos < new_tokens.len() {
        out.push_str("{+");
        for &tok in new_tokens.get(new_pos..).unwrap_or_default() {
            out.push_str(&String::from_utf8_lossy(tok));
        }
        out.push_str("+}");
    }
    out.push('\n');
    if !new_line.ends_with(b"\n") {
        out.push_str("\\ No newline at end of file\n");
    }
}

/// Splits a single UTF-8 (or byte) line into alternating word, whitespace, and
/// punctuation tokens so Myers matching highlights word-level edits.
fn tokenize_words(line: &[u8]) -> Vec<&[u8]> {
    let mut tokens = Vec::new();
    let mut idx = 0usize;
    while let Some(&b) = line.get(idx) {
        let start = idx;
        if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
            idx = idx.saturating_add(1);
            while let Some(&next) = line.get(idx) {
                if next.is_ascii_alphanumeric() || next == b'_' || next >= 0x80 {
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
        } else if b.is_ascii_whitespace() {
            idx = idx.saturating_add(1);
            while let Some(&next) = line.get(idx) {
                if next.is_ascii_whitespace() {
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
        } else {
            idx = idx.saturating_add(1);
        }
        if let Some(tok) = line.get(start..idx) {
            tokens.push(tok);
        }
    }
    tokens
}

/// Computes a bounded similarity score (`0..=100`) between two file byte slices
/// for rename and copy detection.
pub fn compute_similarity(before: &[u8], after: &[u8]) -> u8 {
    if before == after {
        return 100;
    }
    let max_len = before.len().max(after.len());
    if max_len == 0 {
        return 100;
    }
    let min_len = before.len().min(after.len());
    // Fast upper-bound: if size ratio alone is tiny, skip heavy diffing.
    let size_bound = min_len
        .saturating_mul(100)
        .checked_div(max_len)
        .unwrap_or(0);
    if size_bound == 0 {
        return 0;
    }

    let old_lines = split_lines(before);
    let new_lines = split_lines(after);
    let matches = match_lines(&old_lines, &new_lines);
    let matched_bytes: usize = matches
        .iter()
        .filter_map(|&(oi, _)| old_lines.get(oi).map(|line| line.len()))
        .fold(0usize, usize::saturating_add);
    let pct = matched_bytes
        .saturating_mul(100)
        .checked_div(max_len)
        .unwrap_or(0)
        .min(100);
    u8::try_from(pct).unwrap_or(100)
}

fn push_diff_line(out: &mut String, prefix: char, line: &[u8]) {
    out.push(prefix);
    if let Some(stripped) = line.strip_suffix(b"\n") {
        out.push_str(&String::from_utf8_lossy(stripped));
        out.push('\n');
    } else {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
        out.push_str("\\ No newline at end of file\n");
    }
}

/// Scans backward from `first_old` to find the nearest enclosing function,
/// type, or Markdown heading line, returning a trimmed, escaped, and width-capped
/// header suitable for appending after `@@ ... @@ `.
fn find_hunk_context(old_lines: &[&[u8]], first_old: Option<usize>) -> Option<String> {
    let start_idx = first_old?;
    let mut idx = start_idx;
    while idx > 0 {
        idx = idx.saturating_sub(1);
        let Some(raw) = old_lines.get(idx) else {
            continue;
        };
        if is_hunk_context_line(raw) {
            let text = String::from_utf8_lossy(raw);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let escaped = escape(trimmed.as_bytes());
            return Some(truncate_chars(&escaped, MAX_HUNK_CONTEXT_CHARS));
        }
    }
    None
}

/// Returns `true` when `raw` looks like a function, type, module, or Markdown
/// heading declaration.
fn is_hunk_context_line(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    let no_nl = text.trim_end_matches(['\r', '\n']);
    if no_nl.is_empty() {
        return false;
    }

    // Markdown ATX heading at column 0: 1..=6 `#` followed by space and non-empty text.
    if no_nl.starts_with('#') {
        let hashes = no_nl.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes)
            && let Some(rest) = no_nl.get(hashes..)
            && rest.starts_with(' ')
            && !rest.trim().is_empty()
        {
            return true;
        }
        return false;
    }

    let trimmed = no_nl.trim_start();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
    {
        return false;
    }

    // Strip up to 4 visibility / qualifier prefixes (e.g. `pub(crate) async unsafe`).
    let mut rest = trimmed;
    for _ in 0..4 {
        if let Some(after_pub) = rest.strip_prefix("pub(")
            && let Some(close) = after_pub.find(')')
        {
            let next_idx = close.saturating_add(1);
            if let Some(tail) = after_pub.get(next_idx..) {
                let tail = tail.trim_start();
                if !tail.is_empty() {
                    rest = tail;
                    continue;
                }
            }
        }
        let mut stripped_any = false;
        for prefix in [
            "pub ",
            "export ",
            "default ",
            "async ",
            "unsafe ",
            "const ",
            "static ",
            "extern ",
            "private ",
            "public ",
            "protected ",
            "internal ",
            "abstract ",
            "virtual ",
            "override ",
            "final ",
            "inline ",
        ] {
            if let Some(tail) = rest.strip_prefix(prefix) {
                rest = tail.trim_start();
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            break;
        }
    }

    const CONTEXT_KEYWORDS: &[&str] = &[
        "fn ",
        "struct ",
        "enum ",
        "trait ",
        "impl ",
        "impl<",
        "mod ",
        "type ",
        "macro_rules! ",
        "def ",
        "class ",
        "function ",
        "interface ",
        "func ",
        "namespace ",
        "module ",
        "protocol ",
        "extension ",
        "actor ",
    ];
    CONTEXT_KEYWORDS.iter().any(|kw| rest.starts_with(kw))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let keep = max_chars.saturating_sub(3);
        let mut out: String = prefix.chars().take(keep).collect();
        out.push_str("...");
        out
    } else {
        prefix
    }
}

/// Returns sorted `(parent_idx, child_idx)` pairs of matching lines between
/// `parent` and `child` using Myers' linear-space bidirectional algorithm.
pub fn match_lines(parent: &[&[u8]], child: &[&[u8]]) -> Vec<(usize, usize)> {
    let mut runs = Vec::new();
    collect_matches(parent, 0, parent.len(), child, 0, child.len(), &mut runs);

    let total_matched: usize = runs
        .iter()
        .fold(0usize, |acc, &(_, _, len)| acc.saturating_add(len));
    let mut matches = Vec::with_capacity(total_matched);
    for (p_start, c_start, len) in runs {
        for offset in 0..len {
            matches.push((
                p_start.saturating_add(offset),
                c_start.saturating_add(offset),
            ));
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_slices<'a>(lines: &'a [&'a str]) -> Vec<&'a [u8]> {
        lines.iter().map(|s| s.as_bytes()).collect()
    }

    #[test]
    fn identical_slices_match_every_line() {
        let a = to_slices(&["one", "two", "three"]);
        assert_eq!(match_lines(&a, &a), vec![(0, 0), (1, 1), (2, 2)]);
    }

    #[test]
    fn empty_slices_produce_no_matches() {
        let empty: Vec<&[u8]> = Vec::new();
        let non_empty = to_slices(&["a", "b"]);
        assert_eq!(match_lines(&empty, &empty), Vec::new());
        assert_eq!(match_lines(&empty, &non_empty), Vec::new());
        assert_eq!(match_lines(&non_empty, &empty), Vec::new());
    }

    #[test]
    fn middle_insertion_and_deletion_preserve_surrounding_lines() {
        let parent = to_slices(&["a", "b", "c", "d"]);
        let child = to_slices(&["a", "x", "c", "y", "d"]);
        assert_eq!(match_lines(&parent, &child), vec![(0, 0), (2, 2), (3, 4)]);
    }

    #[test]
    fn merge_like_additions_match_each_parent() {
        let branch_a = to_slices(&["base", "from_a"]);
        let branch_b = to_slices(&["base", "from_b"]);
        let merged = to_slices(&["base", "from_a", "from_b"]);

        assert_eq!(match_lines(&branch_a, &merged), vec![(0, 0), (1, 1)]);
        assert_eq!(match_lines(&branch_b, &merged), vec![(0, 0), (1, 2)]);
    }

    #[test]
    fn complete_replacement_matches_nothing() {
        let parent = to_slices(&["old1", "old2"]);
        let child = to_slices(&["new1", "new2", "new3"]);
        assert_eq!(match_lines(&parent, &child), Vec::new());
    }

    #[test]
    fn diff_text_lines_renders_added_deleted_and_modified_hunks() {
        let added = diff_text_lines(b"", b"one\ntwo\n", DEFAULT_CONTEXT_LINES);
        assert_eq!(added.insertions, 2);
        assert_eq!(added.deletions, 0);
        assert_eq!(added.hunks, "@@ -0,0 +1,2 @@\n+one\n+two\n");

        let deleted = diff_text_lines(b"one\ntwo\n", b"", DEFAULT_CONTEXT_LINES);
        assert_eq!(deleted.insertions, 0);
        assert_eq!(deleted.deletions, 2);
        assert_eq!(deleted.hunks, "@@ -1,2 +0,0 @@\n-one\n-two\n");

        let modified = diff_text_lines(b"a\nb\nc\nd\n", b"a\nB\nc\nd\ne\n", 1);
        assert_eq!(modified.insertions, 2);
        assert_eq!(modified.deletions, 1);
        assert!(modified.hunks.contains("@@ -1,4 +1,5 @@\n"));
        assert!(modified.hunks.contains("-b\n+B\n"));
        assert!(modified.hunks.contains("+e\n"));
    }

    #[test]
    fn diff_text_lines_marks_missing_trailing_newline() {
        let diff = diff_text_lines(b"hello", b"world", DEFAULT_CONTEXT_LINES);
        assert_eq!(diff.insertions, 1);
        assert_eq!(diff.deletions, 1);
        assert_eq!(
            diff.hunks,
            "@@ -1,1 +1,1 @@\n-hello\n\\ No newline at end of file\n+world\n\\ No newline at end of file\n"
        );
    }

    #[test]
    fn large_disjoint_diff_and_max_edit_distance_fallback_preserve_prefix_and_suffix() {
        let old_owned: Vec<String> = (0..2_500).map(|i| format!("old-{i}\n")).collect();
        let new_owned: Vec<String> = (0..2_500).map(|i| format!("new-{i}\n")).collect();
        let old_refs: Vec<&[u8]> = old_owned.iter().map(String::as_bytes).collect();
        let new_refs: Vec<&[u8]> = new_owned.iter().map(String::as_bytes).collect();
        assert_eq!(match_lines(&old_refs, &new_refs), Vec::new());

        // Exceeds MAX_EDIT_DISTANCE in the middle; prefix and suffix still match.
        let mut big_old: Vec<String> = vec!["head\n".to_owned()];
        let mut big_new: Vec<String> = vec!["head\n".to_owned()];
        for i in 0..4_200 {
            big_old.push(format!("a-{i}\n"));
            big_new.push(format!("b-{i}\n"));
        }
        big_old.push("tail\n".to_owned());
        big_new.push("tail\n".to_owned());
        let big_old_refs: Vec<&[u8]> = big_old.iter().map(String::as_bytes).collect();
        let big_new_refs: Vec<&[u8]> = big_new.iter().map(String::as_bytes).collect();
        assert_eq!(
            match_lines(&big_old_refs, &big_new_refs),
            vec![(0, 0), (4_201, 4_201)]
        );
    }

    #[test]
    fn max_edit_distance_fallback_triggers_with_shared_interleaved_lines() {
        // Every middle line appears on both sides (so non-shared line filtering
        // retains all 4,200 lines) while exceeding MAX_EDIT_DISTANCE (4,096)
        // in find_middle_snake; prefix and suffix still match.
        let mut old_lines: Vec<String> = vec!["head\n".to_owned()];
        let mut new_lines: Vec<String> = vec!["head\n".to_owned()];
        for i in 0..4_200 {
            old_lines.push(format!("shared-{i}\n"));
            new_lines.push(format!("shared-{}\n", 4_199 - i));
        }
        old_lines.push("tail\n".to_owned());
        new_lines.push("tail\n".to_owned());

        let old_refs: Vec<&[u8]> = old_lines.iter().map(String::as_bytes).collect();
        let new_refs: Vec<&[u8]> = new_lines.iter().map(String::as_bytes).collect();
        assert_eq!(
            match_lines(&old_refs, &new_refs),
            vec![(0, 0), (4_201, 4_201)]
        );
    }

    #[test]
    fn diff_text_lines_appends_enclosing_function_type_and_markdown_context() {
        let rust_before = "\
pub(crate) async fn compute(x: i32) -> i32 {
    let a = x + 1;
    let b = a * 2;
    let c = b + 3;
    let d = c + 4;
    let e = d + 5;
    e
}
";
        let rust_after = "\
pub(crate) async fn compute(x: i32) -> i32 {
    let a = x + 1;
    let b = a * 2;
    let c = b + 3;
    let d = c + 4;
    let e = d + 99;
    e
}
";
        let rust_diff = diff_text_lines(rust_before.as_bytes(), rust_after.as_bytes(), 1);
        assert!(
            rust_diff
                .hunks
                .starts_with("@@ -5,3 +5,3 @@ pub(crate) async fn compute(x: i32) -> i32 {\n"),
            "{}",
            rust_diff.hunks
        );

        let md_before = "# Top\n\n## Details\n\nline 1\nline 2\nline 3\nline 4\nold\n";
        let md_after = "# Top\n\n## Details\n\nline 1\nline 2\nline 3\nline 4\nnew\n";
        let md_diff = diff_text_lines(md_before.as_bytes(), md_after.as_bytes(), 1);
        assert!(
            md_diff.hunks.starts_with("@@ -8,2 +8,2 @@ ## Details\n"),
            "{}",
            md_diff.hunks
        );
    }

    #[test]
    fn diff_text_lines_escapes_and_truncates_hunk_context_headers() {
        let long_name = "a".repeat(120);
        let before = format!(
            "fn \x1b[31m{long_name}() {{\n    let l1 = 1;\n    let l2 = 2;\n    let l3 = 3;\n    let l4 = 4;\n    l4\n}}\n"
        );
        let after = format!(
            "fn \x1b[31m{long_name}() {{\n    let l1 = 1;\n    let l2 = 2;\n    let l3 = 3;\n    let l4 = 9;\n    l4\n}}\n"
        );
        let diff = diff_text_lines(before.as_bytes(), after.as_bytes(), 1);
        let header_line = diff.hunks.lines().next().unwrap();
        assert!(
            !header_line.as_bytes().contains(&0x1b),
            "raw ESC leaked in hunk header: {header_line}"
        );
        let ctx = header_line.split_once(" @@ ").unwrap().1;
        assert!(ctx.starts_with("fn \\x1b[31m"), "{ctx}");
        assert!(ctx.ends_with("..."), "{ctx}");
        assert_eq!(ctx.chars().count(), MAX_HUNK_CONTEXT_CHARS);
    }

    #[test]
    fn diff_text_lines_preserves_raw_crlf_backslashes_and_control_bytes() {
        let before = "\told\x1b[31m\nkeep café 日本語\n".as_bytes();
        let after = "new\t\u{202e}spoof\\path\r\nkeep café 日本語\nraw\\tail".as_bytes();

        let diff = diff_text_lines(before, after, DEFAULT_CONTEXT_LINES);
        assert_eq!(diff.deletions, 1);
        assert_eq!(diff.insertions, 2);
        assert_eq!(
            diff.hunks,
            concat!(
                "@@ -1,2 +1,3 @@\n",
                "-\told\x1b[31m\n",
                "+new\t\u{202e}spoof\\path\r\n",
                " keep café 日本語\n",
                "+raw\\tail\n",
                "\\ No newline at end of file\n",
            )
        );
    }

    #[test]
    fn render_patches_styled_sanitizes_terminal_output_without_double_escaping() {
        use crate::commands::diff::{
            render_patches, render_patches_styled, DiffChangeKind, FileDiff, PatchRenderMode,
        };
        use crate::term::Style;
        use pqvcs_kernel::history::EntryKind;

        let before = b"\tctx\\dir\r\n\x1b[31mold\r\n";
        let after = "\tctx\\dir\r\n\t\u{202e}new\\val\r\n".as_bytes();
        let text_diff = diff_text_lines(before, after, DEFAULT_CONTEXT_LINES);
        let patch = format!(
            "diff --ord a/f.txt b/f.txt\n--- a/f.txt\n+++ b/f.txt\n{}",
            text_diff.hunks
        );
        let diffs = vec![FileDiff {
            path: b"f.txt".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before_kind: Some(EntryKind::File),
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(text_diff.insertions),
            deletions: Some(text_diff.deletions),
            patch: Some(patch),
        }];

        let mut plain_raw = String::new();
        render_patches(&mut plain_raw, &diffs);

        let mut rendered_raw = String::new();
        render_patches_styled(
            &mut rendered_raw,
            &diffs,
            Style::plain(),
            PatchRenderMode::Raw,
        );
        assert_eq!(rendered_raw, plain_raw);
        assert!(rendered_raw.contains(" \tctx\\dir\r\n"), "{rendered_raw}");

        let mode = PatchRenderMode::TerminalSanitized;
        let mut plain_sanitized = String::new();
        render_patches_styled(&mut plain_sanitized, &diffs, Style::plain(), mode);
        assert!(
            plain_sanitized.contains(" \tctx\\\\dir\\x0d\n"),
            "{plain_sanitized}"
        );
        assert!(
            plain_sanitized.contains("-\\x1b[31mold\\x0d\n"),
            "{plain_sanitized}"
        );
        assert!(
            plain_sanitized.contains("+\t\\xe2\\x80\\xaenew\\\\val\\x0d\n"),
            "{plain_sanitized}"
        );
        assert!(!plain_sanitized.contains("\\\\\\\\") && !plain_sanitized.contains("\\\\x1b"));

        let mut colored = String::new();
        render_patches_styled(&mut colored, &diffs, Style::colored(), mode);
        assert!(
            colored.contains("\x1b[") && colored.contains(" \tctx\\\\dir\\x0d\n"),
            "{colored}"
        );
        assert!(
            !colored.contains("\\\\\\\\") && !colored.contains("\\\\x1b"),
            "{colored}"
        );
        let mut stripped = String::with_capacity(colored.len());
        let mut chars = colored.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                stripped.push(ch);
            }
        }
        assert_eq!(stripped, plain_sanitized);
    }

    #[test]
    fn diff_text_words_highlights_inline_token_changes() {
        let diff = diff_text_words(
            b"the quick brown fox\njumps over the lazy dog\n",
            b"the fast brown fox\njumps over the sleepy dog\n",
            DEFAULT_CONTEXT_LINES,
        );
        assert_eq!(diff.insertions, 2);
        assert_eq!(diff.deletions, 2);
        assert!(diff.hunks.contains("the [-quick-]{+fast+} brown fox\n"));
        assert!(diff
            .hunks
            .contains("jumps over the [-lazy-]{+sleepy+} dog\n"));
    }

    #[test]
    fn compute_similarity_scores_identical_similar_and_disjoint_files() {
        assert_eq!(compute_similarity(b"a\nb\nc\n", b"a\nb\nc\n"), 100);
        let sim = compute_similarity(
            b"line1\nline2\nline3\nline4\n",
            b"line1\nline2\nline3\nLINE4\n",
        );
        assert!((70..100).contains(&sim), "sim={sim}");
        assert_eq!(compute_similarity(b"aaa\nbbb\n", b"xxx\nyyy\n"), 0);
    }
}
