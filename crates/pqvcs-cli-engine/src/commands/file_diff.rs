//! Zero-panic line-level diff for `ord file annotate`, `ord agent diff`, and
//! `ord agent show`.
//!
//! Uses Myers' O(ND) shortest-edit-script algorithm after stripping common
//! prefix and suffix lines, returning sorted matching `(parent_idx, child_idx)`
//! pairs for lines unchanged between `parent` and `child`, and building
//! unified diff hunks and insertion/deletion counts on top of those matches.

pub mod hunk_select;
mod hunks;

#[doc(hidden)]
pub use hunks::diff_text_hunks;

use std::fmt::Write as _;

use crate::display::{escape, escape_preserving_tabs};
use crate::wc::merge::split_lines;
use crate::wc::myers::collect_matches;

/// Default number of unchanged context lines around each unified diff hunk.
pub const DEFAULT_CONTEXT_LINES: usize = 3;

/// Maximum display width (in Unicode scalar values) for enclosing hunk context headers.
#[doc(hidden)]
pub const MAX_HUNK_CONTEXT_CHARS: usize = 80;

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
        out.push_str(&escape_preserving_tabs(stripped));
        out.push('\n');
    } else {
        out.push_str(&escape_preserving_tabs(line));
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
