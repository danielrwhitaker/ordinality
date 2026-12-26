//! Structured unified-diff [`Hunk`] generation for interactive hunk selection.

use crate::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};
use crate::wc::merge::split_lines;

use super::{find_hunk_context, match_lines};

/// Converts a raw line slice (from [`split_lines`]) into a [`HunkLine`]
/// preserving exact trailing `\n` presence.
fn raw_line_to_hunk_line(kind: HunkLineKind, raw: &[u8]) -> HunkLine {
    if let Some(stripped) = raw.strip_suffix(b"\n") {
        HunkLine {
            kind,
            content: stripped.to_vec(),
            has_newline: true,
        }
    } else {
        HunkLine {
            kind,
            content: raw.to_vec(),
            has_newline: false,
        }
    }
}

/// Computes structured unified diff [`Hunk`] values between `before` and
/// `after` using [`match_lines`], suitable for interactive hunk selection and
/// exact zero-fuzz application via `apply_hunks_exact`.
#[doc(hidden)]
pub fn diff_text_hunks(before: &[u8], after: &[u8], context: usize) -> Vec<Hunk> {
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

    for (m_old, m_new) in matches {
        while old_pos < m_old {
            ops.push(EditOp::Delete(old_pos));
            old_pos = old_pos.saturating_add(1);
        }
        while new_pos < m_new {
            ops.push(EditOp::Insert(new_pos));
            new_pos = new_pos.saturating_add(1);
        }
        ops.push(EditOp::Equal(m_old, m_new));
        old_pos = m_old.saturating_add(1);
        new_pos = m_new.saturating_add(1);
    }
    while old_pos < old_lines.len() {
        ops.push(EditOp::Delete(old_pos));
        old_pos = old_pos.saturating_add(1);
    }
    while new_pos < new_lines.len() {
        ops.push(EditOp::Insert(new_pos));
        new_pos = new_pos.saturating_add(1);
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

    let mut result = Vec::with_capacity(windows.len());
    for (win_start, win_end) in windows {
        let Some(slice) = ops.get(win_start..win_end) else {
            continue;
        };
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut first_old: Option<usize> = None;
        let mut first_new: Option<usize> = None;
        let mut lines = Vec::with_capacity(slice.len());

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
                    if let Some(raw) = old_lines.get(oi) {
                        lines.push(raw_line_to_hunk_line(HunkLineKind::Context, raw));
                    }
                }
                EditOp::Delete(oi) => {
                    if first_old.is_none() {
                        first_old = Some(oi);
                    }
                    old_count = old_count.saturating_add(1);
                    if let Some(raw) = old_lines.get(oi) {
                        lines.push(raw_line_to_hunk_line(HunkLineKind::Delete, raw));
                    }
                }
                EditOp::Insert(ni) => {
                    if first_new.is_none() {
                        first_new = Some(ni);
                    }
                    new_count = new_count.saturating_add(1);
                    if let Some(raw) = new_lines.get(ni) {
                        lines.push(raw_line_to_hunk_line(HunkLineKind::Add, raw));
                    }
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
        let header = if let Some(ctx_line) = find_hunk_context(&old_lines, first_old) {
            format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@ {ctx_line}")
        } else {
            format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@")
        };
        result.push(Hunk {
            header,
            old_start,
            old_count,
            new_start,
            new_count,
            lines,
        });
    }
    result
}
