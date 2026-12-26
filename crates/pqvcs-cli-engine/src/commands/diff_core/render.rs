//! Rendering helpers for `ord diff` (`--stat`, `--name-only`, `--name-status`,
//! unified patches with bounded intraline token highlights, word-diff, JSON,
//! and path filters).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_kernel::history::EntryKind;

use super::{entry_kind_str, DiffChangeKind, FileDiff};
use crate::commands::log_helpers::format_stat_bar;
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json::{JsonArray, JsonObject, JsonSink};
use crate::term::Style;
use crate::wc::myers::collect_matches;
use pqvcs_cli_core::tree_path;

/// Maximum column width used to align paths in `--stat` output.
const MAX_STAT_PATH_WIDTH: usize = 60;
/// Maximum number of lines in either side of a paired `-`/`+` run for intraline diffing.
const MAX_INTRALINE_RUN_LINES: usize = 64;
/// Maximum escaped byte length of a line eligible for intraline token diffing.
const MAX_INTRALINE_LINE_BYTES: usize = 1024;

fn stat_markers(entry: &FileDiff) -> Vec<String> {
    let mut markers = Vec::new();
    if entry.binary {
        markers.push("binary".to_owned());
    }
    match (entry.before_kind, entry.after_kind) {
        (Some(EntryKind::File), Some(EntryKind::Executable)) => {
            markers.push("mode 100644 -> 100755".to_owned());
        }
        (Some(EntryKind::Executable), Some(EntryKind::File)) => {
            markers.push("mode 100755 -> 100644".to_owned());
        }
        (None, Some(EntryKind::Executable)) | (Some(EntryKind::Executable), None) => {
            markers.push("executable".to_owned());
        }
        _ => {}
    }
    if entry.before_kind == Some(EntryKind::Symlink) || entry.after_kind == Some(EntryKind::Symlink)
    {
        markers.push("symlink".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Conflict)
        || entry.after_kind == Some(EntryKind::Conflict)
    {
        markers.push("conflict".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Directory)
        || entry.after_kind == Some(EntryKind::Directory)
    {
        markers.push("directory".to_owned());
    }
    if entry.before_kind == Some(EntryKind::Submodule)
        || entry.after_kind == Some(EntryKind::Submodule)
    {
        markers.push("submodule".to_owned());
    }
    markers
}

/// Renders `--name-only` lines after escaping repository paths.
pub fn render_name_only(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        let _ = writeln!(out, "{}", escape(&entry.path));
    }
}

/// Renders `--name-status` lines styled with [`Style`] after escaping repository paths.
pub fn render_name_status_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    for entry in diffs {
        let code = entry.change.code().to_string();
        let styled_code = match entry.change {
            DiffChangeKind::Added => style.added(&code),
            DiffChangeKind::Deleted => style.deleted(&code),
            DiffChangeKind::Modified => style.modified(&code),
            DiffChangeKind::Renamed | DiffChangeKind::Copied => style.kind_changed(&code),
        };
        let display_path = match &entry.old_path {
            Some(old) => format!("{} -> {}", escape(old), escape(&entry.path)),
            None => escape(&entry.path),
        };
        let _ = writeln!(out, "{styled_code} {display_path}");
    }
}

/// Renders `--stat` lines styled with [`Style`] after escaping repository paths.
pub fn render_stat_entries_styled(
    out: &mut String,
    diffs: &[FileDiff],
    indent: &str,
    style: Style,
) {
    let display_paths: Vec<String> = diffs
        .iter()
        .map(|entry| match &entry.old_path {
            Some(old) => format!("{} -> {}", escape(old), escape(&entry.path)),
            None => escape(&entry.path),
        })
        .collect();
    let max_name_len = display_paths
        .iter()
        .map(|p| p.chars().count())
        .max()
        .unwrap_or(0)
        .min(MAX_STAT_PATH_WIDTH);

    for (entry, display_path) in diffs.iter().zip(display_paths.iter()) {
        let code = entry.change.code().to_string();
        let styled_code = match entry.change {
            DiffChangeKind::Added => style.added(&code),
            DiffChangeKind::Deleted => style.deleted(&code),
            DiffChangeKind::Modified => style.modified(&code),
            DiffChangeKind::Renamed | DiffChangeKind::Copied => style.kind_changed(&code),
        };
        let mut details = Vec::new();
        if let (Some(ins), Some(del)) = (entry.insertions, entry.deletions) {
            let ins_str = style.added(&format!("+{ins}"));
            let del_str = style.deleted(&format!("-{del}"));
            let bar = format_stat_bar(ins, del, style);
            if bar.is_empty() {
                details.push(format!("{ins_str} {del_str}"));
            } else {
                details.push(format!("{ins_str} {del_str} {bar}"));
            }
        }
        if let Some(sim) = entry.similarity {
            details.push(style.dim(&format!("[{sim}%]")));
        }
        for marker in stat_markers(entry) {
            let bracketed = format!("[{marker}]");
            if marker == "conflict" {
                details.push(style.conflict(&bracketed));
            } else {
                details.push(style.dim(&bracketed));
            }
        }
        if details.is_empty() {
            let _ = writeln!(out, "{indent}{styled_code} {display_path}");
        } else {
            let _ = writeln!(
                out,
                "{indent}{styled_code} {display_path:<max_name_len$}  {}",
                details.join(" "),
            );
        }
    }
}

/// Renders a `--stat` summary line styled with [`Style`].
pub fn render_stat_summary_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    let files = diffs.len();
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    let file_word = if files == 1 { "file" } else { "files" };
    let ins_word = if total_ins == 1 {
        "insertion"
    } else {
        "insertions"
    };
    let del_word = if total_del == 1 {
        "deletion"
    } else {
        "deletions"
    };
    let ins_part = style.added(&format!("{total_ins} {ins_word}(+)"));
    let del_part = style.deleted(&format!("{total_del} {del_word}(-)"));
    let _ = writeln!(out, "{files} {file_word} changed, {ins_part}, {del_part}");
}

/// Renders raw unified patches without styling.
#[cfg(test)]
pub(crate) fn render_patches(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        if let Some(patch) = &entry.patch {
            out.push_str(patch);
        }
    }
}

struct BufferedDiffLine<'a> {
    body: &'a str,
    trailing_markers: Vec<&'a str>,
}

/// Renders unified patches for human-readable terminal output by applying
/// semantic [`Style`] to already-escaped patch lines (hunk body lines are
/// escaped by `push_diff_line`, and headers/symlinks by `escape`).
pub fn render_patches_styled(out: &mut String, diffs: &[FileDiff], style: Style) {
    render_patches_styled_with_options(out, diffs, style, false);
}

/// Renders unified or word-level patches for human-readable terminal output.
pub fn render_patches_styled_with_options(
    out: &mut String,
    diffs: &[FileDiff],
    style: Style,
    word_diff: bool,
) {
    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let mut in_hunk = false;
        let mut deleted: Vec<BufferedDiffLine<'_>> = Vec::new();
        let mut added: Vec<BufferedDiffLine<'_>> = Vec::new();

        for line in patch.lines() {
            if !in_hunk {
                if line.starts_with("@@ ") {
                    in_hunk = true;
                    let _ = writeln!(out, "{}", style.branch_badge(line));
                } else if line.starts_with("diff --ord ")
                    || line.starts_with("--- ")
                    || line.starts_with("+++ ")
                {
                    let _ = writeln!(out, "{}", style.header(line));
                } else if line.starts_with("new file mode ")
                    || line.starts_with("deleted file mode ")
                    || line.starts_with("old mode ")
                    || line.starts_with("new mode ")
                    || line.starts_with("Binary files ")
                    || line.starts_with("similarity index ")
                {
                    let _ = writeln!(out, "{}", style.dim(line));
                } else if line.starts_with("rename from ")
                    || line.starts_with("rename to ")
                    || line.starts_with("copy from ")
                    || line.starts_with("copy to ")
                {
                    let _ = writeln!(out, "{}", style.kind_changed(line));
                } else if line.starts_with("conflict entry: ") {
                    let _ = writeln!(out, "{}", style.conflict(line));
                } else if line.starts_with("symlink ")
                    || line.starts_with("type changed: ")
                    || line.starts_with("old symlink target: ")
                    || line.starts_with("new symlink target: ")
                {
                    let _ = writeln!(out, "{}", style.kind_changed(line));
                } else {
                    let _ = writeln!(out, "{}", escape(line.as_bytes()));
                }
            } else if line.starts_with("@@ ") {
                flush_diff_run(out, &mut deleted, &mut added, style);
                let _ = writeln!(out, "{}", style.branch_badge(line));
            } else if word_diff {
                if line.starts_with("\\ ") {
                    let _ = writeln!(out, "{}", style.dim(line));
                } else {
                    render_word_diff_line_styled(out, line, style);
                }
            } else if line.starts_with("\\ ") {
                if let Some(last) = added.last_mut() {
                    last.trailing_markers.push(line);
                } else if let Some(last) = deleted.last_mut() {
                    last.trailing_markers.push(line);
                } else {
                    let _ = writeln!(out, "{}", style.dim(line));
                }
            } else if let Some(rest) = line.strip_prefix('-') {
                if !added.is_empty() {
                    flush_diff_run(out, &mut deleted, &mut added, style);
                }
                deleted.push(BufferedDiffLine {
                    body: rest,
                    trailing_markers: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix('+') {
                added.push(BufferedDiffLine {
                    body: rest,
                    trailing_markers: Vec::new(),
                });
            } else if line.starts_with(' ') {
                flush_diff_run(out, &mut deleted, &mut added, style);
                let _ = writeln!(out, "{line}");
            } else {
                flush_diff_run(out, &mut deleted, &mut added, style);
                let _ = writeln!(out, "{}", escape(line.as_bytes()));
            }
        }
        flush_diff_run(out, &mut deleted, &mut added, style);
    }
}

fn flush_diff_run(
    out: &mut String,
    deleted: &mut Vec<BufferedDiffLine<'_>>,
    added: &mut Vec<BufferedDiffLine<'_>>,
    style: Style,
) {
    if deleted.is_empty() && added.is_empty() {
        return;
    }

    let can_pair = style.is_enabled()
        && !deleted.is_empty()
        && !added.is_empty()
        && deleted.len() <= MAX_INTRALINE_RUN_LINES
        && added.len() <= MAX_INTRALINE_RUN_LINES;

    if !can_pair {
        for item in deleted.drain(..) {
            let _ = writeln!(out, "{}", style.deleted(&format!("-{}", item.body)));
            for marker in item.trailing_markers {
                let _ = writeln!(out, "{}", style.dim(marker));
            }
        }
        for item in added.drain(..) {
            let _ = writeln!(out, "{}", style.added(&format!("+{}", item.body)));
            for marker in item.trailing_markers {
                let _ = writeln!(out, "{}", style.dim(marker));
            }
        }
        return;
    }

    let pair_count = deleted.len().min(added.len());
    let mut paired_del = Vec::with_capacity(pair_count);
    let mut paired_add = Vec::with_capacity(pair_count);

    for (old_item, new_item) in deleted.iter().zip(added.iter()) {
        if old_item.body.len() <= MAX_INTRALINE_LINE_BYTES
            && new_item.body.len() <= MAX_INTRALINE_LINE_BYTES
        {
            let (del_line, add_line) = render_intraline_pair(old_item.body, new_item.body, style);
            paired_del.push(del_line);
            paired_add.push(add_line);
        } else {
            paired_del.push(style.deleted(&format!("-{}", old_item.body)));
            paired_add.push(style.added(&format!("+{}", new_item.body)));
        }
    }

    for (idx, item) in deleted.drain(..).enumerate() {
        if let Some(rendered) = paired_del.get(idx) {
            let _ = writeln!(out, "{rendered}");
        } else {
            let _ = writeln!(out, "{}", style.deleted(&format!("-{}", item.body)));
        }
        for marker in item.trailing_markers {
            let _ = writeln!(out, "{}", style.dim(marker));
        }
    }
    for (idx, item) in added.drain(..).enumerate() {
        if let Some(rendered) = paired_add.get(idx) {
            let _ = writeln!(out, "{rendered}");
        } else {
            let _ = writeln!(out, "{}", style.added(&format!("+{}", item.body)));
        }
        for marker in item.trailing_markers {
            let _ = writeln!(out, "{}", style.dim(marker));
        }
    }
}

fn render_word_diff_line_styled(out: &mut String, line: &str, style: Style) {
    let mut rest = line;
    while !rest.is_empty() {
        let next_del = rest.find("[-");
        let next_add = rest.find("{+");
        match (next_del, next_add) {
            (Some(d), Some(a)) if d <= a => {
                if let Some(prefix) = rest.get(..d) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(d.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("-]") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(d..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (Some(d), None) => {
                if let Some(prefix) = rest.get(..d) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(d.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("-]") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.deleted(&format!("[-{escaped}-]")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(d..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (_, Some(a)) => {
                if let Some(prefix) = rest.get(..a) {
                    out.push_str(&escape(prefix.as_bytes()));
                }
                let after_open = rest.get(a.saturating_add(2)..).unwrap_or("");
                if let Some(close) = after_open.find("+}") {
                    let inner = after_open.get(..close).unwrap_or("");
                    let escaped = escape(inner.as_bytes());
                    out.push_str(&style.added(&format!("{{+{escaped}+}}")));
                    rest = after_open.get(close.saturating_add(2)..).unwrap_or("");
                } else {
                    out.push_str(&escape(rest.get(a..).unwrap_or("").as_bytes()));
                    break;
                }
            }
            (None, None) => {
                out.push_str(&escape(rest.as_bytes()));
                break;
            }
        }
    }
    out.push('\n');
}

/// Streams changed file diffs into the `files` JSON array.
pub fn write_diff_files<S: JsonSink>(
    arr: &mut JsonArray<'_, S>,
    diffs: &[FileDiff],
    include_patch: bool,
) {
    for entry in diffs {
        arr.object(|obj| {
            obj.field_str("path", &escape_cow(&entry.path));
            obj.field_str("change", entry.change.as_str());
            obj.field_opt_str("before_kind", entry.before_kind.map(entry_kind_str));
            obj.field_opt_str("after_kind", entry.after_kind.map(entry_kind_str));
            obj.field_bool("binary", entry.binary);
            obj.field_opt_u64(
                "insertions",
                entry
                    .insertions
                    .map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
            );
            obj.field_opt_u64(
                "deletions",
                entry
                    .deletions
                    .map(|n| u64::try_from(n).unwrap_or(u64::MAX)),
            );
            if let Some(old_path) = &entry.old_path {
                obj.field_str("old_path", &escape_cow(old_path));
            }
            if let Some(similarity) = entry.similarity {
                obj.field_u64("similarity", u64::from(similarity));
            }
            if include_patch {
                obj.field_opt_str("patch", entry.patch.as_deref());
            }
        });
    }
}

/// Streams aggregate file/insertion/deletion counts into the `summary` JSON object.
pub fn write_diff_summary<S: JsonSink>(obj: &mut JsonObject<'_, S>, diffs: &[FileDiff]) {
    let total_ins: usize = diffs
        .iter()
        .filter_map(|d| d.insertions)
        .fold(0usize, usize::saturating_add);
    let total_del: usize = diffs
        .iter()
        .filter_map(|d| d.deletions)
        .fold(0usize, usize::saturating_add);
    obj.field_u64("files", u64::try_from(diffs.len()).unwrap_or(u64::MAX));
    obj.field_u64("insertions", u64::try_from(total_ins).unwrap_or(u64::MAX));
    obj.field_u64("deletions", u64::try_from(total_del).unwrap_or(u64::MAX));
}

/// Appends all paths in `changed` that equal `prefix` or lie beneath `prefix/`.
pub fn collect_matching_paths(
    changed: &BTreeSet<Vec<u8>>,
    prefix: &[u8],
    out: &mut BTreeSet<Vec<u8>>,
) {
    if prefix.is_empty() {
        out.extend(changed.iter().cloned());
        return;
    }
    for path in changed {
        if path_matches_prefix(path, prefix) {
            out.insert(path.clone());
        }
    }
}

/// Splits an already-escaped line body into word, whitespace, and single-char
/// punctuation tokens whose concatenation equals `text`.
fn tokenize_intraline(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut iter = text.char_indices().peekable();
    while let Some((start, ch)) = iter.next() {
        if ch.is_alphanumeric() || ch == '_' {
            let mut end = start.saturating_add(ch.len_utf8());
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_alphanumeric() || next_ch == '_' {
                    end = next_idx.saturating_add(next_ch.len_utf8());
                    iter.next();
                } else {
                    break;
                }
            }
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        } else if ch.is_whitespace() {
            let mut end = start.saturating_add(ch.len_utf8());
            while let Some(&(next_idx, next_ch)) = iter.peek() {
                if next_ch.is_whitespace() {
                    end = next_idx.saturating_add(next_ch.len_utf8());
                    iter.next();
                } else {
                    break;
                }
            }
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        } else {
            let end = start.saturating_add(ch.len_utf8());
            if let Some(tok) = text.get(start..end) {
                tokens.push(tok);
            }
        }
    }
    tokens
}

fn render_intraline_pair(old_escaped: &str, new_escaped: &str, style: Style) -> (String, String) {
    let old_tokens = tokenize_intraline(old_escaped);
    let new_tokens = tokenize_intraline(new_escaped);
    let old_bytes: Vec<&[u8]> = old_tokens.iter().map(|t| t.as_bytes()).collect();
    let new_bytes: Vec<&[u8]> = new_tokens.iter().map(|t| t.as_bytes()).collect();

    let mut runs = Vec::new();
    collect_matches(
        &old_bytes,
        0,
        old_bytes.len(),
        &new_bytes,
        0,
        new_bytes.len(),
        &mut runs,
    );

    let mut old_matched = vec![false; old_tokens.len()];
    let mut new_matched = vec![false; new_tokens.len()];
    for (a_start, b_start, len) in runs {
        for offset in 0..len {
            if let Some(slot) = old_matched.get_mut(a_start.saturating_add(offset)) {
                *slot = true;
            }
            if let Some(slot) = new_matched.get_mut(b_start.saturating_add(offset)) {
                *slot = true;
            }
        }
    }

    let del_line = render_intraline_spans(
        '-',
        &old_tokens,
        &old_matched,
        |s| style.deleted(s),
        |s| style.deleted_emphasis(s),
    );
    let add_line = render_intraline_spans(
        '+',
        &new_tokens,
        &new_matched,
        |s| style.added(s),
        |s| style.added_emphasis(s),
    );
    (del_line, add_line)
}

fn render_intraline_spans<FBase, FEmph>(
    prefix: char,
    tokens: &[&str],
    matched: &[bool],
    paint_base: FBase,
    paint_emph: FEmph,
) -> String
where
    FBase: Fn(&str) -> String,
    FEmph: Fn(&str) -> String,
{
    let mut out = String::new();
    let mut buf = String::new();
    buf.push(prefix);
    let mut in_emph = false;

    for (tok, &is_matched) in tokens.iter().zip(matched.iter()) {
        let tok_emph = !is_matched;
        if tok_emph != in_emph {
            if !buf.is_empty() {
                if in_emph {
                    out.push_str(&paint_emph(&buf));
                } else {
                    out.push_str(&paint_base(&buf));
                }
                buf.clear();
            }
            in_emph = tok_emph;
        }
        buf.push_str(tok);
    }

    if !buf.is_empty() {
        if in_emph {
            out.push_str(&paint_emph(&buf));
        } else {
            out.push_str(&paint_base(&buf));
        }
    }
    out
}

fn path_matches_prefix(path: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    tree_path::path_matches_prefix(path, prefix, false)
}

/// Resolves a user-supplied filter path against `changed`, preferring exact
/// matches and falling back to unambiguous case-folded matches when
/// `case_insensitive` is enabled.
pub fn resolve_changed_filter(
    changed: &BTreeSet<Vec<u8>>,
    filter: &[u8],
    case_insensitive: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    tree_path::resolve_path_filter(changed.iter().map(Vec::as_slice), filter, case_insensitive)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut chars = s.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    fn text_file_diff(path: &[u8], patch: &str) -> FileDiff {
        FileDiff {
            path: path.to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before_kind: Some(EntryKind::File),
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(1),
            deletions: Some(1),
            patch: Some(patch.to_owned()),
        }
    }

    #[test]
    fn intraline_highlights_changed_tokens_and_strips_to_plain() {
        let patch = "\
diff --ord a/lib.rs b/lib.rs
--- a/lib.rs
+++ b/lib.rs
@@ -1,3 +1,3 @@
 fn demo() {
-    let count = 10;
+    let count = 42;
 }
";
        let diffs = [text_file_diff(b"lib.rs", patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(&mut plain, &diffs, Style::plain());
        render_patches_styled(&mut colored, &diffs, Style::colored());

        assert!(!plain.as_bytes().contains(&0x1b));
        assert!(colored.contains("\x1b[1;7;31m10\x1b[0m"), "{colored}");
        assert!(colored.contains("\x1b[1;7;32m42\x1b[0m"), "{colored}");
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn intraline_preserves_no_newline_markers_and_escapes_ansi() {
        let text_diff = crate::commands::file_diff::diff_text_lines(
            b"hello \x1b[31mold\x1b[0m",
            b"hello \x1b[31mnew\x1b[0m",
            crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
        );
        let patch = format!(
            "diff --ord a/msg.txt b/msg.txt\n--- a/msg.txt\n+++ b/msg.txt\n{}",
            text_diff.hunks
        );
        let diffs = [text_file_diff(b"msg.txt", &patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(&mut plain, &diffs, Style::plain());
        render_patches_styled(&mut colored, &diffs, Style::colored());

        assert!(!plain.as_bytes().contains(&0x1b));
        assert!(plain.contains("-hello \\x1b[31mold\\x1b[0m\n"), "{plain}");
        assert!(colored.contains("\x1b[1;7;31m31mold\x1b[0m"), "{colored}");
        assert!(colored.contains("\x1b[1;7;32m31mnew\x1b[0m"), "{colored}");
        assert_eq!(strip_ansi(&colored), plain);
    }

    #[test]
    fn intraline_falls_back_on_long_lines_and_large_runs() {
        let long_a = format!("{}a", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
        let long_b = format!("{}b", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
        let long_patch = format!(
            "diff --ord a/long.txt b/long.txt\n--- a/long.txt\n+++ b/long.txt\n@@ -1,1 +1,1 @@\n-{long_a}\n+{long_b}\n"
        );
        let diffs = [text_file_diff(b"long.txt", &long_patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(&mut plain, &diffs, Style::plain());
        render_patches_styled(&mut colored, &diffs, Style::colored());
        assert!(!colored.contains("\x1b[1;7;31m"));
        assert!(!colored.contains("\x1b[1;7;32m"));
        assert_eq!(strip_ansi(&colored), plain);

        // Large run (> 64 lines) also falls back cleanly.
        let mut big_patch = String::from(
            "diff --ord a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1,65 +1,65 @@\n",
        );
        for i in 0..=MAX_INTRALINE_RUN_LINES {
            let _ = writeln!(big_patch, "-old line {i}");
        }
        for i in 0..=MAX_INTRALINE_RUN_LINES {
            let _ = writeln!(big_patch, "+new line {i}");
        }
        let big_diffs = [text_file_diff(b"big.txt", &big_patch)];
        let mut big_plain = String::new();
        let mut big_colored = String::new();
        render_patches_styled(&mut big_plain, &big_diffs, Style::plain());
        render_patches_styled(&mut big_colored, &big_diffs, Style::colored());
        assert!(!big_colored.contains("\x1b[1;7;31m"));
        assert!(!big_colored.contains("\x1b[1;7;32m"));
        assert_eq!(strip_ansi(&big_colored), big_plain);
    }

    #[test]
    fn stat_entries_align_paths_and_render_colored_bars() {
        let diffs = vec![
            FileDiff {
                path: b"a.rs".to_vec(),
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Added,
                before_kind: None,
                after_kind: Some(EntryKind::File),
                binary: false,
                insertions: Some(2),
                deletions: Some(0),
                patch: None,
            },
            FileDiff {
                path: b"longer/path.rs".to_vec(),
                old_path: None,
                similarity: None,
                change: DiffChangeKind::Modified,
                before_kind: Some(EntryKind::File),
                after_kind: Some(EntryKind::File),
                binary: false,
                insertions: Some(30),
                deletions: Some(10),
                patch: None,
            },
        ];

        let mut plain = String::new();
        let mut colored = String::new();
        render_stat_entries_styled(&mut plain, &diffs, "", Style::plain());
        render_stat_entries_styled(&mut colored, &diffs, "", Style::colored());

        assert_eq!(
            plain,
            "A a.rs            +2 -0 ++\nM longer/path.rs  +30 -10 +++++++++++++++-----\n"
        );
        assert!(colored.contains("\x1b[32m+++++++++++++++\x1b[0m\x1b[31m-----\x1b[0m"));
        assert_eq!(strip_ansi(&colored), plain);
    }
}
