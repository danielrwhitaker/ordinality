//! Rendering helpers for `ord diff` (`--stat`, `--name-only`, `--name-status`,
//! unified patches with bounded intraline token highlights, word-diff, JSON,
//! and path filters).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::KernelError;

use super::{entry_kind_str, DiffChangeKind, FileDiff};
use crate::commands::log_helpers::format_stat_bar;
use crate::commands::RunContext;
use crate::display::{escape, escape_cow, escape_preserving_tabs};
use crate::error::CliError;
use crate::json::{JsonArray, JsonObject, JsonSink};
use crate::term::{Presentation, Style};
use crate::wc::myers::collect_matches;
use crate::wc::portable::fold_key;

/// Maximum column width used to align paths in `--stat` output.
const MAX_STAT_PATH_WIDTH: usize = 60;
/// Maximum number of lines in either side of a paired `-`/`+` run for intraline diffing.
#[doc(hidden)]
pub const MAX_INTRALINE_RUN_LINES: usize = 64;
/// Maximum escaped byte length of a line eligible for intraline token diffing.
#[doc(hidden)]
pub const MAX_INTRALINE_LINE_BYTES: usize = 1024;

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
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn render_patches(out: &mut String, diffs: &[FileDiff]) {
    for entry in diffs {
        if let Some(patch) = &entry.patch {
            out.push_str(patch);
        }
    }
}

/// Controls whether unified patch rendering emits verbatim bytes for pipes and
/// file redirections or sanitizes hunk body lines for interactive terminal and
/// pager display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchRenderMode {
    /// Emit raw unified patch bytes verbatim without styling or escaping so
    /// redirected and piped output applies cleanly with `ord apply` or `git apply`.
    Raw,
    /// Escape control bytes, ANSI escapes, and bidirectional overrides in hunk
    /// body lines via [`escape_preserving_tabs`] before applying ANSI styling.
    TerminalSanitized,
}

impl PatchRenderMode {
    /// Resolves the patch rendering mode from whether stdout is an interactive
    /// terminal and the resolved [`Presentation`] settings.
    ///
    /// Returns [`Self::TerminalSanitized`] whenever output targets an
    /// interactive terminal, a pager, or forced ANSI color (`--color=always`);
    /// returns [`Self::Raw`] for plain pipes and file redirections.
    pub const fn from_presentation(stdout_is_terminal: bool, presentation: Presentation) -> Self {
        if stdout_is_terminal || presentation.pager || presentation.color {
            Self::TerminalSanitized
        } else {
            Self::Raw
        }
    }

    /// Resolves the patch rendering mode for `ctx`.
    pub fn from_context(ctx: &RunContext) -> Self {
        Self::from_presentation(ctx.stdout_is_terminal(), ctx.presentation())
    }
}

/// Iterates over `\n`-terminated lines in `text` without stripping `\r` before
/// `\n` (unlike [`str::lines`], which silently drops `\r` in CRLF lines).
fn split_lf_lines(text: &str) -> impl Iterator<Item = &str> {
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() {
        None
    } else {
        Some(trimmed.split('\n'))
    }
    .into_iter()
    .flatten()
}

struct BufferedDiffLine<'a> {
    body: String,
    trailing_markers: Vec<&'a str>,
}

/// Renders unified patches according to `mode`: [`PatchRenderMode::Raw`] writes
/// verbatim patch bytes for pipes/files, while
/// [`PatchRenderMode::TerminalSanitized`] escapes hunk body lines via
/// [`escape_preserving_tabs`] before applying semantic [`Style`].
pub fn render_patches_styled(
    out: &mut String,
    diffs: &[FileDiff],
    style: Style,
    mode: PatchRenderMode,
) {
    render_patches_styled_with_options(out, diffs, style, false, mode);
}

/// Renders unified or word-level patches according to `mode` and `style`.
pub fn render_patches_styled_with_options(
    out: &mut String,
    diffs: &[FileDiff],
    style: Style,
    word_diff: bool,
    mode: PatchRenderMode,
) {
    if mode == PatchRenderMode::Raw && !word_diff {
        for entry in diffs {
            if let Some(patch) = &entry.patch {
                out.push_str(patch);
            }
        }
        return;
    }

    for entry in diffs {
        let Some(patch) = &entry.patch else {
            continue;
        };
        let mut in_hunk = false;
        let mut deleted: Vec<BufferedDiffLine<'_>> = Vec::new();
        let mut added: Vec<BufferedDiffLine<'_>> = Vec::new();

        for line in split_lf_lines(patch) {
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
                    body: escape_preserving_tabs(rest.as_bytes()),
                    trailing_markers: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix('+') {
                added.push(BufferedDiffLine {
                    body: escape_preserving_tabs(rest.as_bytes()),
                    trailing_markers: Vec::new(),
                });
            } else if let Some(rest) = line.strip_prefix(' ') {
                flush_diff_run(out, &mut deleted, &mut added, style);
                let _ = writeln!(out, " {}", escape_preserving_tabs(rest.as_bytes()));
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
            let (del_line, add_line) = render_intraline_pair(&old_item.body, &new_item.body, style);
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
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
}

enum PathComponentMatcher {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl PathComponentMatcher {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Resolves a user-supplied filter path against `changed`, preferring exact
/// matches and falling back to unambiguous case-folded matches when
/// `case_insensitive` is enabled.
pub fn resolve_changed_filter(
    changed: &BTreeSet<Vec<u8>>,
    filter: &[u8],
    case_insensitive: bool,
) -> Result<Option<Vec<u8>>, CliError> {
    if filter.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if changed.iter().any(|path| path_matches_prefix(path, filter)) {
        return Ok(Some(filter.to_vec()));
    }
    if !case_insensitive {
        return Ok(None);
    }

    let wanted = build_changed_matchers(changed, filter);
    let mut spellings = BTreeSet::new();
    for path in changed {
        if let Some(spelling) = folded_changed_prefix(path, &wanted) {
            spellings.insert(spelling.to_vec());
        }
    }
    match spellings.len() {
        0 => Ok(None),
        1 => Ok(spellings.into_iter().next()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn build_changed_matchers(changed: &BTreeSet<Vec<u8>>, filter: &[u8]) -> Vec<PathComponentMatcher> {
    let mut out = Vec::new();
    for comp in filter.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_changed_sibling_case_variant(changed, &out, comp, &key);
        out.push(if pinned {
            PathComponentMatcher::Exact(comp.to_vec())
        } else {
            PathComponentMatcher::Folded(key)
        });
    }
    out
}

fn has_changed_sibling_case_variant(
    changed: &BTreeSet<Vec<u8>>,
    parents: &[PathComponentMatcher],
    comp: &[u8],
    key: &[u8],
) -> bool {
    let mut seen: BTreeMap<&[u8], (bool, bool)> = BTreeMap::new();
    for path in changed {
        let Some((prefix, found)) = changed_component_after(path, parents) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && fold_key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

fn changed_component_after<'a>(
    path: &'a [u8],
    parents: &[PathComponentMatcher],
) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn folded_changed_prefix<'a>(path: &'a [u8], wanted: &[PathComponentMatcher]) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = path.get(start..end)?;
        if !want.matches(comp) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return path.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}
