//! Shared interactive hunk selection (`-p`/`--patch`, `-i`/`--interactive`)
//! for `ord save`, `ord split`, and `ord squash`.
//!
//! Computes per-file unified diff hunks from `diff::plan::plan_tree_diffs` and
//! `file_diff::diff_text_hunks`, prompts the user line-by-line while holding NO
//! repository write lock, supports splitting compound hunks (`s`) along
//! internal context lines, handles whole-file prompts for added/deleted/binary/
//! mode-changed files, and materializes partial trees via `apply_hunks_exact`.

use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, Write};

use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::apply_core::hunk::apply_hunks_exact;
use crate::commands::apply_core::parser::{Hunk, HunkLineKind};
use crate::commands::diff_core::plan_tree_diffs;
use crate::commands::file_diff::{diff_text_hunks, DEFAULT_CONTEXT_LINES};
use crate::display::escape;
use crate::error::CliError;
use crate::wc::merge::{is_utf8_text, looks_binary};
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

const WHOLE_FILE_PREVIEW_LINES: usize = 20;

/// One file diff candidate prepared for interactive review (lock-free).
#[derive(Debug, Clone)]
pub struct FileDiffCandidate {
    /// Repository-relative path bytes.
    pub path: Vec<u8>,
    /// Content classification for this candidate.
    pub kind: FileDiffKind,
}

/// Content classification of a [`FileDiffCandidate`].
#[derive(Debug, Clone)]
pub enum FileDiffKind {
    /// Regular UTF-8 text file modified in place with one or more hunks.
    TextHunks {
        /// Base file content bytes.
        base_bytes: Vec<u8>,
        /// Base tree entry metadata.
        base_entry: Entry,
        /// Target tree entry kind.
        target_kind: EntryKind,
        /// Structured unified diff hunks.
        hunks: Vec<Hunk>,
    },
    /// Added, deleted, binary, symlink, submodule, or mode-only file change.
    WholeFile {
        /// Base tree entry, if present.
        before: Option<Entry>,
        /// Target tree entry, if present.
        after: Option<Entry>,
        /// Human-readable summary line for the file change.
        summary: String,
        /// Optional bounded text preview of the change.
        preview: Option<String>,
    },
}

/// Recorded user choices for one file during interactive hunk selection.
#[derive(Debug, Clone)]
pub enum SelectedFile {
    /// Per-hunk selections for a modified UTF-8 text file.
    TextHunks {
        /// Repository-relative path bytes.
        path: Vec<u8>,
        /// Base file content bytes.
        base_bytes: Vec<u8>,
        /// Base tree entry metadata.
        base_entry: Entry,
        /// Target tree entry kind.
        target_kind: EntryKind,
        /// Hunks accepted by the user.
        accepted: Vec<Hunk>,
        /// Hunks rejected by the user.
        rejected: Vec<Hunk>,
    },
    /// Whole-file accept/reject decision for a non-hunked file change.
    WholeFile {
        /// Repository-relative path bytes.
        path: Vec<u8>,
        /// Base tree entry, if present.
        before: Option<Entry>,
        /// Target tree entry, if present.
        after: Option<Entry>,
        /// Whether the user accepted the whole-file change.
        accepted: bool,
    },
}

/// Result of an interactive hunk selection session.
#[derive(Debug, Clone)]
pub struct HunkSelection {
    /// Per-file selection results.
    pub files: Vec<SelectedFile>,
}

impl HunkSelection {
    /// Returns `true` if at least one hunk or whole-file change was accepted.
    pub fn has_accepted(&self) -> bool {
        self.files.iter().any(|f| match f {
            SelectedFile::TextHunks { accepted, .. } => !accepted.is_empty(),
            SelectedFile::WholeFile { accepted, .. } => *accepted,
        })
    }
}

fn is_regular(kind: EntryKind) -> bool {
    matches!(kind, EntryKind::File | EntryKind::Executable)
}

fn kind_label(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file (100644)",
        EntryKind::Executable => "executable (100755)",
        EntryKind::Symlink => "symlink (120000)",
        EntryKind::Directory => "directory",
        EntryKind::Submodule => "submodule (160000)",
        EntryKind::Conflict => "conflict",
    }
}

fn format_whole_file_preview(bytes: &[u8], prefix: char) -> Option<String> {
    if bytes.is_empty() || looks_binary(bytes) || !is_utf8_text(bytes) {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut count = 0usize;
    for line in text.lines() {
        if count >= WHOLE_FILE_PREVIEW_LINES {
            out.push_str("  ... (truncated)\n");
            break;
        }
        out.push(prefix);
        out.push_str(&escape(line.as_bytes()));
        out.push('\n');
        count = count.saturating_add(1);
    }
    Some(out)
}

/// Builds interactive hunk-selection candidates between `base_tree` and
/// `target_tree`, optionally restricted to `include` paths/directories.
pub fn build_candidates(
    store: &dyn ObjectStore,
    base_tree: &ObjectId,
    target_tree: &ObjectId,
    include: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Vec<FileDiffCandidate>, CliError> {
    let planned = plan_tree_diffs(
        store,
        Some(base_tree),
        target_tree,
        include,
        case_insensitive,
        None,
        None,
    )?;

    let mut candidates = Vec::with_capacity(planned.len());
    for entry in planned {
        match (entry.before, entry.after) {
            (Some(before), Some(after)) if is_regular(before.kind) && is_regular(after.kind) => {
                if before.target == after.target {
                    let summary = format!(
                        "mode change ({} -> {})",
                        kind_label(before.kind),
                        kind_label(after.kind)
                    );
                    candidates.push(FileDiffCandidate {
                        path: entry.path,
                        kind: FileDiffKind::WholeFile {
                            before: Some(before),
                            after: Some(after),
                            summary,
                            preview: None,
                        },
                    });
                    continue;
                }
                let before_bytes = read_file(store, &before.target)?;
                let after_bytes = read_file(store, &after.target)?;
                if !looks_binary(&before_bytes)
                    && !looks_binary(&after_bytes)
                    && is_utf8_text(&before_bytes)
                    && is_utf8_text(&after_bytes)
                {
                    let hunks = diff_text_hunks(&before_bytes, &after_bytes, DEFAULT_CONTEXT_LINES);
                    if !hunks.is_empty() {
                        candidates.push(FileDiffCandidate {
                            path: entry.path,
                            kind: FileDiffKind::TextHunks {
                                base_bytes: before_bytes,
                                base_entry: before,
                                target_kind: after.kind,
                                hunks,
                            },
                        });
                        continue;
                    }
                }
                candidates.push(FileDiffCandidate {
                    path: entry.path,
                    kind: FileDiffKind::WholeFile {
                        before: Some(before),
                        after: Some(after),
                        summary: "binary file modified".to_owned(),
                        preview: None,
                    },
                });
            }
            (None, Some(after)) => {
                let preview = if is_regular(after.kind) {
                    let bytes = read_file(store, &after.target)?;
                    format_whole_file_preview(&bytes, '+')
                } else {
                    None
                };
                let summary = format!("new {}", kind_label(after.kind));
                candidates.push(FileDiffCandidate {
                    path: entry.path,
                    kind: FileDiffKind::WholeFile {
                        before: None,
                        after: Some(after),
                        summary,
                        preview,
                    },
                });
            }
            (Some(before), None) => {
                let preview = if is_regular(before.kind) {
                    let bytes = read_file(store, &before.target)?;
                    format_whole_file_preview(&bytes, '-')
                } else {
                    None
                };
                let summary = format!("deleted {}", kind_label(before.kind));
                candidates.push(FileDiffCandidate {
                    path: entry.path,
                    kind: FileDiffKind::WholeFile {
                        before: Some(before),
                        after: None,
                        summary,
                        preview,
                    },
                });
            }
            (before, after) => {
                let summary = match (&before, &after) {
                    (Some(b), Some(a)) => format!(
                        "type change ({} -> {})",
                        kind_label(b.kind),
                        kind_label(a.kind)
                    ),
                    _ => "file changed".to_owned(),
                };
                candidates.push(FileDiffCandidate {
                    path: entry.path,
                    kind: FileDiffKind::WholeFile {
                        before,
                        after,
                        summary,
                        preview: None,
                    },
                });
            }
        }
    }
    Ok(candidates)
}

/// Splits a compound [`Hunk`] that contains internal context lines separating
/// two or more change runs into smaller, strictly non-overlapping sub-hunks.
///
/// Returns `None` if the hunk cannot be split (fewer than two separate change
/// runs). Each internal context line is assigned to at most one sub-hunk so
/// that any subset of sub-hunks applies cleanly via [`apply_hunks_exact`].
pub fn split_hunk(hunk: &Hunk) -> Option<Vec<Hunk>> {
    #[derive(Debug, Clone, Copy)]
    enum Run {
        Context(usize, usize),
        Change(usize),
    }

    let mut runs: Vec<Run> = Vec::new();
    let mut i = 0usize;
    while i < hunk.lines.len() {
        let is_ctx = hunk
            .lines
            .get(i)
            .is_some_and(|l| l.kind == HunkLineKind::Context);
        let start = i;
        while i < hunk.lines.len()
            && (hunk
                .lines
                .get(i)
                .is_some_and(|l| l.kind == HunkLineKind::Context))
                == is_ctx
        {
            i = i.saturating_add(1);
        }
        if is_ctx {
            runs.push(Run::Context(start, i));
        } else {
            runs.push(Run::Change(start));
        }
    }

    let change_indices: Vec<usize> = runs
        .iter()
        .enumerate()
        .filter_map(|(idx, run)| matches!(run, Run::Change(_)).then_some(idx))
        .collect();
    if change_indices.len() < 2 {
        return None;
    }

    // Precompute old/new 1-based line numbers at the start of every line in `hunk.lines`.
    let mut old_at = Vec::with_capacity(hunk.lines.len().saturating_add(1));
    let mut new_at = Vec::with_capacity(hunk.lines.len().saturating_add(1));
    let mut cur_old = hunk.old_start;
    let mut cur_new = hunk.new_start;
    for line in &hunk.lines {
        old_at.push(cur_old);
        new_at.push(cur_new);
        match line.kind {
            HunkLineKind::Context => {
                cur_old = cur_old.saturating_add(1);
                cur_new = cur_new.saturating_add(1);
            }
            HunkLineKind::Delete => {
                cur_old = cur_old.saturating_add(1);
            }
            HunkLineKind::Add => {
                cur_new = cur_new.saturating_add(1);
            }
        }
    }
    old_at.push(cur_old);
    new_at.push(cur_new);

    // Partition `0..hunk.lines.len()` into strictly non-overlapping slices,
    // one per change run, splitting each internal context run at its midpoint.
    let mut boundaries: Vec<usize> = Vec::with_capacity(change_indices.len().saturating_add(1));
    boundaries.push(0);
    for pair in change_indices.windows(2) {
        let Some(&c1) = pair.first() else { continue };
        let Some(&c2) = pair.get(1) else { continue };
        // Between c1 and c2 there is a Context run at c1 + 1.
        if let Some(Run::Context(ctx_start, ctx_end)) = runs.get(c1.saturating_add(1)) {
            let ctx_len = ctx_end.saturating_sub(*ctx_start);
            let split_offset = if ctx_len <= 1 { ctx_len } else { ctx_len / 2 };
            boundaries.push(ctx_start.saturating_add(split_offset));
        } else if let Some(Run::Change(ch_start)) = runs.get(c2) {
            boundaries.push(*ch_start);
        }
    }
    boundaries.push(hunk.lines.len());

    let mut sub_hunks = Vec::with_capacity(change_indices.len());
    for win in boundaries.windows(2) {
        let Some(&start) = win.first() else { continue };
        let Some(&end) = win.get(1) else { continue };
        let Some(slice) = hunk.lines.get(start..end) else {
            continue;
        };
        if slice.is_empty() {
            continue;
        }
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for line in slice {
            match line.kind {
                HunkLineKind::Context => {
                    old_count = old_count.saturating_add(1);
                    new_count = new_count.saturating_add(1);
                }
                HunkLineKind::Delete => {
                    old_count = old_count.saturating_add(1);
                }
                HunkLineKind::Add => {
                    new_count = new_count.saturating_add(1);
                }
            }
        }
        let start_old = old_at.get(start).copied().unwrap_or(hunk.old_start);
        let start_new = new_at.get(start).copied().unwrap_or(hunk.new_start);
        let old_start = if old_count == 0 {
            start_old.saturating_sub(1)
        } else {
            start_old
        };
        let new_start = if new_count == 0 {
            start_new.saturating_sub(1)
        } else {
            start_new
        };
        let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@");
        sub_hunks.push(Hunk {
            header,
            old_start,
            old_count,
            new_start,
            new_count,
            lines: slice.to_vec(),
        });
    }

    if sub_hunks.len() < 2 {
        None
    } else {
        Some(sub_hunks)
    }
}

fn write_hunk_display<W: Write>(writer: &mut W, hunk: &Hunk) -> Result<(), CliError> {
    writeln!(writer, "{}", hunk.header)
        .map_err(|source| CliError::io(std::path::Path::new("<stdout>"), source))?;
    for line in &hunk.lines {
        let prefix = match line.kind {
            HunkLineKind::Context => ' ',
            HunkLineKind::Delete => '-',
            HunkLineKind::Add => '+',
        };
        writeln!(writer, "{prefix}{}", escape(&line.content))
            .map_err(|source| CliError::io(std::path::Path::new("<stdout>"), source))?;
        if !line.has_newline {
            writeln!(writer, "\\ No newline at end of file")
                .map_err(|source| CliError::io(std::path::Path::new("<stdout>"), source))?;
        }
    }
    Ok(())
}

fn write_text<W: Write>(writer: &mut W, text: &str) -> Result<(), CliError> {
    writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
        .map_err(|source| CliError::io(std::path::Path::new("<stdout>"), source))
}

/// Runs the interactive line-oriented hunk selection loop.
///
/// Must be called while holding NO repository write lock.
pub fn prompt_select_hunks<R: BufRead + ?Sized, W: Write>(
    candidates: &[FileDiffCandidate],
    verb: &str,
    reader: &mut R,
    writer: &mut W,
) -> Result<HunkSelection, CliError> {
    let mut selected_files = Vec::with_capacity(candidates.len());
    let mut quit = false;
    let mut line_buf = String::new();

    for candidate in candidates {
        let path_display = escape(&candidate.path);
        match &candidate.kind {
            FileDiffKind::TextHunks {
                base_bytes,
                base_entry,
                target_kind,
                hunks,
            } => {
                if quit {
                    selected_files.push(SelectedFile::TextHunks {
                        path: candidate.path.clone(),
                        base_bytes: base_bytes.clone(),
                        base_entry: base_entry.clone(),
                        target_kind: *target_kind,
                        accepted: Vec::new(),
                        rejected: hunks.clone(),
                    });
                    continue;
                }
                write_text(
                    writer,
                    &format!("--- a/{path_display}\n+++ b/{path_display}\n"),
                )?;
                let mut pending: VecDeque<Hunk> = hunks.iter().cloned().collect();
                let mut accepted: Vec<Hunk> = Vec::new();
                let mut rejected: Vec<Hunk> = Vec::new();

                while let Some(hunk) = pending.pop_front() {
                    write_hunk_display(writer, &hunk)?;
                    let can_split = split_hunk(&hunk).is_some();
                    let options = if can_split {
                        "y,n,s,a,d,q,?"
                    } else {
                        "y,n,a,d,q,?"
                    };
                    loop {
                        write_text(writer, &format!("{verb} this hunk [{options}]? "))?;
                        line_buf.clear();
                        let n = reader.read_line(&mut line_buf).map_err(|source| {
                            CliError::io(std::path::Path::new("<stdin>"), source)
                        })?;
                        if n == 0 {
                            rejected.push(hunk);
                            rejected.extend(pending.drain(..));
                            quit = true;
                            break;
                        }
                        match line_buf.trim().to_ascii_lowercase().as_str() {
                            "y" => {
                                accepted.push(hunk);
                                break;
                            }
                            "n" => {
                                rejected.push(hunk);
                                break;
                            }
                            "s" => {
                                if let Some(parts) = split_hunk(&hunk) {
                                    write_text(
                                        writer,
                                        &format!("Split into {} hunks.\n", parts.len()),
                                    )?;
                                    for part in parts.into_iter().rev() {
                                        pending.push_front(part);
                                    }
                                    break;
                                }
                                write_text(writer, "Sorry, cannot split this hunk.\n")?;
                            }
                            "a" => {
                                accepted.push(hunk);
                                accepted.extend(pending.drain(..));
                                break;
                            }
                            "d" => {
                                rejected.push(hunk);
                                rejected.extend(pending.drain(..));
                                break;
                            }
                            "q" => {
                                rejected.push(hunk);
                                rejected.extend(pending.drain(..));
                                quit = true;
                                break;
                            }
                            "?" => {
                                write_text(
                                    writer,
                                    "y - select this hunk\n\
                                     n - skip this hunk\n\
                                     s - split the current hunk into smaller hunks\n\
                                     a - select this hunk and all remaining hunks in this file\n\
                                     d - skip this hunk and all remaining hunks in this file\n\
                                     q - quit; do not select this hunk or any remaining hunks\n\
                                     ? - print help\n",
                                )?;
                            }
                            _ => {
                                write_text(
                                    writer,
                                    "Invalid response; enter y, n, s, a, d, q, or ?.\n",
                                )?;
                            }
                        }
                    }
                    if quit {
                        break;
                    }
                }

                selected_files.push(SelectedFile::TextHunks {
                    path: candidate.path.clone(),
                    base_bytes: base_bytes.clone(),
                    base_entry: base_entry.clone(),
                    target_kind: *target_kind,
                    accepted,
                    rejected,
                });
            }
            FileDiffKind::WholeFile {
                before,
                after,
                summary,
                preview,
                ..
            } => {
                if quit {
                    selected_files.push(SelectedFile::WholeFile {
                        path: candidate.path.clone(),
                        before: before.clone(),
                        after: after.clone(),
                        accepted: false,
                    });
                    continue;
                }
                write_text(writer, &format!("{path_display} ({summary})\n"))?;
                if let Some(preview_text) = preview {
                    write_text(writer, preview_text)?;
                }
                let accepted = loop {
                    write_text(writer, &format!("{verb} this file [y,n,q,?]? "))?;
                    line_buf.clear();
                    let n = reader
                        .read_line(&mut line_buf)
                        .map_err(|source| CliError::io(std::path::Path::new("<stdin>"), source))?;
                    if n == 0 {
                        quit = true;
                        break false;
                    }
                    match line_buf.trim().to_ascii_lowercase().as_str() {
                        "y" => break true,
                        "n" => break false,
                        "q" => {
                            quit = true;
                            break false;
                        }
                        "?" => {
                            write_text(
                                writer,
                                "y - select this file\n\
                                 n - skip this file\n\
                                 q - quit; do not select this file or any remaining files\n\
                                 ? - print help\n",
                            )?;
                        }
                        _ => {
                            write_text(writer, "Invalid response; enter y, n, q, or ?.\n")?;
                        }
                    }
                };
                selected_files.push(SelectedFile::WholeFile {
                    path: candidate.path.clone(),
                    before: before.clone(),
                    after: after.clone(),
                    accepted,
                });
            }
        }
    }

    Ok(HunkSelection {
        files: selected_files,
    })
}

/// Applies the accepted hunks and file selections onto `base_tree` using
/// [`apply_hunks_exact`] and returns the resulting tree ID.
pub fn materialize_selected_tree(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    base_tree: &ObjectId,
    selection: &HunkSelection,
) -> Result<ObjectId, CliError> {
    let mut changes: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    for file in &selection.files {
        match file {
            SelectedFile::TextHunks {
                path,
                base_bytes,
                base_entry,
                target_kind,
                accepted,
                rejected,
            } => {
                if accepted.is_empty() {
                    continue;
                }
                let new_bytes = apply_hunks_exact(base_bytes, accepted).map_err(|err| {
                    CliError::Integrate(format!(
                        "failed to apply selected hunk for {} ({}): {}",
                        escape(path),
                        err.header,
                        err.reason
                    ))
                })?;
                let blob_id = store_file(store, hash_alg, &new_bytes, &ChunkerParams::default())?;
                let kind = if rejected.is_empty() {
                    *target_kind
                } else {
                    base_entry.kind
                };
                changes.insert(
                    path.clone(),
                    Some(Entry {
                        kind,
                        target: blob_id,
                    }),
                );
            }
            SelectedFile::WholeFile {
                path,
                after,
                accepted,
                ..
            } => {
                if *accepted {
                    changes.insert(path.clone(), after.clone());
                }
            }
        }
    }
    if changes.is_empty() {
        return Ok(base_tree.clone());
    }
    let mut cache = TreeCache::new(store);
    cache.patch_tree(store, base_tree, &changes)
}

/// Builds the remaining tree (containing all unselected hunks and all
/// out-of-filter files) by patching `target_tree` with the rejected hunks
/// applied onto `base_bytes` (or reverting accepted whole-file changes to
/// `before`).
pub fn materialize_remaining_tree(
    store: &dyn ObjectStore,
    hash_alg: HashAlgorithm,
    target_tree: &ObjectId,
    selection: &HunkSelection,
) -> Result<ObjectId, CliError> {
    let mut changes: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    for file in &selection.files {
        match file {
            SelectedFile::TextHunks {
                path,
                base_bytes,
                base_entry,
                target_kind,
                accepted,
                rejected,
            } => {
                if accepted.is_empty() {
                    continue;
                }
                if rejected.is_empty() {
                    changes.insert(path.clone(), Some(base_entry.clone()));
                } else {
                    let rem_bytes = apply_hunks_exact(base_bytes, rejected).map_err(|err| {
                        CliError::Integrate(format!(
                            "failed to materialize remaining hunks for {} ({}): {}",
                            escape(path),
                            err.header,
                            err.reason
                        ))
                    })?;
                    let blob_id =
                        store_file(store, hash_alg, &rem_bytes, &ChunkerParams::default())?;
                    changes.insert(
                        path.clone(),
                        Some(Entry {
                            kind: *target_kind,
                            target: blob_id,
                        }),
                    );
                }
            }
            SelectedFile::WholeFile {
                path,
                before,
                accepted,
                ..
            } => {
                if *accepted {
                    changes.insert(path.clone(), before.clone());
                }
            }
        }
    }
    if changes.is_empty() {
        return Ok(target_tree.clone());
    }
    let mut cache = TreeCache::new(store);
    cache.patch_tree(store, target_tree, &changes)
}
