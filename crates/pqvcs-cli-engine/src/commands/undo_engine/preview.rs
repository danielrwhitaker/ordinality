//! Preview, diffstat/patch inspection, and interactive confirmation for
//! `ord undo --run` (and selective `ord undo --run <prefix> <paths...>`).

use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::store::ObjectStore;

use super::{Action, Plan};
use crate::commands::diff_core::{
    diff_path_entries, render_patches_styled, render_stat_entries_styled,
    render_stat_summary_styled, DiffChangeKind, FileDiff, PatchRenderMode,
};
use crate::commands::file_diff::{diff_text_lines, DEFAULT_CONTEXT_LINES};
use crate::display::escape;
use crate::error::CliError;
use crate::term::Style;

/// Lazy per-plan diff builder so default previews and `--yes` runs avoid
/// reading extra file blobs unless `--stat`, `--patch`, or interactive `s`/`d`
/// inspection is requested.
pub struct PlanDiffCache<'a> {
    store: &'a dyn ObjectStore,
    plans: &'a [Plan],
    stat_diffs: Option<Vec<FileDiff>>,
    patch_diffs: Option<Vec<FileDiff>>,
}

impl std::fmt::Debug for PlanDiffCache<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanDiffCache")
            .field("plans_len", &self.plans.len())
            .field("has_stat_diffs", &self.stat_diffs.is_some())
            .field("has_patch_diffs", &self.patch_diffs.is_some())
            .finish()
    }
}

impl<'a> PlanDiffCache<'a> {
    /// Creates a lazy diff cache over `plans` backed by `store`.
    pub fn new(store: &'a dyn ObjectStore, plans: &'a [Plan]) -> Self {
        Self {
            store,
            plans,
            stat_diffs: None,
            patch_diffs: None,
        }
    }

    fn stat_diffs(&mut self) -> Result<&[FileDiff], CliError> {
        if let Some(ref diffs) = self.patch_diffs {
            return Ok(diffs);
        }
        if self.stat_diffs.is_none() {
            self.stat_diffs = Some(build_plan_diffs(self.store, self.plans, false)?);
        }
        Ok(self.stat_diffs.as_deref().unwrap_or(&[]))
    }

    fn patch_diffs(&mut self) -> Result<&[FileDiff], CliError> {
        if self.patch_diffs.is_none() {
            self.patch_diffs = Some(build_plan_diffs(self.store, self.plans, true)?);
        }
        Ok(self.patch_diffs.as_deref().unwrap_or(&[]))
    }
}

/// Builds `FileDiff` entries representing the transition from `plan.current` to
/// the planned post-undo state without mutating the object store.
pub fn build_plan_diffs(
    store: &dyn ObjectStore,
    plans: &[Plan],
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let mut diffs = Vec::with_capacity(plans.len());
    for plan in plans {
        match plan.action {
            Action::Refuse => continue,
            Action::Merge => {
                diffs.push(diff_merge_plan(store, plan, include_patch)?);
            }
            Action::Revert | Action::Remove | Action::Restore | Action::Conflict => {
                diffs.push(diff_path_entries(
                    store,
                    &plan.path,
                    plan.current.as_ref(),
                    plan.before.as_ref(),
                    DEFAULT_CONTEXT_LINES,
                    include_patch,
                )?);
            }
        }
    }
    Ok(diffs)
}

fn diff_merge_plan(
    store: &dyn ObjectStore,
    plan: &Plan,
    include_patch: bool,
) -> Result<FileDiff, CliError> {
    let current_bytes = match &plan.current {
        Some(entry) => read_file(store, &entry.target)?,
        None => Vec::new(),
    };
    let merged_bytes = plan.merged.as_deref().unwrap_or(&[]);
    let text_diff = diff_text_lines(&current_bytes, merged_bytes, DEFAULT_CONTEXT_LINES);
    let kind = plan.current.as_ref().map(|entry| entry.kind);
    let patch = if include_patch {
        let escaped = escape(&plan.path);
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
        if current_bytes.as_slice() != merged_bytes {
            let _ = writeln!(text, "--- a/{escaped}");
            let _ = writeln!(text, "+++ b/{escaped}");
            text.push_str(&text_diff.hunks);
        }
        Some(text)
    } else {
        None
    };
    Ok(FileDiff {
        path: plan.path.clone(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: kind,
        after_kind: kind,
        binary: false,
        insertions: Some(text_diff.insertions),
        deletions: Some(text_diff.deletions),
        patch,
    })
}

fn render_stat_block(diff_cache: &mut PlanDiffCache<'_>, style: Style) -> Result<String, CliError> {
    let diffs = diff_cache.stat_diffs()?;
    let mut out = String::new();
    render_stat_entries_styled(&mut out, diffs, "", style);
    render_stat_summary_styled(&mut out, diffs, style);
    Ok(out)
}

fn render_patch_block(
    diff_cache: &mut PlanDiffCache<'_>,
    style: Style,
    patch_mode: PatchRenderMode,
) -> Result<String, CliError> {
    let diffs = diff_cache.patch_diffs()?;
    let mut out = String::new();
    render_patches_styled(&mut out, diffs, style, patch_mode);
    Ok(out)
}

/// Renders optional `--stat` and/or `--patch` preview diff blocks.
pub fn render_preview_diffs(
    diff_cache: &mut PlanDiffCache<'_>,
    show_stat: bool,
    show_patch: bool,
    style: Style,
    patch_mode: PatchRenderMode,
) -> Result<String, CliError> {
    let mut out = String::new();
    if show_patch {
        // Compute patches once; stat reuses the same `Vec<FileDiff>`.
        let _ = diff_cache.patch_diffs()?;
    }
    if show_stat {
        out.push_str(&render_stat_block(diff_cache, style)?);
    }
    if show_patch {
        out.push_str(&render_patch_block(diff_cache, style, patch_mode)?);
    }
    Ok(out)
}

/// The preview: one line per path and totals, with every path escaped
/// (Requirement 18.3).
pub fn render_preview(plans: &[Plan], style: Style) -> String {
    let mut out = String::new();
    for plan in plans {
        let escaped = escape(&plan.path);
        if plan.action == Action::Refuse {
            out.push_str(&plan.action.styled_name(style));
            out.push(' ');
            out.push_str(&escaped);
            out.push_str(
                ": current entry is already a conflict; resolve it, then run 'ord save'\n",
            );
            continue;
        }
        out.push_str(&plan.action.styled_name(style));
        out.push(' ');
        out.push_str(&escaped);
        out.push('\n');
    }
    if plans.iter().any(|plan| plan.action == Action::Refuse) {
        out.push_str("undo refused; no changes will be applied\n");
        return out;
    }
    let count = |action| plans.iter().filter(|plan| plan.action == action).count();
    let total = plans.len();
    let merge_count = count(Action::Merge);
    let path_word = if total == 1 { "path" } else { "paths" };
    if merge_count == 0 {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    } else {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {merge_count} merge, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    }
    out
}

/// The confirmation rule (Requirement 14.2). On a terminal the answer must be
/// `y` or `yes`; `d`/`diff` and `s`/`stat` inspect diffs and re-prompt;
/// anything else (including EOF) is a safe decline. Off a terminal only
/// `--yes` authorizes the change.
pub fn confirm(
    ctx: &crate::commands::RunContext,
    yes: bool,
    diff_cache: &mut PlanDiffCache<'_>,
    style: Style,
) -> Result<bool, CliError> {
    let terminal = io::stdin().is_terminal() && ctx.stdout_is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    confirm_in(&mut input, &mut output, terminal, yes, diff_cache, style)
}

/// Prompts for interactive confirmation using the provided reader and writer.
pub fn confirm_in(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    terminal: bool,
    yes: bool,
    diff_cache: &mut PlanDiffCache<'_>,
    style: Style,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    if !terminal {
        return Err(CliError::NeedsYes);
    }
    let mut answer = String::new();
    loop {
        output
            .write_all(b"Undo these changes? [y/N/d/s] ")
            .and_then(|()| output.flush())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })?;
        answer.clear();
        let bytes_read = input
            .read_line(&mut answer)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard input>"),
                source,
            })?;
        if bytes_read == 0 {
            output
                .write_all(b"not undoing; no changes applied\n")
                .and_then(|()| output.flush())
                .map_err(|source| CliError::Io {
                    path: PathBuf::from("<standard output>"),
                    source,
                })?;
            return Ok(false);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "s" | "stat" => {
                let text = render_stat_block(diff_cache, style)?;
                output
                    .write_all(text.as_bytes())
                    .and_then(|()| output.flush())
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("<standard output>"),
                        source,
                    })?;
            }
            "d" | "diff" => {
                let text =
                    render_patch_block(diff_cache, style, PatchRenderMode::TerminalSanitized)?;
                output
                    .write_all(text.as_bytes())
                    .and_then(|()| output.flush())
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("<standard output>"),
                        source,
                    })?;
            }
            _ => {
                output
                    .write_all(b"not undoing; no changes applied\n")
                    .and_then(|()| output.flush())
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("<standard output>"),
                        source,
                    })?;
                return Ok(false);
            }
        }
    }
}
