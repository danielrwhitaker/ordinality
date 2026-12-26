//! Editor template rendering and draft recovery hint formatting for `ord save`.

use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Tree};
use pqvcs_kernel::store::ObjectStore;

use super::CHANGE_PREFIX_CHARS;
use crate::commands::diff_core::{diff_path_entries, render_patches_styled, PatchRenderMode};
use crate::commands::editor;
use crate::commands::file_diff::DEFAULT_CONTEXT_LINES;
use crate::display::escape;
use crate::error::CliError;
use crate::term::Style;
use crate::wc::tree::{EmptyDirs, TreeCache};

#[derive(Debug)]
#[doc(hidden)]
pub struct TreeDiffSummary {
    pub added: Vec<Vec<u8>>,
    pub modified: Vec<Vec<u8>>,
    pub deleted: Vec<Vec<u8>>,
}

#[doc(hidden)]
pub fn diff_trees(
    store: &dyn ObjectStore,
    parent_tree_id: Option<&ObjectId>,
    current_tree_id: &ObjectId,
    empty_tree_id: &ObjectId,
) -> Result<TreeDiffSummary, CliError> {
    let mut cache = TreeCache::new(store);
    let old_root = match parent_tree_id {
        Some(id) => id,
        None => {
            cache.insert(empty_tree_id.clone(), Rc::new(Tree::empty()));
            empty_tree_id
        }
    };
    let diff = cache.diff_trees_with(old_root, current_tree_id, EmptyDirs::Omit)?;
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    for (path, entry) in diff {
        match (entry.old, entry.new) {
            (None, Some(_)) => added.push(path),
            (Some(_), Some(_)) => modified.push(path),
            (Some(_), None) => deleted.push(path),
            (None, None) => {}
        }
    }
    Ok(TreeDiffSummary {
        added,
        modified,
        deleted,
    })
}

/// Resolved target branch display state for the interactive save template.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum TargetBranchDisplay<'a> {
    /// Save will advance the named branch.
    Branch(&'a [u8]),
    /// Colocated Git `HEAD` is detached (or no branch attached during an active Git op).
    Detached,
    /// No branch will advance (e.g., working copy parent is not at a branch tip).
    None,
}

/// Parent change summary shown in the interactive save template.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ParentDisplay {
    pub short_id: String,
    pub summary: Option<String>,
}

impl ParentDisplay {
    #[doc(hidden)]
    pub fn from_change(change: &Change) -> Self {
        let short_id: String = change
            .id
            .render()
            .chars()
            .take(CHANGE_PREFIX_CHARS)
            .collect();
        let first_line = change
            .description
            .split(|&b| b == b'\n')
            .next()
            .unwrap_or(&[]);
        let first_line = first_line.strip_suffix(b"\r").unwrap_or(first_line);
        let summary = if first_line.iter().all(|b| b.is_ascii_whitespace()) {
            None
        } else {
            Some(escape(first_line).trim().to_owned())
        };
        Self { short_id, summary }
    }
}

/// Inputs for rendering the interactive `ord save` editor template.
#[derive(Debug)]
#[doc(hidden)]
pub struct SaveTemplateContext<'a> {
    pub diff: &'a TreeDiffSummary,
    pub existing_description: &'a [u8],
    pub target_branch: TargetBranchDisplay<'a>,
    pub parent: Option<ParentDisplay>,
    pub verbose_diff: Option<&'a str>,
}

/// Renders the initial buffer passed to the interactive editor for `ord save`.
#[doc(hidden)]
pub fn save_editor_template(ctx: &SaveTemplateContext<'_>) -> String {
    let mut out = String::new();
    let existing = String::from_utf8_lossy(ctx.existing_description);
    if !existing.trim().is_empty() {
        out.push_str(existing.trim_end_matches(['\r', '\n']));
        out.push_str("\n\n");
    } else {
        out.push('\n');
    }

    out.push_str(
        "# Please enter the description for your change. Lines starting\n\
         # with '#' will be ignored, and an empty message aborts the save.\n#\n",
    );

    match ctx.target_branch {
        TargetBranchDisplay::Branch(name) => {
            out.push_str(&format!("# Target branch: {}\n", escape(name)));
        }
        TargetBranchDisplay::Detached => {
            out.push_str("# Target branch: (detached)\n");
        }
        TargetBranchDisplay::None => {
            out.push_str("# Target branch: (none)\n");
        }
    }

    match &ctx.parent {
        Some(parent) => match &parent.summary {
            Some(summary) => {
                out.push_str(&format!("# Parent: {} {summary}\n", parent.short_id));
            }
            None => {
                out.push_str(&format!("# Parent: {} (no description)\n", parent.short_id));
            }
        },
        None => {
            out.push_str("# Parent: (root)\n");
        }
    }

    out.push_str("#\n# Changes to be saved:\n");
    if ctx.diff.added.is_empty() && ctx.diff.modified.is_empty() && ctx.diff.deleted.is_empty() {
        out.push_str("#   (no file changes)\n");
    } else {
        for path in &ctx.diff.added {
            out.push_str(&format!("#   A {}\n", escape(path)));
        }
        for path in &ctx.diff.modified {
            out.push_str(&format!("#   M {}\n", escape(path)));
        }
        for path in &ctx.diff.deleted {
            out.push_str(&format!("#   D {}\n", escape(path)));
        }
    }

    if let Some(patches) = ctx.verbose_diff
        && !patches.is_empty()
    {
        out.push_str(editor::SCISSOR_LINE);
        out.push('\n');
        out.push_str(
            "# Do not modify or remove the line above.\n\
             # Everything below it will be ignored.\n",
        );
        out.push_str(patches);
    }

    out
}

/// Computes unified patches for all changed files between `parent_tree_id` and
/// `current_tree_id` for `ord save -v` / `--verbose`.
#[doc(hidden)]
pub fn build_verbose_diff(
    store: &dyn ObjectStore,
    parent_tree_id: Option<&ObjectId>,
    current_tree_id: &ObjectId,
    empty_tree_id: &ObjectId,
) -> Result<String, CliError> {
    let mut cache = TreeCache::new(store);
    let old_root = match parent_tree_id {
        Some(id) => id,
        None => {
            cache.insert(empty_tree_id.clone(), Rc::new(Tree::empty()));
            empty_tree_id
        }
    };
    let diff = cache.diff_trees_with(old_root, current_tree_id, EmptyDirs::Omit)?;
    let mut patches = Vec::with_capacity(diff.len());
    for (path, entry) in diff {
        patches.push(diff_path_entries(
            store,
            &path,
            entry.old.as_ref(),
            entry.new.as_ref(),
            DEFAULT_CONTEXT_LINES,
            true,
        )?);
    }
    let mut out = String::new();
    render_patches_styled(
        &mut out,
        &patches,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    Ok(out)
}

/// Formats the recovery hint printed to `stderr` when an interactive save fails
/// after persisting `.ord/LAST_EDITMSG`.
#[doc(hidden)]
pub fn draft_recovery_hint(path: &Path) -> String {
    format!(
        "ord: saved message draft to {}; recover with `ord save -m \"$(cat '{}')\"`",
        path.display(),
        path.display()
    )
}

/// Keeps `.ord/LAST_EDITMSG` and prints a recovery hint on `stderr` if an
/// interactive save fails before `record_batch` records the `SAVE` operation.
#[derive(Debug)]
#[doc(hidden)]
pub struct DraftRecoveryGuard {
    path: PathBuf,
    keep_on_drop: bool,
}

impl DraftRecoveryGuard {
    #[doc(hidden)]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            keep_on_drop: true,
        }
    }

    #[doc(hidden)]
    pub fn disarm_and_remove(mut self) {
        self.keep_on_drop = false;
        let _ = editor::remove_draft_message(&self.path);
    }
}

impl Drop for DraftRecoveryGuard {
    fn drop(&mut self) {
        if self.keep_on_drop {
            pqvcs_cli_core::stderr::write_line(&draft_recovery_hint(&self.path));
        }
    }
}
