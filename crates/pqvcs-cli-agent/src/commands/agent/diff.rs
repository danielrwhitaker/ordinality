use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use super::{
    changed_by_run_with_cache, corrupt, json, paths_for_repo, resolve_run, run_end,
    view_root_tree_cached, AgentDiffArgs, CliError, IndexedOp, LockMode, ObjectStore, RunContext,
    TreeCache, DEFAULT_CONTEXT_LINES,
};
use crate::commands::diff::{collect_matching_paths, diff_path_entries, resolve_changed_filter};
pub(super) use crate::commands::diff::{
    render_patches_styled, render_stat_entries_styled, render_stat_summary_styled,
    write_diff_files, write_diff_summary, FileDiff, PatchRenderMode,
};
use crate::commands::log;
use crate::term::Style;

/// Shows unified diffs or file stats for one agent run under a shared read lock.
pub(super) fn agent_diff(args: &AgentDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = ctx.open_repo(LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let run_id = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| args.run.clone());
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let mut tree_cache = TreeCache::new(repo.store());
    let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
    let selected = filter_changed_paths(
        &changed,
        &include,
        &[],
        repo.config().case_insensitive,
        &args.run,
    )?;

    let include_patch = !args.stat;
    let diffs = compute_run_diffs(
        repo.store(),
        start,
        end,
        &selected,
        &mut tree_cache,
        include_patch,
    )?;

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent diff", |w| {
            w.object(|obj| {
                obj.field_str("run_id", &run_id);
                obj.field_array("files", |arr| write_diff_files(arr, &diffs, include_patch));
                obj.field_object("summary", |summary| write_diff_summary(summary, &diffs));
            });
        });
    }

    let out = render_agent_diff(
        &diffs,
        args.stat,
        ctx.presentation().style(),
        PatchRenderMode::from_context(ctx),
    );
    log::print_paged(&out, ctx)
}

fn render_agent_diff(
    diffs: &[FileDiff],
    stat: bool,
    style: Style,
    patch_mode: PatchRenderMode,
) -> String {
    let mut out = String::new();
    if stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "{}", style.dim("no changes"));
        } else {
            render_stat_entries_styled(&mut out, diffs, "", style);
            render_stat_summary_styled(&mut out, diffs, style);
        }
    } else {
        render_patches_styled(&mut out, diffs, style, patch_mode);
    }
    out
}

pub(super) fn compute_run_diffs(
    store: &dyn ObjectStore,
    start: &IndexedOp,
    end: &IndexedOp,
    paths: &BTreeSet<Vec<u8>>,
    tree_cache: &mut TreeCache<'_>,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let mut view_trees = HashMap::new();
    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_tree = view_root_tree_cached(store, before_view, &mut view_trees)?;
    let after_tree = view_root_tree_cached(store, &end.output_view, &mut view_trees)?;

    let mut out = Vec::new();
    for path in paths {
        let before = tree_cache.flat_entry_at(&before_tree, path)?;
        let after = tree_cache.flat_entry_at(&after_tree, path)?;
        if before == after {
            continue;
        }
        out.push(diff_path_entries(
            store,
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            include_patch,
        )?);
    }
    Ok(out)
}

/// Filters `changed` (the paths touched by an agent run) by optional `include`
/// and `exclude` repository-relative path prefixes, matching both files and
/// directories and respecting `case_insensitive` repositories consistently
/// with `ord restore`.
pub(crate) fn filter_changed_paths(
    changed: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
    run_label: &str,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() && exclude.is_empty() {
        return Ok(changed.clone());
    }

    let mut selected = if include.is_empty() {
        changed.clone()
    } else {
        let mut matched = BTreeSet::new();
        for filter in include {
            let resolved = resolve_changed_filter(changed, filter, case_insensitive)?;
            let Some(prefix) = resolved else {
                return Err(CliError::PathNotChangedByRun {
                    path: filter.clone(),
                    run: run_label.to_owned(),
                });
            };
            collect_matching_paths(changed, &prefix, &mut matched);
        }
        matched
    };

    for filter in exclude {
        if let Some(prefix) = resolve_changed_filter(changed, filter, case_insensitive)? {
            let mut to_remove = BTreeSet::new();
            collect_matching_paths(&selected, &prefix, &mut to_remove);
            for path in to_remove {
                selected.remove(&path);
            }
        }
    }

    Ok(selected)
}

pub(super) fn is_binary_or_non_utf8(bytes: &[u8]) -> bool {
    crate::commands::file_search::is_binary_content(bytes) || std::str::from_utf8(bytes).is_err()
}

pub(super) fn split_lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    trimmed
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::diff::DiffChangeKind;

    fn sample_diffs() -> Vec<FileDiff> {
        vec![FileDiff {
            path: b"src/lib.rs".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before_kind: Some(pqvcs_kernel::history::EntryKind::File),
            after_kind: Some(pqvcs_kernel::history::EntryKind::File),
            binary: false,
            insertions: Some(2),
            deletions: Some(1),
            patch: Some(
                "diff --ord a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n-old\n+new\n+more\n"
                    .to_owned(),
            ),
        }]
    }

    #[test]
    fn render_agent_diff_styles_stat_and_patch_and_preserves_plain() {
        let diffs = sample_diffs();

        let stat_plain = render_agent_diff(&diffs, true, Style::plain(), PatchRenderMode::Raw);
        assert_eq!(
            stat_plain,
            "M src/lib.rs  +2 -1 ++-\n1 file changed, 2 insertions(+), 1 deletion(-)\n"
        );
        assert!(!stat_plain.contains('\x1b'));

        let stat_colored = render_agent_diff(
            &diffs,
            true,
            Style::colored(),
            PatchRenderMode::TerminalSanitized,
        );
        assert!(stat_colored.contains("\x1b[33mM\x1b[0m"));
        assert!(stat_colored.contains("\x1b[32m+2\x1b[0m"));
        assert!(stat_colored.contains("\x1b[31m-1\x1b[0m"));

        let empty_plain = render_agent_diff(&[], true, Style::plain(), PatchRenderMode::Raw);
        assert_eq!(empty_plain, "no changes\n");
        let empty_colored = render_agent_diff(
            &[],
            true,
            Style::colored(),
            PatchRenderMode::TerminalSanitized,
        );
        assert_eq!(empty_colored, "\x1b[2mno changes\x1b[0m\n");

        let patch_plain = render_agent_diff(&diffs, false, Style::plain(), PatchRenderMode::Raw);
        assert!(!patch_plain.contains('\x1b'));
        assert!(patch_plain.contains("@@ -1 +1,2 @@"));

        let style = Style::colored();
        let patch_colored =
            render_agent_diff(&diffs, false, style, PatchRenderMode::TerminalSanitized);
        assert!(patch_colored.contains("\x1b[1mdiff --ord a/src/lib.rs b/src/lib.rs\x1b[0m"));
        assert!(patch_colored.contains("\x1b[1;36m@@ -1 +1,2 @@\x1b[0m"));
        assert!(patch_colored.contains(&format!(
            "{}{}",
            style.deleted("-"),
            style.deleted_emphasis("old")
        )));
        assert!(patch_colored.contains(&format!(
            "{}{}",
            style.added("+"),
            style.added_emphasis("new")
        )));
        assert!(patch_colored.contains(&style.added("+more")));
    }
}
