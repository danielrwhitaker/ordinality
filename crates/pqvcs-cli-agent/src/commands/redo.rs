//! `ord redo [--force] [-n|--dry-run]` — reverse the latest active undo.

use clap::Args;

use crate::commands::dry_run::{
    compute_wc_diff, render_dry_run_preview, run_dry_run, write_wc_diff_fields,
};
use crate::commands::save::write_stdout;
use crate::commands::undo::{
    apply_undo_operation, redo_target_label, working_copy_tree, UndoTargetKind, REDO_JSON_SCHEMA,
};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::json;

/// Arguments of `ord redo`.
#[derive(Debug, Args)]
pub struct RedoArgs {
    /// Allow redo during an active Git operation (overrides the Git-operation guard).
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what redo would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
}

/// Reverses the latest active `ord undo` operation, restoring its prior view
/// and working-copy files.
pub fn redo(args: &RedoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return redo_dry_run(args, ctx);
    }
    apply_undo_operation(UndoTargetKind::Redo, args.force, ctx.is_json(), ctx)
}

/// Read-only preview of `ord redo --dry-run`. Opens under the shared lock and
/// never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working
/// copy.
fn redo_dry_run(args: &RedoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord redo", |state| {
        // Real `ord redo` snapshots unsaved working-copy edits before looking
        // up `redo_target()`, which supersedes any earlier undo.
        if state.simulated_view.is_some() {
            return Err(CliError::NothingToRedo);
        }
        let target = state
            .idx
            .redo_target()
            .cloned()
            .ok_or(CliError::NothingToRedo)?;
        let before = target.input_view.clone().ok_or(CliError::NothingToRedo)?;
        let to_view = load_view(state.overlay, &before)?;
        let from_view = state.effective_view()?;
        let from = working_copy_tree(state.repo, state.overlay, &from_view)?;
        let to = working_copy_tree(state.repo, state.overlay, &to_view)?;
        if ctx.is_json() {
            let wc_diff = compute_wc_diff(state.overlay, &from, &to)?;
            let out = json::success_stream("redo", 384, |w| {
                w.object(|obj| {
                    obj.field_str("schema", REDO_JSON_SCHEMA);
                    obj.field_bool("dry_run", true);
                    obj.field_str("target_op_id", &target.op_id.render());
                    obj.field_str(
                        "target_op_type",
                        &pqvcs_cli_engine::commands::log_helpers::type_name(target.op_type),
                    );
                    write_wc_diff_fields(obj, &wc_diff);
                });
            });
            return write_stdout(ctx, &out);
        }
        let (target_id, target_type) = redo_target_label(state.idx, &target);
        let header = format!("would redo {target_id} ({target_type})");
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &from,
            &to,
            ctx.presentation().style(),
        )?;
        ctx.print_human(&out)
    })
}
