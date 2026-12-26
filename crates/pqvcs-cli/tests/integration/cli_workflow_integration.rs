//! Workflow, conflict resolution, rehearsal, and undo integration tests for `pqvcs-cli`.

mod cli_agent_inspect;
mod cli_agent_metadata;
mod cli_apply;
mod cli_bisect;
mod cli_branch_switch;
mod cli_evolog_op;
mod cli_evolog_op_presentation;
mod cli_hunk_select;
mod cli_inline_patches;
mod cli_integrate;
mod cli_pr;
mod cli_rehearse;
mod cli_rehearse_pairs;
mod cli_rehearse_plan;
mod cli_reshape;
mod cli_resolve;
mod cli_resolve_parity;
#[cfg(unix)]
mod cli_resolve_symlink;
mod cli_restore;
mod cli_shelve;
mod cli_show_range_diff;
mod m9_schema;
mod undo_revision;
mod undo_run;
mod undo_run_preview;
