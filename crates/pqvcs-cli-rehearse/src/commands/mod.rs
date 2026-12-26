//! Rehearsal command handlers (`ord rehearse`).

pub mod pr;
pub mod rehearse;

pub(crate) use pqvcs_cli_engine::commands::{integrate, open_index_read_only, RunContext};
