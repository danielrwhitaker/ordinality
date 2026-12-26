//! History and Git bridge integration and property tests for `pqvcs-kernel`.

mod reference;
#[allow(dead_code)]
mod support;

#[allow(unused_imports)]
use support::{golden, spec_git, spec_records};

mod cases;
mod strategies;
mod test_dir;
mod vector_file;

mod backend_golden_history;
mod backend_golden_view_v3;
mod backend_prop_history_malformed;
mod backend_prop_history_reference;
mod backend_prop_history_roundtrip;
mod format_doc_git;
mod format_doc_m2;
mod golden_git;
mod prop_git_malformed;
mod prop_git_reference;
mod prop_git_roundtrip;
mod prop_history_targets;

#[path = "unit/mod_history_git.rs"]
mod unit;
