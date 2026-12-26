//! Consolidated integration tests for `pqvcs-kernel`.

mod reference;
mod support;

use support::{der, golden, spec_git, spec_records};

mod cases;
mod fixtures;
mod strategies;
mod test_dir;
mod test_root;
mod vector_file;

mod backend_golden_history;
mod backend_golden_keys;
mod backend_golden_log;
mod backend_golden_onramp;
mod backend_golden_oplog_checkpoint;
mod backend_golden_records;
mod backend_golden_root;
mod backend_golden_view_v3;
mod backend_malleability;
mod backend_prop_checkpoint;
mod backend_prop_encoding;
mod backend_prop_history_malformed;
mod backend_prop_history_reference;
mod backend_prop_history_roundtrip;
mod backend_prop_identity;
mod backend_prop_log;
mod backend_prop_no_panic;
mod backend_prop_onramp_formats;
mod backend_prop_onramp_secret_key;
mod backend_prop_onramp_statement_id;
mod backend_prop_onramp_verify;
mod backend_prop_oplog;
mod backend_prop_signing;
mod backend_prop_verify;
mod backend_rfc10073_kat;
mod backend_warrant_enforcement;
mod format_doc_git;
mod format_doc_m2;
mod golden_chunking;
mod golden_git;
mod golden_objects;
mod prop_chunking;
mod prop_git_malformed;
mod prop_git_reference;
mod prop_git_roundtrip;
mod prop_history_targets;
mod prop_merkle;
mod prop_onramp_digest;
mod prop_store;
mod spec_coverage;
mod unit;
