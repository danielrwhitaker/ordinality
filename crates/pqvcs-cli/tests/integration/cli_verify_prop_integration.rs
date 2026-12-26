//! Verification, proof, M8/M9, property-based, and working-copy integration tests for `pqvcs-cli`.

mod cli_proof_warrant;
mod cli_provenance;
mod cli_undo;
mod cli_verify;
mod cli_verify_batch;
mod cli_verify_scope;
mod m8_evidence;
mod m8_protected;
mod proof_verify;
mod proof_verify_contract;
mod proof_verify_crypto;
mod prop_display;
mod prop_ignore;
mod prop_no_escape;
mod prop_portable;
mod prop_roundtrip;
mod prop_undo;
mod prop_undo_revision;
mod prop_undo_run;
mod prop_unmaterialized;
mod prop_verify;
mod unit_ops;
mod unit_proof;
mod unit_repo;
mod unit_wc_checkout;
mod unit_wc_portable;
mod unit_wc_scan;
#[cfg(windows)]
mod wc_windows;
