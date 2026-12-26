//! Property-based integration tests for `pqvcs-kernel`.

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
mod prop_chunking;
mod prop_git_malformed;
mod prop_git_reference;
mod prop_git_roundtrip;
mod prop_history_targets;
mod prop_merkle;
mod prop_onramp_digest;
mod prop_store;
