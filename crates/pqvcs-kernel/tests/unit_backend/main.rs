//! Consolidated backend-dependent unit tests for `pqvcs-kernel`.

mod test_dir;
mod test_helpers;
mod test_root;

mod artifact_backend_tests;
mod crypto_backend_backend_tests;
mod crypto_keys_backend_tests;
#[cfg(feature = "mldsa-context")]
mod crypto_mldsa_ctx;
mod crypto_secret_backend_tests;
mod crypto_sign_backend_tests;
mod identity_backend_tests;
mod log_action_log_backend_tests;
mod log_backend_tests;
mod log_checkpoint_backend_tests;
mod log_file_backend_tests;
mod log_memory_backend_tests;
mod log_oplog_backend_tests;
mod record_action_backend_tests;
mod record_backend_tests;
mod record_delegation_backend_tests;
mod record_identity_backend_tests;
mod record_localop_backend_tests;
mod record_stored_backend_tests;
mod root_backend_tests;
mod verify_backend_tests;
