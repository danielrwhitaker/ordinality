//! Consolidated backend-dependent unit tests for `pqvcs-kernel`.

mod test_dir;
mod test_helpers;
mod test_root;

mod identity_backend_tests;
mod log_action_log_backend_tests;
mod log_backend_tests;
mod log_checkpoint_backend_tests;
mod log_file_backend_tests;
mod log_memory_backend_tests;
mod log_oplog_backend_tests;
mod root_backend_tests;
mod verify_backend_tests;
