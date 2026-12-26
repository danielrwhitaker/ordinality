//! Core CLI command and configuration integration tests for `pqvcs-cli`.

mod cli_case_insensitive_read;
mod cli_config_discovery;
mod cli_context_and_config;
mod cli_daily_vcs;
mod cli_diff;
mod cli_doctor_gc;
mod cli_doctor_local_metadata;
mod cli_doctor_lock;
mod cli_dsl_diagnostics;
mod cli_ergonomics;
mod cli_file;
mod cli_file_annotate;
mod cli_gc;
mod cli_gc_consolidation;
mod cli_hooks;
mod cli_hosted;
mod cli_init;
mod cli_json;
mod cli_key;
mod cli_lock_timeout;
mod cli_log_export;
mod cli_log_who;
mod cli_preferences;
mod cli_preferences_perf;
mod cli_presentation;
mod cli_recovery_bugreport;
mod cli_save;
#[cfg(unix)]
mod cli_save_editor;
mod cli_status;
mod cli_status_read_first;
mod cli_tag;
mod cli_usage;
mod cli_workspace;
mod common_tests;
mod golden_wc_state;
