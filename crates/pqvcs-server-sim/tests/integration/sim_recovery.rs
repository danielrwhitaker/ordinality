//! Recovery, fault-runner, history-matrix, and handoff simulation tests for `pqvcs-server-sim`.

mod at04_at06_artifact_ingest;
mod at07_default_root_signer_recovery;
mod at07_root_operation_recovery;
mod at08_at21_trace_oracle;
mod at08_request_index;
mod at08_verifier_status;
mod at09_group_hwm;
mod at15_floor_custody;
mod at18_proof_serving;
mod at19_client_freshness;
mod at19_independent_stop_observation;
mod at19_monitor_f3;
mod at19_unpublished_work_determinism;
mod at20_unpublished_work_accounting;
mod atc03_physical_disposal;
mod atc04_enrollment_pins;
mod atc07_atc09_at16_atc18_conditional_companion;
mod atc08_concealment_acl;
mod atc12_at09_real_os_fault_runner;
mod atc12_at09_windows_history_matrix;
mod atc18_http_export;
mod closure_checkpoint;
mod independent_acceptance;
mod m4_experiment2_concurrent_ide;
mod m5_handoff;
