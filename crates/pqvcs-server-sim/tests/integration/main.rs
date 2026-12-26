//! Consolidated integration tests for `pqvcs-server-sim` (including
//! kernel-independent shards and cross-crate `pqvcs-kernel` / `pqvcs-server-core`
//! verification tests).

mod at02_independent_stop_observation;
mod at04_request_auth;
mod at06_atc13_release_monotonicity;
mod at06_signing;
mod at07_witness_quorum;
mod at08_atc08_idempotent_status;
mod at08_atc08_landing_status_routing;
mod at08_prepare_conditional_cas;
mod at09_at10_at11_sealed_group_recovery;
mod at09_at15_atc19_fenced_sealed_install;
mod at09_simfs;
mod at13_atc10_object_transfer;
mod at15_stop_priority;
mod at18_monitor_f3;
mod at20_budget_races;
mod at20_persistence_checkpoint;
mod at20_quota_physical_accounting;
mod atc01_log_bootstrap;
mod atc02_merkle_projections;
mod atc03_tombstones;
mod atc10_git_closure_privacy;
mod atc12_at09_real_process_recorder;
mod atc13_git_closure_privacy;
mod atc18_offline_bundle_io;
mod core_storage;
mod df02_storage_performance;
mod m6_contracts;

// Modules formerly under `tests/sim_atc/`.
mod at02_at18_at19_publication_recovery;
mod at02_publication_pairs;
mod at03_closure_backup_restore;
mod at04_log_config;
mod at06_at18_warm_artifact;
mod at06_atc13_release_closure;
mod at06_atc18_artifact_export;
mod at07_conditional_strict_adapter;
mod at07_strict_readiness;
mod at08_atc08_delivery_predicate;
mod at08_preseal_issuance;
mod at12_durable_cas;
mod at18_at19_witness_intake_reconciliation;
mod at18_network_faults;
mod at19_determinism_seams;
mod at20_atc18_history_horizon;
mod atc02_atc12_operations_automation;
mod atc02_closure_backup;
mod atc08_json_cli_parity;
mod atc12_at09_history_checker;
mod atc12_at09_real_crash_matrix;
mod atc18_export_parity;
mod atc18_prepare_conditional_cas;
mod atc21_at13_operations_guide;
mod atc21_atc11_profile_promotion;
mod atc21_evidence_operations_checkpoint;
mod m6_scope;
mod m7_witness_rotation;
mod measurement_checkpoint;

// Modules formerly under `tests/sim_kernel/`.
mod at14_enrollment_notices;
mod at15_at21_pause_recovery;
mod at15_personal_recovery;
mod at21_protected_admission_checkpoint;
mod atc04_at08_client_land_sync;
mod change_proof_verified;
mod local_agent_environment;
mod m4_wire_spec_conformance;
mod m6_archive;
mod m6_archive_precheck;
mod m6_cache;
mod m6_cache_tests;
mod m6_export;
mod m6_journey;
mod m6_pilot;
mod m6_policy;
mod m6_review;
pub mod m6_signed_proof;
mod m6_signed_proof_cache;
mod m6_witness;
mod m7_foreign_archive_scope;
mod regional_status_proof;
pub mod test_keys;

// Modules formerly under `tests/sim_recovery/`.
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

use pqvcs_server_sim_test_support as common_base;

#[allow(unused_imports)]
mod common {
    pub use super::common_base::{
        acl, b, charge, checkpoint, client_freshness, closure_backup, composite_key, config,
        delivery, digest, domain, genesis_pin, git_closure_privacy, helpers, hss_key, list, log_id,
        monitor_f3, operations, prepare, publication, real_os_temp, receipt, release_closure,
        repo_log_id, root_of, scope, stop_observation, storage, tombstones, unpublished_work,
        validated_config, workers, AcceptMarkers, FoldHasher, RealOsTestDir, RingNativeHasher,
        SharedStorage,
    };
    pub use super::m6_signed_proof;
    pub use super::test_keys;

    pub mod encoding {
        use pqvcs_kernel::crypto::KeyPair;

        pub use super::super::common_base::encoding::{
            base64_encode, deterministic_native_digest, hash64, hex, native_digest, sha256_hex,
            sha384_array, AwsLcNativeDigest,
        };

        pub fn typed_keypair(key: &KeyPair) -> Vec<u8> {
            let mut out = Vec::new();
            for bytes in [key.alg().id(), key.public().encode().as_slice()] {
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            out
        }
    }

    pub mod hosted {
        use pqvcs_wire::hosted_enrollment::HostedScope;

        pub use super::super::common_base::hosted::{
            admin_grants, ord_in, python_executable, repository, run_git, scope,
        };

        fn flip_id(mut id: [u8; 16]) -> [u8; 16] {
            id[0] ^= 0x80;
            id
        }

        pub fn beta_scope(proof_bytes: &[u8]) -> HostedScope {
            let mut scope = super::m6_signed_proof::scope_from_proof([3; 16], proof_bytes);
            scope.repository.repository_id = flip_id(scope.repository.repository_id);
            scope.authority_journal_id = flip_id(scope.authority_journal_id);
            scope.target_log_id = flip_id(scope.target_log_id);
            scope.target = b"refs/heads/beta".to_vec();
            scope
        }
    }
}
