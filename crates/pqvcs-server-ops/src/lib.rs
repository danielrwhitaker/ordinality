//! `pqvcs-server-ops`: Sans-I/O server foundation-only operations: CAS, envelopes, merge, quota, holds, hosted incident and operations.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations, unreachable_pub)]

pub mod bound_time;
pub mod cas;
pub mod check_stmt;
#[doc(hidden)]
pub mod checkpoint_validation;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod ci_coordinator;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod ci_retries;
pub mod conditional_companion;
pub mod dag_bases;
pub mod envelope_v2;
pub mod evidence_manifest;
pub mod fork_evidence;
pub mod group_boundary;
pub mod history_horizon;
pub mod hold_approval;
pub mod hold_subject;
pub mod hosted_incident;
pub mod hosted_operations;
pub mod hosted_terms;
pub mod intent;
pub mod land_receipt;
pub mod legal_hold;
pub mod legal_hold_order;
pub mod locator;
pub mod log_bootstrap;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod m8_cutover;
pub mod merge;
pub mod merge_conflict;
pub mod monitor_state;
pub mod operations_automation;
#[doc(hidden)]
pub mod path;
pub mod persistence_checkpoint;
pub mod policy_receipt;
pub mod profile_promotion;
pub mod protected_admission_checkpoint;
pub mod quota;
pub mod redacted;
pub mod redaction;
pub mod release_manifest;
pub mod reserved;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod reserved_checkpoint;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod reserved_hash;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod reserved_work;
pub mod review_verdict;
pub mod rule_manifest;
pub mod scan_evidence;
pub mod scan_input;
pub mod scheduler;
pub mod strict_witness;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod transport_negotiation;
#[cfg_attr(not(test), allow(dead_code))]
#[doc(hidden)]
pub mod trusted_workflow;
pub mod unpublished_work;
