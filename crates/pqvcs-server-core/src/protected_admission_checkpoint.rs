//! Protected admission and witness checkpoint evidence gate (M4 task 4.100).
//!
//! The checkpoint is a closed, sans-I/O comparator over portable simulation
//! evidence for the protected-admission lane. It does not authenticate a
//! transport, verify monitor signatures, install a write or trust a process
//! exit code. A runner must supply exact observations for every canonical
//! case: authenticated transport/routes, independent witness/intake clocks,
//! pause/floor recovery and enrollment-notice coverage, Git privacy closure,
//! complete observed-stop coverage, public status/error projection, warm
//! artifact evidence, and the final protected-admission composition. Missing,
//! duplicated, hollow, mismatched or internally inconsistent evidence fails
//! closed. Intermediate admission probes are never accepted as success: the
//! only positive composition evidence is final fenced-install success.

use std::fmt;

use crate::checkpoint_validation::{
    collect_cases, fmt_incomplete, incomplete_any, push_invalid_fact, CheckpointCase,
    IncompleteCheckpoint,
};

/// Schema/version identifier required on runner execution evidence.
pub const PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION: &str =
    "m4-protected-admission-checkpoint-execution/v1";

/// HTTP status required for every transport downgrade refusal.
pub const REQUIRED_TRANSPORT_DOWNGRADE_STATUS: u16 = 426;
/// HTTP status required when no authenticated principal is established.
pub const REQUIRED_AUTH_STATUS: u16 = 401;
/// HTTP status required for uniform concealed authorization refusal.
pub const REQUIRED_CONCEALED_STATUS: u16 = 403;
/// HTTP status required for a held non-final landing status.
pub const REQUIRED_HELD_STATUS: u16 = 202;
/// CLI exit required for unverified offline proof.
pub const REQUIRED_VERIFY_FAILURE_EXIT: u8 = 7;
/// CLI exit required for transient or freshness obstruction.
pub const REQUIRED_TRANSIENT_EXIT: u8 = 6;
/// Exact protected-admission refusal when one observed stop is missing.
pub const REQUIRED_MISSING_STOP_REFUSAL: &str = "ERR_PROTECTED_ADMISSION_OBSERVED_STOP_INCOMPLETE";
/// Exact hard-authorization refusal for a viewer without a land grant.
pub const REQUIRED_RESTRICTED_VIEWER_REFUSAL: &str = "ERR_AUTHZ_DEFAULT_DENY";
/// Exact hard-authorization refusal for inactive mandatory policy features.
pub const REQUIRED_INACTIVE_POLICY_REFUSAL: &str = "ERR_AUTHZ_UNSUPPORTED_POLICY_FEATURE";
/// Exact privacy refusal for body-bearing closure without explicit authorized mode.
pub const REQUIRED_BODY_CLOSURE_REFUSAL: &str = "ERR_GIT_CLOSURE_BODY_REFUSED";
/// Exact trace-oracle refusal for pre-final success disclosure.
pub const REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL: &str = "ERR_TRACE_ORACLE_PREMATURE_DISCLOSURE";
/// Exact warm-artifact refusal for a changed artifact digest.
pub const REQUIRED_ARTIFACT_DIGEST_REFUSAL: &str = "ERR_WARM_ARTIFACT_INVALID_EVIDENCE";
/// Exact warm-artifact refusal for a missing contiguous suffix.
pub const REQUIRED_MISSING_SUFFIX_REFUSAL: &str = "ERR_WARM_ARTIFACT_MISSING_SUFFIX";
/// Exact warm-artifact rollback refusal.
pub const REQUIRED_ROLLBACK_REFUSAL: &str = "ERR_WARM_ARTIFACT_ROLLBACK";

/// One canonical protected-admission checkpoint case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtectedAdmissionCase {
    /// Transport negotiation, request authentication and concealed route authorization.
    AuthenticatedTransportRoutes,
    /// Independent witness/intake reconciliation clocks and quorum intersections.
    WitnessIntakeReconciliation,
    /// Pause/floor reopening plus enrollment-notice recovery coverage.
    PauseFloorRecovery,
    /// Exact prepared-candidate and Git closure/privacy admission.
    PrivacyClosure,
    /// Complete verified observed-stop coverage for the live intake cut.
    StopCoverage,
    /// Public delivery, HTTP status and CLI error projection.
    PublicStatusErrorMapping,
    /// Warm artifact evidence extension and rollback/suffix refusal.
    WarmArtifactEvidence,
    /// Positive protected admission composition and pre-final success closure.
    ProtectedCompositionFinality,
}

impl ProtectedAdmissionCase {
    /// Stable machine-readable case identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::AuthenticatedTransportRoutes => "authenticated-transport-routes",
            Self::WitnessIntakeReconciliation => "witness-intake-reconciliation",
            Self::PauseFloorRecovery => "pause-floor-recovery",
            Self::PrivacyClosure => "privacy-closure",
            Self::StopCoverage => "stop-coverage",
            Self::PublicStatusErrorMapping => "public-status-error-mapping",
            Self::WarmArtifactEvidence => "warm-artifact-evidence",
            Self::ProtectedCompositionFinality => "protected-composition-finality",
        }
    }

    /// Every canonical case in deterministic order.
    pub const fn all() -> [Self; 8] {
        [
            Self::AuthenticatedTransportRoutes,
            Self::WitnessIntakeReconciliation,
            Self::PauseFloorRecovery,
            Self::PrivacyClosure,
            Self::StopCoverage,
            Self::PublicStatusErrorMapping,
            Self::WarmArtifactEvidence,
            Self::ProtectedCompositionFinality,
        ]
    }
}

/// Runner-supplied observations for one checkpoint case.
///
/// Booleans are execution facts rather than claims of intent. Counts, statuses
/// and refusal codes are compared closedly; positive evidence without its
/// intended-mutant control is not evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectedAdmissionObservation {
    /// Authenticated transport and protected-route facts.
    AuthenticatedTransportRoutes {
        /// A pinned TLS 1.3/profile/floor peer negotiated successfully.
        valid_negotiation: bool,
        /// HTTP status used for downgrade/0-RTT refusal.
        downgrade_status: u16,
        /// The downgrade was refused before routing, lookup or authentication state mutation.
        downgrade_before_routing: bool,
        /// A fresh signed request authenticated with canonical method/route/body/session pins.
        fresh_request_authenticated: bool,
        /// HTTP status for replaying the same challenge after restart.
        replay_after_restart_status: u16,
        /// Restart replay happened before any target lookup or storage mutation.
        replay_before_lookup: bool,
        /// An authorized concealed-route hit succeeded.
        authorized_hit: bool,
        /// Forbidden and absent concealed targets produced the same public outcome.
        forbidden_absent_indistinguishable: bool,
        /// HTTP status for concealed authorization refusal.
        concealed_status: u16,
        /// The forbidden refusal performed no existence/cache probe.
        forbidden_probe_free: bool,
    },
    /// Witness/intake reconciliation facts.
    WitnessIntakeReconciliation {
        /// A cold client refused a protected write.
        cold_write_refused: bool,
        /// A retained historical head verified independently of current write freshness.
        historical_verified: bool,
        /// Obligation, pair and check clocks remained independent.
        independent_clocks: bool,
        /// Measured witness/check quorum intersection size.
        quorum_intersection_size: u64,
        /// Fully reconciled evidence allowed the protected-write predicate.
        reconciled_write_allowed: bool,
        /// Unknown reconciliation refused before state mutation.
        unknown_write_mutation_free: bool,
        /// Exact gossip replay was inert.
        replay_inert: bool,
        /// Restarted reconciliation state replayed exactly.
        restart_state_exact: bool,
    },
    /// Pause/floor recovery and enrollment-notice facts.
    PauseFloorRecovery {
        /// Pair publication remained enabled while paused.
        paused_publication_allowed: bool,
        /// Verified finality derivation remained enabled while paused.
        paused_finality_allowed: bool,
        /// Ordinary admission was refused while paused.
        ordinary_paused_refused: bool,
        /// Removing ticket coverage failed the guard before mutation.
        coverage_guard_mutation_free: bool,
        /// Capacity was checked independently for the recovery lane.
        capacity_checked: bool,
        /// Floor/HWM/deny generations reconciled exactly before reopening.
        floor_reconciled: bool,
        /// The healthy positive path reached Open.
        positive_reopen_open: bool,
        /// Exact enrollment notice delivery was acknowledged once.
        notice_exactly_once: bool,
        /// Recovery wait required explicit owner release even after delivery.
        owner_release_required: bool,
        /// Cancellation/replacement and lost-factor cases remained fail-closed.
        notice_replacement_closed: bool,
    },
    /// Git closure/privacy admission facts.
    PrivacyClosure {
        /// Admission was bound to the exact prepared candidate/source.
        exact_candidate_bound: bool,
        /// Both rename endpoints were included in metadata admission.
        rename_endpoints_compared: bool,
        /// Replayed and admitted object closures matched exactly.
        closure_exact: bool,
        /// Refusal code for unauthorized body-bearing closure.
        body_refusal_code: String,
        /// Privacy refusal produced no promotion token or install mutation.
        refusal_no_promotion: bool,
        /// Regional body admission required redaction execution readiness.
        regional_requires_redaction: bool,
        /// Regional body admission required restore replay readiness.
        regional_requires_restore: bool,
    },
    /// Live intake observed-stop coverage facts.
    StopCoverage {
        /// Live exact-cut monitor quorum was write-enabling.
        quorum_write_enabling: bool,
        /// The live quorum bound the prepared old journal cut.
        exact_cut_bound: bool,
        /// Live intake tree size requiring coverage.
        expected_ticket_count: u64,
        /// Supplied verified observed-stop ticket count.
        supplied_ticket_count: u64,
        /// Every supplied ticket verified against its own inclusion proof.
        tickets_verified: bool,
        /// Refusal code after dropping one observed-stop ticket.
        drop_one_refusal_code: String,
        /// The missing-stop refusal happened before every install-lane call.
        drop_one_before_install: bool,
        /// Duplicate, unordered or surplus serial census evidence was refused.
        census_order_enforced: bool,
        /// A restarted intake monitor compared its old pin rather than trusting a ticket.
        restart_pin_compared: bool,
        /// A wrong-domain response was a scope mismatch.
        wrong_domain_scope_mismatch: bool,
    },
    /// Public delivery/status/error projection facts.
    PublicStatusErrorMapping {
        /// Status, dedup, proof and head reads projected the same DTO.
        uniform_read_dtos: bool,
        /// Native-A exact retry returned identical stored promise bytes.
        a_retry_exact: bool,
        /// Native-B pre-final stored bytes remained concealed after crash/re-evaluation.
        b_pre_final_concealed: bool,
        /// Native-B exposed the same exact promise only after covering finality.
        final_after_witness: bool,
        /// HTTP status for durable held output.
        held_status: u16,
        /// Held output carried a stable code and no receipt/promise.
        held_no_receipt: bool,
        /// The landing status media type matched exactly.
        media_type_exact: bool,
        /// No-principal authentication failure HTTP status.
        auth_status: u16,
        /// The 401 response carried the exact PQVCS challenge.
        auth_challenge_exact: bool,
        /// Concealed authorization failure HTTP status.
        concealed_status: u16,
        /// Offline verification failure exit code.
        verify_failure_exit: u8,
        /// Transient/freshness obstruction exit code.
        transient_exit: u8,
    },
    /// Warm artifact evidence facts.
    WarmArtifactEvidence {
        /// A pinned Flog/J state verified an independent extension to a new position.
        positive_extension_verified: bool,
        /// The verifier compared the independent suffix rather than trusting a claimed tip.
        independent_suffix_compared: bool,
        /// Refusal code for a swapped artifact digest.
        swapped_digest_refusal_code: String,
        /// Refusal code for a missing suffix.
        missing_suffix_refusal_code: String,
        /// Refusal code for rollback.
        rollback_refusal_code: String,
        /// Every intended mutant left durable evidence unchanged.
        refusals_mutation_free: bool,
    },
    /// Protected admission composition/finality facts.
    ProtectedCompositionFinality {
        /// The honest full-rights writer with complete tickets succeeded.
        honest_success: bool,
        /// Success evidence existed only after the complete fenced install.
        success_after_install: bool,
        /// Proof, privacy, authorization and monitor evidence were all checked pre-install.
        preinstall_guards_ordered: bool,
        /// Dropping one observed stop refused before install.
        missing_stop_before_install: bool,
        /// Exact refusal code for missing stop coverage.
        missing_stop_refusal_code: String,
        /// A restricted viewer refused before install.
        restricted_viewer_before_install: bool,
        /// Exact refusal code for the restricted viewer.
        restricted_viewer_refusal_code: String,
        /// An inactive mandatory policy feature refused before install.
        inactive_policy_before_install: bool,
        /// Exact refusal code for inactive mandatory policy evidence.
        inactive_policy_refusal_code: String,
        /// First post-HWM pre-final success disclosure was rejected.
        prefinal_disclosure_refused: bool,
        /// Exact pre-final disclosure refusal code.
        prefinal_disclosure_refusal_code: String,
        /// Exact retry revalidated without manufacturing a second success/receipt.
        retry_no_second_success: bool,
    },
}

impl ProtectedAdmissionObservation {
    /// Case represented by this observation shape.
    pub const fn case(&self) -> ProtectedAdmissionCase {
        match self {
            Self::AuthenticatedTransportRoutes { .. } => {
                ProtectedAdmissionCase::AuthenticatedTransportRoutes
            }
            Self::WitnessIntakeReconciliation { .. } => {
                ProtectedAdmissionCase::WitnessIntakeReconciliation
            }
            Self::PauseFloorRecovery { .. } => ProtectedAdmissionCase::PauseFloorRecovery,
            Self::PrivacyClosure { .. } => ProtectedAdmissionCase::PrivacyClosure,
            Self::StopCoverage { .. } => ProtectedAdmissionCase::StopCoverage,
            Self::PublicStatusErrorMapping { .. } => {
                ProtectedAdmissionCase::PublicStatusErrorMapping
            }
            Self::WarmArtifactEvidence { .. } => ProtectedAdmissionCase::WarmArtifactEvidence,
            Self::ProtectedCompositionFinality { .. } => {
                ProtectedAdmissionCase::ProtectedCompositionFinality
            }
        }
    }
}

/// One case/observation row supplied by the simulation runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedAdmissionCaseFact {
    /// Canonical case identity.
    pub case: ProtectedAdmissionCase,
    /// Observed execution facts.
    pub observation: ProtectedAdmissionObservation,
}

/// Runner execution evidence for the complete case set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedAdmissionCheckpointExecution<'a> {
    /// Execution schema version.
    pub schema_version: &'a str,
    /// Case observations.
    pub facts: &'a [ProtectedAdmissionCaseFact],
}

/// Classified checkpoint incompleteness.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedAdmissionCheckpointIncomplete {
    /// Execution schema is not supported.
    pub wrong_schema_version: bool,
    /// Canonical cases absent from the evidence.
    pub missing_cases: Vec<&'static str>,
    /// Cases supplied more than once.
    pub duplicate_cases: Vec<&'static str>,
    /// Cases whose observation variant does not match the declared case.
    pub mismatched_observations: Vec<&'static str>,
    /// Case-specific fact violations, rendered as `case:field`.
    pub invalid_facts: Vec<String>,
}

impl CheckpointCase for ProtectedAdmissionCase {
    fn id(self) -> &'static str {
        ProtectedAdmissionCase::id(self)
    }
}

impl IncompleteCheckpoint for ProtectedAdmissionCheckpointIncomplete {
    fn wrong_schema_version(&self) -> bool {
        self.wrong_schema_version
    }

    fn missing_cases(&self) -> &[&'static str] {
        &self.missing_cases
    }

    fn duplicate_cases(&self) -> &[&'static str] {
        &self.duplicate_cases
    }

    fn mismatched_observations(&self) -> &[&'static str] {
        &self.mismatched_observations
    }

    fn invalid_facts(&self) -> &[String] {
        &self.invalid_facts
    }

    fn missing_cases_mut(&mut self) -> &mut Vec<&'static str> {
        &mut self.missing_cases
    }

    fn duplicate_cases_mut(&mut self) -> &mut Vec<&'static str> {
        &mut self.duplicate_cases
    }
}

impl ProtectedAdmissionCheckpointIncomplete {
    fn any(&self) -> bool {
        incomplete_any(self)
    }
}

/// Protected-admission checkpoint qualification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectedAdmissionCheckpointError {
    /// Evidence is incomplete, inconsistent or non-canonical.
    Incomplete(Box<ProtectedAdmissionCheckpointIncomplete>),
}

impl ProtectedAdmissionCheckpointError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Incomplete(_) => "ERR_PROTECTED_ADMISSION_CHECKPOINT_INCOMPLETE",
        }
    }
}

impl fmt::Display for ProtectedAdmissionCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(incomplete) => fmt_incomplete(f, self.code(), incomplete.as_ref()),
        }
    }
}

impl std::error::Error for ProtectedAdmissionCheckpointError {}

/// Accepted checkpoint summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedAdmissionCheckpointReport {
    /// Number of canonical cases accepted.
    pub cases: usize,
    /// Number of verified observed stops in the accepted live census.
    pub observed_stops: u64,
    /// Measured witness/check quorum intersection.
    pub quorum_intersection_size: u64,
}

fn invalid(invalid_facts: &mut Vec<String>, case: ProtectedAdmissionCase, field: &'static str) {
    push_invalid_fact(invalid_facts, case, field);
}

fn require_true(
    invalid_facts: &mut Vec<String>,
    case: ProtectedAdmissionCase,
    facts: &[(&'static str, bool)],
) {
    for (field, present) in facts {
        if !present {
            invalid(invalid_facts, case, field);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_fact_fields(
    fact: &ProtectedAdmissionCaseFact,
    incomplete: &mut ProtectedAdmissionCheckpointIncomplete,
) {
    let invalid_facts = &mut incomplete.invalid_facts;
    match (&fact.case, &fact.observation) {
        (
            ProtectedAdmissionCase::AuthenticatedTransportRoutes,
            ProtectedAdmissionObservation::AuthenticatedTransportRoutes {
                valid_negotiation,
                downgrade_status,
                downgrade_before_routing,
                fresh_request_authenticated,
                replay_after_restart_status,
                replay_before_lookup,
                authorized_hit,
                forbidden_absent_indistinguishable,
                concealed_status,
                forbidden_probe_free,
            },
        ) => {
            let case = ProtectedAdmissionCase::AuthenticatedTransportRoutes;
            require_true(
                invalid_facts,
                case,
                &[
                    ("validNegotiation", *valid_negotiation),
                    ("downgradeBeforeRouting", *downgrade_before_routing),
                    ("freshRequestAuthenticated", *fresh_request_authenticated),
                    ("replayBeforeLookup", *replay_before_lookup),
                    ("authorizedHit", *authorized_hit),
                    (
                        "forbiddenAbsentIndistinguishable",
                        *forbidden_absent_indistinguishable,
                    ),
                    ("forbiddenProbeFree", *forbidden_probe_free),
                ],
            );
            if *downgrade_status != REQUIRED_TRANSPORT_DOWNGRADE_STATUS {
                invalid(invalid_facts, case, "downgradeStatus");
            }
            if *replay_after_restart_status != REQUIRED_AUTH_STATUS {
                invalid(invalid_facts, case, "replayAfterRestartStatus");
            }
            if *concealed_status != REQUIRED_CONCEALED_STATUS {
                invalid(invalid_facts, case, "concealedStatus");
            }
        }
        (
            ProtectedAdmissionCase::WitnessIntakeReconciliation,
            ProtectedAdmissionObservation::WitnessIntakeReconciliation {
                cold_write_refused,
                historical_verified,
                independent_clocks,
                quorum_intersection_size,
                reconciled_write_allowed,
                unknown_write_mutation_free,
                replay_inert,
                restart_state_exact,
            },
        ) => {
            let case = ProtectedAdmissionCase::WitnessIntakeReconciliation;
            require_true(
                invalid_facts,
                case,
                &[
                    ("coldWriteRefused", *cold_write_refused),
                    ("historicalVerified", *historical_verified),
                    ("independentClocks", *independent_clocks),
                    ("reconciledWriteAllowed", *reconciled_write_allowed),
                    ("unknownWriteMutationFree", *unknown_write_mutation_free),
                    ("replayInert", *replay_inert),
                    ("restartStateExact", *restart_state_exact),
                ],
            );
            if *quorum_intersection_size < 2 {
                invalid(invalid_facts, case, "quorumIntersectionSize");
            }
        }
        (
            ProtectedAdmissionCase::PauseFloorRecovery,
            ProtectedAdmissionObservation::PauseFloorRecovery {
                paused_publication_allowed,
                paused_finality_allowed,
                ordinary_paused_refused,
                coverage_guard_mutation_free,
                capacity_checked,
                floor_reconciled,
                positive_reopen_open,
                notice_exactly_once,
                owner_release_required,
                notice_replacement_closed,
            },
        ) => {
            require_true(
                invalid_facts,
                ProtectedAdmissionCase::PauseFloorRecovery,
                &[
                    ("pausedPublicationAllowed", *paused_publication_allowed),
                    ("pausedFinalityAllowed", *paused_finality_allowed),
                    ("ordinaryPausedRefused", *ordinary_paused_refused),
                    ("coverageGuardMutationFree", *coverage_guard_mutation_free),
                    ("capacityChecked", *capacity_checked),
                    ("floorReconciled", *floor_reconciled),
                    ("positiveReopenOpen", *positive_reopen_open),
                    ("noticeExactlyOnce", *notice_exactly_once),
                    ("ownerReleaseRequired", *owner_release_required),
                    ("noticeReplacementClosed", *notice_replacement_closed),
                ],
            );
        }
        (
            ProtectedAdmissionCase::PrivacyClosure,
            ProtectedAdmissionObservation::PrivacyClosure {
                exact_candidate_bound,
                rename_endpoints_compared,
                closure_exact,
                body_refusal_code,
                refusal_no_promotion,
                regional_requires_redaction,
                regional_requires_restore,
            },
        ) => {
            let case = ProtectedAdmissionCase::PrivacyClosure;
            require_true(
                invalid_facts,
                case,
                &[
                    ("exactCandidateBound", *exact_candidate_bound),
                    ("renameEndpointsCompared", *rename_endpoints_compared),
                    ("closureExact", *closure_exact),
                    ("refusalNoPromotion", *refusal_no_promotion),
                    ("regionalRequiresRedaction", *regional_requires_redaction),
                    ("regionalRequiresRestore", *regional_requires_restore),
                ],
            );
            if body_refusal_code != REQUIRED_BODY_CLOSURE_REFUSAL {
                invalid(invalid_facts, case, "bodyRefusalCode");
            }
        }
        (
            ProtectedAdmissionCase::StopCoverage,
            ProtectedAdmissionObservation::StopCoverage {
                quorum_write_enabling,
                exact_cut_bound,
                expected_ticket_count,
                supplied_ticket_count,
                tickets_verified,
                drop_one_refusal_code,
                drop_one_before_install,
                census_order_enforced,
                restart_pin_compared,
                wrong_domain_scope_mismatch,
            },
        ) => {
            let case = ProtectedAdmissionCase::StopCoverage;
            require_true(
                invalid_facts,
                case,
                &[
                    ("quorumWriteEnabling", *quorum_write_enabling),
                    ("exactCutBound", *exact_cut_bound),
                    ("ticketsVerified", *tickets_verified),
                    ("dropOneBeforeInstall", *drop_one_before_install),
                    ("censusOrderEnforced", *census_order_enforced),
                    ("restartPinCompared", *restart_pin_compared),
                    ("wrongDomainScopeMismatch", *wrong_domain_scope_mismatch),
                ],
            );
            if *expected_ticket_count == 0 {
                invalid(invalid_facts, case, "expectedTicketCount");
            }
            if *supplied_ticket_count != *expected_ticket_count {
                invalid(invalid_facts, case, "suppliedTicketCount");
            }
            if drop_one_refusal_code != REQUIRED_MISSING_STOP_REFUSAL {
                invalid(invalid_facts, case, "dropOneRefusalCode");
            }
        }
        (
            ProtectedAdmissionCase::PublicStatusErrorMapping,
            ProtectedAdmissionObservation::PublicStatusErrorMapping {
                uniform_read_dtos,
                a_retry_exact,
                b_pre_final_concealed,
                final_after_witness,
                held_status,
                held_no_receipt,
                media_type_exact,
                auth_status,
                auth_challenge_exact,
                concealed_status,
                verify_failure_exit,
                transient_exit,
            },
        ) => {
            let case = ProtectedAdmissionCase::PublicStatusErrorMapping;
            require_true(
                invalid_facts,
                case,
                &[
                    ("uniformReadDtos", *uniform_read_dtos),
                    ("aRetryExact", *a_retry_exact),
                    ("bPreFinalConcealed", *b_pre_final_concealed),
                    ("finalAfterWitness", *final_after_witness),
                    ("heldNoReceipt", *held_no_receipt),
                    ("mediaTypeExact", *media_type_exact),
                    ("authChallengeExact", *auth_challenge_exact),
                ],
            );
            if *held_status != REQUIRED_HELD_STATUS {
                invalid(invalid_facts, case, "heldStatus");
            }
            if *auth_status != REQUIRED_AUTH_STATUS {
                invalid(invalid_facts, case, "authStatus");
            }
            if *concealed_status != REQUIRED_CONCEALED_STATUS {
                invalid(invalid_facts, case, "concealedStatus");
            }
            if *verify_failure_exit != REQUIRED_VERIFY_FAILURE_EXIT {
                invalid(invalid_facts, case, "verifyFailureExit");
            }
            if *transient_exit != REQUIRED_TRANSIENT_EXIT {
                invalid(invalid_facts, case, "transientExit");
            }
        }
        (
            ProtectedAdmissionCase::WarmArtifactEvidence,
            ProtectedAdmissionObservation::WarmArtifactEvidence {
                positive_extension_verified,
                independent_suffix_compared,
                swapped_digest_refusal_code,
                missing_suffix_refusal_code,
                rollback_refusal_code,
                refusals_mutation_free,
            },
        ) => {
            let case = ProtectedAdmissionCase::WarmArtifactEvidence;
            require_true(
                invalid_facts,
                case,
                &[
                    ("positiveExtensionVerified", *positive_extension_verified),
                    ("independentSuffixCompared", *independent_suffix_compared),
                    ("refusalsMutationFree", *refusals_mutation_free),
                ],
            );
            if swapped_digest_refusal_code != REQUIRED_ARTIFACT_DIGEST_REFUSAL {
                invalid(invalid_facts, case, "swappedDigestRefusalCode");
            }
            if missing_suffix_refusal_code != REQUIRED_MISSING_SUFFIX_REFUSAL {
                invalid(invalid_facts, case, "missingSuffixRefusalCode");
            }
            if rollback_refusal_code != REQUIRED_ROLLBACK_REFUSAL {
                invalid(invalid_facts, case, "rollbackRefusalCode");
            }
        }
        (
            ProtectedAdmissionCase::ProtectedCompositionFinality,
            ProtectedAdmissionObservation::ProtectedCompositionFinality {
                honest_success,
                success_after_install,
                preinstall_guards_ordered,
                missing_stop_before_install,
                missing_stop_refusal_code,
                restricted_viewer_before_install,
                restricted_viewer_refusal_code,
                inactive_policy_before_install,
                inactive_policy_refusal_code,
                prefinal_disclosure_refused,
                prefinal_disclosure_refusal_code,
                retry_no_second_success,
            },
        ) => {
            let case = ProtectedAdmissionCase::ProtectedCompositionFinality;
            require_true(
                invalid_facts,
                case,
                &[
                    ("honestSuccess", *honest_success),
                    ("successAfterInstall", *success_after_install),
                    ("preinstallGuardsOrdered", *preinstall_guards_ordered),
                    ("missingStopBeforeInstall", *missing_stop_before_install),
                    (
                        "restrictedViewerBeforeInstall",
                        *restricted_viewer_before_install,
                    ),
                    (
                        "inactivePolicyBeforeInstall",
                        *inactive_policy_before_install,
                    ),
                    ("prefinalDisclosureRefused", *prefinal_disclosure_refused),
                    ("retryNoSecondSuccess", *retry_no_second_success),
                ],
            );
            if missing_stop_refusal_code != REQUIRED_MISSING_STOP_REFUSAL {
                invalid(invalid_facts, case, "missingStopRefusalCode");
            }
            if restricted_viewer_refusal_code != REQUIRED_RESTRICTED_VIEWER_REFUSAL {
                invalid(invalid_facts, case, "restrictedViewerRefusalCode");
            }
            if inactive_policy_refusal_code != REQUIRED_INACTIVE_POLICY_REFUSAL {
                invalid(invalid_facts, case, "inactivePolicyRefusalCode");
            }
            if prefinal_disclosure_refusal_code != REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL {
                invalid(invalid_facts, case, "prefinalDisclosureRefusalCode");
            }
        }
        (_, observation) => {
            incomplete
                .mismatched_observations
                .push(observation.case().id());
        }
    }
}

/// Compare one complete simulation execution against the canonical case set.
pub fn qualify_protected_admission_checkpoint(
    evidence: &ProtectedAdmissionCheckpointExecution<'_>,
) -> Result<ProtectedAdmissionCheckpointReport, ProtectedAdmissionCheckpointError> {
    let mut incomplete = ProtectedAdmissionCheckpointIncomplete {
        wrong_schema_version: evidence.schema_version
            != PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
        ..ProtectedAdmissionCheckpointIncomplete::default()
    };
    let seen_cases = collect_cases(
        evidence.facts,
        ProtectedAdmissionCase::all(),
        &mut incomplete,
        |fact| fact.case,
        validate_fact_fields,
    );
    if incomplete.any() {
        return Err(ProtectedAdmissionCheckpointError::Incomplete(Box::new(
            incomplete,
        )));
    }

    let mut report = ProtectedAdmissionCheckpointReport {
        cases: seen_cases,
        observed_stops: 0,
        quorum_intersection_size: 0,
    };
    for fact in evidence.facts {
        match &fact.observation {
            ProtectedAdmissionObservation::StopCoverage {
                supplied_ticket_count,
                ..
            } => report.observed_stops = *supplied_ticket_count,
            ProtectedAdmissionObservation::WitnessIntakeReconciliation {
                quorum_intersection_size,
                ..
            } => report.quorum_intersection_size = *quorum_intersection_size,
            _ => {}
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(
        case: ProtectedAdmissionCase,
        observation: ProtectedAdmissionObservation,
    ) -> ProtectedAdmissionCaseFact {
        ProtectedAdmissionCaseFact { case, observation }
    }

    fn valid_facts() -> Vec<ProtectedAdmissionCaseFact> {
        vec![
            fact(
                ProtectedAdmissionCase::AuthenticatedTransportRoutes,
                ProtectedAdmissionObservation::AuthenticatedTransportRoutes {
                    valid_negotiation: true,
                    downgrade_status: REQUIRED_TRANSPORT_DOWNGRADE_STATUS,
                    downgrade_before_routing: true,
                    fresh_request_authenticated: true,
                    replay_after_restart_status: REQUIRED_AUTH_STATUS,
                    replay_before_lookup: true,
                    authorized_hit: true,
                    forbidden_absent_indistinguishable: true,
                    concealed_status: REQUIRED_CONCEALED_STATUS,
                    forbidden_probe_free: true,
                },
            ),
            fact(
                ProtectedAdmissionCase::WitnessIntakeReconciliation,
                ProtectedAdmissionObservation::WitnessIntakeReconciliation {
                    cold_write_refused: true,
                    historical_verified: true,
                    independent_clocks: true,
                    quorum_intersection_size: 2,
                    reconciled_write_allowed: true,
                    unknown_write_mutation_free: true,
                    replay_inert: true,
                    restart_state_exact: true,
                },
            ),
            fact(
                ProtectedAdmissionCase::PauseFloorRecovery,
                ProtectedAdmissionObservation::PauseFloorRecovery {
                    paused_publication_allowed: true,
                    paused_finality_allowed: true,
                    ordinary_paused_refused: true,
                    coverage_guard_mutation_free: true,
                    capacity_checked: true,
                    floor_reconciled: true,
                    positive_reopen_open: true,
                    notice_exactly_once: true,
                    owner_release_required: true,
                    notice_replacement_closed: true,
                },
            ),
            fact(
                ProtectedAdmissionCase::PrivacyClosure,
                ProtectedAdmissionObservation::PrivacyClosure {
                    exact_candidate_bound: true,
                    rename_endpoints_compared: true,
                    closure_exact: true,
                    body_refusal_code: REQUIRED_BODY_CLOSURE_REFUSAL.to_owned(),
                    refusal_no_promotion: true,
                    regional_requires_redaction: true,
                    regional_requires_restore: true,
                },
            ),
            fact(
                ProtectedAdmissionCase::StopCoverage,
                ProtectedAdmissionObservation::StopCoverage {
                    quorum_write_enabling: true,
                    exact_cut_bound: true,
                    expected_ticket_count: 1,
                    supplied_ticket_count: 1,
                    tickets_verified: true,
                    drop_one_refusal_code: REQUIRED_MISSING_STOP_REFUSAL.to_owned(),
                    drop_one_before_install: true,
                    census_order_enforced: true,
                    restart_pin_compared: true,
                    wrong_domain_scope_mismatch: true,
                },
            ),
            fact(
                ProtectedAdmissionCase::PublicStatusErrorMapping,
                ProtectedAdmissionObservation::PublicStatusErrorMapping {
                    uniform_read_dtos: true,
                    a_retry_exact: true,
                    b_pre_final_concealed: true,
                    final_after_witness: true,
                    held_status: REQUIRED_HELD_STATUS,
                    held_no_receipt: true,
                    media_type_exact: true,
                    auth_status: REQUIRED_AUTH_STATUS,
                    auth_challenge_exact: true,
                    concealed_status: REQUIRED_CONCEALED_STATUS,
                    verify_failure_exit: REQUIRED_VERIFY_FAILURE_EXIT,
                    transient_exit: REQUIRED_TRANSIENT_EXIT,
                },
            ),
            fact(
                ProtectedAdmissionCase::WarmArtifactEvidence,
                ProtectedAdmissionObservation::WarmArtifactEvidence {
                    positive_extension_verified: true,
                    independent_suffix_compared: true,
                    swapped_digest_refusal_code: REQUIRED_ARTIFACT_DIGEST_REFUSAL.to_owned(),
                    missing_suffix_refusal_code: REQUIRED_MISSING_SUFFIX_REFUSAL.to_owned(),
                    rollback_refusal_code: REQUIRED_ROLLBACK_REFUSAL.to_owned(),
                    refusals_mutation_free: true,
                },
            ),
            fact(
                ProtectedAdmissionCase::ProtectedCompositionFinality,
                ProtectedAdmissionObservation::ProtectedCompositionFinality {
                    honest_success: true,
                    success_after_install: true,
                    preinstall_guards_ordered: true,
                    missing_stop_before_install: true,
                    missing_stop_refusal_code: REQUIRED_MISSING_STOP_REFUSAL.to_owned(),
                    restricted_viewer_before_install: true,
                    restricted_viewer_refusal_code: REQUIRED_RESTRICTED_VIEWER_REFUSAL.to_owned(),
                    inactive_policy_before_install: true,
                    inactive_policy_refusal_code: REQUIRED_INACTIVE_POLICY_REFUSAL.to_owned(),
                    prefinal_disclosure_refused: true,
                    prefinal_disclosure_refusal_code: REQUIRED_PRE_FINAL_DISCLOSURE_REFUSAL
                        .to_owned(),
                    retry_no_second_success: true,
                },
            ),
        ]
    }

    fn evidence(facts: &[ProtectedAdmissionCaseFact]) -> ProtectedAdmissionCheckpointExecution<'_> {
        ProtectedAdmissionCheckpointExecution {
            schema_version: PROTECTED_ADMISSION_CHECKPOINT_EXECUTION_SCHEMA_VERSION,
            facts,
        }
    }

    fn incomplete_details(
        result: Result<ProtectedAdmissionCheckpointReport, ProtectedAdmissionCheckpointError>,
    ) -> ProtectedAdmissionCheckpointIncomplete {
        match result {
            Err(ProtectedAdmissionCheckpointError::Incomplete(incomplete)) => *incomplete,
            Ok(report) => panic!("unexpected checkpoint success: {report:?}"),
        }
    }

    #[test]
    fn positive_complete_checkpoint_evidence_passes() {
        let facts = valid_facts();
        let report =
            qualify_protected_admission_checkpoint(&evidence(&facts)).expect("valid evidence");
        assert_eq!(report.cases, 8);
        assert_eq!(report.observed_stops, 1);
        assert_eq!(report.quorum_intersection_size, 2);
    }

    #[test]
    fn wrong_schema_missing_duplicate_and_mismatched_cases_fail_closed() {
        let facts = valid_facts();
        let wrong = ProtectedAdmissionCheckpointExecution {
            schema_version: "wrong",
            facts: &facts,
        };
        assert!(
            incomplete_details(qualify_protected_admission_checkpoint(&wrong)).wrong_schema_version
        );

        let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(
            &facts[1..],
        )));
        assert_eq!(
            incomplete.missing_cases,
            vec!["authenticated-transport-routes"]
        );

        let mut duplicated = facts.clone();
        duplicated.push(facts[0].clone());
        let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(
            &duplicated,
        )));
        assert_eq!(
            incomplete.duplicate_cases,
            vec!["authenticated-transport-routes"]
        );

        let mut mismatched = facts.clone();
        mismatched[0].observation = mismatched[1].observation.clone();
        let incomplete = incomplete_details(qualify_protected_admission_checkpoint(&evidence(
            &mismatched,
        )));
        assert_eq!(
            incomplete.mismatched_observations,
            vec!["witness-intake-reconciliation"]
        );
    }

    #[test]
    fn intended_mutants_fail_exactly() {
        let mut facts = valid_facts();
        let ProtectedAdmissionObservation::StopCoverage {
            supplied_ticket_count,
            ..
        } = &mut facts[4].observation
        else {
            panic!("fixture shape");
        };
        *supplied_ticket_count = 0;
        let incomplete =
            incomplete_details(qualify_protected_admission_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"stop-coverage:suppliedTicketCount".to_owned()));

        let mut facts = valid_facts();
        let ProtectedAdmissionObservation::ProtectedCompositionFinality {
            prefinal_disclosure_refused,
            ..
        } = &mut facts[7].observation
        else {
            panic!("fixture shape");
        };
        *prefinal_disclosure_refused = false;
        let incomplete =
            incomplete_details(qualify_protected_admission_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"protected-composition-finality:prefinalDisclosureRefused".to_owned()));

        let mut facts = valid_facts();
        let ProtectedAdmissionObservation::WarmArtifactEvidence {
            rollback_refusal_code,
            ..
        } = &mut facts[6].observation
        else {
            panic!("fixture shape");
        };
        *rollback_refusal_code = "ERR_OTHER".to_owned();
        let incomplete =
            incomplete_details(qualify_protected_admission_checkpoint(&evidence(&facts)));
        assert!(incomplete
            .invalid_facts
            .contains(&"warm-artifact-evidence:rollbackRefusalCode".to_owned()));
    }
}
