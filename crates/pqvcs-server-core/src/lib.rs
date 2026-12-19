//! `pqvcs-server-core`: sans-I/O typed core interfaces for the M4 server.
//!
//! The crate contains no filesystem, network, database, serialization-framework,
//! async-runtime or wall-clock dependency. It models fixed-width identities,
//! validated log configuration, bounded storage effects, deterministic logical
//! scheduling, idempotent signing boundaries, a replayable core reducer and the
//! orthogonal verifier status dimensions.
//!
//! Associative state is deliberately `BTreeMap`/`BTreeSet` based so iteration
//! order is deterministic and does not depend on hash seeds.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod action_v2;
pub mod agentrun;
pub mod agentrun_boundary;
pub mod approval_basis;
pub mod approval_v2;
pub mod artifact_export;
pub mod artifact_ingest;
pub mod artifact_warm;
pub mod authority_event;
pub mod bootstrap_validator;
pub mod bound_time;
pub mod bounded_proof_harness;
pub use pqvcs_wire::capsule;
pub mod carry_forward;
pub mod cas;
pub mod certificate_lifecycle;
pub mod change_proof;
pub mod check_stmt;
pub mod checkpoint_v2;
pub mod ci_coordinator;
pub mod ci_retries;
pub mod cli_parity;
pub mod client_freshness;
pub mod client_land_sync;
pub mod closed_run_admission;
pub mod closure_backup;
pub mod closure_checkpoint;
pub mod cold_trust;
pub mod concealment_acl;
pub mod conditional_companion;
pub mod conditional_strict_adapter;
pub mod config;
pub mod conflict_resolution;
pub use pqvcs_server_qualification::conformance_index;
pub use pqvcs_server_qualification::contract_vector_checkpoint;
pub mod dag_bases;
pub use pqvcs_server_qualification::decoder_corpus;
pub mod default_root_signer;
pub mod delegation_revocation;
pub mod delegation_v2;
pub mod delivery_predicate;
pub mod detector_engine;
pub mod detector_promotion;
pub mod detector_provider_adapter;
pub mod differential_harness;
pub mod durable_acceptance;
pub mod e5_attachment;
pub use pqvcs_server_qualification::e5_test_inventory;
pub mod earliest_error;
mod encoding;
pub mod endorsement;
pub mod enrollment_notices;
pub mod enrollment_pins;
pub mod envelope_v2;
pub mod epoch_zero_policy;
pub use pqvcs_server_error::error;
pub use pqvcs_server_qualification::evidence_gate;
pub mod evidence_manifest;
pub mod evidence_operations_checkpoint;
pub mod export_parity;
pub mod external_pin;
pub use pqvcs_server_qualification::feature_qualification;
mod field_wire;
pub use pqvcs_server_qualification::final_unresolved_register;
pub mod floor_custody;
pub mod fork_evidence;
pub mod genesis_container;
pub mod git_closure_privacy;
mod governance_test_fixtures;
pub mod group_boundary;
pub mod group_install;
pub mod hard_authorization;
pub mod history_checker;
pub mod history_horizon;
pub mod hold_approval;
pub mod hold_lifecycle;
pub mod hold_subject;
pub mod hosted_archive;
pub use pqvcs_wire::hosted_enrollment;
pub mod hosted_exit;
pub mod hosted_incident;
pub mod hosted_operations;
pub use pqvcs_wire::hosted_policy;
pub mod hosted_review;
pub mod hosted_scope;
pub mod hosted_terms;
pub mod hosted_witness;
pub mod http_export;
pub mod http_request;
pub mod id;
pub mod idempotent_status;
pub mod identity_replay;
pub mod identity_v2;
pub use pqvcs_server_qualification::independent_acceptance;
pub mod intake_fence;
pub mod intent;
pub mod intent_binding;
pub mod issuance_seal;
pub mod land_receipt;
pub mod landing_status_routing;
pub mod legacy_fence;
pub mod legal_hold;
pub mod legal_hold_order;
pub mod lineage_stop;
pub mod local_agent_environment;
pub mod locator;
pub mod log_bootstrap;
pub mod logkeycert_v2;
pub use pqvcs_server_qualification::m4_experiment2;
pub use pqvcs_server_qualification::m5_handoff;
pub mod machine;
pub mod manifest_subject_replay;
pub mod marker_verifier;
pub mod measurement_checkpoint;
pub mod merge;
pub mod merge_conflict;
pub mod merge_record;
pub mod merge_resolution;
pub mod merkle_projection;
pub mod metadata_admission;
pub mod monitor_f3;
pub mod monitor_state;
pub mod native_role_paths;
pub mod note_time;
pub mod object_role_closure;
pub mod object_transfer;
pub mod observed_run_recorder;
pub mod offline_bundle;
pub mod operations_automation;
pub mod operations_guide;
mod path;
pub mod pause_recovery;
pub mod persistence_checkpoint;
pub mod personal_recovery;
pub mod physical_disposal;
pub use pqvcs_wire::policy;
pub mod policy_receipt;
pub mod prepare;
pub mod preseal;
pub mod profile_promotion;
pub mod projected_carrier;
pub mod proof_checkpoints;
pub mod proof_composition;
pub mod proof_preimage;
pub mod proof_serving;
pub mod protected_admission;
pub mod protected_admission_checkpoint;
pub mod protected_proof;
pub use pqvcs_server_qualification::public_release_gate;
pub mod publication_pair;
pub mod publication_roles;
pub mod quarantine_triggers;
pub mod quota;
pub mod real_crash_matrix;
pub mod real_os_fault_runner;
pub mod real_process_recorder;
pub mod rec_codec;
pub mod recovery_authorization;
pub mod recovery_claim;
pub mod redacted;
pub mod redaction;
pub mod regional_status_proof;
pub mod release_closure;
pub mod release_manifest;
pub mod release_monotonicity;
pub mod repo_binding;
pub mod request_auth;
pub mod request_index;
pub mod reserved;
pub mod reserved_checkpoint;
pub mod reserved_hash;
pub mod reserved_work;
pub mod review_admission;
pub mod review_verdict;
pub mod root_activation_replay;
pub mod root_operation_recovery;
pub mod root_transition;
pub mod rootdigest_v2;
pub use pqvcs_wire::roster_transition;
pub mod rule_manifest;
pub mod run_delegation_guard;
pub mod run_terminal;
pub mod scan_evidence;
pub mod scan_input;
pub mod scheduler;
pub mod sealed_install;
pub mod sealed_recovery;
pub mod seams;
pub mod sign;
pub mod signed_rule_loader;
pub use pqvcs_wire::signer_roster;
pub mod status_mapping;
pub mod stop_observation;
pub mod stop_priority;
pub mod storage;
pub use pqvcs_server_qualification::storage_performance;
pub mod strict_cert_fixtures;
pub mod strict_heads;
pub mod strict_hss_l1;
pub mod strict_readiness;
pub mod strict_witness;
pub mod suffix_preimages;
pub mod tier2_replay;
pub mod time;
pub mod tombstones;
pub mod trace_oracle;
pub mod transport_negotiation;
pub mod trusted_workflow;
pub mod unpublished_work;
pub use pqvcs_server_qualification::verifier_admission_checkpoint;
pub mod verify;
pub mod windows_history_matrix;
pub mod wire;
pub mod witness_intake_reconciliation;
pub mod witness_quorum;
pub mod witness_quorum_v2;

pub use approval_basis::{
    evaluate_approval_basis, AccountApprovalBasis, ApprovalAssurance, ApprovalBasisError,
    ApprovalBasisErrorKind, ApprovalBasisInput, ApprovalBasisReport, AssuranceEvidence,
    AssuranceLevel, AssuranceSatisfaction, DecisionBasis, EvidenceBinding,
};
pub use carry_forward::{
    replay_carry_forward, CarryForwardError, CarryForwardInput, ReplayedCandidate,
};
pub use cas::{
    CasError, CasLimits, CasNonce, CasReference, CasStore, ObjectHasher, CAS_NONCE_LEN,
    DEFAULT_CAS_MAX_OBJECT_BYTES, DEFAULT_CAS_READ_CHUNK_BYTES,
};
pub use certificate_lifecycle::{
    typed_key_ids, CertPartition, CertificateAdmission, CertificateLifecycle,
    CompositeCertificateVerifier, ExternalVerificationRefusal, LifecycleError, LifecycleEvidence,
    LifecycleSignatureVerifier, LifecycleTransitionResult, QConflict, RootPin, RootQLedger,
    SignatureVerificationRefusal, SignerDirectory, SignerRecord, StrictMlDsaVerifier,
    UsageExpectation, VerifiedUsage,
};
pub use closed_run_admission::{
    ClosedRunAdmission, ClosedRunAdmissionError, ClosedRunAdmissionErrorKind,
    ClosedRunAdmissionInput, ClosedRunAgentFacts, ClosedRunConsumptionKey,
    ClosedRunConsumptionPlan, ClosedRunConsumptionRecord, ClosedRunKeyRole,
    ClosedRunNonConsumption, ClosedRunTransition, RunAttemptDisposition, RunTerminalScope,
    RUN_ALREADY_CONSUMED_HTTP_STATUS, RUN_ALREADY_CONSUMED_STATE_ERROR, SIGNED_BY_DEVICE_FOR_AGENT,
};
pub use closure_backup::{
    decode_backup_bundle, encode_backup_bundle, verify_backup_closure, BackupHead,
    BackupInstallOutcome, BackupInstallReport, BackupPaths, BoundaryMark, ClosureBackupError,
    ClosureBackupStore, ClosureVerificationInput, CommittedPin, ReceiptSignatureVerifier,
    RedactionFence, RestoreHead, RestoreOutcome, RestoreReport, VerifiedBackup,
    VerifiedCommittedFacts, BACKUP_HEAD_TAG, BACKUP_TAG, MAX_BACKUP_BUNDLE_BYTES,
    MAX_BACKUP_HEAD_BYTES, RESTORE_HEAD_TAG,
};
pub use conditional_strict_adapter::{
    strict_hss_root_key_id, CkmHssBackend, CkmHssDispatchError, CkmHssSignRequest,
    CkmHssSignResponse, ConditionalStrictAdapter, Pkcs11CkmHssParameters, StrictAdapterError,
    PKCS11_CKM_HSS, PKCS11_HSS_PARAMETER_LEVELS,
};
pub use config::{
    AuthorityEra, ConfigInsertion, ExternalLogPin, LogConfig, LogConfigBook, LogKind, Profile,
    ProfileSet, ValidatedLogConfig,
};
pub use conflict_resolution::{
    authorize_resolution, classify_conflict_list, remote_conflicts_from_merge, retain_conflict,
    retain_conflicts, retain_merge_conflicts, AcceptanceWindow, AuthorizeResolutionInput,
    AuthorizedResolution, ConflictResolutionError, ConflictResolutionErrorKind,
    DelegationScopeFacts, HumanKeyFacts, HumanResolverFacts, RemoteConflictShape,
    RemoteConflictSidecar, ResolutionPrestate, ResolverFacts, RetainedConflict,
    ScopedAgentResolverFacts, SidecarReason,
};
pub use dag_bases::{
    compare_entry_ids, maximal_common_bases, DagBaseError, DagBaseErrorKind, DagLimits, DagLookup,
    DEFAULT_MAX_DAG_EDGE_TRAVERSALS, DEFAULT_MAX_DAG_NODES,
};
pub use default_root_signer::{
    composite_message, composite_root_key_id, verify_interim_composite_signature,
    ApprovedCompositeRootKey, CompositeVerifyError, DefaultCompositeCertificateVerifier,
    DefaultRootSigner, COMPOSITE_ECDSA_P384_PUBLIC_KEY_LEN, COMPOSITE_LABEL,
    COMPOSITE_MLDSA87_PUBLIC_KEY_LEN, COMPOSITE_MLDSA87_SIGNATURE_LEN, COMPOSITE_PREFIX,
    COMPOSITE_PUBLIC_KEY_LEN, MAX_COMPOSITE_ECDSA_DER_LEN,
};
pub use delivery_predicate::{
    project_delivery, DeliveryAttempt, DeliveryAttemptKey, DeliveryCompletion, DeliveryInput,
    DeliveryPredicate, DeliveryPredicateError, DeliveryReadKind, DeliveryVisibility,
    PublicDeliveryDto, StoredDeliveryPromise, VerifiedFinalityCursor,
};
pub use earliest_error::{
    scan_framed_prefix, CertifiedPrefix, CheckOutcome, DiagnosticBudget, DiagnosticCheck,
    DiagnosticMode, DiagnosticOracle, DiagnosticStatus, DiagnosticUsage, EvidenceAnchor,
    ExactError, ExactErrorKind, ExactPrefixVerifier, FailurePosition, FrameDiagnostics,
    FramedPrefixInput, LocalCheck, LocalCheckKind, NoDiagnosticChecks, PinnedFrameBoundary,
    PrefixFailure, PrefixReport, ScanEnd, VerifierFailure, MAX_NATIVE_FRAME_BODY_BYTES,
    NATIVE_A_FIRST_FRAME_OFFSET,
};
pub use enrollment_notices::{
    build_enrollment_notice, evaluate_enrollment_wait, verify_enrollment_notice,
    EnrollmentControlEvent, EnrollmentControlKind, EnrollmentEvent, EnrollmentNoticeChallenge,
    EnrollmentNoticeError, EnrollmentNoticeInput, EnrollmentNoticePins, EnrollmentNoticeScope,
    EnrollmentNoticeSubmission, EnrollmentWaitInput, EnrollmentWaitReport, EnrollmentWaitStatus,
    NoticeDecision, VerifiedEnrollmentNotice, VerifiedNoticeSignature,
};
pub use enrollment_pins::{
    enrollment_pop_input, evaluate_first_land, publish_pins, EnrollmentKeyFacts,
    EnrollmentPinError, EnrollmentPins, EnrollmentRoster, FirstLandProof, FirstLandScope,
    PinAdvance, PinAssurance, PinPublicationState, PopRefusal, PopVerifier, VerifiedHead,
    POP_CONTEXT, TAG as ENROLLMENT_PINS_TAG,
};
pub use error::{
    BackendError, BackendErrorKind, ConflictKind, DomainError, ErrorClass, RefusalReason,
    SignFailure, StorageFailure,
};
pub use floor_custody::{
    deny_entry_digest, validate_exact_prefix, verify_signed_floor, verify_signed_floor_read,
    FloorCompletionPlan, FloorCustodian, FloorCustodyError, FloorOperatorPin, FloorQuorum,
    FloorRecovery, FloorRecoveryInput, FloorRecoveryOutcome, FloorSignatureVerifier,
    FloorStorageFs, PreparedFloorExtension, RecoveredFloor, SignedFloor, MAX_FLOOR_CHAIN_ENTRIES,
};
pub use git_closure_privacy::{
    admit_git_closure_privacy, GitBodyMode, GitClosureAdmission, GitClosureObject,
    GitClosureObjectKind, GitClosurePrivacyError, GitClosurePrivacyErrorKind,
    GitClosurePrivacyInput, RegionalPrivacyFacts,
};
pub use hosted_terms::{
    admit_payload, evaluate_external_admission, AdmittedPayload, ExternalAdmission,
    ExternalAdmissionContext, ExternalAdmissionError, ExternalApprovalV1, ExternalTermsV1,
    G1Signature, G2Disposition, RolloutAuthority, TenantConsent, EXTERNAL_APPROVAL_SCHEMA_VERSION,
    EXTERNAL_APPROVAL_TAG, EXTERNAL_TERMS_SCHEMA_VERSION, EXTERNAL_TERMS_TAG, MAX_SIGNER_ID_BYTES,
    MAX_TERMS_FIELD_BYTES, MAX_TERMS_LIST_ITEMS,
};
pub use http_export::{
    authorize_http_export, stream_http_export, HttpExportAuthorizationInput, HttpExportEntitlement,
    HttpExportError, HttpExportEvidence, HttpExportPermit, HttpExportReceipt, HttpExportScope,
    HttpExportSelector, HttpExportSource, HTTP_EXPORT_METHOD, HTTP_EXPORT_ROUTE,
    MAX_HTTP_EXPORT_BODY_BYTES,
};
pub use id::{
    AuthorityDomainId, Digest48, GenesisPin, LogId, OperationId, RepoLogId, SignRequestId,
    AUTHORITY_DOMAIN_ID_LEN, DIGEST48_LEN, GENESIS_PIN_LEN, LOG_ID_LEN, REPO_LOG_ID_LEN,
    SIGN_REQUEST_ID_LEN,
};
pub use idempotent_status::{
    IdempotentStatusError, IdempotentStatusIndex, IdempotentStatusLimits, IdempotentStatusOutcome,
    InstalledGroupPin, InstalledGroupPinVerifier, StoredStatusOutcome,
    DEFAULT_IDEMPOTENT_STATUS_MAX_RESPONSE_BYTES,
    IDEMPOTENT_STATUS_TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
pub use intake_fence::{
    signing_role, verify_causal_disposition, verify_floor_read_response, verify_inclusion,
    verify_intake_quorum, verify_intake_response, verify_ticket, CausalState, DenyEntry,
    DenyPackage, DispositionDictionary, DispositionEntry, DispositionError, FloorChallenge,
    FloorPins, FloorReadResponse, FloorStatement, InclusionProof, IntakeChallenge, IntakeLeaf,
    IntakeResponse, MonitorPins, MonitorTicket, QuorumStatus, Signed, SigningRole, TicketKey,
    VerifyError, FLOOR_CONTEXT, FLOOR_READ_CONTEXT, INTAKE_CONTEXT, TICKET_CONTEXT,
};
pub use intent_binding::{
    guard_closed_agent_land_with_intent, verify_intent_binding, IntentBinding, IntentBindingError,
    IntentBindingInput, IntentBoundGuardVerdict, IntentEvidenceInput, IntentPolicyRequirement,
};
pub use legacy_fence::{
    classify_legacy_v1_format, crc32c, decode_action, decode_approval, decode_delegation,
    decode_envelope, decode_identity, decode_stored_entry, delegation_covers,
    is_legacy_local_workload, legacy_component_key_ids, legacy_key_id, legacy_key_state,
    legacy_key_state_at, legacy_pattern_matches, scan_frames, successful_legacy_status,
    validate_migration, validate_shared_workload_id, verify_historical_chain, LegacyActionV1,
    LegacyApprovalV1, LegacyChainReport, LegacyDelegationV1, LegacyEnvelope, LegacyFailureKind,
    LegacyFence, LegacyFenceError, LegacyFrame, LegacyFrameScan, LegacyIdentityKind,
    LegacyIdentityV1, LegacyKeyState, LegacyLogKind, LegacyStoredEntry, LegacyTail, LegacyTypedKey,
    LegacyV1Format, MigrationFacts, ACTION_V1_TAG, APPROVAL_V1_TAG, ARTIFACTSIGFILE_V1_TAG,
    ARTIFACTSIG_V1_TAG, CHECKPOINT_V1_TAG, DELEGATION_V1_TAG, ENVELOPE_V1_TAG, IDENTITY_V1_TAG,
    LEGACY_MAX_DELEGATION_MS, LOCAL_OP_V1_TAG, LOCAL_WORKLOAD_PREFIX, LOGKEYCERT_V1_TAG,
    ROOTDIGEST_V1_TAG, STORED_ENTRY_V1_TAG,
};
pub use lineage_stop::{
    InstalledStop, LineageStatus, LineageStops, StopEdgeId, StopError, StopLineage, StopPlan,
    StopRequest,
};
pub use local_agent_environment::{
    construct_agent_environment, AgentEnvironment, AgentFile, AgentRunMaterial, EnvironmentError,
    EnvironmentErrorKind, EnvironmentVariable, GitAutoCrlf, GitConfigSetting, GitEol,
    LaunchEssentials, LaunchMode, LaunchRequest, PassThroughRequest, Platform, AGENT_KEY_PREFIX,
    AGENT_KEY_VAR, AGENT_RUN_VAR, ENVIRONMENT_ASSURANCE_CODE, MAX_AGENT_KEY_BYTES,
    MAX_ENV_PATH_BYTES, MAX_EXECUTABLE_DIRS, MAX_LOCALE_BYTES, MAX_PASS_THROUGH_REQUESTS,
};
pub use machine::{BoundedEffects, Core, CoreEvent, CoreLimits, Effect, EffectOutcome, LandBegin};
pub use manifest_subject_replay::{
    replay_subject, ArtifactPromotionFacts, LandReplay, ReplayedSubject, SubjectReplayError,
    SubjectReplayErrorKind, SubjectReplayInput, SubjectSignatureFacts, ARTIFACTSUBJECT_TAG,
};
pub use marker_verifier::{
    verify_marker_evidence, MarkerEvidence, MarkerExternalFacts, MarkerVerifierError,
    MarkerVerifierErrorKind, MarkerVerifierInput, MarkerVerifierPins, OriginalCommitmentEvidence,
    VerifiedMarkerEvidence, WitnessedPayload,
};
pub use merge::{
    merge3, merge_base_set, merge_mode_for_path, BaseSnapshot, MergeConflictReason,
    MergeConflictSet, MergeError, MergeErrorKind, MergeInput, MergeLimits, MergeOutcome,
    MergedEntry, MergedTree, PathMergeConflict, PolicyMergeMode, TreeEntry, TreeObjectMode,
    TreeSnapshot, MAX_MERGE_PATH_BYTES, MAX_MERGE_PATH_SEGMENT_BYTES, MAX_OBJECT_DIGEST_BYTES,
    MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
pub use merkle_projection::{
    decode_projection_packages, encode_projected_record, encode_projection_packages,
    materialize_projection, merkle_root_from_leaf_hashes, rebuild_verified_tiles, LeafCut,
    MerkleTile, ProjectedRecord, ProjectionError, ProjectionHead, ProjectionInput,
    ProjectionInstaller, ProjectionPaths, ProjectionPublishMode, ProjectionPublishOutcome,
    ProjectionPublishReport, RebuiltMerkle, TileReference, MAX_PROJECTION_HEAD_BYTES,
    MAX_REBUILD_LEAVES, MERKLE_TILE_HASHES,
};
pub use native_role_paths::{
    encode_signed_native_head, verify_native_role_paths, CheckpointUsageVerifier,
    HistoricalExtensionNeed, HistoricalHeadNeed, HistoricalInclusionNeed, HistoricalPathNeed,
    LandPathFacts, NativeConsistencyPath, NativeHeadItem, NativeHeadRole,
    NativeHeadSignatureVerifier, NativeInclusionPath, NativeProofBody, NativeProofItem,
    NativeProofKind, NativeProofRole, NativeRolePins, RolePathError, RolePathErrorKind,
    RolePathInput, SubjectPathFacts, TrustedNativeHead, VerifiedNativeHead,
    VerifiedNativeRolePaths, HEAD_SECTION, MAX_PROOF_NODES, PROOF_SECTION,
};
pub use note_time::{
    decode_item as decode_note_time_item, encode_item as encode_note_time_item,
    parse_publication_note, verify_note_time, FreshnessNeed, IntakeEvidence,
    MonitorSignatureVerifier, NoteSignatureVerifier, NoteTimeError, NoteTimeInput,
    ParsedPublicationNote, PublicationCoverageVerifier, PublicationNoteItem, PublicationNoteRole,
    Section8Item, StopEvidenceNeed, StopRequestVerifier, TicketEvidence, TicketPath, TimeBinding,
    TimeMaterial, TransitionNoteItem, TransitionNoteNeed, VerifiedNoteTime,
    VerifiedPublicationNote, VerifiedTimeMaterial, VerifiedTransitionNote,
    MAX_CONSISTENCY_PROOF_NODES, MAX_STOP_PACKAGES, MAX_TREE_PROOF_NODES, NOTE_TIME_SECTION,
    TRANSITION_STAGE_COVERAGE, TRANSITION_STAGE_PREDECESSOR_CUT, VARIANT_COVERING_NOTE,
    VARIANT_INTAKE_EVIDENCE, VARIANT_PRIOR_NOTE, VARIANT_RESERVED_ROSTER_TRANSITION,
    VARIANT_ROSTER, VARIANT_TIME_MATERIAL, VARIANT_TRANSITION_NOTE,
};
pub use object_role_closure::{
    verify_object_role_closure, MarkerProofFacts, MarkerSignatureVerifier, ObjectClosureError,
    ObjectClosureErrorKind, ObjectClosureInput, ObjectClosurePins, VerifiedObject,
    VerifiedObjectClosure, VerifiedObjectRole, OBJECT_SECTION,
};
pub use observed_run_recorder::{
    InterruptedObservation, InterruptionCause, ObservationClose, ObservationProvenance,
    ObservationReceipt, ObservedBoundary, ObservedOperation, ObservedRunRecorder, RecorderConfig,
    RecorderError, RecorderErrorKind, RecorderFinish, RecorderState, MATCHES_DEVICE_BOUNDARY,
    OBSERVATION_INTERRUPTED,
};
pub use personal_recovery::{
    build_personal_recovery, PersonalRecoveryChallenge, PersonalRecoveryError,
    PersonalRecoveryInput, PersonalRecoveryPins, PersonalRecoverySubmission,
    RecoveryChallengeInput,
};
pub use physical_disposal::{
    CopyAcknowledgementSigner, CopyDisposalReport, CopyDisposalRequest, ObjectFenceHold,
    PhysicalDisposalError, PhysicalDisposalFs, PhysicalDisposalJournal, PhysicalDisposalStore,
    MAX_COPY_ACK_BYTES, MAX_PHYSICAL_DISPOSAL_ATTEMPTS, MAX_PHYSICAL_DISPOSAL_JOURNAL_BYTES,
    MAX_PHYSICAL_DISPOSAL_RECORDS, PHYSICAL_DISPOSAL_JOURNAL_TAG,
};
pub use prepare::{
    ConditionalCasInputs, HeadPosition, IfMatch, PreconditionDimension, PrepareError, PrepareInput,
    PrepareLimits, PreparePrestate, PrepareScheduler, PreparedCandidate, QuotaCondition,
    UsageCondition, DEFAULT_PREPARE_MAX_CANDIDATE_BYTES, DEFAULT_PREPARE_MAX_DEPENDENT_LINEAGES,
    MAX_HEAD_ENTRY_BYTES, PRECONDITION_FAILED_HTTP_STATUS,
};
pub use preseal::{
    verify_stored_record, PreparedPreseal, PresealBinding, PresealError, PresealInput,
    PresealIssuer, PresealOutcome, PresealPayload, PresealRecheck, PresealSigner, StoredPreseal,
    MAX_PRESEAL_ALGORITHM_BYTES, MAX_PRESEAL_RECORD_BYTES, MAX_PRESEAL_ROOT_BYTES,
    PRESEAL_RECORD_TAG,
};
pub use proof_composition::{
    compose_proof, ProofCompletion, ProofComposition, ProofCompositionError,
    ProofCompositionErrorKind, ProofCompositionInput, ProofCompositionObservations,
    ProofCompositionRequirements, ProofDependency, ProofSection, ProofSubjectPin,
    ValidatedProofSection,
};
pub use proof_serving::{
    CheckpointSignature, CheckpointSignatureSource, ConflictingSignedNotes, ObservedNoteComparison,
    PriorPublicationNotePin, ProofServingEntitlement, ProofServingError, ProofServingServer,
    PublicationProofRequest, PublicationProofResponse, ServedPublicationNote,
};
pub use protected_admission::{
    admit_protected_write, LiveWriteAdmissionEvidence, ObservedStopEvidence,
    ProtectedAdmissionError, ProtectedAdmissionInput, ProtectedAdmissionPins,
    ProtectedAdmissionReport,
};
pub use publication_pair::{
    PublicationCadence, PublicationCause, PublicationClockPins, PublicationCut, PublicationHead,
    PublicationHeadRecovery, PublicationLeafRecovery, PublicationOutcome, PublicationPairError,
    PublicationPairInput, PublicationPairPublisher, PublicationPaths, PublicationPins,
    PublicationRecoveryReport, PublicationRecoveryStatus, PublicationReport,
    PublicationReservationStage, PublicationReservedRecovery, DEFAULT_COVERAGE_DELTA_MS,
    MAX_FRONTIER_HASHES, MAX_PUBLICATION_HEAD_BYTES, MAX_PUBLICATION_LEAF_BYTES,
    MAX_PUBLICATION_STATE_BYTES,
};
pub use publication_roles::{
    verify_publication_roles, AuthorizedPublicationLog, NamedExtensionNeed, NamedLeafNeed,
    PublicationConsistency, PublicationLeafItem, PublicationPath, PublicationProofBody,
    PublicationProofItem, PublicationProofRole, PublicationRoleError, PublicationRoleErrorKind,
    PublicationRoleInput, VerifiedPublicationLeaf, VerifiedPublicationRoles,
    MAX_PUBLICATION_LEAVES, MAX_PUBLICATION_PROOF_NODES, PUBLICATION_DIGEST_BYTES,
    PUBLICATION_PROOF_SECTION, PUBLICATION_SUFFIX_SECTION,
};
pub use quarantine_triggers::{
    evaluate_quarantine_triggers, DetectorEvidence, DetectorReport, InlineBypassKind,
    QuarantineError, QuarantineInput, QuarantineReport, ScanReport, ScanStatus, TriggerError,
    TriggerErrorKind,
};
pub use quota::{
    derive_closure_accounting, BudgetDimension, BudgetExceeded, ByteLimits, CasObjectMeasurement,
    ClosureAccounting, GroupCharge, ProofIoCharge, QuotaAbort, QuotaCommit, QuotaDenial,
    QuotaError, QuotaGenerationDimension, QuotaGenerations, QuotaLedger, QuotaLimits,
    QuotaResource, QuotaScope, QuotaUsage, RecoveryReport, Reservation, ReservationId,
    ReservationStatus, ReservationTotals, RetainedBytes, RetentionVerification, ScopedUsage,
    LEDGER_READ_CHUNK_BYTES, MAX_ENCODED_OBJECT_BYTES, MAX_LEDGER_EVENTS, MAX_LEDGER_EVENT_BYTES,
};
pub use real_os_fault_runner::{
    evaluate_real_os_fault_run, RealOsArtifactObservation, RealOsCanonicalVersion,
    RealOsCrashOracleReport, RealOsFaultError, RealOsFaultErrorKind, RealOsFaultRunInput,
    RealOsFenceEvidence, RealOsReadOnlyEvidence, RealOsRecoveredObject, RealOsRecoveryView,
    RealOsWriteStage, MAX_REAL_OS_CANONICAL_VERSIONS, REAL_OS_FAULT_RUNNER_SCHEMA,
};
pub use request_auth::{
    ChallengeBinding, IssuedChallenge, RequestAuth, RequestAuthError, RequestAuthInput,
    RequestSignatureVerifier, SessionBinding, REQUEST_AUTH_INTERNAL_STATUS,
    REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS, REQUEST_AUTH_UNAUTHORIZED_STATUS,
    REQUEST_AUTH_UNAVAILABLE_STATUS, SESSION_BINDING_LEN,
};
pub use request_index::{
    RequestIndex, RequestIndexLimits, RequestIndexOutcome, RequestIntent, RequestScope,
    RequestToken, StoredRequest, DEFAULT_REQUEST_INDEX_MAX_INTENT_BYTES,
    DEFAULT_REQUEST_INDEX_MAX_PAYLOAD_BYTES, REQUEST_SCOPE_ID_LEN, REQUEST_TOKEN_LEN,
    TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS,
};
pub use reserved::{
    capsule_kind, refuse_reserved, CapsuleKind, ReservedFamily, ReservedRefusal,
    ReservedRefusalKind,
};
pub use review_admission::{
    ReviewAdmission, ReviewAdmissionError, ReviewAdmissionInput, ReviewAdmissionOutcome,
    ReviewCarryRelation, ReviewEffect, ReviewEvaluation, ReviewEvaluationInput,
    ReviewEvaluationStatus, ReviewJournalEntry, VerifiedReview,
};
pub use run_delegation_guard::{
    guard_closed_agent_land, path_pattern_matches, valid_guard_path, DeviceKeyFacts, GuardFailure,
    GuardFailureKind, GuardInput, GuardVerdict, RequiredEvidenceState, RequiredPolicyEvidence,
    ResultDelta, ResultDeltaEntry, ResultDeltaKind, ResultObjectKind, RevocationEvidence,
    RunOpEvidence, TerminalEvidence, GRANT_ALLOW, GRANT_HARD_DENY, OP_RESCUE, OP_RESTORE,
    OP_RUN_START, OP_SAVE, OP_SNAPSHOT, OP_UNDO, OP_UNDO_RUN, PURPOSE_LAND_BIT,
};
pub use run_terminal::{
    bind_run_terminal, transition_run_terminal, RunCloseReason, RunOutcome, RunTerminalAdmission,
    RunTerminalAdmissionError, RunTerminalAdmissionInput, RunTerminalBinding,
    RunTerminalBindingError, RunTerminalBindingErrorKind, RunTerminalBindingInput,
    SignedRunTerminalOutcome, TerminalOutcomeProvenance, TerminalSignerFacts,
};
pub use scheduler::{
    ScheduledTask, ScheduledTaskId, ScheduledTaskKind, Scheduler, SchedulerLimits, SchedulerSeed,
    SeededScheduler, DEFAULT_MAX_PENDING_TASKS,
};
pub use sealed_install::{
    install_fenced_sealed, GroupInstallLane, LandSealInput, QuotaCommitLane, SealedInstallError,
    SealedInstallInput, SealedInstallKind, SealedInstallLanes, SealedInstallReport, StopFenceLane,
    UsageCommitLane,
};
pub use seams::{
    ensure_adapter_profile, AdapterKind, AdapterPolicyError, AdapterProfile, Clock, ClockError,
    Entropy, EntropyError, OutboundMessage, SeamAdapter, Seams, SignerSeams, Ticket, Transport,
    TransportCompletion, TransportError, MAX_OUTBOUND_MESSAGE_BYTES,
};
pub use sign::{
    CheckpointStatement, CompositeRootSecret, HssL1RootSecret, IdempotentLogSigner,
    IdempotentRootSigner, LandReceipt, LogSigner, LogSignerBackend, ProvisionedCompositeRootSecret,
    Remaining, RootKeyType, RootSigner, RootSignerBackend, RootSignerV2, SignPurpose, TypedRootKey,
    VerifiedPackage, VerifiedPackageParts, COMPOSITE_ROOT_SECRET_LEN, MAX_HSS_L1_SECRET_LEN,
    MAX_SIGNATURE_BYTES, MAX_VERIFICATION_KEY_BYTES, MIN_HSS_L1_SECRET_LEN,
};
pub use stop_observation::{
    ExactCutRequest, IndependentStopObservation, IntakeResponseReceipt, ObservedStopInput,
    StopObservationError, StopObservationLimits, StopObservationPaths, StopObservationPin,
    StopObservationSignFailure, StopObservationSigner, StopObservationVerifier, StopTicketReceipt,
    DEFAULT_MAX_OUTSTANDING_PER_ACCOUNT, DEFAULT_MAX_OUTSTANDING_PER_DOMAIN, MAX_LIVE_NONCES,
    MAX_OBSERVED_STOP_PACKAGES, MAX_OBSERVED_STOP_PAYLOAD_BYTES, MAX_OBSERVED_TICKET_BYTES,
};
pub use stop_priority::{
    OrdinaryInstallFence, StopIntakeReceipt, StopIntakeStatus, StopPriorityError,
    StopPriorityIntake, StopPriorityRequest, VerifiedStopFloor,
};
pub use storage::{
    BoundedStorageFs, FenceToken, PublishMode, PublishReceipt, StorageBounds, StorageFs,
    StorageObjectMetadata, StoragePath, DEFAULT_MAX_OBJECT_BYTES, MAX_STORAGE_PATH_BYTES,
    MAX_STORAGE_SEGMENTS, MAX_STORAGE_SEGMENT_BYTES,
};
pub use strict_cert_fixtures::{
    decode_certificate_fixture, decode_vector, primary_certificate_fixture,
    replay_certificate_fixture, strict_package_bytes, verify_strict_certificate_package,
    DecodedStrictHssVector, StrictCertFixtureError, StrictCertFixtureProvenance,
    StrictCertificateFixture, StrictHssQOracle, StrictHssVector, VerifiedStrictCertificate,
    CERTIFICATE_PAYLOAD_LEN, FINAL_Q, FIRST_Q, PACKAGE_INDEX_OFFSET, PACKAGE_LEN,
    PACKAGE_ROOT_ALGORITHM_OFFSET, PACKAGE_SIGNATURE_OFFSET, STRICT_CERT_FIXTURE_PROVENANCE,
    VECTOR_Q0, VECTOR_Q32767, VECTOR_REPLAY_Q0,
};
pub use strict_heads::{
    verify_strict_heads, StrictHeadError, StrictHeadErrorKind, StrictHeadNeed, StrictHeadsInput,
    StrictWitnessSignatureVerifier, VerifiedStrictHead, VerifiedStrictHeads, VerifiedStrictWitness,
    STRICT_HEAD_SECTION,
};
pub use strict_hss_l1::{
    verify_hss_l1, verify_hss_l1_decoded, HssL1Error, HssL1ErrorKind, HssL1PublicKey,
    HssL1Signature, StrictHssL1Verifier, HSS_L1_LEAVES, HSS_L1_LEVELS, HSS_L1_LMOTS_TYPE_OFFSET,
    HSS_L1_NSPK, HSS_L1_PUBLIC_KEY_LEN, HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET, HSS_L1_SIGNATURE_LEN,
    HSS_L1_SIGNATURE_LMS_TYPE_OFFSET, LMOTS_SHA256_N32_W8_TYPE, LMS_SHA256_M32_H15_TYPE,
};
pub use strict_readiness::{
    admit_strict_production_signing, open_strict_root_operation_recovery,
    verify_strict_public_chain, StrictHsmMechanism, StrictProductionEvidence,
    StrictProductionPermit, StrictProductionQualification, StrictProductionQualificationVerifier,
    StrictQualificationApproval, StrictReadinessError, StrictSigningPath,
    VerifiedStrictPublicChain,
};
pub use suffix_preimages::{
    verify_history, AuthorizationContext, HistoryAuthorization, HistoryError, HistoryErrorKind,
    HistoryInput, PolicySnapshot, ReceiptPrefix, ReplayStart, VerifiedHistory, WarmStart,
    MAX_SUFFIX_EVENTS,
};
pub use tier2_replay::{
    replay_merge, ReplayError, ReplayErrorKind, ReplayLookup, ReplayPosition,
    ResolutionBudgetExceeded, ResolutionEvidence, ResolutionObject, ResolutionObjectBudget,
    ResultTreeHash, Tier2ReplayInput, Tier2ReplaySuccess, TrustedReplayContext,
};
pub use time::TimeIntervalMs;
pub use tombstones::{
    ReplayedTombstone, RetentionEvidence, SyncedTombstone, TombstoneAccessOperation,
    TombstoneAppendReport, TombstoneError, TombstoneObjectState, TombstonePin, TombstoneReplay,
    TombstoneReplayPins, TombstoneStatus, TombstoneStore, MAX_TOMBSTONE_ENTRIES,
    MAX_TOMBSTONE_LOG_BYTES, TOMBSTONE_LOG_TAG,
};
pub use unpublished_work::{
    FiniteHistoryUsage, FiniteResource, HeadroomCharge, HorizonStatus, LaneResource, ObligationId,
    ObligationInput, ObligationKind, ResolutionOutcome, UnpublishedRecoveryReport,
    UnpublishedWorkError, UnpublishedWorkLedger, UnpublishedWorkLimits, WorkCharge, WorkLane,
    WorkReservation, WorkResolution, HARD_MAX_COLD_BUNDLE_BYTES, HARD_MAX_JOURNAL_EVENTS,
    HARD_MAX_MONITOR_TICKETS_ACCOUNT, HARD_MAX_MONITOR_TICKETS_DOMAIN,
    HARD_MAX_MONITOR_TICKET_BYTES, HARD_MAX_ORDINARY_GROUP_BYTES, HARD_MAX_ORDINARY_GROUP_FRAMES,
    HARD_MAX_SAFETY_BYTES, HARD_MAX_SAFETY_FRAMES, HARD_MAX_UNPUBLISHED_ORDINARY_BYTES,
    HARD_MAX_UNPUBLISHED_ORDINARY_FRAMES, HISTORY_HARD_PERCENT, HISTORY_WARNING_PERCENT,
    ORDINARY_INHIBIT_PERCENT,
};
pub use verify::{
    AuthorizationStatus, FreshnessStatus, IntegrityStatus, LegacyUnbound, OrderStatus,
    RedactionStatus, SignedTimeTier, StrictWitnessStatus, TimeTier, TimeTierDeclaration,
    VerificationInput, VerifierFlag, VerifierStatus, WitnessQuorumStatus,
};

pub use concealment_acl::{
    evaluate_concealment_acl, ConcealedPrincipal, ConcealedScope, ConcealmentAclError,
    ConcealmentAclErrorKind, ConcealmentAclInput, ConcealmentKeyRoster, ScopePermit,
    ScopedExistenceCache, CONCEALMENT_ACL_CONCEALED_STATUS, CONCEALMENT_ACL_INVALID_POLICY_STATUS,
    CONCEALMENT_ACL_MALFORMED_STATUS, CONCEALMENT_ACL_STORAGE_STATUS,
    DEFAULT_CONCEALMENT_CACHE_ENTRIES, MAX_CONCEALED_TARGET_BYTES,
};

pub use monitor_f3::{
    F3Ack, F3Alert, F3AlertStatus, F3ClearanceReport, F3ForkReport, F3ObservationReport,
    F3RecoveryVerifier, F3SignatureVerifier, IndependentMonitorF3, KeyUseObservation,
    MonitorF3Error, MonitorF3Paths, MonitorF3Pin, ObservedKey, F3_ACK_CONTEXT, MAX_F3_ALERTS,
    MAX_F3_CLEARANCE_BYTES, MAX_F3_EVIDENCE_BYTES,
};

pub use object_transfer::{
    object_target_path, ObjectTransfer, ObjectTransferError, ObjectTransferReceipt,
    ObjectTransferRequest, SliceStream, TransferByteSink, TransferByteStream, TransferCapability,
    TransferId, TransferLimits, TransferReservation, TransferResourceDimension,
    TransferStreamError, TreeClosureBudget, VecSink, DEFAULT_MAX_CONCURRENT_TRANSFERS,
    DEFAULT_MAX_TRANSFER_MEMORY_BYTES, DEFAULT_TRANSFER_CHUNK_BYTES, MAX_TRANSFER_CONTROL_BYTES,
    MAX_TRANSFER_OBJECT_BYTES, MAX_TREE_EXPANDED_PATH_BYTES, MAX_TREE_PATH_COMPONENTS,
    MAX_TREE_VISITED_ENTRIES, TRANSFER_CAPABILITY_ALL, TRANSFER_CAPABILITY_DOWNLOAD,
    TRANSFER_CAPABILITY_TREE_CLOSURE, TRANSFER_CAPABILITY_UPLOAD,
};

pub use witness_quorum::{
    WitnessQuorumError, WitnessQuorumInput, WitnessQuorumOutcome, WitnessQuorumPaths,
    WitnessQuorumPins, WitnessQuorumPublisher, WitnessQuorumReport, WitnessQuorumResponse,
    WitnessQuorumVerifiers, WitnessStrictHead,
};
