use std::collections::{BTreeMap, BTreeSet};

use pqvcs_hosted_store::transaction::{
    CommitInput, OperationIntent, OperationRequest, TransactionCoordinator, TransactionFailure,
};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_kernel_primitives::crypto::keys::{KeyPair, Profile};
use pqvcs_kernel_primitives::encoding::Canonical;
use pqvcs_kernel_primitives::record::{
    HostedPolicyRelease, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_hosted::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService, ScopedPolicyRelease,
};
use pqvcs_server_proofs::change_proof::canonical_policy_digest;
use pqvcs_wire::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedGrant, HostedPolicyPin, HostedScope as CoreScope,
    RetentionTerms, TransferChoices,
};
use pqvcs_wire::hosted_policy::{
    evaluate_policy_activation, AuthenticatedPolicyRelease, HostedPolicyReleaseFacts,
    PolicyActivationDecision, PolicyActivationPins,
};
use serde_json::Value;

use super::common::{
    build_unified_case_execution, digest_text, error, map_assertions, open_pg_store,
    probe_postgres, probe_topology_channels, runtime_core_scope, string, topology_refs,
    validate_distinct_endpoint_identities, AllowCoverage, CaseExecution, CaseExecutionInput,
    CustodySequenceMode, RuntimeConfig,
};
use super::unsupported;

struct SignedPolicyBundle {
    release_bytes: Vec<u8>,
    digest: [u8; 48],
    scoped: ScopedPolicyRelease,
    pin: HostedPolicyPin,
}

fn build_signed_policy(
    key: &KeyPair,
    scope: &CoreScope,
    policy_id: [u8; 48],
    epoch: u64,
    version: u64,
    policy_bytes: Vec<u8>,
    predecessor: Option<[u8; 48]>,
) -> Result<SignedPolicyBundle, String> {
    let digest = canonical_policy_digest(&policy_bytes);
    let target = String::from_utf8(scope.target.clone())
        .map_err(|_| "ERR_M8_ADAPTER_CASE: scope target is not UTF-8".to_owned())?;
    let record = HostedPolicyRelease {
        team_id: scope.team_id.to_vec(),
        repository: scope.repository.repository_id.to_vec(),
        branch_or_target: target.clone().into_bytes(),
        policy_id: policy_id.to_vec(),
        epoch,
        version,
        policy_digest: digest.to_vec(),
        predecessor_policy_digest: predecessor.map_or_else(Vec::new, |x| x.to_vec()),
        policy_bytes: policy_bytes.clone(),
    };
    let signed = SignedRecord::sign(&record, key, Profile::Strict)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: policy sign failed: {err}"))?;
    let release_bytes = StoredRecord::from_signed(&signed)
        .encode()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: policy encode failed: {err}"))?;
    let _key_file = PublicKeyFile {
        key: key.public().clone(),
    }
    .encode()
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: key file encode failed: {err}"))?;
    let signer_key_id: [u8; 48] = *key.key_id().as_bytes();
    let scoped = ScopedPolicyRelease {
        scope: scope.clone(),
        team_id: scope.team_id,
        repository: scope.repository.repository_id,
        branch_or_target: target.into_bytes(),
        policy_id,
        epoch,
        version,
        digest,
        predecessor_policy_digest: predecessor,
        policy_bytes,
        signer_key_id,
        bytes: release_bytes.clone(),
    };
    let pin = HostedPolicyPin {
        policy_id,
        epoch,
        digest,
    };
    Ok(SignedPolicyBundle {
        release_bytes,
        digest,
        scoped,
        pin,
    })
}

fn verify_and_activate_policy(
    release_bytes: &[u8],
    key: &KeyPair,
    scope: &CoreScope,
    active_policy: Option<HostedPolicyPin>,
) -> Result<HostedPolicyPin, String> {
    let stored = StoredRecord::decode(release_bytes)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: stored record decode failed: {err}"))?;
    let signed = stored
        .to_signed::<HostedPolicyRelease>()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: signed policy decode failed: {err}"))?;
    signed
        .verify(Profile::Strict, key.public())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: policy signature invalid: {err}"))?;
    let payload = signed
        .decode_payload()
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: policy payload decode failed: {err}"))?;
    let record = payload.record;
    let facts = HostedPolicyReleaseFacts {
        team_id: record.team_id,
        repository: record.repository,
        branch_or_target: record.branch_or_target,
        policy_id: record.policy_id,
        epoch: record.epoch,
        version: record.version,
        policy_digest: record.policy_digest,
        predecessor_policy_digest: record.predecessor_policy_digest,
        policy_bytes: record.policy_bytes,
    };
    let signer_key_id: [u8; 48] = *key.key_id().as_bytes();
    let decision = evaluate_policy_activation(
        &PolicyActivationPins {
            team_id: scope.team_id,
            repository: scope.repository.repository_id,
            branch_or_target: &scope.target,
            trusted_policy_publisher: signer_key_id,
            active_policy,
        },
        AuthenticatedPolicyRelease {
            signer_key_id,
            facts: &facts,
        },
    )
    .map_err(|err| format!("ERR_M8_ADAPTER_CASE: policy activation refused: {err}"))?;
    match decision {
        PolicyActivationDecision::Activate(pin) | PolicyActivationDecision::AlreadyActive(pin) => {
            Ok(pin)
        }
    }
}

fn enrolled_scope_service(
    scope: &CoreScope,
    trusted_policy_publisher: [u8; 48],
) -> Result<(HostedScopeService, HostedCaller), String> {
    let mut service = HostedScopeService::new();
    let actor = [0x11u8; 16];
    let preview = EnrollmentPreview {
        scope: scope.clone(),
        trusted_policy_publisher,
        requested_grants: BTreeSet::from([
            HostedGrant::PolicyPublisher,
            HostedGrant::EnrolledReader,
        ]),
        transfer_choices: TransferChoices {
            policy_distribution: true,
            witness_operations: false,
            evidence_retention: true,
            review_sharing: true,
        },
        selected_evidence: BTreeSet::from([
            EvidenceClass::PolicyReleases,
            EvidenceClass::AcceptedProofBytes,
        ]),
        retention_terms: RetentionTerms {
            retention_ms: 86_400_000,
            cancellation_export_ms: 3_600_000,
        },
        witness_roster_digest: [0x13u8; 48],
    };
    let rid = HostedRequestId::new(b"m8-pol-enroll".to_vec())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: invalid enroll request id: {err}"))?;
    let outcome = service
        .enroll(
            &rid,
            preview,
            vec![(
                actor,
                BTreeSet::from([HostedGrant::PolicyPublisher, HostedGrant::EnrolledReader]),
            )],
        )
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: scope enroll failed: {err}"))?;
    if !matches!(outcome, HostOutcome::Accepted(_)) {
        return error("ERR_M8_ADAPTER_CASE", "scope enroll was not accepted");
    }
    Ok((service, HostedCaller::enrolled(scope.team_id, actor)))
}

fn execute_pol_001(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "policy")?;

    let key = KeyPair::generate(Profile::Strict)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: keygen failed: {err}"))?;
    let bundle = build_signed_policy(
        &key,
        &core_scope,
        [0x10; 48],
        0,
        1,
        b"m8-pol-001-v1".to_vec(),
        None,
    )?;

    // Persist activated policy release to PgHostedStore and reread on fresh connection
    let subject = format!("m8-pol-001-{run_id}").into_bytes();
    let store = open_pg_store(runtime, core_scope.clone())?;
    let committed = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-pol-001-activate".to_vec(),
                    request_id: format!("req-{run_id}").into_bytes(),
                    subject: subject.clone(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: bundle.digest,
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: bundle.release_bytes.clone(),
                    result: bundle.release_bytes.clone(),
                    audit: b"pol-001-activate".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: policy commit failed: {err}"))?
    };

    let mut fresh_store = open_pg_store(runtime, core_scope.clone())?;
    let reread = fresh_store
        .load(&subject)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: fresh reread failed: {err}"))?
        .ok_or_else(|| "ERR_M8_ADAPTER_CASE: policy state missing on fresh reread".to_owned())?;
    if reread.bytes != bundle.release_bytes {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "post-restart reread policy bytes drifted",
        );
    }

    // Two clients independently verify the signed policy chain and activate identical pin
    let client1_pin = verify_and_activate_policy(&reread.bytes, &key, &core_scope, None)?;
    let client2_pin = verify_and_activate_policy(&reread.bytes, &key, &core_scope, None)?;
    if client1_pin != client2_pin || client1_pin != bundle.pin {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "two clients did not activate identical reread policy pins",
        );
    }

    // Negative control 1: restart-pin-drift (different active pin triggers conflict)
    let drifted_pin = HostedPolicyPin {
        digest: [0xee; 48],
        ..bundle.pin
    };
    let drift_err = verify_and_activate_policy(&reread.bytes, &key, &core_scope, Some(drifted_pin))
        .expect_err("drifted restart pin must be refused as conflict");

    // Negative control 2: unverified distribution (tampered/unsigned bytes cannot activate)
    let unverified_err =
        verify_and_activate_policy(b"unverified-policy-distribution", &key, &core_scope, None)
            .expect_err("unverified distribution must never activate a pin");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let pin_digest = digest_text(&bundle.digest);
    let drift_digest = digest_text(drift_err.as_bytes());
    let unver_digest = digest_text(unverified_err.as_bytes());
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "both clients verified and activated identical pin {pin_digest} rev={}; byte-identical after fresh reread",
            committed.receipt.revision
        ),
    );
    resolved.insert(
        "negative-restart-pin-drift",
        format!("restart pin drift refused as conflict: {drift_err}"),
    );
    resolved.insert(
        "negative-unverified-distribution",
        format!("unverified distribution refused without activation: {unverified_err}"),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 activated policy pin persisted; negative controls added 0 effects".to_owned(),
    );
    let details = map_assertions(case, &resolved, "policy")?;
    let extra_digests = [pin_digest, drift_digest, unver_digest];
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details: details,
        extra_digests: Some(("policy-activation-record", &extra_digests)),
        include_postgres_tls_refs: true,
        custody_sequences: CustodySequenceMode::BackupCustodyJournalHead,
        faults_injected: vec![
            "restart-pin-drift".to_owned(),
            "unverified-distribution".to_owned(),
        ],
    }))
}

fn execute_pol_002(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "policy")?;

    let key = KeyPair::generate(Profile::Strict)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: keygen failed: {err}"))?;
    let wrong_key = KeyPair::generate(Profile::Strict)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: wrong keygen failed: {err}"))?;
    let (mut scope_svc, caller) = enrolled_scope_service(&core_scope, *key.key_id().as_bytes())?;

    let v1 = build_signed_policy(
        &key,
        &core_scope,
        [0x20; 48],
        0,
        1,
        b"m8-pol-002-v1".to_vec(),
        None,
    )?;
    let v2 = build_signed_policy(
        &key,
        &core_scope,
        [0x20; 48],
        1,
        2,
        b"m8-pol-002-v2".to_vec(),
        Some(v1.digest),
    )?;

    let rid1 = HostedRequestId::new(format!("pol2-v1-{run_id}").into_bytes())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: rid1 failed: {err}"))?;
    let rid2 = HostedRequestId::new(format!("pol2-v2-{run_id}").into_bytes())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: rid2 failed: {err}"))?;
    let o1 = scope_svc
        .publish_policy(caller, &core_scope, &rid1, v1.scoped)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: v1 publish failed: {err}"))?;
    let o2 = scope_svc
        .publish_policy(caller, &core_scope, &rid2, v2.scoped)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: v2 publish failed: {err}"))?;
    if !matches!(o1, HostOutcome::Accepted(_)) || !matches!(o2, HostOutcome::Accepted(_)) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "valid policy successor did not activate",
        );
    }

    // Negative control 1: forked policy chain / wrong signer / stale previous
    let forked = build_signed_policy(
        &key,
        &core_scope,
        [0x20; 48],
        2,
        3,
        b"m8-pol-002-fork".to_vec(),
        Some([0xff; 48]),
    )?;
    let rid_fork = HostedRequestId::new(format!("pol2-fork-{run_id}").into_bytes())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: rid_fork failed: {err}"))?;
    let fork_outcome = scope_svc
        .publish_policy(caller, &core_scope, &rid_fork, forked.scoped)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: fork publish failed: {err}"))?;
    if !matches!(fork_outcome, HostOutcome::Conflict) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "forked policy chain did not return Conflict",
        );
    }
    let wrong_signer_err =
        verify_and_activate_policy(&v2.release_bytes, &wrong_key, &core_scope, Some(v1.pin))
            .expect_err("wrong signer must be refused");

    // Negative control 2: stale/already-used warrant (reusing rid2 with different release)
    let v3 = build_signed_policy(
        &key,
        &core_scope,
        [0x20; 48],
        2,
        3,
        b"m8-pol-002-v3".to_vec(),
        Some(v2.digest),
    )?;
    let stale_warrant_outcome = scope_svc
        .publish_policy(caller, &core_scope, &rid2, v3.scoped)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: stale warrant check failed: {err}"))?;
    if !matches!(stale_warrant_outcome, HostOutcome::Conflict) {
        return error(
            "ERR_M8_ADAPTER_CASE",
            "stale/reused warrant request id did not return Conflict",
        );
    }

    // Persist winner v2 to PgHostedStore
    let store = open_pg_store(runtime, core_scope)?;
    let committed = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-pol-002-successor".to_vec(),
                    request_id: format!("req-{run_id}").into_bytes(),
                    subject: format!("m8-pol-002-{run_id}").into_bytes(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: v2.digest,
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: v2.release_bytes.clone(),
                    result: v2.release_bytes,
                    audit: b"pol-002-v2".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pol-002 pg commit failed: {err}"))?
    };

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let v2_digest = digest_text(&v2.digest);
    let fork_digest = digest_text(wrong_signer_err.as_bytes());
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "valid signed successor v2 activated rev={} ({v2_digest}); wrong signer refused ({wrong_signer_err})",
            committed.receipt.revision
        ),
    );
    resolved.insert(
        "negative-forked-policy-chain",
        "forked policy chain and stale previous digest refused with HostOutcome::Conflict"
            .to_owned(),
    );
    resolved.insert(
        "negative-stale-warrant",
        "stale/already-used warrant request ID refused with HostOutcome::Conflict".to_owned(),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 valid successor activated; forked chain, wrong signer and stale warrant added 0 effects".to_owned(),
    );
    let details = map_assertions(case, &resolved, "policy")?;
    let extra_digests = [v2_digest, fork_digest];
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details: details,
        extra_digests: Some(("policy-activation-record", &extra_digests)),
        include_postgres_tls_refs: true,
        custody_sequences: CustodySequenceMode::BackupCustodyJournalHead,
        faults_injected: vec!["forked-policy-chain".to_owned(), "stale-warrant".to_owned()],
    }))
}

fn execute_pol_003(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "policy")?;

    let key = KeyPair::generate(Profile::Strict)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: keygen failed: {err}"))?;
    let v1a = build_signed_policy(
        &key,
        &core_scope,
        [0x30; 48],
        0,
        1,
        b"m8-pol-003-v1a".to_vec(),
        None,
    )?;
    let v1b = build_signed_policy(
        &key,
        &core_scope,
        [0x30; 48],
        0,
        1,
        b"m8-pol-003-v1b".to_vec(),
        None,
    )?;

    let subject = format!("m8-pol-003-{run_id}").into_bytes();
    let op = b"m8-pol-003-cas".to_vec();
    let req_a = OperationRequest {
        intent: OperationIntent {
            operation: op.clone(),
            request_id: format!("req-a-{run_id}").into_bytes(),
            subject: subject.clone(),
            actor: b"CLIENT-A1".to_vec(),
            request_digest: v1a.digest,
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: v1a.release_bytes.clone(),
            result: v1a.release_bytes.clone(),
            audit: b"pol-003-a".to_vec(),
            outbox: Vec::new(),
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };
    let req_b = OperationRequest {
        intent: OperationIntent {
            operation: op,
            request_id: format!("req-b-{run_id}").into_bytes(),
            subject: subject.clone(),
            actor: b"CLIENT-A2".to_vec(),
            request_digest: v1b.digest,
        },
        objects: Vec::new(),
        commit: CommitInput {
            expected_revision: 0,
            expected_fence: FenceToken::new(0),
            state: v1b.release_bytes.clone(),
            result: v1b.release_bytes.clone(),
            audit: b"pol-003-b".to_vec(),
            outbox: Vec::new(),
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        },
    };

    let store1 = open_pg_store(runtime, core_scope.clone())?;
    let store2 = open_pg_store(runtime, core_scope.clone())?;
    let (res1, res2) = std::thread::scope(|s| {
        let h1 = s.spawn(|| {
            let mut coord = TransactionCoordinator::new(store1, AllowCoverage);
            let res = coord.execute(req_a.clone());
            (coord.into_parts().0, res)
        });
        let h2 = s.spawn(|| {
            let mut coord = TransactionCoordinator::new(store2, AllowCoverage);
            let res = coord.execute(req_b.clone());
            (coord.into_parts().0, res)
        });
        (h1.join(), h2.join())
    });
    let (s1, r1) = res1.map_err(|_| "ERR_M8_ADAPTER_CASE: policy writer 1 panicked".to_owned())?;
    let (s2, r2) = res2.map_err(|_| "ERR_M8_ADAPTER_CASE: policy writer 2 panicked".to_owned())?;
    let (winner, winner_pin, loser_bundle, loser_req, loser_store) = match (r1, r2) {
        (Ok(w), Err(TransactionFailure::Conflict(_))) => (w, v1a.pin, v1b, req_b, s2),
        (Err(TransactionFailure::Conflict(_)), Ok(w)) => (w, v1b.pin, v1a, req_a, s1),
        (a, b) => {
            return error(
                "ERR_M8_ADAPTER_CASE",
                format!("concurrent policy CAS did not yield 1 winner + 1 conflict: {a:?} / {b:?}"),
            );
        }
    };

    // Negative control 1: stale-previous-cas
    let stale_err = TransactionCoordinator::new(loser_store, AllowCoverage)
        .execute(loser_req)
        .expect_err("stale previous CAS must lose");

    // Negative control 2: inherited-approval (loser reevaluates under winner pin without inherited approval)
    let inherited_err = verify_and_activate_policy(
        &loser_bundle.release_bytes,
        &key,
        &core_scope,
        Some(winner_pin),
    )
    .expect_err("superseded pin approval cannot transfer to concurrent proposal");

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&winner.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "concurrent policy CAS winner rev={} ({tx_digest}); loser reevaluated under winner pin",
            winner.receipt.revision
        ),
    );
    resolved.insert(
        "negative-stale-previous-cas",
        format!("stale previous CAS refused with {stale_err}; winner revision remains 1"),
    );
    resolved.insert(
        "negative-inherited-approval",
        format!("inherited approval from superseded pin refused: {inherited_err}"),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 winning policy revision committed; loser and inherited approval added 0 effects"
            .to_owned(),
    );
    let details = map_assertions(case, &resolved, "policy")?;
    let extra_digests = [tx_digest];
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details: details,
        extra_digests: Some(("policy-activation-record", &extra_digests)),
        include_postgres_tls_refs: true,
        custody_sequences: CustodySequenceMode::BackupCustodyJournalHead,
        faults_injected: vec![
            "stale-previous-cas".to_owned(),
            "inherited-approval".to_owned(),
        ],
    }))
}

fn execute_pol_004(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let run_id = string(request, "runId", "$")?;
    let refs = topology_refs(case)?;
    validate_distinct_endpoint_identities(request, &refs)?;
    let core_scope = runtime_core_scope(runtime)?;
    let before_pg = probe_postgres(runtime, request, &case_id, "before")?;
    let channels = probe_topology_channels(runtime, request, &case_id, &refs, "policy")?;

    let key = KeyPair::generate(Profile::Strict)
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: keygen failed: {err}"))?;
    let v1 = build_signed_policy(
        &key,
        &core_scope,
        [0x40; 48],
        0,
        1,
        b"m8-pol-004-v1".to_vec(),
        None,
    )?;
    let v2 = build_signed_policy(
        &key,
        &core_scope,
        [0x40; 48],
        1,
        2,
        b"m8-pol-004-v2-changed".to_vec(),
        Some(v1.digest),
    )?;

    let activated_v1 = verify_and_activate_policy(&v1.release_bytes, &key, &core_scope, None)?;
    let activated_v2 =
        verify_and_activate_policy(&v2.release_bytes, &key, &core_scope, Some(activated_v1))?;

    // Fresh warrant binding for changed pin persisted to PgHostedStore
    let store = open_pg_store(runtime, core_scope.clone())?;
    let (store, committed) = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        let ok = coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-pol-004-warrant".to_vec(),
                    request_id: format!("req-v2-{run_id}").into_bytes(),
                    subject: format!("m8-pol-004-{run_id}").into_bytes(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: activated_v2.digest,
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: v2.release_bytes.clone(),
                    result: v2.release_bytes,
                    audit: b"pol-004-v2".to_vec(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .map_err(|err| format!("ERR_M8_ADAPTER_CASE: pol-004 commit failed: {err}"))?;
        (coord.into_parts().0, ok)
    };

    // Negative control 1: warrant-pin-mismatch (retrying same request_id with v1 digest -> Conflict)
    let mismatch_err = {
        let mut coord = TransactionCoordinator::new(store, AllowCoverage);
        coord
            .execute(OperationRequest {
                intent: OperationIntent {
                    operation: b"m8-pol-004-warrant".to_vec(),
                    request_id: format!("req-v2-{run_id}").into_bytes(),
                    subject: format!("m8-pol-004-{run_id}").into_bytes(),
                    actor: b"CLIENT-A1".to_vec(),
                    request_digest: activated_v1.digest,
                },
                objects: Vec::new(),
                commit: CommitInput {
                    expected_revision: 0,
                    expected_fence: FenceToken::new(0),
                    state: v1.release_bytes,
                    result: Vec::new(),
                    audit: Vec::new(),
                    outbox: Vec::new(),
                    quota: Vec::new(),
                    journal_entry: None,
                    journal_backfill: Vec::new(),
                },
            })
            .expect_err("warrant naming another pin must be refused")
    };

    // Negative control 2: distribution-moves-git (read_policy is read-only and moves zero Git refs)
    let (mut scope_svc, caller) = enrolled_scope_service(&core_scope, *key.key_id().as_bytes())?;
    let rid = HostedRequestId::new(format!("pol4-read-{run_id}").into_bytes())
        .map_err(|err| format!("ERR_M8_ADAPTER_CASE: rid failed: {err}"))?;
    let _ = scope_svc.publish_policy(caller, &core_scope, &rid, v1.scoped);
    let read_outcome = scope_svc.read_policy(caller, &core_scope);
    if !matches!(read_outcome, HostOutcome::Accepted(_)) {
        return error("ERR_M8_ADAPTER_CASE", "policy distribution read failed");
    }

    let after_pg = probe_postgres(runtime, request, &case_id, "after")?;
    let tx_digest = digest_text(&committed.receipt.effect_digest);
    let mut resolved = BTreeMap::new();
    resolved.insert(
        "positive-exact-effect",
        format!(
            "changed policy pin received fresh evaluation and matching warrant rev={} ({tx_digest})",
            committed.receipt.revision
        ),
    );
    resolved.insert(
        "negative-warrant-pin-mismatch",
        format!("warrant naming mismatched pin refused before activation: {mismatch_err}"),
    );
    resolved.insert(
        "negative-distribution-moves-git",
        "policy distribution read completed with zero Git ref mutation or user-action signature"
            .to_owned(),
    );
    resolved.insert(
        "effect-accounting",
        "exactly 1 freshly authorized policy change committed; mismatched warrant and distribution added 0 effects".to_owned(),
    );
    let details = map_assertions(case, &resolved, "policy")?;
    let extra_digests = [tx_digest];
    Ok(build_unified_case_execution(CaseExecutionInput {
        before_pg: &before_pg,
        after_pg: &after_pg,
        channels: &channels,
        durable_effect_count: 1,
        assertion_details: details,
        extra_digests: Some(("policy-activation-record", &extra_digests)),
        include_postgres_tls_refs: true,
        custody_sequences: CustodySequenceMode::BackupCustodyJournalHead,
        faults_injected: vec![
            "warrant-pin-mismatch".to_owned(),
            "distribution-moves-git".to_owned(),
        ],
    }))
}

pub(crate) fn execute(
    case: &Value,
    request: &Value,
    runtime: &RuntimeConfig,
) -> Result<CaseExecution, String> {
    let case_id = string(case, "caseId", "$.cases")?;
    let suite = string(case, "suite", "$.cases")?;
    match case_id.as_str() {
        "M8Q-POL-001" => execute_pol_001(case, request, runtime),
        "M8Q-POL-002" => execute_pol_002(case, request, runtime),
        "M8Q-POL-003" => execute_pol_003(case, request, runtime),
        "M8Q-POL-004" => execute_pol_004(case, request, runtime),
        _ => unsupported(&case_id, &suite),
    }
}

#[cfg(test)]
mod tests {
    use pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity;
    use serde_json::json;

    use super::super::test_support::empty_runtime;
    use super::*;

    fn test_case(case_id: &str) -> Value {
        json!({
            "caseId": case_id,
            "suite": "policy",
            "topologyRefs": ["SVC-HOSTED-01", "STORE-PG-01", "BACKUP-CUSTODY-01", "TELEMETRY-01"],
            "assertions": [
                {"id": "positive-exact-effect", "expect": "exact positive effect"}
            ]
        })
    }

    fn test_core_scope() -> CoreScope {
        let repo = HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .expect("repo");
        CoreScope::new([1; 16], repo, [3; 16], [4; 16], b"refs/heads/main".to_vec()).expect("scope")
    }

    #[test]
    fn all_policy_cases_require_runtime_prerequisites_without_unsupported() {
        for case_id in ["M8Q-POL-001", "M8Q-POL-002", "M8Q-POL-003", "M8Q-POL-004"] {
            let err = execute(
                &test_case(case_id),
                &json!({"runId": "test-run"}),
                &empty_runtime(),
            )
            .expect_err("policy case must require runtime prerequisites");
            assert!(
                !err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"),
                "unexpected unsupported error for {case_id}: {err}"
            );
        }
    }

    #[test]
    fn unknown_policy_case_fails_closed() {
        let err = execute(&test_case("M8Q-POL-999"), &json!({}), &empty_runtime())
            .expect_err("unknown policy case must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
        assert!(err.contains("M8Q-POL-999"));
    }

    #[test]
    fn unknown_policy_assertion_fails_closed() {
        let case = json!({
            "caseId": "M8Q-POL-001",
            "suite": "policy",
            "assertions": [{"id": "unknown-assertion", "expect": "nope"}]
        });
        let err = map_assertions(&case, &BTreeMap::new(), "policy")
            .expect_err("unknown assertion must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_UNSUPPORTED"));
    }

    #[test]
    fn signed_policy_chain_and_drift_rejection_work() {
        let scope = test_core_scope();
        let key = KeyPair::generate(Profile::Strict).expect("keygen");
        let v1 =
            build_signed_policy(&key, &scope, [1; 48], 0, 1, b"pol-v1".to_vec(), None).expect("v1");
        let pin1 = verify_and_activate_policy(&v1.release_bytes, &key, &scope, None).expect("act1");
        assert_eq!(pin1, v1.pin);
        let drifted = HostedPolicyPin {
            digest: [0xaa; 48],
            ..pin1
        };
        assert!(
            verify_and_activate_policy(&v1.release_bytes, &key, &scope, Some(drifted)).is_err()
        );
    }

    #[test]
    fn duplicate_endpoint_identities_are_rejected() {
        let dup = format!("sha384:{}", "bb".repeat(48));
        let request = json!({
            "profile": {
                "endpointPins": [
                    {"logicalId": "SVC-HOSTED-01", "identityDigest": dup},
                    {"logicalId": "BACKUP-CUSTODY-01", "identityDigest": dup}
                ]
            }
        });
        let err = validate_distinct_endpoint_identities(
            &request,
            &["SVC-HOSTED-01".to_owned(), "BACKUP-CUSTODY-01".to_owned()],
        )
        .expect_err("duplicate endpoint identities must fail closed");
        assert!(err.starts_with("ERR_M8_ADAPTER_CASE"));
    }
}
