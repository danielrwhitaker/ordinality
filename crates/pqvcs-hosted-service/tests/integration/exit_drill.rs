//! Targeted M7-2.2 durable lifecycle tests. All timestamps are logical fixture
//! time; no test sleeps or reads a wall clock.

use pqvcs_hosted_service::LifecycleWorker;
use pqvcs_server_hosted::hosted_archive::decode_export_package;
use pqvcs_server_hosted::hosted_exit::{
    evaluate_exit_access, exit_deadlines, verify_export_portable, BackupKeyErasure,
    CustodyCopyLedger, ExitAccess, HostedCopyClass, TrustedServiceTime,
};
use pqvcs_server_hosted::hosted_scope::{HostOutcome, HostedCaller};
use pqvcs_wire::hosted_enrollment::HostedGrant;

use crate::support::exit_harness::{
    admitted_exit_terms, artifact_from, default_exit_client_grants, exit_fixture, retain_at,
    EXIT_CANCEL_EXPORT_LONG, EXIT_CANCEL_EXPORT_SHORT, EXIT_EXPORTER, EXIT_NOW, EXIT_RETENTION,
};
use crate::support::test_store::{input, produced, request, worker, CLIENT};

#[test]
fn m7exit_cutoff_before_expiry_exit_drill() {
    let mut fixture = exit_fixture(1, EXIT_CANCEL_EXPORT_SHORT, default_exit_client_grants());
    let terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_SHORT);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    assert_eq!(expiry, EXIT_NOW + EXIT_RETENTION);

    let export = artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("exit-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let decoded = decode_export_package(&export.bytes).unwrap();
    assert_eq!(decoded.proof_ids, vec![receipt.proof_id]);
    assert_eq!(decoded.proof_sets.len(), 1);
    assert_eq!(decoded.proof_sets[0].objects.len(), input.objects.len() + 1);

    let initial = artifact_from(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("exit-export"),
                1_020,
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(initial.bytes, export.bytes);
    let mut chunks = initial.bytes.chunks(97);
    let mut portable_bytes = chunks.next().unwrap().to_vec();

    assert!(matches!(
        fixture
            .scopes
            .revoke_grant(
                fixture.admin,
                &fixture.scope,
                &request("exit-revoke-exporter"),
                CLIENT,
                HostedGrant::Exporter
            )
            .unwrap(),
        HostOutcome::Accepted(_)
    ));
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("exit-export"),
                1_030,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("exit-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 1_200);
    let second_exporter = HostedCaller::enrolled(fixture.scope.team_id, EXIT_EXPORTER);

    // A queued creation request after cancellation is new paid work, even when
    // the surviving exit window still permits download of the frozen artifact.
    assert!(matches!(
        worker
            .create_export(
                second_exporter,
                &request("exit-queued-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_101,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));

    // Simulate service shutdown and restart before the resumed chunk. Only the
    // previously frozen artifact is downloaded; no replacement export is made.
    let restarted_store = worker.store_mut().clone();
    let mut restarted = LifecycleWorker::new(restarted_store);
    let resumed_artifact = artifact_from(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                cancel.export_cutoff_ms,
                &fixture.scopes,
            )
            .unwrap(),
    );
    assert_eq!(resumed_artifact.bytes, export.bytes);
    for chunk in resumed_artifact.bytes.chunks(97).skip(1) {
        portable_bytes.extend_from_slice(chunk);
    }
    assert_eq!(portable_bytes, export.bytes);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(cancel.export_cutoff_ms),
            expiry,
            Some(cancel.export_cutoff_ms),
        ),
        ExitAccess::Permitted
    );
    assert!(matches!(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                cancel.export_cutoff_ms + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::DenyScope
    ));
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::Unknown,
            expiry,
            Some(cancel.export_cutoff_ms),
        ),
        ExitAccess::TimeUnavailable
    );

    let trust_anchors = &produced().trust_anchors;
    let replay = verify_export_portable(&portable_bytes, trust_anchors).unwrap();
    assert_eq!(replay.proof_count, 1);
    assert_eq!(replay.proof_ids, vec![receipt.proof_id]);
    assert!(matches!(
        verify_export_portable(
            &portable_bytes,
            &pqvcs_server_proofs::change_proof::ProofTrustAnchors::empty(),
        ),
        Err(pqvcs_server_hosted::hosted_exit::HostedExitError::PortableReplayRefused(_))
    ));
    let mut altered = portable_bytes.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert!(verify_export_portable(&altered, trust_anchors).is_err());
    let truncated = &portable_bytes[..portable_bytes.len() - 1];
    assert!(verify_export_portable(truncated, trust_anchors).is_err());

    // Negative cryptographic replay checks against the real exported package:
    // 1. Untrusted signer key must be refused.
    let other_kp = pqvcs_kernel_primitives::crypto::KeyPair::generate(
        pqvcs_kernel_primitives::crypto::Profile::Strict,
    )
    .unwrap();
    let wrong_anchors = pqvcs_server_proofs::change_proof::ProofTrustAnchors::new(vec![
        pqvcs_server_proofs::change_proof::TrustedProofKey::new(
            other_kp.public().alg().id().to_vec(),
            other_kp.public().encode(),
        )
        .unwrap(),
    ])
    .unwrap()
    .with_verifier(pqvcs_hosted_service::kernel_proof_verifier());
    assert!(matches!(
        verify_export_portable(&portable_bytes, &wrong_anchors),
        Err(pqvcs_server_hosted::hosted_exit::HostedExitError::PortableReplayRefused(_))
    ));

    // Helper to re-encode a DecodedExport with optional proof mutation or evaluation_time_ms.
    let reencode_export = |decoded: &pqvcs_server_hosted::hosted_archive::DecodedExport,
                           eval_time_override: Option<Option<u64>>,
                           forged_proof: Option<&[u8]>|
     -> Vec<u8> {
        use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64};
        use pqvcs_server_hosted::hosted_archive::{ArchiveObjectKind, EXPORT_PACKAGE_TAG};
        use pqvcs_server_proofs::change_proof::{decode, projected_envelope_digest, sha384};

        let mut out = Vec::new();
        out.extend_from_slice(EXPORT_PACKAGE_TAG);
        put_u64(&mut out, decoded.export_revision);
        put_n(&mut out, decoded.proof_sets.len()).unwrap();
        for proof_set in &decoded.proof_sets {
            let eval_time = eval_time_override.unwrap_or(proof_set.evaluation_time_ms);
            let (proof_id, proof_digest) = if let Some(new_proof) = forged_proof {
                let env = decode(new_proof).unwrap();
                (sha384(new_proof), projected_envelope_digest(&env).unwrap())
            } else {
                (proof_set.proof_id, proof_set.proof_digest)
            };
            proof_set.scope.encode(&mut out).unwrap();
            put_b(&mut out, &proof_set.target).unwrap();
            put_b(&mut out, &proof_id).unwrap();
            put_b(&mut out, &proof_digest).unwrap();
            put_u64(&mut out, 1);
            put_u64(&mut out, u64::from(eval_time.is_some()));
            put_u64(&mut out, eval_time.unwrap_or(0));
            put_n(&mut out, proof_set.object_roots.len()).unwrap();
            for root in &proof_set.object_roots {
                put_b(&mut out, root.as_bytes()).unwrap();
            }
            put_n(&mut out, proof_set.objects.len()).unwrap();
            for obj in &proof_set.objects {
                put_u64(&mut out, obj.kind.code());
                put_u64(&mut out, obj.class.code());
                if obj.kind == ArchiveObjectKind::Proof
                    && let Some(new_proof) = forged_proof
                {
                    put_b(&mut out, &proof_id).unwrap();
                    put_b(&mut out, obj.name.as_bytes()).unwrap();
                    put_b(&mut out, new_proof).unwrap();
                    continue;
                }
                put_b(&mut out, &obj.object_id).unwrap();
                put_b(&mut out, obj.name.as_bytes()).unwrap();
                put_b(&mut out, &obj.bytes).unwrap();
            }
        }
        out
    };

    let decoded_export =
        pqvcs_server_hosted::hosted_archive::decode_export_package(&portable_bytes).unwrap();

    // 2. Missing evaluation_time_ms must be refused.
    let missing_time_export = reencode_export(&decoded_export, Some(None), None);
    assert!(matches!(
        verify_export_portable(&missing_time_export, trust_anchors),
        Err(
            pqvcs_server_hosted::hosted_exit::HostedExitError::PortableReplayRefused(
                "ERR_M7_PORTABLE_TIME_MISSING"
            )
        )
    ));

    // 3. Forged proof with zeroed Authorization.signature.bytes (record kind 6, field 12)
    //    and recomputed structural digests must be refused.
    let orig_proof_bytes = &decoded_export.proof_sets[0]
        .objects
        .iter()
        .find(|o| o.kind == pqvcs_server_hosted::hosted_archive::ArchiveObjectKind::Proof)
        .unwrap()
        .bytes;
    let mut forged = pqvcs_server_proofs::change_proof::decode(orig_proof_bytes).unwrap();
    {
        let auth = forged
            .records
            .iter_mut()
            .find(|r| r.kind == pqvcs_server_proofs::change_proof::RecordKind::Authorization)
            .unwrap();
        let sig = auth.fields.iter_mut().find(|f| f.id == 12).unwrap();
        let len = match &sig.value {
            pqvcs_server_proofs::change_proof::PccValue::Bytes(bytes) => bytes.len(),
            other => panic!("expected signature bytes, got {other:?}"),
        };
        assert!(len > 0);
        sig.value = pqvcs_server_proofs::change_proof::PccValue::Bytes(vec![0u8; len]);
    }
    let digests =
        pqvcs_server_proofs::change_proof::recompute_proof_digests(&forged, None).unwrap();
    {
        let auth = forged
            .records
            .iter_mut()
            .find(|r| r.kind == pqvcs_server_proofs::change_proof::RecordKind::Authorization)
            .unwrap();
        auth.fields.iter_mut().find(|f| f.id == 16).unwrap().value =
            pqvcs_server_proofs::change_proof::PccValue::Bytes(digests.authorization.to_vec());
    }
    {
        let result = forged
            .records
            .iter_mut()
            .find(|r| r.kind == pqvcs_server_proofs::change_proof::RecordKind::Result)
            .unwrap();
        result.fields.iter_mut().find(|f| f.id == 10).unwrap().value =
            pqvcs_server_proofs::change_proof::PccValue::Bytes(digests.authorization.to_vec());
    }
    let forged_bytes = pqvcs_server_proofs::change_proof::encode(&forged).unwrap();
    let mut forged = pqvcs_server_proofs::change_proof::decode(&forged_bytes).unwrap();
    let env_digest = pqvcs_server_proofs::change_proof::projected_envelope_digest(&forged).unwrap();
    {
        let result = forged
            .records
            .iter_mut()
            .find(|r| r.kind == pqvcs_server_proofs::change_proof::RecordKind::Result)
            .unwrap();
        result.fields.iter_mut().find(|f| f.id == 6).unwrap().value =
            pqvcs_server_proofs::change_proof::PccValue::Bytes(env_digest.to_vec());
    }
    let forged_bytes = pqvcs_server_proofs::change_proof::encode(&forged).unwrap();
    let forged_export = reencode_export(&decoded_export, None, Some(&forged_bytes));
    assert!(matches!(
        verify_export_portable(&forged_export, trust_anchors),
        Err(
            pqvcs_server_hosted::hosted_exit::HostedExitError::PortableReplayRefused(
                "ERR_PCC_ACTION_SIGNATURE_INVALID"
            )
        )
    ));

    let deadlines = exit_deadlines(EXIT_NOW, EXIT_RETENTION, Some(1_100), 100, 10, 20).unwrap();
    assert_eq!(deadlines.expires_at_ms, expiry);
    assert_eq!(deadlines.cancellation_cutoff_ms, Some(1_200));
    assert_eq!(deadlines.backup_deadline_ms, expiry + 20);
    let mut ledger = CustodyCopyLedger::default();
    for (index, class) in HostedCopyClass::ALL.iter().copied().enumerate() {
        let custodian: &[u8] = if class == HostedCopyClass::Backup {
            b"backup-custodian"
        } else {
            b"data-custodian"
        };
        ledger
            .record_copy(class, custodian, format!("copy-{index}").as_bytes())
            .unwrap();
    }

    let early = restarted
        .run_purge(&request("exit-purge-equality"), &fixture.scope, expiry)
        .unwrap();
    assert!(
        matches!(early, HostOutcome::Accepted(ref report) if report.purged_proof_ids.is_empty())
    );
    assert!(restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));

    let markers = terms.permitted_residual_markers.clone();
    assert!(ledger
        .purge_after_expiry(TrustedServiceTime::at(expiry), expiry, &markers)
        .is_err());
    let purge_report = ledger
        .purge_after_expiry(TrustedServiceTime::at(expiry + 1), expiry, &markers)
        .unwrap();
    assert_eq!(
        purge_report.class_outcomes.len(),
        HostedCopyClass::ALL.len()
    );
    assert!(!ledger.residuals_only());
    let backup_evidence = ledger
        .retire_backups(
            TrustedServiceTime::at(deadlines.backup_deadline_ms),
            deadlines.backup_deadline_ms,
            BackupKeyErasure::VerifiablePerItem,
            true,
        )
        .unwrap();
    assert_eq!(
        backup_evidence.custodians,
        vec![b"backup-custodian".to_vec()]
    );
    assert!(ledger.residuals_only());

    let purged = restarted
        .run_purge(&request("exit-purge-late"), &fixture.scope, expiry + 1)
        .unwrap();
    assert!(matches!(purged, HostOutcome::Accepted(ref report)
        if report.purged_proof_ids == vec![receipt.proof_id] && report.purged_exports == 1));
    assert!(!restarted
        .store_mut()
        .archive
        .is_published(&fixture.scope, receipt.proof_id));
    assert!(!matches!(
        restarted
            .download_export(
                second_exporter,
                &fixture.scope,
                &request("exit-export"),
                expiry + 2,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
    ));
}

#[test]
fn m7exit_expiry_before_cutoff_exact_and_plus_one_millisecond() {
    let fixture = exit_fixture(2, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let _terms = admitted_exit_terms(&fixture.scope, EXIT_CANCEL_EXPORT_LONG);
    let input = input(&fixture.scope);
    let mut worker = worker();
    let receipt = retain_at(&mut worker, &fixture, &input, EXIT_NOW);
    let expiry = receipt.expires_at_ms;
    artifact_from(
        worker
            .create_export(
                fixture.client,
                &request("long-export"),
                &fixture.scope,
                &[receipt.proof_id],
                1_010,
                &fixture.scopes,
            )
            .unwrap(),
    );
    let cancel = worker
        .cancel_exports(
            fixture.admin,
            &request("long-cancel"),
            &fixture.scope,
            1_100,
            &fixture.scopes,
        )
        .unwrap();
    let HostOutcome::Accepted(cancel) = cancel else {
        panic!("cancel failed: {cancel:?}")
    };
    assert_eq!(cancel.export_cutoff_ms, 2_100);
    assert!(expiry < cancel.export_cutoff_ms);
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(expiry),
            expiry,
            Some(cancel.export_cutoff_ms)
        ),
        ExitAccess::Permitted
    );
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("long-export"),
                expiry,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::InertRetry(_)
    ));
    assert_eq!(
        evaluate_exit_access(
            TrustedServiceTime::at(expiry + 1),
            expiry,
            Some(cancel.export_cutoff_ms)
        ),
        ExitAccess::RetentionExpired
    );
    assert!(matches!(
        worker
            .download_export(
                fixture.client,
                &fixture.scope,
                &request("long-export"),
                expiry + 1,
                &fixture.scopes,
            )
            .unwrap(),
        HostOutcome::RetentionExpired
    ));
}
