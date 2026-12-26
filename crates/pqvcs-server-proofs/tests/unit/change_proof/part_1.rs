use super::*;

#[test]
fn required_witness_reconciliation_missing_and_stale_mutants_fail_closed() {
    assert_eq!(
        check_witness_intake_reconciliation(&[], None)
            .unwrap_err()
            .code,
        RefusalCode::PccWitnessRequired
    );

    let stale = ProtectedWriteEvaluation {
        decision:
            pqvcs_server_proofs::witness_intake_reconciliation::ProtectedWriteDecision::Refused,
        pair_clock: ReconciliationClockStatus::Stale,
        obligation_clock: ReconciliationClockStatus::Affirmative,
        check_clock: ReconciliationClockStatus::Affirmative,
        witness_check_intersection_size: Some(2),
        refusals: vec![ProtectedWriteRefusal::PairClockStale],
    };
    assert_eq!(
        check_witness_intake_reconciliation(b"exact-state", Some(&stale))
            .unwrap_err()
            .code,
        RefusalCode::PccWitnessStale
    );

    let insufficient = ProtectedWriteEvaluation {
        pair_clock: ReconciliationClockStatus::Affirmative,
        check_clock: ReconciliationClockStatus::Affirmative,
        refusals: vec![ProtectedWriteRefusal::QuorumIntersectionUnknown],
        ..stale
    };
    assert_eq!(
        check_witness_intake_reconciliation(b"exact-state", Some(&insufficient))
            .unwrap_err()
            .code,
        RefusalCode::PccWitnessIntersectionInsufficient
    );
}

#[test]
fn constructed_proposal_digest_is_canonical_and_excludes_the_digest_field() {
    let fields = ProposalRecordFields {
        change_id: id48(0x11),
        parent_ids: vec![id48(0x21)],
        paths: vec![b"docs/proof.txt".to_vec()],
        input_object_ids: vec![id48(0x31)],
        output_object_ids: vec![id48(0x41)],
        intent_digest: id48(0x51),
        agent_run_id: vec![7; 16],
        delegation_id: id48(0x61),
        proposal_digest: vec![0; 48],
    };
    let unsigned = proposal_record(fields.clone()).unwrap();
    let digest = proposal_digest(&unsigned).unwrap();
    assert_ne!(digest, [0; 48]);
    let mut signed_fields = fields;
    signed_fields.proposal_digest = digest.to_vec();
    let signed = proposal_record(signed_fields).unwrap();
    assert_eq!(proposal_digest(&signed).unwrap(), digest);

    let mut reordered = signed.clone();
    reordered.fields.reverse();
    assert!(proposal_digest(&reordered).is_err());
}

#[test]
fn constructed_repository_record_uses_the_closed_field_schema() {
    let record = repository_record(RepositoryRecordFields {
        authority_domain: vec![1; 16],
        repository_id: vec![2; 16],
        authority_journal_id: vec![3; 16],
        target_log_id: vec![4; 16],
        previous_revision: id48(0x11),
        previous_view: id48(0x12),
        previous_tree: id48(0x13),
        previous_log_position: 41,
        git_present: false,
        git_object_format: Vec::new(),
        git_branch: Vec::new(),
        git_head: Vec::new(),
        git_mapping_record: Vec::new(),
        git_ordinal_revision: Vec::new(),
        git_conversion: Vec::new(),
    })
    .unwrap();
    assert_eq!(record.kind, RecordKind::Repository);
    assert_eq!(record.fields.len(), REPOSITORY_FIELDS.len());
}

#[test]
fn constructed_integration_digest_is_canonical_and_excludes_the_digest_field() {
    let fields = IntegrationRecordFields {
        merge_engine_id: MERGE_ENGINE_ID.to_vec(),
        merge_engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![id48(0x21)],
        base_tree: id48(0x31),
        main_tree: id48(0x32),
        source_tree: id48(0x33),
        conflict_set: Vec::new(),
        integrated_tree: id48(0x34),
        integrated_result_id: id48(0x35),
        integration_digest: vec![0; 48],
    };
    let unsigned = integration_record(fields.clone()).unwrap();
    let digest = integration_digest(&unsigned).unwrap();
    assert_ne!(digest, [0; 48]);
    let mut signed_fields = fields;
    signed_fields.integration_digest = digest.to_vec();
    let signed = integration_record(signed_fields).unwrap();
    assert_eq!(integration_digest(&signed).unwrap(), digest);

    let mut reordered = signed.clone();
    reordered.fields.reverse();
    assert!(integration_digest(&reordered).is_err());
}

#[test]
fn capture_integration_replays_merge_and_binds_exact_evidence() {
    let policy = integration_policy();
    let base_tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
    let main_tree = base_tree.clone();
    let source_tree =
        integration_snapshot(vec![(b"a.txt", integration_blob(2, b"base\nsource\n"))]);
    let base_id = id48(0x61);
    let bases = vec![BaseSnapshot {
        entry_id: base_id.clone(),
        tree: base_tree,
    }];
    let recomputed = vec![base_id.clone()];
    let result_id = id48(0x62);
    let hasher = TestIntegrationTreeHash;

    let captured = capture_integration(integration_capture_input(
        &bases,
        &main_tree,
        &source_tree,
        &policy,
        &recomputed,
        &result_id,
        &hasher,
        MERGE_ENGINE_VERSION,
    ))
    .unwrap();

    assert_eq!(captured.record.kind, RecordKind::Integration);
    assert_eq!(captured.record.bytes(1), Some(MERGE_ENGINE_ID));
    assert_eq!(
        captured.record.uint(2),
        Some(u64::from(MERGE_ENGINE_VERSION))
    );
    assert_eq!(captured.record.bytes_list(3), Some(recomputed.as_slice()));
    assert_eq!(captured.record.bytes_list(7), Some(&[][..]));
    assert_eq!(captured.maximal_bases, recomputed);
    assert_eq!(captured.base_tree, captured.main_tree);
    assert_ne!(captured.source_tree, captured.integrated_tree);
    assert_eq!(captured.integrated_result_id, result_id);
    assert_eq!(
        &integration_digest(&captured.record).unwrap()[..],
        captured.record.bytes(I_DIGEST).unwrap()
    );
    let MergeOutcome::Merged(tree) = &captured.outcome else {
        panic!("expected merged outcome");
    };
    assert_eq!(
        tree.get(b"a.txt").unwrap().bytes,
        b"base\nsource\n".to_vec()
    );

    let evaluation = captured.evaluation();
    assert_eq!(evaluation.maximal_bases, captured.maximal_bases);
    assert_eq!(evaluation.integrated_tree, captured.integrated_tree);
    assert!(matches!(evaluation.outcome, MergeOutcome::Merged(_)));
}

#[test]
fn capture_integration_refuses_conflict_before_any_accepted_record() {
    let policy = integration_policy();
    let base_tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
    let main_tree = integration_snapshot(vec![(b"a.txt", integration_blob(2, b"main\n"))]);
    let source_tree = integration_snapshot(vec![(b"a.txt", integration_blob(3, b"source\n"))]);
    let base_id = id48(0x63);
    let bases = vec![BaseSnapshot {
        entry_id: base_id.clone(),
        tree: base_tree,
    }];
    let recomputed = vec![base_id];
    let result_id = id48(0x64);
    let hasher = TestIntegrationTreeHash;

    let error = capture_integration(integration_capture_input(
        &bases,
        &main_tree,
        &source_tree,
        &policy,
        &recomputed,
        &result_id,
        &hasher,
        MERGE_ENGINE_VERSION,
    ))
    .unwrap_err();
    assert_eq!(error.refusal.code, RefusalCode::PccMergeConflict);
    assert_eq!(error.refusal.field, "integration.conflictSet");
    assert_eq!(error.conflict_set.len(), 1);
    let conflict = MergeConflictObject::decode(&error.conflict_set[0]).unwrap();
    assert_eq!(conflict.path, b"a.txt".to_vec());
    assert_eq!(conflict.bases.len(), 1);
    assert_eq!(conflict.terms.len(), 3);
}

#[test]
fn integration_facts_distinguish_true_and_mutated_conflict_evidence() {
    let policy = integration_policy();
    let base_tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
    let main_tree = integration_snapshot(vec![(b"a.txt", integration_blob(2, b"main\n"))]);
    let source_tree = integration_snapshot(vec![(b"a.txt", integration_blob(3, b"source\n"))]);
    let base_id = id48(0x73);
    let bases = vec![BaseSnapshot {
        entry_id: base_id.clone(),
        tree: base_tree,
    }];
    let recomputed = vec![base_id];
    let result_id = id48(0x74);
    let hasher = TestIntegrationTreeHash;
    let capture_input = integration_capture_input(
        &bases,
        &main_tree,
        &source_tree,
        &policy,
        &recomputed,
        &result_id,
        &hasher,
        MERGE_ENGINE_VERSION,
    );
    let capture_error = capture_integration(capture_input.clone()).unwrap_err();
    let outcome = merge_base_set(capture_input.merge).unwrap();
    assert!(matches!(outcome, MergeOutcome::Conflict(_)));

    let mut envelope = positive_envelope();
    let facts = |envelope: &ProofEnvelope, conflict_set: Vec<Vec<u8>>| PccIntegrationEvaluation {
        engine_id: MERGE_ENGINE_ID.to_vec(),
        engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: record_field(envelope, RecordKind::Integration)
            .unwrap()
            .bytes_list(3)
            .unwrap()
            .to_vec(),
        base_tree: record_bytes(envelope, RecordKind::Integration, I_BASE_TREE),
        main_tree: record_bytes(envelope, RecordKind::Integration, 5),
        source_tree: record_bytes(envelope, RecordKind::Integration, 6),
        conflict_set,
        integrated_tree: record_bytes(envelope, RecordKind::Integration, I_INTEGRATED_TREE),
        integrated_result_id: record_bytes(
            envelope,
            RecordKind::Integration,
            I_INTEGRATED_RESULT_ID,
        ),
        outcome: &outcome,
    };

    replace_list(
        &mut envelope,
        RecordKind::Integration,
        7,
        vec![b"mutated-conflict".to_vec()],
    );
    let error = check_integration_facts(
        &envelope,
        &facts(&envelope, capture_error.conflict_set.clone()),
    )
    .unwrap_err();
    assert_eq!(error.code, RefusalCode::PccIntegrationMismatch);
    assert_eq!(error.field, "integration.conflictSet");

    replace_list(
        &mut envelope,
        RecordKind::Integration,
        7,
        capture_error.conflict_set.clone(),
    );
    let error = check_integration_facts(&envelope, &facts(&envelope, capture_error.conflict_set))
        .unwrap_err();
    assert_eq!(error.code, RefusalCode::PccMergeConflict);
    assert_eq!(error.field, "integration.conflictSet");
}

#[test]
fn capture_integration_refuses_stale_or_ambiguous_base_evidence() {
    let policy = integration_policy();
    let tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
    let base_id = id48(0x65);
    let bases = vec![BaseSnapshot {
        entry_id: base_id,
        tree: tree.clone(),
    }];
    let stale = vec![id48(0x66)];
    let result_id = id48(0x67);
    let hasher = TestIntegrationTreeHash;

    let error = capture_integration(integration_capture_input(
        &bases,
        &tree,
        &tree,
        &policy,
        &stale,
        &result_id,
        &hasher,
        MERGE_ENGINE_VERSION,
    ))
    .unwrap_err();
    assert_eq!(error.refusal.code, RefusalCode::PccMergeBaseAmbiguous);

    let empty: Vec<Vec<u8>> = Vec::new();
    let error = capture_integration(integration_capture_input(
        &[],
        &tree,
        &tree,
        &policy,
        &empty,
        &result_id,
        &hasher,
        MERGE_ENGINE_VERSION,
    ))
    .unwrap_err();
    assert_eq!(error.refusal.code, RefusalCode::PccMergeBaseAmbiguous);
}

#[test]
fn capture_integration_refuses_an_engine_version_mismatch() {
    let policy = integration_policy();
    let tree = integration_snapshot(vec![(b"a.txt", integration_blob(1, b"base\n"))]);
    let base_id = id48(0x68);
    let bases = vec![BaseSnapshot {
        entry_id: base_id.clone(),
        tree: tree.clone(),
    }];
    let recomputed = vec![base_id];
    let result_id = id48(0x69);
    let hasher = TestIntegrationTreeHash;

    let error = capture_integration(integration_capture_input(
        &bases,
        &tree,
        &tree,
        &policy,
        &recomputed,
        &result_id,
        &hasher,
        MERGE_ENGINE_VERSION + 1,
    ))
    .unwrap_err();
    assert_eq!(error.refusal.code, RefusalCode::PccMergeEngineMismatch);
}

#[test]
fn integration_facts_reject_a_colluding_wrong_engine_identity() {
    let mut envelope = positive_envelope();
    replace_bytes(
        &mut envelope,
        RecordKind::Integration,
        1,
        b"wrong-engine".to_vec(),
    );
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let facts = PccIntegrationEvaluation {
        engine_id: b"wrong-engine".to_vec(),
        engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: record_field(&envelope, RecordKind::Integration)
            .unwrap()
            .bytes_list(3)
            .unwrap()
            .to_vec(),
        base_tree: record_bytes(&envelope, RecordKind::Integration, I_BASE_TREE),
        main_tree: record_bytes(&envelope, RecordKind::Integration, 5),
        source_tree: record_bytes(&envelope, RecordKind::Integration, 6),
        conflict_set: Vec::new(),
        integrated_tree: record_bytes(&envelope, RecordKind::Integration, I_INTEGRATED_TREE),
        integrated_result_id: record_bytes(
            &envelope,
            RecordKind::Integration,
            I_INTEGRATED_RESULT_ID,
        ),
        outcome: &outcome,
    };
    let error = check_integration_facts(&envelope, &facts).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccMergeEngineMismatch);
}

#[test]
fn integration_facts_classify_stale_base_evidence_as_ambiguous() {
    let envelope = positive_envelope();
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let facts = PccIntegrationEvaluation {
        engine_id: MERGE_ENGINE_ID.to_vec(),
        engine_version: u64::from(MERGE_ENGINE_VERSION),
        maximal_bases: vec![id48(0x70)],
        base_tree: record_bytes(&envelope, RecordKind::Integration, I_BASE_TREE),
        main_tree: record_bytes(&envelope, RecordKind::Integration, 5),
        source_tree: record_bytes(&envelope, RecordKind::Integration, 6),
        conflict_set: Vec::new(),
        integrated_tree: record_bytes(&envelope, RecordKind::Integration, I_INTEGRATED_TREE),
        integrated_result_id: record_bytes(
            &envelope,
            RecordKind::Integration,
            I_INTEGRATED_RESULT_ID,
        ),
        outcome: &outcome,
    };
    let error = check_integration_facts(&envelope, &facts).unwrap_err();
    assert_eq!(error.code, RefusalCode::PccMergeBaseAmbiguous);
}

#[test]
fn storage_durable_acceptance_record_digest_is_canonical() {
    let fields = DurabilityRecordFields {
        operation_id: id48(0x21),
        operation_position: 184,
        object_ids: vec![vec![0x31; 48], vec![0x32; 48]],
        append_operation_id: id48(0x21),
        append_journal_sequence: 184,
        append_reread: id48(0x41),
        append_status: b"durable".to_vec(),
        generation_writer: id48(0x51),
        generation: 9,
        fence: 9,
        compared: true,
        data_sync: true,
        directory_sync: true,
        staged_reread: id48(0x61),
        published_reread: id48(0x62),
        durability_digest: vec![0; 48],
    };
    let unsigned = durability_record(fields.clone()).unwrap();
    assert_eq!(unsigned.kind, RecordKind::Durability);
    assert_eq!(unsigned.fields.len(), DURABILITY_FIELDS.len());
    let digest = durability_digest(&unsigned).unwrap();
    assert_ne!(digest, [0; 48]);

    let mut signed_fields = fields;
    signed_fields.durability_digest = digest.to_vec();
    let signed = durability_record(signed_fields).unwrap();
    assert_eq!(durability_digest(&signed).unwrap(), digest);

    let facts = PccDurabilityFacts {
        outcome: PccDurabilityOutcome::Durable,
        operation_id: id48(0x21),
        operation_position: 184,
        object_ids: vec![vec![0x31; 48], vec![0x32; 48]],
        append_operation_id: id48(0x21),
        append_journal_sequence: 184,
        append_reread: id48(0x41),
        append_status: b"durable".to_vec(),
        generation_writer: id48(0x51),
        generation: 9,
        fence: 9,
        compared: true,
        data_sync: true,
        directory_sync: true,
        staged_reread: id48(0x61),
        published_reread: id48(0x62),
    };
    let from_facts =
        durability_record(DurabilityRecordFields::from_facts(&facts, digest.to_vec())).unwrap();
    assert_eq!(from_facts, signed);

    let mut reordered = signed.clone();
    reordered.fields.reverse();
    assert!(durability_digest(&reordered).is_err());
}

#[test]
fn git_publication_record_digest_is_canonical() {
    let facts = PccPublicationFacts {
        outcome: PccPublicationOutcome::Published,
        kind: b"git-colocation".to_vec(),
        target_ref: b"refs/heads/main".to_vec(),
        before_git_head: patterned(0x21, 32),
        after_git_commit: patterned(0x22, 32),
        git_tree: patterned(0x23, 32),
        ordinal_head: id48(0x31),
        mapping_record: id48(0x32),
        publication_receipt: patterned(0x33, 96),
        publication_reread: true,
        publication_status: b"published".to_vec(),
        witness_required: false,
        strict_witness_required: false,
        witness_results: Vec::new(),
        witness_intake_reconciliation_evidence: Vec::new(),
        witness_intake_reconciliation: None,
    };
    let unsigned =
        publication_record(PublicationRecordFields::from_facts(&facts, vec![0; 48])).unwrap();
    assert_eq!(unsigned.kind, RecordKind::Publication);
    assert_eq!(unsigned.fields.len(), PUBLICATION_FIELDS.len());
    let digest = publication_digest(&unsigned).unwrap();
    assert_ne!(digest, [0; 48]);

    let signed =
        publication_record(PublicationRecordFields::from_facts(&facts, digest.to_vec())).unwrap();
    assert_eq!(publication_digest(&signed).unwrap(), digest);
    assert_eq!(signed.bytes(2), Some(b"refs/heads/main".as_slice()));
    assert_eq!(
        signed.bytes(PUB_MAPPING_RECORD),
        Some(id48(0x32).as_slice())
    );
    assert_eq!(signed.bytes(8), Some(patterned(0x33, 96).as_slice()));

    let mut reordered = signed.clone();
    reordered.fields.reverse();
    assert!(publication_digest(&reordered).is_err());
}

#[test]
fn composed_pcc_accepts_matching_typed_evidence() {
    let (envelope, policy) = positive_typed_envelope();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    let evaluation = evaluate_pcc(&input);
    assert!(
        matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
        "{:?}",
        evaluation.verdict
    );
    assert_eq!(evaluation.decisions.len(), 8);
    assert!(evaluation
        .decisions
        .iter()
        .all(|decision| decision.outcome == PccDecisionOutcome::Passed));
    assert_eq!(
        evaluation.verifier_status.integrity,
        IntegrityStatus::Passed
    );
}

#[test]
fn composed_pcc_binds_optional_handoff_capability_without_authorizing_change() {
    let producer_build_id = handoff_producer_build_id();
    let (mut envelope, policy) = positive_typed_envelope();
    replace_bytes(
        &mut envelope,
        RecordKind::Header,
        8,
        producer_build_id.as_bytes().to_vec(),
    );
    let envelope = decode(&encode(&envelope).unwrap()).unwrap();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    input.build_evidence = Some(&producer_build_id);
    let evaluation = evaluate_pcc(&input);
    assert!(
        matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
        "matching producer-build provenance must not reject an otherwise authorized change: {:?}",
        evaluation.verdict
    );
}

#[test]
fn composed_pcc_refuses_contradictory_handoff_producer_build_binding() {
    let producer_build_id = handoff_producer_build_id();
    let (envelope, policy) = positive_typed_envelope();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    input.build_evidence = Some(&producer_build_id);
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Refused(error) = evaluation.verdict else {
        panic!("expected producer-build binding refusal");
    };
    assert_eq!(error.code, RefusalCode::PccDigestMismatch);
    assert_eq!(error.field, "header.producerBuildId");
}

#[test]
fn composed_pcc_accepts_explicit_human_warrant_absence_when_policy_permits() {
    let (mut envelope, policy) = positive_typed_envelope();
    replace_bool(&mut envelope, RecordKind::Warrant, W_PRESENT, false);
    replace_bytes(
        &mut envelope,
        RecordKind::Proposal,
        P_AGENT_RUN_ID,
        Vec::new(),
    );
    replace_bytes(
        &mut envelope,
        RecordKind::Proposal,
        P_DELEGATION_ID,
        vec![0; 48],
    );
    replace_bytes(
        &mut envelope,
        RecordKind::Authorization,
        A_AGENT_RUN_ID,
        Vec::new(),
    );
    replace_bytes(
        &mut envelope,
        RecordKind::Authorization,
        A_DELEGATION_ID,
        vec![0; 48],
    );
    replace_bytes(
        &mut envelope,
        RecordKind::Authorization,
        A_DELEGATION_BYTES,
        Vec::new(),
    );
    refresh_fixture_digests(&mut envelope);
    let bytes = encode(&envelope).unwrap();
    let envelope = decode(&bytes).unwrap();
    assert!(matches!(evaluate(&bytes), ProofVerdict::Accepted(_)));
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let agent_warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &agent_warrant,
        &outcome,
    );
    let human_warrant = PccWarrantDecision::HumanWithoutWarrant;
    input.warrant = Some(&human_warrant);
    input.policy = Some(PccPolicyEvaluation {
        policy: &policy,
        decision: &policy_decision,
        warrant_required: false,
    });
    let evaluation = evaluate_pcc(&input);
    assert!(
        matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
        "{:?}",
        evaluation.verdict
    );
}

#[test]
fn composed_pcc_refuses_an_agent_change_without_required_acw() {
    let (mut envelope, policy) = positive_typed_envelope();
    replace_bool(&mut envelope, RecordKind::Warrant, W_PRESENT, false);
    refresh_fixture_digests(&mut envelope);
    let envelope = decode(&encode(&envelope).unwrap()).unwrap();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let human_warrant = PccWarrantDecision::HumanWithoutWarrant;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &human_warrant,
        &outcome,
    );
    input.policy = Some(PccPolicyEvaluation {
        policy: &policy,
        decision: &policy_decision,
        warrant_required: true,
    });
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Refused(error) = evaluation.verdict else {
        panic!("expected ACW-required refusal");
    };
    assert_eq!(error.code, RefusalCode::AcwRequired);
    assert_eq!(error.field, "warrant.present");
}

#[test]
fn composed_pcc_resolves_policy_evidence_object_from_typed_bytes() {
    let (mut envelope, policy) = positive_typed_envelope();
    let canonical_policy = policy.encode().unwrap();
    let evidence_object = sha384(&canonical_policy);
    replace_bytes(&mut envelope, RecordKind::Policy, POLICY_BYTES, Vec::new());
    replace_bytes(
        &mut envelope,
        RecordKind::Policy,
        5,
        evidence_object.to_vec(),
    );
    replace_bytes(
        &mut envelope,
        RecordKind::Policy,
        POLICY_DIGEST,
        domain_digest(DigestDomain::Policy, &canonical_policy).to_vec(),
    );
    replace_bytes(
        &mut envelope,
        RecordKind::Warrant,
        W_POLICY_DIGEST,
        domain_digest(DigestDomain::Policy, &canonical_policy).to_vec(),
    );
    refresh_record_digest(
        &mut envelope,
        RecordKind::Warrant,
        W_DIGEST,
        DigestDomain::Warrant,
    );
    let envelope = decode(&encode(&envelope).unwrap()).unwrap();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    let evaluation = evaluate_pcc(&input);
    assert!(
        matches!(evaluation.verdict, ProofVerdict::Accepted(_)),
        "{:?}",
        evaluation.verdict
    );
}

#[test]
fn composed_pcc_missing_typed_evidence_is_incomplete_never_accepted() {
    let (envelope, policy) = positive_typed_envelope();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    input.policy = None;
    input.durability = None;
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Incomplete(incomplete) = evaluation.verdict else {
        panic!("expected incomplete proof");
    };
    assert!(incomplete
        .missing
        .contains(&MissingDependency::PolicyEvidence));
    assert!(incomplete
        .missing
        .contains(&MissingDependency::DurabilityEvidence));
    assert!(evaluation
        .decisions
        .iter()
        .any(|decision| matches!(decision.outcome, PccDecisionOutcome::Incomplete(_))));
}

#[test]
fn composed_pcc_reports_first_hard_mismatch_in_design_order() {
    let (envelope, policy) = positive_typed_envelope();
    let owned_sections = positive_m4_sections();
    let section_refs = owned_sections
        .iter()
        .map(|section| section as &dyn ValidatedProofSection)
        .collect::<Vec<_>>();
    let available = available_fixture_objects(&envelope);
    let policy_decision = PolicyDecision::Allowed {
        merge_modes: Vec::new(),
    };
    let warrant = PccWarrantDecision::Admitted;
    let outcome =
        MergeOutcome::Merged(pqvcs_server_ops::merge::MergedTree::new(Default::default()).unwrap());
    let mut input = positive_evaluation(
        &envelope,
        &policy,
        &policy_decision,
        &section_refs,
        &available,
        &warrant,
        &outcome,
    );
    input.authorization = Some(PccAuthorizationFacts {
        action_signature_valid: true,
        delegation_valid: Some(true),
        decision_allow: false,
    });
    if let Some(integration) = input.integration.as_mut() {
        integration.engine_id = b"wrong-engine".to_vec();
    }
    let evaluation = evaluate_pcc(&input);
    let ProofVerdict::Refused(error) = evaluation.verdict else {
        panic!("expected refusal");
    };
    assert_eq!(error.code, RefusalCode::PccMergeEngineMismatch);
}
