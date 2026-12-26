use super::*;

#[test]
fn proof_git_observation_captures_an_unborn_colocated_head() {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();
    fs::write(f.repo.root().join("proof.txt"), b"proof\n").unwrap();

    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    let git = snapshot.repository.git.clone();
    assert!(git.present);
    assert_eq!(git.object_format, b"sha1");
    assert_eq!(git.branch, b"refs/heads/main");
    assert!(git.head.is_empty());
    assert!(git.mapping_record.is_empty());
    assert!(git.ordinal_revision.is_empty());
    assert_eq!(git.conversion, GIT_CONVERSION);
    snapshot.repository_record().unwrap();
}

#[test]
fn m7_git_publication_capture_binds_first_unborn_sync_record_after_durable_acceptance() {
    let first = first_publication();
    let f = &first.fixture;
    let publication = &first.publication;
    let sync_id = f.idx.git_syncs().last().cloned().unwrap();
    let operation_count = f.idx.ops().len();

    assert_eq!(publication.facts.outcome, PccPublicationOutcome::Published);
    assert_eq!(publication.fields.kind, b"git-colocation");
    assert_eq!(publication.fields.target_ref, b"refs/heads/main");
    assert_eq!(publication.fields.before_git_head, first.before.head);
    assert_eq!(publication.fields.after_git_commit.len(), 20);
    assert_eq!(publication.fields.git_tree.len(), 20);
    assert_eq!(
        publication.fields.ordinal_head,
        object48(&first.described).unwrap()
    );
    assert_eq!(
        publication.fields.mapping_record,
        object48(&sync_id).unwrap()
    );
    assert_eq!(
        publication.fields.publication_receipt,
        f.repo.store().get(&sync_id).unwrap()
    );
    assert!(publication.fields.publication_reread);
    assert_eq!(publication.fields.publication_status, b"published");
    assert_eq!(publication.sync_record_id, object48(&sync_id).unwrap());
    assert!(!publication.sync_record.commits.is_empty());
    assert!(publication
        .sync_record
        .refs()
        .iter()
        .any(|(name, id)| name == b"refs/heads/main"
            && id.bytes() == publication.fields.after_git_commit.as_slice()));
    let record = publication.record().unwrap();
    assert_eq!(
        canonical_publication_digest(&record).unwrap().as_slice(),
        publication.fields.publication_digest.as_slice()
    );

    // The capture is observation-only: neither the operation log nor the
    // bridge recovery state is advanced or rewritten.
    assert_eq!(f.idx.ops().len(), operation_count);
    assert!(!f.repo.dir().join("git/export-pending").exists());
}

#[test]
fn m7_git_publication_rejects_a_stale_previous_head() {
    let first = first_publication();
    let mut stale = first.before.clone();
    stale.head = vec![0; 20];
    let error = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &stale,
            ordinal_head: object48(&first.described).unwrap(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.beforeGitHead",
            ..
        })
    ));
}

fn save_change_without_export(
    f: &mut Fixture,
    file_name: &str,
    contents: &[u8],
    description: &[u8],
) -> (GitObservationSnapshot, ObjectId) {
    fs::write(f.repo.root().join(file_name), contents).unwrap();
    let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
    let before = captured.snapshot.repository.git.clone();
    let (view, revision) = captured.scan.changed.clone().unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    captured.scan.state.save(&f.repo).unwrap();

    let current: Change = Change::decode(&f.repo.store().get(&revision).unwrap()).unwrap();
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: current.tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = f
        .repo
        .store()
        .put(&described_change.encode().unwrap())
        .unwrap();
    let next_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![described.clone()],
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = f.repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next.clone(), vec![(b"main".to_vec(), described.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &next_view,
        &[described.clone(), next],
        None,
    )
    .unwrap();
    (before, described)
}

#[test]
fn m7_git_publication_capture_replays_multi_commit_export_batch_from_unborn_head() {
    let mut env = EnvGuard::new();
    let mut f = fixture();
    let home = f.repo.dir().join("proof-git-home");
    fs::create_dir(&home).unwrap();
    isolate_git_env(&mut env, &home);
    init(&mut f);
    let out = real_git(f.repo.root(), &["init", "--template=", "-qb", "main"]);
    assert!(out.status.success(), "git init: {out:?}");
    colocate::colocate(&f.repo).unwrap();

    let (_first_before, _first_described) =
        save_change_without_export(&mut f, "first.txt", b"first\n", b"unexported ancestor");
    let (before, second_described) =
        save_change_without_export(&mut f, "second.txt", b"second\n", b"exported head");
    assert!(before.present);
    assert!(before.head.is_empty());

    pqvcs_cli_engine::commands::finish(&f.repo, &mut f.idx, &f.device).unwrap();

    let publication = capture_git_publication(
        &f.repo,
        &f.idx,
        GitPublicationInput {
            before: &before,
            ordinal_head: object48(&second_described).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(publication.facts.outcome, PccPublicationOutcome::Published);
    assert_eq!(publication.sync_record.commits.len(), 2);
    assert!(publication.fields.before_git_head.is_empty());
    assert_eq!(
        publication.fields.ordinal_head,
        object48(&second_described).unwrap()
    );
}

#[test]
fn m7_git_publication_capture_replays_multi_commit_batch_and_rejects_wrong_base_commit() {
    let mut first = first_publication();
    let exported_base = first.publication.fields.after_git_commit.clone();

    let (_ancestor_before, _ancestor_described) = save_change_without_export(
        &mut first.fixture,
        "ancestor.txt",
        b"ancestor\n",
        b"deferred ancestor",
    );
    let (before, head_described) =
        save_change_without_export(&mut first.fixture, "head.txt", b"head\n", b"batched head");
    assert_eq!(before.head, exported_base);

    pqvcs_cli_engine::commands::finish(
        &first.fixture.repo,
        &mut first.fixture.idx,
        &first.fixture.device,
    )
    .unwrap();

    let publication = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &before,
            ordinal_head: object48(&head_described).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(publication.facts.outcome, PccPublicationOutcome::Published);
    assert_eq!(publication.sync_record.commits.len(), 2);
    assert_eq!(publication.fields.before_git_head, exported_base);
    assert_ne!(publication.fields.after_git_commit, exported_base);

    let mut wrong_base = before.clone();
    wrong_base.head = vec![0xaa; 20];
    let error = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &wrong_base,
            ordinal_head: object48(&head_described).unwrap(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.beforeGitHead",
            ..
        })
    ));

    let mut unborn_base = before;
    unborn_base.head.clear();
    let error = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &unborn_base,
            ordinal_head: object48(&head_described).unwrap(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.beforeGitHead",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_rejects_an_unbound_ordinal_result() {
    let first = first_publication();
    let current =
        Change::decode(&first.fixture.repo.store().get(&first.described).unwrap()).unwrap();
    let wrong_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: current.tree,
        description: b"wrong ordinal result".to_vec(),
        time: current.time,
    };
    let wrong = first
        .fixture
        .repo
        .store()
        .put(&wrong_change.encode().unwrap())
        .unwrap();
    let error = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &first.before,
            ordinal_head: object48(&wrong).unwrap(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.ordinalHead",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_rejects_a_partial_mapping_receipt() {
    let mut first = first_publication();
    let sync = first.publication.sync_record.clone();
    let partial = GitSyncRecord::new(
        sync.format,
        sync.head.clone(),
        sync.refs().to_vec(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let partial_id = first
        .fixture
        .repo
        .store()
        .put(&partial.encode().unwrap())
        .unwrap();
    let view_id = first.fixture.idx.current_view().cloned().unwrap();
    let view = View::decode(&first.fixture.repo.store().get(&view_id).unwrap()).unwrap();
    record(
        &first.fixture.repo,
        &mut first.fixture.idx,
        &first.fixture.device,
        op_type::GIT_EXPORT,
        &view,
        std::slice::from_ref(&partial_id),
        None,
    )
    .unwrap();
    let error = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &first.before,
            ordinal_head: object48(&first.described).unwrap(),
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPublicationMismatch,
            field: "publication.mappingRecord",
            ..
        })
    ));
}

#[test]
fn m7_git_publication_reports_a_raced_ref_without_accepting_it() {
    let first = first_publication();
    let out = real_git(
        first.fixture.repo.root(),
        &[
            "-c",
            "user.name=Proof",
            "-c",
            "user.email=proof@example.com",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "race",
        ],
    );
    assert!(out.status.success(), "git race commit: {out:?}");
    let raced = capture_git_publication(
        &first.fixture.repo,
        &first.fixture.idx,
        GitPublicationInput {
            before: &first.before,
            ordinal_head: object48(&first.described).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(raced.facts.outcome, PccPublicationOutcome::Race);
    assert_eq!(raced.fields.publication_status, b"race");
}

#[test]
fn policy_evidence_records_bytes_digest_and_rule_decisions() {
    let policy = policy();
    assert_eq!(policy.fields.bytes, b"canonical-policy");
    assert_eq!(
        policy.fields.policy_digest,
        canonical_policy_digest(b"canonical-policy").to_vec()
    );
    assert_eq!(policy.fields.rule_decisions.len(), 1);
    let record = policy.record().unwrap();
    assert_eq!(record.bytes(4), Some(b"canonical-policy".as_slice()));
    assert_eq!(
        record.bytes(7),
        Some(policy.fields.policy_digest.as_slice())
    );
    assert!(matches!(
        capture_policy(PolicyEvidenceInput {
            policy_id: [4; DIGEST_LEN],
            epoch: 7,
            version: 1,
            bytes: b"",
            evidence_object_id: None,
            rule_decisions: &[],
        }),
        Err(ProofSnapshotError::Pcc(PccRefusal {
            code: RefusalCode::PccPolicyMissing,
            field: "policy.bytes",
            ..
        }))
    ));
}

#[test]
fn device_signed_human_authorization_has_no_delegation_or_acw() {
    let mut f = fixture();
    init(&mut f);
    fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let snap = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    let action_record = action_for(&snap, &f.device);
    let signed = SignedRecord::sign(&action_record, f.device.key(), Profile::Default).unwrap();
    let auth = capture_authorization(
        &snap.proposal,
        AuthorizationEvidenceInput {
            action: &signed,
            signer: &f.device,
            profile: Profile::Default,
            decision: AuthorizationDecision::Allow,
            reasons: &reasons(),
        },
    )
    .unwrap();
    assert!(auth.fields.agent_run_id.is_empty());
    assert_eq!(auth.fields.delegation_id, ZERO_DELEGATION);
    assert!(auth.fields.delegation_bytes.is_empty());
    assert_eq!(auth.signer_status.delegation_valid, None);

    let warrant = capture_human_warrant().unwrap();
    assert!(!warrant.fields.present);
    assert!(warrant.fields.signed_acw_bytes.is_empty());
    assert!(warrant.fields.device_signature_bytes.is_empty());
    warrant.record().unwrap();
}

#[test]
fn warrant_binding_rejects_policy_updated_after_proposal_signing() {
    let mut f = fixture();
    let agent = agent(&f, [9; 16]);
    let snap = snapshot(&mut f, &agent);
    let signed_policy = policy();
    let record = warrant_for(&snap, &signed_policy, &f, &agent);
    let signed = sign_warrant(&record, f.device.key(), Profile::Default).unwrap();
    let warrant = capture_warrant(&signed).unwrap();
    validate_warrant_binding(&warrant, &snap.repository, &snap.proposal, &signed_policy).unwrap();

    let updated_policy = capture_policy(PolicyEvidenceInput {
        policy_id: [4; DIGEST_LEN],
        epoch: signed_policy.fields.epoch.saturating_add(1),
        version: 1,
        bytes: b"canonical-policy-v2",
        evidence_object_id: None,
        rule_decisions: &[PolicyRuleDecision {
            rule: b"land-all".to_vec(),
            decision: b"allow".to_vec(),
            reason: b"path covered".to_vec(),
        }],
    })
    .unwrap();
    let err = validate_warrant_binding(&warrant, &snap.repository, &snap.proposal, &updated_policy)
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::AcwPolicyMismatch);
    assert_eq!(err.field, "warrant.policy");
}

#[test]
fn structural_diff_handles_opaque_directory_targets_as_leaves() {
    let mut f = fixture();
    init(&mut f);
    let store = f.repo.store();
    let opaque_old = put_blob(store, b"opaque-old");
    let opaque_new = put_blob(store, b"opaque-new");

    let old_root = put_tree(
        store,
        vec![TreeEntry {
            name: b"opaque".to_vec(),
            kind: EntryKind::Directory,
            target: opaque_old.clone(),
        }],
    );
    let new_root = put_tree(
        store,
        vec![TreeEntry {
            name: b"opaque".to_vec(),
            kind: EntryKind::Directory,
            target: opaque_new.clone(),
        }],
    );

    let (_old_view_id, _old_rev_id, scan, _new_view_id, _new_rev_id) =
        setup_synthetic_scan(&mut f, old_root, new_root);
    let snap = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    assert_eq!(snap.proposal.paths, vec![b"opaque".to_vec()]);
    assert!(snap
        .proposal
        .input_object_ids
        .contains(&object48(&opaque_old).unwrap()));
    assert!(snap
        .proposal
        .output_object_ids
        .contains(&object48(&opaque_new).unwrap()));
}

#[test]
fn sibling_names_with_dash_and_dot_do_not_mask_subtrees() {
    let mut f = fixture();
    init(&mut f);
    let store = f.repo.store();
    let b1 = put_blob(store, b"v1");
    let b2 = put_blob(store, b"v2");
    let b3 = put_blob(store, b"v3");
    let b4 = put_blob(store, b"v4");

    let dir_a_old = put_tree(
        store,
        vec![TreeEntry {
            name: b"c".to_vec(),
            kind: EntryKind::File,
            target: b1.clone(),
        }],
    );
    let dir_a_new = put_tree(
        store,
        vec![TreeEntry {
            name: b"c".to_vec(),
            kind: EntryKind::File,
            target: b2.clone(),
        }],
    );

    // Case 1: both `a-b`, `a.c`, and `a/c` change; verify sorting and object sets.
    let old_root = put_tree(
        store,
        vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: dir_a_old.clone(),
            },
            TreeEntry {
                name: b"a-b".to_vec(),
                kind: EntryKind::File,
                target: b3.clone(),
            },
            TreeEntry {
                name: b"a.c".to_vec(),
                kind: EntryKind::File,
                target: b3.clone(),
            },
        ],
    );
    let new_root = put_tree(
        store,
        vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: dir_a_new.clone(),
            },
            TreeEntry {
                name: b"a-b".to_vec(),
                kind: EntryKind::File,
                target: b4.clone(),
            },
            TreeEntry {
                name: b"a.c".to_vec(),
                kind: EntryKind::File,
                target: b4.clone(),
            },
        ],
    );

    let (old_view_id, old_rev_id, scan, new_view_id, new_rev_id) =
        setup_synthetic_scan(&mut f, old_root.clone(), new_root.clone());
    let snap = capture_scan(&f.repo, &f.idx, &scan, input(&f.device)).unwrap();
    let expected = reference_proposal_fields(
        f.repo.store(),
        &old_view_id,
        &old_rev_id,
        &old_root,
        &new_view_id,
        &new_rev_id,
        &new_root,
    );
    assert_eq!(
        snap.proposal.paths,
        vec![b"a-b".to_vec(), b"a.c".to_vec(), b"a/c".to_vec()]
    );
    assert_eq!(snap.proposal.paths, expected.paths);
    assert_eq!(snap.proposal.input_object_ids, expected.input_object_ids);
    assert_eq!(snap.proposal.output_object_ids, expected.output_object_ids);
    assert!(snap
        .proposal
        .input_object_ids
        .contains(&object48(&dir_a_old).unwrap()));
    assert!(snap
        .proposal
        .output_object_ids
        .contains(&object48(&dir_a_new).unwrap()));

    // Case 2: only `a-b` and `a.c` change; directory `a` is unchanged and must not be read.
    let new_root_siblings_only = put_tree(
        f.repo.store(),
        vec![
            TreeEntry {
                name: b"a".to_vec(),
                kind: EntryKind::Directory,
                target: dir_a_old.clone(),
            },
            TreeEntry {
                name: b"a-b".to_vec(),
                kind: EntryKind::File,
                target: b4.clone(),
            },
            TreeEntry {
                name: b"a.c".to_vec(),
                kind: EntryKind::File,
                target: b4,
            },
        ],
    );
    let (_ov, _or, scan2, _nv, _nr) =
        setup_synthetic_scan(&mut f, old_root, new_root_siblings_only);
    let counting = CountingStore::new(f.repo.store());
    let snap2 =
        capture_scan_with_store(&f.repo, &f.idx, &scan2, input(&f.device), &counting).unwrap();
    assert_eq!(snap2.proposal.paths, vec![b"a-b".to_vec(), b"a.c".to_vec()]);
    assert_eq!(counting.get_count(&dir_a_old), 0);
}
