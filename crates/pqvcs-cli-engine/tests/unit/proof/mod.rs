use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_engine::proof::array48;
use pqvcs_cli_engine::proof::canonical_changed_paths;
use pqvcs_cli_engine::proof::capture_authorization;
use pqvcs_cli_engine::proof::capture_git_publication;
use pqvcs_cli_engine::proof::capture_human_warrant;
use pqvcs_cli_engine::proof::capture_policy;
use pqvcs_cli_engine::proof::capture_scan;
use pqvcs_cli_engine::proof::capture_scan_with_store;
use pqvcs_cli_engine::proof::capture_warrant;
use pqvcs_cli_engine::proof::capture_working_copy;
use pqvcs_cli_engine::proof::changed_path_shape_error;
use pqvcs_cli_engine::proof::object48;
use pqvcs_cli_engine::proof::validate_warrant_binding;
use pqvcs_cli_engine::proof::AuthorityScope;
use pqvcs_cli_engine::proof::AuthorizationDecision;
use pqvcs_cli_engine::proof::AuthorizationEvidenceInput;
use pqvcs_cli_engine::proof::AuthorizationReason;
use pqvcs_cli_engine::proof::CaptureInput;
use pqvcs_cli_engine::proof::ChangedTargets;
use pqvcs_cli_engine::proof::GitObservationSnapshot;
use pqvcs_cli_engine::proof::GitPublicationInput;
use pqvcs_cli_engine::proof::PolicyEvidenceInput;
use pqvcs_cli_engine::proof::PolicyRuleDecision;
use pqvcs_cli_engine::proof::PolicySnapshot;
use pqvcs_cli_engine::proof::ProofSnapshot;
use pqvcs_cli_engine::proof::ProofSnapshotError;
use pqvcs_cli_engine::proof::PublicationSnapshot;
use pqvcs_cli_engine::proof::DIGEST_LEN;
use pqvcs_cli_engine::proof::GIT_CONVERSION;
use pqvcs_cli_engine::proof::ZERO_DELEGATION;
use pqvcs_cli_engine::wc::portable::NameFolding;
use pqvcs_cli_engine::wc::scan::scan_revision;
use pqvcs_cli_engine::wc::scan::RevisionScan;
use pqvcs_cli_engine::wc::tree::join;
use pqvcs_cli_git::git::colocate;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitSyncRecord;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::{op_type, ActionRecord, AgentChangeWarrant, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{
    canonical_policy_digest, proposal_digest as canonical_proposal_digest,
    publication_digest as canonical_publication_digest, PccPublicationOutcome, PccRefusal,
    RefusalCode,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::record::{
    compute_use_key, sign_warrant, ActionScope, ActionType, DelegationRecord, DelegationScope,
};
use std::cell::RefCell;
use std::fs;

fn input<'a>(signer: &'a Signer) -> CaptureInput<'a> {
    CaptureInput {
        authority: scope(),
        signer,
        intent: b"land the proof snapshot",
    }
}

fn agent(f: &Fixture, run: [u8; 16]) -> Signer {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let record = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:proof".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: 0,
        expiry: u64::MAX,
    };
    let delegation = SignedRecord::sign(&record, f.device.key(), Profile::Default).unwrap();
    let delegation_id = delegation.entry_id(f.repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

fn changed_targets(old_paths: &[&[u8]], new_paths: &[&[u8]]) -> BTreeMap<Vec<u8>, ChangedTargets> {
    let mut changed: BTreeMap<Vec<u8>, ChangedTargets> = BTreeMap::new();
    for (index, path) in old_paths.iter().enumerate() {
        let target = ObjectId::of_encoded(HashAlgorithm::Sha384, &[index as u8]);
        changed
            .entry(path.to_vec())
            .or_insert(ChangedTargets {
                old: None,
                new: None,
            })
            .old = Some(target);
    }
    for (index, path) in new_paths.iter().enumerate() {
        let target = ObjectId::of_encoded(HashAlgorithm::Sha384, &[index as u8 + 128]);
        changed
            .entry(path.to_vec())
            .or_insert(ChangedTargets {
                old: None,
                new: None,
            })
            .new = Some(target);
    }
    changed
}

fn first_publication() -> FirstPublication {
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

    let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
    let before = captured.snapshot.repository.git.clone();
    assert!(before.present);
    assert!(before.head.is_empty());
    assert!(before.mapping_record.is_empty());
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

    // A snapshot records the mutable working-copy change; a save describes
    // it and starts the successor whose parent Git publishes. Mirror the
    // save operation without reopening the fixture's repository lock.
    let current: Change = Change::decode(&f.repo.store().get(&revision).unwrap()).unwrap();
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: current.tree.clone(),
        description: b"proof publication".to_vec(),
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
    pqvcs_cli_engine::commands::finish(&f.repo, &mut f.idx, &f.device).unwrap();

    let publication = capture_git_publication(
        &f.repo,
        &f.idx,
        GitPublicationInput {
            before: &before,
            ordinal_head: object48(&described).unwrap(),
        },
    )
    .unwrap();
    FirstPublication {
        _env: env,
        fixture: f,
        before,
        described,
        publication,
    }
}

fn object(digest: [u8; DIGEST_LEN]) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &digest).unwrap()
}

fn snapshot(f: &mut Fixture, signer: &Signer) -> ProofSnapshot {
    init(f);
    fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    capture_scan(&f.repo, &f.idx, &scan, input(signer)).unwrap()
}

fn action_for(snapshot: &ProofSnapshot, signer: &Signer) -> ActionRecord {
    let (delegation, run) = match signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            delegation_id, run, ..
        } => (Some(delegation_id.clone()), Some(run.to_vec())),
    };
    ActionRecord {
        action_type: ActionType::Land,
        actor: signer.key().key_id(),
        device: b"local:proof".to_vec(),
        delegation,
        agent_run: run,
        scope: ActionScope {
            repository: snapshot.repository.repository_id.to_vec(),
            paths: snapshot.proposal.paths.clone(),
        },
        base: None,
        inputs: snapshot
            .proposal
            .input_object_ids
            .iter()
            .copied()
            .map(object)
            .collect(),
        outputs: snapshot
            .proposal
            .output_object_ids
            .iter()
            .copied()
            .map(object)
            .collect(),
        intent: None,
        client_time: 41,
    }
}

fn reasons() -> Vec<AuthorizationReason> {
    vec![AuthorizationReason {
        code: b"ALLOW_RULE_MATCH".to_vec(),
        path: None,
        rule: b"land-all".to_vec(),
    }]
}

fn policy() -> PolicySnapshot {
    capture_policy(PolicyEvidenceInput {
        policy_id: [4; DIGEST_LEN],
        epoch: 7,
        version: 1,
        bytes: b"canonical-policy",
        evidence_object_id: None,
        rule_decisions: &[PolicyRuleDecision {
            rule: b"land-all".to_vec(),
            decision: b"allow".to_vec(),
            reason: b"path covered".to_vec(),
        }],
    })
    .unwrap()
}

fn warrant_for(
    snap: &ProofSnapshot,
    policy: &PolicySnapshot,
    f: &Fixture,
    agent: &Signer,
) -> AgentChangeWarrant {
    let (run, delegation, agent_key) = match agent {
        Signer::Agent {
            key,
            delegation_id,
            run,
            ..
        } => (run.to_vec(), delegation_id.clone(), key.key_id()),
        Signer::Device(_) => unreachable!(),
    };
    let proposal = object(snap.proposal.proposal_digest);
    let policy_digest = object(array48(&policy.fields.policy_digest).unwrap());
    let repository = snap.repository.repository_id.to_vec();
    let warrant_id = vec![8; DIGEST_LEN];
    let use_key =
        compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
    AgentChangeWarrant {
        warrant_id,
        nonce: vec![7; 16],
        repository,
        branch_or_target: b"main".to_vec(),
        run,
        delegation,
        agent_key,
        delegator_key: f.device.key().key_id(),
        action: ActionType::Land,
        paths: snap.proposal.paths.clone(),
        previous_revision: object(snap.repository.previous_revision),
        previous_tree: object(snap.repository.previous_tree),
        proposal,
        policy_digest,
        policy_epoch: policy.fields.epoch,
        not_before: 10,
        expiry: 100,
        maximum_one_use_window: 100,
        use_key,
    }
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: RefCell<HashMap<ObjectId, usize>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: RefCell::new(HashMap::new()),
        }
    }

    fn get_count(&self, id: &ObjectId) -> usize {
        self.gets.borrow().get(id).copied().unwrap_or(0)
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        *self.gets.borrow_mut().entry(id.clone()).or_insert(0) += 1;
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

pub(crate) fn put_blob(store: &dyn ObjectStore, data: &[u8]) -> ObjectId {
    pqvcs_kernel::chunk::store_file(
        store,
        HashAlgorithm::Sha384,
        data,
        &pqvcs_kernel::chunk::ChunkerParams::default(),
    )
    .unwrap()
}

pub(crate) fn put_tree(store: &dyn ObjectStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

/// Reference implementation matching the original `flatten_root` + `changed_paths` +
/// `object_set` algorithm for byte-identical parity checks.
fn reference_proposal_fields(
    store: &dyn ObjectStore,
    old_view_id: &ObjectId,
    old_rev_id: &ObjectId,
    old_tree_id: &ObjectId,
    new_view_id: &ObjectId,
    new_rev_id: &ObjectId,
    new_tree_id: &ObjectId,
) -> ReferenceProposalFields {
    use pqvcs_cli_engine::wc::state::Entry;
    use pqvcs_cli_engine::wc::tree::{flatten, EmptyDirs};

    fn ref_flatten(store: &dyn ObjectStore, id: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
        let tree = Tree::decode(&store.get(id).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(store, &tree, &mut flat, None, EmptyDirs::Keep).unwrap();
        flat
    }

    fn ref_at_or_under(path: &[u8], prefix: &[u8]) -> bool {
        path == prefix
            || (path.len() > prefix.len()
                && path.starts_with(prefix)
                && path.get(prefix.len()) == Some(&b'/'))
    }

    fn ref_collect(
        store: &dyn ObjectStore,
        tree_id: &ObjectId,
        prefix: &[u8],
        paths: &[Vec<u8>],
        out: &mut BTreeSet<[u8; DIGEST_LEN]>,
    ) {
        out.insert(object48(tree_id).unwrap());
        let tree = Tree::decode(&store.get(tree_id).unwrap()).unwrap();
        for entry in tree.entries() {
            if entry.kind != EntryKind::Directory {
                continue;
            }
            let child = join(prefix, &entry.name);
            if paths.iter().any(|p| ref_at_or_under(p, &child)) {
                ref_collect(store, &entry.target, &child, paths, out);
            }
        }
    }

    let old_flat = ref_flatten(store, old_tree_id);
    let new_flat = ref_flatten(store, new_tree_id);
    let paths: Vec<Vec<u8>> = old_flat
        .keys()
        .chain(new_flat.keys())
        .filter(|p| old_flat.get(*p) != new_flat.get(*p))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut input_set = BTreeSet::new();
    for id in [old_view_id, old_rev_id, old_tree_id] {
        input_set.insert(object48(id).unwrap());
    }
    for path in &paths {
        if let Some(entry) = old_flat.get(path) {
            input_set.insert(object48(&entry.target).unwrap());
        }
    }
    ref_collect(store, old_tree_id, b"", &paths, &mut input_set);

    let mut output_set = BTreeSet::new();
    for id in [new_view_id, new_rev_id, new_tree_id] {
        output_set.insert(object48(id).unwrap());
    }
    for path in &paths {
        if let Some(entry) = new_flat.get(path) {
            output_set.insert(object48(&entry.target).unwrap());
        }
    }
    ref_collect(store, new_tree_id, b"", &paths, &mut output_set);

    ReferenceProposalFields {
        paths,
        input_object_ids: input_set.into_iter().collect(),
        output_object_ids: output_set.into_iter().collect(),
    }
}

fn setup_synthetic_scan(
    f: &mut Fixture,
    old_tree_id: ObjectId,
    new_tree_id: ObjectId,
) -> (ObjectId, ObjectId, RevisionScan, ObjectId, ObjectId) {
    let now = <pqvcs_kernel::clock::SystemClock as pqvcs_kernel::clock::Clock>::now(
        &pqvcs_kernel::clock::SystemClock,
    );
    let old_change = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: old_tree_id,
        description: b"old".to_vec(),
        time: now,
    };
    let old_rev_id = f.repo.store().put(&old_change.encode().unwrap()).unwrap();
    let old_view = View::new(old_rev_id.clone(), Vec::new()).unwrap();
    let old_view_id = f.repo.store().put(&old_view.encode().unwrap()).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &old_view,
        std::slice::from_ref(&old_rev_id),
        None,
    )
    .unwrap();

    let new_change = Change {
        id: old_change.id,
        parents: Vec::new(),
        predecessors: vec![old_rev_id.clone()],
        tree: new_tree_id,
        description: b"new".to_vec(),
        time: now,
    };
    let new_rev_id = f.repo.store().put(&new_change.encode().unwrap()).unwrap();
    let new_view = View::new(new_rev_id.clone(), Vec::new()).unwrap();
    let new_view_id = f.repo.store().put(&new_view.encode().unwrap()).unwrap();
    let scan = RevisionScan::synthetic(
        Some((new_view, new_rev_id.clone())),
        pqvcs_cli_engine::wc::state::WcState::default(),
        pqvcs_cli_engine::wc::scan::SnapshotReport::default(),
    );
    (old_view_id, old_rev_id, scan, new_view_id, new_rev_id)
}

fn scope() -> AuthorityScope {
    AuthorityScope {
        authority_domain: [1; 16],
        authority_journal_id: [2; 16],
        target_log_id: [3; 16],
    }
}

struct FirstPublication {
    _env: EnvGuard,
    fixture: Fixture,
    before: GitObservationSnapshot,
    described: ObjectId,
    publication: PublicationSnapshot,
}

struct ReferenceProposalFields {
    paths: Vec<Vec<u8>>,
    input_object_ids: Vec<[u8; DIGEST_LEN]>,
    output_object_ids: Vec<[u8; DIGEST_LEN]>,
}

#[test]
fn m7_proposal_paths_nested_and_spaced_bytes_remain_canonical() {
    let changed = changed_targets(&[], &[b"nested/child.txt", b"nested/spaced name.txt"]);
    let paths = canonical_changed_paths(&changed, NameFolding::default()).unwrap();
    assert_eq!(
        paths,
        vec![
            b"nested/child.txt".to_vec(),
            b"nested/spaced name.txt".to_vec()
        ]
    );
}

#[test]
fn m7_proposal_paths_reject_rooted_traversal_and_ambiguous_shapes() {
    for (path, reason) in [
        (b"".as_slice(), "empty path"),
        (b"/rooted".as_slice(), "rooted path"),
        (b"C:/rooted".as_slice(), "rooted path"),
        (b"C:drive-relative".as_slice(), "rooted path"),
        (b"nested//empty".as_slice(), "empty or traversing segment"),
        (b"nested/./dot".as_slice(), "empty or traversing segment"),
        (
            b"nested/../escape".as_slice(),
            "empty or traversing segment",
        ),
        (
            b"nested/trailing/".as_slice(),
            "empty or traversing segment",
        ),
        (b"nested/\0nul".as_slice(), "NUL byte"),
    ] {
        assert_eq!(changed_path_shape_error(path), Some(reason), "{path:?}");
    }
}

#[test]
fn m7_proposal_paths_preserve_literal_posix_backslash_bytes() {
    let literal = b"literal\\posix-name.txt".as_slice();
    assert_eq!(changed_path_shape_error(literal), None);
    let changed = changed_targets(&[], &[literal]);
    let paths = canonical_changed_paths(&changed, NameFolding::default()).unwrap();
    assert_eq!(paths, vec![literal.to_vec()]);
}

#[test]
fn m7_proposal_paths_reject_name_normalization_collisions() {
    let folding = NameFolding {
        case: true,
        normalization: pqvcs_cli_engine::wc::portable::Normalization::Canonical,
    };
    for pair in [
        (b"Src/File.txt".as_slice(), b"src/file.txt".as_slice()),
        ("caf\u{e9}.txt".as_bytes(), "cafe\u{301}.txt".as_bytes()),
    ] {
        let changed = changed_targets(&[], &[pair.0, pair.1]);
        assert!(matches!(
            canonical_changed_paths(&changed, folding),
            Err(ProofSnapshotError::NormalizationCollision)
        ));
    }
}

#[test]
fn m7_proposal_paths_permit_case_only_rename_pairs() {
    let folding = NameFolding {
        case: true,
        normalization: pqvcs_cli_engine::wc::portable::Normalization::None,
    };
    let changed = changed_targets(&[b"README.txt"], &[b"readme.txt"]);
    let paths = canonical_changed_paths(&changed, folding).unwrap();
    assert_eq!(paths, vec![b"README.txt".to_vec(), b"readme.txt".to_vec()]);
}

#[test]
fn proof_snapshot_captures_exact_previous_state_and_proposal() {
    let mut f = fixture();
    let initial = init(&mut f);
    fs::write(f.repo.root().join("proof.txt"), b"proof evidence\n").unwrap();
    let captured = capture_working_copy(&f.repo, &f.idx, &[], input(&f.device)).unwrap();
    let snapshot = captured.snapshot;

    assert_eq!(snapshot.repository.previous_log_position, 0);
    assert_eq!(snapshot.repository.repository_format, 1);
    assert_eq!(snapshot.repository.hash_algorithm, b"sha384");
    assert_eq!(snapshot.repository.profile, Profile::Default.id().to_vec());
    assert_eq!(
        snapshot.repository.previous_revision,
        object48(&initial).unwrap()
    );
    assert_eq!(
        snapshot.repository.previous_view,
        object48(f.idx.current_view().unwrap()).unwrap()
    );
    let initial_change = Change::decode(&f.repo.store().get(&initial).unwrap()).unwrap();
    assert_eq!(
        snapshot.repository.previous_tree,
        object48(&initial_change.tree).unwrap()
    );
    assert!(!snapshot.repository.git.present);
    assert_eq!(snapshot.proposal.paths, vec![b"proof.txt".to_vec()]);
    assert_eq!(
        snapshot.proposal.intent_digest,
        array48(&HashAlgorithm::Sha384.digest(b"land the proof snapshot")).unwrap()
    );
    assert!(snapshot.proposal.parent_ids.is_empty());
    assert!(snapshot
        .proposal
        .input_object_ids
        .contains(&snapshot.repository.previous_revision));
    assert!(snapshot
        .proposal
        .input_object_ids
        .contains(&snapshot.repository.previous_tree));
    assert!(snapshot
        .proposal
        .output_object_ids
        .contains(&snapshot.proposal.change_id));
    assert!(snapshot
        .proposal
        .paths
        .windows(2)
        .all(|pair| pair.first() < pair.get(1)));
    assert!(snapshot
        .proposal
        .input_object_ids
        .windows(2)
        .all(|pair| pair.first() < pair.get(1)));
    assert!(snapshot
        .proposal
        .output_object_ids
        .windows(2)
        .all(|pair| pair.first() < pair.get(1)));

    let record = snapshot.proposal_record().unwrap();
    assert_eq!(
        canonical_proposal_digest(&record).unwrap(),
        snapshot.proposal.proposal_digest
    );
    snapshot.repository_record().unwrap();

    // The scan is not committed by capture.
    assert_eq!(f.idx.ops().len(), 1);
    let bytes = f.repo.store().get(f.idx.current_view().unwrap()).unwrap();
    let view = View::decode(&bytes).unwrap();
    assert_eq!(view.working_copy, initial);
    assert!(captured.scan.changed.is_some());
}

#[test]
fn proof_snapshot_captures_agent_run_and_delegation_references() {
    let mut f = fixture();
    init(&mut f);
    let agent = agent(&f, [9; 16]);
    let expected_delegation = match &agent {
        Signer::Agent { delegation_id, .. } => array48(delegation_id).unwrap(),
        Signer::Device(_) => unreachable!(),
    };
    fs::write(f.repo.root().join("agent.txt"), b"agent change\n").unwrap();
    let scan = scan_revision(&f.repo, &f.idx, &[]).unwrap();
    let snapshot = capture_scan(&f.repo, &f.idx, &scan, input(&agent)).unwrap();

    assert_eq!(snapshot.proposal.agent_run_id, Some([9; 16]));
    assert_eq!(snapshot.proposal.delegation_id, Some(expected_delegation));
    let record = snapshot.proposal_record().unwrap();
    assert_eq!(record.bytes(7), Some([9; 16].as_slice()));
    assert_eq!(record.bytes(8), Some(expected_delegation.as_slice()));
}

mod cases_1;
