//! Signature-dependent `ops` unit tests relocated from `src/ops.rs`.
//!
//! Runs in both default and `--no-default-features` builds via `backend_integration`.

use pqvcs_cli::error::CliError;
use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::{op_type, LocalOperationRecord, SignedRecord};
use pqvcs_kernel::KernelError;

use pqvcs_cli_test_support::lib_fixture::{fixture, init, revision, snapshot, undo, view, Fixture};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::{DelegationRecord, DelegationScope};

/// An Agent signer for run `[3; 16]`.
fn agent(f: &Fixture) -> Signer {
    agent_for(f, [3; 16])
}

/// An Agent signer for `run`, with a Delegation that is valid around now.
fn agent_for(f: &Fixture, run: [u8; 16]) -> Signer {
    let now = SystemClock.now();
    agent_within(
        f,
        run,
        now.saturating_sub(1_000),
        now.saturating_add(3_600_000),
    )
}

/// An Agent signer for `run` whose Delegation covers `not_before..expiry`.
fn agent_within(f: &Fixture, run: [u8; 16], not_before: u64, expiry: u64) -> Signer {
    let key = KeyPair::generate(Profile::Default).unwrap();
    let record = DelegationRecord {
        delegator: f.device.key().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:agent".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![pqvcs_kernel::record::ActionType::Land],
        }],
        not_before,
        expiry,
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

#[test]
fn agent_operations_outside_the_delegation_window_are_refused() {
    let mut f = fixture();
    let rev = init(&mut f);
    let v0 = view(&rev, None);
    let now = SystemClock.now();
    // Expired, expiring by now, and not yet valid.
    for (not_before, expiry) in [(0, 1), (0, now), (u64::MAX - 1, u64::MAX)] {
        let agent = agent_within(&f, [6; 16], not_before, expiry);
        let before = f.idx.ops().len();
        let err = record(
            &f.repo,
            &mut f.idx,
            &agent,
            op_type::RUN_START,
            &v0,
            &[],
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CliError::AgentWindow), "{err}");
        assert_eq!(f.idx.ops().len(), before, "nothing appended");
        assert!(
            !pqvcs_cli::keys::signer_path(&f.repo, &agent.key().key_id()).exists(),
            "no signer file for a refused operation"
        );
    }
    // Accepted from not_before on; the stored time is the one checked.
    let agent = agent_within(&f, [6; 16], now, now.saturating_add(3_600_000));
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    let (_, op) = last(&f);
    assert!(op.client_time >= now);
}

/// The last Operation as stored, decoded.
fn last(f: &Fixture) -> (SignedRecord<LocalOperationRecord>, LocalOperationRecord) {
    let pos = f.idx.ops().len() - 1;
    let stored = f.idx.record(pos).unwrap();
    let signed = stored.to_signed::<LocalOperationRecord>().unwrap();
    let op = signed.decode_record().unwrap();
    (signed, op)
}

fn view_id(f: &Fixture, v: &View) -> ObjectId {
    ObjectId::of(f.repo.config().hash, v).unwrap()
}

#[test]
fn every_operation_type_has_the_data_models_inputs_and_outputs() {
    let mut f = fixture();
    let agent = agent(&f);
    let change = ChangeId::random().unwrap();
    let mut ops: Vec<(u64, ObjectId)> = Vec::new();
    // Checks the last record against the table, then remembers its Op_ID.
    let mut check = |f: &Fixture,
                     t: u64,
                     input: Option<ObjectId>,
                     second: Option<&ObjectId>,
                     v: &View,
                     created: &[ObjectId],
                     signer: &Signer| {
        let (signed, op) = last(f);
        assert_eq!(op.operation_type, t);
        let expected_inputs: Vec<ObjectId> = input.into_iter().chain(second.cloned()).collect();
        assert_eq!(op.inputs, expected_inputs, "type {t} inputs");
        let mut expected_outputs = vec![view_id(f, v)];
        expected_outputs.extend_from_slice(created);
        assert_eq!(op.outputs, expected_outputs, "type {t} outputs");
        assert_eq!(op.signer, signer.key().key_id());
        assert_eq!(op.repository, f.repo.config().repository.to_vec());
        match signer {
            Signer::Device(_) => {
                assert_eq!((op.delegation, op.agent_run), (None, None));
            }
            Signer::Agent {
                delegation_id, run, ..
            } => {
                assert_eq!(op.delegation.as_ref(), Some(delegation_id));
                assert_eq!(op.agent_run.as_deref(), Some(&run[..]));
            }
        }
        signed
            .verify(f.repo.config().profile, signer.key().public())
            .unwrap();
        let id = ObjectId::of_encoded(f.repo.config().hash, &signed.payload);
        ops.push((t, id.clone()));
        id
    };

    // 1 init: no inputs, [View, first Revision].
    let r0 = revision(&f.repo, change, None, b"0");
    let v0 = view(&r0, None);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&r0),
        None,
    )
    .unwrap();
    check(
        &f,
        op_type::INIT,
        None,
        None,
        &v0,
        std::slice::from_ref(&r0),
        f.device,
    );

    // 2 snapshot: [previous View], [View, new Revision].
    let r1 = revision(&f.repo, change, None, b"1");
    let v1 = view(&r1, None);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();
    let snap = check(
        &f,
        op_type::SNAPSHOT,
        Some(view_id(&f, &v0)),
        None,
        &v1,
        std::slice::from_ref(&r1),
        f.device,
    );

    // 3 save: [View, described Revision, new Working_Copy_Change Revision].
    let described = revision(&f.repo, change, None, b"saved");
    let next = revision(&f.repo, ChangeId::random().unwrap(), Some(&described), b"");
    let v2 = view(&next, Some(&described));
    let created = [described.clone(), next.clone()];
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::SAVE,
        &v2,
        &created,
        None,
    )
    .unwrap();
    check(
        &f,
        op_type::SAVE,
        Some(view_id(&f, &v1)),
        None,
        &v2,
        &created,
        f.device,
    );

    // 4 undo: [previous View, undone Op_ID], [View].
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::UNDO,
        &v0,
        &[],
        Some(&snap),
    )
    .unwrap();
    check(
        &f,
        op_type::UNDO,
        Some(view_id(&f, &v2)),
        Some(&snap),
        &v0,
        &[],
        f.device,
    );

    // 5 restore: [View, new Revision].
    let r5 = revision(&f.repo, change, None, b"5");
    let v5 = view(&r5, None);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RESTORE,
        &v5,
        std::slice::from_ref(&r5),
        None,
    )
    .unwrap();
    check(
        &f,
        op_type::RESTORE,
        Some(view_id(&f, &v0)),
        None,
        &v5,
        std::slice::from_ref(&r5),
        f.device,
    );

    // 6 agent run start: [View] unchanged, Agent-signed.
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v5,
        &[],
        None,
    )
    .unwrap();
    let start = check(
        &f,
        op_type::RUN_START,
        Some(view_id(&f, &v5)),
        None,
        &v5,
        &[],
        &agent,
    );

    // 2 snapshot by the Agent_Key: its own chain starts at the zero hash.
    let r6 = revision(&f.repo, change, None, b"6");
    let v6 = view(&r6, None);
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::SNAPSHOT,
        &v6,
        std::slice::from_ref(&r6),
        None,
    )
    .unwrap();
    let (_, op) = last(&f);
    assert_eq!(
        op.previous,
        f.repo.config().hash.digest(&last_payload_of(&f, &start))
    );
    check(
        &f,
        op_type::SNAPSHOT,
        Some(view_id(&f, &v5)),
        None,
        &v6,
        std::slice::from_ref(&r6),
        &agent,
    );

    // 7 agent run end: [View] unchanged.
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &v6,
        &[],
        None,
    )
    .unwrap();
    check(
        &f,
        op_type::RUN_END,
        Some(view_id(&f, &v6)),
        None,
        &v6,
        &[],
        &agent,
    );

    // 8 undo by agent run: [previous View, run start Op_ID], [View, new Revision].
    let r8 = revision(&f.repo, change, None, b"8");
    let v8 = view(&r8, None);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::UNDO_RUN,
        &v8,
        std::slice::from_ref(&r8),
        Some(&start),
    )
    .unwrap();
    check(
        &f,
        op_type::UNDO_RUN,
        Some(view_id(&f, &v6)),
        Some(&start),
        &v8,
        std::slice::from_ref(&r8),
        f.device,
    );

    // 9 rescue: [current View], [current View unchanged, Rescue_Revision].
    let rescue = revision(&f.repo, ChangeId::random().unwrap(), Some(&r8), b"rescued");
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RESCUE,
        &v8,
        std::slice::from_ref(&rescue),
        None,
    )
    .unwrap();
    check(
        &f,
        op_type::RESCUE,
        Some(view_id(&f, &v8)),
        None,
        &v8,
        std::slice::from_ref(&rescue),
        f.device,
    );

    // 10 run closed: [previous View, run start Op_ID], [View] or [View,
    // new Revision], each closing its own still-open run.
    let open_a = agent_for(&f, [4; 16]);
    record(
        &f.repo,
        &mut f.idx,
        &open_a,
        op_type::RUN_START,
        &v8,
        &[],
        None,
    )
    .unwrap();
    let start_a = check(
        &f,
        op_type::RUN_START,
        Some(view_id(&f, &v8)),
        None,
        &v8,
        &[],
        &open_a,
    );
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RUN_CLOSED,
        &v8,
        &[],
        Some(&start_a),
    )
    .unwrap();
    check(
        &f,
        op_type::RUN_CLOSED,
        Some(view_id(&f, &v8)),
        Some(&start_a),
        &v8,
        &[],
        f.device,
    );
    let open_b = agent_for(&f, [5; 16]);
    record(
        &f.repo,
        &mut f.idx,
        &open_b,
        op_type::RUN_START,
        &v8,
        &[],
        None,
    )
    .unwrap();
    let start_b = check(
        &f,
        op_type::RUN_START,
        Some(view_id(&f, &v8)),
        None,
        &v8,
        &[],
        &open_b,
    );
    let r10 = revision(&f.repo, change, None, b"10");
    let v10 = view(&r10, None);
    let created = std::slice::from_ref(&r10);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RUN_CLOSED,
        &v10,
        created,
        Some(&start_b),
    )
    .unwrap();
    check(
        &f,
        op_type::RUN_CLOSED,
        Some(view_id(&f, &v8)),
        Some(&start_b),
        &v10,
        created,
        f.device,
    );

    assert_eq!(ops.len(), 14);
    // Each signer's chain: previous = H(its previous payload), zero first.
    let reopened = OpIndex::open(&f.repo).unwrap().0;
    assert_eq!(reopened.ops(), f.idx.ops());
    assert_eq!(reopened.revisions().unwrap(), f.idx.revisions().unwrap());
    assert_eq!(
        reopened.creator(&rescue).unwrap().unwrap().op_type,
        op_type::RESCUE
    );
    assert_eq!(
        reopened.creator(&described).unwrap().unwrap().op_type,
        op_type::SAVE
    );
    let device_last = ops.last().unwrap().1.clone();
    assert_eq!(
        reopened.head(&f.device.key().key_id()),
        Some(device_last.digest())
    );
}

fn last_payload_of(f: &Fixture, id: &ObjectId) -> Vec<u8> {
    let p = f.idx.by_id(id).unwrap().position;
    f.idx.record(p).unwrap().payload
}

#[test]
fn first_operation_of_a_signer_has_the_zero_hash_and_later_ones_chain() {
    let mut f = fixture();
    init(&mut f);
    let (_, first) = last(&f);
    assert_eq!(first.previous, f.repo.config().hash.zero());
    let (s1, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"a");
    let (_, op) = last(&f);
    let init_payload = f.idx.record(0).unwrap().payload;
    assert_eq!(op.previous, f.repo.config().hash.digest(&init_payload));
    // An Op_ID is the payload's hash, not the stored record's.
    let rec1 = f.idx.record(1).unwrap();
    let stored = rec1.encode().unwrap();
    assert_ne!(s1, ObjectId::of_encoded(f.repo.config().hash, &stored));
    assert_eq!(
        s1,
        ObjectId::of_encoded(f.repo.config().hash, &rec1.payload)
    );
}

#[test]
fn repository_ids_come_from_config() {
    let mut f = fixture();
    init(&mut f);
    snapshot(&mut f, ChangeId::random().unwrap(), b"a");
    let config_id = f.repo.config().repository;
    for stored in f.idx.read_all_records().unwrap() {
        let op = stored
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        // The 16 bytes themselves, not their hex text.
        assert_eq!(op.repository, config_id.to_vec());
    }
}

#[test]
fn undo_of_an_undo_is_a_redo_and_the_next_undo_targets_the_redone_operation() {
    let mut f = fixture();
    init(&mut f);
    let c = ChangeId::random().unwrap();
    let (s1, _) = snapshot(&mut f, c, b"1");
    let (s2, _) = snapshot(&mut f, c, b"2");
    assert_eq!(f.idx.undo_target().unwrap().op_id, s2);

    let u1 = undo(&mut f, &s2);
    assert!(f.idx.by_id(&s2).unwrap().undone);
    assert_eq!(f.idx.undo_target().unwrap().op_id, s1);

    // `undo --op <u1>`: a redo, which clears u1's marks.
    let redo = undo(&mut f, &u1);
    assert!(!f.idx.by_id(&s2).unwrap().undone);
    assert_eq!(f.idx.undo_target().unwrap().op_id, s2);
    assert!(f.idx.by_id(&redo).is_some());

    // The same after replaying the log.
    let reopened = OpIndex::open(&f.repo).unwrap().0;
    assert_eq!(reopened.undo_target().unwrap().op_id, s2);
}

#[test]
fn undo_op_of_an_earlier_operation_marks_everything_after_it() {
    let mut f = fixture();
    init(&mut f);
    let c = ChangeId::random().unwrap();
    let (s1, _) = snapshot(&mut f, c, b"1");
    let (s2, _) = snapshot(&mut f, c, b"2");
    let (s3, _) = snapshot(&mut f, c, b"3");
    // `undo --op <s2>` takes back s2 and everything after it.
    let u = undo(&mut f, &s2);
    for id in [&s2, &s3] {
        assert!(f.idx.by_id(id).unwrap().undone);
    }
    assert_eq!(f.idx.undo_target().unwrap().op_id, s1);
    // A second, separate undo keeps its own marks when the first is redone.
    let u2 = undo(&mut f, &s1);
    undo(&mut f, &u);
    assert!(f.idx.by_id(&s1).unwrap().undone, "u2's marks stay");
    assert!(f.idx.by_id(&s2).unwrap().undone, "u2 marked s2 too");
    undo(&mut f, &u2);
    assert_eq!(f.idx.undo_target().unwrap().op_id, s3);
}

#[test]
fn rescue_run_closed_and_run_operations_are_never_plain_undo_targets() {
    let mut f = fixture();
    let r0 = init(&mut f);
    assert!(f.idx.undo_target().is_none(), "init is never a target");
    let agent = agent(&f);
    let v0 = view(&r0, None);
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &v0,
        &[],
        None,
    )
    .unwrap();
    let rescue = revision(&f.repo, ChangeId::random().unwrap(), Some(&r0), b"rescued");
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RESCUE,
        &v0,
        &[rescue],
        None,
    )
    .unwrap();
    // A second run, left open, then closed.
    let dead = agent_for(&f, [9; 16]);
    let start = record(
        &f.repo,
        &mut f.idx,
        &dead,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    let r1 = revision(&f.repo, ChangeId::random().unwrap(), None, b"closed");
    let v1 = view(&r1, None);
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RUN_CLOSED,
        &v1,
        &[r1],
        Some(&start),
    )
    .unwrap();
    assert!(f.idx.undo_target().is_none());

    let (s, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"s");
    assert_eq!(f.idx.undo_target().unwrap().op_id, s);
    undo(&mut f, &s);
    assert!(
        f.idx.undo_target().is_none(),
        "only rescue and run ops remain"
    );
}

#[test]
fn run_closed_is_refused_for_an_ended_or_already_closed_run_or_a_non_start() {
    let mut f = fixture();
    let r0 = init(&mut f);
    let v0 = view(&r0, None);
    let refused = |f: &mut Fixture, second: &ObjectId| {
        let before = f.idx.ops().len();
        let err = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::RUN_CLOSED,
            &v0,
            &[],
            Some(second),
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(m)) if m.contains("still open")),
            "{err}"
        );
        assert_eq!(f.idx.ops().len(), before, "nothing appended");
    };

    // A run that ended.
    let ended = agent_for(&f, [1; 16]);
    let ended_start = record(
        &f.repo,
        &mut f.idx,
        &ended,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    assert!(f.idx.run_is_open(&ended_start));
    record(
        &f.repo,
        &mut f.idx,
        &ended,
        op_type::RUN_END,
        &v0,
        &[],
        None,
    )
    .unwrap();
    assert!(!f.idx.run_is_open(&ended_start));
    refused(&mut f, &ended_start);

    // A run already closed once.
    let dead = agent_for(&f, [2; 16]);
    let dead_start = record(
        &f.repo,
        &mut f.idx,
        &dead,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RUN_CLOSED,
        &v0,
        &[],
        Some(&dead_start),
    )
    .unwrap();
    assert!(!f.idx.run_is_open(&dead_start));
    refused(&mut f, &dead_start);

    // An Operation that isn't a run start.
    let (snap, _) = snapshot(&mut f, ChangeId::random().unwrap(), b"s");
    let v = f.idx.current_view().cloned().unwrap();
    assert_ne!(v, view_id(&f, &v0));
    let before = f.idx.ops().len();
    let err = record(
        &f.repo,
        &mut f.idx,
        f.device,
        op_type::RUN_CLOSED,
        &v0,
        &[],
        Some(&snap),
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
        "{err}"
    );
    assert_eq!(f.idx.ops().len(), before);

    // The same holds after replaying the log.
    let reopened = OpIndex::open(&f.repo).unwrap().0;
    assert!(!reopened.run_is_open(&ended_start));
    assert!(!reopened.run_is_open(&dead_start));
}

#[test]
fn arguments_that_dont_fit_the_type_are_refused_and_nothing_is_written() {
    let mut f = fixture();
    let r0 = init(&mut f);
    let v0 = view(&r0, None);
    let agent = agent(&f);
    let (s, r1) = snapshot(&mut f, ChangeId::random().unwrap(), b"s");
    let v1 = view(&r1, None);
    let before = f.idx.ops().len();
    let unknown = ObjectId::of_encoded(f.repo.config().hash, b"nothing");
    // Signer, type, View, created Revisions, second input.
    type Case<'a> = (
        &'a Signer,
        u64,
        &'a View,
        Vec<ObjectId>,
        Option<&'a ObjectId>,
    );
    let cases: Vec<Case<'_>> = vec![
        (f.device, 99, &v1, vec![], None),
        (f.device, op_type::INIT, &v1, vec![r1.clone()], None),
        (f.device, op_type::SNAPSHOT, &v1, vec![], None),
        (f.device, op_type::SAVE, &v1, vec![r1.clone()], None),
        (f.device, op_type::UNDO, &v0, vec![], None),
        (f.device, op_type::UNDO, &v0, vec![], Some(&unknown)),
        (f.device, op_type::RUN_START, &v1, vec![], None),
        (&agent, op_type::RUN_START, &v0, vec![], None),
        (&agent, op_type::RUN_CLOSED, &v1, vec![], Some(&s)),
        (f.device, op_type::RESCUE, &v0, vec![r1.clone()], None),
        (
            f.device,
            op_type::SNAPSHOT,
            &v1,
            vec![unknown.clone()],
            None,
        ),
    ];
    for (signer, t, v, created, second) in cases {
        let err = record(&f.repo, &mut f.idx, signer, t, v, &created, second).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Kernel(KernelError::InvalidParams(_) | KernelError::NotFound(_))
            ),
            "type {t}: {err}"
        );
        assert_eq!(f.idx.ops().len(), before, "type {t} wrote");
    }
}

#[test]
fn record_writes_the_signer_file_before_the_first_operation() {
    let mut f = fixture();
    let path = pqvcs_cli::keys::signer_path(&f.repo, &f.device.key().key_id());
    assert!(!path.exists());
    init(&mut f);
    assert!(path.is_file());
}
