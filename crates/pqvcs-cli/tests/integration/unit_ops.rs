//! Public-API `ops` unit tests relocated from `src/ops.rs`.

mod git_tests {
    use pqvcs_kernel::git::{HeadState, ObjectFormat};
    use pqvcs_kernel::history::ChangeId;

    use pqvcs_cli::error::CliError;
    use pqvcs_cli::ops::{record, OpIndex};
    use pqvcs_cli::revset;
    use pqvcs_cli_test_support::lib_fixture::{
        fixture, init, revision, snapshot, undo, view, Fixture,
    };
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::GitSyncRecord;
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::history::View;
    use pqvcs_kernel::record::{op_type, LocalOperationRecord};
    use pqvcs_kernel::store::ObjectStore;
    use pqvcs_kernel::KernelError;

    fn sync_record(f: &Fixture, revisions: Vec<ObjectId>) -> ObjectId {
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            revisions,
        )
        .unwrap();
        f.repo.store().put(&sync.encode().unwrap()).unwrap()
    }

    #[test]
    fn replay_reports_a_missing_git_sync_object_at_the_operation_position() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imported_revision = revision(&f.repo, ChangeId([6; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_revision));
        let sync = sync_record(&f, vec![imported_revision.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();
        std::fs::remove_file(f.repo.store().object_path(&sync)).unwrap();
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(replayed.lazy_git_sync_reads(), 0);
        // Locally created revisions are resolved without reading GIT_IMPORT objects.
        assert_eq!(replayed.creator(&wc).unwrap().unwrap().position, 0);
        assert_eq!(replayed.lazy_git_sync_reads(), 0);
        // Lazily loading the missing GIT_IMPORT reports Corrupt at operation position 1.
        assert!(matches!(
            replayed.creator(&imported_revision),
            Err(KernelError::Corrupt { index: 1 })
        ));
        assert!(matches!(
            replayed.revisions(),
            Err(KernelError::Corrupt { index: 1 })
        ));
        assert!(matches!(
            replayed.created_revisions(1),
            Err(KernelError::Corrupt { index: 1 })
        ));
    }

    #[test]
    fn replay_reports_a_damaged_git_sync_object_at_the_operation_position() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imported_revision = revision(&f.repo, ChangeId([7; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_revision));
        let sync = sync_record(&f, vec![imported_revision.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();
        let path = f.repo.store().object_path(&sync);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(replayed.lazy_git_sync_reads(), 0);
        assert!(matches!(
            replayed.creator(&imported_revision),
            Err(KernelError::Corrupt { index: 1 })
        ));
        assert!(matches!(
            replayed.revisions(),
            Err(KernelError::Corrupt { index: 1 })
        ));
        assert!(matches!(
            replayed.created_revisions(1),
            Err(KernelError::Corrupt { index: 1 })
        ));
    }

    #[test]
    fn git_export_refuses_a_changed_view() {
        let mut f = fixture();
        let wc = init(&mut f);
        let changed = view(&wc, Some(&wc));
        let changed_id = ObjectId::of(f.repo.config().hash, &changed).unwrap();
        let sync = sync_record(&f, vec![]);
        let before = f.idx.current_view().cloned();
        let error = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &changed,
            &[sync],
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CliError::Kernel(KernelError::InvalidParams(
                "this operation type keeps the view unchanged"
            ))
        ));
        assert_eq!(f.idx.ops().len(), 1);
        assert_eq!(f.idx.current_view(), before.as_ref());
        assert!(!f.repo.store().contains(&changed_id).unwrap());
    }

    #[test]
    fn git_import_registers_revisions_for_revset_and_creator() {
        let mut f = fixture();
        let wc = init(&mut f);
        let first_change = ChangeId([1; 16]);
        let second_change = ChangeId([2; 16]);
        let first = revision(&f.repo, first_change, None, b"first import");
        let second = revision(&f.repo, second_change, Some(&first), b"second import");
        let sync = sync_record(&f, vec![first.clone(), second.clone()]);
        let input = f.idx.current_view().unwrap().clone();
        let imported_view = view(&wc, Some(&second));
        let imported = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            std::slice::from_ref(&sync),
            None,
        )
        .unwrap();
        let last_pos = f.idx.ops().len() - 1;
        let op = f
            .idx
            .record(last_pos)
            .unwrap()
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        assert_eq!(op.inputs, [input]);
        let output = ObjectId::of(f.repo.config().hash, &imported_view).unwrap();
        assert_eq!(op.outputs, [output, sync]);

        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(replayed.lazy_git_sync_reads(), 0);
        for idx in [&f.idx, &replayed] {
            assert_eq!(
                idx.revisions().unwrap(),
                &[wc.clone(), first.clone(), second.clone()]
            );
            assert_eq!(
                idx.created_revisions(last_pos).unwrap(),
                &[first.clone(), second.clone()]
            );
            for (change, rev) in [(first_change, &first), (second_change, &second)] {
                assert_eq!(idx.creator(rev).unwrap().unwrap().op_id, imported);
                assert_eq!(&revset::resolve(&f.repo, idx, &rev.render()).unwrap(), rev);
                assert_eq!(
                    &revset::resolve(&f.repo, idx, &change.render()).unwrap(),
                    rev
                );
            }
        }
        assert_eq!(replayed.lazy_git_sync_reads(), 1);
    }

    #[test]
    fn plain_undo_takes_changed_imports_and_skips_exports_and_unchanged_imports() {
        let mut f = fixture();
        init(&mut f);
        let (snapshot_op, wc) = snapshot(&mut f, ChangeId([3; 16]), b"snapshot");
        let imported_revision = revision(&f.repo, ChangeId([4; 16]), None, b"import");
        let imported_view = view(&wc, Some(&imported_revision));
        let sync = sync_record(&f, vec![imported_revision]);
        let imported = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            &[sync],
            None,
        )
        .unwrap();
        assert_eq!(f.idx.undo_target().unwrap().op_id, imported);

        // GIT_EXPORT creates zero revisions during replay, matching validate_sync_revisions.
        let export_revision = revision(&f.repo, ChangeId([5; 16]), None, b"export");
        let sync = sync_record(&f, vec![]);
        let _exported = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &imported_view,
            &[sync],
            None,
        )
        .unwrap();
        let export_pos = f.idx.ops().len() - 1;
        assert_eq!(f.idx.undo_target().unwrap().op_id, imported);

        let sync = sync_record(&f, vec![]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &imported_view,
            &[sync],
            None,
        )
        .unwrap();
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(replayed.lazy_git_sync_reads(), 0);
        assert!(replayed.created_revisions(export_pos).unwrap().is_empty());
        assert_eq!(replayed.lazy_git_sync_reads(), 0);
        assert!(replayed.creator(&export_revision).unwrap().is_none());
        assert_eq!(replayed.undo_target().unwrap().op_id, imported);
        let undo_op = undo(&mut f, &imported);
        assert_eq!(f.idx.undo_target().unwrap().op_id, snapshot_op);
        assert_eq!(f.idx.redo_target().unwrap().op_id, undo_op);

        // A colocated Git export after undo must not supersede redo.
        let post_undo_view =
            View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let post_sync = sync_record(&f, vec![]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &post_undo_view,
            &[post_sync],
            None,
        )
        .unwrap();
        assert_eq!(f.idx.redo_target().unwrap().op_id, undo_op);
    }

    #[test]
    fn redo_target_tracks_undo_stack_and_stops_at_new_work() {
        let mut f = fixture();
        init(&mut f);
        assert!(f.idx.redo_target().is_none());

        let change = ChangeId([7; 16]);
        let (s1, _) = snapshot(&mut f, change, b"one");
        let (s2, _) = snapshot(&mut f, change, b"two");
        assert!(f.idx.redo_target().is_none());

        // Two consecutive undos build a redo stack: u2 then u1.
        let u1 = undo(&mut f, &s2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);
        let u2 = undo(&mut f, &s1);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Redo u2 -> next redo target is u1.
        undo(&mut f, &u2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);

        // Redo u1 -> stack empty.
        undo(&mut f, &u1);
        assert!(f.idx.redo_target().is_none());

        // Undo again, then record new work -> redo is superseded.
        let u3 = undo(&mut f, &s2);
        assert_eq!(f.idx.redo_target().unwrap().op_id, u3);
        let _s3 = snapshot(&mut f, change, b"three");
        assert!(f.idx.redo_target().is_none());
    }

    #[test]
    fn open_rejects_read_lock_mode() {
        let f = fixture();
        let root = f.repo.root().to_path_buf();
        drop(f.idx);
        drop(f.repo);

        let read_repo =
            pqvcs_cli::repo::Repo::open(&root, pqvcs_cli::repo::LockMode::Read).unwrap();
        let err = OpIndex::open(&read_repo).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(_))),
            "expected InvalidParams when opening OpIndex under LockMode::Read, got {err:?}"
        );
    }

    #[test]
    fn on_demand_reads_match_across_open_read_only_and_post_append() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([9; 16]);
        let _ = snapshot(&mut f, change, b"s1");
        let _ = snapshot(&mut f, change, b"s2");

        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(f.idx.ops().len(), 3);
        assert_eq!(ro.ops().len(), 3);

        // OpLogFile stores only frame offsets (no retained Vec<StoredRecord>),
        // so its stack size stays small and constant regardless of record size.
        assert!(std::mem::size_of::<pqvcs_kernel::log::OpLogFile>() < 256);

        for pos in 0..3 {
            let rw_stored = f.idx.record(pos).unwrap();
            let ro_stored = ro.record(pos).unwrap();
            assert_eq!(rw_stored, ro_stored);
            let rw_op = f.idx.operation(pos).unwrap();
            let ro_op = ro.operation(pos).unwrap();
            assert_eq!(rw_op, ro_op);
            assert_eq!(
                rw_op,
                rw_stored
                    .decode_signed_payload::<LocalOperationRecord>()
                    .unwrap()
                    .record
            );
            assert_eq!(f.idx.ops()[pos].client_time, rw_op.client_time);
        }
        assert!(matches!(
            f.idx.record(3),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(matches!(ro.record(3), Err(KernelError::InvalidParams(_))));

        // Appending via record() makes the new frame immediately readable on demand.
        let _ = snapshot(&mut f, change, b"s3");
        assert_eq!(f.idx.ops().len(), 4);
        let appended_stored = f.idx.record(3).unwrap();
        let appended_op = f.idx.operation(3).unwrap();
        assert_eq!(
            appended_op,
            appended_stored
                .decode_signed_payload::<LocalOperationRecord>()
                .unwrap()
                .record
        );
        let (reopened_ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(reopened_ro.record(3).unwrap(), appended_stored);
        assert_eq!(reopened_ro.operation(3).unwrap(), appended_op);
        assert_eq!(
            reopened_ro.read_all_records().unwrap(),
            f.idx.read_all_records().unwrap()
        );
    }

    #[test]
    fn nested_undo_and_redo_marks_preserve_exact_undone_state() {
        let mut f = fixture();
        init(&mut f);
        let change = ChangeId([11; 16]);
        let (s1, _) = snapshot(&mut f, change, b"one");
        let (_s2, _) = snapshot(&mut f, change, b"two");
        let (s3, _) = snapshot(&mut f, change, b"three");
        let (s4, _) = snapshot(&mut f, change, b"four");

        // u1 undoes s3.. (marks s3, s4).
        let u1 = undo(&mut f, &s3);
        let undone_flags =
            |idx: &OpIndex| -> Vec<bool> { idx.ops().iter().map(|op| op.undone).collect() };
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, false, false, true, true, false]
        );
        assert_eq!(f.idx.redo_target().unwrap().op_id, u1);

        // u2 undoes s1.. (marks s1, s2, s3, s4; overlaps u1's marks on s3, s4).
        let u2 = undo(&mut f, &s1);
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, true, true, true, true, false, false]
        );
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Redoing u1 clears only u1's marks: s3 and s4 remain undone because u2 still marks them.
        undo(&mut f, &u1);
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, true, true, true, true, false, false, false]
        );
        assert_eq!(f.idx.redo_target().unwrap().op_id, u2);

        // Redoing u2 clears u2's marks: all snapshots are restored to undone == false.
        undo(&mut f, &u2);
        assert_eq!(
            undone_flags(&f.idx),
            vec![false, false, false, false, false, false, false, false, false]
        );
        assert!(f.idx.redo_target().is_none());
        assert_eq!(f.idx.undo_target().unwrap().op_id, s4);

        // Replaying from disk produces identical undo/redo state.
        let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(undone_flags(&replayed), undone_flags(&f.idx));
        assert_eq!(replayed.redo_target(), f.idx.redo_target());
        assert_eq!(replayed.undo_target(), f.idx.undo_target());
    }

    #[test]
    fn open_and_open_read_only_perform_zero_git_sync_reads_with_50_plus_sync_ops() {
        let mut f = fixture();
        let wc = init(&mut f);
        let mut imported_revs = Vec::new();
        let mut import_positions = Vec::new();
        let mut import_sync_ids = Vec::new();
        let mut export_sync_ids = Vec::new();

        for i in 0..30u8 {
            let rev = revision(&f.repo, ChangeId([100 + i; 16]), None, &[i]);
            let v = view(&wc, Some(&rev));
            let import_sync = sync_record(&f, vec![rev.clone()]);
            record(
                &f.repo,
                &mut f.idx,
                f.device,
                op_type::GIT_IMPORT,
                &v,
                std::slice::from_ref(&import_sync),
                None,
            )
            .unwrap();
            import_positions.push(f.idx.ops().len() - 1);
            import_sync_ids.push(import_sync);
            imported_revs.push(rev);

            let export_sync_obj = GitSyncRecord::new(
                ObjectFormat::Sha1,
                HeadState::Unborn(format!("refs/heads/export-{i}").into_bytes()),
                vec![],
                vec![],
                vec![],
            )
            .unwrap();
            let export_sync = f
                .repo
                .store()
                .put(&export_sync_obj.encode().unwrap())
                .unwrap();
            record(
                &f.repo,
                &mut f.idx,
                f.device,
                op_type::GIT_EXPORT,
                &v,
                std::slice::from_ref(&export_sync),
                None,
            )
            .unwrap();
            export_sync_ids.push(export_sync);
        }

        let (native_op, native_rev) = snapshot(&mut f, ChangeId([200; 16]), b"native tip");

        // Remove all GIT_EXPORT sync objects from disk to prove OpIndex never reads them.
        for export_sync in &export_sync_ids {
            std::fs::remove_file(f.repo.store().object_path(export_sync)).unwrap();
        }

        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(ro.lazy_git_sync_reads(), 0);
        assert_eq!(ro.git_syncs().len(), 60);
        assert_eq!(ro.git_sync_entries().len(), 60);

        let (rw, _) = OpIndex::open(&f.repo).unwrap();
        assert_eq!(rw.lazy_git_sync_reads(), 0);
        assert_eq!(rw.git_syncs().len(), 60);
        assert_eq!(rw.git_sync_entries().len(), 60);

        // Local revision lookup performs zero GIT_IMPORT reads.
        assert_eq!(ro.creator(&native_rev).unwrap().unwrap().op_id, native_op);
        assert_eq!(ro.lazy_git_sync_reads(), 0);

        // Latest imported revision lookup reads only the newest GIT_IMPORT sync record.
        let latest_rev = imported_revs.last().unwrap();
        let latest_pos = *import_positions.last().unwrap();
        assert_eq!(
            ro.creator(latest_rev).unwrap().unwrap().position,
            latest_pos
        );
        assert_eq!(ro.lazy_git_sync_reads(), 1);

        // Repeated creator and created_revisions queries hit the cache (0 additional reads).
        assert_eq!(
            ro.creator(latest_rev).unwrap().unwrap().position,
            latest_pos
        );
        assert_eq!(
            ro.created_revisions(latest_pos).unwrap(),
            std::slice::from_ref(latest_rev)
        );
        assert_eq!(ro.lazy_git_sync_reads(), 1);

        // Querying created_revisions for a specific earlier import reads only that one object.
        let first_rev = &imported_revs[0];
        let first_pos = import_positions[0];
        assert_eq!(
            ro.created_revisions(first_pos).unwrap(),
            std::slice::from_ref(first_rev)
        );
        assert_eq!(ro.lazy_git_sync_reads(), 2);
        assert_eq!(ro.creator(first_rev).unwrap().unwrap().position, first_pos);
        assert_eq!(ro.lazy_git_sync_reads(), 2);

        // Even after deleting the cached GIT_IMPORT objects on disk, repeated queries succeed
        // from the in-process cache.
        std::fs::remove_file(f.repo.store().object_path(&import_sync_ids[0])).unwrap();
        std::fs::remove_file(f.repo.store().object_path(import_sync_ids.last().unwrap())).unwrap();
        assert_eq!(
            ro.creator(latest_rev).unwrap().unwrap().position,
            latest_pos
        );
        assert_eq!(
            ro.created_revisions(first_pos).unwrap(),
            std::slice::from_ref(first_rev)
        );
        assert_eq!(ro.lazy_git_sync_reads(), 2);

        // Full revisions() on rw hydrates all 30 GIT_IMPORT records in exact log order and caches them.
        // Restore the two deleted files first for rw? Instead, check rw on a fresh fixture below.
        drop(rw);
    }

    #[test]
    fn lazy_revisions_hydrates_in_exact_log_order_and_caches() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imp1 = revision(&f.repo, ChangeId([210; 16]), None, b"imp1");
        let v1 = view(&wc, Some(&imp1));
        let sync1 = sync_record(&f, vec![imp1.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &v1,
            &[sync1],
            None,
        )
        .unwrap();
        let (_, snap1) = snapshot(&mut f, ChangeId([211; 16]), b"snap1");
        let snap1_view = view(&snap1, None);
        let exp_sync = sync_record(&f, vec![]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_EXPORT,
            &snap1_view,
            &[exp_sync],
            None,
        )
        .unwrap();
        let imp2 = revision(&f.repo, ChangeId([212; 16]), None, b"imp2");
        let v2 = view(&snap1, Some(&imp2));
        let sync2 = sync_record(&f, vec![imp2.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &v2,
            &[sync2],
            None,
        )
        .unwrap();
        let (_, snap2) = snapshot(&mut f, ChangeId([213; 16]), b"snap2");

        let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
        assert_eq!(ro.lazy_git_sync_reads(), 0);
        assert_eq!(ro.revisions().unwrap(), &[wc, imp1, snap1, imp2, snap2]);
        assert_eq!(ro.revisions().unwrap(), f.idx.revisions().unwrap());
        assert_eq!(ro.lazy_git_sync_reads(), 2);
        // Repeated revisions() call is cached.
        assert_eq!(ro.revisions().unwrap(), f.idx.revisions().unwrap());
        assert_eq!(ro.lazy_git_sync_reads(), 2);
    }

    #[test]
    fn refresh_under_lock_resets_lazy_git_import_state_when_oplog_grows() {
        let mut f = fixture();
        let wc = init(&mut f);
        let imp1 = revision(&f.repo, ChangeId([220; 16]), None, b"imp1");
        let v1 = view(&wc, Some(&imp1));
        let sync1 = sync_record(&f, vec![imp1.clone()]);
        record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &v1,
            &[sync1],
            None,
        )
        .unwrap();

        // Open a second writable OpIndex and populate its lazy cache (including a miss).
        let (mut stale, _) = OpIndex::open(&f.repo).unwrap();
        let imp2 = revision(&f.repo, ChangeId([221; 16]), None, b"imp2");
        assert!(stale.creator(&imp2).unwrap().is_none());
        assert_eq!(stale.revisions().unwrap(), &[wc.clone(), imp1.clone()]);

        // Append a new GIT_IMPORT via f.idx so .ord/oplog grows.
        let v2 = view(&wc, Some(&imp2));
        let sync2 = sync_record(&f, vec![imp2.clone()]);
        let imp2_op = record(
            &f.repo,
            &mut f.idx,
            f.device,
            op_type::GIT_IMPORT,
            &v2,
            &[sync2],
            None,
        )
        .unwrap();

        // Recording through `stale` triggers `refresh_under_lock`, resetting lazy caches.
        let (_, snap_rev) = {
            let rev = revision(&f.repo, ChangeId([222; 16]), None, b"after refresh");
            let op = record(
                &f.repo,
                &mut stale,
                f.device,
                op_type::SNAPSHOT,
                &view(&rev, Some(&imp2)),
                std::slice::from_ref(&rev),
                None,
            )
            .unwrap();
            (op, rev)
        };
        assert_eq!(stale.creator(&imp2).unwrap().unwrap().op_id, imp2_op);
        assert_eq!(stale.revisions().unwrap(), &[wc, imp1, imp2, snap_rev]);
    }
}
