use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use pqvcs_cli_core::ops::test_support::{fixture, init, revision, view};
use pqvcs_cli_core::ops::{record_batch, PendingOp};
use pqvcs_cli_core::CliError;

#[test]
fn record_batch_chains_snapshot_and_save_in_single_append() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let init_op_id = f.idx.ops()[0].op_id.clone();

    let snap_rev = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"");
    let snap_view = view(&snap_rev, None);
    let described_rev = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&init_rev),
        b"saved msg",
    );
    let next_rev = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&described_rev),
        b"",
    );
    let save_view = view(&next_rev, Some(&described_rev));

    let batch = f.repo.store().batch();
    let snap_view_id = batch.put(&snap_view.encode().unwrap()).unwrap();
    batch.put(&save_view.encode().unwrap()).unwrap();
    batch.finish().unwrap();

    let save_created = [described_rev, next_rev];
    let ids = record_batch(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[
            PendingOp {
                op_type: op_type::SNAPSHOT,
                view: &snap_view,
                created: std::slice::from_ref(&snap_rev),
                second_input: None,
            },
            PendingOp {
                op_type: op_type::SAVE,
                view: &save_view,
                created: &save_created,
                second_input: None,
            },
        ],
    )
    .unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(f.idx.ops().len(), 3);
    assert_eq!(f.idx.ops()[1].op_type, op_type::SNAPSHOT);
    assert_eq!(f.idx.ops()[2].op_type, op_type::SAVE);
    assert_eq!(f.idx.ops()[2].input_view.as_ref(), Some(&snap_view_id));

    let snap_record = f.idx.operation(1).unwrap();
    let save_record = f.idx.operation(2).unwrap();
    assert_eq!(snap_record.previous, init_op_id.digest());
    assert_eq!(save_record.previous, ids[0].digest());

    let before_len = f.idx.ops().len();
    let bad_rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
    let bad_view = view(&bad_rev, None);
    let err = record_batch(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[
            PendingOp {
                op_type: op_type::SNAPSHOT,
                view: &bad_view,
                created: std::slice::from_ref(&bad_rev),
                second_input: None,
            },
            PendingOp {
                op_type: op_type::SAVE,
                view: &bad_view,
                created: &[],
                second_input: None,
            },
        ],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::Kernel(KernelError::InvalidParams(_))
    ));
    assert_eq!(f.idx.ops().len(), before_len);
}
