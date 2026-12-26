use pqvcs_cli_inspect::commands::op::{diff_branches, BranchDelta, BranchDeltaKind};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;

fn oid(label: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, label)
}

#[test]
fn diff_branches_detects_added_moved_and_deleted() {
    let wc = oid(b"wc");
    let r1 = oid(b"r1");
    let r2 = oid(b"r2");
    let r3 = oid(b"r3");

    let before = View::new(
        wc.clone(),
        vec![
            (b"keep".to_vec(), r1.clone()),
            (b"move".to_vec(), r1.clone()),
            (b"drop".to_vec(), r2.clone()),
        ],
    )
    .unwrap();
    let after = View::new(
        wc,
        vec![
            (b"add".to_vec(), r3.clone()),
            (b"keep".to_vec(), r1.clone()),
            (b"move".to_vec(), r2.clone()),
        ],
    )
    .unwrap();

    let deltas = diff_branches(Some(&before), &after);
    assert_eq!(
        deltas,
        vec![
            BranchDelta {
                name: b"add".to_vec(),
                kind: BranchDeltaKind::Added,
                before: None,
                after: Some(r3),
            },
            BranchDelta {
                name: b"drop".to_vec(),
                kind: BranchDeltaKind::Deleted,
                before: Some(r2.clone()),
                after: None,
            },
            BranchDelta {
                name: b"move".to_vec(),
                kind: BranchDeltaKind::Moved,
                before: Some(r1),
                after: Some(r2),
            },
        ]
    );
}

#[test]
fn diff_branches_from_empty_reports_all_as_added() {
    let wc = oid(b"wc");
    let r1 = oid(b"r1");
    let after = View::new(wc, vec![(b"main".to_vec(), r1.clone())]).unwrap();

    let deltas = diff_branches(None, &after);
    assert_eq!(
        deltas,
        vec![BranchDelta {
            name: b"main".to_vec(),
            kind: BranchDeltaKind::Added,
            before: None,
            after: Some(r1),
        }]
    );
}
