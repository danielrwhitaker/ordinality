use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::head::{
    lookup_before, read, read_file, reconcile_for_view, write, write_transition, LocalHead,
    MAX_HISTORY_ENTRIES,
};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::KernelError;

use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::hash::HashAlgorithm;

use pqvcs_cli_core::ops::test_support::TestDir;

fn test_id(byte: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
}

#[test]
fn round_trip_attached_and_detached_with_history() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    assert_eq!(read(&repo).unwrap(), None);

    let op1 = test_id(1);
    write_transition(
        &repo,
        &op1,
        None,
        &LocalHead::Attached(b"feat/auth".to_vec()),
    )
    .unwrap();
    assert_eq!(
        read(&repo).unwrap(),
        Some(LocalHead::Attached(b"feat/auth".to_vec()))
    );
    assert_eq!(lookup_before(&repo, &op1).unwrap(), Some(None));

    let op2 = test_id(2);
    write_transition(
        &repo,
        &op2,
        Some(LocalHead::Attached(b"feat/auth".to_vec())),
        &LocalHead::Detached,
    )
    .unwrap();
    assert_eq!(read(&repo).unwrap(), Some(LocalHead::Detached));
    assert_eq!(
        lookup_before(&repo, &op2).unwrap(),
        Some(Some(LocalHead::Attached(b"feat/auth".to_vec())))
    );
    assert_eq!(lookup_before(&repo, &op1).unwrap(), Some(None));
}

#[test]
fn history_is_bounded_to_max_entries() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();

    for i in 0..(MAX_HISTORY_ENTRIES + 10) {
        let op = test_id((i % 250) as u8);
        write_transition(
            &repo,
            &op,
            Some(LocalHead::Detached),
            &LocalHead::Attached(format!("b/{i}").into_bytes()),
        )
        .unwrap();
    }
    let parsed = read_file(&repo).unwrap().unwrap();
    assert_eq!(parsed.history.len(), MAX_HISTORY_ENTRIES);
}

#[test]
fn reconcile_never_points_to_deleted_branch() {
    let wc = test_id(10);
    let r1 = test_id(1);
    let r2 = test_id(2);
    let view = View::new(wc, vec![(b"main".to_vec(), r1.clone())]).unwrap();

    // Deleted branch reconciles to main when wc_parent == main.
    assert_eq!(
        reconcile_for_view(
            &view,
            Some(&r1),
            Some(&LocalHead::Attached(b"feat/gone".to_vec())),
            true,
        ),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    // Deleted branch reconciles to Detached when wc_parent matches no branch.
    assert_eq!(
        reconcile_for_view(
            &view,
            Some(&r2),
            Some(&LocalHead::Attached(b"feat/gone".to_vec())),
            true,
        ),
        Some(LocalHead::Detached)
    );

    // Non-history candidate that no longer matches wc_parent reconciles away.
    assert_eq!(
        reconcile_for_view(
            &view,
            Some(&r2),
            Some(&LocalHead::Attached(b"main".to_vec())),
            false,
        ),
        Some(LocalHead::Detached)
    );
}

#[test]
fn write_requires_write_lock() {
    let dir = TestDir::new();
    let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
    drop(repo);
    let ro = Repo::open(&dir.0, LockMode::Read).unwrap();
    let err = write(&ro, &LocalHead::Detached).unwrap_err();
    assert!(matches!(
        err,
        CliError::Kernel(KernelError::InvalidParams(_))
    ));
}
