#[cfg(unix)]
use pqvcs_cli_core::wc::file_kind::{classify_regular_file, owner_exec_bit};
use pqvcs_cli_core::wc::file_kind::{
    classify_regular_file_for_platform, classify_resolved_file_for_platform, ConflictSideKinds,
};
use pqvcs_cli_core::wc::state::PathState;
use pqvcs_kernel::history::EntryKind;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

fn dummy_id() -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, b"dummy")
}

#[test]
fn regular_file_unix_checks_owner_exec_bit() {
    assert_eq!(
        classify_regular_file_for_platform(true, false, Some(EntryKind::Executable)),
        EntryKind::File
    );
    assert_eq!(
        classify_regular_file_for_platform(true, true, Some(EntryKind::File)),
        EntryKind::Executable
    );
}

#[test]
fn regular_file_non_unix_preserves_prior_executable() {
    assert_eq!(
        classify_regular_file_for_platform(false, false, Some(EntryKind::Executable)),
        EntryKind::Executable
    );
    assert_eq!(
        classify_regular_file_for_platform(false, false, Some(EntryKind::File)),
        EntryKind::File
    );
    assert_eq!(
        classify_regular_file_for_platform(false, false, None),
        EntryKind::File
    );
}

#[test]
fn resolved_file_non_unix_executable_precedence_matches_tool() {
    let cases = [
        (
            ConflictSideKinds {
                current: Some(EntryKind::Executable),
                other: Some(EntryKind::File),
                base: Some(EntryKind::File),
            },
            EntryKind::Executable,
        ),
        (
            ConflictSideKinds {
                current: Some(EntryKind::File),
                other: Some(EntryKind::Executable),
                base: Some(EntryKind::Executable),
            },
            EntryKind::File,
        ),
        (
            ConflictSideKinds {
                current: None,
                other: Some(EntryKind::Executable),
                base: Some(EntryKind::File),
            },
            EntryKind::Executable,
        ),
        (
            ConflictSideKinds {
                current: None,
                other: Some(EntryKind::File),
                base: Some(EntryKind::Executable),
            },
            EntryKind::File,
        ),
        (
            ConflictSideKinds {
                current: None,
                other: None,
                base: Some(EntryKind::Executable),
            },
            EntryKind::Executable,
        ),
        (ConflictSideKinds::default(), EntryKind::File),
    ];

    for (sides, expected) in cases {
        let actual =
            classify_resolved_file_for_platform(false, false, b"run.sh", sides, None).unwrap();
        assert_eq!(actual, expected, "sides={sides:?}");
    }
}

#[test]
fn resolved_file_non_unix_preserves_symlink_fallbacks() {
    let symlink_state = PathState::SymlinkAsFile { target: dummy_id() };
    assert_eq!(
        classify_resolved_file_for_platform(
            false,
            false,
            b"link",
            ConflictSideKinds::default(),
            Some(&symlink_state),
        )
        .unwrap(),
        EntryKind::Symlink
    );

    let symlink_only = ConflictSideKinds {
        current: Some(EntryKind::Symlink),
        other: Some(EntryKind::Symlink),
        base: Some(EntryKind::Symlink),
    };
    assert_eq!(
        classify_resolved_file_for_platform(false, false, b"link", symlink_only, None).unwrap(),
        EntryKind::Symlink
    );

    let symlink_vs_delete = ConflictSideKinds {
        current: Some(EntryKind::Symlink),
        other: None,
        base: Some(EntryKind::Symlink),
    };
    assert_eq!(
        classify_resolved_file_for_platform(false, false, b"link", symlink_vs_delete, None)
            .unwrap(),
        EntryKind::Symlink
    );
}

#[test]
fn resolved_file_non_unix_rejects_mixed_symlink_and_file() {
    let mixed_cases = [
        ConflictSideKinds {
            current: Some(EntryKind::Symlink),
            other: Some(EntryKind::File),
            base: None,
        },
        ConflictSideKinds {
            current: Some(EntryKind::Executable),
            other: Some(EntryKind::Symlink),
            base: None,
        },
        ConflictSideKinds {
            current: None,
            other: Some(EntryKind::File),
            base: Some(EntryKind::Symlink),
        },
    ];

    let symlink_state = PathState::SymlinkAsFile { target: dummy_id() };
    for sides in mixed_cases {
        let err = classify_resolved_file_for_platform(
            false,
            false,
            b"ambiguous",
            sides,
            Some(&symlink_state),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("ord resolve --take"),
            "expected guidance to use ord resolve --take, got: {msg}"
        );
    }
}

#[cfg(unix)]
#[test]
fn owner_exec_bit_distinguishes_0610_and_0700() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let dir = pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("ord-file-kind-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let group_exec = dir.join("group_exec");
    fs::write(&group_exec, b"echo hi\n").unwrap();
    fs::set_permissions(&group_exec, fs::Permissions::from_mode(0o610)).unwrap();
    let meta_0610 = fs::symlink_metadata(&group_exec).unwrap();
    assert!(!owner_exec_bit(&meta_0610));
    assert_eq!(classify_regular_file(&meta_0610, None), EntryKind::File);

    let owner_exec = dir.join("owner_exec");
    fs::write(&owner_exec, b"echo hi\n").unwrap();
    fs::set_permissions(&owner_exec, fs::Permissions::from_mode(0o700)).unwrap();
    let meta_0700 = fs::symlink_metadata(&owner_exec).unwrap();
    assert!(owner_exec_bit(&meta_0700));
    assert_eq!(
        classify_regular_file(&meta_0700, None),
        EntryKind::Executable
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolved_file_unix_rejects_any_symlink_conflict_side() {
    let cases = [
        ConflictSideKinds {
            current: Some(EntryKind::Symlink),
            other: Some(EntryKind::Symlink),
            base: Some(EntryKind::Symlink),
        },
        ConflictSideKinds {
            current: Some(EntryKind::File),
            other: Some(EntryKind::Symlink),
            base: None,
        },
        ConflictSideKinds {
            current: Some(EntryKind::Symlink),
            other: Some(EntryKind::Executable),
            base: None,
        },
        ConflictSideKinds {
            current: None,
            other: None,
            base: Some(EntryKind::Symlink),
        },
    ];

    for sides in cases {
        let err =
            classify_resolved_file_for_platform(true, false, b"link", sides, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("ord resolve --take <side>"),
            "expected --take guidance, got: {msg}"
        );
        assert!(
            msg.contains("replace link with a symlink"),
            "expected symlink replacement guidance, got: {msg}"
        );
    }

    // Non-symlink conflicts on Unix still resolve based on owner execute bit.
    let file_sides = ConflictSideKinds {
        current: Some(EntryKind::File),
        other: Some(EntryKind::Executable),
        base: Some(EntryKind::File),
    };
    assert_eq!(
        classify_resolved_file_for_platform(true, false, b"f", file_sides, None).unwrap(),
        EntryKind::File
    );
    assert_eq!(
        classify_resolved_file_for_platform(true, true, b"f", file_sides, None).unwrap(),
        EntryKind::Executable
    );
}
