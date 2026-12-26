//! AT-C13 metadata privacy composition coverage for Git closure admission (M4 task 4.20).

use pqvcs_server_hosted::git_closure_privacy::{
    GitBodyMode, GitClosureObjectKind, GitClosurePrivacyErrorKind,
};
use pqvcs_server_identity::metadata_admission::{Origin, PathChange, Reason, Use};
use pqvcs_server_sim_test_support::git_closure_privacy::{
    finish, input, metadata, object, prepared, prestate,
};

// Feature: m4-server-core, AT-C13: metadata-only Git closure positive admits and can promote
#[test]
fn atc13_valid_metadata_closure_admits_and_can_promote() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let objects = vec![
        object(1, GitClosureObjectKind::GitSyncRecord),
        object(3, GitClosureObjectKind::OtherObject),
    ];
    let request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::Default,
    );

    let (result, promotion) = finish(&request);
    let admission = result.expect("valid metadata closure admits");
    assert!(promotion.installed);
    assert_eq!(admission.candidate(), prepared.candidate());
    assert_eq!(admission.source(), prepared.expected_head());
    assert_eq!(admission.object_count(), 2);
    assert_eq!(admission.body_record_count(), 0);
}

// Feature: m4-server-core, AT-C13: wrong-region metadata refusal is preserved exactly
#[test]
fn atc13_wrong_region_metadata_refuses_before_any_promotion() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let mut meta = metadata();
    meta.region = b"us".to_vec();
    let pre = prestate();
    let objects = vec![object(1, GitClosureObjectKind::OtherObject)];
    let request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );

    let (result, promotion) = finish(&request);
    let error = result.expect_err("wrong region refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::Metadata);
    let metadata = error.metadata.expect("metadata refusal retained");
    assert_eq!(metadata.reason, Reason::WrongRegion);
    assert_eq!((metadata.field, metadata.index), ("region", 0));
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C13: both rename endpoints are metadata admission subjects
#[test]
fn atc13_bad_rename_destination_and_source_refuse_with_exact_endpoint_and_index() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let pre = prestate();
    let objects = vec![object(1, GitClosureObjectKind::OtherObject)];
    for (from, to, field) in [
        (
            b"old.txt".as_slice(),
            b"src/CON.txt".as_slice(),
            "change.renameTo",
        ),
        (
            b"bad\\from".as_slice(),
            b"new.txt".as_slice(),
            "change.renameFrom",
        ),
    ] {
        let mut meta = metadata();
        meta.changes = vec![
            PathChange::Modify(b"src/main.rs".to_vec()),
            PathChange::Rename {
                from: from.to_vec(),
                to: to.to_vec(),
            },
        ];
        let request = input(
            &prepared,
            &closure,
            &meta,
            &pre,
            &objects,
            GitBodyMode::Default,
        );
        let (result, promotion) = finish(&request);
        let error = result.expect_err("bad rename endpoint refuses");
        assert_eq!(error.kind, GitClosurePrivacyErrorKind::Metadata);
        let metadata = error.metadata.expect("metadata refusal retained");
        assert_eq!(metadata.reason, Reason::Path);
        assert_eq!((metadata.field, metadata.index), (field, 1));
        assert_eq!((error.field, error.index), (field, 1));
        assert!(!promotion.installed);
    }
}

// Feature: m4-server-core, AT-C13: historical read-only metadata cannot bypass admission or promote
#[test]
fn atc13_read_only_usage_cannot_bypass_rename_endpoint_validation() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let mut meta = metadata();
    meta.usage = Use::ReadOnly;
    meta.changes = vec![PathChange::Rename {
        from: b"bad\\from".to_vec(),
        to: b"src/CON.txt".to_vec(),
    }];
    let pre = prestate();
    let objects = vec![object(1, GitClosureObjectKind::OtherObject)];
    let request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::Default,
    );

    let (result, promotion) = finish(&request);
    let error = result.expect_err("read-only admission input refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::NonAuthorityUse);
    assert_eq!((error.field, error.index), ("usage", 0));
    assert_eq!(error.code(), "ERR_GIT_CLOSURE_NOT_NEW_AUTHORITY");
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C13: legacy authority cannot create new Git closure authority
#[test]
fn atc13_legacy_grant_never_promotes_new_authority() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let mut meta = metadata();
    meta.origin = Origin::LegacyV1;
    let pre = prestate();
    let objects = vec![object(1, GitClosureObjectKind::OtherObject)];
    let request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::Default,
    );

    let (result, promotion) = finish(&request);
    let error = result.expect_err("legacy authority refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::Metadata);
    assert_eq!(
        error.metadata.expect("metadata refusal retained").reason,
        Reason::LegacyLocalGrant
    );
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C13: signed free-text device labels stay refused in composition
#[test]
fn atc13_signed_device_label_refuses_before_body_privacy_is_considered() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let mut meta = metadata();
    meta.device_label_present = true;
    let pre = prestate();
    let objects = vec![object(2, GitClosureObjectKind::GitCommitRecord)];
    let request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );

    let (result, promotion) = finish(&request);
    let error = result.expect_err("signed label refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::Metadata);
    assert_eq!(
        error.metadata.expect("metadata refusal retained").reason,
        Reason::SignedLabel
    );
    assert!(!promotion.installed);
}
