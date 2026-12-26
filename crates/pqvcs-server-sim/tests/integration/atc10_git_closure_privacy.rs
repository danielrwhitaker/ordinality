//! AT-C10 Git closure privacy admission coverage (M4 task 4.20).

use pqvcs_server_hosted::git_closure_privacy::{
    GitBodyMode, GitClosureObjectKind, GitClosurePrivacyErrorKind,
};
use pqvcs_server_sim_test_support::git_closure_privacy::{
    finish, input, input_with_closure, metadata, object, prepared, prepared_with, prestate, source,
};

// Feature: m4-server-core, AT-C10: authorized regional mode admits a body-bearing closure exactly once
#[test]
fn atc10_authorized_regional_body_closure_produces_the_only_promotion_token() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let objects = vec![
        object(1, GitClosureObjectKind::GitSyncRecord),
        object(2, GitClosureObjectKind::GitCommitRecord),
        object(3, GitClosureObjectKind::OtherObject),
    ];
    let request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );

    let (result, promotion) = finish(&request);
    let admission = result.expect("authorized regional closure admits");
    let expected_ids = objects
        .iter()
        .map(|object| object.id.clone())
        .collect::<Vec<_>>();
    assert!(promotion.installed);
    assert_eq!(admission.candidate(), prepared.candidate());
    assert_eq!(admission.source(), prepared.expected_head());
    assert_eq!(admission.object_ids(), expected_ids.as_slice());
    assert!(admission.matches_prepared(&prepared));
    let other = prepared_with(b"other git closure candidate", 402);
    assert!(!admission.matches_prepared(&other));
    assert_eq!(admission.object_count(), 3);
    assert_eq!(admission.git_record_count(), 2);
    assert_eq!(admission.body_record_count(), 1);
    assert!(admission.regional_bodies());
    assert!(admission.may_promote());
}

// Feature: m4-server-core, AT-C10: default mode refuses body-bearing closure and no promotion state is written
#[test]
fn atc10_default_mode_refuses_body_bearing_closure_without_promotion() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let objects = vec![
        object(1, GitClosureObjectKind::OtherObject),
        object(2, GitClosureObjectKind::GitCommitRecord),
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
    let error = result.expect_err("body-bearing closure refuses by default");
    assert_eq!(
        error.kind,
        GitClosurePrivacyErrorKind::BodyBearingClosureRefused
    );
    assert_eq!((error.field, error.index), ("object.gitCommitBody", 1));
    assert_eq!(error.code(), "ERR_GIT_CLOSURE_BODY_REFUSED");
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C10: exact source mismatch refuses before promotion even in regional mode
#[test]
fn atc10_closure_for_another_exact_source_never_promotes() {
    let prepared = prepared();
    let foreign = source(4, 9);
    let meta = metadata();
    let pre = prestate();
    let objects = vec![object(2, GitClosureObjectKind::GitCommitRecord)];
    let request = input(
        &prepared,
        &foreign,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );

    let (result, promotion) = finish(&request);
    let error = result.expect_err("foreign exact source refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::ExactSourceMismatch);
    assert_eq!((error.field, error.index), ("source", 0));
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C10: regional mode is gated on redaction execution and restore replay
#[test]
fn atc10_regional_mode_without_redaction_or_restore_never_promotes() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let objects = vec![object(2, GitClosureObjectKind::GitCommitRecord)];
    for (redaction, restore, kind) in [
        (
            false,
            true,
            GitClosurePrivacyErrorKind::RedactionExecutionNotReady,
        ),
        (
            true,
            false,
            GitClosurePrivacyErrorKind::RestoreReplayNotReady,
        ),
    ] {
        let mut request = input(
            &prepared,
            &closure,
            &meta,
            &pre,
            &objects,
            GitBodyMode::AuthorizedRegional,
        );
        request.regional.redaction_execution_enabled = redaction;
        request.regional.restore_replay_enabled = restore;
        let (result, promotion) = finish(&request);
        assert_eq!(result.expect_err("missing companion refuses").kind, kind);
        assert!(!promotion.installed);
    }
}

// Feature: m4-server-core, AT-C10: the regional-git-body capability itself is mandatory
#[test]
fn atc10_regional_mode_without_signed_regional_capability_never_promotes() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let objects = vec![object(2, GitClosureObjectKind::GitCommitRecord)];
    let mut request = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );
    request.regional.regional_git_body_enabled = false;

    let (result, promotion) = finish(&request);
    let error = result.expect_err("missing regional capability refuses");
    assert_eq!(
        error.kind,
        GitClosurePrivacyErrorKind::RegionalGitBodyNotEnabled
    );
    assert_eq!(error.code(), "ERR_GIT_CLOSURE_REGIONAL_DISABLED");
    assert!(!promotion.installed);

    let mut wrong_region = input(
        &prepared,
        &closure,
        &meta,
        &pre,
        &objects,
        GitBodyMode::AuthorizedRegional,
    );
    wrong_region.regional.authorized_region = b"us";
    let (result, promotion) = finish(&wrong_region);
    let error = result.expect_err("wrong regional scope refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::RegionalModeMismatch);
    assert_eq!((error.field, error.index), ("region", 0));
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C10: missing, extra and substituted closure objects refuse exactly
#[test]
fn atc10_inexact_object_closure_never_promotes() {
    let prepared = prepared();
    let closure_source = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let replayed = vec![
        object(1, GitClosureObjectKind::GitSyncRecord),
        object(2, GitClosureObjectKind::GitCommitRecord),
    ];

    let missing = vec![replayed[0].clone()];
    let request = input_with_closure(
        &prepared,
        &closure_source,
        &meta,
        &pre,
        &replayed,
        &missing,
        GitBodyMode::AuthorizedRegional,
    );
    let (result, promotion) = finish(&request);
    let error = result.expect_err("missing object refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::ClosureObjectMissing);
    assert_eq!((error.field, error.index), ("closureObject.count", 1));
    assert!(!promotion.installed);

    let mut extra = replayed.clone();
    extra.push(object(3, GitClosureObjectKind::OtherObject));
    let request = input_with_closure(
        &prepared,
        &closure_source,
        &meta,
        &pre,
        &replayed,
        &extra,
        GitBodyMode::AuthorizedRegional,
    );
    let (result, promotion) = finish(&request);
    let error = result.expect_err("extra object refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::ClosureObjectExtra);
    assert_eq!((error.field, error.index), ("closureObject.count", 2));
    assert!(!promotion.installed);

    let mut substituted = replayed.clone();
    substituted[1] = object(9, GitClosureObjectKind::GitCommitRecord);
    let request = input_with_closure(
        &prepared,
        &closure_source,
        &meta,
        &pre,
        &replayed,
        &substituted,
        GitBodyMode::AuthorizedRegional,
    );
    let (result, promotion) = finish(&request);
    let error = result.expect_err("substituted object refuses");
    assert_eq!(
        error.kind,
        GitClosurePrivacyErrorKind::ClosureObjectMismatch
    );
    assert_eq!((error.field, error.index), ("closureObject", 1));
    assert!(!promotion.installed);
}

// Feature: m4-server-core, AT-C10: malformed and duplicate closure objects are intended-input mutants
#[test]
fn atc10_duplicate_closure_object_mutant_refuses_exactly_without_promotion() {
    let prepared = prepared();
    let closure = prepared.expected_head().clone();
    let meta = metadata();
    let pre = prestate();
    let replayed = vec![
        object(2, GitClosureObjectKind::OtherObject),
        object(3, GitClosureObjectKind::GitSyncRecord),
    ];
    let duplicate = object(2, GitClosureObjectKind::OtherObject);
    let objects = vec![
        duplicate.clone(),
        object(3, GitClosureObjectKind::GitSyncRecord),
        duplicate,
    ];
    let request = input_with_closure(
        &prepared,
        &closure,
        &meta,
        &pre,
        &replayed,
        &objects,
        GitBodyMode::Default,
    );

    let (result, promotion) = finish(&request);
    let error = result.expect_err("duplicate closure object refuses");
    assert_eq!(error.kind, GitClosurePrivacyErrorKind::MalformedClosure);
    assert_eq!((error.field, error.index), ("closureObject.duplicate", 2));
    assert!(!promotion.installed);
}
