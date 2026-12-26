use pqvcs_cli_core::temp_name::{
    create_prefixed_temp_dir, create_prefixed_temp_file, create_temp_dir_with,
    create_temp_file_with, next_alpha_suffix, RepoTempScope, CHECKOUT_PENDING_TEMP_PREFIX,
    CONFIG_TEMP_PREFIX, GIT_EXPORT_PENDING_TEMP_PREFIX, GIT_MAPPING_CACHE_TEMP_PREFIX,
    HOSTED_ENROLLMENT_TEMP_PREFIX, INIT_DIR_PREFIX, OPINDEX_CACHE_TEMP_PREFIX,
    PREFERENCES_TEMP_PREFIX, REPO_TEMP_PATTERNS, RUN_METADATA_TEMP_PREFIX,
    WC_STATE_JOURNAL_TEMP_PREFIX, WC_STATE_TEMP_PREFIX,
};
use std::fs::{self};

use pqvcs_cli_core::ops::test_support::TestDir;

#[test]
fn alpha_suffix_is_lowercase_ascii_and_unique() {
    let a = next_alpha_suffix();
    let b = next_alpha_suffix();
    assert_ne!(a, b);
    assert!(!a.is_empty());
    assert!(a.bytes().all(|byte| byte.is_ascii_lowercase()));
    assert!(b.bytes().all(|byte| byte.is_ascii_lowercase()));
}

#[test]
fn create_temp_file_retries_on_already_exists() {
    let dir = TestDir::new();
    let colliding = dir.0.join("item.tmp-dup");
    fs::write(&colliding, b"existing").unwrap();

    let mut suffixes = ["dup", "dup", "fresh"].into_iter();
    let (path, file, suffix) = create_temp_file_with(
        &dir.0,
        || suffixes.next().unwrap().to_owned(),
        |s| format!("item.tmp-{s}"),
    )
    .unwrap();
    drop(file);
    assert_eq!(suffix, "fresh");
    assert_eq!(path, dir.0.join("item.tmp-fresh"));
    assert!(path.is_file());
    assert_eq!(fs::read(&colliding).unwrap(), b"existing");
}

#[test]
fn create_temp_dir_retries_on_already_exists() {
    let dir = TestDir::new();
    let colliding = dir.0.join(".ord-init-dup");
    fs::create_dir(&colliding).unwrap();

    let mut suffixes = ["dup", "fresh"].into_iter();
    let path = create_temp_dir_with(
        &dir.0,
        || suffixes.next().unwrap().to_owned(),
        |s| format!(".ord-init-{s}"),
    )
    .unwrap();
    assert_eq!(path, dir.0.join(".ord-init-fresh"));
    assert!(path.is_dir());
}

#[test]
fn prefixed_helpers_and_registry_cover_all_repo_temp_patterns() {
    let dir = TestDir::new();
    let (file_path, file) =
        create_prefixed_temp_file(&dir.0, CHECKOUT_PENDING_TEMP_PREFIX).unwrap();
    drop(file);
    assert!(file_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(CHECKOUT_PENDING_TEMP_PREFIX)));
    assert!(file_path.is_file());

    let init_dir = create_prefixed_temp_dir(&dir.0, INIT_DIR_PREFIX).unwrap();
    assert!(init_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(INIT_DIR_PREFIX)));
    assert!(init_dir.is_dir());

    let expected = [
        (RepoTempScope::RepoRoot, WC_STATE_TEMP_PREFIX),
        (RepoTempScope::RepoRoot, WC_STATE_JOURNAL_TEMP_PREFIX),
        (RepoTempScope::RepoRoot, CONFIG_TEMP_PREFIX),
        (RepoTempScope::RepoRoot, CHECKOUT_PENDING_TEMP_PREFIX),
        (RepoTempScope::RepoRoot, PREFERENCES_TEMP_PREFIX),
        (RepoTempScope::RepoRoot, HOSTED_ENROLLMENT_TEMP_PREFIX),
        (RepoTempScope::RepoRoot, OPINDEX_CACHE_TEMP_PREFIX),
        (RepoTempScope::Subdir("git"), GIT_EXPORT_PENDING_TEMP_PREFIX),
        (RepoTempScope::Subdir("git"), GIT_MAPPING_CACHE_TEMP_PREFIX),
        (RepoTempScope::ChildDirsOf("runs"), RUN_METADATA_TEMP_PREFIX),
    ];
    for (scope, prefix) in expected {
        assert!(
            REPO_TEMP_PATTERNS
                .iter()
                .any(|p| p.scope == scope && p.prefix == prefix),
            "missing pattern ({scope:?}, {prefix})"
        );
    }
}
