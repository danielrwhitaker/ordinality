#![cfg(unix)]
use pqvcs_kernel::crypto::Profile;
use pqvcs_keystore::KeyStore;
use pqvcs_sign::keys::{
    fail_next_confirm_durability, laptop_key, select_existing_key_metadata_with_env_and_mode,
    take_confirm_durability_fault, KEY_DIR_VAR, KEY_FILE_NAME,
};
use pqvcs_sign::output::OutputMode;
use pqvcs_sign::ToolError;
use std::fs;
/// Loading an unconfirmed existing Laptop_Key for signing repeats the
/// durability barrier: a key left visible by an uncertain publication must
/// not be used as if it were already durable. Once confirmed, the
/// durability marker is written so subsequent loads skip repeated directory
/// flushes.
#[test]
fn an_existing_laptop_key_is_confirmed_before_use() {
    let dir = std::env::temp_dir().join(format!("pqvcs-sign-key-confirm-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let store = KeyStore::file(&dir);
    let (created, _) = store
        .load_or_create(KEY_FILE_NAME, Profile::Strict)
        .unwrap();
    // Remove the confirmation marker to simulate an unconfirmed key left
    // visible by an uncertain publication.
    let marker_path = store.durability_marker_path(KEY_FILE_NAME);
    fs::remove_file(&marker_path).unwrap();
    let env = |name: &str| (name == KEY_DIR_VAR).then(|| dir.clone().into_os_string());
    fail_next_confirm_durability(&dir);

    let err = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap_err();
    assert!(
        matches!(err, ToolError::PublicationUncertain { ref path, .. } if path == &store.path(KEY_FILE_NAME)),
        "{err:?}"
    );
    assert!(!marker_path.exists());

    let selected = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap();
    assert_eq!(selected.pair.key_id(), created.key_id());
    assert!(marker_path.is_file());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_existing_laptop_key_with_stale_marker_reconfirms_with_loaded_key_id() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-key-confirm-stale-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let store = KeyStore::file(&dir);
    let (created, _) = store
        .load_or_create(KEY_FILE_NAME, Profile::Strict)
        .unwrap();
    let marker_path = store.durability_marker_path(KEY_FILE_NAME);
    let stale = "pqvcs-keystore-durable-v1\n\
        0000000000000000000000000000000000000000000000000000000000000000\n";
    fs::write(&marker_path, stale).unwrap();
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();

    let env = |name: &str| (name == KEY_DIR_VAR).then(|| dir.clone().into_os_string());
    let selected = laptop_key(Profile::Strict, false, env, OutputMode::Human).unwrap();
    assert_eq!(selected.pair.key_id(), created.key_id());
    let updated = fs::read_to_string(&marker_path).unwrap();
    assert!(
        updated.contains(&hex::encode(created.key_id().as_bytes())),
        "expected updated marker for loaded KeyId, got: {updated:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn metadata_selection_skips_durability_and_never_creates_laptop_key() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-sign-key-meta-readonly-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let env = |name: &str| (name == KEY_DIR_VAR).then(|| dir.clone().into_os_string());
    let err = select_existing_key_metadata_with_env_and_mode(None, None, env, OutputMode::Quiet)
        .unwrap_err();
    assert!(matches!(err, ToolError::KeyStore { .. }), "{err:?}");
    assert!(!dir.exists());

    let store = KeyStore::file(&dir);
    let (created, _) = store
        .load_or_create(KEY_FILE_NAME, Profile::Strict)
        .unwrap();
    let marker_path = store.durability_marker_path(KEY_FILE_NAME);
    fs::remove_file(&marker_path).unwrap();
    fail_next_confirm_durability(&dir);
    let (key_id, alg) = select_existing_key_metadata_with_env_and_mode(
        None,
        Some(Profile::Strict),
        env,
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(key_id, created.key_id());
    assert_eq!(alg.profile(), Profile::Strict);
    assert!(!marker_path.exists());
    assert!(take_confirm_durability_fault(&dir));
    fs::remove_dir_all(&dir).unwrap();
}
