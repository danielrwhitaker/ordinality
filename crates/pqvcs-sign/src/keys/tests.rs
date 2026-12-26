use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;

thread_local! {
    static CONFIRM_FAULTS: RefCell<VecDeque<PathBuf>> = const { RefCell::new(VecDeque::new()) };
}

fn fail_next_confirm_durability(dir: impl Into<PathBuf>) {
    CONFIRM_FAULTS.with(|faults| faults.borrow_mut().push_back(dir.into()));
}

pub(super) fn take_confirm_durability_fault(dir: &Path) -> bool {
    CONFIRM_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let Some(index) = faults.iter().position(|target| target == dir) else {
            return false;
        };
        faults.remove(index);
        true
    })
}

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
fn key_with_mode_metadata_path_covers_laptop_key_file_env_ci_profile_and_markers() {
    use std::os::unix::fs::PermissionsExt;

    let base =
        std::env::temp_dir().join(format!("pqvcs-sign-key-meta-tests-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // 1. Missing laptop key with CI=1 fails with CiNeedsKey and creates nothing.
    let missing_dir = base.join("ci-missing");
    let ci_env = |name: &str| match name {
        KEY_DIR_VAR => Some(missing_dir.clone().into_os_string()),
        "CI" => Some(OsString::from("1")),
        _ => None,
    };
    let err =
        key_with_env_and_mode(&KeyArgs::plain(None, None), ci_env, OutputMode::Quiet).unwrap_err();
    assert!(matches!(err, ToolError::CiNeedsKey), "{err:?}");
    assert!(!missing_dir.exists());

    // 2. Missing laptop key without CI creates a new laptop key and writes durability marker.
    let laptop_dir = base.join("laptop");
    let laptop_env =
        |name: &str| (name == KEY_DIR_VAR).then(|| laptop_dir.clone().into_os_string());
    let created_meta = select_key_metadata_for_args_with_env_and_mode(
        &KeyArgs::plain(None, Some(ProfileArg::Default)),
        laptop_env,
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(created_meta.alg.profile(), Profile::Default);
    assert!(matches!(
        created_meta.source,
        KeySource::LaptopKey { created: true, .. }
    ));
    let store = KeyStore::file(&laptop_dir);
    let marker_path = store.durability_marker_path(KEY_FILE_NAME);
    assert!(marker_path.is_file());

    // 3. Existing laptop key loads via metadata path with created=false.
    let existing_meta = select_key_metadata_for_args_with_env_and_mode(
        &KeyArgs::plain(None, None),
        laptop_env,
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(existing_meta.key_id, created_meta.key_id);
    assert_eq!(existing_meta.alg, created_meta.alg);
    assert!(matches!(
        existing_meta.source,
        KeySource::LaptopKey { created: false, .. }
    ));
    key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet).unwrap();

    // 4. --profile mismatch on laptop key returns ProfileFixed.
    let err = key_with_env_and_mode(
        &KeyArgs::plain(None, Some(ProfileArg::Strict)),
        laptop_env,
        OutputMode::Quiet,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ToolError::ProfileFixed {
                key: Profile::Default,
                asked: Profile::Strict
            }
        ),
        "{err:?}"
    );

    // 5. Missing and stale .durable markers on existing laptop key.
    fs::remove_file(&marker_path).unwrap();
    fail_next_confirm_durability(&laptop_dir);
    let err = key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet)
        .unwrap_err();
    assert!(
        matches!(err, ToolError::PublicationUncertain { ref path, .. } if path == &store.path(KEY_FILE_NAME)),
        "{err:?}"
    );
    assert!(!marker_path.exists());
    key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet).unwrap();
    assert!(marker_path.is_file());

    let stale = "pqvcs-keystore-durable-v1\n\
        0000000000000000000000000000000000000000000000000000000000000000\n";
    fs::write(&marker_path, stale).unwrap();
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();
    key_with_env_and_mode(&KeyArgs::plain(None, None), laptop_env, OutputMode::Quiet).unwrap();
    let updated = fs::read_to_string(&marker_path).unwrap();
    assert!(updated.contains(&hex::encode(created_meta.key_id.as_bytes())));

    // 6. --key-file metadata decoding and --profile validation.
    let (_, strict_secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let strict_text = strict_secret.to_text().unwrap();
    let key_file_path = base.join("strict.key");
    {
        let mut f = create_private(&key_file_path).unwrap();
        write_key(&mut f, &strict_text).unwrap();
    }
    let file_meta = select_key_metadata_for_args_with_env_and_mode(
        &KeyArgs::plain(Some(key_file_path.clone()), Some(ProfileArg::Strict)),
        |_| None,
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(file_meta.key_id, strict_secret.key_id());
    assert_eq!(file_meta.alg, strict_secret.alg());
    assert_eq!(file_meta.source, KeySource::KeyFile(key_file_path.clone()));
    let err = key_with_env_and_mode(
        &KeyArgs::plain(Some(key_file_path.clone()), Some(ProfileArg::Default)),
        |_| None,
        OutputMode::Quiet,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ToolError::ProfileFixed {
                key: Profile::Strict,
                asked: Profile::Default
            }
        ),
        "{err:?}"
    );

    // 7. PQVCS_SIGNING_KEY metadata decoding and --profile validation.
    let env_key_text = strict_text.as_str().to_owned();
    let env_with_key =
        |name: &str| (name == SIGNING_KEY_VAR).then(|| OsString::from(&env_key_text));
    let env_meta = select_key_metadata_for_args_with_env_and_mode(
        &KeyArgs::plain(None, Some(ProfileArg::Strict)),
        env_with_key,
        OutputMode::Quiet,
    )
    .unwrap();
    assert_eq!(env_meta.key_id, strict_secret.key_id());
    assert_eq!(env_meta.alg, strict_secret.alg());
    assert_eq!(env_meta.source, KeySource::Environment);
    let err = key_with_env_and_mode(
        &KeyArgs::plain(None, Some(ProfileArg::Default)),
        env_with_key,
        OutputMode::Quiet,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ToolError::ProfileFixed {
                key: Profile::Strict,
                asked: Profile::Default
            }
        ),
        "{err:?}"
    );

    fs::remove_dir_all(&base).unwrap();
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
