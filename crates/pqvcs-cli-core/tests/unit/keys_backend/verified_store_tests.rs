use super::*;
use pqvcs_cli_core::keys::KeyStoreProvider;

#[test]
fn ensure_key_store_outside_repo_avoids_current_dir_when_paths_are_absolute() {
    use std::cell::Cell;

    let dir = TestDir::new();
    let root = dir.0.join("work");
    let outside = dir.0.join("keys");
    let inside = root.join(".keys");
    let safe_base = dir.0.join("safe-base");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&safe_base).unwrap();

    // Happy path with absolute repo root and absolute key store: 0 cwd calls.
    let cwd_calls = Cell::new(0usize);
    let outside_store = KeyStore::file(&outside);
    let verified = ensure_key_store_outside_repo_with(
        &root,
        &outside_store,
        || {
            cwd_calls.set(cwd_calls.get() + 1);
            Ok(root.clone())
        },
        no_env,
    )
    .unwrap();
    assert_eq!(cwd_calls.get(), 0);
    assert_eq!(verified.repo_root(), root.as_path());

    // Error path with absolute paths and absolute safe default: 0 cwd calls.
    let cwd_calls = Cell::new(0usize);
    let err = ensure_key_store_outside_repo_with(
        &root,
        &KeyStore::file(&inside),
        || {
            cwd_calls.set(cwd_calls.get() + 1);
            Ok(root.clone())
        },
        safe_base_env(&safe_base),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));
    assert_eq!(cwd_calls.get(), 0);

    // Relative store path queries cwd once.
    let cwd_calls = Cell::new(0usize);
    let err = ensure_key_store_outside_repo_with(
        &root,
        &KeyStore::file(".keys"),
        || {
            cwd_calls.set(cwd_calls.get() + 1);
            Ok(root.clone())
        },
        no_env,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));
    assert_eq!(cwd_calls.get(), 1);

    // Both repo_root and store.dir() relative still queries cwd only once.
    let cwd_calls = Cell::new(0usize);
    let _ = ensure_key_store_outside_repo_with(
        Path::new("work"),
        &KeyStore::file("keys"),
        || {
            cwd_calls.set(cwd_calls.get() + 1);
            Ok(dir.0.clone())
        },
        no_env,
    )
    .unwrap();
    assert_eq!(cwd_calls.get(), 1);

    // Error path with relative safe-default candidate queries cwd once.
    let cwd_calls = Cell::new(0usize);
    let err = ensure_key_store_outside_repo_with(
        &root,
        &KeyStore::file(&inside),
        || {
            cwd_calls.set(cwd_calls.get() + 1);
            Ok(dir.0.clone())
        },
        safe_base_env(Path::new("safe-base")),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));
    assert_eq!(cwd_calls.get(), 1);
}

#[test]
fn lazy_signer_resolve_and_verified_helpers_validate_key_store_once() {
    let dir = TestDir::new();
    let root = dir.0.join("wc");
    fs::create_dir(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let store = KeyStore::file(dir.0.join("keys"));

    reset_key_store_check_count();
    let lazy = LazySigner::from_env(&repo, &store, NOW, no_env).unwrap();
    assert_eq!(
        key_store_check_count(),
        0,
        "LazySigner construction must defer ensure_key_store_outside_repo"
    );

    let mut notice = Vec::new();
    let id1 = lazy
        .resolve_with_notice(&mut notice)
        .unwrap()
        .key()
        .key_id();
    assert_eq!(
        key_store_check_count(),
        1,
        "LazySigner::resolve must run ensure_key_store_outside_repo once"
    );

    let verified = lazy.ensure_verified_key_store().unwrap().clone();
    let id2 = device_signer_verified(&repo, &verified, &mut Vec::new())
        .unwrap()
        .key()
        .key_id();
    let id3 = existing_device_signer_verified(&repo, &verified)
        .unwrap()
        .unwrap()
        .key()
        .key_id();
    let lazy2 = LazySigner::from_verified_env(&repo, verified, NOW, no_env).unwrap();
    let id4 = lazy2
        .resolve_with_notice(&mut Vec::new())
        .unwrap()
        .key()
        .key_id();
    assert_eq!(id1, id2);
    assert_eq!(id1, id3);
    assert_eq!(id1, id4);
    assert_eq!(
        key_store_check_count(),
        1,
        "reusing VerifiedKeyStore for the same repo must not re-run validation"
    );
}

#[test]
fn verified_key_store_for_one_repo_cannot_bypass_another_repo() {
    let dir = TestDir::new();
    let root_a = dir.0.join("repo-a");
    let root_b = dir.0.join("repo-b");
    fs::create_dir(&root_a).unwrap();
    fs::create_dir(&root_b).unwrap();
    let repo_a = Repo::init(&root_a, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_b = Repo::init(&root_b, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Key store is outside repo_a, but inside repo_b.
    let inside_b = root_b.join(".keys");
    let store = KeyStore::file(&inside_b);
    let verified_a = ensure_key_store_outside_repo(repo_a.root(), &store).unwrap();

    let err = LazySigner::from_verified_env(&repo_b, verified_a.clone(), NOW, no_env).unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));

    let err = verified_a.verify_for_repo(repo_b.root()).unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));

    let err = device_signer_verified(&repo_b, &verified_a, &mut Vec::new()).unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));

    let err = existing_device_signer_verified(&repo_b, &verified_a).unwrap_err();
    assert!(matches!(err, CliError::KeyStoreInWorkingCopy { .. }));

    assert!(
        !inside_b.exists(),
        "mismatched VerifiedKeyStore must not create key directory inside repo_b"
    );
}

#[test]
fn lazy_signer_verified_key_store_witness_matches_only_verified_pair() {
    let dir = TestDir::new();
    let root_a = dir.0.join("wc-a");
    let root_b = dir.0.join("wc-b");
    fs::create_dir(&root_a).unwrap();
    fs::create_dir(&root_b).unwrap();
    let repo_a = Repo::init(&root_a, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let repo_b = Repo::init(&root_b, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let store_a = KeyStore::file(dir.0.join("keys-a"));
    let store_b = KeyStore::file(dir.0.join("keys-b"));

    let lazy = LazySigner::from_env(&repo_a, &store_a, NOW, no_env).unwrap();
    assert!(
        SignerProvider::verified_key_store(&lazy).is_none(),
        "LazySigner must not hold a VerifiedKeyStore witness before first verification"
    );
    let witness = lazy
        .ensure_verified_key_store()
        .expect("ensure_verified_key_store must verify outside keystore");
    assert!(witness.matches(repo_a.root(), &store_a));
    assert!(!witness.matches(repo_b.root(), &store_a));
    assert!(!witness.matches(repo_a.root(), &store_b));
    assert!(!witness.matches(repo_b.root(), &store_b));
    assert!(SignerProvider::verified_key_store(&lazy)
        .expect("LazySigner must expose cached VerifiedKeyStore after verification")
        .matches(repo_a.root(), &store_a));

    let mut notice = Vec::new();
    let signer = lazy.resolve_with_notice(&mut notice).unwrap();
    assert!(
        SignerProvider::verified_key_store(signer).is_none(),
        "raw Signer must not attest keystore location"
    );
}
