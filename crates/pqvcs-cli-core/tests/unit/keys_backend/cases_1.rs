use super::*;

#[test]
fn ensure_signer_file_rejects_truncated_file_without_leaving_temp_files() {
    let f = fixture();
    let (other, _) = agent_key(Profile::Default);
    let path = signer_path(&f.repo, &other.key_id());
    fs::write(&path, b"").unwrap();
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();

    let err = ensure_signer_file(&f.repo, other.public()).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { path: p, source }
            if *p == path && source.kind() == io::ErrorKind::InvalidData),
        "{err}"
    );
    assert!(err.to_string().contains("corrupt signer file"));
    assert!(fs::read(&path).unwrap().is_empty());
    assert!(temp_entries(f.repo.dir()).is_empty());
    assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
}

#[test]
fn ensure_signer_file_cleans_up_temp_file_on_rename_error() {
    let f = fixture();
    let (other, _) = agent_key(Profile::Default);
    let signers_dir = f.repo.dir().join("signers");
    fs::remove_dir_all(&signers_dir).unwrap();

    let err = ensure_signer_file(&f.repo, other.public()).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { path, .. } if *path == signer_path(&f.repo, &other.key_id())),
        "{err}"
    );
    assert!(
        temp_entries(f.repo.dir()).is_empty(),
        "staging file must be removed on rename error"
    );
}

#[test]
fn publish_delegation_stages_atomically_and_rejects_duplicate_run_directories() {
    let f = fixture();
    let (agent, _) = agent_key(Profile::Default);
    let signed =
        SignedRecord::sign(&delegation(&f, &agent), &f.device, f.repo.config().profile).unwrap();
    let runs_dir = f.repo.dir().join("runs");
    let run_dir = runs_dir.join(hex::encode(RUN));
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();

    publish_delegation(&f.repo, &RUN, &signed, f.device.public()).unwrap();

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert_eq!(
        flushed.len(),
        2,
        "expected staging dir and runs dir flushes"
    );
    assert!(
        flushed[0].parent() == Some(f.repo.dir())
            && flushed[0]
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("run.tmp-")),
        "expected staging dir flush first, got {:?}",
        flushed
    );
    assert_eq!(flushed[1], runs_dir);
    let expected_bytes = StoredRecord::from_signed(&signed).encode().unwrap();
    assert_eq!(
        fs::read(delegation_path(&f.repo, &RUN)).unwrap(),
        expected_bytes
    );
    assert!(temp_entries(f.repo.dir()).is_empty());
    assert!(temp_entries(&runs_dir).is_empty());

    // Publishing the same run again is rejected without touching the existing run.
    let err = publish_delegation(&f.repo, &RUN, &signed, f.device.public()).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { path, source }
            if *path == run_dir && source.kind() == io::ErrorKind::AlreadyExists),
        "{err}"
    );
    assert_eq!(
        fs::read(delegation_path(&f.repo, &RUN)).unwrap(),
        expected_bytes
    );
    assert!(temp_entries(f.repo.dir()).is_empty());

    // An existing empty run directory is also rejected.
    let empty_run = [9u8; 16];
    let empty_run_dir = runs_dir.join(hex::encode(empty_run));
    fs::create_dir(&empty_run_dir).unwrap();
    let err = publish_delegation(&f.repo, &empty_run, &signed, f.device.public()).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { path, source }
            if *path == empty_run_dir && source.kind() == io::ErrorKind::AlreadyExists),
        "{err}"
    );
    assert!(!delegation_path(&f.repo, &empty_run).exists());
    assert!(temp_entries(f.repo.dir()).is_empty());
}

#[test]
fn publish_delegation_cleans_up_staging_dir_on_rename_error() {
    let f = fixture();
    let (agent, _) = agent_key(Profile::Default);
    let signed =
        SignedRecord::sign(&delegation(&f, &agent), &f.device, f.repo.config().profile).unwrap();
    let runs_dir = f.repo.dir().join("runs");
    fs::remove_dir_all(&runs_dir).unwrap();

    let err = publish_delegation(&f.repo, &RUN, &signed, f.device.public()).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { path, .. } if *path == runs_dir.join(hex::encode(RUN))),
        "{err}"
    );
    assert!(
        temp_entries(f.repo.dir()).is_empty(),
        "staging directory must be removed on rename error"
    );
}

#[test]
fn no_key_text_in_any_error_notice_or_debug() {
    let f = fixture();
    let (agent, text) = agent_key(Profile::Default);
    let device_text = f
        .store
        .load(device_entry_name(f.device.alg()))
        .unwrap()
        .unwrap()
        .to_text()
        .unwrap()
        .as_str()
        .to_owned();
    let record = delegation(&f, &agent);
    let mut outputs = Vec::new();
    let mut keep = |r: Result<Signer, CliError>| match r {
        Ok(s) => outputs.push(format!("{s:?}")),
        Err(e) => outputs.push(format!("{e} {e:?}")),
    };

    keep(as_agent(&f, &text, NOW)); // unknown run
    write_run(&f, &RUN, &record);
    keep(as_agent(&f, &text, NOW)); // the agent signer itself
    keep(as_agent(&f, &text, EXPIRY)); // window
    keep(as_agent(&f, &text[..text.len() - 2], NOW)); // malformed key
    keep(as_agent(&f, &device_text, NOW)); // wrong key
    let only_key = env_of(&[(AGENT_KEY_VAR, &text)]);
    keep(signer_from(
        &f.repo,
        &f.store,
        NOW,
        only_key,
        &mut Vec::new(),
    ));
    let mut bad = record.clone();
    bad.agent_run = vec![1; 16];
    write_run(&f, &RUN, &bad);
    keep(as_agent(&f, &text, NOW)); // another run
    keep(signer_from(&f.repo, &f.store, NOW, no_env, &mut Vec::new()));
    let mut notice = Vec::new();
    let fresh = KeyStore::file(f._dir.0.join("fresh"));
    keep(signer_from(&f.repo, &fresh, NOW, no_env, &mut notice));
    outputs.push(String::from_utf8(notice).unwrap());
    assert_eq!(outputs.len(), 10);

    for secret in [&text, &device_text] {
        let digits = secret.strip_prefix("pqvcs-secret-key-v1:").unwrap();
        let middle = &digits[digits.len() / 2..digits.len() / 2 + 32];
        for out in &outputs {
            assert!(!out.contains(digits), "key text in {out}");
            assert!(!out.contains(middle), "key hex in {out}");
        }
    }
}

#[test]
fn the_cli_never_reads_the_signing_tools_key_directory() {
    // The variable's name, built so this file doesn't contain it.
    let sign_var = concat!("PQVCS_SIGN", "_KEY_DIR");
    fn scan(dir: &Path, needle: &str) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, needle);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = fs::read_to_string(&path).unwrap();
                assert!(!text.contains(needle), "{} reads {needle}", path.display());
            }
        }
    }
    scan(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), sign_var);

    // With only the Signing_Tool's variable set, the Device_Key_Dir is not it.
    let env = env_of(&[
        (sign_var, "/sign-keys"),
        ("HOME", "/home/u"),
        ("LOCALAPPDATA", "/home/u/AppData/Local"),
    ]);
    let store = KeyStore::locate(DEVICE_KEY_DIR_VAR, DEVICE_KEY_DIR_NAME, env).unwrap();
    assert_ne!(store.dir(), Path::new("/sign-keys"));
    #[cfg(not(windows))]
    assert_eq!(store.dir(), Path::new("/home/u/.local/share/pqvcs"));
}

pub(super) fn safe_base_env(safe_base: &Path) -> impl Fn(&str) -> Option<OsString> + use<> {
    let base = safe_base.to_string_lossy().into_owned();
    move |name| match name {
        "LOCALAPPDATA" | "XDG_DATA_HOME" | "HOME" => Some(OsString::from(&base)),
        _ => None,
    }
}

#[test]
fn key_store_outside_working_copy_and_shared_prefix_sibling_pass() {
    let dir = TestDir::new();
    let root = dir.0.join("work");
    let sibling = dir.0.join("work-keys");
    fs::create_dir_all(&root).unwrap();

    ensure_key_store_outside_repo_in(&root, &root, &KeyStore::file(&sibling), no_env).unwrap();
}

#[test]
fn key_store_inside_working_copy_refuses_with_copyable_setting() {
    let dir = TestDir::new();
    let root = dir.0.join("work");
    let safe_base = dir.0.join("safe base");
    let inside = root.join(".keys");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&safe_base).unwrap();

    let err = ensure_key_store_outside_repo_in(
        &root,
        &root,
        &KeyStore::file(&inside),
        safe_base_env(&safe_base),
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
        "{err}"
    );
    let msg = err.to_string();
    let expected_safe = safe_base.join(DEVICE_KEY_DIR_NAME);
    assert!(msg.contains(&escape_path(&inside)), "{msg}");
    assert!(msg.contains(&escape_path(&root)), "{msg}");
    assert!(
        msg.contains(&env_setting_hint(&expected_safe).unwrap()),
        "{msg}"
    );
    assert!(!expected_safe.exists(), "refusal must not create safe dir");
}

#[test]
fn key_store_inside_working_copy_with_no_safe_default_uses_placeholder() {
    let dir = TestDir::new();
    let root = dir.0.join("home");
    let inside = root.join(DEVICE_KEY_DIR_NAME);
    fs::create_dir_all(&root).unwrap();

    let err = ensure_key_store_outside_repo_in(
        &root,
        &root,
        &KeyStore::file(&inside),
        safe_base_env(&root),
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
        "{err}"
    );
    let msg = err.to_string();
    assert!(msg.contains(env_setting_placeholder()), "{msg}");
}

#[test]
fn relative_key_store_inside_working_copy_is_refused() {
    let dir = TestDir::new();
    let root = dir.0.join("work");
    let sub = root.join("sub");
    fs::create_dir_all(&sub).unwrap();

    let err = ensure_key_store_outside_repo_in(&root, &sub, &KeyStore::file(".keys"), no_env)
        .unwrap_err();
    assert!(
        matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
        "{err}"
    );
}

#[test]
fn device_signer_refuses_key_store_inside_working_copy_without_creating_key() {
    let f = fixture();
    let inside = f.repo.root().join(".keys");
    let store = KeyStore::file(&inside);
    let mut notice = Vec::new();

    let err = device_signer(&f.repo, &store, &mut notice).unwrap_err();
    assert!(
        matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
        "{err}"
    );
    assert!(
        notice.is_empty(),
        "unexpected notice: {:?}",
        String::from_utf8_lossy(&notice)
    );
    assert!(
        !inside.exists(),
        "device_signer must not create key directory inside the working copy"
    );
}

#[test]
fn refusal_escapes_control_characters_and_quotes_special_paths() {
    let key_dir = PathBuf::from("wc/.keys\x1b[31m\n");
    let repo_root = PathBuf::from("wc\x1b[0m");
    let safe_dir = PathBuf::from("safe dir/it's/$(pqvcs)");
    let err = key_store_in_wc_error(&key_dir, &repo_root, Some(&safe_dir));
    let msg = err.to_string();
    assert!(!msg.contains('\x1b'), "no raw ESC in error: {msg:?}");
    assert!(!msg.contains('\n'), "no raw newline in error: {msg:?}");
    assert!(msg.contains("\\x1b[31m\\x0a"), "{msg}");
    assert!(msg.contains("\\x1b[0m"), "{msg}");
    assert!(msg.contains(&env_setting_hint(&safe_dir).unwrap()), "{msg}");
    #[cfg(not(windows))]
    {
        assert!(
            msg.contains("export ORD_KEY_DIR='safe dir/it'\\''s/$(pqvcs)'"),
            "{msg}"
        );
        let utf8_dir = PathBuf::from("/home/josé/a\\b/pqvcs");
        assert_eq!(
            env_setting_hint(&utf8_dir).as_deref(),
            Some("export ORD_KEY_DIR='/home/josé/a\\b/pqvcs'")
        );
    }
    #[cfg(windows)]
    {
        assert!(
            msg.contains("$env:ORD_KEY_DIR = 'safe dir/it''s/$(pqvcs)'"),
            "{msg}"
        );
        let curly_dir = PathBuf::from("C:\\Users\\O\u{2019}Neil\\pqvcs");
        assert_eq!(
            env_setting_hint(&curly_dir).as_deref(),
            Some("$env:ORD_KEY_DIR = 'C:\\Users\\O\u{2019}\u{2019}Neil\\pqvcs'")
        );
    }

    // Control characters in the suggested default fall back to the placeholder.
    let control_safe = PathBuf::from("safe dir/it's\x1b/pqvcs");
    let fallback = key_store_in_wc_error(&key_dir, &repo_root, Some(&control_safe));
    let fallback_msg = fallback.to_string();
    assert!(!fallback_msg.contains('\x1b'), "{fallback_msg:?}");
    assert!(
        fallback_msg.contains(env_setting_placeholder()),
        "{fallback_msg}"
    );
}

#[test]
fn lazy_signer_validates_eagerly_and_defers_key_creation_until_resolve() {
    let dir = TestDir::new();
    let root = dir.0.join("wc");
    fs::create_dir(&root).unwrap();
    let repo = Repo::init(&root, HashAlgorithm::Sha384, Profile::Default).unwrap();

    // Keystore inside repo is rejected eagerly at construction.
    let inside_store = KeyStore::file(root.join(".keys"));
    let err = LazySigner::from_env(&repo, &inside_store, NOW, no_env).unwrap_err();
    assert!(
        matches!(err, CliError::KeyStoreInWorkingCopy { .. }),
        "{err:?}"
    );
    assert!(!root.join(".keys").exists());

    // Mismatched agent env vars are rejected eagerly at construction.
    let store = KeyStore::file(dir.0.join("keys"));
    let err = LazySigner::from_env(
        &repo,
        &store,
        NOW,
        env_of(&[(AGENT_RUN_VAR, "00000000000000000000000000000000")]),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::AgentEnv(_)), "{err:?}");
    assert!(!store.dir().exists());

    // Valid LazySigner does NOT create or touch the keystore until resolve().
    let lazy = LazySigner::from_env(&repo, &store, NOW, no_env).unwrap();
    assert!(!lazy.is_agent());
    assert!(
        !store.dir().exists(),
        "LazySigner::new must not touch keystore"
    );

    let mut notice = Vec::new();
    let first_id = lazy
        .resolve_with_notice(&mut notice)
        .unwrap()
        .key()
        .key_id();
    assert!(!notice.is_empty());
    assert!(store.dir().is_dir());

    let mut notice2 = Vec::new();
    let second_id = lazy
        .resolve_with_notice(&mut notice2)
        .unwrap()
        .key()
        .key_id();
    assert!(notice2.is_empty());
    assert_eq!(first_id, second_id);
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
    let witness = SignerProvider::verified_key_store(&lazy)
        .expect("LazySigner must carry a VerifiedKeyStore witness");
    assert!(witness.matches(repo_a.root(), &store_a));
    assert!(!witness.matches(repo_b.root(), &store_a));
    assert!(!witness.matches(repo_a.root(), &store_b));
    assert!(!witness.matches(repo_b.root(), &store_b));

    let mut notice = Vec::new();
    let signer = lazy.resolve_with_notice(&mut notice).unwrap();
    assert!(
        SignerProvider::verified_key_store(signer).is_none(),
        "raw Signer must not attest keystore location"
    );
}
