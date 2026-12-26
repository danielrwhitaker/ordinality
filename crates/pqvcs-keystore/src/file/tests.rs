use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// A private file of this user's under a fresh mode-0700 directory.
fn own_private_file(name: &str) -> (PathBuf, fs::Metadata) {
    let dir = std::env::temp_dir().join(format!("pqks-owner-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("k");
    drop(create_private(&path).unwrap());
    let meta = fs::metadata(&path).unwrap();
    (dir, meta)
}

#[test]
fn owner_check_uses_effective_uid() {
    let (dir, meta) = own_private_file("euid");
    let path = dir.join("k");
    let euid = rustix::process::geteuid().as_raw();
    assert_eq!(meta.uid(), euid);
    check_private(&path, &meta).unwrap();
    check_private_unix(&path, &meta, euid).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn owner_check_refuses_a_file_owned_by_another_user() {
    let (dir, meta) = own_private_file("wrong");
    let path = dir.join("k");
    let other_uid = meta.uid().wrapping_add(1);
    let r = check_private_unix(&path, &meta, other_uid);
    assert!(
        matches!(&r, Err(KeyStoreError::WrongOwner { path: p }) if *p == path),
        "{r:?}"
    );
    let msg = r.unwrap_err().to_string();
    assert!(!msg.contains("HOME"), "{msg}");
    assert!(!msg.contains("home directory"), "{msg}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn symlinked_key_file_is_refused() {
    let (dir, _) = own_private_file("symlink-file");
    let real = dir.join("k");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let err = read_private_key_file(&link).unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Io { path: p, .. } if *p == link),
        "{err:?}"
    );
    assert!(read_key_file(&link).is_err());

    let store = KeyStore::file(&dir);
    let load_err = store.load("link").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Unreadable { entry, .. } if entry == "link"),
        "{load_err:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dangling_symlink_key_file_is_refused() {
    let (dir, _) = own_private_file("dangling-symlink");
    let link = dir.join("dangling");
    std::os::unix::fs::symlink(dir.join("missing"), &link).unwrap();

    let store = KeyStore::file(&dir);
    let load_err = store.load("dangling").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Unreadable { entry, .. } if entry == "dangling"),
        "{load_err:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn symlinked_key_directory_is_refused() {
    let base = std::env::temp_dir().join(format!("pqks-symlink-dir-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    let real_store = KeyStore::file(&real_dir);
    real_store.load_or_create("k", Profile::Strict).unwrap();
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

    let symlink_store = KeyStore::file(&link_dir);
    let load_err = symlink_store.load("k").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{load_err:?}"
    );
    let create_err = symlink_store
        .load_or_create("new-key", Profile::Strict)
        .unwrap_err();
    assert!(
        matches!(&create_err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{create_err:?}"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn non_regular_key_files_are_refused() {
    let (dir, _) = own_private_file("non-regular");
    let subdir = dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();

    let dir_err = read_private_key_file(&subdir).unwrap_err();
    assert!(
        matches!(&dir_err, KeyStoreError::Io { path: p, source } if *p == subdir && source.kind() == io::ErrorKind::InvalidData),
        "{dir_err:?}"
    );

    let store = KeyStore::file(&dir);
    let store_dir_err = store.load("subdir").unwrap_err();
    assert!(
        matches!(&store_dir_err, KeyStoreError::Unreadable { entry, source } if entry == "subdir" && source.kind() == io::ErrorKind::InvalidData),
        "{store_dir_err:?}"
    );

    let fifo = dir.join("pipe");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&fifo)
        .status();
    if status.is_ok_and(|s| s.success()) {
        let fifo_err = read_private_key_file(&fifo).unwrap_err();
        assert!(
            matches!(&fifo_err, KeyStoreError::Io { path: p, source } if *p == fifo && source.kind() == io::ErrorKind::InvalidData),
            "{fifo_err:?}"
        );
        let store_fifo_err = store.load("pipe").unwrap_err();
        assert!(
            matches!(&store_fifo_err, KeyStoreError::Unreadable { entry, source } if entry == "pipe" && source.kind() == io::ErrorKind::InvalidData),
            "{store_fifo_err:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_metadata_handles_valid_missing_malformed_and_tampered_keys() {
    let base = std::env::temp_dir().join(format!("pqks-metadata-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let store = KeyStore::file(base.join("keys"));

    // Missing directory and missing entry return Ok(None).
    assert_eq!(store.load_metadata("missing").unwrap(), None);

    // Valid default and strict keys match full load.
    for (entry, profile) in [("default", Profile::Default), ("strict", Profile::Strict)] {
        let (created_key, _) = store.load_or_create(entry, profile).unwrap();
        let meta = store.load_metadata(entry).unwrap().unwrap();
        assert_eq!(meta, (created_key.key_id(), created_key.alg()));
    }
    assert_eq!(store.load_metadata("still-missing").unwrap(), None);

    // Malformed text, non-UTF-8, oversized file, and bad ECDSA scalar return Damaged.
    let write_entry = |name: &str, bytes: &[u8]| {
        let p = store.path(name);
        let _ = fs::remove_file(&p);
        let mut f = create_private(&p).unwrap();
        f.write_all(bytes).unwrap();
        f.sync_all().unwrap();
    };

    write_entry("malformed", b"not-a-secret-key\n");
    assert!(matches!(
        store.load_metadata("malformed"),
        Err(KeyStoreError::Damaged { ref entry }) if entry == "malformed"
    ));

    write_entry("non-utf8", &[0xff, 0xfe, 0xfd]);
    assert!(matches!(
        store.load_metadata("non-utf8"),
        Err(KeyStoreError::Damaged { ref entry }) if entry == "non-utf8"
    ));

    write_entry("oversized", &vec![b'a'; MAX_KEY_FILE_LEN + 1]);
    assert!(matches!(
        store.load_metadata("oversized"),
        Err(KeyStoreError::Damaged { ref entry }) if entry == "oversized"
    ));

    // Construct a composite key with ECDSA scalar = 0.
    {
        use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};
        let mut private = vec![0x11u8; 32];
        private.extend_from_slice(&[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
        private.extend_from_slice(&[0u8; 48]);
        private.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
        let mut enc = Encoder::new(DomainTag::SECRET_KEY);
        enc.bytes(SigAlgorithm::InterimMlDsa87EcdsaP384.id());
        enc.bytes(&private);
        enc.bytes(&[0x22u8; 48]);
        let encoded = enc.finish().unwrap();
        let hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
        let text = format!("pqvcs-secret-key-v1:{hex}\n");
        write_entry("bad-scalar", text.as_bytes());
        assert!(matches!(
            store.load_metadata("bad-scalar"),
            Err(KeyStoreError::Damaged { ref entry }) if entry == "bad-scalar"
        ));
    }

    // RFC-bound composite key preserves ContextUnavailable in interim builds.
    {
        let vector =
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt");
        let hex_text = vector
            .lines()
            .find_map(|line| line.strip_prefix("text = "))
            .unwrap();
        let raw: Vec<u8> = (0..hex_text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_text[i..i + 2], 16).unwrap())
            .collect();
        write_entry("rfc-composite", &raw);
        let res = store.load_metadata("rfc-composite");
        if cfg!(feature = "mldsa-context") {
            let (_id, alg) = res.unwrap().unwrap();
            assert_eq!(alg, SigAlgorithm::CompositeMlDsa87EcdsaP384);
        } else {
            assert!(matches!(
                res,
                Err(KeyStoreError::Kernel(PrimitiveError::ContextUnavailable))
            ));
        }
    }

    // Tampered Key_ID with valid framing succeeds in load_metadata, but load_key_pair rejects it.
    {
        let (default_key, _) = store.load_or_create("default", Profile::Default).unwrap();
        let mut encoded = default_key.encode().unwrap().to_vec();
        let last = encoded.last_mut().unwrap();
        *last ^= 0x01;
        let hex: String = encoded.iter().map(|b| format!("{b:02x}")).collect();
        let text = format!("pqvcs-secret-key-v1:{hex}\n");
        write_entry("tampered-id", text.as_bytes());

        let mut expected_id = default_key.key_id().0;
        expected_id[47] ^= 0x01;
        assert_eq!(
            store.load_metadata("tampered-id").unwrap(),
            Some((KeyId(expected_id), default_key.alg()))
        );
        assert!(matches!(
            store.load_key_pair("tampered-id"),
            Err(KeyStoreError::Damaged { ref entry }) if entry == "tampered-id"
        ));
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn load_metadata_enforces_unix_permissions() {
    let base = std::env::temp_dir().join(format!("pqks-meta-perms-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let store = KeyStore::file(&real_dir);
    store.load_or_create("k", Profile::Strict).unwrap();

    // Group/world-readable key file is refused.
    let key_path = store.path("k");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let perm_err = store.load_metadata("k").unwrap_err();
    assert!(
        matches!(&perm_err, KeyStoreError::Permissions { path } if *path == key_path),
        "{perm_err:?}"
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Group/world-readable directory is refused.
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let dir_perm_err = store.load_metadata("k").unwrap_err();
    assert!(
        matches!(&dir_perm_err, KeyStoreError::Permissions { path } if *path == real_dir),
        "{dir_perm_err:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn load_metadata_refuses_symlinks_and_non_regular_files() {
    let base = std::env::temp_dir().join(format!("pqks-meta-unix-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    let store = KeyStore::file(&real_dir);
    let (created_key, _) = store.load_or_create("k", Profile::Strict).unwrap();
    assert_eq!(
        store.load_metadata("k").unwrap(),
        Some((created_key.key_id(), created_key.alg()))
    );

    // Symlinked key file
    let link_file = real_dir.join("link");
    std::os::unix::fs::symlink(real_dir.join("k"), &link_file).unwrap();
    let err = store.load_metadata("link").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, .. } if entry == "link"),
        "{err:?}"
    );

    // Dangling symlink
    let dangling = real_dir.join("dangling");
    std::os::unix::fs::symlink(real_dir.join("missing"), &dangling).unwrap();
    let err = store.load_metadata("dangling").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, .. } if entry == "dangling"),
        "{err:?}"
    );

    // Symlinked key directory
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let symlink_store = KeyStore::file(&link_dir);
    let err = symlink_store.load_metadata("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{err:?}"
    );

    // Directory in place of key file
    let subdir = real_dir.join("subdir");
    fs::create_dir(&subdir).unwrap();
    fs::set_permissions(&subdir, fs::Permissions::from_mode(0o700)).unwrap();
    let err = store.load_metadata("subdir").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, source } if entry == "subdir" && source.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );

    // FIFO in place of key file
    let fifo = real_dir.join("pipe");
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&fifo)
        .status();
    if status.is_ok_and(|s| s.success()) {
        let err = store.load_metadata("pipe").unwrap_err();
        assert!(
            matches!(&err, KeyStoreError::Unreadable { entry, source } if entry == "pipe" && source.kind() == io::ErrorKind::InvalidData),
            "{err:?}"
        );
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn load_metadata_confirmed_reuses_dir_and_handles_marker_states() {
    let base = std::env::temp_dir().join(format!("pqks-meta-confirmed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let store = KeyStore::file(&real_dir);

    // Missing directory returns Ok(None).
    assert_eq!(store.load_metadata_confirmed("missing").unwrap(), None);

    // Existing confirmed key skips directory sync barrier.
    let (created_key, _) = store.load_or_create("k", Profile::Default).unwrap();
    fail_next_dir_sync_for_test(&real_dir, DirSyncFault::Flush);
    let meta = store.load_metadata_confirmed("k").unwrap().unwrap();
    assert_eq!(meta, (created_key.key_id(), created_key.alg()));

    // Missing entry in existing directory returns Ok(None).
    assert_eq!(
        store.load_metadata_confirmed("still-missing").unwrap(),
        None
    );

    // Remove the marker; injected flush fault must surface PublicationUncertain.
    let marker_path = store.durability_marker_path("k");
    fs::remove_file(&marker_path).unwrap();
    let err = store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::PublicationUncertain { entry, dir, .. } if entry == "k" && dir == &real_dir),
        "{err:?}"
    );
    assert!(!marker_path.exists());

    // Without a fault, missing marker reconfirms and writes the marker.
    let meta = store.load_metadata_confirmed("k").unwrap().unwrap();
    assert_eq!(meta, (created_key.key_id(), created_key.alg()));
    assert!(marker_path.is_file());

    // Stale marker triggers reconfirmation and updates the marker.
    let stale = "pqvcs-keystore-durable-v1\n\
        0000000000000000000000000000000000000000000000000000000000000000\n";
    fs::write(&marker_path, stale).unwrap();
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();
    fail_next_dir_sync_for_test(&real_dir, DirSyncFault::Flush);
    let err = store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::PublicationUncertain { entry, .. } if entry == "k"),
        "{err:?}"
    );
    let meta = store.load_metadata_confirmed("k").unwrap().unwrap();
    assert_eq!(meta, (created_key.key_id(), created_key.alg()));
    let updated = fs::read_to_string(&marker_path).unwrap();
    let expected_hex: String = created_key
        .key_id()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(updated.contains(&expected_hex));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn load_metadata_confirmed_enforces_symlink_permission_and_ownership_checks() {
    let base = std::env::temp_dir().join(format!("pqks-meta-conf-sec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    let store = KeyStore::file(&real_dir);
    let (created_key, _) = store.load_or_create("k", Profile::Strict).unwrap();
    let key_path = store.path("k");
    let marker_path = store.durability_marker_path("k");

    // Symlinked key directory is refused.
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let symlink_store = KeyStore::file(&link_dir);
    let err = symlink_store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Io { path: p, .. } if *p == link_dir),
        "{err:?}"
    );

    // Symlinked key file and dangling symlink are refused.
    let link_file = real_dir.join("link-file");
    std::os::unix::fs::symlink(&key_path, &link_file).unwrap();
    let err = store.load_metadata_confirmed("link-file").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, .. } if entry == "link-file"),
        "{err:?}"
    );
    let dangling = real_dir.join("dangling");
    std::os::unix::fs::symlink(real_dir.join("nope"), &dangling).unwrap();
    let err = store.load_metadata_confirmed("dangling").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Unreadable { entry, .. } if entry == "dangling"),
        "{err:?}"
    );

    // Non-private key file permissions are refused.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Permissions { path } if *path == key_path),
        "{err:?}"
    );
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Non-private directory permissions are refused.
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let err = store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::Permissions { path } if *path == real_dir),
        "{err:?}"
    );
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Non-private marker file permissions are treated as unconfirmed (runs flush barrier).
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o644)).unwrap();
    fail_next_dir_sync_for_test(&real_dir, DirSyncFault::Flush);
    let err = store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::PublicationUncertain { entry, .. } if entry == "k"),
        "{err:?}"
    );
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Symlinked marker file is treated as unconfirmed (runs flush barrier) and never overwritten.
    let marker_target = real_dir.join("marker-target");
    fs::copy(&marker_path, &marker_target).unwrap();
    fs::set_permissions(&marker_target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&marker_path).unwrap();
    std::os::unix::fs::symlink(&marker_target, &marker_path).unwrap();
    fail_next_dir_sync_for_test(&real_dir, DirSyncFault::Flush);
    let err = store.load_metadata_confirmed("k").unwrap_err();
    assert!(
        matches!(&err, KeyStoreError::PublicationUncertain { entry, .. } if entry == "k"),
        "{err:?}"
    );
    // Without fault, succeeds after barrier and leaves the rival symlink untouched.
    assert_eq!(
        store.load_metadata_confirmed("k").unwrap(),
        Some((created_key.key_id(), created_key.alg()))
    );
    assert!(fs::symlink_metadata(&marker_path)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&marker_path).unwrap();
    pqvcs_kernel_primitives::atomic_rename::rename_with_retry(&marker_target, &marker_path)
        .unwrap();

    // Ownership check on directory handle and marker file via expected_uid.
    let dir_file = open_private_dir(&real_dir).unwrap();
    let euid = rustix::process::geteuid().as_raw();
    let wrong_uid = euid.wrapping_add(1);
    assert!(store.is_durability_confirmed_in_dir(&dir_file, "k", created_key.key_id()));
    let dir_meta = dir_file.metadata().unwrap();
    assert!(matches!(
        check_private_unix(&real_dir, &dir_meta, wrong_uid),
        Err(KeyStoreError::WrongOwner { path }) if path == real_dir
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn missing_entry_in_loose_permission_directory_returns_none() {
    let base = std::env::temp_dir().join(format!("pqks-loose-missing-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let dir = base.join("keys");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

    let store = KeyStore::file(&dir);
    assert!(store.load("missing").unwrap().is_none());
    assert!(store.load_metadata("missing").unwrap().is_none());
    assert!(store.load_metadata_confirmed("missing").unwrap().is_none());
    assert!(store.load_key_pair("missing").unwrap().is_none());
    assert!(store.load_confirmed_key_pair("missing").unwrap().is_none());

    let _ = fs::remove_dir_all(&base);
}
