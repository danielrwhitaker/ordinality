//! Key-file hook tests (M2 Requirements 7.2 to 7.7, 7.9, 17.4).
//!
//! Kept as unit tests so `pqvcs-keystore` does not need a `test-hooks` feature
//! or self dev-dependency that fragments Cargo feature resolution across
//! Clippy passes.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel_primitives::crypto::{default_composite_algorithm, Profile};

use crate::file::unsupported_rename_error_for_test;
#[cfg(unix)]
use crate::file::{fail_next_dir_sync_for_test, DirSyncFault};
use crate::{device_entry_name, durability_marker_name, Created, KeyStore, KeyStoreError};

/// A directory under the system temp dir, removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "pqvcs-keystore-hooks-{name}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn unsupported_rename_error_classifier_covers_only_the_unsupported_class() {
    use std::io;

    assert!(unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::Unsupported,
        "no no-replace rename"
    )));
    assert!(!unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "permission denied"
    )));
    assert!(!unsupported_rename_error_for_test(&io::Error::new(
        io::ErrorKind::NotFound,
        "missing directory"
    )));

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::io::Errno;

        for errno in [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS] {
            assert!(
                unsupported_rename_error_for_test(&io::Error::from(errno)),
                "{errno:?}"
            );
        }
        for errno in [
            Errno::ACCESS,
            Errno::PERM,
            Errno::NOENT,
            Errno::NOSPC,
            Errno::ROFS,
        ] {
            assert!(
                !unsupported_rename_error_for_test(&io::Error::from(errno)),
                "{errno:?}"
            );
        }
    }
}

/// A real no-replace rename failure that is not platform support becomes the
/// store's ordinary I/O error, not the "use another volume" error.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[test]
fn a_rename_failure_other_than_unsupported_maps_to_io() {
    let t = TestDir::new("rename-io");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let tmp = dir.join("missing-tmp");
    let path = store.path("device-key-strict");

    let err = store
        .publish_no_replace_error_for_test("device-key-strict", &tmp, &path)
        .unwrap_err();
    match err {
        KeyStoreError::Io { path: p, source } => {
            assert_eq!(p, path);
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            assert!(!unsupported_rename_error_for_test(&source));
        }
        other => panic!("{other:?}"),
    }
    assert!(!path.exists());
}

/// Whether this platform has a rename that refuses to replace, so the publish
/// where hard links fail can run (issue #30).
const FALLBACK_PUBLISHES: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
));

/// The names in `dir`, sorted.
fn sorted_names(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<OsString> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// Devin Review on PR #42, finding 1: the store never deletes or changes a
/// file it didn't make, such as a key saved by `pqvcs-sign keygen --out
/// <dir>/<entry>.lock`.
#[test]
fn the_fallback_leaves_a_file_named_like_a_lock_byte_for_byte() {
    let t = TestDir::new("sidecar");
    let dir = t.path().join("keys");
    // A real key, made by another store, saved under the sidecar's name.
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    KeyStore::file(&other)
        .load_or_create(entry, Profile::Default)
        .unwrap();
    let saved = std::fs::read(other.join(entry)).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let sidecar = dir.join(format!("{entry}.lock"));
    std::fs::write(&sidecar, &saved).unwrap();
    #[cfg(unix)]
    set_mode(&sidecar, 0o600);

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .load_or_create(entry, Profile::Default);
    let mut expected = vec![OsString::from(format!("{entry}.lock"))];
    if FALLBACK_PUBLISHES {
        assert!(matches!(r, Ok((_, Created::New))), "{r:?}");
        expected.push(OsString::from(entry));
        expected.push(OsString::from(durability_marker_name(entry)));
        expected.sort();
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(&sidecar).unwrap(), saved);
    assert_eq!(sorted_names(&dir), expected);
}

/// Devin Review on PR #42, finding 2: a key another tool creates at the entry
/// after this store found it absent, as `pqvcs-sign keygen --out <entry>`
/// can, is never replaced. The store loads it as a lost race, or, where no
/// no-replace rename exists, fails and leaves it as it was.
#[test]
fn the_fallback_keeps_a_key_created_just_before_its_publish() {
    let t = TestDir::new("rival");
    let dir = t.path().join("keys");
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    let (rival_key, _) = KeyStore::file(&other)
        .load_or_create(entry, Profile::Default)
        .unwrap();
    let rival = std::fs::read(other.join(entry)).unwrap();

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .with_rival_before_publish(&rival)
        .load_or_create(entry, Profile::Default);
    if FALLBACK_PUBLISHES {
        let (key, created) = r.unwrap();
        assert_eq!(created, Created::Existing);
        assert_eq!(key.key_id(), rival_key.key_id());
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(dir.join(entry)).unwrap(), rival);
    // The temporary file is gone and only the entry (and, after confirmed
    // lost-race recovery, its durability marker) is present.
    let mut expected = vec![OsString::from(entry)];
    if FALLBACK_PUBLISHES {
        expected.push(OsString::from(durability_marker_name(entry)));
        expected.sort();
    }
    assert_eq!(sorted_names(&dir), expected);
}

/// Where no no-replace rename exists, a store without hard links creates
/// nothing and says why.
#[test]
fn the_fallback_without_a_no_replace_rename_creates_nothing() {
    if FALLBACK_PUBLISHES {
        return;
    }
    let t = TestDir::new("norename");
    let dir = t.path().join("keys");
    let entry = device_entry_name(default_composite_algorithm());
    let r = KeyStore::file(&dir)
        .without_hard_links()
        .load_or_create(entry, Profile::Default);
    let e = r.unwrap_err();
    assert!(matches!(e, KeyStoreError::NoAtomicCreate { .. }), "{e:?}");
    assert!(e.to_string().contains("another volume"), "{e}");
    assert_eq!(sorted_names(&dir), Vec::<OsString>::new());
}

/// A directory-open or directory-flush failure after a successful publish is
/// uncertain, and a retry reuses the key already published instead of
/// generating a replacement. Covers both the hard-link publish and the
/// no-replace rename fallback. The failures are simulated in disposable
/// directories; they are not physical power-loss evidence.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn directory_sync_failure_after_publish_is_uncertain_and_retry_preserves_the_key() {
    for hard_links in [true, false] {
        for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
            let t = TestDir::new("publish-uncertain");
            let dir = t.path().join(if hard_links { "link" } else { "rename" });
            let store = KeyStore::file(&dir);
            let store = if hard_links {
                store
            } else {
                store.without_hard_links()
            };
            // Precreate the key directory so the injected fault is consumed by
            // the post-publish barrier, not by the parent-directory barrier.
            std::fs::create_dir(&dir).unwrap();
            set_mode(&dir, 0o700);
            fail_next_dir_sync_for_test(&dir, fault);

            let err = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap_err();
            match err {
                KeyStoreError::PublicationUncertain {
                    entry,
                    dir: reported,
                    source,
                } => {
                    assert_eq!(entry, "device-key-strict");
                    assert_eq!(reported, dir);
                    assert!(
                        source.to_string().contains("injected directory"),
                        "{source}"
                    );
                }
                other => panic!("{other:?}"),
            }
            let path = store.path("device-key-strict");
            let published = std::fs::read(&path).unwrap();
            assert!(
                !store.durability_marker_path("device-key-strict").exists(),
                "failed finish_publication must never leave a durability marker"
            );

            // The retry repeats the barrier before it uses the visible key.
            // A second injected failure is therefore still uncertain rather
            // than an unconfirmed success.
            fail_next_dir_sync_for_test(&dir, fault);
            let retry_err = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap_err();
            assert!(
                matches!(retry_err, KeyStoreError::PublicationUncertain { .. }),
                "{retry_err:?}"
            );
            assert!(
                !store.durability_marker_path("device-key-strict").exists(),
                "failed retry confirmation must never leave a durability marker"
            );

            let (key, created) = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap();
            assert_eq!(created, Created::Existing);
            assert_eq!(std::fs::read(&path).unwrap(), published);
            assert!(
                store.durability_marker_path("device-key-strict").is_file(),
                "successful confirmation records the durability marker"
            );
            let (again, created) = store
                .load_or_create("device-key-strict", Profile::Strict)
                .unwrap();
            assert_eq!(created, Created::Existing);
            assert_eq!(again.key_id(), key.key_id());
        }
    }
}

/// The same injected directory failure before publication is an ordinary
/// clean failure: no key was generated or published, so a retry creates a new
/// key normally.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn directory_sync_failure_before_publish_is_not_uncertain_publication() {
    for fault in [DirSyncFault::Open, DirSyncFault::Flush] {
        let t = TestDir::new("prepublish-sync-failure");
        let dir = t.path().join("keys");
        let store = KeyStore::file(&dir);
        fail_next_dir_sync_for_test(t.path(), fault);

        let err = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap_err();
        assert!(matches!(err, KeyStoreError::Io { .. }), "{err:?}");
        assert!(!store.path("device-key-strict").exists());

        // The retry must repeat the parent barrier even though the first
        // attempt left the key directory visible.
        assert!(store.dir().is_dir());
        fail_next_dir_sync_for_test(t.path(), fault);
        let retry_err = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap_err();
        assert!(
            matches!(retry_err, KeyStoreError::Io { .. }),
            "{retry_err:?}"
        );
        assert!(!store.path("device-key-strict").exists());

        let (_, created) = store
            .load_or_create("device-key-strict", Profile::Strict)
            .unwrap();
        assert_eq!(created, Created::New);
    }
}

/// Once a key's durability has been confirmed, subsequent `load_or_create` and
/// `confirm_durability` calls skip `sync_dir_and_parents` completely.
#[cfg(unix)]
#[test]
fn confirmed_key_skips_directory_and_parent_sync_on_subsequent_loads() {
    let t = TestDir::new("confirmed-skip-sync");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let entry = "device-key-strict";
    let (created_key, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::New);
    let marker_path = store.durability_marker_path(entry);
    assert!(marker_path.is_file());
    let marker_text = std::fs::read_to_string(&marker_path).unwrap();
    let secret_text = created_key.to_text().unwrap();
    assert!(!marker_text.contains(secret_text.as_str()));

    // Queue faults on both the keystore directory and its parent. Because the
    // entry is already confirmed, neither fault should be triggered.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    fail_next_dir_sync_for_test(t.path(), DirSyncFault::Flush);

    let (loaded, status) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(status, Created::Existing);
    assert_eq!(loaded.key_id(), created_key.key_id());
    store.confirm_durability(entry).unwrap();

    // Removing the marker makes the entry unconfirmed again, so the queued
    // faults are now hit and return PublicationUncertain.
    std::fs::remove_file(&marker_path).unwrap();
    let err = store.confirm_durability(entry).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert!(!marker_path.exists());
    // Drain the remaining fault on `dir`.
    let err2 = store.confirm_durability(entry).unwrap_err();
    assert!(
        matches!(err2, KeyStoreError::PublicationUncertain { .. }),
        "{err2:?}"
    );
    assert!(!marker_path.exists());
    // Now confirmation succeeds and recreates the marker.
    store.confirm_durability(entry).unwrap();
    assert!(marker_path.is_file());
}

/// An externally created key (no confirmation marker) is flushed once on first
/// load, then confirmed so later loads skip directory syncs.
#[cfg(unix)]
#[test]
fn external_unconfirmed_key_is_confirmed_once_then_skips_sync() {
    let t = TestDir::new("external-confirm-once");
    let other = t.path().join("other");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    let (ext_key, _) = KeyStore::file(&other)
        .load_or_create(entry, Profile::Strict)
        .unwrap();
    let raw = std::fs::read(other.join(entry)).unwrap();

    std::fs::create_dir(&dir).unwrap();
    set_mode(&dir, 0o700);
    std::fs::write(dir.join(entry), &raw).unwrap();
    set_mode(&dir.join(entry), 0o600);

    let store = KeyStore::file(&dir);
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.load_or_create(entry, Profile::Strict).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert!(!store.durability_marker_path(entry).exists());

    // Retry succeeds and writes the confirmation marker.
    let (loaded, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(loaded.key_id(), ext_key.key_id());
    assert!(store.durability_marker_path(entry).is_file());

    // Subsequent load skips sync_dir_and_parents.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let (again, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(again.key_id(), ext_key.key_id());
    // Clean up unused fault on this thread.
    let _ = crate::file::sync_dir(&dir);
}

/// A rival file sitting at `<entry>.durable` (without our marker header) is
/// never overwritten or deleted, and the store conservatively re-runs
/// `confirm_durability`.
#[cfg(unix)]
#[test]
fn rival_file_at_marker_path_is_never_overwritten_and_remains_unconfirmed() {
    let t = TestDir::new("rival-marker");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    std::fs::create_dir(&dir).unwrap();
    set_mode(&dir, 0o700);
    let rival_path = dir.join(durability_marker_name(entry));
    let rival_bytes = b"not a durability marker - rival user file\n";
    std::fs::write(&rival_path, rival_bytes).unwrap();
    set_mode(&rival_path, 0o600);

    let store = KeyStore::file(&dir);
    let (key, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::New);
    assert_eq!(std::fs::read(&rival_path).unwrap(), rival_bytes);

    // Because the rival file was not overwritten, the entry stays unconfirmed
    // and conservatively flushes on load.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.load_or_create(entry, Profile::Strict).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&rival_path).unwrap(), rival_bytes);
    let (loaded, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(loaded.key_id(), key.key_id());
    assert_eq!(std::fs::read(&rival_path).unwrap(), rival_bytes);
}

/// A stale marker with our header for a different Key_ID is treated as
/// unconfirmed, runs `sync_dir_and_parents`, and updates the marker to match.
#[cfg(unix)]
#[test]
fn stale_marker_for_different_key_id_reconfirms_and_updates() {
    let t = TestDir::new("stale-marker");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    let store = KeyStore::file(&dir);
    let (key, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    let marker_path = store.durability_marker_path(entry);
    std::fs::write(
        &marker_path,
        b"pqvcs-keystore-durable-v1\n0000000000000000000000000000000000000000000000000000000000000000\n",
    )
    .unwrap();
    set_mode(&marker_path, 0o600);

    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.load_or_create(entry, Profile::Strict).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );

    let (loaded, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(loaded.key_id(), key.key_id());

    // Now updated: subsequent load skips sync.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    store.confirm_durability(entry).unwrap();
    let _ = crate::file::sync_dir(&dir);
}

#[test]
fn load_or_create_key_pair_lost_race_returns_rival_key_pair() {
    let t = TestDir::new("rival-key-pair");
    let dir = t.path().join("keys");
    let other = t.path().join("other");
    let entry = device_entry_name(default_composite_algorithm());
    let (rival_pair, _) = KeyStore::file(&other)
        .load_or_create_key_pair(entry, Profile::Default)
        .unwrap();
    let rival = std::fs::read(other.join(entry)).unwrap();

    let r = KeyStore::file(&dir)
        .without_hard_links()
        .with_rival_before_publish(&rival)
        .load_or_create_key_pair(entry, Profile::Default);
    let mut expected = vec![OsString::from(entry)];
    if FALLBACK_PUBLISHES {
        let (pair, created) = r.unwrap();
        assert_eq!(created, Created::Existing);
        assert_eq!(pair.key_id(), rival_pair.key_id());
        assert_eq!(pair.public(), rival_pair.public());
        expected.push(OsString::from(durability_marker_name(entry)));
        expected.sort();
    } else {
        assert!(
            matches!(r, Err(KeyStoreError::NoAtomicCreate { .. })),
            "{r:?}"
        );
    }
    assert_eq!(std::fs::read(dir.join(entry)).unwrap(), rival);
    assert_eq!(sorted_names(&dir), expected);
}

/// A read-only key directory (mode 0500) cannot record a durability marker on
/// first confirmation, but confirming durability and loading the key must still
/// succeed safely.
#[cfg(unix)]
#[test]
fn read_only_key_directory_confirms_safely_without_marker() {
    let t = TestDir::new("readonly-keydir");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    let store = KeyStore::file(&dir);
    let (orig, _) = store.load_or_create(entry, Profile::Strict).unwrap();
    std::fs::remove_file(store.durability_marker_path(entry)).unwrap();

    set_mode(&dir, 0o500);
    let result = store.load_or_create(entry, Profile::Strict);
    let confirm = store.confirm_durability(entry);
    // Restore write permission so TestDir cleanup can remove the directory.
    set_mode(&dir, 0o700);

    let (loaded, created) = result.unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(loaded.key_id(), orig.key_id());
    confirm.unwrap();
    assert!(!store.durability_marker_path(entry).exists());
}

/// A tampered durability marker (group/world readable or symlink) is treated as
/// invalid and falls back to the full directory barrier.
#[cfg(all(
    unix,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
#[test]
fn invalid_durability_marker_triggers_full_barrier() {
    let t = TestDir::new("bad-marker");
    let dir = t.path().join("keys");
    let entry = "device-key-strict";
    let store = KeyStore::file(&dir);
    store.load_or_create(entry, Profile::Strict).unwrap();
    let marker = store.durability_marker_path(entry);

    // Group-readable marker must not be trusted.
    set_mode(&marker, 0o644);
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.confirm_durability(entry).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );

    // Symlink marker must not be trusted.
    std::fs::remove_file(&marker).unwrap();
    std::os::unix::fs::symlink(store.path(entry), &marker).unwrap();
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.confirm_durability(entry).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
}

/// `confirm_durability_for` uses the caller-supplied `Key_ID` without reading
/// the key file: it skips `sync_dir_and_parents` when the marker matches,
/// returns `PublicationUncertain` on flush failure when unconfirmed, and
/// recreates the marker on retry.
#[cfg(unix)]
#[test]
fn confirm_durability_for_uses_supplied_key_id_without_reading_key_file() {
    let t = TestDir::new("confirm-durability-for");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let entry = "device-key-strict";
    let (created_key, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::New);
    let key_id = created_key.key_id();
    let marker_path = store.durability_marker_path(entry);
    assert!(marker_path.is_file());

    // Remove the key file so any attempt to read or re-derive it would fail or
    // fall back to flushing the directory.
    std::fs::remove_file(store.path(entry)).unwrap();

    // Queue faults on both the keystore directory and its parent. Because the
    // marker matches `key_id`, `confirm_durability_for` skips
    // `sync_dir_and_parents` and never reads the key file.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    fail_next_dir_sync_for_test(t.path(), DirSyncFault::Flush);
    store.confirm_durability_for(entry, key_id).unwrap();

    // Removing the marker makes the entry unconfirmed, so the queued faults
    // are hit and return PublicationUncertain without writing a marker.
    std::fs::remove_file(&marker_path).unwrap();
    let err = store.confirm_durability_for(entry, key_id).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert!(!marker_path.exists());

    // Drain the remaining queued fault on `dir`.
    let err2 = store.confirm_durability_for(entry, key_id).unwrap_err();
    assert!(
        matches!(err2, KeyStoreError::PublicationUncertain { .. }),
        "{err2:?}"
    );
    assert!(!marker_path.exists());

    // Retry succeeds without the key file and recreates the matching marker.
    store.confirm_durability_for(entry, key_id).unwrap();
    assert!(marker_path.is_file());

    // Subsequent call with the recreated marker skips sync_dir_and_parents.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    store.confirm_durability_for(entry, key_id).unwrap();
    // Clean up unused fault on this thread.
    let _ = crate::file::sync_dir(&dir);
}

/// When an existing marker carries our header for a different `Key_ID`,
/// `confirm_durability_for` treats the entry as unconfirmed, runs
/// `sync_dir_and_parents`, updates the marker on success, and skips future
/// syncs.
#[cfg(unix)]
#[test]
fn confirm_durability_for_flushes_and_updates_on_mismatched_marker() {
    let t = TestDir::new("confirm-durability-for-mismatch");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let entry = "device-key-strict";
    let (created_key, created) = store.load_or_create(entry, Profile::Strict).unwrap();
    assert_eq!(created, Created::New);
    let key_id = created_key.key_id();
    let marker_path = store.durability_marker_path(entry);
    let stale_marker =
        b"pqvcs-keystore-durable-v1\n0000000000000000000000000000000000000000000000000000000000000000\n";
    std::fs::write(&marker_path, stale_marker).unwrap();
    set_mode(&marker_path, 0o600);

    // Remove the key file so any attempt to read it would fail.
    std::fs::remove_file(store.path(entry)).unwrap();

    // Mismatched marker must trigger sync_dir_and_parents and leave the stale
    // marker untouched when the flush fails.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    let err = store.confirm_durability_for(entry, key_id).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&marker_path).unwrap(), stale_marker);

    // Retry succeeds and updates the marker to match `key_id`.
    store.confirm_durability_for(entry, key_id).unwrap();
    assert_ne!(std::fs::read(&marker_path).unwrap(), stale_marker);

    // Subsequent call with the updated marker skips sync_dir_and_parents.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    store.confirm_durability_for(entry, key_id).unwrap();
    // Clean up unused fault on this thread.
    let _ = crate::file::sync_dir(&dir);
}

/// `load_confirmed_key_pair` confirms durability through the same open
/// directory handle: returns `Ok(None)` when missing, skips `sync_dir_and_parents`
/// when confirmed, and flushes/records when unconfirmed or stale.
#[cfg(unix)]
#[test]
fn load_confirmed_key_pair_reuses_dir_handle_for_durability_confirmation() {
    let t = TestDir::new("load-confirmed-key-pair");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let entry = "device-key-strict";

    assert!(store.load_confirmed_key_pair(entry).unwrap().is_none());
    assert!(!dir.exists());

    let (created_pair, created) = store
        .load_or_create_key_pair(entry, Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    let marker_path = store.durability_marker_path(entry);
    assert!(marker_path.is_file());

    // Warm load with valid marker skips sync_dir_and_parents.
    fail_next_dir_sync_for_test(&dir, DirSyncFault::Flush);
    fail_next_dir_sync_for_test(t.path(), DirSyncFault::Flush);
    let loaded = store.load_confirmed_key_pair(entry).unwrap().unwrap();
    assert_eq!(loaded.key_id(), created_pair.key_id());

    // Removing the marker triggers sync_dir_and_parents and hits the queued faults.
    std::fs::remove_file(&marker_path).unwrap();
    let err = store.load_confirmed_key_pair(entry).unwrap_err();
    assert!(
        matches!(err, KeyStoreError::PublicationUncertain { .. }),
        "{err:?}"
    );
    assert!(!marker_path.exists());

    // Drain the remaining fault on `dir`.
    let err2 = store.load_confirmed_key_pair(entry).unwrap_err();
    assert!(
        matches!(err2, KeyStoreError::PublicationUncertain { .. }),
        "{err2:?}"
    );
    assert!(!marker_path.exists());

    // Retry succeeds and recreates the marker.
    let loaded = store.load_confirmed_key_pair(entry).unwrap().unwrap();
    assert_eq!(loaded.key_id(), created_pair.key_id());
    assert!(marker_path.is_file());
}

/// On non-Unix targets, durability confirmation is a no-op: no `.durable`
/// marker is created, and any pre-existing `.durable` file is left untouched.
#[cfg(not(unix))]
#[test]
fn non_unix_durability_confirmation_is_a_noop_and_preserves_existing_markers() {
    let t = TestDir::new("non-unix-durability-noop");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let entry = "device-key-strict";

    let (pair, created) = store
        .load_or_create_key_pair(entry, Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    let marker_path = store.durability_marker_path(entry);
    assert!(!marker_path.exists());

    store.confirm_durability(entry).unwrap();
    store.confirm_durability_for(entry, pair.key_id()).unwrap();
    let loaded = store.load_confirmed_key_pair(entry).unwrap().unwrap();
    assert_eq!(loaded.key_id(), pair.key_id());
    assert!(!marker_path.exists());

    // Pre-existing `.durable` file must be ignored and left untouched.
    let preexisting = b"preexisting-marker-bytes\n";
    std::fs::write(&marker_path, preexisting).unwrap();
    store.confirm_durability(entry).unwrap();
    store.confirm_durability_for(entry, pair.key_id()).unwrap();
    assert_eq!(std::fs::read(&marker_path).unwrap(), preexisting);
}
