//! Key-file examples (M2 Requirements 7.2 to 7.7, 7.9, 17.4). Task 4.1.
//!
//! Locations are resolved through `KeyStore::locate` with a made-up
//! environment, so no test reads or changes the real user's variables or key
//! directories.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel_primitives::crypto::{default_composite_algorithm, Profile, SigAlgorithm};
#[cfg(unix)]
use pqvcs_keystore::durability_marker_name;
use pqvcs_keystore::file::MAX_KEY_FILE_LEN;
use pqvcs_keystore::{device_entry_name, Created, KeyStore, KeyStoreError};

/// A directory under the system temp dir, removed on drop (no `tempfile`
/// crate is pinned; as in `crates/pqvcs-kernel/tests/test_dir.rs`).
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("pqvcs-keystore-{name}-{}-{n}", std::process::id()));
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

/// A made-up environment.
fn env<'a>(vars: &'a [(&'a str, &'a Path)]) -> impl Fn(&str) -> Option<OsString> + 'a {
    let map: HashMap<&str, OsString> = vars
        .iter()
        .map(|(k, v)| (*k, v.as_os_str().to_owned()))
        .collect();
    move |name| map.get(name).cloned()
}

/// The Device_Key_Dir in a made-up environment.
fn device_dir(vars: &[(&str, &Path)]) -> Option<PathBuf> {
    KeyStore::locate_device(env(vars)).map(|s| s.dir().to_owned())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The lowercase hex digits of the Secret_Key_Text in `path`.
fn key_hex(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap();
    text.trim_end()
        .strip_prefix("pqvcs-secret-key-v1:")
        .unwrap()
        .to_owned()
}

fn hex_decode(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn golden_secret_text(file: &str) -> String {
    let hex_text = file
        .lines()
        .find_map(|line| line.strip_prefix("text = "))
        .unwrap();
    String::from_utf8(hex_decode(hex_text)).unwrap()
}

/// The fixed 512-byte key-file cap is checked against the published golden
/// Secret_Key vectors, including CRLF, rather than only against freshly
/// generated keys.
#[test]
fn golden_secret_key_vectors_fit_the_fixed_file_cap() {
    let cases = [
        (
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-strict.txt"),
            260,
        ),
        (
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-rfc-composite.txt"),
            426,
        ),
        (
            include_str!("../../../pqvcs-kernel/vectors/onramp/secret-key-interim-composite.txt"),
            448,
        ),
    ];
    for (vector, len) in cases {
        let text = golden_secret_text(vector);
        assert_eq!(text.len(), len);
        assert!(text.len() + 2 <= MAX_KEY_FILE_LEN, "with CRLF");
    }
}

#[test]
fn ord_key_dir_takes_precedence_and_falls_back_to_pqvcs_key_dir() {
    let t = TestDir::new("loc-ord-var");
    let ord_keys = t.path().join("ord-keys");
    let legacy_keys = t.path().join("legacy-keys");
    let other = t.path().join("other");
    let empty = Path::new("");

    // ORD_KEY_DIR wins over PQVCS_KEY_DIR and platform defaults.
    let all = [
        ("ORD_KEY_DIR", ord_keys.as_path()),
        ("PQVCS_KEY_DIR", legacy_keys.as_path()),
        ("LOCALAPPDATA", other.as_path()),
        ("XDG_DATA_HOME", other.as_path()),
        ("HOME", other.as_path()),
    ];
    assert_eq!(device_dir(&all), Some(ord_keys.clone()));
    assert_eq!(device_dir(&all[..1]), Some(ord_keys));

    // Empty ORD_KEY_DIR falls back to PQVCS_KEY_DIR.
    let fallback = [
        ("ORD_KEY_DIR", empty),
        ("PQVCS_KEY_DIR", legacy_keys.as_path()),
        ("LOCALAPPDATA", other.as_path()),
        ("XDG_DATA_HOME", other.as_path()),
        ("HOME", other.as_path()),
    ];
    assert_eq!(device_dir(&fallback), Some(legacy_keys));
}

#[test]
fn pqvcs_key_dir_comes_first_on_every_platform() {
    let t = TestDir::new("loc-var");
    let keys = t.path().join("keys");
    let other = t.path().join("other");
    let all = [
        ("PQVCS_KEY_DIR", keys.as_path()),
        ("LOCALAPPDATA", other.as_path()),
        ("XDG_DATA_HOME", other.as_path()),
        ("HOME", other.as_path()),
    ];
    assert_eq!(device_dir(&all), Some(keys.clone()));
    assert_eq!(device_dir(&all[..1]), Some(keys));
}

#[test]
fn an_empty_variable_counts_as_unset() {
    let t = TestDir::new("loc-empty");
    let home = t.path().join("home");
    let base = t.path().join("base");
    let empty = Path::new("");
    let vars = [
        ("PQVCS_KEY_DIR", empty),
        ("LOCALAPPDATA", base.as_path()),
        ("XDG_DATA_HOME", base.as_path()),
        ("HOME", home.as_path()),
    ];
    assert_eq!(device_dir(&vars), Some(base.join("pqvcs")));
    assert_eq!(device_dir(&[("PQVCS_KEY_DIR", empty)]), None);
}

#[cfg(not(windows))]
#[test]
fn xdg_data_home_then_home_local_share() {
    let t = TestDir::new("loc-xdg");
    let home = t.path().join("home");
    let xdg = t.path().join("xdg");
    let empty = Path::new("");
    assert_eq!(
        device_dir(&[("XDG_DATA_HOME", &xdg), ("HOME", &home)]),
        Some(xdg.join("pqvcs"))
    );
    for vars in [
        vec![("HOME", home.as_path())],
        vec![("XDG_DATA_HOME", empty), ("HOME", home.as_path())],
    ] {
        assert_eq!(
            device_dir(&vars),
            Some(home.join(".local").join("share").join("pqvcs"))
        );
    }
    // LOCALAPPDATA means nothing off Windows.
    assert_eq!(device_dir(&[("LOCALAPPDATA", &xdg)]), None);
    assert_eq!(device_dir(&[]), None);
}

#[cfg(windows)]
#[test]
fn local_app_data_on_windows() {
    let t = TestDir::new("loc-lad");
    let lad = t.path().join("LocalAppData");
    let other = t.path().join("other");
    assert_eq!(
        device_dir(&[
            ("LOCALAPPDATA", &lad),
            ("XDG_DATA_HOME", &other),
            ("HOME", &other)
        ]),
        Some(lad.join("pqvcs"))
    );
    // XDG_DATA_HOME and HOME mean nothing on Windows.
    assert_eq!(
        device_dir(&[("XDG_DATA_HOME", &other), ("HOME", &other)]),
        None
    );
}

#[test]
fn device_default_uses_the_device_variable_and_directory() {
    // Reads the real environment without changing it.
    let real = KeyStore::locate_device(|n| std::env::var_os(n));
    match (KeyStore::device_default(), real) {
        (Ok(store), Some(expected)) => assert_eq!(store.dir(), expected.dir()),
        (Err(KeyStoreError::NoLocation), None) => {}
        (got, want) => panic!("{got:?} vs {want:?}"),
    }
}

#[test]
fn device_keys_never_use_the_signing_tool_directory() {
    let t = TestDir::new("loc-sign");
    let base = t.path().join("base");
    let home = t.path().join("home");
    let vars = [
        ("LOCALAPPDATA", base.as_path()),
        ("XDG_DATA_HOME", base.as_path()),
        ("HOME", home.as_path()),
        ("PQVCS_SIGN_KEY_DIR", t.path()),
    ];
    let device = device_dir(&vars).unwrap();
    let sign = KeyStore::locate("PQVCS_SIGN_KEY_DIR", "pqvcs-sign", env(&vars)).unwrap();
    assert_ne!(device, sign.dir());
    assert_eq!(device, base.join("pqvcs"));
}

/// On Windows this runs over SSH through `scripts/windows-check.sh`.
#[test]
fn each_location_variable_gets_the_key_file() {
    let t = TestDir::new("create-at");
    let mut cases: Vec<(&str, PathBuf, PathBuf)> = vec![
        (
            "ORD_KEY_DIR",
            t.path().join("ord-var"),
            t.path().join("ord-var"),
        ),
        ("PQVCS_KEY_DIR", t.path().join("var"), t.path().join("var")),
    ];
    if cfg!(windows) {
        cases.push((
            "LOCALAPPDATA",
            t.path().join("lad"),
            t.path().join("lad").join("pqvcs"),
        ));
    } else {
        cases.push((
            "XDG_DATA_HOME",
            t.path().join("xdg"),
            t.path().join("xdg").join("pqvcs"),
        ));
        cases.push((
            "HOME",
            t.path().join("home"),
            t.path().join("home/.local/share/pqvcs"),
        ));
    }
    for (var, value, expected) in cases {
        let store = KeyStore::locate_device(env(&[(var, &value)])).unwrap();
        assert_eq!(store.dir(), expected, "{var}");
        let entry = device_entry_name(default_composite_algorithm());
        let (key, created) = store.load_or_create(entry, Profile::Default).unwrap();
        assert_eq!(created, Created::New, "{var}");
        let file = expected.join(entry);
        assert!(file.is_file(), "{var}");
        let mut names: Vec<_> = std::fs::read_dir(&expected)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        let mut expected_names = vec![OsString::from(entry)];
        #[cfg(unix)]
        expected_names.push(OsString::from(durability_marker_name(entry)));
        expected_names.sort();
        assert_eq!(names, expected_names, "{var}");
        let again = store.load(entry).unwrap().unwrap();
        assert_eq!(again.key_id(), key.key_id(), "{var}");
    }
}

#[cfg(windows)]
#[test]
fn windows_local_app_data_over_ssh_creates_the_key_file_there() {
    let t = TestDir::new("win-lad");
    let lad = t.path().join("Local");
    let store = KeyStore::locate_device(env(&[("LOCALAPPDATA", &lad)])).unwrap();
    let (_, created) = store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    assert!(lad.join("pqvcs").join("device-key-strict").is_file());
}

#[test]
fn entry_names_per_algorithm_binding() {
    assert_eq!(
        device_entry_name(SigAlgorithm::CompositeMlDsa87EcdsaP384),
        "device-key-default"
    );
    assert_eq!(
        device_entry_name(SigAlgorithm::InterimMlDsa87EcdsaP384),
        "device-key-default-interim"
    );
    assert_eq!(
        device_entry_name(SigAlgorithm::MlDsa87),
        "device-key-strict"
    );
    // This build's Default_Profile binding.
    let expected = if cfg!(feature = "mldsa-context") {
        "device-key-default"
    } else {
        "device-key-default-interim"
    };
    assert_eq!(device_entry_name(default_composite_algorithm()), expected);

    // A created key is bound to the algorithm its entry name says.
    let t = TestDir::new("entry-alg");
    let store = KeyStore::file(t.path().join("keys"));
    for profile in [Profile::Default, Profile::Strict] {
        let alg = match profile {
            Profile::Default => default_composite_algorithm(),
            Profile::Strict => SigAlgorithm::MlDsa87,
        };
        let (key, _) = store
            .load_or_create(device_entry_name(alg), profile)
            .unwrap();
        assert_eq!(key.alg(), alg);
    }
}

#[test]
fn load_of_a_missing_entry_creates_nothing() {
    let t = TestDir::new("load-missing");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    assert!(store.load("device-key-strict").unwrap().is_none());
    assert!(!dir.exists());
}

#[test]
fn load_or_create_keeps_the_first_key() {
    let t = TestDir::new("keep");
    let store = KeyStore::file(t.path().join("keys"));
    let (first, created) = store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    let path = store.path("device-key-strict");
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"pqvcs-secret-key-v1:") && bytes.ends_with(b"\n"));
    // A later call with another profile still gets the stored key.
    let (second, created) = store
        .load_or_create("device-key-strict", Profile::Default)
        .unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(second.key_id(), first.key_id());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[cfg(unix)]
#[test]
fn unix_modes_on_creation_and_refusal_on_load() {
    let t = TestDir::new("modes");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    let file = store.path("device-key-strict");
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&file), 0o600);
    let before = std::fs::read(&file).unwrap();
    for (path, bad, good) in [
        (&file, 0o640, 0o600),
        (&file, 0o604, 0o600),
        (&dir, 0o750, 0o700),
    ] {
        set_mode(path, bad);
        for result in [
            store.load("device-key-strict").map(|_| ()),
            store
                .load_or_create("device-key-strict", Profile::Strict)
                .map(|_| ()),
        ] {
            match result {
                Err(KeyStoreError::Permissions { path: p }) => assert_eq!(&p, path),
                other => panic!("mode {bad:o}: {other:?}"),
            }
        }
        set_mode(path, good);
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }
    assert!(store.load("device-key-strict").unwrap().is_some());
}

#[test]
fn a_damaged_entry_is_named_and_left_unchanged() {
    let t = TestDir::new("damaged");
    let source = KeyStore::file(t.path().join("source"));
    source.load_or_create("k", Profile::Strict).unwrap();
    let good = std::fs::read(source.path("k")).unwrap();
    let mut flipped = good.clone();
    let i = flipped.len() - 2;
    flipped[i] = if flipped[i] == b'0' { b'1' } else { b'0' };
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"pqvcs-secret-key-v1:zz\n".to_vec(),
        good[..good.len() / 2].to_vec(),
        flipped,
        vec![0xff; 40],
        vec![b'a'; 600],
    ];
    for (n, bytes) in cases.into_iter().enumerate() {
        let dir = t.path().join(format!("case-{n}"));
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        set_mode(&dir, 0o700);
        let store = KeyStore::file(&dir);
        let file = store.path("device-key-strict");
        std::fs::write(&file, &bytes).unwrap();
        #[cfg(unix)]
        set_mode(&file, 0o600);
        for result in [
            store.load("device-key-strict").map(|_| ()),
            store
                .load_or_create("device-key-strict", Profile::Strict)
                .map(|_| ()),
        ] {
            let err = result.unwrap_err();
            assert!(
                matches!(&err, KeyStoreError::Damaged { entry } if entry == "device-key-strict"),
                "case {n}: {err:?}"
            );
            assert!(err.to_string().contains("device-key-strict"), "{err}");
            assert!(err.to_string().contains("damaged or incomplete"), "{err}");
        }
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "case {n}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "case {n}");
    }
}

#[cfg(not(feature = "mldsa-context"))]
fn rfc10073_composite_secret_text() -> String {
    use pqvcs_kernel_primitives::crypto::PublicKey;
    use pqvcs_kernel_primitives::encoding::{DomainTag, Encoder};

    fn hex_decode(text: &str) -> Vec<u8> {
        assert!(text.len().is_multiple_of(2));
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }
    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0xf)] as char);
        }
        out
    }

    let vectors =
        include_str!("../../../pqvcs-kernel/vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
    let field = |name: &str| {
        let line = vectors
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap();
        hex_decode(line.split_once(" = ").unwrap().1)
    };
    let public = field("pk");
    let private = field("sk");
    let alg = SigAlgorithm::CompositeMlDsa87EcdsaP384;
    let key_id = PublicKey::from_encoded(alg, &public).unwrap().key_id();
    let mut e = Encoder::new(DomainTag::SECRET_KEY);
    e.bytes(alg.id());
    e.bytes(&private);
    e.bytes(key_id.as_bytes());
    format!("pqvcs-secret-key-v1:{}", hex_encode(&e.finish().unwrap()))
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn an_rfc_bound_key_is_context_unavailable_not_damaged_in_an_interim_build() {
    let t = TestDir::new("rfc-bound-interim");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let file = store.path("device-key-default");
    let bytes = format!("{}\n", rfc10073_composite_secret_text()).into_bytes();
    std::fs::write(&file, &bytes).unwrap();
    #[cfg(unix)]
    set_mode(&file, 0o600);

    let err = store.load("device-key-default").map(|_| ()).unwrap_err();
    assert!(
        matches!(
            err,
            KeyStoreError::Kernel(pqvcs_kernel_primitives::PrimitiveError::ContextUnavailable)
        ),
        "{err:?}"
    );
    assert!(!err.to_string().contains("damaged or incomplete"), "{err}");
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

#[test]
fn no_key_hex_in_debug_or_display() {
    let t = TestDir::new("no-hex");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    let (key, created) = store.load_or_create("k", Profile::Default).unwrap();
    let digits = key_hex(&store.path("k"));
    // Any 32-digit run of the key text would be a leak, except within the
    // Key_ID, which the text also carries and which is public.
    let key_id = format!("{:?}", key.key_id());
    let pieces: Vec<&str> = (0..digits.len() - 32)
        .step_by(16)
        .map(|i| &digits[i..i + 32])
        .filter(|p| !key_id.contains(p))
        .collect();
    assert!(pieces.len() >= 8);
    let mut shown = vec![
        format!("{key:?}"),
        format!("{created:?}"),
        format!("{store:?}"),
        store.describe(),
        format!("{:?}", store.load("k").unwrap()),
    ];

    // A damaged copy of the real key text.
    let damaged = KeyStore::file(t.path().join("damaged"));
    std::fs::create_dir(damaged.dir()).unwrap();
    #[cfg(unix)]
    set_mode(damaged.dir(), 0o700);
    let mut text = std::fs::read(store.path("k")).unwrap();
    let last = text.len() - 2;
    text[last] = if text[last] == b'0' { b'1' } else { b'0' };
    std::fs::write(damaged.path("k"), &text).unwrap();
    #[cfg(unix)]
    set_mode(&damaged.path("k"), 0o600);
    let mut errors = vec![damaged.load("k").unwrap_err()];

    // An entry that is a directory can't be read.
    let unreadable = KeyStore::file(t.path().join("unreadable"));
    std::fs::create_dir_all(unreadable.path("k")).unwrap();
    #[cfg(unix)]
    {
        set_mode(unreadable.dir(), 0o700);
        set_mode(&unreadable.path("k"), 0o700);
    }
    errors.push(unreadable.load("k").unwrap_err());

    #[cfg(unix)]
    {
        set_mode(&store.path("k"), 0o644);
        errors.push(store.load("k").unwrap_err());
        set_mode(&store.path("k"), 0o600);
    }
    errors.push(KeyStoreError::NoLocation);

    for e in &errors {
        shown.push(format!("{e:?}"));
        shown.push(e.to_string());
    }
    assert!(matches!(errors[0], KeyStoreError::Damaged { .. }));
    assert!(
        matches!(&errors[1], KeyStoreError::Unreadable { entry, .. } if entry == "k"),
        "{:?}",
        errors[1]
    );
    for s in &shown {
        for p in &pieces {
            assert!(!s.contains(p), "{s}");
        }
    }
}

#[test]
fn load_metadata_matches_load_and_skips_key_expansion() {
    let t = TestDir::new("load-metadata");
    let missing_dir = t.path().join("missing");
    let missing_store = KeyStore::file(&missing_dir);
    assert!(missing_store
        .load_metadata("device-key-default")
        .unwrap()
        .is_none());
    assert!(!missing_dir.exists());

    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);
    for (entry, profile) in [
        ("device-key-default", Profile::Default),
        ("device-key-strict", Profile::Strict),
    ] {
        let (secret, _) = store.load_or_create(entry, profile).unwrap();
        assert_eq!(
            store.load_metadata(entry).unwrap(),
            Some((secret.key_id(), secret.alg()))
        );
    }

    // Group- and world-readable modes are rejected identically to load().
    #[cfg(unix)]
    {
        let file = store.path("device-key-default");
        for (path, bad, good) in [
            (&file, 0o640, 0o600),
            (&file, 0o604, 0o600),
            (&dir, 0o750, 0o700),
        ] {
            set_mode(path, bad);
            let err = store.load_metadata("device-key-default").unwrap_err();
            assert!(
                matches!(&err, KeyStoreError::Permissions { path: p } if p == path),
                "mode {bad:o}: {err:?}"
            );
            set_mode(path, good);
        }
    }

    // Oversized, empty, invalid hex, and truncated files are Damaged.
    let good = std::fs::read(store.path("device-key-strict")).unwrap();
    let damaged_cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"pqvcs-secret-key-v1:zz\n".to_vec(),
        good[..good.len() / 2].to_vec(),
        vec![0xff; 40],
        vec![b'a'; 600],
    ];
    for (n, bytes) in damaged_cases.into_iter().enumerate() {
        let cdir = t.path().join(format!("meta-damaged-{n}"));
        std::fs::create_dir(&cdir).unwrap();
        #[cfg(unix)]
        set_mode(&cdir, 0o700);
        let cstore = KeyStore::file(&cdir);
        let cfile = cstore.path("device-key-strict");
        std::fs::write(&cfile, &bytes).unwrap();
        #[cfg(unix)]
        set_mode(&cfile, 0o600);
        let err = cstore.load_metadata("device-key-strict").unwrap_err();
        assert!(
            matches!(&err, KeyStoreError::Damaged { entry } if entry == "device-key-strict"),
            "case {n}: {err:?}"
        );
    }

    // A syntactically valid key file with a mismatched Key_ID succeeds in
    // load_metadata (confirming key_pair() is skipped), while load() still
    // rejects it as Damaged.
    let (secret, _) = store
        .load_or_create("mismatch-src", Profile::Default)
        .unwrap();
    let mut encoded = secret.encode().unwrap();
    *encoded.last_mut().unwrap() ^= 1;
    let mismatched_id = pqvcs_kernel_primitives::crypto::SecretKey::decode(encoded.as_slice())
        .unwrap()
        .key_id();
    assert_ne!(mismatched_id, secret.key_id());
    let hex_chars: String = encoded
        .iter()
        .flat_map(|b| {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            [
                HEX[usize::from(b >> 4)] as char,
                HEX[usize::from(b & 0xf)] as char,
            ]
        })
        .collect();
    let mismatch_dir = t.path().join("mismatch");
    std::fs::create_dir(&mismatch_dir).unwrap();
    #[cfg(unix)]
    set_mode(&mismatch_dir, 0o700);
    let mismatch_store = KeyStore::file(&mismatch_dir);
    let mismatch_file = mismatch_store.path("device-key-default");
    std::fs::write(&mismatch_file, format!("pqvcs-secret-key-v1:{hex_chars}\n")).unwrap();
    #[cfg(unix)]
    set_mode(&mismatch_file, 0o600);

    assert_eq!(
        mismatch_store.load_metadata("device-key-default").unwrap(),
        Some((mismatched_id, secret.alg()))
    );
    let load_err = mismatch_store.load("device-key-default").unwrap_err();
    assert!(
        matches!(&load_err, KeyStoreError::Damaged { entry } if entry == "device-key-default"),
        "{load_err:?}"
    );
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn load_metadata_reports_context_unavailable_for_rfc_bound_key_in_interim_build() {
    let t = TestDir::new("meta-rfc-bound-interim");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let file = store.path("device-key-default");
    let bytes = format!("{}\n", rfc10073_composite_secret_text()).into_bytes();
    std::fs::write(&file, &bytes).unwrap();
    #[cfg(unix)]
    set_mode(&file, 0o600);

    let err = store.load_metadata("device-key-default").unwrap_err();
    assert!(
        matches!(
            err,
            KeyStoreError::Kernel(pqvcs_kernel_primitives::PrimitiveError::ContextUnavailable)
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}

/// 100,000 concurrent `nonce()` calls give 100,000 different values, each of
/// 19 or 20 decimal digits (the width `pqvcs-sign` budgets for in names).
// Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
#[test]
fn concurrent_nonces_never_repeat() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};

    const THREADS: usize = 8;
    const PER_THREAD: usize = 12_500;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                (0..PER_THREAD)
                    .map(|_| pqvcs_keystore::file::nonce())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut seen = HashSet::with_capacity(THREADS * PER_THREAD);
    for handle in handles {
        for n in handle.join().unwrap() {
            let digits = n.to_string().len();
            assert!((19..=20).contains(&digits), "{n} has {digits} digits");
            assert!(seen.insert(n), "duplicate nonce {n}");
        }
    }
    assert_eq!(seen.len(), 100_000);
}

/// A taken temporary name is skipped for a fresh one; the taken file is left
/// alone. Any other error is returned at once.
#[test]
fn create_temp_retries_a_taken_name_and_only_that() {
    use pqvcs_keystore::file::{create_private, create_temp};
    use std::cell::RefCell;
    use std::io;

    let t = TestDir::new("create-temp");
    let tried = RefCell::new(Vec::new());
    let (path, file) = create_temp(t.path(), "k".as_ref(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        if tried.borrow().len() <= 3 {
            // Taken: someone else's file now holds this name.
            std::fs::write(p, b"theirs")?;
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        create_private(p)
    });
    file.unwrap();
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 4);
    assert_eq!(tried.last(), Some(&path));
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 4, "{tried:?}");
    let prefix = format!("k.tmp-{}-", std::process::id());
    for p in &tried {
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(&prefix), "{name}");
    }
    for p in &tried[..3] {
        assert_eq!(std::fs::read(p).unwrap(), b"theirs");
    }

    let calls = RefCell::new(0u32);
    let (_, file) = create_temp(t.path(), "k".as_ref(), |_| {
        *calls.borrow_mut() += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    });
    assert_eq!(file.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(calls.into_inner(), 1);
}

#[test]
fn create_temp_stops_after_a_thousand_taken_names() {
    use pqvcs_keystore::file::{create_private, create_temp};
    use std::cell::RefCell;
    use std::io;

    let t = TestDir::new("create-temp-cap");
    let tried = RefCell::new(Vec::new());
    let (path, file) = create_temp(t.path(), "k".as_ref(), |p| {
        tried.borrow_mut().push(p.to_path_buf());
        Err(io::ErrorKind::AlreadyExists.into())
    });
    assert_eq!(file.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    let tried = tried.into_inner();
    assert_eq!(tried.len(), 1_000);
    assert_eq!(tried.last(), Some(&path));
    let unique: std::collections::HashSet<_> = tried.iter().collect();
    assert_eq!(unique.len(), 1_000, "{tried:?}");

    let (path, file) = create_temp(t.path(), "k".as_ref(), create_private);
    file.unwrap();
    assert!(path.exists());
}

#[test]
fn load_key_pair_and_load_or_create_key_pair_round_trip() {
    let t = TestDir::new("load-key-pair");
    let dir = t.path().join("keys");
    let store = KeyStore::file(&dir);

    assert!(store.load_key_pair("device-key-strict").unwrap().is_none());
    assert!(!dir.exists());

    let (first, created) = store
        .load_or_create_key_pair("device-key-strict", Profile::Strict)
        .unwrap();
    assert_eq!(created, Created::New);
    assert_eq!(first.alg(), SigAlgorithm::MlDsa87);

    let loaded = store.load_key_pair("device-key-strict").unwrap().unwrap();
    assert_eq!(loaded.key_id(), first.key_id());
    assert_eq!(loaded.public(), first.public());

    let (second, created) = store
        .load_or_create_key_pair("device-key-strict", Profile::Default)
        .unwrap();
    assert_eq!(created, Created::Existing);
    assert_eq!(second.key_id(), first.key_id());
    assert_eq!(second.public(), first.public());

    let (secret, _) = store
        .load_or_create("device-key-strict", Profile::Strict)
        .unwrap();
    assert_eq!(secret.key_id(), first.key_id());
}

#[test]
fn load_key_pair_rejects_damaged_entry_and_leaves_it_unchanged() {
    let t = TestDir::new("load-key-pair-damaged");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let file = store.path("device-key-strict");
    let bad = b"pqvcs-secret-key-v1:zz\n".to_vec();
    std::fs::write(&file, &bad).unwrap();
    #[cfg(unix)]
    set_mode(&file, 0o600);

    for result in [
        store.load_key_pair("device-key-strict").map(|_| ()),
        store
            .load_or_create_key_pair("device-key-strict", Profile::Strict)
            .map(|_| ()),
    ] {
        let err = result.unwrap_err();
        assert!(
            matches!(&err, KeyStoreError::Damaged { entry } if entry == "device-key-strict"),
            "{err:?}"
        );
    }
    assert_eq!(std::fs::read(&file).unwrap(), bad);
}

#[cfg(not(feature = "mldsa-context"))]
#[test]
fn load_key_pair_reports_context_unavailable_not_damaged_in_an_interim_build() {
    let t = TestDir::new("rfc-bound-key-pair-interim");
    let dir = t.path().join("keys");
    std::fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    set_mode(&dir, 0o700);
    let store = KeyStore::file(&dir);
    let file = store.path("device-key-default");
    let bytes = format!("{}\n", rfc10073_composite_secret_text()).into_bytes();
    std::fs::write(&file, &bytes).unwrap();
    #[cfg(unix)]
    set_mode(&file, 0o600);

    for result in [
        store.load_key_pair("device-key-default").map(|_| ()),
        store
            .load_or_create_key_pair("device-key-default", Profile::Default)
            .map(|_| ()),
    ] {
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                KeyStoreError::Kernel(pqvcs_kernel_primitives::PrimitiveError::ContextUnavailable)
            ),
            "{err:?}"
        );
    }
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
}
