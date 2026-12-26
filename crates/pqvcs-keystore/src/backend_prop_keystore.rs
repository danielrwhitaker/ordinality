#![cfg(test)]
//! Property 7 of M2 (design.md, "Correctness Properties"). Task 4.2.
//!
//! Runs on Linux and, through `scripts/windows-check.sh`, on Windows.
//! Locations come from a made-up environment passed to `KeyStore::locate`,
//! so the real user's variables and key directories are never touched.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use pqvcs_kernel_primitives::crypto::{default_composite_algorithm, KeyId, Profile, SigAlgorithm};
use proptest::prelude::*;

#[cfg(unix)]
use crate::durability_marker_name;
use crate::{device_entry_name, Created, KeyStore, KeyStoreError};

/// A directory under the system temp dir, removed on drop (no `tempfile`
/// crate is pinned; as in `crates/pqvcs-kernel/tests/test_dir.rs`).
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("pqks-{name}-{}-{n}", std::process::id()));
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

#[derive(Debug, Clone, Copy)]
enum Call {
    Load,
    LoadOrCreate,
}

fn calls() -> impl Strategy<Value = Call> {
    prop_oneof![Just(Call::Load), Just(Call::LoadOrCreate)]
}

fn profiles() -> impl Strategy<Value = Profile> {
    prop_oneof![Just(Profile::Default), Just(Profile::Strict)]
}

fn entry_for(profile: Profile) -> &'static str {
    device_entry_name(match profile {
        Profile::Default => default_composite_algorithm(),
        Profile::Strict => SigAlgorithm::MlDsa87,
    })
}

/// What one call returned: the Key_ID, if any, and whether it created it.
type Outcome = (Call, Option<KeyId>, Option<Created>);

fn run_calls(store: &KeyStore, entry: &str, profile: Profile, calls: &[Call]) -> Vec<Outcome> {
    calls
        .iter()
        .map(|call| match call {
            Call::Load => {
                let key = store.load(entry).unwrap();
                (*call, key.map(|k| k.key_id()), None)
            }
            Call::LoadOrCreate => {
                let (key, created) = store.load_or_create(entry, profile).unwrap();
                (*call, Some(key.key_id()), Some(created))
            }
        })
        .collect()
}

fn names(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

fn expected_confirmed_names(entry: &str) -> Vec<OsString> {
    let mut expected = vec![OsString::from(entry)];
    #[cfg(unix)]
    expected.push(OsString::from(durability_marker_name(entry)));
    expected.sort();
    expected
}

/// Whether this platform has a rename that refuses to replace, so the publish
/// where hard links fail can run (issue #30). Elsewhere that publish fails
/// and changes nothing, which `file_store.rs` checks.
const FALLBACK_PUBLISHES: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
));

/// A store at `dir`, acting as if the filesystem had no hard links when
/// `no_hard_links` is set (the fallback publish) and the fallback can run.
fn store_at(dir: &Path, no_hard_links: bool) -> KeyStore {
    let store = KeyStore::file(dir);
    if no_hard_links && FALLBACK_PUBLISHES {
        store.without_hard_links()
    } else {
        store
    }
}

/// How a made-up environment sets one variable.
#[derive(Debug, Clone, Copy)]
enum Var {
    Unset,
    Empty,
    Set,
}

fn vars() -> impl Strategy<Value = Var> {
    prop_oneof![Just(Var::Unset), Just(Var::Empty), Just(Var::Set)]
}

const LOCATION_VARS: [&str; 6] = [
    "ORD_KEY_DIR",
    "PQVCS_KEY_DIR",
    "PQVCS_SIGN_KEY_DIR",
    "LOCALAPPDATA",
    "XDG_DATA_HOME",
    "HOME",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    // Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
    #[test]
    fn one_key_file_is_created_and_every_call_returns_its_key(
        sequence in proptest::collection::vec((any::<bool>(), calls()), 1..8),
        two_callers in any::<bool>(),
        no_hard_links in any::<bool>(),
        profile in profiles(),
    ) {
        let t = TestDir::new("seq");
        let dir = t.path().join("keys");
        let entry = entry_for(profile);
        let (first, second): (Vec<_>, Vec<_>) = sequence
            .iter()
            .partition(|(b, _)| !two_callers || !*b);
        let first: Vec<Call> = first.into_iter().map(|(_, c)| c).collect();
        let second: Vec<Call> = second.into_iter().map(|(_, c)| c).collect();

        let barrier = Arc::new(Barrier::new(2));
        let spawn = |calls: Vec<Call>| {
            let store = store_at(&dir, no_hard_links);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                run_calls(&store, entry, profile, &calls)
            })
        };
        let a = spawn(first);
        let b = spawn(second);
        let runs = [a.join().unwrap(), b.join().unwrap()];

        let any_create = sequence.iter().any(|(_, c)| matches!(c, Call::LoadOrCreate));
        let created = runs
            .iter()
            .flatten()
            .filter(|(_, _, c)| *c == Some(Created::New))
            .count();
        prop_assert_eq!(created, usize::from(any_create));
        let ids: Vec<KeyId> = runs.iter().flatten().filter_map(|(_, id, _)| *id).collect();
        prop_assert!(ids.iter().all(|id| *id == ids[0]), "{:?}", ids);
        // A caller that has a key keeps getting it.
        for run in &runs {
            let mut seen = false;
            for (_, id, _) in run {
                prop_assert!(!seen || id.is_some());
                seen |= id.is_some();
            }
        }
        if any_create {
            // Exactly the one key file and its durability confirmation marker,
            // and no temporary or lock file, are left.
            prop_assert_eq!(names(&dir), expected_confirmed_names(entry));
            let stored = KeyStore::file(&dir).load(entry).unwrap().unwrap();
            prop_assert_eq!(stored.key_id(), ids[0]);
        } else {
            prop_assert!(ids.is_empty());
            prop_assert!(!dir.exists());
        }
    }

    // Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
    #[test]
    fn a_changed_key_file_fails_every_later_call_and_is_left_unchanged(
        change in prop_oneof![
            (any::<usize>(), any::<u8>()).prop_map(|(i, b)| (0u8, i, b)),
            any::<usize>().prop_map(|i| (1u8, i, 0)),
            Just((2u8, 0usize, 0u8)),
        ],
        later in proptest::collection::vec((calls(), profiles()), 1..4),
        profile in profiles(),
    ) {
        let t = TestDir::new("dmg");
        let store = KeyStore::file(t.path().join("keys"));
        let entry = entry_for(profile);
        store.load_or_create(entry, profile).unwrap();
        let path = store.path(entry);
        let mut bytes = std::fs::read(&path).unwrap();
        match change {
            // Change one byte to a different value.
            (0, i, b) => {
                let i = i % bytes.len();
                bytes[i] = if bytes[i] == b { b.wrapping_add(1) } else { b };
            }
            // Truncate; dropping only the final newline would leave a valid key.
            (1, i, _) => bytes.truncate(i % (bytes.len() - 1)),
            // Empty it.
            _ => bytes.clear(),
        }
        // Rewrite in place, keeping the file and its mode.
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
            .unwrap();

        for (call, p) in later {
            let err = match call {
                Call::Load => store.load(entry).map(|_| ()).unwrap_err(),
                Call::LoadOrCreate => store.load_or_create(entry, p).map(|_| ()).unwrap_err(),
            };
            prop_assert!(
                matches!(&err, KeyStoreError::Damaged { entry: e } if e == entry),
                "{:?}",
                err
            );
            prop_assert!(err.to_string().contains(entry), "{}", err);
            prop_assert_eq!(&std::fs::read(&path).unwrap(), &bytes);
            prop_assert_eq!(names(store.dir()), expected_confirmed_names(entry));
        }
    }

    // Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
    #[test]
    fn device_keys_are_created_only_in_the_device_key_dir(
        settings in proptest::array::uniform6(vars()),
        profile in profiles(),
    ) {
        let t = TestDir::new("loc");
        let mut map: HashMap<&str, OsString> = HashMap::new();
        let mut value = HashMap::new();
        for (name, setting) in LOCATION_VARS.iter().zip(settings) {
            let v = t.path().join(name.to_ascii_lowercase());
            match setting {
                Var::Unset => {}
                Var::Empty => {
                    map.insert(*name, OsString::new());
                }
                Var::Set => {
                    map.insert(*name, v.clone().into_os_string());
                    value.insert(*name, v);
                }
            }
        }
        let env = |name: &str| map.get(name).cloned();

        // The Device_Key_Dir rule (Requirement 7.2): ORD_KEY_DIR, then
        // legacy PQVCS_KEY_DIR, then the platform default.
        let expected = if let Some(v) = value.get("ORD_KEY_DIR") {
            Some(v.clone())
        } else if let Some(v) = value.get("PQVCS_KEY_DIR") {
            Some(v.clone())
        } else if cfg!(windows) {
            value.get("LOCALAPPDATA").map(|v| v.join("pqvcs"))
        } else if let Some(v) = value.get("XDG_DATA_HOME") {
            Some(v.join("pqvcs"))
        } else {
            value.get("HOME").map(|v| v.join(".local").join("share").join("pqvcs"))
        };
        let device = KeyStore::locate_device(env);
        prop_assert_eq!(device.as_ref().map(|s| s.dir().to_owned()), expected);
        let sign = KeyStore::locate("PQVCS_SIGN_KEY_DIR", "pqvcs-sign", env);

        if let Some(device) = device {
            if let Some(sign) = &sign {
                prop_assert_ne!(device.dir(), sign.dir());
            }
            let entry = entry_for(profile);
            let (_, created) = device.load_or_create(entry, profile).unwrap();
            prop_assert_eq!(created, Created::New);
            prop_assert_eq!(names(device.dir()), expected_confirmed_names(entry));
            if let Some(sign) = &sign {
                prop_assert!(!sign.dir().exists(), "{}", sign.dir().display());
            }
        }
    }
}

// Feature: m2-local-daily-driver, Property 7: Stored keys are never replaced
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[test]
fn concurrent_creators_without_hard_links_all_use_the_one_kept_key() {
    use std::time::{Duration, Instant};
    const CALLERS: usize = 8;
    for round in 0..10 {
        let t = TestDir::new("nolink");
        let dir = t.path().join("keys");
        let entry = entry_for(Profile::Default);
        let barrier = Arc::new(Barrier::new(CALLERS));
        let callers: Vec<_> = (0..CALLERS)
            .map(|i| {
                // Half the callers only load, polling until the key is
                // there, so they read while it is being put in place: a
                // partial key file fails `load` with `Damaged`.
                let store = KeyStore::file(&dir).without_hard_links();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    if i % 2 == 0 {
                        let (key, created) = store.load_or_create(entry, Profile::Default).unwrap();
                        return (Some(key.key_id()), Some(created));
                    }
                    let deadline = Instant::now() + Duration::from_secs(60);
                    loop {
                        if let Some(key) = store.load(entry).unwrap() {
                            return (Some(key.key_id()), None);
                        }
                        assert!(Instant::now() < deadline, "no key appeared");
                    }
                })
            })
            .collect();
        let results: Vec<_> = callers.into_iter().map(|c| c.join().unwrap()).collect();
        let created = results
            .iter()
            .filter(|(_, c)| *c == Some(Created::New))
            .count();
        assert_eq!(created, 1, "round {round}: {results:?}");
        let ids: Vec<KeyId> = results.iter().filter_map(|(id, _)| *id).collect();
        assert!(ids.iter().all(|id| *id == ids[0]), "round {round}: {ids:?}");
        assert_eq!(
            names(&dir),
            expected_confirmed_names(entry),
            "round {round}"
        );
        let stored = KeyStore::file(&dir).load(entry).unwrap().unwrap();
        assert_eq!(stored.key_id(), ids[0]);
    }
}
