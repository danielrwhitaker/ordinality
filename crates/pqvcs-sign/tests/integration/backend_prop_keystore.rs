//! Property 13 of the signing on-ramp (design.md, "Correctness Properties").
//! Task 5.6.
//!
//! Each case runs `pqvcs-sign`'s key selection and signing paths in-process
//! against an isolated environment from `common::Tool`, pointing the default
//! Key_Store location inside the test directory (`XDG_DATA_HOME`, or
//! `LOCALAPPDATA` on Windows).

use crate::common;

use std::ffi::OsString;
use std::path::PathBuf;

use common::Tool;
use pqvcs_kernel_primitives::crypto::Profile;
use pqvcs_sign::keys::{select_key_with_env, KeySource, ProfileArg, SelectedKey};
use pqvcs_sign::sign::{sign_with_env, HashArg, SignArgs};
use pqvcs_sign::ToolError;
use proptest::prelude::*;

#[derive(Debug, Clone, Copy)]
enum Run {
    Key,
    Sign,
}

fn runs() -> impl Strategy<Value = Run> {
    prop_oneof![Just(Run::Key), Just(Run::Sign)]
}

fn store(tool: &Tool) -> PathBuf {
    if cfg!(windows) {
        tool.local_app_data().join("pqvcs-sign")
    } else {
        tool.xdg_data_home().join("pqvcs-sign")
    }
}

/// Isolated environment matching `common::Tool::run`: `PQVCS_SIGNING_KEY`,
/// `PQVCS_SIGN_KEY_DIR` and `CI` are unset, while `HOME`, `XDG_DATA_HOME` and
/// `LOCALAPPDATA` point inside `tool`'s temporary directory.
fn isolated_env(tool: &Tool, name: &str) -> Option<OsString> {
    match name {
        "HOME" => Some(tool.home().as_os_str().to_owned()),
        "XDG_DATA_HOME" => Some(tool.xdg_data_home().as_os_str().to_owned()),
        "LOCALAPPDATA" => Some(tool.local_app_data().as_os_str().to_owned()),
        _ => None,
    }
}

/// Runs `run`, as the `n`th run, with `profile` if given.
fn go(
    tool: &Tool,
    run: Run,
    n: usize,
    profile: Option<ProfileArg>,
) -> Result<SelectedKey, ToolError> {
    let env = |name: &str| isolated_env(tool, name);
    match run {
        Run::Key => select_key_with_env(None, profile.map(Profile::from), env),
        Run::Sign => {
            let file = tool.dir().join(format!("artifact-{n}"));
            std::fs::write(&file, format!("artifact {n}")).unwrap();
            let args = SignArgs {
                files: vec![file],
                out_dir: None,
                hash: HashArg::Sha384,
                name: None,
                repo: None,
                revision: None,
                tag: None,
                run: None,
                force: false,
                key_file: None,
                signer_backend: None,
                key_uri: None,
                tlog_url: None,
                ca_bundle: None,
                profile,
            };
            sign_with_env(&args, env)
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    // Feature: signing-onramp, Property 13: Laptop keys are never replaced
    #[test]
    fn the_first_run_creates_one_key_and_every_run_reports_it(
        sequence in proptest::collection::vec(runs(), 1..6),
        profile in prop_oneof![
            Just(None),
            Just(Some(ProfileArg::Default)),
            Just(Some(ProfileArg::Strict)),
        ],
    ) {
        let tool = Tool::new("prop-keystore");
        let mut ids = Vec::new();
        let mut created = 0;
        for (n, run) in sequence.iter().enumerate() {
            let selected = go(&tool, *run, n, if n == 0 { profile } else { None })
                .unwrap_or_else(|e| panic!("{run:?} failed: {e}"));
            if matches!(selected.source, KeySource::LaptopKey { created: true, .. }) {
                created += 1;
            }
            ids.push(selected.pair.key_id());
        }
        prop_assert_eq!(created, 1);
        prop_assert!(ids.iter().all(|id| id == &ids[0]), "{:?}", ids);
        let mut names: Vec<_> = std::fs::read_dir(store(&tool))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        let mut expected = vec![OsString::from("signing-key")];
        #[cfg(unix)]
        expected.push(OsString::from(pqvcs_keystore::durability_marker_name(
            "signing-key",
        )));
        expected.sort();
        prop_assert_eq!(names, expected);
    }

    // Feature: signing-onramp, Property 13: Laptop keys are never replaced
    #[test]
    fn a_changed_key_file_fails_every_later_run_and_is_left_unchanged(
        change in prop_oneof![
            (any::<usize>(), any::<u8>()).prop_map(|(i, b)| (0u8, i, b)),
            any::<usize>().prop_map(|i| (1u8, i, 0)),
            Just((2u8, 0usize, 0u8)),
        ],
        later in proptest::collection::vec(runs(), 1..4),
        strict in any::<bool>(),
    ) {
        let tool = Tool::new("prop-keystore-damaged");
        let first = if strict { ProfileArg::Strict } else { ProfileArg::Default };
        go(&tool, Run::Key, 0, Some(first)).unwrap();
        let path = store(&tool).join("signing-key");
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

        for (n, run) in later.iter().enumerate() {
            let err = go(&tool, *run, n + 1, None).unwrap_err();
            let msg = err.to_string();
            prop_assert!(msg.contains(&path.display().to_string()), "{}", msg);
            prop_assert_eq!(&std::fs::read(&path).unwrap(), &bytes);
            let mut names: Vec<_> = std::fs::read_dir(store(&tool))
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            let mut expected = vec![OsString::from("signing-key")];
            #[cfg(unix)]
            expected.push(OsString::from(pqvcs_keystore::durability_marker_name(
                "signing-key",
            )));
            expected.sort();
            prop_assert_eq!(names, expected);
            let sig = tool.dir().join(format!("artifact-{}.pqsig", n + 1));
            prop_assert!(!sig.exists());
        }
    }
}
