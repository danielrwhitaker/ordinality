use pqvcs_cli_core::repo::is_valid_tool_selector;
use pqvcs_cli_core::repo::MERGETOOL_PRESET_NAMES as PRESET_NAMES;
use pqvcs_cli_engine::commands::ext_tool::{
    safe_extension, safe_stem, temp_file_name, write_private_file,
};
use pqvcs_cli_engine::commands::mergetool::build_launch_spec;
use pqvcs_cli_engine::commands::mergetool::resolve_tool_name;
use pqvcs_cli_engine::commands::mergetool::MergePaths;
use pqvcs_cli_engine::commands::mergetool::TempMergeDir;
use std::ffi::OsString;
#[cfg(unix)]
use std::fs;
use std::path::PathBuf;

fn sample_paths() -> MergePaths {
    MergePaths {
        base: PathBuf::from("/tmp/t/base.rs"),
        current: PathBuf::from("/tmp/t/current.rs"),
        other: PathBuf::from("/tmp/t/other.rs"),
        output: PathBuf::from("/tmp/t/output.rs"),
    }
}

#[test]
fn all_builtin_presets_build_expected_arguments() {
    let p = sample_paths();
    for name in PRESET_NAMES {
        let spec = build_launch_spec(name, None, &p).unwrap();
        assert_eq!(spec.program, OsString::from(name));
        assert!(spec.args.contains(&p.base.as_os_str().to_os_string()));
        assert!(spec.args.contains(&p.current.as_os_str().to_os_string()));
        assert!(spec.args.contains(&p.other.as_os_str().to_os_string()));
        assert!(spec.args.contains(&p.output.as_os_str().to_os_string()));
    }
}

#[test]
fn env_template_substitutes_placeholders_and_preserves_quotes() {
    let p = sample_paths();
    let spec = build_launch_spec(
        "custom",
        Some(r#""/my tools/merge" --out=$MERGED $BASE $LOCAL $REMOTE"#),
        &p,
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("/my tools/merge"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("--out=/tmp/t/output.rs"),
            OsString::from("/tmp/t/base.rs"),
            OsString::from("/tmp/t/current.rs"),
            OsString::from("/tmp/t/other.rs"),
        ]
    );
}

#[test]
fn env_template_without_placeholders_appends_positional_paths() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("/usr/local/bin/mymerge"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("/usr/local/bin/mymerge"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/t/base.rs"),
            OsString::from("/tmp/t/current.rs"),
            OsString::from("/tmp/t/other.rs"),
            OsString::from("/tmp/t/output.rs"),
        ]
    );
}

#[test]
fn unknown_tool_without_env_returns_actionable_error() {
    let p = sample_paths();
    let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("vimdiff"), "{msg}");
    assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
    assert!(msg.contains("custom"), "{msg}");
}

#[test]
fn unknown_tool_with_env_set_still_fails_fast() {
    let p = sample_paths();
    let err = build_launch_spec("vimdif", Some("/usr/local/bin/mymerge"), &p).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unknown merge tool 'vimdif'"), "{msg}");
    assert!(msg.contains("custom"), "{msg}");
    assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
}

#[test]
fn custom_and_env_without_env_var_fail_actionably() {
    let p = sample_paths();
    for selector in ["custom", "env"] {
        let err = build_launch_spec(selector, None, &p).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(selector), "{msg}");
        assert!(msg.contains("ORD_MERGETOOL"), "{msg}");
    }
}

#[test]
fn safe_extension_filters_unsafe_names() {
    assert_eq!(safe_extension(b"src/main.rs"), Some("rs"));
    assert_eq!(safe_extension(b"Makefile"), None);
    assert_eq!(safe_extension(b"foo.tar.gz"), Some("gz"));
    assert_eq!(safe_extension(b"weird.a/b"), None);
    assert_eq!(safe_extension(b"bad.ex!"), None);
}

#[test]
fn safe_stem_and_temp_file_name_include_sanitized_repo_context() {
    assert_eq!(safe_stem(b"src/main.rs").as_deref(), Some("main"));
    assert_eq!(safe_stem(b"Makefile").as_deref(), Some("Makefile"));
    assert_eq!(safe_stem(b"foo.tar.gz").as_deref(), Some("foo_tar"));
    assert_eq!(safe_stem(b"dir/my file!.txt").as_deref(), Some("my_file"));
    assert_eq!(safe_stem(b".gitignore"), None);
    assert_eq!(safe_stem(b"CON.txt"), None);
    assert_eq!(
        temp_file_name(safe_stem(b"src/main.rs").as_deref(), "output", Some("rs")),
        "main.output.rs"
    );
    assert_eq!(
        temp_file_name(safe_stem(b"Makefile").as_deref(), "base", None),
        "Makefile.base"
    );
    assert_eq!(temp_file_name(None, "base", Some("rs")), "base.rs");
}

#[test]
fn valid_tool_selector_matches_presets_custom_and_env() {
    for preset in PRESET_NAMES {
        assert!(is_valid_tool_selector(preset));
    }
    assert!(is_valid_tool_selector("custom"));
    assert!(is_valid_tool_selector("env"));
    assert!(!is_valid_tool_selector(""));
    assert!(!is_valid_tool_selector("unknown"));
}

#[test]
fn resolve_tool_name_respects_priority_and_path_detection() {
    let mut env = pqvcs_cli_core::test_env::EnvGuard::new();
    let tmp = TempMergeDir::create().unwrap();
    let fake_meld = tmp.path().join("meld");
    write_private_file(&fake_meld, b"#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_meld, fs::Permissions::from_mode(0o755)).unwrap();
    }
    env.set("PATH", tmp.path());

    // 1. Explicit wins over config, env, and PATH.
    assert_eq!(
        resolve_tool_name(Some("kdiff3"), Some("vimdiff"), Some("mytool")).unwrap(),
        "kdiff3"
    );
    // 2. Config wins over env and PATH.
    assert_eq!(
        resolve_tool_name(None, Some("vimdiff"), Some("mytool")).unwrap(),
        "vimdiff"
    );
    // 3. $ORD_MERGETOOL wins over PATH.
    assert_eq!(
        resolve_tool_name(None, None, Some("mytool $BASE $LOCAL $REMOTE $MERGED")).unwrap(),
        "env"
    );
    // 4. PATH auto-detection finds installed preset.
    assert_eq!(resolve_tool_name(None, None, None).unwrap(), "meld");

    // 5. Empty PATH with no config/env fails actionably.
    let empty = TempMergeDir::create().unwrap();
    env.set("PATH", empty.path());
    let err = resolve_tool_name(None, None, None).unwrap_err();
    assert!(err.to_string().contains("no merge tool"), "{err}");
}

#[test]
fn temp_merge_dir_creates_distinct_directories_in_system_temp_and_cleans_up() {
    let first = TempMergeDir::create().unwrap();
    let second = TempMergeDir::create().unwrap();
    assert_ne!(first.path(), second.path());
    assert!(first.path().is_dir());
    assert!(second.path().is_dir());
    assert_eq!(first.path().parent(), Some(std::env::temp_dir().as_path()));
    let first_path = first.path().to_path_buf();
    let second_path = second.path().to_path_buf();
    let prefix = format!("ord-merge-{}-", std::process::id());
    let name = first_path.file_name().unwrap().to_str().unwrap();
    let hex_part = name.strip_prefix(&prefix).unwrap();
    assert_eq!(hex_part.len(), 32);
    assert!(hex_part.bytes().all(|b| b.is_ascii_hexdigit()));
    drop(first);
    drop(second);
    assert!(!first_path.exists());
    assert!(!second_path.exists());
}
