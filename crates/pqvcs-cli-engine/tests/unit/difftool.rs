use pqvcs_cli_engine::commands::difftool::build_launch_spec;
use pqvcs_cli_engine::commands::difftool::DiffPaths;
use pqvcs_cli_engine::commands::ext_tool::PRESET_NAMES;
use std::ffi::OsString;
use std::path::PathBuf;

fn sample_paths() -> DiffPaths {
    DiffPaths {
        left: PathBuf::from("/tmp/d/left.rs"),
        right: PathBuf::from("/tmp/d/right.rs"),
    }
}

#[test]
fn all_builtin_presets_build_expected_two_way_arguments() {
    let p = sample_paths();
    for name in PRESET_NAMES {
        let spec = build_launch_spec(name, None, &p).unwrap();
        assert_eq!(spec.program, OsString::from(name));
        assert!(spec.args.contains(&p.left.as_os_str().to_os_string()));
        assert!(spec.args.contains(&p.right.as_os_str().to_os_string()));
    }
}

#[test]
fn env_template_substitutes_two_way_placeholders() {
    let p = sample_paths();
    let spec = build_launch_spec(
        "custom",
        Some(r#""/my tools/diff" --old=$LOCAL --new=$REMOTE"#),
        &p,
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("/my tools/diff"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("--old=/tmp/d/left.rs"),
            OsString::from("--new=/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn env_template_without_placeholders_appends_left_and_right() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("/usr/local/bin/mydiff"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("/usr/local/bin/mydiff"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/d/left.rs"),
            OsString::from("/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn env_selector_can_name_a_builtin_preset() {
    let p = sample_paths();
    let spec = build_launch_spec("env", Some("meld"), &p).unwrap();
    assert_eq!(spec.program, OsString::from("meld"));
    assert_eq!(
        spec.args,
        vec![
            OsString::from("/tmp/d/left.rs"),
            OsString::from("/tmp/d/right.rs"),
        ]
    );
}

#[test]
fn unknown_tool_returns_actionable_error() {
    let p = sample_paths();
    let err = build_launch_spec("no-such-tool", None, &p).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("vimdiff"), "{msg}");
    assert!(msg.contains("ORD_DIFFTOOL"), "{msg}");
}
