use clap::Parser;
use pqvcs_sign::cli_dispatch::{match_fast_path, Cli};
use pqvcs_sign::output::OutputMode;
#[cfg(unix)]
use std::ffi::OsStr;
use std::ffi::OsString;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn fast_path_matches_version_variants_in_any_order() {
    assert_eq!(
        match_fast_path(&os_args(&["--version"])),
        Some(OutputMode::Human)
    );
    assert_eq!(match_fast_path(&os_args(&["-V"])), Some(OutputMode::Human));
    assert_eq!(
        match_fast_path(&os_args(&["--version", "--json"])),
        Some(OutputMode::Json)
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "--version"])),
        Some(OutputMode::Json)
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "--json"])),
        Some(OutputMode::Json)
    );
    assert_eq!(
        match_fast_path(&os_args(&["--json", "-V"])),
        Some(OutputMode::Json)
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "-q"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["-q", "--version"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["--version", "--quiet"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "--version"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "-q"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["-q", "-V"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["-V", "--quiet"])),
        Some(OutputMode::Quiet)
    );
    assert_eq!(
        match_fast_path(&os_args(&["--quiet", "-V"])),
        Some(OutputMode::Quiet)
    );
}

#[test]
fn fast_path_falls_through_on_conflicts_help_duplicates_and_subcommands() {
    for args in [
        &[][..],
        &["-h"],
        &["--help"],
        &["--version", "--help"],
        &["--version", "--json", "--quiet"],
        &["--version", "--json", "-q"],
        &["-V", "--json", "-q"],
        &["--version", "--version"],
        &["-V", "--version"],
        &["-Vq"],
        &["--json"],
        &["--quiet"],
        &["--version", "key"],
        &["key"],
        &["sign", "file.bin"],
    ] {
        assert_eq!(match_fast_path(&os_args(args)), None, "args={args:?}");
    }
}

#[cfg(unix)]
#[test]
fn fast_path_rejects_non_utf8_arg() {
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"\xff").to_os_string();
    assert_eq!(match_fast_path(&[OsString::from("--version"), bad]), None);
}

#[test]
fn unified_flags_color_output_alias_and_force_parse() {
    for args in [
        &["pqvcs-sign", "--color", "never", "key"][..],
        &["pqvcs-sign", "--color=always", "key"],
        &["pqvcs-sign", "key", "--color", "auto"],
        &["pqvcs-sign", "keygen", "-o", "ci.key"],
        &["pqvcs-sign", "keygen", "--output", "ci.key"],
        &["pqvcs-sign", "keygen", "--out", "ci.key"],
        &["pqvcs-sign", "sign", "-f", "artifact.tar.gz"],
    ] {
        assert!(
            Cli::try_parse_from(args).is_ok(),
            "expected Ok parse for {args:?}"
        );
    }
}
