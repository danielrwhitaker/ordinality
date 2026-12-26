//! Unit tests for shallow top-level help command construction and detection.

use std::ffi::OsString;

use clap::Command as ClapCommand;

use super::dispatch::{build_shallow_top_level_command, is_top_level_help_request, TopCommand};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

fn count_subcommands(cmd: &ClapCommand) -> usize {
    cmd.get_subcommands()
        .map(|sub| 1 + count_subcommands(sub))
        .sum()
}

#[test]
fn shallow_top_level_help_has_no_nested_subcommands_or_extra_args() {
    let shallow = build_shallow_top_level_command();
    assert_eq!(count_subcommands(&shallow), TopCommand::ALL.len());
    for sub in shallow.get_subcommands() {
        assert_eq!(count_subcommands(sub), 0, "sub={:?}", sub.get_name());
        assert_eq!(sub.get_arguments().count(), 0, "sub={:?}", sub.get_name());
        let expect_hidden = matches!(sub.get_name(), "hosted" | "rehearse");
        assert_eq!(sub.is_hide_set(), expect_hidden, "sub={:?}", sub.get_name());
    }
    for yes in [
        &["ord"][..],
        &["ord", "-h"],
        &["ord", "--help"],
        &["ord", "help"],
        &["ord", "--color", "never", "--help"],
        &["ord", "-C", ".", "-h"],
        &["ord", "-C", ".", "help"],
    ] {
        assert!(is_top_level_help_request(&os_args(yes)), "args={yes:?}");
    }
    for no in [
        &["ord", "help", "status"][..],
        &["ord", "help", "revsets"],
        &["ord", "status", "--help"],
        &["ord", "-C", "-h"],
        &["ord", "--unknown", "--help"],
        &["ord", "--version"],
        &["ord", "-V"],
        &["ord", "--color", "invalid"],
        &["ord", "completions", "bash"],
    ] {
        assert!(!is_top_level_help_request(&os_args(no)), "args={no:?}");
    }
}
