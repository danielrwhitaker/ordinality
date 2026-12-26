//! Unit tests for the `ord version` fast path and directory-free `RunContext`.

use crate::commands::version::{self, VersionArgs, VERSION_BANNER};
use crate::commands::{OutputBuffer, RunContext};
use crate::term::Presentation;

#[test]
fn version_fast_path_outputs_banner_and_json_with_zero_exit() {
    let cwd = std::env::temp_dir();
    let expected_banner = format!("{VERSION_BANNER}\n");
    for args in [&["version"][..], &["--version"], &["-V"]] {
        let out = super::run_in_process(&cwd, args);
        assert_eq!(out.exit_code, 0, "args={args:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            expected_banner,
            "args={args:?}"
        );
        assert!(out.stderr.is_empty(), "args={args:?}");
    }

    for args in [&["version", "--json"][..], &["--json", "version"]] {
        let out = super::run_in_process(&cwd, args);
        assert_eq!(out.exit_code, 0, "args={args:?}");
        assert!(out.stderr.is_empty(), "args={args:?}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("\"ok\":true"), "stdout={stdout}");
        assert!(
            stdout.contains("\"command\":\"version\""),
            "stdout={stdout}"
        );
        assert!(
            stdout.contains("\"product\":\"Ordinality\""),
            "stdout={stdout}"
        );
        assert!(stdout.contains("\"binary\":\"ord\""), "stdout={stdout}");
        assert!(
            stdout.contains(&format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION"))),
            "stdout={stdout}"
        );
    }
}

#[test]
fn run_context_without_directory_renders_version_plain_and_json() {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let plain_ctx = RunContext::without_directory(Presentation::plain())
        .with_output_buffers(stdout.clone(), stderr.clone());
    assert!(plain_ctx.repo_dir().as_os_str().is_empty());
    assert!(plain_ctx.external_dir().as_os_str().is_empty());
    version::version(&VersionArgs {}, &plain_ctx).unwrap();
    assert_eq!(
        String::from_utf8(stdout.take_bytes()).unwrap(),
        format!("{VERSION_BANNER}\n")
    );
    assert!(stderr.take_bytes().is_empty());

    let json_ctx = RunContext::without_directory(Presentation::json())
        .with_output_buffers(stdout.clone(), stderr.clone());
    version::version(&VersionArgs {}, &json_ctx).unwrap();
    let json_out = String::from_utf8(stdout.take_bytes()).unwrap();
    assert!(json_out.contains("\"ok\":true"));
    assert!(json_out.contains("\"command\":\"version\""));
    assert!(stderr.take_bytes().is_empty());
}
