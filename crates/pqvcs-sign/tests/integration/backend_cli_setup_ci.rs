//! `setup-ci` and `keygen` (Requirements 1.8, 4.1 to 4.5, 4.8 to 4.10).
//! Task 5.2.
//!
//! `gh` is always the Stand_In_Gh from `common`, put first on `PATH`; the
//! real GitHub CLI never runs. Tests that need a `gh` are Unix-only, because
//! the Stand_In_Gh is a shell script.

use crate::common;

#[cfg(unix)]
use std::path::Path;
use std::process::Output;

use common::Tool;
use pqvcs_kernel_primitives::crypto::SecretKey;

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// The Key_ID in a `Created CI signing key <Key_ID> (...)` line.
fn created_key_id(text: &str) -> String {
    let line = text
        .lines()
        .find(|l| l.starts_with("Created CI signing key "))
        .unwrap_or_else(|| panic!("no Created line in:\n{text}"));
    let id = line.split_whitespace().nth(4).unwrap().to_owned();
    assert_eq!(id.len(), 96, "{line}");
    id
}

fn key_id_of_text(text: &str) -> String {
    hex::encode(SecretKey::from_text(text).unwrap().key_id().as_bytes())
}

/// Every file under `dir`, with its bytes, except those `skip` accepts.
#[cfg(unix)]
fn files_under(dir: &Path, skip: &dyn Fn(&Path) -> bool) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if !skip(&path) {
                let bytes = std::fs::read(&path).unwrap();
                out.push((path, bytes));
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn bad_repo_or_secret_name_is_a_usage_error() {
    let tool = Tool::new("setup-ci-usage");
    for args in [
        &["setup-ci", "--repo", "no-slash"][..],
        &["setup-ci", "--repo", "-x/y"][..],
        &["setup-ci", "--repo", "a/b c"][..],
        &["setup-ci", "--repo", "a/b/c"][..],
        &["setup-ci", "--repo", "o/n", "--secret-name", "1KEY"][..],
        &["setup-ci", "--repo", "o/n", "--secret-name", "GITHUB_KEY"][..],
        &["setup-ci", "--repo", "o/n", "--secret-name", "A-B"][..],
    ] {
        let out = tool.command(args).env("PATH", "").output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

#[test]
fn missing_gh_is_reported() {
    let tool = Tool::new("setup-ci-no-gh");
    let empty = tool.dir().join("empty-path");
    std::fs::create_dir_all(&empty).unwrap();
    let out = tool
        .command(["setup-ci", "--repo", "o/n"])
        .env("PATH", &empty)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("gh is not installed"), "{err}");
    assert!(err.contains("--print-secret"), "{err}");
    assert!(!stdout(&out).contains("Created"));
}

#[test]
fn print_secret_prints_a_warning_then_the_key_and_runs_no_gh() {
    let tool = Tool::new("setup-ci-print");
    let empty = tool.dir().join("empty-path");
    std::fs::create_dir_all(&empty).unwrap();
    let out = tool
        .command(["setup-ci", "--repo", "o/n", "--print-secret"])
        .env("PATH", &empty)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("pqvcs-secret-key-v1:"));
    let err = stderr(&out);
    assert!(err.starts_with("warning: "), "{err}");
    assert!(err.contains("private signing key"), "{err}");
    assert_eq!(created_key_id(&err), key_id_of_text(&text));
    assert!(err.contains("Release files are signed by key"), "{err}");
    assert!(!err.contains(text.trim_end()));
}

#[cfg(unix)]
mod with_stand_in_gh {
    use super::*;
    use common::StandInGh;

    fn run(tool: &Tool, gh: &StandInGh, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut cmd = tool.command(args);
        gh.apply(&mut cmd);
        cmd.envs(env.iter().copied()).output().unwrap()
    }

    #[test]
    fn the_secret_goes_only_to_gh_standard_input() {
        let tool = Tool::new("setup-ci-stdin");
        let gh = StandInGh::install(tool.dir());
        let out = run(
            &tool,
            &gh,
            &["setup-ci", "--repo", "octo/repo"],
            &[
                ("STAND_IN_GH_SECRETS", "OTHER_SECRET"),
                ("PQVCS_SIGNING_KEY", "pqvcs-secret-key-v1:must-not-reach-gh"),
            ],
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

        let calls = gh.calls();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(
            calls[0].args,
            [
                "secret",
                "list",
                "--repo",
                "octo/repo",
                "--app",
                "actions",
                "--json",
                "name",
                "--jq",
                ".[].name"
            ]
        );
        assert_eq!(
            calls[1].args,
            [
                "secret",
                "set",
                "PQVCS_SIGNING_KEY",
                "--repo",
                "octo/repo",
                "--app",
                "actions"
            ]
        );
        for call in &calls {
            assert!(!call.signing_key_set && !call.input_key_set, "{call:?}");
        }
        assert!(calls[0].stdin.is_empty());

        let secret = String::from_utf8(calls[1].stdin.clone()).unwrap();
        assert!(secret.starts_with("pqvcs-secret-key-v1:"));
        let printed = stdout(&out);
        assert_eq!(created_key_id(&printed), key_id_of_text(&secret));
        assert!(printed.contains("(default profile, "), "{printed}");
        assert!(printed
            .contains("Saved it as the GitHub Actions secret PQVCS_SIGNING_KEY in octo/repo."));
        let id = created_key_id(&printed);
        assert!(printed.contains(&format!(
            "  Release files are signed by key {id}. Check one with: pqvcs-sign verify <file> \
             --key {id}"
        )));

        // Not in any output, argument or file, other than the copy the
        // Stand_In_Gh saved of its own standard input.
        assert!(!contains(&out.stdout, secret.as_bytes()));
        assert!(!contains(&out.stderr, secret.as_bytes()));
        for call in &calls {
            assert!(call.args.iter().all(|a| !a.contains(&secret)));
        }
        let saved_stdin = |p: &Path| p.to_string_lossy().contains("record.stdin.");
        for (path, bytes) in files_under(tool.dir(), &saved_stdin) {
            assert!(!contains(&bytes, secret.as_bytes()), "{}", path.display());
        }
        // No laptop key either.
        assert!(!tool.xdg_data_home().join("pqvcs-sign").exists());
        assert!(!tool.local_app_data().join("pqvcs-sign").exists());
    }

    #[test]
    fn an_existing_secret_is_refused_without_replace() {
        for (secrets, name_args) in [
            ("A PQVCS_SIGNING_KEY", &[][..]),
            ("my_key", &["--secret-name", "MY_KEY"][..]),
        ] {
            let tool = Tool::new("setup-ci-exists");
            let gh = StandInGh::install(tool.dir());
            let mut args = vec!["setup-ci", "--repo", "o/n"];
            args.extend_from_slice(name_args);
            let out = run(&tool, &gh, &args, &[("STAND_IN_GH_SECRETS", secrets)]);
            assert_eq!(out.status.code(), Some(1));
            let err = stderr(&out);
            assert!(err.contains("already exists"), "{err}");
            assert!(
                err.contains("destroys the old signing key for good"),
                "{err}"
            );
            assert!(err.contains("reject new releases"), "{err}");
            assert!(err.contains("--replace"), "{err}");
            assert!(!stdout(&out).contains("Created"));
            let calls = gh.calls();
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert_eq!(&calls[0].args[..2], ["secret", "list"]);
        }
    }

    #[test]
    fn replace_sets_the_secret_and_says_the_old_key_is_gone() {
        let tool = Tool::new("setup-ci-replace");
        let gh = StandInGh::install(tool.dir());
        let out = run(
            &tool,
            &gh,
            &[
                "setup-ci",
                "--repo",
                "o/n",
                "--replace",
                "--profile",
                "strict",
            ],
            &[("STAND_IN_GH_SECRETS", "PQVCS_SIGNING_KEY")],
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let printed = stdout(&out);
        assert!(printed.contains("gone for good"), "{printed}");
        assert!(printed.contains("(strict profile, ML-DSA-87)"), "{printed}");
        let calls = gh.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(&calls[1].args[..3], ["secret", "set", "PQVCS_SIGNING_KEY"]);
        let secret = String::from_utf8(calls[1].stdin.clone()).unwrap();
        assert_eq!(created_key_id(&printed), key_id_of_text(&secret));
    }

    #[test]
    fn replace_without_an_existing_secret_has_no_replacement_note() {
        let tool = Tool::new("setup-ci-replace-new");
        let gh = StandInGh::install(tool.dir());
        let out = run(&tool, &gh, &["setup-ci", "--repo", "o/n", "--replace"], &[]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(!stdout(&out).contains("gone for good"));
    }

    #[test]
    fn a_failing_gh_is_reported_and_no_key_is_kept() {
        for failing in ["secret list", "secret set"] {
            let tool = Tool::new("setup-ci-gh-fails");
            let gh = StandInGh::install(tool.dir());
            let out = run(
                &tool,
                &gh,
                &["setup-ci", "--repo", "o/n"],
                &[("STAND_IN_GH_FAIL", failing)],
            );
            assert_eq!(out.status.code(), Some(1), "{failing}");
            let err = stderr(&out);
            assert!(err.contains(&format!("gh {failing} failed")), "{err}");
            assert!(err.contains("stand-in gh: failing as asked"), "{err}");
            assert!(!stdout(&out).contains("Created"));
            let expected_calls = if failing == "secret list" { 1 } else { 2 };
            assert_eq!(gh.calls().len(), expected_calls);
            assert!(!tool.xdg_data_home().join("pqvcs-sign").exists());
        }
    }

    #[test]
    fn print_secret_runs_no_gh_even_when_one_is_installed() {
        let tool = Tool::new("setup-ci-print-gh");
        let gh = StandInGh::install(tool.dir());
        let out = run(
            &tool,
            &gh,
            &["setup-ci", "--repo", "o/n", "--print-secret"],
            &[("STAND_IN_GH_SECRETS", "PQVCS_SIGNING_KEY")],
        );
        assert_eq!(out.status.code(), Some(0));
        assert!(gh.calls().is_empty());
        assert!(!gh.record().exists());
    }
}

#[test]
fn keygen_writes_a_new_private_file_and_prints_its_key_id() {
    let tool = Tool::new("keygen");
    let path = tool.dir().join("ci-key");
    let out = tool
        .command(["keygen", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.ends_with('\n'));
    let printed = stdout(&out);
    assert_eq!(created_key_id(&printed), key_id_of_text(&text));
    assert!(printed.contains("(default profile, "), "{printed}");
    assert!(!contains(&out.stdout, text.trim_end().as_bytes()));
    assert!(!contains(&out.stderr, text.trim_end().as_bytes()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // The key file signs through --key-file.
    let key = tool
        .command(["key", "--key-file"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(stdout(&key).contains(&created_key_id(&printed)));
}

#[test]
fn keygen_never_replaces_a_file() {
    let tool = Tool::new("keygen-exists");
    let path = tool.dir().join("existing");
    std::fs::write(&path, b"keep me").unwrap();
    let out = tool
        .command(["keygen", "--profile", "strict", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("already exists"), "{err}");
    assert!(err.contains(&path.display().to_string()), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
}

#[test]
fn keygen_strict_profile() {
    let tool = Tool::new("keygen-strict");
    let path = tool.dir().join("strict-key");
    let out = tool
        .command(["keygen", "--profile", "strict", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("(strict profile, ML-DSA-87)"));
}
