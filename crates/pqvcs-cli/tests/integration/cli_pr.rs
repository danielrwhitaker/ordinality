//! End-to-end integration tests for `ord pr` across GitHub (`ORD_GH`) and
//! GitLab (`ORD_GLAB`) stub adapters.

#[cfg(unix)]
mod unix_pr_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{git_ok, ord_command};
    use pqvcs_cli_test_support::git::{git_text, init_git, ok_ord_in_process};
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
    }

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        ord_command(ord, args).output().unwrap()
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn read_log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn cli_pr_list_and_view_auto_detect_github_remote() {
        let ord = make_colocated_with_remote("pr-gh-list-view", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-gh-list-view-tools");
        let log_file = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
if [ "${{GH_PROMPT_DISABLED:-}}" != "1" ]; then
  echo "GH_PROMPT_DISABLED not set" >&2
  exit 2
fi
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  printf '42\tAdd multi-forge\tOPEN\talice\tmain\tfeat/forge\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '42\tAdd multi-forge\tOPEN\talice\tmain\tfeat/forge\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\tLine 1\\nLine 2\tfalse\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-hello\n+world\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display()
            ),
        );

        // `ord pr list` auto-detects github.com:acme/widgets with no --repo/--forge flags.
        let list_human = ord_command(&ord, &["pr", "list"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(list_human.status.success(), "{list_human:?}");
        let text = stdout(&list_human);
        assert!(text.contains("#42"), "{text}");
        assert!(text.contains("Add multi-forge"), "{text}");
        assert!(text.contains("main <- feat/forge"), "{text}");

        let list_json = ord_command(&ord, &["pr", "list", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(list_json.status.success(), "{list_json:?}");
        let json_text = stdout(&list_json);
        assert!(
            json_text.contains("\"schema\":\"ordinality.cli.v1\""),
            "{json_text}"
        );
        assert!(json_text.contains("\"command\":\"pr list\""), "{json_text}");
        assert!(json_text.contains("\"forge\":\"github\""), "{json_text}");
        assert!(
            json_text.contains("\"repo\":\"acme/widgets\""),
            "{json_text}"
        );
        assert!(json_text.contains("\"number\":42"), "{json_text}");

        // `ord pr view 42` auto-detects repo and includes diff unless `--no-diff`.
        let view_human = ord_command(&ord, &["pr", "view", "42"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(view_human.status.success(), "{view_human:?}");
        let view_text = stdout(&view_human);
        assert!(view_text.contains("PR #42: Add multi-forge"), "{view_text}");
        assert!(view_text.contains("Line 1\nLine 2"), "{view_text}");
        assert!(view_text.contains("diff --git a/README.md"), "{view_text}");

        let view_json = ord_command(&ord, &["pr", "view", "42", "--no-diff", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(view_json.status.success(), "{view_json:?}");
        let view_json_text = stdout(&view_json);
        assert!(
            view_json_text.contains("\"command\":\"pr view\""),
            "{view_json_text}"
        );
        assert!(view_json_text.contains("\"diff\":null"), "{view_json_text}");

        let log = read_log(&log_file);
        assert!(log.contains("--repo acme/widgets"), "{log}");
    }

    #[test]
    fn cli_pr_list_and_view_auto_detect_gitlab_nested_group_remote() {
        let ord = make_colocated_with_remote(
            "pr-gl-list-view",
            "https://gitlab.com/org/platform/widgets.git",
        );
        let tools = TestDir::new_executable("pr-gl-list-view-tools");
        let log_file = tools.path().join("glab.log");
        let glab = write_executable(
            &tools,
            "fake-glab.sh",
            &format!(
                r#"#!/bin/sh
set -eu
if [ "${{GLAB_NO_PROMPT:-}}" != "1" ] || [ "${{NO_PROMPT:-}}" != "1" ]; then
  echo "GLAB_NO_PROMPT/NO_PROMPT not set" >&2
  exit 2
fi
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "mr" ] && [ "$2" = "list" ]; then
  printf '[{{"iid":7,"title":"GitLab stack support","state":"opened","author":{{"username":"bob"}},"target_branch":"main","source_branch":"feat/gl","sha":"11223344","web_url":"https://gitlab.com/org/platform/widgets/-/merge_requests/7"}}]\n'
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "view" ]; then
  printf '{{"iid":7,"title":"GitLab stack support","state":"opened","author":{{"username":"bob"}},"target_branch":"main","source_branch":"feat/gl","sha":"11223344","web_url":"https://gitlab.com/org/platform/widgets/-/merge_requests/7","description":"MR body line","draft":true}}\n'
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/README.md b/README.md\n+gitlab\n'
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
                log = log_file.display()
            ),
        );

        let list_json = ord_command(&ord, &["pr", "list", "--json"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
        assert!(list_json.status.success(), "{list_json:?}");
        let text = stdout(&list_json);
        assert!(text.contains("\"forge\":\"gitlab\""), "{text}");
        assert!(text.contains("\"repo\":\"org/platform/widgets\""), "{text}");
        assert!(text.contains("\"number\":7"), "{text}");
        assert!(text.contains("\"state\":\"OPEN\""), "{text}");

        let view_human = ord_command(&ord, &["pr", "view", "7"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
        assert!(view_human.status.success(), "{view_human:?}");
        let view_text = stdout(&view_human);
        assert!(
            view_text.contains("MR #7: GitLab stack support"),
            "{view_text}"
        );
        assert!(view_text.contains("MR body line"), "{view_text}");
        assert!(view_text.contains("+gitlab"), "{view_text}");

        let log = read_log(&log_file);
        assert!(log.contains("--repo org/platform/widgets"), "{log}");
    }

    #[test]
    fn cli_pr_create_stack_orders_bottom_to_top_and_respects_dry_run() {
        let ord = make_colocated_with_remote("pr-stack-gh", "git@github.com:acme/widgets.git");

        // Build a two-branch stack: main -> feat/base -> feat/top.
        assert!(run_ord(&ord, &["switch", "-c", "feat/base"])
            .status
            .success());
        fs::write(ord.work().join("base.txt"), "layer 1\n").unwrap();
        assert!(
            run_ord(&ord, &["save", "-m", "Add base layer\n\nBase body"])
                .status
                .success()
        );

        assert!(run_ord(&ord, &["switch", "-c", "feat/top"])
            .status
            .success());
        fs::write(ord.work().join("top.txt"), "layer 2\n").unwrap();
        assert!(run_ord(&ord, &["save", "-m", "Add top layer\n\nTop body"])
            .status
            .success());

        let tools = TestDir::new_executable("pr-stack-gh-tools");
        let log_file = tools.path().join("gh.log");
        let counter_file = tools.path().join("counter.txt");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  # Return no open PRs on first call, or an open PR with wrong base if EXISTING_DRIFT=1.
  if [ "${{EXISTING_DRIFT:-0}}" = "1" ]; then
    printf '10\tAdd base layer\tOPEN\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\n'
    printf '11\tAdd top layer\tOPEN\talice\tmain\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  n=$(cat "{counter}" 2>/dev/null || echo 10)
  next=$((n + 1))
  echo "$next" > "{counter}"
  printf 'https://github.com/acme/widgets/pull/%s\n' "$n"
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display(),
                counter = counter_file.display()
            ),
        );

        // 1. `--stack --dry-run` must NOT invoke the stub at all.
        let dry = ord_command(&ord, &["pr", "create", "--stack", "--dry-run", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(dry.status.success(), "{dry:?}");
        assert!(
            !log_file.exists(),
            "dry-run must not invoke gh, log={}",
            read_log(&log_file)
        );
        let dry_json = stdout(&dry);
        let base_pos = dry_json.find("\"head_ref\":\"feat/base\"").unwrap();
        let top_pos = dry_json.find("\"head_ref\":\"feat/top\"").unwrap();
        assert!(
            base_pos < top_pos,
            "expected bottom-to-top order: {dry_json}"
        );
        assert!(dry_json.contains("\"base_ref\":\"main\""), "{dry_json}");
        assert!(
            dry_json.contains("\"base_ref\":\"feat/base\""),
            "{dry_json}"
        );
        assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");

        // 2. Live `--stack` creates bottom PR first (against main), then top PR (against feat/base).
        let live = ord_command(&ord, &["pr", "create", "--stack", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(live.status.success(), "{live:?}");
        let live_json = stdout(&live);
        assert!(live_json.contains("\"action\":\"created\""), "{live_json}");
        let log = read_log(&log_file);
        let lines: Vec<&str> = log.lines().filter(|l| l.starts_with("pr create")).collect();
        assert_eq!(lines.len(), 2, "log={log}");
        assert!(
            lines[0].contains("--head feat/base") && lines[0].contains("--base main"),
            "first create: {}",
            lines[0]
        );
        assert!(
            lines[1].contains("--head feat/top") && lines[1].contains("--base feat/base"),
            "second create: {}",
            lines[1]
        );

        // 3. Re-running `--stack` when PRs already exist retargets drifted base via `gh pr edit`.
        fs::remove_file(&log_file).unwrap();
        let retarget = ord_command(&ord, &["pr", "create", "--stack", "--json"])
            .env("ORD_GH", &gh)
            .env("EXISTING_DRIFT", "1")
            .output()
            .unwrap();
        assert!(retarget.status.success(), "{retarget:?}");
        let retarget_json = stdout(&retarget);
        assert!(
            retarget_json.contains("\"action\":\"unchanged\""),
            "{retarget_json}"
        );
        assert!(
            retarget_json.contains("\"action\":\"updated\""),
            "{retarget_json}"
        );
        let retarget_log = read_log(&log_file);
        assert!(
            retarget_log.contains("pr edit 11 --repo acme/widgets --base feat/base"),
            "{retarget_log}"
        );
    }

    #[test]
    fn cli_pr_create_attach_proof_verifies_and_embeds_ocp_digest() {
        let ord = make_colocated_with_remote("pr-proof-gh", "https://github.com/acme/widgets.git");

        assert!(run_ord(&ord, &["switch", "-c", "feat/proved"])
            .status
            .success());
        fs::write(ord.work().join("feature.txt"), "verified change\n").unwrap();

        // Create a real `.ocp` offline proof bundle via `ord proof create` (snapshots working copy).
        let proof_out = run_ord(&ord, &["proof", "create"]);
        assert!(proof_out.status.success(), "{proof_out:?}");
        // Save the feature commit on the branch if working copy still has uncommitted changes.
        let _ = run_ord(&ord, &["save", "-m", "Add proved feature"]);

        let tools = TestDir::new_executable("pr-proof-gh-tools");
        let captured_body = tools.path().join("body.txt");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--body" ]; then
      printf '%s' "$2" > "{body}"
      shift 2
      continue
    fi
    shift
  done
  printf 'https://github.com/acme/widgets/pull/99\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                body = captured_body.display()
            ),
        );

        let create_out = ord_command(&ord, &["pr", "create", "--attach-proof", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(create_out.status.success(), "{create_out:?}");
        let json_text = stdout(&create_out);
        assert!(
            json_text.contains("\"proof_digest\":\""),
            "expected proof_digest in JSON: {json_text}"
        );

        let body = fs::read_to_string(&captured_body).unwrap();
        assert!(
            body.contains("Ordinality Proof Receipt (.ocp)"),
            "body={body}"
        );
        assert!(body.contains("Status: verified offline"), "body={body}");
        assert!(body.contains("Proof Digest: sha384:"), "body={body}");

        // A tampered `.ocp` file passed via `--proof` must be rejected before invoking `gh`.
        let tampered = tools.path().join("tampered.ocp");
        fs::write(&tampered, b"not a valid ocp bundle").unwrap();
        fs::remove_file(&captured_body).unwrap();
        let bad = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--proof",
                tampered.to_str().unwrap(),
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(!bad.status.success(), "{bad:?}");
        assert!(!captured_body.exists(), "tampered proof must not call gh");
        let bad_json = String::from_utf8_lossy(&bad.stderr);
        assert!(bad_json.contains("\"kind\":\"forge_error\""), "{bad_json}");
    }

    #[test]
    fn cli_pr_review_and_merge_github_and_gitlab_including_dry_run() {
        let gh_ord = make_colocated_with_remote("pr-rm-gh", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-rm-tools");
        let gh_log = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
exit 0
"#,
                log = gh_log.display()
            ),
        );

        // Dry-run review & merge do not invoke `gh`.
        let rev_dry = ord_command(
            &gh_ord,
            &[
                "pr",
                "review",
                "42",
                "--approve",
                "--body",
                "LGTM",
                "--dry-run",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(rev_dry.status.success(), "{rev_dry:?}");
        assert!(!gh_log.exists());
        assert!(stdout(&rev_dry).contains("\"dry_run\":true"));

        let merge_dry = ord_command(
            &gh_ord,
            &[
                "pr",
                "merge",
                "42",
                "--squash",
                "--delete-branch",
                "--auto",
                "--dry-run",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(merge_dry.status.success(), "{merge_dry:?}");
        assert!(!gh_log.exists());
        assert!(stdout(&merge_dry).contains("\"method\":\"squash\""));

        // Live review & merge on GitHub.
        let rev_live = ord_command(
            &gh_ord,
            &["pr", "review", "42", "--approve", "--body", "Ship it"],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(rev_live.status.success(), "{rev_live:?}");

        let merge_live = ord_command(
            &gh_ord,
            &["pr", "merge", "42", "--squash", "--delete-branch", "--auto"],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(merge_live.status.success(), "{merge_live:?}");

        let log = read_log(&gh_log);
        assert!(
            log.contains("pr review 42 --repo acme/widgets --approve --body Ship it"),
            "{log}"
        );
        assert!(
            log.contains("pr merge 42 --repo acme/widgets --squash --delete-branch --auto"),
            "{log}"
        );

        // Live review & merge on GitLab using explicit self-hosted enterprise override.
        let gl_ord =
            make_colocated_with_remote("pr-rm-gl", "git@git.corp.example:team/sub/service.git");
        let glab_log = tools.path().join("glab.log");
        let glab = write_executable(
            &tools,
            "fake-glab.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
exit 0
"#,
                log = glab_log.display()
            ),
        );

        // Self-hosted host requires explicit `--forge gitlab` (cannot be guessed from domain).
        let unguessed = ord_command(&gl_ord, &["pr", "review", "9", "--approve"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
        assert!(!unguessed.status.success());

        let gl_rev = ord_command(
            &gl_ord,
            &[
                "pr",
                "review",
                "9",
                "--approve",
                "--forge",
                "gitlab",
                "--remote",
                "origin",
            ],
        )
        .env("ORD_GLAB", &glab)
        .output()
        .unwrap();
        assert!(gl_rev.status.success(), "{gl_rev:?}");

        let gl_merge = ord_command(
            &gl_ord,
            &[
                "pr",
                "merge",
                "9",
                "--rebase",
                "--delete-branch",
                "--forge",
                "gitlab",
                "--repo",
                "team/sub/service",
            ],
        )
        .env("ORD_GLAB", &glab)
        .output()
        .unwrap();
        assert!(gl_merge.status.success(), "{gl_merge:?}");

        let glog = read_log(&glab_log);
        assert!(
            glog.contains("mr approve 9 --repo git.corp.example/team/sub/service"),
            "{glog}"
        );
        assert!(
            glog.contains(
                "mr merge 9 --repo team/sub/service --yes --rebase --remove-source-branch"
            ),
            "{glog}"
        );
    }

    #[test]
    fn cli_pr_rejects_flag_injection_and_invalid_inputs() {
        let ord = make_colocated_with_remote("pr-validate", "git@github.com:acme/widgets.git");

        let bad_repo = ord_command(
            &ord,
            &["pr", "list", "--forge", "github", "--repo=--evil", "--json"],
        )
        .output()
        .unwrap();
        assert!(!bad_repo.status.success());
        let bad_repo_err = String::from_utf8_lossy(&bad_repo.stderr);
        assert!(
            bad_repo_err.contains("\"kind\":\"forge_error\""),
            "stderr={bad_repo_err}"
        );

        let bad_num = ord_command(&ord, &["pr", "view", "0", "--json"])
            .output()
            .unwrap();
        assert!(!bad_num.status.success());
        let bad_num_err = String::from_utf8_lossy(&bad_num.stderr);
        assert!(
            bad_num_err.contains("\"kind\":\"forge_error\""),
            "stderr={bad_num_err}"
        );

        let bad_head = ord_command(&ord, &["pr", "create", "--head=--evil", "--json"])
            .output()
            .unwrap();
        assert!(!bad_head.status.success());
        let bad_head_err = String::from_utf8_lossy(&bad_head.stderr);
        assert!(
            bad_head_err.contains("\"kind\":\"forge_error\""),
            "stderr={bad_head_err}"
        );

        // Ensure `git` is still clean and untouched.
        let status = git_text(&ord, &["status", "--porcelain"]);
        assert!(status.trim().is_empty(), "{status}");
    }
}
