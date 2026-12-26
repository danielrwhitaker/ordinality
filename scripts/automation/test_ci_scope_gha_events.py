import json
import os
import unittest

from ci_scope_test_support import (
    CiScopeTestBase,
    ZERO_OID,
    expected_check_outputs,
    git,
    write_executable,
)


class CiScopeGhaEventsTest(CiScopeTestBase):
    def test_schedule_and_workflow_dispatch_fail_open(self) -> None:
        repo, head = self.init_repo()
        for mode in ("check", "codeql"):
            for event in ("schedule", "workflow_dispatch"):
                with self.subTest(mode=mode, event=event):
                    out = self.run_gha_mode(
                        repo,
                        {
                            "EVENT_NAME": event,
                            "BASE_SHA": head,
                            "HEAD_SHA": head,
                        },
                        mode=mode,
                    )
                    expected = (
                        expected_check_outputs(True, True, cache_pruning=True)
                        if mode == "check"
                        else {
                            "rust": "true",
                            "linux_rust": "true",
                            "windows_rust": "true",
                            "actions": "true",
                            "cache_pruning": "true",
                            "sign_action": "true",
                        }
                    )
                    self.assertEqual(out, expected)

    def test_push_zero_before_sha_and_force_push_fail_open(self) -> None:
        repo, base = self.init_repo()
        (repo / "README.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head = git(repo, "rev-parse", "HEAD")

        # Normal docs push skips both rust and actions.
        normal = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            normal,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )

        # All-zero before SHA fails open.
        zero_before = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": ZERO_OID,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            zero_before,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "true",
            },
        )

        # Force push fails open even when diff looks docs-only.
        forced = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "true",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            forced,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "true",
            },
        )

        # Empty diff (base == head) fails open.
        empty = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": head,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            empty,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "true",
            },
        )

    def test_push_workflow_edit_runs_actions_only(self) -> None:
        repo, base = self.init_repo()
        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit check workflow")
        head = git(repo, "rev-parse", "HEAD")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            out,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

    def test_gh_api_fallback_and_300_file_ceiling(self) -> None:
        repo, head = self.init_repo()
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        stub_output = self.tmp_root / "gh_stub.txt"
        write_executable(
            bin_dir / "gh",
            "#!/bin/sh\ncat \"$GH_STUB_OUTPUT\"\n",
        )
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "EVENT_NAME": "push",
            "EVENT_FORCED": "false",
            "BASE_SHA": "a" * 40,
            "HEAD_SHA": head,
            "GH_REPO": "danielrwhitaker/ordinality",
            "GH_STUB_OUTPUT": str(stub_output),
        }

        # Under 300 files: classifies API response.
        stub_output.write_text(".github/workflows/check.yml\t\n", encoding="utf-8")
        under = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            under,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

        # Rename from Rust file to docs via previous_filename still triggers rust=true.
        stub_output.write_text("docs/moved.md\tcrates/pqvcs-kernel/src/lib.rs\n", encoding="utf-8")
        renamed = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            renamed,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )

        # Exactly 300 files hits compare ceiling and fails open.
        stub_output.write_text(
            "".join(f"docs/file-{i}.md\t\n" for i in range(300)),
            encoding="utf-8",
        )
        ceiling = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            ceiling,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "true",
            },
        )

    def test_check_mode_push_docs_only_and_fail_open(self) -> None:
        repo, base = self.init_repo()
        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "guide.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/guide.md")
        git(repo, "commit", "-m", "docs")
        head = git(repo, "rev-parse", "HEAD")

        # Docs-only push skips Rust checks in check mode.
        docs_only = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(docs_only, expected_check_outputs(False, False))

        # Force push fails open in check mode even for docs-only diffs.
        forced = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "true",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(forced, expected_check_outputs(True, True, cache_pruning=True))

        # All-zero BASE_SHA fails open in check mode.
        zero_base = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": ZERO_OID,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(zero_base, expected_check_outputs(True, True, cache_pruning=True))

    def test_check_mode_push_rust_and_check_workflow_edits(self) -> None:
        repo, base = self.init_repo()
        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_head = git(repo, "rev-parse", "HEAD")

        rust_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": rust_head,
            },
            mode="check",
        )
        self.assertEqual(rust_out, expected_check_outputs(True, False))

        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit check workflow")
        wf_head = git(repo, "rev-parse", "HEAD")

        wf_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": rust_head,
                "HEAD_SHA": wf_head,
            },
            mode="check",
        )
        self.assertEqual(wf_out, expected_check_outputs(True, True, cache_pruning=True, sign_action=False))

    def test_check_mode_gha_os_scoped_and_excluded_paths(self) -> None:
        repo, base = self.init_repo()

        # Excluded non-Rust file skips both OS Rust matrices.
        (repo / ".gitleaks.toml").write_text("title = 'test'\n", encoding="utf-8")
        git(repo, "add", ".gitleaks.toml")
        git(repo, "commit", "-m", "edit gitleaks config")
        non_rust_head = git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": base,
                    "HEAD_SHA": non_rust_head,
                },
                mode="check",
            ),
            expected_check_outputs(False, False),
        )

        # Windows-only script triggers only windows_rust.
        scripts_dir = repo / "scripts"
        scripts_dir.mkdir(parents=True)
        (scripts_dir / "check.ps1").write_text("Write-Host ok\n", encoding="utf-8")
        git(repo, "add", "scripts/check.ps1")
        git(repo, "commit", "-m", "edit windows check script")
        win_head = git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": non_rust_head,
                    "HEAD_SHA": win_head,
                },
                mode="check",
            ),
            expected_check_outputs(
                True, False, linux_rust=False, windows_rust=True, cache_pruning=True
            ),
        )

        # Linux-only script triggers only linux_rust.
        (scripts_dir / "check.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        git(repo, "add", "scripts/check.sh")
        git(repo, "commit", "-m", "edit linux check script")
        linux_head = git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": win_head,
                    "HEAD_SHA": linux_head,
                },
                mode="check",
            ),
            expected_check_outputs(
                True, False, linux_rust=True, windows_rust=False, cache_pruning=True
            ),
        )

        # Cumulative diff across both scripts sets both OS flags.
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": non_rust_head,
                    "HEAD_SHA": linux_head,
                },
                mode="check",
            ),
            expected_check_outputs(
                True, False, linux_rust=True, windows_rust=True, cache_pruning=True
            ),
        )

    def test_check_mode_gha_policy_only_changes_trigger_rust_for_linux_static(self) -> None:
        repo, base = self.init_repo()
        (repo / "deny.toml").write_text("[graph]\nall-features = true\n", encoding="utf-8")
        git(repo, "add", "deny.toml")
        git(repo, "commit", "-m", "update deny policy")
        deny_head = git(repo, "rev-parse", "HEAD")

        sc_dir = repo / "supply-chain"
        sc_dir.mkdir(parents=True)
        (sc_dir / "approved-graph.toml").write_text("version = 1\n", encoding="utf-8")
        git(repo, "add", "supply-chain/approved-graph.toml")
        git(repo, "commit", "-m", "update approved graph")
        graph_head = git(repo, "rev-parse", "HEAD")

        for event in ("pull_request", "push"):
            for label, old_sha, new_sha in (
                ("deny.toml", base, deny_head),
                ("supply-chain/approved-graph.toml", deny_head, graph_head),
            ):
                with self.subTest(event=event, path=label):
                    out = self.run_gha_mode(
                        repo,
                        {
                            "EVENT_NAME": event,
                            "EVENT_FORCED": "false",
                            "BASE_SHA": old_sha,
                            "HEAD_SHA": new_sha,
                        },
                        mode="check",
                    )
                    self.assertEqual(out, expected_check_outputs(True, False))

    def test_main_push_cumulative_diff_after_cancelled_rust_run(self) -> None:
        repo, green_sha = self.init_repo()

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn v1() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_sha = git(repo, "rev-parse", "HEAD")

        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "guide.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/guide.md")
        git(repo, "commit", "-m", "docs change")
        docs_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        runs_payload = {
            "workflow_runs": [
                # Current run ID must be excluded even if marked success.
                {
                    "id": 200,
                    "event": "push",
                    "conclusion": "success",
                    "head_sha": docs_sha,
                },
                # Cancelled in-progress run for rust_sha must be skipped.
                {
                    "id": 199,
                    "event": "push",
                    "conclusion": "cancelled",
                    "head_sha": rust_sha,
                },
                # pull_request run must be excluded.
                {
                    "id": 198,
                    "event": "pull_request",
                    "conclusion": "success",
                    "head_sha": rust_sha,
                },
                # Last verified green main run.
                {
                    "id": 197,
                    "event": "push",
                    "conclusion": "success",
                    "head_sha": green_sha,
                },
            ]
        }

        for mode, workflow_file in (("check", "check.yml"), ("codeql", "codeql.yml")):
            with self.subTest(mode=mode):
                log_path.write_text("", encoding="utf-8")
                config_path.write_text(
                    json.dumps(
                        {
                            f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs": {
                                "json": runs_payload
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                out = self.run_gha_mode(
                    repo,
                    {
                        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                        "GH_API_CONFIG": str(config_path),
                        "GH_API_LOG": str(log_path),
                        "EVENT_NAME": "push",
                        "EVENT_FORCED": "false",
                        "BASE_SHA": rust_sha,
                        "HEAD_SHA": docs_sha,
                        "GH_REPO": "danielrwhitaker/ordinality",
                        "WORKFLOW_FILE": workflow_file,
                        "REF_NAME": "main",
                        "CURRENT_RUN_ID": "200",
                    },
                    mode=mode,
                )
                expected = (
                    expected_check_outputs(True, False)
                    if mode == "check"
                    else {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "actions": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    }
                )
                self.assertEqual(out, expected)
                logged = log_path.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(logged), 1)
                self.assertIn(
                    f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs?",
                    logged[0],
                )
                self.assertIn("branch=main", logged[0])
                self.assertIn("status=completed", logged[0])

    def test_main_push_cumulative_diff_rust_after_cancelled_workflow_edit_in_codeql(
        self,
    ) -> None:
        repo, green_sha = self.init_repo()

        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit workflow")
        wf_sha = git(repo, "rev-parse", "HEAD")

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn v1() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/codeql.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 301,
                                    "event": "push",
                                    "conclusion": "cancelled",
                                    "head_sha": wf_sha,
                                },
                                {
                                    "id": 300,
                                    "event": "schedule",
                                    "conclusion": "success",
                                    "head_sha": green_sha,
                                },
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": wf_sha,
                "HEAD_SHA": rust_sha,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "codeql.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "302",
            },
            mode="codeql",
        )
        self.assertEqual(
            out,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

    def test_main_push_cumulative_diff_skips_failed_run_and_allows_clean_docs_skip(
        self,
    ) -> None:
        repo, green_sha = self.init_repo()

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn v1() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_sha = git(repo, "rev-parse", "HEAD")

        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "notes.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/notes.md")
        git(repo, "commit", "-m", "docs change")
        docs_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()

        # Failed run on rust_sha is skipped; falls back to green_sha and runs Rust.
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 401,
                                    "event": "push",
                                    "conclusion": "failure",
                                    "head_sha": rust_sha,
                                },
                                {
                                    "id": 400,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": green_sha,
                                },
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        after_failure = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": rust_sha,
                "HEAD_SHA": docs_sha,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "402",
            },
            mode="check",
        )
        self.assertEqual(after_failure, expected_check_outputs(True, False))

        # Successful run on rust_sha allows docs-only push to skip heavy jobs.
        for mode, workflow_file in (("check", "check.yml"), ("codeql", "codeql.yml")):
            with self.subTest(clean_skip_mode=mode):
                config_path.write_text(
                    json.dumps(
                        {
                            f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs": {
                                "json": {
                                    "workflow_runs": [
                                        {
                                            "id": 410,
                                            "event": "push",
                                            "conclusion": "success",
                                            "head_sha": rust_sha,
                                        }
                                    ]
                                }
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                clean_docs = self.run_gha_mode(
                    repo,
                    {
                        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                        "GH_API_CONFIG": str(config_path),
                        "EVENT_NAME": "push",
                        "EVENT_FORCED": "false",
                        "BASE_SHA": rust_sha,
                        "HEAD_SHA": docs_sha,
                        "GH_REPO": "danielrwhitaker/ordinality",
                        "WORKFLOW_FILE": workflow_file,
                        "REF_NAME": "main",
                        "CURRENT_RUN_ID": "411",
                    },
                    mode=mode,
                )
                expected_clean = (
                    expected_check_outputs(False, False)
                    if mode == "check"
                    else {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "actions": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    }
                )
                self.assertEqual(clean_docs, expected_clean)

    def test_main_push_cumulative_diff_fail_open_conditions(self) -> None:
        repo, base_sha = self.init_repo()

        # Create a side branch commit that is NOT an ancestor of main's HEAD.
        git(repo, "checkout", "-b", "unrelated")
        (repo / "README.md").write_text("unrelated\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "unrelated")
        non_ancestor_sha = git(repo, "rev-parse", "HEAD")

        git(repo, "checkout", "main")
        (repo / "README.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_API_CONFIG": str(config_path),
            "EVENT_NAME": "push",
            "EVENT_FORCED": "false",
            "BASE_SHA": base_sha,
            "HEAD_SHA": head_sha,
            "GH_REPO": "danielrwhitaker/ordinality",
            "WORKFLOW_FILE": "check.yml",
            "REF_NAME": "main",
            "CURRENT_RUN_ID": "500",
        }
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        remote_sha = "b" * 40

        cases = [
            ("api_failure", {runs_key: {"exit_code": 1}}),
            ("no_successful_run", {runs_key: {"json": {"workflow_runs": [
                {"id": 499, "event": "push", "conclusion": "failure", "head_sha": base_sha},
                {"id": 498, "event": "push", "conclusion": "cancelled", "head_sha": base_sha},
            ]}}}),
            ("empty_runs", {runs_key: {"json": {"workflow_runs": []}}}),
            ("zero_sha", {runs_key: {"json": {"workflow_runs": [
                {"id": 497, "event": "push", "conclusion": "success", "head_sha": ZERO_OID},
            ]}}}),
            ("local_non_ancestor", {runs_key: {"json": {"workflow_runs": [
                {"id": 496, "event": "push", "conclusion": "success", "head_sha": non_ancestor_sha},
            ]}}}),
            ("api_diverged_non_ancestor", {
                runs_key: {"json": {"workflow_runs": [
                    {"id": 495, "event": "push", "conclusion": "success", "head_sha": remote_sha},
                ]}},
                f"repos/danielrwhitaker/ordinality/compare/{remote_sha}...{head_sha}": {
                    "json": {
                        "status": "diverged",
                        "files": [{"filename": "README.md"}],
                    }
                },
            }),
            ("api_300_file_ceiling", {
                runs_key: {"json": {"workflow_runs": [
                    {"id": 494, "event": "push", "conclusion": "success", "head_sha": remote_sha},
                ]}},
                f"repos/danielrwhitaker/ordinality/compare/{remote_sha}...{head_sha}": {
                    "json": {
                        "status": "ahead",
                        "files": [{"filename": f"docs/f-{i}.md"} for i in range(300)],
                    }
                },
            }),
        ]

        for label, cfg in cases:
            with self.subTest(case=label):
                config_path.write_text(json.dumps(cfg), encoding="utf-8")
                out = self.run_gha_mode(repo, base_env, mode="check")
                self.assertEqual(out, expected_check_outputs(True, True, cache_pruning=True))

        # Shallow checkout where compare API reports status == "ahead" with docs-only files skips.
        config_path.write_text(
            json.dumps(
                {
                    runs_key: {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 493,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": remote_sha,
                                }
                            ]
                        }
                    },
                    f"repos/danielrwhitaker/ordinality/compare/{remote_sha}...{head_sha}": {
                        "json": {
                            "status": "ahead",
                            "files": [{"filename": "docs/guide.md"}],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        ahead_docs = self.run_gha_mode(repo, base_env, mode="check")
        self.assertEqual(ahead_docs, expected_check_outputs(False, False))

    def test_pull_request_event_ignores_workflow_runs_api(self) -> None:
        repo, base_sha = self.init_repo()
        (repo / "README.md").write_text("pr docs\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "pr docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        config_path.write_text(json.dumps({}), encoding="utf-8")
        log_path.write_text("", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "GH_API_LOG": str(log_path),
                "EVENT_NAME": "pull_request",
                "EVENT_FORCED": "false",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "600",
            },
            mode="check",
        )
        self.assertEqual(out, expected_check_outputs(False, False))
        self.assertEqual(log_path.read_text(encoding="utf-8").strip(), "")

    def _main_push_env(self, bin_dir: os.PathLike[str], config_path: os.PathLike[str], base_sha: str, head_sha: str, run_id: str, log_path: os.PathLike[str] | None = None) -> dict[str, str]:
        env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_API_CONFIG": str(config_path), "EVENT_NAME": "push", "EVENT_FORCED": "false",
            "BASE_SHA": base_sha, "HEAD_SHA": head_sha, "GH_REPO": "danielrwhitaker/ordinality",
            "WORKFLOW_FILE": "check.yml", "REF_NAME": "main", "CURRENT_RUN_ID": run_id,
        }
        if log_path is not None:
            env["GH_API_LOG"] = str(log_path)
        return env

    def test_main_push_local_diff_over_300_files_skips_rust_without_compare_api(self) -> None:
        repo, green_sha = self.init_repo()
        docs_dir = repo / "docs" / "bulk"
        docs_dir.mkdir(parents=True)
        for idx in range(350):
            (docs_dir / f"doc-{idx:03d}.md").write_text(f"doc {idx}\n", encoding="utf-8")
        git(repo, "add", "docs/bulk")
        git(repo, "commit", "-m", "add 350 docs files")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        config_path.write_text(json.dumps({runs_key: {"json": {"workflow_runs": [
            {"id": 700, "event": "push", "conclusion": "success", "head_sha": green_sha},
        ]}}}), encoding="utf-8")
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(
            repo, self._main_push_env(bin_dir, config_path, green_sha, head_sha, "701", log_path),
            mode="check", include_metadata=True,
        )
        self.assertEqual(out["docs_static"], "true")
        for skipped in ("rust", "linux_rust", "windows_rust", "macos_rust", "pulumi", "prototype_browser", "sentry_sidecar", "sign_action", "verify_proof_action"):
            self.assertEqual(out[skipped], "false", skipped)
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(logged), 1)
        self.assertNotIn("/compare/", logged[0])

    def test_main_push_job_level_fallback_scopes_only_failed_lane_and_new_diff(self) -> None:
        repo, green_sha = self.init_workspace_repo()
        (repo / "infra" / "pulumi").mkdir(parents=True)
        (repo / "infra" / "pulumi" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
        git(repo, "add", "infra/pulumi/index.ts")
        git(repo, "commit", "-m", "prior pulumi change")
        before_sha = git(repo, "rev-parse", "HEAD")

        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "note.md").write_text("narrow docs push\n", encoding="utf-8")
        git(repo, "add", "docs/note.md")
        git(repo, "commit", "-m", "docs push")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/801/jobs"
        base_env = self._main_push_env(bin_dir, config_path, before_sha, head_sha, "802")
        runs_json = {"workflow_runs": [
            {"id": 801, "event": "push", "conclusion": "failure", "head_sha": before_sha},
            {"id": 800, "event": "push", "conclusion": "success", "head_sha": green_sha},
        ]}

        # Only linux_static (and aggregator check (linux)) failed: skips windows, macos, pulumi, etc.
        config_path.write_text(json.dumps({
            runs_key: {"json": runs_json},
            jobs_key: {"json": {"total_count": 4, "jobs": [
                {"name": "check (scope)", "status": "completed", "conclusion": "success"},
                {"name": "check (linux static)", "status": "completed", "conclusion": "failure"},
                {"name": "check (linux)", "status": "completed", "conclusion": "failure"},
                {"name": "check (linux pulumi)", "status": "completed", "conclusion": "success"},
            ]}},
        }), encoding="utf-8")
        linux_static_out = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        for enabled in ("rust", "linux_rust", "static_scripts", "doctest", "docs_static"):
            self.assertEqual(linux_static_out[enabled], "true", enabled)
        for skipped in ("windows_rust", "macos_rust", "pulumi", "prototype_browser", "sentry_sidecar", "sign_action", "verify_proof_action", "fault", "no_default", "e5"):
            self.assertEqual(linux_static_out[skipped], "false", skipped)

        # Only macos failed: enables only macos_rust + rust + docs_static from new push.
        config_path.write_text(json.dumps({
            runs_key: {"json": runs_json},
            jobs_key: {"json": {"total_count": 2, "jobs": [
                {"name": "check (scope)", "status": "completed", "conclusion": "success"},
                {"name": "check (macos apple silicon)", "status": "completed", "conclusion": "failure"},
            ]}},
        }), encoding="utf-8")
        macos_out = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        for enabled in ("rust", "macos_rust", "docs_static"):
            self.assertEqual(macos_out[enabled], "true", enabled)
        for skipped in ("linux_rust", "windows_rust", "pulumi", "prototype_browser", "sentry_sidecar", "sign_action", "verify_proof_action"):
            self.assertEqual(macos_out[skipped], "false", skipped)

    def test_main_push_job_level_fallback_fail_open_cases(self) -> None:
        repo, green_sha = self.init_repo()
        (repo / "README.md").write_text("v1\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "v1")
        before_sha = git(repo, "rev-parse", "HEAD")
        (repo / "README.md").write_text("v2\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "v2")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/901/jobs"
        base_env = self._main_push_env(bin_dir, config_path, before_sha, head_sha, "902")
        runs_with_green = {"workflow_runs": [
            {"id": 901, "event": "push", "conclusion": "failure", "head_sha": before_sha},
            {"id": 900, "event": "push", "conclusion": "success", "head_sha": green_sha},
        ]}
        fail_cases = (
            ("unmapped_job", {runs_key: {"json": runs_with_green}, jobs_key: {"json": {"total_count": 1, "jobs": [{"name": "unknown-lane", "status": "completed", "conclusion": "failure"}]}}}),
            ("unexplained_gate", {runs_key: {"json": runs_with_green}, jobs_key: {"json": {"total_count": 2, "jobs": [{"name": "check (linux static)", "status": "completed", "conclusion": "success"}, {"name": "check (linux)", "status": "completed", "conclusion": "failure"}]}}}),
            ("truncated_jobs", {runs_key: {"json": runs_with_green}, jobs_key: {"json": {"total_count": 105, "jobs": [{"name": "check (linux static)", "status": "completed", "conclusion": "failure"}]}}}),
            ("jobs_api_error_no_green", {runs_key: {"json": {"workflow_runs": [{"id": 901, "event": "push", "conclusion": "failure", "head_sha": before_sha}]}}, jobs_key: {"exit_code": 1}}),
        )
        for label, cfg in fail_cases:
            with self.subTest(case=label):
                config_path.write_text(json.dumps(cfg), encoding="utf-8")
                self.assertEqual(self.run_gha_mode(repo, base_env, mode="check"), expected_check_outputs(True, True, cache_pruning=True))


if __name__ == "__main__":
    unittest.main()
