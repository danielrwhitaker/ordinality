"""Real guard integration tests for Git hooks and ci-scope.sh."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import unittest

try:
    from scripts.automation.githooks_test_support import (
        BAD_EMAIL,
        BAD_LINUX_HOME,
        GitHooksTestBase,
        LEGACY_BRAND,
        LEGACY_DOT,
        LEGACY_WORD,
        NOREPLY_EMAIL,
        PINNED_SHA,
        ROOT,
        ZERO_OID,
        assert_shared_deps_metadata,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        BAD_EMAIL,
        BAD_LINUX_HOME,
        GitHooksTestBase,
        LEGACY_BRAND,
        LEGACY_DOT,
        LEGACY_WORD,
        NOREPLY_EMAIL,
        PINNED_SHA,
        ROOT,
        ZERO_OID,
        assert_shared_deps_metadata,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )


class GitHooksGuardsTest(GitHooksTestBase):
    def test_hooks_classify_the_source_path_of_a_rust_rename(self):
        git(self.repo, "init")
        git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.repo, "config", "user.name", "Hook Test")
        git(self.repo, "config", "user.email", NOREPLY_EMAIL)
        git(self.repo, "config", "commit.gpgsign", "false")
        git(self.repo, "config", "diff.renames", "true")
        write_text(self.repo / "crates" / "pqvcs-kernel" / "src" / "lib.rs", "pub fn ok() {}\n")
        git(self.repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(self.repo, "commit", "-m", "initial rust")
        old_sha = git(self.repo, "rev-parse", "HEAD")
        (self.repo / "docs").mkdir()
        git(self.repo, "mv", "crates/pqvcs-kernel/src/lib.rs", "docs/lib.md")
        self.copy_hook_support()

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        pre_commit = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(pre_commit.returncode, 0, pre_commit.stdout + pre_commit.stderr)
        log_text = cargo_log.read_text(encoding="utf-8")
        # The renamed Rust source is staged as a deletion, so there is no
        # existing Rust file for the targeted rustfmt invocation.
        self.assertIn("no staged .rs files; skipping rustfmt", pre_commit.stdout)
        self.assertNotIn("fmt --all -- --check", log_text)
        self.assertIn("clippy --locked --workspace --all-targets -- -D warnings", log_text)

        git(self.repo, "commit", "-m", "move rust into docs")
        new_sha = git(self.repo, "rev-parse", "HEAD")
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        push_env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )
        pre_push = self.run_hook(
            ".githooks/pre-push",
            push_env,
            f"refs/heads/main {new_sha} refs/heads/main {old_sha}\n",
            "origin",
        )
        self.assertEqual(pre_push.returncode, 0, pre_push.stdout + pre_push.stderr)
        self.assertNotIn("skipping full check suite", pre_push.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

    def test_ci_scope_emits_action_pins_and_automation_flags(self):
        flag_keys = (
            "rust", "linux_rust", "windows_rust", "deps", "actions",
            "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action",
        )

        def flags(*true_keys):
            return {key: ("true" if key in true_keys else "false") for key in flag_keys}

        def classify(text):
            res = subprocess.run(
                [shutil.which("bash"), (ROOT / "scripts" / "ci-scope.sh").as_posix(), "--classify-stdin"],
                input=text,
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = dict(line.split("=", 1) for line in res.stdout.splitlines() if "=" in line)
            return {key: value for key, value in parsed.items() if key in flag_keys}

        self.assertEqual(
            classify(".github/workflows/privacy-guard.yml\n"),
            flags("actions", "action_pins", "automation"),
        )
        demo_action = classify(".github/actions/demo/action.yml\n")
        self.assertEqual(demo_action["action_pins"], "true")
        self.assertEqual(demo_action["actions"], "true")
        for action_pin_path in ("actions/sign/action.yaml", "scripts/check-action-pins.py"):
            self.assertEqual(classify(f"{action_pin_path}\n")["action_pins"], "true")
        self.assertEqual(classify("scripts/automation/test_githooks.py\n"), flags("automation"))
        for m8_lab_path in ("scripts/m8-lab/m8_lab.py", "scripts/m8-lab/test_m8_lab.py"):
            self.assertEqual(classify(f"{m8_lab_path}\n"), flags("m8_lab"))
        for ci_runner_path in (
            "scripts/ci-runner/Containerfile",
            "scripts/ci-runner/entrypoint.sh",
            "scripts/ci-runner/run.sh",
            "scripts/ci-runner/runner_staleness.py",
            "scripts/ci-runner/warm-cache.sh",
        ):
            self.assertEqual(classify(f"{ci_runner_path}\n"), flags("automation"))
        for auto_path in (
            ".githooks/pre-commit",
            "scripts/ci-scope.sh",
            "scripts/guard_git.py",
            "scripts/privacy-guard.py",
            "scripts/naming-guard.py",
            "scripts/naming-guard-baseline.json",
        ):
            self.assertEqual(classify(f"{auto_path}\n")["automation"], "true")
        self.assertEqual(classify(""), flags(*flag_keys))

    def test_pre_commit_workflow_only_passes_pinned_and_fails_unpinned_without_cargo(self):
        self.init_hook_repo(cargo_env_fails=True, real_action_pins=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Pinned workflow edit passes and skips cargo-env.sh and Cargo.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-updated\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("GitHub Actions SHA pinning", passed.stdout)
        self.assertNotIn("automation unit tests", passed.stdout)
        self.assertFalse(cargo_log.exists())

        # Unpinned workflow edit fails pre-commit before Cargo.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            "name: sample-unpinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("unpinned external action", failed.stderr)
        self.assertFalse(cargo_log.exists())

    def test_python_checks_are_isolated_from_hook_git_environment(self):
        self.init_hook_repo(real_automation_runner=True, real_m8_lab=True)
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import subprocess\nimport tempfile\nimport unittest\nfrom pathlib import Path\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        with tempfile.TemporaryDirectory() as temp:\n            subprocess.run([\"git\", \"-C\", temp, \"init\"], check=True, capture_output=True)\n            subprocess.run([\"git\", \"-C\", temp, \"config\", \"user.name\", \"Sample\"], check=True, capture_output=True)\n            subprocess.run([\"git\", \"-C\", temp, \"config\", \"user.email\", \"sample@example.invalid\"], check=True, capture_output=True)\n            Path(temp, \"ok.txt\").write_text(\"ok\\n\")\n            subprocess.run([\"git\", \"-C\", temp, \"add\", \"ok.txt\"], check=True, capture_output=True)\n            subprocess.run([\"git\", \"-C\", temp, \"commit\", \"-m\", \"sample\"], check=True, capture_output=True)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        bin_dir = self.make_cargo_stubs()
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=self.tmp_root / "cargo.log")
        env["GIT_DIR"] = str(self.repo / ".git")
        env["GIT_WORK_TREE"] = str(self.repo)
        env["GIT_INDEX_FILE"] = str(self.repo / ".git" / "index")

        pre_commit = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(pre_commit.returncode, 0, pre_commit.stdout + pre_commit.stderr)
        self.assertIn("automation unit tests", pre_commit.stdout)

        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        env["HOOK_TEST_CHECK_LOG"] = str(self.tmp_root / "check.log")
        pre_push = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(pre_push.returncode, 0, pre_push.stdout + pre_push.stderr)
        self.assertIn("automation unit tests", pre_push.stdout)

    def test_pre_commit_blocks_privacy_and_author_email_violations_on_docs_only_changes(self):
        self.init_hook_repo(cargo_env_fails=True, real_privacy_guard=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Clean docs-only edit runs privacy guard and skips remaining checks.
        write_text(self.repo / "docs" / "guide.md", "clean documentation\n")
        git(self.repo, "add", "docs/guide.md")
        clean = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        self.assertIn("privacy and hygiene guard", clean.stdout)
        self.assertFalse(cargo_log.exists())

        # Local home path in docs-only edit fails pre-commit before early exit.
        write_text(self.repo / "docs" / "guide.md", f"leaked path: {BAD_LINUX_HOME}\n")
        git(self.repo, "add", "docs/guide.md")
        bad_home = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(bad_home.returncode, 0)
        self.assertIn("local home path in docs/guide.md:", bad_home.stderr)
        self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", bad_home.stderr)
        self.assertFalse(cargo_log.exists())

        # Partial commit index via GIT_INDEX_FILE is honored by pre-commit.
        write_text(self.repo / "docs" / "guide.md", "clean documentation\n")
        git(self.repo, "add", "docs/guide.md")
        alt_index = self.tmp_root / "partial.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)
        write_text(self.repo / "docs" / "guide.md", f"partial leak: {BAD_LINUX_HOME}\n")
        alt_env = env.copy()
        alt_env["GIT_INDEX_FILE"] = str(alt_index)
        subprocess.run(
            ["git", "-C", str(self.repo), "add", "docs/guide.md"],
            check=True,
            capture_output=True,
            env=alt_env,
        )
        partial_fail = self.run_hook(".githooks/pre-commit", alt_env)
        self.assertNotEqual(partial_fail.returncode, 0)
        self.assertIn("local home path in docs/guide.md:", partial_fail.stderr)

        # Non-noreply user.email fails pre-commit on a clean docs-only edit.
        write_text(self.repo / "docs" / "guide.md", "clean documentation\n")
        git(self.repo, "add", "docs/guide.md")
        git(self.repo, "config", "user.email", BAD_EMAIL)
        bad_email = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(bad_email.returncode, 0)
        self.assertIn(f"non-noreply git author email: {BAD_EMAIL}", bad_email.stderr)
        self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", bad_email.stderr)
        self.assertFalse(cargo_log.exists())

    def test_pre_push_blocks_docs_only_privacy_and_multi_commit_author_violations(self):
        base_sha = self.init_hook_repo(real_privacy_guard=True)
        bin_dir = self.tmp_root / "docs_push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Pure ref deletion skips privacy guard and exits 0.
        delete_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"(delete) {ZERO_OID} refs/heads/old-branch {base_sha}\n",
            "origin",
        )
        self.assertEqual(delete_res.returncode, 0, delete_res.stdout + delete_res.stderr)
        self.assertNotIn("privacy and hygiene guard", delete_res.stdout)
        self.assertFalse(check_log.exists())

        # Docs-only branch with a local home path fails pre-push before early exit.
        git(self.repo, "checkout", "-b", "docs-leak", base_sha)
        write_text(self.repo / "docs" / "leak.md", f"leaked: {BAD_LINUX_HOME}\n")
        git(self.repo, "add", "docs/leak.md")
        git(self.repo, "commit", "-m", "docs leak")
        leak_sha = git(self.repo, "rev-parse", "HEAD")

        leak_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-leak {leak_sha} refs/heads/docs-leak {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(leak_res.returncode, 0)
        self.assertIn("local home path in docs/leak.md:", leak_res.stderr)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", leak_res.stderr)
        self.assertFalse(check_log.exists())

        # Multi-commit docs-only push where an earlier commit has a non-noreply email
        # and HEAD has a valid noreply email must fail pre-push.
        git(self.repo, "checkout", "-b", "docs-multi", base_sha)
        write_text(self.repo / "docs" / "one.md", "first doc\n")
        git(self.repo, "add", "docs/one.md")
        bad_author_env = env.copy()
        bad_author_env["GIT_AUTHOR_EMAIL"] = BAD_EMAIL
        bad_author_env["GIT_COMMITTER_EMAIL"] = BAD_EMAIL
        subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "earlier bad email"],
            check=True,
            capture_output=True,
            env=bad_author_env,
        )
        bad_commit_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "docs" / "two.md", "second doc\n")
        git(self.repo, "add", "docs/two.md")
        git(self.repo, "commit", "-m", "clean tip commit")
        tip_sha = git(self.repo, "rev-parse", "HEAD")

        multi_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-multi {tip_sha} refs/heads/docs-multi {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(multi_res.returncode, 0)
        self.assertIn(
            f"non-noreply commit author on {bad_commit_sha[:7]}: {BAD_EMAIL}",
            multi_res.stderr,
        )
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", multi_res.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_commit_and_pre_push_block_legacy_naming_tokens(self):
        base_sha = self.init_hook_repo(cargo_env_fails=True, real_naming_guard=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Staged legacy naming token in docs-only edit fails pre-commit before early exit.
        write_text(self.repo / "docs" / "naming.md", f"legacy dir: {LEGACY_DOT}\n")
        git(self.repo, "add", "docs/naming.md")
        bad_stage = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(bad_stage.returncode, 0)
        self.assertIn("FAILED [pre-commit]: naming hygiene guard", bad_stage.stderr)
        self.assertIn("use '.ord' instead", bad_stage.stderr)
        self.assertFalse(cargo_log.exists())

        # Partial commit index via GIT_INDEX_FILE is honored by pre-commit naming guard.
        write_text(self.repo / "docs" / "naming.md", "clean pqvcs-kernel and .ord docs\n")
        git(self.repo, "add", "docs/naming.md")
        alt_index = self.tmp_root / "naming-partial.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)
        write_text(self.repo / "docs" / "naming.md", f"legacy brand: {LEGACY_BRAND}\n")
        alt_env = env.copy()
        alt_env["GIT_INDEX_FILE"] = str(alt_index)
        subprocess.run(
            ["git", "-C", str(self.repo), "add", "docs/naming.md"],
            check=True,
            capture_output=True,
            env=alt_env,
        )
        partial_fail = self.run_hook(".githooks/pre-commit", alt_env)
        self.assertNotEqual(partial_fail.returncode, 0)
        self.assertIn("FAILED [pre-commit]: naming hygiene guard", partial_fail.stderr)
        self.assertIn("forbidden legacy brand token", partial_fail.stderr)

        # Clean docs-only commit passes pre-commit.
        write_text(self.repo / "docs" / "naming.md", "clean pqvcs-kernel and .ord docs\n")
        git(self.repo, "add", "docs/naming.md")
        clean_stage = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(clean_stage.returncode, 0, clean_stage.stdout + clean_stage.stderr)
        self.assertIn("naming hygiene guard", clean_stage.stdout)

        # Committed legacy naming token fails pre-push on a docs-only branch.
        git(self.repo, "checkout", "-b", "docs-naming-fail", base_sha)
        write_text(self.repo / "docs" / "legacy-push.md", f"legacy token: {LEGACY_WORD}\n")
        git(self.repo, "add", "docs/legacy-push.md")
        git(self.repo, "commit", "-m", "legacy naming token")
        bad_sha = git(self.repo, "rev-parse", "HEAD")

        check_log = self.tmp_root / "naming-check.log"
        push_env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        push_res = self.run_hook(
            ".githooks/pre-push",
            push_env,
            f"refs/heads/docs-naming-fail {bad_sha} refs/heads/docs-naming-fail {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(push_res.returncode, 0)
        self.assertIn("FAILED [pre-push]: naming hygiene guard", push_res.stderr)
        self.assertIn("use 'ord' instead", push_res.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_commit_scopes_empty_diffs_and_detached_head_docs(self):
        self.init_hook_repo(cargo_env_fails=True, real_privacy_guard=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        write_text(self.repo / "docs" / "guide.md", "initial documentation\n")
        git(self.repo, "add", "docs/guide.md")
        git(self.repo, "commit", "-m", "add guide")

        def assert_scoped_commit(*commit_args):
            res = subprocess.run(
                ["git", "-C", str(self.repo), "-c", "core.hooksPath=.githooks", "commit", *commit_args],
                text=True,
                capture_output=True,
                env=env,
            )
            out = res.stdout + res.stderr
            self.assertEqual(res.returncode, 0, out)
            self.assertIn("privacy and hygiene guard", out)
            self.assertIn("naming hygiene guard", out)
            self.assertIn("skipping remaining checks", out)
            self.assertNotIn("GitHub Actions SHA pinning", out)
            self.assertNotIn("automation unit tests", out)
            self.assertNotIn("M8 lab unit tests", out)
            self.assertFalse(cargo_log.exists())

        # Message-only --amend, --allow-empty, and detached HEAD docs commits all skip remaining checks.
        assert_scoped_commit("--amend", "-m", "reworded guide")
        assert_scoped_commit("--allow-empty", "-m", "empty commit")

        git(self.repo, "checkout", "--detach", git(self.repo, "rev-parse", "HEAD"))
        write_text(self.repo / "docs" / "guide.md", "detached documentation update\n")
        git(self.repo, "add", "docs/guide.md")
        assert_scoped_commit("-m", "detached docs update")

        # Privacy violations in detached HEAD docs edits are still blocked before early exit.
        write_text(self.repo / "docs" / "guide.md", f"detached leak: {BAD_LINUX_HOME}\n")
        git(self.repo, "add", "docs/guide.md")
        detached_bad = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(detached_bad.returncode, 0)
        self.assertIn("local home path in docs/guide.md:", detached_bad.stderr)
        self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", detached_bad.stderr)
        self.assertFalse(cargo_log.exists())

    def test_policy_only_edits_run_firewall_and_deny_without_fmt_clippy_or_check_sh(self):
        base_sha = self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\n"
            "if [ -n \"${GIT_DIR:-}\" ] || [ -n \"${GIT_WORK_TREE:-}\" ] || [ -n \"${GIT_INDEX_FILE:-}\" ]; then\n"
            "  printf 'git environment leaked into cargo\\n' >&2\n"
            "  exit 98\n"
            "fi\n"
            "printf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "exit 0\n",
        )
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        prev_sha = base_sha
        for idx, (rel_path, content) in enumerate(
            (
                ("deny.toml", "[graph]\nall-features = true\n"),
                ("supply-chain/approved-graph.toml", "version = 1\n"),
            )
        ):
            with self.subTest(policy_path=rel_path):
                cargo_log = self.tmp_root / f"policy_cargo_{idx}.log"
                check_log = self.tmp_root / f"policy_check_{idx}.log"
                write_text(self.repo / rel_path, content)
                git(self.repo, "add", rel_path)

                pre_commit_env = self.hook_env(
                    bin_dir,
                    HOOK_TEST_CARGO_LOG=cargo_log,
                    HOOK_TEST_CHECK_LOG=check_log,
                )
                pc_res = self.run_hook(".githooks/pre-commit", pre_commit_env)
                self.assertEqual(pc_res.returncode, 0, pc_res.stdout + pc_res.stderr)
                pc_log = cargo_log.read_text(encoding="utf-8")
                assert_shared_deps_metadata(self, pc_log, "ord-pre-commit-metadata-")
                self.assertNotIn("fmt --all -- --check", pc_log)
                self.assertNotIn("clippy", pc_log)

                git(self.repo, "commit", "-m", f"update {rel_path}")
                new_sha = git(self.repo, "rev-parse", "HEAD")
                cargo_log.unlink()

                pre_push_env = self.hook_env(
                    bin_dir,
                    HOOK_TEST_CARGO_LOG=cargo_log,
                    HOOK_TEST_CHECK_LOG=check_log,
                )
                pre_push_env["GIT_DIR"] = str(self.repo / ".git")
                pre_push_env["GIT_WORK_TREE"] = str(self.repo)
                pre_push_env["GIT_INDEX_FILE"] = str(self.repo / ".git" / "index")
                pp_res = self.run_hook(
                    ".githooks/pre-push",
                    pre_push_env,
                    f"refs/heads/main {new_sha} refs/heads/main {prev_sha}\n",
                    "origin",
                )
                self.assertEqual(pp_res.returncode, 0, pp_res.stdout + pp_res.stderr)
                self.assertIn("skipping full check suite", pp_res.stdout)
                self.assertFalse(check_log.exists())
                pp_log = cargo_log.read_text(encoding="utf-8")
                assert_shared_deps_metadata(self, pp_log, "ord-pre-push-metadata-")
                prev_sha = new_sha

        # Missing cargo-deny on PATH fails pre-push cleanly on policy-only pushes.
        no_deny_bin = self.tmp_root / "no_deny_bin"
        no_deny_bin.mkdir()
        for tool in ("git", "bash", "sh", "tr", "cat", "uname"):
            found = shutil.which(tool)
            self.assertIsNotNone(found)
            link_tool(found, no_deny_bin / tool)
        write_executable(
            no_deny_bin / "python3",
            f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n',
        )
        write_executable(no_deny_bin / "cargo", "#!/bin/sh\nexit 0\n")
        missing_env = os.environ.copy()
        missing_env["PATH"] = str(no_deny_bin)
        if os.name == "nt":
            missing_env["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        missing_res = self.run_hook(
            ".githooks/pre-push",
            missing_env,
            f"refs/heads/main {prev_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(missing_res.returncode, 0)
        self.assertIn("cargo-deny is required for dependency policy checks", missing_res.stderr)

    def test_excluded_non_rust_paths_skip_cargo_and_check_sh_in_hooks(self):
        base_sha = self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "excluded_cargo.log"
        check_log = self.tmp_root / "excluded_check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )

        prev_sha = base_sha
        for rel_path, content, expects_automation in (
            ("scripts/m8_matrix.py", "# m8 matrix update\n", False),
            (".gitleaks.toml", "# gitleaks config\n", False),
            (".githooks/pre-commit", (ROOT / ".githooks" / "pre-commit").read_text(encoding="utf-8") + "# note\n", True),
        ):
            with self.subTest(path=rel_path):
                write_text(self.repo / rel_path, content)
                git(self.repo, "add", rel_path)
                pc_res = self.run_hook(".githooks/pre-commit", env)
                self.assertEqual(pc_res.returncode, 0, pc_res.stdout + pc_res.stderr)
                self.assertFalse(cargo_log.exists())
                if expects_automation:
                    self.assertIn("automation unit tests", pc_res.stdout)
                else:
                    self.assertIn("skipping remaining checks", pc_res.stdout)

                git(self.repo, "commit", "-m", f"update {rel_path}")
                new_sha = git(self.repo, "rev-parse", "HEAD")
                pp_res = self.run_hook(
                    ".githooks/pre-push",
                    env,
                    f"refs/heads/main {new_sha} refs/heads/main {prev_sha}\n",
                    "origin",
                )
                self.assertEqual(pp_res.returncode, 0, pp_res.stdout + pp_res.stderr)
                self.assertFalse(cargo_log.exists())
                self.assertFalse(check_log.exists())
                if expects_automation:
                    self.assertIn("automation unit tests", pp_res.stdout)
                    self.assertIn("skipping full check suite", pp_res.stdout)
                else:
                    self.assertIn("skipping remaining checks", pp_res.stdout)
                prev_sha = new_sha

    def test_hooks_use_parallel_runner_when_present(self):
        base_sha = self.init_hook_repo(cargo_env_fails=True, real_automation_runner=True)
        runner_path = self.repo / "scripts" / "automation" / "run_tests.py"
        with open(runner_path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write("\n# touch for hook push diff\n")
        git(self.repo, "add", "scripts/automation/run_tests.py")
        git(self.repo, "commit", "-m", "add parallel runner")
        pass_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=self.tmp_root / "cargo.log",
            HOOK_TEST_CHECK_LOG=check_log,
        )

        passed_push = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {pass_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(passed_push.returncode, 0, passed_push.stdout + passed_push.stderr)
        self.assertIn("automation unit tests", passed_push.stdout)
        self.assertRegex(passed_push.stderr, r"Ran \d+ tests? in [\d.]+s \(\d+ workers?\)")
        self.assertFalse(check_log.exists())

        # Failing test under run_tests.py must exit non-zero and print FAIL details.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_broken(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        git(self.repo, "commit", "-m", "break automation test")
        fail_sha = git(self.repo, "rev-parse", "HEAD")

        failed_push = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {fail_sha} refs/heads/main {pass_sha}\n",
            "origin",
        )
        self.assertNotEqual(failed_push.returncode, 0)
        self.assertIn("FAIL: test_broken", failed_push.stderr)
        self.assertIn("FAILED (failures=1)", failed_push.stderr)
        self.assertIn("FAILED [pre-push]: automation unit tests", failed_push.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_commit_selects_host_platform_rust_flag_and_fails_open_when_omitted(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()

        def write_uname(value):
            write_executable(bin_dir / "uname", f"#!/bin/sh\nprintf '{value}\\n'\n")
            write_text(self.tmp_root / "uname_value", f"{value}\n")

        # Linux host: editing scripts/check.ps1 skips Cargo; editing scripts/check.sh runs Cargo.
        write_uname("Linux")
        cargo_log = self.tmp_root / "cargo_linux_ps1.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        write_text(self.repo / "scripts" / "check.ps1", "# windows check edit\n")
        git(self.repo, "add", "scripts/check.ps1")
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("automation unit tests", res.stdout)
        self.assertFalse(cargo_log.exists(), "pre-commit should skip Cargo on Linux for scripts/check.ps1")

        git(self.repo, "reset", "HEAD", "scripts/check.ps1")
        cargo_log = self.tmp_root / "cargo_linux_sh.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        write_text(self.repo / "scripts" / "check.sh", "#!/usr/bin/env bash\n# linux check edit\n")
        git(self.repo, "add", "scripts/check.sh")
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(cargo_log.exists(), "pre-commit should run Cargo on Linux for scripts/check.sh")
        self.assertIn("clippy", cargo_log.read_text(encoding="utf-8"))

        # Windows host: editing scripts/check.sh skips Cargo; editing scripts/check.ps1 runs Cargo.
        write_uname("MINGW64_NT-10.0")
        cargo_log = self.tmp_root / "cargo_win_sh.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(cargo_log.exists(), "pre-commit should skip Cargo on Windows for scripts/check.sh")

        git(self.repo, "reset", "HEAD", "scripts/check.sh")
        git(self.repo, "add", "scripts/check.ps1")
        cargo_log = self.tmp_root / "cargo_win_ps1.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(cargo_log.exists(), "pre-commit should run Cargo on Windows for scripts/check.ps1")
        self.assertIn("clippy", cargo_log.read_text(encoding="utf-8"))

        # Omitted platform flags fail open to rust=true.
        write_uname("Linux")
        write_executable(
            self.repo / "scripts" / "ci-scope.sh",
            "#!/usr/bin/env bash\n"
            "printf 'rust=true\\ndeps=false\\naction_pins=false\\nautomation=false\\nm8_lab=false\\nbinary_replay=false\\n'\n",
        )
        cargo_log = self.tmp_root / "cargo_fail_open.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(cargo_log.exists(), "pre-commit should fail open to rust=true when platform flags are omitted")
        self.assertIn("clippy", cargo_log.read_text(encoding="utf-8"))

    def test_pre_push_selects_host_platform_rust_flag_and_fails_open_when_omitted(self):
        base_sha = self.init_hook_repo()
        bin_dir = self.tmp_root / "host_push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'pwsh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )

        def write_uname(value):
            write_executable(bin_dir / "uname", f"#!/bin/sh\nprintf '{value}\\n'\n")
            write_text(self.tmp_root / "uname_value", f"{value}\n")

        # Commit editing only scripts/check.ps1
        write_text(self.repo / "scripts" / "check.ps1", "# windows check edit\n")
        git(self.repo, "add", "scripts/check.ps1")
        git(self.repo, "commit", "-m", "edit check.ps1")
        ps1_sha = git(self.repo, "rev-parse", "HEAD")

        # Commit editing only scripts/check.sh
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'sh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        git(self.repo, "add", "scripts/check.sh")
        git(self.repo, "commit", "-m", "edit check.sh")
        sh_sha = git(self.repo, "rev-parse", "HEAD")

        # Linux host: check.ps1-only push skips check.sh; check.sh-only push runs check.sh.
        write_uname("Linux")
        check_log = self.tmp_root / "push_linux_ps1.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {ps1_sha} refs/heads/main {base_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("automation unit tests", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        check_log = self.tmp_root / "push_linux_sh.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {sh_sha} refs/heads/main {ps1_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(check_log.exists())
        self.assertIn("sh:--worker --workspace", check_log.read_text(encoding="utf-8"))

        # Windows host: check.sh-only push skips check.ps1; check.ps1-only push runs pwsh check.ps1.
        write_uname("MINGW64_NT-10.0")
        check_log = self.tmp_root / "push_win_sh.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {sh_sha} refs/heads/main {ps1_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("automation unit tests", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        check_log = self.tmp_root / "push_win_ps1.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {ps1_sha} refs/heads/main {base_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(check_log.exists())
        self.assertIn("pwsh:scripts/check.ps1 -Worker --workspace", check_log.read_text(encoding="utf-8"))

        # Omitted platform flags fail open to rust=true.
        write_uname("Linux")
        write_executable(
            self.repo / "scripts" / "ci-scope.sh",
            "#!/usr/bin/env bash\n"
            "printf 'rust=true\\ndeps=false\\naction_pins=false\\nautomation=false\\nm8_lab=false\\ndocs_static=false\\nbinary_replay=false\\n'\n",
        )
        check_log = self.tmp_root / "push_fail_open.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {ps1_sha} refs/heads/main {base_sha}\n",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(check_log.exists())
        self.assertIn("sh:--worker --workspace", check_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
