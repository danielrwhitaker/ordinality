"""Pre-commit hook regression tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

try:
    from scripts.automation.githooks_binary_replay_test import PreCommitBinaryReplayHooksMixin
    from scripts.automation.githooks_parallel_test import ParallelPreCommitHooksMixin
    from scripts.automation.githooks_rustfmt_test import RustfmtPreCommitHooksMixin
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        NOREPLY_EMAIL,
        PINNED_SHA,
        ROOT,
        assert_shared_deps_metadata,
        cargo_stub_script,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_binary_replay_test import PreCommitBinaryReplayHooksMixin
    from githooks_parallel_test import ParallelPreCommitHooksMixin
    from githooks_rustfmt_test import RustfmtPreCommitHooksMixin
    from githooks_test_support import (
        GitHooksTestBase,
        NOREPLY_EMAIL,
        PINNED_SHA,
        ROOT,
        assert_shared_deps_metadata,
        cargo_stub_script,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )


class PreCommitHooksTest(
    PreCommitBinaryReplayHooksMixin,
    ParallelPreCommitHooksMixin,
    RustfmtPreCommitHooksMixin,
    GitHooksTestBase,
):
    def test_pre_commit_classifies_the_source_path_of_a_staged_rename(self):
        self.init_rename_repo()
        self.copy_hook_support()
        self.assert_rename_probe("--cached")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        result = self.run_hook(".githooks/pre-commit", env)

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("skipping remaining checks", result.stdout)
        log_text = cargo_log.read_text(encoding="utf-8")
        assert_shared_deps_metadata(self, log_text, "ord-pre-commit-metadata-")
        self.assertNotIn("fmt --all -- --check", log_text)
        self.assertNotIn("clippy", log_text)

    def test_pre_commit_automation_only_passes_and_fails_without_cargo(self):
        self.init_hook_repo(cargo_env_fails=True, real_automation_runner=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Passing automation test passes and skips Cargo.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("automation unit tests", passed.stdout)
        self.assertNotIn("M8 lab unit tests", passed.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", passed.stdout)
        self.assertFalse(cargo_log.exists())

        # Failing automation test fails pre-commit and skips Cargo.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_broken_automation_case(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED [pre-commit]: automation unit tests", failed.stderr)
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_m8_lab_only_passes_and_fails_without_cargo(self):
        self.init_hook_repo(cargo_env_fails=True, real_m8_lab=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Passing m8-lab edit runs m8-lab tests and skips Cargo.
        write_text(
            self.repo / "scripts" / "m8-lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
        )
        git(self.repo, "add", "scripts/m8-lab/test_sample.py")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertNotIn("automation unit tests", passed.stdout)
        self.assertIn("M8 lab unit tests", passed.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", passed.stdout)
        self.assertFalse(cargo_log.exists())

        # Failing m8-lab test fails pre-commit and skips Cargo.
        write_text(
            self.repo / "scripts" / "m8-lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_broken_m8_lab_case(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/m8-lab/test_sample.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED [pre-commit]: M8 lab unit tests", failed.stderr)
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_ci_runner_only_runs_automation_tests_without_cargo(self):
        self.init_hook_repo(cargo_env_fails=True, real_automation_runner=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Passing ci-runner edit runs automation unit tests and skips Cargo.
        write_text(
            self.repo / "scripts" / "ci-runner" / "runner_staleness.py",
            "# runner staleness change\n",
        )
        git(self.repo, "add", "scripts/ci-runner/runner_staleness.py")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("automation unit tests", passed.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", passed.stdout)
        self.assertFalse(cargo_log.exists())

        # Failing automation test fails pre-commit on a ci-runner-only diff without invoking Cargo.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_broken_ci_runner_case(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/automation/test_sample.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED [pre-commit]: automation unit tests", failed.stderr)
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_python_fallback_and_missing_python_failure(self):
        self.init_hook_repo(cargo_env_fails=True)
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-py\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")

        # Without python3 or python on PATH, pre-commit fails with an explicit message.
        no_py_bin = self.make_minimal_path_without_python3(include_python=False)
        env_no_py = os.environ.copy()
        env_no_py["PATH"] = str(no_py_bin)
        missing = self.run_hook(".githooks/pre-commit", env_no_py)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("Python (python3 or python) is required", missing.stderr)

        # Without python3 but with python on PATH, pre-commit falls back to python and passes.
        py_bin = self.make_minimal_path_without_python3(include_python=True)
        env_py = os.environ.copy()
        env_py["PATH"] = str(py_bin)
        if os.name == "nt":
            env_py["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        fallback = self.run_hook(".githooks/pre-commit", env_py)
        self.assertEqual(fallback.returncode, 0, fallback.stdout + fallback.stderr)
        self.assertIn("GitHub Actions SHA pinning", fallback.stdout)

    def test_pre_commit_targets_owning_automation_module_and_fails_open(self):
        self.init_hook_repo(cargo_env_fails=True, real_automation_runner=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        write_text(
            self.repo / "scripts" / "automation" / "test_required_checks.py",
            "import unittest\n\n\nclass RequiredChecksStub(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_workflow_concurrency.py",
            "import unittest\n\n\nclass WorkflowConcurrencyStub(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_other.py",
            "import unittest\n\n\nclass OtherStub(unittest.TestCase):\n    def test_fails_when_run(self):\n        self.fail('should not run for privacy-guard.yml')\n",
        )
        git(
            self.repo,
            "add",
            "scripts/automation/test_required_checks.py",
            "scripts/automation/test_workflow_concurrency.py",
            "scripts/automation/test_other.py",
        )
        git(self.repo, "commit", "-m", "add targeted and failing stubs")

        # Staged workflow edit runs only owning modules (not test_other) and passes.
        write_text(
            self.repo / ".github" / "workflows" / "privacy-guard.yml",
            f"name: privacy-guard\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/privacy-guard.yml")
        targeted = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(targeted.returncode, 0, targeted.stdout + targeted.stderr)
        self.assertIn("GitHub Actions SHA pinning", targeted.stdout)
        self.assertRegex(targeted.stderr, r"Ran 2 tests in [\d.]+s \(\d+ workers?\)")
        self.assertIn("OK", targeted.stderr)
        self.assertNotIn("test_other", targeted.stderr)
        self.assertNotIn("M8 lab unit tests", targeted.stdout)
        self.assertFalse(cargo_log.exists())

        # Unmapped automation file fails open and runs all automation modules (including test_other).
        write_text(
            self.repo / "scripts" / "automation" / "unknown_helper.py",
            "VALUE = 1\n",
        )
        git(self.repo, "add", "scripts/automation/unknown_helper.py")
        fail_open = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(fail_open.returncode, 0)
        self.assertIn("FAIL: test_fails_when_run", fail_open.stderr)
        self.assertIn("FAILED [pre-commit]: automation unit tests", fail_open.stderr)

    def test_pre_commit_scopes_rustfmt_to_staged_rs_files_including_spaces(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        git(self.repo, "add", "Cargo.toml", "crates/sample/Cargo.toml")
        git(self.repo, "commit", "-m", "add workspace manifests")

        write_text(
            self.repo / "crates" / "sample" / "src" / "with space.rs",
            "mod missing_child;\npub fn ok() {}\n",
        )
        git(self.repo, "add", "crates/sample/src/with space.rs")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        rustfmt_files = self.tmp_root / "rustfmt_files.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
            HOOK_TEST_RUSTFMT_FILES_LOG=rustfmt_files,
        )
        result = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("rustfmt --check (staged .rs)", result.stdout)
        self.assertEqual(
            rustfmt_log.read_text(encoding="utf-8").splitlines(),
            ["--edition 2021 --check --config skip_children=true crates/sample/src/with space.rs"],
        )
        self.assertIn("mod missing_child;", rustfmt_files.read_text(encoding="utf-8"))
        cargo_calls = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("fmt --all -- --check", cargo_calls)
        self.assertIn("clippy --locked -p sample --lib --bins --tests --examples -- -D warnings", cargo_calls)

    def test_pre_commit_skips_formatting_when_rust_true_has_zero_staged_rs_files(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = []\n\n[workspace.package]\nedition = "2021"\n',
        )
        git(self.repo, "add", "Cargo.toml")
        git(self.repo, "commit", "-m", "add Cargo.toml")

        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nresolver = "2"\nmembers = []\n\n[workspace.package]\nedition = "2021"\n',
        )
        git(self.repo, "add", "Cargo.toml")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
        )
        result = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no staged .rs files; skipping rustfmt", result.stdout)
        self.assertFalse(rustfmt_log.exists())
        cargo_calls = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("fmt --all -- --check", cargo_calls)
        self.assertIn("clippy --locked --workspace --lib --bins --tests --examples -- -D warnings", cargo_calls)

    def test_pre_commit_excludes_deleted_rs_files_from_rustfmt(self):
        self.init_hook_repo()
        write_text(self.repo / "src" / "old.rs", "pub fn old() {}\n")
        write_text(self.repo / "src" / "keep.rs", "pub fn keep() {}\n")
        git(self.repo, "add", "src/old.rs", "src/keep.rs")
        git(self.repo, "commit", "-m", "add rust files")

        # Deleted-only .rs file skips formatting with no missing-file error.
        git(self.repo, "rm", "src/old.rs")
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        rustfmt_files = self.tmp_root / "rustfmt_files.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
            HOOK_TEST_RUSTFMT_FILES_LOG=rustfmt_files,
        )
        del_only = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(del_only.returncode, 0, del_only.stdout + del_only.stderr)
        self.assertIn("no staged .rs files; skipping rustfmt", del_only.stdout)
        self.assertFalse(rustfmt_log.exists())
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))

        # Deleted + modified .rs file formats only the modified .rs file.
        write_text(self.repo / "src" / "keep.rs", "pub fn keep_updated() {}\n")
        git(self.repo, "add", "src/keep.rs")
        mixed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(mixed.returncode, 0, mixed.stdout + mixed.stderr)
        self.assertEqual(
            rustfmt_log.read_text(encoding="utf-8").splitlines(),
            ["--edition 2021 --check --config skip_children=true src/keep.rs"],
        )
        self.assertIn("keep_updated", rustfmt_files.read_text(encoding="utf-8"))
        self.assertNotIn("pub fn old", rustfmt_files.read_text(encoding="utf-8"))

    def test_pre_commit_partial_staging_checks_index_content_not_worktree(self):
        real_rustfmt = shutil.which("rustfmt")
        self.init_hook_repo()
        write_text(self.repo / "src" / "lib.rs", "pub fn init() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "initial rust")

        bin_dir = self.make_cargo_stubs(include_rustfmt=real_rustfmt is None)
        if real_rustfmt is not None:
            write_executable(
                bin_dir / "rustfmt",
                f'#!/bin/sh\nexec "{shell_path(real_rustfmt)}" "$@"\n',
            )
        else:
            # Deterministic stub that rejects unformatted marker "  bad(" in file args.
            write_executable(
                bin_dir / "rustfmt",
                "#!/bin/sh\n"
                "rc=0\n"
                "while [ \"$#\" -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    --edition|--config|--config-path)\n"
                "      shift\n"
                "      [ \"$#\" -gt 0 ] && shift\n"
                "      ;;\n"
                "    --check|-*)\n"
                "      shift\n"
                "      ;;\n"
                "    *)\n"
                "      content=\"$(cat \"$1\")\"\n"
                "      case \"$content\" in\n"
                "        *'  bad('*)\n"
                "          printf 'Diff in %s/%s:1:\\n' \"$PWD\" \"$1\"\n"
                "          rc=1\n"
                "          ;;\n"
                "      esac\n"
                "      shift\n"
                "      ;;\n"
                "  esac\n"
                "done\n"
                "exit $rc\n",
            )

        cargo_log = self.tmp_root / "cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # Stage formatted code, then leave unformatted edits in working tree -> passes.
        write_text(self.repo / "src" / "lib.rs", "pub fn good() {}\n")
        git(self.repo, "add", "src/lib.rs")
        write_text(self.repo / "src" / "lib.rs", "pub fn   bad(  ) {}\n")
        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))

        # Stage unformatted code into an alternate GIT_INDEX_FILE while working tree is clean -> fails.
        write_text(self.repo / "src" / "lib.rs", "pub fn good() {}\n")
        git(self.repo, "add", "src/lib.rs")
        alt_index = self.tmp_root / "partial_rs.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)
        alt_env = env.copy()
        alt_env["GIT_INDEX_FILE"] = str(alt_index)
        write_text(self.repo / "src" / "lib.rs", "pub fn   bad(  ) {}\n")
        subprocess.run(
            ["git", "-C", str(self.repo), "add", "src/lib.rs"],
            check=True,
            capture_output=True,
            env=alt_env,
        )
        # Restore formatted content in working tree; GIT_INDEX_FILE still holds unformatted content.
        write_text(self.repo / "src" / "lib.rs", "pub fn good() {}\n")
        failed = self.run_hook(".githooks/pre-commit", alt_env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("src/lib.rs", (failed.stdout + failed.stderr).replace("\\", "/"))
        self.assertIn("FAILED [pre-commit]: rustfmt --check (staged .rs)", failed.stderr)

    def test_pre_commit_fails_open_to_cargo_fmt_all_on_uncertain_scope_or_config(self):
        # 1. Initial commit (no HEAD).
        git(self.repo, "init")
        git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.repo, "config", "user.name", "Hook Test")
        git(self.repo, "config", "user.email", NOREPLY_EMAIL)
        git(self.repo, "config", "commit.gpgsign", "false")
        self.copy_hook_support(real_m8_lab=True)
        write_text(self.repo / "src" / "lib.rs", "pub fn ok() {}\n")
        git(self.repo, "add", ".")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
        )
        res_initial = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_initial.returncode, 0, res_initial.stdout + res_initial.stderr)
        self.assertIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))
        self.assertFalse(rustfmt_log.exists())

        # Create initial commit so HEAD exists for subsequent fail-open checks.
        git(self.repo, "commit", "-m", "initial")

        def run_expect_fallback(case_name, custom_env=None):
            if cargo_log.exists():
                cargo_log.unlink()
            if rustfmt_log.exists():
                rustfmt_log.unlink()
            res = self.run_hook(".githooks/pre-commit", custom_env or env)
            self.assertEqual(res.returncode, 0, f"{case_name}: {res.stdout}{res.stderr}")
            self.assertIn(
                "fmt --all -- --check",
                cargo_log.read_text(encoding="utf-8"),
                f"{case_name} did not fall back to cargo fmt --all -- --check",
            )
            self.assertFalse(
                rustfmt_log.exists(),
                f"{case_name} unexpectedly invoked rustfmt stub",
            )

        # 2. Detached HEAD Rust commit uses staged rustfmt instead of falling back to cargo fmt --all.
        head_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "--detach", head_sha)
        write_text(self.repo / "src" / "lib.rs", "pub fn detached() {}\n")
        git(self.repo, "add", "src/lib.rs")
        if cargo_log.exists():
            cargo_log.unlink()
        if rustfmt_log.exists():
            rustfmt_log.unlink()
        res_detached = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_detached.returncode, 0, res_detached.stdout + res_detached.stderr)
        self.assertTrue(rustfmt_log.exists(), "detached HEAD did not use staged rustfmt")
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))
        git(self.repo, "checkout", "main")
        git(self.repo, "checkout", "--", "src/lib.rs")

        # 2b. git diff --cached failure stays fail-open instead of being treated as an empty diff.
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git)
        diff_fail_bin = self.tmp_root / "diff_fail_bin"
        diff_fail_bin.mkdir()
        write_executable(
            diff_fail_bin / "git",
            "#!/bin/sh\n"
            "if [ \"${1:-}\" = \"diff\" ] && [ \"${2:-}\" = \"--cached\" ]; then\n"
            "  exit 128\n"
            "fi\n"
            f"exec \"{shell_path(real_git)}\" \"$@\"\n",
        )
        env_diff_fail = env.copy()
        env_diff_fail["PATH"] = str(diff_fail_bin) + os.pathsep + env["PATH"]
        run_expect_fallback("git diff --cached failure", custom_env=env_diff_fail)

        # 3. scripts/ci-scope.sh classification failure.
        orig_scope = (self.repo / "scripts" / "ci-scope.sh").read_text(encoding="utf-8")
        write_executable(self.repo / "scripts" / "ci-scope.sh", "#!/usr/bin/env bash\nexit 1\n")
        write_text(self.repo / "src" / "lib.rs", "pub fn scope_fail() {}\n")
        git(self.repo, "add", "src/lib.rs")
        run_expect_fallback("ci-scope failure")
        write_executable(self.repo / "scripts" / "ci-scope.sh", orig_scope)

        # 4. Missing rustfmt on PATH.
        no_rustfmt_bin = self.tmp_root / "no_rustfmt_bin"
        no_rustfmt_bin.mkdir()
        for tool in ("git", "bash", "sh", "tr", "cat", "uname", "sort"):
            found = shutil.which(tool)
            self.assertIsNotNone(found, f"missing required tool {tool}")
            link_tool(found, no_rustfmt_bin / tool)
        write_executable(
            no_rustfmt_bin / "python3",
            f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n',
        )
        write_executable(no_rustfmt_bin / "cargo", cargo_stub_script())
        write_executable(no_rustfmt_bin / "cargo-deny", "#!/bin/sh\nexit 0\n")
        env_no_rustfmt = os.environ.copy()
        env_no_rustfmt["PATH"] = str(no_rustfmt_bin)
        if os.name == "nt":
            env_no_rustfmt["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        env_no_rustfmt["HOOK_TEST_CARGO_LOG"] = shell_path(cargo_log)
        env_no_rustfmt["HOOK_TEST_RUSTFMT_LOG"] = shell_path(rustfmt_log)
        run_expect_fallback("missing rustfmt", custom_env=env_no_rustfmt)

        # 5. Untracked root rustfmt.toml and .rustfmt.toml trigger fallback.
        for cfg_name in ("rustfmt.toml", ".rustfmt.toml"):
            cfg_path = self.repo / cfg_name
            write_text(cfg_path, "max_width = 100\n")
            run_expect_fallback(f"untracked {cfg_name}")
            cfg_path.unlink()

        # 6. Unsupported edition in root Cargo.toml triggers fallback.
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/a"]\n\n[workspace.package]\nedition = "2027"\n',
        )
        run_expect_fallback("root Cargo.toml unsupported edition 2027")

        # 7. Mixed editions across manifests trigger fallback.
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/a"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "a" / "Cargo.toml",
            '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2018"\n',
        )
        run_expect_fallback("mixed editions (2021 vs 2018)")

    def test_pre_commit_batches_multiple_staged_rs_files_and_remaps_temp_paths(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        git(self.repo, "add", "Cargo.toml", "crates/sample/Cargo.toml")
        git(self.repo, "commit", "-m", "add workspace manifests")

        staged_paths = [f"crates/sample/src/mod_{idx}.rs" for idx in range(6)]
        for idx, rel_path in enumerate(staged_paths):
            write_text(self.repo / rel_path, f"pub fn f_{idx}() -> usize {{ {idx} }}\n")
        git(self.repo, "add", *staged_paths)

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        rustfmt_files = self.tmp_root / "rustfmt_files.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
            HOOK_TEST_RUSTFMT_FILES_LOG=rustfmt_files,
        )
        env["ORD_PRE_COMMIT_RUSTFMT_WORKERS"] = "2"

        result = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invocations = rustfmt_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(invocations), 2, invocations)
        seen_files = set()
        for line in invocations:
            self.assertTrue(
                line.startswith("--edition 2021 --check --config skip_children=true "),
                line,
            )
            seen_files.update(line.split()[5:])
        self.assertEqual(seen_files, set(staged_paths))
        checked_contents = rustfmt_files.read_text(encoding="utf-8")
        for idx in range(6):
            self.assertIn(f"pub fn f_{idx}()", checked_contents)

        # Verify unformatted output remaps temp directory prefixes to relative repo paths.
        real_rustfmt = shutil.which("rustfmt")
        err_bin = self.make_cargo_stubs(include_rustfmt=False)
        if real_rustfmt is not None:
            write_executable(
                err_bin / "rustfmt",
                f'#!/bin/sh\nexec "{shell_path(real_rustfmt)}" "$@"\n',
            )
        else:
            write_executable(
                err_bin / "rustfmt",
                "#!/bin/sh\n"
                "rc=0\n"
                "while [ \"$#\" -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    --edition|--config|--config-path)\n"
                "      shift\n"
                "      [ \"$#\" -gt 0 ] && shift\n"
                "      ;;\n"
                "    --check|-*)\n"
                "      shift\n"
                "      ;;\n"
                "    *)\n"
                "      content=\"$(cat \"$1\")\"\n"
                "      case \"$content\" in\n"
                "        *'  bad('*)\n"
                "          printf 'Diff in %s/%s:1:\\n' \"$PWD\" \"$1\"\n"
                "          printf 'error in %s/%s\\n' \"$PWD\" \"$1\" >&2\n"
                "          rc=1\n"
                "          ;;\n"
                "      esac\n"
                "      shift\n"
                "      ;;\n"
                "  esac\n"
                "done\n"
                "exit $rc\n",
            )
        write_text(self.repo / "crates" / "sample" / "src" / "bad.rs", "pub fn   bad(  ) {}\n")
        git(self.repo, "add", "crates/sample/src/bad.rs")
        err_env = self.hook_env(err_bin, HOOK_TEST_CARGO_LOG=cargo_log)
        failed = self.run_hook(".githooks/pre-commit", err_env)
        self.assertNotEqual(failed.returncode, 0)
        combined = failed.stdout + failed.stderr
        self.assertIn("crates/sample/src/bad.rs", combined.replace("\\", "/"))
        self.assertNotIn("ord-pre-commit-fmt-", combined)
        self.assertNotIn(tempfile.gettempdir(), combined)

    @unittest.skipIf(
        os.name == "nt",
        "the rustfmt stub is a .cmd shim and cmd.exe caps a command line at 8191 chars, "
        "below the hook's 24000-char chunks; real rustfmt.exe allows 32767. Linux CI covers it.",
    )
    def test_pre_commit_chunks_rustfmt_command_lines_at_24000_chars(self):
        self.init_hook_repo()
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        git(self.repo, "add", "Cargo.toml", "crates/sample/Cargo.toml")
        git(self.repo, "commit", "-m", "add workspace manifests")

        long_dir = "crates/sample/src/" + "/".join(
            ["segment_padding_for_windows_cmd_limit"] * 2
        )
        staged_paths = []
        for idx in range(240):
            rel_path = f"{long_dir}/staged_module_file_{idx:03d}.rs"
            write_text(self.repo / rel_path, f"pub const N_{idx}: usize = {idx};\n")
            staged_paths.append(rel_path)
        git(self.repo, "add", *staged_paths)

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
        )
        env["ORD_PRE_COMMIT_RUSTFMT_WORKERS"] = "1"

        result = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invocations = rustfmt_log.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(invocations), 2, f"expected >=2 chunks, got {len(invocations)}")
        seen_files = []
        for line in invocations:
            tokens = line.split()
            self.assertEqual(
                tokens[:5],
                ["--edition", "2021", "--check", "--config", "skip_children=true"],
            )
            estimated_len = sum(len(tok) + 3 for tok in tokens)
            self.assertLessEqual(estimated_len, 24_000)
            seen_files.extend(tokens[5:])
        self.assertEqual(sorted(seen_files), sorted(staged_paths))
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))

    def test_pre_commit_manifest_discovery_ignores_gitignored_node_modules_and_venv(self):
        self.init_hook_repo()
        write_text(
            self.repo / ".gitignore",
            "infra/pulumi/node_modules/\n.venv/\n",
        )
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/sample"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "sample" / "Cargo.toml",
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        git(self.repo, "add", ".gitignore", "Cargo.toml", "crates/sample/Cargo.toml")
        git(self.repo, "commit", "-m", "add gitignore and workspace manifests")

        # Populate gitignored node_modules and .venv with files that would trigger fail-open if traversed.
        write_text(
            self.repo / "infra" / "pulumi" / "node_modules" / "pkg" / "rustfmt.toml",
            "max_width = 80\n",
        )
        write_text(
            self.repo / "infra" / "pulumi" / "node_modules" / "pkg" / "Cargo.toml",
            '[package]\nname = "ignored-nm"\nversion = "0.1.0"\nedition = "2024"\n',
        )
        write_text(self.repo / ".venv" / ".rustfmt.toml", "max_width = 80\n")
        write_text(
            self.repo / ".venv" / "Cargo.toml",
            '[package]\nname = "ignored-venv"\nversion = "0.1.0"\nedition = "2018"\n',
        )

        write_text(self.repo / "crates" / "sample" / "src" / "lib.rs", "pub fn ok() {}\n")
        git(self.repo, "add", "crates/sample/src/lib.rs")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        rustfmt_log = self.tmp_root / "rustfmt.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_RUSTFMT_LOG=rustfmt_log,
        )
        result = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            rustfmt_log.read_text(encoding="utf-8").splitlines(),
            ["--edition 2021 --check --config skip_children=true crates/sample/src/lib.rs"],
        )
        self.assertNotIn("fmt --all -- --check", cargo_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
