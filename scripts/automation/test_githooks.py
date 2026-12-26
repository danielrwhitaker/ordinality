import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_binary_replay_test import BinaryReplayHooksMixin
    from scripts.automation.githooks_parallel_test import ParallelPreCommitHooksMixin
    from scripts.automation.githooks_test_support import (
        assert_shared_deps_metadata,
        cleanup_template_cache as _cleanup_template_cache,
        copy_hook_support_into,
        get_template_fixture,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_binary_replay_test import BinaryReplayHooksMixin
    from githooks_parallel_test import ParallelPreCommitHooksMixin
    from githooks_test_support import (
        assert_shared_deps_metadata,
        cleanup_template_cache as _cleanup_template_cache,
        copy_hook_support_into,
        get_template_fixture,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )

ROOT = Path(__file__).resolve().parents[2]
ZERO_OID = "0" * 40
PINNED_SHA = "a" * 40
NOREPLY_EMAIL = "12345+hook-test@users.noreply.github.com"
BAD_EMAIL = "hook-test@example.invalid"
BAD_LINUX_HOME = "/" + "home" + "/" + "jdoe/work"
LEGACY_WORD = "s" + "or"
LEGACY_DOT = "." + LEGACY_WORD
LEGACY_BRAND = "successor-" + "ordinal"


def _get_template_fixture():
    return get_template_fixture(NOREPLY_EMAIL, PINNED_SHA)


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook regression tests need git, sh, and bash",
)
class GitHooksTest(BinaryReplayHooksMixin, ParallelPreCommitHooksMixin, unittest.TestCase):
    _copy_hook_support_into = staticmethod(copy_hook_support_into)

    @classmethod
    def setUpClass(cls):
        (
            cls._template_tmp,
            cls._template_rename_repo,
            cls._template_rename_old_sha,
            cls._template_hook_repo,
            cls._template_hook_head_sha,
        ) = _get_template_fixture()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.repo = self.tmp_root / "repo"
        self.repo.mkdir()
        self.sh = shutil.which("sh")

    def init_rename_repo(self):
        shutil.copytree(self._template_rename_repo, self.repo, dirs_exist_ok=True)
        return self._template_rename_old_sha

    def copy_hook_support(
        self,
        *,
        real_privacy_guard=False,
        real_naming_guard=False,
        real_action_pins=False,
        real_automation_runner=False,
        real_m8_lab=False,
    ):
        self._copy_hook_support_into(
            self.repo,
            real_privacy_guard=real_privacy_guard,
            real_naming_guard=real_naming_guard,
            real_action_pins=real_action_pins,
            real_automation_runner=real_automation_runner,
            real_m8_lab=real_m8_lab,
        )

    def make_cargo_stubs(self, include_rustfmt=True):
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\nexit 0\n",
        )
        write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
        if include_rustfmt:
            write_executable(
                bin_dir / "rustfmt",
                "#!/bin/sh\n"
                "if [ -n \"${HOOK_TEST_RUSTFMT_LOG:-}\" ]; then\n"
                "  printf '%s\\n' \"$*\" >> \"$HOOK_TEST_RUSTFMT_LOG\"\n"
                "fi\n"
                "if [ -n \"${HOOK_TEST_RUSTFMT_FILES_LOG:-}\" ]; then\n"
                "  while [ \"$#\" -gt 0 ]; do\n"
                "    case \"$1\" in\n"
                "      --edition|--config)\n"
                "        shift\n"
                "        [ \"$#\" -gt 0 ] && shift\n"
                "        ;;\n"
                "      --check)\n"
                "        shift\n"
                "        ;;\n"
                "      -*)\n"
                "        shift\n"
                "        ;;\n"
                "      *)\n"
                "        cat \"$1\" >> \"$HOOK_TEST_RUSTFMT_FILES_LOG\"\n"
                "        printf '\\n---END---\\n' >> \"$HOOK_TEST_RUSTFMT_FILES_LOG\"\n"
                "        shift\n"
                "        ;;\n"
                "    esac\n"
                "  done\n"
                "fi\n"
                "exit 0\n",
            )
        return bin_dir

    def hook_env(self, bin_dir, **values):
        env = os.environ.copy()
        # The hooks treat OS=Windows_NT as a Windows host before they look at uname,
        # which would defeat the tests' stubbed uname on a Windows runner.
        env.pop("OS", None)
        uname_value = self.tmp_root / "uname_value"
        if os.name == "nt" and uname_value.exists():
            # Git sh puts /usr/bin ahead of PATH, so a stub uname is never found there;
            # an exported shell function takes priority over any executable.
            env["BASH_FUNC_uname%%"] = f'() {{ cat "{shell_path(uname_value)}"; }}'
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        for key, value in values.items():
            env[key] = shell_path(value)
        return env

    def run_hook(self, hook, env, input_text="", *hook_args):
        return subprocess.run(
            [self.sh, hook, *hook_args],
            cwd=self.repo,
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
        )

    def assert_rename_probe(self, *args):
        renamed = git(self.repo, "diff", *args, "--name-only")
        self.assertEqual(renamed, "docs/deny.md")
        expanded = git(self.repo, "diff", *args, "--name-only", "--no-renames")
        self.assertEqual(set(expanded.splitlines()), {"deny.toml", "docs/deny.md"})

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

    def commit_staged_rename(self):
        old_sha = self.init_rename_repo()
        git(self.repo, "commit", "-m", "move policy into docs")
        new_sha = git(self.repo, "rev-parse", "HEAD")
        self.copy_hook_support()
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\n"
            "if [ -n \"${GIT_DIR:-}\" ] || [ -n \"${GIT_WORK_TREE:-}\" ] || [ -n \"${GIT_INDEX_FILE:-}\" ]; then\n"
            "  printf 'git environment leaked\\n' >&2\n"
            "  exit 99\n"
            "fi\n"
            "printf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        return old_sha, new_sha

    def run_pre_push_policy_only(self, input_line):
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )
        result = self.run_hook(".githooks/pre-push", env, input_line, "origin")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("skipping full check suite", result.stdout)
        self.assertFalse(check_log.exists())
        log_text = cargo_log.read_text(encoding="utf-8")
        assert_shared_deps_metadata(self, log_text, "ord-pre-push-metadata-")

    def test_pre_push_classifies_the_source_path_of_a_rename_for_an_existing_ref(self):
        old_sha, new_sha = self.commit_staged_rename()
        self.assert_rename_probe(f"{old_sha}...{new_sha}")
        self.run_pre_push_policy_only(f"refs/heads/main {new_sha} refs/heads/main {old_sha}\n")

    def test_pre_push_classifies_the_source_path_of_a_rename_for_a_new_ref(self):
        old_sha, new_sha = self.commit_staged_rename()
        git(self.repo, "update-ref", "refs/remotes/origin/main", old_sha)
        self.assert_rename_probe(f"{old_sha}..{new_sha}")
        self.run_pre_push_policy_only(f"refs/heads/docs-only {new_sha} refs/heads/docs-only {ZERO_OID}\n")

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

    def init_hook_repo(
        self,
        cargo_env_fails=False,
        *,
        real_privacy_guard=False,
        real_naming_guard=False,
        real_action_pins=False,
        real_automation_runner=False,
        real_m8_lab=False,
    ):
        shutil.copytree(self._template_hook_repo, self.repo, dirs_exist_ok=True)
        if real_privacy_guard or real_naming_guard:
            shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        for relative, use_real in (
            ("scripts/privacy-guard.py", real_privacy_guard),
            ("scripts/naming-guard.py", real_naming_guard),
            ("scripts/check-action-pins.py", real_action_pins),
            ("scripts/automation/run_tests.py", real_automation_runner),
        ):
            if use_real:
                shutil.copy2(ROOT / relative, self.repo / relative)
        if real_m8_lab:
            write_text(
                self.repo / "scripts" / "m8-lab" / "test_sample.py",
                "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
            )
        if cargo_env_fails:
            write_executable(
                self.repo / "scripts" / "cargo-env.sh",
                "#!/bin/sh\necho 'cargo-env should not be sourced' >&2\nexit 99\n",
            )
        return self._template_hook_head_sha

    def make_minimal_path_without_python3(self, include_python=False):
        bin_dir = self.tmp_root / ("minbin_py" if include_python else "minbin_nopy")
        bin_dir.mkdir(exist_ok=True)
        for tool in ("git", "bash", "sh", "tr", "cat", "uname"):
            found = shutil.which(tool)
            self.assertIsNotNone(found, f"missing required tool {tool}")
            link_tool(found, bin_dir / tool)
        if include_python:
            write_executable(
                bin_dir / "python",
                f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n',
            )
        return bin_dir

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

    def test_pre_push_standalone_workflow_and_automation_diffs(self):
        base_sha = self.init_hook_repo(
            real_action_pins=True,
            real_automation_runner=True,
            real_m8_lab=True,
        )
        bin_dir = self.tmp_root / "push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        def commit(rel, content, msg):
            write_text(self.repo / rel, content)
            git(self.repo, "add", rel)
            git(self.repo, "commit", "-m", msg)
            return git(self.repo, "rev-parse", "HEAD")

        def push(head_sha, prev_sha):
            return self.run_hook(".githooks/pre-push", env, f"refs/heads/main {head_sha} refs/heads/main {prev_sha}\n")

        pinned_wf = f"name: wf-pinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n"
        auto_ok = "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n"
        auto_fail = "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertTrue(False)\n"
        m8_ok = "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(3 + 3, 6)\n"
        m8_fail = "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertTrue(False)\n"

        # Standalone pinned workflow push runs action-pin check and skips check.sh.
        wf_sha = commit(".github/workflows/sample.yml", pinned_wf, "update pinned workflow")
        res = push(wf_sha, base_sha)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        # Standalone unpinned workflow push fails and skips check.sh.
        bad_wf_sha = commit(".github/workflows/sample.yml", "name: wf-unpinned\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n", "unpin workflow")
        res_bad_wf = push(bad_wf_sha, wf_sha)
        self.assertNotEqual(res_bad_wf.returncode, 0)
        self.assertIn("FAILED [pre-push]: GitHub Actions SHA pinning", res_bad_wf.stderr)
        self.assertFalse(check_log.exists())

        # Restore valid workflow and test standalone automation-only push.
        clean_sha = commit(".github/workflows/sample.yml", pinned_wf, "restore pinned workflow")
        auto_sha = commit("scripts/automation/test_sample.py", auto_ok, "update automation test")
        res_auto = push(auto_sha, clean_sha)
        self.assertEqual(res_auto.returncode, 0, res_auto.stdout + res_auto.stderr)
        self.assertIn("automation unit tests", res_auto.stdout)
        self.assertNotIn("M8 lab unit tests", res_auto.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res_auto.stdout)
        self.assertIn("skipping full check suite", res_auto.stdout)
        self.assertFalse(check_log.exists())

        # Failing automation test fails pre-push without invoking check.sh.
        bad_auto_sha = commit("scripts/automation/test_sample.py", auto_fail, "break automation test")
        res_bad_auto = push(bad_auto_sha, auto_sha)
        self.assertNotEqual(res_bad_auto.returncode, 0)
        self.assertIn("FAILED [pre-push]: automation unit tests", res_bad_auto.stderr)
        self.assertFalse(check_log.exists())

        # Restore automation test and verify standalone m8-lab-only push passes and fails without check.sh.
        restored_sha = commit("scripts/automation/test_sample.py", auto_ok, "restore automation test")
        m8_lab_sha = commit("scripts/m8-lab/test_sample.py", m8_ok, "update m8-lab test")
        res_m8_lab = push(m8_lab_sha, restored_sha)
        self.assertEqual(res_m8_lab.returncode, 0, res_m8_lab.stdout + res_m8_lab.stderr)
        self.assertNotIn("automation unit tests", res_m8_lab.stdout)
        self.assertIn("M8 lab unit tests", res_m8_lab.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res_m8_lab.stdout)
        self.assertIn("skipping full check suite", res_m8_lab.stdout)
        self.assertFalse(check_log.exists())

        bad_m8_lab_sha = commit("scripts/m8-lab/test_sample.py", m8_fail, "break m8-lab test")
        res_bad_m8_lab = push(bad_m8_lab_sha, m8_lab_sha)
        self.assertNotEqual(res_bad_m8_lab.returncode, 0)
        self.assertIn("FAILED [pre-push]: M8 lab unit tests", res_bad_m8_lab.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_push_ci_runner_only_runs_automation_tests_without_check_sh(self):
        base_sha = self.init_hook_repo(real_automation_runner=True)
        bin_dir = self.tmp_root / "ci_runner_push_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        write_text(
            self.repo / "scripts" / "ci-runner" / "runner_staleness.py",
            "# runner staleness push\n",
        )
        git(self.repo, "add", "scripts/ci-runner/runner_staleness.py")
        git(self.repo, "commit", "-m", "update ci-runner script")
        runner_sha = git(self.repo, "rev-parse", "HEAD")

        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {runner_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("automation unit tests", res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("skipping full check suite", res.stdout)
        self.assertFalse(check_log.exists())

        # Failing automation test fails pre-push on a ci-runner-only push without invoking check.sh.
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertTrue(False)\n",
        )
        res_fail = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {runner_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: automation unit tests", res_fail.stderr)
        self.assertFalse(check_log.exists())

    def test_pre_push_mixed_and_multi_ref_runs_python_checks_before_check_sh(self):
        base_sha = self.init_hook_repo(real_action_pins=True)
        bin_dir = self.tmp_root / "mixed_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Branch 1: Rust-only change.
        git(self.repo, "checkout", "-b", "rust-branch")
        write_text(self.repo / "src" / "lib.rs", "pub fn ok() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "rust change")
        rust_sha = git(self.repo, "rev-parse", "HEAD")

        # Branch 2: Workflow + automation change (initially unpinned).
        git(self.repo, "checkout", "-b", "ops-branch", base_sha)
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            "name: bad\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok_updated(self):\n        self.assertEqual(3, 3)\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml", "scripts/automation/test_sample.py")
        git(self.repo, "commit", "-m", "unpinned workflow and automation")
        bad_ops_sha = git(self.repo, "rev-parse", "HEAD")

        # Multi-ref push with Rust ref first and broken workflow ref second must fail BEFORE check.sh.
        multi_fail = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\n"
                f"refs/heads/ops-branch {bad_ops_sha} refs/heads/ops-branch {base_sha}\n"
            ),
            "origin",
        )
        self.assertNotEqual(multi_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: GitHub Actions SHA pinning", multi_fail.stderr)
        self.assertFalse(check_log.exists())

        # Fix the workflow pin; now all three checks (action pins, automation tests, check.sh) run.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: good\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", ".github/workflows/sample.yml")
        git(self.repo, "commit", "-m", "pin workflow")
        good_ops_sha = git(self.repo, "rev-parse", "HEAD")

        multi_pass = self.run_hook(
            ".githooks/pre-push",
            env,
            (
                f"refs/heads/rust-branch {rust_sha} refs/heads/rust-branch {base_sha}\n"
                f"refs/heads/ops-branch {good_ops_sha} refs/heads/ops-branch {base_sha}\n"
            ),
            "origin",
        )
        self.assertEqual(multi_pass.returncode, 0, multi_pass.stdout + multi_pass.stderr)
        self.assertIn("GitHub Actions SHA pinning", multi_pass.stdout)
        self.assertIn("automation unit tests", multi_pass.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

    def test_pre_push_fail_open_runs_python_checks_and_check_sh(self):
        self.init_hook_repo(real_m8_lab=True)
        bin_dir = self.tmp_root / "failopen_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Empty stdin fails open and runs action-pin check, automation tests, and check.sh.
        res = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("privacy and hygiene guard", res.stdout)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        self.assertIn("automation unit tests", res.stdout)
        self.assertIn("M8 lab unit tests", res.stdout)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")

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

    def test_pre_push_targets_owning_automation_module_and_fails_open(self):
        self.init_hook_repo(cargo_env_fails=True, real_automation_runner=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_CHECK_LOG=check_log)

        ok_stubs = (
            ("test_required_checks.py", "RequiredChecksStub"),
            ("test_workflow_concurrency.py", "WorkflowConcurrencyStub"),
            ("test_ci_scope_workflows.py", "CiScopeStub"),
        )
        for filename, cls_name in ok_stubs:
            write_text(
                self.repo / "scripts" / "automation" / filename,
                f"import unittest\n\n\nclass {cls_name}(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            )
        write_text(
            self.repo / "scripts" / "automation" / "test_other.py",
            "import unittest\n\n\nclass OtherStub(unittest.TestCase):\n    def test_fails_when_run(self):\n        self.fail('should not run for targeted push')\n",
        )
        git(
            self.repo,
            "add",
            *(f"scripts/automation/{name}" for name, _ in ok_stubs),
            "scripts/automation/test_other.py",
        )
        git(self.repo, "commit", "-m", "add targeted and failing stubs")
        stubs_sha = git(self.repo, "rev-parse", "HEAD")

        def commit_branch(branch, rel, body, msg):
            git(self.repo, "checkout", "-b", branch, stubs_sha)
            write_text(self.repo / rel, body)
            git(self.repo, "add", rel)
            git(self.repo, "commit", "-m", msg)
            return git(self.repo, "rev-parse", "HEAD")

        def assert_targeted(stdin_text, expected_tests, check_no_m8=False):
            res = self.run_hook(".githooks/pre-push", env, stdin_text, "origin")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("GitHub Actions SHA pinning", res.stdout)
            self.assertIn("automation unit tests", res.stdout)
            self.assertRegex(res.stderr, rf"Ran {expected_tests} tests in [\d.]+s \(\d+ workers?\)")
            self.assertIn("OK", res.stderr)
            self.assertNotIn("test_other", res.stderr)
            if check_no_m8:
                self.assertNotIn("M8 lab unit tests", res.stdout)
            self.assertFalse(cargo_log.exists())
            self.assertFalse(check_log.exists())

        def assert_fail_open(stdin_text, run_env=env):
            res = self.run_hook(".githooks/pre-push", run_env, stdin_text, "origin")
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("FAIL: test_fails_when_run", res.stderr)
            self.assertIn("FAILED [pre-push]: automation unit tests", res.stderr)
            self.assertFalse(check_log.exists())

        # Targeted workflow push runs only owning modules (not test_other) and passes.
        workflow_sha = commit_branch(
            "workflow-branch",
            ".github/workflows/privacy-guard.yml",
            f"name: privacy-guard\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
            "update privacy-guard workflow",
        )
        wf_ref = f"refs/heads/workflow-branch {workflow_sha} refs/heads/workflow-branch {stubs_sha}\n"
        assert_targeted(wf_ref, 2, check_no_m8=True)

        # Multi-ref push accumulates paths across pushed refs and runs all owning modules.
        scope_sha = commit_branch("scope-branch", ".github/codeql/codeql-config.yml", "name: test-codeql\n", "update codeql-config")
        assert_targeted(f"{wf_ref}refs/heads/scope-branch {scope_sha} refs/heads/scope-branch {stubs_sha}\n", 3)

        # Unmapped automation file, ORD_FULL_PREPUSH=1, and empty stdin fail open to the full suite.
        unknown_sha = commit_branch("unknown-branch", "scripts/automation/unknown_helper.py", "VALUE = 1\n", "add unknown automation helper")
        assert_fail_open(f"refs/heads/unknown-branch {unknown_sha} refs/heads/unknown-branch {stubs_sha}\n")
        assert_fail_open(wf_ref, run_env=dict(env, ORD_FULL_PREPUSH="1"))
        assert_fail_open("")

        # Detached HEAD with targeted ref stdin runs only owning automation modules.
        git(self.repo, "checkout", "--detach", workflow_sha)
        assert_targeted(wf_ref, 2, check_no_m8=True)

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
        self.assertIn("clippy --locked -p sample --all-targets -- -D warnings", cargo_calls)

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
        self.assertIn("clippy --locked --workspace --all-targets -- -D warnings", cargo_calls)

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
                "    --edition|--config)\n"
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
        write_executable(
            no_rustfmt_bin / "cargo",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\nexit 0\n",
        )
        write_executable(no_rustfmt_bin / "cargo-deny", "#!/bin/sh\nexit 0\n")
        env_no_rustfmt = os.environ.copy()
        env_no_rustfmt["PATH"] = str(no_rustfmt_bin)
        if os.name == "nt":
            env_no_rustfmt["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        env_no_rustfmt["HOOK_TEST_CARGO_LOG"] = shell_path(cargo_log)
        env_no_rustfmt["HOOK_TEST_RUSTFMT_LOG"] = shell_path(rustfmt_log)
        run_expect_fallback("missing rustfmt", custom_env=env_no_rustfmt)

        # 5. rustfmt.toml and .rustfmt.toml trigger fallback.
        for cfg_name in ("rustfmt.toml", ".rustfmt.toml"):
            cfg_path = self.repo / cfg_name
            write_text(cfg_path, "max_width = 100\n")
            run_expect_fallback(cfg_name)
            cfg_path.unlink()

        # 6. Non-2021 edition in root Cargo.toml triggers fallback.
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/a"]\n\n[workspace.package]\nedition = "2024"\n',
        )
        run_expect_fallback("root Cargo.toml edition 2024")

        # 7. Non-2021 edition in a crate manifest triggers fallback.
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/a"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "a" / "Cargo.toml",
            '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2018"\n',
        )
        run_expect_fallback("crate Cargo.toml edition 2018")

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
                "    --edition|--config)\n"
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

    @unittest.skipIf(sys.platform == "win32", "Git for Windows sh prefers /usr/bin/uname over the fake Linux uname on PATH; Linux CI covers this")
    def test_cargo_env_exports_linux_split_debuginfo_defaults_and_respects_overrides(self):
        cargo_config = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        targets = cargo_config.get("target", {})
        self.assertEqual(
            targets.get('cfg(target_os = "linux")', {}).get("rustflags"),
            ["-C", "split-debuginfo=unpacked"],
        )
        self.assertEqual(
            targets.get("x86_64-unknown-linux-gnu", {}).get("rustflags"),
            ["-C", "link-arg=-fuse-ld=lld"],
        )

        cargo_env = ROOT / "scripts" / "cargo-env.sh"
        probe_dir = self.tmp_root / "cargo_env_bin"
        probe_dir.mkdir()
        write_executable(
            probe_dir / "uname",
            "#!/bin/sh\nif [ \"$1\" = \"-m\" ]; then echo x86_64; else echo Linux; fi\n",
        )
        base_env = os.environ.copy()
        # Use only probe_dir on PATH so mold is absent even on runners that install it.
        base_env["PATH"] = str(probe_dir)
        base_env.pop("CARGO_PROFILE_DEV_SPLIT_DEBUGINFO", None)
        base_env.pop("CARGO_PROFILE_TEST_SPLIT_DEBUGINFO", None)
        base_env.pop("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", None)

        cmd = (
            f'. "{shell_path(cargo_env)}" && '
            'printf "DEV=%s\\nTEST=%s\\nRUSTFLAGS=%s\\n" '
            '"${CARGO_PROFILE_DEV_SPLIT_DEBUGINFO-<unset>}" '
            '"${CARGO_PROFILE_TEST_SPLIT_DEBUGINFO-<unset>}" '
            '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS-<unset>}"'
        )
        default_res = subprocess.run(
            [self.sh, "-c", cmd],
            env=base_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(default_res.returncode, 0, default_res.stdout + default_res.stderr)
        self.assertEqual(default_res.stdout, "DEV=<unset>\nTEST=<unset>\nRUSTFLAGS=<unset>\n")

        override_env = base_env.copy()
        override_env["CARGO_PROFILE_DEV_SPLIT_DEBUGINFO"] = "off"
        override_env["CARGO_PROFILE_TEST_SPLIT_DEBUGINFO"] = "packed"
        override_res = subprocess.run(
            [self.sh, "-c", cmd],
            env=override_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(override_res.returncode, 0, override_res.stdout + override_res.stderr)
        self.assertEqual(override_res.stdout, "DEV=off\nTEST=packed\nRUSTFLAGS=<unset>\n")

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

    def test_pre_push_passes_worker_manifest_needs_deps_and_cleans_up_temp_file(self):
        base_sha = self.init_hook_repo()
        write_text(
            self.repo / "crates" / "pqvcs-server-ops" / "Cargo.toml",
            '[package]\nname = "pqvcs-server-ops"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs",
            "pub fn init() {}\n",
        )
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/pqvcs-server-ops"]\n',
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "add sample crate")
        crate_base_sha = git(self.repo, "rev-parse", "HEAD")

        # Replace stub check.sh to record args, env vars, manifest content, and manifest path.
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf 'ARGS=%s\\n' \"$*\" > \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'NEEDS_DEPS=%s\\n' \"${ORD_WORKER_NEEDS_DEPS-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'MANIFEST_PATH=%s\\n' \"${ORD_WORKER_CHANGED_FILES_FILE-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "if [ -n \"${ORD_WORKER_CHANGED_FILES_FILE:-}\" ] && [ -f \"$ORD_WORKER_CHANGED_FILES_FILE\" ]; then\n"
            "  printf 'MANIFEST_CONTENT_START\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  cat \"$ORD_WORKER_CHANGED_FILES_FILE\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  printf 'MANIFEST_CONTENT_END\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "fi\n"
            "exit \"${HOOK_TEST_CHECK_EXIT:-0}\"\n",
        )
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\n"
            "printf 'ARGS=%s\\n' \"$*\" > \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'NEEDS_DEPS=%s\\n' \"${ORD_WORKER_NEEDS_DEPS-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "printf 'MANIFEST_PATH=%s\\n' \"${ORD_WORKER_CHANGED_FILES_FILE-<unset>}\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "if [ -n \"${ORD_WORKER_CHANGED_FILES_FILE:-}\" ] && [ -f \"$ORD_WORKER_CHANGED_FILES_FILE\" ]; then\n"
            "  printf 'MANIFEST_CONTENT_START\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  cat \"$ORD_WORKER_CHANGED_FILES_FILE\" >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "  printf 'MANIFEST_CONTENT_END\\n' >> \"$HOOK_TEST_WORKER_ENV_LOG\"\n"
            "fi\n"
            "exit \"${HOOK_TEST_CHECK_EXIT:-0}\"\n",
        )

        # 1. Crate-local Rust edit -> needs_deps=0, manifest contains changed file, temp file cleaned up.
        write_text(
            self.repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs",
            "pub fn updated() {}\n",
        )
        git(self.repo, "add", "crates/pqvcs-server-ops/src/lib.rs")
        git(self.repo, "commit", "-m", "update crate lib")
        crate_edit_sha = git(self.repo, "rev-parse", "HEAD")

        worker_env_log = self.tmp_root / "worker_env.log"
        env = self.hook_env(bin_dir, HOOK_TEST_WORKER_ENV_LOG=worker_env_log)
        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {crate_edit_sha} refs/heads/main {crate_base_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        log_text = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("NEEDS_DEPS=0\n", log_text)
        self.assertIn("crates/pqvcs-server-ops/src/lib.rs\n", log_text)
        manifest_match = re.search(r"MANIFEST_PATH=(.+)", log_text)
        self.assertIsNotNone(manifest_match)
        manifest_path = Path(manifest_match.group(1).strip())
        self.assertFalse(manifest_path.exists(), f"temp manifest was not cleaned up: {manifest_path}")

        # 2. Failed worker run still cleans up the temp manifest via EXIT trap.
        fail_env = env.copy()
        fail_env["HOOK_TEST_CHECK_EXIT"] = "7"
        res_fail = self.run_hook(
            ".githooks/pre-push",
            fail_env,
            f"refs/heads/main {crate_edit_sha} refs/heads/main {crate_base_sha}\n",
            "origin",
        )
        self.assertEqual(res_fail.returncode, 7, res_fail.stdout + res_fail.stderr)
        fail_log_text = worker_env_log.read_text(encoding="utf-8")
        fail_manifest_match = re.search(r"MANIFEST_PATH=(.+)", fail_log_text)
        self.assertIsNotNone(fail_manifest_match)
        self.assertFalse(
            Path(fail_manifest_match.group(1).strip()).exists(),
            "temp manifest was not cleaned up after failing push",
        )

        # 3. Root Cargo.toml edit -> needs_deps=1 and manifest contains Cargo.toml.
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nresolver = "2"\nmembers = ["crates/pqvcs-server-ops"]\n',
        )
        git(self.repo, "add", "Cargo.toml")
        git(self.repo, "commit", "-m", "update root Cargo.toml")
        manifest_edit_sha = git(self.repo, "rev-parse", "HEAD")

        res_deps = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {manifest_edit_sha} refs/heads/main {crate_edit_sha}\n",
            "origin",
        )
        self.assertEqual(res_deps.returncode, 0, res_deps.stdout + res_deps.stderr)
        deps_log_text = worker_env_log.read_text(encoding="utf-8")
        self.assertIn("NEEDS_DEPS=1\n", deps_log_text)
        self.assertIn("Cargo.toml\n", deps_log_text)

        # 4. ORD_FULL_PREPUSH=1 bypasses worker mode and invokes full scripts/check.sh.
        full_env = env.copy()
        full_env["ORD_FULL_PREPUSH"] = "1"
        res_full = self.run_hook(
            ".githooks/pre-push",
            full_env,
            f"refs/heads/main {crate_edit_sha} refs/heads/main {crate_base_sha}\n",
            "origin",
        )
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        self.assertIn("ORD_FULL_PREPUSH=1", res_full.stdout)
        full_log_text = worker_env_log.read_text(encoding="utf-8")
        self.assertNotIn("--worker", full_log_text)
        self.assertNotIn("-Worker", full_log_text)
        _ = base_sha

    WORKER_EXPECTED_UNSCOPED_STATIC_CALLS = {
        ("scripts/check_fmt.py",),
        ("scripts/naming-guard.py",),
        ("scripts/check-no-path-attrs.py",),
        ("scripts/check-file-size-ratchet.py", "--check-slack"),
        ("scripts/check-wildcard-reexports.py",),
        ("scripts/check-cli-mldsa-cfg.py",),
        ("scripts/check-visibility-ratchet.py",),
    }

    def _make_check_sh_worker_runner(self):
        real_cargo = shutil.which("cargo")
        self.assertIsNotNone(real_cargo, "cargo is required for check_fmt.py metadata probe")

        bin_dir = self.tmp_root / "worker_bin"
        bin_dir.mkdir(exist_ok=True)
        cargo_log = self.tmp_root / "worker_cargo.log"
        static_log_dir = self.tmp_root / "worker_static_logs"
        write_executable(
            bin_dir / "cargo",
            f"#!/usr/bin/env bash\n"
            f"if [ \"${{1:-}}\" = \"metadata\" ]; then\n"
            f"  exec \"{shell_path(real_cargo)}\" \"$@\"\n"
            f"fi\n"
            f"printf '%s\\n' \"$*\" >> \"$WORKER_TEST_CARGO_LOG\"\n"
            f"if [ \"${{1:-}}\" = \"nextest\" ]; then\n"
            f"  printf '1 passed\\n'\n"
            f"fi\n"
            f"exit 0\n",
        )
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(
            bin_dir / "python3",
            f"#!/usr/bin/env bash\n"
            f"if [ -n \"${{WORKER_TEST_STATIC_LOG_DIR:-}}\" ]; then\n"
            f"  if [ \"${{WORKER_TEST_STUB_STATIC:-0}}\" = \"1\" ]; then\n"
            f"    case \"${{1:-}}\" in\n"
            f"      scripts/check_fmt.py|scripts/naming-guard.py|scripts/check-no-path-attrs.py|scripts/check-file-size-ratchet.py|scripts/check-wildcard-reexports.py|scripts/check-cli-mldsa-cfg.py|scripts/check-visibility-ratchet.py)\n"
            f"        out_file=\"$(mktemp \"$WORKER_TEST_STATIC_LOG_DIR/call-XXXXXX\")\"\n"
            f"        printf '%s\\0' \"$@\" > \"$out_file\"\n"
            f"        exit 0\n"
            f"        ;;\n"
            f"    esac\n"
            f"  elif [ \"${{WORKER_TEST_STUB_VISIBILITY_RATCHET:-0}}\" = \"1\" ] && [ \"${{1:-}}\" = \"scripts/check-visibility-ratchet.py\" ]; then\n"
            f"    out_file=\"$(mktemp \"$WORKER_TEST_STATIC_LOG_DIR/call-XXXXXX\")\"\n"
            f"    printf '%s\\0' \"$@\" > \"$out_file\"\n"
            f"    exit 0\n"
            f"  fi\n"
            f"fi\n"
            f"exec \"{shell_path(sys.executable)}\" \"$@\"\n",
        )

        def run_worker(
            manifest_content=None,
            needs_deps=None,
            missing_manifest=False,
            stub_static=False,
            stub_visibility_ratchet=True,
        ):
            if cargo_log.exists():
                cargo_log.unlink()
            if static_log_dir.exists():
                shutil.rmtree(static_log_dir)
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["WORKER_TEST_CARGO_LOG"] = str(cargo_log)
            env.pop("WORKER_TEST_STATIC_LOG_DIR", None)
            env.pop("WORKER_TEST_STUB_STATIC", None)
            env.pop("WORKER_TEST_STUB_VISIBILITY_RATCHET", None)
            if stub_static or stub_visibility_ratchet:
                static_log_dir.mkdir(parents=True, exist_ok=True)
                env["WORKER_TEST_STATIC_LOG_DIR"] = str(static_log_dir)
            if stub_static:
                env["WORKER_TEST_STUB_STATIC"] = "1"
            if stub_visibility_ratchet:
                env["WORKER_TEST_STUB_VISIBILITY_RATCHET"] = "1"
            env.pop("ORD_WORKER_CHANGED_FILES_FILE", None)
            env.pop("ORD_WORKER_NEEDS_DEPS", None)
            if missing_manifest:
                env["ORD_WORKER_CHANGED_FILES_FILE"] = str(self.tmp_root / "does-not-exist.txt")
            elif manifest_content is not None:
                manifest_file = self.tmp_root / "changed-files.txt"
                manifest_file.write_text(manifest_content, encoding="utf-8")
                env["ORD_WORKER_CHANGED_FILES_FILE"] = str(manifest_file)
            if needs_deps is not None:
                env["ORD_WORKER_NEEDS_DEPS"] = needs_deps
            proc = subprocess.run(
                [shutil.which("bash"), str(ROOT / "scripts" / "check.sh"), "--worker", "-p", "pqvcs-server-ops"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            cargo_calls = cargo_log.read_text(encoding="utf-8").splitlines() if cargo_log.exists() else []
            static_calls = []
            if static_log_dir.exists():
                for entry in sorted(static_log_dir.iterdir()):
                    raw = entry.read_text(encoding="utf-8")
                    args = raw.split("\0")
                    if args and args[-1] == "":
                        args = args[:-1]
                    static_calls.append(tuple(args))
            return proc, cargo_calls, static_calls

        return run_worker

    def _assert_fail_closed_worker_run(self, proc, cargo_calls, static_calls):
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            len(static_calls),
            len(self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS),
            f"unexpected static check call count: {static_calls}",
        )
        self.assertEqual(
            set(static_calls),
            self.WORKER_EXPECTED_UNSCOPED_STATIC_CALLS,
            f"fail-closed run must invoke all seven static checks unscoped: {static_calls}",
        )
        self.assertTrue(any("pqvcs-build-firewall" in c for c in cargo_calls), cargo_calls)
        self.assertTrue(any("clippy --locked --workspace --all-targets" in c for c in cargo_calls), cargo_calls)
        self.assertTrue(any("--features fault-injection" in c for c in cargo_calls), cargo_calls)
        self.assertTrue(any("--no-default-features" in c for c in cargo_calls), cargo_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_scopes_static_firewall_and_clippy_for_changed_crates(self):
        run_worker = self._make_check_sh_worker_runner()

        # 1. Single-crate edit outside fault & no_default closures.
        proc, calls, static_calls = run_worker("crates/pqvcs-server-ops/src/lib.rs\n", needs_deps="0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Naming guard passed (1 specified files checked).", proc.stdout)
        self.assertIn("ok: scanned 1 Rust files", proc.stdout)
        self.assertIn("1 production files checked", proc.stdout)
        self.assertIn("across 1 Rust source files", proc.stdout)
        self.assertEqual(static_calls, [("scripts/check-visibility-ratchet.py",)])
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertIn(
            "clippy --locked -p pqvcs-server-ops --all-targets -- -D warnings",
            calls,
        )
        self.assertFalse(any("--features fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

        # 2. Edit to pqvcs-kernel (inside both fault and no_default_clippy closures).
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-kernel/src/lib.rs\n",
            needs_deps="0",
            stub_static=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(("scripts/check-visibility-ratchet.py",), static_calls)
        self.assertFalse(any("pqvcs-build-firewall" in c for c in calls), calls)
        self.assertIn(
            "clippy --locked -p pqvcs-kernel --all-targets -- -D warnings",
            calls,
        )
        self.assertTrue(any("--features fault-injection" in c for c in calls), calls)
        no_default_calls = [c for c in calls if "--no-default-features" in c]
        self.assertEqual(len(no_default_calls), 1, calls)
        self.assertIn(
            "clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration -- -D warnings",
            no_default_calls,
        )

        # 2b. Edit confined to pqvcs-cli skips Pass 3 Clippy (guarded by check-cli-mldsa-cfg.py).
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-cli/src/main.rs\n",
            needs_deps="0",
            stub_static=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(("scripts/check-visibility-ratchet.py",), static_calls)
        self.assertTrue(any("--features fault-injection" in c for c in calls), calls)
        self.assertFalse(any("--no-default-features" in c for c in calls), calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_handles_deleted_and_mixed_changed_files(self):
        run_worker = self._make_check_sh_worker_runner()

        # 1. Deleted .rs file only -> succeeds with no file-not-found errors.
        proc, calls, static_calls = run_worker(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\n",
            needs_deps="0",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("static checks (skipped; no existing changed files)", proc.stdout)
        self.assertNotIn(("scripts/check-visibility-ratchet.py",), static_calls)
        self.assertEqual(static_calls, [])
        self.assertIn(
            "clippy --locked -p pqvcs-server-ops --all-targets -- -D warnings",
            calls,
        )

        # 2. Mixed deleted + existing .rs file -> checks only the existing file.
        proc, _, static_calls = run_worker(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\ncrates/pqvcs-server-ops/src/lib.rs\n",
            needs_deps="0",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Naming guard passed (1 specified files checked).", proc.stdout)
        self.assertIn("ok: scanned 1 Rust files", proc.stdout)
        self.assertEqual(static_calls, [("scripts/check-visibility-ratchet.py",)])

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_root_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker("Cargo.toml\n", needs_deps="0", stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_absent_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker(manifest_content=None, stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_empty_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker(manifest_content="\n", stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    @unittest.skipIf(sys.platform == "win32", "check.sh worker execution test targets POSIX bash")
    def test_check_sh_worker_fail_closed_on_unreadable_manifest(self):
        run_worker = self._make_check_sh_worker_runner()
        proc, cargo_calls, static_calls = run_worker(missing_manifest=True, stub_static=True)
        self._assert_fail_closed_worker_run(proc, cargo_calls, static_calls)

    def test_pre_push_advances_base_for_rebased_and_merged_docs_branch(self):
        base_sha = self.init_hook_repo(cargo_env_fails=True, real_action_pins=True, real_automation_runner=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        privacy_args_log = self.tmp_root / "privacy_args.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_PRIVACY_ARGS_LOG=privacy_args_log,
        )

        # Install arg-capturing privacy-guard stub on base commit.
        privacy_stub = (
            "import json, os, sys\n"
            "with open(os.environ['HOOK_TEST_PRIVACY_ARGS_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        )
        write_text(self.repo / "scripts" / "privacy-guard.py", privacy_stub)
        write_text(
            self.repo / "crates" / "pqvcs-kernel" / "Cargo.toml",
            '[package]\nname = "pqvcs-kernel"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(self.repo / "crates" / "pqvcs-kernel" / "src" / "lib.rs", "pub fn base() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "setup crate and privacy arg stub")
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Create docs-only feature branch and simulate an existing remote push.
        git(self.repo, "checkout", "-b", "docs-sync", fork_sha)
        write_text(self.repo / "docs" / "sync-probe.md", "docs branch change\n")
        git(self.repo, "add", "docs/sync-probe.md")
        git(self.repo, "commit", "-m", "docs sync probe")
        remote_sha = git(self.repo, "rev-parse", "HEAD")

        # Advance main with Rust, workflow, automation, and dependency changes,
        # plus a non-noreply author email commit that must not be rescanned on branch sync.
        git(self.repo, "checkout", "main")
        write_text(self.repo / "crates" / "pqvcs-kernel" / "src" / "lib.rs", "pub fn main_change() {}\n")
        write_text(self.repo / "deny.toml", "[graph]\nall-features = true\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: main-wf\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2, 2)\n",
        )
        git(self.repo, "add", "crates/pqvcs-kernel/src/lib.rs", "deny.toml", ".github/workflows/sample.yml", "scripts/automation/test_sample.py")
        bad_author_env = env.copy()
        bad_author_env["GIT_AUTHOR_EMAIL"] = BAD_EMAIL
        bad_author_env["GIT_COMMITTER_EMAIL"] = BAD_EMAIL
        subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "main touches rust, deps, workflow, automation"],
            check=True,
            capture_output=True,
            env=bad_author_env,
        )
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # 1. Rebase docs-sync onto origin/main.
        git(self.repo, "checkout", "docs-sync")
        git(self.repo, "rebase", "origin/main")
        rebased_sha = git(self.repo, "rev-parse", "HEAD")

        rebase_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-sync {rebased_sha} refs/heads/docs-sync {remote_sha}\n",
            "origin",
        )
        self.assertEqual(rebase_res.returncode, 0, rebase_res.stdout + rebase_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", rebase_res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", rebase_res.stdout)
        self.assertNotIn("automation unit tests", rebase_res.stdout)
        self.assertFalse(check_log.exists())
        self.assertFalse(cargo_log.exists())
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{main_tip}..{rebased_sha}"]'],
        )
        privacy_args_log.unlink()

        # 2. Merge origin/main into an existing docs-only branch.
        git(self.repo, "checkout", "-b", "docs-merge", remote_sha)
        git(self.repo, "merge", "--no-edit", "origin/main")
        merged_sha = git(self.repo, "rev-parse", "HEAD")

        merge_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-merge {merged_sha} refs/heads/docs-merge {remote_sha}\n",
            "origin",
        )
        self.assertEqual(merge_res.returncode, 0, merge_res.stdout + merge_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", merge_res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", merge_res.stdout)
        self.assertNotIn("automation unit tests", merge_res.stdout)
        self.assertFalse(check_log.exists())
        self.assertFalse(cargo_log.exists())
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{main_tip}..{merged_sha}"]'],
        )

        # 3. Real privacy-guard.py passes on merged branch (ignores main's BAD_EMAIL commit)
        #    and catches a privacy leak introduced on the branch itself.
        shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        shutil.copy2(ROOT / "scripts" / "privacy-guard.py", self.repo / "scripts" / "privacy-guard.py")
        real_merge_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-merge {merged_sha} refs/heads/docs-merge {remote_sha}\n",
            "origin",
        )
        self.assertEqual(real_merge_res.returncode, 0, real_merge_res.stdout + real_merge_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", real_merge_res.stdout)

        write_text(self.repo / "docs" / "sync-probe.md", f"leaked path: {BAD_LINUX_HOME}\n")
        git(self.repo, "add", "docs/sync-probe.md")
        git(self.repo, "commit", "-m", "leak on synced branch")
        leaked_sha = git(self.repo, "rev-parse", "HEAD")
        leak_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/docs-merge {leaked_sha} refs/heads/docs-merge {remote_sha}\n",
            "origin",
        )
        self.assertNotEqual(leak_res.returncode, 0)
        self.assertIn("local home path in docs/sync-probe.md:", leak_res.stderr)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", leak_res.stderr)

    def test_pre_push_merge_conflict_edit_runs_matching_checks_and_excludes_unrelated_main_crates(self):
        self.init_hook_repo(real_action_pins=True)
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        for crate in ("crate-a", "crate-b"):
            write_text(
                self.repo / "crates" / crate / "Cargo.toml",
                f'[package]\nname = "{crate}"\nversion = "0.1.0"\nedition = "2021"\n',
            )
            write_text(self.repo / "crates" / crate / "src" / "lib.rs", "pub fn val() -> u32 { 1 }\n")
        git(self.repo, "add", "crates", "scripts/check.sh")
        git(self.repo, "commit", "-m", "add two crates")
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Feature branch modifies crate-a and docs.
        git(self.repo, "checkout", "-b", "conflict-branch", fork_sha)
        write_text(self.repo / "crates" / "crate-a" / "src" / "lib.rs", "pub fn val() -> u32 { 2 }\n")
        write_text(self.repo / "docs" / "branch.md", "branch doc\n")
        git(self.repo, "add", "crates/crate-a/src/lib.rs", "docs/branch.md")
        git(self.repo, "commit", "-m", "branch edit crate-a")
        remote_sha = git(self.repo, "rev-parse", "HEAD")

        # Main modifies crate-a (conflicting) and crate-b (unrelated).
        git(self.repo, "checkout", "main")
        write_text(self.repo / "crates" / "crate-a" / "src" / "lib.rs", "pub fn val() -> u32 { 3 }\n")
        write_text(self.repo / "crates" / "crate-b" / "src" / "lib.rs", "pub fn val() -> u32 { 99 }\n")
        git(self.repo, "add", "crates/crate-a/src/lib.rs", "crates/crate-b/src/lib.rs")
        git(self.repo, "commit", "-m", "main edits crate-a and crate-b")
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # Merge origin/main into conflict-branch, resolve conflict in crate-a,
        # and also edit a workflow file during conflict resolution.
        git(self.repo, "checkout", "conflict-branch")
        merge_proc = subprocess.run(
            ["git", "-C", str(self.repo), "merge", "origin/main"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(merge_proc.returncode, 0, "expected merge conflict in crate-a")
        write_text(self.repo / "crates" / "crate-a" / "src" / "lib.rs", "pub fn val() -> u32 { 23 }\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: resolved\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        git(self.repo, "add", "crates/crate-a/src/lib.rs", ".github/workflows/sample.yml")
        git(self.repo, "commit", "--no-edit")
        merged_sha = git(self.repo, "rev-parse", "HEAD")

        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/conflict-branch {merged_sha} refs/heads/conflict-branch {remote_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("GitHub Actions SHA pinning", res.stdout)
        check_args = check_log.read_text(encoding="utf-8")
        self.assertIn("--package crate-a", check_args)
        self.assertNotIn("crate-b", check_args)

    def test_pre_push_handles_branch_reset_to_origin_main_without_fail_open(self):
        self.init_hook_repo(cargo_env_fails=True, real_privacy_guard=True, real_naming_guard=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        cargo_log = self.tmp_root / "cargo.log"
        check_log = self.tmp_root / "check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_CHECK_LOG=check_log)
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Feature branch had a commit pushed previously.
        git(self.repo, "checkout", "-b", "reset-branch", fork_sha)
        write_text(self.repo / "docs" / "temp.md", "temporary branch doc\n")
        git(self.repo, "add", "docs/temp.md")
        git(self.repo, "commit", "-m", "temp branch commit")
        remote_sha = git(self.repo, "rev-parse", "HEAD")

        # Main advances with a Rust change.
        git(self.repo, "checkout", "main")
        write_text(self.repo / "src" / "lib.rs", "pub fn main_only() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "main rust change")
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # Reset reset-branch directly to origin/main (effective_base == local_sha).
        git(self.repo, "checkout", "reset-branch")
        git(self.repo, "reset", "--hard", "origin/main")

        res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/reset-branch {main_tip} refs/heads/reset-branch {remote_sha}\n",
            "origin",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("no new commits or file changes in pushed refs; skipping checks", res.stdout)
        self.assertNotIn("GitHub Actions SHA pinning", res.stdout)
        self.assertNotIn("automation unit tests", res.stdout)
        self.assertFalse(check_log.exists())
        self.assertFalse(cargo_log.exists())

    def test_pre_push_skips_upstream_advancement_for_default_branch_non_sync_and_missing_remote_ref(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "check.log"
        privacy_args_log = self.tmp_root / "privacy_args.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_PRIVACY_ARGS_LOG=privacy_args_log,
        )

        privacy_stub = (
            "import json, os, sys\n"
            "with open(os.environ['HOOK_TEST_PRIVACY_ARGS_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        )
        write_text(self.repo / "scripts" / "privacy-guard.py", privacy_stub)
        git(self.repo, "add", "scripts/privacy-guard.py")
        git(self.repo, "commit", "-m", "install privacy arg stub")
        fork_sha = git(self.repo, "rev-parse", "HEAD")

        # Advance main with a Rust change.
        write_text(self.repo / "src" / "lib.rs", "pub fn on_main() {}\n")
        git(self.repo, "add", "src/lib.rs")
        git(self.repo, "commit", "-m", "rust on main")
        main_tip = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)

        # 1. Direct push to refs/heads/main keeps remote_sha..local_sha and runs check.sh.
        main_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {main_tip} refs/heads/main {fork_sha}\n",
            "origin",
        )
        self.assertEqual(main_res.returncode, 0, main_res.stdout + main_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{fork_sha}..{main_tip}"]'],
        )
        check_log.unlink()
        privacy_args_log.unlink()

        # 2. Direct push to refs/heads/master keeps remote_sha..local_sha and runs check.sh.
        master_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/master {main_tip} refs/heads/master {fork_sha}\n",
            "origin",
        )
        self.assertEqual(master_res.returncode, 0, master_res.stdout + master_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{fork_sha}..{main_tip}"]'],
        )
        check_log.unlink()
        privacy_args_log.unlink()

        # 3. Direct push to custom default branch via refs/remotes/origin/HEAD keeps remote_sha..local_sha.
        git(self.repo, "update-ref", "refs/remotes/origin/trunk", main_tip)
        git(self.repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
        trunk_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/trunk {main_tip} refs/heads/trunk {fork_sha}\n",
            "origin",
        )
        self.assertEqual(trunk_res.returncode, 0, trunk_res.stdout + trunk_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{fork_sha}..{main_tip}"]'],
        )
        check_log.unlink()
        privacy_args_log.unlink()

        # 4. Non-sync force push (amended commit still based on fork_sha) keeps remote_sha..local_sha.
        git(self.repo, "checkout", "-b", "non-sync-branch", fork_sha)
        write_text(self.repo / "docs" / "note.md", "v1\n")
        git(self.repo, "add", "docs/note.md")
        git(self.repo, "commit", "-m", "v1")
        old_branch_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "docs" / "note.md", "v2\n")
        git(self.repo, "add", "docs/note.md")
        git(self.repo, "commit", "--amend", "-m", "v2")
        amended_sha = git(self.repo, "rev-parse", "HEAD")

        non_sync_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/non-sync-branch {amended_sha} refs/heads/non-sync-branch {old_branch_sha}\n",
            "origin",
        )
        self.assertEqual(non_sync_res.returncode, 0, non_sync_res.stdout + non_sync_res.stderr)
        self.assertIn("no Rust files changed; skipping full check suite", non_sync_res.stdout)
        self.assertFalse(check_log.exists())
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{old_branch_sha}..{amended_sha}"]'],
        )
        privacy_args_log.unlink()

        # 5. Missing remote tracking refs keep remote_sha...local_sha even for a rebased branch.
        git(self.repo, "rebase", "origin/main")
        rebased_without_tracking_sha = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main")
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/trunk")

        missing_ref_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/non-sync-branch {rebased_without_tracking_sha} refs/heads/non-sync-branch {old_branch_sha}\n",
            "origin",
        )
        self.assertEqual(missing_ref_res.returncode, 0, missing_ref_res.stdout + missing_ref_res.stderr)
        self.assertEqual(check_log.read_text(encoding="utf-8").strip(), "ran")
        self.assertEqual(
            privacy_args_log.read_text(encoding="utf-8").splitlines(),
            [f'["--diff-only", "--rev-range", "{old_branch_sha}..{rebased_without_tracking_sha}"]'],
        )


class PrePushLauncherTest(unittest.TestCase):
    def extract_shell_function(self, function_name, hook_name="pre-push"):
        hook_text = (ROOT / ".githooks" / hook_name).read_text(encoding="utf-8")
        pattern = rf"^{function_name}\(\) \{{.*?\n\}}"
        match = re.search(pattern, hook_text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, f"missing shell function {hook_name}:{function_name}")
        return match.group(0)

    def extract_python_snippet(self, function_name, hook_name="pre-push"):
        func_body = self.extract_shell_function(function_name, hook_name=hook_name)
        match = re.search(r"-c '([^']+)'", func_body, re.DOTALL)
        self.assertIsNotNone(match, f"missing python snippet for {hook_name}:{function_name}")
        return match.group(1)

    def _run_shell_launcher(self, shell_bin, hook_name, func_name, args, env):
        helper_def = self.extract_shell_function("_exec_without_hook_git_environment", hook_name=hook_name)
        func_def = self.extract_shell_function(func_name, hook_name=hook_name)
        script = f"set -eu\n{helper_def}\n{func_def}\n{func_name} \"$@\"\n"
        return subprocess.run(
            [shell_bin, "-c", script, "hook-launcher-test", *args],
            env=env,
            capture_output=True,
            text=True,
        )

    def _write_child_script(self, temp_dir):
        child_script = Path(temp_dir) / "child.py"
        child_script.write_text(
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "time.sleep(0.02)\n"
            "leaked = sorted(k for k in os.environ if k.startswith('GIT_'))\n"
            "payload = {'leaked': leaked, 'args': sys.argv[2:]}\n"
            "Path(sys.argv[1]).write_text(json.dumps(payload), encoding='utf-8')\n"
            "print('child-stdout-line')\n"
            "print('child-stderr-line', file=sys.stderr)\n"
            "sys.exit(42)\n",
            encoding="utf-8",
        )
        return child_script

    def _git_polluted_env(self, temp_dir):
        env = os.environ.copy()
        env["GIT_DIR"] = str(Path(temp_dir) / "fake.git")
        env["GIT_WORK_TREE"] = str(temp_dir)
        env["GIT_INDEX_FILE"] = str(Path(temp_dir) / "fake.index")
        env["MULTILINE_NON_GIT"] = "line1\nexport GIT_FAKE=1\n*"
        return env

    def _git_clean_env(self):
        return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def test_pre_push_launchers_block_strip_git_env_and_propagate_exit_code(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test hook launchers")
        shells = [sh_bin]
        bash_bin = shutil.which("bash")
        if bash_bin and os.name != "nt":
            shells.append(bash_bin)

        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "finished.txt"
            child_script = self._write_child_script(temp)

            for shell_bin in shells:
                for env_name, env in (
                    ("polluted", self._git_polluted_env(temp)),
                    ("clean", self._git_clean_env()),
                ):
                    for func_name, launcher_args in (
                        (
                            "without_hook_git_environment",
                            [sys.executable, str(child_script), str(marker), "-m", "unittest"],
                        ),
                        (
                            "without_hook_git_environment_command",
                            [
                                "not-a-python-binary" if os.name != "nt" else sys.executable,
                                sys.executable,
                                str(child_script),
                                str(marker),
                                "-m",
                                "unittest",
                            ],
                        ),
                    ):
                        with self.subTest(shell=Path(shell_bin).name, env=env_name, function=func_name):
                            if marker.exists():
                                marker.unlink()
                            result = self._run_shell_launcher(
                                shell_bin, "pre-push", func_name, launcher_args, env
                            )
                            self.assertTrue(marker.exists(), "launcher returned before child finished")
                            self.assertEqual(
                                marker.read_text(encoding="utf-8"),
                                '{"leaked": [], "args": ["-m", "unittest"]}',
                            )
                            self.assertIn("child-stdout-line", result.stdout)
                            self.assertIn("child-stderr-line", result.stderr)
                            self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

    def test_pre_commit_launcher_blocks_strips_git_env_and_propagates_exit_code(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test hook launchers")
        shells = [sh_bin]
        bash_bin = shutil.which("bash")
        if bash_bin and os.name != "nt":
            shells.append(bash_bin)

        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "finished.txt"
            child_script = self._write_child_script(temp)
            forwarded = ["-m", "unittest", "discover", "-s", "scripts/automation"]
            for shell_bin in shells:
                for env_name, env in (
                    ("polluted", self._git_polluted_env(temp)),
                    ("clean", self._git_clean_env()),
                ):
                    with self.subTest(shell=Path(shell_bin).name, env=env_name):
                        if marker.exists():
                            marker.unlink()
                        result = self._run_shell_launcher(
                            shell_bin,
                            "pre-commit",
                            "without_hook_git_environment",
                            [sys.executable, str(child_script), str(marker), *forwarded],
                            env,
                        )
                        self.assertTrue(marker.exists(), "launcher returned before child finished")
                        self.assertEqual(
                            marker.read_text(encoding="utf-8"),
                            '{"leaked": [], "args": ["-m", "unittest", "discover", "-s", "scripts/automation"]}',
                        )
                        self.assertIn("child-stdout-line", result.stdout)
                        self.assertIn("child-stderr-line", result.stderr)
                        self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

    def test_hook_launchers_windows_branch_uses_subprocess_run_and_propagates_exit_code(self):
        windows_harness = (
            "import os, subprocess, sys\n"
            "snippet = sys.argv[1]\n"
            "sys.argv = ['-c', *sys.argv[2:]]\n"
            "os.name = 'nt'\n"
            "def _forbid_execvp(*_args, **_kwargs):\n"
            "    raise AssertionError('os.execvp must not be called when os.name == \"nt\"')\n"
            "os.execvp = _forbid_execvp\n"
            "exec(compile(snippet, '<hook-launcher>', 'exec'), {})\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "finished.txt"
            child_script = self._write_child_script(temp)
            env = self._git_polluted_env(temp)

            cases = (
                ("pre-commit", "without_hook_git_environment", []),
                ("pre-push", "without_hook_git_environment", []),
                ("pre-push", "without_hook_git_environment_command", ["hook-environment-launcher"]),
            )
            for hook_name, func_name, extra_args in cases:
                with self.subTest(hook=hook_name, function=func_name, mode="python_snippet"):
                    if marker.exists():
                        marker.unlink()
                    snippet = self.extract_python_snippet(func_name, hook_name=hook_name)
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-c",
                            windows_harness,
                            snippet,
                            *extra_args,
                            sys.executable,
                            str(child_script),
                            str(marker),
                            "-m",
                            "unittest",
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertTrue(
                        marker.exists(),
                        f"{hook_name}:{func_name} Windows branch returned before child finished",
                    )
                    self.assertEqual(
                        marker.read_text(encoding="utf-8"),
                        '{"leaked": [], "args": ["-m", "unittest"]}',
                    )
                    self.assertIn("child-stdout-line", result.stdout)
                    self.assertIn("child-stderr-line", result.stderr)
                    self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

            sh_bin = shutil.which("sh")
            if sh_bin:
                win_env = self._git_polluted_env(temp)
                win_env["OS"] = "Windows_NT"
                for hook_name, func_name, launcher_args in (
                    (
                        "pre-commit",
                        "without_hook_git_environment",
                        [sys.executable, str(child_script), str(marker), "-m", "unittest"],
                    ),
                    (
                        "pre-push",
                        "without_hook_git_environment",
                        [sys.executable, str(child_script), str(marker), "-m", "unittest"],
                    ),
                    (
                        "pre-push",
                        "without_hook_git_environment_command",
                        [sys.executable, sys.executable, str(child_script), str(marker), "-m", "unittest"],
                    ),
                ):
                    with self.subTest(hook=hook_name, function=func_name, mode="shell_windows_dispatch"):
                        if marker.exists():
                            marker.unlink()
                        result = self._run_shell_launcher(
                            sh_bin, hook_name, func_name, launcher_args, win_env
                        )
                        self.assertTrue(
                            marker.exists(),
                            f"{hook_name}:{func_name} Windows dispatch returned before child finished",
                        )
                        self.assertEqual(
                            marker.read_text(encoding="utf-8"),
                            '{"leaked": [], "args": ["-m", "unittest"]}',
                        )
                        self.assertIn("child-stdout-line", result.stdout)
                        self.assertIn("child-stderr-line", result.stderr)
                        self.assertEqual(result.returncode, 42, result.stdout + result.stderr)
