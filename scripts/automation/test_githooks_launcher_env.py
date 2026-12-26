"""Hook launcher environment isolation and cargo-env.sh tests."""

from __future__ import annotations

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
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        ROOT,
        shell_path,
        write_executable,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        GitHooksTestBase,
        ROOT,
        shell_path,
        write_executable,
    )


class CargoEnvConfigTest(GitHooksTestBase):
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


if __name__ == "__main__":
    unittest.main()
