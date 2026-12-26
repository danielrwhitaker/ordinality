"""Regression tests for debug=0 defaults and opt-in debuginfo flags in check.sh and check.ps1."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckShDebugInfoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_debuginfo_defaults_overrides_and_opt_in_flag(self) -> None:
        repo = self.tmp_root / "repo-debuginfo"
        bin_dir = self.tmp_root / "bin-debuginfo"
        target_dir = self.tmp_root / "target-debuginfo"
        (repo / "scripts").mkdir(parents=True)
        bin_dir.mkdir(parents=True)
        (target_dir / "debug").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / ".config").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / ".config" / "nextest-archive-bins.txt", repo / ".config" / "nextest-archive-bins.txt")
        (repo / "scripts" / "cargo-env.sh").write_text("# stub\n", encoding="utf-8")
        (target_dir / "debug" / "pqvcs-build-firewall").write_text(
            "#!/usr/bin/env bash\nexit 0\n",
            encoding="utf-8",
        )
        (target_dir / "debug" / "pqvcs-build-firewall").chmod(0o755)

        cargo_log = self.tmp_root / "cargo-debuginfo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path

            args = sys.argv[1:]
            record = {
                "args": args,
                "dev_debug": os.environ.get("CARGO_PROFILE_DEV_DEBUG"),
                "test_debug": os.environ.get("CARGO_PROFILE_TEST_DEBUG"),
            }
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as h:
                h.write(json.dumps(record) + "\\n")

            if args[:2] == ["nextest", "archive"] and "--archive-file" in args:
                p = Path(args[args.index("--archive-file") + 1])
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"archive")
            elif args[:1] == ["metadata"]:
                print(json.dumps({"packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}]}))
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        _write_stub_binary(
            bin_dir,
            "python3",
            "import sys\nif len(sys.argv) >= 2 and sys.argv[1] == '-c':\n    print('pqvcs-kernel')\nraise SystemExit(0)\n",
        )

        def run_sh(
            sh_args: list[str],
            extra_env: dict[str, str] | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]]]:
            if cargo_log.exists():
                cargo_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env.pop("CARGO_PROFILE_DEV_DEBUG", None)
            env.pop("CARGO_PROFILE_TEST_DEBUG", None)
            env.pop("CI", None)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(
                ["bash", str(check_sh_copy), *sh_args],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            calls = (
                [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                if cargo_log.exists()
                else []
            )
            return proc, calls

        # 1. Default run sets both dev and test debuginfo to 0 when unset.
        archive = self.tmp_root / "default.tar.zst"
        proc, calls = run_sh(["--ci-build", "--archive-file", str(archive)])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls, "expected stub cargo invocations")
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        # 2. Caller environment overrides are preserved when --with-debuginfo is absent.
        proc, calls = run_sh(
            ["--ci-build", "--archive-file", str(archive)],
            {"CARGO_PROFILE_DEV_DEBUG": "2", "CARGO_PROFILE_TEST_DEBUG": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertEqual(rec["test_debug"], "1", rec)

        # 3. Partial caller override preserves the set variable and defaults the unset one to 0.
        proc, calls = run_sh(
            ["--ci-build", "--archive-file", str(archive)],
            {"CARGO_PROFILE_DEV_DEBUG": "2"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        # 4. --with-debuginfo restores line-tables-only in any flag position (even if 0 was inherited).
        for flag_order in (
            ["--with-debuginfo", "--ci-build", "--archive-file", str(archive)],
            ["--ci-build", "--archive-file", str(archive), "--with-debuginfo"],
        ):
            with self.subTest(flag_order=flag_order):
                proc, calls = run_sh(
                    flag_order,
                    {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0"},
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertTrue(calls)
                for rec in calls:
                    self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
                    self.assertEqual(rec["test_debug"], "line-tables-only", rec)

        # 5. --worker defaults to debug=0 and accepts --with-debuginfo before --worker.
        proc, calls = run_sh(["--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)

        proc, calls = run_sh(["--with-debuginfo", "--worker", "-p", "pqvcs-cli", "-E", "test(smoke)"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
            self.assertEqual(rec["test_debug"], "line-tables-only", rec)
        nextest_calls = [rec["args"] for rec in calls if rec["args"][:2] == ["nextest", "run"]]
        self.assertTrue(
            any("-p" in args and "pqvcs-cli" in args and "test(smoke)" in args for args in nextest_calls),
            nextest_calls,
        )

        # 6. Combining --worker with other mode flags still fails even with --with-debuginfo.
        proc_bad, _ = run_sh(["--with-debuginfo", "--compile-only", "--worker", "-p", "pqvcs-cli"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIn("--worker cannot be combined with other mode flags.", proc_bad.stderr)


class CheckPs1DebugInfoTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def test_check_ps1_declares_with_debuginfo_and_scopes_debug_env(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn("[switch]$WithDebugInfo", text)
        self.assertIn("$hadCargoProfileDevDebug = Test-Path Env:CARGO_PROFILE_DEV_DEBUG", text)
        self.assertIn("$hadCargoProfileTestDebug = Test-Path Env:CARGO_PROFILE_TEST_DEBUG", text)
        self.assertIn('$env:CARGO_PROFILE_DEV_DEBUG = "line-tables-only"', text)
        self.assertIn('$env:CARGO_PROFILE_TEST_DEBUG = "line-tables-only"', text)
        self.assertIn('$env:CARGO_PROFILE_DEV_DEBUG = "0"', text)
        self.assertIn('$env:CARGO_PROFILE_TEST_DEBUG = "0"', text)
        self.assertIn("Remove-Item Env:CARGO_PROFILE_DEV_DEBUG -ErrorAction SilentlyContinue", text)
        self.assertIn("Remove-Item Env:CARGO_PROFILE_TEST_DEBUG -ErrorAction SilentlyContinue", text)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_debuginfo_defaults_overrides_with_debuginfo_and_restores_env(self) -> None:
        bin_dir = self.tmp_root / "bin-debuginfo"
        bin_dir.mkdir()
        log_path = self.tmp_root / "cargo-debuginfo.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            record = {
                "args": args,
                "dev_debug": os.environ.get("CARGO_PROFILE_DEV_DEBUG"),
                "test_debug": os.environ.get("CARGO_PROFILE_TEST_DEBUG"),
            }
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\\n")

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "archive":
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    if idx + 1 < len(args):
                        archive = Path(args[idx + 1])
                        archive.parent.mkdir(parents=True, exist_ok=True)
                        archive.write_bytes(b"stub-nextest-archive")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        archive_path = self.tmp_root / "out" / "debuginfo.tar.zst"

        def run_case(
            ps1_args: list[str],
            initial_env: dict[str, str],
        ) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]], dict[str, object]]:
            if log_path.exists():
                log_path.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(log_path)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            env.pop("CARGO_PROFILE_DEV_DEBUG", None)
            env.pop("CARGO_PROFILE_TEST_DEBUG", None)
            env.update(initial_env)
            post_path = self.tmp_root / "post-env.json"
            if post_path.exists():
                post_path.unlink()
            formatted_args = " ".join(
                arg if arg.startswith("-") else "'" + arg.replace("'", "''") + "'"
                for arg in ps1_args
            )
            ps1_literal = str(CHECK_PS1).replace("'", "''")
            post_literal = str(post_path).replace("'", "''")
            cmd = (
                "$LASTEXITCODE = 0; "
                f"& '{ps1_literal}' {formatted_args}; "
                "$ok = $?; "
                "$rc = if ($LASTEXITCODE) { $LASTEXITCODE } elseif (-not $ok) { 1 } else { 0 }; "
                "@{ dev_present = (Test-Path Env:CARGO_PROFILE_DEV_DEBUG); "
                "dev = $env:CARGO_PROFILE_DEV_DEBUG; "
                "test_present = (Test-Path Env:CARGO_PROFILE_TEST_DEBUG); "
                "test = $env:CARGO_PROFILE_TEST_DEBUG } | "
                f"ConvertTo-Json -Compress | Set-Content -LiteralPath '{post_literal}' -Encoding UTF8; "
                "exit $rc"
            )
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-Command", cmd],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            calls = (
                [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
                if log_path.exists()
                else []
            )
            post_state = json.loads(post_path.read_text(encoding="utf-8")) if post_path.exists() else {}
            return proc, calls, post_state

        # 1. Default run exports 0 when unset and restores unset state in finally.
        proc, calls, post = run_case(["-CiBuild", "-ArchiveFile", str(archive_path)], {})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "0", rec)
            self.assertEqual(rec["test_debug"], "0", rec)
        self.assertFalse(post.get("dev_present"), post)
        self.assertFalse(post.get("test_present"), post)

        # 2. Caller environment overrides are preserved and restored.
        proc, calls, post = run_case(
            ["-CiBuild", "-ArchiveFile", str(archive_path)],
            {"CARGO_PROFILE_DEV_DEBUG": "2", "CARGO_PROFILE_TEST_DEBUG": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "2", rec)
            self.assertEqual(rec["test_debug"], "1", rec)
        self.assertTrue(post.get("dev_present"), post)
        self.assertEqual(post.get("dev"), "2", post)
        self.assertTrue(post.get("test_present"), post)
        self.assertEqual(post.get("test"), "1", post)

        # 3. -WithDebugInfo forces line-tables-only and restores original env in finally.
        proc, calls, post = run_case(
            ["-CiBuild", "-ArchiveFile", str(archive_path), "-WithDebugInfo"],
            {"CARGO_PROFILE_DEV_DEBUG": "0"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(calls)
        for rec in calls:
            self.assertEqual(rec["dev_debug"], "line-tables-only", rec)
            self.assertEqual(rec["test_debug"], "line-tables-only", rec)
        self.assertTrue(post.get("dev_present"), post)
        self.assertEqual(post.get("dev"), "0", post)
        self.assertFalse(post.get("test_present"), post)


if __name__ == "__main__":
    unittest.main()
