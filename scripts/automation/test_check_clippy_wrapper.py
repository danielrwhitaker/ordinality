"""Tests verifying cargo clippy bypasses RUSTC_WRAPPER without disabling sccache for other builds."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation import test_check_static_workers as _static_workers
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
except ModuleNotFoundError:
    import test_check_static_workers as _static_workers
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckShClippyWrapperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_bypasses_rustc_wrapper_for_clippy_only(self) -> None:
        helper = _static_workers.CheckShCiStaticBehaviorTest()
        helper.tmp_root = self.tmp_root
        repo, bin_dir, target_dir, py_log = helper._prepare_synthetic_repo()
        cargo_env_log = self.tmp_root / "cargo-wrapper-env.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_ENV_LOG"])
            entry = {
                "args": args,
                "rustc_wrapper": os.environ.get("RUSTC_WRAPPER"),
                "cargo_build_rustc_wrapper": os.environ.get("CARGO_BUILD_RUSTC_WRAPPER"),
            }
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\\n")

            target_dir = Path(os.environ["CARGO_TARGET_DIR"])
            debug_dir = target_dir / "debug"
            debug_dir.mkdir(parents=True, exist_ok=True)
            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                fw = debug_dir / "pqvcs-build-firewall"
                fw.write_text("#!/bin/sh\\necho 'firewall ok'\\n", encoding="utf-8")
                fw.chmod(0o755)
            elif args[:1] == ["build"] and "pqvcs-sign" in args:
                sign = debug_dir / "pqvcs-sign"
                sign.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                sign.chmod(0o755)
            elif args[:1] == ["test"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["STUB_PYTHON_LOG"] = str(py_log)
        env["STUB_CARGO_ENV_LOG"] = str(cargo_env_log)
        env["RUSTC_WRAPPER"] = "sccache"
        env["CARGO_BUILD_RUSTC_WRAPPER"] = "sccache"
        env.pop("CI", None)

        proc = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--ci-static"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        entries = [
            json.loads(line)
            for line in cargo_env_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        clippy_entries = [e for e in entries if e["args"][:1] == ["clippy"]]
        non_clippy_compile_entries = [e for e in entries if e["args"][:1] in (["build"], ["test"])]
        self.assertEqual(len(clippy_entries), 3, entries)
        self.assertTrue(non_clippy_compile_entries, entries)
        for rec in clippy_entries:
            self.assertEqual(rec["rustc_wrapper"], "", rec)
            self.assertEqual(rec["cargo_build_rustc_wrapper"], "", rec)
        for rec in non_clippy_compile_entries:
            self.assertEqual(rec["rustc_wrapper"], "sccache", rec)
            self.assertEqual(rec["cargo_build_rustc_wrapper"], "sccache", rec)


class CheckPs1ClippyWrapperTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def test_check_ps1_ci_static_clippy_bypasses_rustc_wrapper_and_restores_env(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        helper_start = text.index("    function Invoke-WithoutRustcWrapper(")
        ci_static_start = text.index("    if ($CiStatic) {\n", helper_start)
        worker_start = text.index("    if ($Worker) {\n", ci_static_start)
        helper_block = text[helper_start:ci_static_start]
        ci_static_block = text[ci_static_start:worker_start]

        self.assertIn('$env:RUSTC_WRAPPER = ""', helper_block)
        self.assertIn('$env:CARGO_BUILD_RUSTC_WRAPPER = ""', helper_block)
        self.assertIn("finally {", helper_block)
        self.assertIn("$env:RUSTC_WRAPPER = $prevRustcWrapper", helper_block)
        self.assertIn("$env:CARGO_BUILD_RUSTC_WRAPPER = $prevCargoBuildRustcWrapper", helper_block)

        self.assertIn('$clippyWrapperArgs = @("--config", "build.rustc-wrapper=\'\'")', ci_static_block)
        self.assertEqual(
            ci_static_block.count("Invoke-WithoutRustcWrapper { cargo clippy @clippyWrapperArgs "),
            3,
            ci_static_block,
        )
        self.assertIn("Invoke-AdapterLibTests", ci_static_block)
        self.assertNotIn("Invoke-WithoutRustcWrapper { Invoke-AdapterLibTests", ci_static_block)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_check_ps1_ci_static_clippy_clears_wrapper_and_preserves_sccache_for_adapter_tests(self) -> None:
        bin_dir = self.tmp_root / "clippy-bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "clippy-env-log.jsonl"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            entry = {
                "args": args,
                "rustc_wrapper": os.environ.get("RUSTC_WRAPPER", ""),
                "cargo_build_rustc_wrapper": os.environ.get("CARGO_BUILD_RUSTC_WRAPPER", ""),
            }
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\\n")
            if args[:1] == ["test"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
            raise SystemExit(0)
            """
        )
        sccache_stub = textwrap.dedent(
            """\
            import json
            import sys

            args = sys.argv[1:]
            if "--show-stats" in args:
                print(json.dumps({"effective_cache_mode": "local"}))
            elif "--version" in args:
                print("sccache 0.21.0")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "sccache", sccache_stub)

        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["RUSTC_WRAPPER"] = "sccache"
        env["CARGO_BUILD_RUSTC_WRAPPER"] = "sccache"
        env.pop("CI", None)

        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), "-CiStatic"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        entries = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        clippy_entries = [e for e in entries if e["args"][:1] == ["clippy"]]
        test_entries = [e for e in entries if e["args"][:1] == ["test"]]
        self.assertEqual(len(clippy_entries), 3, entries)
        self.assertEqual(len(test_entries), 1, entries)
        for rec in clippy_entries:
            self.assertIn("--config", rec["args"])
            self.assertIn("build.rustc-wrapper=''", rec["args"])
            self.assertEqual(rec["rustc_wrapper"], "", rec)
            self.assertEqual(rec["cargo_build_rustc_wrapper"], "", rec)
        expected_sccache = (
            bin_dir / ("sccache.cmd" if os.name == "nt" else "sccache")
        ).resolve()
        self.assertTrue(test_entries[0]["rustc_wrapper"], test_entries[0])
        self.assertEqual(
            Path(test_entries[0]["rustc_wrapper"]).resolve(),
            expected_sccache,
            test_entries[0],
        )
        self.assertEqual(
            test_entries[0]["cargo_build_rustc_wrapper"],
            "sccache",
            test_entries[0],
        )


if __name__ == "__main__":
    unittest.main()
