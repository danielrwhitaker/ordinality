"""Script-only --ci-static (--scope-linux-rust) behavior tests for scripts/check.sh."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path


class CheckShCiStaticScriptOnlyMixin:
    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_ci_static_script_only_runs_without_cargo_or_rustc_and_validates_flag(self) -> None:
        repo, bin_dir, target_dir, py_log = self._prepare_synthetic_repo()

        # Remove the cargo stub and build a clean PATH that has no cargo or rustc.
        cargo_stub = bin_dir / "cargo"
        if cargo_stub.exists():
            cargo_stub.unlink()

        no_rust_bin = self.tmp_root / "no-rust-bin"
        no_rust_bin.mkdir()
        for tool in ("bash", "sh", "env", "mktemp", "rm", "cat", "mkdir", "dirname", "find", "sort", "nproc", "getconf", "pgrep", "pkill", "uname", "sed", "tr", "chmod"):
            resolved = shutil.which(tool)
            if resolved:
                link = no_rust_bin / tool
                if not link.exists():
                    os.symlink(resolved, link)

        def run_sh(extra_args: list[str], *, fail_substr: str = "") -> subprocess.CompletedProcess[str]:
            if py_log.exists():
                py_log.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{no_rust_bin}"
            env["CARGO_TARGET_DIR"] = str(target_dir)
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_FAIL_ARG_SUBSTR"] = fail_substr
            env.pop("CI", None)
            return subprocess.run(
                ["bash", str(repo / "scripts" / "check.sh"), "--ci-static", *extra_args],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )

        # 1. --scope-linux-rust false succeeds with no cargo/rustc on PATH and runs non-Rust checks.
        for flag_args in (["--scope-linux-rust", "false"], ["--scope-linux-rust=false"]):
            with self.subTest(args=flag_args):
                proc = run_sh(flag_args)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                plain = re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout)
                self.assertIn("==> Rust static checks (skipped; --scope-linux-rust false)", plain)
                self.assertIn("Linux CI static checks passed.", plain)
                for skipped in (
                    "==> cargo build (pqvcs-build-firewall)",
                    "==> cargo metadata (shared static graph)",
                    "==> cargo clippy",
                    "==> cargo fmt --check",
                    "==> locked dependency qualification and build firewall",
                    "==> conformance suites (docs/m4)",
                    "==> conformance suites (docs/m7)",
                    "==> conformance suites (docs/m8 static)",
                    "==> parallel rustfmt helper unit tests",
                    "==> signing action tests (default profile)",
                    "==> cargo deny check",
                ):
                    self.assertNotIn(skipped, plain)
                for expected in (
                    "==> legacy naming guard",
                    "==> no #[path] attributes",
                    "==> wildcard re-export check",
                    "==> python import hygiene check",
                    "==> CLI mldsa-context cfg guard",
                    "==> file-size ratchet",
                    "==> visibility ratchet",
                    "==> M4 wire table check",
                    "==> M7 wire table check",
                    "==> conformance suites (docs/m5)",
                    "==> conformance suites (docs/m6)",
                    "==> M9 corpus, schema and byte-identical tests",
                    "==> context doc and snapshot drift check",
                    "==> artifact JSON Schema validation",
                    "==> static guardrail unit tests",
                    "==> documentation honesty check",
                    "==> prototype suite audit",
                    "==> experiment-2 harness self-test",
                ):
                    self.assertIn(expected, plain)

                records = [
                    json.loads(line)
                    for line in py_log.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertTrue(records)
                self.assertFalse(
                    any("scripts/check_fmt.py" in r["args"] or "scripts/test_check_fmt.py" in r["args"] for r in records),
                    f"Rust-coupled fmt scripts must not run when --scope-linux-rust false: {records}",
                )
                for rec in records:
                    self.assertEqual(rec["dont_write_bytecode"], "1")
                    self.assertEqual(rec["metadata_path"], "")
                    self.assertEqual(rec["parity_receipt"], "")
                    self.assertTrue(rec["wildcard_receipt"].endswith("wildcard-reexports.json"))
                    self.assertTrue(rec["python_imports_receipt"].endswith("python-imports.json"))

        # 2. Failure in a script-only Worker B step still flushes remaining non-Rust steps and exits non-zero.
        fail_proc = run_sh(["--scope-linux-rust", "false"], fail_substr="docs/m5")
        self.assertEqual(fail_proc.returncode, 17, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: conformance suites (docs/m5)", fail_proc.stdout)
        self.assertIn("==> experiment-2 harness self-test", fail_proc.stdout)
        self.assertNotIn("==> cargo deny check", fail_proc.stdout)
        self.assertNotIn("Linux CI static checks passed.", fail_proc.stdout)

        # 3. Omitted, empty, or invalid --scope-linux-rust values fail closed with exit 2.
        for bad_args in (
            ["--scope-linux-rust"],
            ["--scope-linux-rust", ""],
            ["--scope-linux-rust="],
            ["--scope-linux-rust", "invalid"],
            ["--scope-linux-rust=invalid"],
            ["--scope-linux-rust", "FALSE"],
        ):
            with self.subTest(bad_args=bad_args):
                bad_proc = run_sh(bad_args)
                self.assertEqual(bad_proc.returncode, 2, bad_proc.stdout + bad_proc.stderr)
                self.assertIn("--scope-linux-rust", bad_proc.stderr)
                self.assertFalse(py_log.exists(), f"invalid flag must not run checks: {bad_args}")

        # 4. --scope-linux-rust without --ci-static exits 2.
        bad_mode = subprocess.run(
            ["bash", str(repo / "scripts" / "check.sh"), "--scope-linux-rust", "false"],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad_mode.returncode, 2, bad_mode.stdout + bad_mode.stderr)
        self.assertIn("--scope-linux-rust", bad_mode.stderr)
