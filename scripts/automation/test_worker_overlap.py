"""Tests for worker static-check overlap with clippy and ORD_WORKER_SKIP_NAMING_GUARD gating."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        get_template_fixture,
        git,
        shell_path,
        write_executable,
        write_text,
    )
    from scripts.automation.harness_helpers import write_stub_binary
except ModuleNotFoundError:
    from githooks_test_support import (
        get_template_fixture,
        git,
        shell_path,
        write_executable,
        write_text,
    )
    from harness_helpers import write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
PRE_PUSH = ROOT / ".githooks" / "pre-push"
NOREPLY_EMAIL = "12345+hook-test@users.noreply.github.com"
PINNED_SHA = "a" * 40


def _extract_block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


class WorkerOverlapContractTests(unittest.TestCase):
    def test_check_sh_worker_mode_overlaps_static_checks_with_clippy_and_gates_naming_guard(self) -> None:
        text = CHECK_SH.read_text(encoding="utf-8")
        worker_block = _extract_block(
            text,
            "if (( ${#worker_tests[@]} )); then",
            'local_static_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"',
        )
        self.assertIn("ORD_WORKER_SKIP_NAMING_GUARD", worker_block)
        self.assertIn("export PYTHONDONTWRITEBYTECODE=1", worker_block)
        self.assertIn('kill_pid_tree "$pid"', worker_block)
        self.assertIn("trap 'cleanup_worker_static; exit 130' INT", worker_block)
        self.assertIn("trap 'cleanup_worker_static; exit 143' TERM", worker_block)

        launched = re.findall(r'bg_pool_launch\s+"[^"]+"\s+"\$worker_tmp/([a-z0-9_]+)"', worker_block)
        flushed = re.findall(r'flush_bg_step\s+"[^"]+"\s+"\$worker_tmp/([a-z0-9_]+)"', worker_block)
        self.assertTrue(launched, "expected background steps in --worker")
        self.assertEqual(set(launched), set(flushed) - {"metadata"}, "every launched --worker step must be paired with a flush_bg_step")
        self.assertIn("visibility_ratchet", launched)

        bg_launch_pos = worker_block.index("worker_bg_pid=$!")
        clippy_pos = worker_block.index('step_rc "cargo clippy"')
        wait_pos = worker_block.index('wait "$worker_bg_pid"')
        nextest_pos = worker_block.index('step_tests "worker: targeted nextest"')
        self.assertLess(bg_launch_pos, clippy_pos, "static checks must launch before cargo clippy")
        self.assertLess(clippy_pos, wait_pos, "cargo clippy must run before waiting on background static checks")
        self.assertLess(wait_pos, nextest_pos, "static checks must be waited on and flushed before cargo nextest")

    def test_pre_push_exports_skip_naming_guard_only_after_run_naming_guard(self) -> None:
        pre_push_text = PRE_PUSH.read_text(encoding="utf-8")
        unset_pos = pre_push_text.index("unset ORD_WORKER_SKIP_NAMING_GUARD")
        run_pos = pre_push_text.index("run_naming_guard_cmd", unset_pos)
        flush_pos = pre_push_text.index('flush_bg_step "naming hygiene guard"', run_pos)
        exit_pos = pre_push_text.index('exit "$hygiene_rc"', flush_pos)
        export_pos = pre_push_text.index("export ORD_WORKER_SKIP_NAMING_GUARD=1", exit_pos)
        self.assertLess(unset_pos, run_pos)
        self.assertLess(run_pos, flush_pos)
        self.assertLess(flush_pos, exit_pos)
        self.assertLess(exit_pos, export_pos)


class WorkerOverlapBehaviorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _init_check_sh_repo(self, name: str) -> Path:
        repo = self.tmp_root / name
        (repo / "scripts").mkdir(parents=True)
        check_sh_copy = repo / "scripts" / "check.sh"
        shutil.copy2(CHECK_SH, check_sh_copy)
        check_sh_copy.chmod(0o755)
        (repo / "scripts" / "cargo-env.sh").write_text("restore_sparse_registry_config() { :; }\n", encoding="utf-8")
        return repo

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_worker_overlaps_static_with_clippy_propagates_failures_and_skips_naming_guard(self) -> None:
        repo = self._init_check_sh_repo("worker-overlap")
        bin_dir = self.tmp_root / "worker-overlap-bin"
        bin_dir.mkdir()
        py_log = self.tmp_root / "worker-overlap-py.jsonl"
        cargo_log = self.tmp_root / "worker-overlap-cargo.jsonl"
        clippy_marker = self.tmp_root / "clippy-started.marker"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_CARGO_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            if args[:1] == ["metadata"]:
                print("{}")
                raise SystemExit(0)

            if args[:1] == ["build"] and "pqvcs-build-firewall" in args:
                target_dir = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug"
                target_dir.mkdir(parents=True, exist_ok=True)
                fw_path = target_dir / "pqvcs-build-firewall"
                fw_path.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
                fw_path.chmod(0o755)
                raise SystemExit(0)

            if args[:1] == ["clippy"]:
                marker = os.environ.get("STUB_CLIPPY_MARKER", "")
                if marker:
                    Path(marker).write_text("started\\n", encoding="utf-8")
                if os.environ.get("STUB_FAIL_CLIPPY") == "1":
                    print("simulated clippy failure", file=sys.stderr)
                    raise SystemExit(101)

            if args[:1] == ["nextest"]:
                print("1 passed")
            raise SystemExit(0)
            """
        )

        python_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            with Path(os.environ["STUB_PYTHON_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"args": args}) + "\\n")

            joined = " ".join(args)
            if args[:1] == ["scripts/check-visibility-ratchet.py"] and os.environ.get("STUB_REQUIRE_CLIPPY_OVERLAP") == "1":
                marker = Path(os.environ["STUB_CLIPPY_MARKER"])
                deadline = time.monotonic() + 5.0
                while not marker.exists():
                    if time.monotonic() >= deadline:
                        print("ERROR: cargo clippy did not start while visibility ratchet was running", file=sys.stderr)
                        raise SystemExit(91)
                    time.sleep(0.02)
                print("overlap verified: clippy started concurrently with visibility ratchet")
                raise SystemExit(0)

            fail_substr = os.environ.get("STUB_FAIL_ARG_SUBSTR", "")
            if fail_substr and fail_substr in joined:
                print(f"simulated static failure for: {joined}", file=sys.stderr)
                raise SystemExit(19)

            if args[:1] == ["scripts/automation/review_check.py"]:
                raise SystemExit(0)

            print(f"stub python ok: {joined}")
            raise SystemExit(0)
            """
        )

        write_stub_binary(bin_dir, "cargo", cargo_stub)
        write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        write_stub_binary(bin_dir, "python3", python_stub)

        def run_worker(
            extra_env: dict[str, str] | None = None,
        ) -> tuple[subprocess.CompletedProcess[str], list[list[str]], list[list[str]]]:
            for p in (py_log, cargo_log, clippy_marker):
                if p.exists():
                    p.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["STUB_PYTHON_LOG"] = str(py_log)
            env["STUB_CARGO_LOG"] = str(cargo_log)
            env["STUB_CLIPPY_MARKER"] = str(clippy_marker)
            env.pop("ORD_WORKER_CHANGED_FILES_FILE", None)
            env.pop("ORD_WORKER_NEEDS_DEPS", None)
            env.pop("ORD_WORKER_SKIP_NAMING_GUARD", None)
            env.pop("CI", None)
            if extra_env:
                env.update(extra_env)
            proc = subprocess.run(
                ["bash", str(repo / "scripts" / "check.sh"), "--worker", "-p", "pqvcs-server-ops"],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
            )
            py_calls = (
                [json.loads(line)["args"] for line in py_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                if py_log.exists()
                else []
            )
            cargo_calls = (
                [json.loads(line) for line in cargo_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                if cargo_log.exists()
                else []
            )
            return proc, py_calls, cargo_calls

        # 1. Prove cargo clippy starts concurrently with visibility ratchet (no pre-clippy barrier).
        ok_proc, py_calls, cargo_calls = run_worker({"STUB_REQUIRE_CLIPPY_OVERLAP": "1"})
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("overlap verified: clippy started concurrently with visibility ratchet", ok_proc.stdout)
        self.assertTrue(any(c[:1] == ["scripts/naming-guard.py"] for c in py_calls), py_calls)
        self.assertTrue(any(c[:1] == ["nextest"] for c in cargo_calls), cargo_calls)

        # 2. Static check failure flushes deterministic logs and exits non-zero before nextest.
        static_fail, _, static_fail_cargo = run_worker({"STUB_FAIL_ARG_SUBSTR": "check-no-path-attrs.py"})
        self.assertEqual(static_fail.returncode, 19, static_fail.stdout + static_fail.stderr)
        self.assertIn("FAILED: no #[path] attributes", static_fail.stdout)
        self.assertIn("==> visibility ratchet", static_fail.stdout)
        self.assertFalse(any(c[:1] == ["nextest"] for c in static_fail_cargo), static_fail_cargo)

        # 3. Clippy failure flushes background static logs and exits non-zero before nextest.
        clippy_fail, _, clippy_fail_cargo = run_worker({"STUB_FAIL_CLIPPY": "1"})
        self.assertEqual(clippy_fail.returncode, 101, clippy_fail.stdout + clippy_fail.stderr)
        self.assertIn("FAILED: cargo clippy", clippy_fail.stdout)
        self.assertIn("==> visibility ratchet", clippy_fail.stdout)
        self.assertFalse(any(c[:1] == ["nextest"] for c in clippy_fail_cargo), clippy_fail_cargo)

        # 4. ORD_WORKER_SKIP_NAMING_GUARD=1 skips scripts/naming-guard.py without breaking other checks.
        skip_proc, skip_py, _ = run_worker({"ORD_WORKER_SKIP_NAMING_GUARD": "1"})
        self.assertEqual(skip_proc.returncode, 0, skip_proc.stdout + skip_proc.stderr)
        self.assertFalse(any(c[:1] == ["scripts/naming-guard.py"] for c in skip_py), skip_py)
        self.assertIn("legacy naming guard (skipped; already verified by pre-push)", skip_proc.stdout)

    @unittest.skipUnless(
        shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
        "pre-push integration test requires git, sh, and bash",
    )
    def test_pre_push_exports_ord_worker_skip_naming_guard_to_worker(self) -> None:
        _, _, _, template_hook_repo, _ = get_template_fixture(NOREPLY_EMAIL, PINNED_SHA)
        repo = self.tmp_root / "hook-repo"
        shutil.copytree(template_hook_repo, repo)

        write_text(
            repo / "crates" / "pqvcs-server-ops" / "Cargo.toml",
            '[package]\nname = "pqvcs-server-ops"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(
            repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs",
            "pub fn initial() {}\n",
        )
        git(repo, "add", ".")
        git(repo, "commit", "-m", "add sample crate")
        base_sha = git(repo, "rev-parse", "HEAD")

        write_text(
            repo / "crates" / "pqvcs-server-ops" / "src" / "lib.rs",
            "pub fn updated() {}\n",
        )
        git(repo, "add", "crates/pqvcs-server-ops/src/lib.rs")
        git(repo, "commit", "-m", "update crate lib")
        head_sha = git(repo, "rev-parse", "HEAD")

        env_log = self.tmp_root / "worker_skip_env.log"
        stub_body = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'printf \'SKIP_NAMING_GUARD=%s\\n\' "${ORD_WORKER_SKIP_NAMING_GUARD-<unset>}" > "$HOOK_TEST_WORKER_ENV_LOG"\n'
            "exit 0\n"
        )
        write_executable(repo / "scripts" / "check.sh", stub_body)
        bin_dir = self.tmp_root / "hook-bin"
        bin_dir.mkdir()
        write_executable(bin_dir / "pwsh", stub_body)

        env = os.environ.copy()
        env.pop("OS", None)
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["HOOK_TEST_WORKER_ENV_LOG"] = shell_path(env_log)

        res = subprocess.run(
            [shutil.which("sh") or "sh", ".githooks/pre-push", "origin"],
            cwd=repo,
            env=env,
            input=f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n",
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(env_log.read_text(encoding="utf-8").strip(), "SKIP_NAMING_GUARD=1")


if __name__ == "__main__":
    unittest.main()
