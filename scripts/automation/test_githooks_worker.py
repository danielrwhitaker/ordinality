"""scripts/check.sh worker manifest and fail-closed tests."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        ROOT,
        ZERO_OID,
        assert_shared_deps_metadata,
        cargo_stub_script,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        GitHooksTestBase,
        ROOT,
        ZERO_OID,
        assert_shared_deps_metadata,
        cargo_stub_script,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )


class CheckShWorkerHooksTest(GitHooksTestBase):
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
            cargo_stub_script(
                log_env="WORKER_TEST_CARGO_LOG",
                real_cargo_metadata=real_cargo,
                nextest_ok=True,
            ),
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
            env["CARGO_TARGET_DIR"] = str(self.tmp_root / "worker_target")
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
        self.assertTrue(any("clippy --locked --workspace --lib --bins --tests --examples" in c for c in cargo_calls), cargo_calls)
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
            "clippy --locked -p pqvcs-server-ops --lib --bins --tests --examples -- -D warnings",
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
            "clippy --locked -p pqvcs-kernel --lib --bins --tests --examples -- -D warnings",
            calls,
        )
        self.assertTrue(any("--features fault-injection" in c for c in calls), calls)
        no_default_calls = [c for c in calls if "--no-default-features" in c]
        self.assertEqual(len(no_default_calls), 1, calls)
        self.assertIn(
            "clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test integration_prop --test integration_unit_backend --test integration_unit_core -- -D warnings",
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
            "clippy --locked -p pqvcs-server-ops --lib --bins --tests --examples -- -D warnings",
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


if __name__ == "__main__":
    unittest.main()
