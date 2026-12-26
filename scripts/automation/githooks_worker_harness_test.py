import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import shell_path, write_executable
except ModuleNotFoundError:
    from githooks_test_support import shell_path, write_executable

ROOT = Path(__file__).resolve().parents[2]


class CheckShWorkerHarnessMixin:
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
