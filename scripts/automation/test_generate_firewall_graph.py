#!/usr/bin/env python3
"""Unit tests for scripts/generate-firewall-graph.py and CI build overlap."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate-firewall-graph.py"
CHECK_SH = REPO_ROOT / "scripts" / "check.sh"
CHECK_PS1 = REPO_ROOT / "scripts" / "check.ps1"

SPEC = importlib.util.spec_from_file_location("generate_firewall_graph", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


def _completed(
    cmd: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=cmd,
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def _extract_tree_scope_and_pkg(cmd: list[str]) -> tuple[str, str]:
    pkg_idx = cmd.index("-i") + 1
    pkg = cmd[pkg_idx]
    for scope_name, (scope_args, _) in MOD.TREE_SCOPES.items():
        scope_list = list(scope_args)
        for i in range(len(cmd) - len(scope_list) + 1):
            if cmd[i : i + len(scope_list)] == scope_list:
                # Distinguish -no-dev/-no-build scopes from shorter prefix scopes.
                if scope_name in ("pqvcs-cli", "workspace") and "-e" in cmd[i + len(scope_list) : pkg_idx]:
                    continue
                return scope_name, pkg
    raise AssertionError(f"could not match tree scope in command: {cmd!r}")


class GenerateFirewallGraphTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo_root = Path(self.tmp.name) / "repo"
        self.repo_root.mkdir()
        self.lock_bytes = b'version = 4\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\n'
        (self.repo_root / "Cargo.lock").write_bytes(self.lock_bytes)
        self.expected_lock_sha = hashlib.sha256(self.lock_bytes).hexdigest()

    def test_parallel_out_of_order_completion_preserves_deterministic_json(self) -> None:
        all_pairs = [
            (scope_name, pkg)
            for scope_name, (_, scope_packages) in MOD.TREE_SCOPES.items()
            for pkg in scope_packages
        ]
        total_queries = 1 + len(all_pairs)
        barrier = threading.Barrier(total_queries, timeout=5.0)
        lock = threading.Lock()
        active = 0
        peak_active = 0
        completion_order: list[str] = []

        # Reverse delays so the last scope/package finishes first and metadata finishes last.
        delays: dict[str, float] = {
            f"{scope_name}:{pkg}": idx * 0.005
            for idx, (scope_name, pkg) in enumerate(reversed(all_pairs))
        }
        delays["metadata"] = len(all_pairs) * 0.005
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal active, peak_active
            with lock:
                active += 1
                peak_active = max(peak_active, active)
            try:
                barrier.wait()
                if cmd[1] == "metadata":
                    key = "metadata"
                    time.sleep(delays[key])
                    with lock:
                        completion_order.append(key)
                    return _completed(cmd, stdout=metadata_payload)

                scope, pkg = _extract_tree_scope_and_pkg(cmd)
                key = f"{scope}:{pkg}"
                time.sleep(delays[key])
                with lock:
                    completion_order.append(key)
                stdout = f"zeta\n{scope}-{pkg}\nalpha\n{scope}-{pkg}\n"
                return _completed(cmd, stdout=stdout)
            finally:
                with lock:
                    active -= 1

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            bundle_a = MOD.generate_bundle(self.repo_root, [])
            completion_order.clear()
            bundle_b = MOD.generate_bundle(self.repo_root, [])

        self.assertEqual(peak_active, total_queries)
        self.assertEqual(list(bundle_a.keys()), [
            "schema_version",
            "cargo_lock_sha256",
            "workspace_root",
            "metadata_json",
            "tree_features",
        ])
        tree_features = bundle_a["tree_features"]
        assert isinstance(tree_features, dict)
        self.assertEqual(list(tree_features.keys()), list(MOD.TREE_SCOPES.keys()))
        for scope_name, (_, scope_packages) in MOD.TREE_SCOPES.items():
            self.assertEqual(
                list(tree_features[scope_name].keys()),
                list(scope_packages),
            )
            for pkg in scope_packages:
                self.assertEqual(
                    tree_features[scope_name][pkg],
                    sorted({"alpha", f"{scope_name}-{pkg}", "zeta"}),
                )

        serialized_a = json.dumps(bundle_a, separators=(",", ":"))
        serialized_b = json.dumps(bundle_b, separators=(",", ":"))
        self.assertEqual(serialized_a, serialized_b)
        self.assertEqual(bundle_a["cargo_lock_sha256"], self.expected_lock_sha)

    def test_locked_online_fallback_propagates_and_preserves_cargo_args(self) -> None:
        recorded_cmds: list[list[str]] = []
        lock = threading.Lock()
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            with lock:
                recorded_cmds.append(list(cmd))
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope, pkg = _extract_tree_scope_and_pkg(cmd)
            if scope == "interim" and pkg == "rand@0.10.4" and "--offline" in cmd:
                return _completed(cmd, returncode=101, stderr="offline cache miss")
            return _completed(cmd, stdout="default\nstd\n")

        stderr_buf = io.StringIO()
        cargo_args = ["--config", "net.git-fetch-with-cli=true"]
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                bundle = MOD.generate_bundle(self.repo_root, cargo_args)

        tree_features = bundle["tree_features"]
        assert isinstance(tree_features, dict)
        self.assertEqual(tree_features["interim"]["rand@0.10.4"], ["default", "std"])
        self.assertIn("retrying locked online", stderr_buf.getvalue())

        online_retries = [
            cmd for cmd in recorded_cmds if "tree" in cmd and "--offline" not in cmd
        ]
        self.assertEqual(len(online_retries), 1)
        retry_cmd = online_retries[0]
        self.assertIn("--locked", retry_cmd)
        self.assertIn("--config", retry_cmd)
        self.assertIn("net.git-fetch-with-cli=true", retry_cmd)

    def test_run_cargo_raises_structured_error_instead_of_system_exit(self) -> None:
        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            return _completed(cmd, returncode=101, stderr="locked failure detail")

        stderr_buf = io.StringIO()
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                with self.assertRaises(MOD.CargoCommandError) as ctx:
                    MOD.run_cargo(
                        self.repo_root,
                        [],
                        ["metadata", "--format-version", "1", "--locked", "--offline"],
                    )

        self.assertEqual(ctx.exception.returncode, 101)
        self.assertIn("locked failure detail", ctx.exception.stderr)
        self.assertNotIn("--offline", ctx.exception.cmd)

        # Also verify allow_online_fallback=False does not retry.
        calls = 0

        def fake_no_fallback(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal calls
            calls += 1
            return _completed(cmd, returncode=2, stderr="direct failure")

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_no_fallback):
            with self.assertRaises(MOD.CargoCommandError) as no_fb_ctx:
                MOD.run_cargo(
                    self.repo_root,
                    [],
                    ["tree", "--locked", "--offline"],
                    allow_online_fallback=False,
                )
        self.assertEqual(calls, 1)
        self.assertEqual(no_fb_ctx.exception.returncode, 2)

    def test_generate_bundle_reports_stderr_and_exits_nonzero_on_worker_failure(self) -> None:
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope, pkg = _extract_tree_scope_and_pkg(cmd)
            if scope == "workspace" and pkg == "pqvcs-wire":
                return _completed(cmd, returncode=101, stderr="simulated tree failure")
            return _completed(cmd, stdout="default\n")

        stderr_buf = io.StringIO()
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                with self.assertRaises(SystemExit) as ctx:
                    MOD.generate_bundle(self.repo_root, [])

        self.assertEqual(ctx.exception.code, 101)
        err_text = stderr_buf.getvalue()
        self.assertIn("generate-firewall-graph: command failed (101):", err_text)
        self.assertIn("simulated tree failure", err_text)

    def test_main_writes_bundle_atomically_and_forwards_cargo_args(self) -> None:
        out_path = self.repo_root / "out" / "firewall-graph.json"
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})
        seen_cmds: list[list[str]] = []
        lock = threading.Lock()

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            with lock:
                seen_cmds.append(list(cmd))
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            return _completed(cmd, stdout="default\n")

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            rc = MOD.main(
                [
                    "--output",
                    str(out_path),
                    "--repo-root",
                    str(self.repo_root),
                    "--cargo-arg=--config",
                    '--cargo-arg=build.rustc-wrapper=""',
                ]
            )

        self.assertEqual(rc, 0)
        self.assertTrue(out_path.is_file())
        raw = out_path.read_text(encoding="utf-8")
        self.assertTrue(raw.endswith("\n"))
        parsed = json.loads(raw)
        self.assertEqual(parsed["schema_version"], MOD.SCHEMA_VERSION)
        self.assertEqual(parsed["cargo_lock_sha256"], self.expected_lock_sha)
        self.assertEqual(list(out_path.parent.glob("*.tmp.*")), [])
        expected_queries = 1 + sum(len(pkgs) for _, pkgs in MOD.TREE_SCOPES.values())
        self.assertEqual(len(seen_cmds), expected_queries)
        for cmd in seen_cmds:
            self.assertIn("--config", cmd)
            self.assertIn('build.rustc-wrapper=""', cmd)

    def test_tree_scopes_include_target_libc_pass3_clippy_drift_check(self) -> None:
        self.assertIn("workspace-no-build", MOD.TREE_SCOPES)
        self.assertIn("interim-clippy", MOD.TREE_SCOPES)
        ws_args, ws_pkgs = MOD.TREE_SCOPES["workspace-no-build"]
        self.assertEqual(ws_args, ("--workspace", "-e", "no-build"))
        self.assertIn("libc@0.2.191", ws_pkgs)

        clippy_args, clippy_pkgs = MOD.TREE_SCOPES["interim-clippy"]
        self.assertEqual(
            clippy_args,
            (
                "-p",
                "pqvcs-kernel",
                "-p",
                "pqvcs-sign",
                "-p",
                "pqvcs-keystore",
                "--no-default-features",
                "-e",
                "no-build",
            ),
        )
        self.assertIn("libc@0.2.191", clippy_pkgs)


class CiBuildOverlapContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def test_check_ps1_ci_build_overlaps_firewall_graph_with_archive_and_cleans_up(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        start = text.index("if ($CiBuild) {")
        end = text.index("} elseif ($CiStatic) {", start)
        block = text[start:end]

        launch_idx = block.index("scripts/generate-firewall-graph.py")
        archive_idx = block.index('Step "cargo nextest archive"')
        flush_idx = block.index('Write-BgStepResult "generate precomputed firewall graph"')
        finally_idx = block.index("} finally {", flush_idx)

        self.assertLess(
            launch_idx,
            archive_idx,
            "check.ps1 -CiBuild must start generate-firewall-graph.py before cargo nextest archive",
        )
        self.assertLess(
            archive_idx,
            flush_idx,
            "check.ps1 -CiBuild must flush generate-firewall-graph.py via Write-BgStepResult after archive",
        )
        self.assertIn(".BeginInvoke()", block[launch_idx:archive_idx])
        self.assertIn(".EndInvoke(", block[archive_idx:flush_idx])
        self.assertIn(".Kill($true)", block[finally_idx:])

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "check.sh --ci-build subprocess overlap tests require POSIX bash",
    )
    def test_check_sh_ci_build_overlaps_and_propagates_firewall_graph_failure(self) -> None:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        overlap_marker = self.tmp_root / "graph-started"
        archive_saw_marker = self.tmp_root / "archive-saw-graph"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            mode = os.environ.get("STUB_MODE", "ok")

            if args[:2] == ["nextest", "archive"]:
                marker = Path(os.environ["STUB_OVERLAP_MARKER"])
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not marker.exists():
                    time.sleep(0.02)
                if marker.exists():
                    Path(os.environ["STUB_ARCHIVE_SAW_MARKER"]).write_text("yes", encoding="utf-8")
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    archive = Path(args[idx + 1])
                    archive.parent.mkdir(parents=True, exist_ok=True)
                    archive.write_bytes(b"stub-archive")
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                Path(os.environ["STUB_OVERLAP_MARKER"]).write_text("started", encoding="utf-8")
                print(json.dumps({
                    "workspace_root": os.getcwd(),
                    "packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}],
                }))
                raise SystemExit(0)

            if args[:1] == ["tree"]:
                if mode == "graph_fail":
                    sys.stderr.write("stub tree exploded\\n")
                    raise SystemExit(42)
                print("default")
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        minimal_path = f"{bin_dir}:/usr/bin:/bin"

        if shutil.which("zstd", path=minimal_path):
            clean_bin = self.tmp_root / "clean_bin"
            clean_bin.mkdir()
            for tool in ("bash", "sh", "dirname", "mkdir", "mktemp", "rm", "cat", "pgrep", "pkill", "kill", "python3"):
                resolved = shutil.which(tool)
                if resolved:
                    os.symlink(resolved, clean_bin / tool)
            minimal_path = f"{bin_dir}:{clean_bin}"

        def run_check_sh(mode: str, suffix: str) -> subprocess.CompletedProcess[str]:
            env = {
                "PATH": minimal_path,
                "HOME": str(self.tmp_root),
                "RUNNER_TEMP": str(self.tmp_root),
                "STUB_MODE": mode,
                "STUB_OVERLAP_MARKER": str(overlap_marker),
                "STUB_ARCHIVE_SAW_MARKER": str(archive_saw_marker),
            }
            return subprocess.run(
                [
                    "bash",
                    str(CHECK_SH),
                    "--ci-build",
                    "--archive-file",
                    str(self.tmp_root / f"archive-{suffix}.tar.zst"),
                    "--firewall-graph-json",
                    str(self.tmp_root / f"graph-{suffix}.json"),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )

        ok_proc = run_check_sh("ok", "ok")
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertTrue(
            archive_saw_marker.exists(),
            "expected generate-firewall-graph.py to overlap with cargo nextest archive",
        )
        graph_file = self.tmp_root / "graph-ok.json"
        self.assertTrue(graph_file.is_file())
        parsed = json.loads(graph_file.read_text(encoding="utf-8"))
        self.assertEqual(parsed["schema_version"], "1")

        overlap_marker.unlink(missing_ok=True)
        archive_saw_marker.unlink(missing_ok=True)
        fail_proc = run_check_sh("graph_fail", "fail")
        self.assertEqual(fail_proc.returncode, 42, fail_proc.stdout + fail_proc.stderr)
        self.assertIn("FAILED: generate precomputed firewall graph", fail_proc.stdout)
        self.assertIn("stub tree exploded", fail_proc.stdout)

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "check.sh --ci-build cleanup trap test requires POSIX bash",
    )
    def test_check_sh_ci_build_kills_background_graph_on_archive_failure(self) -> None:
        bin_dir = self.tmp_root / "bin_cleanup"
        bin_dir.mkdir()
        pid_file = self.tmp_root / "bg-cargo.pid"

        cargo_stub = textwrap.dedent(
            """\
            import os
            import sys
            import time
            from pathlib import Path

            args = sys.argv[1:]
            pid_file = Path(os.environ["STUB_BG_PID_FILE"])

            if args[:2] == ["nextest", "archive"]:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not pid_file.exists():
                    time.sleep(0.02)
                sys.stderr.write("simulated archive failure\\n")
                raise SystemExit(7)

            if args[:1] == ["metadata"]:
                pid_file.write_text(str(os.getpid()), encoding="utf-8")
                time.sleep(30.0)
                raise SystemExit(0)

            time.sleep(30.0)
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        clean_bin = self.tmp_root / "clean_bin_cleanup"
        clean_bin.mkdir()
        for tool in ("bash", "sh", "dirname", "mkdir", "mktemp", "rm", "cat", "pgrep", "pkill", "kill", "python3"):
            resolved = shutil.which(tool)
            if resolved:
                os.symlink(resolved, clean_bin / tool)

        env = {
            "PATH": f"{bin_dir}:{clean_bin}",
            "HOME": str(self.tmp_root),
            "RUNNER_TEMP": str(self.tmp_root),
            "STUB_BG_PID_FILE": str(pid_file),
        }
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                "bash",
                str(CHECK_SH),
                "--ci-build",
                "--archive-file",
                str(self.tmp_root / "archive-cleanup.tar.zst"),
                "--firewall-graph-json",
                str(self.tmp_root / "graph-cleanup.json"),
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        elapsed = time.monotonic() - t0
        self.assertNotEqual(proc.returncode, 0)
        self.assertLess(elapsed, 10.0, "check.sh should not wait for 30s background process")
        self.assertTrue(pid_file.exists(), "background metadata stub should have started")

        bg_pid = int(pid_file.read_text(encoding="utf-8").strip())
        alive = True
        for _ in range(25):
            try:
                os.kill(bg_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        self.assertFalse(alive, f"background cargo process {bg_pid} survived archive failure")


if __name__ == "__main__":
    unittest.main()
