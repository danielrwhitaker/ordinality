#!/usr/bin/env python3
"""Unit tests for scripts/generate-firewall-graph.py and CI build ordering."""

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


def _extract_tree_scope(cmd: list[str]) -> str:
    prefix_idx = cmd.index("--prefix")
    for scope_name, (scope_args, _) in MOD.TREE_SCOPES.items():
        scope_list = list(scope_args)
        for i in range(len(cmd) - len(scope_list) + 1):
            if cmd[i : i + len(scope_list)] == scope_list:
                # Distinguish -no-dev/-no-build scopes from shorter prefix scopes.
                if scope_name in ("pqvcs-cli", "workspace") and "-e" in cmd[i + len(scope_list) : prefix_idx]:
                    continue
                return scope_name
    raise AssertionError(f"could not match tree scope in command: {cmd!r}")


def _fake_scope_tree_output(scope_name: str, scope_packages: tuple[str, ...]) -> str:
    lines = [
        "",
        "[build-dependencies]",
        "syn v2.0.99\tshould-not-match",
    ]
    for pkg in scope_packages:
        if "@" in pkg:
            name, version = pkg.split("@", 1)
            lines.append(f"{name} v{version}\tzeta")
            lines.append(f"{name} v{version}\t{scope_name}-{pkg} (*)")
            lines.append(f"{name} v{version} (proc-macro)\talpha  (*) ")
            lines.append(f"{name} v{version}\t{scope_name}-{pkg}")
        else:
            lines.append(f"{pkg} v0.1.0 (/workspace/crates/{pkg})\t")
            lines.append(f"{pkg} v0.1.0 (/workspace/crates/{pkg})\t (*)")
    return "\n".join(lines) + "\n"


class GenerateFirewallGraphTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo_root = Path(self.tmp.name) / "repo"
        self.repo_root.mkdir()
        self.lock_bytes = b'version = 4\n\n[[package]]\nname = "demo"\nversion = "0.1.0"\n'
        (self.repo_root / "Cargo.lock").write_bytes(self.lock_bytes)
        self.expected_lock_sha = hashlib.sha256(self.lock_bytes).hexdigest()

    def test_sequential_consolidated_queries_preserve_deterministic_json(self) -> None:
        active = 0
        peak_active = 0
        call_order: list[str] = []
        recorded_cmds: list[list[str]] = []
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal active, peak_active
            active += 1
            peak_active = max(peak_active, active)
            try:
                recorded_cmds.append(list(cmd))
                if cmd[1] == "metadata":
                    call_order.append("metadata")
                    return _completed(cmd, stdout=metadata_payload)

                self.assertEqual(cmd[1], "tree")
                self.assertNotIn("-i", cmd)
                self.assertIn("--prefix", cmd)
                self.assertEqual(cmd[cmd.index("--prefix") + 1], "none")
                self.assertIn("-f", cmd)
                self.assertEqual(cmd[cmd.index("-f") + 1], "{p}\t{f}")

                scope = _extract_tree_scope(cmd)
                call_order.append(scope)
                _, scope_packages = MOD.TREE_SCOPES[scope]
                return _completed(
                    cmd,
                    stdout=_fake_scope_tree_output(scope, scope_packages),
                )
            finally:
                active -= 1

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            bundle_a = MOD.generate_bundle(self.repo_root, [])
            first_order = list(call_order)
            call_order.clear()
            bundle_b = MOD.generate_bundle(self.repo_root, [])

        expected_order = ["metadata", *MOD.TREE_SCOPES.keys()]
        self.assertEqual(peak_active, 1)
        self.assertEqual(first_order, expected_order)
        self.assertEqual(call_order, expected_order)
        self.assertEqual(len(recorded_cmds), 2 * (1 + len(MOD.TREE_SCOPES)))
        self.assertEqual(
            list(bundle_a.keys()),
            [
                "schema_version",
                "cargo_lock_sha256",
                "workspace_root",
                "metadata_json",
                "tree_features",
            ],
        )
        tree_features = bundle_a["tree_features"]
        assert isinstance(tree_features, dict)
        self.assertEqual(list(tree_features.keys()), list(MOD.TREE_SCOPES.keys()))
        for scope_name, (_, scope_packages) in MOD.TREE_SCOPES.items():
            self.assertEqual(
                list(tree_features[scope_name].keys()),
                list(scope_packages),
            )
            for pkg in scope_packages:
                if "@" in pkg:
                    self.assertEqual(
                        tree_features[scope_name][pkg],
                        sorted({"alpha", f"{scope_name}-{pkg}", "zeta"}),
                    )
                else:
                    self.assertEqual(tree_features[scope_name][pkg], [])

        serialized_a = json.dumps(bundle_a, separators=(",", ":"))
        serialized_b = json.dumps(bundle_b, separators=(",", ":"))
        self.assertEqual(serialized_a, serialized_b)
        self.assertEqual(bundle_a["cargo_lock_sha256"], self.expected_lock_sha)

    def test_missing_package_in_scope_fails_closed(self) -> None:
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope = _extract_tree_scope(cmd)
            _, scope_packages = MOD.TREE_SCOPES[scope]
            if scope == "workspace":
                # Simulate Cargo.lock bumping syn@3.0.10 -> syn@3.0.11.
                lines = [
                    "syn v3.0.11\tdefault",
                    "rand v0.10.4\tstd",
                    "pqvcs-wire v0.1.0 (/workspace/crates/pqvcs-wire)\t",
                    "pqvcs-wire-proofs v0.1.0 (/workspace/crates/pqvcs-wire-proofs)\t",
                    "rustix v1.1.6\tstd",
                ]
                return _completed(cmd, stdout="\n".join(lines) + "\n")
            return _completed(cmd, stdout=_fake_scope_tree_output(scope, scope_packages))

        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with self.assertRaises(ValueError) as ctx:
                MOD.generate_bundle(self.repo_root, [])

        self.assertIn("workspace", str(ctx.exception))
        self.assertIn("syn@3.0.10", str(ctx.exception))

    def test_unix_only_packages_resolve_empty_on_windows_and_fail_closed_on_unix(
        self,
    ) -> None:
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_windows_run(
            cmd: list[str], **kwargs: object
        ) -> subprocess.CompletedProcess[str]:
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope = _extract_tree_scope(cmd)
            _, scope_packages = MOD.TREE_SCOPES[scope]
            non_unix_packages = tuple(
                pkg for pkg in scope_packages if pkg not in MOD.UNIX_ONLY_PACKAGES
            )
            return _completed(
                cmd,
                stdout=_fake_scope_tree_output(scope, non_unix_packages),
            )

        with (
            mock.patch.object(MOD.os, "name", "nt"),
            mock.patch.object(MOD.subprocess, "run", side_effect=fake_windows_run),
        ):
            bundle = MOD.generate_bundle(self.repo_root, [])

        tree_features = bundle["tree_features"]
        assert isinstance(tree_features, dict)
        for scope_name, (_, scope_packages) in MOD.TREE_SCOPES.items():
            for pkg in scope_packages:
                if pkg in MOD.UNIX_ONLY_PACKAGES:
                    self.assertEqual(tree_features[scope_name][pkg], [])
                elif "@" in pkg:
                    self.assertEqual(
                        tree_features[scope_name][pkg],
                        sorted({"alpha", f"{scope_name}-{pkg}", "zeta"}),
                    )
                else:
                    self.assertEqual(tree_features[scope_name][pkg], [])

        # On Windows, missing a cross-platform package still fails closed.
        with (
            mock.patch.object(MOD.os, "name", "nt"),
            self.assertRaises(ValueError) as win_ctx,
        ):
            MOD.parse_scope_tree_features(
                "workspace",
                MOD.TREE_SCOPES["workspace"][1],
                "rand v0.10.4\tstd\npqvcs-wire v0.1.0\t\npqvcs-wire-proofs v0.1.0\t\n",
                optional_packages=MOD.UNIX_ONLY_PACKAGES,
            )
        self.assertIn("syn@3.0.10", str(win_ctx.exception))
        self.assertNotIn("rustix@1.1.6", str(win_ctx.exception))

        # On Unix, missing rustix@1.1.6 still fails closed.
        with (
            mock.patch.object(MOD.os, "name", "posix"),
            mock.patch.object(MOD.subprocess, "run", side_effect=fake_windows_run),
            self.assertRaises(ValueError) as unix_ctx,
        ):
            MOD.generate_bundle(self.repo_root, [])
        self.assertIn("rustix@1.1.6", str(unix_ctx.exception))

    def test_locked_online_fallback_propagates_and_preserves_cargo_args(self) -> None:
        recorded_cmds: list[list[str]] = []
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            recorded_cmds.append(list(cmd))
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope = _extract_tree_scope(cmd)
            _, scope_packages = MOD.TREE_SCOPES[scope]
            if scope == "interim" and "--offline" in cmd:
                return _completed(cmd, returncode=101, stderr="offline cache miss")
            lines = []
            for pkg in scope_packages:
                if "@" in pkg:
                    name, version = pkg.split("@", 1)
                    lines.append(f"{name} v{version}\tdefault,std")
                else:
                    lines.append(f"{pkg} v0.1.0 (/workspace/crates/{pkg})\t")
            return _completed(cmd, stdout="\n".join(lines) + "\n")

        stderr_buf = io.StringIO()
        cargo_args = ["--config", "net.git-fetch-with-cli=true"]
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                bundle = MOD.generate_bundle(self.repo_root, cargo_args)

        tree_features = bundle["tree_features"]
        assert isinstance(tree_features, dict)
        self.assertEqual(tree_features["interim"]["rand@0.10.4"], ["default,std"])
        self.assertEqual(tree_features["interim"]["pqvcs-wire"], [])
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

    def test_generate_bundle_reports_stderr_and_exits_nonzero_on_tree_failure(self) -> None:
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})
        seen_scopes: list[str] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope = _extract_tree_scope(cmd)
            seen_scopes.append(scope)
            if scope == "workspace":
                return _completed(cmd, returncode=101, stderr="simulated tree failure")
            _, scope_packages = MOD.TREE_SCOPES[scope]
            return _completed(cmd, stdout=_fake_scope_tree_output(scope, scope_packages))

        stderr_buf = io.StringIO()
        with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
            with redirect_stderr(stderr_buf):
                with self.assertRaises(SystemExit) as ctx:
                    MOD.generate_bundle(self.repo_root, [])

        self.assertEqual(ctx.exception.code, 101)
        # Sequential execution stops at the failing scope (offline + online retry).
        self.assertEqual(seen_scopes, ["workspace", "workspace"])
        err_text = stderr_buf.getvalue()
        self.assertIn("generate-firewall-graph: command failed (101):", err_text)
        self.assertIn("simulated tree failure", err_text)

    def test_main_writes_bundle_atomically_and_forwards_cargo_args(self) -> None:
        out_path = self.repo_root / "out" / "firewall-graph.json"
        metadata_payload = json.dumps({"workspace_root": str(self.repo_root)})
        seen_cmds: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(cmd))
            if cmd[1] == "metadata":
                return _completed(cmd, stdout=metadata_payload)
            scope = _extract_tree_scope(cmd)
            _, scope_packages = MOD.TREE_SCOPES[scope]
            return _completed(cmd, stdout=_fake_scope_tree_output(scope, scope_packages))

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
        expected_queries = 1 + len(MOD.TREE_SCOPES)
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

    def test_check_ps1_ci_build_runs_firewall_graph_synchronously_after_archive(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        end = text.index("} elseif ($CiStatic) {")
        start = text.rindex("if ($CiBuild) {", 0, end)
        block = text[start:end]

        archive_idx = block.index('Step "cargo nextest archive"')
        script_idx = block.index("scripts/generate-firewall-graph.py")
        step_idx = block.index('Step "generate precomputed firewall graph"')

        self.assertLess(
            archive_idx,
            script_idx,
            "check.ps1 -CiBuild must invoke generate-firewall-graph.py after cargo nextest archive",
        )
        self.assertLess(
            archive_idx,
            step_idx,
            "check.ps1 -CiBuild must run Step 'generate precomputed firewall graph' after archive",
        )
        self.assertNotIn(".BeginInvoke()", block)
        self.assertNotIn(".EndInvoke(", block)
        self.assertNotIn("Write-BgStepResult", block)

    @unittest.skipUnless(
        os.name != "nt" and shutil.which("bash") is not None,
        "check.sh --ci-build subprocess ordering tests require POSIX bash",
    )
    def test_check_sh_ci_build_runs_firewall_graph_after_archive_and_propagates_failure(
        self,
    ) -> None:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        event_log = self.tmp_root / "events.log"

        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            mode = os.environ.get("STUB_MODE", "ok")
            log_path = Path(os.environ["STUB_EVENT_LOG"])

            def record(event: str) -> None:
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(event + "\\n")

            if args[:2] == ["nextest", "archive"]:
                record("archive_start")
                if mode == "archive_fail":
                    sys.stderr.write("simulated archive failure\\n")
                    record("archive_fail")
                    raise SystemExit(7)
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    archive = Path(args[idx + 1])
                    archive.parent.mkdir(parents=True, exist_ok=True)
                    archive.write_bytes(b"stub-archive")
                record("archive_end")
                raise SystemExit(0)

            if args[:1] == ["metadata"]:
                record("metadata")
                print(json.dumps({
                    "workspace_root": os.getcwd(),
                    "packages": [{"name": "pqvcs-kernel", "targets": [{"doctest": True}]}],
                }))
                raise SystemExit(0)

            if args[:1] == ["tree"]:
                record("tree")
                if mode == "graph_fail":
                    sys.stderr.write("stub tree exploded\\n")
                    raise SystemExit(42)
                for line in [
                    "syn v3.0.10\\tdefault",
                    "rand v0.10.4\\tstd",
                    "pqvcs-wire v0.1.0 (/workspace/crates/pqvcs-wire)\\t",
                    "pqvcs-wire-proofs v0.1.0 (/workspace/crates/pqvcs-wire-proofs)\\t (*)",
                    "rustix v1.1.6\\talloc,fs,process,std (*)",
                    "libc v0.2.191\\tdefault,std",
                ]:
                    print(line)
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
            for tool in ("bash", "sh", "dirname", "mkdir", "mktemp", "rm", "cat", "python3"):
                resolved = shutil.which(tool)
                if resolved:
                    os.symlink(resolved, clean_bin / tool)
            minimal_path = f"{bin_dir}:{clean_bin}"

        def run_check_sh(mode: str, suffix: str) -> subprocess.CompletedProcess[str]:
            event_log.unlink(missing_ok=True)
            env = {
                "PATH": minimal_path,
                "HOME": str(self.tmp_root),
                "RUNNER_TEMP": str(self.tmp_root),
                "STUB_MODE": mode,
                "STUB_EVENT_LOG": str(event_log),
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
        events = event_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(events[:3], ["archive_start", "archive_end", "metadata"])
        self.assertEqual(events[3:], ["tree"] * len(MOD.TREE_SCOPES))
        graph_file = self.tmp_root / "graph-ok.json"
        self.assertTrue(graph_file.is_file())
        parsed = json.loads(graph_file.read_text(encoding="utf-8"))
        self.assertEqual(parsed["schema_version"], "1")

        fail_proc = run_check_sh("graph_fail", "fail")
        self.assertNotEqual(fail_proc.returncode, 0, fail_proc.stdout + fail_proc.stderr)
        combined_fail = fail_proc.stdout + fail_proc.stderr
        self.assertIn("FAILED: generate precomputed firewall graph", combined_fail)
        self.assertIn("stub tree exploded", combined_fail)

        archive_fail_proc = run_check_sh("archive_fail", "archive-fail")
        self.assertNotEqual(
            archive_fail_proc.returncode,
            0,
            archive_fail_proc.stdout + archive_fail_proc.stderr,
        )
        archive_fail_events = event_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(archive_fail_events, ["archive_start", "archive_fail"])


if __name__ == "__main__":
    unittest.main()
