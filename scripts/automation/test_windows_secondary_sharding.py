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

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
SCOPE_SCRIPT = ROOT / "scripts" / "ci-scope.sh"
BASH = shutil.which("bash") or "bash"


def _write_stub_binary(bin_dir: Path, name: str, python_body: str) -> Path:
    impl_path = bin_dir / f"{name}_stub.py"
    impl_path.write_text(python_body, encoding="utf-8")
    if os.name == "nt":
        wrapper = bin_dir / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{impl_path}" %*\r\n',
            encoding="utf-8",
        )
    else:
        wrapper = bin_dir / name
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{impl_path}" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
    return wrapper


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


def _job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


class CheckPs1SecondaryShardingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _run_check_ps1(
        self,
        bin_dir: Path,
        log_path: Path,
        ps1_args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["RUSTC_WRAPPER"] = ""
        env.pop("CI", None)
        return subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *ps1_args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_check_ps1_declares_secondary_lane_archive_build_and_sharding_contracts(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn(
            '$isSecondaryShardedLane = ($CiLane -eq "FaultTests" -or $CiLane -eq "NoDefaultTests")',
            text,
        )
        self.assertIn(
            '$isArchiveCapableLane = ($isSecondaryShardedLane -or $CiLane -eq "E5")',
            text,
        )
        self.assertIn('} elseif ($CiLane -eq "NoDefaultTests") {', text)
        self.assertIn(
            'Step "cargo nextest archive (no default features)" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs @interim --lib --test integration --test unit_backend --test backend_integration }',
            text,
        )
        self.assertIn(
            '$noDefaultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")',
            text,
        )
        self.assertIn(
            "cargo-nextest nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot @nextestProfileArgs @noDefaultPartitionArgs -E 'test(backend_)'",
            text,
        )
        self.assertIn(
            '$faultPartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")',
            text,
        )
        self.assertIn("$env:ORD_TEST_WORKERS = $faultTestWorkers", text)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_no_default_lane_binds_active_units_file_as_named_parameter(self) -> None:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "cargo-invocations.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "archive":
                idx = args.index("--archive-file")
                archive = Path(args[idx + 1])
                archive.parent.mkdir(parents=True, exist_ok=True)
                archive.write_bytes(b"stub-nextest-archive")
                raise SystemExit(0)

            if args and args[0] == "test" and "--message-format=json" in args:
                print(json.dumps({"reason": "build-finished", "success": True}))
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        archive_path = self.tmp_root / "no-default-archive.tar.zst"
        active_units_path = self.tmp_root / "no-default-active-units.jsonl"
        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-CiLane",
                "NoDefaultTests",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                str(active_units_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file())
        self.assertTrue(active_units_path.is_file())

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertIn("--no-default-features", invocations[0])
        self.assertIn("--message-format=json", invocations[1])
        self.assertIn("--no-default-features", invocations[1])

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_lane_no_default_archive_shard_runs_partition_via_cargo_nextest(self) -> None:
        bin_dir = self.tmp_root / "no_default_shard_bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "no-default-shard-invocations.jsonl"
        nextest_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(sys.argv[1:]) + "\\n")
            print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)
        archive_path = self.tmp_root / "no-default-shard.tar.zst"
        archive_path.write_bytes(b"stub-nextest-archive")

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiLane",
                "NoDefaultTests",
                "-CiShard",
                "2",
                "-CiShardCount",
                "2",
                "-ArchiveFile",
                str(archive_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 1, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "run"])
        self.assertIn("--archive-file", invocations[0])
        self.assertIn("--partition", invocations[0])
        self.assertIn("count:2/2", invocations[0])
        self.assertIn("test(backend_)", invocations[0])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_lane_e5_archive_runs_adapter_and_binary_conformance_without_cargo(self) -> None:
        bin_dir = self.tmp_root / "e5-bin"
        bin_dir.mkdir()
        cargo_log = self.tmp_root / "e5-cargo.jsonl"
        adapter_log = self.tmp_root / "e5-adapter.json"
        py_log = self.tmp_root / "e5-python.txt"
        archive_path = self.tmp_root / "windows-nextest-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")
        ord_name = "ord.exe" if os.name == "nt" else "ord"
        _write_stub_binary(
            bin_dir,
            "cargo",
            'import json, os, sys; from pathlib import Path\nPath(os.environ["STUB_CARGO_LOG"]).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")\nraise SystemExit(1)\n',
        )
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")
        adapter_stub = _write_stub_binary(
            bin_dir,
            "pqvcs-e5-test-adapter",
            textwrap.dedent(
                f"""\
                import json, os, sys
                from pathlib import Path
                args = sys.argv[1:]
                Path(os.environ["STUB_ADAPTER_LOG"]).write_text(json.dumps(args), encoding="utf-8")
                extract_dir = Path(args[args.index("--extract-to") + 1])
                ord_bin = extract_dir / "target" / "debug" / {ord_name!r}
                ord_bin.parent.mkdir(parents=True, exist_ok=True)
                ord_bin.write_bytes(b"stub-ord")
                raise SystemExit(0)
                """
            ),
        )
        _write_stub_binary(
            bin_dir,
            "python3",
            textwrap.dedent(
                """\
                import os, sys
                from pathlib import Path
                Path(os.environ["STUB_PY_LOG"]).write_text(
                    os.environ.get("ORD_M8_REPLAY_BIN", "") + "\\n" + " ".join(sys.argv[1:]),
                    encoding="utf-8",
                )
                raise SystemExit(0)
                """
            ),
        )
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(cargo_log)
        env["STUB_ADAPTER_LOG"] = str(adapter_log)
        env["STUB_PY_LOG"] = str(py_log)
        env["PQVCS_E5_TEST_ADAPTER_BIN"] = str(adapter_stub)
        env["RUSTC_WRAPPER"] = ""
        env.pop("CI", None)
        proc = subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), "-CiLane", "E5", "-ArchiveFile", str(archive_path)],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(cargo_log.exists(), "archive E5 lane must not invoke cargo")
        adapter_args = json.loads(adapter_log.read_text(encoding="utf-8"))
        self.assertIn("--e5-only", adapter_args)
        self.assertIn("--archive-file", adapter_args)
        self.assertIn("--extract-to", adapter_args)
        replay_lines = py_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(replay_lines[0].endswith(ord_name), replay_lines)
        self.assertIn("docs/m8/test_qualification_cases.py", replay_lines[1])


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class WindowsSecondaryScopeAndGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _init_workspace_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        repo.mkdir()
        _git(repo, "init")
        _git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
        _git(repo, "config", "user.name", "Scope Test")
        _git(repo, "config", "user.email", "scope-test@example.invalid")
        _git(repo, "config", "commit.gpgsign", "false")
        shutil.copy2(ROOT / "Cargo.toml", repo / "Cargo.toml")
        for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
            rel_dir = manifest.parent.relative_to(ROOT)
            dest_dir = repo / rel_dir
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest, dest_dir / "Cargo.toml")
            if (manifest.parent / "src" / "lib.rs").is_file():
                src_dir = dest_dir / "src"
                src_dir.mkdir(parents=True, exist_ok=True)
                (src_dir / "lib.rs").write_text("// stub\n", encoding="utf-8")
        _git(repo, "add", "Cargo.toml", "crates")
        _git(repo, "commit", "-m", "workspace manifests")
        return repo, _git(repo, "rev-parse", "HEAD")

    def test_ci_scope_emits_windows_secondary_lane_flags(self) -> None:
        repo, base = self._init_workspace_repo()
        cases = (
            ("none_enabled", "crates/pqvcs-server-sim/tests/pr545.rs", [], "false", "false"),
            ("e5_only", "crates/pqvcs-server-ops/src/lib.rs", [], "false", "false"),
            (
                "no_default_only",
                "crates/pqvcs-sign/src/lib.rs",
                ["NoDefaultTests"],
                "false",
                "true",
            ),
            (
                "fault_and_no_default",
                "crates/pqvcs-cli/src/main.rs",
                ["NoDefaultTests", "FaultTests"],
                "true",
                "true",
            ),
        )
        for idx, (label, rel_path, expected_lanes, expected_fault, expected_no_default) in enumerate(cases):
            with self.subTest(case=label):
                _git(repo, "checkout", "-B", f"win-sec-shards-{idx}", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"// change {label}\n", encoding="utf-8")
                _git(repo, "add", rel_path)
                _git(repo, "commit", "-m", label)
                head = _git(repo, "rev-parse", "HEAD")

                output_file = self.tmp_root / f"gh-out-{idx}.txt"
                output_file.write_text("", encoding="utf-8")
                env = os.environ.copy()
                env.update(
                    {
                        "GITHUB_OUTPUT": str(output_file),
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    }
                )
                proc = subprocess.run(
                    [BASH, SCOPE_SCRIPT.as_posix(), "--mode", "check"],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = _parse_kv(output_file.read_text(encoding="utf-8"))
                self.assertEqual(json.loads(out["windows_secondary_lanes"]), expected_lanes)
                self.assertEqual(out["fault"], expected_fault)
                self.assertEqual(out["no_default"], expected_no_default)
                self.assertNotIn("windows_secondary_build_lanes", out)
                self.assertNotIn("windows_secondary_shards", out)

    def test_windows_secondary_workflow_topology_and_gate_cases(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        fault_build = _job_body(workflow_text, "windows_secondary_fault_build")
        self.assertIn("name: check (windows FaultTests build)", fault_build)
        self.assertIn("needs: [scope]", fault_build)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            fault_build,
        )
        self.assertIn("name: windows-FaultTests-archive", fault_build)
        self.assertIn("retention-days: 1", fault_build)
        self.assertIn("compression-level: 0", fault_build)
        self.assertIn(
            "key: rust-target-FaultTests-${{ runner.os }}-${{ runner.arch }}-",
            fault_build,
        )
        self.assertIn(
            'run: ./scripts/check.ps1 -CiBuild -CiLane FaultTests -ArchiveFile "$env:RUNNER_TEMP\\windows-FaultTests-archive.tar.zst" -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
            fault_build,
        )
        self.assertIn("steps.prune_target_cache.outputs.should_save == 'true'", fault_build)
        fault_upload_match = re.search(
            r"^      - name: Upload Windows FaultTests nextest archive\n(.*?)(?=^      - |\Z)",
            fault_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(fault_upload_match)
        assert fault_upload_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            fault_upload_match.group(1),
        )

        fault_shard = _job_body(workflow_text, "windows_secondary_fault_shard")
        self.assertIn("name: check (windows FaultTests shard ${{ matrix.shard }}/2)", fault_shard)
        self.assertIn("needs: [scope, windows_secondary_fault_build]", fault_shard)
        self.assertNotIn("windows_secondary_no_default_build", fault_shard)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            fault_shard,
        )
        self.assertIn("shard: [1, 2]", fault_shard)
        self.assertIn("name: windows-FaultTests-archive", fault_shard)
        self.assertIn(
            'run: ./scripts/check.ps1 -CiLane FaultTests -CiShard ${{ matrix.shard }} -CiShardCount 2 -ArchiveFile "$env:RUNNER_TEMP\\windows-FaultTests-archive.tar.zst"',
            fault_shard,
        )
        self.assertNotIn("Swatinem/rust-cache", fault_shard)
        self.assertNotIn("./actions/setup-rust-toolchain", fault_shard)

        no_default_build = _job_body(workflow_text, "windows_secondary_no_default_build")
        self.assertIn("name: check (windows NoDefaultTests build)", no_default_build)
        self.assertIn("needs: [scope]", no_default_build)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            no_default_build,
        )
        self.assertIn("name: windows-NoDefaultTests-archive", no_default_build)
        self.assertIn("retention-days: 1", no_default_build)
        self.assertIn("compression-level: 0", no_default_build)
        self.assertIn(
            "key: rust-target-NoDefaultTests-${{ runner.os }}-${{ runner.arch }}-",
            no_default_build,
        )
        self.assertIn(
            'run: ./scripts/check.ps1 -CiBuild -CiLane NoDefaultTests -ArchiveFile "$env:RUNNER_TEMP\\windows-NoDefaultTests-archive.tar.zst" -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
            no_default_build,
        )
        self.assertIn("steps.prune_target_cache.outputs.should_save == 'true'", no_default_build)
        no_default_upload_match = re.search(
            r"^      - name: Upload Windows NoDefaultTests nextest archive\n(.*?)(?=^      - |\Z)",
            no_default_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(no_default_upload_match)
        assert no_default_upload_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            no_default_upload_match.group(1),
        )

        no_default_shard = _job_body(workflow_text, "windows_secondary_no_default_shard")
        self.assertIn("name: check (windows NoDefaultTests shard 1/1)", no_default_shard)
        self.assertIn("needs: [scope, windows_secondary_no_default_build]", no_default_shard)
        self.assertNotIn("windows_secondary_fault_build", no_default_shard)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            no_default_shard,
        )
        self.assertIn("name: windows-NoDefaultTests-archive", no_default_shard)
        self.assertIn(
            'run: ./scripts/check.ps1 -CiLane NoDefaultTests -CiShard 1 -CiShardCount 1 -ArchiveFile "$env:RUNNER_TEMP\\windows-NoDefaultTests-archive.tar.zst"',
            no_default_shard,
        )
        self.assertNotIn("Swatinem/rust-cache", no_default_shard)
        self.assertNotIn("./actions/setup-rust-toolchain", no_default_shard)

        prune_body = _job_body(workflow_text, "prune_target_caches")
        self.assertNotIn("windows_e5", prune_body)
        self.assertIn("windows_secondary_fault_build", prune_body)
        self.assertIn("windows_secondary_no_default_build", prune_body)
        self.assertNotIn("windows_secondary_build", prune_body)

        gate_body = _job_body(workflow_text, "windows")
        gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match)
        assert gate_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_match.group(1).splitlines()
        )

        base_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_WINDOWS_RUST": "true",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "SCOPE_DOCTEST": "false",
            "WINDOWS_SECONDARY_LANES": "[]",
            "WINDOWS_BUILD_RESULT": "success",
            "WINDOWS_STATIC_RESULT": "success",
            "WINDOWS_E5_RESULT": "skipped",
            "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
            "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SHARD_RESULT": "success",
            "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped",
        }
        cases = (
            (
                "no_default_only_succeeded_passes",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "no_default_only_shard_failed_fails",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "failure",
                },
                1,
            ),
            (
                "no_default_only_disabled_fault_build_failed_fails",
                {
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "failure",
                },
                1,
            ),
            (
                "fault_and_e5_all_succeeded_passes",
                {
                    "SCOPE_FAULT": "true",
                    "SCOPE_E5": "true",
                    "WINDOWS_E5_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "fault_only_shard_failed_fails",
                {
                    "SCOPE_FAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "failure",
                },
                1,
            ),
            (
                "fault_only_disabled_no_default_shard_cancelled_fails",
                {
                    "SCOPE_FAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "cancelled",
                },
                1,
            ),
            (
                "both_lanes_enabled_succeeded_passes",
                {
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "disabled_but_secondary_fault_build_failed_fails",
                {
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "failure",
                },
                1,
            ),
            (
                "disabled_but_secondary_no_default_build_failed_fails",
                {
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "failure",
                },
                1,
            ),
            (
                "standard_pr_skips_secondary_build_and_shard_passes",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "skipped",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "cache_pruning_pr_runs_secondary_build_and_skips_secondary_shard_passes",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "cache_pruning_pr_fails_when_secondary_build_skipped",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "SCOPE_FAULT": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "full_ci_pr_requires_secondary_build_and_shard_fails_when_skipped",
                {
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "SCOPE_FAULT": "true",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "success",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "draft_pr_skips_all_secondary_jobs_passes",
                {
                    "SCOPE_SKIP": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
        )
        for label, overrides, expected_rc in cases:
            with self.subTest(gate_case=label):
                env = os.environ.copy()
                env.update(base_env)
                env.update(overrides)
                proc = subprocess.run(
                    [BASH, "-e", "-c", gate_script],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    expected_rc,
                    f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )


if __name__ == "__main__":
    unittest.main()
