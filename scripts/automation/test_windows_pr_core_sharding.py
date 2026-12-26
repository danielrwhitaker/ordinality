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


def _write_stub_binary(bin_dir: Path, name: str, python_body: str) -> None:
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


def _job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


class WindowsPrCoreShardingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _run_check_ps1(
        self,
        bin_dir: Path,
        log_path: Path,
        ps1_args: list[str],
        *,
        ci_env: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["RUSTC_WRAPPER"] = ""
        if ci_env:
            env["CI"] = "true"
        else:
            env.pop("CI", None)
        return subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *ps1_args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_workflow_splits_windows_pr_core_into_build_and_lightweight_shards(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"^  windows_pr_core:\n", workflow_text, flags=re.MULTILINE),
            "legacy monolithic windows_pr_core job should be replaced by build + shard jobs",
        )

        build_body = _job_body(workflow_text, "windows_pr_core_build")
        self.assertIn("needs: [scope]", build_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            build_body,
        )
        self.assertIn("uses: ./actions/setup-rust-toolchain", build_body)
        self.assertIn("- name: Restore sccache cache", build_body)
        self.assertIn("- name: Save sccache cache", build_body)
        self.assertIn("- name: Restore packed Cargo registry cache", build_body)
        self.assertIn("- name: Restore AWS-LC static prefix cache", build_body)
        self.assertIn("- name: Restore target cache", build_body)
        self.assertIn("- name: Restore cargo-nextest cache", build_body)
        self.assertIn(
            './scripts/check.ps1 -CiBuild -CiPrCore -ArchiveFile "$env:RUNNER_TEMP\\windows-pr-core-archive.tar.zst" -TestListJson "$env:RUNNER_TEMP\\windows-pr-core-list.json"',
            build_body,
        )
        self.assertIn("name: windows-pr-core-archive", build_body)
        self.assertIn("${{ runner.temp }}/windows-pr-core-archive.tar.zst", build_body)
        self.assertIn("${{ runner.temp }}/windows-pr-core-list.json", build_body)
        self.assertIn("retention-days: 1", build_body)
        self.assertIn("compression-level: 0", build_body)

        shard_body = _job_body(workflow_text, "windows_pr_core_shard")
        self.assertIn("needs: [scope, windows_pr_core_build]", shard_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            shard_body,
        )
        self.assertIn("shard: [1, 2, 3]", shard_body)
        self.assertIn('RUSTC_WRAPPER: ""', shard_body)
        self.assertIn("PROPTEST_CASES: 32", shard_body)
        self.assertIn("- name: Restore cargo-nextest cache", shard_body)
        self.assertIn("cargo-nextest nextest --version", shard_body)
        self.assertIn("name: windows-pr-core-archive", shard_body)
        self.assertIn(
            './scripts/check.ps1 -CiPrCore -CiShard ${{ matrix.shard }} -CiShardCount 3 -ArchiveFile "$env:RUNNER_TEMP\\windows-pr-core-archive.tar.zst" -TestListJson "$env:RUNNER_TEMP\\windows-pr-core-list.json"',
            shard_body,
        )
        for forbidden_in_shard in (
            "setup-rust-toolchain",
            "Restore sccache cache",
            "Save sccache cache",
            "Configure sccache",
            "sccache-probe.ps1",
            "sccache --show-stats",
            "cargo-registry-packed",
            "aws-lc-prefix",
            "Restore target cache",
            "configure-windows-lld-link",
        ):
            self.assertNotIn(
                forbidden_in_shard,
                shard_body,
                f"windows_pr_core_shard must not run or restore {forbidden_in_shard}",
            )

        windows_gate = _job_body(workflow_text, "windows")
        self.assertIn("windows_pr_core_build", windows_gate)
        self.assertIn("windows_pr_core_shard", windows_gate)
        self.assertIn("WINDOWS_PR_CORE_BUILD_RESULT: ${{ needs.windows_pr_core_build.result }}", windows_gate)
        self.assertIn("WINDOWS_PR_CORE_SHARD_RESULT: ${{ needs.windows_pr_core_shard.result }}", windows_gate)

    def test_check_ps1_pr_core_archive_and_weighted_sharding_contracts(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        pr_core_text = (ROOT / "scripts" / "check-pr-core.ps1").read_text(encoding="utf-8")
        self.assertIn("$isPrCoreArchiveBuild = ($CiBuild -and $CiPrCore)", text)
        self.assertIn(
            "if (-not $isDeferred8WayArchiveShard -and -not $CiPrCore) {",
            text,
        )
        self.assertIn(
            '} elseif ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore -and -not $isDeferred8WayArchiveShard -and -not $hasPrecomputedFirewallGraph) {',
            text,
        )
        self.assertIn(
            'Step "cargo nextest archive (Windows PR core crates)" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs @prCorePackages @featureArgs }',
            pr_core_text,
        )
        self.assertIn(
            'Step "cargo nextest list (precomputed Windows PR core shard list)" {',
            pr_core_text,
        )
        self.assertIn(
            "Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads",
            pr_core_text,
        )
        self.assertNotIn(
            '$prCorePartitionArgs = @("--partition", "count:${CiShard}/${CiShardCount}")',
            text + pr_core_text,
        )

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_build_pr_core_creates_archive_and_test_list_without_preflight(self) -> None:
        bin_dir = self.tmp_root / "build_bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "build-invocations.jsonl"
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
                archive.write_bytes(b"stub-pr-core-archive")
                raise SystemExit(0)

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "list":
                print(json.dumps({
                    "rust-suites": {
                        "pqvcs-cli::cli_core_integration": {
                            "package-name": "pqvcs-cli",
                            "binary-id": "pqvcs-cli::cli_core_integration",
                            "status": "listed",
                            "testcases": {
                                "cli_git_import::imports_repo": {"filter-match": {"status": "matches"}},
                                "prop_git_export::skipped": {"filter-match": {"status": "mismatch"}},
                            },
                        }
                    }
                }))
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        archive_path = self.tmp_root / "pr-core.tar.zst"
        list_path = self.tmp_root / "pr-core-list.json"
        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-CiPrCore",
                "-ArchiveFile",
                str(archive_path),
                "-TestListJson",
                str(list_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file())
        self.assertTrue(list_path.is_file())
        self.assertNotIn("M7 offline isolation preflight probe", proc.stdout)
        self.assertNotIn("offline cargo metadata", proc.stdout)

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertIn("--zstd-level", invocations[0])
        self.assertEqual(invocations[0][invocations[0].index("--zstd-level") + 1], "1")
        self.assertEqual(invocations[1][:2], ["nextest", "list"])
        self.assertIn("not test(/prop_/)", invocations[1])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_pr_core_archive_shards_partition_all_tests_weighted_without_preflight(self) -> None:
        bin_dir = self.tmp_root / "shard_bin"
        bin_dir.mkdir()
        nextest_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            cfg_idx = args.index("--config-file")
            cfg_text = Path(args[cfg_idx + 1]).read_text(encoding="utf-8")
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"args": args, "config": cfg_text}) + "\\n")
            print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)

        archive_path = self.tmp_root / "pr-core.tar.zst"
        archive_path.write_bytes(b"stub-pr-core-archive")
        test_names = [
            "cli_git_import::case_a",
            "cli_git_import::case_b",
            "cli_git_import::case_c",
            "unit::fast_1",
            "unit::fast_2",
            "unit::fast_3",
        ]
        list_path = self.tmp_root / "pr-core-list.json"
        list_path.write_text(
            json.dumps(
                {
                    "rust-suites": {
                        "pqvcs-cli::cli_core_integration": {
                            "package-name": "pqvcs-cli",
                            "binary-id": "pqvcs-cli::cli_core_integration",
                            "status": "listed",
                            "testcases": {
                                name: {"filter-match": {"status": "matches"}}
                                for name in test_names
                            },
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        assigned: list[str] = []
        for shard in (1, 2, 3):
            log_path = self.tmp_root / f"shard-{shard}.jsonl"
            proc = self._run_check_ps1(
                bin_dir,
                log_path,
                [
                    "-CiPrCore",
                    "-CiShard",
                    str(shard),
                    "-CiShardCount",
                    "3",
                    "-ArchiveFile",
                    str(archive_path),
                    "-TestListJson",
                    str(list_path),
                ],
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(f"PR core shard {shard}/3 bin-packed:", proc.stdout)
            self.assertIn(
                "skipping offline cargo metadata check and M7 offline isolation preflight probe",
                proc.stdout,
            )
            self.assertNotIn("==> M7 offline isolation preflight probe", proc.stdout)
            self.assertNotIn("offline cargo metadata cache warm", proc.stdout)
            records = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(records), 1)
            for name in test_names:
                if f"test(={name})" in records[0]["config"]:
                    assigned.append(name)

        self.assertEqual(sorted(assigned), sorted(test_names))


if __name__ == "__main__":
    unittest.main()
