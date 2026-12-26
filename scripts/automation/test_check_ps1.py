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
    from scripts.automation.check_ps1_fault_workers_test import CheckPs1FaultWorkersMixin
    from scripts.automation.check_ps1_partitioner_test import CheckPs1PartitionerModelingMixin
    from scripts.automation.check_ps1_worker_mode_test import CheckPs1WorkerModeMixin
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary
except ModuleNotFoundError:
    from check_ps1_fault_workers_test import CheckPs1FaultWorkersMixin
    from check_ps1_partitioner_test import CheckPs1PartitionerModelingMixin
    from check_ps1_worker_mode_test import CheckPs1WorkerModeMixin
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
PRUNE_SCRIPT = ROOT / "scripts" / "prune-target-cache.py"


class CheckPs1ActiveUnitsTest(
    CheckPs1WorkerModeMixin,
    CheckPs1FaultWorkersMixin,
    unittest.TestCase,
):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _install_cargo_stubs(self) -> tuple[Path, Path]:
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
                if "--archive-file" in args:
                    idx = args.index("--archive-file")
                    if idx + 1 < len(args):
                        archive = Path(args[idx + 1])
                        archive.parent.mkdir(parents=True, exist_ok=True)
                        archive.write_bytes(b"stub-nextest-archive")
                raise SystemExit(0)

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "run":
                print("Summary [   0.010s] 1 tests run: 1 passed, 0 skipped", file=sys.stderr)
                raise SystemExit(0)

            if args and args[0] == "test" and "--message-format=json" in args:
                records = [
                    {
                        "reason": "compiler-artifact",
                        "fresh": True,
                        "filenames": [
                            "target/debug/build/pqvcs_cli/0123456789abcdef/out/libpqvcs_cli-0123456789abcdef.rlib"
                        ],
                    },
                    {
                        "reason": "build-script-executed",
                        "out_dir": "target/debug/build/pqvcs_kernel/1111222233334444/out",
                    },
                    {"reason": "build-finished", "success": True},
                ]
                for rec in records:
                    print(json.dumps(rec))
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        nextest_stub = "raise SystemExit(0)\n"
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)
        return bin_dir, log_path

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

    def test_check_ps1_declares_named_active_units_parameter_and_recorder(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn('[string]$ActiveUnitsFile = ""', text)
        self.assertIn("function Record-CargoJsonUnits", text)

    def test_check_ps1_ci_build_uses_fast_zstd_level_1_for_nextest_archives(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn(
            "cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs --workspace @archiveExcludeArgs @archiveTargetArgs @featureArgs",
            text,
        )
        self.assertIn(
            "cargo nextest list --locked --profile ci-windows-shard @cargoWrapperArgs --workspace @e5ExcludeArgs @archiveTargetArgs @featureArgs --message-format json",
            text,
        )
        self.assertIn('"--exclude", "pqvcs-e5-test-adapter"', text)
        self.assertIn('"--exclude", "pqvcs-feature-qualification-adapter"', text)
        self.assertIn(
            'Record-CargoJsonUnits "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-e5-test-adapter }',
            text,
        )
        self.assertIn(
            'Step "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked -p pqvcs-e5-test-adapter }',
            text,
        )
        self.assertIn("Invoke-E5TestAdapter", text)
        self.assertIn("PQVCS_E5_TEST_ADAPTER_BIN", text)
        self.assertIn("--archive-file", text)
        self.assertIn("--extract-to", text)
        self.assertIn("Invoke-AdapterLibTests", text)
        self.assertIn(
            "cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs -p pqvcs-cli --features fault-injection --test fault_integration",
            text,
        )
        self.assertIn(
            "cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs @interim --lib --test integration --test unit_backend --test backend_integration",
            text,
        )

    def test_check_ps1_declares_precomputed_test_list_json_parameter(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn('[string]$TestListJson = ""', text)
        self.assertIn('Step "cargo nextest list (precomputed windows shard list)"', text)
        self.assertIn('$listJson = [IO.File]::ReadAllText($TestListJson)', text)
        self.assertIn(
            "cargo-nextest nextest run --archive-file $ArchiveFile --extract-to $extractDir --workspace-remap $workspaceRoot --config-file $shardConfigPath --profile ci-windows-shard-combined",
            text,
        )

    def test_check_ps1_e5_binary_conformance_builds_ord_and_records_active_units(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn(
            'Record-CargoJsonUnits "cargo build (pqvcs-cli)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-cli --bin ord }',
            text,
        )
        self.assertIn(
            'Step "cargo build (pqvcs-cli)" { cargo build @cargoWrapperArgs --locked -q -p pqvcs-cli --bin ord }',
            text,
        )
        self.assertIn("$env:ORD_M8_REPLAY_BIN = $ordCandidate", text)

    def test_check_ps1_decouples_doctests_from_e5_via_ci_doctests(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        for needle in ("[switch]$CiDoctests", 'DocTests = "doctests"', 'if ($CiDoctests) { return ($owner -eq "doctests") }', '} elseif ($CiDoctests) {'):
            self.assertIn(needle, text)
        self.assertNotIn('DocTests = "lane:E5"', text)

    def test_check_ps1_declares_ci_pr_core_mode_with_core_crates_and_proptest_cases(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        for needle in (
            "[switch]$CiPrCore",
            "$isPrCoreArchiveBuild = ($CiBuild -and $CiPrCore -and $CiLane -eq \"\")",
            'if ($CiPrCore -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "32" }',
            'Step "cargo nextest archive (Windows PR core crates)" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs @prCorePackages @featureArgs }',
            "} elseif ($CiPrCore) {",
            'Step-TestRun "cargo nextest run (archive, Windows PR core crates)$prCoreShardSuffix" { cargo-nextest nextest run --archive-file $ArchiveFile --workspace-remap $workspaceRoot @nextestProfileArgs @prCorePartitionArgs -E "not test(/prop_/)" }',
            '"-p", "pqvcs-kernel"',
            '"-p", "pqvcs-keystore"',
            '"-p", "pqvcs-sign"',
            '"-p", "pqvcs-cli-core"',
            '"-p", "pqvcs-cli-wc"',
            '"-p", "pqvcs-cli-git"',
            '"-p", "pqvcs-cli"',
            '"-p", "pqvcs-proof-verifier"',
            '"-p", "pqvcs-test-git-shim"',
        ):
            self.assertIn(needle, text)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_pr_core_invokes_nextest_for_core_crates(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        proc = self._run_check_ps1(bin_dir, log_path, ["-CiPrCore"])
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 1, invocations)
        self.assertEqual(invocations[0][:3], ["nextest", "run", "--locked"])
        for crate in (
            "pqvcs-kernel",
            "pqvcs-keystore",
            "pqvcs-sign",
            "pqvcs-cli-core",
            "pqvcs-cli-wc",
            "pqvcs-cli-git",
            "pqvcs-cli",
            "pqvcs-proof-verifier",
            "pqvcs-test-git-shim",
        ):
            self.assertIn(crate, invocations[0])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_build_pr_core_archives_core_crates_and_records_active_units(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "pr-core-archive.tar.zst"
        active_units_path = self.tmp_root / "pr-core-active-units.jsonl"
        proc = self._run_check_ps1(
            bin_dir, log_path,
            ["-CiBuild", "-CiPrCore", "-ArchiveFile", str(archive_path), "-ActiveUnitsFile", str(active_units_path)],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file(), "PR core archive should be created")
        self.assertTrue(active_units_path.is_file(), "ActiveUnitsFile should be written")
        invocations = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertEqual(invocations[0][invocations[0].index("--zstd-level") + 1], "1")
        self.assertIn("pqvcs-test-git-shim", invocations[0])
        self.assertEqual(invocations[1][:4], ["test", "--locked", "--no-run", "--message-format=json"])
        for crate in ("pqvcs-kernel", "pqvcs-keystore", "pqvcs-sign", "pqvcs-cli-core", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli", "pqvcs-proof-verifier"):
            self.assertIn(crate, invocations[0])
            self.assertIn(crate, invocations[1])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_pr_core_archive_shard_runs_cargo_nextest_directly(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        nextest_log = self.tmp_root / "nextest-invocations.jsonl"
        _write_stub_binary(
            bin_dir, "cargo-nextest",
            textwrap.dedent(
                f"""\
                import json, sys
                from pathlib import Path
                with Path({str(nextest_log)!r}).open("a", encoding="utf-8") as h:
                    h.write(json.dumps(sys.argv[1:]) + "\\n")
                print("Summary [   0.010s] 1 tests run: 1 passed, 0 skipped", file=sys.stderr)
                raise SystemExit(0)
                """
            ),
        )
        archive_path = self.tmp_root / "pr-core-archive.tar.zst"
        archive_path.write_bytes(b"stub-pr-core-archive")
        proc = self._run_check_ps1(
            bin_dir, log_path,
            ["-CiPrCore", "-CiShard", "2", "-CiShardCount", "3", "-ArchiveFile", str(archive_path)],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(log_path.exists(), "archive shard must not invoke cargo")
        invocations = [json.loads(line) for line in nextest_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(invocations), 1, invocations)
        cmd = invocations[0]
        self.assertEqual(cmd[:2], ["nextest", "run"])
        self.assertEqual(cmd[cmd.index("--archive-file") + 1], str(archive_path))
        self.assertEqual(cmd[cmd.index("--workspace-remap") + 1], str(ROOT))
        self.assertEqual(cmd[cmd.index("--partition") + 1], "count:2/3")
        self.assertEqual(cmd[cmd.index("-E") + 1], "not test(/prop_/)")

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_build_with_active_units_file_records_json_units(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "out" / "archive.tar.zst"
        active_units_path = self.tmp_root / "out" / "cargo-active-units.jsonl"

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                str(active_units_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file(), "stub archive should be created")
        self.assertTrue(active_units_path.is_file(), "ActiveUnitsFile should be written")

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 3, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertIn("--zstd-level", invocations[0])
        self.assertEqual(invocations[0][invocations[0].index("--zstd-level") + 1], "1")
        self.assertEqual(invocations[1][:4], ["test", "--locked", "--no-run", "--message-format=json"])
        self.assertEqual(invocations[2][:5], ["build", "--locked", "--message-format=json", "-p", "pqvcs-e5-test-adapter"])

        recorded_lines = [
            json.loads(line)
            for line in active_units_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        reasons = [rec["reason"] for rec in recorded_lines]
        self.assertIn("compiler-artifact", reasons)
        self.assertIn("build-script-executed", reasons)

        # Verify prune-target-cache.py --dry-run accepts the recorded active-units stream.
        target_dir = self.tmp_root / "target"
        active_unit_out = target_dir / "debug" / "build" / "pqvcs_cli" / "0123456789abcdef" / "out"
        active_unit_out.mkdir(parents=True)
        (active_unit_out / "libpqvcs_cli-0123456789abcdef.rlib").write_bytes(b"active")

        prune_proc = subprocess.run(
            [
                sys.executable,
                str(PRUNE_SCRIPT),
                "--target",
                str(target_dir),
                "--active-units",
                str(active_units_path),
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("mode=cargo-units, active_units=2", prune_proc.stdout)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_fault_lane_binds_active_units_file_as_named_parameter(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "fault-archive.tar.zst"
        active_units_path = self.tmp_root / "fault-active-units.jsonl"

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-CiLane",
                "FaultTests",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                str(active_units_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(active_units_path.is_file())

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertIn("--zstd-level", invocations[0])
        self.assertEqual(invocations[0][invocations[0].index("--zstd-level") + 1], "1")
        self.assertIn("fault-injection", invocations[0])
        self.assertIn("--message-format=json", invocations[1])
        self.assertIn("fault-injection", invocations[1])

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_ci_build_with_empty_active_units_file_skips_json_recording(self) -> None:
        bin_dir, log_path = self._install_cargo_stubs()
        archive_path = self.tmp_root / "no-units-archive.tar.zst"

        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-ArchiveFile",
                str(archive_path),
                "-ActiveUnitsFile",
                "",
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertIn("--zstd-level", invocations[0])
        self.assertEqual(invocations[0][invocations[0].index("--zstd-level") + 1], "1")
        self.assertEqual(
            invocations[1][:4],
            ["build", "--locked", "-p", "pqvcs-e5-test-adapter"],
        )
        self.assertNotIn("--message-format=json", invocations[1])


def _parse_combined_default_filter(toml_text: str) -> set[tuple[str, str]]:
    """Extract (binary_id, test_name) pairs from [profile.ci-windows-shard-combined] default-filter."""
    import re
    import tomllib

    parsed = tomllib.loads(toml_text)
    profile = parsed["profile"]["ci-windows-shard-combined"]
    assert profile["inherits"] == "ci-windows-shard"
    filter_expr = profile["default-filter"]
    if filter_expr == "none()":
        return set()

    pairs: set[tuple[str, str]] = set()
    clause_re = re.compile(
        r"\(binary_id\(=([^)]+)\)\s*&\s*\((test\(=[^)]+\)(?:\s*\|\s*test\(=[^)]+\))*)\)\)"
    )
    test_re = re.compile(r"test\(=([^)]+)\)")
    for clause_match in clause_re.finditer(filter_expr):
        binary_id = clause_match.group(1)
        tests_block = clause_match.group(2)
        for test_match in test_re.finditer(tests_block):
            pairs.add((binary_id, test_match.group(1)))
    assert pairs, f"Failed to parse any tests from default-filter: {filter_expr!r}"
    return pairs


def _sample_nextest_list_payload() -> dict:
    """Build a realistic cargo nextest list JSON payload with pinned, heavy, preflight, unlisted, and ignored tests."""
    pinned_cases = {
        f"prop_git_export::exported_history_is_what_git_expects_shard_{i}": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        }
        for i in range(8)
    }
    pinned_cases.update(
        {
            f"prop_git_index::index_follows_head_and_staged_work_is_rescued_shard_{i}": {
                "ignored": False,
                "filter-match": {"status": "matches"},
            }
            for i in range(8)
        }
    )
    # Include an ignored test that must never be scheduled.
    pinned_cases["prop_git_export::ignored_helper"] = {
        "ignored": True,
        "filter-match": {"status": "mismatch", "reason": "ignored"},
    }

    cli_cases = {
        f"cli_git_import::heavy_import_case_{i}": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        }
        for i in range(12)
    }
    cli_cases.update(
        {
            f"unlisted_suite::new_test_{i}": {
                "ignored": False,
                "filter-match": {"status": "matches"},
            }
            for i in range(16)
        }
    )

    sim_cases = {
        "m6_journey::m6_journey_offline_bundle": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        },
        "m6_export::m6_export_offline_roundtrip": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        },
        "at09_group_hwm::sealed_group_recovery": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        },
        "core_storage::fast_unit": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        },
    }

    firewall_cases = {
        "tests::at_c20_offline_graph_check": {
            "ignored": False,
            "filter-match": {"status": "matches"},
        },
    }

    return {
        "rust-suites": {
            "pqvcs-cli::cli_git_integration": {
                "package-name": "pqvcs-cli",
                "binary-id": "pqvcs-cli::cli_git_integration",
                "status": "listed",
                "testcases": {**pinned_cases, **cli_cases},
            },
            "pqvcs-server-sim::integration": {
                "package-name": "pqvcs-server-sim",
                "binary-id": "pqvcs-server-sim::integration",
                "status": "listed",
                "testcases": sim_cases,
            },
            "pqvcs-build-firewall": {
                "package-name": "pqvcs-build-firewall",
                "binary-id": "pqvcs-build-firewall",
                "status": "listed",
                "testcases": firewall_cases,
            },
        }
    }


def _expected_matching_tests(payload: dict) -> set[tuple[str, str]]:
    expected: set[tuple[str, str]] = set()
    for suite_key, suite in payload["rust-suites"].items():
        if suite.get("status") != "listed":
            continue
        binary_id = suite.get("binary-id") or suite_key
        for test_name, tc in suite.get("testcases", {}).items():
            if tc.get("filter-match", {}).get("status") == "matches":
                expected.add((binary_id, test_name))
    return expected


class CheckPs1WindowsShardBinPackingTest(CheckPs1PartitionerModelingMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _install_shard_stubs(self, list_payload: dict) -> tuple[Path, Path, Path]:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir(exist_ok=True)
        payload_path = self.tmp_root / "nextest-list.json"
        payload_path.write_text(json.dumps(list_payload), encoding="utf-8")
        capture_dir = self.tmp_root / "captured"
        capture_dir.mkdir(exist_ok=True)
        log_path = self.tmp_root / "cargo-shard-invocations.jsonl"

        shared_nextest_body = textwrap.dedent(
            """\
            import json
            import os
            import shutil
            import sys
            from pathlib import Path

            tool = {tool!r}
            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({{"tool": tool, "args": args}}) + "\\n")

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "list":
                print(Path(os.environ["STUB_LIST_JSON"]).read_text(encoding="utf-8"))
                raise SystemExit(0)

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "run":
                if "--config-file" in args:
                    idx = args.index("--config-file")
                    src = Path(args[idx + 1])
                    dest = Path(os.environ["STUB_CAPTURE_CONFIG"])
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src, dest)
                if os.environ.get("STUB_WRITE_JUNIT") == "1":
                    junit_base = None
                    if "--extract-to" in args:
                        junit_base = Path(args[args.index("--extract-to") + 1]) / "target"
                    elif "--target-dir-remap" in args:
                        junit_base = Path(args[args.index("--target-dir-remap") + 1])
                    if junit_base is not None:
                        junit_path = junit_base / "nextest/ci-windows-shard-combined/junit.xml"
                        junit_path.parent.mkdir(parents=True, exist_ok=True)
                        junit_path.write_text('<testsuites name="nextest-run"/>\\n', encoding="utf-8")
                print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped")
                raise SystemExit(0)

            if tool == "cargo" and args and args[0] == "metadata":
                print('{{"packages":[]}}')
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", shared_nextest_body.format(tool="cargo"))
        _write_stub_binary(bin_dir, "cargo-nextest", shared_nextest_body.format(tool="cargo-nextest"))
        _write_stub_binary(bin_dir, "rustc", shared_nextest_body.format(tool="rustc"))
        return bin_dir, log_path, capture_dir

    def _run_shard(
        self,
        bin_dir: Path,
        log_path: Path,
        capture_config: Path,
        shard: int,
        *,
        archive_path: Path | None = None,
        weights_file: Path | None = None,
        firewall_graph: Path | None = None,
        junit_output: Path | None = None,
        runner_threads: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["STUB_LIST_JSON"] = str(self.tmp_root / "nextest-list.json")
        env["STUB_CAPTURE_CONFIG"] = str(capture_config)
        env["RUSTC_WRAPPER"] = ""
        env.pop("CI", None)
        env.pop("PQVCS_FIREWALL_PRECOMPUTED_GRAPH", None)
        if runner_threads is not None:
            env["ORD_WINDOWS_SHARD_RUNNER_THREADS"] = str(runner_threads)
        else:
            env.pop("ORD_WINDOWS_SHARD_RUNNER_THREADS", None)
        if junit_output is not None:
            env["STUB_WRITE_JUNIT"] = "1"
        else:
            env.pop("STUB_WRITE_JUNIT", None)
        if weights_file is not None:
            env["ORD_WINDOWS_SHARD_WEIGHTS_FILE"] = str(weights_file)
        else:
            env.pop("ORD_WINDOWS_SHARD_WEIGHTS_FILE", None)

        ps1_args = ["-CiShard", str(shard), "-CiShardCount", "8"]
        if archive_path is not None:
            ps1_args.extend(["-ArchiveFile", str(archive_path)])
        if firewall_graph is not None:
            ps1_args.extend(["-FirewallGraphJson", str(firewall_graph)])
        if junit_output is not None:
            ps1_args.extend(["-JunitOutput", str(junit_output)])
        return subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *ps1_args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_check_ps1_declares_bin_packing_functions(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn("function Get-WindowsShardWeights", text)
        self.assertIn("function Get-WindowsShardTestGroupConfig", text)
        self.assertIn("function Resolve-WindowsShardTestGroup", text)
        self.assertIn("function Resolve-WindowsShardPartition", text)
        self.assertIn("function Get-ShardPreflightRequirements", text)
        self.assertIn("function New-CombinedShardNextestConfig", text)
        self.assertIn('[string]$JunitOutput = ""', text)

    def test_check_ps1_unpins_toolchain_tests_fails_closed_without_firewall_graph_and_uses_direct_cargo_nextest(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn('$isPrebuiltArchiveRun = ($ArchiveFile -ne "" -and -not $CiBuild)', text)
        self.assertIn("if (-not $originalLinker -and -not $isPrebuiltArchiveRun)", text)
        self.assertNotIn("$isToolchainPinned", text)
        self.assertNotIn(
            "if ($CiShard -ne 1 -and ($preflight.NeedsOfflineMetadata -or $preflight.NeedsM7OfflineProbe))",
            text,
        )
        self.assertIn("if ($preflight.NeedsOfflineMetadata)", text)
        self.assertIn("if ($hasPrecomputedFirewallGraph)", text)
        self.assertIn(
            "without a precomputed firewall graph (-FirewallGraphJson / PQVCS_FIREWALL_PRECOMPUTED_GRAPH)",
            text,
        )
        self.assertIn("if ($preflight.NeedsM7OfflineProbe)", text)
        self.assertIn("Invoke-M7OfflinePreflightProbe", text)
        self.assertIn(
            "cargo-nextest nextest list --archive-file $ArchiveFile",
            text,
        )
        self.assertIn(
            "cargo-nextest nextest run --cargo-metadata $cargoMetadataPath",
            text,
        )
        self.assertIn(
            "cargo-nextest nextest run --archive-file $ArchiveFile",
            text,
        )

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_archive_and_non_archive_modes_partition_completely_and_disjointly(self) -> None:
        payload = _sample_nextest_list_payload()
        expected = _expected_matching_tests(payload)
        bin_dir, log_path, capture_dir = self._install_shard_stubs(payload)

        archive_path = self.tmp_root / "windows-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")
        firewall_graph = self.tmp_root / "windows-firewall-graph.json"
        firewall_graph.write_text("{}", encoding="utf-8")

        archive_assignments: dict[int, set[tuple[str, str]]] = {}
        for shard in range(1, 9):
            shard_log = self.tmp_root / f"archive-shard-{shard}.jsonl"
            cfg_out = capture_dir / f"archive-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir,
                shard_log,
                cfg_out,
                shard,
                archive_path=archive_path,
                firewall_graph=firewall_graph,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue(cfg_out.is_file(), f"missing generated config for shard {shard}")

            invocations = [
                json.loads(line)
                for line in shard_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            rustc_calls = [rec for rec in invocations if rec["tool"] == "rustc"]
            self.assertEqual(rustc_calls, [], f"archive shard {shard} must not invoke rustc: {rustc_calls}")

            list_calls = [
                rec["args"]
                for rec in invocations
                if rec["tool"] == "cargo-nextest" and rec["args"][:2] == ["nextest", "list"]
            ]
            self.assertEqual(len(list_calls), 1, invocations)
            self.assertNotIn("--partition", list_calls[0], "archive list must not use --partition")
            self.assertNotIn("-E", list_calls[0], "archive list must list all tests")

            run_calls = [
                rec["args"]
                for rec in invocations
                if rec["tool"] == "cargo-nextest" and rec["args"][:2] == ["nextest", "run"]
            ]
            self.assertEqual(len(run_calls), 1, invocations)

            cargo_calls = [rec["args"] for rec in invocations if rec["tool"] == "cargo"]
            self.assertEqual(
                cargo_calls,
                [],
                f"archive shard {shard} must not invoke cargo: {cargo_calls}",
            )

            archive_assignments[shard] = _parse_combined_default_filter(
                cfg_out.read_text(encoding="utf-8")
            )

        # Completeness & disjointness across shards 1..8
        union_archive: set[tuple[str, str]] = set()
        export_s7_shard = None
        index_s7_shard = None
        for shard, assigned in archive_assignments.items():
            overlap = union_archive & assigned
            self.assertEqual(overlap, set(), f"duplicate tests on shard {shard}: {overlap}")
            union_archive |= assigned
            if ("pqvcs-cli::cli_git_integration", "prop_git_export::exported_history_is_what_git_expects_shard_7") in assigned:
                export_s7_shard = shard
            if ("pqvcs-cli::cli_git_integration", "prop_git_index::index_follows_head_and_staged_work_is_rescued_shard_7") in assigned:
                index_s7_shard = shard
            # Every shard receives tests under unpinned concurrency-aware LPT.
            self.assertGreaterEqual(len(assigned), 2, f"shard {shard} should receive tests: {assigned}")
        self.assertEqual(union_archive, expected)
        # Heavy shard_7 property tests (88.46s and 80.784s) must be unpinned onto distinct shards.
        self.assertIsNotNone(export_s7_shard)
        self.assertIsNotNone(index_s7_shard)
        self.assertNotEqual(export_s7_shard, index_s7_shard, "heavy shard_7 tests must not clump on one shard")

        # Missing precomputed firewall graph must fail closed on whichever shard receives pqvcs-build-firewall.
        fw_shards = [
            s
            for s, tests in archive_assignments.items()
            if any(b == "pqvcs-build-firewall" for b, _ in tests)
        ]
        self.assertTrue(fw_shards, "expected at least one shard to receive pqvcs-build-firewall tests")
        fail_log = self.tmp_root / "missing-fw-graph.jsonl"
        fail_cfg = capture_dir / "missing-fw-graph.toml"
        fail_proc = self._run_shard(
            bin_dir,
            fail_log,
            fail_cfg,
            fw_shards[0],
            archive_path=archive_path,
            firewall_graph=None,
        )
        self.assertNotEqual(fail_proc.returncode, 0, "expected fail-closed exit when firewall graph is missing")
        self.assertIn("precomputed firewall graph", fail_proc.stdout + fail_proc.stderr)

        # Non-archive mode must produce the exact same partition and also avoid --partition.
        non_archive_assignments: dict[int, set[tuple[str, str]]] = {}
        for shard in range(1, 9):
            shard_log = self.tmp_root / f"local-shard-{shard}.jsonl"
            cfg_out = capture_dir / f"local-shard-{shard}.toml"
            proc = self._run_shard(bin_dir, shard_log, cfg_out, shard, archive_path=None)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            invocations = [json.loads(line) for line in shard_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            list_calls = [rec["args"] for rec in invocations if rec["tool"] == "cargo" and rec["args"][:2] == ["nextest", "list"]]
            self.assertEqual(len(list_calls), 1, invocations)
            self.assertNotIn("--partition", list_calls[0], "non-archive list must not use --partition")
            self.assertNotIn("-E", list_calls[0], "non-archive list must list all tests")

            non_archive_assignments[shard] = _parse_combined_default_filter(cfg_out.read_text(encoding="utf-8"))

        self.assertEqual(non_archive_assignments, archive_assignments)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_missing_weights_manifest_falls_back_deterministically(self) -> None:
        payload = _sample_nextest_list_payload()
        expected = _expected_matching_tests(payload)
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "fallback-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")
        firewall_graph = self.tmp_root / "fallback-firewall-graph.json"
        firewall_graph.write_text("{}", encoding="utf-8")
        missing_weights = self.tmp_root / "does-not-exist.json"

        first_run: dict[int, set[tuple[str, str]]] = {}
        for shard in range(1, 9):
            shard_log = self.tmp_root / f"fallback1-shard-{shard}.jsonl"
            cfg_out = capture_dir / f"fallback1-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir, shard_log, cfg_out, shard,
                archive_path=archive_path, weights_file=missing_weights, firewall_graph=firewall_graph,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            first_run[shard] = _parse_combined_default_filter(cfg_out.read_text(encoding="utf-8"))

        union_all: set[tuple[str, str]] = set()
        for shard, assigned in first_run.items():
            self.assertEqual(union_all & assigned, set())
            union_all |= assigned
        self.assertEqual(union_all, expected)

        # Re-run shard 1 and shard 5 to confirm deterministic fallback.
        for shard in (1, 5):
            shard_log = self.tmp_root / f"fallback2-shard-{shard}.jsonl"
            cfg_out = capture_dir / f"fallback2-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir, shard_log, cfg_out, shard,
                archive_path=archive_path, weights_file=missing_weights, firewall_graph=firewall_graph,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(_parse_combined_default_filter(cfg_out.read_text(encoding="utf-8")), first_run[shard])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_lpt_balances_heavy_tests_and_accounts_for_shard_1_overhead(self) -> None:
        # 8 heavy unpinned tests (20s each) + shard 1 overhead (20s):
        # LPT must put 1 heavy test on each of shards 2..8 first (bringing all 8 shards to 20s),
        # and then place the 8th heavy test on whichever shard wins the deterministic tie-break,
        # so total estimated load spread across all 8 shards is <= 20s (and shard 1 gets at most 1 heavy test).
        heavy_cases = {
            f"heavy_mod::case_{i}": {
                "ignored": False,
                "filter-match": {"status": "matches"},
            }
            for i in range(7)
        }
        payload = {
            "rust-suites": {
                "pqvcs-cli::cli_core_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_core_integration",
                    "status": "listed",
                    "testcases": heavy_cases,
                }
            }
        }
        weights_path = self.tmp_root / "custom-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "shard_overhead_secs": {"1": 20.0},
                    "module_weights_secs": {"pqvcs-cli::heavy_mod": 20.0},
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "lpt-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        counts: dict[int, int] = {}
        for shard in range(1, 9):
            shard_log = self.tmp_root / f"lpt-shard-{shard}.jsonl"
            cfg_out = capture_dir / f"lpt-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir,
                shard_log,
                cfg_out,
                shard,
                archive_path=archive_path,
                weights_file=weights_path,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            assigned = _parse_combined_default_filter(cfg_out.read_text(encoding="utf-8"))
            counts[shard] = len(assigned)

        # Shard 1 starts at 20s overhead, so shards 2..8 each get exactly one 20s test
        # and shard 1 gets 0 tests — achieving 0s spread across all 8 shards!
        self.assertEqual(counts[1], 0, counts)
        for shard in range(2, 9):
            self.assertEqual(counts[shard], 1, counts)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_concurrency_group_makespan_balancing_and_junit_export(self) -> None:
        # 24 windows-subprocess-heavy tests (60s each, max-threads=3) + 8 ungrouped (60s each)
        # across 8 shards: each shard gets 3 heavy + 1 ungrouped (makespan=60s, spread=0s).
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        payload = {
            "rust-suites": {
                "pqvcs-cli::cli_git_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_git_integration",
                    "status": "listed",
                    "testcases": {
                        **{f"prop_git_export::case_shard_{i}": m for i in range(24)},
                        **{f"cli_git_import::case_{i}": m for i in range(8)},
                    },
                },
            }
        }
        weights_path = self.tmp_root / "group-weights.json"
        weights_path.write_text(json.dumps({
            "schema_version": 1,
            "default_weight_secs": 0.25,
            "shard_overhead_secs": {"1": 0.0},
            "module_weights_secs": {"pqvcs-cli::prop_git_export": 60.0, "pqvcs-cli::cli_git_import": 60.0},
            "test_weights_secs": {},
        }), encoding="utf-8")
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "group-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")
        junit_out = self.tmp_root / "out" / "shard-1-junit.xml"
        for shard in range(1, 9):
            proc = self._run_shard(
                bin_dir, self.tmp_root / f"group-shard-{shard}.jsonl",
                capture_dir / f"group-shard-{shard}.toml", shard,
                archive_path=archive_path, weights_file=weights_path,
                junit_output=junit_out if shard == 1 else None,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("est. 60s; spread est. 0s across 8 shards", proc.stdout)
            assigned = _parse_combined_default_filter((capture_dir / f"group-shard-{shard}.toml").read_text(encoding="utf-8"))
            self.assertEqual(
                sum(1 for b, t in assigned if b == "pqvcs-cli::cli_git_integration" and t.startswith("prop_git_export::")),
                3,
                assigned,
            )
            self.assertEqual(
                sum(1 for b, t in assigned if b == "pqvcs-cli::cli_git_integration" and t.startswith("cli_git_import::")),
                1,
                assigned,
            )
        self.assertTrue(junit_out.is_file(), "expected -JunitOutput to copy junit.xml before cleanup")
        self.assertIn("nextest-run", junit_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
