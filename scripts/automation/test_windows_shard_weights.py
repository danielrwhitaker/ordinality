import importlib.util
import json
import math
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UPDATE_SCRIPT = ROOT / "scripts" / "update-windows-shard-weights.py"
WEIGHTS_MANIFEST = ROOT / ".config" / "windows-shard-weights.json"
REFRESH_WORKFLOW = ROOT / ".github" / "workflows" / "refresh-windows-shard-weights.yml"


def _load_update_module():
    spec = importlib.util.spec_from_file_location("update_windows_shard_weights", UPDATE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class WindowsShardWeightsManifestTest(unittest.TestCase):
    def test_checked_in_manifest_schema_is_valid(self) -> None:
        self.assertTrue(WEIGHTS_MANIFEST.is_file(), f"Missing {WEIGHTS_MANIFEST}")
        data = json.loads(WEIGHTS_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema_version"), 1)

        default_weight = data.get("default_weight_secs")
        self.assertIsInstance(default_weight, (int, float))
        self.assertGreater(default_weight, 0.0)

        m7_overhead = data.get("m7_probe_overhead_secs")
        self.assertIsInstance(m7_overhead, (int, float))
        self.assertTrue(math.isfinite(m7_overhead) and m7_overhead >= 0.0)

        overhead = data.get("shard_overhead_secs")
        self.assertIsInstance(overhead, dict)
        self.assertIn("1", overhead)
        self.assertEqual(overhead["1"], 0.0)
        for shard_key, secs in overhead.items():
            self.assertTrue(shard_key.isdigit() and 1 <= int(shard_key) <= 8, shard_key)
            self.assertIsInstance(secs, (int, float))
            self.assertTrue(math.isfinite(secs) and secs >= 0.0)

        mod = _load_update_module()
        self.assertEqual(mod.DEFAULT_SHARD_OVERHEAD_SECS, {"1": 0.0})
        self.assertEqual(mod.DEFAULT_M7_PROBE_OVERHEAD_SECS, 8.0)

        module_weights = data.get("module_weights_secs")
        test_weights = data.get("test_weights_secs")
        self.assertIsInstance(module_weights, dict)
        self.assertIsInstance(test_weights, dict)
        for key in (
            "pqvcs-server-sim::sim_kernel::m6_export",
            "pqvcs-server-sim::sim_kernel::m6_journey",
            "pqvcs-server-sim::sim_kernel::m6_pilot",
        ):
            self.assertIn(key, module_weights)
            self.assertLess(module_weights[key], 25.0, f"{key} must not retain hardcoded 25.0s phantom weight")

        for phantom_module in ("at15_floor_custody", "at09_group_hwm"):
            self.assertNotIn(f"pqvcs-server-sim::{phantom_module}", module_weights)
            for key, secs in module_weights.items():
                if key.endswith(f"::{phantom_module}"):
                    self.assertLess(secs, 5.0, f"{key} must not retain phantom 15.0s weight")

        self.assertNotIn("pqvcs-cli::git::import::tests", module_weights)
        self.assertTrue(
            any(key.startswith("pqvcs-cli-git::") for key in module_weights),
            "Extracted crate pqvcs-cli-git must have calibrated module weights",
        )
        self.assertTrue(
            any(key.startswith("pqvcs-cli-git::") for key in test_weights),
            "Extracted crate pqvcs-cli-git must have calibrated test weights",
        )

        for section in ("module_weights_secs", "test_weights_secs"):
            entries = data.get(section)
            self.assertIsInstance(entries, dict)
            self.assertGreater(len(entries), 0, f"{section} should not be empty")
            for key, secs in entries.items():
                self.assertIsInstance(key, str)
                self.assertIn("::", key)
                self.assertIsInstance(secs, (int, float))
                self.assertTrue(math.isfinite(secs) and secs > 0.0)


class UpdateWindowsShardWeightsScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _write_junit(self, rel_path: str, xml_body: str) -> Path:
        path = self.tmp_root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(xml_body).strip() + "\n", encoding="utf-8")
        return path

    def test_parses_directory_aggregates_median_and_preserves_overhead(self) -> None:
        junit_dir = self.tmp_root / "junits"
        self._write_junit(
            "junits/run1/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="3" failures="0" errors="0" time="70.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="3">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="60.0" />
                <testcase name="prop_git_export::fast_case" classname="pqvcs-cli::cli_git_integration" time="0.10" />
                <testcase name="prop_git_export::ignored_case" classname="pqvcs-cli::cli_git_integration" time="99.0">
                  <skipped message="ignored" />
                </testcase>
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "junits/run2/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="2" failures="0" errors="0" time="72.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="2">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="68.0" />
                <testcase name="prop_git_export::fast_case" classname="pqvcs-cli::cli_git_integration" time="0.20" />
              </testsuite>
              <testsuite name="pqvcs-server-sim::sim_kernel" tests="1">
                <testcase name="m6_journey::m6_journey_offline_bundle" classname="pqvcs-server-sim::sim_kernel" time="24.5" />
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "junits/run3/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="1" failures="0" errors="0" time="66.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="1">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="66.0" />
              </testsuite>
            </testsuites>
            """,
        )

        out_path = self.tmp_root / "out" / "windows-shard-weights.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps({"schema_version": 1, "shard_overhead_secs": {"1": 18.5}}),
            encoding="utf-8",
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(UPDATE_SCRIPT),
                str(junit_dir),
                "--output",
                str(out_path),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["default_weight_secs"], 0.25)
        self.assertEqual(manifest["shard_overhead_secs"], {"1": 18.5})

        test_weights = manifest["test_weights_secs"]
        # Median of [60.0, 68.0, 66.0] is 66.0.
        self.assertEqual(
            test_weights["pqvcs-cli::cli_git_integration::prop_git_export::exported_history_is_what_git_expects_shard_0"],
            66.0,
        )
        self.assertEqual(
            test_weights["pqvcs-server-sim::sim_kernel::m6_journey::m6_journey_offline_bundle"],
            24.5,
        )
        # Below min-test-weight (0.5s) and skipped testcases must be omitted.
        self.assertNotIn("pqvcs-cli::cli_git_integration::prop_git_export::fast_case", test_weights)
        self.assertNotIn("pqvcs-cli::cli_git_integration::prop_git_export::ignored_case", test_weights)

        module_weights = manifest["module_weights_secs"]
        self.assertIn("pqvcs-cli::cli_git_integration::prop_git_export", module_weights)
        self.assertEqual(
            module_weights["pqvcs-server-sim::sim_kernel::m6_journey"],
            24.5,
        )

    def test_dry_run_and_shard_overhead_override(self) -> None:
        xml_path = self._write_junit(
            "junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuite name="pqvcs-cli::cli_git_integration" tests="1">
              <testcase name="cli_git_import::large_repo" classname="pqvcs-cli::cli_git_integration" time="12.345" />
            </testsuite>
            """,
        )
        out_path = self.tmp_root / "should-not-exist.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(UPDATE_SCRIPT),
                str(xml_path),
                "--output",
                str(out_path),
                "--shard-overhead",
                "1=20.0",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(out_path.exists())
        self.assertIn("Dry run:", proc.stdout)

        mod = _load_update_module()
        records = mod.parse_junit_xml(xml_path)
        self.assertEqual(
            records,
            [("pqvcs-cli::cli_git_integration", "cli_git_import::large_repo", 12.345)],
        )

    def test_m7_probe_overhead_backward_compat_override_and_drift_threshold(self) -> None:
        xml_path = self._write_junit(
            "junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuite name="pqvcs-cli::cli_core_integration" tests="2">
              <testcase name="prop_git_export::shard_0" classname="pqvcs-cli::cli_core_integration" time="72.5" />
              <testcase name="prop_git_index::shard_0" classname="pqvcs-cli::cli_core_integration" time="61.0" />
            </testsuite>
            """,
        )
        # Legacy schema_version=1 manifest without m7_probe_overhead_secs loads safely.
        out_path = self.tmp_root / "legacy-weights.json"
        out_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-cli::cli_core_integration::prop_git_export": 70.0,
                        "pqvcs-cli::cli_core_integration::prop_git_index": 60.0,
                    },
                    "test_weights_secs": {
                        "pqvcs-cli::cli_core_integration::prop_git_export::shard_0": 65.0,
                        "pqvcs-cli::cli_core_integration::prop_git_index::shard_0": 60.0,
                    },
                }
            ),
            encoding="utf-8",
        )
        drift_report = self.tmp_root / "drift.json"
        proc = subprocess.run(
            [
                sys.executable,
                str(UPDATE_SCRIPT),
                str(xml_path),
                "--output",
                str(out_path),
                "--drift-threshold-secs",
                "5.0",
                "--drift-report",
                str(drift_report),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["m7_probe_overhead_secs"], 8.0)

        drift = json.loads(drift_report.read_text(encoding="utf-8"))
        self.assertEqual(drift["max_abs_delta_secs"], 7.5)
        self.assertTrue(drift["drift_exceeded"])

        # Re-running with identical JUnit data produces 0.0s drift (below threshold).
        proc2 = subprocess.run(
            [
                sys.executable,
                str(UPDATE_SCRIPT),
                str(xml_path),
                "--output",
                str(out_path),
                "--m7-probe-overhead",
                "9.5",
                "--drift-threshold-secs",
                "5.0",
                "--drift-report",
                str(drift_report),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        manifest2 = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest2["m7_probe_overhead_secs"], 9.5)
        drift2 = json.loads(drift_report.read_text(encoding="utf-8"))
        self.assertEqual(drift2["max_abs_delta_secs"], 0.0)
        self.assertFalse(drift2["drift_exceeded"])

    def test_scheduled_refresh_workflow_contract(self) -> None:
        self.assertTrue(REFRESH_WORKFLOW.is_file(), f"Missing {REFRESH_WORKFLOW}")
        text = REFRESH_WORKFLOW.read_text(encoding="utf-8")
        for needle in (
            "schedule:",
            "workflow_dispatch:",
            "windows-shard-junit-*",
            "scripts/update-windows-shard-weights.py",
            "--drift-threshold-secs",
            "steps.refresh.outputs.drift_exceeded == 'true'",
            "gh pr create",
        ):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
