#!/usr/bin/env python3
"""Contract checks for the M7-3.5 lane-specific native rehearsal harness."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from scripts import m7_native_rehearsal as harness

REPO = Path(__file__).resolve().parents[2]
HARNESS_PATH = REPO / "scripts" / "m7-native-rehearsal.py"
MANIFEST_PATH = REPO / "docs" / "m7" / "qualification-case-manifest.json"


def manifest_native_cases() -> dict[str, dict]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return {case["caseId"]: case for case in manifest["cases"] if case["suite"] == "native"}


class NativeRehearsalContractTests(unittest.TestCase):
    def assert_lane_matches_manifest(self, lane: str) -> None:
        manifest_cases = manifest_native_cases()
        prefix = f"M7Q-NATIVE-{lane.upper()}-"
        expected = {case_id: case for case_id, case in manifest_cases.items() if case_id.startswith(prefix)}
        cases = harness.rehearsal_cases(lane, "runner", Path("/tmp/unused-m7-native-archive"))
        self.assertEqual([case.case_id for case in cases], list(expected))
        for case in cases:
            manifest_case = expected[case.case_id]
            self.assertEqual(case.title, manifest_case["title"])
            self.assertEqual(list(case.assertions), [assertion["id"] for assertion in manifest_case["assertions"]])

    def test_harness_is_valid_lf_python(self) -> None:
        data = HARNESS_PATH.read_bytes()
        self.assertNotIn(b"\r\n", data)
        self.assertTrue(data.endswith(b"\n"))
        compile(data, str(HARNESS_PATH), "exec")

    def test_linux_cases_match_the_frozen_manifest(self) -> None:
        self.assert_lane_matches_manifest("linux")

    def test_windows_cases_match_the_frozen_manifest(self) -> None:
        self.assert_lane_matches_manifest("windows")

    def test_targeted_linux_rehearsal_commands_are_exact(self) -> None:
        cases = {case.case_id: case for case in harness.rehearsal_cases("linux", "runner", Path("/tmp/unused-m7-native-archive"))}
        first_commands = [step.argv for step in cases["M7Q-NATIVE-LINUX-001"].steps]
        self.assertEqual(first_commands[0][:4], ("cargo", "build", "--locked", "-p"))
        self.assertTrue(any(argv[-2:] == (str(harness.ROOT / "scripts" / "m7-offline.py"), "probe") for argv in first_commands))
        self.assertTrue(any("demo_contract.py" in argv[1] for argv in first_commands))
        self.assertTrue(any("local_baseline.py" in argv[1] for argv in first_commands))

        filters = {
            step.step_id: step.argv[-3]
            for case in cases.values()
            for step in case.steps
            if step.argv[:2] == ("cargo", "test") and step.argv[-3] != "--"
        }
        self.assertEqual(filters["hosted-disabled-unenrolled-cli"], "hosted_disable_sync_preserves_local_cli_and_offline_proof_verification")
        self.assertEqual(filters["m6-complete-exit-journey"], "m6_journey_complete_exit_path_rehearsal")
        self.assertEqual(filters["m6-pilot-walkthrough"], "m6_pilot_internal_synthetic_walkthrough_records_g2_evidence")
        self.assertEqual(
            filters["m7-protected-service-journey"],
            "m7_protected_journey::protected_agent_journey_across_two_roster_rotation_cuts",
        )
        self.assertEqual(
            filters["m7-exit-cutoff-restart-drill"],
            "exit_drill::m7exit_cutoff_before_expiry_exit_drill",
        )
        self.assertEqual(filters["m6-export-replay-matrix"], "m6_export_")

    def test_windows_lane_is_appcontainer_and_covers_native_journeys(self) -> None:
        cases = {case.case_id: case for case in harness.rehearsal_cases("windows", "runner", Path("/tmp/unused-m7-native-archive"))}
        probe_steps = [step for step in cases["M7Q-NATIVE-WINDOWS-001"].steps if step.validator == "offline-probe"]
        self.assertEqual(len(probe_steps), 1)
        text = (REPO / "scripts" / "m7_native_rehearsal.py").read_text(encoding="utf-8")
        self.assertIn("windows-appcontainer", text)
        self.assertIn("linux-unshare-user-net", text)
        self.assertIn("cannot collect", text)
        self.assertIn("synthetic local fixtures only", text)
        self.assertIn("no G1 external tenant data", text)
        self.assertIn("no G2 approval claim", text)
        self.assertIn("m6_scope_sync_disable_preserves_policy_pin_and_stops_client_transfers", text)
        self.assertIn("hosted-lifecycle", [step.step_id for step in cases["M7Q-NATIVE-WINDOWS-004"].steps])
        self.assertIn("m6-export-replay-matrix", [step.step_id for step in cases["M7Q-NATIVE-WINDOWS-005"].steps])

    def test_source_provenance_records_exact_git_and_harness_inputs(self) -> None:
        source = harness.source_provenance()
        self.assertRegex(source["gitRevision"], r"^[0-9a-f]{40}$")
        self.assertRegex(source["gitTree"], r"^[0-9a-f]{40}$")
        self.assertIsInstance(source["gitDirty"], bool)
        self.assertIsInstance(source["gitStatusEntryCount"], int)
        self.assertRegex(source["gitStatusSha384"], r"^sha384:[0-9a-f]{96}$")
        self.assertEqual(source["cargoLockSha384"], harness.sha384_file(harness.ROOT / "Cargo.lock"))
        self.assertEqual(source["rustToolchainTomlSha384"], harness.sha384_file(harness.ROOT / "rust-toolchain.toml"))
        self.assertEqual(source["nativeRehearsalSha384"], harness.sha384_file(harness.ROOT / "scripts" / "m7-native-rehearsal.py"))
        self.assertEqual(source["offlineRunnerSha384"], harness.sha384_file(harness.ROOT / "scripts" / "m7-offline.py"))

    def test_host_lane_rejects_unknown_platforms_and_cross_lane_relabeling(self) -> None:
        self.assertEqual(harness.host_lane(), "linux" if sys.platform.startswith("linux") else harness.host_lane())
        with self.assertRaises(ValueError):
            harness.rehearsal_cases("other", "runner", Path("/tmp/unused-m7-native-archive"))


if __name__ == "__main__":
    unittest.main()
