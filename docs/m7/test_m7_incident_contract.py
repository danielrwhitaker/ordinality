"""Stdlib unit tests for the independent M7-2.6 incident contract oracle."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
ORACLE_PATH = REPO / "scripts" / "m7_incident_contract.py"
RUNNER_PATH = REPO / "scripts" / "m7-qualify.py"
SPEC = importlib.util.spec_from_file_location("m7_incident_contract", ORACLE_PATH)
assert SPEC is not None and SPEC.loader is not None
ORACLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ORACLE)

RUNNER_SPEC = importlib.util.spec_from_file_location("m7_qualify_incident", RUNNER_PATH)
assert RUNNER_SPEC is not None and RUNNER_SPEC.loader is not None
M7Q = importlib.util.module_from_spec(RUNNER_SPEC)
RUNNER_SPEC.loader.exec_module(M7Q)


class IncidentContractOracleTests(unittest.TestCase):
    """Positive, negative and executable-boundary tests."""

    def test_contract_passes_for_every_incident_case(self) -> None:
        results = ORACLE.validate_all_incident_cases()
        self.assertEqual(set(results), set(ORACLE.CASE_IDS))
        self.assertFalse({case: errors for case, errors in results.items() if errors})

    def test_cli_contract_lane_passes_and_has_machine_result_schema(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                rc = ORACLE.main()
            except SystemExit as exc:
                rc = 0 if exc.code is None else (exc.code if isinstance(exc.code, int) else 1)
        stdout = stdout_buf.getvalue()
        stderr = stderr_buf.getvalue()
        self.assertEqual(rc, 0, stderr + stdout)
        result = json.loads(stdout)
        self.assertEqual(result["schema"], "pqvcs/m7-incident-contract-result/v1")
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["errors"], {})

    def test_unknown_case_is_refused(self) -> None:
        errors = ORACLE.validate_incident_case("M7Q-INC-999")
        self.assertTrue(any("unknown incident contract case" in error for error in errors))

    def _copy_validation_surface(self, root: Path) -> None:
        contract = json.loads((REPO / "docs/m7/incident-contract.json").read_text(encoding="utf-8"))
        (root / "docs/m7").mkdir(parents=True)
        (root / "crates/pqvcs-server-ops/src").mkdir(parents=True)
        (root / "crates/pqvcs-server-ops/tests/unit/hosted_incident").mkdir(parents=True)
        (root / "scripts").mkdir()
        (root / "docs/m7/incident-contract.json").write_text(json.dumps(contract), encoding="utf-8")
        for source, target in [
            (REPO / "crates/pqvcs-server-ops/src/hosted_incident.rs", root / "crates/pqvcs-server-ops/src/hosted_incident.rs"),
            (
                REPO / "crates/pqvcs-server-ops/tests/unit/hosted_incident/part_1.rs",
                root / "crates/pqvcs-server-ops/tests/unit/hosted_incident/part_1.rs",
            ),
            (REPO / "docs/m7/incident-response-runbook.md", root / "docs/m7/incident-response-runbook.md"),
            (REPO / "docs/m7/operations-contract.json", root / "docs/m7/operations-contract.json"),
            (ORACLE_PATH, root / "scripts/m7_incident_contract.py"),
        ]:
            target.write_bytes(source.read_bytes())

    def test_tampered_severity_clock_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._copy_validation_surface(root)
            path = root / "docs/m7/incident-contract.json"
            contract = json.loads(path.read_text(encoding="utf-8"))
            contract["severityMatrix"]["sev1"]["acknowledgementDrillMs"] += 1
            path.write_text(json.dumps(contract), encoding="utf-8")
            errors = ORACLE.validate_incident_contract(root)
            self.assertTrue(any("sev1 acknowledgement" in error for error in errors))

    def test_tampered_real_evidence_boundary_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._copy_validation_surface(root)
            path = root / "docs/m7/incident-contract.json"
            contract = json.loads(path.read_text(encoding="utf-8"))
            contract["implementation"]["realEvidenceBoundary"] = "simulation satisfies real evidence"
            path.write_text(json.dumps(contract), encoding="utf-8")
            errors = ORACLE.validate_incident_contract(root)
            self.assertTrue(any("real evidence boundary" in error for error in errors))

    def test_missing_rust_control_test_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._copy_validation_surface(root)
            test_path = root / "crates/pqvcs-server-ops/tests/unit/hosted_incident/part_1.rs"
            test_path.write_text(
                test_path.read_text(encoding="utf-8").replace(
                    "m7inc_release_gate_permits_only_fully_authorized_synthetic_control", "removed", 1
                ),
                encoding="utf-8",
            )
            errors = ORACLE.validate_incident_contract(root)
            self.assertTrue(any("release_gate_permits" in error for error in errors))

    def test_required_contract_inventory_is_closed_and_real_mode_preserved(self) -> None:
        contract, errors = ORACLE.load_contract()
        self.assertEqual(errors, [])
        assert contract is not None
        modes = {case["caseId"]: case["mode"] for case in contract["qualificationCases"]}
        self.assertTrue(all(mode == "real" for mode in modes.values()))
        self.assertEqual(len(contract["releaseGate"]["requiredDrills"]), 13)
        self.assertEqual(len(contract["recovery"]["checklistSteps"]), 12)
        self.assertNotIn("contract", modes.values())

    def test_incident_real_lane_is_registered_but_still_requires_real_prerequisites(self) -> None:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ORD_M7_TEST_PROFILE", None)
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                try:
                    rc = M7Q.main(["incident", "--mode", "real"])
                except SystemExit as exc:
                    rc = 0 if exc.code is None else (exc.code if isinstance(exc.code, int) else 1)
        stdout = stdout_buf.getvalue()
        stderr = stderr_buf.getvalue()
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertEqual(error["error"]["code"], "ERR_M7_PREREQUISITE")
        self.assertIn("ORD_M7_TEST_PROFILE", error["error"]["message"])
        self.assertNotEqual(error["error"]["code"], "ERR_M7_ZERO_CASES")

if __name__ == "__main__":
    unittest.main()
