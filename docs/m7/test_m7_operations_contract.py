#!/usr/bin/env python3
"""Unit tests for the independent M7-1.6 operations contract oracle."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ORACLE_PATH = REPO / "scripts" / "m7_operations_contract.py"
RUNNER_PATH = REPO / "scripts" / "m7-qualify.py"
CONTRACT_PATH = REPO / "docs" / "m7" / "operations-contract.json"

spec = importlib.util.spec_from_file_location("m7_operations_contract", ORACLE_PATH)
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load m7_operations_contract.py")
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)

harvest_spec = importlib.util.spec_from_file_location("m7_qualify_harness", RUNNER_PATH)
if harvest_spec is None or harvest_spec.loader is None:
    raise RuntimeError("cannot load m7-qualify.py")
m7q = importlib.util.module_from_spec(harvest_spec)
harvest_spec.loader.exec_module(m7q)


class OperationsContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        completed = subprocess.run(
            [sys.executable, str(RUNNER_PATH), *args],
            cwd=REPO,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return completed.returncode, completed.stdout, completed.stderr

    def run_cli_in_process(self, *args: str) -> tuple[int, str, str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                rc = m7q.main(list(args))
            except SystemExit as exc:
                rc = 0 if exc.code is None else (exc.code if isinstance(exc.code, int) else 1)
        return rc, stdout_buf.getvalue(), stderr_buf.getvalue()

    def test_operations_contract_is_valid(self) -> None:
        self.assertEqual(oracle.validate_operations_contract(), [])

    def test_every_signals_case_is_valid(self) -> None:
        results = oracle.validate_all_signal_cases()
        self.assertEqual(list(results), oracle.CASE_IDS)
        for case_id, errors in results.items():
            self.assertEqual(errors, [], case_id)

    def test_case_inventory_and_owner_are_pinned(self) -> None:
        cases = self.contract["qualificationCases"]
        self.assertEqual([case["caseId"] for case in cases], oracle.CASE_IDS)
        for case in cases:
            self.assertEqual(case["suite"], "signals")
            self.assertEqual(case["mode"], "contract")
            self.assertEqual(case["ownerTask"], "M7-1.6")
            self.assertEqual(case["acceptanceCriteria"], ["AC-11", "AC-13"])
            self.assertEqual(case["expectedOutcome"], "oracle-passed")

    def test_audit_chain_contract_is_exact(self) -> None:
        audit = self.contract["audit"]
        self.assertEqual(audit["eventFields"][-1], "prior_event_digest")
        self.assertEqual(audit["hashAlgorithm"], "sha384")
        self.assertEqual(audit["checkpointRequirement"], "independent-of-primary-audit-store")
        self.assertEqual(audit["auditLossRule"], "mandatory-audit-durability-loss-blocks-mutation")
        self.assertTrue(audit["witnessRepairAudited"])

    def test_audit_tamper_is_detected_by_oracle(self) -> None:
        changed = copy.deepcopy(self.contract)
        changed["audit"]["eventFields"].remove("prior_event_digest")
        self.assertTrue(any("audit event field order" in error for error in oracle._audit_errors(changed)))

    def test_alert_timing_tamper_is_detected_by_oracle(self) -> None:
        changed = copy.deepcopy(self.contract)
        changed["alerting"]["missingSamples"]["threshold"] = 1
        self.assertTrue(any("missing sample threshold" in error for error in oracle._alerting_errors(changed)))

    def test_empty_windows_are_never_healthy(self) -> None:
        self.assertEqual(self.contract["measurement"]["emptyWindows"], "unknown-never-healthy")
        self.assertFalse(self.contract["alerting"]["clear"]["emptyWindowsCountAsHealthy"])

    def test_redaction_covers_all_required_paths(self) -> None:
        self.assertEqual(self.contract["redaction"]["appliesTo"], ["normal", "failure", "crash", "backup", "alert"])
        forbidden = self.contract["telemetry"]["forbiddenLabels"]
        for label in ("tenant", "path", "key", "token", "payload", "exception"):
            self.assertIn(label, forbidden)

    def test_cardinality_arithmetic_is_exact(self) -> None:
        cardinality = self.contract["metricCardinality"]
        factors = cardinality["factors"]
        product = 1
        for value in factors.values():
            product *= value
        self.assertEqual(product, 12_800)
        self.assertEqual(cardinality["bound"], product)

    def test_phase_and_end_to_end_measurements_are_separate(self) -> None:
        measurement = self.contract["measurement"]
        self.assertTrue(measurement["phaseAndEndToEndSeparate"])
        self.assertEqual(measurement["latencyPercentiles"], ["p50", "p95", "p99"])
        self.assertTrue(measurement["endToEndMustCoverPhaseSum"])

    def test_canaries_dashboards_and_saturation_are_pinned(self) -> None:
        self.assertEqual(len(self.contract["syntheticCanaries"]), 8)
        self.assertEqual(self.contract["saturation"]["warningMillipercent"], 80_000)
        for dashboard in self.contract["dashboards"]:
            self.assertTrue(dashboard["inputs"])
            self.assertTrue(dashboard["denominator"])
        self.assertEqual(
            self.contract["dashboards"][0]["denominator"],
            "eligible-operations-excluding-deliberate-fault-windows-and-expected-negative-cases",
        )
        self.assertEqual(
            [dashboard["id"] for dashboard in self.contract["dashboards"]],
            [
                "service-availability",
                "latency-phases",
                "saturation-and-lag",
                "alarms-and-readiness",
                "audit-chain",
                "synthetic-canaries",
            ],
        )

    def test_secret_canaries_are_refused_across_sink_shapes(self) -> None:
        m7q.scan_for_secrets(self.contract, "$")
        token_key = "tok" + "en"
        bearer_value = "Bearer " + "a" * 24
        private_key_marker = "-----BEGIN " + "RSA PRIVATE KEY-----"
        for payload in (
            {"kind": "operations-metric", token_key: "a" * 16},
            {"kind": "restricted-trace", "authorization": bearer_value},
            {"kind": "crash-alert", "detail": private_key_marker},
            {"kind": "backup-alert", "detail": "pass" + "word=" + "a" * 16},
        ):
            with self.assertRaises(m7q.HarnessFailure) as raised:
                m7q.scan_for_secrets(payload, "$")
            self.assertEqual(raised.exception.code, m7q.ERR_SECRET_IN_OUTPUT)

    def test_signals_contract_lane_passes(self) -> None:
        rc, stdout, stderr = self.run_cli_in_process("signals", "--mode", "contract")
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(stderr, "")
        result = json.loads(stdout)
        self.assertEqual(result["schema"], "pqvcs/m7-qualification-result/v1")
        self.assertEqual(result["suite"], "signals")
        self.assertEqual(result["mode"], "contract")
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["caseCount"], 8)
        self.assertEqual(result["executedCases"], oracle.CASE_IDS)
        self.assertGreaterEqual(result["assertionCount"], 32)
        self.assertRegex(result["manifestDigest"], r"^sha384:[0-9a-f]{96}$")
        self.assertRegex(result["operationsContractDigest"], r"^sha384:[0-9a-f]{96}$")

    def test_wrong_mode_is_refused(self) -> None:
        rc, stdout, stderr = self.run_cli_in_process("signals", "--mode", "real")
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertEqual(error["error"]["code"], "ERR_M7_MODE")


if __name__ == "__main__":
    unittest.main()
