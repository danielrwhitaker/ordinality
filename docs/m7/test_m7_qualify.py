#!/usr/bin/env python3
"""Contract tests for the M7-0.4 qualification fixture freeze."""

from __future__ import annotations

import argparse
import contextlib
import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO / "scripts" / "m7-qualify.py"
MANIFEST_PATH = REPO / "docs" / "m7" / "qualification-case-manifest.json"
SCHEMA_PATH = REPO / "docs" / "m7" / "qualification-evidence-schema.json"
DOC_PATH = REPO / "docs" / "m7" / "service-fixture-contract.md"
TASKS_PATH = REPO / "docs" / "m7" / "tasks.md"

spec = importlib.util.spec_from_file_location("m7_qualify", RUNNER_PATH)
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load scripts/m7-qualify.py")
m7q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m7q)


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


class M7QualifyTestCase(unittest.TestCase):
    def assert_failure(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(m7q.HarnessFailure) as raised:
            fn(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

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
                rc = exc.code if isinstance(exc.code, int) else 1
        return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


class ManifestTests(M7QualifyTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_manifest()
        cls.validated = m7q.validate_case_manifest(copy.deepcopy(cls.manifest))

    def test_manifest_identity_and_acceptance_target(self) -> None:
        manifest = self.manifest
        self.assertEqual(manifest["schema"], m7q.CASE_MANIFEST_SCHEMA)
        self.assertEqual(manifest["task"], "M7-0.4")
        self.assertEqual(manifest["status"], "frozen-service-qualification-fixtures")
        self.assertEqual(manifest["revision"], 1)
        self.assertEqual(manifest["acceptanceCriteria"], ["AC-01", "AC-03", "AC-04", "AC-11"])
        identity = manifest["fixtureIdentity"]
        self.assertEqual(identity["fixtureSetId"], "M7-SERVICE-FIXTURE-0001")
        self.assertTrue(identity["syntheticOnly"])
        self.assertEqual(identity["externalAdmission"], "closed-pending-g1-g2-g3")

    def test_outcome_vocabulary_matches_m6_contract_exactly(self) -> None:
        self.assertEqual(self.manifest["outcomeVocabulary"]["service"], m7q.SERVICE_OUTCOMES)
        self.assertEqual(
            self.manifest["outcomeVocabulary"]["service"],
            [
                "host-accepted",
                "host-inert-retry",
                "host-conflict",
                "host-deny-scope",
                "host-incomplete",
                "host-indeterminate",
                "host-unavailable",
                "host-retention-expired",
            ],
        )

    def test_two_tenant_two_client_topology_and_role_separation(self) -> None:
        tenants = self.manifest["tenants"]
        self.assertEqual([tenant["alias"] for tenant in tenants], ["TEAM-ALPHA", "TEAM-BETA"])
        expected = {"TEAM-ALPHA": ["CLIENT-A1", "CLIENT-A2"], "TEAM-BETA": ["CLIENT-B1", "CLIENT-B2"]}
        platforms = []
        for tenant in tenants:
            self.assertEqual([client["alias"] for client in tenant["clients"]], expected[tenant["alias"]])
            self.assertEqual(len(tenant["administrators"]), 1)
            admin_roles = set(tenant["administrators"][0]["roles"])
            self.assertIn("scoped-administrator", admin_roles)
            self.assertNotIn("exporter", admin_roles)
            self.assertNotIn("reviewer", admin_roles)
            for client in tenant["clients"]:
                self.assertIn("enrolled-reader", client["roles"])
                self.assertNotIn("scoped-administrator", client["roles"])
                platforms.append(client["platform"])
        self.assertEqual(platforms.count("linux"), 2)
        self.assertEqual(platforms.count("windows"), 2)
        labels = [repo["collisionLabel"] for repo in self.manifest["repositories"]]
        self.assertEqual(labels, ["shared-fixture-label", "shared-fixture-label"])

    def test_nested_unknown_fields_and_hardware_drift_are_rejected(self) -> None:
        manifest = copy.deepcopy(load_manifest())
        manifest["workload"]["unexpectedRelaxation"] = True
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, manifest)

        manifest = copy.deepcopy(load_manifest())
        manifest["cases"][0]["assertions"][0]["optional"] = True
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, manifest)

        manifest = copy.deepcopy(load_manifest())
        manifest["workload"]["hardwareClass"]["postgres"]["storageGiB"] = 40
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, manifest)

    def test_witness_roster_freezes_operator_identities_quorum_and_rotation_boundary(self) -> None:
        roster = self.manifest["witnessRoster"]
        self.assertEqual(
            [operator["alias"] for operator in roster["operatorAliases"]],
            ["WIT-A-01", "WIT-A-02", "WIT-A-03", "WIT-A-04"],
        )
        self.assertEqual(
            [operator["endpointLogicalId"] for operator in roster["operatorAliases"]],
            ["WITNESS-OP-01", "WITNESS-OP-02", "WITNESS-OP-03", "WITNESS-OP-04"],
        )
        for operator in roster["operatorAliases"]:
            self.assertEqual(operator["identity"], "generated-16-byte-id")
            self.assertEqual(operator["noteVerifierKeys"], 2)
            self.assertEqual(operator["strictVerifierKeys"], 1)
            self.assertEqual(operator["monitorVerifierKeys"], 1)
        self.assertEqual(
            (roster["quorum"]["n"], roster["quorum"]["q"], roster["quorum"]["f"], roster["quorum"]["minimumIntersectionDistinctOperators"]),
            (4, 3, 1, 2),
        )
        self.assertEqual(roster["transitionPins"]["initial"], {"policy": "POL-A-001", "roster": "ROSTER-A-000", "epoch": 0})
        self.assertEqual(roster["transitionPins"]["epoch1"]["replacedNoteKeyOperator"], "WIT-A-04")
        self.assertEqual(roster["transitionPins"]["mandatoryRotationCase"], "HF-WIT-07")

    def test_clock_table_is_controlled_exact_and_lanes_are_independent(self) -> None:
        clocks = {clock["alias"]: clock for clock in self.manifest["clocks"]}
        self.assertEqual(clocks["SVC-T0"]["ms"], 1_800_000_000_000)
        for clock in clocks.values():
            if clock["after"] is not None:
                self.assertEqual(clock["ms"], clocks[clock["after"]]["ms"] + clock["offsetMs"])
        lanes = {clock["lane"] for clock in clocks.values()}
        for alias in ("SVC-CANCEL", "EXPORT-CUTOFF", "SVC-WORKLOAD-END"):
            self.assertIn(alias, clocks)
        self.assertTrue({"MAIN-A", "OPS-A", "CXL-A", "RET-A"}.issubset(lanes))

    def test_revocation_matrix_covers_export_reader_and_witness_key_rechecks(self) -> None:
        revocations = {row["id"]: row for row in self.manifest["revocations"]}
        self.assertEqual(
            set(revocations),
            {"REV-A2-EXPORTER", "REV-B2-EXPORTER", "REV-WIT-A-04-NOTE-KEY", "REV-B1-READER"},
        )
        self.assertIn("resumed chunk", revocations["REV-A2-EXPORTER"]["rechecks"])
        self.assertIn("historical epoch-zero receipt replay", revocations["REV-WIT-A-04-NOTE-KEY"]["rechecks"])
        self.assertIn("retained evidence read", revocations["REV-B1-READER"]["rechecks"])

    def test_capacity_edges_pin_exact_and_one_over_values(self) -> None:
        edges = {edge["id"]: edge for edge in self.manifest["capacityEdges"]}
        self.assertEqual(len(edges), 15)
        for edge in edges.values():
            self.assertEqual(edge["atLimit"], edge["limit"])
            self.assertEqual(edge["oneOver"], edge["limit"] + 1)
            self.assertTrue(edge["expectedAtLimit"])
            self.assertTrue(edge["expectedOneOver"])
            self.assertNotEqual(edge["expectedAtLimit"], edge["expectedOneOver"])
        for edge_id in (
            "CAP-TRANSPORT-FRAME-BYTES",
            "CAP-ARCHIVE-REQUEST-BYTES",
            "CAP-ARCHIVE-DEPENDENCIES",
            "CAP-EXPORT-PROOFS",
            "CAP-ARCHIVE-JOBS",
            "CAP-EXPORT-JOBS",
            "CAP-PROOF-BYTES",
            "CAP-FRAMED-PROOF-ITEMS",
        ):
            self.assertIn("before", edges[edge_id]["expectedOneOver"])
        self.assertEqual(edges["CAP-ARCHIVE-REQUEST-BYTES"]["limit"], 16 * 1024 * 1024)
        self.assertEqual(edges["CAP-ARCHIVE-DEPENDENCIES"]["limit"], 512)
        self.assertEqual(edges["CAP-EXPORT-PROOFS"]["limit"], 32)
        self.assertEqual(edges["CAP-EXPORT-BYTES"]["limit"], 64 * 1024 * 1024)
        self.assertEqual(edges["CAP-EXPORT-OBJECTS"]["limit"], 2048)
        self.assertEqual(edges["CAP-INVENTORY-ENTRIES"]["limit"], 4096)
        self.assertEqual(edges["CAP-PAGE-ROWS"]["limit"], 50)
        self.assertEqual(edges["CAP-REQUEST-ID-BYTES"]["limit"], 128)
        self.assertEqual(edges["CAP-REVIEW-EVENTS"]["limit"], 256)
        self.assertEqual(edges["CAP-WITNESS-REQUESTS"]["limit"], 8)
        self.assertEqual(edges["CAP-ARCHIVE-JOBS"]["limit"], 4)
        self.assertEqual(edges["CAP-EXPORT-JOBS"]["limit"], 2)
        self.assertEqual(edges["CAP-PROOF-BYTES"]["limit"], 256 * 1024 * 1024)
        self.assertEqual(edges["CAP-FRAMED-PROOF-ITEMS"]["limit"], 65_536)

    def test_workload_backend_and_fault_dimensions_are_frozen(self) -> None:
        workload = self.manifest["workload"]
        self.assertEqual(workload["durationMs"], 1_800_000)
        self.assertEqual(workload["minEligibleOperations"], 1_000)
        self.assertEqual(workload["tenants"], 2)
        self.assertEqual(workload["clientsPerTenant"], 2)
        self.assertEqual(workload["sampleIntervalMs"], 15_000)
        self.assertEqual(workload["latencyPercentiles"], [50, 95, 99])
        self.assertEqual(len(workload["operationMix"]), 9)
        services = {service["logicalId"]: service for service in self.manifest["backendIdentity"]["services"]}
        self.assertEqual(
            set(services),
            {
                "SVC-HOSTED-01",
                "STORE-PG-01",
                "BACKUP-CUSTODY-01",
                "WITNESS-OP-01",
                "WITNESS-OP-02",
                "WITNESS-OP-03",
                "WITNESS-OP-04",
                "TELEMETRY-01",
            },
        )
        self.assertIn("no embedded database", services["STORE-PG-01"]["deployment"])
        self.assertGreaterEqual(len(self.manifest["faultPoints"]), 10)
        for fault in self.manifest["faultPoints"]:
            self.assertTrue(fault["expected"])
            self.assertTrue(fault["prohibited"])

    def test_suite_registry_exactly_matches_task_lanes(self) -> None:
        suites = self.manifest["suites"]
        self.assertEqual(set(suites), set(m7q.SUITE_MODES))
        self.assertEqual(len(suites), 20)
        for suite, mode in m7q.SUITE_MODES.items():
            self.assertEqual(suites[suite]["mode"], mode)
            self.assertEqual(suites[suite]["ownerTask"], m7q.SUITE_OWNERS[suite])
        tasks_text = TASKS_PATH.read_text(encoding="utf-8")
        for suite, mode in m7q.SUITE_MODES.items():
            self.assertIn(f"python scripts/m7-qualify.py {suite} --mode {mode}", tasks_text)

    def test_fixture_cases_are_unique_and_cover_all_frozen_references(self) -> None:
        cases = self.manifest["cases"]
        self.assertEqual(len(cases), 52)
        fixture_cases = [case for case in cases if case["suite"] == "fixtures"]
        self.assertEqual(
            [case["caseId"] for case in fixture_cases],
            [f"M7Q-FIX-{index:03d}" for index in range(1, 9)],
        )
        self.assertTrue(all(case["mode"] == "contract" for case in fixture_cases))
        self.assertTrue(all(case["expectedOutcome"] == "oracle-passed" for case in fixture_cases))
        self.assertGreaterEqual(sum(len(case["assertions"]) for case in fixture_cases), 32)
        self.assertEqual(
            {ref for case in fixture_cases for ref in case["revocations"]},
            {row["id"] for row in self.manifest["revocations"]},
        )
        self.assertEqual(
            {ref for case in fixture_cases for ref in case["capacityEdges"]},
            {row["id"] for row in self.manifest["capacityEdges"]},
        )
        self.assertEqual(
            {ref for case in fixture_cases for ref in case["faultPoints"]},
            {row["id"] for row in self.manifest["faultPoints"]},
        )

    def test_audit_m7_cases_are_registered_as_evidence_records(self) -> None:
        audit = [case for case in self.manifest["cases"] if case["suite"] == "audit-m7"]
        self.assertEqual(
            [case["caseId"] for case in audit],
            [f"M7Q-AUDIT-M7-{index:03d}" for index in range(1, 8)],
        )
        self.assertTrue(all(case["mode"] == "evidence" for case in audit))
        self.assertTrue(all(case["ownerTask"] == "M7-4.2" for case in audit))
        self.assertTrue(all(case["status"] == "frozen-evidence-record" for case in audit))
        self.assertTrue(all(case["expectedOutcome"] == "evidence-passed" for case in audit))
        self.assertIn("AC-14", {criterion for case in audit for criterion in case["acceptanceCriteria"]})
        self.assertEqual(sum(len(case["assertions"]) for case in audit), 26)

    def test_dossier_and_decision_cases_are_registered_as_evidence_records(self) -> None:
        dossier = [case for case in self.manifest["cases"] if case["suite"] == "dossier"]
        decision = [case for case in self.manifest["cases"] if case["suite"] == "decision"]
        self.assertEqual([case["caseId"] for case in dossier], [f"M7Q-DOSSIER-{index:03d}" for index in range(1, 4)])
        self.assertEqual([case["caseId"] for case in decision], [f"M7Q-DECISION-{index:03d}" for index in range(1, 4)])
        self.assertTrue(all(case["mode"] == "evidence" for case in dossier + decision))
        self.assertTrue(all(case["status"] == "frozen-evidence-record" for case in dossier + decision))
        self.assertTrue(all(case["expectedOutcome"] == "evidence-passed" for case in dossier + decision))
        self.assertTrue(all(case["ownerTask"] == "M7-4.3" for case in dossier))
        self.assertTrue(all(case["ownerTask"] == "M7-4.4" for case in decision))
        self.assertEqual(sum(len(case["assertions"]) for case in dossier), 13)
        self.assertEqual(sum(len(case["assertions"]) for case in decision), 11)
        dossier_ac = {criterion for case in dossier for criterion in case["acceptanceCriteria"]}
        decision_ac = {criterion for case in decision for criterion in case["acceptanceCriteria"]}
        self.assertGreaterEqual(dossier_ac, {"AC-02", "AC-08", "AC-14"})
        self.assertGreaterEqual(decision_ac, {"AC-01", "AC-13", "AC-14"})

    def test_rollout_cases_are_registered_under_m7_3_4(self) -> None:
        rollout = [case for case in self.manifest["cases"] if case["suite"] == "rollout"]
        self.assertEqual([case["caseId"] for case in rollout], [f"M7Q-ROLLOUT-{index:03d}" for index in range(1, 5)])
        self.assertTrue(all(case["mode"] == "real" for case in rollout))
        self.assertTrue(all(case["ownerTask"] == "M7-3.4" for case in rollout))
        self.assertTrue(all(case["status"] == "frozen-real-case" for case in rollout))
        self.assertEqual({tuple(case["tenants"]) for case in rollout}, {("TEAM-ALPHA", "TEAM-BETA")})
        self.assertIn("REV-WIT-A-04-NOTE-KEY", rollout[3]["revocations"])
        self.assertIn("FP-STALE-WRITER", rollout[3]["faultPoints"])
        for case in rollout:
            self.assertGreaterEqual(len(case["assertions"]), 4)
            self.assertIn("exact operation denominator and exclusion ledger", case["evidenceRequirements"])

    def test_terms_and_exit_cases_are_registered_under_their_owning_rows(self) -> None:
        cases = self.manifest["cases"]
        terms = [case for case in cases if case["suite"] == "terms"]
        exit_cases = [case for case in cases if case["suite"] == "exit"]
        self.assertEqual([case["caseId"] for case in terms], [f"M7Q-TERMS-{index:03d}" for index in range(1, 4)])
        self.assertEqual([case["caseId"] for case in exit_cases], [f"M7Q-EXIT-{index:03d}" for index in range(1, 5)])
        self.assertTrue(all(case["mode"] == "contract" for case in terms))
        self.assertTrue(all(case["ownerTask"] == "M7-1.3" for case in terms))
        self.assertTrue(all(case["mode"] == "real" for case in exit_cases))
        self.assertTrue(all(case["ownerTask"] == "M7-3.2" for case in exit_cases))
        self.assertTrue(all(case["status"] == "frozen-real-case" for case in exit_cases))

    def test_manifest_negative_validation_fails_closed(self) -> None:
        bad = copy.deepcopy(self.manifest)
        bad["tenants"] = bad["tenants"][:1]
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        bad["cases"][0]["assertions"] = []
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        bad["outcomeVocabulary"]["service"][0] = "accepted"
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        bad["witnessRoster"]["operatorAliases"][3]["alias"] = "WIT-A-99"
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        bad["capacityEdges"][1]["limit"] += 1
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        bad["revocations"][2]["expectedEffect"] = "oracle-refused"
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        rollout = [case for case in bad["cases"] if case["suite"] == "rollout"]
        rollout[3]["assertions"] = rollout[3]["assertions"][:-1]
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)
        bad = copy.deepcopy(self.manifest)
        rollout = [case for case in bad["cases"] if case["suite"] == "rollout"]
        rollout[3]["revocations"] = []
        self.assert_failure(m7q.ERR_MANIFEST, m7q.validate_case_manifest, bad)


class ProfileValidationTests(M7QualifyTestCase):
    def test_valid_disposable_profile_is_accepted(self) -> None:
        summary = m7q.validate_test_profile(m7q.valid_profile_template(), load_manifest())
        self.assertEqual(summary["environment"], m7q.DISPOSABLE_ENVIRONMENT)
        self.assertGreaterEqual(len(summary["endpointPins"]), 8)
        self.assertRegex(summary["profileDigest"], r"^sha384:[0-9a-f]{96}$")

        for endpoint in ("https://169.254.10.20:4443", "https://[fe80::1]:4443", "https://[fd00::10]:4443"):
            profile = m7q.valid_profile_template()
            profile["services"]["hostedService"]["endpoint"] = endpoint
            m7q.validate_test_profile(profile, load_manifest())

    def test_production_target_is_rejected(self) -> None:
        profile = m7q.valid_profile_template()
        profile["production"] = True
        self.assert_failure(m7q.ERR_PRODUCTION_TARGET, m7q.validate_test_profile, profile)
        profile = m7q.valid_profile_template()
        profile["environment"] = "m7-production-qualification"
        self.assert_failure(m7q.ERR_PRODUCTION_TARGET, m7q.validate_test_profile, profile)
        profile = m7q.valid_profile_template()
        profile["services"]["hostedService"]["endpoint"] = "https://m7q-prod.test:4443"
        self.assert_failure(m7q.ERR_PRODUCTION_TARGET, m7q.validate_test_profile, profile)

    def test_malformed_endpoint_urls_fail_closed(self) -> None:
        for endpoint in (
            "https://[::1:4443",
            "https://[127.0.0.1]:4443",
            "https://bad_host.test:4443",
            "https://bad%25host.test:4443",
            "https://[fe80::1%eth0]:4443",
            "https://[fe80::1%25eth0]:4443",
        ):
            profile = m7q.valid_profile_template()
            profile["services"]["hostedService"]["endpoint"] = endpoint
            self.assert_failure(m7q.ERR_ENDPOINT_NOT_DISPOSABLE, m7q.validate_test_profile, profile)

    def test_non_disposable_endpoints_are_rejected(self) -> None:
        for endpoint in (
            "https://203.0.113.10:443",
            "https://8.8.8.8:443",
            "https://service.example.com:443",
            "https://m7q-evil.com:443",
        ):
            profile = m7q.valid_profile_template()
            profile["services"]["hostedService"]["endpoint"] = endpoint
            self.assert_failure(m7q.ERR_ENDPOINT_NOT_DISPOSABLE, m7q.validate_test_profile, profile)

    def test_missing_services_are_rejected(self) -> None:
        profile = m7q.valid_profile_template()
        del profile["services"]["postgres"]
        self.assert_failure(m7q.ERR_MISSING_SERVICE, m7q.validate_test_profile, profile)
        profile = m7q.valid_profile_template()
        profile["services"]["witnessOperators"] = profile["services"]["witnessOperators"][:3]
        self.assert_failure(m7q.ERR_MISSING_SERVICE, m7q.validate_test_profile, profile)

    def test_independent_endpoint_identity_and_custody_pins_are_enforced(self) -> None:
        profile = m7q.valid_profile_template()
        profile["services"]["backupCustody"]["identityDigest"] = profile["services"]["hostedService"]["identityDigest"]
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

        profile = m7q.valid_profile_template()
        profile["services"]["backupCustody"]["endpoint"] = "HTTPS://M7Q-SERVICE.TEST:4443/"
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

        profile = m7q.valid_profile_template()
        profile["services"]["backupCustody"]["endpoint"] = "https://m7q-service.test.:4443"
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

        profile = m7q.valid_profile_template()
        profile["services"]["hostedService"]["endpoint"] = "https://[::1]:4443"
        profile["services"]["backupCustody"]["endpoint"] = "https://[0:0:0:0:0:0:0:1]:4443"
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

        profile = m7q.valid_profile_template()
        profile["services"]["witnessOperators"][1]["logicalId"] = "WITNESS-OP-01"
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

        profile = m7q.valid_profile_template()
        profile["services"]["extraService"] = copy.deepcopy(profile["services"]["hostedService"])
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

    def test_embedded_or_raw_secret_material_is_rejected(self) -> None:
        profile = m7q.valid_profile_template()
        profile["services"]["hostedService"]["endpoint"] = "https://user:password@m7q-service.test:4443"
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.validate_test_profile, profile)
        profile = m7q.valid_profile_template()
        profile["credentialRefs"]["CLIENT-A1"] = "raw-token-value"
        self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)
        profile = m7q.valid_profile_template()
        profile["apiKey"] = "not-a-reference"
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.validate_test_profile, profile)

    def test_runner_paths_are_repository_relative_and_non_escaping(self) -> None:
        for runner in ("/tmp/runner", "../runner", "scripts/../../runner", "..\\runner", "scripts\\..\\runner", "C:\\m7q\\runner", "\\\\m7q\\runner"):
            profile = m7q.valid_profile_template()
            profile["runners"]["linux"] = runner
            self.assert_failure(m7q.ERR_PROFILE, m7q.validate_test_profile, profile)

    def test_real_mode_without_profile_fails_prerequisite_closed(self) -> None:
        args = argparse.Namespace(profile=None)
        with mock.patch.dict(os.environ, {"ORD_M7_TEST_PROFILE": ""}):
            self.assert_failure(m7q.ERR_PREREQUISITE, m7q._load_profile_for_real_mode, args, load_manifest())


class EvidenceValidationTests(M7QualifyTestCase):
    def test_schema_document_is_valid_and_closed(self) -> None:
        schema = load_schema()
        validated = m7q.validate_evidence_schema_document(copy.deepcopy(schema))
        self.assertEqual(validated["$id"], "https://ordinality.invalid/schemas/pqvcs/m7-qualification-evidence/v1")
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["schema"]["const"], m7q.EVIDENCE_SCHEMA)
        bad = copy.deepcopy(schema)
        bad["properties"]["mode"]["enum"] = ["contract", "real"]
        self.assert_failure(m7q.ERR_SCHEMA, m7q.validate_evidence_schema_document, bad)
        bad = copy.deepcopy(schema)
        bad["properties"]["execution"]["properties"]["serviceInstances"]["items"]["properties"]["processCount"]["minimum"] = 0
        self.assert_failure(m7q.ERR_SCHEMA, m7q.validate_evidence_schema_document, bad)
        bad = copy.deepcopy(schema)
        del bad["properties"]["fixture"]["properties"]["tenants"]["uniqueItems"]
        self.assert_failure(m7q.ERR_SCHEMA, m7q.validate_evidence_schema_document, bad)

    def test_minimal_contract_and_real_evidence_positive_shapes(self) -> None:
        m7q.validate_run_evidence(m7q.minimal_valid_evidence("contract"), expected_mode="contract", expected_suite="fixtures")
        m7q.validate_run_evidence(m7q.minimal_valid_evidence("real"), expected_mode="real", expected_suite="store")

    def test_evidence_is_bound_to_suite_owner_case_manifest_and_counts(self) -> None:
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["task"] = "M7-1.1"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["summary"]["passed"] = 0
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("contract")
        self.assert_failure(
            m7q.ERR_EVIDENCE,
            m7q.validate_run_evidence,
            evidence,
            expected_case_ids={"M7Q-FIX-002"},
        )

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["evidenceRefs"][0]["digest"] = "not-a-digest"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

    def test_evidence_runtime_length_and_profile_bounds_are_enforced(self) -> None:
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["runId"] = "x" * 129
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["caseId"] = "x" * 129
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["caseId"] = "not-an-m7q-case"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["profile"] = {
            "profileDigest": "sha384:" + "d" * 96,
            "environment": m7q.DISPOSABLE_ENVIRONMENT,
            "endpointPins": [],
        }
        self.assert_failure(m7q.ERR_MISSING_SERVICE, m7q.validate_run_evidence, evidence)

    def test_real_evidence_endpoint_host_class_and_process_facts_are_enforced(self) -> None:
        evidence = m7q.minimal_valid_evidence("real")
        evidence["profile"]["endpointPins"][0]["hostClass"] = "public-ip"
        self.assert_failure(m7q.ERR_ENDPOINT_NOT_DISPOSABLE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("real")
        evidence["execution"]["serviceInstances"][0]["processCount"] = 0
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("real")
        evidence["execution"]["networkEvents"][0]["digest"] = "not-a-digest"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

    def test_simulated_real_mode_is_rejected(self) -> None:
        evidence = m7q.minimal_valid_evidence("real")
        evidence["execution"]["adapterKind"] = "simulator"
        self.assert_failure(m7q.ERR_SIMULATED_REAL_MODE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("real")
        evidence["execution"]["serviceInstances"][0]["simulated"] = True
        self.assert_failure(m7q.ERR_SIMULATED_REAL_MODE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("real")
        evidence["execution"]["authoritativeRereads"] = []
        self.assert_failure(m7q.ERR_SIMULATED_REAL_MODE, m7q.validate_run_evidence, evidence)

        evidence = m7q.minimal_valid_evidence("real")
        evidence["execution"]["independentProcesses"] = False
        self.assert_failure(m7q.ERR_SIMULATED_REAL_MODE, m7q.validate_run_evidence, evidence)

    def test_evidence_cannot_redefine_frozen_expectations_or_assertions(self) -> None:
        manifest = load_manifest()
        case = copy.deepcopy(manifest["cases"][0])
        case["assertions"] = [{"id": "minimal", "expect": "test-only evidence assertion"}]
        cases = [case]

        evidence = m7q.minimal_valid_evidence("contract")
        m7q.validate_evidence_matches_cases(evidence, cases)

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["expectedOutcome"] = "oracle-refused"
        evidence["cases"][0]["actualOutcome"] = "oracle-refused"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_evidence_matches_cases, evidence, cases)

        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["assertions"][0]["id"] = "substituted-assertion"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_evidence_matches_cases, evidence, cases)

    def test_zero_case_evidence_is_rejected(self) -> None:
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"] = []
        evidence["summary"]["caseCount"] = 0
        self.assert_failure(m7q.ERR_ZERO_CASES, m7q.validate_run_evidence, evidence)

    def test_secrets_in_evidence_are_rejected(self) -> None:
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["evidenceRefs"].append({"kind": "leak", "token": "abcdef" + "0123456789"})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.validate_run_evidence, evidence)
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["redaction"]["secretsFound"] = True
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.validate_run_evidence, evidence)

    def test_passing_evidence_requires_expected_outcomes_and_assertions(self) -> None:
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["actualOutcome"] = "oracle-refused"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)
        evidence = m7q.minimal_valid_evidence("contract")
        evidence["cases"][0]["assertions"][0]["result"] = "not-evaluated"
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_run_evidence, evidence)

    def test_scan_for_secrets_accepts_references_and_rejects_raw_shapes(self) -> None:
        m7q.scan_for_secrets({"credentialRef": "secretref://m7q/test", "digest": "sha384:" + "a" * 96})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"password": "x"})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"clientSecret": "x"})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"refreshToken": "x"})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"text": "-----BEGIN PRIVATE KEY-----"})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"text": "ghp_" + "abcdefghijklmnopqrstuvwxyz"})
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"text": "AKIA" + "ABCDEFGHIJKLMNOP"})
        jwt_like = "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12
        self.assert_failure(m7q.ERR_SECRET_IN_OUTPUT, m7q.scan_for_secrets, {"text": jwt_like})


class ExecutableLaneTests(M7QualifyTestCase):
    def test_fixtures_contract_lane_passes_and_reports_oracle_boundary(self) -> None:
        rc, stdout, stderr = self.run_cli("fixtures", "--mode", "contract")
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(stderr, "")
        result = json.loads(stdout)
        self.assertEqual(result["schema"], m7q.RESULT_SCHEMA)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["caseCount"], 8)
        self.assertEqual(result["executedCases"], [f"M7Q-FIX-{index:03d}" for index in range(1, 9)])
        self.assertGreaterEqual(result["assertionCount"], 32)
        self.assertIn("qualify only the frozen fixture harness", result["oracleBoundary"])
        self.assertRegex(result["manifestDigest"], r"^sha384:[0-9a-f]{96}$")

    def test_wrong_mode_is_refused(self) -> None:
        rc, stdout, stderr = self.run_cli_in_process("fixtures", "--mode", "real")
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertEqual(error["error"]["code"], m7q.ERR_MODE)

    def test_m8_registered_real_lane_fails_closed_without_profile(self) -> None:
        with mock.patch.dict(os.environ, {"ORD_M7_TEST_PROFILE": ""}):
            rc, stdout, stderr = self.run_cli_in_process("store", "--mode", "real")
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertEqual(error["error"]["code"], m7q.ERR_PREREQUISITE)
        self.assertIn("requires ORD_M7_TEST_PROFILE", error["error"]["message"])

    def test_registered_audit_m6_evidence_lane_uses_default_review_record(self) -> None:
        rc, stdout, stderr = self.run_cli_in_process("audit-m6", "--mode", "evidence")
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(stderr, "")
        result = json.loads(stdout)
        self.assertEqual(result["caseCount"], 11)
        self.assertEqual(result["executedCases"], [f"M7Q-AUDIT-M6-{index:03d}" for index in range(1, 12)])
        self.assertEqual(result["assertionCount"], 55)

    def test_registered_dossier_and_decision_evidence_lanes_use_default_records(self) -> None:
        for suite, count, assertions in (("dossier", 3, 13), ("decision", 3, 11)):
            rc, stdout, stderr = self.run_cli_in_process(suite, "--mode", "evidence")
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(stderr, "")
            result = json.loads(stdout)
            self.assertEqual(result["caseCount"], count)
            self.assertEqual(result["assertionCount"], assertions)
            self.assertEqual(result["executedCases"], [f"M7Q-{suite.upper()}-{index:03d}" for index in range(1, count + 1)])

    def test_evidence_lane_requires_durable_artifact_refs_for_dossier(self) -> None:
        evidence = json.loads((REPO / "docs" / "m7" / "dossier-evidence.json").read_text(encoding="utf-8"))
        for case in evidence["cases"]:
            case["evidenceRefs"] = [ref for ref in case["evidenceRefs"] if not ref["kind"].startswith("artifact:docs/m7/m8-wire-dossier")]
        with tempfile.TemporaryDirectory() as temp:
            evidence_path = Path(temp) / "evidence.json"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            rc, stdout, stderr = self.run_cli_in_process("dossier", "--mode", "evidence", "--evidence", str(evidence_path))
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertEqual(json.loads(stderr)["error"]["code"], m7q.ERR_EVIDENCE)

    def test_rollout_real_lane_is_registered_and_fails_closed_without_profile(self) -> None:
        rc, stdout, stderr = self.run_cli_in_process("rollout", "--mode", "real")
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertEqual(json.loads(stderr)["error"]["code"], m7q.ERR_PREREQUISITE)

    def test_registered_real_case_requires_profile_then_adapter_runner(self) -> None:
        manifest = copy.deepcopy(load_manifest())
        case = copy.deepcopy(manifest["cases"][0])
        case.update(
            {
                "caseId": "M7Q-STORE-001",
                "suite": "store",
                "mode": "real",
                "ownerTask": "M7-1.1",
                "status": "frozen-real-case",
                "title": "test-only real prerequisite probe",
                "expectedOutcome": "host-accepted",
            }
        )
        manifest["cases"].append(case)
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            manifest_path = temp_path / "cases.json"
            profile_path = temp_path / "profile.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            profile_path.write_text(json.dumps(m7q.valid_profile_template()), encoding="utf-8")
            with mock.patch.dict(os.environ, {"ORD_M7_TEST_PROFILE": ""}):
                rc, stdout, stderr = self.run_cli_in_process(
                    "store", "--mode", "real", "--case-manifest", str(manifest_path)
                )
            self.assertEqual(rc, 1)
            self.assertEqual(stdout, "")
            self.assertEqual(json.loads(stderr)["error"]["code"], m7q.ERR_PREREQUISITE)

            rc, stdout, stderr = self.run_cli_in_process(
                "store",
                "--mode",
                "real",
                "--profile",
                str(profile_path),
                "--case-manifest",
                str(manifest_path),
            )
            self.assertEqual(rc, 1)
            self.assertEqual(stdout, "")
            error = json.loads(stderr)
            self.assertEqual(error["error"]["code"], m7q.ERR_PREREQUISITE)
            self.assertIn("no production-adapter runner", error["error"]["message"])

    def test_native_cases_are_registered_for_m7_3_5_by_lane(self) -> None:
        native = [case for case in load_manifest()["cases"] if case["suite"] == "native"]
        linux = [case for case in native if case["caseId"].startswith("M7Q-NATIVE-LINUX-")]
        windows = [case for case in native if case["caseId"].startswith("M7Q-NATIVE-WINDOWS-")]
        self.assertEqual([case["caseId"] for case in linux], [f"M7Q-NATIVE-LINUX-{index:03d}" for index in range(1, 5)])
        self.assertEqual([case["caseId"] for case in windows], [f"M7Q-NATIVE-WINDOWS-{index:03d}" for index in range(1, 6)])
        for case in native:
            self.assertEqual(case["mode"], "real")
            self.assertEqual(case["ownerTask"], "M7-3.5")
            self.assertEqual(case["status"], "frozen-real-case")
            self.assertTrue(case["acceptanceCriteria"])
        self.assertIn("linux-unshare-user-net backend identity", linux[0]["evidenceRequirements"])
        self.assertIn("windows-appcontainer backend identity", windows[0]["evidenceRequirements"])
        covered = {criterion for case in native for criterion in case["acceptanceCriteria"]}
        self.assertGreaterEqual(covered, {"AC-02", "AC-07", "AC-10", "AC-14"})
        self.assertIn("python scripts/m7-qualify.py native --mode real", TASKS_PATH.read_text(encoding="utf-8"))

    def native_host_cases(self) -> tuple[str, str, list[dict]]:
        lane = m7q.host_native_lane()
        backend = "linux-unshare-user-net" if lane == "linux" else "windows-appcontainer"
        prefix = f"M7Q-NATIVE-{lane.upper()}-"
        validated = m7q.validate_case_manifest(copy.deepcopy(load_manifest()))
        cases = [case for case in validated["cases"] if case["suite"] == "native" and case["caseId"].startswith(prefix)]
        return lane, backend, cases

    def native_source_record(self) -> dict:
        branch = m7q.current_git_text(["rev-parse", "--abbrev-ref", "HEAD"], "$.source.gitBranch")
        return {
            "capturedAtMs": 0,
            "gitRevision": m7q.current_git_text(["rev-parse", "HEAD"], "$.source.gitRevision"),
            "gitTree": m7q.current_git_text(["rev-parse", "HEAD^{tree}"], "$.source.gitTree"),
            "gitBranch": None if branch == "HEAD" else branch,
            "gitDetachedHead": branch == "HEAD",
            "gitDirty": False,
            "gitStatusEntryCount": 0,
            "gitStatusSha384": m7q.sha384_bytes(b""),
            "cargoLockSha384": m7q.sha384_file(REPO / "Cargo.lock"),
            "rustToolchainTomlSha384": m7q.sha384_file(REPO / "rust-toolchain.toml"),
            "nativeRehearsalSha384": m7q.sha384_file(REPO / "scripts" / "m7-native-rehearsal.py"),
            "offlineRunnerSha384": m7q.sha384_file(REPO / "scripts" / "m7-offline.py"),
        }

    def test_native_real_runner_accepts_matching_passing_rehearsal(self) -> None:
        lane, backend, cases = self.native_host_cases()
        with tempfile.TemporaryDirectory() as temporary:
            output_root = Path(temporary)
            run_dir = output_root / "native-unit"
            run_dir.mkdir()
            payload = {
                "schema": "pqvcs/m7-native-rehearsal/v1",
                "ok": True,
                "status": "passed",
                "lane": lane,
                "hostLane": lane,
                "backend": backend,
                "syntheticOnly": True,
                "externalTenantData": False,
                "g2ApprovalClaimed": False,
                "source": self.native_source_record(),
                "runDirectory": str(run_dir),
                "cases": [
                    {
                        "caseId": case["caseId"],
                        "status": "passed",
                        "assertions": [
                            {"id": assertion["id"], "result": "passed", "detailDigest": "sha384:" + "a" * 96}
                            for assertion in case["assertions"]
                        ],
                    }
                    for case in cases
                ],
            }
            (run_dir / "native-summary.json").write_text(json.dumps(payload), encoding="utf-8")
            completed = SimpleNamespace(returncode=0, stdout=json.dumps(payload).encode(), stderr=b"")
            with mock.patch.object(m7q.subprocess, "run", return_value=completed) as run:
                profile, summary, executed, assertion_count = m7q.run_native_cases(
                    cases,
                    output_root=output_root,
                    run_id="native-unit",
                )
        self.assertEqual(executed, [case["caseId"] for case in cases])
        self.assertEqual(assertion_count, sum(len(case["assertions"]) for case in cases))
        self.assertEqual(summary["caseCount"], len(cases))
        self.assertEqual(summary["nativeLane"], lane)
        self.assertEqual(summary["offlineBackend"], backend)
        self.assertEqual(summary["nativeSourceRevision"], m7q.current_git_text(["rev-parse", "HEAD"], "$.source.gitRevision"))
        self.assertEqual(summary["nativeSourceTree"], m7q.current_git_text(["rev-parse", "HEAD^{tree}"], "$.source.gitTree"))
        self.assertEqual(profile["environment"], m7q.DISPOSABLE_ENVIRONMENT)
        command = run.call_args.args[0]
        self.assertEqual(Path(command[1]).name, "m7-native-rehearsal.py")
        self.assertIn("--json", command)
        self.assertIn("--lane", command)
        self.assertIn(lane, command)

    def test_native_source_provenance_rejects_dirty_or_inherited_source(self) -> None:
        source = self.native_source_record()
        source["gitDirty"] = True
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_native_source_provenance, {"source": source})

        source = self.native_source_record()
        source["gitRevision"] = "0" * 40
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_native_source_provenance, {"source": source})

        source = self.native_source_record()
        source["offlineRunnerSha384"] = "sha384:" + "0" * 96
        self.assert_failure(m7q.ERR_EVIDENCE, m7q.validate_native_source_provenance, {"source": source})

    def test_native_real_runner_fails_closed_on_harness_failure(self) -> None:
        lane, backend, cases = self.native_host_cases()
        payload = {
            "schema": "pqvcs/m7-native-rehearsal/v1",
            "ok": False,
            "status": "failed",
            "lane": lane,
            "hostLane": lane,
            "backend": backend,
            "error": {"message": "synthetic failure"},
            "cases": [],
        }
        completed = SimpleNamespace(returncode=1, stdout=json.dumps(payload).encode(), stderr=b"")
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(m7q.subprocess, "run", return_value=completed):
                self.assert_failure(
                    m7q.ERR_EVIDENCE,
                    m7q.run_native_cases,
                    cases,
                    output_root=Path(temporary),
                    run_id="native-unit",
                )

    def test_evidence_lane_validates_immutable_case_set_without_contract_oracle_execution(self) -> None:
        manifest = copy.deepcopy(load_manifest())
        manifest["cases"] = [case for case in manifest["cases"] if case["suite"] != "audit-m6"]
        case = copy.deepcopy(manifest["cases"][0])
        case.update(
            {
                "caseId": "M7Q-AUDIT-M6-900",
                "suite": "audit-m6",
                "mode": "evidence",
                "ownerTask": "M7-4.1",
                "status": "frozen-evidence-record",
                "title": "test-only evidence validation probe",
                "expectedOutcome": "evidence-passed",
                "assertions": [{"id": "minimal", "expect": "test-only evidence assertion"}],
            }
        )
        manifest["cases"].append(case)
        evidence = m7q.minimal_valid_evidence("evidence")
        evidence["cases"][0]["caseId"] = "M7Q-AUDIT-M6-900"
        evidence["cases"][0]["expectedOutcome"] = "evidence-passed"
        evidence["cases"][0]["actualOutcome"] = "evidence-passed"
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            manifest_path = temp_path / "cases.json"
            evidence_path = temp_path / "evidence.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            rc, stdout, stderr = self.run_cli_in_process(
                "audit-m6",
                "--mode",
                "evidence",
                "--evidence",
                str(evidence_path),
                "--case-manifest",
                str(manifest_path),
            )
            self.assertEqual(rc, 0, stderr)
            result = json.loads(stdout)
            self.assertEqual(result["executedCases"], ["M7Q-AUDIT-M6-900"])
            self.assertEqual(result["evidence"]["caseCount"], 1)

            evidence["cases"][0]["caseId"] = "M7Q-AUDIT-M6-999"
            evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
            rc, stdout, stderr = self.run_cli_in_process(
                "audit-m6",
                "--mode",
                "evidence",
                "--evidence",
                str(evidence_path),
                "--case-manifest",
                str(manifest_path),
            )
            self.assertEqual(rc, 1)
            self.assertEqual(stdout, "")
            self.assertEqual(json.loads(stderr)["error"]["code"], m7q.ERR_EVIDENCE)

    def test_unsupported_json_integer_and_deep_scan_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "large-integer.json"
            path.write_text('{"schema": ' + "1" * 5000 + "}\n", encoding="utf-8")
            self.assert_failure(m7q.ERR_MANIFEST, m7q.load_json_file, path, m7q.ERR_MANIFEST)

        deep = {}
        cursor = deep
        for _ in range(1200):
            cursor["child"] = {}
            cursor = cursor["child"]
        m7q.scan_for_secrets(deep)

    def test_nonstandard_json_constants_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "nan.json"
            path.write_text('{"schema": NaN}\n', encoding="utf-8")
            self.assert_failure(m7q.ERR_MANIFEST, m7q.load_json_file, path, m7q.ERR_MANIFEST)

    def test_error_paths_with_secret_shapes_are_redacted_before_printing(self) -> None:
        error = m7q.HarnessFailure(m7q.ERR_MANIFEST, "unsafe detail", "$.xoxb-abcdefghijklmnop")
        redacted = m7q.safe_error_json(error)
        self.assertEqual(redacted["error"]["code"], m7q.ERR_MANIFEST)
        self.assertEqual(redacted["error"]["path"], "$")
        self.assertEqual(redacted["error"]["message"], "validation failure detail redacted")
        m7q.scan_for_secrets(redacted)

    def test_duplicate_json_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "duplicate.json"
            path.write_text('{"schema":"x","schema":"y"}\n', encoding="utf-8")
            self.assert_failure(m7q.ERR_MANIFEST, m7q.load_json_file, path, m7q.ERR_MANIFEST)


class ArtifactTests(M7QualifyTestCase):
    def test_artifacts_exist_and_use_lf_endings(self) -> None:
        for path in (RUNNER_PATH, MANIFEST_PATH, SCHEMA_PATH, DOC_PATH, Path(__file__)):
            self.assertTrue(path.is_file(), path.as_posix())
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, path.as_posix())
            self.assertTrue(data.endswith(b"\n"), path.as_posix())

    def test_documentation_freezes_required_contract_terms(self) -> None:
        text = DOC_PATH.read_text(encoding="utf-8")
        for required in (
            "two synthetic tenants",
            "two clients each",
            "closed-pending-g1-g2-g3",
            "SVC-T0",
            "REV-A2-EXPORTER",
            "16 MiB and 512 dependency objects",
            "32 proofs, 64 MiB, 2,048 objects, and 4,096 entries",
            "at least 1,000 eligible operations",
            "separately operated PostgreSQL service",
            "ERR_M7_PRODUCTION_TARGET",
            "ERR_M7_MISSING_SERVICE",
            "ERR_M7_SIMULATED_REAL_MODE",
            "ERR_M7_ZERO_CASES",
            "ERR_M7_SECRET_IN_OUTPUT",
            "M7Q-FIX cases qualify only this fixture freeze",
            "not evidence for later hosted-service features",
        ):
            self.assertIn(required, text)

    def test_no_committed_key_or_raw_secret_literals(self) -> None:
        for path in (RUNNER_PATH, MANIFEST_PATH, SCHEMA_PATH, DOC_PATH):
            text = path.read_text(encoding="utf-8")
            for forbidden in ("BEGIN PRIVATE KEY", "BEGIN ML-DSA", "hard-coded nonce"):
                self.assertNotIn(forbidden, text, path.as_posix())

    def test_harness_paths_in_manifest_match_real_artifacts(self) -> None:
        harness = self_manifest = load_manifest()["harness"]
        self.assertEqual(harness["runner"], "scripts/m7-qualify.py")
        self.assertEqual(harness["manifest"], "docs/m7/qualification-case-manifest.json")
        self.assertEqual(harness["evidenceSchema"], "docs/m7/qualification-evidence-schema.json")
        self.assertEqual(harness["documentation"], "docs/m7/service-fixture-contract.md")
        self.assertEqual(harness["tests"], "docs/m7/test_m7_qualify.py")
        for relative in self_manifest.values():
            self.assertTrue((REPO / relative).is_file(), relative)


if __name__ == "__main__":
    unittest.main()
