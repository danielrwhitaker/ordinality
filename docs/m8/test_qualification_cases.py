#!/usr/bin/env python3
"""Contract tests for the M8-0.2 real-lane case and evidence overlays."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import m8_check as m8

REPO = Path(__file__).resolve().parents[2]
CHECK_PATH = REPO / "scripts" / "m8-check.py"
REGISTRY_PATH = REPO / "docs" / "m8" / "qualification-case-registry.json"
SCHEMA_PATH = REPO / "docs" / "m8" / "qualification-evidence-schema.json"
CONTRACT_PATH = REPO / "docs" / "m8" / "disposable-topology-contract.md"
TASKS_PATH = REPO / "docs" / "m8" / "tasks.md"


def digest(label: str) -> str:
    return m8.sha384_json({"test": label})


def ref(kind: str, label: str) -> dict:
    return {"kind": kind, "digest": digest(label)}


class M8CaseTest(unittest.TestCase):
    def assert_failure(self, code: str, fn, *args, **kwargs) -> None:
        with self.assertRaises(m8.HarnessFailure) as raised:
            fn(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH")
        env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pp}" if existing_pp else str(REPO)
        completed = subprocess.run(
            [sys.executable, str(CHECK_PATH), *args],
            cwd=REPO,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return completed.returncode, completed.stdout, completed.stderr


class RegistryTests(M8CaseTest):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = m8.load_registry_bundle()
        cls.registry = cls.bundle["registry"]
        cls.cases = cls.bundle["cases"]

    def test_registry_identity_boundary_and_artifact_paths(self) -> None:
        registry = self.registry
        self.assertEqual(registry["schema"], m8.REGISTRY_SCHEMA)
        self.assertEqual(registry["task"], "M8-0.2")
        self.assertEqual(registry["acceptanceCriteria"], ["AC-01", "AC-03", "AC-14"])
        boundary = registry["boundary"]
        self.assertTrue(boundary["syntheticOnly"])
        self.assertFalse(boundary["externalTenantData"])
        self.assertEqual(boundary["externalAdmission"], "closed-prohibited")
        self.assertEqual(boundary["g1"], "closed")
        self.assertEqual(boundary["g3"], "ineligible")
        self.assertEqual(boundary["freeze"], "candidate-only-no-1.0-freeze")
        self.assertEqual(boundary["realResultSimulation"], "prohibited")
        self.assertEqual(registry["runnerPaths"]["replayRunner"], "scripts/m8_replay.py")
        for relative in registry["runnerPaths"].values():
            self.assertTrue((REPO / relative).is_file(), relative)

    def test_twelve_non_native_suites_and_native_sets_are_exactly_enumerated(self) -> None:
        suites = self.registry["suiteRegistry"]
        self.assertEqual(list(suites), m8.REAL_SUITE_ORDER)
        self.assertEqual(len(m8.NON_NATIVE_SUITES), 12)
        tasks = TASKS_PATH.read_text(encoding="utf-8")
        for suite in m8.REAL_SUITE_ORDER:
            self.assertEqual(suites[suite]["mode"], "real")
            self.assertEqual(suites[suite]["inheritedM7SuiteId"], suite)
            self.assertEqual(suites[suite]["inheritedM7Mode"], "real")
            command = f"python scripts/m7-qualify.py {suite} --mode real"
            self.assertEqual(suites[suite]["command"], command)
            self.assertIn(command, tasks)
        native = self.registry["nativeSets"]
        self.assertEqual(set(native), {"linux", "windows"})
        self.assertEqual(native["linux"]["registeredCaseIds"], [f"M8Q-NATIVE-LINUX-{index:03d}" for index in range(1, 5)])
        self.assertEqual(native["windows"]["registeredCaseIds"], [f"M8Q-NATIVE-WINDOWS-{index:03d}" for index in range(1, 6)])
        self.assertEqual(native["linux"]["backend"], "linux-unshare-user-net")
        self.assertEqual(native["windows"]["backend"], "windows-appcontainer")
        self.assertFalse(native["linux"]["profileRequired"])
        self.assertFalse(native["windows"]["profileRequired"])

    def test_failed_prerequisites_have_exact_zero_effect_controls(self) -> None:
        prerequisites = self.registry["prerequisites"]
        self.assertEqual(set(prerequisites), set(m8.REQUIRED_PREREQUISITES))
        for prerequisite_id, row in prerequisites.items():
            self.assertTrue(row["effect"], prerequisite_id)
            self.assertTrue(row["zeroDurableEffects"], prerequisite_id)
        self.assertIn("zero cases execute", prerequisites["PREREQ-OPERATOR-PROFILE"]["effect"])
        self.assertIn("no provisioning", prerequisites["PREREQ-OPERATOR-PROFILE"]["effect"])
        self.assertIn("cannot substitute", prerequisites["PREREQ-LIVE-SERVICES"]["effect"])
        self.assertIn("no proxy-only", prerequisites["PREREQ-NATIVE-ISOLATION"]["effect"])

    def test_case_registry_is_nonempty_unique_and_effect_exact(self) -> None:
        self.assertEqual(len(self.cases), 65)
        self.assertEqual(len({case["caseId"] for case in self.cases}), 65)
        expected_counts = {
            "network": 5,
            "store": 6,
            "policy": 4,
            "review": 4,
            "witness": 5,
            "protected": 5,
            "lifecycle": 4,
            "exit": 4,
            "backup": 4,
            "restore": 5,
            "incident": 5,
            "rollout": 5,
            "native": 9,
        }
        self.assertEqual(self.bundle["suiteCounts"], expected_counts)
        for case in self.cases:
            self.assertEqual(case["mode"], "real")
            self.assertEqual(case["status"], "registered-real-case")
            self.assertGreaterEqual(len(case["assertions"]), 3, case["caseId"])
            self.assertIn("exact", case["expectedEffect"]["positive"].lower())
            self.assertTrue(case["expectedEffect"]["negativeControls"], case["caseId"])
            accounting = case["expectedEffect"]["effectAccounting"]
            self.assertEqual(accounting["negative"], "zero-new-durable-effects")
            self.assertEqual(accounting["retryDelta"], "zero-additional-durable-effects")
            self.assertEqual(accounting["uncertain"], "authoritative-reread-before-any-repeat")
            self.assertGreaterEqual(len(case["evidenceRequirements"]), 2)
        self.assertIn("HF-WIT-07", next(case for case in self.cases if case["caseId"] == "M8Q-WIT-002")["title"])
        net003 = next(case for case in self.cases if case["caseId"] == "M8Q-NET-003")
        self.assertIn("PROOF-A-1-COPY", net003["expectedEffect"]["positive"])
        for denial in ("stale", "placeholder", "expired", "revoked", "missing-signer", "non-Continue", "missing-G3"):
            self.assertIn(denial, net003["expectedEffect"]["positive"])
        m7_ids = {case["caseId"] for case in json.loads((REPO / "docs/m7/qualification-case-manifest.json").read_text(encoding="utf-8"))["cases"]}
        inherited = {inherited_id for case in self.cases for inherited_id in case["inheritedM7Cases"]}
        self.assertLessEqual(inherited, m7_ids)
        self.assertTrue(all(not case["inheritedM7Cases"] for case in self.cases if case["suite"] == "incident"))

    def test_native_fragments_preserve_m7_case_sets(self) -> None:
        for lane, count in (("linux", 4), ("windows", 5)):
            selected = [case for case in self.cases if case.get("nativeSet") == lane]
            self.assertEqual(len(selected), count)
            inherited = self.registry["nativeSets"][lane]["inheritedM7CaseIds"]
            self.assertEqual([case["inheritedM7Cases"][0] for case in selected], inherited)
            for case in selected:
                self.assertEqual(len(case["inheritedM7Cases"]), 1)
                self.assertIn("native-isolation-probe", case["expectedEffect"]["requiredObservations"])
                self.assertEqual(case["topologyRefs"], [])

    def test_empty_suite_duplicate_ids_secrets_and_fragment_tampering_are_rejected(self) -> None:
        fragment = copy.deepcopy(next(iter(self.bundle["fragments"].values())))
        empty = copy.deepcopy(fragment)
        empty["cases"] = []
        self.assert_failure(m8.ERR_ZERO_CASES, m8.validate_case_fragment, empty, "test.json", self.registry)

        duplicate = copy.deepcopy(fragment)
        duplicate["cases"].append(copy.deepcopy(duplicate["cases"][0]))
        self.assert_failure(m8.ERR_DUPLICATE_ID, m8.validate_case_fragment, duplicate, "test.json", self.registry)

        secret = copy.deepcopy(fragment)
        secret["secret"] = "not-empty"
        self.assert_failure(m8.ERR_SECRET_IN_OUTPUT, m8.validate_case_fragment, secret, "test.json", self.registry)

        tampered_registry = copy.deepcopy(self.registry)
        tampered_registry["caseFragments"][0]["digest"] = digest("wrong-fragment")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "registry.json"
            path.write_text(json.dumps(tampered_registry), encoding="utf-8")
            self.assert_failure(m8.ERR_FRAGMENT, m8.load_registry_bundle, path)

    def test_registry_cli_passes(self) -> None:
        rc, stdout, stderr = self.run_cli("registry")
        self.assertEqual(rc, 0, stderr)
        result = json.loads(stdout)
        self.assertEqual(result["schema"], m8.RESULT_SCHEMA)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["nonNativeSuiteCount"], 12)
        self.assertEqual(result["nativeSetCount"], 2)
        self.assertEqual(result["caseCount"], 65)


class EvidenceTests(M8CaseTest):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = m8.load_registry_bundle()
        cls.registry = cls.bundle["registry"]
        cls.case = next(case for case in cls.bundle["cases"] if case["suite"] == "network")

    def _pins(self, services: list[str]) -> list[dict]:
        return [
            {"service": service, "logicalId": service, "identityDigest": digest("pin-" + service), "hostClass": "loopback"}
            for service in services
        ]

    def _evidence_cases(self, cases: list[dict]) -> list[dict]:
        return [
            {
                "caseId": case["caseId"],
                "expectedOutcome": case["expectedOutcome"],
                "actualOutcome": case["expectedOutcome"],
                "status": "PASS",
                "assertions": [{"id": row["id"], "result": "passed", "detailDigest": digest("assertion-" + case["caseId"] + "-" + row["id"])} for row in case["assertions"]],
                "beforeStateDigest": digest("before-" + case["caseId"]),
                "afterStateDigest": digest("after-" + case["caseId"]),
                "durableEffectCount": 1,
                "faults": [],
                "evidenceRefs": [ref("unit-evidence", case["caseId"])],
                "observations": case["expectedEffect"]["requiredObservations"],
            }
            for case in cases
        ]

    def minimal_evidence(self) -> dict:
        selected = [case for case in self.bundle["cases"] if case["suite"] == "network"]
        services = [service for service in m8.TOPOLOGY_SERVICES if any(service in case["topologyRefs"] for case in selected)]
        pins = self._pins(services)
        fragment_ref = next(item for item in self.registry["caseFragments"] if item["suite"] == "network")
        registry_digest = m8.sha384_file(REGISTRY_PATH)
        return {
            "schema": m8.EVIDENCE_SCHEMA,
            "runId": "unit-run",
            "suite": "network",
            "nativeSet": None,
            "mode": "real",
            "task": "M8-3.2",
            "generatedAtMs": 1,
            "candidate": {
                "sourceRevision": "0" * 40,
                "sourceDirty": False,
                "inputDigest": digest("input"),
                "configurationDigest": digest("config"),
                "lockfileDigest": digest("lock"),
                "toolchainDigest": digest("toolchain"),
                "caseRegistryDigest": registry_digest,
                "binaryDigests": {"ord": digest("ord")},
            },
            "topology": {
                "overlay": m8.M8_DISPOSABLE_TOPOLOGY,
                "environment": m8.M7_DISPOSABLE_ENVIRONMENT,
                "authorizationRef": "unit-local-authorization",
                "externalTenantData": False,
                "g1": "closed",
                "g3": "ineligible",
                "endpointPins": pins,
            },
            "profile": {"profileDigest": digest("profile"), "environment": m8.M7_DISPOSABLE_ENVIRONMENT, "endpointPins": copy.deepcopy(pins)},
            "fixture": {
                "registryDigest": registry_digest,
                "fragmentDigests": {fragment_ref["path"]: fragment_ref["digest"]},
                "tenants": ["TEAM-ALPHA", "TEAM-BETA"],
                "clients": ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"],
            },
            "execution": {
                "adapterKind": "production-adapter",
                "independentProcesses": True,
                "actualNetwork": True,
                "serviceInstances": [{"service": service, "processCount": 1, "independent": True, "simulated": False} for service in services],
                "networkEvents": [{"kind": "tls-session", "digest": digest("network")}],
                "authoritativeRereads": [{"subjectDigest": digest("subject"), "freshConnection": True}],
                "databaseSequences": ["db-seq-1"],
                "custodySequences": ["custody-seq-1"],
                "stateBeforeAfter": ["state-pair-1"],
                "faultsInjected": [],
            },
            "summary": {"caseCount": len(selected), "PASS": len(selected), "FAIL": 0, "BLOCKED-EXTERNAL": 0, "PENDING-FOUNDER": 0, "unexpectedCount": 0},
            "cases": self._evidence_cases(selected),
            "redaction": {"scanner": m8.SECRET_SCANNER, "secretsFound": False, "omittedFields": []},
        }

    def minimal_native_evidence(self) -> dict:
        selected = [case for case in self.bundle["cases"] if case.get("nativeSet") == "linux"]
        fragment_ref = next(item for item in self.registry["caseFragments"] if item.get("nativeSet") == "linux")
        registry_digest = m8.sha384_file(REGISTRY_PATH)
        evidence = self.minimal_evidence()
        evidence.update({"suite": "native", "nativeSet": "linux", "task": "M8-4.3", "profile": None})
        evidence["fixture"]["fragmentDigests"] = {fragment_ref["path"]: fragment_ref["digest"]}
        evidence["topology"]["endpointPins"] = []
        evidence["execution"].update(
            {
                "adapterKind": "native-isolation-adapter",
                "serviceInstances": [{"service": "native-linux-host", "processCount": 1, "independent": True, "simulated": False}],
                "networkEvents": [{"kind": "zero-network-isolation-probe", "digest": digest("native-network")}],
                "authoritativeRereads": [],
            }
        )
        evidence["cases"] = self._evidence_cases(selected)
        evidence["summary"] = {"caseCount": len(selected), "PASS": len(selected), "FAIL": 0, "BLOCKED-EXTERNAL": 0, "PENDING-FOUNDER": 0, "unexpectedCount": 0}
        return evidence

    def test_schema_document_and_minimal_real_evidence_validate(self) -> None:
        schema = m8.load_json_file(SCHEMA_PATH, m8.ERR_SCHEMA)
        m8.validate_evidence_schema_document(schema)
        m8.validate_run_evidence(self.minimal_evidence(), expected_suite="network", bundle=self.bundle)
        m8.validate_run_evidence(self.minimal_native_evidence(), expected_suite="native", bundle=self.bundle)

    def test_simulated_empty_duplicate_and_secret_evidence_are_rejected(self) -> None:
        simulated = self.minimal_evidence()
        simulated["execution"]["adapterKind"] = "simulator"
        self.assert_failure(m8.ERR_SIMULATED_REAL_MODE, m8.validate_run_evidence, simulated, bundle=self.bundle)

        zero = self.minimal_evidence()
        zero["cases"] = []
        zero["summary"].update({"caseCount": 0, "PASS": 0})
        self.assert_failure(m8.ERR_ZERO_CASES, m8.validate_run_evidence, zero, bundle=self.bundle)

        duplicate = self.minimal_evidence()
        duplicate["cases"].append(copy.deepcopy(duplicate["cases"][0]))
        self.assert_failure(m8.ERR_DUPLICATE_ID, m8.validate_run_evidence, duplicate, bundle=self.bundle)

        secret = self.minimal_evidence()
        secret["token"] = "abcdef0123456789"
        self.assert_failure(m8.ERR_SECRET_IN_OUTPUT, m8.validate_run_evidence, secret, bundle=self.bundle)

    def test_wrong_assertions_or_missing_observations_are_rejected(self) -> None:
        wrong = self.minimal_evidence()
        wrong["cases"][0]["assertions"][0]["id"] = "wrong-assertion"
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_run_evidence, wrong, bundle=self.bundle)

        missing = self.minimal_evidence()
        missing["cases"][0]["observations"] = ["independent-process"]
        self.assert_failure(m8.ERR_SIMULATED_REAL_MODE, m8.validate_run_evidence, missing, bundle=self.bundle)

    def test_case_set_and_digest_coherence_are_rejected_when_tampered(self) -> None:
        missing_case = self.minimal_evidence()
        missing_case["cases"] = missing_case["cases"][:-1]
        missing_case["summary"].update({"caseCount": len(missing_case["cases"]), "PASS": len(missing_case["cases"])})
        self.assert_failure(m8.ERR_ZERO_CASES, m8.validate_run_evidence, missing_case, bundle=self.bundle)

        unknown = self.minimal_evidence()
        unknown["cases"][0]["caseId"] = "M8Q-NET-999"
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_run_evidence, unknown, bundle=self.bundle)

        wrong_registry = self.minimal_evidence()
        wrong_registry["candidate"]["caseRegistryDigest"] = digest("wrong-registry")
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_run_evidence, wrong_registry, bundle=self.bundle)

        wrong_fragment = self.minimal_evidence()
        wrong_fragment["fixture"]["fragmentDigests"] = {"docs/m8/case-fragments/network.json": digest("wrong-fragment")}
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_run_evidence, wrong_fragment, bundle=self.bundle)

        wrong_lane = self.minimal_evidence()
        wrong_lane["nativeSet"] = "linux"
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_run_evidence, wrong_lane, bundle=self.bundle)


class ReviewValidatorTests(M8CaseTest):
    def candidate(self) -> dict:
        return {"sourceRevision": "0" * 40, "sourceDirty": False, "inputDigest": digest("input"), "configurationDigest": digest("config"), "lockfileDigest": digest("lock")}

    def redaction(self) -> dict:
        return {"scanner": m8.SECRET_SCANNER, "secretsFound": False, "omittedFields": []}

    def audit(self, kind: str) -> dict:
        areas = {
            "wire": ["inventory", "legacy-corpus", "independent-reader", "matrix", "migration", "cli-replay", "evidence-pins"],
            "service": ["admission", "transport", "store", "custody", "operations", "recovery", "native", "real-lanes", "privacy-redaction"],
        }[kind]
        return {
            "schema": m8.AUDIT_SCHEMA,
            "auditKind": kind,
            "auditId": "audit-unit",
            "status": "complete",
            "generatedAtMs": 1,
            "candidate": self.candidate(),
            "reviewer": {
                "identity": "independent-reviewer",
                "independent": True,
                "authorOfCandidate": False,
                "independenceEvidence": [ref("independence", "independence")],
                "attestationRef": ref("attestation", "attestation"),
            },
            "coverage": [
                {
                    "area": area,
                    "result": "pass",
                    "evidenceRefs": [ref("coverage", area)],
                    "postFixRechecks": [{"check": "independent-recheck", "result": "pass", "evidenceRef": ref("recheck", area)}],
                }
                for area in areas
            ],
            "findings": [],
            "claims": {"externalAdmission": "closed", "g3": "ineligible", "simulatedRealResults": False, "contractResultsSubstituted": False, "freezeApproval": "not-claimed"},
            "redaction": self.redaction(),
        }

    def test_audit_wire_cli_can_use_ord_m8_evidence_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evidence_dir = Path(tmp)
            (evidence_dir / "audit-wire.json").write_text(json.dumps(self.audit("wire")), encoding="utf-8")
            env = dict(os.environ)
            env.pop("ORD_M8_AUDIT_WIRE", None)
            env["ORD_M8_EVIDENCE_DIR"] = str(evidence_dir)
            existing_pp = env.get("PYTHONPATH")
            env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pp}" if existing_pp else str(REPO)
            completed = subprocess.run(
                [sys.executable, str(CHECK_PATH), "audit-wire"],
                cwd=REPO,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)["status"], "validated")

    def test_audit_validators_accept_complete_shape_and_reject_negative_controls(self) -> None:
        for kind in ("wire", "service"):
            m8.validate_audit_evidence(self.audit(kind), kind)
        author = self.audit("wire")
        author["reviewer"]["authorOfCandidate"] = True
        self.assert_failure(m8.ERR_UNSUPPORTED_APPROVAL, m8.validate_audit_evidence, author, "wire")
        incomplete = self.audit("service")
        incomplete["coverage"] = incomplete["coverage"][:-1]
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_audit_evidence, incomplete, "service")
        simulated = self.audit("wire")
        simulated["claims"]["simulatedRealResults"] = True
        self.assert_failure(m8.ERR_SIMULATED_REAL_MODE, m8.validate_audit_evidence, simulated, "wire")

    def packet(self) -> dict:
        sections = {name: [ref("section", name)] for name in ["inventory", "questions", "preimages", "matrixResults", "realLaneEvidence", "nativeEvidence", "drills", "securityStatuses", "findingLedger", "reviewIndex"]}
        candidate = self.candidate() | {"toolchainDigest": digest("toolchain"), "caseRegistryDigest": digest("case-registry"), "binaryDigests": {"ord": digest("ord")}}
        return {
            "schema": m8.PACKET_SCHEMA,
            "packetId": "packet-unit",
            "status": "candidate-complete",
            "generatedAtMs": 1,
            "candidate": candidate,
            "sections": sections,
            "reviews": {
                "auditWire": {"evidenceRef": ref("audit", "wire"), "reviewerIndependent": True, "attestationRef": ref("attestation", "wire")},
                "auditService": {"evidenceRef": ref("audit", "service"), "reviewerIndependent": True, "attestationRef": ref("attestation", "service")},
            },
            "gatePositions": {"g1": "closed", "g2": "continue", "g3": "ineligible", "freeze": "pending"},
            "changeControl": {"founderOverridableProposals": [{"id": "M8-Q5-package-ceiling", "rationaleRef": ref("rationale", "q5")}], "acceptedChanges": []},
            "redaction": self.redaction(),
        }

    def test_packet_validator_accepts_pending_candidate_and_rejects_unsupported_or_incomplete_packet(self) -> None:
        packet = self.packet()
        m8.validate_freeze_packet(packet)
        approved = copy.deepcopy(packet)
        approved["gatePositions"]["freeze"] = "approved"
        self.assert_failure(m8.ERR_UNSUPPORTED_APPROVAL, m8.validate_freeze_packet, approved)
        missing = copy.deepcopy(packet)
        missing["sections"]["matrixResults"] = []
        self.assert_failure(m8.ERR_EVIDENCE, m8.validate_freeze_packet, missing)
        unsigned = copy.deepcopy(packet)
        unsigned["reviews"]["auditWire"]["reviewerIndependent"] = False
        self.assert_failure(m8.ERR_UNSUPPORTED_APPROVAL, m8.validate_freeze_packet, unsigned)

    def decision(self, packet_digest: str) -> dict:
        return {
            "schema": m8.DECISION_SCHEMA,
            "decisionId": "decision-unit",
            "decisionDate": "2026-12-18",
            "decisionMaker": "Daniel Whitaker",
            "packetDigest": packet_digest,
            "status": "pending",
            "dispositions": {"engineering": "blocked", "format": "pending", "g1": "closed", "g2": "continue", "g3": "ineligible", "freeze": "pending"},
            "approval": None,
            "evidenceRefs": [ref("packet", "packet")],
            "redaction": self.redaction(),
        }

    def test_decision_validator_accepts_truthful_pending_and_rejects_unsupported_approval(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            packet_path = Path(temporary) / "packet.json"
            packet_path.write_text(json.dumps(self.packet(), sort_keys=True), encoding="utf-8")
            packet_digest = m8.sha384_file(packet_path)
            pending = self.decision(packet_digest)
            m8.validate_gate_decision(pending, packet_path)
            unsupported = copy.deepcopy(pending)
            unsupported["status"] = "approved"
            unsupported["dispositions"]["freeze"] = "approved"
            self.assert_failure(m8.ERR_UNSUPPORTED_APPROVAL, m8.validate_gate_decision, unsupported, packet_path)
            wrong = copy.deepcopy(pending)
            wrong["packetDigest"] = digest("other-packet")
            self.assert_failure(m8.ERR_EVIDENCE, m8.validate_gate_decision, wrong, packet_path)

    def test_registered_replay_subcommand_executes_real_local_replay(self) -> None:
        rc, stdout, stderr = self.run_cli("replay")
        self.assertEqual(rc, 0, stderr)
        result = json.loads(stdout)
        self.assertEqual(result["schema"], m8.REPLAY_RESULT_SCHEMA)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["host"], "stopped")
        self.assertEqual(result["boundary"], m8.REPLAY_BOUNDARY)
        self.assertEqual(len(result["runs"]), 2)
        variants = [[row["variant"] for row in run["rows"]] for run in result["runs"]]
        self.assertEqual(
            variants,
            [
                ["self-contained-command", "object-root-command", "missing-dependency", "altered-inventory-entry"],
                ["self-contained-command"],
            ],
        )

    def test_evidence_subcommands_fail_closed_without_inputs(self) -> None:
        for command in ("audit-wire", "audit-service", "packet", "decision"):
            rc, stdout, stderr = self.run_cli(command)
            self.assertEqual(rc, 1)
            self.assertEqual(stdout, "")
            self.assertEqual(json.loads(stderr)["error"]["code"], m8.ERR_PREREQUISITE)

    def test_replay_ord_bin_override_validates_and_hashes(self) -> None:
        previous = os.environ.pop("ORD_M8_REPLAY_BIN", None)
        try:
            with tempfile.TemporaryDirectory() as temporary:
                fake_ord = Path(temporary) / ("ord.exe" if os.name == "nt" else "ord")
                fake_ord.write_bytes(b"fake-ord-binary")
                if os.name != "nt":
                    fake_ord.chmod(0o755)
                expected_digest = m8.sha384_file(fake_ord)

                path, digest_value = m8._resolve_replay_ord(str(fake_ord))
                self.assertEqual(path, fake_ord)
                self.assertEqual(digest_value, expected_digest)

                os.environ["ORD_M8_REPLAY_BIN"] = str(fake_ord)
                path_env, digest_env = m8._resolve_replay_ord()
                self.assertEqual(path_env, fake_ord)
                self.assertEqual(digest_env, expected_digest)

                missing = Path(temporary) / "missing-ord"
                self.assert_failure(m8.ERR_PREREQUISITE, m8._resolve_replay_ord, str(missing))
                rc, stdout, stderr = self.run_cli("replay", "--ord-bin", str(missing))
                self.assertEqual(rc, 1)
                self.assertEqual(stdout, "")
                self.assertEqual(json.loads(stderr)["error"]["code"], m8.ERR_PREREQUISITE)

                self.assertEqual(m8.build_parser().parse_args(["replay", "--ord-bin", str(fake_ord)]).ord_bin, str(fake_ord))
        finally:
            if previous is None:
                os.environ.pop("ORD_M8_REPLAY_BIN", None)
            else:
                os.environ["ORD_M8_REPLAY_BIN"] = previous


class ArtifactTests(M8CaseTest):
    def test_artifacts_exist_and_use_lf_endings(self) -> None:
        paths = [CHECK_PATH, REGISTRY_PATH, SCHEMA_PATH, CONTRACT_PATH, Path(__file__)] + sorted((REPO / "docs" / "m8" / "case-fragments").glob("*.json"))
        self.assertEqual(len(paths), 5 + 14)
        for path in paths:
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, path.as_posix())
            self.assertTrue(data.endswith(b"\n"), path.as_posix())

    def test_contract_freezes_boundary_and_required_terms(self) -> None:
        text = " ".join(CONTRACT_PATH.read_text(encoding="utf-8").split())
        for required in (
            "synthetic, local-only qualification",
            "G1 remains closed",
            "G3 remains ineligible",
            "candidate unless Daniel separately approves",
            "twelve non-native real suites",
            "linux-unshare-user-net",
            "windows-appcontainer",
            "PREREQ-OPERATOR-PROFILE",
            "ERR_M8_ZERO_CASES",
            "ERR_M8_DUPLICATE_ID",
            "ERR_M8_SIMULATED_REAL_MODE",
            "ERR_M8_PREREQUISITE",
            "truthful pending record can validate",
        ):
            self.assertIn(required, text)

    def test_no_committed_key_or_raw_secret_literals(self) -> None:
        paths = [CHECK_PATH, REGISTRY_PATH, SCHEMA_PATH, CONTRACT_PATH] + sorted((REPO / "docs" / "m8" / "case-fragments").glob("*.json"))
        for path in paths:
            text = path.read_text(encoding="utf-8")
            for forbidden in ("BEGIN PRIVATE KEY", "BEGIN ML-DSA", "hard-coded nonce"):
                self.assertNotIn(forbidden, text, path.as_posix())


if __name__ == "__main__":
    unittest.main()
