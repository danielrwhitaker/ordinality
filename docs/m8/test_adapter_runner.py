#!/usr/bin/env python3
"""Contract tests for the M8-1.6 fail-closed production adapter runner."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO / "scripts" / "m7-qualify.py"
CHECK_PATH = REPO / "scripts" / "m8-check.py"
REGISTRY_PATH = REPO / "docs" / "m8" / "qualification-case-registry.json"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m7q = load_module("m7_qualify", RUNNER_PATH)
m8 = load_module("m8_check", CHECK_PATH)


ADAPTER_SCRIPT = r'''#!/usr/bin/env python3
import argparse
import hashlib
import json
import time
from pathlib import Path


def digest_text(text):
    return "sha384:" + hashlib.sha384(text.encode("utf-8")).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    request = json.loads(Path(args.request).read_text(encoding="utf-8"))
    cases = request["cases"]
    required = []
    for case in cases:
        for service in case.get("topologyRefs", []):
            if service not in required:
                required.append(service)
    endpoint_pins = [
        pin
        for pin in request["profile"]["endpointPins"]
        if pin["logicalId"] in required
    ]
    candidate = dict(request["candidatePins"])
    candidate["sourceDirty"] = False
    evidence = {
        "schema": "pqvcs/m8-qualification-evidence/v1",
        "runId": request["runId"],
        "suite": request["suite"],
        "nativeSet": None,
        "mode": "real",
        "task": request["task"],
        "generatedAtMs": int(time.time() * 1000),
        "candidate": candidate,
        "topology": {
            "overlay": request["boundary"]["overlay"],
            "environment": request["boundary"]["environment"],
            "authorizationRef": request["profile"]["authorizationRef"],
            "externalTenantData": False,
            "g1": "closed",
            "g3": "ineligible",
            "endpointPins": endpoint_pins,
        },
        "profile": {
            "profileDigest": request["profile"]["profileDigest"],
            "environment": request["boundary"]["environment"],
            "endpointPins": endpoint_pins,
        },
        "fixture": {
            "registryDigest": request["registry"]["digest"],
            "fragmentDigests": {request["fragment"]["path"]: request["fragment"]["digest"]},
            "tenants": ["TEAM-ALPHA", "TEAM-BETA"],
            "clients": ["CLIENT-A1", "CLIENT-A2", "CLIENT-B1", "CLIENT-B2"],
        },
        "execution": {
            "adapterKind": "production-adapter",
            "independentProcesses": True,
            "actualNetwork": True,
            "serviceInstances": [
                {"service": service, "processCount": 1, "independent": True, "simulated": False}
                for service in required
            ],
            "networkEvents": [{"kind": "tls-request", "digest": digest_text("network-" + request["runId"])}],
            "authoritativeRereads": [{"subjectDigest": digest_text("reread-" + request["runId"]), "freshConnection": True}],
            "databaseSequences": ["db-seq-1"],
            "custodySequences": ["custody-seq-1"],
            "stateBeforeAfter": ["state-pair-1"],
            "faultsInjected": [],
        },
        "summary": {
            "caseCount": len(cases),
            "PASS": len(cases),
            "FAIL": 0,
            "BLOCKED-EXTERNAL": 0,
            "PENDING-FOUNDER": 0,
            "unexpectedCount": 0,
        },
        "cases": [
            {
                "caseId": case["caseId"],
                "expectedOutcome": case["expectedOutcome"],
                "actualOutcome": case["expectedOutcome"],
                "status": "PASS",
                "assertions": [
                    {"id": assertion["id"], "result": "passed", "detailDigest": digest_text(case["caseId"] + "-" + assertion["id"])}
                    for assertion in case["assertions"]
                ],
                "beforeStateDigest": digest_text("before-" + case["caseId"]),
                "afterStateDigest": digest_text("after-" + case["caseId"]),
                "durableEffectCount": 1,
                "faults": [],
                "evidenceRefs": [
                    {"kind": "adapter-process", "digest": digest_text("process-" + case["caseId"])},
                    {"kind": "adapter-request", "digest": digest_text("request-" + case["caseId"])},
                    {"kind": "durable-state", "digest": digest_text("durable-" + case["caseId"])},
                ],
                "observations": case["expectedEffect"]["requiredObservations"],
            }
            for case in cases
        ],
        "redaction": {"scanner": "m8-secret-scan/v1", "secretsFound": False, "omittedFields": []},
    }
    Path(args.output).write_text(json.dumps(evidence, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
'''

SERVICE_SCRIPT = "#!/bin/sh\nexit 0\n"


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@contextmanager
def adapter_workspace(script: str = ADAPTER_SCRIPT):
    target = REPO / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="m8-adapter-test-", dir=target) as temporary:
        root = Path(temporary)
        adapter = root / "production-adapter"
        service = root / "hosted-service-bin"
        write_executable(adapter, script)
        write_executable(service, SERVICE_SCRIPT)
        yield root, adapter, service


def relative(path: Path) -> str:
    return path.relative_to(REPO).as_posix()


def valid_m8_profile(adapter: Path, service: Path) -> dict:
    profile = m7q.valid_profile_template()
    topology_ids = [
        "SVC-HOSTED-01",
        "STORE-PG-01",
        "BACKUP-CUSTODY-01",
        "WITNESS-OP-01",
        "WITNESS-OP-02",
        "WITNESS-OP-03",
        "WITNESS-OP-04",
        "TELEMETRY-01",
    ]
    profile["m8"] = {
        "schema": "pqvcs/m8-adapter-profile/v1",
        "overlay": "m8-disposable-local-lab",
        "adapterRunner": {
            "kind": "production-adapter",
            "path": relative(adapter),
            "sha384": m7q.sha384_file(adapter),
        },
        "binaryPins": {
            "pqvcs-hosted-service": {
                "path": relative(service),
                "sha384": m7q.sha384_file(service),
            }
        },
        "independence": {
            service_id: {
                "administration": f"m8q-admin-{service_id.lower()}",
                "access": f"m8q-access-{service_id.lower()}",
                "failureDomain": f"m8q-failure-{service_id.lower()}",
                "keyCustody": f"m8q-custody-{service_id.lower()}",
            }
            for service_id in topology_ids
        },
        "resolutions": {
            service_id: [f"127.0.0.{index + 1}"]
            for index, service_id in enumerate(topology_ids)
        },
    }
    return profile


class M8AdapterRunnerTest(unittest.TestCase):
    def run_cli(self, *args: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        run_env = dict(os.environ if env is None else env)
        existing_pythonpath = run_env.get("PYTHONPATH")
        run_env["PYTHONPATH"] = f"{REPO}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(REPO)
        completed = subprocess.run(
            [sys.executable, str(RUNNER_PATH), *args],
            cwd=REPO,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=run_env,
            check=False,
        )
        return completed.returncode, completed.stdout, completed.stderr

    def run_cli_in_process(self, *args: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        env_ctx = mock.patch.dict(os.environ, env, clear=True) if env is not None else contextlib.nullcontext()
        with env_ctx, contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                rc = m7q.main(list(args))
            except SystemExit as exc:
                rc = 0 if exc.code is None else (exc.code if isinstance(exc.code, int) else 1)
        return rc, stdout_buf.getvalue(), stderr_buf.getvalue()

    def write_profile(self, root: Path, profile: dict) -> Path:
        path = root / "operator-profile.json"
        path.write_text(json.dumps(profile), encoding="utf-8")
        return path

    def validate_profile(self, profile: dict):
        module, _bundle = m7q.load_m8_case_bundle()
        return m7q.validate_m8_test_profile(profile, None, module)


class CaseLoaderIntegrationTests(M8AdapterRunnerTest):
    def test_m8_loader_selects_exact_non_native_cases_and_prerequisites(self) -> None:
        _module, bundle = m7q.load_m8_case_bundle()
        selected = m7q.select_m8_real_cases(bundle, "network")
        self.assertEqual([case["caseId"] for case in selected], [f"M8Q-NET-{index:03d}" for index in range(1, 6)])
        self.assertEqual(sum(len(case["assertions"]) for case in selected), 31)
        for case in selected:
            self.assertIn("PREREQ-OPERATOR-PROFILE", case["prerequisites"])
            self.assertIn("PREREQ-ADAPTER-RUNNER", case["prerequisites"])
            self.assertEqual(case["command"], "python scripts/m7-qualify.py network --mode real")
        non_native_count = sum(len(m7q.select_m8_real_cases(bundle, suite)) for suite in m8.NON_NATIVE_SUITES)
        self.assertEqual(non_native_count, 56)

    def test_native_lane_is_refused_by_the_production_adapter_loader(self) -> None:
        _module, bundle = m7q.load_m8_case_bundle()
        with self.assertRaises(m7q.HarnessFailure) as raised:
            m7q.select_m8_real_cases(bundle, "native")
        self.assertEqual(raised.exception.code, m7q.ERR_MODE)

    def test_registered_case_with_zero_assertions_is_refused_before_connection(self) -> None:
        _module, bundle = m7q.load_m8_case_bundle()
        tampered = copy.deepcopy(bundle)
        tampered["cases"] = copy.deepcopy(bundle["cases"])
        for index, case in enumerate(tampered["cases"]):
            if case["suite"] == "network":
                tampered["cases"][index] = copy.deepcopy(case)
                tampered["cases"][index]["assertions"] = []
                break
        with self.assertRaises(m7q.HarnessFailure) as raised:
            m7q.select_m8_real_cases(tampered, "network")
        self.assertEqual(raised.exception.code, m7q.ERR_ZERO_CASES)

    def test_m8_bundle_cache_isolates_mutations_and_invalidates_on_stat_change(self) -> None:
        module1, bundle1 = m7q.load_m8_case_bundle()
        self.assertEqual(len(bundle1["cases"]), 65)
        bundle1["cases"].clear()
        bundle1["registry"]["caseFragments"].clear()

        module2, bundle2 = m7q.load_m8_case_bundle()
        self.assertIs(module1, module2)
        self.assertEqual(len(bundle2["cases"]), 65)
        self.assertEqual(len(bundle2["registry"]["caseFragments"]), 14)

        from scripts import qualify_common

        real_stat_key = qualify_common.file_stat_key

        def bumped_fragment_stat(path: Path):
            key = real_stat_key(path)
            if key is not None and path.name == "network.json":
                return (key[0], key[1] + 1, key[2])
            return key

        with mock.patch.object(module2, "load_registry_bundle", wraps=module2.load_registry_bundle) as reload_spy:
            with mock.patch.object(qualify_common, "file_stat_key", side_effect=bumped_fragment_stat):
                _module3, bundle3 = m7q.load_m8_case_bundle()
        self.assertEqual(reload_spy.call_count, 1)
        self.assertEqual(len(bundle3["cases"]), 65)

    def test_m8_check_module_cache_invalidates_on_stat_change(self) -> None:
        from scripts import qualify_common

        mod1 = m7q.load_m8_check_module()
        mod2 = m7q.load_m8_check_module()
        self.assertIs(mod1, mod2)

        real_stat_key = qualify_common.file_stat_key

        def bumped_check_stat(path: Path):
            key = real_stat_key(path)
            if key is not None and path == m7q.M8_CHECK_PATH:
                return (key[0], key[1] + 1, key[2])
            return key

        with mock.patch.object(qualify_common, "file_stat_key", side_effect=bumped_check_stat):
            mod3 = m7q.load_m8_check_module()
        self.assertIsNot(mod1, mod3)


class ProfileAndPinTests(M8AdapterRunnerTest):
    def test_valid_overlay_profile_exposes_only_nonsecret_public_pins(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            summary, runtime = self.validate_profile(profile)
        self.assertEqual(summary["environment"], m7q.DISPOSABLE_ENVIRONMENT)
        self.assertEqual(summary["routesValidated"], 8)
        self.assertEqual(summary["independentIdentityCount"], 8)
        self.assertRegex(summary["profileDigest"], r"^sha384:[0-9a-f]{96}$")
        self.assertEqual(summary["adapterRunner"]["sha384"], runtime["adapterPin"]["sha384"])
        self.assertIn("adapter-runner", runtime["expectedBinaryDigests"])
        self.assertIn("pqvcs-hosted-service", runtime["expectedBinaryDigests"])
        serialized = json.dumps(summary)
        self.assertNotIn("secretref://", serialized)
        self.assertNotIn("credentialRef", serialized)

    def test_mock_adapter_or_endpoint_is_refused_before_connection(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile["m8"]["adapterRunner"]["kind"] = "mock"
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_SIMULATED_REAL_MODE)

            profile = valid_m8_profile(adapter, service)
            profile["services"]["hostedService"]["endpoint"] = "https://m7q-mock-service.test:4443"
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_SIMULATED_REAL_MODE)

    def test_stale_or_independently_unexecutable_pins_are_refused_before_connection(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile["m8"]["adapterRunner"]["sha384"] = m7q.sha384_file(service)
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_PREREQUISITE)
            self.assertIn("stale", raised.exception.message)

            adapter.chmod(0o644)
            profile = valid_m8_profile(adapter, service)
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_PREREQUISITE)

    def test_profile_must_be_bound_to_the_m8_disposable_local_lab(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile["m8"]["overlay"] = "production-lab"
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_PRODUCTION_TARGET)

    def test_public_or_unpinned_resolution_is_refused_before_connection(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile["m8"]["resolutions"]["SVC-HOSTED-01"] = ["192.0.2.10"]
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_ENDPOINT_NOT_DISPOSABLE)

    def test_shared_independence_domains_are_refused(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile["m8"]["independence"]["STORE-PG-01"]["failureDomain"] = profile["m8"]["independence"]["SVC-HOSTED-01"]["failureDomain"]
            with self.assertRaises(m7q.HarnessFailure) as raised:
                self.validate_profile(profile)
            self.assertEqual(raised.exception.code, m7q.ERR_PROFILE)
            self.assertIn("must not share", raised.exception.message)


class AdapterExecutionTests(M8AdapterRunnerTest):
    def execute_real_direct(self, suite: str, profile_path: Path, *, dirty: bool = False):
        args = SimpleNamespace(
            suite=suite,
            mode="real",
            profile=str(profile_path),
            evidence=None,
            case_manifest=None,
            evidence_schema=None,
        )
        real_current_git_text = m7q.current_git_text

        def controlled_git(arguments, path):
            if arguments[:2] == ["status", "--porcelain"]:
                return " M dirty-candidate" if dirty else ""
            return real_current_git_text(arguments, path)

        with mock.patch.object(m7q, "current_git_text", side_effect=controlled_git):
            return m7q.execute_qualification(args)

    def assert_real_failure(self, code: str, suite: str, profile_path: Path, *, dirty: bool = False):
        with self.assertRaises(m7q.HarnessFailure) as raised:
            self.execute_real_direct(suite, profile_path, dirty=dirty)
        self.assertEqual(raised.exception.code, code)
        return raised.exception

    def test_positive_pinned_adapter_executes_and_collects_process_request_and_durable_observations(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            adapter_digest = m7q.sha384_file(adapter)
            result = self.execute_real_direct("network", profile_path)
        expected_ids = [f"M8Q-NET-{index:03d}" for index in range(1, 6)]
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["caseCount"], 5)
        self.assertEqual(result["executedCases"], expected_ids)
        self.assertEqual(result["assertionCount"], 31)
        self.assertRegex(result["caseRegistryDigest"], r"^sha384:[0-9a-f]{96}$")
        self.assertEqual(result["profile"]["adapterRunner"]["sha384"], adapter_digest)
        self.assertEqual(result["profile"]["routesValidated"], 8)
        evidence_summary = result["evidence"]
        self.assertGreater(evidence_summary["processObservationCount"], 0)
        self.assertGreater(evidence_summary["requestObservationCount"], 0)
        self.assertGreater(evidence_summary["durableStateObservationCount"], 0)
        artifact_dir = REPO / evidence_summary["artifactDir"]
        self.assertTrue((artifact_dir / "adapter-request.json").is_file())
        self.assertTrue((artifact_dir / "adapter-evidence.json").is_file())
        evidence = json.loads((artifact_dir / "adapter-evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["execution"]["adapterKind"], "production-adapter")
        self.assertEqual(evidence["candidate"]["binaryDigests"]["adapter-runner"], adapter_digest)
        self.assertIn("production-adapter evidence", result["oracleBoundary"])

    def test_absent_profile_fails_closed_before_adapter_lookup(self) -> None:
        env = dict(os.environ)
        env.pop("ORD_M7_TEST_PROFILE", None)
        rc, stdout, stderr = self.run_cli_in_process("network", "--mode", "real", env=env)
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertEqual(error["error"]["code"], m7q.ERR_PREREQUISITE)
        self.assertIn("requires ORD_M7_TEST_PROFILE", error["error"]["message"])

    def test_valid_m7_profile_without_adapter_pin_is_refused(self) -> None:
        with adapter_workspace() as (root, _adapter, _service):
            profile_path = self.write_profile(root, m7q.valid_profile_template())
            rc, stdout, stderr = self.run_cli_in_process("network", "--mode", "real", "--profile", str(profile_path))
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertEqual(error["error"]["code"], m7q.ERR_PREREQUISITE)
        self.assertIn("no production-adapter runner", error["error"]["message"])

    def test_redaction_loss_in_adapter_evidence_fails_closed(self) -> None:
        mutated = ADAPTER_SCRIPT.replace(
            '"schema": "pqvcs/m8-qualification-evidence/v1",',
            '"schema": "pqvcs/m8-qualification-evidence/v1",\n        "token": "abcdef0123456789",',
            1,
        )
        self.assertNotEqual(mutated, ADAPTER_SCRIPT)
        with adapter_workspace(mutated) as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            error = self.assert_real_failure(m7q.ERR_SECRET_IN_OUTPUT, "network", profile_path)
        self.assertNotIn("abcdef0123456789", error.message)

    def test_mock_adapter_evidence_is_refused_even_when_schema_shaped(self) -> None:
        mutated = ADAPTER_SCRIPT.replace('"adapterKind": "production-adapter",', '"adapterKind": "mock",', 1)
        self.assertNotEqual(mutated, ADAPTER_SCRIPT)
        with adapter_workspace(mutated) as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            self.assert_real_failure(m8.ERR_SIMULATED_REAL_MODE, "network", profile_path)

    def test_missing_adapter_assertions_fail_closed(self) -> None:
        mutated = ADAPTER_SCRIPT.replace(
            "    Path(args.output).write_text(",
            '    evidence["cases"][0]["assertions"] = []\n    Path(args.output).write_text(',
            1,
        )
        self.assertNotEqual(mutated, ADAPTER_SCRIPT)
        with adapter_workspace(mutated) as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            self.assert_real_failure(m8.ERR_EVIDENCE, "network", profile_path)

    def test_missing_durable_state_observations_fail_closed(self) -> None:
        mutated = ADAPTER_SCRIPT.replace('"databaseSequences": ["db-seq-1"],', '"databaseSequences": [],', 1)
        mutated = mutated.replace('"custodySequences": ["custody-seq-1"],', '"custodySequences": [],', 1)
        mutated = mutated.replace('"stateBeforeAfter": ["state-pair-1"],', '"stateBeforeAfter": [],', 1)
        self.assertNotEqual(mutated, ADAPTER_SCRIPT)
        with adapter_workspace(mutated) as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            error = self.assert_real_failure(m7q.ERR_SIMULATED_REAL_MODE, "network", profile_path)
        self.assertIn("durable-state", error.message)

    def test_evidence_binary_pin_mismatch_is_rejected_as_stale_candidate_evidence(self) -> None:
        mutated = ADAPTER_SCRIPT.replace(
            '    candidate["sourceDirty"] = False',
            '    candidate["sourceDirty"] = False\n    candidate["binaryDigests"]["adapter-runner"] = digest_text("stale-binary")',
            1,
        )
        self.assertNotEqual(mutated, ADAPTER_SCRIPT)
        with adapter_workspace(mutated) as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            self.assert_real_failure(m7q.ERR_PREREQUISITE, "network", profile_path)

    def test_dirty_candidate_tree_is_refused_before_adapter_connection(self) -> None:
        with adapter_workspace() as (root, adapter, service):
            profile = valid_m8_profile(adapter, service)
            profile_path = self.write_profile(root, profile)
            error = self.assert_real_failure(m7q.ERR_PREREQUISITE, "network", profile_path, dirty=True)
        self.assertIn("source tree is dirty", error.message)

    def test_native_execution_stays_on_the_separate_m7_native_runner(self) -> None:
        captured = {}

        def fake_native(cases, **kwargs):
            captured["cases"] = cases
            digest = m7q.sha384_json({"native": "unit"})
            return (
                {"environment": m7q.DISPOSABLE_ENVIRONMENT, "endpointPins": [], "profileDigest": digest},
                {"caseCount": len(cases), "evidenceDigest": digest},
                [case["caseId"] for case in cases],
                sum(len(case["assertions"]) for case in cases),
            )

        args = SimpleNamespace(
            suite="native",
            mode="real",
            profile=None,
            evidence=None,
            case_manifest=None,
            evidence_schema=None,
        )
        with mock.patch.object(m7q, "load_m8_case_bundle", side_effect=AssertionError("M8 production loader used for native")), mock.patch.object(
            m7q, "run_native_cases", side_effect=fake_native
        ):
            result = m7q.execute_qualification(args)
        self.assertTrue(captured["cases"])
        self.assertTrue(all(case["caseId"].startswith("M7Q-NATIVE-") for case in captured["cases"]))
        self.assertTrue(all(not case["caseId"].startswith("M8Q-") for case in captured["cases"]))
        self.assertEqual(result["executedCases"], [case["caseId"] for case in captured["cases"]])


if __name__ == "__main__":
    unittest.main()
