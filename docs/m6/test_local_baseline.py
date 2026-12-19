#!/usr/bin/env python3
"""Contract tests for the executable M6-0.1 local baseline."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
import sys

sys.path.insert(0, str(REPO / "docs" / "m6"))

import local_baseline  # noqa: E402

MANIFEST_PATH = REPO / "docs" / "m6" / "local-baseline-manifest.json"
DOC_PATH = REPO / "docs" / "m6" / "local-baseline-contract.md"
RUNNER_PATH = REPO / "docs" / "m6" / "local_baseline.py"
SH_PATH = REPO / "scripts" / "m6-local-baseline.sh"
PS1_PATH = REPO / "scripts" / "m6-local-baseline.ps1"


def load_manifest() -> dict:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def evidence(status: str = "verified") -> dict:
    return {category: {"status": status} for category in local_baseline.EVIDENCE_CATEGORIES}


class ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_manifest()

    def test_manifest_identity_budget_and_acceptance_target(self) -> None:
        self.assertEqual(self.manifest["schema"], local_baseline.CONTRACT_SCHEMA)
        self.assertEqual(self.manifest["task"], "M6-0.1")
        self.assertEqual(self.manifest["status"], "frozen-local-baseline")
        self.assertEqual(self.manifest["timeBudgetSeconds"], local_baseline.TIME_BUDGET_SECONDS)
        self.assertEqual(self.manifest["acceptanceCriteria"], ["AC-02"])

    def test_required_matrix_matches_runner(self) -> None:
        rows = self.manifest["matrix"]
        self.assertEqual([row["name"] for row in rows], [row["name"] for row in local_baseline.SCENARIOS])
        self.assertEqual(
            [(row["repository"], row["actor"], row["path"]) for row in rows],
            [(row["repository"], row["actor"], row["path"]) for row in local_baseline.SCENARIOS],
        )
        self.assertEqual(len(rows), 4)

    def test_wire_and_evidence_contracts_match_runner(self) -> None:
        wires = self.manifest["wireContracts"]
        self.assertEqual(wires["proofBundle"], "pqvcs/change-proof/v1")
        self.assertEqual(wires["agentChangeWarrant"], "pqvcs/agent-change-warrant/v1")
        self.assertEqual(wires["proofCreateResult"], local_baseline.CREATE_SCHEMA)
        self.assertEqual(wires["proofRefusal"], "pqvcs/proof-refusal/v1")
        self.assertEqual(wires["proofVerifyResult"], local_baseline.VERIFY_SCHEMA)
        self.assertEqual(wires["harnessResult"], local_baseline.RESULT_SCHEMA)
        self.assertEqual(wires["archiveDigests"], local_baseline.ARCHIVE_DIGESTS_SCHEMA)
        self.assertEqual(tuple(self.manifest["evidenceCategories"]), local_baseline.EVIDENCE_CATEGORIES)

    def test_archive_file_names_match_runner(self) -> None:
        expected = [
            local_baseline.SUMMARY_FILE,
            local_baseline.TRANSCRIPT_FILE,
            local_baseline.DIGESTS_FILE,
            local_baseline.COPIED_PROOF_FILE,
            local_baseline.REFUSAL_SUMMARY_FILE,
            local_baseline.REFUSAL_TRANSCRIPT_FILE,
            local_baseline.REFUSAL_DIGESTS_FILE,
        ]
        self.assertEqual(self.manifest["archive"]["files"], expected)


class ValidationTests(unittest.TestCase):
    def create_output(self, actor: str = "human") -> dict:
        result = {
            "schema": local_baseline.CREATE_SCHEMA,
            "accepted": True,
            "code": "OK",
            "warrant_id": None,
            "warrant_path": None,
            "proof_path": ".sor/proofs/" + "a" * 96 + ".ocp",
            "proof_digest": "sha384:" + "a" * 96,
            "capsule_digest": "sha384:" + "b" * 96,
            "durable_receipt": {"operation_id": "x", "position": 1},
            "git_mapping": {"present": False, "branch": ""},
            "evidence": evidence(),
        }
        if actor == "human":
            result["evidence"]["warrant"]["present"] = False
            result["evidence"]["warrant"]["absence"] = "explicit_human_device"
        else:
            result["warrant_id"] = "c" * 96
            result["warrant_path"] = ".sor/proofs/warrants/" + "c" * 96 + ".acw"
        return result

    def test_human_and_agent_positive_shapes_are_accepted(self) -> None:
        for row in local_baseline.SCENARIOS:
            value = self.create_output(row["actor"])
            value["git_mapping"]["present"] = row["repository"] == "colocated"
            local_baseline.validate_create(value, row, "test.create")

    def test_human_warrant_success_shape_fails_closed(self) -> None:
        row = dict(local_baseline.SCENARIOS[0])
        value = self.create_output("agent")
        with self.assertRaises(local_baseline.HarnessFailure) as raised:
            local_baseline.validate_create(value, row, "test.create")
        self.assertIn(raised.exception.code, {"ERR_M6_OUTPUT_SHAPE", "ERR_M6_EVIDENCE_STATUS"})

    def test_verify_output_requires_every_category_verified(self) -> None:
        value = {
            "schema": local_baseline.VERIFY_SCHEMA,
            "accepted": True,
            "code": "OK",
            "proof_digest": "sha384:" + "a" * 96,
            "capsule_digest": "sha384:" + "b" * 96,
            "evidence": evidence(),
        }
        local_baseline.validate_verify(value, "test.verify")
        value["evidence"]["publication"]["status"] = "not_checked"
        with self.assertRaises(local_baseline.HarnessFailure) as raised:
            local_baseline.validate_verify(value, "test.verify")
        self.assertEqual(raised.exception.code, "ERR_M6_EVIDENCE_STATUS")

    def test_refusal_summary_requires_same_run_zero_mutation_oracle(self) -> None:
        summary = {
            "schema": local_baseline.M5_RESULT_SCHEMA,
            "production_evidence": True,
            "passed": True,
            "negative_code": "ERR_ACW_SCOPE",
            "zero_mutations": {"durable_acceptance": [], "git_publication": []},
            "offline_identical": True,
            "proof_digest": "sha384:" + "a" * 96,
            "capsule_digest": "sha384:" + "b" * 96,
            "offline_isolation": "linux-unshare-user-net",
        }
        refusal = local_baseline.validate_refusal_summary(summary)
        self.assertEqual(refusal["code"], "ERR_ACW_SCOPE")
        self.assertTrue(refusal["same_run"])
        summary["zero_mutations"]["durable_acceptance"] = ["save_operations"]
        with self.assertRaises(local_baseline.HarnessFailure):
            local_baseline.validate_refusal_summary(summary)

    def test_hosted_configuration_marker_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / "repo"
            (repo / ".sor").mkdir(parents=True)
            (repo / ".sor" / "config").write_text("repository = 0123456789abcdef0123456789abcdef\n", encoding="utf-8")
            local_baseline.assert_no_hosted_configuration(repo)
            (repo / ".sor" / "enrollment.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(local_baseline.HarnessFailure) as raised:
                local_baseline.assert_no_hosted_configuration(repo)
            self.assertEqual(raised.exception.code, "ERR_M6_HOSTED_CONFIGURATION")

    def test_windows_offline_runner_command_line_parsing(self) -> None:
        self.assertEqual(
            local_baseline.split_windows_command_line(r'"C:\Program Files\isolate.exe" --net'),
            [r"C:\Program Files\isolate.exe", "--net"],
        )
        self.assertEqual(
            local_baseline.split_windows_command_line('runner "two words" plain'),
            ["runner", "two words", "plain"],
        )

    def test_split_command_prefix_raises_harness_failure_on_unbalanced_quotes(self) -> None:
        with mock.patch.object(local_baseline.harness_common.os, "name", "posix"):
            with self.assertRaises(local_baseline.HarnessFailure) as raised:
                local_baseline.split_command_prefix('runner "unterminated')
        self.assertEqual(raised.exception.code, "ERR_M6_OFFLINE_RUNNER")
        self.assertEqual(raised.exception.field, "offline.runner")

    def test_base_env_creates_private_keys_dir_and_rejects_hosted_env(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "clean"
            root.mkdir()
            clean_env = {k: v for k, v in os.environ.items() if not local_baseline.HOSTED_ENV.fullmatch(k)}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                env = local_baseline.base_env(root)
            keys_dir = root / "keys"
            self.assertTrue(keys_dir.is_dir())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(keys_dir.stat().st_mode), 0o700)
            self.assertEqual(env["PQVCS_KEY_DIR"], str(keys_dir))
            self.assertTrue((root / "empty-gitconfig").is_file())
            self.assertEqual(env["GIT_AUTHOR_NAME"], "Ordinality M6 Baseline")
            self.assertEqual(env["GIT_AUTHOR_EMAIL"], "m6-baseline@ord.invalid")

            hosted_root = Path(temp_name) / "hosted"
            hosted_root.mkdir()
            with mock.patch.dict(os.environ, {"ORD_HOSTED_ACCOUNT": "acme"}, clear=False):
                with self.assertRaises(local_baseline.HarnessFailure) as raised:
                    local_baseline.base_env(hosted_root)
            self.assertEqual(raised.exception.code, "ERR_M6_HOSTED_CONFIGURATION")
            self.assertEqual(raised.exception.field, "ORD_HOSTED_ACCOUNT")
            self.assertFalse((hosted_root / "keys").exists())


class ArtifactTests(unittest.TestCase):
    def test_scripts_exist_and_reference_runner(self) -> None:
        shell = SH_PATH.read_text(encoding="utf-8")
        powershell = PS1_PATH.read_text(encoding="utf-8")
        self.assertIn("docs/m6/local_baseline.py", shell)
        self.assertIn("docs/m6/local_baseline.py", powershell)
        self.assertIn("set -euo pipefail", shell)
        self.assertIn('$ErrorActionPreference = "Stop"', powershell)

    def test_embedded_agent_helper_is_valid_python(self) -> None:
        compile(local_baseline.AGENT_HELPER, "agent_action.py", "exec")

    def test_text_artifacts_use_lf_endings(self) -> None:
        for path in (MANIFEST_PATH, DOC_PATH, RUNNER_PATH, SH_PATH, PS1_PATH, Path(__file__)):
            data = path.read_bytes()
            self.assertNotIn(b"\r\n", data, path.as_posix())
            self.assertTrue(data.endswith(b"\n"), path.as_posix())

    def test_documentation_freezes_required_contract_terms(self) -> None:
        text = DOC_PATH.read_text(encoding="utf-8")
        for required in (
            "standalone-human",
            "standalone-agent",
            "colocated-human",
            "colocated-agent",
            "ERR_ACW_SCOPE",
            "zero durable-acceptance",
            "network access actually removed",
            "m6-copied-proof.json",
            "hosted_configuration` must be `none",
            "300 seconds",
            ".m6*",
        ):
            self.assertIn(required, text)

    def test_no_committed_key_or_nonce_literals(self) -> None:
        for path in (MANIFEST_PATH, DOC_PATH, RUNNER_PATH):
            text = path.read_text(encoding="utf-8")
            for forbidden in ("BEGIN PRIVATE KEY", "BEGIN ML-DSA", "hard-coded nonce"):
                self.assertNotIn(forbidden, text, path.as_posix())


if __name__ == "__main__":
    unittest.main()
