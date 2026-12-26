#!/usr/bin/env python3
"""Draft 2020-12 JSON Schema validation suite for all seven artifact schemas under artifacts/.

Runs completely offline using the Python stdlib validator in
`scripts/validate_artifact_schemas.py`, and additionally cross-checks against
`check-jsonschema` when provisioned on PATH.
"""

from __future__ import annotations

import concurrent.futures
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts"

from scripts.artifact_schema_fixtures import (
    COMMIT,
    SCHEMA_BUILDERS,
    build_contract_vector_packet,
    build_final_unresolved_items_packet,
    build_platform_artifact,
    build_public_release_packet,
    sha64,
)
from scripts.validate_artifact_schemas import (
    SchemaError,
    load_json_strict,
    loads_json_strict,
    run_batch,
    validate_instance,
    validate_metaschema,
)

EXPECTED_SCHEMAS = (
    "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json",
    "artifacts/evidence-gate/platform-artifact.schema.json",
    "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json",
    "artifacts/independent-acceptance/independent-acceptance-packet.schema.json",
    "artifacts/m5-handoff/m5-handoff-packet.schema.json",
    "artifacts/public-release-gate/public-release-packet.schema.json",
    "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json",
)


def _load_draft202012_validator() -> Any | None:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None
    return Draft202012Validator


def _run_check_jsonschema(
    check_jsonschema: str, schema_path: Path, fixture_path: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            check_jsonschema,
            "--schemafile",
            str(schema_path),
            str(fixture_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


class ArtifactSchemaValidationTests(unittest.TestCase):
    def test_discovers_exact_seven_artifact_schemas(self) -> None:
        discovered = tuple(
            p.relative_to(REPO_ROOT).as_posix()
            for p in sorted(ARTIFACTS_DIR.glob("*/*.schema.json"))
        )
        self.assertEqual(discovered, EXPECTED_SCHEMAS)

    def test_all_seven_schemas_pass_draft_2020_12_metaschema(self) -> None:
        loaded_schemas: list[tuple[str, dict[str, Any]]] = []
        for rel_path in EXPECTED_SCHEMAS:
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                loaded_schemas.append((rel_path, schema))
                errors = validate_metaschema(schema, source=rel_path)
                self.assertEqual(errors, [], f"{rel_path} metaschema errors: {errors}")

        validator_cls = _load_draft202012_validator()
        if validator_cls is not None:
            for rel_path, schema in loaded_schemas:
                with self.subTest(schema=rel_path, validator="jsonschema"):
                    validator_cls.check_schema(schema)
            return

        check_jsonschema = shutil.which("check-jsonschema")
        if check_jsonschema:
            proc = subprocess.run(
                [
                    check_jsonschema,
                    "--check-metaschema",
                    *[str(REPO_ROOT / rel) for rel in EXPECTED_SCHEMAS],
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"check-jsonschema --check-metaschema failed:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_metaschema_validator_rejects_broken_schemas(self) -> None:
        with self.assertRaises(SchemaError):
            loads_json_strict('{"$schema": "a", "$schema": "b"}')

        bad_draft = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "$id": "https://ordinality.local/bad.json",
            "title": "Bad draft",
            "type": "object",
        }
        self.assertTrue(validate_metaschema(bad_draft))

        bad_ref = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/bad-ref.json",
            "title": "Bad ref",
            "type": "object",
            "properties": {"a": {"$ref": "#/$defs/missing"}},
        }
        self.assertTrue(validate_metaschema(bad_ref))

        unknown_keyword = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/bad-kw.json",
            "title": "Bad keyword",
            "type": "object",
            "notARealKeyword": True,
        }
        self.assertTrue(validate_metaschema(unknown_keyword))

    def test_all_seven_schemas_accept_positive_fixtures(self) -> None:
        validator_cls = _load_draft202012_validator()
        check_jsonschema = (
            None if validator_cls is not None else shutil.which("check-jsonschema")
        )
        prepared: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for rel_path, builder in SCHEMA_BUILDERS.items():
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                fixture = builder()
                errors = validate_instance(fixture, schema)
                self.assertEqual(
                    errors, [], f"{rel_path} rejected positive fixture: {errors}"
                )
                prepared.append((rel_path, schema, fixture))

        if validator_cls is not None:
            for rel_path, schema, fixture in prepared:
                with self.subTest(schema=rel_path, validator="jsonschema"):
                    validator = validator_cls(
                        schema, format_checker=validator_cls.FORMAT_CHECKER
                    )
                    js_errors = sorted(
                        validator.iter_errors(fixture), key=lambda err: list(err.path)
                    )
                    self.assertEqual(
                        js_errors,
                        [],
                        f"jsonschema Draft202012Validator rejected {rel_path}: {js_errors}",
                    )
            return

        if check_jsonschema:
            with tempfile.TemporaryDirectory(prefix="ord-schema-test-") as tmpdir:
                jobs: list[tuple[str, Path, Path]] = []
                for rel_path, _schema, fixture in prepared:
                    fixture_path = Path(tmpdir) / f"{Path(rel_path).stem}.json"
                    fixture_path.write_text(
                        json.dumps(fixture, indent=2), encoding="utf-8"
                    )
                    jobs.append((rel_path, REPO_ROOT / rel_path, fixture_path))

                max_workers = max(1, min(len(jobs), os.cpu_count() or 1))
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max_workers
                ) as executor:
                    futures = [
                        (
                            rel_path,
                            executor.submit(
                                _run_check_jsonschema,
                                check_jsonschema,
                                schema_path,
                                fixture_path,
                            ),
                        )
                        for rel_path, schema_path, fixture_path in jobs
                    ]
                    for rel_path, future in futures:
                        with self.subTest(schema=rel_path, validator="check-jsonschema"):
                            proc = future.result()
                            self.assertEqual(
                                proc.returncode,
                                0,
                                f"check-jsonschema rejected {rel_path}:\n{proc.stdout}\n{proc.stderr}",
                            )

    def test_oneof_and_variant_positive_fixtures(self) -> None:
        # Public release gate: pending + refused signoffs, active naming hold.
        pr_schema = load_json_strict(
            REPO_ROOT / "artifacts/public-release-gate/public-release-packet.schema.json"
        )
        pr_variant = build_public_release_packet()
        pr_variant["signoffs"][0]["decision"] = {"status": "pending"}
        pr_variant["signoffs"][1]["decision"] = {
            "status": "refused",
            "signer_identity": "clearance-01",
            "decision_sha256": sha64("f"),
        }
        pr_variant["naming_hold"]["state"] = {"status": "active"}
        self.assertEqual(validate_instance(pr_variant, pr_schema), [])

        # Final unresolved-items register: all 6 NH-11 coordinate variants.
        reg_schema = load_json_strict(
            REPO_ROOT
            / "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json"
        )
        coordinate_variants = [
            {"kind": "immutable-object", "object_sha256": sha64("a")},
            {
                "kind": "repository-commit-path",
                "commit": COMMIT,
                "path": "crates/pqvcs-kernel/src/lib.rs",
                "object_sha256": sha64("b"),
            },
            {
                "kind": "generated-replacement",
                "replacement_text_sha256": sha64("1"),
                "generator_sha256": sha64("2"),
                "input_manifest_sha256": sha64("3"),
                "reproduction_evidence_sha256": sha64("4"),
            },
            {
                "kind": "extracted-line-range",
                "source_object_sha256": sha64("5"),
                "start_line": 1,
                "end_line": 10,
                "extracted_text_sha256": sha64("6"),
            },
            {
                "kind": "unavailable-original",
                "unavailability_declaration_sha256": sha64("7"),
                "replacement": {"kind": "immutable-object", "object_sha256": sha64("8")},
            },
            {"kind": "live-mutable-reference", "reference": "branch:main"},
        ]
        for coord in coordinate_variants:
            with self.subTest(coordinate_kind=coord["kind"]):
                pkt = build_final_unresolved_items_packet()
                pkt["register"]["items"][0]["coordinate"] = coord
                self.assertEqual(validate_instance(pkt, reg_schema), [])

    def test_all_seven_schemas_reject_missing_required_keys(self) -> None:
        for rel_path, builder in SCHEMA_BUILDERS.items():
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                fixture = builder()
                del fixture["freeze"]
                errors = validate_instance(fixture, schema)
                self.assertTrue(
                    any("missing required property 'freeze'" in e for e in errors),
                    f"{rel_path} should reject missing freeze, got: {errors}",
                )

    def test_all_seven_schemas_reject_unknown_keys_at_root_and_nested(self) -> None:
        for rel_path, builder in SCHEMA_BUILDERS.items():
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)

                root_extra = builder()
                root_extra["unexpected_root_field"] = True
                root_errors = validate_instance(root_extra, schema)
                self.assertTrue(
                    any("unexpected additional property" in e for e in root_errors),
                    f"{rel_path} should reject unknown root field, got: {root_errors}",
                )

                nested_extra = builder()
                nested_extra["freeze"]["unexpected_nested_field"] = "drift"
                nested_errors = validate_instance(nested_extra, schema)
                self.assertTrue(
                    any("unexpected additional property" in e for e in nested_errors),
                    f"{rel_path} should reject unknown nested field, got: {nested_errors}",
                )

    def test_platform_artifact_schema_rejects_unknown_keys_at_all_eight_levels(
        self,
    ) -> None:
        schema = load_json_strict(
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        mutations = {
            "root": lambda p: p.__setitem__("unexpected", True),
            "freeze": lambda p: p["freeze"].__setitem__("unexpected", True),
            "lanes[]": lambda p: p["lanes"][0].__setitem__("unexpected", True),
            "fault_feature_lint": lambda p: p["fault_feature_lint"].__setitem__(
                "unexpected", True
            ),
            "production_negative_capability": lambda p: p[
                "production_negative_capability"
            ].__setitem__("unexpected", True),
            "fuzz_targets[]": lambda p: p["fuzz_targets"][0].__setitem__(
                "unexpected", True
            ),
            "mutation_archive": lambda p: p["mutation_archive"].__setitem__(
                "unexpected", True
            ),
            "mutation_archive.outcomes[]": lambda p: p["mutation_archive"]["outcomes"][
                0
            ].__setitem__("unexpected", True),
        }
        for level, mutate in mutations.items():
            with self.subTest(level=level):
                pkt = build_platform_artifact()
                mutate(pkt)
                errors = validate_instance(pkt, schema)
                self.assertTrue(
                    any("unexpected additional property 'unexpected'" in e for e in errors),
                    f"level {level} should reject unknown key, got: {errors}",
                )

    def test_all_seven_schemas_reject_enum_and_const_drift(self) -> None:
        drift_cases = [
            (
                "artifacts/evidence-gate/platform-artifact.schema.json",
                lambda p: p.__setitem__("platform", "macos"),
            ),
            (
                "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json",
                lambda p: p["split_review"].__setitem__("decision", "rubber-stamped"),
            ),
            (
                "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json",
                lambda p: p["register"]["items"][0].__setitem__("status", "closed"),
            ),
            (
                "artifacts/independent-acceptance/independent-acceptance-packet.schema.json",
                lambda p: p["release_abstention"].__setitem__("distribution", "public"),
            ),
            (
                "artifacts/m5-handoff/m5-handoff-packet.schema.json",
                lambda p: p["experiment1_rows"][0].__setitem__("algorithm", "rsa-2048"),
            ),
            (
                "artifacts/public-release-gate/public-release-packet.schema.json",
                lambda p: p["signoffs"][0].__setitem__("kind", "self-approval"),
            ),
            (
                "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json",
                lambda p: p["cases"][0]["positive"].__setitem__("platform", "solaris"),
            ),
        ]
        for rel_path, mutate in drift_cases:
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                pkt = copy.deepcopy(SCHEMA_BUILDERS[rel_path]())
                mutate(pkt)
                errors = validate_instance(pkt, schema)
                self.assertTrue(
                    errors, f"{rel_path} should reject enum/const drift"
                )

    def test_validator_distinguishes_boolean_from_integer(self) -> None:
        schema = load_json_strict(
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        pkt = build_platform_artifact()
        pkt["lanes"][0]["listed"] = True
        errors = validate_instance(pkt, schema)
        self.assertTrue(
            any("expected type 'integer'" in e for e in errors),
            f"boolean must not satisfy integer type, got: {errors}",
        )

    def test_all_seven_schemas_use_ordinality_local_id_and_have_no_unused_defs(
        self,
    ) -> None:
        def collect_refs(node: Any, refs: set[str]) -> None:
            if isinstance(node, dict):
                ref = node.get("$ref")
                if isinstance(ref, str):
                    refs.add(ref)
                for value in node.values():
                    collect_refs(value, refs)
            elif isinstance(node, list):
                for item in node:
                    collect_refs(item, refs)

        for rel_path in EXPECTED_SCHEMAS:
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                expected_id = f"https://ordinality.local/{rel_path}"
                self.assertEqual(
                    schema.get("$id"),
                    expected_id,
                    f"{rel_path} $id must be {expected_id!r}",
                )
                defs = schema.get("$defs")
                if isinstance(defs, dict):
                    refs: set[str] = set()
                    collect_refs(schema, refs)
                    unused = sorted(
                        name for name in defs if f"#/$defs/{name}" not in refs
                    )
                    self.assertEqual(
                        unused,
                        [],
                        f"{rel_path} contains unused $defs entries: {unused}",
                    )

    def test_validate_artifact_schemas_cli_accepts_valid_and_rejects_drift(
        self,
    ) -> None:
        validator_script = SCRIPTS_DIR / "validate_artifact_schemas.py"
        schema_rel = "artifacts/evidence-gate/platform-artifact.schema.json"
        schema_path = REPO_ROOT / schema_rel
        with tempfile.TemporaryDirectory(prefix="ord-schema-cli-") as tmpdir:
            valid_path = Path(tmpdir) / "valid.json"
            valid_path.write_text(
                json.dumps(build_platform_artifact(), indent=2), encoding="utf-8"
            )
            ok = subprocess.run(
                [
                    sys.executable,
                    str(validator_script),
                    "--schema",
                    str(schema_path),
                    str(valid_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            bad_pkt = build_platform_artifact()
            del bad_pkt["freeze"]
            bad_path = Path(tmpdir) / "missing_freeze.json"
            bad_path.write_text(json.dumps(bad_pkt, indent=2), encoding="utf-8")
            bad = subprocess.run(
                [
                    sys.executable,
                    str(validator_script),
                    "--schema",
                    str(schema_path),
                    str(bad_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("missing required property 'freeze'", bad.stderr)

    def test_validate_artifact_schemas_batch_cli_with_minus_s(self) -> None:
        validator_script = SCRIPTS_DIR / "validate_artifact_schemas.py"
        platform_schema = (
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        missing_schema = REPO_ROOT / "artifacts/evidence-gate/does-not-exist.schema.json"

        with tempfile.TemporaryDirectory(prefix="ord-schema-batch-") as tmpdir:
            valid_path = Path(tmpdir) / "valid.json"
            valid_path.write_text(
                json.dumps(build_platform_artifact("windows")), encoding="utf-8"
            )
            dup_key_path = Path(tmpdir) / "dup_key.json"
            dup_key_path.write_text('{"a": 1, "a": 2}', encoding="utf-8")

            missing_freeze = build_platform_artifact("linux")
            del missing_freeze["freeze"]

            enum_drift = build_platform_artifact("linux")
            enum_drift["platform"] = "macos"

            lines = [
                json.dumps(
                    {
                        "schema": str(platform_schema),
                        "instance": build_platform_artifact("linux"),
                    }
                ),
                json.dumps(
                    {
                        "schema": str(platform_schema),
                        "instance_path": str(valid_path),
                    }
                ),
                json.dumps(
                    {
                        "schema": str(platform_schema),
                        "instance": missing_freeze,
                    }
                ),
                json.dumps(
                    {
                        "schema": str(platform_schema),
                        "instance": enum_drift,
                    }
                ),
                json.dumps(
                    {
                        "schema": str(missing_schema),
                        "instance": build_platform_artifact("linux"),
                    }
                ),
                (
                    '{"schema": '
                    + json.dumps(str(platform_schema))
                    + ', "instance": {"dup": 1, "dup": 2}}'
                ),
                json.dumps(
                    {
                        "schema": str(platform_schema),
                        "instance_path": str(dup_key_path),
                    }
                ),
                json.dumps(
                    {
                        "schema": str(platform_schema),
                        "instance": build_platform_artifact("linux"),
                    }
                ),
            ]
            proc = subprocess.run(
                [sys.executable, "-S", str(validator_script), "--batch"],
                input="\n".join(lines) + "\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stderr, "")

            results = [json.loads(line) for line in proc.stdout.splitlines() if line]
            self.assertEqual(len(results), len(lines))

            self.assertEqual(results[0], {"ok": True, "errors": []})
            self.assertEqual(results[1], {"ok": True, "errors": []})

            self.assertFalse(results[2]["ok"])
            self.assertTrue(
                any("missing required property 'freeze'" in e for e in results[2]["errors"]),
                results[2],
            )
            self.assertTrue(
                any("validation error:" in e for e in results[2]["errors"]),
                results[2],
            )

            self.assertFalse(results[3]["ok"])
            self.assertTrue(
                any("validation error:" in e for e in results[3]["errors"]),
                results[3],
            )

            self.assertFalse(results[4]["ok"])
            self.assertTrue(
                any("schema load error" in e for e in results[4]["errors"]),
                results[4],
            )

            self.assertFalse(results[5]["ok"])
            self.assertTrue(
                any("duplicate JSON object key" in e for e in results[5]["errors"]),
                results[5],
            )

            self.assertFalse(results[6]["ok"])
            self.assertTrue(
                any("duplicate JSON object key" in e for e in results[6]["errors"]),
                results[6],
            )

            # Final valid item confirms earlier errors did not abort the batch.
            self.assertEqual(results[7], {"ok": True, "errors": []})

    def test_batch_mode_caches_loaded_and_metaschema_validated_schemas(self) -> None:
        platform_schema = (
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        platform_schema_alt = platform_schema.parent / "." / platform_schema.name
        cv_schema = (
            REPO_ROOT
            / "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json"
        )

        requests = [
            {"schema": str(platform_schema), "instance": build_platform_artifact("linux")},
            {
                "schema": str(platform_schema_alt),
                "instance": build_platform_artifact("windows"),
            },
            {"schema": str(cv_schema), "instance": build_contract_vector_packet()},
            {"schema": str(cv_schema), "instance": build_contract_vector_packet()},
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()

        with (
            mock.patch(
                "scripts.validate_artifact_schemas.validate_metaschema",
                wraps=validate_metaschema,
            ) as meta_mock,
            mock.patch(
                "scripts.validate_artifact_schemas.load_json_strict",
                wraps=load_json_strict,
            ) as load_mock,
        ):
            rc = run_batch(stdin, stdout)

        self.assertEqual(rc, 0)
        results = [json.loads(line) for line in stdout.getvalue().splitlines() if line]
        self.assertEqual(results, [{"ok": True, "errors": []}] * len(requests))
        self.assertEqual(meta_mock.call_count, 2)
        self.assertEqual(load_mock.call_count, 2)

    def test_batch_mode_handles_malformed_requests_and_cli_arg_errors(self) -> None:
        platform_schema = (
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        raw_lines = [
            "",
            "   ",
            "{not valid json",
            "[1, 2, 3]",
            json.dumps({"instance": {}}),
            json.dumps({"schema": 123, "instance": {}}),
            json.dumps({"schema": str(platform_schema)}),
            json.dumps(
                {
                    "schema": str(platform_schema),
                    "instance": {},
                    "instance_path": "/tmp/unused.json",
                }
            ),
            json.dumps({"schema": str(platform_schema), "instance_path": 42}),
            json.dumps(
                {
                    "schema": str(platform_schema),
                    "instance_path": str(REPO_ROOT / "artifacts/nonexistent-instance.json"),
                }
            ),
            json.dumps(
                {
                    "schema": str(platform_schema),
                    "instance": build_platform_artifact("linux"),
                }
            ),
        ]
        stdin = io.StringIO("\n".join(raw_lines) + "\n")
        stdout = io.StringIO()

        rc = run_batch(stdin, stdout)
        self.assertEqual(rc, 0)
        results = [json.loads(line) for line in stdout.getvalue().splitlines() if line]
        # 2 blank lines skipped -> 9 responses.
        self.assertEqual(len(results), 9)
        for idx in range(8):
            self.assertFalse(results[idx]["ok"], f"expected error at index {idx}: {results[idx]}")
            self.assertTrue(results[idx]["errors"], f"expected non-empty errors at index {idx}")
        self.assertEqual(results[8], {"ok": True, "errors": []})

        validator_script = SCRIPTS_DIR / "validate_artifact_schemas.py"
        conflict = subprocess.run(
            [
                sys.executable,
                "-S",
                str(validator_script),
                "--batch",
                "--schema",
                str(platform_schema),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(conflict.returncode, 0)

        missing_args = subprocess.run(
            [sys.executable, "-S", str(validator_script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(missing_args.returncode, 0)

    def test_m9_rehearsal_and_repair_package_schemas(self) -> None:
        from docs.m9 import test_m9_schemas  # noqa: PLC0415

        for rel_path in (
            "docs/m9/schemas/rehearsal-v1.schema.json",
            "docs/m9/schemas/repair-package-v1.schema.json",
        ):
            schema = load_json_strict(REPO_ROOT / rel_path)
            self.assertEqual(validate_metaschema(schema, source=rel_path), [])
            self.assertEqual(schema.get("$id"), f"https://ordinality.local/{rel_path}")
        pkg_schema = load_json_strict(REPO_ROOT / "docs/m9/schemas/repair-package-v1.schema.json")
        self.assertEqual(validate_instance(test_m9_schemas.repair_package(), pkg_schema), [])
        bad = copy.deepcopy(test_m9_schemas.repair_package())
        bad["data"]["advisory"] = False
        self.assertTrue(validate_instance(bad, pkg_schema))


if __name__ == "__main__":
    unittest.main()
