#!/usr/bin/env python3
"""Unit tests for `--batch` NDJSON mode in `scripts/validate_artifact_schemas.py`."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.test_artifact_schemas import (
    REPO_ROOT,
    SCRIPTS_DIR,
    build_platform_artifact,
)
from scripts.validate_artifact_schemas import (
    main as validator_main,
    run_batch,
    validate_metaschema,
)


class ArtifactSchemaBatchTests(unittest.TestCase):
    def test_validate_artifact_schemas_batch_cli_handles_valid_invalid_and_malformed(
        self,
    ) -> None:
        validator_script = SCRIPTS_DIR / "validate_artifact_schemas.py"
        schema_path = REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        with tempfile.TemporaryDirectory(prefix="ord-schema-batch-") as tmpdir:
            tmp = Path(tmpdir)
            valid_pkt = build_platform_artifact()
            valid_path = tmp / "valid.json"
            valid_path.write_text(json.dumps(valid_pkt), encoding="utf-8")

            drift_pkt = build_platform_artifact()
            drift_pkt["platform"] = "macos"
            drift_path = tmp / "drift.json"
            drift_path.write_text(json.dumps(drift_pkt), encoding="utf-8")

            missing_freeze_pkt = build_platform_artifact()
            del missing_freeze_pkt["freeze"]

            dup_instance_path = tmp / "dup.json"
            dup_instance_path.write_text('{"a": 1, "a": 2}', encoding="utf-8")

            missing_schema = tmp / "does-not-exist.schema.json"
            missing_instance = tmp / "does-not-exist.json"

            lines = [
                json.dumps({"schema": str(schema_path), "instance_path": str(valid_path)}),
                json.dumps({"schema": str(schema_path), "instance": valid_pkt}),
                json.dumps({"schema": str(schema_path), "instance": missing_freeze_pkt}),
                json.dumps({"schema": str(schema_path), "instance_path": str(drift_path)}),
                json.dumps({"schema": str(missing_schema), "instance": valid_pkt}),
                json.dumps({"schema": str(schema_path), "instance_path": str(missing_instance)}),
                '{"schema": "' + str(schema_path).replace("\\", "\\\\") + '", "instance": {"k": 1, "k": 2}}',
                json.dumps({"schema": str(schema_path), "instance_path": str(dup_instance_path)}),
                "{not valid json",
                "[1, 2, 3]",
                json.dumps({"schema": str(schema_path)}),
                json.dumps(
                    {
                        "schema": str(schema_path),
                        "instance": valid_pkt,
                        "instance_path": str(valid_path),
                    }
                ),
                "",
                json.dumps({"schema": str(schema_path), "instance": valid_pkt}),
            ]

            proc = subprocess.run(
                [sys.executable, "-S", str(validator_script), "--batch"],
                input="\n".join(lines) + "\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            responses = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual(len(responses), 13)

            # 0: valid instance_path
            self.assertEqual(responses[0], {"ok": True, "errors": []})
            # 1: valid inline instance
            self.assertEqual(responses[1], {"ok": True, "errors": []})
            # 2: missing required property 'freeze'
            self.assertFalse(responses[2]["ok"])
            self.assertTrue(
                any("missing required property 'freeze'" in e for e in responses[2]["errors"]),
                responses[2],
            )
            self.assertTrue(
                any("validation error:" in e for e in responses[2]["errors"]),
                responses[2],
            )
            # 3: enum drift via instance_path
            self.assertFalse(responses[3]["ok"])
            self.assertTrue(
                any("validation error:" in e for e in responses[3]["errors"]),
                responses[3],
            )
            # 4: missing schema file
            self.assertFalse(responses[4]["ok"])
            self.assertTrue(
                any("schema load error" in e for e in responses[4]["errors"]),
                responses[4],
            )
            # 5: missing instance_path file
            self.assertFalse(responses[5]["ok"])
            self.assertTrue(
                any("instance load error" in e for e in responses[5]["errors"]),
                responses[5],
            )
            # 6: duplicate JSON keys in inline request
            self.assertFalse(responses[6]["ok"])
            self.assertTrue(
                any("duplicate JSON object key" in e for e in responses[6]["errors"]),
                responses[6],
            )
            # 7: duplicate JSON keys in instance_path file
            self.assertFalse(responses[7]["ok"])
            self.assertTrue(
                any("duplicate JSON object key" in e for e in responses[7]["errors"]),
                responses[7],
            )
            # 8: malformed JSON line
            self.assertFalse(responses[8]["ok"])
            self.assertTrue(
                any("request parse error" in e for e in responses[8]["errors"]),
                responses[8],
            )
            # 9: non-object JSON line
            self.assertFalse(responses[9]["ok"])
            self.assertTrue(
                any("request error" in e for e in responses[9]["errors"]),
                responses[9],
            )
            # 10: missing both instance and instance_path
            self.assertFalse(responses[10]["ok"])
            self.assertTrue(
                any("request error" in e for e in responses[10]["errors"]),
                responses[10],
            )
            # 11: both instance and instance_path provided
            self.assertFalse(responses[11]["ok"])
            self.assertTrue(
                any("request error" in e for e in responses[11]["errors"]),
                responses[11],
            )
            # 12: trailing valid request proves batch did not crash mid-stream
            self.assertEqual(responses[12], {"ok": True, "errors": []})

    def test_validate_artifact_schemas_batch_caches_metaschema_by_resolved_path(
        self,
    ) -> None:
        schema_path = REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        non_normalized = schema_path.parent / "." / schema_path.name
        valid_pkt = build_platform_artifact()
        requests = [
            json.dumps({"schema": str(schema_path), "instance": valid_pkt}),
            json.dumps({"schema": str(non_normalized), "instance": valid_pkt}),
            json.dumps({"schema": str(schema_path), "instance": build_platform_artifact("windows")}),
        ]
        stream_out = io.StringIO()
        with mock.patch(
            "scripts.validate_artifact_schemas.validate_metaschema",
            wraps=validate_metaschema,
        ) as mock_meta:
            exit_code = run_batch(requests, stream_out)

        self.assertEqual(exit_code, 0)
        self.assertEqual(mock_meta.call_count, 1)
        responses = [json.loads(line) for line in stream_out.getvalue().splitlines()]
        self.assertEqual(responses, [{"ok": True, "errors": []}] * 3)

    def test_validate_artifact_schemas_cli_rejects_conflicting_batch_flags(self) -> None:
        schema_path = REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as ctx:
                validator_main(["--batch", "--schema", str(schema_path)])
            self.assertNotEqual(ctx.exception.code, 0)

            with self.assertRaises(SystemExit) as ctx2:
                validator_main([])
            self.assertNotEqual(ctx2.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
