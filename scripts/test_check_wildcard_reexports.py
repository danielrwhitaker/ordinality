#!/usr/bin/env python3
"""Unit tests for scripts/check-wildcard-reexports.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-wildcard-reexports.py"

ENV_WILDCARD_REEXPORTS_RECEIPT = "ORD_WILDCARD_REEXPORTS_RECEIPT"
ENV_WILDCARD_REEXPORTS_RC_PATH = "ORD_WILDCARD_REEXPORTS_RC_PATH"
RECEIPT_WAIT_TIMEOUT_SECS = 120.0
RECEIPT_POLL_INTERVAL_SECS = 0.05


def _env_path(var_name: str) -> Path | None:
    raw = os.environ.get(var_name, "").strip()
    return Path(raw) if raw else None


def _wait_for_receipt(
    receipt_path: Path,
    rc_path: Path | None,
    timeout_secs: float = RECEIPT_WAIT_TIMEOUT_SECS,
) -> None:
    """Wait for the standalone wildcard_reexports step to write its receipt or `.rc` file."""
    if receipt_path.is_file() or rc_path is None:
        return
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        if receipt_path.is_file() or rc_path.is_file():
            return
        time.sleep(RECEIPT_POLL_INTERVAL_SECS)


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_wildcard_reexports", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER = _load_checker()


class CheckWildcardReexportsTests(unittest.TestCase):
    def _validate_receipt(
        self,
        receipt_path: Path,
        *,
        workspace_root: Path = ROOT,
        expected_file_count: int | None = None,
    ) -> None:
        self.assertTrue(
            receipt_path.is_file(),
            msg=(
                f"CI wildcard-reexports receipt missing at {receipt_path}; "
                "refusing to skip full-repo wildcard import check"
            ),
        )
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self.fail(f"failed to parse CI wildcard-reexports receipt {receipt_path}: {exc}")

        self.assertIsInstance(receipt, dict, "CI wildcard-reexports receipt must be a JSON object")
        self.assertEqual(receipt.get("schema_version"), CHECKER.RECEIPT_SCHEMA_VERSION)
        self.assertEqual(receipt.get("status"), "ok")
        raw_root = receipt.get("workspace_root")
        self.assertIsInstance(raw_root, str)
        self.assertEqual(Path(raw_root).resolve(), workspace_root.resolve())
        scanned_count = receipt.get("scanned_file_count")
        self.assertIsInstance(scanned_count, int)
        self.assertNotIsInstance(scanned_count, bool)
        self.assertGreater(scanned_count, 0)
        if expected_file_count is not None:
            self.assertEqual(scanned_count, expected_file_count)

    def test_rejects_production_pub_use_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "lib.rs"
            path.parent.mkdir(parents=True)
            path.write_text("pub use crate::inner::*;\n", encoding="utf-8")
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":1:", violations[0])
            self.assertIn("pub use crate::inner::*;", violations[0])

    def test_rejects_production_non_public_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "helper.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "use super::*;\n"
                "use crate::inner::*;\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 2)
            self.assertIn(":1:", violations[0])
            self.assertIn("use super::*;", violations[0])
            self.assertIn("disallowed in production code", violations[0])
            self.assertIn(":2:", violations[1])
            self.assertIn("use crate::inner::*;", violations[1])

    def test_inner_cfg_test_attribute_enables_test_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = Path(tmp) / "crates" / "demo" / "src" / "prop_helper.rs"
            ok_path.parent.mkdir(parents=True)
            ok_path.write_text(
                "#![cfg(test)]\n"
                "use super::*;\n"
                "use proptest::prelude::*;\n",
                encoding="utf-8",
            )
            self.assertEqual(CHECKER.check_file(ok_path), [])

            bad_path = Path(tmp) / "crates" / "demo" / "src" / "bad_prop_helper.rs"
            bad_path.write_text(
                "#![cfg(test)]\n"
                "use super::super::*;\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(bad_path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":2:", violations[0])
            self.assertIn("disallowed in test code", violations[0])

            mod_block_path = Path(tmp) / "crates" / "demo" / "src" / "inline_inner.rs"
            mod_block_path.write_text(
                "mod inner_tests {\n"
                "    #![cfg(test)]\n"
                "    use super::*;\n"
                "}\n"
                "use super::*;\n",
                encoding="utf-8",
            )
            mod_violations = CHECKER.check_file(mod_block_path)
            self.assertEqual(len(mod_violations), 1)
            self.assertIn(":5:", mod_violations[0])
            self.assertIn("disallowed in production code", mod_violations[0])

    def test_rejects_test_target_cross_module_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "tests" / "integration.rs"
            path.parent.mkdir(parents=True)
            path.write_text("use pqvcs_cli::ops::*;\n", encoding="utf-8")
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":1:", violations[0])
            self.assertIn("pqvcs_cli::ops::*", violations[0])

    def test_rejects_cfg_test_cross_module_wildcard_but_allows_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "foo.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    use proptest::prelude::*;\n"
                "    use super::super::*;\n"
                "}\n",
                encoding="utf-8",
            )
            violations = CHECKER.check_file(path)
            self.assertEqual(len(violations), 1)
            self.assertIn(":5:", violations[0])
            self.assertIn("super::super::*", violations[0])

    def test_allows_super_and_proptest_in_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "crates" / "demo" / "src" / "tests.rs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "use super::*;\n"
                "use proptest::prelude::*;\n",
                encoding="utf-8",
            )
            self.assertEqual(CHECKER.check_file(path), [])

    def test_cli_receipt_path_writes_on_success_and_clears_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            receipt = tmp_dir / "wildcard-reexports.json"
            good = tmp_dir / "crates" / "demo" / "src" / "lib.rs"
            good.parent.mkdir(parents=True)
            good.write_text("pub use crate::inner::Item;\n", encoding="utf-8")
            bad = tmp_dir / "crates" / "demo" / "src" / "bad.rs"
            bad.write_text("pub use crate::inner::*;\n", encoding="utf-8")

            # --receipt-path cannot be combined with explicit paths.
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_combined = CHECKER.main(["--receipt-path", str(receipt), str(good)])
            self.assertEqual(rc_combined, 2)
            self.assertFalse(receipt.exists())

            # Clean scan writes a valid receipt.
            stdout_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_rust_files", return_value=[good]),
                contextlib.redirect_stdout(stdout_buf),
            ):
                rc_ok = CHECKER.main(["--receipt-path", str(receipt)])
            self.assertEqual(rc_ok, 0)
            self._validate_receipt(receipt, expected_file_count=1)

            # Failing scan unlinks any stale receipt and writes no new receipt.
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(CHECKER, "iter_rust_files", return_value=[bad]),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_bad = CHECKER.main(["--receipt-path", str(receipt)])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(receipt.exists())

    def test_ci_receipt_reuse_and_fail_closed_validation(self) -> None:
        expected_count = len(CHECKER.iter_rust_files([]))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            valid = tmp_dir / "valid.json"
            valid.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": expected_count,
                    }
                ),
                encoding="utf-8",
            )
            missing = tmp_dir / "missing.json"
            bad_root = tmp_dir / "bad-root.json"
            bad_root.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(tmp_dir),
                        "scanned_file_count": expected_count,
                    }
                ),
                encoding="utf-8",
            )
            bad_count = tmp_dir / "bad-count.json"
            bad_count.write_text(
                json.dumps(
                    {
                        "schema_version": CHECKER.RECEIPT_SCHEMA_VERSION,
                        "status": "ok",
                        "workspace_root": str(ROOT),
                        "scanned_file_count": expected_count - 1,
                    }
                ),
                encoding="utf-8",
            )

            # Valid CI receipt skips re-invoking CHECKER.main([]).
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        ENV_WILDCARD_REEXPORTS_RECEIPT: str(valid),
                        ENV_WILDCARD_REEXPORTS_RC_PATH: "",
                    },
                ),
                mock.patch.object(
                    CHECKER,
                    "main",
                    side_effect=AssertionError("CHECKER.main should not run with valid CI receipt"),
                ),
            ):
                self.test_repo_tree_passes_wildcard_check()

            # Missing or invalid receipts fail closed.
            for bad_receipt in (missing, bad_root, bad_count):
                with self.subTest(receipt=bad_receipt.name):
                    with mock.patch.dict(
                        os.environ,
                        {
                            ENV_WILDCARD_REEXPORTS_RECEIPT: str(bad_receipt),
                            ENV_WILDCARD_REEXPORTS_RC_PATH: "",
                        },
                    ):
                        with self.assertRaises(AssertionError):
                            self.test_repo_tree_passes_wildcard_check()

            # Standalone run (no CI receipt env var) still invokes CHECKER.main([]).
            with (
                mock.patch.dict(
                    os.environ,
                    {
                        ENV_WILDCARD_REEXPORTS_RECEIPT: "",
                        ENV_WILDCARD_REEXPORTS_RC_PATH: "",
                    },
                ),
                mock.patch.object(CHECKER, "main", return_value=0) as main_mock,
            ):
                self.test_repo_tree_passes_wildcard_check()
                main_mock.assert_called_once_with([])

    def test_repo_tree_passes_wildcard_check(self) -> None:
        receipt_path = _env_path(ENV_WILDCARD_REEXPORTS_RECEIPT)
        if receipt_path is not None:
            rc_path = _env_path(ENV_WILDCARD_REEXPORTS_RC_PATH)
            _wait_for_receipt(receipt_path, rc_path)
            self._validate_receipt(
                receipt_path,
                expected_file_count=len(CHECKER.iter_rust_files([])),
            )
            return
        self.assertEqual(CHECKER.main([]), 0)


if __name__ == "__main__":
    unittest.main()
