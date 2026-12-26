#!/usr/bin/env python3
"""Unit tests for scripts/check-ord-binary-budget.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check-ord-binary-budget.py"

SPEC = importlib.util.spec_from_file_location("check_ord_binary_budget", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class CheckOrdBinaryBudgetTests(unittest.TestCase):
    def test_parse_readelf_sections_extracts_sizes(self) -> None:
        sample = """\
There are 35 section headers, starting at offset 0xf4f500:
  [11] .gcc_except_table PROGBITS        00000000000253a0 0253a0 001b58 00   A  0   0  4
  [12] .rodata           PROGBITS        0000000000027000 027000 0f737c 00 AMS  0   0 4096
  [15] .text             PROGBITS        00000000001cb3c0 1ca3c0 be6676 00  AX  0   0 64
"""
        sections = MOD.parse_readelf_sections(sample)
        self.assertEqual(sections[".gcc_except_table"], 0x1B58)
        self.assertEqual(sections[".rodata"], 0xF737C)
        self.assertEqual(sections[".text"], 0xBE6676)

    def test_count_relative_relocs(self) -> None:
        sample = """\
0000000000db2ea0  0000000000000008 R_X86_64_RELATIVE 1cb3c0
0000000000db2ea8  0000000000000008 R_X86_64_RELATIVE 1cb400
0000000000db2eb0  0000000100000006 R_X86_64_GLOB_DAT 0000000000000000 __libc_start_main
"""
        self.assertEqual(MOD.count_relative_relocs(sample), 2)

    def test_analyze_nm_duplicates_and_forbidden_symbols(self) -> None:
        nm_text = """\
0000000000100000 0000000000000100 T pqvcs_kernel::json::write_json_string_to::h1111111111111111
0000000000100200 0000000000000100 T pqvcs_kernel::json::write_json_string_to::h2222222222222222
0000000000100400 0000000000000400 t pqvcs_cli_git::git::import::import_impl::h3333333333333333
0000000000100800 0000000000000200 T some_crate::dup_fn::h4444444444444444
0000000000100a00 0000000000000180 T some_crate::dup_fn::h5555555555555555
"""
        report, violations = MOD.check_debug_symbols(
            nm_text,
            max_dup_text_bytes=1024,
            forbid_symbols=("write_json_string_to", "import_impl"),
        )
        # write_json_string_to excess = 0x100 (256), dup_fn excess = 0x180 (384)
        self.assertEqual(report["total_excess_bytes"], 256 + 384)
        self.assertEqual(report["unique_duplicated_symbols"], 2)
        self.assertEqual(len(report["forbidden_duplicates"]), 1)
        self.assertEqual(
            report["forbidden_duplicates"][0]["pattern"],
            "write_json_string_to",
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("write_json_string_to", violations[0])

    def test_cli_dist_size_budget_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ord_budget_test_") as tmp:
            fake_bin = Path(tmp) / "ord"
            fake_bin.write_bytes(b"0" * 1024)

            ok = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--dist-bin",
                    str(fake_bin),
                    "--max-dist-bytes",
                    "2048",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            payload = json.loads(ok.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["dist"]["size_bytes"], 1024)

            fail = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--dist-bin",
                    str(fake_bin),
                    "--max-dist-bytes",
                    "512",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail.returncode, 1)
            payload_fail = json.loads(fail.stdout)
            self.assertFalse(payload_fail["ok"])
            self.assertEqual(len(payload_fail["violations"]), 1)


if __name__ == "__main__":
    unittest.main()
