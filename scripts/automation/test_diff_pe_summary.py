"""Unit tests for scripts/diff-pe-summary.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "scripts" / "diff-pe-summary.py"

SPEC = importlib.util.spec_from_file_location("diff_pe_summary", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
DIFF_PE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DIFF_PE)


SAMPLE_PE_A = """\
file_size=123456
file_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
pe_offset=0x00000080
coff.machine=0x8664
coff.number_of_sections=2
coff.time_date_stamp=0x11223344
optional.checksum=0x00010000
section[0]=.text rva=0x00001000 vsize=0x00010000 raw_ptr=0x00000400 raw_size=0x00010000 chars=0x60000020 sha256=1111111111111111111111111111111111111111111111111111111111111111
section[1]=.rdata rva=0x00011000 vsize=0x00004000 raw_ptr=0x00010400 raw_size=0x00004000 chars=0x40000040 sha256=2222222222222222222222222222222222222222222222222222222222222222
debug[0]=type=2 time_date_stamp=0x11223344 size=0x00000030 raw_ptr=0x00011000 sha256=3333333333333333333333333333333333333333333333333333333333333333
debug[0].codeview_pdb=ord.pdb
overlay=size=0
"""


class DiffPeSummaryTests(unittest.TestCase):
    def test_reports_header_debug_and_section_diffs(self) -> None:
        sample_b = (
            SAMPLE_PE_A.replace(
                "file_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "file_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .replace("optional.checksum=0x00010000", "optional.checksum=0x00020000")
            .replace(
                "sha256=2222222222222222222222222222222222222222222222222222222222222222",
                "sha256=9999999999999999999999999999999999999999999999999999999999999999",
            )
            .replace("debug[0].codeview_pdb=ord.pdb", "debug[0].codeview_pdb=D:\\repro-b\\ord.pdb")
        )
        with tempfile.TemporaryDirectory() as tmp:
            a_path = Path(tmp) / "record-a.pe.txt"
            b_path = Path(tmp) / "record-b.pe.txt"
            a_path.write_text(SAMPLE_PE_A, encoding="utf-8")
            b_path.write_text(sample_b, encoding="utf-8")

            report = DIFF_PE.diff_summaries(a_path, b_path)
            self.assertIn("Differing PE headers / metadata:", report)
            self.assertIn("optional.checksum", report)
            self.assertIn("Differing PE debug directory entries:", report)
            self.assertIn("debug[0].codeview_pdb", report)
            self.assertIn("Differing PE sections:", report)
            self.assertIn("section[1]", report)
            self.assertIn("99999999", report)
            self.assertIn("Unified PE summary diff:", report)

    def test_identical_summaries_reported_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a_path = Path(tmp) / "record-a.pe.txt"
            b_path = Path(tmp) / "record-b.pe.txt"
            a_path.write_text(SAMPLE_PE_A, encoding="utf-8")
            b_path.write_text(SAMPLE_PE_A, encoding="utf-8")

            report = DIFF_PE.diff_summaries(a_path, b_path)
            self.assertIn("are identical", report)

    def test_missing_file_reported_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a_path = Path(tmp) / "record-a.pe.txt"
            b_path = Path(tmp) / "missing.pe.txt"
            a_path.write_text(SAMPLE_PE_A, encoding="utf-8")

            report = DIFF_PE.diff_summaries(a_path, b_path)
            self.assertIn("missing summary file(s)", report)
            self.assertIn("missing.pe.txt", report)


if __name__ == "__main__":
    unittest.main()
