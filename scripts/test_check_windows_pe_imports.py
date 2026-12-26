#!/usr/bin/env python3
"""Unit tests for scripts/check-windows-pe-imports.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "scripts" / "check-windows-pe-imports.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_windows_pe_imports", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _build_synthetic_pe(
    *,
    pe32_plus: bool = True,
    eager_dlls: list[str] | None = None,
    delay_dlls: list[str] | None = None,
    delay_use_rva: bool = True,
) -> bytes:
    """Build a minimal valid PE32 or PE32+ image with import and delay-import tables."""
    eager_dlls = eager_dlls or []
    delay_dlls = delay_dlls or []

    pe_offset = 0x80
    opt_size = 240 if pe32_plus else 224
    sec_rva = 0x1000
    sec_raw_ptr = 0x200
    image_base = 0x0000_0001_4000_0000 if pe32_plus else 0x0040_0000

    # Build .rdata section contents: strings first, then import descriptors, then delay descriptors.
    rdata = bytearray()
    eager_name_rvas: list[int] = []
    for dll in eager_dlls:
        eager_name_rvas.append(sec_rva + len(rdata))
        rdata.extend(dll.encode("ascii") + b"\x00")
    delay_name_rvas: list[int] = []
    for dll in delay_dlls:
        delay_name_rvas.append(sec_rva + len(rdata))
        rdata.extend(dll.encode("ascii") + b"\x00")

    while len(rdata) % 4 != 0:
        rdata.append(0)

    import_rva = 0
    import_size = 0
    if eager_name_rvas:
        import_rva = sec_rva + len(rdata)
        for name_rva in eager_name_rvas:
            rdata.extend(struct.pack("<IIIII", 0, 0, 0, name_rva, 0))
        rdata.extend(b"\x00" * 20)
        import_size = (len(eager_name_rvas) + 1) * 20

    delay_rva = 0
    delay_size = 0
    if delay_name_rvas:
        delay_rva = sec_rva + len(rdata)
        attrs = 1 if delay_use_rva else 0
        for name_rva in delay_name_rvas:
            addr = name_rva if delay_use_rva else (image_base + name_rva)
            rdata.extend(struct.pack("<IIIIIIII", attrs, addr, 0, 0, 0, 0, 0, 0))
        rdata.extend(b"\x00" * 32)
        delay_size = (len(delay_name_rvas) + 1) * 32

    header = bytearray(sec_raw_ptr)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, pe_offset)
    header[pe_offset : pe_offset + 4] = b"PE\x00\x00"

    coff_offset = pe_offset + 4
    machine = 0x8664 if pe32_plus else 0x014C
    struct.pack_into("<HHIIIHH", header, coff_offset, machine, 1, 0, 0, 0, opt_size, 0x0022)

    opt_offset = coff_offset + 20
    if pe32_plus:
        struct.pack_into("<H", header, opt_offset, 0x020B)
        struct.pack_into("<Q", header, opt_offset + 24, image_base)
        struct.pack_into("<I", header, opt_offset + 108, 16)
        data_dir_offset = opt_offset + 112
    else:
        struct.pack_into("<H", header, opt_offset, 0x010B)
        struct.pack_into("<I", header, opt_offset + 28, image_base)
        struct.pack_into("<I", header, opt_offset + 92, 16)
        data_dir_offset = opt_offset + 96

    struct.pack_into("<II", header, data_dir_offset + 1 * 8, import_rva, import_size)
    struct.pack_into("<II", header, data_dir_offset + 13 * 8, delay_rva, delay_size)

    sec_table_offset = opt_offset + opt_size
    header[sec_table_offset : sec_table_offset + 8] = b".rdata\x00\x00"
    struct.pack_into(
        "<IIII", header, sec_table_offset + 8, len(rdata), sec_rva, len(rdata), sec_raw_ptr
    )

    return bytes(header) + bytes(rdata)


class CheckWindowsPeImportsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_parses_pe32_plus_eager_and_delay_imports(self) -> None:
        pe = _build_synthetic_pe(
            pe32_plus=True,
            eager_dlls=["KERNEL32.dll", "ntdll.dll"],
            delay_dlls=["bcrypt.dll", "bcryptprimitives.dll", "WS2_32.dll"],
        )
        imports = self.mod.parse_pe_imports(pe)
        self.assertEqual(imports.eager, ("KERNEL32.dll", "ntdll.dll"))
        self.assertEqual(imports.delay_load, ("bcrypt.dll", "bcryptprimitives.dll", "WS2_32.dll"))

        violations = self.mod.check_imports(
            imports,
            forbid_eager=["bcrypt.dll", "bcryptprimitives.dll", "ws2_32.dll", "advapi32.dll"],
            require_delayload=["BCRYPT.DLL", "bcryptprimitives.dll", "ws2_32.dll"],
        )
        self.assertEqual(violations, [])

    def test_flags_forbidden_eager_and_missing_delayload(self) -> None:
        pe = _build_synthetic_pe(
            pe32_plus=True,
            eager_dlls=["KERNEL32.dll", "BCRYPT.dll"],
            delay_dlls=["ws2_32.dll"],
        )
        imports = self.mod.parse_pe_imports(pe)
        violations = self.mod.check_imports(
            imports,
            forbid_eager=["bcrypt.dll", "ws2_32.dll"],
            require_delayload=["bcrypt.dll", "ws2_32.dll"],
        )
        self.assertEqual(len(violations), 2)
        self.assertTrue(any("forbidden eager import present: bcrypt.dll" in v for v in violations))
        self.assertTrue(any("expected delay-load import missing: bcrypt.dll" in v for v in violations))

    def test_parses_pe32_with_va_delay_descriptor(self) -> None:
        pe = _build_synthetic_pe(
            pe32_plus=False,
            eager_dlls=["KERNEL32.dll"],
            delay_dlls=["bcrypt.dll"],
            delay_use_rva=False,
        )
        imports = self.mod.parse_pe_imports(pe)
        self.assertEqual(imports.eager, ("KERNEL32.dll",))
        self.assertEqual(imports.delay_load, ("bcrypt.dll",))

    def test_rejects_non_pe_bytes(self) -> None:
        with self.assertRaises(ValueError):
            self.mod.parse_pe_imports(b"not a pe file")

    def test_cli_exit_codes(self) -> None:
        pe_ok = _build_synthetic_pe(
            eager_dlls=["KERNEL32.dll"],
            delay_dlls=["bcrypt.dll", "bcryptprimitives.dll"],
        )
        pe_bad = _build_synthetic_pe(
            eager_dlls=["KERNEL32.dll", "bcrypt.dll"],
            delay_dlls=["bcryptprimitives.dll"],
        )
        with tempfile.TemporaryDirectory() as tmp:
            ok_path = Path(tmp) / "ok.exe"
            bad_path = Path(tmp) / "bad.exe"
            ok_path.write_bytes(pe_ok)
            bad_path.write_bytes(pe_bad)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc_ok = self.mod.main(
                    [
                        "--binary",
                        str(ok_path),
                        "--forbid-eager",
                        "bcrypt.dll",
                        "--require-delayload",
                        "bcrypt.dll",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            self.assertIn("bcrypt.dll", stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc_bad = self.mod.main(
                    [
                        "--binary",
                        str(bad_path),
                        "--forbid-eager",
                        "bcrypt.dll",
                        "--require-delayload",
                        "bcrypt.dll",
                    ]
                )
            self.assertEqual(rc_bad, 1)
            self.assertIn("forbidden eager import present: bcrypt.dll", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
