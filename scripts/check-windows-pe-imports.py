#!/usr/bin/env python3
"""Inspect Windows PE32/PE32+ import and delay-load import tables.

Used by Windows CI to verify that `ord.exe` and `pqvcs-sign.exe` do not
eagerly import crypto or Winsock DLLs (`bcrypt.dll`, `bcryptprimitives.dll`,
`ws2_32.dll`, `advapi32.dll`) and that expected delay-loaded DLLs appear in the
PE delay-load import directory.

Usage:
    python3 scripts/check-windows-pe-imports.py \\
        --binary target/debug/ord.exe \\
        --forbid-eager advapi32.dll \\
        --forbid-eager bcrypt.dll \\
        --forbid-eager bcryptprimitives.dll \\
        --forbid-eager ws2_32.dll \\
        --require-delayload bcrypt.dll \\
        --require-delayload bcryptprimitives.dll
"""

from __future__ import annotations

import argparse
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

PE32_MAGIC = 0x010B
PE32_PLUS_MAGIC = 0x020B
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13


@dataclass(frozen=True)
class Section:
    virtual_address: int
    virtual_size: int
    raw_ptr: int
    raw_size: int

    def rva_to_offset(self, rva: int) -> int | None:
        span = max(self.virtual_size, self.raw_size)
        if self.virtual_address <= rva < self.virtual_address + span:
            offset = self.raw_ptr + (rva - self.virtual_address)
            if offset < self.raw_ptr + self.raw_size:
                return offset
        return None


@dataclass(frozen=True)
class PeImports:
    eager: tuple[str, ...]
    delay_load: tuple[str, ...]


def _rva_to_offset(sections: list[Section], rva: int) -> int | None:
    for section in sections:
        offset = section.rva_to_offset(rva)
        if offset is not None:
            return offset
    return None


def _read_cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        raise ValueError(f"string offset 0x{offset:x} out of bounds")
    end = data.find(b"\x00", offset)
    if end == -1:
        raise ValueError(f"unterminated C string at offset 0x{offset:x}")
    return data[offset:end].decode("ascii", errors="replace")


def parse_pe_imports(data: bytes) -> PeImports:
    """Parse eager and delay-load imported DLL names from a PE32/PE32+ image."""
    if len(data) < 0x40 or data[0:2] != b"MZ":
        raise ValueError("not a valid PE file (missing MZ header)")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("not a valid PE file (missing PE signature)")

    coff_offset = pe_offset + 4
    _machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_offset
    )
    opt_offset = coff_offset + 20
    if opt_size < 96 or opt_offset + opt_size > len(data):
        raise ValueError("optional header is missing or truncated")

    magic = struct.unpack_from("<H", data, opt_offset)[0]
    if magic == PE32_MAGIC:
        image_base = struct.unpack_from("<I", data, opt_offset + 28)[0]
        num_rva_offset = opt_offset + 92
        data_dir_offset = opt_offset + 96
    elif magic == PE32_PLUS_MAGIC:
        image_base = struct.unpack_from("<Q", data, opt_offset + 24)[0]
        num_rva_offset = opt_offset + 108
        data_dir_offset = opt_offset + 112
    else:
        raise ValueError(f"unsupported PE optional header magic: 0x{magic:04x}")

    if num_rva_offset + 4 > opt_offset + opt_size:
        raise ValueError("optional header missing NumberOfRvaAndSizes")
    num_data_dirs = struct.unpack_from("<I", data, num_rva_offset)[0]

    def data_dir(index: int) -> tuple[int, int]:
        if index >= num_data_dirs:
            return (0, 0)
        entry_off = data_dir_offset + index * 8
        if entry_off + 8 > opt_offset + opt_size:
            return (0, 0)
        return struct.unpack_from("<II", data, entry_off)

    sec_table_offset = opt_offset + opt_size
    sections: list[Section] = []
    for idx in range(num_sections):
        sec_off = sec_table_offset + idx * 40
        if sec_off + 40 > len(data):
            raise ValueError("section table is truncated")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, sec_off + 8)
        sections.append(
            Section(
                virtual_address=vaddr,
                virtual_size=vsize,
                raw_ptr=raw_ptr,
                raw_size=raw_size,
            )
        )

    eager: list[str] = []
    import_rva, _import_size = data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT)
    if import_rva != 0:
        desc_off = _rva_to_offset(sections, import_rva)
        if desc_off is None:
            raise ValueError(f"import directory RVA 0x{import_rva:x} not mapped to any section")
        while desc_off + 20 <= len(data):
            orig_first_thunk, ts, fwd_chain, name_rva, first_thunk = struct.unpack_from(
                "<IIIII", data, desc_off
            )
            if (orig_first_thunk, ts, fwd_chain, name_rva, first_thunk) == (0, 0, 0, 0, 0):
                break
            if name_rva != 0:
                name_off = _rva_to_offset(sections, name_rva)
                if name_off is None:
                    raise ValueError(f"import DLL name RVA 0x{name_rva:x} not mapped")
                eager.append(_read_cstring(data, name_off))
            desc_off += 20

    delay_load: list[str] = []
    delay_rva, _delay_size = data_dir(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
    if delay_rva != 0:
        desc_off = _rva_to_offset(sections, delay_rva)
        if desc_off is None:
            raise ValueError(
                f"delay-import directory RVA 0x{delay_rva:x} not mapped to any section"
            )
        while desc_off + 32 <= len(data):
            fields = struct.unpack_from("<IIIIIIII", data, desc_off)
            if all(val == 0 for val in fields):
                break
            attrs, dll_name_addr = fields[0], fields[1]
            if dll_name_addr != 0:
                # Bit 0 of grAttrs (dlattrRva) indicates RVAs; otherwise VAs relative to ImageBase.
                name_rva = dll_name_addr if (attrs & 1) else (dll_name_addr - image_base)
                name_off = _rva_to_offset(sections, name_rva)
                if name_off is None:
                    raise ValueError(f"delay-import DLL name RVA 0x{name_rva:x} not mapped")
                delay_load.append(_read_cstring(data, name_off))
            desc_off += 32

    return PeImports(eager=tuple(eager), delay_load=tuple(delay_load))


def check_imports(
    imports: PeImports,
    forbid_eager: list[str],
    require_delayload: list[str],
) -> list[str]:
    """Return a list of policy violation strings (empty when all checks pass)."""
    eager_lower = {name.lower() for name in imports.eager}
    delay_lower = {name.lower() for name in imports.delay_load}
    violations: list[str] = []
    for dll in forbid_eager:
        if dll.lower() in eager_lower:
            violations.append(f"forbidden eager import present: {dll}")
    for dll in require_delayload:
        if dll.lower() not in delay_lower:
            violations.append(f"expected delay-load import missing: {dll}")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Windows PE eager and delay-load DLL import tables."
    )
    parser.add_argument("--binary", required=True, type=Path, help="Path to PE binary (.exe)")
    parser.add_argument(
        "--forbid-eager",
        action="append",
        default=[],
        metavar="DLL",
        help="DLL name (case-insensitive) that must not appear in the eager import table",
    )
    parser.add_argument(
        "--require-delayload",
        action="append",
        default=[],
        metavar="DLL",
        help="DLL name (case-insensitive) that must appear in the delay-load import table",
    )
    args = parser.parse_args(argv)

    data = args.binary.read_bytes()
    imports = parse_pe_imports(data)
    print(f"{args.binary}: eager imports ({len(imports.eager)}): {', '.join(imports.eager) or '(none)'}")
    print(
        f"{args.binary}: delay-load imports ({len(imports.delay_load)}): "
        f"{', '.join(imports.delay_load) or '(none)'}"
    )

    violations = check_imports(imports, args.forbid_eager, args.require_delayload)
    if violations:
        for msg in violations:
            print(f"ERROR: {args.binary}: {msg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
