#!/usr/bin/env python3
"""Check `ord` release-dist binary size/ELF budgets and release-debug duplicate symbols.

Usage:
    python3 scripts/check-ord-binary-budget.py --dist-bin target/release-dist/ord
    python3 scripts/check-ord-binary-budget.py --debug-bin target/release-debug/ord
    python3 scripts/check-ord-binary-budget.py \
        --dist-bin target/release-dist/ord \
        --debug-bin target/release-debug/ord \
        --json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

DEFAULT_MAX_DIST_BYTES = 14_155_776  # 13.5 MiB
DEFAULT_MAX_EXCEPT_TABLE_BYTES = 16_384  # 16 KiB (allows prebuilt libstd only)
DEFAULT_MAX_RELATIVE_RELOCS = 8_000
DEFAULT_MAX_DUP_TEXT_BYTES = 900_000  # well below 1.508 MiB thin-LTO regression
DEFAULT_FORBID_DUP_SYMBOLS = (
    "Exporter::resolve",
    "export_once",
    "import_impl",
    "prepare_before_snapshot_with_policy",
    "write_json_string_to",
)

HASH_SUFFIX_RE = re.compile(r"::h[0-9a-f]{16}$")
TEXT_SYMBOL_TYPES = frozenset({"T", "t", "W", "w"})


def is_elf_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def parse_readelf_sections(output: str) -> dict[str, int]:
    """Return mapping of ELF section name -> size in bytes from `readelf -SW`."""
    sections: dict[str, int] = {}
    for line in output.splitlines():
        parts = line.split()
        # Typical row: [15] .text PROGBITS <addr> <off> <size> ...
        for idx, token in enumerate(parts):
            if token.startswith(".") and idx + 4 < len(parts):
                try:
                    size = int(parts[idx + 4], 16)
                except ValueError:
                    continue
                sections[token] = size
                break
    return sections


def count_relative_relocs(readelf_relocs_output: str) -> int:
    """Count `R_X86_64_RELATIVE` entries in `readelf -rW` output."""
    return sum(
        1 for line in readelf_relocs_output.splitlines() if "R_X86_64_RELATIVE" in line
    )


def analyze_nm_duplicates(
    nm_output: str,
    forbid_symbols: tuple[str, ...] = DEFAULT_FORBID_DUP_SYMBOLS,
) -> dict[str, Any]:
    """Analyze `nm -S --demangle` output for duplicate `.text` monomorphizations."""
    groups: dict[str, list[int]] = defaultdict(list)
    for line in nm_output.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        _addr, size_hex, sym_type, name = parts
        if sym_type not in TEXT_SYMBOL_TYPES:
            continue
        try:
            size = int(size_hex, 16)
        except ValueError:
            continue
        normalized = HASH_SUFFIX_RE.sub("", name)
        groups[normalized].append(size)

    duplicated_entries: list[dict[str, Any]] = []
    total_excess_bytes = 0
    for name, sizes in groups.items():
        if len(sizes) > 1:
            excess = sum(sizes) - max(sizes)
            total_excess_bytes += excess
            duplicated_entries.append(
                {
                    "symbol": name,
                    "copies": len(sizes),
                    "total_bytes": sum(sizes),
                    "excess_bytes": excess,
                }
            )
    duplicated_entries.sort(key=lambda item: (-item["excess_bytes"], item["symbol"]))

    forbidden_duplicates: list[dict[str, Any]] = []
    for pattern in forbid_symbols:
        for name, sizes in groups.items():
            if pattern in name and len(sizes) > 1:
                forbidden_duplicates.append(
                    {
                        "pattern": pattern,
                        "symbol": name,
                        "copies": len(sizes),
                        "excess_bytes": sum(sizes) - max(sizes),
                    }
                )
    forbidden_duplicates.sort(key=lambda item: (item["pattern"], item["symbol"]))

    return {
        "unique_duplicated_symbols": len(duplicated_entries),
        "total_excess_bytes": total_excess_bytes,
        "top_duplicates": duplicated_entries[:15],
        "forbidden_duplicates": forbidden_duplicates,
    }


def check_dist_binary(
    dist_bin: Path,
    max_dist_bytes: int,
    max_except_table_bytes: int,
    max_relative_relocs: int,
) -> tuple[dict[str, Any], list[str]]:
    violations: list[str] = []
    if not dist_bin.is_file():
        raise FileNotFoundError(f"dist binary not found: {dist_bin}")

    size_bytes = os.path.getsize(dist_bin)
    report: dict[str, Any] = {
        "path": str(dist_bin),
        "size_bytes": size_bytes,
        "max_dist_bytes": max_dist_bytes,
    }
    if size_bytes > max_dist_bytes:
        violations.append(
            f"dist binary size {size_bytes:,} B ({size_bytes / (1024 * 1024):.3f} MiB) "
            f"exceeds budget {max_dist_bytes:,} B ({max_dist_bytes / (1024 * 1024):.3f} MiB)"
        )

    if is_elf_file(dist_bin) and shutil.which("readelf"):
        sec_out = subprocess.check_output(
            ["readelf", "-SW", str(dist_bin)],
            text=True,
            errors="replace",
        )
        sections = parse_readelf_sections(sec_out)
        except_bytes = sections.get(".gcc_except_table", 0)
        report["text_bytes"] = sections.get(".text", 0)
        report["rodata_bytes"] = sections.get(".rodata", 0)
        report["gcc_except_table_bytes"] = except_bytes
        report["max_except_table_bytes"] = max_except_table_bytes
        if except_bytes > max_except_table_bytes:
            violations.append(
                f".gcc_except_table size {except_bytes:,} B exceeds budget "
                f"{max_except_table_bytes:,} B"
            )

        reloc_out = subprocess.check_output(
            ["readelf", "-rW", str(dist_bin)],
            text=True,
            errors="replace",
        )
        rel_count = count_relative_relocs(reloc_out)
        report["relative_relocs"] = rel_count
        report["max_relative_relocs"] = max_relative_relocs
        if rel_count > max_relative_relocs:
            violations.append(
                f"R_X86_64_RELATIVE count {rel_count:,} exceeds budget {max_relative_relocs:,}"
            )

    return report, violations


def check_debug_symbols(
    nm_output: str,
    max_dup_text_bytes: int,
    forbid_symbols: tuple[str, ...],
) -> tuple[dict[str, Any], list[str]]:
    violations: list[str] = []
    analysis = analyze_nm_duplicates(nm_output, forbid_symbols=forbid_symbols)
    analysis["max_dup_text_bytes"] = max_dup_text_bytes

    if analysis["total_excess_bytes"] > max_dup_text_bytes:
        violations.append(
            f"duplicate monomorphization excess .text {analysis['total_excess_bytes']:,} B "
            f"({analysis['total_excess_bytes'] / 1024:.1f} KiB) exceeds budget "
            f"{max_dup_text_bytes:,} B ({max_dup_text_bytes / 1024:.1f} KiB)"
        )
    for dup in analysis["forbidden_duplicates"]:
        violations.append(
            f"forbidden cross-crate duplicate for '{dup['pattern']}': "
            f"{dup['symbol']} emitted {dup['copies']}x ({dup['excess_bytes']:,} B excess)"
        )
    return analysis, violations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify ord binary size, ELF relocations, and duplicate symbol budgets."
    )
    parser.add_argument("--dist-bin", type=Path, help="Path to release-dist ord binary")
    parser.add_argument(
        "--max-dist-bytes",
        type=int,
        default=DEFAULT_MAX_DIST_BYTES,
        help=f"Maximum allowed release-dist binary size in bytes (default: {DEFAULT_MAX_DIST_BYTES})",
    )
    parser.add_argument(
        "--max-except-table-bytes",
        type=int,
        default=DEFAULT_MAX_EXCEPT_TABLE_BYTES,
        help=(
            "Maximum allowed .gcc_except_table size in bytes "
            f"(default: {DEFAULT_MAX_EXCEPT_TABLE_BYTES})"
        ),
    )
    parser.add_argument(
        "--max-relative-relocs",
        type=int,
        default=DEFAULT_MAX_RELATIVE_RELOCS,
        help=(
            "Maximum allowed R_X86_64_RELATIVE relocation count "
            f"(default: {DEFAULT_MAX_RELATIVE_RELOCS})"
        ),
    )
    parser.add_argument(
        "--debug-bin",
        type=Path,
        help="Path to unstripped release-debug ord binary for nm duplicate-symbol checks",
    )
    parser.add_argument(
        "--nm-output",
        type=Path,
        help="Path to pre-captured `nm -S --demangle` output (alternative to --debug-bin)",
    )
    parser.add_argument(
        "--max-dup-text-bytes",
        type=int,
        default=DEFAULT_MAX_DUP_TEXT_BYTES,
        help=(
            "Maximum allowed duplicate monomorphization excess .text bytes "
            f"(default: {DEFAULT_MAX_DUP_TEXT_BYTES})"
        ),
    )
    parser.add_argument(
        "--forbid-dup-symbol",
        action="append",
        dest="forbid_dup_symbols",
        help="Symbol substring that must have at most one .text copy (repeatable)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON report to stdout",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.dist_bin is None and args.debug_bin is None and args.nm_output is None:
        print(
            "error: pass at least one of --dist-bin, --debug-bin, or --nm-output",
            file=sys.stderr,
        )
        return 2

    forbid_symbols = (
        tuple(args.forbid_dup_symbols)
        if args.forbid_dup_symbols
        else DEFAULT_FORBID_DUP_SYMBOLS
    )

    report: dict[str, Any] = {"ok": True, "violations": []}
    violations: list[str] = []

    if args.dist_bin is not None:
        dist_report, dist_violations = check_dist_binary(
            args.dist_bin,
            max_dist_bytes=args.max_dist_bytes,
            max_except_table_bytes=args.max_except_table_bytes,
            max_relative_relocs=args.max_relative_relocs,
        )
        report["dist"] = dist_report
        violations.extend(dist_violations)

    if args.debug_bin is not None or args.nm_output is not None:
        if args.nm_output is not None:
            nm_text = args.nm_output.read_text(encoding="utf-8", errors="replace")
        else:
            if not args.debug_bin.is_file():
                raise FileNotFoundError(f"debug binary not found: {args.debug_bin}")
            nm_text = subprocess.check_output(
                ["nm", "-S", "--demangle", str(args.debug_bin)],
                text=True,
                errors="replace",
            )
        dup_report, dup_violations = check_debug_symbols(
            nm_text,
            max_dup_text_bytes=args.max_dup_text_bytes,
            forbid_symbols=forbid_symbols,
        )
        report["duplicates"] = dup_report
        violations.extend(dup_violations)

    report["ok"] = len(violations) == 0
    report["violations"] = violations

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        if "dist" in report:
            d = report["dist"]
            print(
                f"dist binary: {d['size_bytes']:,} B "
                f"({d['size_bytes'] / (1024 * 1024):.3f} MiB) / "
                f"{d['max_dist_bytes'] / (1024 * 1024):.3f} MiB budget"
            )
            if "relative_relocs" in d:
                print(
                    f"ELF metrics: .gcc_except_table={d['gcc_except_table_bytes']:,} B "
                    f"(budget {d['max_except_table_bytes']:,} B), "
                    f"R_X86_64_RELATIVE={d['relative_relocs']:,} "
                    f"(budget {d['max_relative_relocs']:,})"
                )
        if "duplicates" in report:
            dup = report["duplicates"]
            print(
                f"duplicate .text excess: {dup['total_excess_bytes']:,} B "
                f"({dup['total_excess_bytes'] / 1024:.1f} KiB) across "
                f"{dup['unique_duplicated_symbols']} symbols / "
                f"{dup['max_dup_text_bytes'] / 1024:.1f} KiB budget"
            )
        for violation in violations:
            print(f"FAIL: {violation}", file=sys.stderr)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
