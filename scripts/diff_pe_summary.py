#!/usr/bin/env python3
"""Print a structured header and section digest diff between two PE summary files.

Usage:
    python3 scripts/diff-pe-summary.py <left-pe-summary> <right-pe-summary>
"""

from __future__ import annotations

import difflib
import sys
from pathlib import Path


def parse_summary(path: Path) -> tuple[list[str], dict[str, str]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    entries: dict[str, str] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" in stripped:
            key, value = stripped.split("=", 1)
            entries[key] = value
    return lines, entries


def diff_summaries(left_path: Path, right_path: Path) -> str:
    missing = [str(p) for p in (left_path, right_path) if not p.is_file()]
    if missing:
        return (
            "PE mismatch diagnostics unavailable: missing summary file(s): "
            + ", ".join(missing)
        )

    left_lines, left_map = parse_summary(left_path)
    right_lines, right_map = parse_summary(right_path)

    all_keys = list(dict.fromkeys([*left_map.keys(), *right_map.keys()]))
    header_diffs: list[tuple[str, str, str]] = []
    debug_diffs: list[tuple[str, str, str]] = []
    section_diffs: list[tuple[str, str, str]] = []

    for key in all_keys:
        a = left_map.get(key, "<missing>")
        b = right_map.get(key, "<missing>")
        if a == b:
            continue
        if key.startswith("section["):
            section_diffs.append((key, a, b))
        elif key.startswith("debug["):
            debug_diffs.append((key, a, b))
        else:
            header_diffs.append((key, a, b))

    if not header_diffs and not debug_diffs and not section_diffs:
        return (
            f"PE summaries {left_path} and {right_path} are identical "
            "(mismatch was not in PE metadata or section digests)."
        )

    out: list[str] = [
        f"PE mismatch diagnostics: {left_path} vs {right_path}",
    ]

    if header_diffs:
        out.append("\nDiffering PE headers / metadata:")
        for key, a, b in header_diffs:
            out.append(f"  {key}:")
            out.append(f"    left : {a}")
            out.append(f"    right: {b}")

    if debug_diffs:
        out.append("\nDiffering PE debug directory entries:")
        for key, a, b in debug_diffs:
            out.append(f"  {key}:")
            out.append(f"    left : {a}")
            out.append(f"    right: {b}")

    if section_diffs:
        out.append("\nDiffering PE sections:")
        for key, a, b in section_diffs:
            out.append(f"  {key}:")
            out.append(f"    left : {a}")
            out.append(f"    right: {b}")

    unified = list(
        difflib.unified_diff(
            left_lines,
            right_lines,
            fromfile=str(left_path),
            tofile=str(right_path),
            lineterm="",
        )
    )
    if unified:
        out.append("\nUnified PE summary diff:")
        out.extend(unified)

    return "\n".join(out)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(
            "usage: diff-pe-summary.py <left-pe-summary> <right-pe-summary>",
            file=sys.stderr,
        )
        return 2
    print(diff_summaries(Path(argv[0]), Path(argv[1])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
