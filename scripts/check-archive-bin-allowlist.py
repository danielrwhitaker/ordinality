#!/usr/bin/env python3
"""Fail-closed static guard for the primary nextest archive binary allowlist.

Primary Linux (`scripts/check.sh --ci-build`) and Windows
(`scripts/check.ps1 -CiBuild`) nextest archives build `--lib --tests` plus only
the `--bin` targets listed in `.config/nextest-archive-bins.txt`.

This guard enforces two invariants:
1. `.config/nextest-archive-bins.txt` exists, is non-empty, has no duplicates,
   and every allowlisted name corresponds to a workspace binary target under
   `crates/*/Cargo.toml`.
2. Every static `CARGO_BIN_EXE_<name>` or `NEXTEST_BIN_EXE_<name>` reference
   in `crates/**/*.rs` names a binary present in
   `.config/nextest-archive-bins.txt`.

Usage:
    python3 scripts/check-archive-bin-allowlist.py [--repo-root <dir>] [path ...]
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_REL = Path(".config") / "nextest-archive-bins.txt"
BIN_ENV_RE = re.compile(r"(?:CARGO_BIN_EXE_|NEXTEST_BIN_EXE_)([A-Za-z0-9_-]+|\{[^}]*\})")


def load_allowlist(repo_root: Path) -> tuple[list[str], list[str]]:
    """Return `(allowlist_bins, errors)` from `.config/nextest-archive-bins.txt`."""
    allowlist_path = repo_root / ALLOWLIST_REL
    if not allowlist_path.is_file():
        return [], [f"missing archive binary allowlist at {ALLOWLIST_REL.as_posix()}"]

    bins: list[str] = []
    seen: set[str] = set()
    errors: list[str] = []
    for lineno, raw_line in enumerate(allowlist_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if any(ch.isspace() for ch in line):
            errors.append(
                f"{ALLOWLIST_REL.as_posix()}:{lineno}: invalid binary name `{line}` "
                f"(expected one binary name per line)"
            )
            continue
        if line in seen:
            errors.append(
                f"{ALLOWLIST_REL.as_posix()}:{lineno}: duplicate allowlist entry `{line}`"
            )
            continue
        seen.add(line)
        bins.append(line)

    if not bins and not errors:
        errors.append(f"{ALLOWLIST_REL.as_posix()}: allowlist is empty")
    return bins, errors


def discover_workspace_bins(repo_root: Path) -> set[str]:
    """Return all workspace binary target names declared under `crates/*/Cargo.toml`."""
    crates_dir = repo_root / "crates"
    bins: set[str] = set()
    if not crates_dir.is_dir():
        return bins
    for manifest in sorted(crates_dir.glob("*/Cargo.toml")):
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg_name = data.get("package", {}).get("name")
        explicit_main = False
        for bin_entry in data.get("bin", []):
            name = bin_entry.get("name")
            if isinstance(name, str) and name:
                bins.add(name)
            if bin_entry.get("path", "src/main.rs") == "src/main.rs":
                explicit_main = True
        if isinstance(pkg_name, str) and pkg_name and not explicit_main:
            if (manifest.parent / "src" / "main.rs").is_file():
                bins.add(pkg_name)
    return bins


def iter_string_literals(source: str) -> list[tuple[str, int]]:
    """Extract `(value, lineno)` for Rust string literals while skipping comments."""
    strings: list[tuple[str, int]] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        if ch == "\n":
            line += 1
            i += 1
            continue

        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                    i += 1
                elif source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r":
            raw_prefix = 2
        if raw_prefix:
            j = i + raw_prefix
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                start_line = line
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                buf: list[str] = []
                while i < n:
                    if source.startswith(end_seq, i):
                        i += len(end_seq)
                        break
                    if source[i] == "\n":
                        line += 1
                    buf.append(source[i])
                    i += 1
                strings.append(("".join(buf), start_line))
                continue

        # Normal, byte, or C string literal
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            start_line = line
            i += 1 if ch == '"' else 2
            buf = []
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n:
                        nxt = source[i + 1]
                        if nxt == "\n":
                            line += 1
                        buf.append(nxt)
                        i += 2
                    else:
                        i += 1
                    continue
                if c == '"':
                    i += 1
                    break
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
            strings.append(("".join(buf), start_line))
            continue

        # Skip char / byte literals so quotes inside `'\"'` don't start strings
        if ch == "'" or (ch == "b" and i + 1 < n and source[i + 1] == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if source[start] == "\\":
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        i = j + 1
                        continue
                elif start + 1 < n and source[start] != "\n" and source[start + 1] == "'":
                    i = start + 2
                    continue

        i += 1

    return strings


def iter_target_files(repo_root: Path, raw_paths: list[str]) -> list[Path]:
    """Collect target `.rs` files under `crates/`, failing closed on missing paths."""
    if not raw_paths:
        crates_dir = repo_root / "crates"
        if not crates_dir.is_dir():
            print(f"error: expected crates directory at {crates_dir}", file=sys.stderr)
            sys.exit(2)
        return sorted(p for p in crates_dir.rglob("*.rs") if p.is_file())

    files: list[Path] = []
    for raw in raw_paths:
        path = Path(raw)
        if not path.is_absolute():
            path = repo_root / path
        if path.is_file():
            if path.suffix == ".rs":
                files.append(path)
        elif path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.rs") if p.is_file()))
        else:
            print(f"error: path not found: {raw}", file=sys.stderr)
            sys.exit(2)
    return files


def check_file(
    path: Path,
    repo_root: Path,
    allowlist: set[str],
    resolved_root: Path | None = None,
) -> list[str]:
    """Check one Rust source file for `CARGO_BIN_EXE_*` / `NEXTEST_BIN_EXE_*` refs."""
    root = resolved_root if resolved_root is not None else repo_root.resolve()
    try:
        rel = path.relative_to(root)
    except ValueError:
        try:
            rel = path.resolve().relative_to(root)
        except ValueError:
            return []

    if len(rel.parts) < 2 or rel.parts[0] != "crates":
        return []

    raw = path.read_bytes()
    if b"CARGO_BIN_EXE_" not in raw and b"NEXTEST_BIN_EXE_" not in raw:
        return []

    source = raw.decode("utf-8", errors="surrogateescape")
    violations: list[str] = []
    seen_on_line: set[tuple[int, str]] = set()
    for literal, lineno in iter_string_literals(source):
        if "CARGO_BIN_EXE_" not in literal and "NEXTEST_BIN_EXE_" not in literal:
            continue
        for match in BIN_ENV_RE.finditer(literal):
            bin_name = match.group(1)
            # Ignore dynamic format templates such as `CARGO_BIN_EXE_{name}`.
            if bin_name.startswith("{") and bin_name.endswith("}"):
                continue
            if bin_name not in allowlist and (lineno, bin_name) not in seen_on_line:
                seen_on_line.add((lineno, bin_name))
                violations.append(
                    f"{rel.as_posix()}:{lineno}: `{match.group(0)}` references binary "
                    f"`{bin_name}` missing from `{ALLOWLIST_REL.as_posix()}`"
                )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify every CARGO_BIN_EXE_* / NEXTEST_BIN_EXE_* reference in crates/ "
            "appears in .config/nextest-archive-bins.txt."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=str(ROOT),
        help="Repository root directory (default: detected from script path).",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional file or directory paths to scan (defaults to all crates/**/*.rs).",
    )
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    allowlist_bins, violations = load_allowlist(repo_root)
    allowlist_set = set(allowlist_bins)

    workspace_bins = discover_workspace_bins(repo_root)
    if workspace_bins:
        for bin_name in allowlist_bins:
            if bin_name not in workspace_bins:
                violations.append(
                    f"{ALLOWLIST_REL.as_posix()}: allowlisted binary `{bin_name}` "
                    f"is not declared in any crates/*/Cargo.toml"
                )

    files = iter_target_files(repo_root, args.paths)
    for path in files:
        violations.extend(check_file(path, repo_root, allowlist_set, resolved_root=repo_root))

    if violations:
        for item in violations:
            print(f"ERROR: {item}", file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} archive binary allowlist violation(s) "
            f"across {len(files)} Rust file(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"Archive binary allowlist check passed ({len(allowlist_bins)} allowlisted binaries, "
        f"0 violations across {len(files)} Rust files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
