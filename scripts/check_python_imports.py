#!/usr/bin/env python3
"""Guardrail: forbid runtime sys.path mutations and dynamic module loaders in scripts/ and docs/.

All first-party Python modules under ``scripts/`` and ``docs/`` are proper packages
rooted at the repository root (configured via ``pyproject.toml``). Mutating
``sys.path`` or dynamically loading modules via ``importlib`` / ``runpy`` / ``__import__``
at import or execution time obscures module origins and cross-module references from
static analysis and IDE indexers.

Usage:
  python3 scripts/check-python-imports.py                # scan scripts/ and docs/
  python3 scripts/check-python-imports.py path1 path2    # scan explicit files or directories

Performance & scope:
  Files without a conservative text-level candidate match (``sys`` and ``path``
  plus ``insert`` or ``append``, matching a ``path.<method>`` attribute access or
  ``from sys import``, or a dynamic-loader token) skip ``ast.parse``.
  Consequently, this guardrail only reports ``SyntaxError`` on candidate files;
  general Python syntax validation is handled separately by Python compilation
  and test checks.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCAN_ROOTS = (ROOT / "scripts", ROOT / "docs")
DISALLOWED_METHODS = frozenset({"insert", "append"})
RECEIPT_SCHEMA_VERSION = 1

DISALLOWED_DYNAMIC_LOADERS: dict[str, str] = {
    "importlib.util.spec_from_file_location": "importlib.util.spec_from_file_location",
    "importlib.import_module": "importlib.import_module",
    "importlib.machinery.SourceFileLoader": "importlib.machinery.SourceFileLoader",
    "runpy.run_path": "runpy.run_path",
    "runpy.run_module": "runpy.run_module",
    "__import__": "__import__",
    "builtins.__import__": "__import__",
}

_DYNAMIC_LOADER_TOKENS = (
    "importlib",
    "spec_from_file_location",
    "import_module",
    "SourceFileLoader",
    "runpy",
    "run_path",
    "run_module",
    "__import__",
)

_PY_GAP = r"(?:\s|#[^\n]*|\\\r?\n)*"
SYS_PATH_CANDIDATE_RE = re.compile(
    rf"\bpath\b(?:{_PY_GAP}\))*{_PY_GAP}\.{_PY_GAP}(?:insert|append)\b"
    rf"|\bfrom\b{_PY_GAP}\bsys\b{_PY_GAP}\bimport\b"
)


def has_sys_path_mutation_candidate(source: str) -> bool:
    """Conservative prefilter: return True if source could mutate ``sys.path``."""
    if "sys" not in source or "path" not in source:
        return False
    if "insert" not in source and "append" not in source:
        return False
    return SYS_PATH_CANDIDATE_RE.search(source) is not None


def has_dynamic_loader_candidate(source: str) -> bool:
    """Conservative prefilter: return True if source could invoke a banned dynamic loader."""
    return any(token in source for token in _DYNAMIC_LOADER_TOKENS)


def _write_receipt(receipt_path: Path, payload: dict[str, object]) -> None:
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = receipt_path.with_name(f".{receipt_path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, receipt_path)


def iter_python_files(paths: list[str]) -> list[Path]:
    """Return sorted ``.py`` files from explicit CLI paths or default roots."""
    if not paths:
        files: list[Path] = []
        for root in DEFAULT_SCAN_ROOTS:
            if root.is_dir():
                files.extend(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)
        return sorted(set(files))

    selected: list[Path] = []
    for raw in paths:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = ROOT / candidate
        if candidate.is_dir():
            selected.extend(p for p in candidate.rglob("*.py") if "__pycache__" not in p.parts)
        elif candidate.is_file() and candidate.suffix == ".py":
            selected.append(candidate)
    return sorted(set(selected))


def _dotted_name_parts(node: ast.AST) -> list[str] | None:
    """Return dotted attribute parts for ``a.b.c`` expressions, or None."""
    parts: list[str] = []
    current: ast.AST = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        parts.reverse()
        return parts
    return None


def find_violations_in_source(source: str, display_path: str) -> list[tuple[int, str]]:
    """Return ``(line_no, message)`` violations for ``sys.path`` mutations and dynamic loaders."""
    if not has_sys_path_mutation_candidate(source) and not has_dynamic_loader_candidate(source):
        return []
    try:
        tree = ast.parse(source, filename=display_path)
    except SyntaxError as exc:
        line_no = exc.lineno or 1
        return [(line_no, f"failed to parse Python file: {exc.msg}")]

    sys_names: set[str] = {"sys"}
    sys_path_names: set[str] = set()
    bindings: dict[str, set[str]] = {
        "importlib": {"importlib"},
        "runpy": {"runpy"},
        "builtins": {"builtins"},
        "__import__": {"__import__"},
    }
    candidate_calls: list[tuple[int, ast.expr]] = []

    def _bind(local_name: str, target: str) -> None:
        bindings.setdefault(local_name, set()).add(target)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "sys":
                    sys_names.add(alias.asname or alias.name)
                if alias.asname:
                    _bind(alias.asname, alias.name)
                else:
                    top = alias.name.split(".", 1)[0]
                    _bind(top, top)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "sys":
                for alias in node.names:
                    if alias.name == "path":
                        sys_path_names.add(alias.asname or alias.name)
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                _bind(local, f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Call):
            candidate_calls.append((node.lineno, node.func))

    violations: list[tuple[int, str]] = []
    for lineno, func in candidate_calls:
        if isinstance(func, ast.Attribute) and func.attr in DISALLOWED_METHODS:
            target = func.value
            # Matches: sys.path.insert(...) / sys.path.append(...) (including `import sys as s`)
            if (
                isinstance(target, ast.Attribute)
                and target.attr == "path"
                and isinstance(target.value, ast.Name)
                and target.value.id in sys_names
            ):
                violations.append(
                    (lineno, f"disallowed `{target.value.id}.path.{func.attr}(...)` mutation")
                )
                continue

            # Matches: from sys import path [as p]; p.insert(...) / p.append(...)
            if isinstance(target, ast.Name) and target.id in sys_path_names:
                violations.append(
                    (lineno, f"disallowed `sys.path.{func.attr}(...)` via alias `{target.id}`")
                )
                continue

        parts = _dotted_name_parts(func)
        if not parts:
            continue

        root_targets = bindings.get(parts[0])
        if not root_targets:
            continue

        suffix = ".".join(parts[1:])
        matched_canonical: str | None = None
        for root_target in sorted(root_targets):
            qualified = f"{root_target}.{suffix}" if suffix else root_target
            if qualified in DISALLOWED_DYNAMIC_LOADERS:
                matched_canonical = DISALLOWED_DYNAMIC_LOADERS[qualified]
                break
        if matched_canonical is not None:
            call_expr = ".".join(parts)
            if call_expr == matched_canonical:
                violations.append(
                    (lineno, f"disallowed dynamic module loader `{matched_canonical}(...)`")
                )
            else:
                violations.append(
                    (
                        lineno,
                        f"disallowed dynamic module loader `{matched_canonical}(...)` via `{call_expr}`",
                    )
                )

    violations.sort(key=lambda item: (item[0], item[1]))
    return violations


def _display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def check_file(path: Path, display_path: str | None = None) -> list[tuple[int, str]]:
    resolved_display = display_path if display_path is not None else _display_path(path)
    source = path.read_text(encoding="utf-8", errors="replace")
    return find_violations_in_source(source, resolved_display)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Forbid runtime sys.path.insert / sys.path.append mutations and dynamic "
            "module loaders in scripts/ and docs/."
        )
    )
    parser.add_argument(
        "--receipt-path",
        type=Path,
        default=None,
        help="Write a JSON pass receipt after a clean full-repo scan.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional files or directories to scan (defaults to scripts/ and docs/).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    parsed = _parse_args(argv)
    receipt_path: Path | None = parsed.receipt_path
    if receipt_path is not None:
        if parsed.paths:
            print(
                "ERROR: --receipt-path cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        if receipt_path.exists():
            receipt_path.unlink()

    files = iter_python_files(parsed.paths)
    all_violations: list[tuple[str, int, str]] = []

    for path in files:
        rel = _display_path(path)
        for line_no, message in check_file(path, display_path=rel):
            all_violations.append((rel, line_no, message))

    if all_violations:
        print(
            f"ERROR: Found {len(all_violations)} disallowed runtime sys.path mutation or dynamic import violation(s):",
            file=sys.stderr,
        )
        for rel, line_no, message in all_violations:
            print(f"  {rel}:{line_no}: {message}", file=sys.stderr)
        print(
            "Use static package-qualified imports (e.g. `from docs.m7 import ...` or `from scripts import ...`) "
            "instead of mutating sys.path or loading modules dynamically at runtime.",
            file=sys.stderr,
        )
        return 1

    if receipt_path is not None:
        _write_receipt(
            receipt_path,
            {
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "status": "ok",
                "workspace_root": str(ROOT),
                "scanned_file_count": len(files),
            },
        )

    print(f"OK: 0 runtime sys.path mutations or dynamic loaders across {len(files)} Python file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
