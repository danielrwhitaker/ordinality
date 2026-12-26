#!/usr/bin/env python3
"""Enforce a line-count ratchet on production and test source files.

Usage:
    python3 scripts/check-file-size-ratchet.py
    python3 scripts/check-file-size-ratchet.py --check-slack
    python3 scripts/check-file-size-ratchet.py --tighten-baseline
    python3 scripts/check-file-size-ratchet.py --write-baseline

Fails when:
  - any non-allowlisted production or test source file exceeds `--max-lines`
    (default 1000),
  - any allowlisted file exceeds its recorded baseline line count, or
  - with `--check-slack`, any baseline entry is missing from disk, is at or
    below `--max-lines`, or exceeds the file's current line count by more than
    `--slack-tolerance` (default 0 lines).

Tracked source files covered:
  - Production files:
      * Rust files under `crates/*/src/**/*.rs` excluding dedicated test files
        (`tests.rs`, `*_tests.rs`, or files inside any `tests/` directory).
      * Python files under `scripts/`, `docs/`, and `.opencode/` excluding unit
        test files (`test_*.py` or `*_test.py`).
      * Shell, PowerShell, JavaScript, TypeScript, CSS, and HTML files
        (`.sh`, `.ps1`, `.js`, `.ts`, `.css`, `.html`) under `scripts/`, `docs/`,
        and `.opencode/` excluding test scripts/files.
  - Test files:
      * Rust files under `crates/*/tests/**/*.rs`, plus `tests.rs`, `*_tests.rs`,
        and `crates/*/src/**/tests/**/*.rs`.
      * Python test files (`test_*.py` or `*_test.py`) under `scripts/`, `docs/`,
        and `.opencode/`.
      * Test scripts/files (e.g. `selftest.sh`, `*-test.*`, `*_test.*`,
        `test_*.*`, `test-*.*`, `*.test.*`, `*.spec.*`, or files under `tests/`)
        with tracked script/web extensions under `scripts/`, `docs/`, and
        `.opencode/`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "scripts" / "file-size-ratchet-baseline.json"
DEFAULT_MAX_LINES = 1000
SCAN_ROOTS = ("crates", "scripts", "docs", ".opencode")
SCRIPT_AND_WEB_ROOTS = ("scripts", "docs", ".opencode")
SCRIPT_AND_WEB_EXTENSIONS = (".sh", ".ps1", ".js", ".ts", ".css", ".html")
TRACKED_EXTENSIONS = (".rs", ".py", *SCRIPT_AND_WEB_EXTENSIONS)
SKIP_DIRS = frozenset({".git", "target", "__pycache__", ".venv", "venv", "node_modules"})
TIGHTEN_HINT = (
    "Run 'python3 scripts/check-file-size-ratchet.py --tighten-baseline' "
    "to lower caps and prune stale baseline entries."
)


@dataclass
class RatchetResult:
    prod_checked: int = 0
    test_checked: int = 0
    prod_allowlisted: int = 0
    test_allowlisted: int = 0
    violations: list[str] = field(default_factory=list)
    slack_violations: list[str] = field(default_factory=list)

    @property
    def total_checked(self) -> int:
        return self.prod_checked + self.test_checked

    @property
    def all_violations(self) -> list[str]:
        return [*self.violations, *self.slack_violations]


def _is_script_or_web_test(parts: list[str], filename: str) -> bool:
    """Return True if a tracked script or web file under scripts/, docs/, or .opencode/ is a test file."""
    if "tests" in parts[1:-1]:
        return True
    stem = filename.rsplit(".", 1)[0]
    if stem == "selftest":
        return True
    if stem.startswith(("test_", "test-")):
        return True
    if stem.endswith(("_test", "-test", ".test", ".spec", "_tests", "-tests")):
        return True
    return False


def classify_source(rel_posix: str) -> str | None:
    """Classify a POSIX relative path as 'production', 'test', or None."""
    parts = rel_posix.split("/")
    filename = parts[-1]

    if filename.endswith(".rs"):
        if len(parts) < 4 or parts[0] != "crates":
            return None
        if parts[2] == "tests":
            return "test"
        if parts[2] == "src":
            if filename == "tests.rs" or filename.endswith("_tests.rs"):
                return "test"
            if "tests" in parts[3:-1]:
                return "test"
            return "production"
        return None

    if filename.endswith(".py"):
        if parts[0] not in SCRIPT_AND_WEB_ROOTS:
            return None
        if filename.startswith("test_") or filename.endswith("_test.py") or "tests" in parts[1:-1]:
            return "test"
        return "production"

    if filename.endswith(SCRIPT_AND_WEB_EXTENSIONS):
        if parts[0] not in SCRIPT_AND_WEB_ROOTS:
            return None
        if _is_script_or_web_test(parts, filename):
            return "test"
        return "production"

    return None


def is_production_source(rel_posix: str) -> bool:
    """Return True if the POSIX relative path is a tracked production source file."""
    return classify_source(rel_posix) == "production"


def is_test_source(rel_posix: str) -> bool:
    """Return True if the POSIX relative path is a tracked test source file."""
    return classify_source(rel_posix) == "test"


def count_lines(path: Path) -> int:
    """Count lines in a binary-safe way (handles CRLF and embedded NUL bytes)."""
    return len(path.read_bytes().splitlines())


def iter_source_files(
    root: Path,
    paths: list[str] | None = None,
) -> list[tuple[str, Path, str]]:
    """Walk default scan roots (or explicit paths) and return sorted (rel_posix, abs_path, category)."""
    resolved_root = root.resolve()
    found: list[tuple[str, Path, str]] = []
    seen: set[str] = set()

    def maybe_add(full_path: Path) -> None:
        resolved = full_path.resolve()
        try:
            rel = resolved.relative_to(resolved_root).as_posix()
        except ValueError:
            return
        if rel in seen:
            return
        category = classify_source(rel)
        if category is not None:
            seen.add(rel)
            found.append((rel, resolved, category))

    if paths:
        for raw in paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = resolved_root / candidate
            if not candidate.exists():
                raise FileNotFoundError(f"path not found: {raw}")

            if candidate.is_file():
                if candidate.name.endswith(TRACKED_EXTENSIONS):
                    maybe_add(candidate)
            elif candidate.is_dir():
                for dirpath, dirnames, filenames in os.walk(candidate):
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                    dir_path = Path(dirpath)
                    for name in sorted(filenames):
                        if name.endswith(TRACKED_EXTENSIONS):
                            maybe_add(dir_path / name)
    else:
        for top in SCAN_ROOTS:
            base = resolved_root / top
            if not base.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                dir_path = Path(dirpath)
                for name in sorted(filenames):
                    if not name.endswith(TRACKED_EXTENSIONS):
                        continue
                    full = dir_path / name
                    rel = full.relative_to(resolved_root).as_posix()
                    if rel in seen:
                        continue
                    category = classify_source(rel)
                    if category is not None:
                        seen.add(rel)
                        found.append((rel, full, category))

    found.sort(key=lambda item: item[0])
    return found


def _parse_allowlist_section(raw: dict[str, object], section: str, path: Path) -> dict[str, int]:
    section_raw = raw.get(section, {})
    if not isinstance(section_raw, dict):
        raise ValueError(f"Baseline {path} '{section}' must be a JSON object")
    parsed: dict[str, int] = {}
    for key, value in section_raw.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"Invalid {section} entry in {path}: {key!r}: {value!r}")
        parsed[key] = value
    return parsed


def load_baseline(path: Path) -> tuple[int, dict[str, int], dict[str, int]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Baseline {path} must be a JSON object")
    max_lines = int(raw.get("max_lines", DEFAULT_MAX_LINES))
    allowlist = _parse_allowlist_section(raw, "allowlist", path)
    test_allowlist = _parse_allowlist_section(raw, "test_allowlist", path)
    return max_lines, allowlist, test_allowlist


def _save_baseline(
    baseline_path: Path,
    max_lines: int,
    allowlist: dict[str, int],
    test_allowlist: dict[str, int],
) -> None:
    payload = {
        "max_lines": max_lines,
        "allowlist": dict(sorted(allowlist.items())),
        "test_allowlist": dict(sorted(test_allowlist.items())),
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def write_baseline(root: Path, baseline_path: Path, max_lines: int) -> int:
    prod_entries: dict[str, int] = {}
    test_entries: dict[str, int] = {}
    for rel, full, category in iter_source_files(root):
        lines = count_lines(full)
        if lines > max_lines:
            if category == "production":
                prod_entries[rel] = lines
            else:
                test_entries[rel] = lines
    _save_baseline(baseline_path, max_lines, prod_entries, test_entries)
    print(
        f"Wrote file-size ratchet baseline to {baseline_path} "
        f"({len(prod_entries)} production files and {len(test_entries)} test files over {max_lines} lines)."
    )
    return 0


def tighten_baseline(
    root: Path,
    baseline_path: Path,
    max_lines_override: int | None = None,
) -> int:
    """Lower existing baseline caps and prune stale/missing entries without ever raising caps or adding files."""
    baseline_max, allowlist, test_allowlist = load_baseline(baseline_path)
    max_lines = max_lines_override if max_lines_override is not None else baseline_max

    current_prod: dict[str, int] = {}
    current_test: dict[str, int] = {}
    for rel, full, category in iter_source_files(root):
        lines = count_lines(full)
        if category == "production":
            current_prod[rel] = lines
        else:
            current_test[rel] = lines

    def tighten_section(
        existing: dict[str, int],
        current: dict[str, int],
    ) -> tuple[dict[str, int], int, int, int]:
        updated: dict[str, int] = {}
        removed = 0
        lowered = 0
        slack_removed = 0
        for rel, cap in sorted(existing.items()):
            if rel not in current:
                removed += 1
                continue
            lines = current[rel]
            if lines <= max_lines:
                removed += 1
                continue
            new_cap = min(cap, lines)
            if new_cap < cap:
                lowered += 1
                slack_removed += cap - new_cap
            updated[rel] = new_cap
        return updated, removed, lowered, slack_removed

    new_prod, prod_removed, prod_lowered, prod_slack = tighten_section(allowlist, current_prod)
    new_test, test_removed, test_lowered, test_slack = tighten_section(test_allowlist, current_test)

    _save_baseline(baseline_path, max_lines, new_prod, new_test)
    total_removed = prod_removed + test_removed
    total_lowered = prod_lowered + test_lowered
    total_slack = prod_slack + test_slack
    print(
        f"Tightened file-size ratchet baseline at {baseline_path}: "
        f"removed {total_removed} stale/missing entry(s), lowered {total_lowered} cap(s) "
        f"(-{total_slack} slack lines); {len(new_prod)} production and {len(new_test)} test entries remain."
    )
    return 0


def check_ratchet(
    root: Path,
    baseline_path: Path,
    max_lines_override: int | None = None,
    paths: list[str] | None = None,
    check_slack: bool = False,
    slack_tolerance: int = 0,
) -> RatchetResult:
    """Check production and test files (full workspace or explicit paths) against the ratchet baseline."""
    baseline_max, allowlist, test_allowlist = load_baseline(baseline_path)
    max_lines = max_lines_override if max_lines_override is not None else baseline_max

    files = iter_source_files(root, paths=paths)
    result = RatchetResult()
    scanned_prod: dict[str, int] = {}
    scanned_test: dict[str, int] = {}

    for rel, full, category in files:
        lines = count_lines(full)
        if category == "production":
            result.prod_checked += 1
            scanned_prod[rel] = lines
            section_allowlist = allowlist
        else:
            result.test_checked += 1
            scanned_test[rel] = lines
            section_allowlist = test_allowlist

        if lines <= max_lines:
            continue

        if rel not in section_allowlist:
            advice = (
                "new oversized production file; split module or extract helpers"
                if category == "production"
                else "new oversized test file; split test module"
            )
            result.violations.append(
                f"{rel}: {lines} lines exceeds the {max_lines}-line limit ({advice})"
            )
            continue

        limit = section_allowlist[rel]
        if category == "production":
            result.prod_allowlisted += 1
        else:
            result.test_allowlisted += 1

        if lines > limit:
            result.violations.append(
                f"{rel}: {lines} lines exceeds recorded {category} baseline of {limit} lines "
                f"(+{lines - limit} lines)"
            )

    if check_slack:
        def audit_section(
            section_name: str,
            section_allowlist: dict[str, int],
            scanned: dict[str, int],
        ) -> None:
            for rel, cap in sorted(section_allowlist.items()):
                if rel not in scanned:
                    if paths is None:
                        result.slack_violations.append(
                            f"{rel}: stale {section_name} entry (cap {cap} lines) no longer matches a tracked file on disk"
                        )
                    continue
                lines = scanned[rel]
                if lines <= max_lines:
                    result.slack_violations.append(
                        f"{rel}: stale {section_name} entry ({lines} lines <= {max_lines}-line limit; recorded cap {cap})"
                    )
                elif cap - lines > slack_tolerance:
                    result.slack_violations.append(
                        f"{rel}: {section_name} cap {cap} exceeds current {lines} lines by {cap - lines} lines "
                        f"(slack tolerance {slack_tolerance})"
                    )

        audit_section("allowlist", allowlist, scanned_prod)
        audit_section("test_allowlist", test_allowlist, scanned_test)

    return result


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root to scan (defaults to repo root).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Path to baseline JSON (defaults to <root>/scripts/file-size-ratchet-baseline.json).",
    )
    parser.add_argument(
        "--max-lines",
        type=int,
        default=None,
        help=f"Override line limit for non-allowlisted files (default: baseline value or {DEFAULT_MAX_LINES}).",
    )
    parser.add_argument(
        "--check-slack",
        action="store_true",
        help="Fail if any baseline entry is missing, at or below --max-lines, or has slack above --slack-tolerance.",
    )
    parser.add_argument(
        "--slack-tolerance",
        type=int,
        default=0,
        help="Maximum allowed unused slack lines per baseline entry when --check-slack is enabled (default: 0).",
    )
    parser.add_argument(
        "--tighten-baseline",
        action="store_true",
        help="Lower existing baseline caps and remove stale/missing entries without ever raising caps or adding files.",
    )
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Regenerate the baseline JSON from current production and test files over --max-lines.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="path",
        help="Optional files or directories to check (check mode only; defaults to full workspace).",
    )
    return parser.parse_args(argv)


def _is_ci_env() -> bool:
    for var in ("CI", "GITHUB_ACTIONS"):
        val = os.environ.get(var, "").strip().lower()
        if val and val not in ("0", "false", "no"):
            return True
    return False


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    root = args.root.resolve()
    baseline_path = (
        args.baseline.resolve()
        if args.baseline is not None
        else (root / "scripts" / "file-size-ratchet-baseline.json")
    )

    if args.slack_tolerance < 0:
        print("ERROR: --slack-tolerance must be >= 0.", file=sys.stderr)
        return 2

    if args.slack_tolerance > 0 and _is_ci_env():
        print(
            "ERROR: non-zero --slack-tolerance is forbidden in CI invocations.",
            file=sys.stderr,
        )
        return 2

    if args.write_baseline and args.tighten_baseline:
        print(
            "ERROR: --write-baseline and --tighten-baseline cannot be combined.",
            file=sys.stderr,
        )
        return 2

    if args.write_baseline:
        if args.paths:
            print(
                "ERROR: --write-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        max_lines = args.max_lines if args.max_lines is not None else DEFAULT_MAX_LINES
        return write_baseline(root, baseline_path, max_lines)

    if args.tighten_baseline:
        if args.paths:
            print(
                "ERROR: --tighten-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        if not baseline_path.is_file():
            print(
                f"ERROR: file-size ratchet baseline not found: {baseline_path}",
                file=sys.stderr,
            )
            return 1
        try:
            return tighten_baseline(root, baseline_path, args.max_lines)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to tighten file-size ratchet baseline: {exc}", file=sys.stderr)
            return 1

    if not baseline_path.is_file():
        print(
            f"ERROR: file-size ratchet baseline not found: {baseline_path}",
            file=sys.stderr,
        )
        return 1

    try:
        result = check_ratchet(
            root,
            baseline_path,
            args.max_lines,
            paths=args.paths or None,
            check_slack=args.check_slack,
            slack_tolerance=args.slack_tolerance,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to run file-size ratchet: {exc}", file=sys.stderr)
        return 1

    all_violations = result.all_violations
    if all_violations:
        for err in all_violations:
            print(f"ERROR: {err}", file=sys.stderr)
        if result.slack_violations:
            print(f"HINT: {TIGHTEN_HINT}", file=sys.stderr)
        print(
            f"File-size ratchet failed with {len(all_violations)} violation(s) "
            f"across {result.prod_checked} production files and {result.test_checked} test files.",
            file=sys.stderr,
        )
        return 1

    print(
        f"File-size ratchet passed ({result.prod_checked} production files checked, "
        f"{result.test_checked} test files checked; "
        f"{result.prod_allowlisted} production and {result.test_allowlisted} test "
        "allowlisted legacy files within baseline)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
