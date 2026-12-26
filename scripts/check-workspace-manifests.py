#!/usr/bin/env python3
"""Verify workspace Cargo.toml target flags and guard against orphaned inline tests.

Checks:
1. Any `[lib]` or `[[bin]]` target with `test = false` must also set `bench = false`
   so `--all-targets` / `--benches` cannot compile empty `(check-test)` harnesses.
2. Any crate with `[lib] test = false` must not keep `#[cfg(...test...)]` blocks
   under its `src/` directory (comments and string literals are ignored).
3. Any workspace crate defining `[[bench]]` targets or `benches/*.rs` files fails
   unless workspace Clippy invocations in `scripts/check.sh`, `scripts/check.ps1`,
   and `.github/workflows/check.yml` include `--benches` or `--all-targets`.

Usage:
    python3 scripts/check-workspace-manifests.py [--root <repo_root>]
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CFG_TEST_RE = re.compile(r"#\s*!?\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
CLIPPY_BENCH_FLAG_RE = re.compile(r"clippy[^\n]*(?:--benches\b|--all-targets\b)")
CLIPPY_CONFIG_FILES = (
    Path("scripts/check.sh"),
    Path("scripts/check.ps1"),
    Path(".github/workflows/check.yml"),
)


def strip_comments_and_strings(source: str) -> str:
    """Replace Rust comments, strings, and char/byte literals with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(source)

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        # Line comment: // ... \n
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                elif source[i] == "\n":
                    out.append("\n")
                    i += 1
                else:
                    out.append(" ")
                    i += 1
            continue

        # Raw string literal: r#"..."#, br#"..."#, cr#"..."#
        raw_start = None
        if ch == "r":
            raw_start = i + 1
        elif ch in ("b", "c") and nxt == "r":
            raw_start = i + 2
        if raw_start is not None:
            j = raw_start
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                hashes = j - raw_start
                closing = '"' + ("#" * hashes)
                out.append(" " * (j - i + 1))
                i = j + 1
                while i < n:
                    if source.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
                continue

        # Byte/char literal (distinguish from lifetimes like `'a` or `'static`)
        if ch == "'" or (ch == "b" and nxt == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if (
                    source[start] == "\\"
                    and start + 1 < n
                    and source[start + 1] != "\n"
                ):
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        out.append(" " * (j - i + 1))
                        i = j + 1
                        continue
                elif (
                    source[start] != "\n"
                    and start + 1 < n
                    and source[start + 1] == "'"
                ):
                    out.append(" " * (start + 2 - i))
                    i = start + 2
                    continue

        # Normal/byte/c string literal: "...", b"...", c"..."
        if ch == '"' or (ch in ("b", "c") and nxt == '"'):
            prefix_len = 1 if ch == '"' else 2
            out.append(" " * prefix_len)
            i += prefix_len
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out.append(" " + ("\n" if source[i + 1] == "\n" else " "))
                    i += 2
                    continue
                if source[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _discover_workspace_manifests(root: Path) -> list[Path]:
    root_manifest = root / "Cargo.toml"
    if not root_manifest.is_file():
        return []
    data = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
    workspace = data.get("workspace")
    if not isinstance(workspace, dict):
        return [root_manifest]
    members = workspace.get("members", [])
    exclude = set(workspace.get("exclude", []))
    manifests: list[Path] = []
    seen: set[Path] = set()
    for pattern in members:
        if not isinstance(pattern, str):
            continue
        for member_dir in sorted(root.glob(pattern)):
            if not member_dir.is_dir():
                continue
            rel = member_dir.relative_to(root).as_posix()
            if rel in exclude:
                continue
            manifest = member_dir / "Cargo.toml"
            if manifest.is_file() and manifest not in seen:
                seen.add(manifest)
                manifests.append(manifest)
    return manifests


def _find_cfg_test_violations(crate_dir: Path, root: Path) -> list[str]:
    src_dir = crate_dir / "src"
    if not src_dir.is_dir():
        return []
    violations: list[str] = []
    for rs_file in sorted(src_dir.rglob("*.rs")):
        raw = rs_file.read_text(encoding="utf-8")
        if "cfg" not in raw or "test" not in raw:
            continue
        stripped = strip_comments_and_strings(raw)
        for match in CFG_TEST_RE.finditer(stripped):
            line_no = stripped.count("\n", 0, match.start()) + 1
            rel_path = rs_file.relative_to(root).as_posix()
            violations.append(
                f"{rel_path}:{line_no}: orphaned #[cfg(...test...)] in [lib] test = false crate"
            )
    return violations


def _clippy_covers_benches(root: Path) -> list[str]:
    missing: list[str] = []
    for rel in CLIPPY_CONFIG_FILES:
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if not CLIPPY_BENCH_FLAG_RE.search(text):
            missing.append(rel.as_posix())
    return missing


def check_workspace(root: Path) -> list[str]:
    """Check workspace manifests and return a sorted list of violation messages."""
    violations: list[str] = []
    bench_crates: list[str] = []

    for manifest in _discover_workspace_manifests(root):
        crate_dir = manifest.parent
        rel_manifest = manifest.relative_to(root).as_posix()
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))

        lib = data.get("lib")
        if isinstance(lib, dict):
            if lib.get("test") is False:
                if lib.get("bench") is not False:
                    violations.append(
                        f"{rel_manifest}: [lib] sets test = false without bench = false"
                    )
                violations.extend(_find_cfg_test_violations(crate_dir, root))

        bins = data.get("bin")
        if isinstance(bins, list):
            for idx, entry in enumerate(bins):
                if not isinstance(entry, dict):
                    continue
                if entry.get("test") is False and entry.get("bench") is not False:
                    name = entry.get("name", f"#{idx}")
                    violations.append(
                        f"{rel_manifest}: [[bin]] '{name}' sets test = false without bench = false"
                    )

        benches = data.get("bench")
        has_bench_table = isinstance(benches, list) and len(benches) > 0
        benches_dir = crate_dir / "benches"
        has_bench_dir = benches_dir.is_dir() and any(benches_dir.rglob("*.rs"))
        if has_bench_table or has_bench_dir:
            bench_crates.append(rel_manifest)

    if bench_crates:
        missing_files = _clippy_covers_benches(root)
        if missing_files:
            crates_str = ", ".join(sorted(bench_crates))
            files_str = ", ".join(missing_files)
            violations.append(
                f"benchmark targets found ({crates_str}) without --benches/--all-targets "
                f"in Clippy config ({files_str})"
            )

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check workspace Cargo.toml target flags and orphaned #[cfg(test)] blocks."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to the repo containing this script).",
    )
    args = parser.parse_args(argv)
    violations = check_workspace(args.root.resolve())
    if violations:
        for item in violations:
            print(f"manifest-guard: {item}", file=sys.stderr)
        print(
            f"manifest-guard: FAILED ({len(violations)} violation(s))",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
