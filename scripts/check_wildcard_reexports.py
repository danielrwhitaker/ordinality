#!/usr/bin/env python3
"""Verify Rust wildcard import hygiene across production and test targets.

Usage:
    python3 scripts/check-wildcard-reexports.py [path ...]

Defaults to scanning `crates/` relative to the Ordinality repository root.
- Production source outside `#[cfg(test)]` / `#![cfg(test)]`: disallows all
  wildcard `use ...::*` and `pub use ...::*` imports.
- Test targets (`tests/`, `tests.rs`, `*_tests.rs`, and `#[cfg(test)]` /
  `#![cfg(test)]` items): disallows all wildcard `use` / `pub use` imports
  except `use super::*;` and `use proptest::prelude::*;`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECEIPT_SCHEMA_VERSION = 1
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
TEST_ALLOWED_WILDCARDS = frozenset({"super::*", "proptest::prelude::*"})
_LINE_WS = r"\s*(?:(?://[^\n]*)\s*)*"
# Conservative pre-filter: matches `pub [ ( ... ) ] use` across whitespace and
# line comments, or any block/line comment inside or immediately after `pub` /
# `pub(...)` (delegating full tokenization to tokenize_rust). Starts with
# literal `pub` (no leading `\b`) so Python's C regex engine uses fast prefix
# scanning.
PUB_USE_CANDIDATE_RE = re.compile(
    rf"pub\b{_LINE_WS}(?:"
    rf"(?:\([^)]*\){_LINE_WS})?(?:use\b|/\*)"
    rf"|\([^)]*(?:/\*|//)"
    rf")"
)
# Conservative glob pre-filter: matches `::` followed by optional whitespace /
# line comments and either `*` or `/*` (delegating block comments to
# tokenize_rust). Starts with literal `::` for fast prefix scanning.
GLOB_CANDIDATE_RE = re.compile(rf"::{_LINE_WS}(?:\*|/\*)")
STANDALONE_ALLOWLISTED_USE_RE = re.compile(
    r"^use[ \t]+(?:super|proptest::prelude)::\*;$"
)


def _write_receipt(receipt_path: Path, payload: dict[str, object]) -> None:
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = receipt_path.with_name(f".{receipt_path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, receipt_path)


def has_wildcard_reexport_candidate(source: str) -> bool:
    """Return True if raw Rust source could contain a wildcard `pub use` re-export."""
    if "*" not in source or "pub" not in source or "use" not in source:
        return False
    for match in PUB_USE_CANDIDATE_RE.finditer(source):
        if not match.group(0).endswith("use"):
            return True
        semi = source.find(";", match.end())
        stmt = source[match.end() :] if semi == -1 else source[match.end() : semi]
        if (
            "*" in stmt
            or "/*" in stmt
            or "//" in stmt
            or '"' in stmt
            or "'" in stmt
        ):
            return True
    return False


def has_wildcard_candidate(source: str, *, in_test: bool) -> bool:
    """Return True if raw Rust source could contain a disallowed wildcard import."""
    if "*" not in source or "use" not in source or "::" not in source:
        return False
    if has_wildcard_reexport_candidate(source):
        return True
    for match in GLOB_CANDIDATE_RE.finditer(source):
        if not in_test:
            return True
        matched = match.group(0)
        if matched.endswith("/*") or "\n" in matched:
            return True
        line_start = source.rfind("\n", 0, match.start()) + 1
        line_end = source.find("\n", match.end())
        line = source[line_start : len(source) if line_end == -1 else line_end].strip()
        if not STANDALONE_ALLOWLISTED_USE_RE.match(line):
            return True
    return False


def _rel_to_root(path: Path) -> Path:
    try:
        return path.relative_to(ROOT)
    except ValueError:
        try:
            return path.resolve().relative_to(ROOT)
        except ValueError:
            return path


def is_test_source(path: Path, rel: Path | None = None) -> bool:
    """Return True if the path is a dedicated Rust test file or under tests/."""
    if path.name == "tests.rs" or path.name.endswith("_tests.rs"):
        return True
    rel_parts = (rel if rel is not None else _rel_to_root(path)).parts
    return "tests" in rel_parts


def iter_rust_files(targets: list[Path]) -> list[Path]:
    """Collect Rust files from CLI targets or default `crates/` tree."""
    files: list[Path] = []
    if not targets:
        crates_dir = ROOT / "crates"
        if crates_dir.is_dir():
            targets = [crates_dir]

    for target in targets:
        if target.is_file():
            if target.suffix == ".rs":
                files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*.rs")):
                if child.is_file():
                    files.append(child)
    return files


_FAST_TOKEN_RE = re.compile(
    r"(?P<ws>[ \t\r\n]+)"
    r"|(?P<lcomment>//[^\n]*)"
    r"|(?P<bcomment>/\*[\s\S]*?\*/)"
    r'|(?P<rawstr>[bc]?r(?P<hashes>#*)"[\s\S]*?"(?P=hashes))'
    r'|(?P<str>[bc]?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])')"
    r"|(?P<inner_attr>#!\[[^\[\]]*\])"
    r"|(?P<attr>#\[[^\[\]]*\])"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<dcolon>::)"
    r"|(?P<fallback>#!?\[)"
    r"|(?P<punct>.)"
)


def _tokenize_rust_fallback(source: str) -> list[tuple[str, str, int]]:
    """Exact character-by-character fallback for nested comments or bracketed attributes."""
    tokens: list[tuple[str, str, int]] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        # Whitespace
        if ch in " \t\r\n":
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
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                while i < n:
                    if source.startswith(end_seq, i):
                        i += len(end_seq)
                        break
                    if source[i] == "\n":
                        line += 1
                    i += 1
                continue

        # Byte/C string literal or normal string literal
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            i += 1 if ch == '"' else 2
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if source[i] == '"':
                    i += 1
                    break
                if source[i] == "\n":
                    line += 1
                i += 1
            continue

        # Byte/char literal (distinguish from lifetimes like `'a` or `'static`)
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

        # Inner attribute `#![...]`
        if ch == "#" and i + 2 < n and source[i + 1] == "!" and source[i + 2] == "[":
            attr_line = line
            i += 3
            depth = 1
            buf: list[str] = []
            while i < n and depth > 0:
                c = source[i]
                if c == "\n":
                    line += 1
                if c == "[":
                    depth += 1
                    buf.append(c)
                elif c == "]":
                    depth -= 1
                    if depth > 0:
                        buf.append(c)
                else:
                    buf.append(c)
                i += 1
            tokens.append(("INNER_ATTR", "".join(buf).strip(), attr_line))
            continue

        # Outer attribute `#[...]`
        if ch == "#" and i + 1 < n and source[i + 1] == "[":
            attr_line = line
            i += 2
            depth = 1
            buf: list[str] = []
            while i < n and depth > 0:
                c = source[i]
                if c == "\n":
                    line += 1
                if c == "[":
                    depth += 1
                    buf.append(c)
                elif c == "]":
                    depth -= 1
                    if depth > 0:
                        buf.append(c)
                else:
                    buf.append(c)
                i += 1
            tokens.append(("ATTR", "".join(buf).strip(), attr_line))
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            start_line = line
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(("IDENT", source[i:j], start_line))
            i = j
            continue

        # Double-colon punctuation
        if ch == ":" and i + 1 < n and source[i + 1] == ":":
            tokens.append(("PUNCT", "::", line))
            i += 2
            continue

        tokens.append(("PUNCT", ch, line))
        i += 1

    return tokens


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments and string/char literals.

    Returns a list of `(kind, value, lineno)` tuples where `kind` is one of:
    `IDENT`, `PUNCT`, `ATTR` (for outer `#[...]` attributes), or `INNER_ATTR`
    (for inner `#![...]` attributes).
    """
    tokens: list[tuple[str, str, int]] = []
    append = tokens.append
    line = 1
    for match in _FAST_TOKEN_RE.finditer(source):
        kind = match.lastgroup
        if kind == "ident":
            append(("IDENT", match.group(0), line))
        elif kind == "punct":
            append(("PUNCT", match.group(0), line))
        elif kind == "dcolon":
            append(("PUNCT", "::", line))
        elif kind == "ws":
            text = match.group(0)
            if "\n" in text:
                line += text.count("\n")
        elif kind == "inner_attr":
            text = match.group(0)
            append(("INNER_ATTR", text[3:-1].strip(), line))
            if "\n" in text:
                line += text.count("\n")
        elif kind == "attr":
            text = match.group(0)
            append(("ATTR", text[2:-1].strip(), line))
            if "\n" in text:
                line += text.count("\n")
        elif kind == "bcomment":
            text = match.group(0)
            if "/*" in text[2:]:
                return _tokenize_rust_fallback(source)
            if "\n" in text:
                line += text.count("\n")
        elif kind == "fallback":
            return _tokenize_rust_fallback(source)
        elif kind == "lcomment" or kind == "char":
            continue
        else:
            text = match.group(0)
            if "\n" in text:
                line += text.count("\n")
    return tokens


def skip_balanced(tokens: list[tuple[str, str, int]], idx: int, open_ch: str, close_ch: str) -> int:
    """Advance past a balanced delimiter pair starting at `idx`."""
    depth = 1
    idx += 1
    while idx < len(tokens) and depth > 0:
        if tokens[idx][0] == "PUNCT":
            if tokens[idx][1] == open_ch:
                depth += 1
            elif tokens[idx][1] == close_ch:
                depth -= 1
        idx += 1
    return idx


def skip_item(tokens: list[tuple[str, str, int]], idx: int) -> int:
    """Skip one Rust item (either `;`-terminated or `{...}`-bodied)."""
    n = len(tokens)
    while idx < n and tokens[idx][0] == "ATTR":
        idx += 1
    while idx < n:
        kind, val, _ = tokens[idx]
        if kind == "PUNCT":
            if val == ";":
                return idx + 1
            if val == "{":
                return skip_balanced(tokens, idx, "{", "}")
            if val == "(":
                idx = skip_balanced(tokens, idx, "(", ")")
                continue
            if val == "[":
                idx = skip_balanced(tokens, idx, "[", "]")
                continue
        idx += 1
    return idx


def _scan_tokens(
    tokens: list[tuple[str, str, int]],
    rel: Path,
    *,
    in_test: bool,
) -> list[str]:
    """Scan a token slice for disallowed wildcard imports."""
    errors: list[str] = []
    i = 0
    n = len(tokens)
    brace_depth = 0
    while i < n:
        kind, val, lineno = tokens[i]

        # Inner `#![cfg(test)]` at top level of the current scope switches the
        # remainder of that scope to test rules.
        if not in_test and kind == "INNER_ATTR" and TEST_CFG_RE.match(val):
            if brace_depth == 0:
                in_test = True
            i += 1
            continue

        # Inspect `{ #![cfg(test)] ... }` module blocks in test context.
        if not in_test and kind == "PUNCT" and val == "{":
            j = i + 1
            has_inner_test_cfg = False
            while j < n and tokens[j][0] == "INNER_ATTR":
                if TEST_CFG_RE.match(tokens[j][1]):
                    has_inner_test_cfg = True
                j += 1
            if has_inner_test_cfg:
                block_end = skip_balanced(tokens, i, "{", "}")
                errors.extend(
                    _scan_tokens(tokens[i + 1 : block_end - 1], rel, in_test=True)
                )
                i = block_end
                continue
            brace_depth += 1
            i += 1
            continue

        if kind == "PUNCT" and val == "}" and brace_depth > 0:
            brace_depth -= 1
            i += 1
            continue

        # Inspect `#[cfg(test)]` items in test context instead of skipping them.
        if not in_test and kind == "ATTR" and TEST_CFG_RE.match(val):
            item_start = i + 1
            item_end = skip_item(tokens, item_start)
            errors.extend(_scan_tokens(tokens[item_start:item_end], rel, in_test=True))
            i = item_end
            continue

        is_pub = False
        use_idx = -1
        use_line = lineno

        if kind == "IDENT" and val == "pub":
            j = i + 1
            # Optional visibility restriction: pub(crate), pub(super), pub(in ...)
            if j < n and tokens[j] == ("PUNCT", "(", tokens[j][2]):
                j = skip_balanced(tokens, j, "(", ")")
            if j < n and tokens[j][0] == "IDENT" and tokens[j][1] == "use":
                is_pub = True
                use_idx = j
        elif kind == "IDENT" and val == "use":
            # Avoid false positives on `::use` (not valid Rust, defensive check).
            if i == 0 or not (tokens[i - 1][0] == "PUNCT" and tokens[i - 1][1] == "::"):
                use_idx = i

        if use_idx >= 0:
            k = use_idx + 1
            has_wildcard = False
            stmt_parts: list[str] = []
            while k < n and not (tokens[k][0] == "PUNCT" and tokens[k][1] == ";"):
                if (
                    tokens[k][0] == "PUNCT"
                    and tokens[k][1] == "*"
                    and k > use_idx + 1
                    and tokens[k - 1][0] == "PUNCT"
                    and tokens[k - 1][1] == "::"
                ):
                    has_wildcard = True
                stmt_parts.append(tokens[k][1])
                k += 1
            if has_wildcard:
                snippet = " ".join(stmt_parts).replace(" :: ", "::")
                if not in_test:
                    if is_pub:
                        errors.append(
                            f"{rel}:{use_line}: wildcard re-export `pub use {snippet};` is "
                            "disallowed in production code (use explicit named re-exports "
                            "or a direct module alias)"
                        )
                    else:
                        errors.append(
                            f"{rel}:{use_line}: wildcard import `use {snippet};` is "
                            "disallowed in production code (use explicit named imports)"
                        )
                elif is_pub or snippet not in TEST_ALLOWED_WILDCARDS:
                    prefix = "pub " if is_pub else ""
                    errors.append(
                        f"{rel}:{use_line}: wildcard import `{prefix}use {snippet};` is "
                        "disallowed in test code (only `use super::*;` and "
                        "`use proptest::prelude::*;` are allowlisted; use explicit named imports)"
                    )
            i = k + 1
            continue

        i += 1

    return errors


def check_file(path: Path) -> list[str]:
    """Return a list of error strings for disallowed wildcard imports in `path`."""
    rel = _rel_to_root(path)

    source = path.read_text(encoding="utf-8")
    in_test = is_test_source(path, rel)
    if not has_wildcard_candidate(source, in_test=in_test):
        return []
    tokens = tokenize_rust(source)
    return _scan_tokens(tokens, rel, in_test=in_test)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify Rust wildcard import hygiene across production and test targets."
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
        help="Optional files or directories to scan (defaults to crates/).",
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

    targets = [Path(arg) for arg in parsed.paths]
    files = iter_rust_files(targets)

    all_errors: list[str] = []
    for path in files:
        all_errors.extend(check_file(path))

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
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

    print(
        f"Wildcard import check passed (0 disallowed wildcard imports "
        f"across {len(files)} Rust source files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
