#!/usr/bin/env python3
"""Fail-closed static guard for Pass 3 Clippy (--no-default-features) narrowing.

Pass 3 Clippy only lints the four crates with `mldsa-context` conditional
compilation (`pqvcs-kernel-primitives`, `pqvcs-kernel`, `pqvcs-sign`,
`pqvcs-keystore`). This guard enforces two invariants across `crates/`:

1. None of the CLI crates (`pqvcs-cli-core`, `pqvcs-cli-runtime`,
   `pqvcs-cli-hosted`, `pqvcs-cli-wc`, `pqvcs-cli-git`, `pqvcs-cli-engine`,
   `pqvcs-cli-proof`, `pqvcs-cli-rehearse`, `pqvcs-cli-agent`,
   `pqvcs-cli-inspect`, `pqvcs-cli-mutate`, `pqvcs-cli`) may contain
   `mldsa-context` feature gates
   (`#[cfg(... feature = "mldsa-context" ...)]`, `#[cfg_attr(...)]`,
   `cfg!(...)`, or `CARGO_FEATURE_MLDSA_CONTEXT`).
2. `AwsLcSysContextBackend` (the only public `mldsa-context`-gated item in
   `pqvcs-kernel-primitives`) may not be referenced outside
   `crates/pqvcs-kernel-primitives/`.

Usage:
    python3 scripts/check-cli-mldsa-cfg.py [--repo-root <dir>] [path ...]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI_CRATES = frozenset(
    {
        "pqvcs-cli-core",
        "pqvcs-cli-runtime",
        "pqvcs-cli-hosted",
        "pqvcs-cli-wc",
        "pqvcs-cli-git",
        "pqvcs-cli-engine",
        "pqvcs-cli-proof",
        "pqvcs-cli-rehearse",
        "pqvcs-cli-agent",
        "pqvcs-cli-inspect",
        "pqvcs-cli-mutate",
        "pqvcs-cli",
    }
)
KERNEL_CRATE = "pqvcs-kernel-primitives"
GATED_FEATURE = "mldsa-context"
GATED_ENV_VAR = "CARGO_FEATURE_MLDSA_CONTEXT"
GATED_BACKEND_IDENT = "AwsLcSysContextBackend"


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments.

    Returns `(kind, value, lineno)` tuples where `kind` is one of:
    - `IDENT`: identifier or keyword
    - `STRING`: unquoted contents of a normal or raw string literal
    - `PUNCT`: single punctuation character
    """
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

        # Line comment: // ... \n
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment: /* ... */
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
                tokens.append(("STRING", "".join(buf), start_line))
                continue

        # Byte/C string literal or normal string literal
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
            tokens.append(("STRING", "".join(buf), start_line))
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

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            start_line = line
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(("IDENT", source[i:j], start_line))
            i = j
            continue

        tokens.append(("PUNCT", ch, line))
        i += 1

    return tokens


def crate_name_for_path(
    path: Path,
    repo_root: Path,
    resolved_root: Path | None = None,
) -> tuple[str | None, str]:
    """Return `(crate_name, display_rel_path)` for a file under `crates/`."""
    root = resolved_root if resolved_root is not None else repo_root.resolve()
    try:
        rel = path.relative_to(root)
    except ValueError:
        try:
            rel = path.resolve().relative_to(root)
        except ValueError:
            return None, path.as_posix()

    parts = rel.parts
    if len(parts) >= 2 and parts[0] == "crates":
        return parts[1], rel.as_posix()
    return None, rel.as_posix()


def iter_target_files(repo_root: Path, raw_paths: list[str]) -> list[Path]:
    """Collect target `.rs` files, failing closed if expected paths are missing."""
    if not raw_paths:
        crates_dir = repo_root / "crates"
        if not crates_dir.is_dir():
            print(f"error: expected crates directory at {crates_dir}", file=sys.stderr)
            sys.exit(2)
        missing_cli = [c for c in sorted(CLI_CRATES) if not (crates_dir / c).is_dir()]
        if missing_cli:
            print(
                f"error: expected CLI crate directory(ies) missing under {crates_dir}: "
                f"{', '.join(missing_cli)}",
                file=sys.stderr,
            )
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
    resolved_root: Path | None = None,
) -> list[str]:
    """Check one Rust source file against CLI `mldsa-context` cfg and backend rules."""
    crate_name, rel = crate_name_for_path(path, repo_root, resolved_root)
    if crate_name is None or crate_name == KERNEL_CRATE:
        return []

    check_cli_cfg = crate_name in CLI_CRATES
    raw = path.read_bytes()
    has_backend_b = b"AwsLcSysContextBackend" in raw
    has_cli_b = check_cli_cfg and (b"mldsa" in raw or b"MLDSA" in raw)
    if not has_backend_b and not has_cli_b:
        return []
    source = raw.decode("utf-8", errors="surrogateescape")
    tokens = tokenize_rust(source)
    violations: list[str] = []

    n = len(tokens)
    for idx, (kind, value, lineno) in enumerate(tokens):
        if kind == "IDENT" and value == GATED_BACKEND_IDENT:
            violations.append(
                f"{rel}:{lineno}: disallowed reference to `{GATED_BACKEND_IDENT}` outside "
                f"`crates/{KERNEL_CRATE}/` (use `MlDsaBackend` or add `-p {crate_name}` to "
                f"Pass 3 Clippy in scripts/check.sh and scripts/check.ps1)"
            )
            continue

        if check_cli_cfg:
            if (
                kind == "IDENT"
                and value == "feature"
                and idx + 2 < n
                and tokens[idx + 1][0] == "PUNCT"
                and tokens[idx + 1][1] == "="
                and tokens[idx + 2][0] == "STRING"
                and tokens[idx + 2][1] == GATED_FEATURE
            ):
                violations.append(
                    f"{rel}:{lineno}: disallowed `{GATED_FEATURE}` cfg gate in CLI crate "
                    f"`{crate_name}` (add `-p {crate_name}` and its targets back to Pass 3 "
                    f"Clippy in scripts/check.sh and scripts/check.ps1, and update "
                    f"scripts/check-cli-mldsa-cfg.py)"
                )
            elif kind == "STRING" and value == GATED_ENV_VAR:
                violations.append(
                    f"{rel}:{lineno}: disallowed `{GATED_ENV_VAR}` check in CLI crate "
                    f"`{crate_name}` (add `-p {crate_name}` and its targets back to Pass 3 "
                    f"Clippy in scripts/check.sh and scripts/check.ps1, and update "
                    f"scripts/check-cli-mldsa-cfg.py)"
                )

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify CLI crates contain no `mldsa-context` cfg gates and "
            "`AwsLcSysContextBackend` is not referenced outside `crates/pqvcs-kernel-primitives/`."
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

    files = iter_target_files(repo_root, args.paths)
    violations: list[str] = []
    for path in files:
        violations.extend(check_file(path, repo_root, resolved_root=repo_root))

    if violations:
        for item in violations:
            print(f"ERROR: {item}", file=sys.stderr)
        print(
            f"FAILED: found {len(violations)} CLI mldsa-context cfg / backend guard "
            f"violation(s) across {len(files)} Rust file(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"CLI mldsa-context cfg guard passed (0 violations across {len(files)} Rust files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
