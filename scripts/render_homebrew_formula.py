#!/usr/bin/env python3
"""Render the Ordinality Homebrew formula from its template and SHA256SUMS.

Usage:
    python3 scripts/render-homebrew-formula.py \
        --version v0.1.0 \
        --checksums dist/SHA256SUMS \
        --repo Ordinality-Labs/ordinality \
        --template packaging/homebrew/ordinality.rb.tmpl \
        --out dist/ordinality.rb
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.+-]+)?)$")


def parse_checksums(path: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"{path}:{lineno}: malformed checksum line: {raw_line!r}")
        digest = parts[0].lower()
        filename = parts[1].strip().lstrip("*")
        if not SHA256_RE.match(digest):
            raise ValueError(f"{path}:{lineno}: invalid SHA-256 digest {digest!r} for {filename}")
        digests[filename] = digest
    return digests


def render_formula(
    *,
    tag: str,
    repo: str,
    checksums: dict[str, str],
    template_text: str,
) -> str:
    match = TAG_RE.match(tag)
    if not match:
        raise ValueError(f"version tag must start with 'v' and be valid semver, got {tag!r}")
    version = match.group(1)

    required = {
        "__ORD_MACOS_X64_SHA256__": f"ord-{tag}-x86_64-apple-darwin.tar.gz",
        "__SIGN_MACOS_X64_SHA256__": f"pqvcs-sign-{tag}-x86_64-apple-darwin.tar.gz",
        "__ORD_MACOS_ARM64_SHA256__": f"ord-{tag}-aarch64-apple-darwin.tar.gz",
        "__SIGN_MACOS_ARM64_SHA256__": f"pqvcs-sign-{tag}-aarch64-apple-darwin.tar.gz",
        "__ORD_LINUX_X64_SHA256__": f"ord-{tag}-x86_64-unknown-linux-gnu.tar.gz",
        "__SIGN_LINUX_X64_SHA256__": f"pqvcs-sign-{tag}-x86_64-unknown-linux-gnu.tar.gz",
        "__ORD_LINUX_ARM64_SHA256__": f"ord-{tag}-aarch64-unknown-linux-gnu.tar.gz",
        "__SIGN_LINUX_ARM64_SHA256__": f"pqvcs-sign-{tag}-aarch64-unknown-linux-gnu.tar.gz",
    }

    replacements = {
        "__REPO__": repo,
        "__VERSION__": version,
        "__TAG__": tag,
    }
    for placeholder, filename in required.items():
        digest = checksums.get(filename)
        if not digest or not SHA256_RE.match(digest):
            raise ValueError(f"missing or invalid SHA-256 digest in SHA256SUMS for {filename}")
        replacements[placeholder] = digest

    rendered = template_text
    for placeholder, value in replacements.items():
        rendered = rendered.replace(placeholder, value)

    remaining = re.findall(r"__[A-Z0-9_]+__", rendered)
    if remaining:
        raise ValueError(f"unsubstituted template placeholders remaining: {remaining}")
    return rendered


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release tag (e.g. v0.1.0)")
    parser.add_argument("--checksums", required=True, type=Path, help="Path to SHA256SUMS")
    parser.add_argument(
        "--repo",
        default="Ordinality-Labs/ordinality",
        help="GitHub repository in owner/name format",
    )
    parser.add_argument(
        "--template",
        default=Path("packaging/homebrew/ordinality.rb.tmpl"),
        type=Path,
        help="Path to Homebrew formula template",
    )
    parser.add_argument("--out", required=True, type=Path, help="Output formula path")
    args = parser.parse_args(argv)

    try:
        checksums = parse_checksums(args.checksums)
        template_text = args.template.read_text(encoding="utf-8")
        rendered = render_formula(
            tag=args.version,
            repo=args.repo,
            checksums=checksums,
            template_text=template_text,
        )
    except (OSError, ValueError) as exc:
        print(f"render-homebrew-formula: {exc}", file=sys.stderr)
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
