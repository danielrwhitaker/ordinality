#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.aws_lc_prefix."""

from __future__ import annotations

try:
    from scripts.aws_lc_prefix import main
except ModuleNotFoundError:
    from aws_lc_prefix import main


if __name__ == "__main__":
    raise SystemExit(main())
