#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.diff_pe_summary."""

from __future__ import annotations

import sys

try:
    from scripts.diff_pe_summary import main
except ModuleNotFoundError:
    from diff_pe_summary import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
