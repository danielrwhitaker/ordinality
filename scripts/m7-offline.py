#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.m7_offline."""

from __future__ import annotations

try:
    from scripts.m7_offline import main
except ModuleNotFoundError:
    from m7_offline import main


if __name__ == "__main__":
    raise SystemExit(main())
