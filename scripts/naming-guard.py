#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.naming_guard."""

from __future__ import annotations

try:
    from scripts.naming_guard import main
except ModuleNotFoundError:
    from naming_guard import main


if __name__ == "__main__":
    raise SystemExit(main())
