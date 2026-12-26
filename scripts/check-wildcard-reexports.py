#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_wildcard_reexports."""

from __future__ import annotations

try:
    from scripts.check_wildcard_reexports import main
except ModuleNotFoundError:
    from check_wildcard_reexports import main


if __name__ == "__main__":
    raise SystemExit(main())
