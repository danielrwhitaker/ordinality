#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.privacy_guard."""

from __future__ import annotations

try:
    from scripts.privacy_guard import main
except ModuleNotFoundError:
    from privacy_guard import main


if __name__ == "__main__":
    raise SystemExit(main())
