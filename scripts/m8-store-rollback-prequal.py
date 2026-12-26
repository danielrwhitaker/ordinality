#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.m8_store_rollback_prequal."""

from __future__ import annotations

try:
    from scripts.m8_store_rollback_prequal import main
except ModuleNotFoundError:
    from m8_store_rollback_prequal import main


if __name__ == "__main__":
    raise SystemExit(main())
