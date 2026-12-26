#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.update_windows_shard_weights."""

from __future__ import annotations

try:
    from scripts.update_windows_shard_weights import main
except ModuleNotFoundError:
    from update_windows_shard_weights import main


if __name__ == "__main__":
    raise SystemExit(main())
