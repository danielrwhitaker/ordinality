#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.prune_target_cache."""

from __future__ import annotations

import sys

try:
    from scripts.prune_target_cache import main
except ModuleNotFoundError:
    from prune_target_cache import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
