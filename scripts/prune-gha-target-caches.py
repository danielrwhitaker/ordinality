#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.prune_gha_target_caches."""

from __future__ import annotations

import sys

try:
    from scripts.prune_gha_target_caches import main
except ModuleNotFoundError:
    from prune_gha_target_caches import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
