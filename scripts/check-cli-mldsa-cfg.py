#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_cli_mldsa_cfg."""

from __future__ import annotations

try:
    from scripts.check_cli_mldsa_cfg import main
except ModuleNotFoundError:
    from check_cli_mldsa_cfg import main


if __name__ == "__main__":
    raise SystemExit(main())
