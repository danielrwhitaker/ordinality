#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.m8_functional_acceptance."""

from __future__ import annotations

try:
    from scripts.m8_functional_acceptance import main
except ModuleNotFoundError:
    from m8_functional_acceptance import main


if __name__ == "__main__":
    raise SystemExit(main())
