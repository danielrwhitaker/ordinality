#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.update_third_party_notice."""

from __future__ import annotations

try:
    from scripts.update_third_party_notice import main
except ModuleNotFoundError:
    from update_third_party_notice import main


if __name__ == "__main__":
    raise SystemExit(main())
