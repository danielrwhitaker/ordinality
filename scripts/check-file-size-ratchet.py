#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_file_size_ratchet."""

from __future__ import annotations

import sys

try:
    from scripts.check_file_size_ratchet import main
except ModuleNotFoundError:
    from check_file_size_ratchet import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
