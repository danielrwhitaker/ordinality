#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_no_path_attrs."""

from __future__ import annotations

import sys

try:
    from scripts.check_no_path_attrs import main
except ModuleNotFoundError:
    from check_no_path_attrs import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
