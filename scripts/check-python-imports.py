#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_python_imports."""

from __future__ import annotations

try:
    from scripts.check_python_imports import main
except ModuleNotFoundError:
    from check_python_imports import main


if __name__ == "__main__":
    raise SystemExit(main())
