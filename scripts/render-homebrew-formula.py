#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.render_homebrew_formula."""

from __future__ import annotations

import sys

try:
    from scripts.render_homebrew_formula import main
except ModuleNotFoundError:
    from render_homebrew_formula import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
