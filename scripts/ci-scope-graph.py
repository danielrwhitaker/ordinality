#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.ci_scope_graph."""

from __future__ import annotations

try:
    from scripts.ci_scope_graph import main
except ModuleNotFoundError:
    from ci_scope_graph import main


if __name__ == "__main__":
    raise SystemExit(main())
