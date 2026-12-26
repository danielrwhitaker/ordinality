#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.generate_firewall_graph."""

from __future__ import annotations

import sys

try:
    from scripts.generate_firewall_graph import main
except ModuleNotFoundError:
    from generate_firewall_graph import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
