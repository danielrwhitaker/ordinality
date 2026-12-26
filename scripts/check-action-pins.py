#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.check_action_pins."""

from __future__ import annotations

import sys

try:
    from scripts.check_action_pins import main
except ModuleNotFoundError:
    from check_action_pins import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
