#!/usr/bin/env python3
"""CLI entrypoint shim for scripts.ci_runner_staleness."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

try:
    from scripts.ci_runner_staleness import main
except ModuleNotFoundError:

    def main(argv: list[str] | None = None) -> int:
        args = sys.argv if argv is None else argv
        repo_root = Path(__file__).resolve().parents[2]
        proc = subprocess.run(
            [sys.executable, "-m", "scripts.ci_runner_staleness", *args[1:]],
            cwd=repo_root,
            check=False,
        )
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
