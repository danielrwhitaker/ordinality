"""Argparse fallback parser for stitch_snapshot.py."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def parse_args_argparse(argv: list[str] | None, default_repo_root: Path) -> Any:
    parser = argparse.ArgumentParser(
        description="Build and validate Ordinality Stitch context snapshots and check doc drift."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_cmd = subparsers.add_parser("check", help="Run offline context-doc drift and snapshot contract checks.")
    check_cmd.add_argument("--repo-root", type=Path, default=default_repo_root)
    ws_map_cmd = subparsers.add_parser(
        "workspace-map",
        help="Emit workspace member names, crate paths, and local path dependencies as JSON offline.",
    )
    ws_map_cmd.add_argument("--repo-root", type=Path, default=default_repo_root)
    ws_map_cmd.add_argument("--compact", action="store_true", help="Emit compact single-line JSON with no extra whitespace.")
    build_cmd = subparsers.add_parser("build", help="Build and validate an ordinality.stitch.snapshot.v1 JSON payload.")
    build_cmd.add_argument("--repo-root", type=Path, default=default_repo_root)
    build_cmd.add_argument(
        "--spannercg-json",
        type=Path,
        default=None,
        help="Path to a JSON file containing the spannercg status block.",
    )
    build_cmd.add_argument(
        "--ord-bin",
        type=str,
        default=None,
        help="Path to the ord binary to invoke for version/status JSON.",
    )
    build_cmd.add_argument("--allow-dirty", action="store_true", help="Allow building a snapshot from a dirty working tree.")
    build_cmd.add_argument(
        "--allow-missing-spannercg",
        action="store_true",
        help="Allow omitting the spannercg status block (for local debugging only).",
    )
    build_cmd.add_argument(
        "--compact",
        action="store_true",
        help="Emit compact single-line JSON with no extra whitespace, cap git.recent_commits to 5 entries, and omit directory index sample lists.",
    )
    build_cmd.add_argument(
        "--recent-commits",
        type=int,
        default=None,
        help="Maximum number of recent commits to include in git.recent_commits (default: 5 with --compact, 20 otherwise).",
    )
    build_cmd.add_argument("--output", type=Path, default=None, help="Write JSON output to this path instead of stdout.")
    validate_cmd = subparsers.add_parser("validate", help="Validate an existing ordinality.stitch.snapshot.v1 JSON file.")
    validate_cmd.add_argument("snapshot", type=Path)
    validate_cmd.add_argument("--repo-root", type=Path, default=None)
    validate_cmd.add_argument("--allow-dirty", action="store_true")
    validate_cmd.add_argument("--allow-missing-spannercg", action="store_true")
    return parser.parse_args(argv)
